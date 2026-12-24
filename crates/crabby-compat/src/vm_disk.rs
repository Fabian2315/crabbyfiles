//! `vm disk` registry bridge core: probe the disk named by a
//! saved [`SeamlessVmSpec`] and resolve it against the image
//! registry, without touching the disk.
//!
//! The bridge exists so `vm disk status|plan|snapshot|clone|
//! resize` can talk about *the VM's* disk while delegating the
//! actual image operations to the existing image-registry
//! machinery. Resolution is exact-path only: a registered image
//! matches when its stored path equals the spec's `disk_path`,
//! byte for byte as a [`PathBuf`]. No basename, suffix, or
//! canonicalized matching, and ambiguity is an error, never a
//! guess — pointing `qemu-img` at a merely similar path is how
//! the wrong disk gets snapshotted or resized.
//!
//! Honest limits: probing is `symlink_metadata` plus, for a
//! regular file, the read-only header inspection of
//! [`inspect_image`]. Nothing here connects to a VM, opens the
//! disk for writing, or proves the VM is stopped; a live QEMU
//! holding the image looks exactly like a stopped one from
//! metadata alone. Snapshot/clone/resize therefore still
//! require the caller to assert `--state stopped`. The symlink
//! refusal is checked before inspection, but inspection
//! re-opens by path, so a path swapped between the check and
//! the open is a (narrow, same-account) race this module does
//! not claim to close.

use crate::exec::shell_escape_posix;
use crate::vm::SeamlessVmSpec;
use crate::vmimage::{
    inspect_image, validate_backing_chain_detailed, ImageInspection, Snapshot, VmImage,
    VmImageRegistry,
};
use std::path::PathBuf;

/// Escape a stored name/path/reason for rendered output:
/// control characters (including ESC), DEL, and bidi
/// overrides become `\u{...}`; backslash doubles.
fn render_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_control()
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{feff}')
        {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// What probing the spec's disk path found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmDiskState {
    /// A regular file is present at `disk_path` (not a symlink).
    Ready,
    /// Nothing exists at `disk_path`.
    Missing,
    /// Something exists but must not be treated as the disk:
    /// a symlink (never followed), a non-regular file, or a
    /// path that cannot even be stat'ed. Carries the reason.
    Refused(String),
}

/// Read-only probe result for one VM's disk.
#[derive(Clone, Debug)]
pub struct VmDiskReport {
    pub name: String,
    pub disk_path: PathBuf,
    pub disk_gib: u32,
    pub state: VmDiskState,
    /// On-disk size from metadata; `Some` when a regular file
    /// was probed (ready, or refused for an unparseable claimed
    /// format). For qcow2 this is normally far below the
    /// virtual size.
    pub size_bytes: Option<u64>,
    /// Header inspection; `Some` when a regular file was probed.
    pub inspection: Option<ImageInspection>,
}

/// Probe `spec`'s disk with `symlink_metadata` only. Absent is
/// [`VmDiskState::Missing`]; a symlink or non-regular file is
/// [`VmDiskState::Refused`] and is never followed or opened, so
/// a symlink planted at the disk path leaves its target
/// untouched. A regular file is `Ready` with its size and a
/// read-only [`inspect_image`] header inspection, unless its
/// name claims a format the header does not parse as — then
/// it is `Refused` with the inspection attached. Never
/// connects to anything and never opens for write.
pub fn probe_vm_disk(spec: &SeamlessVmSpec) -> VmDiskReport {
    let mut report = VmDiskReport {
        name: spec.name.clone(),
        disk_path: spec.disk_path.clone(),
        disk_gib: spec.disk_gib,
        state: VmDiskState::Missing,
        size_bytes: None,
        inspection: None,
    };
    if spec.disk_path.as_os_str().is_empty() {
        report.state = VmDiskState::Refused("disk path is empty".into());
        return report;
    }
    let meta = match std::fs::symlink_metadata(&spec.disk_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return report,
        Err(e) => {
            report.state = VmDiskState::Refused(format!(
                "cannot stat disk {}: {e}",
                render_escape(&spec.disk_path.display().to_string())
            ));
            return report;
        }
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        report.state = VmDiskState::Refused(format!(
            "disk path {} is a symlink; refusing to follow it \
             (replace it with the real disk file or fix the spec)",
            render_escape(&spec.disk_path.display().to_string())
        ));
        return report;
    }
    if !file_type.is_file() {
        let kind = if file_type.is_dir() {
            "a directory"
        } else {
            "not a regular file"
        };
        report.state = VmDiskState::Refused(format!(
            "disk path {} is {kind}; refusing to treat it as a VM disk",
            render_escape(&spec.disk_path.display().to_string())
        ));
        return report;
    }
    if meta.len() == 0 {
        report.state = VmDiskState::Refused(format!(
            "disk path {} is zero-size (empty); refusing to treat it as a VM disk",
            render_escape(&render_escape(&spec.disk_path.display().to_string()).to_string())
        ));
        return report;
    }
    report.size_bytes = Some(meta.len());
    let mut inspection = inspect_image(&spec.disk_path);
    // A file whose name claims a verifiable format (qcow2/VDI/
    // VMDK, or raw carrying foreign magic / a non-sector size)
    // but whose header does not parse as claimed is refused,
    // not ready: the inspection already proves it corrupt,
    // truncated, or format-drifted, and a ready verdict would
    // send QEMU at garbage. Honestly-unverifiable raw (whole
    // sectors, no foreign magic) and unknown extensions stay
    // ready with the inspection's warning attached.
    let unparseable_claim = inspection
        .warnings
        .iter()
        .find(|w| w.contains("does not parse"))
        .cloned();
    report.state = match unparseable_claim {
        Some(reason) => VmDiskState::Refused(reason),
        // A qcow2 header that parses is not a disk that opens:
        // a missing/corrupt base, or a backing file with no
        // backing-format extension (QEMU would have to probe),
        // refuses here instead of reporting Ready. A raw
        // backing element stays Ready, with its unverified
        // warning attached to the inspection.
        None if inspection.qcow2.is_some() => {
            match validate_backing_chain_detailed(&spec.disk_path) {
                Ok((_chain, chain_warnings)) => {
                    for w in chain_warnings {
                        if !inspection.warnings.contains(&w) {
                            inspection.warnings.push(w);
                        }
                    }
                    VmDiskState::Ready
                }
                Err(e) => VmDiskState::Refused(format!("backing chain: {e}")),
            }
        }
        None => VmDiskState::Ready,
    };
    report.inspection = Some(inspection);
    report
}

/// Human-readable disk status: name, path, state, on-disk size
/// against the spec's `disk_gib`, format facts from the header
/// inspection when present, and the honest note that none of
/// this proves the VM is stopped.
pub fn render_vm_disk_status(report: &VmDiskReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("vm disk: {}\n", render_escape(&report.name)));
    out.push_str(&format!(
        "disk path: {}\n",
        render_escape(&report.disk_path.display().to_string())
    ));
    match &report.state {
        VmDiskState::Ready => out.push_str("state: ready\n"),
        VmDiskState::Missing => out.push_str("state: missing\n"),
        VmDiskState::Refused(reason) => {
            out.push_str(&format!("state: refused: {}\n", render_escape(reason)));
        }
    }
    match report.size_bytes {
        Some(size) => out.push_str(&format!("size on disk: {size} bytes\n")),
        None => out.push_str("size on disk: unknown (no regular disk file probed)\n"),
    }
    out.push_str(&format!(
        "spec disk size: {} GiB ({} bytes) virtual; a qcow2/sparse \
         image's on-disk size is normally smaller\n",
        report.disk_gib,
        u64::from(report.disk_gib) * 1024 * 1024 * 1024,
    ));
    if let Some(inspection) = &report.inspection {
        let verified = if inspection.format_verified {
            "verified from header"
        } else {
            "from file extension only, header not verified"
        };
        out.push_str(&format!(
            "format: {} ({verified})\n",
            inspection.format.label()
        ));
        if let Some(header) = &inspection.qcow2 {
            out.push_str(&format!(
                "virtual size: {} bytes (qcow2 header, {} internal snapshot(s))\n",
                header.virtual_size_bytes, header.internal_snapshots,
            ));
        }
        for warning in &inspection.warnings {
            out.push_str(&format!("warning: {}\n", render_escape(warning)));
        }
    }
    out.push_str(
        "note: metadata/header inspection only — this is not proof \
         the VM is stopped, and qemu-img on a live image can corrupt \
         it; assert stopped state explicitly before snapshot/clone/resize\n",
    );
    out
}

/// Disk status plus the equivalent raw image command and how
/// snapshot/clone/resize delegate: through the image-registry
/// entry whose path exactly equals the spec's disk (passed via
/// `--image-registry`), and only with `--state stopped`
/// asserted by the caller. This is a plan rendering; nothing
/// is executed.
pub fn render_vm_disk_plan(spec: &SeamlessVmSpec, report: &VmDiskReport) -> String {
    let mut out = render_vm_disk_status(report);
    let disk = render_escape(&shell_escape_posix(&spec.disk_path.to_string_lossy()));
    out.push_str("equivalent raw command:\n");
    out.push_str(&format!("  crabby-compat image inspect {disk}\n"));
    out.push_str(&format!(
        "snapshot/clone/resize delegate to the image-registry entry \
         whose path exactly equals {}: pass that registry with \
         --image-registry <registry.txt>; they require --state stopped \
         (assert the VM really is stopped first — this probe cannot \
         prove it)\n",
        render_escape(&spec.disk_path.display().to_string()),
    ));
    out.push_str(&format!(
        "if no exact-path entry exists, register the disk first: \
         crabby-compat image registry add <registry.txt> {disk} \
         (inspect + register only; creates nothing)\n",
    ));
    out
}

/// The one match, or an honest error. Shared by the resolvers
/// below so the none/ambiguous refusal logic — never guess —
/// lives in exactly one place. (The registry's own add/parse
/// paths already refuse duplicate paths and duplicate snapshot
/// names per image, so ambiguity should be unreachable through
/// them; this guard is what makes that a refusal instead of a
/// silent first-match if it ever happens.)
fn unique_match<'a, T>(
    matches: Vec<&'a T>,
    none: String,
    ambiguous: String,
) -> Result<&'a T, String> {
    match matches.as_slice() {
        [only] => Ok(only),
        [] => Err(none),
        _ => Err(ambiguous),
    }
}

/// Resolve the registered image for `spec`'s disk by exact
/// `disk_path` equality only. No match is an error naming the
/// remedy (register the disk); multiple matches are an
/// ambiguity error. Similar names or paths are never guessed.
pub fn resolve_registered_image<'a>(
    registry: &'a VmImageRegistry,
    spec: &SeamlessVmSpec,
) -> Result<&'a VmImage, String> {
    let matches: Vec<&VmImage> = registry
        .images()
        .iter()
        .filter(|image| image.path == spec.disk_path)
        .collect();
    let ambiguous = format!(
        "{} registered images have path exactly {} (ids: {}); \
         refusing to guess which one is {}'s disk — remove the \
         duplicate registry entries first",
        matches.len(),
        render_escape(&spec.disk_path.display().to_string()),
        matches
            .iter()
            .map(|image| format!("{:?}", image.id))
            .collect::<Vec<_>>()
            .join(", "),
        render_escape(&spec.name),
    );
    unique_match(
        matches,
        format!(
            "no registered image has path exactly {} (exact-path \
             match only; similar names/paths are never guessed); \
             register it first: crabby-compat image registry add \
             <registry.txt> {}",
            render_escape(&spec.disk_path.display().to_string()),
            render_escape(&shell_escape_posix(&spec.disk_path.to_string_lossy())),
        ),
        ambiguous,
    )
}

/// Resolve one snapshot by exact image id + snapshot name.
/// No match and multiple matches are both errors; a snapshot
/// with the same name on a different image never matches, and
/// ambiguity is never guessed away.
pub fn resolve_registered_snapshot<'a>(
    registry: &'a VmImageRegistry,
    image_id: &str,
    snapshot_name: &str,
) -> Result<&'a Snapshot, String> {
    let matches: Vec<&Snapshot> = registry
        .snapshots()
        .iter()
        .filter(|snap| snap.image_id == image_id && snap.name == snapshot_name)
        .collect();
    let ambiguous = format!(
        "{} registered snapshots named {:?} exist on image {:?} \
         (ids: {}); refusing to guess which one was meant — \
         remove the duplicate registry entries first",
        matches.len(),
        snapshot_name,
        image_id,
        matches
            .iter()
            .map(|snap| format!("{:?}", snap.id))
            .collect::<Vec<_>>()
            .join(", "),
    );
    unique_match(
        matches,
        format!(
            "no registered snapshot named {snapshot_name:?} on image \
             {image_id:?} (exact image id + name match only; check \
             the name and image id, nothing was guessed)"
        ),
        ambiguous,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::vm::GuestOs;
    use crate::vmimage::SnapshotKind;
    use std::path::Path;

    /// Structurally valid qcow2 (version 3, 64 KiB clusters):
    /// header, refcount table + block (every cluster
    /// refcounted once), L1 table covering the virtual size,
    /// snapshot table with a private L1 table per snapshot.
    fn qcow2_bytes(virtual_gib: u64) -> Vec<u8> {
        let cluster = 65536u64;
        let virtual_bytes = virtual_gib * 1024 * 1024 * 1024;
        let snapshots = 0u32;
        let l1_size = ((virtual_bytes + (1 << 29) - 1) / (1 << 29)).max(1) as u32;
        let l1_clusters = (l1_size as u64 * 8 + cluster - 1) / cluster;
        let snap_off = if snapshots > 0 {
            (3 + l1_clusters) * cluster
        } else {
            0
        };
        let total = 3
            + l1_clusters
            + if snapshots > 0 {
                1 + snapshots as u64 * l1_clusters
            } else {
                0
            };
        let mut b = vec![0u8; (total * cluster) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        b[4..8].copy_from_slice(&3u32.to_be_bytes());
        b[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits
        b[24..32].copy_from_slice(&virtual_bytes.to_be_bytes());
        b[36..40].copy_from_slice(&l1_size.to_be_bytes());
        b[40..48].copy_from_slice(&(3 * cluster).to_be_bytes()); // l1_table_offset
        b[48..56].copy_from_slice(&cluster.to_be_bytes()); // refcount_table_offset
        b[56..60].copy_from_slice(&1u32.to_be_bytes()); // refcount_table_clusters
        b[60..64].copy_from_slice(&snapshots.to_be_bytes()); // nb_snapshots
        b[64..72].copy_from_slice(&snap_off.to_be_bytes()); // snapshots_offset
        b[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order
        b[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length
        b[cluster as usize..cluster as usize + 8].copy_from_slice(&(2 * cluster).to_be_bytes()); // refcount block
        for c in 0..total as usize {
            let at = 2 * cluster as usize + c * 2;
            b[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
        }
        for s in 0..snapshots as u64 {
            let e = (snap_off + s * 48) as usize;
            let snap_l1 = snap_off + cluster + s * l1_clusters * cluster;
            b[e..e + 8].copy_from_slice(&snap_l1.to_be_bytes());
            b[e + 8..e + 12].copy_from_slice(&l1_size.to_be_bytes());
            b[e + 12..e + 14].copy_from_slice(&2u16.to_be_bytes()); // id size
            b[e + 14..e + 16].copy_from_slice(&4u16.to_be_bytes()); // name size
            b[e + 40..e + 42].copy_from_slice(format!("s{s}").as_bytes());
            b[e + 42..e + 46].copy_from_slice(b"snap");
        }
        b
    }

    fn spec_at(disk: &Path) -> SeamlessVmSpec {
        SeamlessVmSpec::windows_default("win-apps", disk.to_path_buf())
    }

    fn image(id: &str, path: &Path) -> VmImage {
        VmImage {
            id: id.into(),
            name: format!("image {id}"),
            path: path.to_path_buf(),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }

    fn snapshot(id: &str, image_id: &str, name: &str) -> Snapshot {
        Snapshot {
            id: id.into(),
            image_id: image_id.into(),
            name: name.into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_000,
            description: String::new(),
        }
    }

    #[test]
    fn probe_ready_regular_file_inspects_without_touching_it() {
        let dir = fixture_dir("vm-disk-ready");
        let disk = dir.join("win.qcow2");
        std::fs::write(&disk, qcow2_bytes(64)).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        assert_eq!(report.state, VmDiskState::Ready);
        assert_eq!(report.name, "win-apps");
        assert_eq!(report.disk_path, disk);
        assert_eq!(report.disk_gib, 64);
        assert_eq!(report.size_bytes, Some(4 * 65536));
        let inspection = report.inspection.expect("ready disk is inspected");
        assert!(inspection.exists);
        assert!(inspection.format_verified);
        assert_eq!(
            inspection.qcow2.map(|h| h.virtual_size_bytes),
            Some(64 * 1024 * 1024 * 1024)
        );
        // Probing changed nothing on disk.
        assert_eq!(std::fs::read(&disk).unwrap(), qcow2_bytes(64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_missing_disk_is_missing_not_refused() {
        let dir = fixture_dir("vm-disk-missing");
        let report = probe_vm_disk(&spec_at(&dir.join("gone.qcow2")));
        assert_eq!(report.state, VmDiskState::Missing);
        assert_eq!(report.size_bytes, None);
        assert!(report.inspection.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn probe_symlink_is_refused_and_victim_intact() {
        let dir = fixture_dir("vm-disk-symlink");
        let victim = dir.join("victim.qcow2");
        std::fs::write(&victim, b"victim contents").unwrap();
        let disk = dir.join("win.qcow2");
        std::os::unix::fs::symlink(&victim, &disk).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        match &report.state {
            VmDiskState::Refused(reason) => assert!(reason.contains("symlink"), "{reason}"),
            other => panic!("symlink disk must be refused, got {other:?}"),
        }
        assert_eq!(report.size_bytes, None);
        assert!(report.inspection.is_none());
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim contents");
        // A dangling symlink is refused too, not reported missing:
        // something is planted at the disk path.
        let dangling = dir.join("dangling.qcow2");
        std::os::unix::fs::symlink(dir.join("nowhere.qcow2"), &dangling).unwrap();
        assert!(matches!(
            probe_vm_disk(&spec_at(&dangling)).state,
            VmDiskState::Refused(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_directory_is_refused() {
        let dir = fixture_dir("vm-disk-dir");
        let disk = dir.join("win.qcow2");
        std::fs::create_dir(&disk).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        match &report.state {
            VmDiskState::Refused(reason) => assert!(reason.contains("directory"), "{reason}"),
            other => panic!("directory disk must be refused, got {other:?}"),
        }
        assert_eq!(report.size_bytes, None);
        assert!(report.inspection.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_image_none_unique_and_exact_path_only() {
        let dir = fixture_dir("vm-disk-resolve-image");
        let disk = dir.join("win.qcow2");
        let spec = spec_at(&disk);

        let empty = VmImageRegistry::new();
        let err = resolve_registered_image(&empty, &spec).unwrap_err();
        assert!(err.contains("no registered image"), "{err}");
        assert!(err.contains("image registry add"), "{err}");

        // Same basename in another directory is not a match.
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("other", &dir.join("elsewhere/win.qcow2")))
            .unwrap();
        assert!(resolve_registered_image(&reg, &spec).is_err());

        reg.add_image(image("win", &disk)).unwrap();
        let got = resolve_registered_image(&reg, &spec).unwrap();
        assert_eq!(got.id, "win");
        assert_eq!(got.path, disk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_image_ambiguous_is_refused_never_guessed() {
        // VmImageRegistry::add_image/parse refuse duplicate paths,
        // so an ambiguous registry cannot be built through the
        // public API; exercise the shared refusal logic the
        // resolver delegates to with two exact-path matches.
        let disk = PathBuf::from("/vm/win.qcow2");
        let a = image("win-a", &disk);
        let b = image("win-b", &disk);
        let err = unique_match(vec![&a, &b], "none".into(), "ambiguous".into()).unwrap_err();
        assert_eq!(err, "ambiguous");
        assert_eq!(
            unique_match(vec![&a], "none".into(), "ambiguous".into())
                .unwrap()
                .id,
            "win-a"
        );
    }

    #[test]
    fn resolve_snapshot_none_unique_and_image_scoped() {
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", Path::new("/vm/win.qcow2")))
            .unwrap();
        reg.add_image(image("lin", Path::new("/vm/lin.qcow2")))
            .unwrap();

        let err = resolve_registered_snapshot(&reg, "win", "before-update").unwrap_err();
        assert!(err.contains("no registered snapshot"), "{err}");

        reg.add_snapshot(snapshot("snap-1", "win", "before-update"))
            .unwrap();
        // Same name on another image must not leak into the match.
        reg.add_snapshot(snapshot("snap-2", "lin", "before-update"))
            .unwrap();
        let got = resolve_registered_snapshot(&reg, "win", "before-update").unwrap();
        assert_eq!(got.id, "snap-1");
        assert_eq!(
            resolve_registered_snapshot(&reg, "lin", "before-update")
                .unwrap()
                .id,
            "snap-2"
        );
        // Right name, wrong image id: no match, never guessed.
        assert!(resolve_registered_snapshot(&reg, "nope", "before-update").is_err());
    }

    #[test]
    fn resolve_snapshot_ambiguous_is_refused_never_guessed() {
        // As with images, add_snapshot/parse refuse a duplicate
        // name on one image, so ambiguity is exercised at the
        // shared refusal logic with two same image+name matches.
        let a = snapshot("snap-1", "win", "before-update");
        let b = snapshot("snap-2", "win", "before-update");
        let err = unique_match(vec![&a, &b], "none".into(), "ambiguous".into()).unwrap_err();
        assert_eq!(err, "ambiguous");
        let none: Result<&Snapshot, String> =
            unique_match(vec![], "none".into(), "ambiguous".into());
        assert_eq!(none.unwrap_err(), "none");
    }

    #[test]
    fn render_status_and_plan_carry_state_and_raw_equivalent() {
        let dir = fixture_dir("vm-disk-render");
        let disk = dir.join("win.qcow2");
        std::fs::write(&disk, qcow2_bytes(64)).unwrap();
        let spec = spec_at(&disk);
        let report = probe_vm_disk(&spec);

        let status = render_vm_disk_status(&report);
        assert!(status.contains("win-apps"), "{status}");
        assert!(
            status.contains(&disk.display().to_string().replace('\\', "\\\\")),
            "{status}"
        );
        assert!(status.contains("state: ready"), "{status}");
        assert!(status.contains("size on disk: 262144 bytes"), "{status}");
        assert!(status.contains("64 GiB"), "{status}");
        assert!(status.contains("not proof"), "{status}");
        assert!(status.contains("stopped"), "{status}");

        let plan = render_vm_disk_plan(&spec, &report);
        assert!(plan.contains("state: ready"), "{plan}");
        // The raw command shell-quotes and render-escapes the
        // path, so on Windows it is not the bare display form.
        assert!(plan.contains("image inspect"), "{plan}");
        assert!(
            plan.contains(&disk.display().to_string().replace('\\', "\\\\")),
            "{plan}"
        );
        assert!(plan.contains("--image-registry"), "{plan}");
        assert!(plan.contains("exactly equals"), "{plan}");
        assert!(plan.contains("--state stopped"), "{plan}");
        assert!(plan.contains("image registry add"), "{plan}");

        // Missing disk renders its state honestly too.
        let missing_spec = spec_at(&dir.join("gone.qcow2"));
        let missing = render_vm_disk_status(&probe_vm_disk(&missing_spec));
        assert!(missing.contains("state: missing"), "{missing}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_empty_disk_is_refused_not_ready() {
        let dir = fixture_dir("vm-disk-empty");
        let disk = dir.join("win.qcow2");
        std::fs::write(&disk, b"").unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        match &report.state {
            VmDiskState::Refused(reason) => {
                assert!(reason.contains("zero-size"), "{reason}")
            }
            other => panic!("empty disk must be refused, got {other:?}"),
        }
        assert_eq!(report.size_bytes, None);
        assert!(report.inspection.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_escapes_terminal_bidi_and_newline_injection() {
        let report = VmDiskReport {
            name: "bad\u{1b}[31m\nname\u{202e}".into(),
            disk_path: PathBuf::from("/vm/a\nb\u{202e}.qcow2"),
            disk_gib: 64,
            state: VmDiskState::Refused("nope\u{1b}[2J\ninjected".into()),
            size_bytes: None,
            inspection: None,
        };
        let rendered = render_vm_disk_status(&report);
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
        assert!(rendered.contains("\\u{1b}"), "{rendered:?}");
        assert!(rendered.contains("\\u{202e}"), "{rendered:?}");
        assert!(!rendered.lines().any(|l| l == "injected"), "{rendered:?}");
    }

    #[test]
    fn proof12_garbage_claimed_format_not_ready() {
        let dir = fixture_dir("vm-disk-p12");
        for name in ["win.qcow2", "win.vdi", "win.vmdk"] {
            let disk = dir.join(name);
            std::fs::write(&disk, b"not a disk image at all").unwrap();
            let report = probe_vm_disk(&spec_at(&disk));
            assert!(
                matches!(report.state, VmDiskState::Refused(_)),
                "{name}: {:?}",
                report.state
            );
            assert!(!render_vm_disk_status(&report).contains("state: ready"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use std::path::Path;
    fn overlay_bytes(backing: &str, fmt: Option<&str>) -> Vec<u8> {
        let cluster = 65536u64;
        let total = 4u64;
        let mut b = vec![0u8; (total * cluster) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        b[4..8].copy_from_slice(&3u32.to_be_bytes());
        b[20..24].copy_from_slice(&16u32.to_be_bytes());
        b[24..32].copy_from_slice(&(64u64 * 1024 * 1024 * 1024).to_be_bytes());
        b[36..40].copy_from_slice(&128u32.to_be_bytes());
        b[40..48].copy_from_slice(&(3 * cluster).to_be_bytes());
        b[48..56].copy_from_slice(&cluster.to_be_bytes());
        b[56..60].copy_from_slice(&1u32.to_be_bytes());
        b[96..100].copy_from_slice(&4u32.to_be_bytes());
        b[100..104].copy_from_slice(&104u32.to_be_bytes());
        b[cluster as usize..cluster as usize + 8].copy_from_slice(&(2 * cluster).to_be_bytes());
        for c in 0..total as usize {
            let at = 2 * cluster as usize + c * 2;
            b[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
        }
        b[8..16].copy_from_slice(&512u64.to_be_bytes());
        b[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        b[512..512 + backing.len()].copy_from_slice(backing.as_bytes());
        if let Some(fmt) = fmt {
            b[104..108].copy_from_slice(&0xe279_2acau32.to_be_bytes());
            b[108..112].copy_from_slice(&(fmt.len() as u32).to_be_bytes());
            b[112..112 + fmt.len()].copy_from_slice(fmt.as_bytes());
        }
        b
    }
    fn spec_at(disk: &Path) -> SeamlessVmSpec {
        SeamlessVmSpec::windows_default("win-apps", disk.to_path_buf())
    }

    #[test]
    fn proof14_broken_backing_chain_not_ready() {
        // The overlay header parses, but its base is gone: a
        // Ready verdict would send QEMU at a disk that cannot
        // open. Same for a missing backing format.
        let dir = fixture_dir("proof14-disk-chain");
        let disk = dir.join("win.qcow2");
        std::fs::write(&disk, overlay_bytes("gone.qcow2", Some("qcow2"))).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        assert!(
            matches!(&report.state, VmDiskState::Refused(r) if r.contains("backing")),
            "{:?}",
            report.state
        );
        std::fs::write(dir.join("base.raw"), vec![0u8; 512]).unwrap();
        std::fs::write(&disk, overlay_bytes("base.raw", None)).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        assert!(
            matches!(&report.state, VmDiskState::Refused(r) if r.contains("backing format")),
            "{:?}",
            report.state
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof14_raw_backing_and_unknown_ext_signal_unverified() {
        let dir = fixture_dir("proof14-disk-raw");
        std::fs::write(dir.join("base.raw"), vec![0u8; 512]).unwrap();
        let disk = dir.join("win.qcow2");
        std::fs::write(&disk, overlay_bytes("base.raw", Some("raw"))).unwrap();
        let report = probe_vm_disk(&spec_at(&disk));
        assert_eq!(report.state, VmDiskState::Ready);
        let warnings = &report.inspection.as_ref().unwrap().warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("raw") && w.contains("unverified")),
            "raw backing silent: {warnings:?}"
        );
        // Unknown extension, plain sectors: ready only with the
        // unverified warning the module docs promise.
        let plain = dir.join("disk.bin");
        std::fs::write(&plain, vec![0u8; 512]).unwrap();
        let report = probe_vm_disk(&spec_at(&plain));
        assert_eq!(report.state, VmDiskState::Ready);
        let warnings = &report.inspection.as_ref().unwrap().warnings;
        assert!(
            warnings.iter().any(|w| w.contains("unverified")),
            "unknown extension silent: {warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
