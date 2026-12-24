//! VM clone planning: derive a new registered spec from an
//! existing one, under a new name and a new disk image path.
//!
//! Honest scope: this plans a *spec* clone only. It never copies
//! a disk image, never writes the registry, and never touches
//! the source VM. The caller registers [`VmClonePlan::spec`]
//! (on explicit execute) and is responsible for cloning or
//! creating the disk image itself before the clone can run.
//!
//! Per-VM unique resources — firmware vars identity, TPM/QMP/
//! guest-agent/SPICE sockets, Looking Glass shared memory —
//! must never be shared by two registered VMs: two guests
//! writing one vars file corrupt each other's boot entries, and
//! two QEMU processes binding one socket path fight over it.
//! Planning refuses while any are present unless the caller
//! explicitly strips them, in which case the clone carries
//! none and per-VM values must be re-added after cloning.

use crate::vm::{validate_vm_spec, HostCaps, SeamlessVmSpec};
use std::path::Path;

/// A planned clone: the spec to register, the unique resources
/// that were stripped to make it safe, and honest warnings
/// about what cloning does not do.
#[derive(Clone, Debug)]
pub struct VmClonePlan {
    pub spec: SeamlessVmSpec,
    pub stripped: Vec<String>,
    pub warnings: Vec<String>,
}

/// Labels for the per-VM unique resources present in `source`,
/// in a stable order. These are the resources a clone must not
/// inherit verbatim.
fn unique_resources(source: &SeamlessVmSpec) -> Vec<&'static str> {
    let mut present = Vec::new();
    if source.firmware.is_some() {
        present.push("firmware (vars identity)");
    }
    if source.tpm_socket.is_some() {
        present.push("tpm socket");
    }
    if source.qmp_socket.is_some() {
        present.push("qmp socket");
    }
    if source.guest_agent_socket.is_some() {
        present.push("guest-agent socket");
    }
    if source.spice_socket.is_some() {
        present.push("spice socket");
    }
    if source.looking_glass.is_some() {
        present.push("looking glass");
    }
    present
}

/// True when both paths exist and are the same file by
/// device+inode (hardlinks included, which canonical-path
/// equality misses). Falls back to canonical equality off Unix.
fn same_existing_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (a.canonicalize(), b.canonicalize()) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => false,
        }
    }
}

/// Lexically normalized components: `.` dropped, `name/..`
/// cancelled, leading `..` of a relative path kept.
fn normalized_components(path: &Path) -> Vec<std::ffi::OsString> {
    use std::path::Component;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => parts.push(std::ffi::OsString::from("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|last| last != "/" && last != "..") {
                    parts.pop();
                } else if !path.is_absolute() {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::Prefix(prefix) => parts.push(prefix.as_os_str().to_os_string()),
        }
    }
    parts
}

/// The path with its nearest existing ancestor canonicalized
/// (resolving symlinked parents) and the missing tail appended
/// normalized. Two spellings of a not-yet-created file compare
/// equal through this even when neither file exists to stat.
fn resolved_spelling(path: &Path) -> Vec<std::ffi::OsString> {
    let mut ancestor = path;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            let tail = path.strip_prefix(ancestor).unwrap_or(Path::new(""));
            let mut parts = normalized_components(&canonical);
            parts.extend(normalized_components(tail));
            return parts;
        }
        match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => ancestor = parent,
            _ => return normalized_components(path),
        }
    }
}

/// True when two disk paths name the same image: exact or
/// normalized spelling, symlinked-parent alias of a missing
/// file, or the same existing file by device+inode.
fn disk_paths_alias(a: &Path, b: &Path) -> bool {
    a == b
        || normalized_components(a) == normalized_components(b)
        || resolved_spelling(a) == resolved_spelling(b)
        || same_existing_file(a, b)
}

/// Plan a clone of `source` registered as `new_name` pointing
/// at `new_disk`. Pure planning plus metadata probes of
/// `new_disk` (existence/type only; nothing is read, written,
/// or followed for writing).
///
/// Refuses when:
/// - `new_name` is empty or equals the source name;
/// - `new_disk` is the source disk (exact path, or both exist
///   and canonicalize to the same file) — two VMs on one image
///   corrupt it;
/// - `new_disk` exists as a symlink or a non-regular file —
///   the clone must not be pointed through a link at some
///   other file, and the victim is left untouched;
/// - the source carries per-VM unique resources and
///   `strip_unique` is false (the refusal lists them);
/// - the cloned spec fails [`validate_vm_spec`] under
///   permissive host caps, so only spec-intrinsic problems
///   (bad name, bad paths, …) refuse, never host state.
///
/// Everything else carries over verbatim: guest, vCPUs, RAM,
/// disk size, seamless/clipboard/drag toggles, network mode,
/// KVM request, VFIO devices, and shared folders. The last two
/// earn warnings, because carrying them over is exactly what
/// makes the two VMs contend for the same hardware and files.
pub fn plan_vm_clone(
    source: &SeamlessVmSpec,
    new_name: &str,
    new_disk: &Path,
    strip_unique: bool,
) -> Result<VmClonePlan, String> {
    if new_name.trim().is_empty() {
        return Err("clone name is empty".into());
    }
    if new_name == source.name {
        return Err(format!(
            "clone name {:?} is the source VM's name; pick a different name",
            escape(new_name)
        ));
    }
    // The source disk itself, by any spelling: exact, `./` or
    // `sub/../` normalized, symlinked-parent alias (even when
    // the source image does not exist yet — registering the
    // alias now would point both VMs at one file once it is
    // created), or a hardlink (same device+inode). Metadata
    // probes only; nothing is opened or followed for writing.
    if disk_paths_alias(new_disk, &source.disk_path) {
        return Err(format!(
            "clone disk {} resolves to the source VM's disk image ({}); \
                 two VMs must not share one image — pick a different disk path",
            escape(&new_disk.display().to_string()),
            escape(&source.disk_path.display().to_string())
        ));
    }
    let new_disk_missing = match new_disk.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "clone disk {} is a symlink; refusing to point the clone \
                     through a link — name the real image path instead",
                    escape(&new_disk.display().to_string())
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "clone disk {} exists but is not a regular file; refusing \
                     to register it as a disk image",
                    escape(&new_disk.display().to_string())
                ));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            return Err(format!(
                "cannot inspect clone disk {}: {e}",
                escape(&new_disk.display().to_string())
            ));
        }
    };

    let unique = unique_resources(source);
    if !unique.is_empty() && !strip_unique {
        return Err(format!(
            "source VM has per-VM unique resources a clone must not share: {}; \
             --strip-unique drops them, then re-add per-VM values after cloning",
            unique.join(", ")
        ));
    }

    let mut spec = source.clone();
    spec.name = new_name.to_string();
    spec.disk_path = new_disk.to_path_buf();
    let mut stripped = Vec::new();
    if strip_unique {
        // Clear all six unconditionally; `stripped` records the
        // ones that were actually present.
        spec.firmware = None;
        spec.tpm_socket = None;
        spec.qmp_socket = None;
        spec.guest_agent_socket = None;
        spec.spice_socket = None;
        spec.looking_glass = None;
        stripped = unique.iter().map(|label| label.to_string()).collect();
    }

    // Permissive caps: refuse only on problems intrinsic to the
    // cloned spec, not on what this host happens to lack.
    let host = HostCaps {
        kvm_available: true,
        host_ram_mib: 0,
        host_cpus: 0,
        qemu_present: true,
        virtiofsd_present: true,
        swtpm_present: true,
    };
    let validation = validate_vm_spec(&spec, &host);
    if !validation.errors.is_empty() {
        return Err(format!(
            "cloned spec is invalid: {}",
            validation.errors.join("; ")
        ));
    }

    let mut warnings = Vec::new();
    if new_disk_missing {
        warnings.push(
            "new disk image does not exist yet: disk image not copied by clone; \
             clone/create it before run"
                .into(),
        );
    }
    if !spec.vfio_devices.is_empty() {
        warnings.push(
            "vfio devices are carried over: the same physical devices cannot \
             run in both VMs at once"
                .into(),
        );
    }
    if !spec.shared_folders.is_empty() {
        warnings.push(
            "shared folders are carried over: both VMs share the same host \
             folders, so writes are visible to both"
                .into(),
        );
    }

    Ok(VmClonePlan {
        spec,
        stripped,
        warnings,
    })
}

/// Escape control characters (and backslash, so escapes stay
/// unambiguous) so a stored name or path cannot inject extra
/// lines or terminal escapes into rendered output.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Render a clone plan for display. `execute` says whether the
/// caller actually registered the clone; the final line states
/// plainly that the disk image was not copied either way.
pub fn render_vm_clone(source_name: &str, plan: &VmClonePlan, execute: bool) -> String {
    let mut lines = vec![
        format!("source: {}", escape(source_name)),
        format!("clone: {}", escape(&plan.spec.name)),
        format!(
            "disk: {}",
            escape(&plan.spec.disk_path.display().to_string())
        ),
    ];
    if plan.stripped.is_empty() {
        lines.push("stripped: none".into());
    } else {
        let labels: Vec<String> = plan.stripped.iter().map(|s| escape(s)).collect();
        lines.push(format!("stripped: {}", labels.join(", ")));
    }
    for warning in &plan.warnings {
        lines.push(format!("warning: {}", escape(warning)));
    }
    lines.push(if execute {
        "registered clone (disk image was not copied)".into()
    } else {
        "dry run: registry not written (pass --execute to register the clone; \
         disk image is not copied)"
            .into()
    });
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfio::PciAddress;
    use crate::vm::{
        FirmwareSpec, GuestOs, LookingGlassVm, NetworkMode, SharedFolder, SharedFolderBackend,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-vm-clone-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn source(dir: &Path) -> SeamlessVmSpec {
        let mut spec =
            SeamlessVmSpec::windows_default("windows-apps", dir.join("windows-apps.qcow2"));
        spec.vcpus = 6;
        spec.ram_mib = 16384;
        spec.disk_gib = 128;
        spec
    }

    fn with_all_unique(spec: &mut SeamlessVmSpec, dir: &Path) {
        spec.firmware = Some(FirmwareSpec {
            code_path: dir.join("OVMF_CODE.fd"),
            vars_path: dir.join("windows-apps-vars.fd"),
            secure_boot: true,
        });
        spec.tpm_socket = Some(dir.join("tpm.sock"));
        spec.qmp_socket = Some(dir.join("qmp.sock"));
        spec.guest_agent_socket = Some(dir.join("guest-agent.sock"));
        spec.spice_socket = Some(dir.join("spice.sock"));
        spec.looking_glass = Some(LookingGlassVm {
            shm_path: dir.join("looking-glass.shm"),
            width: 1920,
            height: 1080,
        });
    }

    #[test]
    fn happy_clone_keeps_fields() {
        let dir = temp_dir("happy");
        let mut src = source(&dir);
        src.guest = GuestOs::Linux;
        src.seamless_windows = false;
        src.shared_clipboard = false;
        src.drag_and_drop = false;
        src.network = NetworkMode::HostOnly;
        src.want_kvm = false;
        let new_disk = dir.join("clone.qcow2");
        std::fs::write(&new_disk, b"qcow2-ish").unwrap();

        let plan = plan_vm_clone(&src, "windows-apps-2", &new_disk, false).unwrap();
        assert_eq!(plan.spec.name, "windows-apps-2");
        assert_eq!(plan.spec.disk_path, new_disk);
        assert_eq!(plan.spec.guest, GuestOs::Linux);
        assert_eq!(plan.spec.vcpus, 6);
        assert_eq!(plan.spec.ram_mib, 16384);
        assert_eq!(plan.spec.disk_gib, 128);
        assert!(!plan.spec.seamless_windows);
        assert!(!plan.spec.shared_clipboard);
        assert!(!plan.spec.drag_and_drop);
        assert_eq!(plan.spec.network, NetworkMode::HostOnly);
        assert!(!plan.spec.want_kvm);
        assert!(plan.stripped.is_empty());
        assert!(plan.warnings.is_empty(), "warnings: {:?}", plan.warnings);
        // Source is untouched.
        assert_eq!(src.name, "windows-apps");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn same_name_and_disk_refused() {
        let dir = temp_dir("same");
        let src = source(&dir);
        std::fs::write(&src.disk_path, b"image").unwrap();

        let err = plan_vm_clone(&src, "", &dir.join("other.qcow2"), false).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let err = plan_vm_clone(&src, "windows-apps", &dir.join("other.qcow2"), false).unwrap_err();
        assert!(err.contains("source VM's name"), "{err}");
        let err = plan_vm_clone(&src, "clone", &src.disk_path.clone(), false).unwrap_err();
        assert!(err.contains("source VM's disk"), "{err}");
        // Same file via a `..` spelling canonicalizes equal.
        let alias = dir.join("sub").join("..").join("windows-apps.qcow2");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let err = plan_vm_clone(&src, "clone", &alias, false).unwrap_err();
        assert!(err.contains("resolves to the source"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unique_refusal_lists_and_strip_clears() {
        let dir = temp_dir("unique");
        let mut src = source(&dir);
        with_all_unique(&mut src, &dir);
        let new_disk = dir.join("clone.qcow2");

        let err = plan_vm_clone(&src, "clone", &new_disk, false).unwrap_err();
        for label in [
            "firmware (vars identity)",
            "tpm socket",
            "qmp socket",
            "guest-agent socket",
            "spice socket",
            "looking glass",
        ] {
            assert!(err.contains(label), "missing {label} in: {err}");
        }
        assert!(err.contains("--strip-unique"), "{err}");

        let plan = plan_vm_clone(&src, "clone", &new_disk, true).unwrap();
        assert_eq!(plan.stripped.len(), 6);
        assert!(plan.spec.firmware.is_none());
        assert!(plan.spec.tpm_socket.is_none());
        assert!(plan.spec.qmp_socket.is_none());
        assert!(plan.spec.guest_agent_socket.is_none());
        assert!(plan.spec.spice_socket.is_none());
        assert!(plan.spec.looking_glass.is_none());
        // Source keeps its unique resources.
        assert!(src.firmware.is_some() && src.qmp_socket.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_disk_refused_victim_intact() {
        let dir = temp_dir("symlink");
        let src = source(&dir);
        let victim = dir.join("victim.qcow2");
        std::fs::write(&victim, b"precious").unwrap();
        let link = dir.join("clone.qcow2");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let err = plan_vm_clone(&src, "clone", &link, false).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());

        // A directory is not a disk image either.
        let err = plan_vm_clone(&src, "clone", &dir, false).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_disk_vfio_and_shared_warnings() {
        let dir = temp_dir("warnings");
        let mut src = source(&dir);
        src.vfio_devices = vec![PciAddress::parse("0000:01:00.0").unwrap()];
        src.vfio_primary_gpu = Some(PciAddress::parse("0000:01:00.0").unwrap());
        src.shared_folders = vec![SharedFolder {
            host_path: dir.join("shared"),
            tag: "shared".into(),
            read_only: false,
            backend: SharedFolderBackend::NineP,
        }];

        let plan = plan_vm_clone(&src, "clone", &dir.join("missing.qcow2"), false).unwrap();
        assert_eq!(plan.warnings.len(), 3, "warnings: {:?}", plan.warnings);
        assert!(plan.warnings[0].contains("disk image not copied by clone"));
        assert!(plan.warnings[0].contains("clone/create it before run"));
        assert!(plan.warnings[1].contains("cannot run in both VMs at once"));
        assert!(plan.warnings[2].contains("writes are visible to both"));
        // Carried over, not silently dropped.
        assert_eq!(plan.spec.vfio_devices.len(), 1);
        assert_eq!(plan.spec.shared_folders.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn render_dry_execute_and_escaping() {
        let dir = temp_dir("render");
        let mut src = source(&dir);
        with_all_unique(&mut src, &dir);
        let plan = plan_vm_clone(&src, "clone", &dir.join("missing.qcow2"), true).unwrap();

        let dry = render_vm_clone(&src.name, &plan, false);
        assert!(dry.contains("source: windows-apps"), "{dry}");
        assert!(dry.contains("clone: clone"), "{dry}");
        assert!(dry.contains("stripped: firmware (vars identity)"), "{dry}");
        assert!(dry.contains("warning: "), "{dry}");
        assert_eq!(
            dry.lines().last().unwrap(),
            "dry run: registry not written (pass --execute to register the clone; \
             disk image is not copied)"
        );
        let done = render_vm_clone(&src.name, &plan, true);
        assert_eq!(
            done.lines().last().unwrap(),
            "registered clone (disk image was not copied)"
        );

        // Stored text cannot inject lines: control chars in the
        // source name / clone name / disk path render escaped.
        let mut evil = plan.clone();
        evil.spec.name = "clone\nregistered clone (disk image was not copied)".into();
        evil.spec.disk_path = PathBuf::from("/vm/evil\u{1b}[31m.qcow2");
        let rendered = render_vm_clone("src\r\nwarning: fake", &evil, false);
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert!(rendered.contains("\\u{a}"), "{rendered:?}");
        assert!(rendered.contains("\\u{1b}"), "{rendered:?}");
        // No injected line stands on its own.
        assert!(!rendered
            .lines()
            .any(|l| l == "registered clone (disk image was not copied)"));
        assert!(!rendered.lines().any(|l| l == "warning: fake"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn invalid_new_name_refused_by_validation() {
        let dir = temp_dir("badname");
        let src = source(&dir);
        // Comma/newline names fail validate_vm_spec (argv safety).
        for bad in ["clone,evil", "clone\nevil"] {
            let err = plan_vm_clone(&src, bad, &dir.join("clone.qcow2"), false).unwrap_err();
            assert!(err.contains("cloned spec is invalid"), "{err}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn clone_disk_hardlink_to_source_refused() {
        let dir = temp_dir("hardlink");
        let spec = source(&dir);
        std::fs::write(&spec.disk_path, b"disk").unwrap();
        let alias = dir.join("alias.qcow2");
        std::fs::hard_link(&spec.disk_path, &alias).unwrap();
        let err = plan_vm_clone(&spec, "clone-vm", &alias, true).unwrap_err();
        assert!(err.contains("resolves to the source"), "{err}");
        assert_eq!(std::fs::read(&spec.disk_path).unwrap(), b"disk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof12_clone_alias_of_missing_source_refused() {
        let dir = temp_dir("p12alias");
        let src = source(&dir); // disk file does not exist yet
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for alias in [
            dir.join("sub/../windows-apps.qcow2"),
            dir.join("./windows-apps.qcow2"),
        ] {
            let err = plan_vm_clone(&src, "clone", &alias, false).unwrap_err();
            assert!(err.contains("source"), "{alias:?}: {err}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, dir.join("link")).unwrap();
            let err = plan_vm_clone(&src, "clone", &dir.join("link/windows-apps.qcow2"), false)
                .unwrap_err();
            assert!(err.contains("source"), "{err}");
        }
        // A genuinely different missing path still plans.
        assert!(plan_vm_clone(&src, "clone", &dir.join("other.qcow2"), false).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
