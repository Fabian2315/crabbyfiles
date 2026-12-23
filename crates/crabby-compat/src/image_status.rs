//! Per-image readiness assessment bridging the managed VM image
//! registry ([`crate::vmimage`]) and the files actually on disk.
//!
//! [`assess_image`] answers one question for one registered
//! image: is it ready to use, and if not, exactly why? It joins
//! three sources that otherwise live apart: the registry record
//! (id/name/path/guest plus its snapshot tree), a metadata-only
//! probe of the image file, and — only when that probe shows a
//! regular non-empty file — the real header inspection
//! ([`inspect_image`]) and backing-chain walk
//! ([`validate_backing_chain_detailed`]).
//!
//! Honesty and safety rules, mirroring the rest of the crate:
//! - The first probe is `symlink_metadata`, never `metadata`: a
//!   symlinked image path is a problem and is never followed,
//!   opened, or touched. The same probe guards external
//!   snapshot overlay files.
//! - `VmImage` stores no format field, so the *registered*
//!   format is the one the registered path's extension declares
//!   (the same mapping registration accepted the image under).
//!   Drift between that and the header-verified format is a
//!   problem; raw (no header to verify) is a warning, while a
//!   VDI/VMDK/qcow2 name whose header does not parse is a
//!   problem. VDI/VMDK verification walks the header plus
//!   the block map / grain directory and tables against the
//!   file; compressed VMDK grains are inflated to exact
//!   size, other block/grain contents are not read.
//! - Registry tree errors ([`VmImageRegistry::validate_tree`])
//!   that name one of this image's snapshots are problems for
//!   this image; tree errors attributable only to other images
//!   are warnings — surfaced, but they do not block this
//!   image's readiness.
//! - Report only: nothing is created, deleted, unregistered, or
//!   repaired here, and the render carries labels and counts
//!   only, never file contents.

use crate::textfmt::esc_display;
use crate::vmimage::{
    inspect_image, validate_backing_chain_detailed, ImageFormat, SnapshotKind, VmImage,
    VmImageRegistry,
};
use std::path::{Path, PathBuf};

/// One registered snapshot as seen by the assessment: identity
/// and tree position, not file contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageSnapshotStatus {
    pub id: String,
    pub name: String,
    pub kind: SnapshotKind,
    /// Registered children of this snapshot in the tree.
    pub children: usize,
    /// Overlay file for external-overlay snapshots.
    pub overlay_path: Option<PathBuf>,
}

/// Readiness of one registered image. `problems` block use;
/// `warnings` do not. The remaining fields are what
/// [`ImageStatus::render`] reports, kept public so callers can
/// present the same facts their own way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageStatus {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    /// Format declared by the registered path's extension.
    pub registered_format: ImageFormat,
    /// Format observed on disk; `None` when the file could not
    /// be inspected (missing, symlink, non-regular, empty).
    pub observed_format: Option<ImageFormat>,
    /// True when `observed_format` came from magic bytes
    /// (a parsed qcow2 header), false when it is only the
    /// extension talking.
    pub format_verified: bool,
    pub file_size_bytes: Option<u64>,
    /// Virtual disk size from the qcow2 header, when parsed.
    pub virtual_size_bytes: Option<u64>,
    /// Validated backing chain, starting image first; `None`
    /// when the chain was not validated or validation failed
    /// (the failure is in `problems`).
    pub backing_chain: Option<Vec<PathBuf>>,
    pub snapshots: Vec<ImageSnapshotStatus>,
    pub internal_snapshots: usize,
    pub external_snapshots: usize,
}

impl ImageStatus {
    /// Ready means nothing blocks use; warnings may still apply.
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }

    /// Human-readable status: registered identity, observed
    /// facts, backing chain, snapshot list, problems, warnings,
    /// and a final `ready` / `not ready` line.
    pub fn render(&self, image: &VmImage) -> String {
        let mut out = String::new();
        // Registry fields are unescaped on parse with no
        // control validation; escape every stored string so
        // it cannot forge a verdict line or drive the
        // terminal (name keeps Debug quoting, which already
        // escapes controls).
        out.push_str(&format!(
            "image {} {:?}\n",
            esc_display(&image.id),
            image.name
        ));
        out.push_str(&format!(
            "  path: {}\n",
            esc_display(&image.path.to_string_lossy())
        ));
        out.push_str(&format!("  guest: {}\n", image.guest.label()));
        out.push_str(&format!(
            "  registered format: {} (from extension)\n",
            self.registered_format.label()
        ));
        match self.observed_format {
            Some(format) => out.push_str(&format!(
                "  observed format: {} ({})\n",
                format.label(),
                if self.format_verified {
                    "verified"
                } else {
                    "extension only, unverified"
                }
            )),
            None => out.push_str("  observed format: not observed\n"),
        }
        match self.file_size_bytes {
            Some(bytes) => out.push_str(&format!("  file size: {bytes} bytes\n")),
            None => out.push_str("  file size: unknown\n"),
        }
        match self.virtual_size_bytes {
            Some(bytes) => out.push_str(&format!("  virtual size: {bytes} bytes\n")),
            None => out.push_str("  virtual size: unknown\n"),
        }
        match &self.backing_chain {
            Some(chain) if chain.len() <= 1 => {
                out.push_str("  backing chain: 1 image (no backing file)\n")
            }
            Some(chain) => {
                let joined: Vec<String> = chain
                    .iter()
                    .map(|p| esc_display(&p.to_string_lossy()))
                    .collect();
                out.push_str(&format!(
                    "  backing chain: {} images: {}\n",
                    chain.len(),
                    joined.join(" -> ")
                ));
            }
            None => out.push_str("  backing chain: not validated\n"),
        }
        out.push_str(&format!(
            "  snapshots: {} ({} internal, {} external overlay)\n",
            self.snapshots.len(),
            self.internal_snapshots,
            self.external_snapshots
        ));
        for snap in &self.snapshots {
            out.push_str(&format!(
                "    - {} [{}] {} children={}",
                esc_display(&snap.id),
                snap.kind.label(),
                esc_display(&snap.name),
                snap.children
            ));
            if let Some(overlay) = &snap.overlay_path {
                out.push_str(&format!(
                    " overlay={}",
                    esc_display(&overlay.to_string_lossy())
                ));
            }
            out.push('\n');
        }
        render_list(&mut out, "problems", &self.problems);
        render_list(&mut out, "warnings", &self.warnings);
        out.push_str(if self.is_ready() {
            "ready\n"
        } else {
            "not ready\n"
        });
        out
    }
}

fn render_list(out: &mut String, label: &str, items: &[String]) {
    if items.is_empty() {
        out.push_str(&format!("  {label}: none\n"));
    } else {
        out.push_str(&format!("  {label}:\n"));
        for item in items {
            out.push_str(&format!("    - {}\n", esc_display(item)));
        }
    }
}

/// Format declared by a path's extension. Mirrors the private
/// mapping in `vmimage` that registration and inspection use;
/// kept in step deliberately rather than widening that API.
fn format_from_extension(path: &Path) -> ImageFormat {
    match path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .as_deref()
    {
        Some("qcow2") | Some("qcow") => ImageFormat::Qcow2,
        Some("raw") | Some("img") => ImageFormat::Raw,
        Some("vdi") => ImageFormat::Vdi,
        Some("vmdk") => ImageFormat::Vmdk,
        _ => ImageFormat::Unknown,
    }
}

/// Metadata-only probe result. Symlinks are reported, never
/// followed; only `Regular` may proceed to inspection.
enum Probe {
    Regular(u64),
    Missing,
    Symlink,
    NotRegular,
    Empty,
    Unreadable(String),
}

fn probe(path: &Path) -> Probe {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Probe::Symlink,
        Ok(meta) if !meta.is_file() => Probe::NotRegular,
        Ok(meta) if meta.len() == 0 => Probe::Empty,
        Ok(meta) => Probe::Regular(meta.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Missing,
        Err(e) => Probe::Unreadable(e.to_string()),
    }
}

/// Assess one registered image against the registry's snapshot
/// tree and the files on disk. See the module docs for the
/// probe, drift, and tree-attribution rules.
pub fn assess_image(registry: &VmImageRegistry, image: &VmImage) -> ImageStatus {
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    match registry.image(&image.id) {
        None => warnings.push(format!(
            "image {:?} is not present in the registry; \
             snapshot linkage is by id only",
            image.id
        )),
        // Borrowing a registered id for a different path,
        // name, or guest must not assess ready against the
        // registered snapshot tree.
        Some(registered)
            if registered.path != image.path
                || registered.name != image.name
                || registered.guest != image.guest =>
        {
            problems.push(format!(
                "image {:?} does not match the registered record \
                 (path, name, or guest differs); refusing to assess \
                 it against the registered snapshot tree",
                image.id
            ));
        }
        Some(_) => {}
    }

    let registered = registry.snapshots_for(&image.id);
    let snapshots: Vec<ImageSnapshotStatus> = registered
        .iter()
        .map(|snap| ImageSnapshotStatus {
            id: snap.id.clone(),
            name: snap.name.clone(),
            kind: snap.kind,
            children: registry.children_of(&snap.id).len(),
            overlay_path: snap.overlay_path.clone(),
        })
        .collect();
    let internal_snapshots = snapshots
        .iter()
        .filter(|s| s.kind == SnapshotKind::Internal)
        .count();
    let external_snapshots = snapshots.len() - internal_snapshots;

    let registered_format = format_from_extension(&image.path);
    let mut observed_format = None;
    let mut format_verified = false;
    let mut file_size_bytes = None;
    let mut virtual_size_bytes = None;
    let mut backing_chain = None;

    match probe(&image.path) {
        Probe::Missing => problems.push(format!(
            "image file {} is missing; restore it or remove the \
             registration (it is an orphaned entry)",
            image.path.display()
        )),
        Probe::Symlink => problems.push(format!(
            "image path {} is a symlink; refusing to follow it — \
             register the real file instead",
            image.path.display()
        )),
        Probe::NotRegular => problems.push(format!(
            "image path {} is not a regular file",
            image.path.display()
        )),
        Probe::Empty => problems.push(format!(
            "image file {} is empty (0 bytes); it cannot be a disk image",
            image.path.display()
        )),
        Probe::Unreadable(e) => problems.push(format!(
            "image file {} cannot be probed: {e}",
            image.path.display()
        )),
        Probe::Regular(len) => {
            file_size_bytes = Some(len);
            let inspection = inspect_image(&image.path);
            if !inspection.exists {
                // Vanished between probe and inspection.
                problems.push(format!(
                    "image file {} disappeared during inspection; \
                     restore it or remove the registration",
                    image.path.display()
                ));
            } else {
                observed_format = Some(inspection.format);
                format_verified = inspection.format_verified;
                file_size_bytes = Some(inspection.size_on_disk_bytes);
                assess_format(registered_format, &inspection, &mut problems, &mut warnings);
                if let Some(header) = &inspection.qcow2 {
                    virtual_size_bytes = Some(header.virtual_size_bytes);
                    if header.virtual_size_bytes == 0 {
                        problems.push(
                            "qcow2 header reports a virtual size of 0 bytes; \
                             the image is not usable"
                                .into(),
                        );
                    } else if inspection.size_on_disk_bytes > header.virtual_size_bytes {
                        warnings.push(format!(
                            "file size ({} bytes) exceeds the virtual disk \
                             size ({} bytes); possible with internal \
                             snapshots, otherwise the header may be wrong",
                            inspection.size_on_disk_bytes, header.virtual_size_bytes
                        ));
                    }
                    if !(9..=21).contains(&header.cluster_bits) {
                        warnings.push(format!(
                            "qcow2 cluster_bits {} is outside the valid \
                             9..=21 range; QEMU may refuse this image",
                            header.cluster_bits
                        ));
                    }
                    if header.internal_snapshots as usize != internal_snapshots {
                        warnings.push(format!(
                            "qcow2 header holds {} internal snapshot(s) but \
                             {} are registered; reconcile the registry \
                             against the image",
                            header.internal_snapshots, internal_snapshots
                        ));
                    }
                }
                match validate_backing_chain_detailed(&image.path) {
                    Ok((chain, chain_warnings)) => {
                        backing_chain = Some(chain);
                        // A raw backing element is unverified by
                        // construction; ready-with-warning only
                        // if the warning reaches the caller.
                        warnings.extend(chain_warnings);
                    }
                    Err(e) => problems.push(format!("backing chain: {e}")),
                }
            }
        }
    }

    // External snapshot overlays get the same metadata-only
    // probe as the image itself.
    for snap in &snapshots {
        if snap.kind != SnapshotKind::ExternalOverlay {
            continue;
        }
        let Some(overlay) = &snap.overlay_path else {
            problems.push(format!(
                "external snapshot {:?} has no overlay path registered",
                snap.id
            ));
            continue;
        };
        match probe(overlay) {
            Probe::Regular(_) => {
                // Existence is not readiness: the overlay must
                // carry a parseable qcow2 header whose backing
                // chain resolves to this registered base image.
                // A text file, a standalone image, or an overlay
                // backed by some other base is not ready.
                let inspection = inspect_image(overlay);
                match &inspection.qcow2 {
                    None => problems.push(format!(
                        "external snapshot {:?} overlay {} has no parseable \
                         qcow2 header; it is not a usable overlay",
                        snap.id,
                        overlay.display()
                    )),
                    Some(header) if header.backing_file.is_none() => problems.push(format!(
                        "external snapshot {:?} overlay {} has no backing \
                         file; it is not backed by registered base {}",
                        snap.id,
                        overlay.display(),
                        image.path.display()
                    )),
                    Some(_) => {
                        match validate_backing_chain_detailed(overlay) {
                            Ok((chain, chain_warnings)) => {
                                warnings.extend(chain_warnings.into_iter().map(|w| {
                                    format!("external snapshot {:?} overlay: {w}", snap.id)
                                }));
                                let base = std::fs::canonicalize(&image.path).ok();
                                let resolves =
                                    base.as_ref().is_some_and(|base| chain[1..].contains(base));
                                if !resolves {
                                    problems.push(format!(
                                        "external snapshot {:?} overlay {} backing \
                                     chain does not resolve to registered base {}",
                                        snap.id,
                                        overlay.display(),
                                        image.path.display()
                                    ));
                                }
                            }
                            Err(e) => problems.push(format!(
                                "external snapshot {:?} overlay {} backing chain: {e}",
                                snap.id,
                                overlay.display()
                            )),
                        }
                    }
                }
            }
            Probe::Missing => problems.push(format!(
                "external snapshot {:?} overlay {} is missing; \
                 restore it or remove the snapshot registration",
                snap.id,
                overlay.display()
            )),
            Probe::Symlink => problems.push(format!(
                "external snapshot {:?} overlay {} is a symlink; \
                 refusing to follow it",
                snap.id,
                overlay.display()
            )),
            Probe::NotRegular => problems.push(format!(
                "external snapshot {:?} overlay {} is not a regular file",
                snap.id,
                overlay.display()
            )),
            Probe::Empty => problems.push(format!(
                "external snapshot {:?} overlay {} is empty (0 bytes)",
                snap.id,
                overlay.display()
            )),
            Probe::Unreadable(e) => problems.push(format!(
                "external snapshot {:?} overlay {} cannot be probed: {e}",
                snap.id,
                overlay.display()
            )),
        }
    }

    // Tree errors naming this image's snapshots block this
    // image; the rest are surfaced as warnings (module docs).
    for error in registry.validate_tree() {
        if tree_error_mentions(&error, &snapshots) {
            problems.push(format!("snapshot tree: {error}"));
        } else {
            warnings.push(format!("snapshot tree (other image): {error}"));
        }
    }

    ImageStatus {
        problems,
        warnings,
        registered_format,
        observed_format,
        format_verified,
        file_size_bytes,
        virtual_size_bytes,
        backing_chain,
        snapshots,
        internal_snapshots,
        external_snapshots,
    }
}

/// Registered-vs-observed format drift. Inspection warnings are
/// passed through as warnings, except the unparseable-qcow2 one,
/// which the drift rules below already raise as a problem.
fn assess_format(
    registered: ImageFormat,
    inspection: &crate::vmimage::ImageInspection,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for warning in &inspection.warnings {
        // does-not-parse becomes a problem below; the raw
        // unverified note duplicates the extension-only warning.
        if !warning.contains("does not parse") && !warning.contains("unverified") {
            warnings.push(warning.clone());
        }
    }
    if inspection.format_verified {
        match registered {
            ImageFormat::Unknown => warnings.push(format!(
                "path extension declares no format, but the header \
                 verifies as {}; rename or re-register so the \
                 format is explicit",
                inspection.format.label()
            )),
            other if other == inspection.format => {}
            other => problems.push(format!(
                "format drift: registered path declares {} but the \
                 header verifies as {}; QEMU would be told the \
                 wrong format",
                other.label(),
                inspection.format.label()
            )),
        }
    } else if let Some(warning) = inspection
        .warnings
        .iter()
        .find(|w| w.contains("does not parse"))
    {
        // Fake/corrupt header under a known extension (qcow2,
        // VDI, VMDK, or raw carrying foreign magic): a problem,
        // never a ready-with-warning.
        problems.push(format!(
            "registered as {} but the header does not parse — {warning}",
            registered.label()
        ));
    } else {
        match registered {
            ImageFormat::Unknown => problems.push(
                "unknown disk-image format: no verified header and the \
                 path extension declares no known format"
                    .into(),
            ),
            other => warnings.push(format!(
                "format {} is declared by the extension only and \
                 cannot be verified from the header here",
                other.label()
            )),
        }
    }
}

/// True when a `validate_tree` message names one of this
/// image's snapshots. Messages quote ids with `{:?}`, so match
/// the quoted form to avoid substring collisions between ids.
fn tree_error_mentions(error: &str, snapshots: &[ImageSnapshotStatus]) -> bool {
    snapshots
        .iter()
        .any(|snap| error.contains(&format!("{:?}", snap.id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::vm::GuestOs;
    use crate::vmimage::Snapshot;

    /// Structurally valid qcow2 (version 3, 64 KiB clusters):
    /// header, refcount table + block (every cluster
    /// refcounted once), L1 table covering the virtual size,
    /// snapshot table with a private L1 table per snapshot.
    fn qcow2_bytes(virtual_bytes: u64, internal_snapshots: u32, backing: Option<&str>) -> Vec<u8> {
        let cluster = 65536u64;
        let virtual_bytes = virtual_bytes;
        let snapshots = internal_snapshots;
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
            b[e + 16..e + 20].copy_from_slice(&1_700_000_000u32.to_be_bytes()); // date_sec
            b[e + 40..e + 42].copy_from_slice(format!("s{s}").as_bytes());
            b[e + 42..e + 46].copy_from_slice(b"snap");
        }
        if let Some(backing) = backing {
            b[8..16].copy_from_slice(&512u64.to_be_bytes());
            b[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
            b[512..512 + backing.len()].copy_from_slice(backing.as_bytes());
            // Backing-format extension, as qemu-img create -F
            // writes it; without it the chain refuses to probe.
            b[104..108].copy_from_slice(&0xe279_2acau32.to_be_bytes());
            b[108..112].copy_from_slice(&5u32.to_be_bytes());
            b[112..117].copy_from_slice(b"qcow2");
        }
        b
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    fn image_at(path: PathBuf) -> VmImage {
        VmImage {
            id: "win".into(),
            name: "Windows apps".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }

    fn registry_with(image: VmImage) -> VmImageRegistry {
        let mut reg = VmImageRegistry::new();
        reg.add_image(image).unwrap();
        reg
    }

    fn snapshot(
        id: &str,
        name: &str,
        parent: Option<&str>,
        kind: SnapshotKind,
        overlay_path: Option<PathBuf>,
    ) -> Snapshot {
        Snapshot {
            id: id.into(),
            image_id: "win".into(),
            name: name.into(),
            parent: parent.map(|p| p.to_string()),
            kind,
            overlay_path,
            created_unix: 1_700_000_100,
            description: String::new(),
        }
    }

    #[test]
    fn render_escapes_hostile_registry_fields() {
        // Hostile id/path fields are refused at registry
        // admission now, but render/assess still take a bare
        // VmImage: newlines and terminal escapes in it must
        // not forge a verdict line or drive the terminal.
        let mut image = image_at(PathBuf::from("/tmp/x.qcow2\nready\u{1b}[2KFORGED"));
        image.id = "img\nready".into();
        let reg = VmImageRegistry::new();
        let status = assess_image(&reg, &image);
        let rendered = status.render(&image);
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        assert_eq!(
            rendered.lines().filter(|l| *l == "ready").count(),
            0,
            "{rendered:?}"
        );
        assert_eq!(rendered.lines().last(), Some("not ready"), "{rendered:?}");
    }

    #[test]
    fn ready_qcow2_with_snapshot_tree() {
        let dir = fixture_dir("image-status-ready");
        let path = dir.join("win.qcow2");
        // One internal snapshot in the header, matching the one
        // registered below, so the assessment is clean.
        std::fs::write(&path, qcow2_bytes(64 * GIB, 1, None)).unwrap();
        let overlay = dir.join("after-updates.qcow2");
        std::fs::write(&overlay, qcow2_bytes(64 * GIB, 0, Some("win.qcow2"))).unwrap();
        let image = image_at(path);
        let mut reg = registry_with(image.clone());
        reg.add_snapshot(snapshot(
            "s1",
            "clean-install",
            None,
            SnapshotKind::Internal,
            None,
        ))
        .unwrap();
        reg.add_snapshot(snapshot(
            "s2",
            "after-updates",
            Some("s1"),
            SnapshotKind::ExternalOverlay,
            Some(overlay),
        ))
        .unwrap();

        let status = assess_image(&reg, &image);
        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert!(
            status.warnings.is_empty(),
            "warnings: {:?}",
            status.warnings
        );
        assert_eq!(status.registered_format, ImageFormat::Qcow2);
        assert_eq!(status.observed_format, Some(ImageFormat::Qcow2));
        assert!(status.format_verified);
        assert_eq!(status.virtual_size_bytes, Some(64 * GIB));
        assert_eq!(status.backing_chain.as_ref().map(Vec::len), Some(1));
        assert_eq!(status.internal_snapshots, 1);
        assert_eq!(status.external_snapshots, 1);
        assert_eq!(status.snapshots[0].children, 1);

        let rendered = status.render(&image);
        assert!(
            rendered.contains("image win \"Windows apps\""),
            "{rendered}"
        );
        assert!(rendered.contains("guest: Windows"), "{rendered}");
        assert!(rendered.contains("snapshots: 2 (1 internal, 1 external overlay)"));
        assert!(rendered.contains("s1 [internal] clean-install children=1"));
        assert!(rendered.ends_with("ready\n"), "{rendered}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_image_is_a_problem_with_remedy() {
        let dir = fixture_dir("image-status-missing");
        let image = image_at(dir.join("gone.qcow2"));
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert_eq!(status.observed_format, None);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("is missing") && p.contains("remove the registration")),
            "{:?}",
            status.problems
        );
        assert!(status.render(&image).ends_with("not ready\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_image_is_refused_and_victim_intact() {
        let dir = fixture_dir("image-status-symlink");
        let victim = dir.join("victim.qcow2");
        std::fs::write(&victim, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let link = dir.join("win.qcow2");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let image = image_at(link.clone());
        let reg = registry_with(image.clone());

        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(
            status.problems.iter().any(|p| p.contains("is a symlink")),
            "{:?}",
            status.problems
        );
        assert_eq!(status.observed_format, None, "symlink must not be followed");
        // Neither the link nor its target was touched.
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            qcow2_bytes(64 * GIB, 0, None)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_drift_declared_raw_but_qcow2_header() {
        let dir = fixture_dir("image-status-drift-raw");
        let path = dir.join("win.raw");
        std::fs::write(&path, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert_eq!(status.registered_format, ImageFormat::Raw);
        assert_eq!(status.observed_format, Some(ImageFormat::Qcow2));
        assert!(
            status.problems.iter().any(|p| p.contains("format drift")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_drift_declared_qcow2_but_unparseable() {
        let dir = fixture_dir("image-status-drift-fake");
        let path = dir.join("win.qcow2");
        std::fs::write(&path, b"not an image at all").unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(!status.format_verified);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("header does not parse")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_overlay_missing_is_a_problem() {
        let dir = fixture_dir("image-status-overlay-missing");
        let path = dir.join("win.qcow2");
        std::fs::write(&path, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let image = image_at(path);
        let mut reg = registry_with(image.clone());
        reg.add_snapshot(snapshot(
            "s1",
            "after-updates",
            None,
            SnapshotKind::ExternalOverlay,
            Some(dir.join("gone-overlay.qcow2")),
        ))
        .unwrap();
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("overlay") && p.contains("is missing")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn external_overlay_symlink_is_a_problem() {
        let dir = fixture_dir("image-status-overlay-symlink");
        let path = dir.join("win.qcow2");
        std::fs::write(&path, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let victim = dir.join("victim.qcow2");
        std::fs::write(&victim, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let overlay = dir.join("overlay.qcow2");
        std::os::unix::fs::symlink(&victim, &overlay).unwrap();
        let image = image_at(path);
        let mut reg = registry_with(image.clone());
        reg.add_snapshot(snapshot(
            "s1",
            "after-updates",
            None,
            SnapshotKind::ExternalOverlay,
            Some(overlay),
        ))
        .unwrap();
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("overlay") && p.contains("is a symlink")),
            "{:?}",
            status.problems
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            qcow2_bytes(64 * GIB, 0, None)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backing_chain_broken_and_intact() {
        let dir = fixture_dir("image-status-chain");
        // Intact two-image chain: ready, chain length rendered.
        std::fs::write(dir.join("base.qcow2"), qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let path = dir.join("win.qcow2");
        std::fs::write(&path, qcow2_bytes(64 * GIB, 0, Some("base.qcow2"))).unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert_eq!(status.backing_chain.as_ref().map(Vec::len), Some(2));
        assert!(
            status.render(&image).contains("backing chain: 2 images:"),
            "{}",
            status.render(&image)
        );

        // Broken chain: backing file gone.
        let orphan_path = dir.join("orphan.qcow2");
        std::fs::write(&orphan_path, qcow2_bytes(64 * GIB, 0, Some("gone.qcow2"))).unwrap();
        let orphan = image_at(orphan_path);
        let reg = registry_with(orphan.clone());
        let status = assess_image(&reg, &orphan);
        assert!(!status.is_ready());
        assert_eq!(status.backing_chain, None);
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("backing chain") && p.contains("is missing")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_and_non_regular_images_are_problems() {
        let dir = fixture_dir("image-status-empty");
        let path = dir.join("win.qcow2");
        std::fs::write(&path, b"").unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(
            status.problems.iter().any(|p| p.contains("is empty")),
            "{:?}",
            status.problems
        );

        let dir_image = image_at(dir.clone());
        let reg = registry_with(dir_image.clone());
        let status = assess_image(&reg, &dir_image);
        assert!(!status.is_ready());
        assert!(
            status
                .problems
                .iter()
                .any(|p| p.contains("not a regular file")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtual_size_sanity() {
        let dir = fixture_dir("image-status-virtual");
        // Zero virtual size blocks readiness: the header no
        // longer parses as a usable qcow2 at all.
        let path = dir.join("win.qcow2");
        std::fs::write(&path, qcow2_bytes(0, 0, None)).unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready());
        assert!(
            status.problems.iter().any(|p| p.contains("does not parse")),
            "{:?}",
            status.problems
        );

        // File larger than the virtual disk only warns.
        let path = dir.join("small.qcow2");
        std::fs::write(&path, qcow2_bytes(512, 0, None)).unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert!(
            status
                .warnings
                .iter()
                .any(|w| w.contains("exceeds the virtual disk size")),
            "{:?}",
            status.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tree_error_attribution_matches_quoted_ids() {
        let snaps = vec![ImageSnapshotStatus {
            id: "s1".into(),
            name: "clean".into(),
            kind: SnapshotKind::Internal,
            children: 0,
            overlay_path: None,
        }];
        assert!(tree_error_mentions(
            "snapshot \"s1\" has a parent cycle",
            &snaps
        ));
        assert!(tree_error_mentions(
            "snapshot \"s1\" parent \"gone\" is missing",
            &snaps
        ));
        // Another image's snapshot, and a mere substring, do not
        // attribute the error to this image.
        assert!(!tree_error_mentions(
            "snapshot \"s10\" has a parent cycle",
            &snaps
        ));
        assert!(!tree_error_mentions(
            "snapshot \"other\" parent \"s1x\" is missing",
            &snaps
        ));
    }
    #[test]
    fn external_overlay_text_or_wrong_base_is_not_ready() {
        let dir = fixture_dir("image-status-overlay-inspect");
        let path = dir.join("win.qcow2");
        std::fs::write(&path, qcow2_bytes(64 * GIB, 0, None)).unwrap();
        std::fs::write(dir.join("other.qcow2"), qcow2_bytes(64 * GIB, 0, None)).unwrap();
        let image = image_at(path);
        for (tag, overlay_bytes) in [
            ("text", b"plain text, not qcow2 at all......".to_vec()),
            ("wrong-base", qcow2_bytes(64 * GIB, 0, Some("other.qcow2"))),
            ("standalone", qcow2_bytes(64 * GIB, 0, None)),
            (
                "missing-backing",
                qcow2_bytes(64 * GIB, 0, Some("gone.qcow2")),
            ),
        ] {
            let overlay = dir.join(format!("{tag}.qcow2"));
            std::fs::write(&overlay, overlay_bytes).unwrap();
            let mut reg = registry_with(image.clone());
            reg.add_snapshot(snapshot(
                "s1",
                "snap-one",
                None,
                SnapshotKind::ExternalOverlay,
                Some(overlay),
            ))
            .unwrap();
            let status = assess_image(&reg, &image);
            assert!(
                !status.is_ready(),
                "{tag} must not be ready: {:?}",
                status.problems
            );
            assert!(
                status.problems.iter().any(|p| p.contains("overlay")),
                "{tag}: {:?}",
                status.problems
            );
        }
        // Correctly backed overlay stays ready.
        let overlay = dir.join("good.qcow2");
        std::fs::write(&overlay, qcow2_bytes(64 * GIB, 0, Some("win.qcow2"))).unwrap();
        let mut reg = registry_with(image.clone());
        reg.add_snapshot(snapshot(
            "s1",
            "snap-one",
            None,
            SnapshotKind::ExternalOverlay,
            Some(overlay),
        ))
        .unwrap();
        assert!(assess_image(&reg, &image).is_ready());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::vm::GuestOs;
    fn image_at(path: PathBuf) -> VmImage {
        VmImage {
            id: "win".into(),
            name: "Windows apps".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }
    fn registry_with(image: VmImage) -> VmImageRegistry {
        let mut reg = VmImageRegistry::new();
        reg.add_image(image).unwrap();
        reg
    }
    #[test]
    fn proof9_fake_vmdk_vdi_raw_not_ready() {
        for name in ["fake.vmdk", "fake.vdi"] {
            let dir = fixture_dir(&format!("proof9-{name}"));
            let path = dir.join(name);
            std::fs::write(&path, b"not a disk image at all").unwrap();
            let image = image_at(path);
            let reg = registry_with(image.clone());
            let status = assess_image(&reg, &image);
            assert!(!status.is_ready(), "{name}: {:?}", status.problems);
            assert!(
                status.problems.iter().any(|p| p.contains("does not parse")),
                "{name}: {:?}",
                status.problems
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
        // A raw file that is not a whole number of sectors is
        // not a usable disk either.
        let dir = fixture_dir("proof9-short-raw");
        let path = dir.join("short.raw");
        std::fs::write(&path, vec![0u8; 100]).unwrap();
        let image = image_at(path);
        let reg = registry_with(image.clone());
        let status = assess_image(&reg, &image);
        assert!(!status.is_ready(), "{:?}", status.problems);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::vm::GuestOs;
    // Reuse the proof9-style fixture shape via a local copy of the
    // header patching: take a backing image and set/strip its
    // backing-format extension (type 0xe2792aca at offset 104).
    fn set_backing_format(b: &mut [u8], fmt: Option<&str>) {
        for x in &mut b[104..128] {
            *x = 0;
        }
        if let Some(fmt) = fmt {
            b[104..108].copy_from_slice(&0xe279_2acau32.to_be_bytes());
            b[108..112].copy_from_slice(&(fmt.len() as u32).to_be_bytes());
            b[112..112 + fmt.len()].copy_from_slice(fmt.as_bytes());
        }
    }
    fn overlay_bytes(backing: &str, fmt: Option<&str>) -> Vec<u8> {
        // Minimal structurally valid qcow2 like vmimage's fixture:
        // build through the registry-free path by copying the
        // shape used in this module's tests is not accessible
        // here, so construct it directly.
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
        set_backing_format(&mut b, fmt);
        b
    }
    fn assess(dir: &Path, name: &str, bytes: &[u8]) -> ImageStatus {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let image = VmImage {
            id: "win".into(),
            name: "Windows".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1,
            notes: String::new(),
        };
        let mut reg = VmImageRegistry::new();
        reg.add_image(image.clone()).unwrap();
        assess_image(&reg, &image)
    }

    #[test]
    fn proof14_raw_backing_unverified_is_signalled() {
        // Ready-with-warning is the honest verdict for a raw
        // base, but the warning must actually reach the caller:
        // the top image's own inspection says nothing about the
        // raw element deeper in the chain.
        let dir = fixture_dir("proof14-status-raw");
        std::fs::write(dir.join("base.raw"), vec![0u8; 512]).unwrap();
        let status = assess(&dir, "ov.qcow2", &overlay_bytes("base.raw", Some("raw")));
        assert!(status.is_ready(), "problems: {:?}", status.problems);
        assert!(
            status
                .warnings
                .iter()
                .any(|w| w.contains("raw") && w.contains("unverified")),
            "raw backing silent: {:?}",
            status.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof14_missing_backing_format_not_ready() {
        let dir = fixture_dir("proof14-status-nofmt");
        std::fs::write(dir.join("base.raw"), vec![0u8; 512]).unwrap();
        let status = assess(&dir, "ov.qcow2", &overlay_bytes("base.raw", None));
        assert!(
            !status.is_ready(),
            "missing backing format ready: {:?}",
            status.warnings
        );
        assert!(
            status.problems.iter().any(|p| p.contains("backing format")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    use crate::vm::GuestOs;

    #[test]
    fn proof28_assess_identity_mismatch_not_ready() {
        // Seeded: assess_image only warned when the id was
        // absent from the registry; an image borrowing a
        // registered id but pointing at a different path /
        // guest assessed ready against the registered
        // snapshot tree.
        let dir = fixture_dir("proof28-assess-mismatch");
        std::fs::write(dir.join("win.raw"), vec![0u8; 512]).unwrap();
        std::fs::write(dir.join("other.raw"), vec![0u8; 512]).unwrap();
        let registered = VmImage {
            id: "win".into(),
            name: "Windows".into(),
            path: dir.join("win.raw"),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        };
        let mut reg = VmImageRegistry::new();
        reg.add_image(registered.clone()).unwrap();
        assert!(assess_image(&reg, &registered).is_ready());
        let impostor = VmImage {
            path: dir.join("other.raw"),
            guest: GuestOs::Linux,
            ..registered.clone()
        };
        let status = assess_image(&reg, &impostor);
        assert!(!status.is_ready(), "mismatch ready: {:?}", status.warnings);
        assert!(
            status.problems.iter().any(|p| p.contains("does not match")),
            "{:?}",
            status.problems
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
