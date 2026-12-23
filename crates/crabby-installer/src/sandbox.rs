//! File-backed-image execution sandbox (Leap 6, gate 1/3
//! groundwork; design: docs/DISTRO_HELPER.md).
//!
//! Applies a digest-sealed install plan's *layout* to a
//! pre-sized regular file — and nothing else. It writes inert,
//! deterministic, magic-headed layout-metadata blocks into the
//! image (one at offset 0, one at each planned partition's
//! start offset) and reports every action taken or refused.
//! The metadata is explicitly not a partition table, not a
//! filesystem and not bootable; no job from the plan is
//! executed, nothing is mounted or formatted, and no real
//! device is ever opened.
//!
//! Hard refusals (each tested): digest mismatch or tampered
//! manifest, live boot medium, non-erase mode (alongside/
//! manual layouts depend on existing partitions a file cannot
//! model), symlink targets, paths under /dev, /proc or /sys,
//! system directories, block/char devices, non-regular files,
//! mounted paths, missing images, and images smaller than the
//! plan requires. The image must already exist at its final
//! size: the sandbox never creates, truncates or extends it,
//! so a mistyped path cannot manufacture a file somewhere
//! unexpected. After opening, the file is re-checked through
//! the open handle (fstat) before any write, narrowing the
//! check/use race; a privileged helper would additionally need
//! the design doc's authorisation and re-probing, which this
//! unprivileged sandbox deliberately does not pretend to have.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use crate::configgen::build_config_bundle;
use crate::manifest::{build_manifest, sha256_hex, Refusal};
use crate::model::{InstallerState, PartitionMode};

pub const SANDBOX_MAGIC: &str = "CRABBY-SANDBOX-LAYOUT v1";
const MIB: u64 = 1024 * 1024;
/// Header blocks are padded to a fixed size so output bytes
/// depend only on the manifest, never on write chunking.
const HEADER_BYTES: usize = 4096;
/// Directories an image may never live directly under/at.
/// Home directories and temp dirs are allowed (that is where
/// test images belong); system trees are not.
const SYSTEM_DIRS: &[&str] = &[
    "/", "/bin", "/boot", "/etc", "/lib", "/lib32", "/lib64", "/opt", "/root", "/sbin", "/usr",
    "/var",
];
const VIRTUAL_DIRS: &[&str] = &["/dev", "/proc", "/sys"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    pub manifest_digest: String,
    pub image_bytes: u64,
    pub required_bytes: u64,
    pub header_blocks: usize,
    /// Deterministic action log: same plan + same image size
    /// always yields the same lines (no timestamps, no paths
    /// beyond the one the caller supplied).
    pub actions: Vec<String>,
}

impl SandboxReport {
    pub fn render(&self) -> String {
        let mut out = format!(
            "sandbox layout applied to file-backed image ({} bytes, plan requires {} bytes)\nmanifest sha256:{}\n",
            self.image_bytes, self.required_bytes, self.manifest_digest
        );
        for a in &self.actions {
            out.push_str(&format!("  {a}\n"));
        }
        out.push_str(
            "note: inert layout metadata only — not a partition table, \
             not formatted, not bootable; no device opened, nothing mounted\n",
        );
        out
    }
}

fn refusal(code: &'static str, message: String) -> Refusal {
    Refusal { code, message }
}

/// Lexically normalise an absolute path (resolve `.`/`..`
/// components without touching the filesystem), so a path like
/// `/tmp/../dev/null` is judged by where it points.
fn normalise(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    out
}

fn under(path: &Path, dir: &str) -> bool {
    path == Path::new(dir) || path.starts_with(dir)
}

/// Decode one `/proc/mounts` path field. The kernel octal-
/// escapes space, tab, newline and backslash (`\040`, `\011`,
/// `\012`, `\134`) so fields stay whitespace-free; a mountpoint
/// or source containing a space therefore never string-matches
/// the real path until decoded — and an undecoded comparison
/// would silently miss exactly the mounted paths with spaces.
fn decode_mount_field(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            // u32 math + range check: \777 is 511, which
            // overflowed u8 (panic/wrap) before.
            let v = u32::from(bytes[i + 1] - b'0') * 64
                + u32::from(bytes[i + 2] - b'0') * 8
                + u32::from(bytes[i + 3] - b'0');
            if v < 256 {
                out.push(v as u8);
                i += 4;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&out).into_owned())
    }
}

/// Mountpoints and mount sources from /proc/mounts text, with
/// kernel octal escapes decoded so space-containing paths
/// match the real filesystem path.
/// Cap matching `execute_sandbox`'s kernel-text read; the
/// fixture entry point enforces it too so a hostile mount
/// table cannot force unbounded allocation here.
const MAX_MOUNTS_BYTES: usize = 4 * 1024 * 1024;

fn mounted_paths(mounts_text: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for line in mounts_text.lines() {
        let mut fields = line.split_ascii_whitespace();
        if let (Some(source), Some(point)) = (fields.next(), fields.next()) {
            v.push(decode_mount_field(source));
            v.push(decode_mount_field(point));
        }
    }
    v
}

/// A mount table that does not parse cannot prove the image
/// is unmounted: every non-empty line must be a real
/// /proc/mounts record (six fields, numeric dump/pass).
/// Silently skipping a malformed line could skip exactly the
/// mount the refusal depends on.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

/// Kernel mount-field escapes are exactly \\040/\\011/\\012/
/// \\134. Any other backslash sequence (\\057 for '/', \\000)
/// is not kernel output: decoding it would invent a path the
/// kernel never reported, and not decoding it would miss the
/// mounted path it spells — either way the table is malformed.
fn canonical_mount_field(field: &str) -> bool {
    let bytes = field.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len()
                || !matches!(&field[i + 1..i + 4], "040" | "011" | "012" | "134")
            {
                return false;
            }
            i += 4;
        } else {
            i += 1;
        }
    }
    !field.is_empty()
        && !field
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}'))
}

fn mounts_well_formed(mounts_text: &str) -> bool {
    // No blank/whitespace-only lines, no CR: /proc/mounts has
    // neither, and split_whitespace laundering hid both.
    if mounts_text.contains('\r') {
        return false;
    }
    mounts_text.lines().all(|line| {
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        f.len() == 6
            && line == f.join(" ")
            && canonical_mount_field(f[0])
            && canonical_mount_field(f[1])
            && f[1].starts_with('/')
            && canonical_mount_field(f[2])
            && canonical_mount_field(f[3])
            && canonical_decimal(f[4])
            && canonical_decimal(f[5])
    })
}

/// Header/report fields are single lines: a control/format
/// character in a plan field would forge extra header lines
/// or spoof the terminal report.
fn clean_field(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}')
    })
}

fn display_path(path: &Path) -> String {
    path.display()
        .to_string()
        .chars()
        .flat_map(|c| {
            if c.is_control()
                || matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}')
            {
                format!("\\u{{{:x}}}", c as u32).chars().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// First existing parent component of `path` that is a symlink,
/// if any. The image file itself is checked separately; a
/// symlinked parent means the checked lexical path is not the
/// written path (the link can point at a system tree, another
/// user's home, or swap targets between check and open), so it
/// refuses even when the canonical target looks harmless.
fn symlinked_parent(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let mut cur = PathBuf::new();
    for c in parent.components() {
        cur.push(c.as_os_str());
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return Some(cur);
            }
        }
    }
    None
}

fn header_block(lines: &[String]) -> Vec<u8> {
    let mut text = String::new();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    let mut block = text.into_bytes();
    block.truncate(HEADER_BYTES);
    block.resize(HEADER_BYTES, 0);
    block
}

/// Execute the sandbox against `image`, reading the live mount
/// table for the mounted-path refusal.
pub fn execute_sandbox(
    state: &InstallerState,
    approved_digest: &str,
    image: &Path,
) -> Result<SandboxReport, Vec<Refusal>> {
    // Fail closed: an unreadable or oversized mount table
    // cannot prove the image path is unmounted.
    let mounts =
        match crate::read_kernel_text(std::path::Path::new("/proc/mounts"), 4 * 1024 * 1024) {
            Ok(t) => t,
            Err(e) => {
                return Err(vec![refusal(
                    "mount-table-unreadable",
                    format!("cannot prove image path is unmounted: {e}"),
                )]);
            }
        };
    execute_sandbox_with_mounts(state, approved_digest, image, &mounts)
}

/// As [`execute_sandbox`], with the mount table supplied
/// (fixture-testable, mirroring probe.rs).
pub fn execute_sandbox_with_mounts(
    state: &InstallerState,
    approved_digest: &str,
    image: &Path,
    mounts_text: &str,
) -> Result<SandboxReport, Vec<Refusal>> {
    let mut refusals: Vec<Refusal> = Vec::new();
    if mounts_text.len() > MAX_MOUNTS_BYTES {
        refusals.push(refusal(
            "mount-table-oversized",
            "mount table exceeds the size cap; cannot prove image path is unmounted".into(),
        ));
    } else if !mounts_well_formed(mounts_text) {
        refusals.push(refusal(
            "mount-table-malformed",
            "mount table does not parse; cannot prove image path is unmounted".into(),
        ));
    }

    // --- plan side: sealed manifest + structured geometry ---
    let manifest = match build_manifest(state) {
        Ok(m) => Some(m),
        Err(errors) => {
            for e in errors {
                refusals.push(refusal("plan-invalid", e));
            }
            None
        }
    };
    let bundle = match build_config_bundle(state) {
        Ok(b) => Some(b),
        Err(report) => {
            // build_manifest already surfaces bundle errors;
            // only add them here if it somehow sealed anyway,
            // so the missing bundle refuses instead of panicking.
            if manifest.is_some() {
                for issue in report.errors() {
                    refusals.push(refusal("plan-invalid", issue.message.clone()));
                }
            }
            None
        }
    };
    if state.mode != PartitionMode::EraseDisk {
        refusals.push(refusal(
            "mode-not-sandboxable",
            "sandbox applies erase-disk layouts only; alongside/manual depend on \
             existing partitions a file-backed image cannot model"
                .into(),
        ));
    }
    let mut required_bytes: u64 = 0;
    if let Some(bundle) = &bundle {
        if bundle.partitions.is_empty() {
            refusals.push(refusal(
                "layout-unmodelled",
                "plan has no partitions; nothing to lay out".into(),
            ));
        }
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for p in &bundle.partitions {
            if p.size_mib == 0 {
                refusals.push(refusal(
                    "layout-unmodelled",
                    format!(
                        "partition {} has zero size",
                        display_path(Path::new(&p.device_node))
                    ),
                ));
            }
            if ![
                p.device_node.as_str(),
                p.mount.as_str(),
                p.role,
                p.fs.as_str(),
                p.uuid_placeholder.as_str(),
            ]
            .iter()
            .all(|f| clean_field(f))
            {
                refusals.push(refusal(
                    "layout-unmodelled",
                    "partition field contains control/format characters".into(),
                ));
            }
            match (p.start_mib, p.end_mib()) {
                (Some(start), Some(end)) => {
                    // Offset 0 is the layout head block: a
                    // partition header there overwrites it and
                    // the block count lies. Overlapping ranges
                    // likewise overwrite each other's headers.
                    if start == 0 {
                        refusals.push(refusal(
                            "layout-unmodelled",
                            "partition starts at offset 0 (layout head block)".into(),
                        ));
                    }
                    if end <= start || ranges.iter().any(|&(s, e)| start < e && s < end) {
                        refusals.push(refusal(
                            "layout-unmodelled",
                            format!("overlapping partition range {start}..{end} MiB"),
                        ));
                    }
                    ranges.push((start, end));
                    match end.checked_mul(MIB) {
                        Some(bytes) => required_bytes = required_bytes.max(bytes),
                        None => refusals.push(refusal(
                            "layout-unmodelled",
                            "partition end overflows byte offset".into(),
                        )),
                    }
                }
                _ => refusals.push(refusal(
                    "layout-unmodelled",
                    format!(
                        "partition {} reuses an existing partition with no probed offset",
                        display_path(Path::new(&p.device_node))
                    ),
                )),
            }
        }
    }
    if let Some(m) = &manifest {
        if sha256_hex(m.canonical_body().as_bytes()) != m.digest_hex {
            refusals.push(refusal(
                "digest-mismatch",
                "manifest digest does not seal its body (tampered plan)".into(),
            ));
        }
        if approved_digest != m.digest_hex {
            refusals.push(refusal(
                "digest-mismatch",
                "approved digest does not match the plan digest; review the Summary again".into(),
            ));
        }
        if !clean_field(&m.disk_device) || m.partitions.iter().any(|line| !clean_field(line)) {
            refusals.push(refusal(
                "layout-unmodelled",
                "manifest field contains control/format characters".into(),
            ));
        }
        if m.disk_is_boot_medium {
            refusals.push(refusal(
                "boot-medium",
                format!("{} is the live boot medium", m.disk_device),
            ));
        }
    }

    // --- image side: regular file only, nowhere dangerous ---
    let absolute = if image.is_absolute() {
        image.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(image)
    };
    let lexical = normalise(&absolute);
    // Canonical form resolves symlinks in every component; fall
    // back to the lexical form when the path does not exist so
    // the directory refusals still fire for e.g. /dev/nope.
    let canonical = std::fs::canonicalize(&lexical).unwrap_or_else(|_| lexical.clone());
    if let Some(link) = symlinked_parent(&lexical) {
        refusals.push(refusal(
            "symlink-parent",
            format!(
                "image path {} passes through symlinked directory {}; \
                 symlinked parents are refused so the checked path is the written path",
                display_path(image),
                display_path(&link)
            ),
        ));
    }
    for dir in VIRTUAL_DIRS {
        if under(&lexical, dir) || under(&canonical, dir) {
            refusals.push(refusal(
                "virtual-filesystem-path",
                format!(
                    "image path {} is under {dir}; devices and kernel filesystems are refused",
                    display_path(image)
                ),
            ));
        }
    }
    for dir in SYSTEM_DIRS {
        // "/" itself only refuses as the exact target; every
        // path is under /, so it is not a prefix check.
        let hit = if *dir == "/" {
            canonical == Path::new("/")
        } else {
            under(&canonical, dir)
        };
        if hit {
            refusals.push(refusal(
                "system-directory",
                format!(
                    "image path {} is in system directory {dir}; use a home or temp directory",
                    display_path(image)
                ),
            ));
        }
    }
    // Identity of the validated file, re-checked through the
    // open handle so a swap between validation and open (to a
    // symlink, device, or another regular file) refuses.
    #[cfg(unix)]
    let mut validated_id: Option<(u64, u64)> = None;
    match std::fs::symlink_metadata(&lexical) {
        Err(_) => refusals.push(refusal(
            "image-missing",
            format!(
                "image {} does not exist; pre-size a regular file first \
                 (e.g. truncate -s 512G crabby-sandbox.img) — the sandbox never creates it",
                display_path(image)
            ),
        )),
        Ok(link_meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                validated_id = Some((link_meta.dev(), link_meta.ino()));
            }
            if link_meta.file_type().is_symlink() {
                refusals.push(refusal(
                    "symlink-target",
                    format!(
                        "image {} is a symlink (to {}); symlinks are refused so the \
                         checked path is the written path",
                        display_path(image),
                        display_path(&canonical)
                    ),
                ));
            }
            match std::fs::metadata(&lexical) {
                Ok(meta) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileTypeExt;
                        let ft = meta.file_type();
                        if ft.is_block_device() || ft.is_char_device() {
                            refusals.push(refusal(
                                "device-target",
                                format!(
                                    "image {} is a {} device; the sandbox writes regular files only",
                                    display_path(image),
                                    if ft.is_block_device() { "block" } else { "character" }
                                ),
                            ));
                        }
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        // A hard link aliases another path (e.g.
                        // a system file) under an innocent name;
                        // writing through it corrupts that file.
                        if meta.is_file() && meta.nlink() > 1 {
                            refusals.push(refusal(
                                "hardlink-target",
                                format!(
                                    "image {} has {} hard links; multiply-linked images are refused",
                                    display_path(image),
                                    meta.nlink()
                                ),
                            ));
                        }
                    }
                    if !meta.is_file() {
                        refusals.push(refusal(
                            "not-regular-file",
                            format!(
                                "image {} is not a regular file; the sandbox writes regular files only",
                                display_path(image)
                            ),
                        ));
                    } else if required_bytes > 0 && meta.len() < required_bytes {
                        refusals.push(refusal(
                            "image-too-small",
                            format!(
                                "image is {} bytes but the plan layout requires {} bytes",
                                meta.len(),
                                required_bytes
                            ),
                        ));
                    }
                }
                Err(e) => refusals.push(refusal(
                    "image-unreadable",
                    format!("cannot stat image {}: {e}", display_path(image)),
                )),
            }
        }
    }
    if mounted_paths(mounts_text)
        .iter()
        .any(|m| m == &canonical || m == &lexical)
    {
        refusals.push(refusal(
            "mounted-path",
            format!(
                "image {} is a mountpoint or mounted source; unmount before sandboxing",
                display_path(image)
            ),
        ));
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }
    let (Some(manifest), Some(bundle)) = (manifest, bundle) else {
        return Err(vec![refusal(
            "plan-invalid",
            "plan did not seal a manifest and layout".into(),
        )]);
    };

    // --- write inert layout metadata, image file only ---
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: a symlink swapped in after validation is
        // refused by the open itself, never followed to a
        // device or another file. O_NONBLOCK: a fifo swapped in
        // refuses instead of blocking the write-open.
        #[cfg(target_os = "macos")]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(target_os = "macos"))]
        const FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
        opts.custom_flags(FLAGS);
    }
    let mut file = opts.open(&lexical).map_err(|e| {
        vec![refusal(
            "image-unwritable",
            format!("cannot open image: {e}"),
        )]
    })?;
    // Re-check through the open handle: what we write must be
    // the regular file we validated, at the validated size.
    let meta = file.metadata().map_err(|e| {
        vec![refusal(
            "image-unwritable",
            format!("cannot stat image: {e}"),
        )]
    })?;
    if !meta.is_file() || meta.len() < required_bytes {
        return Err(vec![refusal(
            "image-changed",
            "image changed between validation and open; refusing".into(),
        )]);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(vec![refusal(
                "hardlink-target",
                "opened image is multiply linked; refusing".into(),
            )]);
        }
        if validated_id != Some((meta.dev(), meta.ino())) {
            return Err(vec![refusal(
                "image-changed",
                "image identity changed between validation and open; refusing".into(),
            )]);
        }
        use std::os::unix::fs::FileTypeExt;
        let ft = meta.file_type();
        if ft.is_block_device() || ft.is_char_device() {
            return Err(vec![refusal(
                "device-target",
                "opened image is a device; the sandbox writes regular files only".into(),
            )]);
        }
    }

    // Every header block must fit inside the existing image:
    // writing past EOF would extend a file the sandbox promises
    // never to create, truncate or extend.
    let header_fits = |offset: u64| {
        offset
            .checked_add(HEADER_BYTES as u64)
            .is_some_and(|end| end <= meta.len())
    };
    if !header_fits(0)
        || bundle.partitions.iter().any(|p| {
            p.start_mib
                .is_none_or(|s| !header_fits(s.saturating_mul(MIB)))
        })
    {
        return Err(vec![refusal(
            "image-too-small",
            "image is too small for the layout header blocks; refusing to extend it".into(),
        )]);
    }

    let mut actions = vec![
        format!("verified manifest digest sha256:{}", manifest.digest_hex),
        format!(
            "validated image {} ({} bytes, regular file, not mounted, not a device)",
            display_path(image),
            meta.len()
        ),
    ];
    let mut write_block = |offset: u64, lines: &[String]| -> Result<(), Vec<Refusal>> {
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(&header_block(lines)))
            .map_err(|e| vec![refusal("image-unwritable", format!("write failed: {e}"))])
    };

    let mut head = vec![
        SANDBOX_MAGIC.to_string(),
        "inert layout metadata: not a partition table, not a filesystem, not bootable".into(),
        format!("manifest_sha256={}", manifest.digest_hex),
        format!("mode={}", manifest.mode_slug()),
        format!("planned_target={}", manifest.disk_device),
        format!("image_bytes={}", meta.len()),
        format!("required_bytes={required_bytes}"),
    ];
    for line in &manifest.partitions {
        head.push(format!("partition {line}"));
    }
    write_block(0, &head)?;
    actions.push("wrote layout header block at offset 0".into());

    let mut blocks = 1usize;
    for p in &bundle.partitions {
        let Some(start_mib) = p.start_mib else {
            return Err(vec![refusal(
                "layout-unmodelled",
                format!(
                    "partition {} reuses an existing partition with no probed offset",
                    p.device_node
                ),
            )]);
        };
        let lines = vec![
            SANDBOX_MAGIC.to_string(),
            "inert partition header: no filesystem was created here".into(),
            format!("manifest_sha256={}", manifest.digest_hex),
            format!("number={}", p.number),
            format!("planned_node={}", p.device_node),
            format!("mount={}", p.mount),
            format!("role={}", p.role),
            format!("fs={}", p.fs),
            format!("format_planned={}", p.format),
            format!("start_mib={start_mib}"),
            format!("size_mib={}", p.size_mib),
            format!("uuid=placeholder:{}", p.uuid_placeholder),
        ];
        write_block(start_mib.saturating_mul(MIB), &lines)?;
        blocks += 1;
        actions.push(format!(
            "wrote partition {} header at offset {} ({} MiB, {}, mount {})",
            p.number,
            start_mib.saturating_mul(MIB),
            p.size_mib,
            p.fs,
            p.mount
        ));
    }
    file.sync_all()
        .map_err(|e| vec![refusal("image-unwritable", format!("sync failed: {e}"))])?;
    actions.push(format!(
        "refused by design: {} destructive job(s) in the plan were not executed",
        manifest.destructive_jobs
    ));

    Ok(SandboxReport {
        manifest_digest: manifest.digest_hex.clone(),
        image_bytes: meta.len(),
        required_bytes,
        header_blocks: blocks,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn ready() -> InstallerState {
        let mut s = InstallerState::demo();
        s.erase_acknowledged = true;
        s
    }

    fn digest(state: &InstallerState) -> String {
        build_manifest(state).unwrap().digest_hex
    }

    /// Unique temp dir per test; sparse images keep the 512 GiB
    /// demo layout cheap.
    fn temp_image(name: &str, bytes: u64) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-sandbox-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.img");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(bytes).unwrap();
        path
    }

    fn codes(r: &[Refusal]) -> Vec<&str> {
        r.iter().map(|x| x.code).collect()
    }

    const GIB: u64 = 1024 * MIB;

    #[cfg(unix)]
    #[test]
    fn image_only_success_is_deterministic() {
        let state = ready();
        let img = temp_image("success", 512 * GIB);
        let report = execute_sandbox_with_mounts(&state, &digest(&state), &img, "").unwrap();
        assert_eq!(report.manifest_digest, digest(&state));
        assert!(report.header_blocks >= 3, "head + esp + root");
        assert!(report.required_bytes <= 512 * GIB);
        let read_head = |p: &Path| {
            let mut buf = vec![0u8; HEADER_BYTES];
            std::fs::File::open(p)
                .unwrap()
                .read_exact(&mut buf)
                .unwrap();
            buf
        };
        let first = read_head(&img);
        assert!(String::from_utf8_lossy(&first).starts_with(SANDBOX_MAGIC));
        assert!(String::from_utf8_lossy(&first).contains("not bootable"));
        // Same plan again: byte-identical header and report.
        let report2 = execute_sandbox_with_mounts(&state, &digest(&state), &img, "").unwrap();
        assert_eq!(report, report2);
        assert_eq!(first, read_head(&img));
        // Image size untouched (never created/truncated/extended).
        assert_eq!(std::fs::metadata(&img).unwrap().len(), 512 * GIB);
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn digest_mismatch_refuses_and_writes_nothing() {
        let state = ready();
        let img = temp_image("digest", 512 * GIB);
        let err = execute_sandbox_with_mounts(&state, &"0".repeat(64), &img, "").unwrap_err();
        assert!(codes(&err).contains(&"digest-mismatch"), "{err:?}");
        let mut buf = [0u8; 16];
        std::fs::File::open(&img)
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        assert_eq!(buf, [0u8; 16], "refusal must not write");
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn device_and_virtual_paths_refuse() {
        let state = ready();
        for path in ["/dev/null", "/proc/version", "/sys/kernel/ostype"] {
            let err = execute_sandbox_with_mounts(&state, &digest(&state), Path::new(path), "")
                .unwrap_err();
            assert!(
                codes(&err).contains(&"virtual-filesystem-path"),
                "{path}: {err:?}"
            );
        }
        // Lexical traversal into /dev is judged by destination.
        let err =
            execute_sandbox_with_mounts(&state, &digest(&state), Path::new("/tmp/../dev/null"), "")
                .unwrap_err();
        assert!(codes(&err).contains(&"virtual-filesystem-path"), "{err:?}");
        #[cfg(unix)]
        {
            let err =
                execute_sandbox_with_mounts(&state, &digest(&state), Path::new("/dev/null"), "")
                    .unwrap_err();
            assert!(codes(&err).contains(&"device-target"), "{err:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_refuse_to_device_and_to_regular_file() {
        let state = ready();
        let img = temp_image("symlink", 512 * GIB);
        let dir = img.parent().unwrap().to_path_buf();
        let to_device = dir.join("to-device.img");
        std::os::unix::fs::symlink("/dev/null", &to_device).unwrap();
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &to_device, "").unwrap_err();
        assert!(codes(&err).contains(&"symlink-target"), "{err:?}");
        let to_regular = dir.join("to-regular.img");
        std::os::unix::fs::symlink(&img, &to_regular).unwrap();
        let err =
            execute_sandbox_with_mounts(&state, &digest(&state), &to_regular, "").unwrap_err();
        assert!(codes(&err).contains(&"symlink-target"), "{err:?}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn system_directory_and_non_regular_and_missing_refuse() {
        let state = ready();
        let err =
            execute_sandbox_with_mounts(&state, &digest(&state), Path::new("/etc/hostname"), "")
                .unwrap_err();
        assert!(codes(&err).contains(&"system-directory"), "{err:?}");

        let dir = std::env::temp_dir();
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &dir, "").unwrap_err();
        assert!(codes(&err).contains(&"not-regular-file"), "{err:?}");

        let missing = std::env::temp_dir().join("crabby-sandbox-definitely-missing.img");
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &missing, "").unwrap_err();
        assert!(codes(&err).contains(&"image-missing"), "{err:?}");
        assert!(!missing.exists(), "sandbox must never create the image");
    }

    #[cfg(unix)]
    #[test]
    fn mounted_path_and_too_small_image_refuse() {
        let state = ready();
        let img = temp_image("mounted", 512 * GIB);
        let mounts = format!("{} /mnt/fixture ext4 rw 0 0\n", img.display());
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &img, &mounts).unwrap_err();
        assert!(codes(&err).contains(&"mounted-path"), "{err:?}");
        std::fs::remove_dir_all(img.parent().unwrap()).ok();

        let small = temp_image("small", 64 * MIB);
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &small, "").unwrap_err();
        assert!(codes(&err).contains(&"image-too-small"), "{err:?}");
        std::fs::remove_dir_all(small.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn mounted_space_containing_path_matches_after_octal_decode() {
        // /proc/mounts escapes the space as \040; the raw field
        // never equals the real path, so decoding is what makes
        // this refusal fire at all.
        let state = ready();
        let dir = std::env::temp_dir().join(format!(
            "crabby-sandbox-test-{}-space dir",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("image.img");
        let f = std::fs::File::create(&img).unwrap();
        f.set_len(512 * GIB).unwrap();
        drop(f);
        let escaped = img.display().to_string().replace(' ', "\\040");
        assert!(escaped.contains("\\040"));
        // As mount source and as mountpoint, both refuse.
        for mounts in [
            format!("{escaped} /mnt/fixture ext4 rw 0 0\n"),
            format!("/dev/loop0 {escaped} ext4 rw 0 0\n"),
        ] {
            let err =
                execute_sandbox_with_mounts(&state, &digest(&state), &img, &mounts).unwrap_err();
            assert!(codes(&err).contains(&"mounted-path"), "{mounts}: {err:?}");
        }
        // Decoder unit checks: tab/newline/backslash escapes.
        assert_eq!(
            decode_mount_field("/a\\040b\\011c\\012d\\134e"),
            PathBuf::from("/a b\tc\nd\\e")
        );
        assert_eq!(decode_mount_field("/plain"), PathBuf::from("/plain"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_directory_refuses() {
        let state = ready();
        let img = temp_image("linkparent", 512 * GIB);
        let dir = img.parent().unwrap().to_path_buf();
        let link = dir.join("linkdir");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let via_link = link.join("image.img");
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &via_link, "").unwrap_err();
        assert!(codes(&err).contains(&"symlink-parent"), "{err:?}");
        // Refusal wrote nothing through the link.
        let mut buf = [0u8; 16];
        std::fs::File::open(&img)
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        assert_eq!(buf, [0u8; 16]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn non_erase_mode_and_boot_medium_refuse() {
        let mut state = ready();
        state.mode = PartitionMode::Alongside;
        let img = temp_image("alongside", 512 * GIB);
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &img, "").unwrap_err();
        assert!(codes(&err).contains(&"mode-not-sandboxable"), "{err:?}");
        std::fs::remove_dir_all(img.parent().unwrap()).ok();

        // Boot-medium target never even seals a manifest, and
        // the sandbox surfaces that instead of writing.
        let mut state = ready();
        state.disk = 2; // live USB demo disk
        let img = temp_image("bootmedium", 512 * GIB);
        let err = execute_sandbox_with_mounts(&state, &"0".repeat(64), &img, "").unwrap_err();
        assert!(!err.is_empty(), "{err:?}");
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[test]
    fn mount_field_octal_overflow_stays_literal() {
        // \777 = 511 > u8: stays literal, never panics/wraps;
        // a real escape still decodes.
        assert_eq!(
            decode_mount_field("/mnt/\\777x"),
            PathBuf::from("/mnt/\\777x")
        );
        assert_eq!(
            decode_mount_field("/mnt/My\\040USB"),
            PathBuf::from("/mnt/My USB")
        );
    }

    #[cfg(unix)]
    #[test]
    fn malformed_or_oversized_mount_table_refuses_and_writes_nothing() {
        let state = ready();
        let img = temp_image("badmounts", 512 * GIB);
        for mounts in [
            "garbage\n",
            "/dev/sda1 /mnt ext4 rw 0\n",
            "/dev/sda1 /mnt ext4 rw x 0\n",
            // A well-formed line does not launder a bad one.
            "/dev/sda1 / ext4 rw 0 0\ntruncated line\n",
        ] {
            let err =
                execute_sandbox_with_mounts(&state, &digest(&state), &img, mounts).unwrap_err();
            assert!(
                codes(&err).contains(&"mount-table-malformed"),
                "{mounts:?}: {err:?}"
            );
        }
        let big = "x".repeat(MAX_MOUNTS_BYTES + 1);
        let err = execute_sandbox_with_mounts(&state, &digest(&state), &img, &big).unwrap_err();
        assert!(codes(&err).contains(&"mount-table-oversized"), "{err:?}");
        let mut buf = [0u8; 16];
        std::fs::File::open(&img)
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        assert_eq!(buf, [0u8; 16], "refusal must not write");
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_image_refuses() {
        // A hard link aliases another file under an innocent
        // name; the sandbox must not write through it.
        let state = ready();
        let img = temp_image("hardlink", 512 * GIB);
        let alias = img.parent().unwrap().join("alias.img");
        std::fs::hard_link(&img, &alias).unwrap();
        for target in [&img, &alias] {
            let err = execute_sandbox_with_mounts(&state, &digest(&state), target, "").unwrap_err();
            assert!(codes(&err).contains(&"hardlink-target"), "{err:?}");
        }
        let mut buf = [0u8; 16];
        std::fs::File::open(&img)
            .unwrap()
            .read_exact(&mut buf)
            .unwrap();
        assert_eq!(buf, [0u8; 16]);
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[cfg(unix)]
    #[test]
    fn proof50_noncanonical_mount_table_refuses() {
        let state = ready();
        let img = temp_image("proof50mounts", 512 * GIB);
        for mounts in [
            "/dev/sda1 /mnt ext4 rw 00 0\n",
            "/dev/sda1 /mnt ext4 rw +0 0\n",
            "/dev/sda1 /mnt ext4 rw 0 0\r\n",
            "/dev/sda1  /mnt ext4 rw 0 0\n",
            "\n/dev/sda1 /mnt ext4 rw 0 0\n",
            "/dev/sda1 relative ext4 rw 0 0\n",
            // Non-kernel escapes invent/miss paths.
            "/dev/sda1 /mnt\\057evil ext4 rw 0 0\n",
            "/dev/sda1 /mnt\\000 ext4 rw 0 0\n",
            "/dev/sda1 /mnt\\777 ext4 rw 0 0\n",
            "/dev/sda1 /mnt ext4 rw\\u{202e} 0 0\n",
        ] {
            let err =
                execute_sandbox_with_mounts(&state, &digest(&state), &img, mounts).unwrap_err();
            assert!(
                codes(&err).contains(&"mount-table-malformed"),
                "{mounts:?}: {err:?}"
            );
        }
        assert!(mounts_well_formed(
            "proc /proc proc rw,nosuid 0 0\n/dev/sda1 /mnt/My\\040USB ext4 rw 0 1\n"
        ));
        std::fs::remove_dir_all(img.parent().unwrap()).ok();
    }

    #[test]
    fn proof50_clean_field_and_display_path() {
        assert!(clean_field("/dev/sda1"));
        assert!(!clean_field("/dev/sda1\nforged=1"));
        assert!(!clean_field("a\u{202e}b"));
        assert_eq!(
            display_path(Path::new("/tmp/a\u{202e}b")),
            "/tmp/a\\u{202e}b"
        );
    }
}
