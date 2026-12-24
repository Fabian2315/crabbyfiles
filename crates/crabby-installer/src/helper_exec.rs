//! Helper execution backend, sandbox form (gate 1 -> 3
//! groundwork).
//!
//! `helper.rs` validates a sealed manifest; this module is the
//! execution backend that sits behind that validation, in the
//! only form this prototype build allows: against a
//! **file-backed disk image** and a **target-root directory**.
//! It never opens a block device. The partition job writes a
//! real GPT (protective MBR, primary and backup headers and
//! entries, CRC32s) into the image at the manifest geometry;
//! the config jobs generate the target tree (machine-id,
//! fstab, locale, keyboard, locked user account,
//! display-manager, GRUB, persistence) under the target root.
//!
//! [`execute_sandbox_journaled`] records progress in the
//! recovery journal as it runs, and [`execute_sandbox_resume`]
//! continues an interrupted journaled run from that journal
//! (identity-bound, classifier-gated, `Done` jobs skipped).
//!
//! Honest limits: no filesystem is created inside partitions,
//! no packages are unpacked (generated files from the manifest
//! are materialised empty with their sealed mode unless a
//! config job writes real content over them — the manifest
//! seals hashes, not bytes), LUKS is refused (no cryptsetup in
//! this build; the crypttab/conf-hook bundle files are wired
//! into the fstab job but a LUKS manifest still refuses
//! before anything is written), and the user account's
//! shadow entry carries a real SHA-512-crypt (`$6$`) hash
//! of the user password transported to the helper at
//! execute dispatch ([`crate::shadow_crypt`]), replacing
//! the sealed plan's `configgen::PASSWORD_PENDING_MARKER`
//! placeholder. Hashing happens after preflight and before
//! any write or journal creation, so a hashing refusal
//! (too-short password, no OS randomness for the salt)
//! leaves the image, target tree and journal untouched;
//! root stays locked (`!`).
//! Real `--execute` against a disk stays refused until gates
//! 3 (QEMU) and 5 (hardware) pass.

use crate::configgen::{LUKS_MAPPER_NAME, PASSWORD_PENDING_MARKER};
use crate::helper::{
    event_line, partition_number, refuse_symlinked_dir_components, valid_bootloader,
    valid_disk_device, valid_disk_serial, valid_fs, valid_hostname, valid_keyboard, valid_locale,
    valid_mount, valid_role, valid_timezone, valid_username, ParsedManifest, ParsedPartition,
    Secret, JOB_TABLE, MIN_SECRET_CHARS,
};
use crate::install_journal::{
    classify, verdict_summary, InstallJournal, JobPhase, RecoveryFacts, RecoveryVerdict,
};
use crate::manifest::{sha256_hex, Refusal};
use crate::shadow_crypt::{hash_password, ShadowCryptError};
use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SECTOR: u64 = 512;
const GPT_ENTRIES: u64 = 128;
const GPT_ENTRY_BYTES: u64 = 128;
/// Sectors reserved at each end: protective MBR + header +
/// entries (primary), entries + header (backup).
const GPT_HEAD_SECTORS: u64 = 2 + GPT_ENTRIES * GPT_ENTRY_BYTES / SECTOR;
const GPT_TAIL_SECTORS: u64 = GPT_ENTRIES * GPT_ENTRY_BYTES / SECTOR + 1;
const MIB: u64 = 1024 * 1024;

fn refusal(code: &'static str, message: String) -> Refusal {
    Refusal { code, message }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOutcome {
    /// Structured progress events, in emission order.
    pub events: Vec<String>,
    /// Target-root-relative paths written, in write order.
    pub files_written: Vec<String>,
    /// Partition unique GUIDs (PARTUUIDs), manifest order.
    pub partuuids: Vec<String>,
}

#[derive(Debug, Clone)]
struct Layout {
    partition: ParsedPartition,
    start_lba: u64,
    end_lba: u64,
    /// On-disk (field-reversed) unique GUID bytes, exactly as
    /// stored in the GPT entry; `partuuid` is its text form.
    unique_guid: [u8; 16],
    partuuid: String,
}

/// Deterministic GUID from a seed string: SHA-256, first 16
/// bytes, version/variant bits set. Deterministic so a sandbox
/// run is reproducible from the sealed digest; a real install
/// would draw fresh GUIDs (owed with the real backend).
fn guid_from_seed(seed: &str) -> [u8; 16] {
    let hex = sha256_hex(seed.as_bytes());
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    bytes[7] = (bytes[7] & 0x0f) | 0x40; // version 4 layout
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    bytes
}

fn guid_text(bytes: &[u8; 16]) -> String {
    // GPT stores the first three fields little-endian.
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3], bytes[2], bytes[1], bytes[0], bytes[5], bytes[4], bytes[7], bytes[6], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn type_guid(partition: &ParsedPartition) -> [u8; 16] {
    // Well-known GPT type GUIDs, in on-disk byte order.
    let text = if partition.role == "bios_grub" || partition.mount == "bios_grub" {
        "21686148-6449-6e6f-744e-656564454649" // BIOS boot (EF02)
    } else if partition.role == "esp" || partition.fs == "vfat" && partition.mount == "/boot/efi" {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" // EFI system
    } else if partition.fs == "swap" || partition.role == "swap" {
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" // Linux swap
    } else if partition.mount == "/home" || partition.role == "home" {
        "933ac7e1-2eb4-4f13-b844-0e14e2aef915" // Linux home
    } else {
        "0fc63daf-8483-4772-8e79-3d69d8477de4" // Linux filesystem
    };
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let mut raw = [0u8; 16];
    for i in 0..16 {
        raw[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    // Text order -> on-disk: first three fields little-endian.
    [
        raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], raw[8], raw[9], raw[10],
        raw[11], raw[12], raw[13], raw[14], raw[15],
    ]
}

/// CRC-32 (IEEE 802.3, as GPT requires).
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb88320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

fn compute_layout(
    manifest: &ParsedManifest,
    image_bytes: u64,
) -> Result<Vec<Layout>, Vec<Refusal>> {
    let mut refusals = Vec::new();
    if manifest.partitions.len() as u64 > GPT_ENTRIES {
        refusals.push(refusal(
            "too-many-partitions",
            format!(
                "{} partitions exceed the GPT entry table ({GPT_ENTRIES})",
                manifest.partitions.len()
            ),
        ));
    }
    let total_sectors = image_bytes / SECTOR;
    let last_usable = total_sectors.saturating_sub(GPT_TAIL_SECTORS + 1);
    // Existing (start_mib = None) partitions keep unknown real
    // offsets; in the sandbox they are placed sequentially, so
    // bound them explicitly: each non-empty (checked below) and
    // their cumulative size inside both the image and the
    // sealed disk size, whichever is smaller.
    let disk_mib = u64::from(manifest.disk_size_gib).saturating_mul(1024);
    let existing_cap_mib = (image_bytes / MIB).min(disk_mib);
    let mut existing_total_mib: u64 = 0;
    let mut layouts = Vec::new();
    let mut cursor_mib: u64 = 1;
    for (index, partition) in manifest.partitions.iter().enumerate() {
        if partition.size_mib == 0 {
            refusals.push(refusal(
                "partition-empty",
                format!("partition {} ({}) has zero size", index + 1, partition.role),
            ));
            continue;
        }
        if partition.start_mib.is_none() {
            match existing_total_mib.checked_add(partition.size_mib) {
                Some(total) => {
                    existing_total_mib = total;
                    if total > existing_cap_mib {
                        refusals.push(refusal(
                            "existing-partitions-oversized",
                            format!(
                                "existing partitions total {total} MiB, beyond the                                  {existing_cap_mib} MiB bound (smaller of image and                                  sealed disk size)"
                            ),
                        ));
                    }
                }
                None => refusals.push(refusal(
                    "partition-geometry-overflow",
                    format!(
                        "existing partition {} size overflows cumulative geometry",
                        index + 1
                    ),
                )),
            }
        }
        let start_mib = partition.start_mib.unwrap_or(cursor_mib);
        // Checked geometry: a hostile size/start must refuse,
        // never wrap into a small in-bounds-looking span.
        let geometry = (|| {
            let sectors_per_mib = MIB / SECTOR;
            let start_lba = start_mib.checked_mul(sectors_per_mib)?;
            let size_lba = partition.size_mib.checked_mul(sectors_per_mib)?;
            let end_lba = start_lba.checked_add(size_lba)?.checked_sub(1)?;
            let next_cursor = start_mib.checked_add(partition.size_mib)?;
            Some((start_lba, end_lba, next_cursor))
        })();
        let Some((start_lba, end_lba, next_cursor)) = geometry else {
            refusals.push(refusal(
                "partition-geometry-overflow",
                format!(
                    "partition {} geometry (start {start_mib} MiB, size {} MiB) overflows",
                    index + 1,
                    partition.size_mib
                ),
            ));
            continue;
        };
        if start_lba < GPT_HEAD_SECTORS {
            refusals.push(refusal(
                "partition-overlaps-gpt",
                format!(
                    "partition {} starts at LBA {start_lba}, inside the GPT head",
                    index + 1
                ),
            ));
        }
        if end_lba > last_usable {
            refusals.push(refusal(
                "image-too-small",
                format!(
                    "partition {} ({}) ends at LBA {end_lba} but the image's last usable \
                     LBA is {last_usable}; use a larger image file",
                    index + 1,
                    partition.role
                ),
            ));
        }
        for prev in &layouts {
            let prev: &Layout = prev;
            if start_lba <= prev.end_lba && prev.start_lba <= end_lba {
                refusals.push(refusal(
                    "partition-overlap",
                    format!("partition {} overlaps an earlier partition", index + 1),
                ));
            }
        }
        cursor_mib = next_cursor;
        // One seed GUID: the on-disk bytes are the seed bytes
        // and the PARTUUID text is those bytes field-reversed
        // (guid_text), so GPT entry, fstab, grub and outcome
        // all name the same GUID.
        let unique_guid = guid_from_seed(&format!("{}:part:{index}", manifest.digest_hex));
        layouts.push(Layout {
            partition: partition.clone(),
            start_lba,
            end_lba,
            partuuid: guid_text(&unique_guid),
            unique_guid,
        });
    }
    if refusals.is_empty() {
        Ok(layouts)
    } else {
        Err(refusals)
    }
}

fn gpt_entries(layouts: &[Layout]) -> Vec<u8> {
    let mut entries = vec![0u8; (GPT_ENTRIES * GPT_ENTRY_BYTES) as usize];
    for (index, layout) in layouts.iter().enumerate() {
        let base = index * GPT_ENTRY_BYTES as usize;
        entries[base..base + 16].copy_from_slice(&type_guid(&layout.partition));
        // The unique GUID bytes are exactly the seed bytes
        // whose field-reversed text form is layout.partuuid:
        // entry, fstab, grub and outcome name one GUID.
        entries[base + 16..base + 32].copy_from_slice(&layout.unique_guid);
        entries[base + 32..base + 40].copy_from_slice(&layout.start_lba.to_le_bytes());
        entries[base + 40..base + 48].copy_from_slice(&layout.end_lba.to_le_bytes());
        // Attributes (48..56) stay zero.
        let name = if layout.partition.role.is_empty() {
            "crabby"
        } else {
            layout.partition.role.as_str()
        };
        for (i, unit) in name.encode_utf16().take(36).enumerate() {
            entries[base + 56 + i * 2..base + 58 + i * 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    entries
}

fn gpt_header(
    manifest: &ParsedManifest,
    total_sectors: u64,
    current_lba: u64,
    backup_lba: u64,
    entries_lba: u64,
    entries_crc: u32,
) -> [u8; SECTOR as usize] {
    let mut header = [0u8; SECTOR as usize];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
    header[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
    header[24..32].copy_from_slice(&current_lba.to_le_bytes());
    header[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    header[40..48].copy_from_slice(&GPT_HEAD_SECTORS.to_le_bytes()); // first usable
    header[48..56].copy_from_slice(
        &(total_sectors - GPT_TAIL_SECTORS - 1).to_le_bytes(), // last usable
    );
    let disk_guid = guid_from_seed(&format!("{}:disk", manifest.digest_hex));
    header[56..72].copy_from_slice(&disk_guid);
    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    header[80..84].copy_from_slice(&(GPT_ENTRIES as u32).to_le_bytes());
    header[84..88].copy_from_slice(&(GPT_ENTRY_BYTES as u32).to_le_bytes());
    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32(&header[..92]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    header
}

fn write_gpt(
    image: &Path,
    manifest: &ParsedManifest,
    layouts: &[Layout],
    image_bytes: u64,
) -> Result<(), String> {
    let total_sectors = image_bytes / SECTOR;
    if total_sectors <= GPT_HEAD_SECTORS + GPT_TAIL_SECTORS + 1 {
        return Err(format!(
            "image {} is too small to hold a GPT; refusing",
            image.display()
        ));
    }
    let entries = gpt_entries(layouts);
    let entries_crc = crc32(&entries);
    // TOCTOU guard: re-check parent components, then open
    // with O_NOFOLLOW and fstat the opened fd, so a symlink or
    // resized/replaced image swapped in after preflight is
    // refused instead of written through.
    refuse_symlinked_dir_components(image)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: Linux/Android value; the BSD/macOS
        // value differs. Matches helper.rs's audit-log open.
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        const O_NOFOLLOW: i32 = 0o400000;
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = opts
        .open(image)
        .map_err(|e| format!("image {}: {e}", image.display()))?;
    let md = file
        .metadata()
        .map_err(|e| format!("image {}: {e}", image.display()))?;
    if !md.is_file() {
        return Err(format!(
            "image {} is not a plain regular file; refusing",
            image.display()
        ));
    }
    if md.len() != image_bytes {
        return Err(format!(
            "image {} size changed since preflight ({} != {image_bytes} bytes); refusing",
            image.display(),
            md.len()
        ));
    }
    let mut write_at = |offset: u64, bytes: &[u8]| -> Result<(), String> {
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(bytes))
            .map_err(|e| format!("image {} write at {offset}: {e}", image.display()))
    };
    // Protective MBR: one 0xEE partition spanning the disk.
    let mut mbr = [0u8; SECTOR as usize];
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let span = u32::try_from(total_sectors - 1).unwrap_or(u32::MAX);
    mbr[446 + 12..446 + 16].copy_from_slice(&span.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    write_at(0, &mbr)?;
    // Primary header + entries.
    let primary = gpt_header(
        manifest,
        total_sectors,
        1,
        total_sectors - 1,
        2,
        entries_crc,
    );
    write_at(SECTOR, &primary)?;
    write_at(2 * SECTOR, &entries)?;
    // Backup entries + header.
    let backup_entries_lba = total_sectors - GPT_TAIL_SECTORS;
    write_at(backup_entries_lba * SECTOR, &entries)?;
    let backup = gpt_header(
        manifest,
        total_sectors,
        total_sectors - 1,
        1,
        backup_entries_lba,
        entries_crc,
    );
    write_at((total_sectors - 1) * SECTOR, &backup)?;
    file.sync_all()
        .map_err(|e| format!("image {} sync: {e}", image.display()))?;
    sync_dir_best_effort(image.parent());
    Ok(())
}

/// Best-effort directory fsync (durability of the new dir
/// entry); failures never fail the install.
fn sync_dir_best_effort(dir: Option<&Path>) {
    if let Some(dir) = dir {
        if let Ok(file) = std::fs::File::open(dir) {
            let _ = file.sync_all();
        }
    }
}

/// A contained target-relative path: non-empty, relative, and
/// every `/`-separated component a plain name (no `.`, `..`,
/// empty segment, backslash or control character).
fn contained_relative(relative: &str) -> bool {
    !relative.is_empty()
        && !relative.starts_with('/')
        && !relative.contains('\\')
        && !relative.chars().any(|c| c.is_control())
        && relative
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Refuse if the target root itself, or any existing parent
/// component of `relative` under it, is a symlink or a
/// non-directory. This is the symlink-parent escape guard:
/// `create_dir_all` and file creation must never follow a
/// planted link out of the target root. Checked before and
/// after directory creation, so a component swapped in
/// between is caught on the second pass.
fn check_parent_components(root: &Path, relative: &str) -> Result<(), String> {
    if let Ok(md) = std::fs::symlink_metadata(root) {
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(format!(
                "target root {} is not a plain directory; refusing",
                root.display()
            ));
        }
    }
    let components: Vec<&str> = relative.split('/').collect();
    let mut current = root.to_path_buf();
    for component in &components[..components.len().saturating_sub(1)] {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(format!(
                        "target {} is a symlink or not a directory; refusing to write \
                         through it",
                        current.display()
                    ));
                }
            }
            Err(_) => {} // not created yet; deeper cannot exist
        }
    }
    Ok(())
}

/// Create a directory inside the target root with the
/// symlink-parent guard on both sides of creation, and
/// verify the final component is a plain directory.
fn create_target_dir(root: &Path, relative: &str) -> Result<PathBuf, String> {
    if !contained_relative(relative) {
        return Err(format!(
            "target directory {relative:?} escapes the target root; refusing"
        ));
    }
    check_parent_components(root, relative)?;
    let path = root.join(relative);
    std::fs::create_dir_all(&path).map_err(|e| format!("target {}: {e}", path.display()))?;
    check_parent_components(root, relative)?;
    match std::fs::symlink_metadata(&path) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => Ok(path),
        _ => Err(format!(
            "target {} exists and is not a plain directory; refusing",
            path.display()
        )),
    }
}

fn write_target_file(
    root: &Path,
    relative: &str,
    content: &str,
    mode: u32,
    written: &mut Vec<String>,
) -> Result<(), String> {
    if !contained_relative(relative) {
        return Err(format!(
            "target file {relative:?} escapes the target root; refusing"
        ));
    }
    if content.len() > 1_048_576 || mode & 0o7133 != 0 {
        return Err(format!(
            "target file {relative:?} content/mode ({mode:o}) is outside executor bounds; refusing"
        ));
    }
    let path: PathBuf = root.join(relative);
    // Symlink-parent guard before and after creating parents.
    check_parent_components(root, relative)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("target {}: {e}", parent.display()))?;
    }
    check_parent_components(root, relative)?;
    // Never write through a symlink inside the target tree.
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(format!(
                "target {} exists and is not a plain file; refusing",
                path.display()
            ));
        }
        // A hard link to a file outside the target tree is
        // indistinguishable by path: truncating it would
        // write through to the outside victim.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if md.nlink() != 1 {
                return Err(format!(
                    "target {} has {} hard links; refusing to write through it",
                    path.display(),
                    md.nlink()
                ));
            }
        }
        // Idempotent overwrite (resume re-runs a job whose
        // files may already exist): a file a previous run
        // left read-only (etc/machine-id is 0444) cannot be
        // opened for truncation, so restore owner write
        // first. 0600 is never wider than the modes this
        // executor seals, and the exact mode is re-applied
        // on the fd below before any new content is written.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if md.permissions().mode() & 0o200 == 0 {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("target {} mode: {e}", path.display()))?;
            }
        }
    }
    // Open with the final mode (unix) and O_NOFOLLOW, set the
    // exact mode on the fd, and only then write content, so
    // content never sits at a default or wider mode.
    let mut opts = std::fs::OpenOptions::new();
    // No truncate on open: the fd checks below must pass
    // before any existing content is destroyed.
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        const O_NOFOLLOW: i32 = 0o400000;
        opts.mode(mode).custom_flags(O_NOFOLLOW);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("target {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Re-check on the opened fd: a hard link planted
        // between the path check and the open is caught here
        // before truncation or any content write.
        let md = file
            .metadata()
            .map_err(|e| format!("target {}: {e}", path.display()))?;
        if !md.is_file() || md.nlink() != 1 {
            return Err(format!(
                "target {} is not a single-link plain file; refusing",
                path.display()
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("target {} mode: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    // Seek + truncate only now that the fd is verified, so
    // overwriting a longer previous file leaves no tail.
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.set_len(0))
        .map_err(|e| format!("target {}: {e}", path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("target {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("target {} sync: {e}", path.display()))?;
    sync_dir_best_effort(path.parent());
    if !written.iter().any(|w| w == relative) {
        written.push(relative.to_string());
    }
    Ok(())
}

/// The one symlink the executor will ever create:
/// `etc/localtime` -> `/usr/share/zoneinfo/<timezone>`, with
/// the timezone re-validated here. An already-existing path
/// refuses; it is never silently skipped or replaced. The
/// one exception is resume (`allow_existing_correct`): a
/// re-run unpackfs job finds the symlink its interrupted
/// first run already created, and an existing symlink to
/// exactly the sealed target is the desired end state, so
/// it is accepted as-is. Any other existing path — regular
/// file, or symlink elsewhere — still refuses.
fn write_symlink_entry(
    root: &Path,
    base: &str,
    timezone: &str,
    allow_existing_correct: bool,
    written: &mut Vec<String>,
) -> Result<(), String> {
    if base != "etc/localtime" {
        return Err(format!(
            "symlink entry {base:?} is not etc/localtime; refusing"
        ));
    }
    if !valid_timezone(timezone) {
        return Err(format!(
            "symlink target timezone {timezone:?} is invalid; refusing"
        ));
    }
    create_target_dir(root, "etc")?;
    let link = root.join(base);
    if std::fs::symlink_metadata(&link).is_ok() {
        #[cfg(unix)]
        if allow_existing_correct
            && std::fs::read_link(&link)
                .is_ok_and(|target| target == Path::new(&format!("/usr/share/zoneinfo/{timezone}")))
        {
            if !written.iter().any(|w| w == base) {
                written.push(base.to_string());
            }
            return Ok(());
        }
        return Err(format!(
            "target {} already exists; refusing to replace it with a symlink",
            link.display()
        ));
    }
    #[cfg(unix)]
    {
        let target = format!("/usr/share/zoneinfo/{timezone}");
        std::os::unix::fs::symlink(&target, &link)
            .map_err(|e| format!("target {}: {e}", link.display()))?;
    }
    #[cfg(not(unix))]
    write_target_file(root, base, &format!("{timezone}\n"), 0o644, written)?;
    sync_dir_best_effort(link.parent());
    if !written.iter().any(|w| w == base) {
        written.push(base.to_string());
    }
    Ok(())
}

fn parse_mode(text: &str) -> u32 {
    // "0000" is a real mode (no permissions), not a fallback.
    u32::from_str_radix(text, 8).unwrap_or(0o644)
}

/// Jobs a sandbox run must contain to call itself a success:
/// the always-present set the plan builder emits (model.rs
/// `plan()`), i.e. the helper's required core plus every
/// config job. `luks` and `persistence` are conditional and
/// not required (luks is refused outright above).
const REQUIRED_SANDBOX_JOBS: &[&str] = &[
    "partition",
    "mount",
    "unpackfs",
    "machineid",
    "fstab",
    "locale",
    "keyboard",
    "users",
    "displaymanager",
    "grub",
    "umount",
];

/// Paths the executor itself generates in the target tree.
/// File entries may coincide with a generated *file* (the
/// config job overwrites the materialised placeholder), but
/// may not be an ancestor of one, a descendant of one, or
/// equal to a generated *directory*.
fn generated_paths(manifest: &ParsedManifest) -> (Vec<String>, Vec<String>) {
    let files = [
        "etc/passwd",
        "etc/shadow",
        "etc/group",
        "etc/hostname",
        "etc/hosts",
        "etc/timezone",
        "etc/locale.conf",
        "etc/vconsole.conf",
        "etc/default/keyboard",
        "etc/fstab",
        "etc/machine-id",
        "etc/localtime",
        "etc/crabby/user-groups.conf",
        "etc/crabby/displaymanager.conf",
        "etc/crabby/persistence.conf",
        "etc/crabby/install-secrets.conf",
        "etc/crypttab",
        "etc/cryptsetup-initramfs/conf-hook",
        "boot/grub/grub.cfg",
        "var/lib/crabby/install-manifest.txt",
    ]
    .iter()
    .map(|f| f.to_string())
    .collect();
    let mut dirs: Vec<String> = [
        "etc",
        "etc/crabby",
        "etc/cryptsetup-initramfs",
        "usr/bin",
        "var/lib/crabby",
        "home",
        "boot/grub",
    ]
    .iter()
    .map(|d| d.to_string())
    .collect();
    dirs.push(format!("home/{}", manifest.username));
    for partition in &manifest.partitions {
        if let Some(mount) = partition.mount.strip_prefix('/') {
            if contained_relative(mount) {
                dirs.push(mount.to_string());
            }
        }
    }
    (files, dirs)
}

/// Sealed mode for a bundle file the executor writes real
/// content into, else the generator's 0644.
fn sealed_file_mode(manifest: &ParsedManifest, path: &str) -> u32 {
    manifest
        .files
        .iter()
        .find(|f| f.path == path)
        .map(|f| parse_mode(&f.mode))
        .unwrap_or(0o644)
}

/// `etc/crabby/install-secrets.conf` content, mirroring
/// `configgen::user_files`: presence rules only, never
/// secret values.
fn install_secrets_conf(manifest: &ParsedManifest) -> String {
    format!(
        "# Generated plan text (dry run); presence rules only, never secret values\n\
         user_password=required-at-execute-fd\n\
         luks_passphrase={}\n\
         password_hashing=sha512-crypt-$6$-helper-at-execute\n\
         shadow_marker={PASSWORD_PENDING_MARKER}\n",
        if manifest.encrypt_root {
            "required-at-execute-fd"
        } else {
            "forbidden-unencrypted-plan"
        }
    )
}

/// Partition number from a device node (`/dev/nvme0n1p2` ->
/// 2), for the configgen placeholder UUID below.
fn device_partition_number(device: &str) -> u32 {
    let base = device.rsplit('/').next().unwrap_or(device);
    let digits: String = base
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    digits.parse().unwrap_or(0)
}

/// `etc/crypttab` content for an encrypting plan, mirroring
/// `configgen::crypttab` (Debian form, placeholder container
/// UUID the real backend replaces after `cryptsetup
/// luksFormat`; no key file, passphrase at boot). `None`
/// unencrypted. Wired into the fstab job, but unreachable in
/// a successful sandbox run today: LUKS execution refuses in
/// preflight before anything is written.
fn crypttab_conf(manifest: &ParsedManifest) -> Option<String> {
    if !manifest.encrypt_root {
        return None;
    }
    let root = manifest.partitions.iter().find(|p| p.mount == "/")?;
    Some(format!(
        "# /etc/crypttab - generated plan text (dry run); placeholder container UUID\n\
         {LUKS_MAPPER_NAME} UUID=00000000-0000-4000-8000-{:012} none luks\n",
        device_partition_number(&root.device)
    ))
}

/// `etc/cryptsetup-initramfs/conf-hook` content, mirroring
/// `configgen::cryptsetup_initramfs_conf_hook`. `None`
/// unencrypted; same LUKS-refusal reachability as crypttab.
fn cryptsetup_conf_hook(manifest: &ParsedManifest) -> Option<String> {
    if !manifest.encrypt_root {
        return None;
    }
    Some(
        "# /etc/cryptsetup-initramfs/conf-hook - generated plan text (dry run)\n\
         # Force cryptsetup + the crypttab entry into the initramfs.\n\
         CRYPTSETUP=y\n"
            .into(),
    )
}

/// Defense-in-depth manifest preflight, run before anything
/// is written even though helper.rs already validated the
/// sealed manifest: field allowlists, job completeness/order,
/// and file-entry conflicts/modes. Any failure refuses the
/// whole run with the target and image untouched.
fn preflight_manifest(manifest: &ParsedManifest, refusals: &mut Vec<Refusal>) {
    // Field validation via helper.rs's own validators.
    let fields: [(&str, &str, fn(&str) -> bool); 5] = [
        ("username", &manifest.username, valid_username),
        ("hostname", &manifest.hostname, valid_hostname),
        ("timezone", &manifest.timezone, valid_timezone),
        ("locale", &manifest.locale, valid_locale),
        ("keyboard", &manifest.keyboard, valid_keyboard),
    ];
    for (name, value, valid) in fields {
        if !valid(value) {
            refusals.push(refusal(
                match name {
                    "username" => "username-invalid",
                    "hostname" => "hostname-invalid",
                    "timezone" => "timezone-invalid",
                    "locale" => "locale-invalid",
                    _ => "keyboard-invalid",
                },
                format!("{name} {value:?} fails helper validation; refusing whole run"),
            ));
        }
    }
    if manifest.disk_size_gib == 0 {
        refusals.push(refusal(
            "disk-size-invalid",
            "sealed disk_size_gib is zero; refusing".into(),
        ));
    }
    // Count caps first: a hand-built manifest must not make
    // preflight (or execution) allocate unbounded refusals,
    // files, or GPT entries.
    if manifest.partitions.len() > 128
        || manifest.files.len() > 512
        || manifest.jobs.len() > JOB_TABLE.len()
        || manifest.warnings.len() > 64
    {
        refusals.push(refusal(
            "manifest-oversized-plan",
            "plan exceeds the executor's partition/file/job/warning caps".into(),
        ));
        return;
    }
    // Scalar shape the executor interpolates or trusts:
    // mode/bootloader/digest/device/serial spellings and the
    // boot-medium flag. A mutated ParsedManifest that never
    // went through parse_manifest gets no free pass here.
    if !matches!(
        manifest.mode.as_str(),
        "erase-disk" | "alongside" | "manual"
    ) {
        refusals.push(refusal(
            "manifest-mode",
            format!("unknown partition mode {:?}", manifest.mode),
        ));
    }
    if !valid_bootloader(&manifest.bootloader) {
        refusals.push(refusal(
            "manifest-bootloader",
            format!(
                "bootloader {:?} is not a known bootloader label",
                manifest.bootloader
            ),
        ));
    }
    if manifest.digest_hex.len() != 64
        || !manifest
            .digest_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        refusals.push(refusal(
            "manifest-digest",
            "sealed digest is not 64 lowercase hex characters".into(),
        ));
    }
    if !valid_disk_device(&manifest.disk_device) {
        refusals.push(refusal(
            "manifest-target",
            format!(
                "disk_device {:?} is not a plain /dev node",
                manifest.disk_device
            ),
        ));
    }
    if manifest.disk_model.is_empty()
        || manifest.disk_model.chars().count() > 128
        || manifest.disk_model.chars().any(|c| c.is_control())
    {
        refusals.push(refusal(
            "manifest-disk-model",
            "disk_model is empty, over-long, or contains control characters".into(),
        ));
    }
    if !manifest.disk_serial.is_empty() && !valid_disk_serial(&manifest.disk_serial) {
        refusals.push(refusal(
            "manifest-disk-serial",
            "disk_serial is not in probe-normalised form".into(),
        ));
    }
    if manifest.disk_is_boot_medium {
        refusals.push(refusal(
            "boot-medium",
            format!(
                "{:?} is marked as the live boot medium",
                manifest.disk_device
            ),
        ));
    }
    if manifest.disk_size_gib < 16 {
        refusals.push(refusal(
            "disk-too-small",
            format!(
                "target is {} GiB, below the 16 GiB floor",
                manifest.disk_size_gib
            ),
        ));
    }
    // Partitions: mount/fs/role allowlists, root present, no
    // duplicate mounts.
    let mut mounts: BTreeSet<&str> = BTreeSet::new();
    let mut devices: BTreeSet<&str> = BTreeSet::new();
    let disk_mib = u64::from(manifest.disk_size_gib).saturating_mul(1024);
    let mut total_mib: u64 = 0;
    for (index, partition) in manifest.partitions.iter().enumerate() {
        if !valid_mount(&partition.mount) {
            refusals.push(refusal(
                "partition-mount-invalid",
                format!(
                    "partition {} mount {:?} fails helper validation",
                    index + 1,
                    partition.mount
                ),
            ));
        }
        if !valid_fs(&partition.fs) {
            refusals.push(refusal(
                "partition-fs-invalid",
                format!(
                    "partition {} fs {:?} fails helper validation",
                    index + 1,
                    partition.fs
                ),
            ));
        }
        if !valid_role(&partition.role) {
            refusals.push(refusal(
                "partition-role-invalid",
                format!(
                    "partition {} role {:?} fails helper validation",
                    index + 1,
                    partition.role
                ),
            ));
        }
        if !mounts.insert(partition.mount.as_str()) {
            refusals.push(refusal(
                "partition-duplicate-mount",
                format!("mount {:?} appears twice in the layout", partition.mount),
            ));
        }
        if !devices.insert(partition.device.as_str()) {
            refusals.push(refusal(
                "partition-duplicate-device",
                format!("device {:?} appears twice in the layout", partition.device),
            ));
        }
        if partition_number(&manifest.disk_device, &partition.device).is_none() {
            refusals.push(refusal(
                "partition-device-unbound",
                format!(
                    "partition device {:?} is not a partition node of target {:?}",
                    partition.device, manifest.disk_device
                ),
            ));
        }
        // Mount/fs/role agreement and minimum sizes, mirroring
        // helper.rs: fstab/GPT generation below trusts these
        // fields, so a conflicting triple must refuse here.
        let inconsistent = (partition.role == "esp") != (partition.mount == "/boot/efi")
            || (partition.role == "swap") != (partition.mount == "swap")
            || (partition.role == "bios_grub") != (partition.mount == "bios_grub")
            || (partition.role == "home") != (partition.mount == "/home")
            || (partition.role == "luks" && (partition.mount != "/" || !manifest.encrypt_root))
            || (partition.mount == "/"
                && partition.role
                    != if manifest.encrypt_root {
                        "luks"
                    } else {
                        "root"
                    })
            || (partition.mount == "/boot/efi"
                && !matches!(partition.fs.as_str(), "fat32" | "vfat"))
            || (partition.mount == "swap" && partition.fs != "swap")
            || (partition.mount == "/home"
                && !matches!(partition.fs.as_str(), "ext4" | "btrfs" | "xfs"))
            || (partition.mount == "/" && !matches!(partition.fs.as_str(), "ext4" | "btrfs"));
        if inconsistent {
            refusals.push(refusal(
                "partition-inconsistent",
                format!(
                    "partition {} mount {:?} fs {:?} role {:?} do not agree",
                    index + 1,
                    partition.mount,
                    partition.fs,
                    partition.role
                ),
            ));
        }
        let min_mib: u64 = match partition.mount.as_str() {
            "/" => 16 * 1024,
            "/boot/efi" => 256,
            "/home" => 1024,
            "swap" => 256,
            _ => 1,
        };
        if partition.size_mib < min_mib || partition.size_mib > disk_mib {
            refusals.push(refusal(
                "partition-geometry",
                format!(
                    "partition {} ({}) size {} MiB is below the {min_mib} MiB minimum or beyond the sealed disk",
                    index + 1,
                    partition.mount,
                    partition.size_mib
                ),
            ));
        }
        total_mib = total_mib.saturating_add(partition.size_mib);
        if let Some(start) = partition.start_mib {
            // Known geometry must fit the sealed disk (the
            // sandbox image may be larger; the plan may not
            // grow into the extra space), clear of GPT
            // head/tail reserves.
            let end = start.saturating_add(partition.size_mib);
            if start < 1 || end > disk_mib.saturating_sub(1) {
                refusals.push(refusal(
                    "partition-geometry",
                    format!(
                        "partition {} spans {start}..{end} MiB, outside the sealed disk's usable range",
                        index + 1
                    ),
                ));
            }
        }
        // Format rules, mirroring helper.rs/model.rs: root
        // and swap are always formatted (mkswap for swap),
        // a new /home is formatted but a manual existing
        // /home is formatted only when the user chose it
        // (either value is a valid plan here), a new ESP is
        // formatted but an existing ESP never is, and
        // bios_grub (EF02, no filesystem) never is.
        let existing = partition.start_mib.is_none();
        let required_format: Option<bool> = match partition.mount.as_str() {
            "bios_grub" => Some(false),
            "/" | "swap" => Some(true),
            "/home" if !existing => Some(true),
            // Formatted only when erase mode creates it; a
            // known offset in alongside/manual does not make
            // a shared ESP reformattable.
            "/boot/efi" => Some(manifest.mode == "erase-disk"),
            _ => None,
        };
        if let Some(required) = required_format {
            if partition.format != required {
                refusals.push(refusal(
                    "partition-format",
                    format!(
                        "partition {} ({}) format={} but the plan rules require \
                         format={required}; refusing",
                        index + 1,
                        partition.mount,
                        partition.format
                    ),
                ));
            }
        }
        if partition.mount == "bios_grub" && partition.fs != "none" {
            refusals.push(refusal(
                "partition-format",
                format!(
                    "bios_grub partition {} filesystem {:?} is not none; \
                     EF02 carries no filesystem",
                    index + 1,
                    partition.fs
                ),
            ));
        }
        if existing {
            // Existing partitions: erase mode creates every
            // partition so it never names one; formatting an
            // existing partition is only the manual root /
            // home (user's choice) / swap, or the alongside
            // new swap. ESP/bios_grub never (above).
            if manifest.mode == "erase-disk" {
                refusals.push(refusal(
                    "partition-geometry",
                    format!(
                        "erase-disk partition {} ({}) claims to be existing; \
                         erase mode creates every partition",
                        index + 1,
                        partition.mount
                    ),
                ));
            }
            let format_allowed = (manifest.mode == "manual"
                && matches!(partition.mount.as_str(), "/" | "/home" | "swap"))
                || (manifest.mode == "alongside" && partition.mount == "swap");
            if partition.format && !format_allowed {
                refusals.push(refusal(
                    "partition-existing-format",
                    format!(
                        "existing partition {} (mount {:?}) may not be formatted \
                         in {:?} mode",
                        index + 1,
                        partition.mount,
                        manifest.mode
                    ),
                ));
            }
        }
    }
    // LUKS boot files and the two-secret protocol file are
    // part of the sealed bundle: present iff they apply
    // (mirrors helper.rs), so the executor never materialises
    // a tree missing its crypttab/conf-hook/install-secrets.
    for (path, needed, what) in [
        ("etc/crypttab", manifest.encrypt_root, "LUKS crypttab"),
        (
            "etc/cryptsetup-initramfs/conf-hook",
            manifest.encrypt_root,
            "cryptsetup-initramfs conf-hook",
        ),
        (
            "etc/crabby/install-secrets.conf",
            true,
            "two-secret protocol file",
        ),
    ] {
        let present = manifest.files.iter().any(|f| f.path == path);
        if needed && !present {
            refusals.push(refusal(
                "plan-inconsistent",
                format!("plan is missing {path} ({what})"),
            ));
        }
        if !needed && present {
            refusals.push(refusal(
                "plan-inconsistent",
                format!("unencrypted plan carries {path} ({what})"),
            ));
        }
    }
    if !mounts.contains("/") {
        refusals.push(refusal(
            "partition-no-root",
            "layout has no root (/) partition".into(),
        ));
    }
    if total_mib > disk_mib {
        refusals.push(refusal(
            "partition-geometry",
            format!(
                "partitions total {total_mib} MiB, beyond the sealed {} GiB disk",
                manifest.disk_size_gib
            ),
        ));
    }
    // Firmware/bootloader agreement (helper.rs mirrors this):
    // UEFI needs an ESP and no bios_grub; BIOS the reverse.
    if manifest.bootloader.contains("UEFI")
        && (!mounts.contains("/boot/efi") || mounts.contains("bios_grub"))
    {
        refusals.push(refusal(
            "plan-inconsistent",
            "UEFI bootloader but the layout has no ESP or contains bios_grub".into(),
        ));
    }
    if manifest.bootloader.contains("BIOS")
        && (!mounts.contains("bios_grub") || mounts.contains("/boot/efi"))
    {
        refusals.push(refusal(
            "plan-inconsistent",
            "BIOS bootloader but the layout has no bios_grub or contains an ESP".into(),
        ));
    }
    // Jobs: allowlisted, in helper table order (so no
    // duplicates and config jobs cannot run before unpackfs),
    // and complete.
    let mut last_rank: Option<usize> = None;
    for job in &manifest.jobs {
        match JOB_TABLE.iter().position(|(name, _)| *name == job.module) {
            None => refusals.push(refusal(
                "job-not-allowlisted",
                format!("job module {:?} is not in the helper allowlist", job.module),
            )),
            Some(rank) => {
                if JOB_TABLE[rank].1 != job.destructive {
                    refusals.push(refusal(
                        "job-destructive-flag",
                        format!(
                            "job {:?} declares destructive={} but the helper table says {}",
                            job.module, job.destructive, JOB_TABLE[rank].1
                        ),
                    ));
                }
                if !(1..=100).contains(&job.weight) {
                    refusals.push(refusal(
                        "job-weight",
                        format!(
                            "job {:?} weight {} is outside 1..=100",
                            job.module, job.weight
                        ),
                    ));
                }
                if job.title.chars().count() > 128 || job.title.chars().any(|c| c.is_control()) {
                    refusals.push(refusal(
                        "job-title",
                        format!(
                            "job {:?} title is over-long or contains controls",
                            job.module
                        ),
                    ));
                }
                if last_rank.is_some_and(|last| rank <= last) {
                    refusals.push(refusal(
                        "job-order",
                        format!("job {} is out of allowlist order or duplicated", job.module),
                    ));
                }
                last_rank = Some(rank);
            }
        }
    }
    let missing: Vec<&str> = REQUIRED_SANDBOX_JOBS
        .iter()
        .copied()
        .filter(|required| !manifest.jobs.iter().any(|j| j.module == *required))
        .collect();
    if !missing.is_empty() {
        refusals.push(refusal(
            "job-missing",
            format!(
                "sandbox execution requires the full config job set; missing: {}",
                missing.join(", ")
            ),
        ));
    }
    let destructive = manifest.jobs.iter().filter(|j| j.destructive).count();
    if destructive != manifest.destructive_jobs {
        refusals.push(refusal(
            "destructive-count",
            format!(
                "manifest seals destructive_jobs={} but lists {destructive} destructive jobs",
                manifest.destructive_jobs
            ),
        ));
    }
    // Admin/autologin file presence iff the flags say so
    // (helper.rs mirrors this at parse time).
    {
        let has_file = |path: &str| manifest.files.iter().any(|f| f.path == path);
        let sudoers = format!("etc/sudoers.d/{}", manifest.username);
        if manifest.admin != has_file(&sudoers) {
            refusals.push(refusal(
                "plan-inconsistent",
                "admin flag and sudoers drop-in presence disagree".into(),
            ));
        }
        if manifest.autologin != has_file("etc/lightdm/lightdm.conf.d/50-crabby-autologin.conf") {
            refusals.push(refusal(
                "plan-inconsistent",
                "autologin flag and lightdm drop-in presence disagree".into(),
            ));
        }
        for required in [
            "etc/fstab",
            "etc/passwd (append)",
            "etc/group (append)",
            "etc/shadow (append)",
            "etc/hostname",
            "etc/locale.conf",
            "etc/timezone",
        ] {
            if !has_file(required) {
                refusals.push(refusal(
                    "plan-inconsistent",
                    format!("plan is missing {required}"),
                ));
            }
        }
    }
    // File entries: containment, modes, the one allowed
    // symlink, and conflicts among themselves and against
    // executor-generated paths — all before any write, so a
    // conflicting entry cannot leave a partial tree.
    let (generated_files, generated_dirs) = generated_paths(manifest);
    let mut bases: BTreeSet<String> = BTreeSet::new();
    for file in &manifest.files {
        let (base, is_symlink) = match file.path.strip_suffix(" (symlink)") {
            Some(base) => (base, true),
            None => (
                file.path.strip_suffix(" (append)").unwrap_or(&file.path),
                false,
            ),
        };
        if !contained_relative(base) {
            refusals.push(refusal(
                "file-path-escape",
                format!(
                    "generated file path {:?} escapes the target root",
                    file.path
                ),
            ));
            continue;
        }
        if is_symlink && base != "etc/localtime" {
            refusals.push(refusal(
                "file-symlink-not-allowed",
                format!(
                    "symlink entry {:?}: only etc/localtime may be a symlink",
                    file.path
                ),
            ));
        }
        // Append/sensitive discipline mirroring helper.rs:
        // appends only to account files; no ssh/sudoers paths
        // beyond the admin user's exact 0440 drop-in.
        let is_append = file.path.ends_with(" (append)");
        if is_append && !matches!(base, "etc/passwd" | "etc/group" | "etc/shadow") {
            refusals.push(refusal(
                "file-append-target",
                format!("generated file {:?} may not be an append entry", file.path),
            ));
        }
        let sudoers_dropin = manifest.admin
            && base
                .strip_prefix("etc/sudoers.d/")
                .is_some_and(|name| name == manifest.username)
            && file.mode == "0440";
        if base == "etc/sudoers"
            || base.starts_with("etc/sudoers/")
            || (base == "etc/sudoers.d" || base.starts_with("etc/sudoers.d/")) && !sudoers_dropin
            || base.split('/').any(|c| c == ".ssh")
        {
            refusals.push(refusal(
                "file-sensitive-path",
                format!("generated file {:?} names a sensitive path", file.path),
            ));
        }
        if file.sha256_hex.len() != 64
            || !file
                .sha256_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || file.bytes > 1_048_576
        {
            refusals.push(refusal(
                "file-hash",
                format!(
                    "generated file {:?} has a malformed sha256 or oversized byte count",
                    file.path
                ),
            ));
        }
        // Mode: exactly four octal digits; no setuid/setgid/
        // sticky bits and no world-writable files. The
        // etc/localtime symlink entry seals the conventional
        // 0777, which is never applied to anything (symlink
        // modes are not settable), so it is exempt from the
        // special/world-writable refusal but not the format.
        let mode_ok = file.mode.len() == 4 && file.mode.bytes().all(|b| (b'0'..=b'7').contains(&b));
        if !mode_ok {
            refusals.push(refusal(
                "file-mode",
                format!(
                    "generated file {:?} has non-octal mode {:?}",
                    file.path, file.mode
                ),
            ));
        } else if !is_symlink {
            let mode = parse_mode(&file.mode);
            if mode & 0o7000 != 0 || mode & 0o022 != 0 || mode & 0o111 != 0 {
                refusals.push(refusal(
                    "file-mode",
                    format!(
                        "generated file {:?} mode {:?} has special bits, is \
                         group/world-writable, or is executable; refusing",
                        file.path, file.mode
                    ),
                ));
            }
            if base == "etc/shadow" && mode & !0o640 != 0 {
                refusals.push(refusal(
                    "file-mode",
                    format!(
                        "etc/shadow mode {:?} is more permissive than 0640",
                        file.mode
                    ),
                ));
            }
        }
        if !bases.insert(base.to_string()) {
            refusals.push(refusal(
                "file-conflict",
                format!("generated file {base:?} appears twice"),
            ));
        }
        // Ancestor conflicts: entry a vs a/b, and entries
        // under a generated file.
        let components: Vec<&str> = base.split('/').collect();
        for depth in 1..components.len() {
            let ancestor = components[..depth].join("/");
            if bases.contains(&ancestor) {
                refusals.push(refusal(
                    "file-conflict",
                    format!("generated file {base:?} is under file entry {ancestor:?}"),
                ));
            }
            if generated_files.iter().any(|g| g == &ancestor) {
                refusals.push(refusal(
                    "file-conflict",
                    format!(
                        "generated file {base:?} is under executor-generated \
                         file {ancestor:?}"
                    ),
                ));
            }
        }
        // Descendant conflicts: this entry (above all a
        // symlink entry) as ancestor of a generated path, or
        // equal to a generated directory.
        let prefix = format!("{base}/");
        for generated in generated_files.iter().chain(generated_dirs.iter()) {
            if generated.starts_with(&prefix) {
                refusals.push(refusal(
                    "file-conflict",
                    format!(
                        "generated file {base:?} is an ancestor of \
                         executor-generated path {generated:?}"
                    ),
                ));
                break;
            }
        }
        if generated_dirs.iter().any(|d| d == base) {
            refusals.push(refusal(
                "file-conflict",
                format!(
                    "generated file {base:?} collides with an executor-generated \
                     directory"
                ),
            ));
        }
    }
    // Pairwise entry ancestor check in the other direction:
    // an entry listed after its descendant (a/b before a).
    for base in &bases {
        let prefix = format!("{base}/");
        if bases.iter().any(|other| other.starts_with(&prefix)) {
            refusals.push(refusal(
                "file-conflict",
                format!("generated file {base:?} is an ancestor of another file entry"),
            ));
        }
    }
}

/// Preflight every refusal before anything is written, then
/// run the manifest jobs in order against the image file and
/// target root. `machine_id_hex` is caller-drawn entropy
/// (32 lowercase hex chars); the executor never invents it.
/// `user_password` is the fd-transported secret; it is
/// hashed (SHA-512-crypt, fresh random salt) after
/// preflight and before any write, and only the hash
/// reaches the target tree.
pub fn execute_sandbox(
    manifest: &ParsedManifest,
    image: &Path,
    target_root: &Path,
    machine_id_hex: &str,
    user_password: &Secret,
) -> Result<SandboxOutcome, Vec<Refusal>> {
    execute_sandbox_inner(
        manifest,
        image,
        target_root,
        machine_id_hex,
        user_password,
        None,
        &mut None,
        None,
    )
}

/// A journal approved for resume by
/// [`execute_sandbox_resume`]'s identity and classifier
/// gates, handed to the shared executor: the loaded journal
/// (not yet transitioned — [`InstallJournal::resume`] runs
/// inside, after preflight, so a preflight refusal leaves
/// the journal byte-identical) and the classifier's resume
/// point.
struct ResumeState {
    journal: InstallJournal,
    from_job: usize,
}

/// Mark a successfully executed journaled/resumed run
/// `Completed` in the journal. A failure here is reported
/// as such: the install finished, the journal still shows
/// it in progress.
fn finish_journaled(
    outcome: SandboxOutcome,
    journal: Option<InstallJournal>,
    journal_path: &Path,
) -> Result<SandboxOutcome, Vec<Refusal>> {
    if let Some(mut journal) = journal {
        journal
            .complete()
            .and_then(|()| journal.save(journal_path))
            .map_err(|e| {
                vec![refusal(
                    "journal-write-failed",
                    format!(
                        "sandbox execution completed but the recovery journal {} \
                         could not be marked completed ({e}); the journal still \
                         shows the run in progress",
                        journal_path.display()
                    ),
                )]
            })?;
    }
    Ok(outcome)
}

/// [`execute_sandbox`] with the interrupted-install recovery
/// journal written as the run progresses: created (validated,
/// dispatched) after preflight passes and before any write,
/// then saved atomically at every job start/done/failure and
/// at completion. A pre-existing journal is never overwritten
/// or deleted — it is recovery evidence — so its presence
/// refuses with the classifier's verdict for this manifest.
/// A journal save failure mid-run fails the run rather than
/// continuing unjournaled. Sandbox form only; real execution
/// stays gate-refused.
pub fn execute_sandbox_journaled(
    manifest: &ParsedManifest,
    image: &Path,
    target_root: &Path,
    machine_id_hex: &str,
    user_password: &Secret,
    journal_path: &Path,
) -> Result<SandboxOutcome, Vec<Refusal>> {
    // The journal is recovery evidence beside the install,
    // never inside the target tree or the image itself:
    // aliasing either would corrupt the tree/image or make
    // the fresh-target emptiness check fail after creation.
    if journal_path == image || journal_path.starts_with(target_root) {
        return Err(vec![refusal(
            "journal-path-alias",
            format!(
                "recovery journal {} aliases the image or lies inside the target root {}; refusing",
                journal_path.display(),
                target_root.display()
            ),
        )]);
    }
    if std::fs::symlink_metadata(journal_path).is_ok() {
        return Err(vec![match InstallJournal::load(journal_path) {
            Ok(existing) => {
                let verdict = classify(
                    &existing,
                    &RecoveryFacts {
                        manifest_digest: Some(manifest.digest_hex.clone()),
                        disk_serial: if manifest.disk_serial.is_empty() {
                            None
                        } else {
                            Some(manifest.disk_serial.clone())
                        },
                        target_present: true,
                        target_ambiguous: false,
                    },
                );
                refusal(
                    "journal-exists",
                    format!(
                        "recovery journal {} already exists ({}); refusing to                          overwrite recovery evidence — inspect it with                          --journal-status and remove it explicitly to start afresh",
                        journal_path.display(),
                        verdict_summary(&verdict)
                    ),
                )
            }
            Err(e) => refusal(
                "journal-unreadable",
                format!(
                    "recovery journal {} exists but cannot be read exactly ({e});                      refusing to overwrite it",
                    journal_path.display()
                ),
            ),
        }]);
    }
    let mut journal: Option<InstallJournal> = None;
    let outcome = execute_sandbox_inner(
        manifest,
        image,
        target_root,
        machine_id_hex,
        user_password,
        Some(journal_path),
        &mut journal,
        None,
    )?;
    finish_journaled(outcome, journal, journal_path)
}

/// Resume an interrupted journaled sandbox install from its
/// recovery journal. The journal must exist and load
/// exactly, must be bound to this manifest (sealed digest,
/// disk serial and job module sequence all equal), and the
/// classifier must return
/// [`RecoveryVerdict::Resume`] — anything else refuses
/// before anything is written, with the journal left
/// byte-identical. Execution then reuses the journaled
/// executor: the same preflight, except the target root may
/// hold the partial tree the interrupted run wrote; jobs
/// the journal records `Done` are skipped entirely (no
/// events, no journal transitions); the interrupted job
/// re-runs from its start, overwriting its own partial
/// output idempotently; and the deferred partition/GPT job
/// runs last only if it is not already `Done` — a `Done`
/// partition means the GPT was already written and is never
/// rewritten. The journal is transitioned with
/// [`InstallJournal::resume`] and saved after preflight and
/// before any write, then at every job start/done/failure
/// and at completion, exactly as a fresh journaled run.
/// Sandbox form only; real execution stays gate-refused.
pub fn execute_sandbox_resume(
    manifest: &ParsedManifest,
    image: &Path,
    target_root: &Path,
    machine_id_hex: &str,
    user_password: &Secret,
    journal_path: &Path,
) -> Result<SandboxOutcome, Vec<Refusal>> {
    if journal_path == image || journal_path.starts_with(target_root) {
        return Err(vec![refusal(
            "journal-path-alias",
            format!(
                "recovery journal {} aliases the image or lies inside the target root {}; refusing",
                journal_path.display(),
                target_root.display()
            ),
        )]);
    }
    // The journal must exist and load exactly; either way
    // nothing is written and the journal is untouched.
    match std::fs::symlink_metadata(journal_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(vec![refusal(
                "journal-missing",
                format!(
                    "recovery journal {} does not exist; there is no interrupted \
                     install to resume",
                    journal_path.display()
                ),
            )]);
        }
        Err(e) => {
            return Err(vec![refusal(
                "journal-unreadable",
                format!(
                    "recovery journal {} cannot be inspected ({e}); refusing to resume",
                    journal_path.display()
                ),
            )]);
        }
    }
    let journal = InstallJournal::load(journal_path).map_err(|e| {
        vec![refusal(
            "journal-unreadable",
            format!(
                "recovery journal {} cannot be read exactly ({e}); refusing to \
                 resume and leaving it untouched",
                journal_path.display()
            ),
        )]
    })?;
    let facts = RecoveryFacts {
        manifest_digest: Some(manifest.digest_hex.clone()),
        disk_serial: if manifest.disk_serial.is_empty() {
            None
        } else {
            Some(manifest.disk_serial.clone())
        },
        target_present: true,
        target_ambiguous: false,
    };
    let verdict = classify(&journal, &facts);
    // Identity binding: this journal must record this exact
    // manifest — digest, disk serial (empty == empty is the
    // unprobed case) and the job module sequence. The
    // classifier already covers digest and a sealed serial;
    // the sequence and an unsealed-serial mismatch are
    // checked here so a journal for a different plan can
    // never steer this manifest's execution.
    let journal_modules: Vec<&str> = journal.jobs.iter().map(|j| j.module.as_str()).collect();
    let manifest_modules: Vec<&str> = manifest.jobs.iter().map(|j| j.module.as_str()).collect();
    let identity_mismatch = if journal.manifest_digest != manifest.digest_hex {
        Some("manifest digest")
    } else if journal.disk_serial != manifest.disk_serial {
        Some("disk serial")
    } else if journal_modules != manifest_modules {
        Some("job module sequence")
    } else {
        None
    };
    if let Some(field) = identity_mismatch {
        // Include the classifier's summary where it speaks
        // to the mismatch (digest / sealed serial); for a
        // module-sequence mismatch the classifier has no
        // view, so naming the field is the whole story.
        let summary = if matches!(verdict, RecoveryVerdict::IdentityMismatch { .. }) {
            format!(" ({})", verdict_summary(&verdict))
        } else {
            String::new()
        };
        return Err(vec![refusal(
            "journal-identity-mismatch",
            format!(
                "recovery journal {} does not belong to this manifest: {field} \
                 differs{summary}; refusing to resume, nothing written",
                journal_path.display()
            ),
        )]);
    }
    let from_job = match verdict {
        RecoveryVerdict::Resume { from_job } => from_job,
        other => {
            return Err(vec![refusal(
                "journal-not-resumable",
                format!(
                    "recovery journal {} is not resumable: {}; refusing, nothing \
                     written and the journal is untouched",
                    journal_path.display(),
                    verdict_summary(&other)
                ),
            )]);
        }
    };
    // The classifier advises; the journal transition is the
    // authority on whether the recorded state can actually
    // continue (e.g. a Dispatched journal classifies as
    // Resume{0} but never started a job, and inconsistent
    // job order must not execute). Trial it on a clone so a
    // refusal here still leaves the journal byte-identical.
    if let Err(e) = journal.clone().resume() {
        return Err(vec![refusal(
            "journal-not-resumable",
            format!(
                "recovery journal {} is not resumable: {} ({e}); refusing, \
                 nothing written and the journal is untouched",
                journal_path.display(),
                verdict_summary(&verdict)
            ),
        )]);
    }
    let mut journal_out: Option<InstallJournal> = None;
    let outcome = execute_sandbox_inner(
        manifest,
        image,
        target_root,
        machine_id_hex,
        user_password,
        Some(journal_path),
        &mut journal_out,
        Some(ResumeState { journal, from_job }),
    )?;
    finish_journaled(outcome, journal_out, journal_path)
}

fn execute_sandbox_inner(
    manifest: &ParsedManifest,
    image: &Path,
    target_root: &Path,
    machine_id_hex: &str,
    user_password: &Secret,
    journal_path: Option<&Path>,
    journal_out: &mut Option<InstallJournal>,
    resume: Option<ResumeState>,
) -> Result<SandboxOutcome, Vec<Refusal>> {
    let resuming = resume.is_some();
    let mut refusals = Vec::new();
    // LUKS cannot be faked: refuse before touching anything.
    if manifest.encrypt_root || manifest.jobs.iter().any(|j| j.module == "luks") {
        refusals.push(refusal(
            "luks-unavailable",
            "manifest requests LUKS but this build has no cryptsetup execution path; \
             refusing rather than writing an unencrypted root that looks encrypted"
                .into(),
        ));
    }
    if machine_id_hex.len() != 32
        || !machine_id_hex
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        || machine_id_hex.bytes().all(|b| b == b'0')
        || machine_id_hex
            .bytes()
            .all(|b| Some(b) == machine_id_hex.bytes().next())
    {
        refusals.push(refusal(
            "machine-id-invalid",
            "machine id must be 32 lowercase hex characters, not all zero or one repeated digit"
                .into(),
        ));
    }
    // Defense-in-depth manifest preflight (fields, jobs,
    // file-entry conflicts/modes) before anything is written.
    preflight_manifest(manifest, &mut refusals);
    // Image: existing regular file, never a device or symlink.
    let image_bytes = match std::fs::symlink_metadata(image) {
        Ok(md) if md.is_file() && !md.file_type().is_symlink() => md.len(),
        Ok(_) => {
            refusals.push(refusal(
                "image-not-regular-file",
                format!(
                    "sandbox image {} is not a plain regular file; block devices and \
                     symlinks are never opened by the sandbox executor",
                    image.display()
                ),
            ));
            0
        }
        Err(e) => {
            refusals.push(refusal(
                "image-missing",
                format!("sandbox image {}: {e}", image.display()),
            ));
            0
        }
    };
    // Image vs sealed disk size: the image must be at least
    // the sealed disk size. Larger is allowed (the sandbox
    // GPT geometry is computed from the image; existing
    // tests use a 600 GiB image for a 512 GiB sealed disk),
    // smaller means the sealed layout cannot be represented.
    if image_bytes > 0 {
        let sealed_bytes = u64::from(manifest.disk_size_gib) * 1024 * MIB;
        if image_bytes < sealed_bytes {
            refusals.push(refusal(
                "image-smaller-than-sealed-disk",
                format!(
                    "sandbox image is {image_bytes} bytes but the sealed disk is \
                     {} GiB ({sealed_bytes} bytes); use an image at least that large",
                    manifest.disk_size_gib
                ),
            ));
        }
    }
    if let Err(e) = refuse_symlinked_dir_components(image) {
        refusals.push(refusal("image-symlinked-parent", e));
    }
    if let Err(e) = refuse_symlinked_dir_components(target_root) {
        refusals.push(refusal("target-symlinked-parent", e));
    }
    match std::fs::symlink_metadata(target_root) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
            match std::fs::read_dir(target_root) {
                Ok(mut entries) => {
                    // A fresh install refuses existing
                    // content; a resume expects the partial
                    // tree its interrupted run wrote, so a
                    // non-empty plain directory is the normal
                    // case there (symlinked parents above
                    // still refuse in both modes).
                    if !resuming && entries.next().is_some() {
                        refusals.push(refusal(
                            "target-not-empty",
                            format!(
                                "target root {} is not empty; refusing to install over \
                                 existing content",
                                target_root.display()
                            ),
                        ));
                    }
                }
                Err(e) => refusals.push(refusal(
                    "target-unreadable",
                    format!("target root {}: {e}", target_root.display()),
                )),
            }
        }
        Ok(_) => refusals.push(refusal(
            "target-not-directory",
            format!(
                "target root {} exists and is not a plain directory",
                target_root.display()
            ),
        )),
        Err(_) => {} // created during execution
    }
    let layouts = if image_bytes > 0 {
        match compute_layout(manifest, image_bytes) {
            Ok(layouts) => layouts,
            Err(rs) => {
                refusals.extend(rs);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    if !refusals.is_empty() {
        return Err(refusals);
    }
    // Hash the user password now — after preflight (a
    // refused plan never triggers hashing work) and before
    // the journal or any target write, so a hashing refusal
    // leaves everything untouched. On a resume whose users
    // job is already Done the shadow entry from the
    // interrupted run stands and no hashing is needed (the
    // password was still required at dispatch by the
    // two-secret protocol; it is simply not re-consumed).
    let users_done = resume.as_ref().is_some_and(|state| {
        manifest
            .jobs
            .iter()
            .position(|job| job.module == "users")
            .is_some_and(|index| {
                state
                    .journal
                    .jobs
                    .get(index)
                    .is_some_and(|job| job.phase == JobPhase::Done)
            })
    });
    let shadow_hash: Option<String> = if users_done {
        None
    } else {
        if user_password.char_len() < MIN_SECRET_CHARS {
            return Err(vec![refusal(
                "user-password-too-short",
                format!(
                    "user password must be at least {MIN_SECRET_CHARS} characters; \
                     refusing to set a weaker shadow entry, nothing written"
                ),
            )]);
        }
        match hash_password(user_password.expose()) {
            Ok(hash) => Some(hash),
            Err(e) => {
                return Err(vec![refusal(
                    match e {
                        ShadowCryptError::NoRandomness => "password-salt-entropy",
                        _ => "user-password-invalid",
                    },
                    format!(
                        "user password could not be hashed for the shadow entry \
                         ({e}); refusing rather than writing a locked or \
                         pending account, nothing written"
                    ),
                )]);
            }
        }
    };
    // Preflight passed and nothing is written yet: create
    // the recovery journal now (fresh run), or transition
    // the resumed journal back to Running and save it, so a
    // refusal above leaves no journal behind / the resumed
    // journal byte-identical, and every write below is
    // journaled. A save failure here refuses the whole run
    // before any write.
    let mut resume_from: Option<usize> = None;
    if let Some(path) = journal_path {
        let prepared = match resume {
            Some(state) => {
                let mut journal = state.journal;
                journal.resume().and_then(|from_job| {
                    if from_job != state.from_job {
                        return Err(format!(
                            "journal-transition: journal-inconsistent: resume point \
                             {from_job} does not match the classifier's {}",
                            state.from_job
                        ));
                    }
                    journal.save(path)?;
                    Ok(journal)
                })
            }
            None => InstallJournal::from_parsed(manifest).and_then(|mut journal| {
                journal.mark_validated()?;
                journal.mark_dispatched()?;
                journal.save(path)?;
                Ok(journal)
            }),
        };
        match prepared {
            Ok(journal) => {
                if resuming {
                    resume_from = journal.jobs.iter().position(|j| j.phase != JobPhase::Done);
                }
                *journal_out = Some(journal);
            }
            Err(e) => {
                return Err(vec![refusal(
                    "journal-write-failed",
                    format!(
                        "recovery journal {} could not be {} ({e}); refusing to \
                         execute unjournaled, nothing written",
                        path.display(),
                        if resuming { "resumed" } else { "created" }
                    ),
                )]);
            }
        }
    }
    // Jobs the resumed journal already records Done: skipped
    // entirely below (no events, no journal transitions).
    // That covers every job before the resume point, plus —
    // in the sandbox's deferred-partition shape, where the
    // resume point is the still-Pending partition job —
    // Done tree jobs after it.
    let done_jobs: BTreeSet<usize> = if resuming {
        journal_out
            .as_ref()
            .map(|journal| {
                journal
                    .jobs
                    .iter()
                    .enumerate()
                    .filter(|(_, job)| job.phase == JobPhase::Done)
                    .map(|(index, _)| index)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    let partition_done = manifest
        .jobs
        .iter()
        .position(|j| j.module == "partition")
        .is_some_and(|index| done_jobs.contains(&index));

    // Weights summed in u64: a hostile weight list cannot
    // wrap the progress denominator. A resume starts from
    // the Done jobs' weight so percent stays whole-install
    // progress and still ends at 100.
    let total_weight: u64 = manifest
        .jobs
        .iter()
        .map(|j| u64::from(j.weight.max(1)))
        .sum();
    let mut done_weight: u64 = manifest
        .jobs
        .iter()
        .enumerate()
        .filter(|(index, _)| done_jobs.contains(index))
        .map(|(_, j)| u64::from(j.weight.max(1)))
        .sum();
    let mut events = Vec::new();
    if let Some(from_job) = resume_from {
        let module = manifest
            .jobs
            .get(from_job)
            .map(|j| j.module.as_str())
            .unwrap_or("-");
        events.push(event_line(
            "install_resumed",
            &[("from_job", &from_job.to_string()), ("job", module)],
        ));
    }
    let mut written: Vec<String> = Vec::new();
    let mut gpt_started = false;
    let mut journal = journal_out.take();
    let mut run = |events: &mut Vec<String>,
                   written: &mut Vec<String>,
                   gpt_started: &mut bool|
     -> Result<(), String> {
        // Re-verify the target root immediately before the
        // first tree write (TOCTOU): plain directory, no
        // symlinked parents, and — fresh runs only — still
        // empty. A resume re-verifies plain-directory and
        // symlinked parents but not emptiness: the partial
        // tree is expected content.
        refuse_symlinked_dir_components(target_root)?;
        std::fs::create_dir_all(target_root)
            .map_err(|e| format!("target root {}: {e}", target_root.display()))?;
        match std::fs::symlink_metadata(target_root) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
            _ => {
                return Err(format!(
                    "target root {} is not a plain directory; refusing",
                    target_root.display()
                ))
            }
        }
        match std::fs::read_dir(target_root) {
            Ok(mut entries) => {
                if !resuming && entries.next().is_some() {
                    return Err(format!(
                        "target root {} is not empty; refusing to install over \
                         existing content",
                        target_root.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!("target root {}: {e}", target_root.display()));
            }
        }
        // The GPT is written LAST, after every tree write has
        // succeeded: a tree failure leaves the image
        // untouched, and only a complete tree gets a
        // partition table. The partition job's events are
        // emitted when it actually runs, at the end. On
        // resume, jobs the journal records Done are skipped
        // entirely — including a Done partition job, whose
        // GPT is never rewritten — and a not-yet-Done
        // partition job is deferred to last exactly as in a
        // fresh run. Re-run jobs overwrite their own partial
        // output idempotently (write_target_file truncates
        // and re-applies the sealed mode; the etc/localtime
        // symlink accepts its own correct prior creation).
        let mut deferred_partition = None;
        for (index, job) in manifest.jobs.iter().enumerate() {
            if done_jobs.contains(&index) {
                continue;
            }
            if job.module == "partition" {
                deferred_partition = Some((index, job));
                continue;
            }
            events.push(event_line("job_started", &[("job", job.module.as_str())]));
            if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                journal
                    .job_started(index)
                    .and_then(|()| journal.save(path))
                    .map_err(|e| {
                        format!(
                            "recovery journal {}: {e}; refusing to continue unjournaled",
                            path.display()
                        )
                    })?;
            }
            let step = (|| -> Result<(), String> {
                match job.module.as_str() {
                    "mount" => {
                        for layout in &layouts {
                            let mount = &layout.partition.mount;
                            // Only allowlisted mounts get a
                            // directory; swap, bios_grub (EF02:
                            // no filesystem, never mounted) and
                            // root (the target root itself) get
                            // none.
                            if mount == "swap" || mount == "bios_grub" || mount == "/" {
                                continue;
                            }
                            if !valid_mount(mount) {
                                return Err(format!(
                                    "mount {mount:?} is not allowlisted; refusing"
                                ));
                            }
                            let relative = mount.trim_start_matches('/');
                            create_target_dir(target_root, relative)?;
                        }
                    }
                    "unpackfs" => {
                        for dir in ["etc", "usr/bin", "var/lib/crabby", "home", "boot/grub"] {
                            create_target_dir(target_root, dir)?;
                        }
                        // The manifest seals generated-file hashes,
                        // not bytes: materialise each at its sealed
                        // mode, empty; config jobs below overwrite
                        // the ones they own with real content.
                        for file in &manifest.files {
                            // Annotated entries are operations, not
                            // literal filenames: "(append)" content
                            // appends to the base file (the users
                            // job writes the real account files),
                            // "(symlink)" is a symlink whose sealed
                            // content names the target.
                            if let Some(base) = file.path.strip_suffix(" (append)") {
                                write_target_file(
                                    target_root,
                                    base,
                                    "",
                                    parse_mode(&file.mode),
                                    written,
                                )?;
                            } else if let Some(base) = file.path.strip_suffix(" (symlink)") {
                                write_symlink_entry(
                                    target_root,
                                    base,
                                    &manifest.timezone,
                                    resuming,
                                    written,
                                )?;
                            } else {
                                write_target_file(
                                    target_root,
                                    &file.path,
                                    "",
                                    parse_mode(&file.mode),
                                    written,
                                )?;
                            }
                        }
                        write_target_file(
                            target_root,
                            "var/lib/crabby/install-manifest.txt",
                            &format!(
                                "digest_sha256={}\nmode={}\nhostname={}\nusername={}\n",
                                manifest.digest_hex,
                                manifest.mode,
                                manifest.hostname,
                                manifest.username
                            ),
                            0o644,
                            written,
                        )?;
                    }
                    "machineid" => {
                        write_target_file(
                            target_root,
                            "etc/machine-id",
                            &format!("{machine_id_hex}\n"),
                            0o444,
                            written,
                        )?;
                    }
                    "fstab" => {
                        let mut fstab = String::from(
                            "# Generated by crabby-installer-helper (sandbox execution)\n",
                        );
                        for layout in &layouts {
                            let p = &layout.partition;
                            if p.mount.is_empty() || p.mount == "bios_grub" {
                                // EF02: no filesystem, never
                                // mounted, never in fstab.
                                continue;
                            }
                            if p.mount == "swap" {
                                fstab.push_str(&format!(
                                    "PARTUUID={} none swap sw 0 0\n",
                                    layout.partuuid
                                ));
                                continue;
                            }
                            let pass = if p.mount == "/" { 1 } else { 2 };
                            // fstab type/options per mount: the
                            // ESP mounts as vfat (fat32 is not
                            // an fstab type), data mounts are
                            // nodev, /tmp is nosuid/nodev/noexec.
                            let (fs, options) = match p.mount.as_str() {
                                "/boot/efi" => ("vfat", "umask=0077,shortname=winnt"),
                                "/" => (p.fs.as_str(), "defaults,noatime"),
                                "/home" => (p.fs.as_str(), "defaults,noatime,nodev"),
                                "/tmp" => (p.fs.as_str(), "defaults,nosuid,nodev,noexec"),
                                _ => (p.fs.as_str(), "defaults,nodev"),
                            };
                            fstab.push_str(&format!(
                                "PARTUUID={} {} {} {} 0 {}\n",
                                layout.partuuid, p.mount, fs, options, pass
                            ));
                        }
                        write_target_file(target_root, "etc/fstab", &fstab, 0o644, written)?;
                        // LUKS bundle files from the sealed
                        // plan, at their sealed modes. A LUKS
                        // manifest refuses in preflight today,
                        // so this is the wired-but-unreached
                        // backend path, not a fake unlock.
                        if let Some(content) = crypttab_conf(manifest) {
                            write_target_file(
                                target_root,
                                "etc/crypttab",
                                &content,
                                sealed_file_mode(manifest, "etc/crypttab"),
                                written,
                            )?;
                        }
                        if let Some(content) = cryptsetup_conf_hook(manifest) {
                            write_target_file(
                                target_root,
                                "etc/cryptsetup-initramfs/conf-hook",
                                &content,
                                sealed_file_mode(manifest, "etc/cryptsetup-initramfs/conf-hook"),
                                written,
                            )?;
                        }
                    }
                    "locale" => {
                        write_target_file(
                            target_root,
                            "etc/locale.conf",
                            &format!("LANG={}\n", manifest.locale),
                            0o644,
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "etc/timezone",
                            &format!("{}\n", manifest.timezone),
                            0o644,
                            written,
                        )?;
                    }
                    "keyboard" => {
                        write_target_file(
                            target_root,
                            "etc/vconsole.conf",
                            &format!("KEYMAP={}\n", manifest.keyboard),
                            0o644,
                            written,
                        )?;
                        write_target_file(
                        target_root,
                        "etc/default/keyboard",
                        &format!(
                            "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{}\"\nXKBVARIANT=\"\"\nXKBOPTIONS=\"\"\n",
                            manifest.keyboard
                        ),
                        0o644,
                        written,
                    )?;
                    }
                    "users" => {
                        let user = &manifest.username;
                        let groups = if manifest.admin {
                            "sudo,audio,video,plugdev"
                        } else {
                            "audio,video,plugdev"
                        };
                        write_target_file(
                            target_root,
                            "etc/passwd",
                            &format!(
                                "root:x:0:0:root:/root:/bin/bash\n\
                             {user}:x:1000:1000:{user}:/home/{user}:/bin/bash\n"
                            ),
                            0o644,
                            written,
                        )?;
                        // Real SHA-512-crypt hash of the
                        // fd-transported user password,
                        // computed before any write (root
                        // keeps plain `!`, locked). The
                        // sealed plan's password-pending
                        // marker is a placeholder and must
                        // never reach the installed shadow;
                        // a missing hash here is a logic
                        // error and fails closed instead of
                        // writing the marker.
                        let shadow_hash = shadow_hash.as_deref().ok_or_else(|| {
                            "users job ran without a computed shadow hash; \
                             refusing to write a pending/locked user entry"
                                .to_string()
                        })?;
                        write_target_file(
                            target_root,
                            "etc/shadow",
                            &format!(
                                "root:!:19000:0:99999:7:::\n\
                                 {user}:{shadow_hash}:19000:0:99999:7:::\n"
                            ),
                            0o640,
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "etc/crabby/install-secrets.conf",
                            &install_secrets_conf(manifest),
                            sealed_file_mode(manifest, "etc/crabby/install-secrets.conf"),
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "etc/group",
                            &format!(
                                "{user}:x:1000:\nsudo:x:27:{}\n",
                                if manifest.admin { user.as_str() } else { "" }
                            ),
                            0o644,
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "etc/crabby/user-groups.conf",
                            &format!("user={user}\ngroups={groups}\n"),
                            0o644,
                            written,
                        )?;
                        // Admin means a real sudoers drop-in,
                        // not the empty placeholder unpackfs
                        // materialised from the sealed entry.
                        if manifest.admin {
                            write_target_file(
                                target_root,
                                &format!("etc/sudoers.d/{user}"),
                                &format!(
                                    "# Generated by crabby-installer-helper (sandbox execution)\n{user} ALL=(ALL:ALL) ALL\n"
                                ),
                                0o440,
                                written,
                            )?;
                        }
                        create_target_dir(target_root, &format!("home/{user}"))?;
                    }
                    "displaymanager" => {
                        write_target_file(
                            target_root,
                            "etc/crabby/displaymanager.conf",
                            &format!(
                                "autologin={}\nuser={}\n",
                                manifest.autologin, manifest.username
                            ),
                            0o644,
                            written,
                        )?;
                        // Autologin means the real lightdm
                        // drop-in content, not the empty
                        // sealed placeholder.
                        if manifest.autologin {
                            write_target_file(
                                target_root,
                                "etc/lightdm/lightdm.conf.d/50-crabby-autologin.conf",
                                &format!(
                                    "[Seat:*]\nautologin-user={}\nautologin-user-timeout=0\n",
                                    manifest.username
                                ),
                                0o644,
                                written,
                            )?;
                        }
                    }
                    "grub" => {
                        let root = layouts
                            .iter()
                            .find(|l| l.partition.mount == "/")
                            .map(|l| l.partuuid.as_str())
                            .unwrap_or("-");
                        write_target_file(
                            target_root,
                            "etc/hostname",
                            &format!("{}\n", manifest.hostname),
                            0o644,
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "etc/hosts",
                            &format!("127.0.0.1 localhost\n127.0.1.1 {}\n", manifest.hostname),
                            0o644,
                            written,
                        )?;
                        write_target_file(
                            target_root,
                            "boot/grub/grub.cfg",
                            &format!(
                                "set timeout=5\nmenuentry \"CrabbyFiles\" {{\n    \
                             linux /boot/vmlinuz root=PARTUUID={root} ro quiet\n    \
                             initrd /boot/initrd.img\n}}\n"
                            ),
                            0o644,
                            written,
                        )?;
                    }
                    "persistence" => {
                        write_target_file(
                            target_root,
                            "etc/crabby/persistence.conf",
                            "enabled=true\nscope=home\n",
                            0o644,
                            written,
                        )?;
                    }
                    "umount" => {}
                    other => {
                        return Err(format!(
                            "job {other} has no sandbox executor; refusing mid-run"
                        ));
                    }
                }
                Ok(())
            })();
            if let Err(message) = step {
                if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                    let _ = journal
                        .job_failed(index, "sandbox-job-failed")
                        .and_then(|()| journal.save(path));
                }
                return Err(message);
            }
            if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                journal
                    .job_done(index)
                    .and_then(|()| journal.save(path))
                    .map_err(|e| {
                        format!(
                            "recovery journal {}: {e}; job {} completed but is                              not recorded done",
                            path.display(),
                            job.module
                        )
                    })?;
            }
            done_weight += u64::from(job.weight.max(1));
            let percent = (done_weight.saturating_mul(100) / total_weight.max(1)).to_string();
            events.push(event_line(
                "job_done",
                &[("job", job.module.as_str()), ("percent", &percent)],
            ));
        }
        // Tree complete: now, and only now, write the GPT.
        if let Some((index, job)) = deferred_partition {
            events.push(event_line("job_started", &[("job", job.module.as_str())]));
            if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                journal
                    .job_started(index)
                    .and_then(|()| journal.save(path))
                    .map_err(|e| {
                        format!(
                            "recovery journal {}: {e}; refusing to write the GPT unjournaled",
                            path.display()
                        )
                    })?;
            }
            *gpt_started = true;
            if let Err(message) = write_gpt(image, manifest, &layouts, image_bytes) {
                if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                    let _ = journal
                        .job_failed(index, "sandbox-job-failed")
                        .and_then(|()| journal.save(path));
                }
                return Err(message);
            }
            if let (Some(journal), Some(path)) = (journal.as_mut(), journal_path) {
                journal
                    .job_done(index)
                    .and_then(|()| journal.save(path))
                    .map_err(|e| {
                        format!(
                            "recovery journal {}: {e}; GPT written but partition                              job is not recorded done",
                            path.display()
                        )
                    })?;
            }
            done_weight += u64::from(job.weight.max(1));
            let percent = (done_weight.saturating_mul(100) / total_weight.max(1)).to_string();
            events.push(event_line(
                "job_done",
                &[("job", job.module.as_str()), ("percent", &percent)],
            ));
        }
        sync_dir_best_effort(Some(target_root));
        Ok(())
    };
    let result = match run(&mut events, &mut written, &mut gpt_started) {
        Ok(()) => Ok(SandboxOutcome {
            events,
            files_written: written,
            partuuids: layouts.iter().map(|l| l.partuuid.clone()).collect(),
        }),
        Err(message) => {
            // State the partial state honestly: before the
            // GPT phase the image is untouched but a partial
            // tree may exist; during it the tree is complete
            // and the GPT may be partial.
            let message = if gpt_started {
                format!(
                    "{message}; the target tree was fully written and the GPT \
                     write may be partial"
                )
            } else if resuming {
                // The journal records progress so far; the
                // honest next step is fix-and-resume, not
                // remove-and-retry. A partition job already
                // Done means the GPT exists from the earlier
                // run and was not rewritten here.
                format!(
                    "{message}; {} and a partial target tree may exist under \
                     {} — the journal records progress so far; fix the cause \
                     and resume again",
                    if partition_done {
                        "the GPT was already written by the earlier run and was \
                         not rewritten"
                    } else {
                        "GPT was not written (image untouched)"
                    },
                    target_root.display()
                )
            } else {
                format!(
                    "{message}; GPT was not written (image untouched) and a \
                     partial target tree may exist under {} — inspect or \
                     remove it before retrying",
                    target_root.display()
                )
            };
            Err(vec![refusal("sandbox-execution-failed", message)])
        }
    };
    *journal_out = journal;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::parse_manifest;
    use crate::manifest::build_manifest;
    use crate::model::InstallerState;

    fn parsed() -> ParsedManifest {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        let manifest = build_manifest(&state).unwrap();
        parse_manifest(&manifest.render_text()).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-helper-exec-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn file_entry(path: &str, mode: &str) -> crate::helper::ParsedFile {
        crate::helper::ParsedFile {
            path: path.to_string(),
            mode: mode.to_string(),
            bytes: 0,
            sha256_hex: "0".repeat(64),
        }
    }

    /// Run against a fresh 600 GiB sparse image (sealed disk
    /// is 512 GiB; larger images are allowed) and a
    /// not-yet-created target root.
    fn attempt(
        manifest: &ParsedManifest,
        tag: &str,
    ) -> (
        PathBuf,
        PathBuf,
        PathBuf,
        Result<SandboxOutcome, Vec<Refusal>>,
    ) {
        let dir = temp_dir(tag);
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let result = execute_sandbox(manifest, &image, &root, MACHINE_ID, &user_password());
        (dir, image, root, result)
    }

    fn head_is_zero(image: &Path) -> bool {
        use std::io::Read;
        let mut head = [0u8; 512];
        std::fs::File::open(image)
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
        head.iter().all(|b| *b == 0)
    }

    fn image_in(dir: &Path, gib: u64) -> PathBuf {
        let image = dir.join("disk.img");
        let file = std::fs::File::create(&image).unwrap();
        file.set_len(gib * 1024 * MIB).unwrap();
        image
    }

    const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

    /// The fd-transported user password fixture: at least
    /// the helper's minimum length, never a real credential.
    fn user_password() -> Secret {
        Secret::from_bytes(b"correct-horse-battery".to_vec()).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_execution_writes_gpt_and_target_tree() {
        let manifest = parsed();
        let dir = temp_dir("happy");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let outcome =
            execute_sandbox(&manifest, &image, &root, MACHINE_ID, &user_password()).unwrap();
        // GPT: protective MBR + header signature + CRCs
        // verify. Sparse 600 GiB image: read head/tail only.
        let bytes = {
            use std::io::Read;
            let mut file = std::fs::File::open(&image).unwrap();
            let mut head = vec![0u8; 34 * SECTOR as usize];
            file.read_exact(&mut head).unwrap();
            head
        };
        assert_eq!(&bytes[510..512], &[0x55, 0xaa]);
        assert_eq!(bytes[446 + 4], 0xee);
        assert_eq!(&bytes[512..520], b"EFI PART");
        let header_crc = u32::from_le_bytes(bytes[512 + 16..512 + 20].try_into().unwrap());
        let mut header = bytes[512..512 + 92].to_vec();
        header[16..20].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(crc32(&header), header_crc);
        let entries_crc = u32::from_le_bytes(bytes[512 + 88..512 + 92].try_into().unwrap());
        let entries = &bytes[1024..1024 + 128 * 128];
        assert_eq!(crc32(entries), entries_crc);
        // First entry: non-zero type GUID, sane LBAs.
        assert!(entries[..16].iter().any(|b| *b != 0));
        let start = u64::from_le_bytes(entries[32..40].try_into().unwrap());
        let end = u64::from_le_bytes(entries[40..48].try_into().unwrap());
        assert!(start >= GPT_HEAD_SECTORS && end > start);
        // Backup header at the last sector.
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&image).unwrap();
            file.seek(SeekFrom::End(-(SECTOR as i64))).unwrap();
            let mut tail = [0u8; 8];
            file.read_exact(&mut tail).unwrap();
            assert_eq!(&tail, b"EFI PART");
        }
        // Target tree: real config content, locked account.
        let fstab = std::fs::read_to_string(root.join("etc/fstab")).unwrap();
        assert!(fstab.contains("PARTUUID=") && fstab.contains(" / "));
        assert_eq!(
            std::fs::read_to_string(root.join("etc/machine-id")).unwrap(),
            format!("{MACHINE_ID}\n")
        );
        let shadow = std::fs::read_to_string(root.join("etc/shadow")).unwrap();
        assert!(shadow.contains("root:!:19000:"), "{shadow}");
        // The user entry carries a real SHA-512-crypt hash of
        // the transported password: the sealed plan's
        // password-pending marker is gone, the account is
        // not locked, the plaintext is nowhere in the file,
        // and the hash verifies against the fixture password
        // (and only it).
        assert!(
            !shadow.contains(PASSWORD_PENDING_MARKER),
            "pending marker must not reach the installed shadow: {shadow}"
        );
        assert!(
            !shadow.contains("correct-horse-battery"),
            "plaintext password leaked into shadow: {shadow}"
        );
        let user_line = shadow
            .lines()
            .find(|line| line.starts_with(&format!("{}:", manifest.username)))
            .expect("user shadow line");
        let shadow_field = user_line.split(':').nth(1).expect("shadow field");
        assert!(
            shadow_field.starts_with(&format!(
                "$6$rounds={}$",
                crate::shadow_crypt::DEFAULT_ROUNDS
            )),
            "{shadow_field}"
        );
        assert!(
            crate::shadow_crypt::verify_password(b"correct-horse-battery", shadow_field),
            "shadow hash must verify against the transported password"
        );
        assert!(
            !crate::shadow_crypt::verify_password(b"correct-horse-batterx", shadow_field),
            "shadow hash must not verify against a wrong password"
        );
        // Two-secret bundle file materialised with content;
        // plain plan has no crypttab/conf-hook.
        let secrets_conf =
            std::fs::read_to_string(root.join("etc/crabby/install-secrets.conf")).unwrap();
        assert!(
            secrets_conf.contains("user_password=required-at-execute-fd"),
            "{secrets_conf}"
        );
        assert!(
            secrets_conf.contains("luks_passphrase=forbidden-unencrypted-plan"),
            "{secrets_conf}"
        );
        assert!(
            secrets_conf.contains("password_hashing=sha512-crypt-$6$-helper-at-execute"),
            "{secrets_conf}"
        );
        assert!(
            secrets_conf.contains(&format!("shadow_marker={PASSWORD_PENDING_MARKER}")),
            "{secrets_conf}"
        );
        assert!(
            !secrets_conf.contains("correct-horse-battery"),
            "plaintext password leaked into install-secrets.conf: {secrets_conf}"
        );
        assert!(!root.join("etc/crypttab").exists());
        assert!(!root.join("etc/cryptsetup-initramfs/conf-hook").exists());
        assert!(root.join("boot/grub/grub.cfg").exists());
        assert!(outcome
            .events
            .iter()
            .any(|e| e.contains("job_done") && e.contains("percent=100")));
        assert_eq!(outcome.partuuids.len(), manifest.partitions.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_refusals_write_nothing() {
        let manifest = parsed();
        let dir = temp_dir("refuse");
        // Undersized image.
        let small = image_in(&dir, 1);
        let root = dir.join("target");
        let err =
            execute_sandbox(&manifest, &small, &root, MACHINE_ID, &user_password()).unwrap_err();
        assert!(err.iter().any(|r| r.code == "image-too-small"));
        assert!(!root.exists());
        // Missing image.
        let err = execute_sandbox(
            &manifest,
            &dir.join("nope.img"),
            &root,
            MACHINE_ID,
            &user_password(),
        )
        .unwrap_err();
        assert!(err.iter().any(|r| r.code == "image-missing"));
        // Non-empty target.
        let image = image_in(&dir, 600);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("keep.txt"), "keep").unwrap();
        let err =
            execute_sandbox(&manifest, &image, &root, MACHINE_ID, &user_password()).unwrap_err();
        assert!(err.iter().any(|r| r.code == "target-not-empty"));
        assert_eq!(
            std::fs::read_to_string(root.join("keep.txt")).unwrap(),
            "keep"
        );
        // Bad machine id.
        let err = execute_sandbox(&manifest, &image, &dir.join("t2"), "xyz", &user_password())
            .unwrap_err();
        assert!(err.iter().any(|r| r.code == "machine-id-invalid"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_refuses_unhashable_user_password_writing_nothing() {
        let manifest = parsed();
        let dir = temp_dir("bad-password");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        // Too short: refused before any write, never hashed
        // into a weak shadow entry and never replaced by
        // the pending marker as a silent fallback.
        let short = Secret::from_bytes(b"short".to_vec()).unwrap();
        let err = execute_sandbox(&manifest, &image, &root, MACHINE_ID, &short).unwrap_err();
        assert!(
            err.iter().any(|r| r.code == "user-password-too-short"),
            "{err:?}"
        );
        assert!(!root.exists(), "refusal must write no target tree");
        assert!(
            head_is_zero(&image),
            "refusal must leave the image untouched"
        );
        // Cleared (empty) secret: same fail-closed path.
        let mut cleared = user_password();
        cleared.clear();
        let err = execute_sandbox(&manifest, &image, &root, MACHINE_ID, &cleared).unwrap_err();
        assert!(
            err.iter().any(|r| r.code == "user-password-too-short"),
            "{err:?}"
        );
        assert!(!root.exists());
        assert!(head_is_zero(&image));
        // Oversize never reaches the executor: the Secret
        // transport bound refuses it at construction.
        assert!(Secret::from_bytes(vec![b'x'; crate::helper::MAX_SECRET_BYTES + 1]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_refuses_symlinked_image_and_luks() {
        let mut manifest = parsed();
        let dir = temp_dir("links");
        let real = image_in(&dir, 600);
        let link = dir.join("link.img");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = execute_sandbox(
            &manifest,
            &link,
            &dir.join("target"),
            MACHINE_ID,
            &user_password(),
        )
        .unwrap_err();
        assert!(err.iter().any(|r| r.code == "image-not-regular-file"));
        // LUKS manifest refuses honestly, image untouched.
        manifest.encrypt_root = true;
        let before = std::fs::metadata(&real).unwrap().len();
        let err = execute_sandbox(
            &manifest,
            &real,
            &dir.join("target"),
            MACHINE_ID,
            &user_password(),
        )
        .unwrap_err();
        assert!(err.iter().any(|r| r.code == "luks-unavailable"));
        assert_eq!(std::fs::metadata(&real).unwrap().len(), before);
        // Head sector still zero: nothing was written.
        {
            use std::io::Read;
            let mut head = [0u8; 512];
            std::fs::File::open(&real)
                .unwrap()
                .read_exact(&mut head)
                .unwrap();
            assert!(head.iter().all(|b| *b == 0));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn partuuid_entry_bytes_match_outcome_fstab_and_grub() {
        let manifest = parsed();
        let (dir, image, root, result) = attempt(&manifest, "partuuid");
        let outcome = result.unwrap();
        let entries = {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&image).unwrap();
            file.seek(SeekFrom::Start(2 * SECTOR)).unwrap();
            let mut buf = vec![0u8; manifest.partitions.len() * GPT_ENTRY_BYTES as usize];
            file.read_exact(&mut buf).unwrap();
            buf
        };
        let fstab = std::fs::read_to_string(root.join("etc/fstab")).unwrap();
        for (index, partuuid) in outcome.partuuids.iter().enumerate() {
            let base = index * GPT_ENTRY_BYTES as usize;
            let mut stored = [0u8; 16];
            stored.copy_from_slice(&entries[base + 16..base + 32]);
            // Decoding the on-disk bytes (field-reversed text
            // form) must give exactly the outcome PARTUUID.
            assert_eq!(&guid_text(&stored), partuuid, "partition {index}");
            assert!(fstab.contains(&format!("PARTUUID={partuuid} ")));
        }
        let root_index = manifest
            .partitions
            .iter()
            .position(|p| p.mount == "/")
            .unwrap();
        let grub = std::fs::read_to_string(root.join("boot/grub/grub.cfg")).unwrap();
        assert!(grub.contains(&format!("root=PARTUUID={}", outcome.partuuids[root_index])));
        // GPT written last: partition job events come after
        // every tree job, ending at 100%.
        let last = outcome.events.last().unwrap();
        assert!(
            last.contains("job=partition") && last.contains("percent=100"),
            "{last}"
        );
        // Mount dirs only for allowlisted mounts: ESP dir
        // exists, swap gets no directory.
        assert!(root.join("boot/efi").is_dir());
        assert!(!root.join("swap").exists());
        // The one allowed symlink, with the sealed target.
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(root.join("etc/localtime")).unwrap(),
            PathBuf::from(format!("/usr/share/zoneinfo/{}", manifest.timezone))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_and_final_component_escape_refused() {
        let dir = temp_dir("symlink-parent");
        let root = dir.join("target");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // Planted symlinked parent: etc -> outside.
        std::os::unix::fs::symlink(&outside, root.join("etc")).unwrap();
        let mut written = Vec::new();
        assert!(write_target_file(&root, "etc/passwd", "x", 0o644, &mut written).is_err());
        assert!(!outside.join("passwd").exists());
        assert!(create_target_dir(&root, "etc/crabby").is_err());
        assert!(!outside.join("crabby").exists());
        // Symlinked final component.
        let root2 = dir.join("target2");
        std::fs::create_dir_all(root2.join("etc")).unwrap();
        std::fs::write(outside.join("victim"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), root2.join("etc/passwd")).unwrap();
        assert!(write_target_file(&root2, "etc/passwd", "x", 0o644, &mut written).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("victim")).unwrap(),
            "keep"
        );
        // Traversal relative paths refuse outright.
        assert!(write_target_file(&root2, "../escape", "x", 0o644, &mut written).is_err());
        assert!(!dir.join("escape").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_entry_only_localtime_and_never_silently_skipped() {
        let dir = temp_dir("symlink-entry");
        let root = dir.join("target");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/localtime"), "keep").unwrap();
        let mut written = Vec::new();
        // Existing path: refuse, content untouched.
        assert!(write_symlink_entry(
            &root,
            "etc/localtime",
            "America/New_York",
            false,
            &mut written
        )
        .is_err());
        assert_eq!(
            std::fs::read_to_string(root.join("etc/localtime")).unwrap(),
            "keep"
        );
        // Any other symlink path, and a hostile timezone.
        assert!(
            write_symlink_entry(&root, "etc/evil", "America/New_York", false, &mut written)
                .is_err()
        );
        let root2 = dir.join("target2");
        std::fs::create_dir_all(&root2).unwrap();
        assert!(
            write_symlink_entry(&root2, "etc/localtime", "../../etc", false, &mut written).is_err()
        );
        assert!(!root2.join("etc/localtime").exists());
        // The legitimate form works exactly once.
        write_symlink_entry(
            &root2,
            "etc/localtime",
            "America/New_York",
            false,
            &mut written,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_link(root2.join("etc/localtime")).unwrap(),
            PathBuf::from("/usr/share/zoneinfo/America/New_York")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_entry_conflicts_refuse_preflight() {
        let cases: [(fn(&mut ParsedManifest), &str); 7] = [
            (
                |m| {
                    m.files.push(file_entry("etc/crabby/a", "0644"));
                    m.files.push(file_entry("etc/crabby/a/b", "0644"));
                },
                "file-conflict",
            ),
            (
                |m| {
                    m.files.push(file_entry("etc/crabby/a/b", "0644"));
                    m.files.push(file_entry("etc/crabby/a", "0644"));
                },
                "file-conflict",
            ),
            // Descendant of the etc/localtime symlink entry.
            (
                |m| m.files.push(file_entry("etc/localtime/x", "0644")),
                "file-conflict",
            ),
            // Ancestor of generated etc/crabby/* paths.
            (
                |m| m.files.push(file_entry("etc/crabby", "0644")),
                "file-conflict",
            ),
            // Descendant of generated etc/passwd.
            (
                |m| m.files.push(file_entry("etc/passwd/evil", "0644")),
                "file-conflict",
            ),
            // Collides with the generated home directory.
            (
                |m| {
                    let path = format!("home/{}", m.username);
                    m.files.push(file_entry(&path, "0644"));
                },
                "file-conflict",
            ),
            // Non-localtime symlink entry.
            (
                |m| m.files.push(file_entry("etc/evil (symlink)", "0777")),
                "file-symlink-not-allowed",
            ),
        ];
        for (index, (mutate, code)) in cases.into_iter().enumerate() {
            let mut manifest = parsed();
            mutate(&mut manifest);
            let (dir, image, root, result) = attempt(&manifest, &format!("conflict{index}"));
            let err = result.unwrap_err();
            assert!(err.iter().any(|r| r.code == code), "case {index}: {err:?}");
            assert!(!root.exists(), "case {index} wrote a tree");
            assert!(head_is_zero(&image), "case {index} wrote the GPT");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn invalid_fields_refuse_whole_run_pre_write() {
        let cases: [(fn(&mut ParsedManifest), &str); 8] = [
            (|m| m.username = "../root".into(), "username-invalid"),
            (|m| m.hostname = "bad_host!".into(), "hostname-invalid"),
            (
                |m| m.timezone = "../../etc/passwd".into(),
                "timezone-invalid",
            ),
            (|m| m.locale = "en_US".into(), "locale-invalid"),
            (|m| m.keyboard = "US;rm".into(), "keyboard-invalid"),
            (
                |m| m.partitions[0].mount = "../../tmp".into(),
                "partition-mount-invalid",
            ),
            (
                |m| m.partitions[0].fs = "ext4;rm".into(),
                "partition-fs-invalid",
            ),
            (
                |m| m.partitions[0].role = "superuser".into(),
                "partition-role-invalid",
            ),
        ];
        for (index, (mutate, code)) in cases.into_iter().enumerate() {
            let mut manifest = parsed();
            mutate(&mut manifest);
            let (dir, image, root, result) = attempt(&manifest, &format!("field{index}"));
            let err = result.unwrap_err();
            assert!(err.iter().any(|r| r.code == code), "case {index}: {err:?}");
            assert!(!root.exists(), "case {index} wrote a tree");
            assert!(head_is_zero(&image), "case {index} wrote the GPT");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn special_and_world_writable_modes_refuse_pre_write() {
        assert_eq!(parse_mode("0000"), 0o000);
        assert_eq!(parse_mode("0644"), 0o644);
        assert_eq!(parse_mode("4755"), 0o4755);
        for (index, mode) in ["4755", "2755", "1755", "0666", "0777", "8888", "644"]
            .into_iter()
            .enumerate()
        {
            let mut manifest = parsed();
            manifest
                .files
                .push(file_entry("etc/crabby/mode.conf", mode));
            let (dir, _image, root, result) = attempt(&manifest, &format!("mode{index}"));
            let err = result.unwrap_err();
            assert!(
                err.iter().any(|r| r.code == "file-mode"),
                "mode {mode}: {err:?}"
            );
            assert!(!root.exists(), "mode {mode} wrote a tree");
            let _ = std::fs::remove_dir_all(&dir);
        }
        // 0000 is a legitimate sealed mode and is applied.
        let mut manifest = parsed();
        manifest
            .files
            .push(file_entry("etc/crabby/zero.conf", "0000"));
        let (dir, _image, root, result) = attempt(&manifest, "mode-zero");
        result.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join("etc/crabby/zero.conf"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_target_file_applies_exact_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("exact-mode");
        let root = dir.join("target");
        std::fs::create_dir_all(&root).unwrap();
        let mut written = Vec::new();
        write_target_file(&root, "etc/shadow", "secret", 0o640, &mut written).unwrap();
        let mode = std::fs::metadata(root.join("etc/shadow"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o640);
        // Overwriting a wider-mode file tightens it.
        write_target_file(&root, "etc/shadow", "secret2", 0o600, &mut written).unwrap();
        let mode = std::fs::metadata(root.join("etc/shadow"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(
            std::fs::read_to_string(root.join("etc/shadow")).unwrap(),
            "secret2"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_gpt_refuses_symlink_and_resized_image() {
        let manifest = parsed();
        let dir = temp_dir("gpt-toctou");
        let image = image_in(&dir, 600);
        let image_bytes = 600 * 1024 * MIB;
        let layouts = compute_layout(&manifest, image_bytes).unwrap();
        // Symlinked image: O_NOFOLLOW refuses the open.
        let link = dir.join("link.img");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        assert!(write_gpt(&link, &manifest, &layouts, image_bytes).is_err());
        assert!(head_is_zero(&image));
        // Resized since preflight: fstat size mismatch.
        let small = dir.join("small.img");
        std::fs::File::create(&small)
            .unwrap()
            .set_len(1024 * MIB)
            .unwrap();
        let err = write_gpt(&small, &manifest, &layouts, image_bytes).unwrap_err();
        assert!(err.contains("size changed"), "{err}");
        assert!(head_is_zero(&small));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_target_root_refused_and_untouched() {
        let manifest = parsed();
        let dir = temp_dir("root-link");
        let image = image_in(&dir, 600);
        let real_root = dir.join("real-target");
        std::fs::create_dir_all(&real_root).unwrap();
        let root = dir.join("target");
        std::os::unix::fs::symlink(&real_root, &root).unwrap();
        let err =
            execute_sandbox(&manifest, &image, &root, MACHINE_ID, &user_password()).unwrap_err();
        assert!(
            err.iter()
                .any(|r| r.code == "target-not-directory" || r.code == "target-symlinked-parent"),
            "{err:?}"
        );
        assert_eq!(std::fs::read_dir(&real_root).unwrap().count(), 0);
        assert!(head_is_zero(&image));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn checked_geometry_and_existing_partition_bounds() {
        // Overflow geometry refuses, never wraps.
        let mut manifest = parsed();
        manifest.partitions[1].start_mib = Some(u64::MAX / 2);
        manifest.partitions[1].size_mib = u64::MAX / 2;
        let (dir, _image, root, result) = attempt(&manifest, "overflow");
        let err = result.unwrap_err();
        assert!(
            err.iter().any(|r| r.code == "partition-geometry-overflow"),
            "{err:?}"
        );
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
        // Existing partitions: cumulative size bounded by the
        // smaller of image and sealed disk (512 GiB here).
        let mut manifest = parsed();
        for partition in &mut manifest.partitions {
            partition.start_mib = None;
        }
        manifest.partitions[0].size_mib = 300 * 1024;
        manifest.partitions[1].size_mib = 300 * 1024;
        let (dir, _image, root, result) = attempt(&manifest, "existing-oversized");
        let err = result.unwrap_err();
        assert!(
            err.iter()
                .any(|r| r.code == "existing-partitions-oversized"),
            "{err:?}"
        );
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
        // Existing partition with zero size.
        let mut manifest = parsed();
        manifest.partitions[0].start_mib = None;
        manifest.partitions[0].size_mib = 0;
        let (dir, _image, root, result) = attempt(&manifest, "existing-empty");
        let err = result.unwrap_err();
        assert!(err.iter().any(|r| r.code == "partition-empty"), "{err:?}");
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn missing_config_jobs_refuse_listing_them() {
        for missing in [
            "partition",
            "machineid",
            "fstab",
            "locale",
            "keyboard",
            "users",
            "displaymanager",
            "grub",
        ] {
            let mut manifest = parsed();
            manifest.jobs.retain(|j| j.module != missing);
            let (dir, image, root, result) = attempt(&manifest, &format!("missing-{missing}"));
            let err = result.unwrap_err();
            assert!(
                err.iter()
                    .any(|r| r.code == "job-missing" && r.message.contains(missing)),
                "missing {missing}: {err:?}"
            );
            assert!(!root.exists(), "missing {missing} wrote a tree");
            assert!(head_is_zero(&image));
            let _ = std::fs::remove_dir_all(&dir);
        }
        // Unknown and duplicated jobs refuse pre-write too.
        let mut manifest = parsed();
        manifest.jobs.push(crate::helper::ParsedJob {
            module: "shell".into(),
            destructive: false,
            weight: 1,
            title: "shell".into(),
        });
        let (dir, _image, root, result) = attempt(&manifest, "unknown-job");
        let err = result.unwrap_err();
        assert!(
            err.iter().any(|r| r.code == "job-not-allowlisted"),
            "{err:?}"
        );
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
        let mut manifest = parsed();
        let users = manifest
            .jobs
            .iter()
            .find(|j| j.module == "users")
            .unwrap()
            .clone();
        manifest.jobs.push(users);
        let (dir, _image, root, result) = attempt(&manifest, "duplicate-job");
        let err = result.unwrap_err();
        assert!(err.iter().any(|r| r.code == "job-order"), "{err:?}");
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn image_smaller_than_sealed_disk_and_zero_machine_id_refuse() {
        // 600 GiB image, 700 GiB sealed disk: partitions fit
        // the image, but the sealed layout cannot be
        // represented. (Larger-than-sealed is allowed; see
        // the happy-path tests at 600 > 512 GiB.)
        let mut manifest = parsed();
        manifest.disk_size_gib = 700;
        let (dir, _image, root, result) = attempt(&manifest, "image-vs-disk");
        let err = result.unwrap_err();
        assert!(
            err.iter()
                .any(|r| r.code == "image-smaller-than-sealed-disk"),
            "{err:?}"
        );
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(&dir);
        // All-zero machine id.
        let manifest = parsed();
        let dir = temp_dir("machine-id-zero");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let err = execute_sandbox(&manifest, &image, &root, &"0".repeat(32), &user_password())
            .unwrap_err();
        assert!(
            err.iter().any(|r| r.code == "machine-id-invalid"),
            "{err:?}"
        );
        assert!(!root.exists());
        assert!(head_is_zero(&image));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_execution_records_completed_journal() {
        use crate::install_journal::{JobPhase, JournalPhase};
        let manifest = parsed();
        let dir = temp_dir("journaled-ok");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        let outcome = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap();
        assert!(!outcome.events.is_empty());
        let journal = InstallJournal::load(&journal_path).unwrap();
        assert_eq!(journal.phase, JournalPhase::Completed);
        assert_eq!(journal.manifest_digest, manifest.digest_hex);
        assert_eq!(journal.jobs.len(), manifest.jobs.len());
        assert!(journal.jobs.iter().all(|j| j.phase == JobPhase::Done));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&journal_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_execution_refuses_existing_journal_untouched() {
        let manifest = parsed();
        let dir = temp_dir("journaled-exists");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        std::fs::write(&journal_path, "not a journal\n").unwrap();
        let err = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-unreadable");
        assert_eq!(
            std::fs::read_to_string(&journal_path).unwrap(),
            "not a journal\n"
        );
        assert!(!root.exists(), "nothing executed");
        // A parseable journal refuses with the verdict and
        // is likewise left byte-identical.
        let mut existing = InstallJournal::from_parsed(&manifest).unwrap();
        existing.mark_validated().unwrap();
        existing.save(&journal_path).unwrap();
        let before = std::fs::read(&journal_path).unwrap();
        let err = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-exists");
        assert!(err[0].message.contains("not started"), "{}", err[0].message);
        assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        assert!(!root.exists(), "nothing executed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_preflight_refusal_leaves_no_journal() {
        let mut manifest = parsed();
        manifest.encrypt_root = true;
        let dir = temp_dir("journaled-preflight");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        let err = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert!(err.iter().any(|r| r.code == "luks-unavailable"));
        assert!(
            !journal_path.exists(),
            "preflight refusal writes no journal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn journaled_mid_run_failure_records_failed_job() {
        use crate::install_journal::{JobPhase, JournalPhase};
        let mut manifest = parsed();
        manifest
            .files
            .push(file_entry(&format!("etc/{}", "a".repeat(300)), "0644"));
        let dir = temp_dir("journaled-failure");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        let err = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "sandbox-execution-failed");
        assert!(head_is_zero(&image), "GPT untouched on tree failure");
        let journal = InstallJournal::load(&journal_path).unwrap();
        assert_eq!(journal.phase, JournalPhase::Failed);
        assert_eq!(journal.failure_code.as_deref(), Some("sandbox-job-failed"));
        let failed: Vec<&str> = journal
            .jobs
            .iter()
            .filter(|j| j.phase == JobPhase::Failed)
            .map(|j| j.module.as_str())
            .collect();
        assert_eq!(failed, ["unpackfs"]);
        // Partition never started (GPT is written last).
        let partition = journal
            .jobs
            .iter()
            .find(|j| j.module == "partition")
            .unwrap();
        assert_eq!(partition.phase, JobPhase::Pending);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Interrupt a journaled run mid-unpackfs with the
    /// over-long file entry fixture, then hand back the
    /// manifest with that entry removed (the fixed cause;
    /// the sealed digest field is unchanged, as in the other
    /// struct-mutation fixtures in this module). Journal
    /// state: partition Pending (GPT deferred to last),
    /// mount Done, unpackfs Failed, phase Failed; partial
    /// tree under root, image untouched.
    fn interrupted(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, ParsedManifest) {
        let mut manifest = parsed();
        manifest
            .files
            .push(file_entry(&format!("etc/{}", "a".repeat(300)), "0644"));
        let dir = temp_dir(tag);
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        let err = execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "sandbox-execution-failed");
        manifest.files.pop();
        (dir, image, root, journal_path, manifest)
    }

    #[cfg(unix)]
    #[test]
    fn resume_after_mid_run_failure_completes_install() {
        use crate::install_journal::{JobPhase, JournalPhase};
        let (dir, image, root, journal_path, manifest) = interrupted("resume-ok");
        assert!(head_is_zero(&image), "GPT not written before resume");
        let outcome = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap();
        // Leading resume event; the Done mount job is skipped
        // entirely, the Failed unpackfs job re-runs, and the
        // deferred partition job runs last to 100%.
        assert!(
            outcome.events[0].contains("install_resumed")
                && outcome.events[0].contains("from_job=0"),
            "{}",
            outcome.events[0]
        );
        assert!(
            !outcome
                .events
                .iter()
                .any(|e| e.contains("job_started") && e.contains("job=mount")),
            "done job must not re-run: {:?}",
            outcome.events
        );
        assert!(outcome
            .events
            .iter()
            .any(|e| e.contains("job_started") && e.contains("job=unpackfs")));
        let last = outcome.events.last().unwrap();
        assert!(
            last.contains("job=partition") && last.contains("percent=100"),
            "{last}"
        );
        // Tree complete, including the etc/localtime symlink
        // the interrupted unpackfs had already created.
        assert_eq!(
            std::fs::read_to_string(root.join("etc/machine-id")).unwrap(),
            format!("{MACHINE_ID}\n")
        );
        assert!(root.join("boot/grub/grub.cfg").exists());
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(root.join("etc/localtime")).unwrap(),
            PathBuf::from(format!("/usr/share/zoneinfo/{}", manifest.timezone))
        );
        // GPT written by the resumed partition job.
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&image).unwrap();
            file.seek(SeekFrom::Start(SECTOR)).unwrap();
            let mut sig = [0u8; 8];
            file.read_exact(&mut sig).unwrap();
            assert_eq!(&sig, b"EFI PART");
        }
        let journal = InstallJournal::load(&journal_path).unwrap();
        assert_eq!(journal.phase, JournalPhase::Completed);
        assert_eq!(journal.failure_code, None);
        assert!(journal.jobs.iter().all(|j| j.phase == JobPhase::Done));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_identity_mismatch_refuses_untouched() {
        let (dir, image, root, journal_path, manifest) = interrupted("resume-identity");
        let journal_before = std::fs::read(&journal_path).unwrap();
        // Wrong manifest digest.
        let mut wrong = manifest.clone();
        wrong.digest_hex = "b".repeat(64);
        let err = execute_sandbox_resume(
            &wrong,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-identity-mismatch");
        assert!(
            err[0].message.contains("manifest digest"),
            "{}",
            err[0].message
        );
        // Disk serial the journal never sealed.
        let mut wrong = manifest.clone();
        wrong.disk_serial = "SERIAL999".into();
        let err = execute_sandbox_resume(
            &wrong,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-identity-mismatch");
        assert!(err[0].message.contains("disk serial"), "{}", err[0].message);
        // Different job module sequence, same digest field.
        let mut wrong = manifest.clone();
        wrong.jobs.swap(3, 4);
        let err = execute_sandbox_resume(
            &wrong,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-identity-mismatch");
        assert!(
            err[0].message.contains("job module sequence"),
            "{}",
            err[0].message
        );
        assert_eq!(std::fs::read(&journal_path).unwrap(), journal_before);
        assert!(head_is_zero(&image), "nothing executed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_completed_and_not_started_refuse() {
        let manifest = parsed();
        let dir = temp_dir("resume-states");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        // Completed journal refuses, byte-identical after.
        execute_sandbox_journaled(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap();
        let before = std::fs::read(&journal_path).unwrap();
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-not-resumable");
        assert!(err[0].message.contains("completed"), "{}", err[0].message);
        assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        // Fresh dispatched journal (no job started) is
        // start-from-the-beginning territory, not resume.
        let mut fresh = InstallJournal::from_parsed(&manifest).unwrap();
        fresh.mark_validated().unwrap();
        fresh.mark_dispatched().unwrap();
        fresh.save(&journal_path).unwrap();
        let before = std::fs::read(&journal_path).unwrap();
        let root2 = dir.join("target2");
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root2,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-not-resumable");
        assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        assert!(!root2.exists(), "nothing executed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_missing_and_corrupt_journal_refuse() {
        let manifest = parsed();
        let dir = temp_dir("resume-missing-corrupt");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-missing");
        assert!(!journal_path.exists(), "missing journal not created");
        assert!(!root.exists(), "nothing executed");
        std::fs::write(&journal_path, "not a journal\n").unwrap();
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-unreadable");
        assert_eq!(
            std::fs::read_to_string(&journal_path).unwrap(),
            "not a journal\n",
            "corrupt journal untouched"
        );
        assert!(!root.exists(), "nothing executed");
        assert!(head_is_zero(&image));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_skips_done_jobs_and_never_rewrites_done_partition() {
        use crate::install_journal::JournalPhase;
        let manifest = parsed();
        let dir = temp_dir("resume-skips-done");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        // Craft a journal (via the transition API) where
        // partition, mount, unpackfs and machineid are Done:
        // resume must skip all four, and the Done partition
        // means the GPT is not written again.
        let mut journal = InstallJournal::from_parsed(&manifest).unwrap();
        journal.mark_validated().unwrap();
        journal.mark_dispatched().unwrap();
        for module in ["partition", "mount", "unpackfs", "machineid"] {
            let index = manifest
                .jobs
                .iter()
                .position(|j| j.module == module)
                .unwrap();
            journal.job_started(index).unwrap();
            journal.job_done(index).unwrap();
        }
        journal.save(&journal_path).unwrap();
        // A file an early Done job wrote, modified after the
        // interruption: resume must not rewrite it.
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/machine-id"), "marker\n").unwrap();
        let outcome = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap();
        assert!(
            outcome.events[0].contains("install_resumed")
                && outcome.events[0].contains("from_job=4"),
            "{}",
            outcome.events[0]
        );
        for module in ["partition", "mount", "unpackfs", "machineid"] {
            assert!(
                !outcome
                    .events
                    .iter()
                    .any(|e| e.contains("job_started") && e.contains(&format!("job={module}"))),
                "done job {module} must not re-run: {:?}",
                outcome.events
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join("etc/machine-id")).unwrap(),
            "marker\n",
            "done job's file not rewritten"
        );
        assert!(root.join("etc/fstab").exists());
        assert!(root.join("boot/grub/grub.cfg").exists());
        assert!(
            head_is_zero(&image),
            "done partition job: GPT never rewritten"
        );
        let journal = InstallJournal::load(&journal_path).unwrap();
        assert_eq!(journal.phase, JournalPhase::Completed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_manual_intervention_refuses_untouched() {
        let manifest = parsed();
        let dir = temp_dir("resume-manual");
        let image = image_in(&dir, 600);
        let root = dir.join("target");
        let journal_path = dir.join("install.journal");
        // Started destructive partition job: the disk may be
        // half-rewritten; never resume past it automatically.
        let mut journal = InstallJournal::from_parsed(&manifest).unwrap();
        journal.mark_validated().unwrap();
        journal.mark_dispatched().unwrap();
        journal.job_started(0).unwrap();
        journal.save(&journal_path).unwrap();
        let before = std::fs::read(&journal_path).unwrap();
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert_eq!(err[0].code, "journal-not-resumable");
        assert!(
            err[0].message.contains("manual intervention")
                && err[0].message.contains("destructive-job-interrupted"),
            "{}",
            err[0].message
        );
        assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        assert!(!root.exists(), "nothing executed");
        assert!(head_is_zero(&image));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resume_preflight_refusal_leaves_journal_untouched() {
        let (dir, image, root, journal_path, mut manifest) = interrupted("resume-preflight");
        let before = std::fs::read(&journal_path).unwrap();
        // Preflight still runs on resume (LUKS here) and a
        // refusal there must not consume the failure record:
        // the journal stays Failed, byte-identical.
        manifest.encrypt_root = true;
        let err = execute_sandbox_resume(
            &manifest,
            &image,
            &root,
            MACHINE_ID,
            &user_password(),
            &journal_path,
        )
        .unwrap_err();
        assert!(err.iter().any(|r| r.code == "luks-unavailable"), "{err:?}");
        assert_eq!(std::fs::read(&journal_path).unwrap(), before);
        assert!(head_is_zero(&image));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tree_failure_leaves_image_untouched_and_states_partial_tree() {
        // A file entry with an over-long component fails
        // mid-unpackfs, after earlier tree writes. The GPT
        // (written last) must not have been touched, and the
        // refusal must state the partial-tree outcome.
        let mut manifest = parsed();
        manifest
            .files
            .push(file_entry(&format!("etc/{}", "a".repeat(300)), "0644"));
        let (dir, image, root, result) = attempt(&manifest, "tree-failure");
        let err = result.unwrap_err();
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].code, "sandbox-execution-failed");
        assert!(
            err[0].message.contains("GPT was not written"),
            "{}",
            err[0].message
        );
        assert!(
            err[0].message.contains("partial target tree"),
            "{}",
            err[0].message
        );
        assert!(
            head_is_zero(&image),
            "GPT must be untouched on tree failure"
        );
        assert!(root.exists(), "partial tree remains for inspection");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn partition(
        device: &str,
        mount: &str,
        fs: &str,
        role: &str,
        format: bool,
        start_mib: Option<u64>,
        size_mib: u64,
    ) -> ParsedPartition {
        ParsedPartition {
            device: device.into(),
            mount: mount.into(),
            start_mib,
            size_mib,
            fs: fs.into(),
            role: role.into(),
            format,
        }
    }

    #[test]
    fn bios_grub_gets_ef02_type_guid() {
        let bios = partition(
            "/dev/sda1",
            "bios_grub",
            "none",
            "bios_grub",
            false,
            Some(1),
            2,
        );
        assert_eq!(
            guid_text(&type_guid(&bios)),
            "21686148-6449-6e6f-744e-656564454649"
        );
        // Neighbours keep their well-known GUIDs.
        let esp = partition(
            "/dev/sda1",
            "/boot/efi",
            "fat32",
            "esp",
            true,
            Some(1),
            1024,
        );
        assert_eq!(
            guid_text(&type_guid(&esp)),
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        );
        let home = partition("/dev/sda3", "/home", "ext4", "home", false, None, 10240);
        assert_eq!(
            guid_text(&type_guid(&home)),
            "933ac7e1-2eb4-4f13-b844-0e14e2aef915"
        );
        let swap = partition("/dev/sda4", "swap", "swap", "swap", true, None, 4096);
        assert_eq!(
            guid_text(&type_guid(&swap)),
            "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
        );
    }

    #[test]
    fn luks_bundle_contents_and_presence_rules() {
        let mut manifest = parsed();
        // Plain: no crypttab/conf-hook content.
        assert!(crypttab_conf(&manifest).is_none());
        assert!(cryptsetup_conf_hook(&manifest).is_none());
        // Encrypting: bundle contents mirror configgen, with
        // the placeholder container UUID of the root device.
        manifest.encrypt_root = true;
        let root_device = manifest
            .partitions
            .iter()
            .find(|p| p.mount == "/")
            .unwrap()
            .device
            .clone();
        let crypttab = crypttab_conf(&manifest).unwrap();
        assert!(
            crypttab.contains(&format!(
                "{LUKS_MAPPER_NAME} UUID=00000000-0000-4000-8000-{:012} none luks",
                device_partition_number(&root_device)
            )),
            "{crypttab}"
        );
        assert!(cryptsetup_conf_hook(&manifest)
            .unwrap()
            .contains("CRYPTSETUP=y"));
        assert!(install_secrets_conf(&manifest).contains("luks_passphrase=required-at-execute-fd"));
        // Presence: encrypting manifest missing the sealed
        // crypttab/conf-hook refuses preflight (in addition
        // to the honest LUKS execution refusal); plain
        // manifest carrying them refuses too.
        let mut refusals = Vec::new();
        preflight_manifest(&manifest, &mut refusals);
        assert!(
            refusals
                .iter()
                .any(|r| r.code == "plan-inconsistent" && r.message.contains("etc/crypttab")),
            "{refusals:?}"
        );
        assert!(
            refusals.iter().any(|r| r.code == "plan-inconsistent"
                && r.message.contains("etc/cryptsetup-initramfs/conf-hook")),
            "{refusals:?}"
        );
        let mut plain = parsed();
        plain.files.push(file_entry("etc/crypttab", "0644"));
        let mut refusals = Vec::new();
        preflight_manifest(&plain, &mut refusals);
        assert!(
            refusals
                .iter()
                .any(|r| r.code == "plan-inconsistent" && r.message.contains("etc/crypttab")),
            "{refusals:?}"
        );
        // Missing install-secrets.conf refuses in any plan.
        let mut plain = parsed();
        plain
            .files
            .retain(|f| f.path != "etc/crabby/install-secrets.conf");
        let mut refusals = Vec::new();
        preflight_manifest(&plain, &mut refusals);
        assert!(
            refusals.iter().any(
                |r| r.code == "plan-inconsistent" && r.message.contains("install-secrets.conf")
            ),
            "{refusals:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn manual_home_swap_bios_format_rules() {
        // A manual plan: existing ESP (never formatted),
        // root (formatted), home (kept: format=false),
        // swap (mkswap). Executes in the sandbox; fstab
        // carries /home and the swap none line.
        let mut manifest = parsed();
        manifest.mode = "manual".into();
        manifest.partitions = vec![
            partition(
                "/dev/nvme0n1p1",
                "/boot/efi",
                "fat32",
                "esp",
                false,
                None,
                1024,
            ),
            partition(
                "/dev/nvme0n1p2",
                "/",
                "ext4",
                "root",
                true,
                None,
                200 * 1024,
            ),
            partition(
                "/dev/nvme0n1p3",
                "/home",
                "xfs",
                "home",
                false,
                None,
                100 * 1024,
            ),
            partition("/dev/nvme0n1p4", "swap", "swap", "swap", true, None, 4096),
        ];
        let (dir, _image, root, result) = attempt(&manifest, "manual-home-kept");
        result.unwrap();
        let fstab = std::fs::read_to_string(root.join("etc/fstab")).unwrap();
        assert!(fstab.contains(" /home xfs "), "{fstab}");
        assert!(fstab.contains(" none swap sw 0 0"), "{fstab}");
        let _ = std::fs::remove_dir_all(&dir);
        // Home format=true is the user's other valid choice.
        let mut formatted = manifest.clone();
        formatted.partitions[2].format = true;
        formatted.partitions[2].fs = "ext4".into();
        let mut refusals = Vec::new();
        preflight_manifest(&formatted, &mut refusals);
        assert!(refusals.is_empty(), "{refusals:?}");
        // Violations refuse preflight: ESP/bios_grub
        // formatted, root/swap unformatted, bios_grub with a
        // filesystem, existing partition in erase mode.
        let cases: [(fn(&mut ParsedManifest), &str); 6] = [
            (|m| m.partitions[0].format = true, "partition-format"),
            (|m| m.partitions[1].format = false, "partition-format"),
            (|m| m.partitions[3].format = false, "partition-format"),
            (
                |m| {
                    m.partitions[0] = partition(
                        "/dev/nvme0n1p1",
                        "bios_grub",
                        "none",
                        "bios_grub",
                        true,
                        None,
                        2,
                    );
                },
                "partition-format",
            ),
            (
                |m| {
                    m.partitions[0] = partition(
                        "/dev/nvme0n1p1",
                        "bios_grub",
                        "ext4",
                        "bios_grub",
                        false,
                        None,
                        2,
                    );
                },
                "partition-format",
            ),
            (|m| m.mode = "erase-disk".into(), "partition-geometry"),
        ];
        for (index, (mutate, code)) in cases.into_iter().enumerate() {
            let mut m = manifest.clone();
            mutate(&mut m);
            let mut refusals = Vec::new();
            preflight_manifest(&m, &mut refusals);
            assert!(
                refusals.iter().any(|r| r.code == code),
                "case {index}: {refusals:?}"
            );
        }
        // BIOS manual plan: bios_grub existing, unformatted,
        // no mount dir and no fstab line for it.
        let mut bios = manifest.clone();
        bios.bootloader = "GRUB (BIOS/GPT)".into();
        bios.partitions[0] = partition(
            "/dev/nvme0n1p1",
            "bios_grub",
            "none",
            "bios_grub",
            false,
            None,
            2,
        );
        let (dir, _image, root, result) = attempt(&bios, "manual-bios");
        result.unwrap();
        assert!(!root.join("bios_grub").exists());
        let fstab = std::fs::read_to_string(root.join("etc/fstab")).unwrap();
        assert!(!fstab.contains("bios_grub"), "{fstab}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mutated_manifest_false_ready_shapes_refuse_preflight() {
        let cases: [(fn(&mut ParsedManifest), &str); 8] = [
            (|m| m.disk_is_boot_medium = true, "boot-medium"),
            (|m| m.mode = "wipe-everything".into(), "manifest-mode"),
            (|m| m.digest_hex = "not-a-digest".into(), "manifest-digest"),
            (
                |m| m.partitions[1].device = "/dev/sdz9".into(),
                "partition-device-unbound",
            ),
            (|m| m.partitions[1].size_mib = 1, "partition-geometry"),
            (|m| m.jobs[0].destructive = false, "job-destructive-flag"),
            (|m| m.destructive_jobs = 0, "destructive-count"),
            (
                |m| m.files.push(file_entry("etc/sudoers", "0644")),
                "file-sensitive-path",
            ),
        ];
        for (index, (mutate, code)) in cases.into_iter().enumerate() {
            let mut manifest = parsed();
            mutate(&mut manifest);
            let mut refusals = Vec::new();
            preflight_manifest(&manifest, &mut refusals);
            assert!(
                refusals.iter().any(|r| r.code == code),
                "case {index}: {refusals:?}"
            );
        }
        // Admin tree carries real sudoers content, not the
        // empty sealed placeholder.
        let manifest = parsed();
        assert!(manifest.admin);
        let (dir, _image, root, result) = attempt(&manifest, "sudoers-content");
        result.unwrap();
        let sudoers =
            std::fs::read_to_string(root.join(format!("etc/sudoers.d/{}", manifest.username)))
                .unwrap();
        assert!(sudoers.contains("ALL=(ALL:ALL) ALL"), "{sudoers}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_target_file_refuses_hard_link_to_outside() {
        let dir = temp_dir("hardlink");
        let root = dir.join("target");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep\n").unwrap();
        std::fs::hard_link(&victim, root.join("etc/passwd")).unwrap();
        let mut written = Vec::new();
        assert!(write_target_file(&root, "etc/passwd", "evil\n", 0o644, &mut written).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crc32_matches_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
