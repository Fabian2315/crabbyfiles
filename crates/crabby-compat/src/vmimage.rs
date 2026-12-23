//! VM disk-image and snapshot model.
//!
//! Real parts: [`inspect_image`] reads the actual qcow2 header
//! (magic, version, virtual size, cluster size, backing-file
//! reference, internal snapshot count) and validates its L1
//! (active and snapshot), L2 contents, refcount, and snapshot
//! tables against the file -- including data-cluster
//! refcount consistency -- before calling the format
//! verified, [`validate_backing_chain`]
//! walks the real backing chain on disk with cycle/depth guards,
//! and [`parse_qemu_snapshot_list`] parses real
//! `qemu-img snapshot -l` output. The image/snapshot registry
//! persists as local text and validates its own tree (parents,
//! cycles, children) before any plan is built.
//!
//! Plans, honestly: creating/reverting/deleting snapshots,
//! cloning, and resizing produce `qemu-img` argv. Execution is
//! guarded and opt-in ([`execute_image_plan`]): dry-run by
//! default, subcommand allowlist, destination/image existence
//! re-checked when the command plan is built for execution, and
//! overlay file-operation plans are refused rather than faked.
//! A snapshot of a running VM is refused in-plan because
//! `qemu-img` on a live image can corrupt it.

use crate::exec::{
    execute, CommandPlan, ExecError, ExecMode, ExecOutcome, PlanKind, DEFAULT_CAPTURE_CAP,
};
use crate::textfmt::{
    esc, esc_display, open_store_file, refuse_symlinked_store_parent, unesc_strict,
};
use crate::vm::{GuestOs, VmState};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Qcow2,
    Raw,
    Vdi,
    Vmdk,
    Unknown,
}

impl ImageFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
            Self::Vdi => "VDI",
            Self::Vmdk => "VMDK",
            Self::Unknown => "unknown",
        }
    }
    fn from_extension(path: &Path) -> Self {
        match path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .as_deref()
        {
            Some("qcow2") | Some("qcow") => Self::Qcow2,
            Some("raw") | Some("img") => Self::Raw,
            Some("vdi") => Self::Vdi,
            Some("vmdk") => Self::Vmdk,
            _ => Self::Unknown,
        }
    }
}

/// Bitmaps header extension: where the bitmap directory
/// lives. [`inspect_image`] walks the directory entries,
/// bitmap tables, and bitmap data clusters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qcow2BitmapDirectory {
    pub bitmap_count: u32,
    pub offset: u64,
    pub size: u64,
}

/// Full-disk-encryption header pointer extension (LUKS):
/// cluster-aligned offset and written length of the
/// encryption header clusters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qcow2EncryptionHeader {
    pub offset: u64,
    pub length: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qcow2Header {
    pub version: u32,
    pub virtual_size_bytes: u64,
    pub cluster_bits: u32,
    /// Backing file path exactly as stored (may be relative to
    /// the image's directory).
    pub backing_file: Option<String>,
    pub internal_snapshots: u32,
    pub encrypted: bool,
    /// L1 table entry count and its cluster-aligned offset.
    pub l1_size: u32,
    pub l1_table_offset: u64,
    /// Refcount table cluster-aligned offset and size in clusters.
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    /// Refcount entry width is `1 << refcount_order` bits
    /// (implicitly 4, i.e. 16-bit entries, in version 2).
    pub refcount_order: u32,
    /// Snapshot table cluster-aligned offset (0 when none).
    pub snapshots_offset: u64,
    /// Compatible feature: refcounts may be stale, so refcount
    /// block contents are not proof of anything.
    pub lazy_refcounts: bool,
    /// Backing-file format name from its header extension,
    /// when present (only with a backing file).
    pub backing_format: Option<String>,
    /// Bitmap directory location from the bitmaps header
    /// extension, when present.
    pub bitmap_directory: Option<Qcow2BitmapDirectory>,
    /// Bitmaps autoclear bit: bitmap data is consistent and
    /// no bitmap may carry the in-use flag.
    pub autoclear_bitmaps: bool,
    /// Encryption header location from the FDE pointer
    /// extension; present exactly for LUKS images.
    pub encryption_header: Option<Qcow2EncryptionHeader>,
}

/// Reader limits, far above real images, that keep a hostile
/// header from forcing unbounded allocation or scanning: table
/// entry counts are refused past these caps before any buffer
/// is sized from them, and table scans stream in fixed chunks.
const MAX_QCOW2_L1_ENTRIES: u32 = 1 << 22;
const MAX_QCOW2_REFCOUNT_TABLE_ENTRIES: u64 = 1 << 22;
const MAX_QCOW2_SNAPSHOTS: u32 = 100_000;
/// L2-content audit limits: total table entries visited
/// (active + snapshot L1s, distinct L2 contents, and the
/// per-view duplicate rescan) and total computed cluster
/// references collected. Far above ordinary images (the
/// visit cap covers a multi-TB guest at 64 KiB clusters);
/// past them an image does not verify rather than forcing
/// unbounded scanning or allocation from a hostile file.
const MAX_QCOW2_AUDIT_ENTRY_VISITS: u64 = 1 << 27;
const MAX_QCOW2_AUDIT_REFERENCES: usize = 1 << 25;
/// Host cluster offsets in qcow2 entries are 56 bits wide.
const QCOW2_OFFSET_LIMIT: u64 = 1 << 56;
const QCOW2_ENTRY_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}
fn be_u64(b: &[u8], off: usize) -> Option<u64> {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(b.get(off..off + 8)?);
    Some(u64::from_be_bytes(raw))
}

/// Parse a qcow2 header from the first bytes of a file. Layout per
/// the QEMU qcow2 spec: magic `QFI\xfb`, then big-endian fields.
/// The backing-file name and header extensions live in the
/// header cluster, so `bytes` must cover them (callers read
/// the first header cluster, capped at 2 MiB).
///
/// This checks everything decidable from the header alone:
/// feature/crypt/refcount-order sanity, L1 coverage of the
/// virtual size, cluster alignment plus mutual overlap of
/// the header cluster, L1 table, refcount table, and snapshot
/// table, and the header extension area (bounds, duplicate
/// types, known-extension field sanity, and the spec's
/// presence rules: bitmaps autoclear requires the bitmaps
/// extension, LUKS requires the encryption-header pointer
/// and no other crypt method may carry one). It does *not*
/// prove those tables exist in the file; [`inspect_image`]
/// additionally validates the tables against the actual
/// file before calling a format verified.
pub fn parse_qcow2_header(bytes: &[u8]) -> Option<Qcow2Header> {
    if bytes.len() < 72 || &bytes[0..4] != b"QFI\xfb" {
        return None;
    }
    let version = be_u32(bytes, 4)?;
    if version != 2 && version != 3 {
        return None;
    }
    // Spec field validation: a header outside these bounds is
    // not a usable qcow2, however good the magic looks.
    // cluster_bits 9..=21, crypt_method 0/1/2 only.
    let cluster_bits = be_u32(bytes, 20)?;
    if !(9..=21).contains(&cluster_bits) {
        return None;
    }
    let crypt_method = be_u32(bytes, 32)?;
    // 0 none, 1 AES (deprecated, version 2 only), 2 LUKS
    // (version 3 only).
    if crypt_method > 2
        || (crypt_method == 2 && version != 3)
        || (crypt_method == 1 && version != 2)
    {
        return None;
    }
    let cluster_size = 1u64 << cluster_bits;
    // v3 fixed header is 104 bytes with header_length at 100
    // and incompatible_features at 72: a truncated v3 header,
    // a short/oversized header_length, or any incompatible
    // feature (dirty/corrupt/external-data/compression-type/
    // extended-L2, known or unknown) is refused -- this reader
    // supports none of them, and the spec requires refusing
    // unknown incompatible bits. Autoclear bits other than
    // bitmaps (bit 0) are likewise refused: raw-external-data
    // (bit 1) means the data is not in this file at all, and an
    // unknown autoclear bit may change semantics this reader
    // cannot clear. Compatible bits may be ignored per spec;
    // lazy refcounts (bit 0) is recorded because it voids
    // refcount-content checks. Refcount entries are
    // `1 << refcount_order` bits wide, at most 64.
    let (header_len, refcount_order, lazy_refcounts, autoclear_bitmaps) = if version == 3 {
        if bytes.len() < 104 {
            return None;
        }
        if be_u64(bytes, 72)? != 0 {
            return None;
        }
        let lazy_refcounts = be_u64(bytes, 80)? & 1 != 0;
        let autoclear = be_u64(bytes, 88)?;
        if autoclear & !1 != 0 {
            return None;
        }
        let autoclear_bitmaps = autoclear & 1 != 0;
        let refcount_order = be_u32(bytes, 96)?;
        if refcount_order > 6 {
            return None;
        }
        let header_length = be_u32(bytes, 100)? as u64;
        if header_length < 104 || header_length > cluster_size || header_length % 8 != 0 {
            return None;
        }
        // A compression_type byte (offset 104, present only
        // when header_length covers it) without the matching
        // incompatible feature bit is forged; with the bit set
        // the image was already refused above.
        if header_length >= 112 && *bytes.get(104)? != 0 {
            return None;
        }
        // Bytes between the fixed fields and header_length are
        // reserved (compression_type at 104 included: it is 0
        // above whenever present).
        if header_length > 104
            && bytes
                .get(104..header_length as usize)?
                .iter()
                .any(|&c| c != 0)
        {
            return None;
        }
        (
            header_length,
            refcount_order,
            lazy_refcounts,
            autoclear_bitmaps,
        )
    } else {
        (72, 4, false, false)
    };
    let virtual_size_bytes = be_u64(bytes, 24)?;
    // Same bounds every other format here enforces (VDI/VMDK/
    // raw): a whole number of sectors within the size cap. An
    // over-cap or ragged virtual size is not a disk any plan
    // in this crate may call verified.
    if virtual_size_bytes == 0
        || virtual_size_bytes % 512 != 0
        || virtual_size_bytes > MAX_IMAGE_BYTES
    {
        return None;
    }
    let l1_size = be_u32(bytes, 36)?;
    let l1_table_offset = be_u64(bytes, 40)?;
    let refcount_table_offset = be_u64(bytes, 48)?;
    let refcount_table_clusters = be_u32(bytes, 56)?;
    // nb_snapshots is at 60 (56 is refcount_table_clusters);
    // a snapshot count without a cluster-aligned snapshot
    // table offset, or an offset with no snapshots, is forged.
    let nb_snapshots = be_u32(bytes, 60)?;
    let snapshots_offset = be_u64(bytes, 64)?;
    if nb_snapshots > MAX_QCOW2_SNAPSHOTS || (nb_snapshots == 0) != (snapshots_offset == 0) {
        return None;
    }
    // The L1 table must cover the whole virtual disk: each L1
    // entry maps one L2 table of `cluster_size / 8` entries.
    // A short L1 table makes the tail of the disk unaddressable
    // however plausible the header looks. (A longer L1 table
    // is legitimate growth headroom.)
    if l1_size > MAX_QCOW2_L1_ENTRIES {
        return None;
    }
    let coverage_per_l1 = (cluster_size / 8) as u128 * cluster_size as u128;
    let required_l1 = (virtual_size_bytes as u128).div_ceil(coverage_per_l1);
    if (l1_size as u128) < required_l1 {
        return None;
    }
    // Table placement: cluster-aligned, outside the header
    // cluster, within the 56-bit host-offset space, and the
    // cluster-rounded ranges must not overlap each other or
    // the header cluster. The snapshot table range uses the
    // minimum entry size (40 bytes) here; the exact table end
    // is checked against the file in `inspect_image`.
    let table_range = |offset: u64, bytes_len: u64| -> Option<(u64, u64)> {
        if offset < cluster_size || offset % cluster_size != 0 || offset >= QCOW2_OFFSET_LIMIT {
            return None;
        }
        let end = offset.checked_add(bytes_len)?;
        let rounded = end.checked_add(cluster_size - 1)? / cluster_size * cluster_size;
        Some((offset, rounded))
    };
    let mut ranges = vec![(0, cluster_size)];
    if l1_size > 0 {
        ranges.push(table_range(l1_table_offset, l1_size as u64 * 8)?);
    } else if l1_table_offset != 0 {
        return None;
    }
    if refcount_table_clusters == 0 {
        return None;
    }
    let refcount_table_bytes = refcount_table_clusters as u64 * cluster_size;
    if refcount_table_bytes / 8 > MAX_QCOW2_REFCOUNT_TABLE_ENTRIES {
        return None;
    }
    ranges.push(table_range(refcount_table_offset, refcount_table_bytes)?);
    if nb_snapshots > 0 {
        ranges.push(table_range(snapshots_offset, nb_snapshots as u64 * 40)?);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        return None;
    }
    let backing_offset = be_u64(bytes, 8)?;
    let backing_size = be_u32(bytes, 16)?;
    // Strict backing reference: offset and size are either both
    // zero (no backing file) or both set, the name sits after
    // the fixed 72-byte header, within the bytes read, at most
    // the qcow2-spec 1023 bytes, and is strict UTF-8 with no
    // control/NUL bytes. Anything else is an unparseable header,
    // never a lossy-mangled path or a silently dropped backing
    // reference (which would make a chain look standalone).
    let backing_file = match (backing_offset, backing_size) {
        (0, 0) => None,
        (offset, size)
            if offset >= header_len
                && size > 0
                && size <= 1023
                && offset
                    .checked_add(size as u64)
                    .is_some_and(|end| end <= cluster_size) =>
        {
            let start = usize::try_from(offset).ok()?;
            let end = start.checked_add(size as usize)?;
            let raw = bytes.get(start..end)?;
            let name = std::str::from_utf8(raw).ok()?;
            if name.is_empty() || name.chars().any(|c| c.is_control() || is_format_spoof(c)) {
                return None;
            }
            Some(name.to_string())
        }
        _ => return None,
    };
    // Header extensions: type/length pairs after the fixed
    // header, data padded to 8 bytes, terminated by a zero
    // type, all before the backing-file name (or the end of
    // the header cluster). Each type appears at most once.
    // Unknown extensions are ignored per spec; known ones
    // get field sanity plus their presence rules. Bytes past
    // the end marker are backing name / padding and are not
    // interpreted.
    let ext_limit = if backing_offset != 0 {
        backing_offset
    } else {
        cluster_size
    };
    let mut cursor = header_len;
    let mut trailing_start = ext_limit;
    let mut seen_types: Vec<u32> = Vec::new();
    let mut backing_format: Option<String> = None;
    let mut bitmap_directory: Option<Qcow2BitmapDirectory> = None;
    let mut encryption_header: Option<Qcow2EncryptionHeader> = None;
    loop {
        if cursor == ext_limit {
            break;
        }
        if cursor + 8 > ext_limit {
            return None;
        }
        let at = usize::try_from(cursor).ok()?;
        let ext_type = be_u32(bytes, at)?;
        let ext_len = be_u32(bytes, at + 4)? as u64;
        if ext_type == 0 {
            if ext_len != 0 {
                return None;
            }
            trailing_start = cursor + 8;
            break;
        }
        if seen_types.contains(&ext_type) {
            return None;
        }
        seen_types.push(ext_type);
        let data_start = cursor + 8;
        let data_end = data_start.checked_add(ext_len)?;
        let padded_end = data_end.checked_add(7)? / 8 * 8;
        if padded_end > ext_limit {
            return None;
        }
        // Padding to the 8-byte boundary is written zero; a
        // non-zero pad is hidden data no reader interprets.
        if bytes
            .get(data_end as usize..padded_end as usize)?
            .iter()
            .any(|&c| c != 0)
        {
            return None;
        }
        let data = bytes.get(data_start as usize..data_end as usize)?;
        match ext_type {
            // Backing file format name string.
            0xe279_2aca => {
                if backing_file.is_none() || data.is_empty() || data.len() > 1023 {
                    return None;
                }
                let name = std::str::from_utf8(data).ok()?;
                // A QEMU block-driver token (qcow2, raw, vmdk):
                // lowercase, no punctuation/space. Anything else
                // names no driver QEMU can open the backing with.
                if name.len() > 32
                    || !name.as_bytes()[0].is_ascii_lowercase()
                    || !name.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'
                    })
                {
                    return None;
                }
                backing_format = Some(name.to_string());
            }
            // Feature name table: 48-byte entries of
            // type (0 incompatible, 1 compatible, 2 autoclear),
            // bit number, and a zero-padded printable name.
            0x6803_f857 => {
                if data.is_empty() || data.len() % 48 != 0 {
                    return None;
                }
                let mut seen_features: Vec<(u8, u8)> = Vec::new();
                let mut seen_feature_names: Vec<&[u8]> = Vec::new();
                for entry in data.chunks_exact(48) {
                    if entry[0] > 2 || entry[1] > 63 || entry[2] == 0 {
                        return None;
                    }
                    // One name per (type, bit): a second entry
                    // for the same feature is ambiguous.
                    if seen_features.contains(&(entry[0], entry[1])) {
                        return None;
                    }
                    seen_features.push((entry[0], entry[1]));
                    let name = &entry[2..48];
                    let name_len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                    if name[..name_len]
                        .iter()
                        .any(|&c| !(0x20..=0x7e).contains(&c))
                        || name[name_len..].iter().any(|&c| c != 0)
                    {
                        return None;
                    }
                    // Known features carry their spec names; a
                    // forged name misdescribes the bit it labels.
                    let known: Option<&[u8]> = match (entry[0], entry[1]) {
                        (0, 0) => Some(b"dirty bit"),
                        (0, 1) => Some(b"corrupt bit"),
                        (0, 2) => Some(b"external data file"),
                        (0, 3) => Some(b"compression type"),
                        (0, 4) => Some(b"extended L2 entries"),
                        (1, 0) => Some(b"lazy refcounts"),
                        (2, 0) => Some(b"bitmaps"),
                        (2, 1) => Some(b"raw external data"),
                        _ => None,
                    };
                    if known.is_some_and(|k| k != &name[..name_len]) {
                        return None;
                    }
                    // One bit per name too: the same label on
                    // two bits makes the table ambiguous.
                    if seen_feature_names.contains(&&name[..name_len]) {
                        return None;
                    }
                    seen_feature_names.push(&name[..name_len]);
                }
            }
            // Bitmaps extension. A present extension with the
            // autoclear bit clear means inconsistent bitmap
            // data, which a reader that ignores bitmaps may
            // still open; the directory range is validated
            // against the file in `inspect_image` either way.
            0x2385_2875 => {
                // Bitmaps are a version-3 feature (the autoclear
                // field does not exist in v2) and the extension
                // is exactly 24 bytes.
                if version != 3 || data.len() != 24 {
                    return None;
                }
                let bitmap_count = be_u32(data, 0)?;
                let reserved = be_u32(data, 4)?;
                let size = be_u64(data, 8)?;
                let offset = be_u64(data, 16)?;
                // Each directory entry is 32 fixed bytes plus a
                // non-empty name, padded to 8: at least 40.
                if bitmap_count == 0
                    || reserved != 0
                    || size % 8 != 0
                    || size < bitmap_count as u64 * 40
                    || offset < cluster_size
                    || offset % cluster_size != 0
                    || offset >= QCOW2_OFFSET_LIMIT
                {
                    return None;
                }
                bitmap_directory = Some(Qcow2BitmapDirectory {
                    bitmap_count,
                    offset,
                    size,
                });
            }
            // Full-disk-encryption header pointer.
            0x0537_be77 => {
                if data.len() != 16 {
                    return None;
                }
                let offset = be_u64(data, 0)?;
                let length = be_u64(data, 8)?;
                // The LUKS1 header struct is 592 bytes and the
                // written length covers whole 512-byte sectors
                // of header + key material.
                if length < 592
                    || length % 512 != 0
                    || offset < cluster_size
                    || offset % cluster_size != 0
                    || offset >= QCOW2_OFFSET_LIMIT
                {
                    return None;
                }
                encryption_header = Some(Qcow2EncryptionHeader { offset, length });
            }
            // External data file name: only meaningful with
            // the external-data incompatible feature, which
            // this reader already refused above.
            0x4441_5441 => return None,
            _ => {}
        }
        cursor = padded_end;
    }
    // Unused header-cluster bytes are written zero: after the
    // extension terminator (up to the backing name or cluster
    // end) and after the backing name. Non-zero there is
    // hidden data no reader interprets. Only the bytes the
    // caller actually read can be checked.
    let cluster_end = (cluster_size as usize).min(bytes.len());
    let zero_range = |from: u64, to: usize| -> bool {
        let from = from as usize;
        from >= to
            || bytes
                .get(from..to)
                .is_some_and(|r| r.iter().all(|&c| c == 0))
    };
    if !zero_range(trailing_start, (ext_limit as usize).min(cluster_end)) {
        return None;
    }
    if backing_offset != 0 && !zero_range(backing_offset + backing_size as u64, cluster_end) {
        return None;
    }
    // Presence rules: the bitmaps autoclear bit is an error
    // without the bitmaps extension, and the encryption
    // header pointer must be present exactly for LUKS.
    if autoclear_bitmaps && bitmap_directory.is_none() {
        return None;
    }
    if (crypt_method == 2) != encryption_header.is_some() {
        return None;
    }
    Some(Qcow2Header {
        version,
        virtual_size_bytes,
        cluster_bits,
        backing_file,
        internal_snapshots: nb_snapshots,
        encrypted: crypt_method != 0,
        l1_size,
        l1_table_offset,
        refcount_table_offset,
        refcount_table_clusters,
        refcount_order,
        snapshots_offset,
        lazy_refcounts,
        backing_format,
        bitmap_directory,
        autoclear_bitmaps,
        encryption_header,
    })
}

/// One parsed L2 table entry.
enum Qcow2L2Ref {
    /// No host cluster: unallocated, or reads as zeros.
    Unallocated,
    /// Standard cluster descriptor naming a whole host cluster
    /// (including zero-flag preallocation).
    Standard { offset: u64, copied: bool },
    /// Compressed cluster descriptor: data starts at `start`
    /// (usually unaligned) and occupies 512-byte sectors up to
    /// `sector_end`; the exact compressed length is known only
    /// by inflating the payload, which the audit does.
    Compressed { start: u64, sector_end: u64 },
}

/// Parse one L2 entry per the qcow2 spec: bit 63 copied
/// (standard clusters only, refcount exactly one), bit 62
/// compressed, bit 0 zero flag (version 3 standard only).
/// Reserved bits, unaligned/out-of-file standard offsets, and
/// compressed spans past EOF are refused.
fn parse_qcow2_l2_entry(
    entry: u64,
    version: u32,
    cluster_bits: u32,
    cluster: u64,
    file_len: u64,
) -> Option<Qcow2L2Ref> {
    let copied = entry & (1u64 << 63) != 0;
    if entry & (1u64 << 62) != 0 {
        if copied {
            return None;
        }
        // x = 62 - (cluster_bits - 8) low bits are the host
        // offset; bits x..61 count additional 512-byte sectors
        // beyond the sector containing the offset.
        let x = 62 - (cluster_bits - 8);
        let offset = entry & ((1u64 << x) - 1);
        if offset >= QCOW2_OFFSET_LIMIT {
            return None;
        }
        let additional = (entry >> x) & ((1u64 << (cluster_bits - 8)) - 1);
        let sector_end = (offset & !511).checked_add((additional + 1) * 512)?;
        if sector_end > file_len {
            return None;
        }
        return Some(Qcow2L2Ref::Compressed {
            start: offset,
            sector_end,
        });
    }
    // Standard descriptor: bits 56..61 and 1..8 are reserved.
    if entry & 0x3f00_0000_0000_01fe != 0 {
        return None;
    }
    if entry & 1 != 0 && version == 2 {
        return None;
    }
    let offset = entry & QCOW2_ENTRY_OFFSET_MASK;
    if offset == 0 {
        // Unallocated (optionally reading as zeros). Copied
        // with no cluster would claim a host offset of 0,
        // which only external data files may do, and those
        // are refused at header parse.
        return (!copied).then_some(Qcow2L2Ref::Unallocated);
    }
    if offset < cluster
        || offset % cluster != 0
        || offset.checked_add(cluster).is_none_or(|e| e > file_len)
    {
        return None;
    }
    Some(Qcow2L2Ref::Standard { offset, copied })
}

/// Does `[start, end)` intersect any of the sorted,
/// non-overlapping `ranges`?
fn qcow2_ranges_overlap(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
    let i = ranges.partition_point(|r| r.0 < end);
    i > 0 && ranges[i - 1].1 > start
}

/// Validate the qcow2 tables a parsed header claims against
/// the actual file, including L2 contents and data-cluster
/// refcount consistency:
///
/// - L1 (active and every snapshot), refcount, and snapshot
///   tables lie inside the file and overlap no other metadata;
///   the refcount table covers every cluster in the file with
///   no entries past EOF; snapshot entries fit with sane
///   field sizes.
/// - Every L2 table reachable from the active or a snapshot
///   L1 is a cluster-aligned in-file cluster overlapping no
///   metadata. Sharing an L2 table between L1 tables is
///   legitimate snapshot sharing; referencing it twice from
///   one L1 table is not.
/// - Allocated L1 entries name only guest bytes inside the
///   view's size (virtual size; snapshot disk + VM state),
///   and allocated L2 entries likewise against the widest
///   referencing view -- L1 growth headroom must stay zero.
/// - Every L2 entry parses per spec (reserved bits, copied /
///   compressed / zero-flag rules, alignment, file bounds).
///   Standard data clusters overlap no metadata or L2 table
///   and are not duplicated within one L1 view (active or a
///   single snapshot); sharing across views is legitimate.
///   Compressed spans overlap no metadata, standard data
///   cluster, or other compressed span beyond the shared
///   final sector packing the spec allows.
/// - Bitmap directory entries, bitmap tables, and bitmap
///   data clusters are walked: dirty-tracking type/flags/
///   granularity sanity, unique names, exact table coverage
///   of the virtual size, table-entry flag/offset rules,
///   bitmap data owned by exactly one entry aliasing no
///   metadata or guest data, and zero tail bits past the
///   virtual size in a partial last data cluster (an
///   all-ones flag there is likewise refused). Snapshot
///   extra data is walked: vm_state_size_large/disk_size
///   must be whole fields with nothing unknown past them,
///   agree with the u32 vm_state_size, and fit disk plus VM
///   state inside the snapshot L1; snapshot ids and names
///   are unique. A LUKS encryption header must carry a sane
///   LUKS1 struct (magic/version, QEMU-openable cipher/mode/
///   hash and mode-fitting key size, payload offset,
///   non-zero master-key digest/salt/iterations, canonical
///   UUID) with at least one enabled key slot (non-zero
///   salt) whose AF material fits before the payload offset
///   without overlapping another slot's.
/// - Unless lazy refcounts are in effect, every referenced
///   cluster's stored refcount is at least its computed
///   reference count (metadata, L2 tables weighted by L1
///   references, standard data, compressed host clusters,
///   bitmap directory/tables/data, LUKS header clusters),
///   no cluster past EOF carries a refcount, and a copied
///   flag reachable from the active L1 (the only place it is
///   accurate) means computed and stored refcounts of
///   exactly one. The copied-computed check applies even
///   under lazy refcounts: a copied flag on a structurally
///   shared cluster invites an in-place write over a
///   snapshot however stale the refcount blocks are.
///
/// Work and allocation are bounded by the header caps in
/// [`parse_qcow2_header`], fixed-size scan chunks, and the
/// audit visit/reference caps; range and reference vectors
/// grow only as entries are actually read, never from a
/// claimed count, and overlap/duplicate checks are sorts
/// plus linear scans. An image past the audit caps does not
/// verify rather than forcing unbounded work.
///
/// Honest limits: this is still not `qemu-img check` (absent
/// here; fixture evidence only). Compressed payloads are
/// inflated to exactly one cluster (contents not otherwise
/// judged); standard guest data is not read. Bitmap dirty-bit
/// accuracy for guest bytes, LUKS key material/digest
/// correctness (no passphrase is tried, so the master key
/// and its PBKDF2 digest cannot be recomputed), and VM-state
/// contents (its size is walked and its clusters reachable
/// from a snapshot L1 are audited as data) are not proven, so a
/// stored refcount above the computed
/// count -- a leak, or a reference from an unwalked
/// structure -- is not refused, and neither is a clear copied
/// flag on a singly-referenced cluster (the safe direction:
/// an unnecessary COW). This proves the cluster map and its
/// refcounts are self-consistent, not that every guest
/// cluster's contents are intact.
/// On success, whether any bitmap carries the in-use flag
/// (inconsistent dirty bits the caller must warn about).
fn validate_qcow2_structure(
    file: &mut std::fs::File,
    header: &Qcow2Header,
    file_len: u64,
) -> Option<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let cluster = 1u64 << header.cluster_bits;
    if file_len < cluster {
        return None;
    }
    let mut budget = MAX_QCOW2_AUDIT_ENTRY_VISITS;
    let read_at = |file: &mut std::fs::File, offset: u64, buf: &mut [u8]| -> bool {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|e| e > file_len)
        {
            return false;
        }
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return false;
        }
        let mut filled = 0;
        while filled < buf.len() {
            match file.read(&mut buf[filled..]) {
                Ok(0) => return false,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    };
    // Cluster-rounded metadata range inside the file.
    let range_in_file = |offset: u64, bytes_len: u64| -> Option<(u64, u64)> {
        let end = offset.checked_add(bytes_len)?;
        let rounded = end.checked_add(cluster - 1)? / cluster * cluster;
        (rounded <= file_len).then_some((offset, rounded))
    };
    // Stream a table of big-endian u64 entries in fixed chunks.
    let scan_entries = |file: &mut std::fs::File,
                        offset: u64,
                        count: u64,
                        visit: &mut dyn FnMut(u64, u64) -> bool|
     -> bool {
        let mut chunk = [0u8; 8192];
        let mut index = 0u64;
        while index < count {
            let take = (count - index).min((chunk.len() / 8) as u64);
            let bytes = &mut chunk[..(take * 8) as usize];
            if !read_at(file, offset + index * 8, bytes) {
                return false;
            }
            for i in 0..take {
                let entry = u64::from_be_bytes(
                    bytes[(i * 8) as usize..(i * 8 + 8) as usize]
                        .try_into()
                        .unwrap(),
                );
                if !visit(index + i, entry) {
                    return false;
                }
            }
            index += take;
        }
        true
    };
    // A table entry pointing at a metadata cluster: reserved
    // bits clear, offset cluster-aligned, outside the header
    // cluster, fully inside the file.
    let entry_range = |entry: u64, reserved_mask: u64| -> Option<(u64, u64)> {
        if entry & reserved_mask != 0 {
            return None;
        }
        let offset = entry & QCOW2_ENTRY_OFFSET_MASK;
        if offset < cluster || offset % cluster != 0 {
            return None;
        }
        range_in_file(offset, cluster)
    };

    // Non-L2 metadata ranges, and every L1 view to audit:
    // (offset, entry count, is the active table).
    let mut ranges: Vec<(u64, u64)> = vec![(0, cluster)];
    // (offset, entries, active, guest bytes this view may name:
    // virtual size, or snapshot disk_size + VM state).
    let mut l1_tables: Vec<(u64, u32, bool, u128)> = Vec::new();
    if header.l1_size > 0 {
        match range_in_file(header.l1_table_offset, header.l1_size as u64 * 8) {
            Some(r) => ranges.push(r),
            None => return None,
        }
        l1_tables.push((
            header.l1_table_offset,
            header.l1_size,
            true,
            header.virtual_size_bytes as u128,
        ));
    }
    let refcount_table_bytes = header.refcount_table_clusters as u64 * cluster;
    match range_in_file(header.refcount_table_offset, refcount_table_bytes) {
        Some(r) => ranges.push(r),
        None => return None,
    }
    // Bitmap directory and LUKS encryption header clusters
    // are metadata: in-file, overlapping nothing else, and
    // refcounted like the tables above. Bitmap directory
    // entries and bitmap tables are walked here; LUKS header
    // contents are walked after the metadata-overlap check.
    // (offset, copied, bits naming guest bytes in this cluster)
    let mut bitmap_data: Vec<(u64, bool, u64)> = Vec::new();
    let mut bitmap_in_use = false;
    if let Some(dir) = &header.bitmap_directory {
        match range_in_file(dir.offset, dir.size) {
            Some(r) => ranges.push(r),
            None => return None,
        }
        if dir.size / 8 + 1 > budget {
            return None;
        }
        budget -= dir.size / 8 + 1;
        let dir_end = dir.offset + dir.size;
        let mut cursor = dir.offset;
        let mut names: Vec<Vec<u8>> = Vec::new();
        for _ in 0..dir.bitmap_count {
            let mut fixed = [0u8; 32];
            if cursor.checked_add(32).is_none_or(|e| e > dir_end)
                || !read_at(file, cursor, &mut fixed)
            {
                return None;
            }
            let table_size = be_u32(&fixed, 0).unwrap();
            let bitmap_type = be_u32(&fixed, 4).unwrap();
            let table_offset = be_u64(&fixed, 8).unwrap();
            let granularity = be_u64(&fixed, 16).unwrap();
            let name_size = u16::from_be_bytes([fixed[24], fixed[25]]) as u64;
            let extra_size = u16::from_be_bytes([fixed[26], fixed[27]]) as u64;
            let flags = be_u32(&fixed, 28).unwrap();
            let entry_len = 32 + extra_size + name_size;
            let padded = entry_len.div_ceil(8) * 8;
            if cursor.checked_add(padded).is_none_or(|e| e > dir_end) {
                return None;
            }
            // Only dirty-tracking bitmaps (type 0, no extra data
            // defined) are understood; unknown types/flags are
            // refused, never ignored. In-use contradicts a set
            // autoclear bit; with autoclear clear it marks
            // inconsistent data a bitmap-ignoring reader may
            // still open, so the contents are walked either way.
            if bitmap_type != 0
                || extra_size != 0
                || flags & !0b11 != 0
                || (header.autoclear_bitmaps && flags & 1 != 0)
                || name_size == 0
                || name_size > 1023
                || !granularity.is_power_of_two()
                || !(512..=(1u64 << 32)).contains(&granularity)
            {
                return None;
            }
            // The table must cover exactly the virtual disk:
            // each entry names a cluster of bits, each bit
            // covering `granularity` guest bytes.
            let coverage = granularity as u128 * cluster as u128 * 8;
            let required = (header.virtual_size_bytes as u128).div_ceil(coverage);
            if table_size as u128 != required {
                return None;
            }
            let mut name = vec![0u8; name_size as usize];
            if !read_at(file, cursor + 32 + extra_size, &mut name)
                || name.iter().any(|&c| c < 0x20 || c == 0x7f)
                || !utf8_no_spoof(&name)
            {
                return None;
            }
            // Entry padding to 8 bytes is written zero.
            let pad_len = (padded - entry_len) as usize;
            if pad_len > 0 {
                let mut pad = [0u8; 7];
                if !read_at(file, cursor + entry_len, &mut pad[..pad_len])
                    || pad[..pad_len].iter().any(|&c| c != 0)
                {
                    return None;
                }
            }
            bitmap_in_use |= flags & 1 != 0;
            names.push(name);
            if table_size == 0 {
                if table_offset != 0 {
                    return None;
                }
            } else {
                if table_offset < cluster
                    || table_offset % cluster != 0
                    || table_offset >= QCOW2_OFFSET_LIMIT
                {
                    return None;
                }
                match range_in_file(table_offset, table_size as u64 * 8) {
                    Some(r) => ranges.push(r),
                    None => return None,
                }
                if table_size as u64 > budget {
                    return None;
                }
                budget -= table_size as u64;
                let scanned = scan_entries(
                    file,
                    table_offset,
                    table_size as u64,
                    &mut |index, entry| {
                        // Bit 0 all-zeroes, bit 1 all-ones, bits
                        // 2..8 and 56..62 reserved, bit 63 copied;
                        // bits 9..55 are the cluster offset.
                        if entry & 0x7f00_0000_0000_01fc != 0 {
                            return false;
                        }
                        let offset = entry & QCOW2_ENTRY_OFFSET_MASK;
                        let copied = entry & (1u64 << 63) != 0;
                        // Bits in this entry naming guest bytes:
                        // the last entry may be partial, and bits
                        // past the virtual size must be zero in
                        // the data cluster (walked below), so an
                        // all-ones flag there is forged.
                        let guest_start = index as u128 * coverage;
                        let valid_bits = if guest_start >= header.virtual_size_bytes as u128 {
                            0
                        } else {
                            ((header.virtual_size_bytes as u128 - guest_start)
                                .div_ceil(granularity as u128))
                            .min(cluster as u128 * 8) as u64
                        };
                        match entry & 0b11 {
                            0 => {
                                if offset < cluster
                                    || offset % cluster != 0
                                    || range_in_file(offset, cluster).is_none()
                                    || bitmap_data.len() >= MAX_QCOW2_AUDIT_REFERENCES
                                {
                                    return false;
                                }
                                bitmap_data.push((offset, copied, valid_bits));
                                true
                            }
                            1 => offset == 0 && !copied,
                            2 => offset == 0 && !copied && valid_bits == cluster * 8,
                            _ => false,
                        }
                    },
                );
                if !scanned {
                    return None;
                }
            }
            cursor += padded;
        }
        // Directory size is the exact sum of padded entries,
        // and bitmap names are unique.
        if cursor != dir_end {
            return None;
        }
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
    }
    if let Some(enc) = &header.encryption_header {
        match range_in_file(enc.offset, enc.length) {
            Some(r) => ranges.push(r),
            None => return None,
        }
    }
    if header.internal_snapshots > 0
        && range_in_file(
            header.snapshots_offset,
            header.internal_snapshots as u64 * 40,
        )
        .is_none()
    {
        return None;
    }

    // Snapshot table: entries are sequential, 40-byte fixed
    // part plus extra data, unique id, and name, padded to 8.
    if header.internal_snapshots > 0 {
        let mut cursor = header.snapshots_offset;
        let mut snap_ids: Vec<Vec<u8>> = Vec::new();
        let mut snap_names: Vec<Vec<u8>> = Vec::new();
        for _ in 0..header.internal_snapshots {
            let mut fixed = [0u8; 40];
            if !read_at(file, cursor, &mut fixed) {
                return None;
            }
            let snap_l1_offset = be_u64(&fixed, 0).unwrap();
            let snap_l1_size = be_u32(&fixed, 8).unwrap();
            let id_size = u16::from_be_bytes([fixed[12], fixed[13]]) as u64;
            let name_size = u16::from_be_bytes([fixed[14], fixed[15]]) as u64;
            let date_sec = be_u32(&fixed, 16).unwrap();
            let date_nsec = be_u32(&fixed, 20).unwrap();
            let vm_state_size = be_u32(&fixed, 32).unwrap();
            let extra_size = be_u32(&fixed, 36).unwrap() as u64;
            // A real snapshot always carries a unique id and a
            // name; an all-zero entry is table padding being
            // claimed as a snapshot.
            // date_sec is the snapshot creation time: epoch or
            // pre-2000 values are forged (qcow2 snapshots do
            // not predate the format), whatever the id/name say.
            if date_sec < 946_684_800
                || date_nsec >= 1_000_000_000
                || snap_l1_size > MAX_QCOW2_L1_ENTRIES
                || id_size == 0
                || name_size == 0
            {
                return None;
            }
            let entry_len = 40 + extra_size + id_size + name_size;
            let padded = entry_len.div_ceil(8) * 8;
            let Some(entry_end) = cursor.checked_add(entry_len) else {
                return None;
            };
            if entry_end > file_len || cursor.checked_add(padded).is_none_or(|e| e > file_len) {
                return None;
            }
            if entry_len / 8 + 1 > budget {
                return None;
            }
            budget -= entry_len / 8 + 1;
            // Extra data walk: the defined fields are
            // vm_state_size_large (8 bytes, present from
            // extra_size 8) and disk_size (next 8, from 16).
            // A partial field is truncated, and extra data
            // past disk_size is a field this reader does not
            // understand -- refused, never ignored, like an
            // unknown bitmap type. The u32 vm_state_size must
            // agree with the large field (a 0/u32::MAX sentinel
            // only when the state exceeds u32), and the
            // snapshot L1 must cover disk_size (the current
            // virtual size when the field is absent, which is
            // how a reader interprets old snapshots) plus the
            // VM state stored past it.
            if !matches!(extra_size, 0 | 8 | 16) {
                return None;
            }
            let mut extra = [0u8; 16];
            if extra_size > 0 && !read_at(file, cursor + 40, &mut extra[..extra_size as usize]) {
                return None;
            }
            let vm_state_bytes = if extra_size >= 8 {
                let large = be_u64(&extra, 0).unwrap();
                let agrees = if large <= u32::MAX as u64 {
                    vm_state_size as u64 == large
                } else {
                    vm_state_size == 0 || vm_state_size == u32::MAX
                };
                if !agrees {
                    return None;
                }
                large
            } else {
                vm_state_size as u64
            };
            let disk_bytes = if extra_size >= 16 {
                be_u64(&extra, 8).unwrap()
            } else {
                header.virtual_size_bytes
            };
            let coverage_per_l1 = (cluster / 8) as u128 * cluster as u128;
            if snap_l1_size as u128 * coverage_per_l1 < disk_bytes as u128 + vm_state_bytes as u128
            {
                return None;
            }
            // Unique id and name: no NUL/control bytes, and no
            // duplicates across entries (checked after the
            // walk). Text length is bounded by the u16 sizes
            // and charged to the budget above.
            let text_start = cursor + 40 + extra_size;
            let text_len = (id_size + name_size) as usize;
            let mut text = vec![0u8; text_len];
            if !read_at(file, text_start, &mut text)
                || text.iter().any(|&c| c < 0x20 || c == 0x7f)
                || !utf8_no_spoof(&text[..id_size as usize])
                || !utf8_no_spoof(&text[id_size as usize..])
            {
                return None;
            }
            // Entry padding to 8 bytes is written zero.
            let pad_len = (padded - entry_len) as usize;
            if pad_len > 0 {
                let mut pad = [0u8; 7];
                if !read_at(file, cursor + entry_len, &mut pad[..pad_len])
                    || pad[..pad_len].iter().any(|&c| c != 0)
                {
                    return None;
                }
            }
            snap_ids.push(text[..id_size as usize].to_vec());
            snap_names.push(text[id_size as usize..].to_vec());
            match (snap_l1_offset, snap_l1_size) {
                (0, 0) => {}
                (offset, size)
                    if size > 0
                        && offset >= cluster
                        && offset % cluster == 0
                        && offset < QCOW2_OFFSET_LIMIT =>
                {
                    match range_in_file(offset, size as u64 * 8) {
                        Some(range) => ranges.push(range),
                        None => return None,
                    }
                    l1_tables.push((
                        offset,
                        size,
                        false,
                        disk_bytes as u128 + vm_state_bytes as u128,
                    ));
                }
                _ => return None,
            }
            cursor += padded;
        }
        match range_in_file(header.snapshots_offset, cursor - header.snapshots_offset) {
            Some(range) => ranges.push(range),
            None => return None,
        }
        snap_ids.sort_unstable();
        snap_names.sort_unstable();
        if snap_ids.windows(2).any(|w| w[0] == w[1]) || snap_names.windows(2).any(|w| w[0] == w[1])
        {
            return None;
        }
    }

    // Refcount table: enough entries to cover every cluster in
    // the file, a real block for each covered span, and zero
    // entries past EOF coverage.
    let refcount_bits = 1u64 << header.refcount_order;
    let entries_per_block = cluster * 8 / refcount_bits;
    let file_clusters = file_len.div_ceil(cluster);
    let needed_entries = file_clusters.div_ceil(entries_per_block);
    let table_entries = refcount_table_bytes / 8;
    if needed_entries > table_entries || table_entries > budget {
        return None;
    }
    budget -= table_entries;
    let mut refcount_blocks: Vec<u64> = Vec::new();
    let scanned = scan_entries(
        file,
        header.refcount_table_offset,
        table_entries,
        &mut |index, entry| {
            if index >= needed_entries {
                return entry == 0;
            }
            // Bits 63..56 and 8..0 are reserved in a refcount
            // table entry.
            match entry_range(entry, 0xff00_0000_0000_01ff) {
                Some(range) => {
                    refcount_blocks.push(range.0);
                    ranges.push(range);
                    true
                }
                None => false,
            }
        },
    );
    if !scanned {
        return None;
    }

    // No two non-L2 metadata ranges may share a cluster.
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        return None;
    }

    // LUKS header contents: a LUKS1 header struct plus key
    // material inside the encryption-header clusters. A zeroed
    // or forged header must not verify as an encrypted image.
    if let Some(enc) = &header.encryption_header {
        if budget < 74 {
            return None;
        }
        budget -= 74;
        let mut h = [0u8; 592];
        if !read_at(file, enc.offset, &mut h)
            || &h[0..6] != b"LUKS\xba\xbe"
            || u16::from_be_bytes([h[6], h[7]]) != 1
        {
            return None;
        }
        // NUL-terminated, zero-padded printable tokens, and
        // only the cipher/mode/hash combinations QEMU's LUKS
        // driver can open: a serpent/ecb/md5 header may be
        // LUKS1-shaped, but verifying it as an openable
        // encrypted image would be false-ready. The UUID must
        // be canonical 8-4-4-4-12 hex.
        fn token<'a>(field: &'a [u8]) -> Option<&'a [u8]> {
            match field.iter().position(|&c| c == 0) {
                Some(0) | None => None,
                Some(n)
                    if field[..n].iter().all(|&c| (0x21..=0x7e).contains(&c))
                        && field[n..].iter().all(|&c| c == 0) =>
                {
                    Some(&field[..n])
                }
                _ => None,
            }
        }
        let (Some(cipher), Some(mode), Some(hash), Some(uuid)) = (
            token(&h[8..40]),
            token(&h[40..72]),
            token(&h[72..104]),
            token(&h[168..208]),
        ) else {
            return None;
        };
        let uuid_ok = uuid.len() == 36
            && uuid.iter().enumerate().all(|(i, &c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        if cipher != b"aes"
            || !matches!(mode, b"xts-plain64" | b"cbc-plain" | b"cbc-essiv:sha256")
            || !matches!(hash, b"sha1" | b"sha256" | b"sha512" | b"ripemd160")
            || !uuid_ok
        {
            return None;
        }
        let payload_sectors = be_u32(&h, 104).unwrap() as u64;
        let key_bytes = be_u32(&h, 108).unwrap() as u64;
        let payload_bytes = payload_sectors * 512;
        // Payload (key material end) sits past the header
        // struct, inside the written header length, which is
        // the payload offset rounded up to whole clusters.
        // Key size must fit the mode: XTS carries two keys
        // (32/64 bytes total), CBC one AES key (16/24/32).
        // Digest and its salt are both written by a real
        // formatter; either all-zero is forged. (Digest
        // correctness itself needs the master key, which
        // needs a passphrase: not provable offline.)
        let key_ok = if mode == b"xts-plain64" {
            matches!(key_bytes, 32 | 64)
        } else {
            matches!(key_bytes, 16 | 24 | 32)
        };
        if payload_sectors < 2
            || payload_bytes > enc.length
            || enc.length >= payload_bytes + cluster
            || !key_ok
            || h[112..132].iter().all(|&c| c == h[112])
            || h[132..164].iter().all(|&c| c == h[132])
            // PBKDF2 counts are benchmarked to ~1-2 s (millions
            // at most); an unbounded count hangs any opener.
            || be_u32(&h, 164).unwrap() == 0
            || be_u32(&h, 164).unwrap() > 100_000_000
        {
            return None;
        }
        // Key slots: known state markers, at least one enabled,
        // enabled slots carry iterations/stripes and AF key
        // material wholly between the header struct and the
        // payload offset, never overlapping another slot's.
        let mut enabled = 0usize;
        let mut material: Vec<(u64, u64)> = Vec::new();
        let mut salts: Vec<&[u8]> = Vec::new();
        for i in 0..8 {
            let slot = 208 + i * 48;
            match be_u32(&h, slot).unwrap() {
                // A disabled slot is wiped: any surviving field
                // is garbage a reader must not half-trust.
                0x0000_AC71 => {
                    if h[slot + 4..slot + 48].iter().any(|&c| c != 0) {
                        return None;
                    }
                }
                0x00AC_71F3 => {
                    enabled += 1;
                    let iterations = be_u32(&h, slot + 4).unwrap();
                    let material_sectors = be_u32(&h, slot + 40).unwrap() as u64;
                    let stripes = be_u32(&h, slot + 44).unwrap() as u64;
                    // AF stripes are fixed at 4000 in LUKS1, and
                    // the slot salt is independently random: equal
                    // to the master-key digest salt (or another
                    // slot's) means it was copied, not generated.
                    if iterations == 0
                        || iterations > 100_000_000
                        || stripes != 4000
                        || material_sectors < 2
                        || h[slot + 8..slot + 40].iter().all(|&c| c == h[slot + 8])
                        || h[slot + 8..slot + 40] == h[132..164]
                        || salts.contains(&&h[slot + 8..slot + 40])
                    {
                        return None;
                    }
                    salts.push(&h[slot + 8..slot + 40]);
                    let start = material_sectors * 512;
                    let len = (key_bytes * stripes).div_ceil(512) * 512;
                    let Some(end) = start.checked_add(len) else {
                        return None;
                    };
                    if end > payload_bytes {
                        return None;
                    }
                    // AF material that is all zero was wiped: the
                    // slot can never unlock, however sane the
                    // header struct looks. Budget-charged scan.
                    if len / 8 + 1 > budget {
                        return None;
                    }
                    budget -= len / 8 + 1;
                    let mut any_nonzero = false;
                    let mut first_byte: Option<u8> = None;
                    let mut all_same = true;
                    let mut off = start;
                    let mut chunk = [0u8; 4096];
                    while off < end {
                        let n = ((end - off) as usize).min(chunk.len());
                        if !read_at(file, enc.offset + off, &mut chunk[..n]) {
                            return None;
                        }
                        any_nonzero |= chunk[..n].iter().any(|&c| c != 0);
                        for &c in &chunk[..n] {
                            match first_byte {
                                None => first_byte = Some(c),
                                Some(f) if f != c => all_same = false,
                                _ => {}
                            }
                        }
                        off += n as u64;
                    }
                    // All-zero was wiped; all-one-byte cannot be
                    // AFsplit output over a random salt either.
                    if !any_nonzero || all_same {
                        return None;
                    }
                    material.push((start, end));
                }
                _ => return None,
            }
        }
        if enabled == 0 {
            return None;
        }
        material.sort_unstable();
        if material.windows(2).any(|w| w[1].0 < w[0].1) {
            return None;
        }
        // Byte-identical AF material in two slots (different
        // salts) is a copy, not two independently split keys:
        // at most one of them can unlock. Exact compare,
        // budget-charged per byte compared.
        for i in 0..material.len() {
            for j in i + 1..material.len() {
                let (a, a_end) = material[i];
                let (b, b_end) = material[j];
                if a_end - a != b_end - b {
                    continue;
                }
                let len = a_end - a;
                if len / 8 + 1 > budget {
                    return None;
                }
                budget -= len / 8 + 1;
                let mut identical = true;
                let mut off = 0u64;
                let mut ca = [0u8; 4096];
                let mut cb = [0u8; 4096];
                while off < len {
                    let n = ((len - off) as usize).min(ca.len());
                    if !read_at(file, enc.offset + a + off, &mut ca[..n])
                        || !read_at(file, enc.offset + b + off, &mut cb[..n])
                    {
                        return None;
                    }
                    if ca[..n] != cb[..n] {
                        identical = false;
                        break;
                    }
                    off += n as u64;
                }
                if identical {
                    return None;
                }
            }
        }
    }

    // Scan every L1 view. L2 references are packed as
    // offset | active-reachable<<62 | active-copied<<63 (the
    // offset itself is under 2^56); copied flags in snapshot
    // L1 tables are stale by spec and ignored.
    let mut l2_refs: Vec<u64> = Vec::new();
    // Guest bytes reachable through each referenced L2 table
    // (max over referencing views): allocated L2 entries past
    // every referencing view's guest size name no guest byte.
    let mut l2_limits: Vec<(u64, u128)> = Vec::new();
    let mut copied_clusters: Vec<u64> = Vec::new();
    let l1_coverage = (cluster / 8) as u128 * cluster as u128;
    for &(l1_offset, l1_size, active, guest_limit) in &l1_tables {
        if l1_size as u64 > budget {
            return None;
        }
        budget -= l1_size as u64;
        let mut this_view: Vec<u64> = Vec::new();
        let scanned = scan_entries(file, l1_offset, l1_size as u64, &mut |index, entry| {
            if entry == 0 {
                return true;
            }
            // L1 headroom past the guest size must stay zero:
            // an allocated entry there maps guest bytes that do
            // not exist (hidden data / shrink residue).
            if index as u128 * l1_coverage >= guest_limit {
                return false;
            }
            // Bit 63 copied; bits 62..56 and 8..0 reserved.
            match entry_range(entry, 0x7f00_0000_0000_01ff) {
                Some(range) => {
                    if this_view.len() >= MAX_QCOW2_AUDIT_REFERENCES {
                        return false;
                    }
                    let mut packed = range.0;
                    if active {
                        packed |= 1u64 << 62;
                        if entry & (1u64 << 63) != 0 {
                            packed |= 1u64 << 63;
                        }
                    }
                    this_view.push(packed);
                    l2_limits.push((range.0, guest_limit - index as u128 * l1_coverage));
                    true
                }
                None => false,
            }
        });
        if !scanned {
            return None;
        }
        this_view.sort_unstable_by_key(|p| p & QCOW2_ENTRY_OFFSET_MASK);
        if this_view
            .windows(2)
            .any(|w| w[0] & QCOW2_ENTRY_OFFSET_MASK == w[1] & QCOW2_ENTRY_OFFSET_MASK)
        {
            return None;
        }
        if l2_refs.len() + this_view.len() > MAX_QCOW2_AUDIT_REFERENCES {
            return None;
        }
        for &packed in &this_view {
            if packed & (1u64 << 63) != 0 {
                copied_clusters.push((packed & QCOW2_ENTRY_OFFSET_MASK) / cluster);
            }
        }
        l2_refs.extend_from_slice(&this_view);
    }

    // Distinct L2 tables with their L1 reference weight and
    // whether the active view reaches them.
    l2_refs.sort_unstable_by_key(|p| p & QCOW2_ENTRY_OFFSET_MASK);
    let mut distinct_l2: Vec<(u64, u64, bool)> = Vec::new();
    for &packed in &l2_refs {
        let offset = packed & QCOW2_ENTRY_OFFSET_MASK;
        match distinct_l2.last_mut() {
            Some((last, weight, active)) if *last == offset => {
                *weight += 1;
                *active |= packed & (1u64 << 62) != 0;
            }
            _ => distinct_l2.push((offset, 1, packed & (1u64 << 62) != 0)),
        }
    }
    for &(offset, _, _) in &distinct_l2 {
        if qcow2_ranges_overlap(&ranges, offset, offset + cluster) {
            return None;
        }
    }
    // Metadata plus L2 tables, for data-overlap queries.
    let mut metadata_ranges = ranges.clone();
    metadata_ranges.extend(distinct_l2.iter().map(|&(o, _, _)| (o, o + cluster)));
    metadata_ranges.sort_unstable();

    // Bitmap data clusters are owned by exactly one bitmap
    // entry: no duplicates, no metadata/L2 aliasing, and they
    // carry computed references (copied means exactly one)
    // like guest data. Guest-data/compressed aliasing is
    // checked once those clusters are known, below.
    bitmap_data.sort_unstable();
    if bitmap_data.windows(2).any(|w| w[0].0 == w[1].0)
        || bitmap_data
            .iter()
            .any(|&(o, _, _)| qcow2_ranges_overlap(&metadata_ranges, o, o + cluster))
    {
        return None;
    }
    // Bitmap data contents, tail only: bits past the virtual
    // size in a partial last cluster must be zero (bit order
    // is LSB-first within each byte). Dirty-bit accuracy for
    // guest bytes cannot be proven offline. Charged to the
    // audit budget per cluster read.
    let partial: Vec<(u64, u64)> = bitmap_data
        .iter()
        .filter(|&&(_, _, valid)| valid < cluster * 8)
        .map(|&(offset, _, valid)| (offset, valid))
        .collect();
    if partial.len() as u64 > budget / (cluster / 8) {
        return None;
    }
    budget -= partial.len() as u64 * (cluster / 8);
    if !partial.is_empty() {
        let mut buf = vec![0u8; cluster as usize];
        for (offset, valid_bits) in partial {
            if !read_at(file, offset, &mut buf) {
                return None;
            }
            let first_tail_byte = (valid_bits / 8) as usize;
            let rem = (valid_bits % 8) as u32;
            let partial_byte_bad =
                rem != 0 && buf[first_tail_byte] & !((1u16 << rem) - 1) as u8 != 0;
            let tail_start = first_tail_byte + usize::from(rem != 0);
            if partial_byte_bad || buf[tail_start..].iter().any(|&c| c != 0) {
                return None;
            }
        }
    }

    // Computed references per host cluster, with multiplicity:
    // L2 tables once per L1 reference, then data below, then
    // non-L2 metadata ranges expanded per cluster.
    let mut refs: Vec<u64> = Vec::new();
    for &packed in &l2_refs {
        refs.push((packed & QCOW2_ENTRY_OFFSET_MASK) / cluster);
    }
    drop(l2_refs);
    if refs.len() + bitmap_data.len() > MAX_QCOW2_AUDIT_REFERENCES {
        return None;
    }
    for &(offset, copied, _) in &bitmap_data {
        refs.push(offset / cluster);
        if copied {
            copied_clusters.push(offset / cluster);
        }
    }

    // Scan each distinct L2 table's contents once; a table
    // shared by k L1 views contributes k references to each
    // cluster it names.
    let entries_per_l2 = cluster / 8;
    let mut standard_clusters: Vec<u64> = Vec::new();
    let mut compressed_spans: Vec<(u64, u64)> = Vec::new();
    l2_limits.sort_unstable();
    let mut l2_limit_of: Vec<(u64, u128)> = Vec::new();
    for (offset, remaining) in l2_limits {
        match l2_limit_of.last_mut() {
            Some((last, max)) if *last == offset => *max = (*max).max(remaining),
            _ => l2_limit_of.push((offset, remaining)),
        }
    }
    for &(l2_offset, weight, active) in &distinct_l2 {
        if entries_per_l2 > budget {
            return None;
        }
        budget -= entries_per_l2;
        let weight = weight as usize;
        let guest_remaining = l2_limit_of
            .binary_search_by_key(&l2_offset, |&(o, _)| o)
            .map(|i| l2_limit_of[i].1)
            .unwrap_or(0);
        let scanned = scan_entries(file, l2_offset, entries_per_l2, &mut |index, entry| {
            match parse_qcow2_l2_entry(
                entry,
                header.version,
                header.cluster_bits,
                cluster,
                file_len,
            ) {
                Some(Qcow2L2Ref::Unallocated) => true,
                Some(Qcow2L2Ref::Standard { offset, copied }) => {
                    // Allocated past every referencing view's
                    // guest size: no guest byte names it.
                    if index as u128 * cluster as u128 >= guest_remaining
                        || qcow2_ranges_overlap(&metadata_ranges, offset, offset + cluster)
                        || refs.len() + weight > MAX_QCOW2_AUDIT_REFERENCES
                        || standard_clusters.len() >= MAX_QCOW2_AUDIT_REFERENCES
                    {
                        return false;
                    }
                    for _ in 0..weight {
                        refs.push(offset / cluster);
                    }
                    standard_clusters.push(offset / cluster);
                    if active && copied {
                        if copied_clusters.len() >= MAX_QCOW2_AUDIT_REFERENCES {
                            return false;
                        }
                        copied_clusters.push(offset / cluster);
                    }
                    true
                }
                Some(Qcow2L2Ref::Compressed { start, sector_end }) => {
                    if index as u128 * cluster as u128 >= guest_remaining
                        || qcow2_ranges_overlap(&metadata_ranges, start, sector_end)
                        || compressed_spans.len() >= MAX_QCOW2_AUDIT_REFERENCES
                    {
                        return false;
                    }
                    let first = start / cluster;
                    let last = (sector_end - 1) / cluster;
                    let host_clusters = (last - first + 1) as usize;
                    if refs.len() + host_clusters * weight > MAX_QCOW2_AUDIT_REFERENCES {
                        return false;
                    }
                    for host in first..=last {
                        for _ in 0..weight {
                            refs.push(host);
                        }
                    }
                    compressed_spans.push((start, sector_end));
                    true
                }
                None => false,
            }
        });
        if !scanned {
            return None;
        }
    }
    if copied_clusters.len() > MAX_QCOW2_AUDIT_REFERENCES {
        return None;
    }

    // No guest cluster is duplicated within one L1 view:
    // rescan each view's L2 contents (entries already proven
    // parseable above) collecting its standard clusters and
    // compressed spans. Identical references across views
    // are snapshot sharing and pass.
    for &(l1_offset, l1_size, _, _) in &l1_tables {
        if l1_size as u64 > budget {
            return None;
        }
        budget -= l1_size as u64;
        let mut view_l2: Vec<u64> = Vec::new();
        let scanned = scan_entries(file, l1_offset, l1_size as u64, &mut |_, entry| {
            if entry != 0 {
                view_l2.push(entry & QCOW2_ENTRY_OFFSET_MASK);
            }
            true
        });
        if !scanned {
            return None;
        }
        let mut view_standard: Vec<u64> = Vec::new();
        let mut view_compressed: Vec<(u64, u64)> = Vec::new();
        for &l2_offset in &view_l2 {
            if entries_per_l2 > budget {
                return None;
            }
            budget -= entries_per_l2;
            let scanned = scan_entries(file, l2_offset, entries_per_l2, &mut |_, entry| {
                match parse_qcow2_l2_entry(
                    entry,
                    header.version,
                    header.cluster_bits,
                    cluster,
                    file_len,
                ) {
                    Some(Qcow2L2Ref::Unallocated) => true,
                    Some(Qcow2L2Ref::Standard { offset, .. }) => {
                        if view_standard.len() >= MAX_QCOW2_AUDIT_REFERENCES {
                            return false;
                        }
                        view_standard.push(offset / cluster);
                        true
                    }
                    Some(Qcow2L2Ref::Compressed { start, sector_end }) => {
                        if view_compressed.len() >= MAX_QCOW2_AUDIT_REFERENCES {
                            return false;
                        }
                        view_compressed.push((start, sector_end));
                        true
                    }
                    None => false,
                }
            });
            if !scanned {
                return None;
            }
        }
        view_standard.sort_unstable();
        if view_standard.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
        view_compressed.sort_unstable();
        if view_compressed.windows(2).any(|w| w[0] == w[1]) {
            return None;
        }
    }

    // Compressed spans against standard data clusters and
    // each other, globally: a host cluster cannot be both,
    // and distinct compressed spans may share only the tail
    // sector packing allows.
    standard_clusters.sort_unstable();
    standard_clusters.dedup();
    compressed_spans.sort_unstable();
    compressed_spans.dedup();
    // Bitmap data clusters alias no guest data either
    // (both lists sorted: binary search + linear sweep).
    let mut span_idx = 0usize;
    for &(offset, _, _) in &bitmap_data {
        if standard_clusters.binary_search(&(offset / cluster)).is_ok() {
            return None;
        }
        while span_idx < compressed_spans.len() && compressed_spans[span_idx].1 <= offset {
            span_idx += 1;
        }
        if compressed_spans
            .get(span_idx)
            .is_some_and(|&(start, _)| start < offset + cluster)
        {
            return None;
        }
    }
    for &(start, sector_end) in &compressed_spans {
        let first = start / cluster;
        let last = (sector_end - 1) / cluster;
        let i = standard_clusters.partition_point(|&c| c < first);
        if standard_clusters.get(i).is_some_and(|&c| c <= last) {
            return None;
        }
    }
    for w in compressed_spans.windows(2) {
        let (prev_start, prev_end) = w[0];
        let (next_start, _) = w[1];
        if next_start == prev_start || (next_start < prev_end && next_start < prev_end - 512) {
            return None;
        }
    }

    // Compressed payloads are inflated, not trusted: each
    // distinct span must hold one raw DEFLATE stream
    // (compression type 0 is headerless; the compression-type
    // incompatible feature that would name another algorithm
    // is refused at header parse) inflating to exactly one
    // cluster, ending in the span's final sector -- the
    // additional-sectors count is derived from the stream
    // length, so a stream ending sectors earlier means the
    // descriptor claims sectors that are not this cluster.
    // Bytes after the stream inside the final sector are
    // sector padding or a packed neighbour, not checked.
    // Charged to the audit budget by input+output size, so a
    // file full of compressed clusters cannot force unbounded
    // inflate work; past the budget the image does not verify.
    for &(start, sector_end) in &compressed_spans {
        let span_len = sector_end - start;
        let work = (span_len + cluster) / 512 + 1;
        if work > budget {
            return None;
        }
        budget -= work;
        let mut payload = vec![0u8; span_len as usize];
        if !read_at(file, start, &mut payload) {
            return None;
        }
        match crate::png_inflate::validate_raw_deflate_exact(&payload, cluster) {
            Some(consumed) if start + consumed as u64 > sector_end - 512 => {}
            _ => return None,
        }
    }

    // Expand non-L2 metadata ranges into computed references.
    let metadata_clusters: u64 = ranges.iter().map(|&(s, e)| (e - s) / cluster).sum();
    if metadata_clusters > (MAX_QCOW2_AUDIT_REFERENCES - refs.len()) as u64 {
        return None;
    }
    for &(start, end) in &ranges {
        for cluster_index in start / cluster..end / cluster {
            refs.push(cluster_index);
        }
    }

    // Aggregate computed references per cluster.
    refs.sort_unstable();
    let mut computed: Vec<(u64, u64)> = Vec::new();
    for cluster_index in refs {
        match computed.last_mut() {
            Some((last, count)) if *last == cluster_index => *count += 1,
            _ => computed.push((cluster_index, 1)),
        }
    }

    // Copied flags reachable from the active view must name
    // singly-referenced clusters, lazy refcounts or not.
    copied_clusters.sort_unstable();
    copied_clusters.dedup();
    for &cluster_index in &copied_clusters {
        match computed.binary_search_by_key(&cluster_index, |&(c, _)| c) {
            Ok(i) if computed[i].1 == 1 => {}
            _ => return None,
        }
    }

    if header.lazy_refcounts {
        return Some(bitmap_in_use);
    }
    // Stored refcounts cover computed references (and copied
    // clusters exactly), in cluster order through one reused
    // refcount-block buffer; clusters past EOF carry none.
    let mut block_buf = vec![0u8; cluster as usize];
    let mut cached_block: Option<u64> = None;
    let refcount_of = |file: &mut std::fs::File,
                       block_buf: &mut [u8],
                       cached: &mut Option<u64>,
                       cluster_index: u64|
     -> Option<u64> {
        let block_index = cluster_index / entries_per_block;
        if *cached != Some(block_index) {
            let offset = *refcount_blocks.get(block_index as usize)?;
            if !read_at(file, offset, block_buf) {
                return None;
            }
            *cached = Some(block_index);
        }
        let bit = (cluster_index % entries_per_block) * refcount_bits;
        let byte = (bit / 8) as usize;
        let value = match refcount_bits {
            8 => block_buf[byte] as u64,
            16 => u16::from_be_bytes(block_buf[byte..byte + 2].try_into().ok()?) as u64,
            32 => u32::from_be_bytes(block_buf[byte..byte + 4].try_into().ok()?) as u64,
            64 => u64::from_be_bytes(block_buf[byte..byte + 8].try_into().ok()?),
            bits => {
                // Sub-byte widths (1/2/4 bits), big-endian packed.
                let mut v = 0u64;
                for k in 0..bits {
                    let at = bit + k;
                    v = (v << 1) | ((block_buf[(at / 8) as usize] >> (7 - at % 8)) & 1) as u64;
                }
                v
            }
        };
        Some(value)
    };
    let mut copied_iter = copied_clusters.iter().peekable();
    for &(cluster_index, count) in &computed {
        let Some(stored) = refcount_of(file, &mut block_buf, &mut cached_block, cluster_index)
        else {
            return None;
        };
        if stored < count {
            return None;
        }
        if copied_iter.peek() == Some(&&cluster_index) {
            copied_iter.next();
            if stored != 1 {
                return None;
            }
        }
    }
    let past_eof = needed_entries * entries_per_block - file_clusters;
    if past_eof > budget {
        return None;
    }
    for cluster_index in file_clusters..needed_entries * entries_per_block {
        match refcount_of(file, &mut block_buf, &mut cached_block, cluster_index) {
            Some(0) => {}
            _ => return None,
        }
    }
    Some(bitmap_in_use)
}

#[derive(Clone, Debug)]
pub struct ImageInspection {
    pub path: PathBuf,
    pub exists: bool,
    pub format: ImageFormat,
    /// True when format came from magic bytes, false when it is
    /// only the file extension talking.
    pub format_verified: bool,
    pub size_on_disk_bytes: u64,
    pub qcow2: Option<Qcow2Header>,
    pub warnings: Vec<String>,
}

/// Little-endian field readers for VDI/VMDK headers.
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Table-walk budget shared by the VDI block map and the VMDK
/// grain directory/tables: entries visited (including sector
/// padding) past this cap do not verify rather than forcing
/// unbounded scanning from a hostile header. Allocation is
/// likewise capped before any buffer is sized from a claimed
/// count; scans stream in fixed chunks.
const MAX_TABLE_ENTRIES_WALKED: u64 = 1 << 27;
const MAX_TABLE_RANGES: u64 = 1 << 22;

fn read_exact_at(file: &mut std::fs::File, offset: u64, buf: &mut [u8], file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    if offset
        .checked_add(buf.len() as u64)
        .is_none_or(|end| end > file_len)
        || file.seek(SeekFrom::Start(offset)).is_err()
    {
        return false;
    }
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => return false,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

/// Stream `count` little-endian u32 entries at `offset` in
/// fixed chunks; `visit(index, entry)` returning false stops
/// the scan and fails it.
fn scan_le_u32(
    file: &mut std::fs::File,
    offset: u64,
    count: u64,
    file_len: u64,
    visit: &mut dyn FnMut(u64, u32) -> bool,
) -> bool {
    let mut chunk = [0u8; 8192];
    let mut index = 0u64;
    while index < count {
        let take = (count - index).min((chunk.len() / 4) as u64);
        let bytes = &mut chunk[..(take * 4) as usize];
        if !read_exact_at(file, offset + index * 4, bytes, file_len) {
            return false;
        }
        for i in 0..take {
            let entry = u32::from_le_bytes(
                bytes[(i * 4) as usize..(i * 4 + 4) as usize]
                    .try_into()
                    .unwrap(),
            );
            if !visit(index + i, entry) {
                return false;
            }
        }
        index += take;
    }
    true
}

/// Cap on zero-padding/trailing walks: padding past this is
/// not padding, and a hostile sparse file must not make the
/// inspector scan unbounded claimed-empty space.
const MAX_ZERO_WALK_BYTES: u64 = 64 * 1024 * 1024;

/// Walk `[start, end)` proving every byte zero, streaming in
/// fixed chunks. A range past the cap or the file does not
/// verify rather than scanning unbounded sparse space.
fn zero_range_walk(file: &mut std::fs::File, start: u64, end: u64, file_len: u64) -> bool {
    if end < start || end > file_len || end - start > MAX_ZERO_WALK_BYTES {
        return false;
    }
    let mut chunk = [0u8; 8192];
    let mut at = start;
    while at < end {
        let take = ((end - at).min(chunk.len() as u64)) as usize;
        if !read_exact_at(file, at, &mut chunk[..take], file_len)
            || chunk[..take].iter().any(|&b| b != 0)
        {
            return false;
        }
        at += take as u64;
    }
    true
}

/// VDI verification (dynamic/fixed only): header geometry
/// plus a full block-map walk against the actual file. Every
/// map entry is the unallocated sentinel (0xFFFF_FFFF), the
/// zero-block sentinel (0xFFFF_FFFE), or a physical block
/// index; allocated indices are unique, below the claimed
/// allocated count, and exactly that many, so the allocated
/// set is a permutation of `0..c_allocated` with no aliasing
/// or missing block. A fixed image's map is the identity and
/// fully allocated. The allocated data extent must fit in
/// the file (a dynamic image truncated past its last
/// allocated block does not verify), and a dynamic/fixed
/// image carrying link/parent UUIDs -- a differencing image
/// in disguise, whose parent nobody walked -- is refused.
/// Undo/differencing types never verify here.
///
/// The legacy CHS geometry and description field contents
/// are cross-checked against the disk size, and the padding
/// between header, block map, and data plus any trailing
/// bytes past the allocated extent are walked and must be
/// zero (bounded; see [`zero_range_walk`]). Honest limits:
/// guest block contents are not read. This proves the block map is
/// self-consistent with the file, not that guest blocks are
/// intact.
fn validate_vdi_structure(file: &mut std::fs::File, head: &[u8], file_len: u64) -> bool {
    if head.len() < 0x1C8 || le_u32(head, 0x40) != Some(0xBEDA_107F) {
        return false;
    }
    let (Some(version), Some(cb_header), Some(image_type)) =
        (le_u32(head, 0x44), le_u32(head, 0x48), le_u32(head, 0x4C))
    else {
        return false;
    };
    let (Some(off_blocks), Some(off_data), Some(cb_sector)) = (
        le_u32(head, 0x154),
        le_u32(head, 0x158),
        le_u32(head, 0x168),
    ) else {
        return false;
    };
    let (Some(cb_disk), Some(cb_block), Some(cb_block_extra)) = (
        le_u64(head, 0x170),
        le_u32(head, 0x178),
        le_u32(head, 0x17C),
    ) else {
        return false;
    };
    let (Some(c_blocks), Some(c_allocated)) = (le_u32(head, 0x180), le_u32(head, 0x184)) else {
        return false;
    };
    let uuid_nonzero = head[0x188..0x198].iter().any(|&x| x != 0);
    // Legacy CHS geometry (0x15C..0x168): either unset (all
    // zero, as some writers leave it) or a real geometry whose
    // capacity fits the disk (one cylinder of rounding slack).
    // A partial or disk-dwarfing geometry is forged header
    // contents a BIOS-geometry consumer would trust.
    let (cylinders, heads, sectors) = (
        le_u32(head, 0x15C).unwrap_or(0) as u64,
        le_u32(head, 0x160).unwrap_or(0) as u64,
        le_u32(head, 0x164).unwrap_or(0) as u64,
    );
    let geometry_fields_ok = (cylinders == 0 && heads == 0 && sectors == 0)
        || (cylinders >= 1
            && (1..=255).contains(&heads)
            && (1..=63).contains(&sectors)
            && cylinders * heads * sectors * 512 <= cb_disk.saturating_add(heads * sectors * 512));
    // Description (0x54..0x154): NUL-terminated printable
    // text, zero-padded; control bytes or text past the
    // terminator are forged contents.
    let description = &head[0x54..0x154];
    let desc_end = description
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(description.len());
    let description_ok = description[..desc_end]
        .iter()
        .all(|&c| c >= 0x20 && c != 0x7f)
        && utf8_no_spoof(&description[..desc_end])
        && description[desc_end..].iter().all(|&c| c == 0);
    let parent_uuid_zero = head[0x1A8..0x1C8].iter().all(|&x| x == 0);
    // Comment field (0x00..0x40): NUL-terminated printable text
    // (the stock writer's trailing newline allowed), zero-padded
    // past the terminator, like the description below it. It was
    // the one header field nobody walked.
    let comment = &head[0x00..0x40];
    let comment_end = comment
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(comment.len());
    let comment_ok = comment[..comment_end]
        .iter()
        .all(|&c| (c >= 0x20 && c != 0x7f) || c == b'\n')
        && utf8_no_spoof(&comment[..comment_end])
        && comment[comment_end..].iter().all(|&c| c == 0);
    let geometry_ok = (version >> 16) == 1
        && (version & 0xFFFF) <= 1
        && (0x180..=0x1000).contains(&cb_header)
        && 0x40 + u64::from(cb_header) <= file_len
        && matches!(image_type, 1 | 2)
        && cb_sector == 512
        && cb_disk > 0
        && cb_disk % 512 == 0
        && cb_disk <= MAX_IMAGE_BYTES
        && cb_block >= 512
        && cb_block <= 16 * 1024 * 1024
        && cb_block.is_power_of_two()
        && cb_block_extra == 0
        && u64::from(c_blocks) == cb_disk.div_ceil(u64::from(cb_block))
        && c_allocated <= c_blocks
        && u64::from(off_blocks) >= 0x40 + u64::from(cb_header)
        && u64::from(off_blocks) + u64::from(c_blocks) * 4 <= u64::from(off_data)
        && off_data % 512 == 0
        && u64::from(off_data) <= file_len
        && uuid_nonzero
        && parent_uuid_zero
        && geometry_fields_ok
        && description_ok
        && comment_ok
        && (image_type != 2 || c_allocated == c_blocks)
        // The allocated blocks themselves must be in the file,
        // for dynamic images too, not only fixed ones.
        && u64::from(off_data)
            .checked_add(u64::from(c_allocated) * u64::from(cb_block))
            .is_some_and(|end| end <= file_len)
        && u64::from(c_blocks) <= MAX_TABLE_ENTRIES_WALKED;
    if !geometry_ok {
        return false;
    }
    // Seen-bitset over physical indices, sized from the
    // claimed allocated count only after the walk cap above
    // (at most 16 MiB at the cap).
    let mut seen = vec![0u64; (u64::from(c_allocated).div_ceil(64)) as usize];
    let mut allocated_seen = 0u64;
    let fixed = image_type == 2;
    let walked = scan_le_u32(
        file,
        u64::from(off_blocks),
        u64::from(c_blocks),
        file_len,
        &mut |index, entry| match entry {
            0xFFFF_FFFF | 0xFFFF_FFFE => !fixed,
            physical => {
                if physical >= c_allocated || (fixed && u64::from(physical) != index) {
                    return false;
                }
                let word = &mut seen[(physical / 64) as usize];
                let bit = 1u64 << (physical % 64);
                if *word & bit != 0 {
                    return false;
                }
                *word |= bit;
                allocated_seen += 1;
                true
            }
        },
    );
    // Padding/trailing contents: nonzero bytes between the
    // header, block map, and data, or appended past the
    // allocated extent, are contents nobody accounted for
    // (a second image, a footer contradicting the header).
    walked
        && allocated_seen == u64::from(c_allocated)
        && zero_range_walk(
            file,
            0x40 + u64::from(cb_header),
            u64::from(off_blocks),
            file_len,
        )
        && zero_range_walk(
            file,
            u64::from(off_blocks) + u64::from(c_blocks) * 4,
            u64::from(off_data),
            file_len,
        )
        && zero_range_walk(
            file,
            u64::from(off_data) + u64::from(c_allocated) * u64::from(cb_block),
            file_len,
            file_len,
        )
}

/// VMDK sparse-extent verification: header geometry plus a
/// full grain-directory/grain-table walk against the actual
/// file. The descriptor (when embedded), grain directory,
/// redundant grain directory, and every grain table lie
/// inside the claimed overhead, overlap neither each other
/// nor the header sector, and carry zero sector padding past
/// their entry counts. The redundant directory, present
/// exactly when its flag is set, must agree entry for entry
/// with the primary. An embedded descriptor must be a real
/// descriptor whose single SPARSE extent claims the header
/// capacity. Every grain-table entry past the grain count is
/// zero; every other entry is unallocated (0), a zeroed
/// grain (1, only under the zeroed-grain flag), or a grain
/// sector at or past the overhead whose extent fits in the
/// file and overlaps no other grain. Compressed grains are
/// walked to their GrainMarker and inflated: the marker must
/// name the grain's logical sector, carry a plausible
/// compressed size whose exact sector extent fits and
/// overlaps no other grain, and the payload must inflate to
/// exactly one grain consuming exactly that size; the
/// markers flag (stream-optimized layout) does
/// not verify. Descriptor-file
/// VMDKs (text referencing extent files) never verify here:
/// the extents are not walked, so claiming the disk would be
/// claiming files nobody checked.
///
/// The header sector's pad bytes must be zero, descriptor
/// identity lines (version/CID/parentCID/createType) are
/// walked exactly once each -- a non-ffffffff parentCID is a
/// delta disk -- the extent line carries no junk past its
/// quoted name and zero offset, and trailing sectors past
/// the last grain must be zero (bounded walk).
///
/// Honest limits: uncompressed grain contents are not read
/// (compressed payloads are inflated for exact size only),
/// and the descriptor's extent
/// file name is not checked against this file's name. This proves the grain map is
/// self-consistent with the file, not that guest grains are
/// intact.
fn validate_vmdk_structure(file: &mut std::fs::File, head: &[u8], file_len: u64) -> bool {
    if head.len() < 512 || &head[0..4] != b"KDMV" || file_len % 512 != 0 {
        return false;
    }
    let (Some(version), Some(flags)) = (le_u32(head, 4), le_u32(head, 8)) else {
        return false;
    };
    let (Some(capacity), Some(grain), Some(desc_off), Some(desc_size)) = (
        le_u64(head, 12),
        le_u64(head, 20),
        le_u64(head, 28),
        le_u64(head, 36),
    ) else {
        return false;
    };
    let Some(num_gtes) = le_u32(head, 44) else {
        return false;
    };
    let (Some(rgd_off), Some(gd_off), Some(overhead)) =
        (le_u64(head, 48), le_u64(head, 56), le_u64(head, 64))
    else {
        return false;
    };
    let compress = u16::from_le_bytes([head[77], head[78]]);
    let file_sectors = file_len / 512;
    let grains = if grain == 0 {
        u64::MAX
    } else {
        capacity.div_ceil(grain)
    };
    let grain_tables = if num_gtes == 0 {
        u64::MAX
    } else {
        grains.div_ceil(u64::from(num_gtes))
    };
    let gd_sectors = grain_tables.saturating_mul(4).div_ceil(512);
    let gt_sectors = (u64::from(num_gtes)).saturating_mul(4).div_ceil(512);
    let compressed = flags & (1 << 16) != 0;
    let geometry_ok = (1..=3).contains(&version)
        // Known flag bits: newline detection, redundant GT,
        // zeroed-grain, compressed grains. The markers bit
        // (17) means stream-optimized marker layout, whose
        // metadata markers are not walked here, so it does
        // not verify rather than verifying unwalked.
        && flags & !0b1_0000_0000_0000_0111 == 0
        && capacity > 0
        && capacity.checked_mul(512).is_some_and(|n| n <= MAX_IMAGE_BYTES)
        && grain > 0
        && grain <= 1 << 20
        && grain.is_power_of_two()
        && (1..=1 << 20).contains(&num_gtes)
        && ((desc_off == 0 && desc_size == 0)
            || (desc_off > 0
                && desc_size > 0
                && desc_size <= 64
                && desc_off.checked_add(desc_size).is_some_and(|e| e <= overhead)))
        && gd_off > 0
        && gd_off.checked_add(gd_sectors).is_some_and(|e| e <= overhead)
        // The redundant directory is present exactly when its
        // flag says so; either half alone is a forged header.
        && ((flags & (1 << 1) != 0) == (rgd_off != 0))
        && (rgd_off == 0
            || (rgd_off != gd_off
                && rgd_off.checked_add(gd_sectors).is_some_and(|e| e <= overhead)))
        && overhead > 0
        && overhead <= file_sectors
        && head[72] == 0 // clean shutdown; unclean needs a check we do not run
        && head[73] == b'\n'
        && head[74] == b' '
        && head[75] == b'\r'
        && head[76] == b'\n'
        && if compressed {
            compress == 1
        } else {
            compress == 0
        }
        // Bounded walk: directory entries, grain-table sector
        // padding included, past these caps do not verify.
        && grain_tables <= MAX_TABLE_RANGES
        && grain_tables
            .checked_mul(gt_sectors * 128)
            .is_some_and(|visits| visits <= MAX_TABLE_ENTRIES_WALKED)
        // Header pad (bytes 79..512) is reserved-zero; nonzero
        // pad is forged header contents a footer reader trusts.
        && head[79..512].iter().all(|&b| b == 0);
    if !geometry_ok {
        return false;
    }
    // Metadata ranges (sectors) inside the overhead: header,
    // descriptor, directories; grain tables join below.
    let mut metadata: Vec<(u64, u64)> = vec![(0, 1), (gd_off, gd_off + gd_sectors)];
    if desc_size > 0 {
        metadata.push((desc_off, desc_off + desc_size));
    }
    if rgd_off != 0 {
        metadata.push((rgd_off, rgd_off + gd_sectors));
    }
    let overlaps = |ranges: &[(u64, u64)], range: (u64, u64)| {
        ranges.iter().any(|&(s, e)| range.0 < e && s < range.1)
    };
    // Descriptor contents: real descriptor text, zero-padded,
    // one SPARSE extent claiming exactly the header capacity.
    if desc_size > 0 {
        let mut desc = vec![0u8; (desc_size * 512) as usize];
        if !read_exact_at(file, desc_off * 512, &mut desc, file_len) {
            return false;
        }
        let text_end = desc.iter().position(|&b| b == 0).unwrap_or(desc.len());
        if desc[text_end..].iter().any(|&b| b != 0) {
            return false;
        }
        let Ok(text) = std::str::from_utf8(&desc[..text_end]) else {
            return false;
        };
        if !text.starts_with("# Disk DescriptorFile")
            || text
                .bytes()
                .any(|b| !(b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t')))
        {
            return false;
        }
        let mut extents = 0u32;
        // Identity lines appear at most once: a duplicate is
        // two descriptors' worth of identity in one file, and
        // which one a consumer honours is its choice, not ours.
        let mut seen_keys: Vec<&str> = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim_start();
            // A parent hint makes this a delta disk whose base
            // nobody walked, whatever the extent line claims.
            if trimmed.starts_with("parentFileNameHint") {
                return false;
            }
            for key in ["version=", "CID=", "parentCID=", "createType=", "encoding="] {
                if let Some(rest) = trimmed.strip_prefix(key) {
                    if seen_keys.contains(&key) {
                        return false;
                    }
                    seen_keys.push(key);
                    let value = rest.trim().trim_matches('"');
                    let ok = match key {
                        "version=" => value == "1",
                        "CID=" => value.len() == 8 && value.bytes().all(|b| b.is_ascii_hexdigit()),
                        // A parent CID other than ffffffff names
                        // a parent disk nobody walked: a delta
                        // in standalone clothing.
                        "parentCID=" => value.eq_ignore_ascii_case("ffffffff"),
                        "createType=" => {
                            matches!(value, "monolithicSparse" | "twoGbMaxExtentSparse")
                        }
                        _ => !value.is_empty(),
                    };
                    if !ok {
                        return false;
                    }
                }
            }
            if trimmed.starts_with("createType=") {
                continue;
            }
            let mut fields = line.split_whitespace();
            match fields.next() {
                // Every extent access counts: a second extent
                // (even RDONLY/NOACCESS) means this file alone
                // is not the whole claimed disk.
                Some("RW") => {
                    extents += 1;
                    let claimed: Option<u64> = fields.next().and_then(|n| n.parse().ok());
                    // Extent line ends at its quoted name
                    // (spaces inside the quotes are a real
                    // file name) plus an optional zero
                    // offset; junk or a nonzero offset past
                    // that is unwalked extent geometry.
                    let tail_ok = fields.next() == Some("SPARSE")
                        && trimmed.split_once("SPARSE").is_some_and(|(_, after)| {
                            let after = after.trim();
                            let Some(rest) = after.strip_prefix('"') else {
                                return false;
                            };
                            let Some(close) = rest.find('"') else {
                                return false;
                            };
                            close > 0 && matches!(rest[close + 1..].trim(), "" | "0")
                        });
                    if claimed != Some(capacity) || !tail_ok {
                        return false;
                    }
                }
                Some("RDONLY" | "NOACCESS") => extents += 1,
                _ => {}
            }
        }
        if extents != 1 {
            return false;
        }
    }
    // Grain directory entries, with zero sector padding.
    let mut gd: Vec<u32> = Vec::new();
    let gd_ok = scan_le_u32(
        file,
        gd_off * 512,
        gd_sectors * 128,
        file_len,
        &mut |index, entry| {
            if index < grain_tables {
                gd.push(entry);
                entry != 0
            } else {
                entry == 0
            }
        },
    );
    if !gd_ok || gd.len() as u64 != grain_tables {
        return false;
    }
    if rgd_off != 0 {
        let rgd_ok = scan_le_u32(
            file,
            rgd_off * 512,
            gd_sectors * 128,
            file_len,
            &mut |index, entry| {
                if index < grain_tables {
                    entry == gd[index as usize]
                } else {
                    entry == 0
                }
            },
        );
        if !rgd_ok {
            return false;
        }
    }
    // Grain tables: inside the overhead, overlapping no
    // metadata and no other grain table.
    let mut gt_ranges: Vec<(u64, u64)> = Vec::new();
    for &entry in &gd {
        let range = (u64::from(entry), u64::from(entry) + gt_sectors);
        if range.1 > overhead || overlaps(&metadata, range) {
            return false;
        }
        gt_ranges.push(range);
    }
    let mut sorted_gt = gt_ranges.clone();
    sorted_gt.sort_unstable();
    if sorted_gt.windows(2).any(|w| w[1].0 < w[0].1) {
        return false;
    }
    // Grain entries: unused slots zero, allocated grains
    // in-file past the overhead, extents disjoint. Allocated
    // grains are collected as (grain index, start sector);
    // extents are proven after the tables, when compressed
    // grain markers can be read from the file.
    let mut allocated: Vec<(u64, u64)> = Vec::new();
    for (table, &gt_off) in gd.iter().enumerate() {
        let base_grain = table as u64 * u64::from(num_gtes);
        let mut table_ok = true;
        let scanned = scan_le_u32(
            file,
            u64::from(gt_off) * 512,
            gt_sectors * 128,
            file_len,
            &mut |index, entry| {
                if index >= u64::from(num_gtes) {
                    return entry == 0; // sector padding
                }
                if base_grain + index >= grains {
                    return entry == 0; // unused slot past capacity
                }
                if entry == 0 || (entry == 1 && flags & (1 << 2) != 0) {
                    return true; // unallocated / zeroed grain
                }
                let start = u64::from(entry);
                if start < overhead || start >= file_sectors {
                    return false;
                }
                if allocated.len() as u64 >= MAX_TABLE_RANGES {
                    table_ok = false;
                    return false;
                }
                allocated.push((base_grain + index, start));
                true
            },
        );
        if !scanned || !table_ok {
            return false;
        }
    }
    // Grain extents. Uncompressed grains are exactly `grain`
    // sectors. Compressed grains carry a GrainMarker at
    // their first sector -- lba (u64) naming this grain's
    // logical sector, then the compressed size (u32) -- so
    // a zeroed, swapped, or size-forged grain sector does
    // not verify: the marker must name this grain, the size
    // must be a plausible deflate of one grain (never zero,
    // which is a metadata marker, and never beyond twice
    // the grain plus slack), and the exact sector extent
    // must fit the file. The payload is then inflated: it
    // must be one DEFLATE stream -- raw (RFC 1951, as the
    // VMware spec names) or zlib-wrapped (as real writers
    // emit) -- inflating to exactly one grain and consuming
    // exactly the marker's claimed size, so trailing bytes
    // inside the size are part of the claimed stream, not
    // padding. Inflate work is budget-capped in total; past
    // the cap the image does not verify rather than forcing
    // unbounded decompression.
    let mut grain_ranges: Vec<(u64, u64)> = Vec::new();
    let mut inflate_budget: u64 = 1 << 28;
    for &(grain_index, start) in &allocated {
        let end = if compressed {
            let mut marker = [0u8; 12];
            if !read_exact_at(file, start * 512, &mut marker, file_len) {
                return false;
            }
            let lba = le_u64(&marker, 0).unwrap();
            let size = le_u32(&marker, 8).unwrap() as u64;
            if lba != grain_index * grain || size == 0 || size > grain * 512 * 2 + 1024 {
                return false;
            }
            let grain_bytes = grain * 512;
            let work = grain_bytes + size;
            if work > inflate_budget {
                return false;
            }
            inflate_budget -= work;
            let mut payload = vec![0u8; size as usize];
            if !read_exact_at(file, start * 512 + 12, &mut payload, file_len)
                || !(crate::png_inflate::validate_raw_deflate_exact(&payload, grain_bytes)
                    == Some(size as usize)
                    || crate::png_inflate::validate_zlib_exact(&payload, grain_bytes))
            {
                return false;
            }
            match start.checked_add((12 + size).div_ceil(512)) {
                Some(end) => end,
                None => return false,
            }
        } else {
            match start.checked_add(grain) {
                Some(end) => end,
                None => return false,
            }
        };
        if end > file_sectors {
            return false;
        }
        grain_ranges.push((start, end));
    }
    grain_ranges.sort_unstable();
    if grain_ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        return false;
    }
    // Trailing sectors past the last grain (or the overhead
    // when no grain is allocated) must be zero padding, not
    // an appended footer/second image nobody walked.
    let content_end = grain_ranges
        .iter()
        .map(|&(_, end)| end)
        .max()
        .unwrap_or(overhead)
        .max(overhead);
    zero_range_walk(file, content_end * 512, file_len, file_len)
}

fn foreign_magic(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"QFI\xfb") {
        Some("qcow2")
    } else if head.starts_with(b"KDMV") || head.starts_with(b"# Disk DescriptorFile") {
        Some("VMDK")
    } else if le_u32(head, 0x40) == Some(0xBEDA_107F) {
        Some("VDI")
    } else {
        None
    }
}

/// The image format a qcow2 backing-format name claims, for
/// the formats this reader can verify. Anything else (vpc,
/// parallels, qcow, a forged token) is unverifiable here.
fn backing_format_kind(fmt: &str) -> Option<ImageFormat> {
    match fmt {
        "qcow2" => Some(ImageFormat::Qcow2),
        "raw" => Some(ImageFormat::Raw),
        "vdi" => Some(ImageFormat::Vdi),
        "vmdk" => Some(ImageFormat::Vmdk),
        _ => None,
    }
}

pub fn inspect_image(path: &Path) -> ImageInspection {
    let mut warnings = Vec::new();
    let ext_format = ImageFormat::from_extension(path);
    let Ok(meta) = path.symlink_metadata() else {
        return ImageInspection {
            path: path.to_path_buf(),
            exists: false,
            format: ext_format,
            format_verified: false,
            size_on_disk_bytes: 0,
            qcow2: None,
            warnings: vec![format!("image {} does not exist", path.display())],
        };
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        warnings.push(format!(
            "image {} is {}; refusing to follow or open it",
            path.display(),
            if meta.file_type().is_symlink() {
                "a symlink"
            } else {
                "not a regular file"
            }
        ));
        return ImageInspection {
            path: path.to_path_buf(),
            exists: true,
            format: ext_format,
            format_verified: false,
            size_on_disk_bytes: meta.len(),
            qcow2: None,
            warnings,
        };
    }
    // Read enough to cover the header cluster (the backing-file
    // name lives in it), in a bounded loop: a single read() may
    // return short (pipe-like filesystems, signals), which
    // would truncate the backing name and misparse the header.
    // open_store_file is O_NOFOLLOW, so a symlink swapped in
    // after the probe above is refused rather than followed.
    // A parsed header is only verified once its L1/refcount/
    // snapshot tables validate against this same open file, so
    // a header-only fake never reports as a usable image.
    let mut head: Vec<u8> = Vec::new();
    let mut bitmap_in_use = false;
    let mut opened_len: Option<u64> = None;
    let mut opened_file: Option<std::fs::File> = None;
    // An open/read failure is not an empty head that happens
    // to carry no foreign magic: without this, an unreadable
    // raw file inspected as plain unverified raw and plans
    // pinned a format for contents nobody read.
    let mut read_failed = false;
    let qcow2 = match crate::textfmt::open_store_file(path, "disk image") {
        Err(_) => {
            read_failed = true;
            None
        }
        Ok(mut f) => {
            use std::io::Read;
            let file_len = match f.metadata() {
                Ok(m) => m.len(),
                Err(_) => {
                    read_failed = true;
                    0
                }
            };
            let mut buf = vec![0u8; 64 * 1024];
            let mut filled = 0usize;
            let mut target = buf.len();
            loop {
                while filled < target {
                    match f.read(&mut buf[filled..target]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            read_failed = true;
                            break;
                        }
                    }
                }
                if read_failed {
                    break;
                }
                // Grow once to the claimed header cluster (at
                // most 2 MiB) so a backing name past 64 KiB in
                // a large-cluster image is still covered.
                let cluster_bits = if filled >= 24 && &buf[0..4] == b"QFI\xfb" {
                    be_u32(&buf, 20).unwrap_or(0)
                } else {
                    0
                };
                let want = if (9..=21).contains(&cluster_bits) {
                    (1usize << cluster_bits).clamp(64 * 1024, 2 * 1024 * 1024)
                } else {
                    64 * 1024
                };
                if want <= target || filled < target {
                    break;
                }
                buf.resize(want, 0);
                target = want;
            }
            opened_len = Some(file_len);
            if read_failed {
                // Partial head: no format verdict from it.
                None
            } else {
                buf.truncate(filled);
                head = buf.clone();
                let header = parse_qcow2_header(&buf);
                let validated = header.and_then(|header| {
                    let in_use = validate_qcow2_structure(&mut f, &header, file_len)?;
                    bitmap_in_use = in_use;
                    Some(header)
                });
                opened_file = Some(f);
                validated
            }
        }
    };
    // Non-qcow2 formats: VDI/VMDK headers and their block /
    // grain tables are walked against this same open file
    // (contents not read, stated in the warning); a
    // descriptor VMDK, a fake header, a raw file
    // carrying foreign magic, or a non-sector-multiple raw
    // file does not parse as what its name claims. Raw with no
    // foreign magic stays honestly unverified.
    // Size of the file actually opened/validated, not the
    // earlier probe: a swapped-in file must not report the
    // previous file's size to a readiness verdict.
    let file_len = opened_len.unwrap_or_else(|| meta.len());
    let (format, format_verified) = if qcow2.is_some() {
        (ImageFormat::Qcow2, true)
    } else if opened_file
        .as_mut()
        .is_some_and(|f| validate_vdi_structure(f, &head, file_len))
    {
        warnings.push("VDI header and block map verified; block contents not walked".into());
        (ImageFormat::Vdi, true)
    } else if opened_file
        .as_mut()
        .is_some_and(|f| validate_vmdk_structure(f, &head, file_len))
    {
        warnings.push(
            "VMDK sparse header, grain directory, grain tables and \
             compressed grain markers verified; compressed grains \
             inflated to exact size, uncompressed contents not read"
                .into(),
        );
        (ImageFormat::Vmdk, true)
    } else {
        match ext_format {
            ImageFormat::Qcow2 => warnings.push(
                "named .qcow2 but the header does not parse or its \
                 tables do not validate — corrupt, truncated, or \
                 not actually qcow2"
                    .into(),
            ),
            ImageFormat::Vdi => warnings.push(
                "named .vdi but the header does not parse as a \
                 dynamic/fixed VDI or its block map does not \
                 validate — corrupt, truncated, a differencing \
                 image, or not actually VDI"
                    .into(),
            ),
            ImageFormat::Vmdk => warnings.push(
                "named .vmdk but the header does not parse as a \
                 self-contained sparse VMDK or its grain tables \
                 do not validate — corrupt, truncated, a \
                 descriptor file whose extents are not walked, \
                 or not actually VMDK"
                    .into(),
            ),
            ImageFormat::Raw => {
                if let Some(magic) = foreign_magic(&head) {
                    warnings.push(format!(
                        "named raw but the header does not parse as raw: \
                         it carries {magic} magic — format drift"
                    ));
                } else if file_len % 512 != 0 || file_len > MAX_IMAGE_BYTES {
                    warnings.push(
                        "named raw but the header does not parse as a \
                         usable raw disk: size is not a whole number \
                         of 512-byte sectors within the size cap"
                            .into(),
                    );
                } else {
                    warnings.push("raw format is unverified: raw has no header to check".into());
                }
            }
            ImageFormat::Unknown => {
                // No verified header and no declared format is
                // not silence: foreign magic or a non-sector
                // size is a forged/corrupt disk under a neutral
                // name, and plain sectors are unverified raw at
                // best. Callers keying readiness off warnings
                // must see one either way.
                if let Some(magic) = foreign_magic(&head) {
                    warnings.push(format!(
                        "extension declares no format but the header does not parse                          as a plain sector image: it carries {magic} magic — format drift"
                    ));
                } else if file_len % 512 != 0 || file_len > MAX_IMAGE_BYTES {
                    warnings.push(
                        "extension declares no format and the header does not parse                          as a usable raw disk: size is not a whole number of                          512-byte sectors within the size cap"
                            .into(),
                    );
                } else {
                    warnings.push(
                        "format is unverified: no verified header and the extension                          declares no known format; at best this is raw, which has                          no header to check"
                            .into(),
                    );
                }
            }
        }
        (ext_format, false)
    };
    if read_failed {
        warnings.push(format!(
            "image {} does not parse: it could not be read, so no \
             header or contents were checked",
            path.display()
        ));
    }
    if format_verified && ext_format != ImageFormat::Unknown && format != ext_format {
        warnings.push(format!(
            "named {} but the header does not parse as {}: it verifies as {} \
             — format drift",
            ext_format.label(),
            ext_format.label(),
            format.label()
        ));
    }
    if let Some(h) = &qcow2 {
        if bitmap_in_use {
            warnings.push(
                "image carries an in-use bitmap: its dirty bits are \
                 inconsistent and must not be trusted for backup"
                    .into(),
            );
        }
        if h.lazy_refcounts {
            warnings.push(
                "image uses lazy refcounts: stored refcounts may be \
                 stale and were not proof of consistency"
                    .into(),
            );
        }
        if h.encrypted {
            warnings.push("image is encrypted; QEMU will need the key at launch".into());
        }
        if h.bitmap_directory.is_some() && !h.autoclear_bitmaps {
            warnings.push(
                "bitmaps autoclear bit is clear: bitmap data is \
                 inconsistent and must not be trusted for backup, \
                 even with no in-use bitmap"
                    .into(),
            );
        }
        if h.backing_file.is_some() {
            warnings.push(
                "image has a backing file; moving or deleting the base \
                 breaks this image"
                    .into(),
            );
            match h.backing_format.as_deref() {
                None => warnings.push(
                    "image has a backing file but no backing format \
                     extension: QEMU must probe the backing format, \
                     which modern QEMU refuses or warns on; set the \
                     backing format explicitly"
                        .into(),
                ),
                Some(fmt) if backing_format_kind(fmt).is_none() => warnings.push(format!(
                    "backing format {fmt:?} is not a format this reader \
                     can verify (qcow2/raw/vdi/vmdk); the backing chain \
                     cannot be validated"
                )),
                Some(_) => {}
            }
        }
    }
    ImageInspection {
        path: path.to_path_buf(),
        exists: true,
        format,
        format_verified,
        size_on_disk_bytes: file_len,
        qcow2,
        warnings,
    }
}

/// Walk the backing chain starting at `path`, resolving relative
/// backing paths against each image's directory. Returns the
/// chain (starting image first) or the first problem found:
/// missing file, unparseable header, cycle, or excessive depth.
/// Chain warnings (a raw backing element is unverified by
/// construction) are dropped by this form; callers reporting
/// readiness should use [`validate_backing_chain_detailed`] so
/// the raw element is signalled, not silently trusted.
pub fn validate_backing_chain(path: &Path) -> Result<Vec<PathBuf>, String> {
    validate_backing_chain_detailed(path).map(|(chain, _warnings)| chain)
}

/// [`validate_backing_chain`] plus the warnings a readiness
/// verdict must carry: every raw backing element is named as
/// unverified (raw has no header to check, so the chain proof
/// for that element is only "plain sectors, no foreign magic").
pub fn validate_backing_chain_detailed(path: &Path) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    const MAX_DEPTH: usize = 16;
    let mut chain: Vec<PathBuf> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut current = path.to_path_buf();
    // Format the previous image's header declares for this one.
    let mut expected: Option<String> = None;
    loop {
        let canonical = std::fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
        if chain.contains(&canonical) {
            return Err(format!(
                "backing chain cycles back to {}",
                current.display()
            ));
        }
        if chain.len() >= MAX_DEPTH {
            return Err(format!(
                "backing chain deeper than {MAX_DEPTH} images; flatten with qemu-img convert"
            ));
        }
        // Every chain element must itself be a regular,
        // non-empty, non-symlink file: a symlinked, directory,
        // fifo, or empty backing element is refused, never
        // followed or treated as a standalone image.
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "backing image {} is a symlink; refusing to follow it",
                    current.display()
                ));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(format!(
                    "backing image {} is not a regular file",
                    current.display()
                ));
            }
            Ok(meta) if meta.len() == 0 => {
                return Err(format!("backing image {} is empty", current.display()));
            }
            Ok(_) => {}
            Err(_) => {
                return Err(format!("backing image {} is missing", current.display()));
            }
        }
        let inspection = inspect_image(&current);
        // An encrypted backing element breaks every plan built
        // on this chain: no plan here carries a key, and the
        // top image's own encryption check cannot see it.
        if !chain.is_empty() && inspection.qcow2.as_ref().is_some_and(|h| h.encrypted) {
            return Err(format!(
                "backing image {} is encrypted; qemu-img would need a key this plan never carries",
                current.display()
            ));
        }
        if !inspection.exists {
            return Err(format!("backing image {} is missing", current.display()));
        }
        // A file claiming a header format (extension) whose
        // header does not parse — or verifies as a different
        // format — breaks the chain; it does not end it as if
        // standalone. Raw carrying foreign magic likewise.
        let claimed = ImageFormat::from_extension(&current);
        if (matches!(
            claimed,
            ImageFormat::Qcow2 | ImageFormat::Vdi | ImageFormat::Vmdk
        ) && (!inspection.format_verified || inspection.format != claimed))
            || inspection
                .warnings
                .iter()
                .any(|w| w.contains("does not parse"))
        {
            return Err(format!(
                "backing image {} has an unparseable {} header",
                current.display(),
                claimed.label()
            ));
        }
        if let Some(fmt) = &expected {
            // The declared backing format is what QEMU opens
            // the backing file as: a mismatch (or a driver this
            // reader cannot verify) breaks the chain however
            // well the file parses as something else.
            let matches = match backing_format_kind(fmt) {
                // Raw proof is negative: no verified header, no
                // foreign magic / non-sector size (the
                // does-not-parse warnings, which now cover
                // unknown extensions too), a whole number of
                // sectors within the size cap, and a name that
                // claims raw or nothing.
                Some(ImageFormat::Raw) => {
                    !inspection.format_verified
                        && matches!(inspection.format, ImageFormat::Raw | ImageFormat::Unknown)
                        && inspection.size_on_disk_bytes % 512 == 0
                        && inspection.size_on_disk_bytes <= MAX_IMAGE_BYTES
                        && !inspection
                            .warnings
                            .iter()
                            .any(|w| w.contains("does not parse"))
                }
                Some(kind) => inspection.format_verified && inspection.format == kind,
                None => false,
            };
            if !matches {
                return Err(format!(
                    "backing image {} does not verify as its declared \
                     backing format {fmt:?}",
                    current.display()
                ));
            }
            if backing_format_kind(fmt) == Some(ImageFormat::Raw) {
                warnings.push(format!(
                    "backing image {} is raw and unverified: raw has no header \
                     to check, so its contents are trusted as a plain sector image",
                    current.display()
                ));
            }
        }
        chain.push(canonical);
        // A backing file with no backing-format extension
        // forces QEMU to probe the backing format — the
        // fallback modern QEMU refuses/warns on for security,
        // and exactly how a crafted base gets opened as the
        // wrong driver. Warned at inspect time; refused here,
        // where the verdict is "chain validated". Images this
        // crate creates always carry the extension (-F).
        if let Some(h) = &inspection.qcow2 {
            if h.backing_file.is_some() && h.backing_format.is_none() {
                return Err(format!(
                    "image {} has a backing file but no backing format \
                     extension; refusing to probe the backing format — \
                     set it explicitly (rebase or recreate the overlay \
                     with -F <format>)",
                    current.display()
                ));
            }
        }
        expected = inspection
            .qcow2
            .as_ref()
            .and_then(|h| h.backing_format.clone());
        match inspection.qcow2.and_then(|h| h.backing_file) {
            Some(backing) => {
                let backing = PathBuf::from(backing);
                current = if backing.is_absolute() {
                    backing
                } else {
                    current
                        .parent()
                        .map(|p| p.join(&backing))
                        .unwrap_or(backing)
                };
            }
            None => return Ok((chain, warnings)),
        }
    }
}

// ---------------------------------------------------------- registry

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmImage {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub guest: GuestOs,
    pub created_unix: i64,
    pub notes: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    /// Stored inside the qcow2 file (`qemu-img snapshot -c`).
    Internal,
    /// Separate overlay file backed by the image; reverting means
    /// discarding/replacing the overlay.
    ExternalOverlay,
}

impl SnapshotKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::ExternalOverlay => "external overlay",
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::ExternalOverlay => "overlay",
        }
    }
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "internal" => Some(Self::Internal),
            "overlay" => Some(Self::ExternalOverlay),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub image_id: String,
    pub name: String,
    /// Parent snapshot id within the same image, forming the tree.
    pub parent: Option<String>,
    pub kind: SnapshotKind,
    /// Overlay file for `ExternalOverlay` snapshots.
    pub overlay_path: Option<PathBuf>,
    pub created_unix: i64,
    pub description: String,
}

/// Snapshot names become qemu-img tags: keep them conservative.
pub fn valid_snapshot_name(name: &str) -> bool {
    // Must start alphanumeric: a leading `-` would parse as a
    // qemu-img option, and a leading `.`/`..` reads as a path
    // component in every tool that echoes the tag.
    name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.contains("..")
}

/// Snapshot ids are store-format identities: `-` is the
/// no-parent/no-overlay sentinel and the empty id aliases
/// "no snapshot" in tree lookups, so neither can be a real id
/// (a child of `-` would reload as a root). Controls would
/// forge store/log lines; the cap matches other registry ids.
pub fn valid_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && id != "-"
        && id.len() <= 128
        && id.trim() == id
        && !id.chars().any(|c| c.is_control() || is_format_spoof(c))
}

/// Bidi/format controls that make stored text display as
/// something other than what it is (the `esc_display` set).
/// Strict UTF-8 with no bidi/format-spoof characters: header
/// text fields (bitmap/snapshot names, VDI comment/description)
/// display as what they are, or the image does not verify.
fn utf8_no_spoof(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| !s.chars().any(is_format_spoof))
}

fn is_format_spoof(c: char) -> bool {
    matches!(
        c,
        '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2060}'
            | '\u{feff}'
    )
}

/// Registry display text (image name, notes, snapshot
/// description): no controls beyond the tab/newline/carriage
/// the store escaper round-trips, and no format spoofing.
/// Names are single-line and capped; notes/descriptions may
/// be multi-line.
fn valid_registry_text(text: &str, single_line: bool) -> bool {
    // Multi-line notes/descriptions are capped too: an uncapped
    // add could strand the registry past its own save/load cap.
    text.len() <= if single_line { 256 } else { 4096 }
        && (!single_line || !text.contains(['\t', '\n', '\r']))
        && !text
            .chars()
            .any(|c| is_format_spoof(c) || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')))
}

/// Creation times are Unix seconds a real registration or
/// qcow2 snapshot can carry: not negative, and not past the
/// u32 epoch the qcow2 snapshot table stores (2106). A
/// hand-edited registry claiming otherwise is forged data,
/// not a creation time any plan or status should trust.
fn valid_created_unix(created_unix: i64) -> bool {
    (0..=i64::from(u32::MAX)).contains(&created_unix)
}

/// A registered disk/overlay path must be absolute and
/// control-free: a relative path resolves against whatever
/// cwd a later plan runs in, and controls forge log/store
/// lines. Registration stores absolute paths; the registry
/// gate now refuses anything else however it arrived.
fn valid_registered_path(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_format_spoof(c))
}

/// Control or bidi/format-spoof characters in a path a plan
/// names: it displays as a different file than it creates or
/// opens, and the registry would refuse to register the
/// result, so plans and the spawn gate refuse it up front.
fn path_has_spoof(path: &Path) -> bool {
    path.to_string_lossy()
        .chars()
        .any(|c| c.is_control() || is_format_spoof(c))
}

/// Canonical Unix-seconds text as `to_text` writes it: digits
/// only, no sign, no leading zeros (except "0" itself). A
/// hand-edited `+1700000000`/`01700000000` is forged text.
fn parse_created_canonical(text: &str) -> Option<i64> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// Registry entry caps: `add_*` duplicate checks and
/// `validate_tree` are linear/quadratic in entry count, so an
/// uncapped hand-edited registry (up to the 1 MiB file cap,
/// tens of thousands of tiny lines) could hang every load.
/// These bounds are far beyond plausible use.
pub const MAX_REGISTERED_IMAGES: usize = 256;
pub const MAX_REGISTERED_SNAPSHOTS: usize = 1024;

#[derive(Clone, Debug, Default)]
pub struct VmImageRegistry {
    images: Vec<VmImage>,
    snapshots: Vec<Snapshot>,
}

/// Lexically normalized path for alias comparison: `.` and
/// resolvable `..` components folded, so `dir/sub/../a.qcow2`
/// and `dir/a.qcow2` compare equal without touching the disk.
fn normalized_path_key(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Do two paths name the same file? Lexical normalization,
/// canonicalization (symlinked directories), and -- on Unix --
/// device/inode identity (hard links) all count: registering
/// one disk under two names, or an overlay aliasing its base,
/// makes delete/revert plans destroy the wrong file.
fn paths_alias(a: &Path, b: &Path) -> bool {
    if normalized_path_key(a) == normalized_path_key(b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if (ma.dev(), ma.ino()) == (mb.dev(), mb.ino()) {
                return true;
            }
        }
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

impl VmImageRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn images(&self) -> &[VmImage] {
        &self.images
    }
    pub fn snapshots(&self) -> &[Snapshot] {
        &self.snapshots
    }
    pub fn image(&self, id: &str) -> Option<&VmImage> {
        self.images.iter().find(|i| i.id == id)
    }
    pub fn snapshot(&self, id: &str) -> Option<&Snapshot> {
        self.snapshots.iter().find(|s| s.id == id)
    }
    pub fn snapshots_for(&self, image_id: &str) -> Vec<&Snapshot> {
        self.snapshots
            .iter()
            .filter(|s| s.image_id == image_id)
            .collect()
    }
    pub fn children_of(&self, snapshot_id: &str) -> Vec<&Snapshot> {
        self.snapshots
            .iter()
            .filter(|s| s.parent.as_deref() == Some(snapshot_id))
            .collect()
    }

    pub fn add_image(&mut self, image: VmImage) -> Result<(), String> {
        if self.images.len() >= MAX_REGISTERED_IMAGES {
            return Err(format!(
                "image registry is full ({MAX_REGISTERED_IMAGES} images); remove one first"
            ));
        }
        if !valid_snapshot_id(&image.id) || image.id.trim() != image.id {
            return Err(format!(
                "image id {:?} must be non-empty, not the \"-\" sentinel, \
                 max 128 chars, no controls or surrounding whitespace",
                image.id
            ));
        }
        if image.name.trim().is_empty() || !valid_registry_text(&image.name, true) {
            return Err(
                "image name must be non-empty, single-line, max 256 chars,                  without control/format characters"
                    .into(),
            );
        }
        if !valid_registry_text(&image.notes, false) {
            return Err("image notes carry control/format characters".into());
        }
        if !valid_registered_path(&image.path) {
            return Err(format!(
                "image path {} is not an absolute, control-free path",
                image.path.display()
            ));
        }
        if !valid_created_unix(image.created_unix) {
            return Err(format!(
                "image created_unix {} is outside the Unix-seconds range a \
                 registration can carry",
                image.created_unix
            ));
        }
        if self.image(&image.id).is_some() {
            return Err(format!("image id {:?} already exists", image.id));
        }
        if self
            .images
            .iter()
            .any(|i| paths_alias(&i.path, &image.path))
            || self
                .snapshots
                .iter()
                .filter_map(|s| s.overlay_path.as_ref())
                .any(|o| paths_alias(o, &image.path))
        {
            return Err(format!(
                "path {} is already registered (or aliases a registered \
                 image/overlay)",
                image.path.display()
            ));
        }
        self.images.push(image);
        Ok(())
    }

    pub fn add_snapshot(&mut self, snapshot: Snapshot) -> Result<(), String> {
        if self.snapshots.len() >= MAX_REGISTERED_SNAPSHOTS {
            return Err(format!(
                "snapshot registry is full ({MAX_REGISTERED_SNAPSHOTS} snapshots); remove one first"
            ));
        }
        if !valid_snapshot_id(&snapshot.id) {
            return Err(format!(
                "snapshot id {:?} must be non-empty, not the \"-\" sentinel, \
                 max 128 chars, no controls",
                snapshot.id
            ));
        }
        if !valid_created_unix(snapshot.created_unix) {
            return Err(format!(
                "snapshot created_unix {} is outside the Unix-seconds range \
                 a snapshot can carry",
                snapshot.created_unix
            ));
        }
        if !valid_snapshot_name(&snapshot.name) {
            return Err(format!(
                "snapshot name {:?} must be [A-Za-z0-9._-], max 64 chars",
                snapshot.name
            ));
        }
        if !valid_registry_text(&snapshot.description, false) {
            return Err("snapshot description carries control/format characters".into());
        }
        if self.snapshot(&snapshot.id).is_some() {
            return Err(format!("snapshot id {:?} already exists", snapshot.id));
        }
        let Some(image) = self.image(&snapshot.image_id) else {
            return Err(format!("image {:?} is not registered", snapshot.image_id));
        };
        if snapshot.created_unix < image.created_unix {
            return Err("snapshot predates its image".into());
        }
        if self
            .snapshots_for(&snapshot.image_id)
            .iter()
            .any(|s| s.name == snapshot.name)
        {
            return Err(format!(
                "snapshot name {:?} already used on this image",
                snapshot.name
            ));
        }
        if let Some(parent) = &snapshot.parent {
            match self.snapshot(parent) {
                Some(p) if p.image_id == snapshot.image_id => {
                    if snapshot.created_unix < p.created_unix {
                        return Err("snapshot predates its parent".into());
                    }
                }
                Some(_) => return Err("parent snapshot belongs to a different image".into()),
                None => return Err(format!("parent snapshot {parent:?} not found")),
            }
        }
        match (snapshot.kind, &snapshot.overlay_path) {
            (SnapshotKind::ExternalOverlay, None) => {
                return Err("external overlay snapshot needs an overlay path".into());
            }
            (SnapshotKind::ExternalOverlay, Some(overlay)) if !valid_registered_path(overlay) => {
                return Err(format!(
                    "external overlay path {} is not an absolute, control-free path",
                    overlay.display()
                ));
            }
            (SnapshotKind::Internal, Some(_)) => {
                return Err("internal snapshot must not carry an overlay path".into());
            }
            _ => {}
        }
        if let Some(overlay) = &snapshot.overlay_path {
            // An overlay aliasing its base, another image, or
            // another snapshot's overlay: revert/delete of one
            // destroys the other.
            if self.images.iter().any(|i| paths_alias(&i.path, overlay))
                || self
                    .snapshots
                    .iter()
                    .filter_map(|s| s.overlay_path.as_ref())
                    .any(|o| paths_alias(o, overlay))
            {
                return Err(format!(
                    "overlay path {} aliases a registered image or overlay",
                    overlay.display()
                ));
            }
        }
        self.snapshots.push(snapshot);
        // Cycle guard: a fresh node cannot cycle by construction
        // (parent must already exist), but parsed data is re-checked
        // in `validate_tree`.
        Ok(())
    }

    /// Structural check over the whole registry (used after
    /// parsing text that may have been hand-edited).
    /// Remove a snapshot from the registry (after a confirmed
    /// qemu-img delete). Children are reparented to the removed
    /// snapshot's parent so the tree stays valid; the image file
    /// itself is untouched here.
    pub fn remove_snapshot(&mut self, id: &str) -> Result<Snapshot, String> {
        let pos = self
            .snapshots
            .iter()
            .position(|s| s.id == id)
            .ok_or_else(|| format!("snapshot {id:?} not found"))?;
        let removed = self.snapshots.remove(pos);
        for child in &mut self.snapshots {
            if child.parent.as_deref() == Some(id) {
                child.parent = removed.parent.clone();
            }
        }
        Ok(removed)
    }

    pub fn validate_tree(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for snap in &self.snapshots {
            // Walk parents with a visited set.
            let mut seen: Vec<&str> = vec![snap.id.as_str()];
            let mut cur = snap;
            while let Some(parent_id) = &cur.parent {
                if seen.contains(&parent_id.as_str()) {
                    errors.push(format!("snapshot {:?} has a parent cycle", snap.id));
                    break;
                }
                seen.push(parent_id.as_str());
                match self.snapshot(parent_id) {
                    Some(p) => cur = p,
                    None => {
                        errors.push(format!(
                            "snapshot {:?} parent {parent_id:?} is missing",
                            snap.id
                        ));
                        break;
                    }
                }
            }
        }
        errors
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby-compat vm images v1\n");
        for i in &self.images {
            out.push_str(&format!(
                "I\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc(&i.id),
                esc(&i.name),
                esc(&i.path.to_string_lossy()),
                match i.guest {
                    GuestOs::Windows => "windows",
                    GuestOs::Linux => "linux",
                },
                i.created_unix,
                esc(&i.notes),
            ));
        }
        for s in &self.snapshots {
            out.push_str(&format!(
                "S\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc(&s.id),
                esc(&s.image_id),
                esc(&s.name),
                esc(s.parent.as_deref().unwrap_or("-")),
                s.kind.as_str(),
                esc(s
                    .overlay_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .as_deref()
                    .unwrap_or("-")),
                s.created_unix,
                esc(&s.description),
            ));
        }
        out
    }

    pub fn parse(text: &str) -> (Self, usize) {
        let mut reg = Self::new();
        let mut skipped = 0usize;
        // Two passes so snapshot lines may precede image lines in a
        // hand-edited file; parents must still precede children.
        let lines: Vec<&str> = text.lines().collect();
        for pass in 0..2 {
            for line in &lines {
                let line = line.trim_end_matches('\r');
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let f: Vec<&str> = line.split('\t').collect();
                match (pass, f.as_slice()) {
                    (0, ["I", id, name, path, guest, created, notes]) => {
                        let guest = match *guest {
                            "windows" => Some(GuestOs::Windows),
                            "linux" => Some(GuestOs::Linux),
                            _ => None,
                        };
                        let parsed = match (
                            guest,
                            parse_created_canonical(created),
                            unesc_strict(id),
                            unesc_strict(name),
                            unesc_strict(path),
                            unesc_strict(notes),
                        ) {
                            (
                                Some(guest),
                                Some(created_unix),
                                Some(id),
                                Some(name),
                                Some(path),
                                Some(notes),
                            ) => Some(VmImage {
                                id,
                                name,
                                path: PathBuf::from(path),
                                guest,
                                created_unix,
                                notes,
                            }),
                            _ => None,
                        };
                        match parsed {
                            Some(img) => {
                                if reg.add_image(img).is_err() {
                                    skipped += 1;
                                }
                            }
                            _ => skipped += 1,
                        }
                    }
                    (1, ["S", id, image_id, name, parent, kind, overlay, created, desc]) => {
                        let parsed = match (
                            SnapshotKind::from_str(kind),
                            parse_created_canonical(created),
                            unesc_strict(id),
                            unesc_strict(image_id),
                            unesc_strict(name),
                            unesc_strict(parent),
                            unesc_strict(overlay),
                            unesc_strict(desc),
                        ) {
                            (
                                Some(kind),
                                Some(created_unix),
                                Some(id),
                                Some(image_id),
                                Some(name),
                                Some(parent),
                                Some(overlay),
                                Some(description),
                            ) => Some(Snapshot {
                                id,
                                image_id,
                                name,
                                parent: match parent.as_str() {
                                    "-" => None,
                                    other => Some(other.to_string()),
                                },
                                kind,
                                overlay_path: match overlay.as_str() {
                                    "-" => None,
                                    other => Some(PathBuf::from(other)),
                                },
                                created_unix,
                                description,
                            }),
                            _ => None,
                        };
                        match parsed {
                            Some(s) => {
                                if reg.add_snapshot(s).is_err() {
                                    skipped += 1;
                                }
                            }
                            _ => skipped += 1,
                        }
                    }
                    (0, ["S", ..]) | (1, ["I", ..]) => {}
                    _ => {
                        if pass == 0 {
                            skipped += 1;
                        }
                    }
                }
            }
        }
        (reg, skipped)
    }
}

impl VmImageRegistry {
    /// Unregister an image. Refused while snapshots are still
    /// registered against it — dropping those records silently
    /// would orphan the snapshot tree; delete or reconcile the
    /// snapshots first. The image file itself is never touched.
    pub fn remove_image(&mut self, id: &str) -> Result<VmImage, String> {
        let pos = self
            .images
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("image {id:?} not found"))?;
        let snaps = self.snapshots_for(id).len();
        if snaps > 0 {
            return Err(format!(
                "image {id:?} still has {snaps} registered snapshot(s); \
                 remove them before unregistering the image"
            ));
        }
        Ok(self.images.remove(pos))
    }

    /// Registered entries whose files are gone: images whose file
    /// is missing or no longer a regular file, and external
    /// overlays whose overlay file is missing. Report only —
    /// nothing is unregistered or deleted here.
    pub fn orphaned_entries(&self) -> Vec<String> {
        let mut out = Vec::new();
        for image in &self.images {
            if !image.path.is_file()
                || std::fs::symlink_metadata(&image.path).is_ok_and(|m| m.file_type().is_symlink())
            {
                out.push(format!(
                    "image {:?} ({}) is missing",
                    image.id,
                    esc_display(&image.path.to_string_lossy())
                ));
            }
        }
        for snap in &self.snapshots {
            if let Some(overlay) = &snap.overlay_path {
                if !overlay.is_file()
                    || std::fs::symlink_metadata(overlay).is_ok_and(|m| m.file_type().is_symlink())
                {
                    out.push(format!(
                        "snapshot {:?} overlay {} is missing",
                        snap.id,
                        esc_display(&overlay.to_string_lossy())
                    ));
                }
            }
        }
        out
    }
}

/// Cap on an image registry file, mirroring the prefix registry:
/// a few hundred images is already far beyond plausible.
pub const MAX_IMAGE_REGISTRY_BYTES: u64 = 1024 * 1024;

/// Load an image registry file. A missing file is an empty
/// registry with `existed == false`; oversized or non-UTF-8 is
/// an error, never a partial parse. Returns the registry,
/// corrupt lines skipped, and whether the file existed.
pub fn load_image_registry_file(path: &Path) -> std::io::Result<(VmImageRegistry, usize, bool)> {
    use std::io::Read;
    let file = match open_store_file(path, "image registry") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((VmImageRegistry::new(), 0, false));
        }
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE_REGISTRY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IMAGE_REGISTRY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "image registry exceeds size cap; refusing to parse",
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "image registry is not UTF-8",
        )
    })?;
    let (reg, skipped) = VmImageRegistry::parse(&text);
    Ok((reg, skipped, true))
}

/// Save an image registry file atomically (temp + rename, 0600
/// on Unix). A symlinked or non-file target is refused,
/// mirroring the prefix registry: writing through a symlink
/// could clobber an unrelated file, and the registry records
/// local paths.
/// Re-validate a registry about to be saved. The fields are
/// reachable through `parse`/hand construction, so save is the
/// last gate: entry caps, duplicate ids/paths, snapshot tree
/// validity, snapshot-name rules, and non-UTF-8 paths (which
/// `to_text` would lossy-mangle into a different path) are all
/// refused, as is a serialized form over the load cap (saving
/// a file the loader then refuses would strand the registry).
fn validate_image_registry_for_save(registry: &VmImageRegistry) -> std::io::Result<String> {
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);
    if registry.images.len() > MAX_REGISTERED_IMAGES {
        return Err(invalid(format!(
            "image registry holds {} images (max {MAX_REGISTERED_IMAGES}); refusing to save",
            registry.images.len()
        )));
    }
    if registry.snapshots.len() > MAX_REGISTERED_SNAPSHOTS {
        return Err(invalid(format!(
            "image registry holds {} snapshots (max {MAX_REGISTERED_SNAPSHOTS}); refusing to save",
            registry.snapshots.len()
        )));
    }
    for (i, image) in registry.images.iter().enumerate() {
        if !valid_snapshot_id(&image.id)
            || image.id.trim() != image.id
            || image.name.trim().is_empty()
            || !valid_registry_text(&image.name, true)
            || !valid_registry_text(&image.notes, false)
            || !valid_registered_path(&image.path)
            || !valid_created_unix(image.created_unix)
        {
            return Err(invalid(format!(
                "image {:?} has an invalid id, name, path, or creation \
                 time; refusing to save",
                image.id
            )));
        }
        if image.path.to_str().is_none() {
            return Err(invalid(format!(
                "image {:?} path is not valid UTF-8; refusing to save it lossy",
                image.id
            )));
        }
        if registry.images[..i]
            .iter()
            .any(|other| other.id == image.id || paths_alias(&other.path, &image.path))
        {
            return Err(invalid(format!(
                "image {:?} duplicates an earlier id or path; refusing to save",
                image.id
            )));
        }
    }
    for (i, snap) in registry.snapshots.iter().enumerate() {
        if !valid_snapshot_id(&snap.id) {
            return Err(invalid(format!(
                "snapshot id {:?} is empty, the \"-\" sentinel, oversized, or \
                 control-bearing; refusing to save",
                snap.id
            )));
        }
        if !valid_created_unix(snap.created_unix)
            || snap
                .overlay_path
                .as_ref()
                .is_some_and(|overlay| !valid_registered_path(overlay))
        {
            return Err(invalid(format!(
                "snapshot {:?} has an invalid creation time or overlay \
                 path; refusing to save",
                snap.id
            )));
        }
        if !valid_snapshot_name(&snap.name) || !valid_registry_text(&snap.description, false) {
            return Err(invalid(format!(
                "snapshot {:?} has invalid name {:?} or description; refusing to save",
                snap.id, snap.name
            )));
        }
        // Same chronology/tree rules add_snapshot enforces: a
        // mutated registry must not save a snapshot predating
        // its image/parent, a duplicate name on one image, or
        // a parent belonging to another image.
        let Some(image) = registry.image(&snap.image_id) else {
            return Err(invalid(format!(
                "snapshot {:?} references unregistered image {:?}; refusing to save",
                snap.id, snap.image_id
            )));
        };
        if snap.created_unix < image.created_unix
            || registry.snapshots[..i]
                .iter()
                .any(|other| other.image_id == snap.image_id && other.name == snap.name)
            || snap.parent.as_ref().is_some_and(|parent| {
                registry.snapshot(parent).is_none_or(|p| {
                    p.image_id != snap.image_id || snap.created_unix < p.created_unix
                })
            })
        {
            return Err(invalid(format!(
                "snapshot {:?} predates its image/parent, duplicates a \
                 snapshot name on its image, or has a parent on another \
                 image; refusing to save",
                snap.id
            )));
        }
        if registry.snapshots[..i]
            .iter()
            .any(|other| other.id == snap.id)
        {
            return Err(invalid(format!(
                "snapshot {:?} duplicates an earlier id; refusing to save",
                snap.id
            )));
        }
        if snap.kind == SnapshotKind::ExternalOverlay && snap.overlay_path.is_none() {
            return Err(invalid(format!(
                "external overlay snapshot {:?} has no overlay path; refusing to save",
                snap.id
            )));
        }
        if snap.kind == SnapshotKind::Internal && snap.overlay_path.is_some() {
            return Err(invalid(format!(
                "internal snapshot {:?} carries an overlay path; refusing to save",
                snap.id
            )));
        }
        if let Some(overlay) = &snap.overlay_path {
            if registry
                .images
                .iter()
                .any(|img| paths_alias(&img.path, overlay))
                || registry.snapshots[..i]
                    .iter()
                    .filter_map(|s| s.overlay_path.as_ref())
                    .any(|o| paths_alias(o, overlay))
            {
                return Err(invalid(format!(
                    "snapshot {:?} overlay aliases a registered image or \
                     overlay; refusing to save",
                    snap.id
                )));
            }
        }
        if let Some(overlay) = &snap.overlay_path {
            if overlay.to_str().is_none() {
                return Err(invalid(format!(
                    "snapshot {:?} overlay path is not valid UTF-8; refusing to save it lossy",
                    snap.id
                )));
            }
        }
    }
    let tree_errors = registry.validate_tree();
    if !tree_errors.is_empty() {
        return Err(invalid(format!(
            "snapshot tree is invalid ({}); refusing to save",
            tree_errors.join("; ")
        )));
    }
    let text = registry.to_text();
    if text.len() as u64 > MAX_IMAGE_REGISTRY_BYTES {
        return Err(invalid(format!(
            "serialized image registry is {} bytes, over the {MAX_IMAGE_REGISTRY_BYTES}-byte load cap; refusing to save",
            text.len()
        )));
    }
    Ok(text)
}

pub fn save_image_registry_file(path: &Path, registry: &VmImageRegistry) -> std::io::Result<()> {
    let text = validate_image_registry_for_save(registry)?;
    refuse_symlinked_store_parent(path, "image registry")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write image registry through a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "image registry path exists and is not a file",
            ));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "registry".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    // Cleanup removes only the temp file this call created
    // (identity-pinned at creation): a pre-existing temp path
    // (planted, or another process's) makes create_new fail and
    // must survive untouched.
    let mut created: Option<(u64, u64)> = None;
    let write = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = file.metadata() {
                created = Some((meta.dev(), meta.ino()));
            }
        }
        #[cfg(not(unix))]
        {
            created = Some((0, 0));
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() {
        if let Some(identity) = created {
            #[cfg(unix)]
            let still_ours = {
                use std::os::unix::fs::MetadataExt;
                std::fs::symlink_metadata(&tmp)
                    .map(|m| !m.file_type().is_symlink() && (m.dev(), m.ino()) == identity)
                    .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let still_ours = {
                let _ = identity;
                true
            };
            if still_ours {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
    write
}

fn image_slug(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "image".into()
    } else {
        slug
    }
}

/// Register an existing disk image, inspecting it first.
/// Missing, non-file, and unknown-format paths are refused
/// (registering an arbitrary file as a VM disk is how a later
/// snapshot/clone plan points qemu-img at the user's data);
/// inspection warnings (unverified format, encryption, backing
/// file) are propagated, not hidden. The stored path is
/// absolute; the id is the first free slug of `name`. Returns
/// the allocated id and warnings. Nothing is created, modified,
/// or deleted.
pub fn register_image_path(
    registry: &mut VmImageRegistry,
    path: &Path,
    name: &str,
    guest: GuestOs,
    now_unix: i64,
) -> Result<(String, Vec<String>), String> {
    if name.trim().is_empty() || name.chars().any(|c| c.is_control()) {
        return Err("image name must be non-empty without control characters".into());
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot resolve relative image path: {e}"))?
            .join(path)
    };
    match std::fs::symlink_metadata(&absolute) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to register {}: it is a symlink; register the real file",
                absolute.display()
            ));
        }
        Ok(meta) if meta.is_file() => {
            return Err(format!(
                "refusing to register {}: file is empty",
                absolute.display()
            ));
        }
        Ok(_) => {
            return Err(format!(
                "refusing to register {}: not a regular file",
                absolute.display()
            ));
        }
        Err(_) => {
            return Err(format!(
                "refusing to register {}: does not exist",
                absolute.display()
            ));
        }
    }
    let got = inspect_image(&absolute);
    if got.format == ImageFormat::Unknown {
        return Err(format!(
            "refusing to register {}: unknown disk-image format \
             (no qcow2 header and no .qcow2/.raw/.img/.vdi/.vmdk extension)",
            absolute.display()
        ));
    }
    // A name claiming a header format must verify as that
    // format, and raw must not carry foreign magic or a
    // non-sector size: registering an arbitrary file under a
    // disk extension is how a later plan points qemu-img at
    // the user's data. Plain raw stays registerable, with its
    // unverified warning propagated.
    let claimed = ImageFormat::from_extension(&absolute);
    if (matches!(
        claimed,
        ImageFormat::Qcow2 | ImageFormat::Vdi | ImageFormat::Vmdk
    ) && (!got.format_verified || got.format != claimed))
        || got.warnings.iter().any(|w| w.contains("does not parse"))
    {
        return Err(format!(
            "refusing to register {}: header does not parse as {} ({})",
            absolute.display(),
            claimed.label(),
            got.warnings.join("; ")
        ));
    }
    let base = image_slug(name);
    let mut id = base.clone();
    for n in 2..1000 {
        if registry.image(&id).is_none() {
            break;
        }
        id = format!("{base}-{n}");
    }
    registry.add_image(VmImage {
        id: id.clone(),
        name: name.to_string(),
        path: absolute,
        guest,
        created_unix: now_unix,
        notes: String::new(),
    })?;
    Ok((id, got.warnings))
}

// -------------------------------------------------------------- plans

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImagePlan {
    pub argv: Option<Vec<String>>,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

fn require_stopped(state: VmState, action: &str) -> Result<(), Vec<String>> {
    match state {
        VmState::Stopped | VmState::Failed => Ok(()),
        other => Err(vec![format!(
            "cannot {action} while the VM is {}; qemu-img on a live \
             image can corrupt it — stop the VM first",
            other.label()
        )]),
    }
}

/// A plan naming some other program is not a qemu-img plan,
/// however ready it looks; the spawn gate re-checks this, and
/// plans refuse it up front instead of reporting ready.
fn require_qemu_img(qemu_img: &str) -> Result<(), Vec<String>> {
    let basename = Path::new(qemu_img)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if qemu_img
        .chars()
        .any(|c| c.is_control() || is_format_spoof(c))
        || (basename != "qemu-img" && basename != "qemu-img.exe")
    {
        return Err(vec![format!(
            "program {qemu_img:?} is not qemu-img; refusing to plan it"
        )]);
    }
    Ok(())
}

/// qemu-img's name for a format (`-f`/`-F`/`-O` values are
/// lowercase driver names, unlike the display label).
fn qemu_format_name(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Qcow2 => "qcow2",
        ImageFormat::Raw => "raw",
        ImageFormat::Vdi => "vdi",
        ImageFormat::Vmdk => "vmdk",
        ImageFormat::Unknown => "unknown",
    }
}

/// Prove the format a qemu-img plan must pin with `-f`/`-F`
/// for `path`, or refuse to plan. Probing is never the plan:
/// qemu-img format probing is how a raw file carrying a
/// forged qcow2 header gets opened as qcow2 (the classic
/// image-format confusion), so every convert/overlay/resize
/// argv carries the format this inspection proved, and a
/// source whose format cannot be proved -- missing, symlink,
/// corrupt header, foreign magic under a raw name, unknown
/// extension, encrypted (no key is ever in argv), or a
/// backing chain that does not validate -- does not plan at
/// all. Raw is pinned only under a raw name with plain
/// sector contents, and its unverified warning propagates.
fn pinned_source_format(
    path: &Path,
) -> Result<(ImageFormat, Vec<String>, Option<Qcow2Header>), String> {
    if !path.is_absolute() || path_has_spoof(path) {
        return Err(format!(
            "image path {} is not an absolute, control/spoof-free path; refusing to plan qemu-img against it",
            path.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "image {} is a symlink; refusing to run qemu-img through it",
                path.display()
            ))
        }
        Ok(_) => {
            return Err(format!(
                "image {} is empty or not a regular file; refusing",
                path.display()
            ))
        }
        Err(_) => {
            return Err(format!(
                "image {} does not exist; not planning qemu-img against a guess",
                path.display()
            ))
        }
    }
    let got = inspect_image(path);
    if got.warnings.iter().any(|w| w.contains("does not parse")) {
        return Err(format!(
            "image {} header does not parse as its name claims ({}); refusing to let qemu-img probe it",
            path.display(),
            got.warnings.join("; ")
        ));
    }
    match got.format {
        ImageFormat::Qcow2 if got.format_verified => {
            let header = got.qcow2.clone();
            if header.as_ref().is_some_and(|h| h.encrypted) {
                return Err(format!(
                    "image {} is encrypted; qemu-img would need a key this plan never carries",
                    path.display()
                ));
            }
            let (_chain, warnings) = validate_backing_chain_detailed(path)?;
            Ok((ImageFormat::Qcow2, warnings, header))
        }
        ImageFormat::Vdi | ImageFormat::Vmdk if got.format_verified => {
            Ok((got.format, got.warnings, None))
        }
        ImageFormat::Raw => {
            if got.size_on_disk_bytes % 512 != 0 || got.size_on_disk_bytes > MAX_IMAGE_BYTES {
                return Err(format!(
                    "raw image {} is not a whole number of sectors within the size cap; refusing",
                    path.display()
                ));
            }
            Ok((
                ImageFormat::Raw,
                vec![format!(
                    "source {} is raw and unverified: raw has no header to check, so its contents are trusted as a plain sector image",
                    path.display()
                )],
                None,
            ))
        }
        _ => Err(format!(
            "image {} format cannot be proved ({}); refusing to let qemu-img probe it",
            path.display(),
            got.warnings.join("; ")
        )),
    }
}

/// A qcow2-output destination must not be mislabelled with
/// another format's extension, relative, or control-bearing:
/// the next plan would pin a format from that name.
fn refuse_mislabelled_qcow2_dest(dest: &Path) -> Result<(), String> {
    if !dest.is_absolute() || path_has_spoof(dest) {
        return Err(format!(
            "destination {} is not an absolute, control/spoof-free path; refusing",
            dest.display()
        ));
    }
    let by_ext = ImageFormat::from_extension(dest);
    if by_ext != ImageFormat::Unknown && by_ext != ImageFormat::Qcow2 {
        return Err(format!(
            "destination {} is named {} but the output is qcow2; refusing a mislabelled disk",
            dest.display(),
            by_ext.label()
        ));
    }
    Ok(())
}

/// Internal-snapshot plans (create/revert/delete) all run
/// `qemu-img snapshot`, which has no `-f`: only a proved
/// qcow2 may plan, never a file qemu-img would probe.
fn require_qcow2_image(path: &Path) -> Result<Vec<String>, Vec<String>> {
    let (format, warnings, _) = pinned_source_format(path).map_err(|e| vec![e])?;
    if format != ImageFormat::Qcow2 {
        return Err(vec![format!(
            "internal snapshots need a qcow2 image; {} is {}",
            path.display(),
            format.label()
        )]);
    }
    Ok(warnings)
}

pub fn plan_snapshot_create(
    image: &VmImage,
    snapshot: &Snapshot,
    state: VmState,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    require_stopped(state, "create a snapshot")?;
    require_qemu_img(qemu_img)?;
    if snapshot.image_id != image.id {
        return Err(vec![format!(
            "snapshot {:?} belongs to image {:?}, not {:?}; refusing to \
             plan it on a different base",
            snapshot.name, snapshot.image_id, image.id
        )]);
    }
    if !valid_snapshot_name(&snapshot.name) {
        return Err(vec![format!("invalid snapshot name {:?}", snapshot.name)]);
    }
    if snapshot.kind == SnapshotKind::Internal && snapshot.overlay_path.is_some() {
        return Err(vec![
            "internal snapshot must not carry an overlay path".into()
        ]);
    }
    match snapshot.kind {
        SnapshotKind::Internal => {
            // qemu-img snapshot has no -f: it probes. Only a
            // proved qcow2 may be planned, or a raw/VDI file
            // would be probed (and refused or misread) at run
            // time after the plan said ready.
            let warnings = require_qcow2_image(&image.path)?;
            Ok(ImagePlan {
                argv: Some(vec![
                    qemu_img.into(),
                    "snapshot".into(),
                    "-c".into(),
                    snapshot.name.clone(),
                    image.path.to_string_lossy().into_owned(),
                ]),
                steps: vec![
                    "qemu-img argv plan; runs only on explicit confirmation".into(),
                    "Internal snapshot grows the qcow2 file; guest RAM state is not saved".into(),
                ],
                warnings,
            })
        }
        SnapshotKind::ExternalOverlay => {
            let overlay = snapshot
                .overlay_path
                .clone()
                .ok_or_else(|| vec!["overlay snapshot has no overlay path".to_string()])?;
            if paths_alias(&overlay, &image.path) {
                return Err(vec![format!(
                    "overlay {} aliases its base image; refusing",
                    overlay.display()
                )]);
            }
            // symlink_metadata, not exists(): a dangling-symlink
            // overlay would be written through by qemu-img create.
            if std::fs::symlink_metadata(&overlay).is_ok() {
                return Err(vec![format!(
                    "overlay {} already exists; refusing to overwrite",
                    overlay.display()
                )]);
            }
            if overlay.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
                refuse_symlinked_dest_parent(&overlay).map_err(|e| vec![e])?;
            }
            refuse_mislabelled_qcow2_dest(&overlay).map_err(|e| vec![e])?;
            // -F pins the backing format qemu-img opens the
            // base as: it must be the base's proved format,
            // not a hardcoded qcow2 a raw/VDI base would be
            // misread through.
            let (base_format, mut warnings, _) =
                pinned_source_format(&image.path).map_err(|e| vec![e])?;
            warnings.push("never modify the base image while an overlay references it".into());
            Ok(ImagePlan {
                argv: Some(vec![
                    qemu_img.into(),
                    "create".into(),
                    "-f".into(),
                    "qcow2".into(),
                    "-b".into(),
                    image.path.to_string_lossy().into_owned(),
                    "-F".into(),
                    qemu_format_name(base_format).into(),
                    overlay.to_string_lossy().into_owned(),
                ]),
                steps: vec![
                    "qemu-img argv plan; runs only on explicit confirmation".into(),
                    "Future writes go to the overlay; the base image becomes read-only in practice"
                        .into(),
                ],
                warnings,
            })
        }
    }
}

/// Recheck an external overlay (and, for revert, its base)
/// at plan time: the file the plan tells the user to discard
/// or delete must still be the registered overlay -- a
/// regular, non-empty, non-symlink file that does not alias
/// the base -- not a missing path, a link, or a hardlink
/// onto the base created after registration.
fn require_external_overlay(
    image: &VmImage,
    snapshot: &Snapshot,
    require_base: bool,
) -> Result<PathBuf, Vec<String>> {
    let overlay = snapshot
        .overlay_path
        .clone()
        .ok_or_else(|| vec!["overlay snapshot has no overlay path".to_string()])?;
    if !valid_registered_path(&overlay) {
        return Err(vec![format!(
            "overlay {} is not an absolute, control-free path; refusing",
            overlay.display()
        )]);
    }
    if paths_alias(&overlay, &image.path) {
        return Err(vec![format!(
            "overlay {} aliases its base image; refusing",
            overlay.display()
        )]);
    }
    let require_file = |path: &Path, what: &str| -> Result<(), Vec<String>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(vec![format!(
                "{what} {} is a symlink; refusing to plan against it",
                path.display()
            )]),
            Ok(meta) if !meta.is_file() || meta.len() == 0 => Err(vec![format!(
                "{what} {} is empty or not a regular file; refusing",
                path.display()
            )]),
            Ok(_) => Ok(()),
            Err(_) => Err(vec![format!(
                "{what} {} does not exist; refusing to plan against a guess",
                path.display()
            )]),
        }
    };
    require_file(&overlay, "overlay")?;
    if require_base {
        if !valid_registered_path(&image.path) {
            return Err(vec![format!(
                "base image {} is not an absolute, control-free path; refusing",
                image.path.display()
            )]);
        }
        require_file(&image.path, "base image")?;
    }
    Ok(overlay)
}

pub fn plan_snapshot_revert(
    registry: &VmImageRegistry,
    snapshot_id: &str,
    state: VmState,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    require_stopped(state, "revert a snapshot")?;
    require_qemu_img(qemu_img)?;
    let snapshot = registry
        .snapshot(snapshot_id)
        .ok_or_else(|| vec![format!("snapshot {snapshot_id:?} not found")])?;
    let image = registry
        .image(&snapshot.image_id)
        .ok_or_else(|| vec!["snapshot image is not registered".to_string()])?;
    if !valid_snapshot_name(&snapshot.name) {
        return Err(vec![format!("invalid snapshot name {:?}", snapshot.name)]);
    }
    let children = registry.children_of(snapshot_id).len();
    let mut warnings = vec!["reverting discards all guest changes made after the snapshot".into()];
    if children > 0 {
        warnings.push(format!(
            "{children} later snapshot(s) branch from this one; they remain \
             in the tree but no longer describe the current disk"
        ));
    }
    match snapshot.kind {
        SnapshotKind::Internal => {
            warnings.extend(require_qcow2_image(&image.path)?);
            Ok(ImagePlan {
                argv: Some(vec![
                    qemu_img.into(),
                    "snapshot".into(),
                    "-a".into(),
                    snapshot.name.clone(),
                    image.path.to_string_lossy().into_owned(),
                ]),
                steps: vec!["qemu-img argv plan; runs only on explicit confirmation".into()],
                warnings,
            })
        }
        SnapshotKind::ExternalOverlay => {
            require_external_overlay(image, snapshot, true)?;
            Ok(ImagePlan {
                argv: None,
                steps: vec![format!(
                    "Discard the current overlay and boot from {} again \
                     (file operation, needs confirmation; not executed)",
                    image.path.display()
                )],
                warnings,
            })
        }
    }
}

pub fn plan_snapshot_delete(
    registry: &VmImageRegistry,
    snapshot_id: &str,
    state: VmState,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    require_stopped(state, "delete a snapshot")?;
    require_qemu_img(qemu_img)?;
    let snapshot = registry
        .snapshot(snapshot_id)
        .ok_or_else(|| vec![format!("snapshot {snapshot_id:?} not found")])?;
    let image = registry
        .image(&snapshot.image_id)
        .ok_or_else(|| vec!["snapshot image is not registered".to_string()])?;
    if !valid_snapshot_name(&snapshot.name) {
        return Err(vec![format!("invalid snapshot name {:?}", snapshot.name)]);
    }
    let children = registry.children_of(snapshot_id);
    if snapshot.kind == SnapshotKind::ExternalOverlay && !children.is_empty() {
        return Err(vec![format!(
            "overlay snapshot {:?} has {} child snapshot(s) backed by it; \
             delete or flatten them first",
            snapshot.name,
            children.len()
        )]);
    }
    match snapshot.kind {
        SnapshotKind::Internal => {
            let mut warnings = require_qcow2_image(&image.path)?;
            warnings.push("deleting a snapshot does not shrink the qcow2 file".into());
            Ok(ImagePlan {
                argv: Some(vec![
                    qemu_img.into(),
                    "snapshot".into(),
                    "-d".into(),
                    snapshot.name.clone(),
                    image.path.to_string_lossy().into_owned(),
                ]),
                steps: vec!["qemu-img argv plan; runs only on explicit confirmation".into()],
                warnings,
            })
        }
        SnapshotKind::ExternalOverlay => {
            let overlay = require_external_overlay(image, snapshot, false)?;
            Ok(ImagePlan {
                argv: None,
                steps: vec![format!(
                    "Delete overlay file {} after confirmation (not executed)",
                    overlay.display()
                )],
                warnings: vec!["changes stored only in the overlay are lost; merge first \
                     with qemu-img commit if they matter"
                    .into()],
            })
        }
    }
}

/// Refuse a fresh-image destination whose parent path traverses a
/// symlink: `qemu-img create`/`convert` follow the link, so the new
/// disk would land in the link target instead of the directory the
/// user named (and a dangling-symlink destination would be written
/// through). Every existing component of the parent path must be a
/// plain directory. The macOS canonical `/tmp`, `/var`, `/etc` links
/// to `/private/*` are exempt so temp-dir destinations keep working.
fn refuse_symlinked_dest_parent(dest: &Path) -> Result<(), String> {
    let parent = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => {
            return Err(format!(
                "destination {} has no parent directory; refusing",
                dest.display()
            ))
        }
    };
    let mut current = PathBuf::new();
    for component in parent.components() {
        current.push(component.as_os_str());
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(_) => {
                return Err(format!(
                    "destination directory {} does not exist; create it first",
                    parent.display()
                ))
            }
        };
        if meta.file_type().is_symlink() {
            let canonical_exempt =
                matches!(current.to_str(), Some("/tmp") | Some("/var") | Some("/etc"))
                    && std::fs::canonicalize(&current)
                        .map(|target| {
                            target
                                == Path::new("/private")
                                    .join(current.file_name().unwrap_or_default())
                        })
                        .unwrap_or(false);
            if !canonical_exempt {
                return Err(format!(
                    "destination directory component {} is a symlink; refusing to write the image through it",
                    current.display()
                ));
            }
        } else if !meta.is_dir() {
            return Err(format!(
                "destination directory component {} is not a directory; refusing",
                current.display()
            ));
        }
    }
    Ok(())
}

pub fn plan_clone_image(
    image: &VmImage,
    dest: &Path,
    state: VmState,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    require_stopped(state, "clone an image")?;
    require_qemu_img(qemu_img)?;
    // symlink_metadata, not exists(): a dangling-symlink destination
    // must refuse too, or convert writes through the link.
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(vec![format!(
            "destination {} already exists; refusing to overwrite",
            dest.display()
        )]);
    }
    refuse_symlinked_dest_parent(dest).map_err(|e| vec![e])?;
    refuse_mislabelled_qcow2_dest(dest).map_err(|e| vec![e])?;
    if paths_alias(&image.path, dest) {
        return Err(vec![
            "clone destination aliases its source image; refusing".into()
        ]);
    }
    // -f pins the source format: without it qemu-img probes,
    // and a raw image carrying a forged header is opened as
    // that header's format instead of as sectors.
    let (format, warnings, _) = pinned_source_format(&image.path).map_err(|e| vec![e])?;
    Ok(ImagePlan {
        argv: Some(vec![
            qemu_img.into(),
            "convert".into(),
            "-f".into(),
            qemu_format_name(format).into(),
            "-O".into(),
            "qcow2".into(),
            image.path.to_string_lossy().into_owned(),
            dest.to_string_lossy().into_owned(),
        ]),
        steps: vec![
            "qemu-img argv plan; runs only on explicit confirmation".into(),
            "Convert flattens the backing chain into a standalone image".into(),
        ],
        warnings,
    })
}

/// Grow-only resize. Shrinking a guest disk can destroy the
/// filesystem inside it, so it is refused rather than planned.
pub fn plan_resize_image(
    image: &VmImage,
    new_size_gib: u32,
    state: VmState,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    require_stopped(state, "resize an image")?;
    require_qemu_img(qemu_img)?;
    // Compare in u64 bytes: casting the current size to u32 GiB
    // wraps past 4 TiB, which would let a shrink pose as a grow.
    let new_bytes = u64::from(new_size_gib) * 1024 * 1024 * 1024;
    if new_bytes > MAX_IMAGE_BYTES {
        return Err(vec![format!(
            "refusing to resize to {new_size_gib} GiB: over the {} TiB maximum (unit mistake?)",
            MAX_IMAGE_BYTES / (1024 * 1024 * 1024 * 1024)
        )]);
    }
    let (format, warnings, header) = pinned_source_format(&image.path).map_err(|e| vec![e])?;
    let Some(header) = &header else {
        return Err(vec![format!(
            "refusing to resize {}: it is {}, not qcow2, so the \
             current virtual size is unknown and grow-only cannot be proven",
            image.path.display(),
            format.label()
        )]);
    };
    if new_bytes <= header.virtual_size_bytes {
        return Err(vec![format!(
            "refusing to shrink (or keep) image at {new_size_gib} GiB \
             from {} bytes; shrinking can destroy the guest filesystem",
            header.virtual_size_bytes
        )]);
    }
    Ok(ImagePlan {
        argv: Some(vec![
            qemu_img.into(),
            "resize".into(),
            "-f".into(),
            "qcow2".into(),
            image.path.to_string_lossy().into_owned(),
            format!("{new_size_gib}G"),
        ]),
        steps: vec![
            "qemu-img argv plan; runs only on explicit confirmation".into(),
            "After resizing, extend the partition inside the guest".into(),
        ],
        warnings,
    })
}

/// Smallest image worth planning: below this no guest OS fits and
/// the request is almost certainly a unit mistake.
pub const MIN_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// Largest image worth planning (16 TiB): beyond this is almost
/// certainly a unit mistake, and qcow2 cluster addressing gets
/// exotic. Refused rather than planned.
pub const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

/// Parse a qemu-img-style size: plain bytes, or an integer with a
/// binary suffix `K`/`M`/`G`/`T` (optionally followed by `B` or
/// `iB`). Decimals, signs, and unknown suffixes are refused —
/// silently rounding a disk size is how guests lose filesystems.
pub fn parse_image_size(text: &str) -> Result<u64, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("empty size".into());
    }
    // Optional trailing B / iB ("20GB", "20GiB", "20G" all mean
    // 20 GiB here — binary, like qemu-img). The i belongs to
    // iB only: a bare "20i" or "20Ki" is not a size, and
    // stripping the i would silently shrink the disk.
    let t = match t.strip_suffix(['B', 'b']) {
        Some(stripped) => match stripped.strip_suffix(['i', 'I']) {
            // iB must follow a unit letter ("20GiB", not "20iB").
            Some(unit) if unit.chars().last().is_some_and(|c| c.is_ascii_alphabetic()) => unit,
            Some(_) => return Err(format!("size {text:?} has an iB suffix with no unit")),
            None => stripped,
        },
        None => t,
    };
    let (digits, mult): (&str, u64) = match t.chars().last() {
        Some('0'..='9') => (t, 1),
        Some(c) => {
            let mult = match c.to_ascii_uppercase() {
                'K' => 1024,
                'M' => 1024 * 1024,
                'G' => 1024 * 1024 * 1024,
                'T' => 1024 * 1024 * 1024 * 1024,
                _ => return Err(format!("unknown size suffix in {text:?} (use K/M/G/T)")),
            };
            (&t[..t.len() - c.len_utf8()], mult)
        }
        None => return Err(format!("size {text:?} has no number")),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "size {text:?} is not a non-negative integer with optional K/M/G/T suffix"
        ));
    }
    // Leading zeros carry no magnitude: a digit flood of them
    // must not overflow the parse of a small size.
    let digits = digits.trim_start_matches('0');
    let n: u64 = if digits.is_empty() {
        0
    } else {
        digits
            .parse()
            .map_err(|_| format!("size {text:?} is too large"))?
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size {text:?} overflows"))
}

/// Plan creating a fresh disk image (`qemu-img create`). The plan
/// itself creates nothing; execution goes through the guarded
/// [`execute_image_plan`] (dry-run by default), which re-checks at
/// spawn time that the destination (including a dangling symlink)
/// still does not exist, so it can never overwrite a disk. Only
/// qcow2/raw creation is planned; VDI/VMDK are inspect-only here.
pub fn plan_create_image(
    dest: &Path,
    format: ImageFormat,
    size_bytes: u64,
    qemu_img: &str,
) -> Result<ImagePlan, Vec<String>> {
    let mut errors = Vec::new();
    if let Err(e) = require_qemu_img(qemu_img) {
        errors.extend(e);
    }
    if !matches!(format, ImageFormat::Qcow2 | ImageFormat::Raw) {
        errors.push(format!(
            "creating {} images is not supported in this subset (qcow2 or raw only)",
            format.label()
        ));
    }
    if !dest.is_absolute() {
        errors.push(format!(
            "image path {} is not absolute; refusing to plan a relative disk path",
            dest.display()
        ));
    }
    if path_has_spoof(dest) {
        errors.push("image path contains control or format-spoof characters".into());
    }
    if let Err(e) = refuse_symlinked_dest_parent(dest) {
        errors.push(e);
    }
    if std::fs::symlink_metadata(dest).is_ok() {
        errors.push(format!(
            "destination {} already exists; refusing to overwrite",
            dest.display()
        ));
    }
    let by_ext = ImageFormat::from_extension(dest);
    if by_ext != ImageFormat::Unknown && by_ext != format {
        errors.push(format!(
            "extension implies {} but format {} was requested; refusing a mislabelled disk",
            by_ext.label(),
            format.label()
        ));
    }
    if size_bytes < MIN_IMAGE_BYTES {
        errors.push(format!(
            "size {size_bytes} bytes is below the {} MiB minimum (unit mistake?)",
            MIN_IMAGE_BYTES / (1024 * 1024)
        ));
    }
    if size_bytes > MAX_IMAGE_BYTES {
        errors.push(format!(
            "size {size_bytes} bytes exceeds the {} TiB maximum (unit mistake?)",
            MAX_IMAGE_BYTES / (1024 * 1024 * 1024 * 1024)
        ));
    }
    if size_bytes % 512 != 0 {
        errors.push(format!(
            "size {size_bytes} is not a multiple of the 512-byte sector size"
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut warnings = Vec::new();
    if format == ImageFormat::Raw {
        warnings.push(
            "raw images have no internal snapshots or compression, and host \
             usage grows toward the full virtual size"
                .into(),
        );
    }
    Ok(ImagePlan {
        argv: Some(vec![
            qemu_img.into(),
            "create".into(),
            "-f".into(),
            format.label().into(),
            dest.to_string_lossy().into_owned(),
            size_bytes.to_string(),
        ]),
        steps: vec![
            "Dry run by default: argv below runs only on explicit --execute, after destination absence is re-checked".into(),
            format!(
                "Creates a blank {} image of {} GiB; no guest OS, ISO, or licence is included",
                format.label(),
                size_bytes / (1024 * 1024 * 1024)
            ),
            "Register the image and install a guest before first boot".into(),
        ],
        warnings,
    })
}

// ------------------------------------------------------- execution

/// Convert an [`ImagePlan`] into a validated [`CommandPlan`].
///
/// This is the spawn-time gate, so call it when executing, not
/// when planning: the filesystem checks below are then-current.
/// Only the exact argv shapes the `plan_*` builders produce are
/// accepted — program basename must be `qemu-img`, the subcommand
/// must be allowlisted, a create/convert destination must still
/// not exist, and the image being operated on must still exist.
/// Overlay revert/delete plans carry no argv (they are file
/// operations); they are refused here rather than approximated.
pub fn image_command_plan(plan: &ImagePlan) -> Result<CommandPlan, ExecError> {
    // Steps/warnings become user-visible command notes: a
    // hand-built plan must not smuggle control/spoof text (or
    // an unbounded note) past the spawn gate into the log.
    if plan
        .steps
        .iter()
        .chain(plan.warnings.iter())
        .any(|n| n.len() > 4096 || n.chars().any(|c| c.is_control() || is_format_spoof(c)))
    {
        return Err(ExecError::InvalidPlan(
            "image plan notes (steps/warnings) contain control or \
             format-spoof characters, or exceed the note cap"
                .into(),
        ));
    }
    let argv = plan.argv.clone().ok_or_else(|| {
        ExecError::InvalidPlan(
            "plan is a file operation (overlay revert/delete), not a qemu-img              command; it is not executed by this backend"
                .into(),
        )
    })?;
    if argv
        .first()
        .is_some_and(|p| p.chars().any(|c| c.is_control() || is_format_spoof(c)))
    {
        return Err(ExecError::InvalidPlan(
            "image plan program path contains control or format-spoof characters".into(),
        ));
    }
    let program = PathBuf::from(argv.first().cloned().unwrap_or_default());
    let basename = program
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if basename != "qemu-img" && basename != "qemu-img.exe" {
        return Err(ExecError::InvalidPlan(format!(
            "image plan program {basename:?} is not qemu-img; refusing to run it"
        )));
    }
    let bad_shape = |want: &str| {
        ExecError::InvalidPlan(format!(
            "qemu-img argv does not match the planned {want} shape: {argv:?}"
        ))
    };
    // Spawn gate for every image qemu-img will operate on
    // (snapshot/overlay-backing/convert-source/resize target):
    // symlink_metadata, regular, non-empty, non-symlink. A
    // symlinked or empty image is refused, never followed into
    // an unrelated file.
    let require_image = |path: &str| -> Result<(), ExecError> {
        if path.is_empty() || path.chars().any(|c| c.is_control() || is_format_spoof(c)) {
            return Err(ExecError::InvalidPlan(format!(
                "image path {path:?} is empty or contains control/spoof characters"
            )));
        }
        match Path::new(path).symlink_metadata() {
            Ok(meta) if meta.file_type().is_symlink() => Err(ExecError::InvalidPlan(format!(
                "image {path} is a symlink; refusing to run qemu-img through it"
            ))),
            Ok(meta) if !meta.is_file() => Err(ExecError::InvalidPlan(format!(
                "image {path} is not a regular file; refusing to run qemu-img against it"
            ))),
            Ok(meta) if meta.len() == 0 => Err(ExecError::InvalidPlan(format!(
                "image {path} is empty; refusing to run qemu-img against it"
            ))),
            Ok(_) => Ok(()),
            Err(_) => Err(ExecError::Unavailable(format!(
                "image {path} does not exist; not running qemu-img against a guess"
            ))),
        }
    };
    let require_fresh_dest = |path: &str| -> Result<(), ExecError> {
        let dest = Path::new(path);
        if dest.symlink_metadata().is_ok() {
            return Err(ExecError::InvalidPlan(format!(
                "destination {path} now exists; refusing to overwrite it"
            )));
        }
        refuse_symlinked_dest_parent(dest).map_err(ExecError::InvalidPlan)
    };
    match argv.get(1).map(String::as_str) {
        Some("snapshot") => {
            if argv.len() != 5 || !matches!(argv[2].as_str(), "-c" | "-a" | "-d") {
                return Err(bad_shape("snapshot -c/-a/-d <name> <image>"));
            }
            if !valid_snapshot_name(&argv[3]) {
                return Err(ExecError::InvalidPlan(format!(
                    "invalid snapshot name {:?}",
                    argv[3]
                )));
            }
            require_image(&argv[4])?;
            // snapshot has no -f to pin: re-prove qcow2 at
            // spawn so qemu-img probing a swapped-in raw/VDI
            // file is refused here, not misread there.
            let (format, _, _) =
                pinned_source_format(Path::new(&argv[4])).map_err(ExecError::InvalidPlan)?;
            if format != ImageFormat::Qcow2 {
                return Err(ExecError::InvalidPlan(format!(
                    "internal snapshots need a qcow2 image; {} is {}",
                    argv[4],
                    format.label()
                )));
            }
        }
        Some("create") if argv.len() == 6 => {
            // Fresh image: create -f qcow2|raw <dest> <size-bytes>.
            // Re-validate everything plan_create_image checked, so a
            // hand-built plan cannot smuggle a tiny/huge/mislabelled
            // disk or a relative path past the spawn gate.
            if argv[2] != "-f" || !matches!(argv[3].as_str(), "qcow2" | "raw") {
                return Err(bad_shape("create -f qcow2|raw <dest> <size-bytes>"));
            }
            let dest = Path::new(&argv[4]);
            if !dest.is_absolute() || path_has_spoof(dest) {
                return Err(ExecError::InvalidPlan(format!(
                    "image path {:?} is not an absolute, control/spoof-free path",
                    argv[4]
                )));
            }
            let format = if argv[3] == "qcow2" {
                ImageFormat::Qcow2
            } else {
                ImageFormat::Raw
            };
            let by_ext = ImageFormat::from_extension(dest);
            if by_ext != ImageFormat::Unknown && by_ext != format {
                return Err(ExecError::InvalidPlan(format!(
                    "extension implies {} but format {} was requested; refusing a mislabelled disk",
                    by_ext.label(),
                    format.label()
                )));
            }
            let size: u64 = argv[5]
                .parse()
                .map_err(|_| bad_shape("create -f qcow2|raw <dest> <size-bytes>"))?;
            if !(MIN_IMAGE_BYTES..=MAX_IMAGE_BYTES).contains(&size) || size % 512 != 0 {
                return Err(ExecError::InvalidPlan(format!(
                    "image size {size} is outside the {} MiB..={} TiB, 512-aligned bounds",
                    MIN_IMAGE_BYTES / (1024 * 1024),
                    MAX_IMAGE_BYTES / (1024 * 1024 * 1024 * 1024)
                )));
            }
            require_fresh_dest(&argv[4])?;
        }
        Some("create") => {
            if argv.len() != 9
                || argv[2] != "-f"
                || argv[3] != "qcow2"
                || argv[4] != "-b"
                || argv[6] != "-F"
                || !matches!(argv[7].as_str(), "qcow2" | "raw" | "vdi" | "vmdk")
            {
                return Err(bad_shape(
                    "create -f qcow2 -b <backing> -F <backing-format> <overlay>",
                ));
            }
            if paths_alias(Path::new(&argv[5]), Path::new(&argv[8])) {
                return Err(ExecError::InvalidPlan(
                    "overlay destination aliases its backing image; refusing".into(),
                ));
            }
            require_image(&argv[5])?;
            // -F must name the backing file's proved format
            // as it is now, not the format it had at plan time.
            let (base_format, _, _) =
                pinned_source_format(Path::new(&argv[5])).map_err(ExecError::InvalidPlan)?;
            if argv[7] != qemu_format_name(base_format) {
                return Err(ExecError::InvalidPlan(format!(
                    "overlay backing format {} does not match the proved format {} of {}; refusing",
                    argv[7],
                    qemu_format_name(base_format),
                    argv[5]
                )));
            }
            refuse_mislabelled_qcow2_dest(Path::new(&argv[8])).map_err(ExecError::InvalidPlan)?;
            require_fresh_dest(&argv[8])?;
        }
        Some("convert") => {
            // -f is mandatory: an unpinned convert lets
            // qemu-img probe the source format, the exact
            // format-confusion this gate exists to refuse.
            if argv.len() != 8
                || argv[2] != "-f"
                || !matches!(argv[3].as_str(), "qcow2" | "raw" | "vdi" | "vmdk")
                || argv[4] != "-O"
                || argv[5] != "qcow2"
            {
                return Err(bad_shape("convert -f <src-format> -O qcow2 <src> <dest>"));
            }
            require_image(&argv[6])?;
            let (format, _, _) =
                pinned_source_format(Path::new(&argv[6])).map_err(ExecError::InvalidPlan)?;
            if argv[3] != qemu_format_name(format) {
                return Err(ExecError::InvalidPlan(format!(
                    "convert source format {} does not match the proved format {} of {}; refusing",
                    argv[3],
                    qemu_format_name(format),
                    argv[6]
                )));
            }
            if paths_alias(Path::new(&argv[6]), Path::new(&argv[7])) {
                return Err(ExecError::InvalidPlan(
                    "convert destination aliases its source image; refusing".into(),
                ));
            }
            refuse_mislabelled_qcow2_dest(Path::new(&argv[7])).map_err(ExecError::InvalidPlan)?;
            require_fresh_dest(&argv[7])?;
        }
        Some("resize") => {
            if argv.len() != 6 || argv[2] != "-f" || argv[3] != "qcow2" {
                return Err(bad_shape("resize -f qcow2 <image> <n>G"));
            }
            let gib = argv[5]
                .strip_suffix('G')
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| bad_shape("resize -f qcow2 <image> <n>G"))?;
            require_image(&argv[4])?;
            // Re-inspect at spawn: grow-only is proven against
            // the header as it is now, in u64 bytes (a u32 GiB
            // cast wraps past 4 TiB), under the maximum cap, and
            // refused when the header does not parse.
            let new_bytes = gib
                .checked_mul(1024 * 1024 * 1024)
                .ok_or_else(|| bad_shape("resize -f qcow2 <image> <n>G"))?;
            if new_bytes > MAX_IMAGE_BYTES {
                return Err(ExecError::InvalidPlan(format!(
                    "refusing to resize to {gib} GiB: over the {} TiB maximum",
                    MAX_IMAGE_BYTES / (1024 * 1024 * 1024 * 1024)
                )));
            }
            let (_format, _, header) =
                pinned_source_format(Path::new(&argv[4])).map_err(ExecError::InvalidPlan)?;
            let Some(header) = &header else {
                return Err(ExecError::InvalidPlan(format!(
                    "refusing to resize {}: not a proved qcow2, so \
                     grow-only cannot be proven",
                    argv[4]
                )));
            };
            if new_bytes <= header.virtual_size_bytes {
                return Err(ExecError::InvalidPlan(format!(
                    "refusing to shrink (or keep) image at {gib} GiB from {} bytes; \
                     shrinking can destroy the guest filesystem",
                    header.virtual_size_bytes
                )));
            }
        }
        other => {
            return Err(ExecError::InvalidPlan(format!(
                "qemu-img subcommand {other:?} is not allowlisted                  (snapshot/create/convert/resize only)"
            )));
        }
    }
    let mut notes = plan.steps.clone();
    notes.extend(plan.warnings.iter().map(|w| format!("warning: {w}")));
    let command = CommandPlan {
        kind: PlanKind::QemuImg,
        program,
        argv,
        env: Vec::new(),
        cwd: None,
        // Clone/convert of a large image is legitimately slow;
        // still bounded so a hung qemu-img cannot hang Crabby.
        timeout: Some(Duration::from_secs(2 * 60 * 60)),
        capture_cap_bytes: DEFAULT_CAPTURE_CAP,
        prefix: None,
        create_prefix_dir: false,
        disk_image: None,
        notes,
    };
    command.validate()?;
    Ok(command)
}

/// Execute (or dry-run) an image plan through the shared exec
/// harness: no shell, filtered inherited env, capped capture,
/// timeout kill. Dry-run is the default everywhere; callers pass
/// [`ExecMode::Execute`] only on explicit user confirmation.
pub fn execute_image_plan(plan: &ImagePlan, mode: ExecMode) -> Result<ExecOutcome, ExecError> {
    execute(&image_command_plan(plan)?, mode)
}

// ------------------------------------------- qemu-img snapshot -l parse

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSnapshot {
    pub id: String,
    pub tag: String,
    pub vm_size: String,
    pub date: String,
    pub vm_clock: String,
}

/// VM_SIZE as qemu prints it: "<number> <unit>".
fn valid_listing_vm_size(size: &str) -> bool {
    let Some((n, unit)) = size.split_once(' ') else {
        return false;
    };
    let (int, frac) = match n.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (n, None),
    };
    !int.is_empty()
        && int.len() <= 10
        && int.bytes().all(|c| c.is_ascii_digit())
        && frac
            .is_none_or(|f| !f.is_empty() && f.len() <= 6 && f.bytes().all(|c| c.is_ascii_digit()))
        && matches!(unit, "B" | "KiB" | "MiB" | "GiB" | "TiB" | "PiB" | "EiB")
}

/// VM_CLOCK as qemu prints it: hours (at least two digits, may
/// exceed 24) :MM:SS.mmm with real minute/second ranges, bounded
/// by the u64 nanosecond count it derives from.
fn valid_listing_vm_clock(clock: &str) -> bool {
    let parts: Vec<&str> = clock.split(':').collect();
    parts.len() == 3
        && parts[0].len() >= 2
        && parts[0].bytes().all(|c| c.is_ascii_digit())
        && parts[0]
            .parse::<u64>()
            .is_ok_and(|hours| hours <= u64::MAX / 3_600_000_000_000)
        && parts[1].len() == 2
        && parts[1].parse::<u32>().is_ok_and(|m| m < 60)
        && parts[2].len() == 6
        && parts[2].as_bytes()[2] == b'.'
        && parts[2][..2].parse::<u32>().is_ok_and(|s| s < 60)
        && parts[2][3..].bytes().all(|c| c.is_ascii_digit())
}

/// Parse `qemu-img snapshot -l` output. Strict row shape:
/// `ID TAG <size> <unit> YYYY-MM-DD HH:MM:SS HH:MM:SS.mmm
/// [ICOUNT|--]`, with a real calendar date (qcow2 snapshot
/// dates cannot predate 1970), a qemu-printed size/unit, and
/// no trailing fields. A forged or truncated row is skipped,
/// never half-parsed into a snapshot the registry then trusts;
/// the header and `Snapshot list:` lines are skipped. Tag
/// validity is reconcile's call, so an odd-but-real tag still
/// reaches it and is reported there.
pub fn parse_qemu_snapshot_list(text: &str) -> Vec<ParsedSnapshot> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty()
            || fields == ["Snapshot", "list:"]
            || fields == ["ID", "TAG", "VM_SIZE", "DATE", "VM_CLOCK"]
            || fields == ["ID", "TAG", "VM_SIZE", "DATE", "VM_CLOCK", "ICOUNT"]
        {
            continue;
        }
        if !(7..=8).contains(&fields.len()) {
            continue;
        }
        let size_ok = valid_listing_vm_size(&format!("{} {}", fields[2], fields[3]));
        let date = format!("{} {}", fields[4], fields[5]);
        let clock_ok = valid_listing_vm_clock(fields[6]);
        let icount_ok = fields
            .get(7)
            .is_none_or(|f| *f == "--" || f.parse::<u64>().is_ok());
        if !valid_snapshot_id(fields[0])
            || !size_ok
            || !clock_ok
            || !icount_ok
            // Snapshots do not predate the format: the
            // table walk refuses pre-2000 date_sec.
            || listing_date_unix(&date).is_none_or(|unix| unix < 946_684_800)
        {
            continue;
        }
        out.push(ParsedSnapshot {
            id: fields[0].to_string(),
            tag: fields[1].to_string(),
            vm_size: format!("{} {}", fields[2], fields[3]),
            date,
            vm_clock: fields[6].to_string(),
        });
    }
    out
}

/// Outcome of reconciling one image's registry snapshots against
/// a parsed `qemu-img snapshot -l` listing. Reconciliation only
/// ever adds discovered internal snapshots; it never deletes, so
/// a stale or surprising listing cannot destroy registry history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotReconcileReport {
    /// Tags newly added to the registry as internal snapshots.
    pub added: Vec<String>,
    /// Tags already registered as internal snapshots.
    pub present: Vec<String>,
    /// Registered internal snapshots the listing does not show:
    /// deleted outside Crabby, or the listing is for another
    /// image. Reported, kept — removal is a human decision.
    pub stale: Vec<String>,
    /// Registered external-overlay snapshots, which a qcow2
    /// internal listing says nothing about. Left untouched.
    pub external_untouched: Vec<String>,
    /// Listing rows not merged, with the reason (invalid tag,
    /// duplicate tag, unparseable date, id collision).
    pub skipped: Vec<String>,
}

/// Days since the Unix epoch for a civil date (Howard Hinnant's
/// algorithm), so a listing date converts without a date crate.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `2026-12-16 04:00:00` (as printed by qemu-img, local time with
/// no zone) to Unix seconds, treating the printed time as UTC —
/// an approximation the caller surfaces, not a hidden claim.
/// Out-of-range fields are rejected rather than normalized.
fn listing_date_unix(date: &str) -> Option<i64> {
    let (d, t) = date.split_once(' ')?;
    let dp: Vec<&str> = d.split('-').collect();
    let tp: Vec<&str> = t.split(':').collect();
    if dp.len() != 3 || tp.len() != 3 {
        return None;
    }
    // Exact qemu field widths; a snapshot date_sec is a u32
    // epoch, so pre-2000 or five-digit years are forged.
    if dp[0].len() != 4
        || dp[1].len() != 2
        || dp[2].len() != 2
        || tp.iter().any(|f| f.len() != 2)
        || !dp
            .iter()
            .chain(tp.iter())
            .all(|f| f.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let (y, m, day) = (
        dp[0].parse::<i64>().ok()?,
        dp[1].parse::<u32>().ok()?,
        dp[2].parse::<u32>().ok()?,
    );
    let (hh, mm, ss) = (
        tp[0].parse::<i64>().ok()?,
        tp[1].parse::<i64>().ok()?,
        tp[2].parse::<i64>().ok()?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days_in_month = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1970..=2106).contains(&y)
        || day == 0
        || day > days_in_month
        || !(0..24).contains(&hh)
        || !(0..60).contains(&mm)
        || !(0..60).contains(&ss)
    {
        return None;
    }
    // qcow2 date_sec is a u32 epoch: a listing date past
    // that range is forged. (The pre-2000 floor a real
    // snapshot must clear is enforced by the listing parser
    // and reconcile, not by this conversion.)
    let unix = days_from_civil(y, m, day) * 86400 + hh * 3600 + mm * 60 + ss;
    (0..=i64::from(u32::MAX)).contains(&unix).then_some(unix)
}

/// Merge a parsed `qemu-img snapshot -l` listing for `image_id`
/// into the registry. Discovered snapshots get parent `None`:
/// the listing encodes no tree, and inventing one would be a
/// claim the evidence does not support. Their description keeps
/// the listing's vm_size/vm_clock so nothing parsed is dropped.
pub fn reconcile_internal_snapshots(
    registry: &mut VmImageRegistry,
    image_id: &str,
    listing: &[ParsedSnapshot],
) -> Result<SnapshotReconcileReport, String> {
    if registry.image(image_id).is_none() {
        return Err(format!("image {image_id:?} is not registered"));
    }
    let mut report = SnapshotReconcileReport::default();
    let mut seen_tags: Vec<&str> = Vec::new();
    let mut seen_ids: Vec<&str> = Vec::new();
    for row in listing {
        if seen_ids.contains(&row.id.as_str()) {
            report
                .skipped
                .push(format!("duplicate id {:?} in listing", row.id));
            continue;
        }
        seen_ids.push(&row.id);
        // Rows are public data, not only parser output: a
        // control-bearing or oversized id/vm_size/vm_clock
        // must not be merged into the registry description.
        if !valid_snapshot_id(&row.id)
            || !valid_listing_vm_size(&row.vm_size)
            || !valid_listing_vm_clock(&row.vm_clock)
            || listing_date_unix(&row.date).is_none_or(|unix| unix < 946_684_800)
        {
            report.skipped.push(format!(
                "tag {:?} has a forged id, vm_size, or vm_clock",
                row.tag
            ));
            continue;
        }
        if seen_tags.contains(&row.tag.as_str()) {
            report
                .skipped
                .push(format!("duplicate tag {:?} in listing", row.tag));
            continue;
        }
        seen_tags.push(&row.tag);
        if !valid_snapshot_name(&row.tag) {
            report
                .skipped
                .push(format!("tag {:?} is not a valid snapshot name", row.tag));
            continue;
        }
        let existing = registry
            .snapshots_for(image_id)
            .into_iter()
            .find(|s| s.name == row.tag);
        match existing {
            Some(s) if s.kind == SnapshotKind::Internal => {
                report.present.push(row.tag.clone());
            }
            Some(_) => {
                // An overlay already owns this name on the image;
                // adding an internal twin would make the name
                // ambiguous, so surface it instead.
                report.skipped.push(format!(
                    "tag {:?} already registered as an external overlay",
                    row.tag
                ));
            }
            None => {
                let Some(created_unix) = listing_date_unix(&row.date) else {
                    report.skipped.push(format!(
                        "tag {:?} has unparseable listing date {:?}",
                        row.tag, row.date
                    ));
                    continue;
                };
                let snap = Snapshot {
                    id: format!("qemu-{image_id}-{}", row.tag),
                    image_id: image_id.to_string(),
                    name: row.tag.clone(),
                    parent: None,
                    kind: SnapshotKind::Internal,
                    overlay_path: None,
                    created_unix,
                    description: format!(
                        "discovered via qemu-img snapshot -l (id {}, vm_size {}, \
                         vm_clock {}; date treated as UTC)",
                        row.id, row.vm_size, row.vm_clock
                    ),
                };
                match registry.add_snapshot(snap) {
                    Ok(()) => report.added.push(row.tag.clone()),
                    Err(e) => report.skipped.push(format!("tag {:?}: {e}", row.tag)),
                }
            }
        }
    }
    for snap in registry.snapshots_for(image_id) {
        match snap.kind {
            SnapshotKind::Internal => {
                if !seen_tags.contains(&snap.name.as_str()) {
                    report.stale.push(snap.name.clone());
                }
            }
            SnapshotKind::ExternalOverlay => {
                report.external_untouched.push(snap.name.clone());
            }
        }
    }
    Ok(report)
}

/// Test fixture: a raw DEFLATE stream (fixed Huffman) that
/// inflates to exactly `n` zero bytes -- one literal zero,
/// then distance-1 matches. This is the payload shape a real
/// qcow2 compressed cluster / VMDK compressed grain carries.
#[cfg(test)]
fn deflate_zeros(n: usize) -> Vec<u8> {
    struct Bits {
        out: Vec<u8>,
        acc: u32,
        len: u32,
    }
    impl Bits {
        fn push(&mut self, value: u32, len: u32) {
            self.acc |= value << self.len;
            self.len += len;
            while self.len >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.len -= 8;
            }
        }
        /// Huffman codes are packed most-significant-bit first.
        fn code(&mut self, code: u32, len: u32) {
            self.push(code.reverse_bits() >> (32 - len), len);
        }
    }
    let mut w = Bits {
        out: Vec::new(),
        acc: 0,
        len: 0,
    };
    w.push(0b011, 3); // BFINAL=1, BTYPE=fixed (bits LSB-first)
    if n > 0 {
        w.code(0b0011_0000, 8); // literal 0
        let mut remaining = n - 1;
        const BASES: [(usize, u32); 29] = [
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (7, 0),
            (8, 0),
            (9, 0),
            (10, 0),
            (11, 1),
            (13, 1),
            (15, 1),
            (17, 1),
            (19, 2),
            (23, 2),
            (27, 2),
            (31, 2),
            (35, 3),
            (43, 3),
            (51, 3),
            (59, 3),
            (67, 4),
            (83, 4),
            (99, 4),
            (115, 4),
            (131, 5),
            (163, 5),
            (195, 5),
            (227, 5),
            (258, 0),
        ];
        while remaining >= 3 {
            let take = remaining.min(258);
            // A remainder of 1 or 2 cannot be a match; shorten
            // this match so the tail is itself a legal match.
            let take = if (1..=2).contains(&(remaining - take)) {
                take - (3 - (remaining - take))
            } else {
                take
            };
            let (idx, &(base, extra)) = BASES
                .iter()
                .enumerate()
                .rev()
                .find(|&(_, &(base, extra))| base <= take && take < base + (1usize << extra))
                .unwrap();
            let symbol = 257 + idx as u32;
            if symbol < 280 {
                w.code(symbol - 256, 7);
            } else {
                w.code(0b1100_0000 + (symbol - 280), 8);
            }
            if extra > 0 {
                w.push((take - base) as u32, extra);
            }
            w.code(0, 5); // distance symbol 0 = distance 1
            remaining -= take;
        }
        for _ in 0..remaining {
            w.code(0b0011_0000, 8);
        }
    }
    w.code(0, 7); // end of block (symbol 256)
    if w.len > 0 {
        w.out.push(w.acc as u8);
    }
    w.out
}

/// Test fixture: `deflate_zeros` in a zlib wrapper (header +
/// Adler-32 of `n` zero bytes: a=1, b=n mod 65521).
#[cfg(test)]
fn zlib_zeros(n: usize) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate_zeros(n));
    let adler = (((n % 65521) as u32) << 16) | 1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    /// Structurally valid qcow2 (version 3, 64 KiB clusters):
    /// header, refcount table + block (every cluster
    /// refcounted once), L1 table covering the virtual size,
    /// snapshot table with a private L1 table per snapshot.
    fn qcow2_bytes(virtual_gib: u64, backing: Option<&str>) -> Vec<u8> {
        let cluster = 65536u64;
        let virtual_bytes = virtual_gib * 1024 * 1024 * 1024;
        let snapshots = 2u32;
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
            b[e + 42..e + 46].copy_from_slice(format!("sn{:02}", s).as_bytes());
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

    fn registry_with_image(dir: &Path) -> VmImageRegistry {
        let mut reg = VmImageRegistry::new();
        reg.add_image(VmImage {
            id: "win".into(),
            name: "Windows apps".into(),
            path: dir.join("win.qcow2"),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        })
        .unwrap();
        reg
    }

    #[test]
    fn qcow2_header_and_chain_are_real() {
        let dir = fixture_dir("vmimage");
        std::fs::write(dir.join("base.qcow2"), qcow2_bytes(64, None)).unwrap();
        std::fs::write(dir.join("win.qcow2"), qcow2_bytes(64, Some("base.qcow2"))).unwrap();
        let got = inspect_image(&dir.join("win.qcow2"));
        assert_eq!(got.format, ImageFormat::Qcow2);
        assert!(got.format_verified);
        let header = got.qcow2.unwrap();
        assert_eq!(header.virtual_size_bytes, 64 * 1024 * 1024 * 1024);
        assert_eq!(header.backing_file.as_deref(), Some("base.qcow2"));
        assert_eq!(header.internal_snapshots, 2);
        let chain = validate_backing_chain(&dir.join("win.qcow2")).unwrap();
        assert_eq!(chain.len(), 2);
        // Missing backing and fake qcow2 are honest errors.
        std::fs::write(dir.join("orphan.qcow2"), qcow2_bytes(8, Some("gone.qcow2"))).unwrap();
        assert!(validate_backing_chain(&dir.join("orphan.qcow2")).is_err());
        std::fs::write(dir.join("fake.qcow2"), b"not an image").unwrap();
        let fake = inspect_image(&dir.join("fake.qcow2"));
        assert!(!fake.format_verified);
        assert!(fake.warnings.iter().any(|w| w.contains("does not parse")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_tree_and_plans_guard_state() {
        let dir = fixture_dir("vmimage-reg");
        std::fs::write(dir.join("win.qcow2"), qcow2_bytes(64, None)).unwrap();
        let mut reg = registry_with_image(&dir);
        let snap = |id: &str, name: &str, parent: Option<&str>| Snapshot {
            id: id.into(),
            image_id: "win".into(),
            name: name.into(),
            parent: parent.map(|p| p.to_string()),
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        };
        reg.add_snapshot(snap("s1", "clean-install", None)).unwrap();
        reg.add_snapshot(snap("s2", "after-updates", Some("s1")))
            .unwrap();
        assert!(reg.add_snapshot(snap("s3", "clean-install", None)).is_err());
        assert!(reg.add_snapshot(snap("s4", "bad name!", None)).is_err());
        assert!(reg.validate_tree().is_empty());
        let (parsed, skipped) = VmImageRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(parsed.snapshots().len(), 2);

        let image = reg.image("win").unwrap().clone();
        // Running VM: snapshot plans refused.
        assert!(plan_snapshot_create(
            &image,
            &snap("s9", "x", None),
            VmState::SeamlessReady,
            "qemu-img"
        )
        .is_err());
        let plan =
            plan_snapshot_create(&image, &snap("s9", "x", None), VmState::Stopped, "qemu-img")
                .unwrap();
        assert_eq!(
            plan.argv.unwrap()[1..3],
            ["snapshot".to_string(), "-c".to_string()]
        );
        // Revert warns about discarded changes and children.
        let revert = plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").unwrap();
        assert!(revert.warnings.iter().any(|w| w.contains("discards")));
        assert!(revert.warnings.iter().any(|w| w.contains("branch")));
        // Resize is grow-only against the real header.
        assert!(plan_resize_image(&image, 32, VmState::Stopped, "qemu-img").is_err());
        assert!(plan_resize_image(&image, 128, VmState::Stopped, "qemu-img").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_image_plan_is_guarded() {
        let dir = fixture_dir("image-create");
        let dest = dir.join("win.qcow2");
        let plan = plan_create_image(&dest, ImageFormat::Qcow2, 20 << 30, "qemu-img").unwrap();
        assert_eq!(
            plan.argv.unwrap(),
            vec![
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                dest.to_str().unwrap(),
                "21474836480"
            ]
        );
        assert!(!dest.exists(), "planning must create nothing");
        // Existing destination (even empty) refused.
        std::fs::write(&dest, b"").unwrap();
        assert!(plan_create_image(&dest, ImageFormat::Qcow2, 20 << 30, "qemu-img").is_err());
        // Mislabelled extension, unsupported format, relative path,
        // missing parent, tiny/huge/unaligned sizes all refused.
        assert!(plan_create_image(
            &dir.join("x.vmdk"),
            ImageFormat::Qcow2,
            20 << 30,
            "qemu-img"
        )
        .is_err());
        assert!(
            plan_create_image(&dir.join("x.vdi"), ImageFormat::Vdi, 20 << 30, "qemu-img").is_err()
        );
        assert!(plan_create_image(
            Path::new("rel.qcow2"),
            ImageFormat::Qcow2,
            20 << 30,
            "qemu-img"
        )
        .is_err());
        assert!(plan_create_image(
            &dir.join("nope/x.qcow2"),
            ImageFormat::Qcow2,
            20 << 30,
            "qemu-img"
        )
        .is_err());
        assert!(
            plan_create_image(&dir.join("s.qcow2"), ImageFormat::Qcow2, 1024, "qemu-img").is_err()
        );
        assert!(plan_create_image(
            &dir.join("s.qcow2"),
            ImageFormat::Qcow2,
            MAX_IMAGE_BYTES + 512,
            "qemu-img"
        )
        .is_err());
        assert!(plan_create_image(
            &dir.join("s.qcow2"),
            ImageFormat::Qcow2,
            (20 << 30) + 1,
            "qemu-img"
        )
        .is_err());
        // Raw plans carry the no-snapshots warning.
        let raw =
            plan_create_image(&dir.join("r.img"), ImageFormat::Raw, 1 << 30, "qemu-img").unwrap();
        assert!(raw
            .warnings
            .iter()
            .any(|w| w.contains("no internal snapshots")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn image_dest_symlinked_parent_and_dangling_dest_refused() {
        let dir = fixture_dir("image-dest-guard");
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let link = dir.join("linkdir");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        // Create plan under a symlinked parent refuses; nothing
        // is planned into the link target.
        let dest = link.join("fresh.qcow2");
        assert!(plan_create_image(&dest, ImageFormat::Qcow2, 20 << 30, "qemu-img").is_err());
        assert!(!victim.join("fresh.qcow2").exists());
        // Clone plan: symlinked parent and dangling-symlink
        // destination both refuse (exists() followed the link).
        let reg = registry_with_image(&dir);
        let image = reg.image("win").unwrap().clone();
        assert!(plan_clone_image(
            &image,
            &link.join("clone.qcow2"),
            VmState::Stopped,
            "qemu-img"
        )
        .is_err());
        let dangling = dir.join("dangling.qcow2");
        std::os::unix::fs::symlink(victim.join("target.qcow2"), &dangling).unwrap();
        assert!(plan_clone_image(&image, &dangling, VmState::Stopped, "qemu-img").is_err());
        assert!(!victim.join("target.qcow2").exists());
        // Execute re-check: a create plan built for a plain parent
        // refuses after the parent is swapped for a symlink.
        let plain = dir.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let plan = plan_create_image(
            &plain.join("x.qcow2"),
            ImageFormat::Qcow2,
            20 << 30,
            "qemu-img",
        )
        .unwrap();
        std::fs::remove_dir_all(&plain).unwrap();
        std::os::unix::fs::symlink(&victim, &plain).unwrap();
        let err = execute_image_plan(&plan, ExecMode::Execute).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(!victim.join("x.qcow2").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_image_size_is_strict() {
        assert_eq!(parse_image_size("20G").unwrap(), 20 << 30);
        assert_eq!(parse_image_size("20GiB").unwrap(), 20 << 30);
        assert_eq!(parse_image_size("512M").unwrap(), 512 << 20);
        assert_eq!(parse_image_size("1073741824").unwrap(), 1 << 30);
        for bad in [
            "",
            "G",
            "1.5G",
            "-20G",
            "20X",
            "20 G",
            "99999999999999999999T",
        ] {
            assert!(parse_image_size(bad).is_err(), "{bad:?} must refuse");
        }
    }

    #[test]
    fn parses_qemu_snapshot_list() {
        let text = "Snapshot list:\nID        TAG               VM_SIZE                DATE     VM_CLOCK     ICOUNT\n1         clean-install          0 B 2026-12-16 04:00:00 00:00:00.000          --\n2         after-updates      1.2 GiB 2026-12-16 05:30:00 00:12:34.000          --\n";
        let parsed = parse_qemu_snapshot_list(text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].tag, "clean-install");
        assert_eq!(parsed[1].date, "2026-12-16 05:30:00");
        assert_eq!(parsed[1].vm_clock, "00:12:34.000");
    }

    #[test]
    fn reconcile_adds_discovered_and_never_deletes() {
        let dir = fixture_dir("vmimage-reconcile");
        let mut reg = registry_with_image(&dir);
        let snap = |id: &str, name: &str, kind: SnapshotKind| Snapshot {
            id: id.into(),
            image_id: "win".into(),
            name: name.into(),
            parent: None,
            kind,
            overlay_path: (kind == SnapshotKind::ExternalOverlay)
                .then(|| dir.join(format!("{name}.qcow2"))),
            created_unix: 1_700_000_000,
            description: String::new(),
        };
        reg.add_snapshot(snap("s1", "clean-install", SnapshotKind::Internal))
            .unwrap();
        reg.add_snapshot(snap("s2", "gone", SnapshotKind::Internal))
            .unwrap();
        reg.add_snapshot(snap("s3", "overlay1", SnapshotKind::ExternalOverlay))
            .unwrap();

        let listing = parse_qemu_snapshot_list(
            "Snapshot list:\n\
             ID TAG VM_SIZE DATE VM_CLOCK ICOUNT\n\
             1 clean-install 0 B 2026-12-16 04:00:00 00:00:00.000 --\n\
             2 after-updates 1.2 GiB 2026-12-16 05:30:00 00:12:34.000 --\n\
             3 after-updates 1.2 GiB 2026-12-16 05:30:00 00:12:34.000 --\n\
             4 overlay1 0 B 2026-12-16 06:00:00 00:00:00.000 --\n\
             5 bad/tag 0 B 2026-12-16 06:00:00 00:00:00.000 --\n",
        );
        let report = reconcile_internal_snapshots(&mut reg, "win", &listing).unwrap();
        assert_eq!(report.added, ["after-updates"]);
        assert_eq!(report.present, ["clean-install"]);
        assert_eq!(report.stale, ["gone"]);
        assert_eq!(report.external_untouched, ["overlay1"]);
        assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
        // Nothing was deleted; the discovered snapshot round-trips
        // through the registry text format with its date converted.
        assert_eq!(reg.snapshots().len(), 4);
        let added = reg.snapshot("qemu-win-after-updates").unwrap();
        assert_eq!(added.parent, None);
        assert_eq!(
            added.created_unix,
            listing_date_unix("2026-12-16 05:30:00").unwrap()
        );
        assert!(added.description.contains("1.2 GiB"));
        let (parsed, skipped) = VmImageRegistry::parse(&reg.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(parsed.snapshots().len(), 4);
        // Second reconcile is a no-op for the same listing.
        let again = reconcile_internal_snapshots(&mut reg, "win", &listing).unwrap();
        assert!(again.added.is_empty());
        assert_eq!(again.present, ["clean-install", "after-updates"]);
        // Unknown image and bad dates are errors/skips, not panics.
        assert!(reconcile_internal_snapshots(&mut reg, "nope", &listing).is_err());
        assert_eq!(listing_date_unix("2026-13-40 25:00:00"), None);
        assert_eq!(listing_date_unix("1970-01-01 00:00:00"), Some(0));
        assert_eq!(listing_date_unix("2000-02-29 12:00:00"), Some(951_825_600));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn image_plan_execution_is_guarded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("vmimage-exec");
        std::fs::write(dir.join("win.qcow2"), qcow2_bytes(64, None)).unwrap();
        // Fake qemu-img: records argv, creates the dest for
        // create/convert so the test can see it really ran.
        let fake = dir.join("qemu-img");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho \"fake qemu-img: $*\"\ncase \"$1\" in create) if [ $# -eq 5 ]; then : > \"$4\"; else : > \"$(eval echo \\$$#)\"; fi;; convert) : > \"$(eval echo \\$$#)\";; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake = fake.to_string_lossy().into_owned();
        let reg = registry_with_image(&dir);
        let image = reg.image("win").unwrap().clone();
        let snap = Snapshot {
            id: "s1".into(),
            image_id: "win".into(),
            name: "clean-install".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        };
        // Dry-run validates and spawns nothing.
        let plan = plan_snapshot_create(&image, &snap, VmState::Stopped, &fake).unwrap();
        match execute_image_plan(&plan, ExecMode::DryRun).unwrap() {
            ExecOutcome::NotRun { rendered_posix, .. } => {
                assert!(
                    rendered_posix.contains("snapshot -c clean-install"),
                    "{rendered_posix}"
                );
            }
            other => panic!("expected dry run, got {other:?}"),
        }
        // Execute runs the fake and reports its real exit/output.
        match execute_image_plan(&plan, ExecMode::Execute).unwrap() {
            ExecOutcome::Completed {
                exit_code, stdout, ..
            } => {
                assert_eq!(exit_code, Some(0));
                assert!(
                    stdout.contains("fake qemu-img: snapshot -c clean-install"),
                    "{stdout}"
                );
            }
            other => panic!("expected completion, got {other:?}"),
        }
        // Clone executes and the destination appears; a second
        // run refuses because the destination now exists.
        let dest = dir.join("clone.qcow2");
        let clone = plan_clone_image(&image, &dest, VmState::Stopped, &fake).unwrap();
        assert!(matches!(
            execute_image_plan(&clone, ExecMode::Execute).unwrap(),
            ExecOutcome::Completed {
                exit_code: Some(0),
                ..
            }
        ));
        assert!(dest.is_file());
        let err = execute_image_plan(&clone, ExecMode::Execute).unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        // Fresh-image creation: dry-run creates nothing, execute
        // runs qemu-img create and the destination appears, and a
        // second execute refuses to overwrite it.
        let fresh = dir.join("fresh.qcow2");
        let create = plan_create_image(&fresh, ImageFormat::Qcow2, 20 << 30, &fake).unwrap();
        assert!(matches!(
            execute_image_plan(&create, ExecMode::DryRun).unwrap(),
            ExecOutcome::NotRun { .. }
        ));
        assert!(!fresh.exists());
        assert!(matches!(
            execute_image_plan(&create, ExecMode::Execute).unwrap(),
            ExecOutcome::Completed {
                exit_code: Some(0),
                ..
            }
        ));
        assert!(fresh.is_file());
        let err = execute_image_plan(&create, ExecMode::Execute).unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        // Hand-built hostile plans are refused before any spawn:
        // wrong program, unallowlisted subcommand, missing image,
        // overlay file-op plan (no argv).
        let hostile = |argv: Option<Vec<String>>| ImagePlan {
            argv,
            steps: Vec::new(),
            warnings: Vec::new(),
        };
        let err = image_command_plan(&hostile(Some(vec![
            "/bin/sh".into(),
            "snapshot".into(),
            "-c".into(),
            "x".into(),
            image.path.to_string_lossy().into_owned(),
        ])))
        .unwrap_err();
        assert!(err.to_string().contains("is not qemu-img"), "{err}");
        let err = image_command_plan(&hostile(Some(vec![
            fake.clone(),
            "commit".into(),
            image.path.to_string_lossy().into_owned(),
        ])))
        .unwrap_err();
        assert!(err.to_string().contains("not allowlisted"), "{err}");
        let err = image_command_plan(&hostile(Some(vec![
            fake.clone(),
            "resize".into(),
            "-f".into(),
            "qcow2".into(),
            dir.join("gone.qcow2").to_string_lossy().into_owned(),
            "128G".into(),
        ])))
        .unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
        // Hand-built fresh-create plans are re-validated at the
        // spawn gate: tiny size, mislabelled extension, relative
        // path, and unallowlisted format all refuse.
        for (argv, want) in [
            (
                vec![
                    fake.clone(),
                    "create".into(),
                    "-f".into(),
                    "qcow2".into(),
                    dir.join("tiny.qcow2").to_string_lossy().into_owned(),
                    "512".into(),
                ],
                "outside",
            ),
            (
                vec![
                    fake.clone(),
                    "create".into(),
                    "-f".into(),
                    "raw".into(),
                    dir.join("label.qcow2").to_string_lossy().into_owned(),
                    (20u64 << 30).to_string(),
                ],
                "mislabelled",
            ),
            (
                vec![
                    fake.clone(),
                    "create".into(),
                    "-f".into(),
                    "qcow2".into(),
                    "relative.qcow2".into(),
                    (20u64 << 30).to_string(),
                ],
                "not an absolute",
            ),
            (
                vec![
                    fake.clone(),
                    "create".into(),
                    "-f".into(),
                    "vmdk".into(),
                    dir.join("x.vmdk").to_string_lossy().into_owned(),
                    (20u64 << 30).to_string(),
                ],
                "does not match",
            ),
        ] {
            let err = image_command_plan(&hostile(Some(argv))).unwrap_err();
            assert!(err.to_string().contains(want), "{want}: {err}");
        }
        let err = image_command_plan(&hostile(None)).unwrap_err();
        assert!(err.to_string().contains("file operation"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_registry_file_and_register_are_guarded() {
        let dir = fixture_dir("vmimage-regfile");
        std::fs::write(dir.join("win.qcow2"), qcow2_bytes(64, None)).unwrap();
        std::fs::write(dir.join("notes.txt"), b"not a disk").unwrap();
        let reg_path = dir.join("images.txt");

        // Missing file loads empty and creates nothing.
        let (mut reg, skipped, existed) = load_image_registry_file(&reg_path).unwrap();
        assert_eq!((skipped, existed), (0, false));
        assert!(reg.images().is_empty());
        assert!(!reg_path.exists());

        // Inspect-first registration allocates slug ids; a second
        // image with the same name gets the -2 suffix.
        let (id, warnings) = register_image_path(
            &mut reg,
            &dir.join("win.qcow2"),
            "Windows Apps",
            GuestOs::Windows,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(id, "windows-apps");
        assert!(warnings.is_empty(), "{warnings:?}");
        std::fs::write(dir.join("win2.qcow2"), qcow2_bytes(32, None)).unwrap();
        let (id2, _) = register_image_path(
            &mut reg,
            &dir.join("win2.qcow2"),
            "Windows Apps",
            GuestOs::Windows,
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(id2, "windows-apps-2");
        // Missing, directory, unknown-format, and duplicate-path
        // registrations are refused.
        assert!(
            register_image_path(&mut reg, &dir.join("gone.qcow2"), "gone", GuestOs::Linux, 0)
                .is_err()
        );
        assert!(register_image_path(&mut reg, &dir, "dir", GuestOs::Linux, 0).is_err());
        assert!(
            register_image_path(&mut reg, &dir.join("notes.txt"), "notes", GuestOs::Linux, 0)
                .is_err()
        );
        assert!(register_image_path(
            &mut reg,
            &dir.join("win.qcow2"),
            "again",
            GuestOs::Windows,
            0
        )
        .is_err());

        // Save/load round-trips at 0600; symlink and directory
        // targets are refused.
        save_image_registry_file(&reg_path, &reg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&reg_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&reg_path, &link).unwrap();
            assert!(save_image_registry_file(&link, &reg).is_err());
        }
        assert!(save_image_registry_file(&dir, &reg).is_err());
        let (loaded, skipped, existed) = load_image_registry_file(&reg_path).unwrap();
        assert_eq!((skipped, existed), (0, true));
        assert_eq!(loaded.images().len(), 2);

        // Orphans name missing image files; remove refuses while
        // snapshots are registered and never touches the file.
        let mut reg = loaded;
        reg.add_snapshot(Snapshot {
            id: "snap-1".into(),
            image_id: "windows-apps".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        })
        .unwrap();
        assert!(reg.remove_image("windows-apps").is_err());
        std::fs::remove_file(dir.join("win2.qcow2")).unwrap();
        let orphans = reg.orphaned_entries();
        assert_eq!(orphans.len(), 1, "{orphans:?}");
        assert!(orphans[0].contains("windows-apps-2"), "{orphans:?}");
        let removed = reg.remove_image("windows-apps-2").unwrap();
        assert_eq!(removed.id, "windows-apps-2");
        assert!(reg.remove_image("windows-apps-2").is_err());
        assert!(dir.join("win.qcow2").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn spawn_gate_and_chain_refuse_symlink_empty_and_bad_backing() {
        let dir = fixture_dir("vmimage-gate");
        std::fs::write(dir.join("base.qcow2"), qcow2_bytes(64, None)).unwrap();
        std::fs::write(dir.join("win.qcow2"), qcow2_bytes(64, Some("base.qcow2"))).unwrap();
        assert_eq!(
            validate_backing_chain(&dir.join("win.qcow2"))
                .unwrap()
                .len(),
            2
        );

        // Symlinked / empty / directory backing elements refuse.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("base.qcow2"), dir.join("link.qcow2")).unwrap();
            std::fs::write(
                dir.join("via-link.qcow2"),
                qcow2_bytes(64, Some("link.qcow2")),
            )
            .unwrap();
            let err = validate_backing_chain(&dir.join("via-link.qcow2")).unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            // Symlinked image itself: chain and spawn gate refuse.
            assert!(validate_backing_chain(&dir.join("link.qcow2")).is_err());
            let plan = ImagePlan {
                argv: Some(vec![
                    "/usr/bin/qemu-img".into(),
                    "snapshot".into(),
                    "-c".into(),
                    "snap1".into(),
                    dir.join("link.qcow2").display().to_string(),
                ]),
                steps: Vec::new(),
                warnings: Vec::new(),
            };
            assert!(image_command_plan(&plan).is_err());
            // FIFO backing refuses instead of blocking.
            let fifo = dir.join("fifo.qcow2");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            if made {
                std::fs::write(
                    dir.join("via-fifo.qcow2"),
                    qcow2_bytes(64, Some("fifo.qcow2")),
                )
                .unwrap();
                assert!(validate_backing_chain(&dir.join("via-fifo.qcow2")).is_err());
            }
        }
        std::fs::write(dir.join("empty.qcow2"), b"").unwrap();
        std::fs::write(
            dir.join("via-empty.qcow2"),
            qcow2_bytes(64, Some("empty.qcow2")),
        )
        .unwrap();
        assert!(validate_backing_chain(&dir.join("via-empty.qcow2")).is_err());
        std::fs::create_dir_all(dir.join("dir.qcow2")).unwrap();
        std::fs::write(
            dir.join("via-dir.qcow2"),
            qcow2_bytes(64, Some("dir.qcow2")),
        )
        .unwrap();
        assert!(validate_backing_chain(&dir.join("via-dir.qcow2")).is_err());
        // Empty image at the spawn gate (convert source).
        let plan = ImagePlan {
            argv: Some(vec![
                "/usr/bin/qemu-img".into(),
                "convert".into(),
                "-f".into(),
                "qcow2".into(),
                "-O".into(),
                "qcow2".into(),
                dir.join("empty.qcow2").display().to_string(),
                dir.join("clone.qcow2").display().to_string(),
            ]),
            steps: Vec::new(),
            warnings: Vec::new(),
        };
        assert!(image_command_plan(&plan).is_err());

        // Strict backing header: offset inside the fixed header,
        // size without offset, non-UTF-8, and control bytes all
        // make the header unparseable (not lossy / not dropped).
        let mut bad = qcow2_bytes(64, Some("base.qcow2"));
        bad[8..16].copy_from_slice(&40u64.to_be_bytes());
        assert!(parse_qcow2_header(&bad).is_none());
        let mut bad = qcow2_bytes(64, Some("base.qcow2"));
        bad[8..16].copy_from_slice(&0u64.to_be_bytes());
        assert!(parse_qcow2_header(&bad).is_none());
        let mut bad = qcow2_bytes(64, Some("base.qcow2"));
        bad[512] = 0xff;
        assert!(parse_qcow2_header(&bad).is_none());
        let mut bad = qcow2_bytes(64, Some("base.qcow2"));
        bad[513] = 0;
        assert!(parse_qcow2_header(&bad).is_none());
        let mut bad = qcow2_bytes(64, Some("base.qcow2"));
        bad[16..20].copy_from_slice(&4096u32.to_be_bytes());
        assert!(parse_qcow2_header(&bad).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resize_gate_u64_cap_and_unparseable_and_snapshot_names() {
        let dir = fixture_dir("vmimage-resize");
        // 5 TiB current: a u32-GiB cast wraps to 1024, so 2048 GiB
        // must still refuse as a shrink.
        std::fs::write(dir.join("big.qcow2"), qcow2_bytes(5 * 1024, None)).unwrap();
        // Fake qemu-img binary: the exec harness requires an
        // existing absolute program.
        let fake = dir.join("qemu-img");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let resize_plan = |path: &Path, gib: u64| ImagePlan {
            argv: Some(vec![
                fake.display().to_string(),
                "resize".into(),
                "-f".into(),
                "qcow2".into(),
                path.display().to_string(),
                format!("{gib}G"),
            ]),
            steps: Vec::new(),
            warnings: Vec::new(),
        };
        assert!(image_command_plan(&resize_plan(&dir.join("big.qcow2"), 2048)).is_err());
        image_command_plan(&resize_plan(&dir.join("big.qcow2"), 6 * 1024))
            .unwrap_or_else(|e| panic!("6 TiB grow must pass the gate: {e}"));
        // Over the 16 TiB cap refuses even though it grows.
        assert!(image_command_plan(&resize_plan(&dir.join("big.qcow2"), 17 * 1024)).is_err());
        // Unparseable header refuses at the gate and in the planner.
        std::fs::write(dir.join("text.qcow2"), b"not a qcow2 image at all......").unwrap();
        assert!(image_command_plan(&resize_plan(&dir.join("text.qcow2"), 128)).is_err());
        let image = VmImage {
            id: "text".into(),
            name: "Text".into(),
            path: dir.join("text.qcow2"),
            guest: GuestOs::Linux,
            created_unix: 1,
            notes: String::new(),
        };
        assert!(plan_resize_image(&image, 128, VmState::Stopped, "qemu-img").is_err());
        let big = VmImage {
            path: dir.join("big.qcow2"),
            ..image.clone()
        };
        assert!(plan_resize_image(&big, 2048, VmState::Stopped, "qemu-img").is_err());
        assert!(plan_resize_image(&big, 17 * 1024, VmState::Stopped, "qemu-img").is_err());

        for bad in ["-evil", ".hidden", "..", ".", "-"] {
            assert!(!valid_snapshot_name(bad), "{bad}");
        }
        for good in ["snap1", "a.b-c_d", "9lives"] {
            assert!(valid_snapshot_name(good), "{good}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_caps_and_save_revalidation_and_tmp_cleanup() {
        let dir = fixture_dir("vmimage-caps");
        let mut reg = VmImageRegistry::new();
        for n in 0..MAX_REGISTERED_IMAGES {
            reg.add_image(VmImage {
                id: format!("img{n}"),
                name: format!("Image {n}"),
                path: dir.join(format!("img{n}.qcow2")),
                guest: GuestOs::Linux,
                created_unix: 1,
                notes: String::new(),
            })
            .unwrap();
        }
        assert!(reg
            .add_image(VmImage {
                id: "one-too-many".into(),
                name: "Overflow".into(),
                path: dir.join("overflow.qcow2"),
                guest: GuestOs::Linux,
                created_unix: 1,
                notes: String::new(),
            })
            .is_err());
        // Parse of an over-cap text stops at the cap (skipped
        // counted) instead of materializing unbounded entries.
        let (parsed, skipped) = VmImageRegistry::parse(&reg.to_text());
        assert_eq!(parsed.images().len(), MAX_REGISTERED_IMAGES);
        assert_eq!(skipped, 0);

        // Snapshot cap likewise.
        let mut snaps = VmImageRegistry::new();
        snaps
            .add_image(VmImage {
                id: "win".into(),
                name: "Win".into(),
                path: dir.join("win.qcow2"),
                guest: GuestOs::Windows,
                created_unix: 1,
                notes: String::new(),
            })
            .unwrap();
        for n in 0..MAX_REGISTERED_SNAPSHOTS {
            snaps
                .add_snapshot(Snapshot {
                    id: format!("s{n}"),
                    image_id: "win".into(),
                    name: format!("snap{n}"),
                    parent: None,
                    kind: SnapshotKind::Internal,
                    overlay_path: None,
                    created_unix: 1,
                    description: String::new(),
                })
                .unwrap();
        }
        assert!(snaps
            .add_snapshot(Snapshot {
                id: "overflow".into(),
                image_id: "win".into(),
                name: "overflow".into(),
                parent: None,
                kind: SnapshotKind::Internal,
                overlay_path: None,
                created_unix: 1,
                description: String::new(),
            })
            .is_err());

        // Save revalidates: non-UTF-8 path refused, not lossy.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bad = VmImageRegistry::new();
            bad.add_image(VmImage {
                id: "bad".into(),
                name: "Bad".into(),
                path: PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff, b'.', b'q'])),
                guest: GuestOs::Linux,
                created_unix: 1,
                notes: String::new(),
            })
            .unwrap();
            assert!(save_image_registry_file(&dir.join("reg.txt"), &bad).is_err());
            assert!(!dir.join("reg.txt").exists());
        }
        // Serialized size over the load cap refuses (notes are
        // mutated past the add cap to reach the save gate).
        let mut huge = VmImageRegistry::new();
        huge.add_image(VmImage {
            id: "huge".into(),
            name: "Huge".into(),
            path: dir.join("huge.qcow2"),
            guest: GuestOs::Linux,
            created_unix: 1,
            notes: String::new(),
        })
        .unwrap();
        huge.images[0].notes = "x".repeat(MAX_IMAGE_REGISTRY_BYTES as usize);
        assert!(save_image_registry_file(&dir.join("reg.txt"), &huge).is_err());

        // A pre-existing temp path is not removed by a failed save.
        let target = dir.join("reg2.txt");
        let tmp = dir.join(format!(".reg2.txt.tmp-{}", std::process::id()));
        std::fs::write(&tmp, b"planted").unwrap();
        let mut small = VmImageRegistry::new();
        small
            .add_image(VmImage {
                id: "a".into(),
                name: "A".into(),
                path: dir.join("a.qcow2"),
                guest: GuestOs::Linux,
                created_unix: 1,
                notes: String::new(),
            })
            .unwrap();
        assert!(save_image_registry_file(&target, &small).is_err());
        assert_eq!(std::fs::read(&tmp).unwrap(), b"planted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    fn header() -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        b[0..4].copy_from_slice(b"QFI\xfb");
        b[4..8].copy_from_slice(&3u32.to_be_bytes());
        b[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits
        b[24..32].copy_from_slice(&(64u64 << 30).to_be_bytes());
        b[36..40].copy_from_slice(&128u32.to_be_bytes()); // l1_size
        b[40..48].copy_from_slice(&(9 * 65536u64).to_be_bytes()); // l1_table_offset
        b[48..56].copy_from_slice(&65536u64.to_be_bytes()); // refcount_table_offset
        b[56..60].copy_from_slice(&7u32.to_be_bytes()); // refcount_table_clusters
        b[60..64].copy_from_slice(&2u32.to_be_bytes()); // nb_snapshots
        b[64..72].copy_from_slice(&(10 * 65536u64).to_be_bytes()); // snapshots_offset
        b[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order
        b[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length
        b
    }
    #[test]
    fn qcow2_snapshot_count_reads_nb_snapshots_field() {
        let h = parse_qcow2_header(&header()).unwrap();
        assert_eq!(h.internal_snapshots, 2);
    }
    #[test]
    fn qcow2_hostile_header_fields_refused() {
        let mut b = header();
        b[20..24].copy_from_slice(&8u32.to_be_bytes());
        assert!(parse_qcow2_header(&b).is_none(), "cluster_bits 8");
        let mut b = header();
        b[20..24].copy_from_slice(&22u32.to_be_bytes());
        assert!(parse_qcow2_header(&b).is_none(), "cluster_bits 22");
        let mut b = header();
        b[32..36].copy_from_slice(&3u32.to_be_bytes());
        assert!(parse_qcow2_header(&b).is_none(), "crypt_method 3");
        // v3 header truncated before header_length/incompatible fields.
        assert!(
            parse_qcow2_header(&header()[..72]).is_none(),
            "v3 truncated"
        );
        let mut b = header();
        b[100..104].copy_from_slice(&72u32.to_be_bytes());
        assert!(parse_qcow2_header(&b).is_none(), "v3 header_length 72");
        // Unknown/dirty incompatible feature: reader must refuse.
        let mut b = header();
        b[72..80].copy_from_slice(&1u64.to_be_bytes());
        assert!(parse_qcow2_header(&b).is_none(), "incompatible dirty bit");
        // Snapshots claimed with no snapshot table.
        let mut b = header();
        b[64..72].copy_from_slice(&0u64.to_be_bytes());
        assert!(
            parse_qcow2_header(&b).is_none(),
            "nb_snapshots without offset"
        );
        // Backing name overlapping the v3 fixed header.
        let mut b = header();
        b[8..16].copy_from_slice(&80u64.to_be_bytes());
        b[16..20].copy_from_slice(&4u32.to_be_bytes());
        b[80..84].copy_from_slice(b"base");
        assert!(parse_qcow2_header(&b).is_none(), "backing inside header");
    }
}

#[cfg(test)]
mod proof3_qcow2_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    #[derive(Clone)]
    struct Spec {
        cluster_bits: u32,
        virtual_bytes: u64,
        snapshots: u32,
        backing: Option<&'static str>,
        version: u32,
        refcount_order: u32,
        rc_table_clusters: u32,
        data_clusters: u64,
    }
    impl Default for Spec {
        fn default() -> Self {
            Self {
                cluster_bits: 16,
                virtual_bytes: 64 << 30,
                snapshots: 2,
                backing: None,
                version: 3,
                refcount_order: 4,
                rc_table_clusters: 1,
                data_clusters: 0,
            }
        }
    }
    #[derive(Clone, Copy)]
    struct Layout {
        cluster: u64,
        rc_table_off: u64,
        rc_block_off: u64,
        l1_off: u64,
        l1_size: u32,
        snap_off: u64,
        snap_l1_off: u64,
        data_off: u64,
        total_clusters: u64,
    }

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn get64(b: &[u8], off: usize) -> u64 {
        u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
    }

    /// Structurally valid qcow2: header cluster, refcount table,
    /// refcount block(s) with every cluster refcounted once, L1
    /// table covering the virtual size, snapshot table plus a
    /// private L1 table per snapshot, then data clusters.
    fn build(spec: &Spec) -> (Vec<u8>, Layout) {
        let cluster = 1u64 << spec.cluster_bits;
        let l2_entries = cluster / 8;
        let coverage = l2_entries * cluster;
        let l1_size = ((spec.virtual_bytes + coverage - 1) / coverage).max(1) as u32;
        let l1_clusters = (l1_size as u64 * 8 + cluster - 1) / cluster;
        let snap_entry = 48u64;
        let snap_clusters = if spec.snapshots > 0 {
            (spec.snapshots as u64 * snap_entry + cluster - 1) / cluster
        } else {
            0
        };
        let fixed = 1
            + spec.rc_table_clusters as u64
            + l1_clusters
            + snap_clusters
            + spec.snapshots as u64 * l1_clusters
            + spec.data_clusters;
        let rc_bits = 1u64 << spec.refcount_order;
        let entries_per_block = cluster * 8 / rc_bits;
        let mut rc_blocks = 1u64;
        while rc_blocks * entries_per_block < fixed + rc_blocks {
            rc_blocks += 1;
        }
        let total_clusters = fixed + rc_blocks;
        let rc_table_off = cluster;
        let rc_block_off = (1 + spec.rc_table_clusters as u64) * cluster;
        let l1_off = rc_block_off + rc_blocks * cluster;
        let snap_off = if spec.snapshots > 0 {
            l1_off + l1_clusters * cluster
        } else {
            0
        };
        let snap_l1_off = if spec.snapshots > 0 {
            snap_off + snap_clusters * cluster
        } else {
            l1_off + l1_clusters * cluster
        };
        let data_off = snap_l1_off + spec.snapshots as u64 * l1_clusters * cluster;

        let mut b = vec![0u8; (total_clusters * cluster) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        put32(&mut b, 4, spec.version);
        put32(&mut b, 20, spec.cluster_bits);
        put64(&mut b, 24, spec.virtual_bytes);
        put32(&mut b, 36, l1_size);
        put64(&mut b, 40, l1_off);
        put64(&mut b, 48, rc_table_off);
        put32(&mut b, 56, spec.rc_table_clusters);
        put32(&mut b, 60, spec.snapshots);
        put64(&mut b, 64, snap_off);
        if spec.version == 3 {
            put32(&mut b, 96, spec.refcount_order);
            put32(&mut b, 100, 104);
        }
        if let Some(backing) = spec.backing {
            let off = 512usize.min((cluster / 2) as usize);
            put64(&mut b, 8, off as u64);
            put32(&mut b, 16, backing.len() as u32);
            b[off..off + backing.len()].copy_from_slice(backing.as_bytes());
        }
        for i in 0..rc_blocks {
            put64(
                &mut b,
                (rc_table_off + i * 8) as usize,
                rc_block_off + i * cluster,
            );
        }
        // Refcount = 1 for every cluster in the file.
        for c in 0..total_clusters {
            let block = rc_block_off + (c / entries_per_block) * cluster;
            let idx = c % entries_per_block;
            let bit = idx * rc_bits;
            let byte = (block + bit / 8) as usize;
            match rc_bits {
                1 => b[byte] |= 1 << (7 - (bit % 8)),
                2 => b[byte] |= 1 << (6 - (bit % 8)),
                4 => b[byte] |= 1 << (4 - (bit % 8)),
                8 => b[byte] = 1,
                16 => b[byte..byte + 2].copy_from_slice(&1u16.to_be_bytes()),
                32 => b[byte..byte + 4].copy_from_slice(&1u32.to_be_bytes()),
                64 => b[byte..byte + 8].copy_from_slice(&1u64.to_be_bytes()),
                _ => unreachable!(),
            }
        }
        for i in 0..spec.snapshots as u64 {
            let e = (snap_off + i * snap_entry) as usize;
            put64(&mut b, e, snap_l1_off + i * l1_clusters * cluster);
            put32(&mut b, e + 8, l1_size);
            b[e + 12..e + 14].copy_from_slice(&2u16.to_be_bytes()); // id size
            b[e + 14..e + 16].copy_from_slice(&4u16.to_be_bytes()); // name size
            put32(&mut b, e + 16, 1_700_000_000); // date_sec
            b[e + 40..e + 42].copy_from_slice(format!("s{i}").as_bytes());
            b[e + 42..e + 46].copy_from_slice(format!("sn{i:02}").as_bytes());
        }
        (
            b,
            Layout {
                cluster,
                rc_table_off,
                rc_block_off,
                l1_off,
                l1_size,
                snap_off,
                snap_l1_off,
                data_off,
                total_clusters,
            },
        )
    }

    fn inspect_bytes(bytes: &[u8]) -> ImageInspection {
        let dir = fixture_dir("vmimage-proof3");
        let path = dir.join("disk.qcow2");
        std::fs::write(&path, bytes).unwrap();
        let got = inspect_image(&path);
        let _ = std::fs::remove_dir_all(&dir);
        got
    }
    fn assert_refused(bytes: &[u8], why: &str) {
        let got = inspect_bytes(bytes);
        assert!(
            got.qcow2.is_none() && !got.format_verified,
            "{why}: must not verify, got {:?}",
            got.qcow2
        );
    }

    #[test]
    fn valid_structure_verifies() {
        let (b, lay) = build(&Spec::default());
        assert_eq!(lay.l1_size, 128);
        let h = parse_qcow2_header(&b).expect("valid header parses");
        assert_eq!(h.internal_snapshots, 2);
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "warnings: {:?}", got.warnings);
        assert!(got.qcow2.is_some());
        // Small clusters, v2, no snapshots, backing name.
        let spec = Spec {
            cluster_bits: 9,
            virtual_bytes: 1 << 20,
            snapshots: 0,
            backing: Some("base.qcow2"),
            version: 2,
            ..Spec::default()
        };
        let (b, _) = build(&spec);
        assert!(inspect_bytes(&b).format_verified);
        // Valid L2 table referenced from L1[0] (copied flag set).
        let spec = Spec {
            data_clusters: 1,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        put64(&mut b, lay.l1_off as usize, (1u64 << 63) | lay.data_off);
        assert!(inspect_bytes(&b).format_verified);
    }

    #[test]
    fn hostile_l1_and_refcount_table_header_fields_refused() {
        let (base, lay) = build(&Spec::default());
        let c = lay.cluster;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            ("l1 offset zero", Box::new(|b| put64(b, 40, 0))),
            (
                "l1 offset unaligned",
                Box::new(move |b| put64(b, 40, 3 * c + 8)),
            ),
            (
                "l1 in header cluster",
                Box::new(move |b| put64(b, 40, 0 * c + c / 2)),
            ),
            (
                "l1 overlaps refcount table",
                Box::new(move |b| put64(b, 40, lay.rc_table_off)),
            ),
            (
                "l1 overlaps snapshot table",
                Box::new(move |b| put64(b, 40, lay.snap_off)),
            ),
            ("l1 size zero", Box::new(|b| put32(b, 36, 0))),
            (
                "l1 too small for virtual size",
                Box::new(|b| put32(b, 36, 1)),
            ),
            ("l1 size hostile cap", Box::new(|b| put32(b, 36, u32::MAX))),
            ("refcount table offset zero", Box::new(|b| put64(b, 48, 0))),
            (
                "refcount table unaligned",
                Box::new(move |b| put64(b, 48, c + 8)),
            ),
            ("refcount table in header", Box::new(|b| put64(b, 48, 0))),
            (
                "refcount table overlaps L1",
                Box::new(move |b| put64(b, 48, lay.l1_off)),
            ),
            (
                "refcount table clusters zero",
                Box::new(|b| put32(b, 56, 0)),
            ),
            (
                "refcount table clusters hostile",
                Box::new(|b| put32(b, 56, u32::MAX)),
            ),
            (
                "virtual size beyond L1 coverage",
                Box::new(|b| put64(b, 24, u64::MAX)),
            ),
            (
                "snapshot table in header cluster",
                Box::new(move |b| put64(b, 64, c)),
            ),
            (
                "snapshot count hostile cap",
                Box::new(|b| {
                    put32(b, 60, 100_001);
                    put64(b, 64, 1 << 40);
                }),
            ),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert!(
                parse_qcow2_header(&b).is_none(),
                "{why}: header must refuse"
            );
            assert_refused(&b, why);
        }
    }

    #[test]
    fn hostile_feature_and_crypt_fields_refused() {
        let (base, _) = build(&Spec::default());
        // Every incompatible bit (dirty/corrupt/external-data/
        // compression-type/extended-L2) plus unknown bits.
        for bit in [0u32, 1, 2, 3, 4, 5, 63] {
            let mut b = base.clone();
            put64(&mut b, 72, 1u64 << bit);
            assert!(parse_qcow2_header(&b).is_none(), "incompatible bit {bit}");
        }
        // Autoclear: raw-external-data and unknown bits refused;
        // the bitmaps bit needs its extension, checked below.
        for (why, v) in [
            ("autoclear raw external", 2u64),
            ("autoclear unknown", 1 << 9),
        ] {
            let mut b = base.clone();
            put64(&mut b, 88, v);
            assert!(parse_qcow2_header(&b).is_none(), "{why}");
        }
        // Autoclear bitmaps without a bitmaps extension is a
        // spec error (see hostile_header_extensions_refused).
        let mut b = base.clone();
        put64(&mut b, 88, 1);
        assert!(parse_qcow2_header(&b).is_none(), "autoclear bitmaps alone");
        // Compression type byte present (header_length 112) but
        // the incompatible feature bit clear: forged.
        let mut b = base.clone();
        put32(&mut b, 100, 112);
        b[104] = 1;
        assert!(
            parse_qcow2_header(&b).is_none(),
            "compression type without feature"
        );
        let mut b = base.clone();
        put32(&mut b, 100, 112);
        assert!(
            parse_qcow2_header(&b).is_some(),
            "header_length 112 zero padding"
        );
        // header_length not a multiple of 8.
        let mut b = base.clone();
        put32(&mut b, 100, 105);
        assert!(parse_qcow2_header(&b).is_none(), "header_length 105");
        // Refcount order: 7+ would make entries wider than 64 bits.
        for order in [7u32, 63, u32::MAX] {
            let mut b = base.clone();
            put32(&mut b, 96, order);
            assert!(parse_qcow2_header(&b).is_none(), "refcount_order {order}");
        }
        let mut b = base.clone();
        put32(&mut b, 96, 6);
        assert!(parse_qcow2_header(&b).is_some(), "refcount_order 6 parses");
        // Crypt: LUKS (2) is v3-only and requires the FDE
        // header pointer extension; unknown methods refused.
        let mut b = base.clone();
        put32(&mut b, 32, 2);
        assert!(parse_qcow2_header(&b).is_none(), "LUKS without FDE pointer");
        let mut fde = Vec::new();
        fde.extend_from_slice(&(10u64 << 16).to_be_bytes());
        fde.extend_from_slice(&(1u64 << 20).to_be_bytes());
        put_ext(&mut b, 104, 0x0537_be77, &fde);
        let h = parse_qcow2_header(&b).expect("LUKS v3 with FDE pointer parses");
        assert!(h.encrypted);
        assert_eq!(h.encryption_header.unwrap().length, 1 << 20);
        let spec = Spec {
            version: 2,
            ..Spec::default()
        };
        let (mut b, _) = build(&spec);
        put32(&mut b, 32, 2);
        assert!(parse_qcow2_header(&b).is_none(), "LUKS on v2");
        let mut b = base.clone();
        put32(&mut b, 32, 1);
        assert!(parse_qcow2_header(&b).is_none(), "AES on v3");
    }

    #[test]
    fn table_bounds_against_file_refused() {
        let (base, lay) = build(&Spec::default());
        let c = lay.cluster as usize;
        // Truncated before the L1 table / snapshot table ends.
        assert_refused(&base[..c], "header cluster only");
        assert_refused(&base[..lay.l1_off as usize], "truncated at L1");
        assert_refused(&base[..base.len() - c], "truncated snapshot L1");
        // Tables claimed far beyond EOF (header-internal ranges
        // do not overlap, so only the file bound catches these).
        let mut b = base.clone();
        put64(&mut b, 40, 1 << 40);
        assert_refused(&b, "L1 beyond EOF");
        let mut b = base.clone();
        put64(&mut b, 48, 1 << 40);
        assert_refused(&b, "refcount table beyond EOF");
        let mut b = base.clone();
        put64(&mut b, 64, 1 << 40);
        assert_refused(&b, "snapshot table beyond EOF");
        // A 1 KiB header-only fake (the old fixture shape) with
        // zeroed tables must never verify.
        let mut fake = vec![0u8; 1024];
        fake[..base.len().min(1024)].copy_from_slice(&base[..1024]);
        assert_refused(&fake, "header-only fake");
    }

    #[test]
    fn hostile_l2_pointers_refused() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let cases: Vec<(&str, u64)> = vec![
            ("L2 in header cluster", 1u64 << 63),
            ("L2 overlaps refcount table", lay.rc_table_off),
            ("L2 overlaps refcount block", lay.rc_block_off),
            ("L2 overlaps L1 table", lay.l1_off),
            ("L2 overlaps snapshot table", lay.snap_off),
            ("L2 overlaps snapshot L1", lay.snap_l1_off),
            ("L2 reserved bits", lay.data_off | (1 << 56)),
            ("L2 unaligned low bits", lay.data_off | 8),
            ("L2 beyond EOF", 1 << 40),
        ];
        for (why, entry) in cases {
            let mut b = base.clone();
            put64(&mut b, lay.l1_off as usize, entry);
            assert_refused(&b, why);
        }
        // Two L1 entries sharing one L2 table.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, lay.data_off);
        put64(&mut b, lay.l1_off as usize + 8, lay.data_off);
        assert_refused(&b, "duplicate L2 table");
        // Two distinct L2 tables are fine.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, lay.data_off);
        put64(&mut b, lay.l1_off as usize + 8, lay.data_off + c);
        assert!(inspect_bytes(&b).format_verified);
    }

    #[test]
    fn hostile_refcount_table_entries_refused() {
        let (base, lay) = build(&Spec::default());
        let entry0 = lay.rc_table_off as usize;
        let cases: Vec<(&str, u64)> = vec![
            ("refcount block zero for covered clusters", 0),
            ("refcount block in header", 0),
            ("refcount block overlaps L1", lay.l1_off),
            ("refcount block overlaps snapshot table", lay.snap_off),
            ("refcount block reserved bits", lay.rc_block_off | (1 << 60)),
            ("refcount block unaligned", lay.rc_block_off | 8),
            ("refcount block beyond EOF", 1 << 40),
        ];
        for (why, entry) in cases {
            let mut b = base.clone();
            // "in header" needs a nonzero reserved-bit-free value
            // pointing at cluster 0, which the offset mask reads
            // as zero; use the header-cluster claim via reserved
            // low bits already covered. Skip the duplicate zero.
            if why == "refcount block in header" {
                continue;
            }
            put64(&mut b, entry0, entry);
            assert_refused(&b, why);
        }
        // Nonzero entry beyond the clusters the file actually has.
        let mut b = base.clone();
        put64(&mut b, entry0 + 8, lay.rc_block_off);
        assert_refused(&b, "refcount entry beyond EOF coverage");
        // Metadata cluster with a zero refcount.
        let mut b = base.clone();
        let rc = lay.rc_block_off as usize;
        b[rc..rc + 2].copy_from_slice(&0u16.to_be_bytes());
        assert_refused(&b, "header cluster refcount zero");
        // Refcount claimed for a cluster beyond EOF.
        let mut b = base.clone();
        let beyond = rc + (lay.total_clusters as usize + 5) * 2;
        b[beyond..beyond + 2].copy_from_slice(&1u16.to_be_bytes());
        assert_refused(&b, "refcount beyond EOF");
        // Lazy refcounts (compatible bit 0): stale refcounts are
        // expected, so content checks are skipped, structure is not.
        let mut b = base.clone();
        put64(&mut b, 80, 1);
        b[rc..rc + 2].copy_from_slice(&0u16.to_be_bytes());
        assert!(inspect_bytes(&b).format_verified, "lazy refcounts");
    }

    #[test]
    fn refcount_table_too_small_for_file_refused() {
        // 512-byte clusters, 64-bit refcounts: one table cluster
        // holds 64 entries covering 64 clusters each = 4096
        // clusters; a 5000-cluster file needs 79 entries.
        let spec = Spec {
            cluster_bits: 9,
            virtual_bytes: 1 << 20,
            snapshots: 0,
            refcount_order: 6,
            data_clusters: 5000,
            ..Spec::default()
        };
        let (b, lay) = build(&spec);
        assert!(lay.total_clusters > 4096);
        assert_refused(&b, "refcount table cannot cover file");
    }

    #[test]
    fn duplicate_refcount_blocks_refused() {
        // 512-byte clusters, 16-bit refcounts: a block covers 256
        // clusters, so a 300-cluster file needs two blocks.
        let spec = Spec {
            cluster_bits: 9,
            virtual_bytes: 1 << 20,
            snapshots: 0,
            data_clusters: 300,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        assert!(inspect_bytes(&b).format_verified, "two refcount blocks");
        let first = get64(&b, lay.rc_table_off as usize);
        put64(&mut b, lay.rc_table_off as usize + 8, first);
        assert_refused(&b, "duplicate refcount block");
    }

    #[test]
    fn hostile_snapshot_table_entries_refused() {
        let (base, lay) = build(&Spec::default());
        let e = lay.snap_off as usize;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            ("snapshot L1 in header", Box::new(move |b| put64(b, e, 0))),
            (
                "snapshot L1 overlaps refcount block",
                Box::new(move |b| put64(b, e, lay.rc_block_off)),
            ),
            (
                "snapshot L1 overlaps active L1",
                Box::new(move |b| put64(b, e, lay.l1_off)),
            ),
            (
                "snapshot L1 beyond EOF",
                Box::new(move |b| put64(b, e, 1 << 40)),
            ),
            (
                "snapshot L1 unaligned",
                Box::new(move |b| put64(b, e, lay.snap_l1_off + 8)),
            ),
            (
                "snapshot L1 size zero with offset",
                Box::new(move |b| put32(b, e + 8, 0)),
            ),
            (
                "snapshot extra data huge",
                Box::new(move |b| put32(b, e + 36, u32::MAX)),
            ),
            (
                "snapshot name size huge",
                Box::new(move |b| b[e + 14..e + 16].copy_from_slice(&u16::MAX.to_be_bytes())),
            ),
            (
                "snapshot date nsec out of range",
                Box::new(move |b| put32(b, e + 20, 1_000_000_000)),
            ),
            ("snapshot name has NUL", Box::new(move |b| b[e + 42] = 0)),
            ("snapshot count beyond table", Box::new(|b| put32(b, 60, 3))),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
    }

    // ---- proof round 4: L2 contents / data refcount audit ----

    const COPIED: u64 = 1 << 63;
    const COMPRESSED: u64 = 1 << 62;
    const ZERO_FLAG: u64 = 1;

    /// Default fixture refcounts are 16-bit in one block.
    fn set_refcount(b: &mut [u8], lay: &Layout, cluster_off: u64, value: u16) {
        let idx = cluster_off / lay.cluster;
        let at = (lay.rc_block_off + idx * 2) as usize;
        b[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
    fn compressed_entry(cluster_bits: u32, offset: u64, additional_sectors: u64) -> u64 {
        let x = 62 - (cluster_bits - 8);
        COMPRESSED | (additional_sectors << x) | offset
    }

    #[test]
    fn valid_l2_contents_shared_and_compressed_verify() {
        // Active-only: copied L2 + copied data + zero-flag
        // preallocation + unallocated zero cluster.
        let spec = Spec {
            data_clusters: 4,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, COPIED | (l2 + c));
        put64(&mut b, l2 as usize + 8, COPIED | (l2 + 2 * c) | ZERO_FLAG);
        put64(&mut b, l2 as usize + 16, ZERO_FLAG);
        // Leaked/unreferenced cluster with a high refcount is
        // not, by itself, a refusal (bitmaps/extensions/leaks
        // are outside this audit; see validate doc).
        set_refcount(&mut b, &lay, l2 + 3 * c, 7);
        assert!(inspect_bytes(&b).format_verified, "active-only L2 contents");

        // Snapshot sharing through the same L2 table: L2, data,
        // and compressed host cluster each carry refcount 2 and
        // no copied flag in the shared entries.
        let (mut b, lay) = build(&spec);
        let l2 = lay.data_off;
        put64(&mut b, lay.l1_off as usize, l2);
        put64(&mut b, lay.snap_l1_off as usize, l2);
        put64(&mut b, l2 as usize, l2 + c);
        put64(
            &mut b,
            l2 as usize + 8,
            compressed_entry(16, l2 + 2 * c + 100, 1),
        );
        let payload = deflate_zeros(c as usize);
        b[(l2 + 2 * c + 100) as usize..(l2 + 2 * c + 100) as usize + payload.len()]
            .copy_from_slice(&payload);
        set_refcount(&mut b, &lay, l2, 2);
        set_refcount(&mut b, &lay, l2 + c, 2);
        set_refcount(&mut b, &lay, l2 + 2 * c, 2);
        assert!(
            inspect_bytes(&b).format_verified,
            "shared L2/data/compressed"
        );

        // Sharing through distinct L2 tables (active vs snapshot
        // each have their own L2 pointing at one data cluster).
        let (mut b, lay) = build(&spec);
        let l2a = lay.data_off;
        let l2s = lay.data_off + c;
        let data = lay.data_off + 2 * c;
        put64(&mut b, lay.l1_off as usize, COPIED | l2a);
        put64(&mut b, lay.snap_l1_off as usize, l2s);
        put64(&mut b, l2a as usize, data);
        put64(&mut b, l2s as usize, data);
        set_refcount(&mut b, &lay, data, 2);
        assert!(inspect_bytes(&b).format_verified, "distinct L2 sharing");

        // Two compressed clusters packed sharing a final sector:
        // the first stream occupies [host, host+418) inside its
        // one claimed sector, the second starts at host+450 in
        // that same sector and claims one additional sector.
        let spec = Spec {
            snapshots: 0,
            data_clusters: 3,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let l2 = lay.data_off;
        let host = lay.data_off + c;
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, compressed_entry(16, host, 0));
        put64(&mut b, l2 as usize + 8, compressed_entry(16, host + 450, 1));
        let payload = deflate_zeros(c as usize);
        b[host as usize..host as usize + payload.len()].copy_from_slice(&payload);
        b[(host + 450) as usize..(host + 450) as usize + payload.len()].copy_from_slice(&payload);
        set_refcount(&mut b, &lay, host, 2);
        assert!(inspect_bytes(&b).format_verified, "compressed tail sharing");
    }

    #[test]
    fn hostile_l2_data_pointers_refused() {
        let spec = Spec {
            data_clusters: 4,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        let cases: Vec<(&str, u64)> = vec![
            ("data copied with offset zero", COPIED),
            ("data in refcount table", lay.rc_table_off),
            ("data in refcount block", lay.rc_block_off),
            ("data in active L1", lay.l1_off),
            ("data in snapshot table", lay.snap_off),
            ("data in snapshot L1", lay.snap_l1_off),
            ("data is its own L2 table", l2),
            ("data beyond EOF", 1 << 40),
            ("data unaligned by 512", l2 + c + 512),
            ("data reserved bit 56", (l2 + c) | (1 << 56)),
            ("data reserved bit 1", (l2 + c) | 2),
            ("data reserved bit 8", (l2 + c) | (1 << 8)),
        ];
        for (why, entry) in cases {
            let mut b = base.clone();
            put64(&mut b, lay.l1_off as usize, COPIED | l2);
            put64(&mut b, l2 as usize, entry);
            assert_refused(&b, why);
        }
        // Data cluster that is another L2 table.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, lay.l1_off as usize + 8, COPIED | (l2 + c));
        put64(&mut b, l2 as usize, l2 + c);
        assert_refused(&b, "data is another L2 table");
        // Zero flag is version-3 only.
        let spec = Spec {
            version: 2,
            snapshots: 0,
            data_clusters: 2,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        put64(&mut b, lay.l1_off as usize, COPIED | lay.data_off);
        put64(&mut b, lay.data_off as usize, ZERO_FLAG);
        assert_refused(&b, "v2 zero flag");
    }

    #[test]
    fn hostile_l2_refcount_consistency_refused() {
        let spec = Spec {
            data_clusters: 4,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        let data = l2 + c;
        // Referenced data cluster with refcount 0.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, COPIED | data);
        set_refcount(&mut b, &lay, data, 0);
        assert_refused(&b, "data refcount zero");
        // Copied flag but stored refcount is 2 (in-place write
        // would corrupt the other reference).
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, COPIED | data);
        set_refcount(&mut b, &lay, data, 2);
        assert_refused(&b, "copied data refcount two");
        // Copied L2 table but stored refcount is 2.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        set_refcount(&mut b, &lay, l2, 2);
        assert_refused(&b, "copied L2 refcount two");
        // Shared with a snapshot through the same L2, but the
        // refcounts still say 1.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, l2);
        put64(&mut b, lay.snap_l1_off as usize, l2);
        put64(&mut b, l2 as usize, data);
        assert_refused(&b, "shared L2/data refcount one");
        // Shared, refcounts corrected, but copied flag left set
        // in the (active-reachable) shared L2 entry.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, l2);
        put64(&mut b, lay.snap_l1_off as usize, l2);
        put64(&mut b, l2 as usize, COPIED | data);
        set_refcount(&mut b, &lay, l2, 2);
        set_refcount(&mut b, &lay, data, 2);
        assert_refused(&b, "copied flag on shared data");
        // Duplicate data cluster inside one L2 table, even with
        // a refcount that covers both references.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, data);
        put64(&mut b, l2 as usize + 8, data);
        set_refcount(&mut b, &lay, data, 2);
        assert_refused(&b, "duplicate data in one L2");
        // Duplicate data cluster across two active L2 tables.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, lay.l1_off as usize + 8, COPIED | (l2 + 2 * c));
        put64(&mut b, l2 as usize, data);
        put64(&mut b, (l2 + 2 * c) as usize, data);
        set_refcount(&mut b, &lay, data, 2);
        assert_refused(&b, "duplicate data across active L2s");
        // Lazy refcounts: stale contents are tolerated, hostile
        // structure is not.
        let mut b = base.clone();
        put64(&mut b, 80, 1);
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, data);
        set_refcount(&mut b, &lay, data, 0);
        assert!(inspect_bytes(&b).format_verified, "lazy data refcount zero");
        let mut b = base.clone();
        put64(&mut b, 80, 1);
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, 1 << 40);
        assert_refused(&b, "lazy but data beyond EOF");
    }

    #[test]
    fn hostile_snapshot_l1_contents_refused() {
        let spec = Spec {
            data_clusters: 4,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        let data = l2 + c;
        let snap_l1 = lay.snap_l1_off;
        // Snapshot L1 pointing at metadata / beyond EOF /
        // reserved / unaligned L2 tables.
        for (why, entry) in [
            ("snapshot L2 in refcount block", lay.rc_block_off),
            ("snapshot L2 in active L1", lay.l1_off),
            ("snapshot L2 in snapshot table", lay.snap_off),
            ("snapshot L2 beyond EOF", 1 << 40),
            ("snapshot L2 reserved bits", l2 | (1 << 56)),
            ("snapshot L2 unaligned by 512", l2 + 512),
        ] {
            let mut b = base.clone();
            put64(&mut b, snap_l1 as usize, entry);
            assert_refused(&b, why);
        }
        // Duplicate L2 table within one snapshot L1.
        let mut b = base.clone();
        put64(&mut b, snap_l1 as usize, l2);
        put64(&mut b, snap_l1 as usize + 8, l2);
        set_refcount(&mut b, &lay, l2, 2);
        assert_refused(&b, "duplicate L2 in snapshot L1");
        // Snapshot-only L2 whose data pointer is hostile, and
        // whose data refcount is zero. Copied flags inside a
        // snapshot-only L2 are stale by spec and must not by
        // themselves refuse an otherwise consistent image.
        let mut b = base.clone();
        put64(&mut b, snap_l1 as usize, l2);
        put64(&mut b, l2 as usize, lay.rc_block_off);
        assert_refused(&b, "snapshot L2 data in metadata");
        let mut b = base.clone();
        put64(&mut b, snap_l1 as usize, l2);
        put64(&mut b, l2 as usize, COPIED | data);
        set_refcount(&mut b, &lay, data, 0);
        assert_refused(&b, "snapshot data refcount zero");
        let mut b = base.clone();
        put64(&mut b, snap_l1 as usize, COPIED | l2);
        put64(&mut b, l2 as usize, COPIED | data);
        set_refcount(&mut b, &lay, l2, 2);
        set_refcount(&mut b, &lay, data, 2);
        assert!(
            inspect_bytes(&b).format_verified,
            "stale copied flags in snapshot-only tables"
        );
    }

    #[test]
    fn hostile_compressed_descriptors_refused() {
        let spec = Spec {
            snapshots: 0,
            data_clusters: 4,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        let host = l2 + c;
        for (why, entry) in [
            (
                "compressed copied flag",
                COPIED | compressed_entry(16, host, 0),
            ),
            ("compressed in header cluster", compressed_entry(16, 100, 0)),
            (
                "compressed in refcount block",
                compressed_entry(16, lay.rc_block_off + 100, 0),
            ),
            ("compressed beyond EOF", compressed_entry(16, 1 << 40, 0)),
            (
                "compressed span beyond EOF",
                compressed_entry(16, l2 + 3 * c + c - 100, 4),
            ),
        ] {
            let mut b = base.clone();
            put64(&mut b, lay.l1_off as usize, COPIED | l2);
            put64(&mut b, l2 as usize, entry);
            assert_refused(&b, why);
        }
        // Compressed host cluster refcount zero / insufficient
        // for two packed compressed clusters.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, compressed_entry(16, host + 100, 0));
        set_refcount(&mut b, &lay, host, 0);
        assert_refused(&b, "compressed host refcount zero");
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, compressed_entry(16, host + 100, 0));
        put64(&mut b, l2 as usize + 8, compressed_entry(16, host + 200, 0));
        assert_refused(&b, "packed compressed refcount one");
        // Compressed span overlapping a standard data cluster.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, COPIED | host);
        put64(&mut b, l2 as usize + 8, compressed_entry(16, host + 100, 0));
        set_refcount(&mut b, &lay, host, 2);
        assert_refused(&b, "compressed overlaps standard data");
        // Compressed spans overlapping beyond a shared final
        // sector: first spans sectors [host, host+4*512), the
        // second starts in its second sector.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, compressed_entry(16, host, 3));
        put64(&mut b, l2 as usize + 8, compressed_entry(16, host + 600, 0));
        set_refcount(&mut b, &lay, host, 2);
        assert_refused(&b, "compressed spans overlap");
        // Identical compressed descriptor twice in one view.
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, COPIED | l2);
        put64(&mut b, l2 as usize, compressed_entry(16, host + 100, 0));
        put64(&mut b, l2 as usize + 8, compressed_entry(16, host + 100, 0));
        set_refcount(&mut b, &lay, host, 2);
        assert_refused(&b, "duplicate compressed in one L2");
    }

    #[test]
    fn proof17_qcow2_compressed_payload_inflated() {
        // A compressed descriptor whose span holds no DEFLATE
        // stream inflating to one cluster is a guest cluster
        // QEMU cannot read, however clean the tables are: it
        // must not verify. A real payload must.
        let spec = Spec {
            snapshots: 0,
            data_clusters: 3,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let l2 = lay.data_off;
        let host = l2 + c;
        let payload = deflate_zeros(c as usize);
        assert!(payload.len() < 512, "fixture stream fits one sector");
        let with_payload = |bytes: &[u8], additional: u64| {
            let mut b = base.clone();
            put64(&mut b, lay.l1_off as usize, COPIED | l2);
            put64(&mut b, l2 as usize, compressed_entry(16, host, additional));
            b[host as usize..host as usize + bytes.len()].copy_from_slice(bytes);
            b
        };
        assert!(
            inspect_bytes(&with_payload(&payload, 0)).format_verified,
            "real compressed cluster verifies"
        );
        // Zeroed span (the old fixture shape), garbage span,
        // truncated stream, stream inflating to half a cluster,
        // stream inflating past a cluster, and a zlib-wrapped
        // stream (qcow2 compression type 0 is raw DEFLATE, no
        // zlib header) all refuse.
        assert_refused(&with_payload(&[], 0), "zeroed compressed payload");
        assert_refused(&with_payload(&[0x5a; 512], 0), "garbage compressed payload");
        assert_refused(
            &with_payload(&payload[..payload.len() / 2], 0),
            "truncated compressed payload",
        );
        assert_refused(
            &with_payload(&deflate_zeros(c as usize / 2), 0),
            "compressed payload inflates short",
        );
        assert_refused(
            &with_payload(&deflate_zeros(c as usize + 512), 0),
            "compressed payload inflates past cluster",
        );
        assert_refused(
            &with_payload(&zlib_zeros(c as usize), 0),
            "zlib-wrapped qcow2 payload",
        );
        // Descriptor claiming sectors the stream does not reach:
        // the stream ends in the first of four claimed sectors,
        // so the extra sectors are not this cluster's data.
        assert_refused(
            &with_payload(&payload, 3),
            "compressed span past stream end",
        );
    }

    #[test]
    fn unaligned_table_pointers_refused() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        // L1 entry pointing 512 bytes into a cluster (reserved
        // low bits are clear, so only alignment catches this).
        let mut b = base.clone();
        put64(&mut b, lay.l1_off as usize, lay.data_off + 512);
        assert_refused(&b, "L2 table unaligned by 512");
        // Refcount table entry likewise.
        let mut b = base.clone();
        put64(&mut b, lay.rc_table_off as usize, lay.rc_block_off + 512);
        assert_refused(&b, "refcount block unaligned by 512");
    }

    /// Write one header extension at `at`; returns the offset
    /// just past its 8-byte padding.
    fn put_ext(b: &mut [u8], at: usize, ext_type: u32, data: &[u8]) -> usize {
        put32(b, at, ext_type);
        put32(b, at + 4, data.len() as u32);
        b[at + 8..at + 8 + data.len()].copy_from_slice(data);
        at + 8 + data.len().div_ceil(8) * 8
    }
    fn bitmaps_ext_data(nb: u32, reserved: u32, dir_size: u64, dir_offset: u64) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&nb.to_be_bytes());
        d.extend_from_slice(&reserved.to_be_bytes());
        d.extend_from_slice(&dir_size.to_be_bytes());
        d.extend_from_slice(&dir_offset.to_be_bytes());
        d
    }

    #[test]
    fn valid_header_extensions_verify() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, _lay) = build(&spec);
        // Unknown extension: ignored per spec.
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x1234_5678, b"abc");
        put_ext(&mut b, next, 0, &[]);
        assert!(inspect_bytes(&b).format_verified, "unknown extension");
        // Feature name table: one 48-byte entry.
        let mut b = base.clone();
        let mut entry = vec![0u8; 48];
        entry[0] = 1; // compatible feature
        entry[1] = 0; // bit 0
        entry[2..16].copy_from_slice(b"lazy refcounts");
        let next = put_ext(&mut b, 104, 0x6803_f857, &entry);
        put_ext(&mut b, next, 0, &[]);
        assert!(inspect_bytes(&b).format_verified, "feature name table");
        // Bitmaps extension with a real directory/table/data
        // walk (see bitmap_image), and LUKS with a real LUKS1
        // header (see luks_image).
        let (b, _) = bitmap_image();
        assert!(inspect_bytes(&b).format_verified, "bitmaps extension");
        let (b, _) = luks_image();
        let got = inspect_bytes(&b);
        assert!(
            got.format_verified,
            "LUKS with FDE pointer: {:?}",
            got.warnings
        );
        assert!(got.qcow2.unwrap().encrypted);
        // Backing format extension alongside a backing file
        // (backing name sits at offset 512 in the fixture).
        let spec = Spec {
            backing: Some("base.qcow2"),
            ..Spec::default()
        };
        let (mut b, _) = build(&spec);
        let next = put_ext(&mut b, 104, 0xe279_2aca, b"qcow2");
        put_ext(&mut b, next, 0, &[]);
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "backing format extension");
        assert_eq!(got.qcow2.unwrap().backing_format.as_deref(), Some("qcow2"));
    }

    #[test]
    fn hostile_header_extensions_refused() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, lay) = build(&spec);
        let c = lay.cluster;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            (
                "extension length overruns header cluster",
                Box::new(move |b| {
                    put32(b, 104, 0x1234_5678);
                    put32(b, 108, c as u32);
                }),
            ),
            (
                "duplicate extension type",
                Box::new(|b| {
                    let next = put_ext(b, 104, 0x1234_5678, b"a");
                    put_ext(b, next, 0x1234_5678, b"b");
                }),
            ),
            (
                "end marker with nonzero length",
                Box::new(|b| {
                    put32(b, 104, 0);
                    put32(b, 108, 8);
                }),
            ),
            (
                "autoclear bitmaps without bitmaps extension",
                Box::new(|b| put64(b, 88, 1)),
            ),
            ("LUKS without FDE pointer", Box::new(|b| put32(b, 32, 2))),
            (
                "FDE pointer without LUKS",
                Box::new(move |b| {
                    let mut fde = Vec::new();
                    fde.extend_from_slice(&lay.data_off.to_be_bytes());
                    fde.extend_from_slice(&(16 * lay.cluster).to_be_bytes());
                    put_ext(b, 104, 0x0537_be77, &fde);
                }),
            ),
            (
                "backing format without backing file",
                Box::new(|b| {
                    put_ext(b, 104, 0xe279_2aca, b"qcow2");
                }),
            ),
            (
                "external data name without incompatible bit",
                Box::new(|b| {
                    put_ext(b, 104, 0x4441_5441, b"data.raw");
                }),
            ),
            (
                "feature table length not multiple of 48",
                Box::new(|b| {
                    put_ext(b, 104, 0x6803_f857, &[0u8; 47]);
                }),
            ),
            (
                "feature table bad feature type",
                Box::new(|b| {
                    let mut entry = vec![0u8; 48];
                    entry[0] = 3;
                    put_ext(b, 104, 0x6803_f857, &entry);
                }),
            ),
            (
                "feature table bit out of range",
                Box::new(|b| {
                    let mut entry = vec![0u8; 48];
                    entry[1] = 64;
                    put_ext(b, 104, 0x6803_f857, &entry);
                }),
            ),
            (
                "bitmaps extension nb_bitmaps zero",
                Box::new(move |b| {
                    put64(b, 88, 1);
                    put_ext(
                        b,
                        104,
                        0x2385_2875,
                        &bitmaps_ext_data(0, 0, 40, lay.data_off),
                    );
                }),
            ),
            (
                "bitmaps extension reserved nonzero",
                Box::new(move |b| {
                    put64(b, 88, 1);
                    put_ext(
                        b,
                        104,
                        0x2385_2875,
                        &bitmaps_ext_data(1, 1, 40, lay.data_off),
                    );
                }),
            ),
            (
                "bitmap directory unaligned",
                Box::new(move |b| {
                    put64(b, 88, 1);
                    put_ext(
                        b,
                        104,
                        0x2385_2875,
                        &bitmaps_ext_data(1, 0, 40, lay.data_off + 512),
                    );
                }),
            ),
            (
                "bitmap directory overlaps metadata",
                Box::new(move |b| {
                    put64(b, 88, 1);
                    put_ext(
                        b,
                        104,
                        0x2385_2875,
                        &bitmaps_ext_data(1, 0, 40, lay.rc_block_off),
                    );
                }),
            ),
            (
                "bitmap directory beyond EOF",
                Box::new(|b| {
                    put64(b, 88, 1);
                    put_ext(b, 104, 0x2385_2875, &bitmaps_ext_data(1, 0, 40, 1 << 40));
                }),
            ),
            (
                "FDE header overlaps metadata",
                Box::new(move |b| {
                    put32(b, 32, 2);
                    let mut fde = Vec::new();
                    fde.extend_from_slice(&lay.rc_block_off.to_be_bytes());
                    fde.extend_from_slice(&(16 * lay.cluster).to_be_bytes());
                    put_ext(b, 104, 0x0537_be77, &fde);
                }),
            ),
            (
                "FDE header beyond EOF",
                Box::new(|b| {
                    put32(b, 32, 2);
                    let mut fde = Vec::new();
                    fde.extend_from_slice(&(1u64 << 40).to_be_bytes());
                    fde.extend_from_slice(&(16 * lay.cluster).to_be_bytes());
                    put_ext(b, 104, 0x0537_be77, &fde);
                }),
            ),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
        // Extension data overlapping the backing-file name.
        let spec = Spec {
            backing: Some("base.qcow2"),
            ..Spec::default()
        };
        let (mut b, _) = build(&spec);
        put32(&mut b, 104, 0x1234_5678);
        put32(&mut b, 108, 500);
        assert_refused(&b, "extension overlaps backing name");
    }

    // ---- proof round 5: bitmap directory/table + LUKS contents ----

    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }

    /// Valid dirty bitmap: directory cluster, table cluster
    /// (2 entries cover 64 GiB at 64 KiB granularity / 64 KiB
    /// clusters), one bitmap data cluster, one all-zero entry.
    fn bitmap_image() -> (Vec<u8>, Layout) {
        let spec = Spec {
            data_clusters: 3,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let c = lay.cluster;
        let dir = lay.data_off as usize;
        put32(&mut b, dir, 2); // bitmap_table_size
        put32(&mut b, dir + 4, 0); // type: dirty tracking
        put64(&mut b, dir + 8, lay.data_off + c); // table offset
        put64(&mut b, dir + 16, 65_536); // granularity
        put16(&mut b, dir + 24, 3); // name_size
        put16(&mut b, dir + 26, 0); // extra_data_size
        put32(&mut b, dir + 28, 2); // flags: auto
        b[dir + 32..dir + 35].copy_from_slice(b"bm0");
        let table = (lay.data_off + c) as usize;
        put64(&mut b, table, COPIED | (lay.data_off + 2 * c));
        put64(&mut b, table + 8, 1); // all-zeroes flag
        put64(&mut b, 88, 1); // autoclear bitmaps
        let data = bitmaps_ext_data(1, 0, 40, lay.data_off);
        let next = put_ext(&mut b, 104, 0x2385_2875, &data);
        put_ext(&mut b, next, 0, &[]);
        (b, lay)
    }

    #[test]
    fn valid_bitmap_contents_verify() {
        let (b, _) = bitmap_image();
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "warnings: {:?}", got.warnings);
        // Autoclear clear + in_use set: inconsistent bitmap data
        // a reader ignoring bitmaps may still open, but the
        // contents are still walked.
        let (mut b, lay) = bitmap_image();
        put64(&mut b, 88, 0);
        put32(&mut b, lay.data_off as usize + 28, 3); // in_use|auto
        assert!(inspect_bytes(&b).format_verified, "in-use bitmap");
    }

    #[test]
    fn proof11_inconsistent_bitmap_and_lazy_refcounts_warn() {
        // Verified must not be silent about state that makes
        // the proof weaker: an in-use bitmap's dirty bits are
        // inconsistent, and lazy refcounts void refcount
        // contents. Both verify (a reader may open them) but
        // only with the warning attached.
        let (mut b, lay) = bitmap_image();
        put64(&mut b, 88, 0);
        put32(&mut b, lay.data_off as usize + 28, 3); // in_use|auto
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "in-use bitmap: {:?}", got.warnings);
        assert!(
            got.warnings.iter().any(|w| w.contains("in-use bitmap")),
            "in-use bitmap silent: {:?}",
            got.warnings
        );
        let (mut b, _) = build(&Spec::default());
        put64(&mut b, 80, 1); // lazy refcounts
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "lazy: {:?}", got.warnings);
        assert!(
            got.warnings.iter().any(|w| w.contains("lazy refcounts")),
            "lazy refcounts silent: {:?}",
            got.warnings
        );
    }

    #[test]
    fn hostile_bitmap_contents_refused() {
        let (base, lay) = bitmap_image();
        let c = lay.cluster;
        let dir = lay.data_off as usize;
        let table = (lay.data_off + c) as usize;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            (
                "zeroed directory entry",
                Box::new(move |b| b[dir..dir + 40].fill(0)),
            ),
            (
                "unknown bitmap type",
                Box::new(move |b| put32(b, dir + 4, 1)),
            ),
            (
                "granularity not power of two",
                Box::new(move |b| put64(b, dir + 16, 1000)),
            ),
            (
                "granularity below minimum",
                Box::new(move |b| put64(b, dir + 16, 256)),
            ),
            (
                "table too small to cover virtual size",
                Box::new(move |b| put32(b, dir, 1)),
            ),
            (
                "table larger than virtual size needs",
                Box::new(move |b| put32(b, dir, 3)),
            ),
            (
                "table offset unaligned",
                Box::new(move |b| put64(b, dir + 8, lay.data_off + c + 512)),
            ),
            (
                "table overlaps directory",
                Box::new(move |b| put64(b, dir + 8, lay.data_off)),
            ),
            (
                "table overlaps refcount block",
                Box::new(move |b| put64(b, dir + 8, lay.rc_block_off)),
            ),
            (
                "table beyond EOF",
                Box::new(move |b| put64(b, dir + 8, 1 << 40)),
            ),
            (
                "empty bitmap name",
                Box::new(move |b| put16(b, dir + 24, 0)),
            ),
            (
                "bitmap name control byte",
                Box::new(move |b| b[dir + 33] = 1),
            ),
            (
                "unknown bitmap flags",
                Box::new(move |b| put32(b, dir + 28, 4)),
            ),
            (
                "in_use with autoclear set",
                Box::new(move |b| put32(b, dir + 28, 3)),
            ),
            (
                "table entry reserved bit",
                Box::new(move |b| put64(b, table, COPIED | (lay.data_off + 2 * c) | 4)),
            ),
            (
                "table entry zero and one flags",
                Box::new(move |b| put64(b, table + 8, 3)),
            ),
            (
                "all-zero entry carrying offset",
                Box::new(move |b| put64(b, table + 8, 1 | (lay.data_off + 2 * c))),
            ),
            (
                "copied flag on all-zero entry",
                Box::new(move |b| put64(b, table + 8, COPIED | 1)),
            ),
            (
                "bitmap data in refcount block",
                Box::new(move |b| put64(b, table, COPIED | lay.rc_block_off)),
            ),
            (
                "bitmap data cluster duplicated",
                Box::new(move |b| {
                    put64(b, table + 8, lay.data_off + 2 * c);
                    set_refcount(b, &lay, lay.data_off + 2 * c, 2);
                }),
            ),
            (
                "bitmap data refcount zero",
                Box::new(move |b| set_refcount(b, &lay, lay.data_off + 2 * c, 0)),
            ),
            (
                "copied bitmap data refcount two",
                Box::new(move |b| set_refcount(b, &lay, lay.data_off + 2 * c, 2)),
            ),
            (
                "directory size past entries",
                Box::new(move |b| {
                    let data = bitmaps_ext_data(1, 0, 48, lay.data_off);
                    put_ext(b, 104, 0x2385_2875, &data);
                }),
            ),
            (
                "bitmaps extension trailing bytes",
                Box::new(move |b| {
                    let mut data = bitmaps_ext_data(1, 0, 40, lay.data_off);
                    data.extend_from_slice(&[0u8; 8]);
                    let next = put_ext(b, 104, 0x2385_2875, &data);
                    put_ext(b, next, 0, &[]);
                }),
            ),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
        // Extra data on a dirty bitmap (entry grown to fit it,
        // name shifted past it): no extra data is defined.
        let mut b = base.clone();
        put16(&mut b, dir + 26, 8);
        b[dir + 40..dir + 43].copy_from_slice(b"bm0");
        let data = bitmaps_ext_data(1, 0, 48, lay.data_off);
        put_ext(&mut b, 104, 0x2385_2875, &data);
        assert_refused(&b, "dirty bitmap extra data");
        // Duplicate bitmap names: two directory entries, two
        // tables (all-zero entries only), same name.
        let spec = Spec {
            data_clusters: 3,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let c = lay.cluster;
        for (i, table_off) in [lay.data_off + c, lay.data_off + 2 * c].iter().enumerate() {
            let e = lay.data_off as usize + i * 40;
            put32(&mut b, e, 2);
            put64(&mut b, e + 8, *table_off);
            put64(&mut b, e + 16, 65_536);
            put16(&mut b, e + 24, 3);
            put32(&mut b, e + 28, 2);
            b[e + 32..e + 35].copy_from_slice(b"bm0");
            put64(&mut b, *table_off as usize, 1);
            put64(&mut b, *table_off as usize + 8, 2); // all-ones
        }
        put64(&mut b, 88, 1);
        let data = bitmaps_ext_data(2, 0, 80, lay.data_off);
        let next = put_ext(&mut b, 104, 0x2385_2875, &data);
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "duplicate bitmap name");
        // Bitmap data cluster aliasing a guest data cluster.
        let (mut b, lay) = bitmap_image();
        let c = lay.cluster;
        put64(&mut b, lay.l1_off as usize, COPIED | (lay.data_off + 2 * c));
        assert_refused(&b, "bitmap data aliases L2 table");
    }

    /// Valid LUKS1 header in 16 header clusters (1 MiB):
    /// payload_offset 2048 sectors, one enabled key slot whose
    /// AF material fits before the payload offset.
    fn luks_image() -> (Vec<u8>, Layout) {
        let spec = Spec {
            data_clusters: 16,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let h = lay.data_off as usize;
        b[h..h + 6].copy_from_slice(b"LUKS\xba\xbe");
        put16(&mut b, h + 6, 1); // version
        b[h + 8..h + 11].copy_from_slice(b"aes");
        b[h + 40..h + 51].copy_from_slice(b"xts-plain64");
        b[h + 72..h + 78].copy_from_slice(b"sha256");
        put32(&mut b, h + 104, 2048); // payload_offset sectors
        put32(&mut b, h + 108, 32); // key_bytes
        for i in 0..20 {
            b[h + 112 + i] = (i as u8).wrapping_mul(37).wrapping_add(0xA5);
        } // mk_digest
        for i in 0..32 {
            b[h + 132 + i] = (i as u8).wrapping_mul(53).wrapping_add(0x5A);
        } // mk_digest_salt
        put32(&mut b, h + 164, 100_000); // mk_digest_iter
        b[h + 168..h + 204].copy_from_slice(b"12345678-1234-1234-1234-123456789abc");
        // Key slot 0 enabled; slots 1..8 disabled.
        let slot = h + 208;
        put32(&mut b, slot, 0x00AC_71F3);
        put32(&mut b, slot + 4, 100_000); // iterations
        for i in 0..32 {
            b[slot + 8 + i] = (i as u8).wrapping_mul(71).wrapping_add(0x3C);
        } // salt
        put32(&mut b, slot + 40, 8); // key_material_offset sectors
        put32(&mut b, slot + 44, 4000); // stripes
        for i in 1..8 {
            put32(&mut b, h + 208 + i * 48, 0x0000_AC71);
        }
        // AF key material for slot 0 (sector 8, 32*4000 bytes):
        // real material is never all zero.
        for i in 0..128_000usize {
            b[h + 4096 + i] = (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8);
        }
        put32(&mut b, 32, 2); // crypt_method LUKS
        let mut fde = Vec::new();
        fde.extend_from_slice(&lay.data_off.to_be_bytes());
        fde.extend_from_slice(&(16 * lay.cluster).to_be_bytes());
        let next = put_ext(&mut b, 104, 0x0537_be77, &fde);
        put_ext(&mut b, next, 0, &[]);
        (b, lay)
    }

    #[test]
    fn valid_luks_contents_verify() {
        let (b, _) = luks_image();
        let got = inspect_bytes(&b);
        assert!(got.format_verified, "warnings: {:?}", got.warnings);
        assert!(got.qcow2.unwrap().encrypted);
    }

    #[test]
    fn hostile_luks_contents_refused() {
        let (base, lay) = luks_image();
        let h = lay.data_off as usize;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            (
                "zeroed LUKS header",
                Box::new(move |b| b[h..h + 592].fill(0)),
            ),
            ("bad LUKS magic", Box::new(move |b| b[h] = b'X')),
            ("LUKS version 2", Box::new(move |b| put16(b, h + 6, 2))),
            (
                "empty cipher name",
                Box::new(move |b| b[h + 8..h + 11].fill(0)),
            ),
            (
                "cipher name not NUL-terminated",
                Box::new(move |b| b[h + 8..h + 40].fill(b'a')),
            ),
            (
                "payload offset inside header struct",
                Box::new(move |b| put32(b, h + 104, 1)),
            ),
            (
                "payload offset past header length",
                Box::new(move |b| put32(b, h + 104, 4096)),
            ),
            (
                "key_bytes not a key size",
                Box::new(move |b| put32(b, h + 108, 7)),
            ),
            (
                "zero master-key digest",
                Box::new(move |b| b[h + 112..h + 132].fill(0)),
            ),
            (
                "zero mk_digest_iter",
                Box::new(move |b| put32(b, h + 164, 0)),
            ),
            ("empty UUID", Box::new(move |b| b[h + 168] = 0)),
            (
                "no enabled key slot",
                Box::new(move |b| put32(b, h + 208, 0x0000_AC71)),
            ),
            (
                "unknown key slot state",
                Box::new(move |b| put32(b, h + 208, 0x1234_5678)),
            ),
            (
                "enabled slot zero iterations",
                Box::new(move |b| put32(b, h + 212, 0)),
            ),
            (
                "enabled slot zero stripes",
                Box::new(move |b| put32(b, h + 252, 0)),
            ),
            (
                "key material overlaps header struct",
                Box::new(move |b| put32(b, h + 248, 1)),
            ),
            (
                "key material past payload offset",
                Box::new(move |b| put32(b, h + 248, 2000)),
            ),
            (
                "FDE length below LUKS header struct",
                Box::new(move |b| {
                    let mut fde = Vec::new();
                    fde.extend_from_slice(&lay.data_off.to_be_bytes());
                    fde.extend_from_slice(&512u64.to_be_bytes());
                    put_ext(b, 104, 0x0537_be77, &fde);
                }),
            ),
            (
                "FDE extension trailing bytes",
                Box::new(move |b| {
                    let mut fde = Vec::new();
                    fde.extend_from_slice(&lay.data_off.to_be_bytes());
                    fde.extend_from_slice(&(16 * lay.cluster).to_be_bytes());
                    fde.extend_from_slice(&[0u8; 8]);
                    let next = put_ext(b, 104, 0x0537_be77, &fde);
                    put_ext(b, next, 0, &[]);
                }),
            ),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
    }

    // ---- proof round 6: snapshot extra data, bitmap data
    // contents, LUKS token/salt/UUID walk ----

    /// Rewrite the single snapshot entry with the given extra
    /// data and vm_state_size field, id/name shifted past it.
    fn snapshot_extra_image(extra: &[u8], vm_state_size: u32) -> (Vec<u8>, Layout) {
        let spec = Spec {
            snapshots: 1,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let e = lay.snap_off as usize;
        b[e..e + 128].fill(0);
        put64(&mut b, e, lay.snap_l1_off);
        put32(&mut b, e + 8, lay.l1_size);
        put16(&mut b, e + 12, 2); // id size
        put16(&mut b, e + 14, 4); // name size
        put32(&mut b, e + 16, 1_700_000_000); // date_sec
        put32(&mut b, e + 32, vm_state_size);
        put32(&mut b, e + 36, extra.len() as u32);
        b[e + 40..e + 40 + extra.len()].copy_from_slice(extra);
        b[e + 40 + extra.len()..e + 42 + extra.len()].copy_from_slice(b"s0");
        b[e + 42 + extra.len()..e + 46 + extra.len()].copy_from_slice(b"sn00");
        (b, lay)
    }
    fn extra16(vm_state_large: u64, disk_size: u64) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&vm_state_large.to_be_bytes());
        v.extend_from_slice(&disk_size.to_be_bytes());
        v
    }

    #[test]
    fn valid_snapshot_extra_data_verifies() {
        let gib = 1u64 << 30;
        // No extra data, no VM state (the pre-extra format).
        let (b, _) = snapshot_extra_image(&[], 0);
        assert!(inspect_bytes(&b).format_verified, "extra 0");
        // vm_state_size_large only, agreeing with the u32 field;
        // disk size unknown, so the current virtual size plus
        // VM state must fit the snapshot L1 (128 entries cover
        // exactly 64 GiB here, so keep the state at zero and
        // shrink via disk_size below for the non-zero case).
        let (b, _) = snapshot_extra_image(&0u64.to_be_bytes(), 0);
        assert!(inspect_bytes(&b).format_verified, "extra 8");
        // Full extra: 32 GiB disk + 1 GiB VM state fits.
        let (b, _) = snapshot_extra_image(&extra16(gib, 32 * gib), gib as u32);
        assert!(inspect_bytes(&b).format_verified, "extra 16 with vm state");
        // Large VM state past u32: u32 field is a sentinel
        // (0 or u32::MAX), the large field is authoritative.
        for sentinel in [0, u32::MAX] {
            let (b, _) = snapshot_extra_image(&extra16(5 * gib, 32 * gib), sentinel);
            assert!(inspect_bytes(&b).format_verified, "sentinel {sentinel}");
        }
    }

    #[test]
    fn hostile_snapshot_extra_data_refused() {
        let gib = 1u64 << 30;
        let cases: Vec<(&str, Vec<u8>, u32)> = vec![
            ("partial vm_state_size_large", vec![0u8; 4], 0),
            ("partial disk_size", vec![0u8; 12], 0),
            ("unknown extra data past disk_size", vec![0u8; 24], 0),
            (
                "vm_state_size disagrees with large",
                extra16(gib, 32 * gib),
                12345,
            ),
            (
                "vm_state_size disagrees past u32",
                extra16(5 * gib, 32 * gib),
                7,
            ),
            (
                "disk_size past snapshot L1 coverage",
                extra16(0, 128 * gib),
                0,
            ),
            (
                "disk plus vm state past L1 coverage",
                extra16(1, 64 * gib),
                1,
            ),
            // Old format: vm_state_size alone, current virtual
            // size already fills the snapshot L1 exactly.
            ("vm state with no extra data past coverage", vec![], 1),
            (
                "vm state large only past coverage",
                (1u64).to_be_bytes().to_vec(),
                1,
            ),
        ];
        for (why, extra, vm) in cases {
            let (b, _) = snapshot_extra_image(&extra, vm);
            assert_refused(&b, why);
        }
        // Duplicate snapshot id / name across entries.
        let (base, lay) = build(&Spec::default());
        let e2 = lay.snap_off as usize + 48;
        let mut b = base.clone();
        b[e2 + 40..e2 + 42].copy_from_slice(b"s0");
        assert_refused(&b, "duplicate snapshot id");
        let mut b = base;
        b[e2 + 42..e2 + 46].copy_from_slice(b"sn00");
        assert_refused(&b, "duplicate snapshot name");
    }

    #[test]
    fn bitmap_data_contents_tail_bits_walked() {
        // Virtual size 8 granularity units short of the table's
        // exact coverage: the last bitmap data byte covers only
        // guest bytes past the end of the disk and must be zero.
        let spec = Spec {
            virtual_bytes: (64 << 30) - 8 * 65_536,
            data_clusters: 3,
            ..Spec::default()
        };
        let (mut b, lay) = build(&spec);
        let c = lay.cluster;
        let dir = lay.data_off as usize;
        put32(&mut b, dir, 2);
        put64(&mut b, dir + 8, lay.data_off + c);
        put64(&mut b, dir + 16, 65_536);
        put16(&mut b, dir + 24, 3);
        put32(&mut b, dir + 28, 2);
        b[dir + 32..dir + 35].copy_from_slice(b"bm0");
        let table = (lay.data_off + c) as usize;
        put64(&mut b, table, 1); // entry 0 all-zeroes
        put64(&mut b, table + 8, COPIED | (lay.data_off + 2 * c));
        put64(&mut b, 88, 1);
        let data = bitmaps_ext_data(1, 0, 40, lay.data_off);
        let next = put_ext(&mut b, 104, 0x2385_2875, &data);
        put_ext(&mut b, next, 0, &[]);
        let data_cluster = (lay.data_off + 2 * c) as usize;
        // A valid dirty bit verifies.
        let mut ok = b.clone();
        ok[data_cluster] = 1;
        assert!(inspect_bytes(&ok).format_verified, "valid dirty bit");
        // A set bit past the end of the disk does not.
        let mut bad = b.clone();
        bad[data_cluster + c as usize - 1] = 0xFF;
        assert_refused(&bad, "bitmap bit past virtual size");
        // All-ones flag on the partial last entry claims those
        // same past-the-end bits are dirty.
        let mut bad = b;
        put64(&mut bad, table + 8, 2);
        assert_refused(&bad, "all-ones partial last bitmap entry");
    }

    #[test]
    fn hostile_luks_tokens_salts_uuid_refused() {
        let (base, lay) = luks_image();
        let h = lay.data_off as usize;
        let set_token = |b: &mut Vec<u8>, off: usize, len: usize, tok: &[u8]| {
            b[h + off..h + off + len].fill(0);
            b[h + off..h + off + tok.len()].copy_from_slice(tok);
        };
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            (
                "cipher QEMU cannot open",
                Box::new(move |b| set_token(b, 8, 32, b"serpent")),
            ),
            (
                "mode QEMU cannot open",
                Box::new(move |b| set_token(b, 40, 32, b"ecb")),
            ),
            (
                "xts without plain64",
                Box::new(move |b| set_token(b, 40, 32, b"xts-plain")),
            ),
            (
                "essiv hash not sha256",
                Box::new(move |b| set_token(b, 40, 32, b"cbc-essiv:sha1")),
            ),
            (
                "hash QEMU cannot open",
                Box::new(move |b| set_token(b, 72, 32, b"md5")),
            ),
            (
                "xts key too short",
                Box::new(move |b| put32(b, h + 108, 16)),
            ),
            ("xts key 48", Box::new(move |b| put32(b, h + 108, 48))),
            (
                "zero mk_digest_salt",
                Box::new(move |b| b[h + 132..h + 164].fill(0)),
            ),
            (
                "zero key slot salt",
                Box::new(move |b| b[h + 216..h + 248].fill(0)),
            ),
            ("uuid not hex", Box::new(move |b| b[h + 168] = b'g')),
            ("uuid short", Box::new(move |b| b[h + 200] = 0)),
            ("uuid dash misplaced", Box::new(move |b| b[h + 176] = b'0')),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
        // Valid QEMU-openable variants still verify.
        for (mode, key) in [
            ("cbc-plain", 32u32),
            ("cbc-essiv:sha256", 16),
            ("xts-plain64", 64),
        ] {
            let mut b = base.clone();
            set_token(&mut b, 40, 32, mode.as_bytes());
            put32(&mut b, h + 108, key);
            assert!(inspect_bytes(&b).format_verified, "{mode}/{key}");
        }
        let mut b = base;
        set_token(&mut b, 72, 32, b"sha512");
        assert!(inspect_bytes(&b).format_verified, "sha512");
    }

    // ---- proof round 7: padding, feature-table, name encoding,
    // backing-format token, LUKS stripes/iterations ----

    #[test]
    fn proof7_padding_feature_names_and_tokens_refused() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, _lay) = build(&spec);
        // Non-zero padding after extension data ("abc" padded to 8).
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x1234_5678, b"abc");
        put_ext(&mut b, next, 0, &[]);
        b[115] = 1;
        assert_refused(&b, "extension padding nonzero");
        // Feature name table: duplicate (type, bit) entry, and a
        // known bit carrying a forged name.
        let entry = |name: &[u8]| {
            let mut e = vec![0u8; 48];
            e[0] = 1;
            e[1] = 0;
            e[2..2 + name.len()].copy_from_slice(name);
            e
        };
        let mut both = entry(b"lazy refcounts");
        both.extend_from_slice(&entry(b"lazy refcounts"));
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x6803_f857, &both);
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "feature table duplicate entry");
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x6803_f857, &entry(b"evil feature"));
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "feature table forged known name");
        // Backing format is a QEMU driver token: uppercase or
        // punctuation forms name no driver QEMU can open.
        let spec = Spec {
            backing: Some("base.qcow2"),
            ..Spec::default()
        };
        let (base, _) = build(&spec);
        for fmt in [&b"QCOW2"[..], b"qcow2;evil", b" qcow2"] {
            let mut b = base.clone();
            let next = put_ext(&mut b, 104, 0xe279_2aca, fmt);
            put_ext(&mut b, next, 0, &[]);
            assert_refused(&b, "backing format not a driver token");
        }
        // Bitmap name must be UTF-8, and directory-entry padding
        // (name ends at 35, entry padded to 40) must be zero.
        let (base, lay) = bitmap_image();
        let dir = lay.data_off as usize;
        let mut b = base.clone();
        b[dir + 33] = 0xFF;
        assert_refused(&b, "bitmap name not UTF-8");
        let mut b = base;
        b[dir + 36] = 1;
        assert_refused(&b, "bitmap directory padding nonzero");
        // Snapshot id/name UTF-8 and entry padding zero.
        let (base, lay) = snapshot_extra_image(&[], 0);
        let e = lay.snap_off as usize;
        let mut b = base.clone();
        b[e + 44] = 0xFF;
        assert_refused(&b, "snapshot name not UTF-8");
        let mut b = base;
        b[e + 47] = 1;
        assert_refused(&b, "snapshot entry padding nonzero");
    }

    #[test]
    fn proof7_luks_stripes_and_iterations_refused() {
        let (base, lay) = luks_image();
        let h = lay.data_off as usize;
        // AF stripes are fixed at 4000 in LUKS1; anything else is
        // a header cryptsetup/QEMU refuse, however well it fits.
        let mut b = base.clone();
        put32(&mut b, h + 252, 3999);
        assert_refused(&b, "LUKS stripes not 4000");
        // PBKDF2 iteration counts near u32::MAX hang any opener
        // for years: a verified image must not carry them.
        let mut b = base.clone();
        put32(&mut b, h + 212, u32::MAX);
        assert_refused(&b, "LUKS slot iterations absurd");
        let mut b = base;
        put32(&mut b, h + 164, u32::MAX);
        assert_refused(&b, "LUKS mk_digest_iter absurd");
    }

    // ---- proof round 7 seeded: LUKS material/salts/iterations,
    // bitmap + header-extension padding, feature-table dupes ----
    #[test]
    fn proof7_hostile_luks_material_salts_iterations_refused() {
        let (base, lay) = luks_image();
        let h = lay.data_off as usize;
        let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
            (
                "AF key material wiped",
                Box::new(move |b| {
                    b[h + 4096..h + 4096 + 128_000].fill(0);
                }),
            ),
            (
                "slot salt duplicates mk_digest_salt",
                Box::new(move |b| {
                    let salt: Vec<u8> = b[h + 132..h + 164].to_vec();
                    b[h + 216..h + 248].copy_from_slice(&salt);
                }),
            ),
            (
                "disabled slot iterations garbage",
                Box::new(move |b| {
                    put32(b, h + 208 + 48 + 4, 5);
                }),
            ),
            (
                "disabled slot salt garbage",
                Box::new(move |b| {
                    b[h + 208 + 48 + 8] = 1;
                }),
            ),
            (
                "disabled slot material offset garbage",
                Box::new(move |b| {
                    put32(b, h + 208 + 48 + 40, 8);
                }),
            ),
            (
                "disabled slot stripes garbage",
                Box::new(move |b| {
                    put32(b, h + 208 + 48 + 44, 4000);
                }),
            ),
            (
                "mk_digest_iter unbounded",
                Box::new(move |b| {
                    put32(b, h + 164, u32::MAX);
                }),
            ),
            (
                "slot iterations unbounded",
                Box::new(move |b| {
                    put32(b, h + 212, u32::MAX);
                }),
            ),
        ];
        for (why, mutate) in cases {
            let mut b = base.clone();
            mutate(&mut b);
            assert_refused(&b, why);
        }
    }

    #[test]
    fn proof7_padding_feature_dupes_and_zero_virtual_refused() {
        // Bitmap directory entry padding (name "bm0": 35 -> 40).
        let (mut b, lay) = bitmap_image();
        let dir = lay.data_off as usize;
        b[dir + 35..dir + 40].fill(0xFF);
        assert_refused(&b, "bitmap directory padding nonzero");
        // Header extension data padding ("abc": 3 -> 8).
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, _) = build(&spec);
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x1234_5678, b"abc");
        b[104 + 8 + 3..104 + 16].fill(0xFF);
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "header extension padding nonzero");
        // Feature name table: same (type, bit) named twice.
        let mut b = base.clone();
        let mut entries = vec![0u8; 96];
        for (i, name) in [&b"lazy refcounts"[..], b"other name"].iter().enumerate() {
            entries[i * 48] = 1;
            entries[i * 48 + 1] = 0;
            entries[i * 48 + 2..i * 48 + 2 + name.len()].copy_from_slice(name);
        }
        let next = put_ext(&mut b, 104, 0x6803_f857, &entries);
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "feature table duplicate type/bit");
        // Zero virtual size is not a disk.
        let mut b = base.clone();
        put64(&mut b, 24, 0);
        assert_refused(&b, "zero virtual size");
        // header_length cutting through compression_type field.
        let mut b = base;
        put32(&mut b, 100, 108);
        b[104] = 1;
        assert_refused(&b, "partial compression_type header");
    }
    // ---- proof round 8 seeded ----
    #[test]
    fn proof8_header_trailing_and_feature_name_dupes_refused() {
        let spec = Spec {
            data_clusters: 2,
            ..Spec::default()
        };
        let (base, _lay) = build(&spec);
        // Non-zero bytes after the extension terminator, in the
        // unused header cluster: hidden data no reader interprets.
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x1234_5678, b"abc");
        put_ext(&mut b, next, 0, &[]);
        b[4096] = 0xFF;
        assert_refused(&b, "header cluster trailing nonzero");
        // Feature table: one name labelling two different bits.
        let mut entries = vec![0u8; 96];
        for (i, bit) in [0u8, 1].iter().enumerate() {
            entries[i * 48] = 1;
            entries[i * 48 + 1] = *bit;
            entries[i * 48 + 2..i * 48 + 2 + 14].copy_from_slice(b"lazy refcounts");
        }
        let mut b = base.clone();
        let next = put_ext(&mut b, 104, 0x6803_f857, &entries);
        put_ext(&mut b, next, 0, &[]);
        assert_refused(&b, "feature table duplicate name");
        // Snapshot with epoch/zero creation date is forged.
        let (mut b, lay) = build(&Spec::default());
        put32(&mut b, lay.snap_off as usize + 16, 0);
        assert_refused(&b, "snapshot date_sec zero");
    }

    #[test]
    fn proof8_luks_constant_and_duplicated_material_refused() {
        let (base, lay) = luks_image();
        let h = lay.data_off as usize;
        // Constant-byte digest/salt/AF material cannot be the
        // output of PBKDF2/AFsplit over random salts.
        for (why, off, len) in [
            ("constant mk_digest", h + 112, 20usize),
            ("constant mk_digest_salt", h + 132, 32),
            ("constant slot salt", h + 216, 32),
            ("constant AF material", h + 4096, 128_000),
        ] {
            let mut b = base.clone();
            b[off..off + len].fill(0x5A);
            assert_refused(&b, why);
        }
        // Second enabled slot carrying a byte-identical copy of
        // slot 0's AF material (different salt/offset).
        let mut b = base.clone();
        let slot1 = h + 208 + 48;
        put32(&mut b, slot1, 0x00AC_71F3);
        put32(&mut b, slot1 + 4, 100_000);
        for i in 0..32 {
            b[slot1 + 8 + i] = (i as u8).wrapping_mul(29).wrapping_add(7);
        }
        put32(&mut b, slot1 + 40, 264);
        put32(&mut b, slot1 + 44, 4000);
        let material: Vec<u8> = b[h + 4096..h + 4096 + 128_000].to_vec();
        b[h + 264 * 512..h + 264 * 512 + 128_000].copy_from_slice(&material);
        assert_refused(&b, "duplicated AF material across slots");
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;

    fn dir9(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-proof9-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sparse_vmdk() -> Vec<u8> {
        let mut b = vec![0u8; 128 * 1024];
        b[0..4].copy_from_slice(b"KDMV");
        let p32 =
            |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let p64 =
            |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        p32(&mut b, 4, 1); // version
        p32(&mut b, 8, 1); // flags: valid new-line detection
        p64(&mut b, 12, 2048); // capacity sectors (1 MiB)
        p64(&mut b, 20, 128); // grain sectors (64 KiB)
        p64(&mut b, 28, 1); // descriptor offset (sectors)
        p64(&mut b, 36, 1); // descriptor size (sectors)
        p32(&mut b, 44, 512); // GTEs per GT
        p64(&mut b, 48, 0); // redundant GD offset
        p64(&mut b, 56, 4); // GD offset (sectors)
        p64(&mut b, 64, 10); // overhead (sectors): GD + 4-sector GT
        b[72] = 0; // clean shutdown
        b[73] = b'\n';
        b[74] = b' ';
        b[75] = b'\r';
        b[76] = b'\n';
        // Embedded descriptor claiming the header capacity,
        // and a grain directory pointing at a zeroed grain
        // table (every grain unallocated): the tables walk.
        let desc = b"# Disk DescriptorFile\nversion=1\nRW 2048 SPARSE \"ok.vmdk\"\n";
        b[512..512 + desc.len()].copy_from_slice(desc);
        p32(&mut b, 4 * 512, 5);
        b
    }

    fn dynamic_vdi() -> Vec<u8> {
        // Data offset plus the one allocated 1 MiB block.
        let mut b = vec![0u8; 2 * 1024 * 1024];
        let p32 =
            |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let p64 =
            |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        p32(&mut b, 0x40, 0xBEDA_107F); // signature
        p32(&mut b, 0x44, 0x0001_0001); // version 1.1
        p32(&mut b, 0x48, 0x190); // header size
        p32(&mut b, 0x4C, 1); // dynamic
        p32(&mut b, 0x154, 1024); // block map offset
        p32(&mut b, 0x158, 1024 * 1024); // data offset
        p32(&mut b, 0x168, 512); // sector size
        p64(&mut b, 0x170, 16 * 1024 * 1024); // disk size
        p32(&mut b, 0x178, 1024 * 1024); // block size
        p32(&mut b, 0x180, 16); // blocks
        p32(&mut b, 0x184, 1); // allocated
        b[0x188] = 0x42; // image UUID nonzero
                         // Block map: block 0 allocated at physical 0, the
                         // rest unallocated; the map walks.
        for i in 0..16 {
            p32(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32(&mut b, 1024, 0);
        b
    }

    #[test]
    fn proof9_fake_vdi_vmdk_qcow2_and_raw_refused_at_register() {
        let dir = dir9("fake");
        for (name, bytes) in [
            ("fake.vmdk", b"not a disk image at all".to_vec()),
            ("fake.vdi", b"not a disk image at all".to_vec()),
            ("fake.qcow2", b"not a disk image at all".to_vec()),
            ("short.raw", vec![0u8; 100]),
            (
                "desc.vmdk",
                b"# Disk DescriptorFile\nversion=1\nRW 2048 SPARSE \"evil.vmdk\"\n".to_vec(),
            ),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, &bytes).unwrap();
            let got = inspect_image(&path);
            assert!(!got.format_verified, "{name}");
            assert!(
                got.warnings.iter().any(|w| w.contains("does not parse")),
                "{name} warnings: {:?}",
                got.warnings
            );
            let mut reg = VmImageRegistry::new();
            assert!(
                register_image_path(&mut reg, &path, "x", GuestOs::Linux, 0).is_err(),
                "{name} registered"
            );
            assert!(validate_backing_chain(&path).is_err(), "{name} chain");
        }
        // Foreign magic under a .raw name is drift, not a raw disk.
        let path = dir.join("sneaky.raw");
        std::fs::write(&path, dynamic_vdi()).unwrap();
        let got = inspect_image(&path);
        assert!(
            got.warnings.iter().any(|w| w.contains("does not parse")),
            "{:?}",
            got.warnings
        );
        let mut reg = VmImageRegistry::new();
        assert!(register_image_path(&mut reg, &path, "x", GuestOs::Linux, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof9_valid_vdi_vmdk_headers_verify_and_raw_warns() {
        let dir = dir9("valid");
        for (name, bytes, format) in [
            ("ok.vmdk", sparse_vmdk(), ImageFormat::Vmdk),
            ("ok.vdi", dynamic_vdi(), ImageFormat::Vdi),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, &bytes).unwrap();
            let got = inspect_image(&path);
            assert_eq!(got.format, format, "{name}");
            assert!(got.format_verified, "{name}: {:?}", got.warnings);
            // Header and tables walk; the unread contents must
            // be stated, not silently implied verified.
            assert!(
                got.warnings
                    .iter()
                    .any(|w| w.contains("not walked") || w.contains("not read")),
                "{name}: {:?}",
                got.warnings
            );
            let mut reg = VmImageRegistry::new();
            assert!(
                register_image_path(&mut reg, &path, "x", GuestOs::Linux, 0).is_ok(),
                "{name}"
            );
        }
        // Mutated geometry must not verify.
        let mut bad = sparse_vmdk();
        bad[20..28].copy_from_slice(&3u64.to_le_bytes()); // grain not power of two
        let path = dir.join("badgrain.vmdk");
        std::fs::write(&path, &bad).unwrap();
        assert!(!inspect_image(&path).format_verified);
        let mut bad = dynamic_vdi();
        bad[0x184..0x188].copy_from_slice(&99u32.to_le_bytes()); // allocated > blocks
        let path = dir.join("badalloc.vdi");
        std::fs::write(&path, &bad).unwrap();
        assert!(!inspect_image(&path).format_verified);
        // Raw: sector-multiple zeros register, with the honest
        // unverified warning propagated (not silence).
        let path = dir.join("ok.raw");
        std::fs::write(&path, vec![0u8; 1024 * 1024]).unwrap();
        let mut reg = VmImageRegistry::new();
        let (_, warnings) = register_image_path(&mut reg, &path, "x", GuestOs::Linux, 0).unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("unverified")),
            "{warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    fn dir10(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof10-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn p32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn verified(dir: &Path, name: &str, bytes: &[u8]) -> bool {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        inspect_image(&path).format_verified
    }

    // Dynamic VDI: 16 blocks of 4 KiB, map at 1024, data at
    // 8192, entries [1, ZERO, 0, UNALLOCATED...], 2 allocated,
    // file exactly data + 2 blocks.
    fn dynamic_vdi10() -> Vec<u8> {
        let mut b = vec![0u8; 8192 + 2 * 4096];
        p32(&mut b, 0x40, 0xBEDA_107F);
        p32(&mut b, 0x44, 0x0001_0001);
        p32(&mut b, 0x48, 0x190);
        p32(&mut b, 0x4C, 1);
        p32(&mut b, 0x154, 1024);
        p32(&mut b, 0x158, 8192);
        p32(&mut b, 0x168, 512);
        p64(&mut b, 0x170, 16 * 4096);
        p32(&mut b, 0x178, 4096);
        p32(&mut b, 0x180, 16);
        p32(&mut b, 0x184, 2);
        b[0x188] = 0x42;
        for i in 0..16 {
            p32(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32(&mut b, 1024, 1);
        p32(&mut b, 1028, 0xFFFF_FFFE);
        p32(&mut b, 1032, 0);
        b
    }
    fn fixed_vdi10() -> Vec<u8> {
        let mut b = vec![0u8; 8192 + 16 * 4096];
        b[..dynamic_vdi10().len()].copy_from_slice(&dynamic_vdi10());
        p32(&mut b, 0x4C, 2);
        p32(&mut b, 0x184, 16);
        for i in 0..16 {
            p32(&mut b, 1024 + i * 4, i as u32);
        }
        b
    }

    #[test]
    fn proof10_vdi_block_map_walked() {
        let dir = dir10("vdi");
        assert!(verified(&dir, "ok.vdi", &dynamic_vdi10()), "valid dynamic");
        assert!(verified(&dir, "fixed.vdi", &fixed_vdi10()), "valid fixed");
        let cases: Vec<(&str, Vec<u8>)> = {
            let mut v: Vec<(&str, Vec<u8>)> = Vec::new();
            let mut b = dynamic_vdi10();
            p32(&mut b, 1032, 1); // duplicate physical block 1, block 0 missing
            v.push(("dup.vdi", b));
            let mut b = dynamic_vdi10();
            p32(&mut b, 0x184, 3); // allocated count > allocated entries
            b.resize(8192 + 3 * 4096, 0);
            v.push(("count.vdi", b));
            let mut b = dynamic_vdi10();
            p32(&mut b, 1024, 5); // index past c_allocated
            v.push(("index.vdi", b));
            let mut b = dynamic_vdi10();
            p32(&mut b, 1028, 0xFFFF_FFFD); // undefined sentinel
            v.push(("sentinel.vdi", b));
            let mut b = dynamic_vdi10();
            b.truncate(8192 + 4096); // second allocated block past EOF
            v.push(("trunc.vdi", b));
            let mut b = dynamic_vdi10();
            p32(&mut b, 1024, 0xFFFF_FFFF);
            p32(&mut b, 1032, 0xFFFF_FFFF); // zero entry only, allocated still 2
            v.push(("zeroonly.vdi", b));
            let mut b = dynamic_vdi10();
            b[0x1A8] = 0x99; // link/parent UUID on a dynamic image
            v.push(("parent.vdi", b));
            let mut b = fixed_vdi10();
            p32(&mut b, 1024 + 4, 0); // fixed map not identity
            v.push(("fixeddup.vdi", b));
            let mut b = fixed_vdi10();
            p32(&mut b, 0x184, 15); // fixed but not fully allocated
            v.push(("fixedcount.vdi", b));
            let mut b = dynamic_vdi10();
            for i in 0..16 {
                p32(&mut b, 1024 + i * 4, 0); // round-9 fixture shape
            }
            v.push(("allzero.vdi", b));
            v
        };
        for (name, bytes) in &cases {
            assert!(!verified(&dir, name, bytes), "{name} verified");
            let mut reg = VmImageRegistry::new();
            assert!(
                register_image_path(&mut reg, &dir.join(name), "x", GuestOs::Linux, 0).is_err(),
                "{name} registered"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Sparse VMDK: capacity 1024 sectors, grain 128, 4 GTEs/GT,
    // 8 grains, 2 GTs. Sectors: 0 header, 1 descriptor, 2 GD,
    // 3 redundant GD, 4 GT0, 5 GT1, overhead 6, grains at 6,134.
    fn sparse_vmdk10() -> Vec<u8> {
        let mut b = vec![0u8; 262 * 512];
        b[0..4].copy_from_slice(b"KDMV");
        p32(&mut b, 4, 1);
        p32(&mut b, 8, 0b11); // newline + redundant GT
        p64(&mut b, 12, 1024);
        p64(&mut b, 20, 128);
        p64(&mut b, 28, 1);
        p64(&mut b, 36, 1);
        p32(&mut b, 44, 4);
        p64(&mut b, 48, 3);
        p64(&mut b, 56, 2);
        p64(&mut b, 64, 6);
        b[73] = b'\n';
        b[74] = b' ';
        b[75] = b'\r';
        b[76] = b'\n';
        let desc = b"# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"ok.vmdk\"\n";
        b[512..512 + desc.len()].copy_from_slice(desc);
        p32(&mut b, 2 * 512, 4);
        p32(&mut b, 2 * 512 + 4, 5);
        p32(&mut b, 3 * 512, 4);
        p32(&mut b, 3 * 512 + 4, 5);
        p32(&mut b, 4 * 512, 6);
        p32(&mut b, 4 * 512 + 8, 134);
        b
    }

    #[test]
    fn proof10_vmdk_grain_tables_walked() {
        let dir = dir10("vmdk");
        assert!(verified(&dir, "ok.vmdk", &sparse_vmdk10()), "valid sparse");
        // Compressed grains pack tighter than a full grain;
        // each carries a GrainMarker naming its logical
        // sector (grain 0 at sector 6, grain 2 at sector 20).
        let mut b = sparse_vmdk10();
        p32(&mut b, 8, 0b11 | (1 << 16));
        b[77..79].copy_from_slice(&1u16.to_le_bytes());
        p32(&mut b, 4 * 512 + 8, 20);
        let payload = deflate_zeros(65536);
        for (sector, lba) in [(6usize, 0u64), (20, 256)] {
            p64(&mut b, sector * 512, lba);
            p32(&mut b, sector * 512 + 8, payload.len() as u32);
            b[sector * 512 + 12..sector * 512 + 12 + payload.len()].copy_from_slice(&payload);
        }
        assert!(verified(&dir, "compressed.vmdk", &b), "valid compressed");
        let cases: Vec<(&str, Vec<u8>)> = {
            let mut v: Vec<(&str, Vec<u8>)> = Vec::new();
            let mut b = sparse_vmdk10();
            p32(&mut b, 2 * 512, 0);
            p32(&mut b, 3 * 512, 0); // GD entry 0 (round-9 fixture shape)
            v.push(("gd0.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 2 * 512, 2);
            p32(&mut b, 3 * 512, 2); // GT aliases the GD itself
            v.push(("gdself.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 2 * 512 + 4, 4);
            p32(&mut b, 3 * 512 + 4, 4); // both GD entries share one GT
            v.push(("gtdup.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 2 * 512, 6);
            p32(&mut b, 3 * 512, 6); // GT in grain data, past overhead
            v.push(("gtdata.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 4 * 512, 3); // grain inside metadata
            v.push(("grainmeta.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 4 * 512 + 8, 6); // two grains, same extent
            v.push(("graindup.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 4 * 512 + 8, 7); // overlapping grain extent
            v.push(("grainoverlap.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 4 * 512 + 8, 200); // grain extent past EOF
            v.push(("grainpast.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 3 * 512 + 4, 4); // redundant GD disagrees
            v.push(("rgd.vmdk", b));
            let mut b = sparse_vmdk10();
            p64(&mut b, 48, 0); // redundant flag set, no redundant GD
            v.push(("rgdmissing.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 8, 1); // redundant GD present, flag clear
            v.push(("rgdflag.vmdk", b));
            let mut b = sparse_vmdk10();
            b[512..1024].fill(0); // descriptor sector zeroed
            v.push(("desc.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 2 * 512 + 8, 4); // GD padding past entry count
            v.push(("gdpad.vmdk", b));
            let mut b = sparse_vmdk10();
            p32(&mut b, 4 * 512 + 16, 6); // GT padding past num_gtes
            v.push(("gtpad.vmdk", b));
            v
        };
        for (name, bytes) in &cases {
            assert!(!verified(&dir, name, bytes), "{name} verified");
            let mut reg = VmImageRegistry::new();
            assert!(
                register_image_path(&mut reg, &dir.join(name), "x", GuestOs::Linux, 0).is_err(),
                "{name} registered"
            );
        }
        // Unused GTEs past the grain count must be zero: shrink
        // capacity to 5 grains so GT1 entries 1.. are unused.
        let mut b = sparse_vmdk10();
        p64(&mut b, 12, 5 * 128);
        let desc = b"# Disk DescriptorFile\nversion=1\nRW 640 SPARSE \"ok.vmdk\"\n";
        b[512..1024].fill(0);
        b[512..512 + desc.len()].copy_from_slice(desc);
        assert!(verified(&dir, "cap5.vmdk", &b), "capacity 5 grains");
        p32(&mut b, 5 * 512 + 4, 134);
        assert!(!verified(&dir, "unusedgte.vmdk", &b), "unused GTE nonzero");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;

    fn dir11(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-proof11-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn p32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn verified(dir: &Path, name: &str, bytes: &[u8]) -> bool {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        inspect_image(&path).format_verified
    }

    // Same layout as proof10 sparse_vmdk10: capacity 1024
    // sectors, grain 128, 4 GTEs/GT, overhead 6, grains at
    // sectors 6 (grain 0) and 134 (grain 2).
    fn sparse_vmdk11() -> Vec<u8> {
        let mut b = vec![0u8; 262 * 512];
        b[0..4].copy_from_slice(b"KDMV");
        p32(&mut b, 4, 1);
        p32(&mut b, 8, 0b11);
        p64(&mut b, 12, 1024);
        p64(&mut b, 20, 128);
        p64(&mut b, 28, 1);
        p64(&mut b, 36, 1);
        p32(&mut b, 44, 4);
        p64(&mut b, 48, 3);
        p64(&mut b, 56, 2);
        p64(&mut b, 64, 6);
        b[73] = b'\n';
        b[74] = b' ';
        b[75] = b'\r';
        b[76] = b'\n';
        let desc = b"# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"ok.vmdk\"\n";
        b[512..512 + desc.len()].copy_from_slice(desc);
        p32(&mut b, 2 * 512, 4);
        p32(&mut b, 2 * 512 + 4, 5);
        p32(&mut b, 3 * 512, 4);
        p32(&mut b, 3 * 512 + 4, 5);
        p32(&mut b, 4 * 512, 6);
        p32(&mut b, 4 * 512 + 8, 134);
        b
    }

    fn compressed_vmdk11() -> Vec<u8> {
        // Compressed grains at sectors 6 (grain 0, lba 0) and
        // 20 (grain 2, lba 256), each a GrainMarker (lba u64,
        // compressed size u32) plus a real DEFLATE payload
        // inflating to one 64 KiB grain.
        let mut b = sparse_vmdk11();
        p32(&mut b, 8, 0b11 | (1 << 16));
        b[77..79].copy_from_slice(&1u16.to_le_bytes());
        p32(&mut b, 4 * 512 + 8, 20);
        let payload = deflate_zeros(65536);
        for (sector, lba) in [(6usize, 0u64), (20, 256)] {
            p64(&mut b, sector * 512, lba);
            p32(&mut b, sector * 512 + 8, payload.len() as u32);
            b[sector * 512 + 12..sector * 512 + 12 + payload.len()].copy_from_slice(&payload);
        }
        b
    }

    #[test]
    fn proof11_vmdk_compressed_grain_markers_walked() {
        let dir = dir11("vmdk");
        assert!(
            verified(&dir, "ok.vmdk", &compressed_vmdk11()),
            "valid compressed markers"
        );
        let cases: Vec<(&str, Vec<u8>)> = {
            let mut v: Vec<(&str, Vec<u8>)> = Vec::new();
            // Zeroed grain sectors: the proof10 fixture shape.
            // A compressed grain with no marker cannot inflate.
            let mut b = compressed_vmdk11();
            b[6 * 512..7 * 512].fill(0);
            b[20 * 512..21 * 512].fill(0);
            v.push(("zeroed.vmdk", b));
            let mut b = compressed_vmdk11();
            p64(&mut b, 20 * 512, 0); // grain 2 marker claims lba 0
            v.push(("wronglba.vmdk", b));
            let mut b = compressed_vmdk11();
            p64(&mut b, 6 * 512, 128); // grain 0 marker claims grain 1
            v.push(("swap.vmdk", b));
            let mut b = compressed_vmdk11();
            p32(&mut b, 6 * 512 + 8, 0); // size 0 is a metadata marker
            v.push(("size0.vmdk", b));
            let mut b = compressed_vmdk11();
            // Size runs the extent into the next grain at 20.
            p32(&mut b, 6 * 512 + 8, 14 * 512);
            v.push(("overlap.vmdk", b));
            let mut b = compressed_vmdk11();
            // Size past EOF (file is 262 sectors).
            p32(&mut b, 20 * 512 + 8, 300 * 512);
            v.push(("pasteof.vmdk", b));
            let mut b = compressed_vmdk11();
            // Larger than any deflate of one 64 KiB grain.
            p32(&mut b, 6 * 512 + 8, 4 * 128 * 512);
            v.push(("huge.vmdk", b));
            // Markers flag without compression: marker layout
            // is not walked, so it must not verify silently.
            let mut b = sparse_vmdk11();
            p32(&mut b, 8, 0b11 | (1 << 17));
            v.push(("markers.vmdk", b));
            v
        };
        for (name, bytes) in &cases {
            assert!(!verified(&dir, name, bytes), "{name} verified");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof17_vmdk_compressed_grain_payload_inflated() {
        // Grain is 128 sectors = 64 KiB. A marker naming the
        // right lba with a plausible size whose payload does
        // not inflate to exactly one grain is unreadable guest
        // data and must not verify; raw DEFLATE and the
        // zlib-wrapped form real writers emit both verify.
        let dir = dir11("inflate");
        let with_payload = |payload: &[u8]| {
            let mut b = compressed_vmdk11();
            for sector in [6usize, 20] {
                b[sector * 512 + 12..sector * 512 + 512].fill(0);
                p32(&mut b, sector * 512 + 8, payload.len() as u32);
                b[sector * 512 + 12..sector * 512 + 12 + payload.len()].copy_from_slice(payload);
            }
            b
        };
        assert!(
            verified(&dir, "raw.vmdk", &with_payload(&deflate_zeros(65536))),
            "raw deflate grain verifies"
        );
        assert!(
            verified(&dir, "zlib.vmdk", &with_payload(&zlib_zeros(65536))),
            "zlib grain verifies"
        );
        for (name, payload) in [
            ("garbage.vmdk", vec![0x5a; 100]),
            ("zeroed.vmdk", vec![0; 100]),
            ("short.vmdk", deflate_zeros(32768)),
            ("long.vmdk", deflate_zeros(65536 + 512)),
            ("truncated.vmdk", deflate_zeros(65536)[..200].to_vec()),
        ] {
            assert!(
                !verified(&dir, name, &with_payload(&payload)),
                "{name} verified"
            );
        }
        // Marker size longer than the stream: trailing bytes
        // inside the claimed compressed size are not padding a
        // reader skips, they are part of the claimed stream.
        let mut payload = deflate_zeros(65536);
        payload.extend_from_slice(&[0; 16]);
        assert!(
            !verified(&dir, "trailing.vmdk", &with_payload(&payload)),
            "trailing bytes in grain size verified"
        );
        // Corrupt zlib Adler-32.
        let mut payload = zlib_zeros(65536);
        *payload.last_mut().unwrap() ^= 0xff;
        assert!(
            !verified(&dir, "adler.vmdk", &with_payload(&payload)),
            "bad adler grain verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof11_vmdk_descriptor_extents_and_type_walked() {
        let dir = dir11("desc");
        assert!(verified(&dir, "ok.vmdk", &sparse_vmdk11()), "valid");
        // A second extent (any access) means this file alone
        // is not the whole disk the descriptor claims.
        for (name, desc) in [
            (
                "extra.vmdk",
                "# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"ok.vmdk\"\nRDONLY 1024 FLAT \"base-flat.vmdk\" 0\n",
            ),
            (
                "noaccess.vmdk",
                "# Disk DescriptorFile\nversion=1\nNOACCESS 1024 ZERO\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
            (
                "type.vmdk",
                "# Disk DescriptorFile\nversion=1\ncreateType=\"vmfs\"\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
            (
                "parent.vmdk",
                "# Disk DescriptorFile\nversion=1\nparentFileNameHint=\"base.vmdk\"\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
            (
                "flat.vmdk",
                "# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicFlat\"\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
        ] {
            let mut b = sparse_vmdk11();
            b[512..1024].fill(0);
            b[512..512 + desc.len()].copy_from_slice(desc.as_bytes());
            assert!(!verified(&dir, name, &b), "{name} verified");
        }
        // The sparse createTypes this layout can be.
        for (name, desc) in [
            (
                "mono.vmdk",
                "# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicSparse\"\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
            (
                "twogb.vmdk",
                "# Disk DescriptorFile\nversion=1\ncreateType=\"twoGbMaxExtentSparse\"\nRW 1024 SPARSE \"ok.vmdk\"\n",
            ),
        ] {
            let mut b = sparse_vmdk11();
            b[512..1024].fill(0);
            b[512..512 + desc.len()].copy_from_slice(desc.as_bytes());
            assert!(verified(&dir, name, &b), "{name} refused");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dynamic_vdi11() -> Vec<u8> {
        let mut b = vec![0u8; 8192 + 2 * 4096];
        p32(&mut b, 0x40, 0xBEDA_107F);
        p32(&mut b, 0x44, 0x0001_0001);
        p32(&mut b, 0x48, 0x190);
        p32(&mut b, 0x4C, 1);
        p32(&mut b, 0x154, 1024);
        p32(&mut b, 0x158, 8192);
        p32(&mut b, 0x168, 512);
        p64(&mut b, 0x170, 16 * 4096);
        p32(&mut b, 0x178, 4096);
        p32(&mut b, 0x180, 16);
        p32(&mut b, 0x184, 2);
        b[0x188] = 0x42;
        for i in 0..16 {
            p32(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32(&mut b, 1024, 1);
        p32(&mut b, 1028, 0xFFFF_FFFE);
        p32(&mut b, 1032, 0);
        b
    }

    #[test]
    fn proof11_vdi_geometry_and_description_walked() {
        let dir = dir11("vdi");
        assert!(verified(&dir, "ok.vdi", &dynamic_vdi11()), "valid");
        // Sane geometry for a 64 KiB disk: 2/2/32 * 512 = 64 KiB.
        let mut b = dynamic_vdi11();
        p32(&mut b, 0x15C, 2);
        p32(&mut b, 0x160, 2);
        p32(&mut b, 0x164, 32);
        assert!(verified(&dir, "geom.vdi", &b), "sane geometry refused");
        let cases: Vec<(&str, Vec<u8>)> = {
            let mut v: Vec<(&str, Vec<u8>)> = Vec::new();
            let mut b = dynamic_vdi11();
            p32(&mut b, 0x15C, 100); // cylinders only, heads/sectors zero
            v.push(("partial.vdi", b));
            let mut b = dynamic_vdi11();
            p32(&mut b, 0x15C, 16383);
            p32(&mut b, 0x160, 255);
            p32(&mut b, 0x164, 63); // geometry dwarfs the 64 KiB disk
            v.push(("huge.vdi", b));
            let mut b = dynamic_vdi11();
            p32(&mut b, 0x15C, 2);
            p32(&mut b, 0x160, 2);
            p32(&mut b, 0x164, 255); // sectors past CHS limit
            v.push(("sectors.vdi", b));
            let mut b = dynamic_vdi11();
            b[0x54] = 0x01; // control byte in the description field
            v.push(("descctl.vdi", b));
            let mut b = dynamic_vdi11();
            b[0x54..0x58].copy_from_slice(b"text");
            b[0x60] = b'x'; // text after the NUL terminator
            v.push(("descafter.vdi", b));
            v
        };
        for (name, bytes) in &cases {
            assert!(!verified(&dir, name, bytes), "{name} verified");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    const C: u64 = 65536;
    fn p32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn p64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn p16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
    /// clusters: 0 hdr 1 rc-table 2 rc-block 3 L1 4 snap-table 5 snap-L1 6.. data
    fn img(
        virtual_bytes: u64,
        l1_size: u32,
        snaps: u32,
        backing: Option<(&str, Option<&str>)>,
    ) -> Vec<u8> {
        let total = 10u64;
        let mut b = vec![0u8; (total * C) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32(&mut b, 4, 3);
        p32(&mut b, 20, 16);
        p64(&mut b, 24, virtual_bytes);
        p32(&mut b, 36, l1_size);
        p64(&mut b, 40, 3 * C);
        p64(&mut b, 48, C);
        p32(&mut b, 56, 1);
        p32(&mut b, 60, snaps);
        p64(&mut b, 64, if snaps > 0 { 4 * C } else { 0 });
        p32(&mut b, 96, 4);
        p32(&mut b, 100, 104);
        p64(&mut b, C as usize, 2 * C);
        for i in 0..total as usize {
            p16(&mut b, 2 * C as usize + i * 2, 1);
        }
        if snaps > 0 {
            let e = 4 * C as usize;
            p64(&mut b, e, 5 * C);
            p32(&mut b, e + 8, l1_size);
            p16(&mut b, e + 12, 2);
            p16(&mut b, e + 14, 4);
            p32(&mut b, e + 16, 1_700_000_000);
            b[e + 40..e + 42].copy_from_slice(b"s0");
            b[e + 42..e + 46].copy_from_slice(b"sn00");
        }
        if let Some((name, fmt)) = backing {
            p64(&mut b, 8, 512);
            p32(&mut b, 16, name.len() as u32);
            b[512..512 + name.len()].copy_from_slice(name.as_bytes());
            if let Some(fmt) = fmt {
                p32(&mut b, 104, 0xe279_2aca);
                p32(&mut b, 108, fmt.len() as u32);
                b[112..112 + fmt.len()].copy_from_slice(fmt.as_bytes());
                let next = 112 + fmt.len().div_ceil(8) * 8;
                p32(&mut b, next, 0);
                p32(&mut b, next + 4, 0);
            }
        }
        b
    }
    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn proof13_backing_format_enforced() {
        let dir = fixture_dir("proof13-backing");
        write(&dir, "base.qcow2", &img(1 << 28, 1, 0, None));
        // Declared format contradicts the actual backing image:
        // QEMU would open the qcow2 base as raw/vmdk or refuse
        // the unknown driver; the chain must not verify.
        for fmt in ["raw", "vmdk", "vdi", "parallels", "nonsense"] {
            let p = write(
                &dir,
                "ov.qcow2",
                &img(1 << 28, 1, 0, Some(("base.qcow2", Some(fmt)))),
            );
            assert!(
                validate_backing_chain(&p).is_err(),
                "backing_format={fmt} chain verified"
            );
        }
        let p = write(
            &dir,
            "ov.qcow2",
            &img(1 << 28, 1, 0, Some(("base.qcow2", Some("qcow2")))),
        );
        assert_eq!(
            validate_backing_chain(&p).unwrap().len(),
            2,
            "matching format"
        );
        // No backing_format: probing is a security-relevant
        // fallback QEMU warns/refuses on; inspect must say so.
        let p = write(
            &dir,
            "ov.qcow2",
            &img(1 << 28, 1, 0, Some(("base.qcow2", None))),
        );
        let got = inspect_image(&p);
        assert!(got.format_verified);
        assert!(
            got.warnings.iter().any(|w| w.contains("backing format")),
            "missing backing format silent: {:?}",
            got.warnings
        );
        // Unknown driver name warns at inspect time too.
        let p = write(
            &dir,
            "ov.qcow2",
            &img(1 << 28, 1, 0, Some(("base.qcow2", Some("nonsense")))),
        );
        let got = inspect_image(&p);
        assert!(
            got.warnings.iter().any(|w| w.contains("backing format")),
            "unknown backing format silent: {:?}",
            got.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof13_l1_l2_past_virtual_size_refused() {
        let dir = fixture_dir("proof13-l1l2");
        // Virtual size = one guest cluster. L1 has headroom
        // (size 2) but entry 1 names an L2 past the guest disk.
        let mut b = img(C, 2, 0, None);
        p64(&mut b, 3 * C as usize + 8, (1 << 63) | 6 * C);
        let p = write(&dir, "a.qcow2", &b);
        assert!(
            !inspect_image(&p).format_verified,
            "active L1 past virtual verified"
        );
        // Headroom with zero entries is legitimate.
        let p = write(&dir, "a.qcow2", &img(C, 2, 0, None));
        assert!(inspect_image(&p).format_verified, "zero headroom refused");
        // L2 entry 1 = guest offset C, past the virtual size.
        let mut b = img(C, 1, 0, None);
        p64(&mut b, 3 * C as usize, (1 << 63) | 6 * C);
        p64(&mut b, 6 * C as usize + 8, (1 << 63) | 7 * C);
        let p = write(&dir, "a.qcow2", &b);
        assert!(
            !inspect_image(&p).format_verified,
            "active L2 past virtual verified"
        );
        // Entry 0 (inside) allocated verifies.
        let mut b = img(C, 1, 0, None);
        p64(&mut b, 3 * C as usize, (1 << 63) | 6 * C);
        p64(&mut b, 6 * C as usize, (1 << 63) | 7 * C);
        let p = write(&dir, "a.qcow2", &b);
        assert!(inspect_image(&p).format_verified, "in-range L2 refused");
        // Snapshot L1/L2 past disk+vmstate (vmstate 0 here).
        let mut b = img(C, 2, 1, None);
        p64(&mut b, 5 * C as usize + 8, 6 * C);
        let p = write(&dir, "a.qcow2", &b);
        assert!(
            !inspect_image(&p).format_verified,
            "snapshot L1 past virtual verified"
        );
        let mut b = img(C, 1, 1, None);
        p64(&mut b, 5 * C as usize, 6 * C);
        p64(&mut b, 6 * C as usize + 8, 7 * C);
        let p = write(&dir, "a.qcow2", &b);
        assert!(
            !inspect_image(&p).format_verified,
            "snapshot L2 past virtual verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof13_bitmap_autoclear_clear_warns() {
        let dir = fixture_dir("proof13-bitmap");
        // Bitmap directory present, autoclear clear, no in-use
        // flag: dirty bits are still inconsistent by spec.
        let mut b = img(C, 1, 0, None);
        let d = 6 * C as usize; // directory
        p32(&mut b, d, 1);
        p32(&mut b, d + 4, 0);
        p64(&mut b, d + 8, 7 * C);
        p64(&mut b, d + 16, 65536);
        p16(&mut b, d + 24, 3);
        p16(&mut b, d + 26, 0);
        p32(&mut b, d + 28, 2);
        b[d + 32..d + 35].copy_from_slice(b"bm0");
        p64(&mut b, 7 * C as usize, 1); // all-zeroes entry
        p32(&mut b, 104, 0x2385_2875);
        p32(&mut b, 108, 24);
        p32(&mut b, 112, 1);
        p32(&mut b, 116, 0);
        p64(&mut b, 120, 40);
        p64(&mut b, 128, 6 * C);
        let got = inspect_image(&write(&dir, "a.qcow2", &b));
        assert!(got.format_verified, "bitmap image: {:?}", got.warnings);
        assert!(
            got.warnings.iter().any(|w| w.contains("autoclear")),
            "autoclear-clear silent: {:?}",
            got.warnings
        );
        // Autoclear set: no such warning.
        p64(&mut b, 88, 1);
        let got = inspect_image(&write(&dir, "a.qcow2", &b));
        assert!(got.format_verified);
        assert!(
            !got.warnings.iter().any(|w| w.contains("autoclear")),
            "{:?}",
            got.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof13_registry_overlay_aliasing_refused() {
        let dir = fixture_dir("proof13-alias");
        let image = |id: &str, path: PathBuf| VmImage {
            id: id.into(),
            name: id.into(),
            path,
            guest: GuestOs::Linux,
            created_unix: 1,
            notes: String::new(),
        };
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("a", dir.join("a.qcow2"))).unwrap();
        // Same file under a different spelling / second name.
        assert!(
            reg.add_image(image("b", dir.join("./a.qcow2"))).is_err(),
            "./ alias"
        );
        assert!(
            reg.add_image(image("b", dir.join("sub/../a.qcow2")))
                .is_err(),
            "../ alias"
        );
        reg.add_image(image("b", dir.join("b.qcow2"))).unwrap();
        let snap = |id: &str, kind: SnapshotKind, overlay: Option<PathBuf>| Snapshot {
            id: id.into(),
            image_id: "a".into(),
            name: id.into(),
            parent: None,
            kind,
            overlay_path: overlay,
            created_unix: 1,
            description: String::new(),
        };
        // Overlay pointing at its own base / another image.
        assert!(
            reg.add_snapshot(snap(
                "s1",
                SnapshotKind::ExternalOverlay,
                Some(dir.join("./a.qcow2"))
            ))
            .is_err(),
            "overlay == own base"
        );
        assert!(
            reg.add_snapshot(snap(
                "s1",
                SnapshotKind::ExternalOverlay,
                Some(dir.join("b.qcow2"))
            ))
            .is_err(),
            "overlay == other image"
        );
        // Internal snapshot carrying an overlay path.
        assert!(
            reg.add_snapshot(snap(
                "s1",
                SnapshotKind::Internal,
                Some(dir.join("ov.qcow2"))
            ))
            .is_err(),
            "internal with overlay"
        );
        reg.add_snapshot(snap(
            "s1",
            SnapshotKind::ExternalOverlay,
            Some(dir.join("ov.qcow2")),
        ))
        .unwrap();
        // Second snapshot sharing the same overlay file.
        assert!(
            reg.add_snapshot(snap(
                "s2",
                SnapshotKind::ExternalOverlay,
                Some(dir.join("./ov.qcow2"))
            ))
            .is_err(),
            "shared overlay"
        );
        // Image registration aliasing an existing overlay.
        assert!(
            reg.add_image(image("c", dir.join("ov.qcow2"))).is_err(),
            "image == overlay"
        );
        // Overlay create plan: dangling symlink dest and
        // overlay == (missing) base must refuse.
        let base = image("x", dir.join("missing.qcow2"));
        let self_ov = snap(
            "s9",
            SnapshotKind::ExternalOverlay,
            Some(dir.join("./missing.qcow2")),
        );
        assert!(
            plan_snapshot_create(&base, &self_ov, VmState::Stopped, "qemu-img").is_err(),
            "overlay plan onto own base"
        );
        #[cfg(unix)]
        {
            let dangling = dir.join("dangling.qcow2");
            std::os::unix::fs::symlink(dir.join("target.qcow2"), &dangling).unwrap();
            let ov = snap("s9", SnapshotKind::ExternalOverlay, Some(dangling));
            assert!(
                plan_snapshot_create(&base, &ov, VmState::Stopped, "qemu-img").is_err(),
                "overlay plan through dangling symlink"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof13_snapshot_list_strict() {
        let good = "Snapshot list:\nID TAG VM_SIZE DATE VM_CLOCK ICOUNT\n\
            1 clean 0 B 2026-12-16 04:00:00 00:00:00.000 --\n\
            2 big 1.2 GiB 2024-02-29 23:59:59 100:12:34.000 12345\n";
        assert_eq!(parse_qemu_snapshot_list(good).len(), 2, "real listing");
        for bad in [
            "1 clean 0 B 2026-02-30 04:00:00 00:00:00.000 --", // no such day
            "1 clean 0 B 2023-02-29 04:00:00 00:00:00.000 --", // not a leap year
            "1 clean 0 B 2026-13-01 04:00:00 00:00:00.000 --",
            "1 clean 0 B 2026-12-16 24:00:00 00:00:00.000 --",
            "1 clean 0 B 2026-12-16 04:00:60 00:00:00.000 --",
            "1 clean lots of bytes 2026-12-16 04:00:00 00:00:00.000 --",
            "1 clean -1 GiB 2026-12-16 04:00:00 00:00:00.000 --",
            "1 clean 1.2 XB 2026-12-16 04:00:00 00:00:00.000 --",
            "1 clean 0 B 2026-12-16 04:00:00 not-a-clock --",
            "1 clean 0 B 2026-12-16 04:00:00 00:99:00.000 --",
            "1 clean 0 B 2026-12-16 04:00:00 00:00:00.000 -- extra",
            "1 clean 0 B 2026-12-16 04:00:00 00:00:00.000 -5",
            "garbage line with a 2026-12-16 date in it somewhere ok",
        ] {
            assert!(
                parse_qemu_snapshot_list(bad).is_empty(),
                "forged row parsed: {bad}"
            );
        }
        assert_eq!(listing_date_unix("2026-02-30 00:00:00"), None);
        assert_eq!(listing_date_unix("2023-02-29 00:00:00"), None);
        assert!(listing_date_unix("2024-02-29 00:00:00").is_some());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    const C: u64 = 65536;
    fn p32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn p64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn p16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn img(backing: Option<(&str, Option<&str>)>) -> Vec<u8> {
        let total = 10u64;
        let mut b = vec![0u8; (total * C) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32(&mut b, 4, 3);
        p32(&mut b, 20, 16);
        p64(&mut b, 24, 1 << 28);
        p32(&mut b, 36, 1);
        p64(&mut b, 40, 3 * C);
        p64(&mut b, 48, C);
        p32(&mut b, 56, 1);
        p32(&mut b, 96, 4);
        p32(&mut b, 100, 104);
        p64(&mut b, C as usize, 2 * C);
        for i in 0..total as usize {
            p16(&mut b, 2 * C as usize + i * 2, 1);
        }
        if let Some((name, fmt)) = backing {
            p64(&mut b, 8, 512);
            p32(&mut b, 16, name.len() as u32);
            b[512..512 + name.len()].copy_from_slice(name.as_bytes());
            if let Some(fmt) = fmt {
                p32(&mut b, 104, 0xe279_2aca);
                p32(&mut b, 108, fmt.len() as u32);
                b[112..112 + fmt.len()].copy_from_slice(fmt.as_bytes());
                let next = 112 + fmt.len().div_ceil(8) * 8;
                p32(&mut b, next, 0);
                p32(&mut b, next + 4, 0);
            }
        }
        b
    }
    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn proof14_missing_backing_format_chain_refused() {
        // No backing-format extension: QEMU would have to probe
        // the backing format, the exact fallback modern QEMU
        // refuses for security. A warning on inspect is not a
        // chain verdict; the chain must refuse, with the remedy.
        let dir = fixture_dir("proof14-no-fmt");
        write(&dir, "base.qcow2", &img(None));
        let p = write(&dir, "ov.qcow2", &img(Some(("base.qcow2", None))));
        let err = validate_backing_chain(&p).unwrap_err();
        assert!(err.contains("backing format"), "{err}");
        let p = write(&dir, "ov.qcow2", &img(Some(("base.qcow2", Some("qcow2")))));
        assert_eq!(validate_backing_chain(&p).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof14_raw_backing_foreign_magic_or_short_refused() {
        // Declared raw backing under an unknown extension: a
        // qcow2-magic forgery or a non-sector size must not pass
        // as raw just because the extension declares nothing.
        let dir = fixture_dir("proof14-raw-backing");
        let mut magic = vec![0u8; 512];
        magic[0..4].copy_from_slice(b"QFI\xfb");
        write(&dir, "base.bin", &magic);
        let p = write(&dir, "ov.qcow2", &img(Some(("base.bin", Some("raw")))));
        assert!(
            validate_backing_chain(&p).is_err(),
            "qcow2 magic as raw backing"
        );
        write(&dir, "base.bin", &vec![0u8; 100]);
        assert!(
            validate_backing_chain(&p).is_err(),
            "non-sector raw backing"
        );
        // Plain sector-multiple raw still chains.
        write(&dir, "base.bin", &vec![0u8; 512]);
        assert_eq!(validate_backing_chain(&p).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof14_unknown_extension_inspect_signals_unverified() {
        let dir = fixture_dir("proof14-unknown-ext");
        let plain = write(&dir, "disk.bin", &vec![0u8; 512]);
        let got = inspect_image(&plain);
        assert!(!got.format_verified);
        assert!(
            got.warnings.iter().any(|w| w.contains("unverified")),
            "unknown extension silent: {:?}",
            got.warnings
        );
        let mut magic = vec![0u8; 512];
        magic[0..4].copy_from_slice(b"QFI\xfb");
        let forged = write(&dir, "forged.bin", &magic);
        let got = inspect_image(&forged);
        assert!(
            got.warnings.iter().any(|w| w.contains("does not parse")),
            "foreign magic under unknown extension silent: {:?}",
            got.warnings
        );
        let short = write(&dir, "short.bin", &vec![0u8; 100]);
        let got = inspect_image(&short);
        assert!(
            got.warnings.iter().any(|w| w.contains("does not parse")),
            "non-sector unknown extension silent: {:?}",
            got.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;
    const C: u64 = 65536;
    fn p32be(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn p64be(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn p16be(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn p32le(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64le(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn qcow2() -> Vec<u8> {
        let mut b = vec![0u8; (10 * C) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32be(&mut b, 4, 3);
        p32be(&mut b, 20, 16);
        p64be(&mut b, 24, 1 << 28);
        p32be(&mut b, 36, 1);
        p64be(&mut b, 40, 3 * C);
        p64be(&mut b, 48, C);
        p32be(&mut b, 56, 1);
        p32be(&mut b, 96, 4);
        p32be(&mut b, 100, 104);
        p64be(&mut b, C as usize, 2 * C);
        for i in 0..10 {
            p16be(&mut b, 2 * C as usize + i * 2, 1);
        }
        b
    }
    fn vdi() -> Vec<u8> {
        let mut b = vec![0u8; 8192 + 2 * 4096];
        p32le(&mut b, 0x40, 0xBEDA_107F);
        p32le(&mut b, 0x44, 0x0001_0001);
        p32le(&mut b, 0x48, 0x190);
        p32le(&mut b, 0x4C, 1);
        p32le(&mut b, 0x154, 1024);
        p32le(&mut b, 0x158, 8192);
        p32le(&mut b, 0x168, 512);
        p64le(&mut b, 0x170, 16 * 4096);
        p32le(&mut b, 0x178, 4096);
        p32le(&mut b, 0x180, 16);
        p32le(&mut b, 0x184, 2);
        b[0x188] = 0x42;
        for i in 0..16 {
            p32le(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32le(&mut b, 1024, 1);
        p32le(&mut b, 1028, 0xFFFF_FFFE);
        p32le(&mut b, 1032, 0);
        b
    }
    fn vmdk() -> Vec<u8> {
        let mut b = vec![0u8; 262 * 512];
        b[0..4].copy_from_slice(b"KDMV");
        p32le(&mut b, 4, 1);
        p32le(&mut b, 8, 0b11);
        p64le(&mut b, 12, 1024);
        p64le(&mut b, 20, 128);
        p64le(&mut b, 28, 1);
        p64le(&mut b, 36, 1);
        p32le(&mut b, 44, 4);
        p64le(&mut b, 48, 3);
        p64le(&mut b, 56, 2);
        p64le(&mut b, 64, 6);
        b[73] = b'\n';
        b[74] = b' ';
        b[75] = b'\r';
        b[76] = b'\n';
        let desc = b"# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\nRW 1024 SPARSE \"ok.vmdk\"\n";
        b[512..512 + desc.len()].copy_from_slice(desc);
        p32le(&mut b, 2 * 512, 4);
        p32le(&mut b, 2 * 512 + 4, 5);
        p32le(&mut b, 3 * 512, 4);
        p32le(&mut b, 3 * 512 + 4, 5);
        p32le(&mut b, 4 * 512, 6);
        p32le(&mut b, 4 * 512 + 8, 134);
        b
    }
    fn image(path: PathBuf) -> VmImage {
        VmImage {
            id: "x".into(),
            name: "x".into(),
            path,
            guest: GuestOs::Linux,
            created_unix: 1,
            notes: String::new(),
        }
    }
    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
    fn verified(dir: &Path, name: &str, bytes: &[u8]) -> bool {
        inspect_image(&write(dir, name, bytes)).format_verified
    }

    #[test]
    fn proof15_clone_convert_format_pinned() {
        let dir = fixture_dir("proof15-clone");
        let q = write(&dir, "a.qcow2", &qcow2());
        let plan = plan_clone_image(
            &image(q.clone()),
            &dir.join("c.qcow2"),
            VmState::Stopped,
            "qemu-img",
        )
        .unwrap();
        assert_eq!(
            plan.argv.as_ref().unwrap()[1..6],
            ["convert", "-f", "qcow2", "-O", "qcow2"],
            "clone must pin source format, not probe: {:?}",
            plan.argv
        );
        // Raw source: pin raw (a raw file carrying qcow2 magic must
        // never be probed as qcow2) and say it is unverified.
        let r = write(&dir, "a.raw", &vec![0u8; 1024 * 1024]);
        let plan = plan_clone_image(
            &image(r),
            &dir.join("c2.qcow2"),
            VmState::Stopped,
            "qemu-img",
        )
        .unwrap();
        assert_eq!(
            plan.argv.as_ref().unwrap()[1..6],
            ["convert", "-f", "raw", "-O", "qcow2"]
        );
        assert!(
            plan.warnings.iter().any(|w| w.contains("unverified")),
            "{:?}",
            plan.warnings
        );
        // VDI source pins vdi.
        let v = write(&dir, "a.vdi", &vdi());
        let plan = plan_clone_image(
            &image(v),
            &dir.join("c3.qcow2"),
            VmState::Stopped,
            "qemu-img",
        )
        .unwrap();
        assert_eq!(plan.argv.as_ref().unwrap()[3], "vdi");
        // Corrupt / missing / unknown-format sources do not plan.
        let bad = write(&dir, "bad.qcow2", b"not a disk at all........");
        assert!(
            plan_clone_image(
                &image(bad),
                &dir.join("c4.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "corrupt source planned"
        );
        assert!(
            plan_clone_image(
                &image(dir.join("gone.qcow2")),
                &dir.join("c5.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "missing source planned"
        );
        let unk = write(&dir, "a.bin", &vec![0u8; 512]);
        assert!(
            plan_clone_image(
                &image(unk),
                &dir.join("c6.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "unknown-format source planned"
        );
        let mut magic = vec![0u8; 512];
        magic[0..4].copy_from_slice(b"QFI\xfb");
        let sneaky = write(&dir, "sneaky.raw", &magic);
        assert!(
            plan_clone_image(
                &image(sneaky),
                &dir.join("c7.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "foreign-magic raw planned"
        );
        // Mislabelled / relative destinations do not plan.
        assert!(
            plan_clone_image(
                &image(q.clone()),
                &dir.join("c.raw"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "qcow2 output named .raw planned"
        );
        assert!(
            plan_clone_image(
                &image(q.clone()),
                Path::new("rel.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "relative dest planned"
        );
        // Spawn gate: unpinned convert, wrong pin, mislabelled dest.
        let hostile = |argv: Vec<String>| ImagePlan {
            argv: Some(argv),
            steps: vec![],
            warnings: vec![],
        };
        let prog_path = write(&dir, "qemu-img", b"#!/bin/sh\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&prog_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let prog = prog_path.display().to_string();
        assert!(
            image_command_plan(&hostile(vec![
                prog.clone(),
                "convert".into(),
                "-O".into(),
                "qcow2".into(),
                q.display().to_string(),
                dir.join("g.qcow2").display().to_string()
            ]))
            .is_err(),
            "unpinned convert passed gate"
        );
        assert!(
            image_command_plan(&hostile(vec![
                prog.clone(),
                "convert".into(),
                "-f".into(),
                "raw".into(),
                "-O".into(),
                "qcow2".into(),
                q.display().to_string(),
                dir.join("g.qcow2").display().to_string()
            ]))
            .is_err(),
            "raw pin on qcow2 source passed gate"
        );
        assert!(
            image_command_plan(&hostile(vec![
                prog.clone(),
                "convert".into(),
                "-f".into(),
                "qcow2".into(),
                "-O".into(),
                "qcow2".into(),
                q.display().to_string(),
                dir.join("g.raw").display().to_string()
            ]))
            .is_err(),
            "mislabelled dest passed gate"
        );
        assert!(
            image_command_plan(&hostile(vec![
                prog,
                "convert".into(),
                "-f".into(),
                "qcow2".into(),
                "-O".into(),
                "qcow2".into(),
                q.display().to_string(),
                dir.join("g.qcow2").display().to_string()
            ]))
            .is_ok(),
            "pinned convert refused at gate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof15_overlay_resize_snapshot_format_pinned() {
        let dir = fixture_dir("proof15-overlay");
        let snap = |kind: SnapshotKind, overlay: Option<PathBuf>| Snapshot {
            id: "s".into(),
            image_id: "x".into(),
            name: "s1".into(),
            parent: None,
            kind,
            overlay_path: overlay,
            created_unix: 1,
            description: String::new(),
        };
        // Overlay over a raw base must pin -F raw, not qcow2.
        let r = write(&dir, "base.raw", &vec![0u8; 1024 * 1024]);
        let plan = plan_snapshot_create(
            &image(r.clone()),
            &snap(SnapshotKind::ExternalOverlay, Some(dir.join("ov.qcow2"))),
            VmState::Stopped,
            "qemu-img",
        )
        .unwrap();
        let argv = plan.argv.unwrap();
        assert_eq!(
            argv[argv.len() - 2],
            "raw",
            "overlay backing format not pinned to base: {argv:?}"
        );
        // Corrupt base does not plan an overlay.
        let bad = write(&dir, "bad.qcow2", b"not a disk at all........");
        assert!(
            plan_snapshot_create(
                &image(bad),
                &snap(SnapshotKind::ExternalOverlay, Some(dir.join("ov2.qcow2"))),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "overlay over corrupt base planned"
        );
        // Gate: -F qcow2 over the raw base refuses.
        let hostile = ImagePlan {
            argv: Some(vec![
                "/usr/bin/qemu-img".into(),
                "create".into(),
                "-f".into(),
                "qcow2".into(),
                "-b".into(),
                r.display().to_string(),
                "-F".into(),
                "qcow2".into(),
                dir.join("ov3.qcow2").display().to_string(),
            ]),
            steps: vec![],
            warnings: vec![],
        };
        assert!(
            image_command_plan(&hostile).is_err(),
            "wrong -F passed gate"
        );
        // Resize pins -f qcow2 in plan and gate.
        let q = write(&dir, "a.qcow2", &qcow2());
        let plan = plan_resize_image(&image(q.clone()), 1, VmState::Stopped, "qemu-img").unwrap();
        assert_eq!(
            plan.argv.as_ref().unwrap()[1..4],
            ["resize", "-f", "qcow2"],
            "{:?}",
            plan.argv
        );
        let hostile = ImagePlan {
            argv: Some(vec![
                "/usr/bin/qemu-img".into(),
                "resize".into(),
                q.display().to_string(),
                "1G".into(),
            ]),
            steps: vec![],
            warnings: vec![],
        };
        assert!(
            image_command_plan(&hostile).is_err(),
            "unpinned resize passed gate"
        );
        // Internal snapshot is qcow2-only: raw refuses in plan+gate.
        assert!(
            plan_snapshot_create(
                &image(r.clone()),
                &snap(SnapshotKind::Internal, None),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "internal snapshot on raw planned"
        );
        let hostile = ImagePlan {
            argv: Some(vec![
                "/usr/bin/qemu-img".into(),
                "snapshot".into(),
                "-c".into(),
                "s1".into(),
                r.display().to_string(),
            ]),
            steps: vec![],
            warnings: vec![],
        };
        assert!(
            image_command_plan(&hostile).is_err(),
            "snapshot on raw passed gate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof15_vdi_vmdk_contents_walked() {
        let dir = fixture_dir("proof15-contents");
        assert!(verified(&dir, "ok.vdi", &vdi()), "valid VDI");
        assert!(verified(&dir, "ok.vmdk", &vmdk()), "valid VMDK");
        // VDI: nonzero padding between block map and data, and
        // appended trailing junk past the allocated extent.
        let mut b = vdi();
        b[4096] = 0xFF;
        assert!(!verified(&dir, "gap.vdi", &b), "VDI gap junk verified");
        let mut b = vdi();
        b.extend_from_slice(&[0xFF; 512]);
        assert!(
            !verified(&dir, "trail.vdi", &b),
            "VDI trailing junk verified"
        );
        // VMDK: nonzero header pad, delta parentCID, duplicate
        // descriptor keys, extent-line junk, trailing junk.
        let mut b = vmdk();
        b[200] = 0xFF;
        assert!(!verified(&dir, "pad.vmdk", &b), "VMDK header pad verified");
        for (name, desc) in [
            ("parent.vmdk", "# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=12345678\nRW 1024 SPARSE \"ok.vmdk\"\n"),
            ("dupver.vmdk", "# Disk DescriptorFile\nversion=1\nversion=1\nRW 1024 SPARSE \"ok.vmdk\"\n"),
            ("duptype.vmdk", "# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicSparse\"\ncreateType=\"monolithicSparse\"\nRW 1024 SPARSE \"ok.vmdk\"\n"),
            ("badver.vmdk", "# Disk DescriptorFile\nversion=99\nRW 1024 SPARSE \"ok.vmdk\"\n"),
            ("extjunk.vmdk", "# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"ok.vmdk\" 7 junk\n"),
            ("extoff.vmdk", "# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"ok.vmdk\" 7\n"),
        ] {
            let mut b = vmdk();
            b[512..1024].fill(0);
            b[512..512 + desc.len()].copy_from_slice(desc.as_bytes());
            assert!(!verified(&dir, name, &b), "{name} verified");
        }
        let mut b = vmdk();
        b.extend_from_slice(&[0xFF; 512]);
        assert!(
            !verified(&dir, "trail.vmdk", &b),
            "VMDK trailing junk verified"
        );
        // A quoted extent name containing spaces is a real
        // file name, not extent-line junk.
        let desc = "# Disk DescriptorFile\nversion=1\nRW 1024 SPARSE \"my disk.vmdk\" 0\n";
        let mut b = vmdk();
        b[512..1024].fill(0);
        b[512..512 + desc.len()].copy_from_slice(desc.as_bytes());
        assert!(
            verified(&dir, "spaced.vmdk", &b),
            "spaced extent name refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;

    #[test]
    fn proof23_snapshot_sentinel_id_is_refused() {
        // Seeded: a snapshot id of "-" (the store format's
        // no-parent sentinel) or "" registered and saved fine;
        // a child of "-" serialized parent=- and reloaded as a
        // root, silently reparenting the tree.
        let mut reg = VmImageRegistry::default();
        reg.add_image(VmImage {
            id: "win".into(),
            name: "win".into(),
            path: PathBuf::from("/tmp/win.qcow2"),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        })
        .unwrap();
        for id in ["", "-", "bad\u{7}id"] {
            let err = reg
                .add_snapshot(Snapshot {
                    id: id.into(),
                    image_id: "win".into(),
                    name: "clean".into(),
                    parent: None,
                    kind: SnapshotKind::Internal,
                    overlay_path: None,
                    created_unix: 1_700_000_100,
                    description: String::new(),
                })
                .unwrap_err();
            assert!(err.contains("snapshot id"), "{id:?}: {err}");
        }
        // A normal id still registers.
        reg.add_snapshot(Snapshot {
            id: "snap-1".into(),
            image_id: "win".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        })
        .unwrap();
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn image(id: &str, path: PathBuf) -> VmImage {
        VmImage {
            id: id.into(),
            name: "Windows".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }

    fn snap(image_id: &str, kind: SnapshotKind, overlay: Option<PathBuf>) -> Snapshot {
        Snapshot {
            id: "s1".into(),
            image_id: image_id.into(),
            name: "clean".into(),
            parent: None,
            kind,
            overlay_path: overlay,
            created_unix: 1_700_000_100,
            description: String::new(),
        }
    }

    #[test]
    fn proof28_add_image_hostile_fields_refused() {
        // Seeded: add_image checked only a non-empty id, so a
        // hand-edited registry (parse -> add_image) loaded
        // control-bearing ids/names, relative/control paths,
        // and impossible creation times as a clean registry
        // (skipped == 0), and later plans trusted them.
        let dir = fixture_dir("proof28-add-image");
        let good = image("win", dir.join("win.qcow2"));
        let mut variants: Vec<VmImage> = Vec::new();
        for id in ["-", "bad\u{7}id", " win", "win "] {
            variants.push(VmImage {
                id: id.into(),
                ..good.clone()
            });
        }
        variants.push(VmImage {
            id: "x".repeat(129),
            ..good.clone()
        });
        variants.push(VmImage {
            name: String::new(),
            ..good.clone()
        });
        variants.push(VmImage {
            name: "   ".into(),
            ..good.clone()
        });
        variants.push(VmImage {
            name: "bad\u{1b}[2J".into(),
            ..good.clone()
        });
        variants.push(VmImage {
            path: PathBuf::from("relative/win.qcow2"),
            ..good.clone()
        });
        variants.push(VmImage {
            path: PathBuf::new(),
            ..good.clone()
        });
        variants.push(VmImage {
            path: dir.join("bad\u{7}.qcow2"),
            ..good.clone()
        });
        variants.push(VmImage {
            created_unix: -1,
            ..good.clone()
        });
        variants.push(VmImage {
            created_unix: i64::from(u32::MAX) + 1,
            ..good.clone()
        });
        for variant in variants {
            let mut reg = VmImageRegistry::new();
            assert!(
                reg.add_image(variant.clone()).is_err(),
                "hostile image registered: {variant:?}"
            );
            assert!(reg.images().is_empty());
        }
        let mut reg = VmImageRegistry::new();
        reg.add_image(good).unwrap();
        // The same fields arriving through registry text are
        // counted skipped, never silently loaded.
        let text = "# crabby-compat vm images v1\n\
            I\twin\tWindows\trelative/win.qcow2\twindows\t1700000000\t\n";
        let (parsed, skipped) = VmImageRegistry::parse(text);
        assert!(
            parsed.images().is_empty() && skipped == 1,
            "skipped={skipped}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof28_add_snapshot_overlay_and_created_refused() {
        // Seeded: an external overlay could be relative or
        // control-bearing and created_unix unbounded, so
        // revert/delete steps named a cwd-relative file to
        // discard/delete.
        let dir = fixture_dir("proof28-add-snap");
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("win.qcow2"))).unwrap();
        for overlay in [
            PathBuf::from("relative/ov.qcow2"),
            dir.join("bad\u{7}.qcow2"),
        ] {
            assert!(
                reg.add_snapshot(snap("win", SnapshotKind::ExternalOverlay, Some(overlay)))
                    .is_err(),
                "hostile overlay registered"
            );
        }
        for created in [-1, i64::from(u32::MAX) + 1] {
            let mut s = snap("win", SnapshotKind::Internal, None);
            s.created_unix = created;
            assert!(reg.add_snapshot(s).is_err(), "created {created} registered");
        }
        reg.add_snapshot(snap(
            "win",
            SnapshotKind::ExternalOverlay,
            Some(dir.join("ov.qcow2")),
        ))
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof28_snapshot_create_image_mismatch_refused() {
        // Seeded: plan_snapshot_create never checked
        // snapshot.image_id against image.id, so a snapshot
        // registered to one image planned an internal tag /
        // overlay on a different base.
        let dir = fixture_dir("proof28-create-mismatch");
        std::fs::write(dir.join("base.raw"), vec![0u8; 512]).unwrap();
        let base = image("win", dir.join("base.raw"));
        let external = snap(
            "other",
            SnapshotKind::ExternalOverlay,
            Some(dir.join("ov.qcow2")),
        );
        assert!(
            plan_snapshot_create(&base, &external, VmState::Stopped, "qemu-img").is_err(),
            "overlay planned on mismatched base"
        );
        let internal = snap("other", SnapshotKind::Internal, None);
        assert!(
            plan_snapshot_create(&base, &internal, VmState::Stopped, "qemu-img").is_err(),
            "internal snapshot planned on mismatched image"
        );
        // Matching id still plans (raw base, external overlay).
        let matching = snap(
            "win",
            SnapshotKind::ExternalOverlay,
            Some(dir.join("ov.qcow2")),
        );
        assert!(plan_snapshot_create(&base, &matching, VmState::Stopped, "qemu-img").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof28_external_revert_delete_recheck_overlay() {
        // Seeded: external revert/delete returned an Ok plan
        // naming the overlay to discard/delete without
        // rechecking it: missing, symlinked, or hardlinked
        // onto the base all planned ready.
        let dir = fixture_dir("proof28-ext-recheck");
        std::fs::write(dir.join("win.raw"), vec![0u8; 512]).unwrap();
        let overlay = dir.join("ov.qcow2");
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("win.raw"))).unwrap();
        reg.add_snapshot(snap(
            "win",
            SnapshotKind::ExternalOverlay,
            Some(overlay.clone()),
        ))
        .unwrap();
        // Missing overlay.
        assert!(plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
        assert!(plan_snapshot_delete(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
        // Symlinked overlay.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("win.raw"), &overlay).unwrap();
            assert!(plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
            assert!(plan_snapshot_delete(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
            std::fs::remove_file(&overlay).unwrap();
            // Hardlink onto the base: deleting the "overlay"
            // would delete the base's only other name.
            std::fs::hard_link(dir.join("win.raw"), &overlay).unwrap();
            assert!(plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
            assert!(plan_snapshot_delete(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
            std::fs::remove_file(&overlay).unwrap();
        }
        // Real overlay file: plans again.
        std::fs::write(&overlay, vec![0u8; 512]).unwrap();
        assert!(plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_ok());
        assert!(plan_snapshot_delete(&reg, "s1", VmState::Stopped, "qemu-img").is_ok());
        // Base gone: revert would boot from nothing.
        std::fs::remove_file(dir.join("win.raw")).unwrap();
        assert!(plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof28_parse_image_size_bare_i_refused() {
        // Seeded: "20i" parsed as 20 bytes and "20Ki" as
        // 20 KiB -- the i of iB was stripped with no B and
        // (for "20i") no unit at all, silently shrinking a
        // disk size by orders of magnitude.
        for bad in ["20i", "20Ki", "20ki", "20IB", "20iBB"] {
            assert!(parse_image_size(bad).is_err(), "{bad:?} parsed");
        }
        assert_eq!(parse_image_size("20").unwrap(), 20);
        assert_eq!(parse_image_size("20B").unwrap(), 20);
        assert_eq!(parse_image_size("20G").unwrap(), 20 << 30);
        assert_eq!(parse_image_size("20GB").unwrap(), 20 << 30);
        assert_eq!(parse_image_size("20GiB").unwrap(), 20 << 30);
        assert_eq!(parse_image_size("20gib").unwrap(), 20 << 30);
    }

    #[test]
    fn proof28_snapshot_list_forged_fields_refused() {
        // Seeded: rows qemu-img cannot print parsed as real
        // snapshots -- pre-2000 / post-u32-epoch dates (the
        // qcow2 table walk refuses both), an icount past
        // u64, an oversized id, a VM clock past any u64-ns
        // clock, and an unscaled VM_SIZE magnitude.
        let long_id = "x".repeat(129);
        for bad in [
            "1 clean 0 B 1999-12-31 23:59:59 00:00:00.000 --".to_string(),
            "1 clean 0 B 2107-01-01 00:00:00 00:00:00.000 --".to_string(),
            "1 clean 0 B 2026-12-16 04:00:00 00:00:00.000 99999999999999999999999".to_string(),
            format!("{long_id} clean 0 B 2026-12-16 04:00:00 00:00:00.000 --"),
            "1 clean 0 B 2026-12-16 04:00:00 99999999:00:00.000 --".to_string(),
            "1 clean 999999999999999999999 EiB 2026-12-16 04:00:00 00:00:00.000 --".to_string(),
        ] {
            assert!(
                parse_qemu_snapshot_list(&bad).is_empty(),
                "forged row parsed: {bad}"
            );
        }
        let good = "1 clean 0 B 2026-12-16 04:00:00 00:00:00.000 --";
        assert_eq!(parse_qemu_snapshot_list(good).len(), 1);
    }

    #[test]
    fn proof28_reconcile_duplicate_id_and_control_row_skipped() {
        // Seeded: reconcile checked duplicate tags but not
        // duplicate qemu ids, and a directly constructed row
        // with control bytes in id/vm_size/vm_clock was merged
        // into the registry description verbatim.
        let dir = fixture_dir("proof28-reconcile");
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("win.qcow2"))).unwrap();
        let row = |id: &str, tag: &str| ParsedSnapshot {
            id: id.into(),
            tag: tag.into(),
            vm_size: "0 B".into(),
            date: "2026-12-16 04:00:00".into(),
            vm_clock: "00:00:00.000".into(),
        };
        let report =
            reconcile_internal_snapshots(&mut reg, "win", &[row("1", "first"), row("1", "second")])
                .unwrap();
        assert_eq!(report.added, ["first"], "{report:?}");
        assert_eq!(report.skipped.len(), 1, "{report:?}");
        let mut hostile = row("2", "third");
        hostile.vm_clock = "00:00:00.000\u{1b}[2J".into();
        let report = reconcile_internal_snapshots(&mut reg, "win", &[hostile]).unwrap();
        assert!(
            report.added.is_empty() && report.skipped.len() == 1,
            "{report:?}"
        );
        assert_eq!(reg.snapshots().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof28_register_whitespace_name_and_bad_clock_refused() {
        // Seeded: a whitespace-only name registered (slug
        // fallback "image") and a negative now_unix was
        // stored as the creation time.
        let dir = fixture_dir("proof28-register");
        std::fs::write(dir.join("disk.raw"), vec![0u8; 512]).unwrap();
        let mut reg = VmImageRegistry::new();
        assert!(
            register_image_path(&mut reg, &dir.join("disk.raw"), "   ", GuestOs::Linux, 1).is_err(),
            "whitespace name registered"
        );
        assert!(
            register_image_path(&mut reg, &dir.join("disk.raw"), "Disk", GuestOs::Linux, -1)
                .is_err(),
            "negative creation time registered"
        );
        assert!(reg.images().is_empty());
        assert!(
            register_image_path(&mut reg, &dir.join("disk.raw"), "Disk", GuestOs::Linux, 1).is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    fn image(id: &str, path: PathBuf) -> VmImage {
        VmImage {
            id: id.into(),
            name: "Windows".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }
    fn snap(id: &str) -> Snapshot {
        Snapshot {
            id: id.into(),
            image_id: "win".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        }
    }

    #[test]
    fn proof30_snapshot_id_and_text_fields_refused() {
        let dir = fixture_dir("proof30-fields");
        for id in [" s1", "s1 ", "s\u{202e}1", "s\u{200b}1", "s\u{feff}1"] {
            assert!(!valid_snapshot_id(id), "hostile id accepted: {id:?}");
            let mut reg = VmImageRegistry::new();
            reg.add_image(image("win", dir.join("win.qcow2"))).unwrap();
            assert!(reg.add_snapshot(snap(id)).is_err(), "id {id:?} registered");
        }
        // Image name/notes and snapshot description: format-spoof
        // and raw ESC must not load as clean registry text.
        for (name, notes) in [
            ("Win\u{202e}dows".to_string(), String::new()),
            ("x".repeat(257), String::new()),
            ("Windows".to_string(), "note\u{1b}[2J".to_string()),
            ("Windows".to_string(), "note\u{202e}spoof".to_string()),
        ] {
            let mut reg = VmImageRegistry::new();
            let mut img = image("win", dir.join("win.qcow2"));
            img.name = name;
            img.notes = notes;
            assert!(reg.add_image(img).is_err(), "hostile image text registered");
        }
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("win.qcow2"))).unwrap();
        let mut s = snap("s1");
        s.description = "desc\u{1b}[2J".into();
        assert!(
            reg.add_snapshot(s).is_err(),
            "hostile description registered"
        );
        // Root / parent-only paths name no image file.
        for path in [PathBuf::from("/"), dir.join("..")] {
            let mut reg = VmImageRegistry::new();
            assert!(
                reg.add_image(image("win", path)).is_err(),
                "pathless image registered"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof30_parse_strict_escapes_and_created() {
        // Unknown escapes were silently dropped by unesc (\q -> q,
        // trailing \ kept), rewriting ids/names/paths; non-canonical
        // created values (+n, leading zeros) loaded as clean.
        for text in [
            "I\twin\tWin\\qdows\t/abs/win.qcow2\twindows\t1700000000\t\n",
            "I\twin\tWindows\t/abs/win.qcow2\\\twindows\t1700000000\t\n",
            "I\twin\tWindows\t/abs/win.qcow2\twindows\t+1700000000\t\n",
            "I\twin\tWindows\t/abs/win.qcow2\twindows\t01700000000\t\n",
        ] {
            let (reg, skipped) = VmImageRegistry::parse(text);
            assert!(
                reg.images().is_empty() && skipped == 1,
                "forged line loaded: {text:?} skipped={skipped}"
            );
        }
        let (reg, skipped) = VmImageRegistry::parse(
            "I\twin\tWindows\t/abs/win.qcow2\twindows\t1700000000\tnote\\nline\n",
        );
        assert_eq!(skipped, 0);
        assert_eq!(reg.images()[0].notes, "note\nline");
    }

    #[test]
    fn proof30_snapshot_chronology_refused() {
        let dir = fixture_dir("proof30-chronology");
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("win.qcow2"))).unwrap();
        let mut early = snap("s1");
        early.created_unix = 1_699_999_999; // before its image
        assert!(
            reg.add_snapshot(early).is_err(),
            "snapshot predating image registered"
        );
        reg.add_snapshot(snap("s1")).unwrap();
        let mut child = snap("s2");
        child.name = "child".into();
        child.parent = Some("s1".into());
        child.created_unix = 1_700_000_050; // before parent s1
        assert!(
            reg.add_snapshot(child).is_err(),
            "child predating parent registered"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof30_orphaned_symlink_flagged() {
        let dir = fixture_dir("proof30-orphan-link");
        std::fs::write(dir.join("real.raw"), vec![0u8; 512]).unwrap();
        std::os::unix::fs::symlink(dir.join("real.raw"), dir.join("link.raw")).unwrap();
        let mut reg = VmImageRegistry::new();
        reg.add_image(image("win", dir.join("link.raw"))).unwrap();
        let orphans = reg.orphaned_entries();
        assert_eq!(
            orphans.len(),
            1,
            "symlinked image reported present: {orphans:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof30b_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    const C: u64 = 65536;
    fn p32be(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn p64be(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn p32le(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64le(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn qcow2() -> Vec<u8> {
        let mut b = vec![0u8; (10 * C) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32be(&mut b, 4, 3);
        p32be(&mut b, 20, 16);
        p64be(&mut b, 24, 1 << 28);
        p32be(&mut b, 36, 1);
        p64be(&mut b, 40, 3 * C);
        p64be(&mut b, 48, C);
        p32be(&mut b, 56, 1);
        p32be(&mut b, 96, 4);
        p32be(&mut b, 100, 104);
        p64be(&mut b, C as usize, 2 * C);
        for i in 0..10 {
            b[2 * C as usize + i * 2 + 1] = 1;
        }
        b
    }

    #[test]
    fn proof30b_qcow2_virtual_size_cap_and_sector() {
        // Over the 16 TiB cap every other format enforces, and
        // a non-sector-multiple virtual size: neither is a disk
        // any plan here may call verified/ready.
        let mut b = vec![0u8; C as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32be(&mut b, 4, 3);
        p32be(&mut b, 20, 16);
        p64be(&mut b, 40, 3 * C);
        p64be(&mut b, 48, C);
        p32be(&mut b, 56, 1);
        p32be(&mut b, 96, 4);
        p32be(&mut b, 100, 104);
        p64be(&mut b, 24, MAX_IMAGE_BYTES + 512);
        p32be(&mut b, 36, 40000);
        assert!(
            parse_qcow2_header(&b).is_none(),
            "over-cap virtual size parsed"
        );
        p64be(&mut b, 24, 513);
        p32be(&mut b, 36, 1);
        assert!(
            parse_qcow2_header(&b).is_none(),
            "non-sector virtual size parsed"
        );
        p64be(&mut b, 24, 512);
        assert!(
            parse_qcow2_header(&b).is_some(),
            "sector virtual size refused"
        );
    }

    #[test]
    fn proof30b_encrypted_backing_chain_refused() {
        let dir = fixture_dir("proof30b-enc-backing");
        // AES-encrypted v2 base (crypt_method 1 is v2-only).
        let mut base = qcow2();
        p32be(&mut base, 4, 2);
        p32be(&mut base, 32, 1);
        base[72..104].fill(0); // v3-only fields are trailing bytes in v2
        std::fs::write(dir.join("base.qcow2"), &base).unwrap();
        let got = inspect_image(&dir.join("base.qcow2"));
        assert!(
            got.format_verified && got.qcow2.as_ref().is_some_and(|h| h.encrypted),
            "fixture base not verified-encrypted: {:?}",
            got.warnings
        );
        let mut overlay = qcow2();
        p64be(&mut overlay, 8, 512);
        p32be(&mut overlay, 16, 10);
        overlay[512..522].copy_from_slice(b"base.qcow2");
        p32be(&mut overlay, 104, 0xe279_2aca);
        p32be(&mut overlay, 108, 5);
        overlay[112..117].copy_from_slice(b"qcow2");
        std::fs::write(dir.join("overlay.qcow2"), &overlay).unwrap();
        assert!(
            validate_backing_chain(&dir.join("overlay.qcow2")).is_err(),
            "chain through encrypted backing validated (no key in any plan)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof30b_vdi_comment_field_walked() {
        let dir = fixture_dir("proof30b-vdi-comment");
        let mut b = vec![0u8; 8192 + 2 * 4096];
        p32le(&mut b, 0x40, 0xBEDA_107F);
        p32le(&mut b, 0x44, 0x0001_0001);
        p32le(&mut b, 0x48, 0x190);
        p32le(&mut b, 0x4C, 1);
        p32le(&mut b, 0x154, 1024);
        p32le(&mut b, 0x158, 8192);
        p32le(&mut b, 0x168, 512);
        p64le(&mut b, 0x170, 16 * 4096);
        p32le(&mut b, 0x178, 4096);
        p32le(&mut b, 0x180, 16);
        p32le(&mut b, 0x184, 2);
        b[0x188] = 0x42;
        for i in 0..16 {
            p32le(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32le(&mut b, 1024, 1);
        p32le(&mut b, 1028, 0xFFFF_FFFE);
        p32le(&mut b, 1032, 0);
        std::fs::write(dir.join("ok.vdi"), &b).unwrap();
        assert!(
            inspect_image(&dir.join("ok.vdi")).format_verified,
            "valid VDI refused"
        );
        b[0] = 0x01; // control byte in the 64-byte comment field
        std::fs::write(dir.join("bad.vdi"), &b).unwrap();
        assert!(
            !inspect_image(&dir.join("bad.vdi")).format_verified,
            "VDI with forged comment field verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof30b_reconcile_forged_size_clock_skipped() {
        let dir = fixture_dir("proof30b-reconcile");
        let mut reg = VmImageRegistry::new();
        reg.add_image(VmImage {
            id: "win".into(),
            name: "Windows".into(),
            path: dir.join("win.qcow2"),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        })
        .unwrap();
        let row = ParsedSnapshot {
            id: "1".into(),
            tag: "clean".into(),
            vm_size: "lots".into(),
            date: "2026-12-16 04:00:00".into(),
            vm_clock: "whenever".into(),
        };
        let report = reconcile_internal_snapshots(&mut reg, "win", &[row]).unwrap();
        assert!(
            report.added.is_empty() && reg.snapshots().is_empty(),
            "forged vm_size/vm_clock merged: {report:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof30b_parse_image_size_case_and_leading_zeros() {
        assert_eq!(parse_image_size("20GIB"), Ok(20 << 30));
        assert_eq!(parse_image_size("20Gib"), Ok(20 << 30));
        assert_eq!(
            parse_image_size(&format!("{}20G", "0".repeat(40))),
            Ok(20 << 30)
        );
        assert!(parse_image_size("20iB").is_err());
        assert!(parse_image_size("20Gi").is_err());
    }

    #[test]
    fn proof30b_snapshot_revert_delete_invalid_name_refused() {
        let dir = fixture_dir("proof30b-snap-name");
        std::fs::write(dir.join("win.qcow2"), qcow2()).unwrap();
        let mut reg = VmImageRegistry::new();
        reg.add_image(VmImage {
            id: "win".into(),
            name: "Windows".into(),
            path: dir.join("win.qcow2"),
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        })
        .unwrap();
        reg.add_snapshot(Snapshot {
            id: "s1".into(),
            image_id: "win".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: String::new(),
        })
        .unwrap();
        reg.snapshots[0].name = "-evil".into();
        assert!(
            plan_snapshot_revert(&reg, "s1", VmState::Stopped, "qemu-img").is_err(),
            "revert planned with option-like snapshot name"
        );
        assert!(
            plan_snapshot_delete(&reg, "s1", VmState::Stopped, "qemu-img").is_err(),
            "delete planned with option-like snapshot name"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof30b_plan_qemu_program_name_checked() {
        let dir = fixture_dir("proof30b-qemu-prog");
        for prog in ["", "evil", "/tmp/evil", "qemu-img\n--help"] {
            assert!(
                plan_create_image(&dir.join("x.qcow2"), ImageFormat::Qcow2, 20 << 30, prog)
                    .is_err(),
                "create planned with program {prog:?}"
            );
        }
        assert!(plan_create_image(
            &dir.join("x.qcow2"),
            ImageFormat::Qcow2,
            20 << 30,
            "/usr/bin/qemu-img"
        )
        .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    use crate::detection::testutil::fixture_dir;

    const C: u64 = 65536;
    fn p32be(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn p64be(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    }
    fn p32le(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn p64le(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// Valid qcow2 with one internal snapshot (6 clusters).
    fn qcow2_snap() -> Vec<u8> {
        let mut b = vec![0u8; (6 * C) as usize];
        b[0..4].copy_from_slice(b"QFI\xfb");
        p32be(&mut b, 4, 3);
        p32be(&mut b, 20, 16);
        p64be(&mut b, 24, 1 << 28);
        p32be(&mut b, 36, 1);
        p64be(&mut b, 40, 3 * C);
        p64be(&mut b, 48, C);
        p32be(&mut b, 56, 1);
        p32be(&mut b, 60, 1);
        p64be(&mut b, 64, 4 * C);
        p32be(&mut b, 96, 4);
        p32be(&mut b, 100, 104);
        p64be(&mut b, C as usize, 2 * C);
        for i in 0..6 {
            b[2 * C as usize + i * 2 + 1] = 1;
        }
        let e = (4 * C) as usize;
        p64be(&mut b, e, 5 * C);
        p32be(&mut b, e + 8, 1);
        b[e + 12..e + 14].copy_from_slice(&2u16.to_be_bytes());
        b[e + 14..e + 16].copy_from_slice(&4u16.to_be_bytes());
        p32be(&mut b, e + 16, 1_700_000_000);
        b[e + 40..e + 42].copy_from_slice(b"s0");
        b[e + 42..e + 46].copy_from_slice(b"sn00");
        b
    }

    fn image(path: PathBuf) -> VmImage {
        VmImage {
            id: "win".into(),
            name: "Windows".into(),
            path,
            guest: GuestOs::Windows,
            created_unix: 1_700_000_000,
            notes: String::new(),
        }
    }

    #[test]
    fn proof34_backing_and_snapshot_name_spoof_refused() {
        // Bidi/format-spoof chars in a backing-file name or a
        // snapshot-table name display as a different name than
        // the bytes name; registry paths/ids already refuse
        // them, the qcow2 walks only refused C0 controls.
        let dir = fixture_dir("proof34-spoof-names");
        let mut b = qcow2_snap();
        let backing = "base\u{202e}.qcow2";
        p64be(&mut b, 8, 512);
        p32be(&mut b, 16, backing.len() as u32);
        b[512..512 + backing.len()].copy_from_slice(backing.as_bytes());
        p32be(&mut b, 104, 0xe279_2aca);
        p32be(&mut b, 108, 5);
        b[112..117].copy_from_slice(b"qcow2");
        assert!(
            parse_qcow2_header(&b[..C as usize]).is_none(),
            "spoof backing name parsed"
        );
        // Snapshot name "s<RL0>" (4 bytes) in the table.
        let mut b = qcow2_snap();
        std::fs::write(dir.join("ok.qcow2"), &b).unwrap();
        assert!(inspect_image(&dir.join("ok.qcow2")).format_verified);
        let e = (4 * C) as usize;
        b[e + 42..e + 46].copy_from_slice("s\u{202e}".as_bytes());
        std::fs::write(dir.join("bad.qcow2"), &b).unwrap();
        assert!(
            !inspect_image(&dir.join("bad.qcow2")).format_verified,
            "spoof snapshot name verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof34_vdi_text_spoof_refused() {
        let dir = fixture_dir("proof34-vdi-spoof");
        let mut b = vec![0u8; 8192 + 2 * 4096];
        p32le(&mut b, 0x40, 0xBEDA_107F);
        p32le(&mut b, 0x44, 0x0001_0001);
        p32le(&mut b, 0x48, 0x190);
        p32le(&mut b, 0x4C, 1);
        p32le(&mut b, 0x154, 1024);
        p32le(&mut b, 0x158, 8192);
        p32le(&mut b, 0x168, 512);
        p64le(&mut b, 0x170, 16 * 4096);
        p32le(&mut b, 0x178, 4096);
        p32le(&mut b, 0x180, 16);
        p32le(&mut b, 0x184, 2);
        b[0x188] = 0x42;
        for i in 0..16 {
            p32le(&mut b, 1024 + i * 4, 0xFFFF_FFFF);
        }
        p32le(&mut b, 1024, 1);
        p32le(&mut b, 1028, 0xFFFF_FFFE);
        p32le(&mut b, 1032, 0);
        std::fs::write(dir.join("ok.vdi"), &b).unwrap();
        assert!(inspect_image(&dir.join("ok.vdi")).format_verified);
        // Description field (0x54) carrying a bidi override.
        let mut bad = b.clone();
        bad[0x54..0x54 + 5].copy_from_slice("ok\u{202e}".as_bytes());
        std::fs::write(dir.join("bad.vdi"), &bad).unwrap();
        assert!(
            !inspect_image(&dir.join("bad.vdi")).format_verified,
            "spoof VDI description verified"
        );
        // Comment field (0x00) likewise.
        let mut bad = b;
        bad[0..5].copy_from_slice("ok\u{202e}".as_bytes());
        std::fs::write(dir.join("bad2.vdi"), &bad).unwrap();
        assert!(
            !inspect_image(&dir.join("bad2.vdi")).format_verified,
            "spoof VDI comment verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof34_dest_path_spoof_refused() {
        // A destination path with bidi spoof chars displays as
        // a different file than it creates, and the registry
        // (valid_registered_path) would refuse to register the
        // result: create/clone/overlay plans must refuse it up
        // front, as must the spawn gate for hand-built plans.
        let dir = fixture_dir("proof34-dest-spoof");
        std::fs::write(dir.join("win.qcow2"), qcow2_snap()).unwrap();
        let img = image(dir.join("win.qcow2"));
        let spoof = dir.join("win\u{202e}.qcow2");
        assert!(
            plan_create_image(&spoof, ImageFormat::Qcow2, 20 << 30, "qemu-img").is_err(),
            "create planned to spoof dest"
        );
        assert!(
            plan_clone_image(&img, &spoof, VmState::Stopped, "qemu-img").is_err(),
            "clone planned to spoof dest"
        );
        let snap = Snapshot {
            id: "s1".into(),
            image_id: "win".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::ExternalOverlay,
            overlay_path: Some(spoof.clone()),
            created_unix: 1_700_000_100,
            description: String::new(),
        };
        assert!(
            plan_snapshot_create(&img, &snap, VmState::Stopped, "qemu-img").is_err(),
            "overlay planned to spoof dest"
        );
        let hostile = ImagePlan {
            argv: Some(vec![
                dir.join("qemu-img").to_string_lossy().into_owned(),
                "create".into(),
                "-f".into(),
                "qcow2".into(),
                spoof.to_string_lossy().into_owned(),
                (20u64 << 30).to_string(),
            ]),
            steps: Vec::new(),
            warnings: Vec::new(),
        };
        let err = image_command_plan(&hostile).unwrap_err();
        assert!(
            err.to_string().contains("spoof"),
            "spawn gate did not refuse spoof dest as spoof: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof34_registry_text_caps() {
        // Notes/description had no length cap: one add could
        // strand the registry past its own 1 MiB save/load cap.
        let dir = fixture_dir("proof34-text-caps");
        let mut reg = VmImageRegistry::new();
        let mut img = image(dir.join("win.qcow2"));
        img.notes = "n".repeat(4097);
        assert!(reg.add_image(img).is_err(), "oversized notes registered");
        let mut img = image(dir.join("win.qcow2"));
        img.notes = "n".repeat(4096);
        reg.add_image(img).unwrap();
        let snap = |desc: String| Snapshot {
            id: "s1".into(),
            image_id: "win".into(),
            name: "clean".into(),
            parent: None,
            kind: SnapshotKind::Internal,
            overlay_path: None,
            created_unix: 1_700_000_100,
            description: desc,
        };
        assert!(
            reg.add_snapshot(snap("d".repeat(4097))).is_err(),
            "oversized description registered"
        );
        reg.add_snapshot(snap("d".repeat(4096))).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof34_save_gate_aligns_with_add() {
        // Save is the last gate for a mutated/hand-built
        // registry; it must refuse what add_* refuses: spoof
        // notes, duplicate snapshot names on one image, a
        // parent on another image, a snapshot predating its
        // image. None may create the file.
        let dir = fixture_dir("proof34-save-gate");
        let base = || {
            let mut reg = VmImageRegistry::new();
            reg.add_image(image(dir.join("win.qcow2"))).unwrap();
            let mut other = image(dir.join("other.qcow2"));
            other.id = "other".into();
            reg.add_image(other).unwrap();
            for (id, image_id, name) in [
                ("s1", "win", "clean"),
                ("s2", "win", "later"),
                ("s3", "other", "clean"),
            ] {
                reg.add_snapshot(Snapshot {
                    id: id.into(),
                    image_id: image_id.into(),
                    name: name.into(),
                    parent: None,
                    kind: SnapshotKind::Internal,
                    overlay_path: None,
                    created_unix: 1_700_000_100,
                    description: String::new(),
                })
                .unwrap();
            }
            reg
        };
        let cases: Vec<(&str, Box<dyn Fn(&mut VmImageRegistry)>)> = vec![
            (
                "notes-spoof",
                Box::new(|r| r.images[0].notes = "x\u{202e}y".into()),
            ),
            (
                "name-spoof",
                Box::new(|r| r.images[0].name = "Win\u{202e}dows".into()),
            ),
            (
                "dup-name",
                Box::new(|r| r.snapshots[1].name = "clean".into()),
            ),
            (
                "parent-other",
                Box::new(|r| r.snapshots[0].parent = Some("s3".into())),
            ),
            (
                "predates",
                Box::new(|r| r.snapshots[0].created_unix = 1_699_999_999),
            ),
            (
                "desc-spoof",
                Box::new(|r| r.snapshots[0].description = "x\u{1b}[2J".into()),
            ),
        ];
        for (tag, mutate) in cases {
            let mut reg = base();
            mutate(&mut reg);
            let path = dir.join(format!("{tag}.txt"));
            assert!(
                save_image_registry_file(&path, &reg).is_err(),
                "save accepted {tag}"
            );
            assert!(!path.exists(), "save created file for {tag}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof34_unreadable_raw_not_ready() {
        // A raw file the process cannot open: head stays empty,
        // so foreign-magic/sector checks never ran, yet inspect
        // reported plain unverified raw and register/clone
        // planned against contents nobody read.
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("proof34-unreadable-raw");
        let path = dir.join("disk.raw");
        std::fs::write(&path, vec![0u8; 512]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&path).is_ok() {
            // Running as root: permission bits do not block the
            // open, so this environment cannot reproduce it.
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let got = inspect_image(&path);
        assert!(
            got.warnings.iter().any(|w| w.contains("does not parse")),
            "unreadable raw inspected as plain raw: {:?}",
            got.warnings
        );
        let mut reg = VmImageRegistry::new();
        assert!(
            register_image_path(&mut reg, &path, "Disk", GuestOs::Linux, 1_700_000_000).is_err(),
            "unreadable raw registered"
        );
        assert!(
            plan_clone_image(
                &image(path.clone()),
                &dir.join("clone.qcow2"),
                VmState::Stopped,
                "qemu-img"
            )
            .is_err(),
            "clone planned from unreadable raw"
        );
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof34_command_plan_notes_spoof_refused() {
        // Hand-built plan steps/warnings become command notes
        // shown to the user: control/spoof text there is log
        // injection past the spawn gate.
        use std::os::unix::fs::PermissionsExt;
        let dir = fixture_dir("proof34-plan-notes");
        let fake = dir.join("qemu-img");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake = fake.to_string_lossy().into_owned();
        let mut plan =
            plan_create_image(&dir.join("x.qcow2"), ImageFormat::Qcow2, 20 << 30, &fake).unwrap();
        plan.steps = vec!["safe\u{202e} spoof".into()];
        let err = image_command_plan(&plan).unwrap_err();
        assert!(
            err.to_string().contains("notes"),
            "spoof steps accepted: {err}"
        );
        let mut plan =
            plan_create_image(&dir.join("x.qcow2"), ImageFormat::Qcow2, 20 << 30, &fake).unwrap();
        plan.warnings = vec!["warn\u{1b}[2J".into()];
        assert!(image_command_plan(&plan).is_err(), "ESC warning accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
