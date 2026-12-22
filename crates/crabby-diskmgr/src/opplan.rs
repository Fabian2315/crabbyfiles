//! Partition-operation planner: layout analysis and pure validation
//! of create / delete / resize requests against a parsed partition
//! table.
//!
//! The rest of this crate *describes* destructive actions
//! (`actions_for_disk` and friends) and gates them behind
//! `DESTRUCTIVE_ACTIONS_ENABLED`. This module is the missing middle
//! layer: it validates the actual layout math those actions would
//! need — free-space gaps, overlaps, alignment, GPT/MBR structural
//! limits — and turns a requested operation into an ordered,
//! inspectable step plan with explicit blockers, warnings and a
//! preview of the resulting ranges.
//!
//! Nothing here executes anything, reads a device, or writes a
//! byte. Every function is pure over its inputs, consistent with
//! the shipped `DESTRUCTIVE_ACTIONS_ENABLED = false` posture: a
//! plan can be *feasible* (no blockers) while execution stays
//! disabled, and every plan says so in its notes.
//!
//! Honesty notes on inputs the parser does not give us:
//! - `PartitionTable` does not carry the GPT entry-array shape, so
//!   GPT reserved-space accounting assumes the conventional
//!   128 entries of 128 bytes unless the caller overrides
//!   `LayoutOptions::gpt_entry_count`. A table written with a
//!   different entry count will have a different first/last usable
//!   LBA than the one computed here.
//! - MBR logical partitions inside an extended container are not
//!   modelled (the parser does not walk the EBR chain), and hybrid
//!   MBR entries are not present in `PartitionTable::partitions`;
//!   gaps on a hybrid disk may therefore hide MBR-side partitions.
//! - Filesystem minimum sizes are never guessed. A shrink plan
//!   requires a caller-supplied floor (minimum size and/or bytes
//!   in use) and is blocked without one.

use crate::table::{PartitionTable, TablePartition};
use crate::{human_bytes, Disk, DESTRUCTIVE_ACTIONS_ENABLED};

/// Default partition alignment: 1 MiB, the convention used by
/// fdisk/parted/Windows for SSDs and Advanced Format disks.
pub const DEFAULT_ALIGNMENT_BYTES: u64 = 1024 * 1024;
/// Conventional GPT entry-array shape (see module honesty notes).
pub const GPT_DEFAULT_ENTRY_COUNT: u32 = 128;
pub const GPT_ENTRY_BYTES: u64 = 128;
/// MBR primary-partition slot count.
pub const MBR_MAX_PRIMARY_PARTITIONS: u32 = 4;
/// MBR LBA fields are 32-bit: at most 2^32 addressable sectors
/// (2 TiB at 512-byte sectors, 16 TiB at 4096-byte sectors).
pub const MBR_MAX_ADDRESSABLE_SECTORS: u64 = 1 << 32;
/// GPT partition names hold at most 36 UTF-16 code units.
pub const GPT_MAX_NAME_UTF16_UNITS: usize = 36;

// ---------- geometry primitives ----------

/// An inclusive LBA range, `first_lba..=last_lba`. A range with
/// `last_lba < first_lba` is invalid (empty) and every method
/// treats it as zero-sized rather than wrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorRange {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl SectorRange {
    pub fn new(first_lba: u64, last_lba: u64) -> Self {
        Self {
            first_lba,
            last_lba,
        }
    }
    pub fn is_valid(&self) -> bool {
        self.last_lba >= self.first_lba
    }
    /// Sector count; 0 for an invalid range, saturating at
    /// `u64::MAX` for a range spanning (nearly) the whole LBA space.
    pub fn sectors(&self) -> u64 {
        if self.is_valid() {
            (self.last_lba - self.first_lba).saturating_add(1)
        } else {
            0
        }
    }
    /// Byte size at `sector_size`, saturating on overflow.
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.sectors().saturating_mul(sector_size)
    }
    /// Exclusive end (`last_lba + 1`); `None` when that overflows.
    pub fn end_exclusive(&self) -> Option<u64> {
        self.last_lba.checked_add(1)
    }
    pub fn contains_lba(&self, lba: u64) -> bool {
        self.is_valid() && lba >= self.first_lba && lba <= self.last_lba
    }
    pub fn contains_range(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && other.first_lba >= self.first_lba
            && other.last_lba <= self.last_lba
    }
    pub fn overlaps(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.first_lba <= other.last_lba
            && other.first_lba <= self.last_lba
    }
    pub fn intersection(&self, other: &SectorRange) -> Option<SectorRange> {
        if !self.overlaps(other) {
            return None;
        }
        Some(SectorRange::new(
            self.first_lba.max(other.first_lba),
            self.last_lba.min(other.last_lba),
        ))
    }
    /// True when the two ranges touch with no gap and no overlap.
    pub fn is_adjacent_to(&self, other: &SectorRange) -> bool {
        self.is_valid()
            && other.is_valid()
            && (self.end_exclusive() == Some(other.first_lba)
                || other.end_exclusive() == Some(self.first_lba))
    }
}

impl std::fmt::Display for SectorRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LBA {}..={}", self.first_lba, self.last_lba)
    }
}

/// Sector sizes this planner accepts, mirroring `table.rs`:
/// a power of two between 512 and 64 KiB.
pub fn sector_size_valid(sector_size: u64) -> bool {
    (512..=65536).contains(&sector_size) && sector_size.is_power_of_two()
}

/// Sectors needed to hold `bytes` (ceiling division).
/// `None` for a zero/invalid sector size or on overflow.
pub fn sectors_for_bytes(bytes: u64, sector_size: u64) -> Option<u64> {
    if sector_size == 0 {
        return None;
    }
    bytes.checked_add(sector_size - 1).map(|n| n / sector_size)
}

/// Bytes for `sectors`, saturating on overflow (documented
/// saturation: a hostile LBA range reports `u64::MAX`, never wraps).
pub fn bytes_for_sectors(sectors: u64, sector_size: u64) -> u64 {
    sectors.saturating_mul(sector_size)
}

/// Smallest multiple of `alignment` that is >= `value`.
/// `None` when `alignment` is 0 or the result overflows.
pub fn align_up(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    let rem = value % alignment;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - rem)
    }
}

/// Largest multiple of `alignment` that is <= `value`.
/// `None` when `alignment` is 0.
pub fn align_down(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    Some(value - value % alignment)
}

/// Alignment expressed in sectors. `alignment_bytes` must be a
/// power-of-two multiple of (or smaller than) the sector size;
/// anything else falls back to "one sector" rather than guessing.
pub fn alignment_sectors(sector_size: u64, alignment_bytes: u64) -> u64 {
    if !sector_size_valid(sector_size) || alignment_bytes == 0 {
        return 1;
    }
    (alignment_bytes / sector_size).max(1)
}

// ---------- layout analysis ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    Gpt,
    Mbr,
    /// GPT with a hybrid MBR; partitions listed are the GPT side.
    Hybrid,
    Unknown,
}

impl TableKind {
    pub fn from_table_kind(kind: &str) -> Self {
        match kind {
            "GPT" => TableKind::Gpt,
            "MBR" => TableKind::Mbr,
            "hybrid" => TableKind::Hybrid,
            _ => TableKind::Unknown,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            TableKind::Gpt => "GPT",
            TableKind::Mbr => "MBR",
            TableKind::Hybrid => "hybrid GPT/MBR",
            TableKind::Unknown => "unknown table kind",
        }
    }
    pub fn is_gpt_family(self) -> bool {
        matches!(self, TableKind::Gpt | TableKind::Hybrid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutOptions {
    pub alignment_bytes: u64,
    /// Assumed GPT entry count for reserved-space accounting.
    pub gpt_entry_count: u32,
}

impl Default for LayoutOptions {
    fn default() -> Self {
        Self {
            alignment_bytes: DEFAULT_ALIGNMENT_BYTES,
            gpt_entry_count: GPT_DEFAULT_ENTRY_COUNT,
        }
    }
}

/// A range claimed by the table structure itself (protective MBR,
/// GPT headers/entry arrays, the MBR sector), never allocatable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedRegion {
    pub label: String,
    pub range: SectorRange,
}

/// A partition's claimed range, plus its intersection with the
/// usable range (`None` when it lies entirely outside it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedRange {
    pub index: u32,
    pub type_name: String,
    pub name: String,
    pub range: SectorRange,
    pub clipped_range: Option<SectorRange>,
    pub bootable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapPosition {
    /// Before the first partition (after any reserved head).
    Head,
    /// Between two partitions.
    Middle,
    /// After the last partition (before any reserved tail).
    Tail,
    /// The whole usable range; no partitions at all.
    WholeUsable,
}

impl GapPosition {
    pub fn label(self) -> &'static str {
        match self {
            GapPosition::Head => "head",
            GapPosition::Middle => "middle",
            GapPosition::Tail => "tail",
            GapPosition::WholeUsable => "whole usable range",
        }
    }
}

/// Free space inside the usable range, between/around partitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeGap {
    pub range: SectorRange,
    pub position: GapPosition,
    /// Index of the partition ending before this gap, if any.
    pub preceding_index: Option<u32>,
    /// Index of the partition starting after this gap, if any.
    pub following_index: Option<u32>,
}

impl FreeGap {
    pub fn sectors(&self) -> u64 {
        self.range.sectors()
    }
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.range.bytes(sector_size)
    }
    /// The sub-range a new aligned partition could occupy: start
    /// rounded up to `alignment_sectors`, end unchanged. `None`
    /// when alignment consumes the whole gap.
    pub fn aligned_range(&self, alignment_sectors: u64) -> Option<SectorRange> {
        let start = align_up(self.range.first_lba, alignment_sectors)?;
        if start > self.range.last_lba {
            None
        } else {
            Some(SectorRange::new(start, self.range.last_lba))
        }
    }
    /// Largest aligned partition size (bytes) that fits this gap:
    /// aligned start, size rounded down to the alignment.
    pub fn max_aligned_bytes(&self, sector_size: u64, alignment_sectors: u64) -> u64 {
        match self.aligned_range(alignment_sectors) {
            Some(r) => {
                let sectors = align_down(r.sectors(), alignment_sectors).unwrap_or(0);
                bytes_for_sectors(sectors, sector_size)
            }
            None => 0,
        }
    }
}

/// Two partitions claiming some of the same sectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionOverlap {
    pub a_index: u32,
    pub b_index: u32,
    pub range: SectorRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutOfBoundsKind {
    /// Extends past (or starts past) the end of the disk.
    BeyondDisk,
    /// Inside the disk but outside the usable range, i.e. it
    /// collides with reserved table structures.
    OutsideUsable,
    /// The disk is too small to have a usable range at all.
    NoUsableRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutOfBounds {
    pub index: u32,
    pub range: SectorRange,
    pub kind: OutOfBoundsKind,
    pub message: String,
}

/// A partition whose start is not on the alignment boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlignmentIssue {
    pub index: u32,
    pub first_lba: u64,
    pub alignment_sectors: u64,
    /// Sectors past the previous alignment boundary.
    pub offset_sectors: u64,
    /// Where the start would sit if aligned up; `None` on overflow.
    pub suggested_first_lba: Option<u64>,
}

/// Structural limits of the table kind, evaluated for this disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableLimits {
    /// `None` when the kind has no fixed slot count we can state.
    pub max_partitions: Option<u32>,
    pub partition_count: u32,
    pub slots_remaining: Option<u32>,
    /// `None` for GPT (64-bit LBAs); 2^32 sectors for MBR.
    pub max_addressable_sectors: Option<u64>,
    pub disk_exceeds_limit: bool,
    pub notes: Vec<String>,
}

/// How scattered the free space is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragmentation {
    pub gap_count: usize,
    pub free_sectors: u64,
    pub largest_gap_sectors: u64,
    /// Largest gap as a share of all free space, per mille
    /// (1000 = all free space is one gap; 0 when there is none).
    pub largest_gap_share_permille: u32,
    /// Gaps smaller than one alignment unit: effectively unusable
    /// for a new aligned partition.
    pub small_gap_count: usize,
}

impl Fragmentation {
    pub fn label(&self) -> &'static str {
        if self.free_sectors == 0 {
            "no free space"
        } else if self.gap_count <= 1 || self.largest_gap_share_permille >= 900 {
            "low fragmentation"
        } else if self.largest_gap_share_permille >= 500 {
            "moderate fragmentation"
        } else {
            "high fragmentation"
        }
    }
}

/// Full layout picture for one table on one disk geometry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutAnalysis {
    pub table_kind: TableKind,
    pub sector_size: u64,
    /// False when sector size / disk size made geometry meaningless;
    /// ranges below are then empty and `warnings` says why.
    pub geometry_valid: bool,
    pub disk_size_bytes: u64,
    pub disk_sectors: u64,
    pub alignment_sectors: u64,
    /// Allocatable range after reserved structures; `None` when
    /// the disk is too small (or geometry invalid).
    pub usable: Option<SectorRange>,
    pub reserved: Vec<ReservedRegion>,
    /// Valid-range partitions sorted by first LBA.
    pub used: Vec<UsedRange>,
    /// Partitions with `last_lba < first_lba`, excluded from math.
    pub invalid: Vec<UsedRange>,
    pub gaps: Vec<FreeGap>,
    pub overlaps: Vec<PartitionOverlap>,
    pub out_of_bounds: Vec<OutOfBounds>,
    pub alignment_issues: Vec<AlignmentIssue>,
    /// Sum of raw partition sizes (saturating; overlaps counted
    /// twice, as claimed).
    pub partition_sectors: u64,
    /// Sectors inside the usable range covered by partitions
    /// (merged, so overlaps counted once).
    pub used_within_usable_sectors: u64,
    pub free_sectors: u64,
    pub largest_gap: Option<FreeGap>,
    pub fragmentation: Fragmentation,
    pub limits: TableLimits,
    pub warnings: Vec<String>,
}

impl LayoutAnalysis {
    pub fn free_bytes(&self) -> u64 {
        bytes_for_sectors(self.free_sectors, self.sector_size)
    }
    pub fn partition_by_index(&self, index: u32) -> Option<&UsedRange> {
        self.used.iter().find(|u| u.index == index)
    }
    /// The free gap fully containing `range`, if one does.
    pub fn gap_containing(&self, range: &SectorRange) -> Option<&FreeGap> {
        self.gaps.iter().find(|g| g.range.contains_range(range))
    }
    /// One-line human summary for UI/CLI display.
    pub fn summary(&self) -> String {
        format!(
            "{} table, {} partitions, {} free in {} gap(s) ({}), {} overlap(s), {} alignment issue(s)",
            self.table_kind.label(),
            self.used.len() + self.invalid.len(),
            human_bytes(self.free_bytes()),
            self.gaps.len(),
            self.fragmentation.label(),
            self.overlaps.len(),
            self.alignment_issues.len()
        )
    }
}

/// Analyze `table` on a disk of `disk_size_bytes` with the given
/// logical sector size, using default layout options.
pub fn analyze_layout(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
) -> LayoutAnalysis {
    analyze_layout_with_options(
        table,
        disk_size_bytes,
        sector_size,
        LayoutOptions::default(),
    )
}

pub fn analyze_layout_with_options(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    options: LayoutOptions,
) -> LayoutAnalysis {
    let kind = TableKind::from_table_kind(table.kind);
    let mut warnings: Vec<String> = Vec::new();
    let align = alignment_sectors(sector_size, options.alignment_bytes);
    if options.alignment_bytes == 0 || !options.alignment_bytes.is_power_of_two() {
        warnings.push(format!(
            "alignment {} bytes is not a power of two; alignment report may be meaningless",
            options.alignment_bytes
        ));
    }
    if table.header_crc_ok == Some(false) {
        warnings.push("GPT header CRC mismatch; layout cannot be trusted".into());
    }
    if table.entries_crc_ok == Some(false) {
        warnings.push("GPT entries CRC mismatch; layout cannot be trusted".into());
    }
    if kind == TableKind::Hybrid {
        warnings.push(
            "hybrid MBR: only the GPT side is listed; gaps may hide MBR-side partitions".into(),
        );
    }
    if kind == TableKind::Unknown {
        warnings.push(format!(
            "unrecognised table kind {:?}; no reserved-space model applied",
            table.kind
        ));
    }

    let geometry_valid = sector_size_valid(sector_size) && disk_size_bytes > 0;
    let disk_sectors = if sector_size_valid(sector_size) {
        disk_size_bytes / sector_size
    } else {
        0
    };
    if !sector_size_valid(sector_size) {
        warnings.push(format!(
            "sector size {sector_size} is not a power of two in 512..=65536; geometry not analysed"
        ));
    } else if disk_size_bytes == 0 {
        warnings.push("disk size is zero; geometry not analysed".into());
    } else if disk_size_bytes % sector_size != 0 {
        warnings.push(format!(
            "disk size {disk_size_bytes} is not a multiple of the {sector_size}-byte sector size; {} trailing byte(s) unusable",
            disk_size_bytes % sector_size
        ));
    }

    // Reserved structures and the usable range, per table kind.
    let mut reserved: Vec<ReservedRegion> = Vec::new();
    let mut limits = TableLimits {
        max_partitions: None,
        partition_count: u32::try_from(table.partitions.len()).unwrap_or(u32::MAX),
        slots_remaining: None,
        max_addressable_sectors: None,
        disk_exceeds_limit: false,
        notes: Vec::new(),
    };
    let usable: Option<SectorRange> = if !geometry_valid || disk_sectors == 0 {
        None
    } else {
        match kind {
            TableKind::Gpt | TableKind::Hybrid => {
                let entry_count = if options.gpt_entry_count == 0 {
                    warnings
                        .push("GPT entry count 0 supplied; assuming the conventional 128".into());
                    GPT_DEFAULT_ENTRY_COUNT
                } else {
                    options.gpt_entry_count
                };
                let entry_bytes = (entry_count as u64).saturating_mul(GPT_ENTRY_BYTES);
                let entry_sectors = sectors_for_bytes(entry_bytes, sector_size).unwrap_or(0);
                limits.max_partitions = Some(entry_count);
                limits.notes.push(format!(
                    "GPT reserved space assumes {entry_count} entries of {GPT_ENTRY_BYTES} bytes ({entry_sectors} sector(s) per entry array); the parsed table does not carry the real entry shape"
                ));
                // Head: protective MBR, header, entry array.
                // Tail: backup entry array, backup header.
                let first_usable = 2u64.saturating_add(entry_sectors);
                let tail_sectors = entry_sectors.saturating_add(1);
                if disk_sectors < first_usable.saturating_add(tail_sectors) {
                    warnings.push(format!(
                        "disk of {disk_sectors} sectors is too small for GPT structures (needs at least {} sectors before any partition)",
                        first_usable.saturating_add(tail_sectors)
                    ));
                    reserved.push(ReservedRegion {
                        label: "GPT head structures (protective MBR, header, entries)".into(),
                        range: SectorRange::new(0, disk_sectors - 1),
                    });
                    None
                } else {
                    let last_usable = disk_sectors - tail_sectors - 1;
                    reserved.push(ReservedRegion {
                        label: "protective MBR".into(),
                        range: SectorRange::new(0, 0),
                    });
                    reserved.push(ReservedRegion {
                        label: "GPT header".into(),
                        range: SectorRange::new(1, 1),
                    });
                    if entry_sectors > 0 {
                        reserved.push(ReservedRegion {
                            label: "GPT entry array".into(),
                            range: SectorRange::new(2, 1 + entry_sectors),
                        });
                        reserved.push(ReservedRegion {
                            label: "GPT backup entry array".into(),
                            range: SectorRange::new(last_usable + 1, disk_sectors - 2),
                        });
                    }
                    reserved.push(ReservedRegion {
                        label: "GPT backup header".into(),
                        range: SectorRange::new(disk_sectors - 1, disk_sectors - 1),
                    });
                    Some(SectorRange::new(first_usable, last_usable))
                }
            }
            TableKind::Mbr => {
                limits.max_partitions = Some(MBR_MAX_PRIMARY_PARTITIONS);
                limits.max_addressable_sectors = Some(MBR_MAX_ADDRESSABLE_SECTORS);
                limits.notes.push(
                    "MBR holds at most 4 primary partitions; logical partitions inside an extended container are not modelled"
                        .into(),
                );
                limits.disk_exceeds_limit = disk_sectors > MBR_MAX_ADDRESSABLE_SECTORS;
                if limits.disk_exceeds_limit {
                    warnings.push(format!(
                        "disk has {disk_sectors} sectors but MBR addresses at most {MBR_MAX_ADDRESSABLE_SECTORS} ({} at this sector size); the tail is unreachable",
                        human_bytes(bytes_for_sectors(
                            MBR_MAX_ADDRESSABLE_SECTORS,
                            sector_size
                        ))
                    ));
                }
                reserved.push(ReservedRegion {
                    label: "MBR sector".into(),
                    range: SectorRange::new(0, 0),
                });
                if disk_sectors >= 2 {
                    let last = (disk_sectors - 1).min(MBR_MAX_ADDRESSABLE_SECTORS - 1);
                    Some(SectorRange::new(1, last))
                } else {
                    warnings.push("disk too small for an MBR usable range".into());
                    None
                }
            }
            TableKind::Unknown => Some(SectorRange::new(0, disk_sectors - 1)),
        }
    };
    if let Some(max) = limits.max_partitions {
        limits.slots_remaining = Some(max.saturating_sub(limits.partition_count));
        if limits.partition_count > max {
            warnings.push(format!(
                "table lists {} partitions but {} allows at most {max}",
                limits.partition_count,
                kind.label()
            ));
        }
    }

    // Partition ranges: valid ones sorted, invalid ones set aside.
    let mut used: Vec<UsedRange> = Vec::new();
    let mut invalid: Vec<UsedRange> = Vec::new();
    let mut seen_indices: Vec<u32> = Vec::new();
    for p in &table.partitions {
        if seen_indices.contains(&p.index) {
            warnings.push(format!("duplicate partition index #{}", p.index));
        } else {
            seen_indices.push(p.index);
        }
        let range = SectorRange::new(p.first_lba, p.last_lba);
        let entry = UsedRange {
            index: p.index,
            type_name: p.type_name.clone(),
            name: p.name.clone(),
            range,
            clipped_range: usable.and_then(|u| range.intersection(&u)),
            bootable: p.bootable,
        };
        if range.is_valid() {
            used.push(entry);
        } else {
            warnings.push(format!(
                "partition #{} has invalid range {} (last before first); excluded from layout math",
                p.index, range
            ));
            invalid.push(entry);
        }
    }
    used.sort_by_key(|u| (u.range.first_lba, u.index));

    // Out-of-bounds and alignment, per valid partition.
    let mut out_of_bounds: Vec<OutOfBounds> = Vec::new();
    let mut alignment_issues: Vec<AlignmentIssue> = Vec::new();
    for u in &used {
        if geometry_valid && u.range.last_lba >= disk_sectors {
            out_of_bounds.push(OutOfBounds {
                index: u.index,
                range: u.range,
                kind: OutOfBoundsKind::BeyondDisk,
                message: format!(
                    "partition #{} {} extends past the end of the disk ({disk_sectors} sectors)",
                    u.index, u.range
                ),
            });
        } else if let Some(usable) = usable {
            if u.range.first_lba < usable.first_lba || u.range.last_lba > usable.last_lba {
                out_of_bounds.push(OutOfBounds {
                    index: u.index,
                    range: u.range,
                    kind: OutOfBoundsKind::OutsideUsable,
                    message: format!(
                        "partition #{} {} collides with reserved table structures (usable is {usable})",
                        u.index, u.range
                    ),
                });
            }
        } else if geometry_valid {
            out_of_bounds.push(OutOfBounds {
                index: u.index,
                range: u.range,
                kind: OutOfBoundsKind::NoUsableRange,
                message: format!(
                    "partition #{} {} exists but the disk has no usable range",
                    u.index, u.range
                ),
            });
        }
        if align > 1 && u.range.first_lba % align != 0 {
            alignment_issues.push(AlignmentIssue {
                index: u.index,
                first_lba: u.range.first_lba,
                alignment_sectors: align,
                offset_sectors: u.range.first_lba % align,
                suggested_first_lba: align_up(u.range.first_lba, align),
            });
        }
    }
    for o in &out_of_bounds {
        warnings.push(o.message.clone());
    }
    for a in &alignment_issues {
        warnings.push(format!(
            "partition #{} starts at LBA {} ({} sector(s) past a {}-sector alignment boundary)",
            a.index, a.first_lba, a.offset_sectors, a.alignment_sectors
        ));
    }

    // Overlaps: sweep in start order, reporting every overlapping
    // pair (nested partitions produce one entry per pair).
    let mut overlaps: Vec<PartitionOverlap> = Vec::new();
    for (i, a) in used.iter().enumerate() {
        for b in &used[i + 1..] {
            if b.range.first_lba > a.range.last_lba {
                break; // sorted by start: nothing later overlaps `a`
            }
            if let Some(range) = a.range.intersection(&b.range) {
                overlaps.push(PartitionOverlap {
                    a_index: a.index,
                    b_index: b.index,
                    range,
                });
            }
        }
    }
    for o in &overlaps {
        warnings.push(format!(
            "partitions #{} and #{} overlap on {}",
            o.a_index, o.b_index, o.range
        ));
    }

    // Gaps inside the usable range, from merged clipped ranges.
    let mut merged: Vec<SectorRange> = Vec::new();
    for u in &used {
        if let Some(c) = u.clipped_range {
            match merged.last_mut() {
                Some(last) if c.first_lba <= last.last_lba.saturating_add(1) => {
                    last.last_lba = last.last_lba.max(c.last_lba);
                }
                _ => merged.push(c),
            }
        }
    }
    let used_within_usable_sectors: u64 = merged
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.sectors()));
    let mut gaps: Vec<FreeGap> = Vec::new();
    if let Some(usable) = usable {
        let mut raw: Vec<SectorRange> = Vec::new();
        let mut cursor = usable.first_lba;
        for m in &merged {
            if m.first_lba > cursor {
                raw.push(SectorRange::new(cursor, m.first_lba - 1));
            }
            cursor = cursor.max(m.last_lba.saturating_add(1));
        }
        if cursor <= usable.last_lba {
            raw.push(SectorRange::new(cursor, usable.last_lba));
        }
        let first_used = merged.first().map(|m| m.first_lba);
        let last_used = merged.last().map(|m| m.last_lba);
        for range in raw {
            let position = match (first_used, last_used) {
                (None, _) => GapPosition::WholeUsable,
                (Some(f), _) if range.last_lba < f => GapPosition::Head,
                (_, Some(l)) if range.first_lba > l => GapPosition::Tail,
                _ => GapPosition::Middle,
            };
            let preceding_index = used
                .iter()
                .filter(|u| u.range.last_lba < range.first_lba)
                .max_by_key(|u| u.range.last_lba)
                .map(|u| u.index);
            let following_index = used
                .iter()
                .filter(|u| u.range.first_lba > range.last_lba)
                .min_by_key(|u| u.range.first_lba)
                .map(|u| u.index);
            gaps.push(FreeGap {
                range,
                position,
                preceding_index,
                following_index,
            });
        }
    }

    let free_sectors: u64 = gaps
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.sectors()));
    let largest_gap = gaps.iter().max_by_key(|g| g.sectors()).cloned();
    let largest_gap_sectors = largest_gap.as_ref().map(|g| g.sectors()).unwrap_or(0);
    let fragmentation = Fragmentation {
        gap_count: gaps.len(),
        free_sectors,
        largest_gap_sectors,
        largest_gap_share_permille: if free_sectors == 0 {
            0
        } else {
            // u128 intermediate: free_sectors can approach u64::MAX
            // on hostile geometry, and *1000 must not wrap.
            ((largest_gap_sectors as u128 * 1000) / free_sectors as u128) as u32
        },
        small_gap_count: gaps.iter().filter(|g| g.sectors() < align).count(),
    };
    let partition_sectors: u64 = used
        .iter()
        .fold(0u64, |acc, u| acc.saturating_add(u.range.sectors()));

    LayoutAnalysis {
        table_kind: kind,
        sector_size,
        geometry_valid,
        disk_size_bytes,
        disk_sectors,
        alignment_sectors: align,
        usable,
        reserved,
        used,
        invalid,
        gaps,
        overlaps,
        out_of_bounds,
        alignment_issues,
        partition_sectors,
        used_within_usable_sectors,
        free_sectors,
        largest_gap,
        fragmentation,
        limits,
        warnings,
    }
}

// ---------- operation plans ----------

/// Caller-supplied facts about a partition that the table alone
/// cannot know (mount state lives in the live snapshot, boot/
/// system roles in the OS configuration). The planner trusts
/// these exactly as given and never invents them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartitionFlags {
    pub mounted: bool,
    /// Holds a system mount (`/`, `/boot`, `C:` equivalent, ...).
    pub system: bool,
    /// The firmware/bootloader boots from this partition.
    pub boot: bool,
    pub read_only: bool,
}

/// One blocker or warning. `code` is stable for programmatic use;
/// `message` is the human explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanIssue {
    pub code: &'static str,
    pub message: String,
}

impl PlanIssue {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanStepKind {
    VerifyBackup,
    TypedConfirmation,
    Unmount,
    CheckFilesystem,
    ShrinkFilesystem,
    GrowFilesystem,
    CreateFilesystem,
    WritePartitionEntry,
    DeletePartitionEntry,
    ResizePartitionEntry,
    RereadPartitionTable,
    UpdateReferences,
    VerifyLayout,
}

impl PlanStepKind {
    pub fn label(self) -> &'static str {
        match self {
            PlanStepKind::VerifyBackup => "Verify backup",
            PlanStepKind::TypedConfirmation => "Typed confirmation",
            PlanStepKind::Unmount => "Unmount",
            PlanStepKind::CheckFilesystem => "Check filesystem",
            PlanStepKind::ShrinkFilesystem => "Shrink filesystem",
            PlanStepKind::GrowFilesystem => "Grow filesystem",
            PlanStepKind::CreateFilesystem => "Create filesystem",
            PlanStepKind::WritePartitionEntry => "Write partition entry",
            PlanStepKind::DeletePartitionEntry => "Delete partition entry",
            PlanStepKind::ResizePartitionEntry => "Resize partition entry",
            PlanStepKind::RereadPartitionTable => "Re-read partition table",
            PlanStepKind::UpdateReferences => "Update references",
            PlanStepKind::VerifyLayout => "Verify layout",
        }
    }
    /// Steps that destroy or endanger data on the target.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            PlanStepKind::ShrinkFilesystem
                | PlanStepKind::CreateFilesystem
                | PlanStepKind::WritePartitionEntry
                | PlanStepKind::DeletePartitionEntry
                | PlanStepKind::ResizePartitionEntry
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    /// 1-based position in the plan.
    pub order: u32,
    pub kind: PlanStepKind,
    pub description: String,
    pub destructive: bool,
    pub requires_confirmation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewKind {
    Existing,
    New,
    Resized,
    Free,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewRange {
    /// Partition index; `None` for free space or a not-yet-numbered
    /// new partition.
    pub index: Option<u32>,
    pub label: String,
    pub range: SectorRange,
    pub kind: PreviewKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    Create,
    Delete,
    ResizeGrow,
    ResizeShrink,
    NoChange,
}

impl PlanKind {
    pub fn label(self) -> &'static str {
        match self {
            PlanKind::Create => "Create partition",
            PlanKind::Delete => "Delete partition",
            PlanKind::ResizeGrow => "Grow partition",
            PlanKind::ResizeShrink => "Shrink partition",
            PlanKind::NoChange => "No change",
        }
    }
}

/// A validated (or refuted) operation request. `feasible` means
/// "no blockers found by layout/state validation" — never "this
/// build will run it": `execution_enabled` mirrors
/// `DESTRUCTIVE_ACTIONS_ENABLED` and is false in the shipped build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationPlan {
    pub kind: PlanKind,
    /// Existing partition index for delete/resize; the would-be
    /// index for create when one is available.
    pub target_index: Option<u32>,
    pub feasible: bool,
    pub execution_enabled: bool,
    pub blockers: Vec<PlanIssue>,
    pub warnings: Vec<PlanIssue>,
    pub notes: Vec<String>,
    pub steps: Vec<PlanStep>,
    pub before: Vec<PreviewRange>,
    pub after: Vec<PreviewRange>,
    /// Create/resize: the partition's range after the operation.
    pub resulting_range: Option<SectorRange>,
    /// Delete/shrink: range returned to free space (delete reports
    /// the merged gap including adjacent free space).
    pub freed_range: Option<SectorRange>,
    /// Grow: range taken from free space.
    pub consumed_range: Option<SectorRange>,
    /// Largest size this operation could take, when bounded.
    pub max_size_bytes: Option<u64>,
    /// Smallest size this operation may take, when a floor applies.
    pub min_size_bytes: Option<u64>,
}

impl OperationPlan {
    pub fn has_blocker(&self, code: &str) -> bool {
        self.blockers.iter().any(|b| b.code == code)
    }
    pub fn has_warning(&self, code: &str) -> bool {
        self.warnings.iter().any(|w| w.code == code)
    }
    /// One-line human summary for UI/CLI display.
    pub fn summary(&self) -> String {
        if self.feasible {
            format!(
                "{} plan: feasible ({} step(s), {} warning(s)); execution {}",
                self.kind.label(),
                self.steps.len(),
                self.warnings.len(),
                if self.execution_enabled {
                    "enabled"
                } else {
                    "disabled in this build"
                }
            )
        } else {
            format!(
                "{} plan: blocked by {} issue(s): {}",
                self.kind.label(),
                self.blockers.len(),
                self.blockers
                    .iter()
                    .map(|b| b.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        }
    }
}

fn step(kind: PlanStepKind, description: String) -> PlanStep {
    PlanStep {
        order: 0, // renumbered by finish_plan
        kind,
        description,
        destructive: kind.is_destructive(),
        requires_confirmation: kind.is_destructive() || kind == PlanStepKind::TypedConfirmation,
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_plan(
    kind: PlanKind,
    target_index: Option<u32>,
    blockers: Vec<PlanIssue>,
    warnings: Vec<PlanIssue>,
    mut notes: Vec<String>,
    mut steps: Vec<PlanStep>,
    before: Vec<PreviewRange>,
    after: Vec<PreviewRange>,
    resulting_range: Option<SectorRange>,
    freed_range: Option<SectorRange>,
    consumed_range: Option<SectorRange>,
    max_size_bytes: Option<u64>,
    min_size_bytes: Option<u64>,
) -> OperationPlan {
    for (i, s) in steps.iter_mut().enumerate() {
        s.order = i as u32 + 1;
    }
    if !DESTRUCTIVE_ACTIONS_ENABLED {
        notes.push(
            "planning only: destructive execution is disabled in this build \
             (DESTRUCTIVE_ACTIONS_ENABLED = false); no step above will be run"
                .into(),
        );
    }
    OperationPlan {
        kind,
        target_index,
        feasible: blockers.is_empty(),
        execution_enabled: DESTRUCTIVE_ACTIONS_ENABLED,
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting_range,
        freed_range,
        consumed_range,
        max_size_bytes,
        min_size_bytes,
    }
}

fn preview_existing(analysis: &LayoutAnalysis) -> Vec<PreviewRange> {
    analysis
        .used
        .iter()
        .map(|u| PreviewRange {
            index: Some(u.index),
            label: if u.name.is_empty() {
                format!("#{} {}", u.index, u.type_name)
            } else {
                format!("#{} {} ({})", u.index, u.name, u.type_name)
            },
            range: u.range,
            kind: PreviewKind::Existing,
        })
        .collect()
}

fn sort_preview(preview: &mut [PreviewRange]) {
    preview.sort_by_key(|p| (p.range.first_lba, p.index.unwrap_or(u32::MAX)));
}

/// Blockers that apply to any operation on this table/geometry.
/// `overlap_blocks` is false for delete, where only an overlap
/// involving the target itself blocks (deleting one side of an
/// overlap can be the fix).
fn common_blockers(
    table: &PartitionTable,
    analysis: &LayoutAnalysis,
    overlap_blocks: bool,
) -> Vec<PlanIssue> {
    let mut out = Vec::new();
    if !analysis.geometry_valid {
        out.push(PlanIssue::new(
            "invalid-geometry",
            "disk geometry is invalid (sector size or disk size); cannot plan safely".into(),
        ));
    }
    if analysis.usable.is_none() && analysis.geometry_valid {
        out.push(PlanIssue::new(
            "no-usable-range",
            "disk has no usable range outside the reserved table structures".into(),
        ));
    }
    if table.header_crc_ok == Some(false) || table.entries_crc_ok == Some(false) {
        out.push(PlanIssue::new(
            "table-crc-mismatch",
            "partition table CRC check failed; repair the table before planning changes".into(),
        ));
    }
    if overlap_blocks && !analysis.overlaps.is_empty() {
        out.push(PlanIssue::new(
            "existing-overlap",
            format!(
                "existing layout has {} overlapping partition pair(s); resolve overlaps first",
                analysis.overlaps.len()
            ),
        ));
    }
    out
}

const GPT_KNOWN_TYPES: &[&str] = &[
    "EFI System",
    "Linux filesystem",
    "Linux swap",
    "Microsoft Reserved",
    "Microsoft Basic Data",
    "Windows Recovery",
    "BIOS Boot",
    "Linux root (x86-64)",
    "Linux home",
    "Linux /var",
];
const MBR_KNOWN_TYPES: &[&str] = &[
    "FAT12",
    "FAT16",
    "NTFS/exFAT",
    "FAT32",
    "Linux swap",
    "Linux",
    "Linux LVM",
    "EFI System",
    "Linux RAID",
];
const KNOWN_FILESYSTEMS: &[&str] = &[
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "f2fs",
    "vfat",
    "fat32",
    "fat16",
    "ntfs",
    "exfat",
    "swap",
    "luks",
    "lvm2_member",
    "zfs_member",
];

fn looks_like_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && [8usize, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| [8usize, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())
}

fn type_issues(
    kind: TableKind,
    type_name: &str,
    blockers: &mut Vec<PlanIssue>,
    warnings: &mut Vec<PlanIssue>,
) {
    let t = type_name.trim();
    if t.is_empty() {
        blockers.push(PlanIssue::new(
            "missing-type",
            "a partition type is required".into(),
        ));
        return;
    }
    if t == "Empty" || t == "GPT protective" {
        blockers.push(PlanIssue::new(
            "reserved-type",
            format!("type {t:?} is a table-structure marker, not a usable partition type"),
        ));
        return;
    }
    match kind {
        TableKind::Gpt | TableKind::Hybrid => {
            if GPT_KNOWN_TYPES.contains(&t) {
                // fine
            } else if looks_like_guid(t) {
                warnings.push(PlanIssue::new(
                    "custom-type-guid",
                    format!("custom GPT type GUID {t}; verify it is the intended type"),
                ));
            } else if MBR_KNOWN_TYPES.contains(&t) {
                blockers.push(PlanIssue::new(
                    "type-kind-mismatch",
                    format!(
                        "{t:?} is an MBR type name; on GPT use the corresponding GPT type (e.g. \"Linux filesystem\" or \"Microsoft Basic Data\") or a type GUID"
                    ),
                ));
            } else {
                blockers.push(PlanIssue::new(
                    "unknown-type",
                    format!("unknown GPT type {t:?}; supply a known type name or a type GUID"),
                ));
            }
        }
        TableKind::Mbr => {
            if MBR_KNOWN_TYPES.contains(&t) {
                // fine (EFI System is MBR type 0xef)
            } else if GPT_KNOWN_TYPES.contains(&t) {
                blockers.push(PlanIssue::new(
                    "type-kind-mismatch",
                    format!("{t:?} is a GPT-only type; it has no MBR type byte"),
                ));
            } else {
                blockers.push(PlanIssue::new(
                    "unknown-type",
                    format!("unknown MBR type {t:?}; supply a known MBR type name"),
                ));
            }
        }
        TableKind::Unknown => {
            warnings.push(PlanIssue::new(
                "type-unchecked",
                format!("table kind unknown; type {t:?} not validated"),
            ));
        }
    }
}

// ---------- create ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateRequest {
    /// The chosen free gap (or a sub-range of one), as reported by
    /// `LayoutAnalysis::gaps`. The new partition is placed at the
    /// start of this range, aligned up when `align` is set.
    pub gap: SectorRange,
    pub size_bytes: u64,
    /// GPT type name / type GUID, or MBR type name.
    pub type_name: String,
    /// GPT partition name (ignored, with a warning, on MBR).
    pub name: String,
    /// Filesystem to create afterwards; `None` leaves it raw.
    pub filesystem: Option<String>,
    /// Align start and size to the layout alignment (1 MiB default).
    pub align: bool,
    pub disk_read_only: bool,
}

impl CreateRequest {
    pub fn new(gap: SectorRange, size_bytes: u64, type_name: &str) -> Self {
        Self {
            gap,
            size_bytes,
            type_name: type_name.into(),
            name: String::new(),
            filesystem: None,
            align: true,
            disk_read_only: false,
        }
    }
}

/// Validate creating a partition in `request.gap`. Pure: computes
/// the aligned start/end, slot availability and type sanity, and
/// returns the step plan an executor would follow.
pub fn plan_create(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &CreateRequest,
) -> OperationPlan {
    plan_create_with_options(
        table,
        disk_size_bytes,
        sector_size,
        LayoutOptions::default(),
        request,
    )
}

pub fn plan_create_with_options(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    options: LayoutOptions,
    request: &CreateRequest,
) -> OperationPlan {
    let analysis = analyze_layout_with_options(table, disk_size_bytes, sector_size, options);
    let before = preview_existing(&analysis);
    let mut blockers = common_blockers(table, &analysis, true);
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if request.disk_read_only {
        blockers.push(PlanIssue::new("disk-read-only", "disk is read-only".into()));
    }
    type_issues(
        analysis.table_kind,
        &request.type_name,
        &mut blockers,
        &mut warnings,
    );
    if request
        .name
        .chars()
        .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        blockers.push(PlanIssue::new(
            "invalid-name",
            "partition name contains control or format characters".into(),
        ));
    }
    if analysis.table_kind.is_gpt_family()
        && request.name.encode_utf16().count() > GPT_MAX_NAME_UTF16_UNITS
    {
        blockers.push(PlanIssue::new(
            "name-too-long",
            format!(
                "GPT partition names hold at most {GPT_MAX_NAME_UTF16_UNITS} UTF-16 code units; this name needs {}",
                request.name.encode_utf16().count()
            ),
        ));
    }
    if analysis.table_kind == TableKind::Mbr && !request.name.is_empty() {
        warnings.push(PlanIssue::new(
            "name-ignored-on-mbr",
            "MBR partitions have no name field; the name would be dropped".into(),
        ));
    }
    if let Some(fs) = &request.filesystem {
        if fs.trim().is_empty() {
            blockers.push(PlanIssue::new(
                "missing-filesystem",
                "filesystem name is empty; use None for a raw partition".into(),
            ));
        } else if !KNOWN_FILESYSTEMS.contains(&fs.trim().to_ascii_lowercase().as_str()) {
            warnings.push(PlanIssue::new(
                "unknown-filesystem",
                format!(
                    "filesystem {fs:?} is not one this tool recognises; mkfs support unverified"
                ),
            ));
        }
    }

    // Slot availability / would-be index: smallest unused index
    // within the table kind's slot count.
    let max_index = analysis.limits.max_partitions.unwrap_or(u32::MAX);
    let used_indices: Vec<u32> = table.partitions.iter().map(|p| p.index).collect();
    let new_index = (1..=max_index).find(|i| !used_indices.contains(i));
    if new_index.is_none() {
        blockers.push(PlanIssue::new(
            "no-free-slot",
            format!(
                "{} table already uses all {max_index} partition slot(s)",
                analysis.table_kind.label()
            ),
        ));
    }

    // Geometry: gap must be real free space, size must fit aligned.
    let align = analysis.alignment_sectors;
    let mut resulting: Option<SectorRange> = None;
    let mut max_size_bytes: Option<u64> = None;
    if request.size_bytes == 0 {
        blockers.push(PlanIssue::new("zero-size", "partition size is zero".into()));
    }
    if !request.gap.is_valid() {
        blockers.push(PlanIssue::new(
            "invalid-gap",
            format!("chosen gap {} is not a valid range", request.gap),
        ));
    } else if analysis.geometry_valid && analysis.gap_containing(&request.gap).is_none() {
        blockers.push(PlanIssue::new(
            "gap-not-free",
            format!(
                "chosen gap {} is not inside any free gap; it overlaps a partition, reserved structures, or lies outside the usable range",
                request.gap
            ),
        ));
    } else if analysis.geometry_valid {
        let start = if request.align {
            align_up(request.gap.first_lba, align)
        } else {
            Some(request.gap.first_lba)
        };
        match start {
            None => blockers.push(PlanIssue::new(
                "overflow",
                "aligned start overflows the LBA space".into(),
            )),
            Some(start) if start > request.gap.last_lba => {
                blockers.push(PlanIssue::new(
                    "gap-too-small",
                    format!(
                        "gap {} has no room after {}-sector alignment",
                        request.gap, align
                    ),
                ));
                max_size_bytes = Some(0);
            }
            Some(start) => {
                let gap_sectors = request.gap.last_lba - start + 1;
                max_size_bytes = Some(if request.align {
                    bytes_for_sectors(align_down(gap_sectors, align).unwrap_or(0), sector_size)
                } else {
                    bytes_for_sectors(gap_sectors, sector_size)
                });
                if !request.align && align > 1 && start % align != 0 {
                    warnings.push(PlanIssue::new(
                        "unaligned-start",
                        format!(
                            "start LBA {start} is not {}-sector aligned; this can hurt SSD/Advanced Format performance",
                            align
                        ),
                    ));
                }
                if request.size_bytes > 0 {
                    match sectors_for_bytes(request.size_bytes, sector_size) {
                        None => blockers.push(PlanIssue::new(
                            "overflow",
                            format!(
                                "size {} overflows sector arithmetic at {sector_size}-byte sectors",
                                human_bytes(request.size_bytes)
                            ),
                        )),
                        Some(mut sectors) => {
                            if request.align && align > 1 {
                                match align_up(sectors, align) {
                                    Some(rounded) => {
                                        if rounded != sectors {
                                            warnings.push(PlanIssue::new(
                                                "size-rounded-up",
                                                format!(
                                                    "size rounded up from {} to {} for alignment",
                                                    human_bytes(request.size_bytes),
                                                    human_bytes(bytes_for_sectors(
                                                        rounded,
                                                        sector_size
                                                    ))
                                                ),
                                            ));
                                        }
                                        sectors = rounded;
                                    }
                                    None => blockers.push(PlanIssue::new(
                                        "overflow",
                                        "aligned size overflows the LBA space".into(),
                                    )),
                                }
                            }
                            if sectors > gap_sectors {
                                blockers.push(PlanIssue::new(
                                    "gap-too-small",
                                    format!(
                                        "requested {} does not fit the chosen gap; at most {} fits after alignment",
                                        human_bytes(bytes_for_sectors(sectors, sector_size)),
                                        human_bytes(max_size_bytes.unwrap_or(0))
                                    ),
                                ));
                            } else {
                                resulting = Some(SectorRange::new(start, start + sectors - 1));
                            }
                        }
                    }
                }
            }
        }
    }
    if request.size_bytes > 0
        && request.size_bytes < DEFAULT_ALIGNMENT_BYTES
        && !matches!(request.type_name.trim(), "BIOS Boot" | "Microsoft Reserved")
    {
        warnings.push(PlanIssue::new(
            "very-small-partition",
            format!(
                "{} is smaller than 1 MiB; most filesystems need more room than that",
                human_bytes(request.size_bytes)
            ),
        ));
    }
    if request.type_name.trim() == "EFI System"
        && request.size_bytes > 0
        && request.size_bytes < 100 * 1024 * 1024
    {
        warnings.push(PlanIssue::new(
            "small-efi-system",
            "EFI System partitions are conventionally at least 100 MiB (Windows expects 260 MiB on Advanced Format disks)".into(),
        ));
    }

    let mut after = before.clone();
    if let Some(range) = resulting {
        after.push(PreviewRange {
            index: new_index,
            label: format!(
                "new {} partition{}",
                request.type_name.trim(),
                if request.name.is_empty() {
                    String::new()
                } else {
                    format!(" {:?}", request.name)
                }
            ),
            range,
            kind: PreviewKind::New,
        });
        sort_preview(&mut after);
    }

    let mut steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup exists before modifying the partition table".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            "Require the user to type the disk name to confirm".into(),
        ),
    ];
    if let (Some(range), Some(index)) = (resulting, new_index) {
        steps.push(step(
            PlanStepKind::WritePartitionEntry,
            format!(
                "Write partition #{index} ({}) at {range} ({})",
                request.type_name.trim(),
                human_bytes(range.bytes(sector_size))
            ),
        ));
    }
    steps.push(step(
        PlanStepKind::RereadPartitionTable,
        "Ask the kernel to re-read the partition table and verify the new device node".into(),
    ));
    if let Some(fs) = &request.filesystem {
        if !fs.trim().is_empty() {
            steps.push(step(
                PlanStepKind::CreateFilesystem,
                format!("Create a {} filesystem on the new partition", fs.trim()),
            ));
        }
    }
    steps.push(step(
        PlanStepKind::VerifyLayout,
        "Re-analyse the layout and confirm ranges, alignment and CRCs".into(),
    ));
    if analysis.table_kind == TableKind::Hybrid {
        notes.push(
            "hybrid MBR would also need its MBR side updated; this plan covers the GPT side only"
                .into(),
        );
    }

    finish_plan(
        PlanKind::Create,
        new_index,
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting,
        None,
        None,
        max_size_bytes,
        None,
    )
}

// ---------- delete ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    pub index: u32,
    pub flags: PartitionFlags,
    pub disk_read_only: bool,
}

impl DeleteRequest {
    pub fn new(index: u32) -> Self {
        Self {
            index,
            flags: PartitionFlags::default(),
            disk_read_only: false,
        }
    }
}

/// Validate deleting partition `request.index`. Mounted, system
/// and boot partitions are blockers, as are EFI System / BIOS
/// Boot partitions (boot-critical by type, whatever the flags say).
pub fn plan_delete(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &DeleteRequest,
) -> OperationPlan {
    let analysis = analyze_layout(table, disk_size_bytes, sector_size);
    let before = preview_existing(&analysis);
    // Overlap only blocks when the target itself is involved.
    let mut blockers = common_blockers(table, &analysis, false);
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if request.disk_read_only || request.flags.read_only {
        blockers.push(PlanIssue::new(
            "read-only",
            format!("partition #{} or its disk is read-only", request.index),
        ));
    }
    let target = table.partitions.iter().find(|p| p.index == request.index);
    let mut freed: Option<SectorRange> = None;
    let mut after = before.clone();
    match target {
        None => blockers.push(PlanIssue::new(
            "unknown-partition",
            format!("no partition #{} in the table", request.index),
        )),
        Some(p) => {
            let range = SectorRange::new(p.first_lba, p.last_lba);
            if !range.is_valid() {
                blockers.push(PlanIssue::new(
                    "invalid-range",
                    format!("partition #{} has invalid range {range}", p.index),
                ));
            }
            if request.flags.mounted {
                blockers.push(PlanIssue::new(
                    "mounted",
                    format!(
                        "partition #{} is mounted; unmount it before deleting",
                        p.index
                    ),
                ));
            }
            if request.flags.system {
                blockers.push(PlanIssue::new(
                    "system-partition",
                    format!(
                        "partition #{} holds a system mount and must not be deleted",
                        p.index
                    ),
                ));
            }
            if request.flags.boot || p.bootable {
                blockers.push(PlanIssue::new(
                    "boot-partition",
                    format!(
                        "partition #{} is a boot partition{}; deleting it can make the machine unbootable",
                        p.index,
                        if p.bootable {
                            " (boot flag set in the table)"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            if matches!(p.type_name.as_str(), "EFI System" | "BIOS Boot") {
                blockers.push(PlanIssue::new(
                    "boot-critical-type",
                    format!(
                        "partition #{} is a {} partition; deleting it can make the machine unbootable",
                        p.index, p.type_name
                    ),
                ));
            }
            if analysis
                .overlaps
                .iter()
                .any(|o| o.a_index == p.index || o.b_index == p.index)
            {
                blockers.push(PlanIssue::new(
                    "target-overlaps",
                    format!(
                        "partition #{} overlaps another partition; the layout is ambiguous",
                        p.index
                    ),
                ));
            }
            if p.type_name == "Microsoft Reserved" {
                warnings.push(PlanIssue::new(
                    "microsoft-reserved",
                    "Microsoft Reserved partitions are expected by Windows disk management; deleting one is unusual".into(),
                ));
            }
            if p.type_name.contains("swap") {
                warnings.push(PlanIssue::new(
                    "swap-partition",
                    "swap partition: remove its fstab/resume references or boot may stall waiting for it".into(),
                ));
            }
            warnings.push(PlanIssue::new(
                "data-loss",
                format!(
                    "deleting partition #{} ({}, {}) destroys access to all data on it",
                    p.index,
                    p.type_name,
                    human_bytes(range.bytes(sector_size))
                ),
            ));
            if range.is_valid() {
                // Freed space merges with adjacent free gaps.
                let mut merged = range;
                for gap in &analysis.gaps {
                    if gap.range.is_adjacent_to(&merged) {
                        merged = SectorRange::new(
                            merged.first_lba.min(gap.range.first_lba),
                            merged.last_lba.max(gap.range.last_lba),
                        );
                    }
                }
                freed = Some(merged);
                after.retain(|r| r.index != Some(p.index));
                after.push(PreviewRange {
                    index: None,
                    label: "free space after deletion".into(),
                    range: merged,
                    kind: PreviewKind::Free,
                });
                sort_preview(&mut after);
            }
            if let Some(guid) = &p.unique_guid {
                notes.push(format!(
                    "unique GUID {guid} may be referenced by fstab/bootloader entries; update them after deletion"
                ));
            }
        }
    }

    let steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup of the partition's data exists".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            format!(
                "Require the user to type the partition identifier (#{}) to confirm",
                request.index
            ),
        ),
        step(
            PlanStepKind::DeletePartitionEntry,
            format!(
                "Remove partition #{} from the {} table",
                request.index,
                analysis.table_kind.label()
            ),
        ),
        step(
            PlanStepKind::RereadPartitionTable,
            "Ask the kernel to re-read the partition table".into(),
        ),
        step(
            PlanStepKind::UpdateReferences,
            "Remove stale fstab/bootloader references to the deleted partition".into(),
        ),
        step(
            PlanStepKind::VerifyLayout,
            "Re-analyse the layout and confirm the freed gap and CRCs".into(),
        ),
    ];

    finish_plan(
        PlanKind::Delete,
        Some(request.index),
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        None,
        freed,
        None,
        None,
        None,
    )
}

// ---------- resize ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResizeRequest {
    pub index: u32,
    pub new_size_bytes: u64,
    pub flags: PartitionFlags,
    pub disk_read_only: bool,
    /// Caller-supplied minimum partition size (filesystem minimum),
    /// required for shrink.
    pub min_size_bytes: Option<u64>,
    /// Caller-supplied bytes in use by the filesystem; the shrink
    /// floor is the larger of this and `min_size_bytes`.
    pub filesystem_used_bytes: Option<u64>,
    /// Round the new size up to the layout alignment.
    pub align_end: bool,
}

impl ResizeRequest {
    pub fn new(index: u32, new_size_bytes: u64) -> Self {
        Self {
            index,
            new_size_bytes,
            flags: PartitionFlags::default(),
            disk_read_only: false,
            min_size_bytes: None,
            filesystem_used_bytes: None,
            align_end: true,
        }
    }
}

/// Validate growing or shrinking partition `request.index` to
/// `new_size_bytes`. Grow is bounded by the following free gap;
/// shrink requires a caller-supplied floor and an unmounted
/// partition (most filesystems shrink offline only). The start
/// LBA never moves: this planner does not model partition moves.
pub fn plan_resize(
    table: &PartitionTable,
    disk_size_bytes: u64,
    sector_size: u64,
    request: &ResizeRequest,
) -> OperationPlan {
    let analysis = analyze_layout(table, disk_size_bytes, sector_size);
    let before = preview_existing(&analysis);
    let mut blockers = common_blockers(table, &analysis, true);
    let mut warnings: Vec<PlanIssue> = Vec::new();
    let mut notes: Vec<String> = vec![
        "the partition start LBA does not move; growing into preceding free space would require a move, which this planner does not model"
            .into(),
    ];

    if request.disk_read_only || request.flags.read_only {
        blockers.push(PlanIssue::new(
            "read-only",
            format!("partition #{} or its disk is read-only", request.index),
        ));
    }
    if request.new_size_bytes == 0 {
        blockers.push(PlanIssue::new(
            "zero-size",
            "new size is zero; use a delete plan to remove the partition".into(),
        ));
    }

    let target = table.partitions.iter().find(|p| p.index == request.index);
    let mut kind = PlanKind::NoChange;
    let mut resulting: Option<SectorRange> = None;
    let mut freed: Option<SectorRange> = None;
    let mut consumed: Option<SectorRange> = None;
    let mut max_size_bytes: Option<u64> = None;
    let mut min_size_bytes: Option<u64> = None;
    let mut after = before.clone();

    match target {
        None => blockers.push(PlanIssue::new(
            "unknown-partition",
            format!("no partition #{} in the table", request.index),
        )),
        Some(p) => {
            let range = SectorRange::new(p.first_lba, p.last_lba);
            if analysis.out_of_bounds.iter().any(|o| o.index == p.index) {
                blockers.push(PlanIssue::new(
                    "target-out-of-bounds",
                    format!(
                        "partition #{} {} is outside the usable range; repair the layout before resizing",
                        p.index, range
                    ),
                ));
            }
            if !range.is_valid() {
                blockers.push(PlanIssue::new(
                    "invalid-range",
                    format!("partition #{} has invalid range {range}", p.index),
                ));
            } else if analysis.geometry_valid && request.new_size_bytes > 0 {
                let current_sectors = range.sectors();
                let align = analysis.alignment_sectors;
                let requested = sectors_for_bytes(request.new_size_bytes, sector_size);
                let new_sectors = match requested {
                    None => {
                        blockers.push(PlanIssue::new(
                            "overflow",
                            format!(
                                "new size {} overflows sector arithmetic at {sector_size}-byte sectors",
                                human_bytes(request.new_size_bytes)
                            ),
                        ));
                        None
                    }
                    Some(mut sectors) => {
                        if request.align_end && align > 1 {
                            match align_up(sectors, align) {
                                Some(rounded) => {
                                    if rounded != sectors {
                                        warnings.push(PlanIssue::new(
                                            "size-rounded-up",
                                            format!(
                                                "new size rounded up from {} to {} for alignment",
                                                human_bytes(request.new_size_bytes),
                                                human_bytes(bytes_for_sectors(
                                                    rounded,
                                                    sector_size
                                                ))
                                            ),
                                        ));
                                    }
                                    sectors = rounded;
                                }
                                None => blockers.push(PlanIssue::new(
                                    "overflow",
                                    "aligned new size overflows the LBA space".into(),
                                )),
                            }
                        }
                        Some(sectors)
                    }
                };
                if let Some(new_sectors) = new_sectors {
                    let new_last = range
                        .first_lba
                        .checked_add(new_sectors)
                        .and_then(|end| end.checked_sub(1));
                    match new_last {
                        None => blockers.push(PlanIssue::new(
                            "overflow",
                            "new end LBA overflows the LBA space".into(),
                        )),
                        Some(new_last) => {
                            let new_range = SectorRange::new(range.first_lba, new_last);
                            if new_sectors == current_sectors {
                                kind = PlanKind::NoChange;
                                warnings.push(PlanIssue::new(
                                    "no-change",
                                    format!(
                                        "partition #{} is already {}",
                                        p.index,
                                        human_bytes(range.bytes(sector_size))
                                    ),
                                ));
                                resulting = Some(range);
                            } else if new_sectors > current_sectors {
                                kind = PlanKind::ResizeGrow;
                                // Bound: next partition start, or the
                                // end of the usable range.
                                let boundary = analysis
                                    .used
                                    .iter()
                                    .filter(|u| {
                                        u.index != p.index && u.range.first_lba > range.last_lba
                                    })
                                    .map(|u| u.range.first_lba)
                                    .min()
                                    .unwrap_or_else(|| {
                                        analysis
                                            .usable
                                            .map(|u| u.last_lba.saturating_add(1))
                                            .unwrap_or(0)
                                    });
                                let max_last = boundary
                                    .saturating_sub(1)
                                    .min(analysis.usable.map(|u| u.last_lba).unwrap_or(u64::MAX));
                                let max_sectors = if max_last >= range.first_lba {
                                    max_last - range.first_lba + 1
                                } else {
                                    0
                                };
                                max_size_bytes = Some(bytes_for_sectors(
                                    if request.align_end {
                                        align_down(max_sectors, align).unwrap_or(0)
                                    } else {
                                        max_sectors
                                    },
                                    sector_size,
                                ));
                                if new_last > max_last {
                                    blockers.push(PlanIssue::new(
                                        "insufficient-following-gap",
                                        format!(
                                            "growing partition #{} to {} needs free space up to LBA {new_last}, but only up to LBA {max_last} is free; at most {} fits",
                                            p.index,
                                            human_bytes(new_range.bytes(sector_size)),
                                            human_bytes(max_size_bytes.unwrap_or(0))
                                        ),
                                    ));
                                } else {
                                    resulting = Some(new_range);
                                    consumed = Some(SectorRange::new(range.last_lba + 1, new_last));
                                }
                                if request.flags.mounted {
                                    warnings.push(PlanIssue::new(
                                        "mounted-grow",
                                        "partition is mounted; online filesystem grow is filesystem-dependent and must be verified for this filesystem".into(),
                                    ));
                                }
                                if request.flags.system || request.flags.boot || p.bootable {
                                    warnings.push(PlanIssue::new(
                                        "system-or-boot-grow",
                                        "growing a system/boot partition: verify bootloader and firmware expectations afterwards".into(),
                                    ));
                                }
                            } else {
                                kind = PlanKind::ResizeShrink;
                                let floor =
                                    match (request.min_size_bytes, request.filesystem_used_bytes) {
                                        (None, None) => None,
                                        (a, b) => Some(a.unwrap_or(0).max(b.unwrap_or(0))),
                                    };
                                match floor {
                                    None => blockers.push(PlanIssue::new(
                                        "missing-shrink-floor",
                                        "shrink requires a caller-supplied minimum size or filesystem-used floor; the planner does not guess filesystem minimums".into(),
                                    )),
                                    Some(floor) => {
                                        min_size_bytes = Some(floor);
                                        if floor > range.bytes(sector_size) {
                                            warnings.push(PlanIssue::new(
                                                "floor-above-current",
                                                format!(
                                                    "supplied floor {} exceeds the current size {}; caller data looks inconsistent",
                                                    human_bytes(floor),
                                                    human_bytes(range.bytes(sector_size))
                                                ),
                                            ));
                                        }
                                        if new_range.bytes(sector_size) < floor {
                                            blockers.push(PlanIssue::new(
                                                "below-shrink-floor",
                                                format!(
                                                    "new size {} is below the supplied floor {} (filesystem minimum / bytes in use)",
                                                    human_bytes(new_range.bytes(sector_size)),
                                                    human_bytes(floor)
                                                ),
                                            ));
                                        } else {
                                            resulting = Some(new_range);
                                            freed = Some(SectorRange::new(
                                                new_last + 1,
                                                range.last_lba,
                                            ));
                                        }
                                    }
                                }
                                if request.flags.mounted {
                                    blockers.push(PlanIssue::new(
                                        "mounted-shrink",
                                        format!(
                                            "partition #{} is mounted; most filesystems shrink offline only, unmount first",
                                            p.index
                                        ),
                                    ));
                                }
                                if matches!(p.type_name.as_str(), "EFI System" | "BIOS Boot")
                                    || request.flags.boot
                                    || p.bootable
                                {
                                    blockers.push(PlanIssue::new(
                                        "boot-partition-shrink",
                                        format!(
                                            "partition #{} is boot-critical ({}); shrinking it risks an unbootable machine",
                                            p.index, p.type_name
                                        ),
                                    ));
                                }
                                if request.flags.system {
                                    warnings.push(PlanIssue::new(
                                        "system-shrink",
                                        "shrinking a system partition: do it from rescue media, not the running system".into(),
                                    ));
                                }
                                warnings.push(PlanIssue::new(
                                    "shrink-data-risk",
                                    "shrinking moves filesystem data; a power loss mid-shrink can destroy the filesystem".into(),
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(new_range) = resulting {
                for entry in after.iter_mut() {
                    if entry.index == Some(p.index) {
                        entry.range = new_range;
                        if kind != PlanKind::NoChange {
                            entry.kind = PreviewKind::Resized;
                        }
                    }
                }
                if let Some(f) = freed {
                    after.push(PreviewRange {
                        index: None,
                        label: "freed by shrink".into(),
                        range: f,
                        kind: PreviewKind::Free,
                    });
                }
                sort_preview(&mut after);
            }
        }
    }

    let mut steps = vec![
        step(
            PlanStepKind::VerifyBackup,
            "Verify a current backup exists before resizing".into(),
        ),
        step(
            PlanStepKind::TypedConfirmation,
            format!(
                "Require the user to type the partition identifier (#{}) to confirm",
                request.index
            ),
        ),
    ];
    match kind {
        PlanKind::ResizeShrink => {
            if request.flags.mounted {
                steps.push(step(
                    PlanStepKind::Unmount,
                    format!("Unmount partition #{} before shrinking", request.index),
                ));
            }
            steps.push(step(
                PlanStepKind::CheckFilesystem,
                "Run a filesystem check; never shrink a dirty filesystem".into(),
            ));
            steps.push(step(
                PlanStepKind::ShrinkFilesystem,
                format!(
                    "Shrink the filesystem to at most {} first",
                    human_bytes(request.new_size_bytes)
                ),
            ));
            steps.push(step(
                PlanStepKind::ResizePartitionEntry,
                "Then shrink the partition entry to match".into(),
            ));
        }
        PlanKind::ResizeGrow => {
            steps.push(step(
                PlanStepKind::ResizePartitionEntry,
                "Grow the partition entry into the following free gap first".into(),
            ));
            steps.push(step(
                PlanStepKind::RereadPartitionTable,
                "Ask the kernel to re-read the partition table".into(),
            ));
            steps.push(step(
                PlanStepKind::GrowFilesystem,
                format!(
                    "Grow the filesystem to fill {}",
                    human_bytes(request.new_size_bytes)
                ),
            ));
            steps.push(step(
                PlanStepKind::CheckFilesystem,
                "Run a filesystem check after growing".into(),
            ));
        }
        _ => {}
    }
    if kind == PlanKind::ResizeShrink {
        steps.push(step(
            PlanStepKind::RereadPartitionTable,
            "Ask the kernel to re-read the partition table".into(),
        ));
    }
    steps.push(step(
        PlanStepKind::VerifyLayout,
        "Re-analyse the layout and confirm ranges, alignment and CRCs".into(),
    ));
    notes.push(
        "current size and filesystem state must be re-verified immediately before any future execution; this plan reflects the table as supplied"
            .into(),
    );

    finish_plan(
        kind,
        Some(request.index),
        blockers,
        warnings,
        notes,
        steps,
        before,
        after,
        resulting,
        freed,
        consumed,
        max_size_bytes,
        min_size_bytes,
    )
}

// ---------- table vs live disk cross-check ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchStatus {
    /// Number, size and start all agree.
    Matched,
    /// Size agrees but the live partition reports no start sector,
    /// so the start cannot be verified (common off Linux).
    MatchedStartUnknown,
    SizeMismatch,
    StartMismatch,
    SizeAndStartMismatch,
    /// In the table, absent from the live disk.
    MissingLive,
    /// On the live disk, absent from the table.
    MissingInTable,
    /// Live partition with no number; cannot be matched by number.
    UnnumberedLive,
}

impl MatchStatus {
    pub fn label(self) -> &'static str {
        match self {
            MatchStatus::Matched => "matched",
            MatchStatus::MatchedStartUnknown => "matched (start unverified)",
            MatchStatus::SizeMismatch => "size mismatch",
            MatchStatus::StartMismatch => "start mismatch",
            MatchStatus::SizeAndStartMismatch => "size and start mismatch",
            MatchStatus::MissingLive => "in table, not on live disk",
            MatchStatus::MissingInTable => "on live disk, not in table",
            MatchStatus::UnnumberedLive => "live partition without a number",
        }
    }
    pub fn is_mismatch(self) -> bool {
        matches!(
            self,
            MatchStatus::SizeMismatch
                | MatchStatus::StartMismatch
                | MatchStatus::SizeAndStartMismatch
                | MatchStatus::MissingLive
                | MatchStatus::MissingInTable
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossCheckEntry {
    /// Table index / live partition number, when either exists.
    pub index: Option<u32>,
    pub status: MatchStatus,
    pub table_range: Option<SectorRange>,
    pub table_size_bytes: Option<u64>,
    pub live_name: Option<String>,
    pub live_size_bytes: Option<u64>,
    /// Live start converted to this table's LBA units, when the
    /// live partition reported a start sector.
    pub live_first_lba: Option<u64>,
    pub messages: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossCheckReport {
    pub entries: Vec<CrossCheckEntry>,
    pub matched: usize,
    pub start_unknown: usize,
    pub mismatched: usize,
    pub missing_live: usize,
    pub missing_in_table: usize,
    pub warnings: Vec<String>,
}

impl CrossCheckReport {
    /// True when nothing disagrees (unverified starts are reported
    /// separately and do not count as agreement or disagreement).
    pub fn is_consistent(&self) -> bool {
        self.mismatched == 0 && self.missing_live == 0 && self.missing_in_table == 0
    }
    pub fn summary(&self) -> String {
        format!(
            "{} matched, {} matched with unverified start, {} mismatched, {} missing live, {} missing in table",
            self.matched,
            self.start_unknown,
            self.mismatched,
            self.missing_live,
            self.missing_in_table
        )
    }
}

/// Cross-check a parsed table against the live `Disk` snapshot,
/// matching by partition number. Live `start_sector` values are
/// in 512-byte sectors (the sysfs convention recorded on
/// `Partition`), so they are converted into `sector_size` LBAs;
/// a start that does not land on an LBA boundary is reported as
/// a mismatch rather than rounded into agreement.
pub fn cross_check_table_vs_disk(
    table: &PartitionTable,
    disk: &Disk,
    sector_size: u64,
) -> CrossCheckReport {
    let mut entries: Vec<CrossCheckEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if !sector_size_valid(sector_size) {
        warnings.push(format!(
            "sector size {sector_size} is invalid; size comparisons use it as given and may be meaningless"
        ));
    }
    // Duplicate live numbers make matching ambiguous; say so.
    let mut live_numbers: Vec<u32> = Vec::new();
    for p in &disk.partitions {
        if let Some(n) = p.number {
            if live_numbers.contains(&n) {
                warnings.push(format!(
                    "live disk reports partition number {n} more than once; matching uses the first"
                ));
            } else {
                live_numbers.push(n);
            }
        }
    }

    for tp in &table.partitions {
        let range = SectorRange::new(tp.first_lba, tp.last_lba);
        let table_size = range.bytes(sector_size);
        let live = disk.partitions.iter().find(|p| p.number == Some(tp.index));
        match live {
            None => entries.push(CrossCheckEntry {
                index: Some(tp.index),
                status: MatchStatus::MissingLive,
                table_range: Some(range),
                table_size_bytes: Some(table_size),
                live_name: None,
                live_size_bytes: None,
                live_first_lba: None,
                messages: vec![format!(
                    "table partition #{} ({}) has no live counterpart on {}",
                    tp.index, tp.type_name, disk.name
                )],
            }),
            Some(p) => {
                let mut messages = Vec::new();
                let size_ok = p.size_bytes == table_size;
                if !size_ok {
                    messages.push(format!(
                        "partition #{} size differs: table {} vs live {} ({} )",
                        tp.index,
                        human_bytes(table_size),
                        human_bytes(p.size_bytes),
                        p.name
                    ));
                }
                // Convert the 512-byte-sector start into table LBAs.
                let (live_first_lba, start_state) = match p.start_sector {
                    None => {
                        messages.push(format!(
                            "live partition {} reports no start sector; start unverified",
                            p.name
                        ));
                        (None, None)
                    }
                    Some(start512) => {
                        let start_bytes = start512.saturating_mul(512);
                        if sector_size == 0 || start_bytes % sector_size != 0 {
                            messages.push(format!(
                                "live start of {} (512-byte sector {start512}) does not land on a {sector_size}-byte LBA boundary",
                                p.name
                            ));
                            (None, Some(false))
                        } else {
                            let lba = start_bytes / sector_size;
                            let ok = lba == tp.first_lba;
                            if !ok {
                                messages.push(format!(
                                    "partition #{} start differs: table LBA {} vs live LBA {lba} ({})",
                                    tp.index, tp.first_lba, p.name
                                ));
                            }
                            (Some(lba), Some(ok))
                        }
                    }
                };
                let status = match (size_ok, start_state) {
                    (true, Some(true)) => MatchStatus::Matched,
                    (true, None) => MatchStatus::MatchedStartUnknown,
                    (true, Some(false)) => MatchStatus::StartMismatch,
                    (false, Some(true)) | (false, None) => MatchStatus::SizeMismatch,
                    (false, Some(false)) => MatchStatus::SizeAndStartMismatch,
                };
                entries.push(CrossCheckEntry {
                    index: Some(tp.index),
                    status,
                    table_range: Some(range),
                    table_size_bytes: Some(table_size),
                    live_name: Some(p.name.clone()),
                    live_size_bytes: Some(p.size_bytes),
                    live_first_lba,
                    messages,
                });
            }
        }
    }

    for p in &disk.partitions {
        match p.number {
            None => entries.push(CrossCheckEntry {
                index: None,
                status: MatchStatus::UnnumberedLive,
                table_range: None,
                table_size_bytes: None,
                live_name: Some(p.name.clone()),
                live_size_bytes: Some(p.size_bytes),
                live_first_lba: None,
                messages: vec![format!(
                    "live partition {} has no number and cannot be matched to the table",
                    p.name
                )],
            }),
            Some(n) if !table.partitions.iter().any(|tp| tp.index == n) => {
                entries.push(CrossCheckEntry {
                    index: Some(n),
                    status: MatchStatus::MissingInTable,
                    table_range: None,
                    table_size_bytes: None,
                    live_name: Some(p.name.clone()),
                    live_size_bytes: Some(p.size_bytes),
                    live_first_lba: p
                        .start_sector
                        .map(|s| s.saturating_mul(512) / sector_size.max(1)),
                    messages: vec![format!(
                        "live partition {} (#{n}) is not in the table; the table may be stale or from another disk",
                        p.name
                    )],
                })
            }
            _ => {}
        }
    }

    if disk.size_bytes > 0 {
        for tp in &table.partitions {
            let end_bytes = bytes_for_sectors(tp.last_lba.saturating_add(1), sector_size);
            if end_bytes > disk.size_bytes {
                warnings.push(format!(
                    "table partition #{} ends at {} but live disk {} is {}",
                    tp.index,
                    human_bytes(end_bytes),
                    disk.name,
                    human_bytes(disk.size_bytes)
                ));
            }
        }
    }

    let count = |s: MatchStatus| entries.iter().filter(|e| e.status == s).count();
    CrossCheckReport {
        matched: count(MatchStatus::Matched),
        start_unknown: count(MatchStatus::MatchedStartUnknown),
        mismatched: entries.iter().filter(|e| e.status.is_mismatch()).count()
            - count(MatchStatus::MissingLive)
            - count(MatchStatus::MissingInTable),
        missing_live: count(MatchStatus::MissingLive),
        missing_in_table: count(MatchStatus::MissingInTable),
        entries,
        warnings,
    }
}

/// Convenience: table partition lookup by index (re-exported shape
/// so callers do not need to reach into `table` for planning).
pub fn table_partition<'a>(table: &'a PartitionTable, index: u32) -> Option<&'a TablePartition> {
    table.partitions.iter().find(|p| p.index == index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiskKind, Health, Partition};

    const MIB: u64 = 1024 * 1024;
    // 100 MiB disk at 512-byte sectors = 204_800 sectors.
    // GPT usable (128 entries): 34 ..= 204_766.
    const DISK: u64 = 100 * MIB;
    const SECTOR: u64 = 512;

    fn tp(index: u32, first: u64, last: u64, type_name: &str) -> TablePartition {
        TablePartition {
            index,
            type_name: type_name.into(),
            first_lba: first,
            last_lba: last,
            name: String::new(),
            unique_guid: None,
            bootable: false,
        }
    }
    fn table(kind: &'static str, partitions: Vec<TablePartition>) -> PartitionTable {
        PartitionTable {
            kind,
            disk_guid: None,
            partitions,
            header_crc_ok: None,
            entries_crc_ok: None,
            warnings: Vec::new(),
        }
    }
    /// p1: 2048..=43007 (20 MiB), p2: 61440..=102399 (20 MiB).
    /// Gaps: head 34..=2047, middle 43008..=61439 (9 MiB),
    /// tail 102400..=204766.
    fn gpt_two() -> PartitionTable {
        table(
            "GPT",
            vec![
                tp(1, 2048, 43007, "EFI System"),
                tp(2, 61440, 102399, "Linux filesystem"),
            ],
        )
    }

    #[test]
    fn geometry_helpers_overflow_safe() {
        assert_eq!(align_up(0, 2048), Some(0));
        assert_eq!(align_up(2049, 2048), Some(4096));
        assert_eq!(align_up(u64::MAX, 2048), None);
        assert_eq!(align_up(5, 0), None);
        assert_eq!(align_down(4095, 2048), Some(2048));
        assert_eq!(align_down(5, 0), None);
        assert_eq!(sectors_for_bytes(1, 512), Some(1));
        assert_eq!(sectors_for_bytes(512, 512), Some(1));
        assert_eq!(sectors_for_bytes(513, 512), Some(2));
        assert_eq!(sectors_for_bytes(u64::MAX, 512), None);
        assert_eq!(sectors_for_bytes(10, 0), None);
        assert_eq!(bytes_for_sectors(u64::MAX, 512), u64::MAX);
        assert_eq!(alignment_sectors(512, MIB), 2048);
        assert_eq!(alignment_sectors(4096, MIB), 256);
        assert_eq!(alignment_sectors(0, MIB), 1);
        let r = SectorRange::new(10, 5);
        assert!(!r.is_valid() && r.sectors() == 0 && !r.overlaps(&SectorRange::new(0, 100)));
        let big = SectorRange::new(0, u64::MAX);
        assert_eq!(big.sectors(), u64::MAX);
        assert_eq!(big.end_exclusive(), None);
        assert!(SectorRange::new(0, 9).is_adjacent_to(&SectorRange::new(10, 20)));
        assert_eq!(
            SectorRange::new(0, 10).intersection(&SectorRange::new(5, 20)),
            Some(SectorRange::new(5, 10))
        );
    }

    #[test]
    fn gpt_layout_gaps_reserved_and_fragmentation() {
        let a = analyze_layout(&gpt_two(), DISK, SECTOR);
        assert!(a.geometry_valid);
        assert_eq!(a.disk_sectors, 204_800);
        assert_eq!(a.usable, Some(SectorRange::new(34, 204_766)));
        // protective MBR, header, entries, backup entries, backup header
        assert_eq!(a.reserved.len(), 5);
        assert_eq!(a.reserved[0].range, SectorRange::new(0, 0));
        assert_eq!(a.reserved[2].range, SectorRange::new(2, 33));
        assert_eq!(a.reserved[3].range, SectorRange::new(204_767, 204_798));
        assert_eq!(a.reserved[4].range, SectorRange::new(204_799, 204_799));
        assert_eq!(a.gaps.len(), 3);
        assert_eq!(a.gaps[0].position, GapPosition::Head);
        assert_eq!(a.gaps[0].range, SectorRange::new(34, 2047));
        assert_eq!(a.gaps[0].following_index, Some(1));
        assert_eq!(a.gaps[1].position, GapPosition::Middle);
        assert_eq!(a.gaps[1].range, SectorRange::new(43_008, 61_439));
        assert_eq!(a.gaps[1].preceding_index, Some(1));
        assert_eq!(a.gaps[1].following_index, Some(2));
        assert_eq!(a.gaps[2].position, GapPosition::Tail);
        assert_eq!(a.largest_gap.as_ref().unwrap().range, a.gaps[2].range);
        assert_eq!(a.partition_sectors, 2 * 40_960);
        assert_eq!(a.used_within_usable_sectors, 2 * 40_960);
        assert_eq!(a.free_sectors, a.usable.unwrap().sectors() - 2 * 40_960);
        assert_eq!(a.fragmentation.gap_count, 3);
        assert_eq!(a.fragmentation.small_gap_count, 1); // head gap < 1 MiB
        assert!(a.overlaps.is_empty() && a.out_of_bounds.is_empty());
        assert!(a.alignment_issues.is_empty());
        assert_eq!(a.limits.max_partitions, Some(128));
        assert_eq!(a.limits.slots_remaining, Some(126));
        assert!(a.summary().contains("GPT"));
    }

    #[test]
    fn empty_gpt_and_mbr_layouts() {
        let a = analyze_layout(&table("GPT", vec![]), DISK, SECTOR);
        assert_eq!(a.gaps.len(), 1);
        assert_eq!(a.gaps[0].position, GapPosition::WholeUsable);
        assert_eq!(a.fragmentation.label(), "low fragmentation");
        let a = analyze_layout(&table("MBR", vec![]), DISK, SECTOR);
        assert_eq!(a.usable, Some(SectorRange::new(1, 204_799)));
        assert_eq!(a.reserved.len(), 1);
        assert_eq!(a.limits.max_partitions, Some(4));
        assert_eq!(a.limits.max_addressable_sectors, Some(1 << 32));
        assert!(!a.limits.disk_exceeds_limit);
    }

    #[test]
    fn gpt_4k_sectors_reserved_math() {
        // 100 MiB at 4096-byte sectors = 25_600 sectors; entry array
        // is 16 KiB = 4 sectors, so usable is 6 ..= 25_594.
        let a = analyze_layout(&table("GPT", vec![]), DISK, 4096);
        assert_eq!(a.usable, Some(SectorRange::new(6, 25_594)));
        assert_eq!(a.alignment_sectors, 256);
        assert_eq!(a.reserved[2].range, SectorRange::new(2, 5));
    }

    #[test]
    fn overlaps_nested_and_adjacent() {
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 20_479, "Linux filesystem"),
                tp(2, 4096, 8191, "Linux filesystem"), // nested in #1
                tp(3, 20_480, 40_959, "Linux filesystem"), // adjacent, fine
                tp(4, 40_000, 60_000, "Linux filesystem"), // overlaps #3
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.overlaps.len(), 2);
        assert_eq!((a.overlaps[0].a_index, a.overlaps[0].b_index), (1, 2));
        assert_eq!(a.overlaps[0].range, SectorRange::new(4096, 8191));
        assert_eq!((a.overlaps[1].a_index, a.overlaps[1].b_index), (3, 4));
        assert!(a.warnings.iter().any(|w| w.contains("overlap")));
        // Merged coverage counts overlapped sectors once.
        assert!(a.used_within_usable_sectors < a.partition_sectors);
    }

    #[test]
    fn out_of_bounds_reserved_beyond_and_invalid() {
        let t = table(
            "GPT",
            vec![
                tp(1, 10, 2047, "Linux filesystem"),         // inside GPT head
                tp(2, 200_000, 300_000, "Linux filesystem"), // past disk end
                tp(3, 5000, 4000, "Linux filesystem"),       // invalid range
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.invalid.len(), 1);
        assert_eq!(a.out_of_bounds.len(), 2);
        assert_eq!(a.out_of_bounds[0].kind, OutOfBoundsKind::OutsideUsable);
        assert_eq!(a.out_of_bounds[1].kind, OutOfBoundsKind::BeyondDisk);
        // Clipped: #1 contributes 34..=2047, #2 contributes up to usable end.
        assert_eq!(a.used[0].clipped_range, Some(SectorRange::new(34, 2047)));
    }

    #[test]
    fn alignment_report() {
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43007, "Linux filesystem"),
                tp(2, 43_100, 80_000, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.alignment_issues.len(), 1);
        let issue = &a.alignment_issues[0];
        assert_eq!(issue.index, 2);
        assert_eq!(issue.offset_sectors, 43_100 % 2048);
        assert_eq!(issue.suggested_first_lba, Some(45_056));
    }

    #[test]
    fn mbr_limits_beyond_2tib_and_full_slots() {
        let three_tib = 3 * 1024 * 1024 * MIB;
        let t = table(
            "MBR",
            vec![
                tp(1, 2048, 100_000, "Linux"),
                tp(2, 102_400, 200_000, "Linux"),
                tp(3, 204_800, 300_000, "Linux"),
                tp(4, 307_200, 400_000, "Linux"),
            ],
        );
        let a = analyze_layout(&t, three_tib, SECTOR);
        assert!(a.limits.disk_exceeds_limit);
        assert_eq!(a.usable.unwrap().last_lba, (1u64 << 32) - 1);
        assert_eq!(a.limits.slots_remaining, Some(0));
        assert!(a.warnings.iter().any(|w| w.contains("MBR addresses")));
        // Creating a fifth primary is blocked on slots.
        let gap = a.largest_gap.clone().unwrap().range;
        let plan = plan_create(
            &t,
            three_tib,
            SECTOR,
            &CreateRequest::new(gap, 10 * MIB, "Linux"),
        );
        assert!(!plan.feasible && plan.has_blocker("no-free-slot"));
        assert_eq!(plan.target_index, None);
    }

    #[test]
    fn tiny_and_invalid_geometry() {
        // 16 KiB disk cannot hold GPT structures.
        let a = analyze_layout(&gpt_two(), 16 * 1024, SECTOR);
        assert_eq!(a.usable, None);
        assert!(a.warnings.iter().any(|w| w.contains("too small")));
        let a = analyze_layout(&gpt_two(), DISK, 1000);
        assert!(!a.geometry_valid && a.usable.is_none() && a.gaps.is_empty());
        let a = analyze_layout(&gpt_two(), 0, SECTOR);
        assert!(!a.geometry_valid);
        // Disk size not a sector multiple.
        let a = analyze_layout(&table("MBR", vec![]), DISK + 100, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("trailing")));
        // Unknown kind: no reserved model, honest warning.
        let a = analyze_layout(&table("weird", vec![]), DISK, SECTOR);
        assert_eq!(a.usable, Some(SectorRange::new(0, 204_799)));
        assert!(a.warnings.iter().any(|w| w.contains("unrecognised")));
        // Hybrid warning.
        let a = analyze_layout(&table("hybrid", vec![]), DISK, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("hybrid")));
    }

    #[test]
    fn create_in_middle_gap_aligned() {
        let t = gpt_two();
        let gap = SectorRange::new(43_008, 61_439);
        let mut req = CreateRequest::new(gap, 8 * MIB, "Linux filesystem");
        req.name = "data".into();
        req.filesystem = Some("ext4".into());
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert!(!plan.execution_enabled);
        assert_eq!(plan.target_index, Some(3));
        assert_eq!(
            plan.resulting_range,
            Some(SectorRange::new(43_008, 43_008 + 16_384 - 1))
        );
        assert_eq!(plan.max_size_bytes, Some(9 * MIB));
        assert!(plan.after.iter().any(|p| p.kind == PreviewKind::New));
        let kinds: Vec<PlanStepKind> = plan.steps.iter().map(|s| s.kind).collect();
        assert_eq!(kinds[0], PlanStepKind::VerifyBackup);
        assert!(kinds.contains(&PlanStepKind::WritePartitionEntry));
        assert!(kinds.contains(&PlanStepKind::CreateFilesystem));
        assert_eq!(plan.steps[0].order, 1);
        assert!(plan.notes.iter().any(|n| n.contains("planning only")));
    }

    #[test]
    fn create_blockers_fit_gap_type_name() {
        let t = gpt_two();
        let gap = SectorRange::new(43_008, 61_439); // 9 MiB
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 10 * MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-too-small"));
        assert_eq!(plan.resulting_range, None);
        assert_eq!(plan.max_size_bytes, Some(9 * MIB));
        // Gap overlapping an existing partition.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(2048, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-not-free"));
        // Gap inside reserved head structures.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(0, 33), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("gap-not-free"));
        // Type checks.
        for (ty, code) in [
            ("", "missing-type"),
            ("GPT protective", "reserved-type"),
            ("Linux", "type-kind-mismatch"),
            ("Banana", "unknown-type"),
        ] {
            let plan = plan_create(&t, DISK, SECTOR, &CreateRequest::new(gap, MIB, ty));
            assert!(plan.has_blocker(code), "{ty}: {}", plan.summary());
        }
        // Custom GUID type is allowed with a warning.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "12345678-1234-1234-1234-1234567890AB"),
        );
        assert!(plan.feasible && plan.has_warning("custom-type-guid"));
        // Over-long GPT name, zero size, read-only disk.
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.name = "x".repeat(37);
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("name-too-long"));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 0, "Linux filesystem"),
        );
        assert!(plan.has_blocker("zero-size"));
        let mut req = CreateRequest::new(gap, MIB, "Linux filesystem");
        req.disk_read_only = true;
        assert!(plan_create(&t, DISK, SECTOR, &req).has_blocker("disk-read-only"));
        // Overflow size does not panic or wrap into fitting.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, u64::MAX, "Linux filesystem"),
        );
        assert!(!plan.feasible);
    }

    #[test]
    fn create_unaligned_gap_and_rounding() {
        let t = gpt_two();
        // Sub-range of the middle gap starting off-alignment.
        let gap = SectorRange::new(43_100, 61_439);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 4 * MIB, "Linux filesystem"),
        );
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.resulting_range.unwrap().first_lba, 45_056);
        // Non-MiB size rounds up with a warning.
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(
                SectorRange::new(43_008, 61_439),
                4 * MIB + 512,
                "Linux filesystem",
            ),
        );
        assert!(plan.has_warning("size-rounded-up"));
        assert_eq!(plan.resulting_range.unwrap().bytes(SECTOR), 5 * MIB);
        // align=false keeps the exact start and warns.
        let mut req = CreateRequest::new(gap, 4 * MIB, "Linux filesystem");
        req.align = false;
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible && plan.has_warning("unaligned-start"));
        assert_eq!(plan.resulting_range.unwrap().first_lba, 43_100);
    }

    #[test]
    fn create_mbr_type_rules_and_index_reuse() {
        let t = table(
            "MBR",
            vec![
                tp(1, 2048, 43_007, "Linux"),
                tp(3, 61_440, 102_399, "NTFS/exFAT"),
            ],
        );
        let gap = SectorRange::new(43_008, 61_439);
        let mut req = CreateRequest::new(gap, 8 * MIB, "Linux");
        req.name = "ignored".into();
        let plan = plan_create(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.target_index, Some(2)); // smallest free slot
        assert!(plan.has_warning("name-ignored-on-mbr"));
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, 8 * MIB, "BIOS Boot"),
        );
        assert!(plan.has_blocker("type-kind-mismatch"));
    }

    #[test]
    fn create_blocked_by_crc_and_existing_overlap() {
        let mut t = gpt_two();
        t.entries_crc_ok = Some(false);
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(SectorRange::new(43_008, 61_439), MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("table-crc-mismatch"));
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 60_000, "Linux filesystem"),
                tp(2, 40_000, 102_399, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        let gap = a.largest_gap.unwrap().range;
        let plan = plan_create(
            &t,
            DISK,
            SECTOR,
            &CreateRequest::new(gap, MIB, "Linux filesystem"),
        );
        assert!(plan.has_blocker("existing-overlap"));
    }

    #[test]
    fn delete_feasible_merges_adjacent_gaps() {
        let t = gpt_two();
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(2));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.has_warning("data-loss"));
        // Middle gap + p2 + tail gap merge into one free range.
        assert_eq!(plan.freed_range, Some(SectorRange::new(43_008, 204_766)));
        assert_eq!(plan.after.len(), 2); // p1 + free
        assert!(plan
            .steps
            .iter()
            .any(|s| s.kind == PlanStepKind::DeletePartitionEntry && s.destructive));
    }

    #[test]
    fn delete_blockers() {
        let t = gpt_two();
        // EFI System by type.
        let plan = plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1));
        assert!(plan.has_blocker("boot-critical-type"));
        // Caller flags.
        for (flags, code) in [
            (
                PartitionFlags {
                    mounted: true,
                    ..Default::default()
                },
                "mounted",
            ),
            (
                PartitionFlags {
                    system: true,
                    ..Default::default()
                },
                "system-partition",
            ),
            (
                PartitionFlags {
                    boot: true,
                    ..Default::default()
                },
                "boot-partition",
            ),
            (
                PartitionFlags {
                    read_only: true,
                    ..Default::default()
                },
                "read-only",
            ),
        ] {
            let req = DeleteRequest {
                index: 2,
                flags,
                disk_read_only: false,
            };
            let plan = plan_delete(&t, DISK, SECTOR, &req);
            assert!(plan.has_blocker(code), "{code}: {}", plan.summary());
        }
        // Unknown index and MBR boot flag.
        assert!(
            plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(9)).has_blocker("unknown-partition")
        );
        let mut boot = tp(1, 2048, 43_007, "Linux");
        boot.bootable = true;
        let t = table("MBR", vec![boot]);
        assert!(plan_delete(&t, DISK, SECTOR, &DeleteRequest::new(1)).has_blocker("boot-partition"));
    }

    #[test]
    fn resize_grow_bounded_by_following_gap() {
        let t = gpt_two();
        // p1 is 20 MiB; middle gap adds 9 MiB, so 29 MiB fits exactly.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 29 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.kind, PlanKind::ResizeGrow);
        assert_eq!(plan.resulting_range, Some(SectorRange::new(2048, 61_439)));
        assert_eq!(plan.consumed_range, Some(SectorRange::new(43_008, 61_439)));
        assert_eq!(plan.max_size_bytes, Some(29 * MIB));
        // 30 MiB would collide with p2.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 30 * MIB));
        assert!(plan.has_blocker("insufficient-following-gap"));
        assert_eq!(plan.max_size_bytes, Some(29 * MIB));
        assert_eq!(plan.resulting_range, None);
        // Last partition can grow into the tail (to usable end).
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 60 * MIB));
        assert!(plan.feasible, "{}", plan.summary());
        assert!(plan.resulting_range.unwrap().last_lba <= 204_766);
        // Mounted grow warns, does not block.
        let mut req = ResizeRequest::new(2, 30 * MIB);
        req.flags.mounted = true;
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible && plan.has_warning("mounted-grow"));
        // Overflow grow request.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, u64::MAX));
        assert!(!plan.feasible);
    }

    #[test]
    fn resize_shrink_floor_and_state_blockers() {
        let t = gpt_two();
        // No floor supplied: blocked, never guessed.
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 10 * MIB));
        assert!(plan.has_blocker("missing-shrink-floor"));
        assert_eq!(plan.kind, PlanKind::ResizeShrink);
        // Floor above request: blocked.
        let mut req = ResizeRequest::new(2, 10 * MIB);
        req.filesystem_used_bytes = Some(15 * MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.has_blocker("below-shrink-floor"));
        assert_eq!(plan.min_size_bytes, Some(15 * MIB));
        // Floor is the max of min-size and used.
        let mut req = ResizeRequest::new(2, 16 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        req.filesystem_used_bytes = Some(15 * MIB);
        let plan = plan_resize(&t, DISK, SECTOR, &req);
        assert!(plan.feasible, "{}", plan.summary());
        assert_eq!(plan.min_size_bytes, Some(15 * MIB));
        assert_eq!(
            plan.freed_range,
            Some(SectorRange::new(61_440 + 16 * 2048, 102_399))
        );
        // Filesystem shrinks before the partition entry.
        let kinds: Vec<PlanStepKind> = plan.steps.iter().map(|s| s.kind).collect();
        let fs = kinds
            .iter()
            .position(|k| *k == PlanStepKind::ShrinkFilesystem);
        let entry = kinds
            .iter()
            .position(|k| *k == PlanStepKind::ResizePartitionEntry);
        assert!(fs < entry);
        // Mounted shrink and boot-critical shrink block.
        let mut req = ResizeRequest::new(2, 16 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        req.flags.mounted = true;
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("mounted-shrink"));
        let mut req = ResizeRequest::new(1, 10 * MIB);
        req.min_size_bytes = Some(4 * MIB);
        assert!(plan_resize(&t, DISK, SECTOR, &req).has_blocker("boot-partition-shrink"));
        // Zero / unknown.
        assert!(plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 0)).has_blocker("zero-size"));
        assert!(plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(9, MIB))
            .has_blocker("unknown-partition"));
    }

    #[test]
    fn resize_no_change() {
        let t = gpt_two();
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(2, 20 * MIB));
        assert_eq!(plan.kind, PlanKind::NoChange);
        assert!(plan.feasible && plan.has_warning("no-change"));
        assert_eq!(
            plan.resulting_range,
            Some(SectorRange::new(61_440, 102_399))
        );
        // Resizing a partition that already extends past the disk blocks.
        let t = table("GPT", vec![tp(1, 2048, 300_000, "Linux filesystem")]);
        let plan = plan_resize(&t, DISK, SECTOR, &ResizeRequest::new(1, 10 * MIB));
        assert!(plan.has_blocker("target-out-of-bounds"));
    }

    fn live_disk(partitions: Vec<Partition>) -> Disk {
        Disk {
            name: "sda".into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: DISK,
            removable: false,
            read_only: false,
            rotational: Some(false),
            partitions,
            mount_points: Vec::new(),
            filesystem: None,
            usage: None,
            health: Health::Unknown("test".into()),
        }
    }
    fn live(number: Option<u32>, size_bytes: u64, start_sector: Option<u64>) -> Partition {
        Partition {
            name: format!("sda{}", number.unwrap_or(0)),
            parent: "sda".into(),
            number,
            size_bytes,
            start_sector,
            ..Default::default()
        }
    }

    #[test]
    fn cross_check_matched_and_start_unknown() {
        let t = gpt_two();
        let disk = live_disk(vec![
            live(Some(1), 20 * MIB, Some(2048)),
            live(Some(2), 20 * MIB, None), // start not reported
        ]);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        assert!(report.is_consistent());
        assert_eq!(report.matched, 1);
        assert_eq!(report.start_unknown, 1);
        assert_eq!(report.entries[1].status, MatchStatus::MatchedStartUnknown);
    }

    #[test]
    fn cross_check_mismatches_and_missing() {
        let t = gpt_two();
        let disk = live_disk(vec![
            live(Some(1), 19 * MIB, Some(4096)),   // size and start wrong
            live(Some(3), 5 * MIB, Some(150_000)), // not in table
            live(None, MIB, None),                 // unnumbered
        ]);
        let report = cross_check_table_vs_disk(&t, &disk, SECTOR);
        assert!(!report.is_consistent());
        assert_eq!(report.entries[0].status, MatchStatus::SizeAndStartMismatch);
        assert_eq!(report.entries[1].status, MatchStatus::MissingLive);
        assert_eq!(report.missing_live, 1);
        assert_eq!(report.missing_in_table, 1);
        assert_eq!(report.mismatched, 1);
        assert!(report
            .entries
            .iter()
            .any(|e| e.status == MatchStatus::UnnumberedLive));
    }

    #[test]
    fn cross_check_4k_start_conversion() {
        // Table in 4096-byte LBAs; live start is in 512-byte sectors.
        // Partition at LBA 256 (1 MiB) => 512-sector start 2048.
        let t = table("GPT", vec![tp(1, 256, 256 + 5119, "Linux filesystem")]);
        let disk = live_disk(vec![live(Some(1), 20 * MIB, Some(2048))]);
        let report = cross_check_table_vs_disk(&t, &disk, 4096);
        assert_eq!(report.matched, 1);
        assert_eq!(report.entries[0].live_first_lba, Some(256));
        // A start off the 4K boundary is a mismatch, not rounded.
        let disk = live_disk(vec![live(Some(1), 20 * MIB, Some(2049))]);
        let report = cross_check_table_vs_disk(&t, &disk, 4096);
        assert_eq!(report.entries[0].status, MatchStatus::StartMismatch);
    }

    #[test]
    fn hostile_geometry_does_not_panic() {
        // Partition claiming nearly the whole LBA space.
        let t = table("GPT", vec![tp(1, 2048, u64::MAX - 1, "Linux filesystem")]);
        let a = analyze_layout(&t, DISK, SECTOR);
        assert_eq!(a.out_of_bounds.len(), 1);
        assert_eq!(a.partition_sectors, u64::MAX - 2048);
        // Enormous disk size.
        let a = analyze_layout(&gpt_two(), u64::MAX, SECTOR);
        assert!(a.geometry_valid);
        assert!(a.usable.unwrap().last_lba < a.disk_sectors);
        assert!(a.fragmentation.largest_gap_share_permille <= 1000);
        // Duplicate indices flagged.
        let t = table(
            "GPT",
            vec![
                tp(1, 2048, 43_007, "Linux filesystem"),
                tp(1, 61_440, 102_399, "Linux filesystem"),
            ],
        );
        let a = analyze_layout(&t, DISK, SECTOR);
        assert!(a.warnings.iter().any(|w| w.contains("duplicate")));
    }
}
