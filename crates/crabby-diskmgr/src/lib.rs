//! Crabby Disk Management core: disks, partitions, mounted volumes,
//! capacity/usage, guarded actions, an audit log, and a semantic
//! agent API. Pure std plus the workspace UI-engine crates for the
//! binary; no new dependencies, no C code compiled, no frameworks.
//!
//! Linux discovery reads `/proc/partitions`, `/proc/mounts` and
//! `/sys/block` directly, labels/UUIDs come from `/dev/disk/by-*`
//! symlinks, and per-mount usage comes from `statvfs(2)`. std has no
//! statvfs wrapper, so that one call goes through a direct FFI
//! declaration of the libc symbol (the same approach the platform
//! crate uses for OS APIs; no `libc` crate, nothing compiled).
//! Windows enumerates drive-letter volumes via kernel32 FFI and
//! macOS parses `diskutil list/info` (see `winmac`); both are
//! cross-checked and parser-tested but not yet run on real hardware,
//! and the Windows view is volumes, not a physical partition layout.
//!
//! Safety model: destructive actions (format, create/delete/resize
//! partition) are described, risk-labelled and confirmation-gated,
//! but execution is disabled by default and currently returns
//! `NotImplemented` even after a correct typed confirmation. That is
//! deliberate: this tool must never be one misclick away from wiping
//! a disk. Mount/unmount, filesystem check (UDisks2 `Check`, never
//! `Repair`) and label change (UDisks2 `SetLabel`) are the actions
//! that can run; they refuse system mounts where relevant and go
//! through udisks2 so polkit, not this process, decides whether
//! the user may do it.

use std::collections::HashMap;

pub mod analytics;
pub mod health;
pub mod opplan;
pub mod table;
pub use health::{
    assess_gpt_image, parse_ata_smart, parse_nvme_health_log, partition_gaps, smart_attribute_name,
    AtaSmart, GptAssessment, GptRecovery, HealthAssessment, HealthVerdict, LayoutGap, NvmeHealth,
    SmartAttribute,
};
pub use opplan::{
    align_down, align_up, alignment_sectors, analyze_layout, analyze_layout_with_options,
    bytes_for_sectors, cross_check_table_vs_disk, plan_create, plan_create_with_options,
    plan_delete, plan_resize, sector_size_valid, sectors_for_bytes, table_partition,
    AlignmentIssue, CreateRequest, CrossCheckEntry, CrossCheckReport, DeleteRequest, Fragmentation,
    FreeGap, GapPosition, LayoutAnalysis, LayoutOptions, MatchStatus, OperationPlan, OutOfBounds,
    OutOfBoundsKind, PartitionFlags, PartitionOverlap, PlanIssue, PlanKind, PlanStep, PlanStepKind,
    PreviewKind, PreviewRange, ReservedRegion, ResizeRequest, SectorRange, TableKind, TableLimits,
    UsedRange, DEFAULT_ALIGNMENT_BYTES, GPT_DEFAULT_ENTRY_COUNT, GPT_ENTRY_BYTES,
    GPT_MAX_NAME_UTF16_UNITS, MBR_MAX_ADDRESSABLE_SECTORS, MBR_MAX_PRIMARY_PARTITIONS,
};
pub use table::{
    guid_string, label, label_filled, next_locale, normalize_locale, parse_fstab,
    parse_partition_table, probe_partition_table, read_fstab, DiskPrefs, FstabEntry,
    PartitionTable, TablePartition, LABEL_KEYS, LOCALES,
};

pub use analytics::{
    capacity_summary, filesystem_mix, filter_volumes, human_rate, parse_diskstats, parse_mountinfo,
    sample_disk_io, sample_mountinfo, sort_volumes, CapacitySummary, DiskIo, DiskIoRate, IoTracker,
    MountInfo, RingBuffer, VolumeSort,
};

mod winmac;
pub use winmac::{
    parse_diskutil_info, parse_diskutil_list, parse_diskutil_size, snapshot_from_diskutil,
    snapshot_from_windows_volumes, windows_drive_kind, DiskutilInfo, WindowsVolume,
};

// ---------- model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    /// SATA/NVMe/USB mass storage (sd*, nvme*, mmcblk*, hd*).
    Physical,
    /// Virtio / Xen virtual disk (vd*, xvd*).
    Virtual,
    /// Persistent memory (pmem*).
    PersistentMemory,
    /// Device-mapper target (dm-*): LVM, LUKS, multipath.
    DeviceMapper,
    /// Loop device (loop*), usually a mounted image file.
    Loop,
    Unknown,
}

impl DiskKind {
    pub fn label(self) -> &'static str {
        match self {
            DiskKind::Physical => "Physical disk",
            DiskKind::Virtual => "Virtual disk",
            DiskKind::PersistentMemory => "Persistent memory",
            DiskKind::DeviceMapper => "Device mapper",
            DiskKind::Loop => "Loop device",
            DiskKind::Unknown => "Disk",
        }
    }
    /// Display order: real disks first, plumbing last.
    fn rank(self) -> u8 {
        match self {
            DiskKind::Physical => 0,
            DiskKind::Virtual => 1,
            DiskKind::PersistentMemory => 2,
            DiskKind::DeviceMapper => 3,
            DiskKind::Unknown => 4,
            DiskKind::Loop => 5,
        }
    }
}

/// Real kernel health *signals* read from sysfs. This is explicitly
/// NOT a SMART / NVMe health-log verdict: it is the device state the
/// kernel reports (`device/state` for SCSI, `/sys/class/nvme/*/state`
/// for NVMe controllers), firmware/transport when sysfs exposes
/// them, and the block layer's completed-I/O counters
/// (`/sys/block/<dev>/stat`). A device can be failing SMART while
/// these look fine, so nothing here ever claims "Healthy".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthSignals {
    /// Kernel device/controller state, e.g. `running` (SCSI) or
    /// `live` (NVMe). `None` when sysfs exposes no state file
    /// (virtio, loop, device-mapper).
    pub device_state: Option<String>,
    /// NVMe firmware revision (`firmware_rev`), when present.
    pub firmware: Option<String>,
    /// NVMe transport (`pcie`, `rdma`, `tcp`, ...), when present.
    pub transport: Option<String>,
    /// Completed reads/writes and in-flight I/Os from the block
    /// layer stat file. `None` when that file is unreadable.
    pub reads_completed: Option<u64>,
    pub writes_completed: Option<u64>,
    pub io_in_progress: Option<u64>,
}

impl HealthSignals {
    /// Why this device needs attention, when the kernel state says
    /// so. Normal states (`running`, `live`) return `None`; states
    /// like `offline`, `blocked`, `dead` or `deleting` are real
    /// kernel-reported trouble, not a guess.
    pub fn attention(&self) -> Option<String> {
        let state = self.device_state.as_deref()?;
        match state {
            "running" | "live" | "new" => None,
            other => Some(format!("kernel reports device state {other:?}")),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.device_state.is_none()
            && self.firmware.is_none()
            && self.transport.is_none()
            && self.reads_completed.is_none()
    }
    /// One-line summary, always labelled as signals, not SMART.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(s) = &self.device_state {
            parts.push(format!("state {s}"));
        }
        if let Some(f) = &self.firmware {
            parts.push(format!("firmware {f}"));
        }
        if let Some(t) = &self.transport {
            parts.push(format!("transport {t}"));
        }
        if let (Some(r), Some(w)) = (self.reads_completed, self.writes_completed) {
            parts.push(format!("{r} reads / {w} writes completed"));
        }
        if let Some(n) = self.io_in_progress {
            if n > 0 {
                parts.push(format!("{n} I/O in flight"));
            }
        }
        if parts.is_empty() {
            "no kernel signals readable".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Parse `/sys/block/<dev>/stat`: whitespace counters
/// (reads completed, reads merged, sectors read, ms reading,
/// writes completed, writes merged, sectors written, ms writing,
/// I/Os in progress, ...). Returns (reads, writes, in_progress).
/// Writer-canonical unsigned decimal: digits only, no sign, no
/// leading zeros (kernel/sysfs never emit them; `+1`/`001` in a
/// fixture is a different writer and must not be reinterpreted).
pub(crate) fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn clean_device_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains(['/', '\\'])
        && !s.chars().any(|c| c.is_whitespace())
        && sanitize_untrusted(s, 129) == s
}

pub fn parse_block_stat(text: &str) -> Option<(u64, u64, u64)> {
    // Kernel shape only (proof168, cf. diskstats proof143):
    // one line, ASCII-space column padding, optional one
    // trailing LF; tab/NBSP/CR/trailing space/second line
    // mint nothing.
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() || text.ends_with(' ') || text.chars().any(|c| c != ' ' && c.is_whitespace())
    {
        return None;
    }
    let f: Vec<u64> = text
        .split(' ')
        .filter(|x| !x.is_empty())
        .map(canonical_u64)
        .collect::<Option<Vec<u64>>>()?;
    if !(9..=17).contains(&f.len()) {
        return None;
    }
    Some((f[0], f[4], f[8]))
}

/// Assemble health signals from the raw sysfs strings the sampler
/// read. Pure, so the attention logic is fixture-tested.
pub fn health_signals_from_parts(
    device_state: Option<String>,
    firmware: Option<String>,
    transport: Option<String>,
    block_stat: Option<&str>,
) -> HealthSignals {
    let (reads_completed, writes_completed, io_in_progress) = match block_stat {
        Some(text) => match parse_block_stat(text) {
            Some((r, w, n)) => (Some(r), Some(w), Some(n)),
            None => (None, None, None),
        },
        None => (None, None, None),
    };
    HealthSignals {
        device_state,
        firmware,
        transport,
        reads_completed,
        writes_completed,
        io_in_progress,
    }
}

/// Drive health. There is deliberately no "Healthy" variant: SMART /
/// NVMe health logs are not read (they need privileged ioctls), so
/// the best this tool can honestly show is real kernel signals
/// ([`Health::Signals`]) or `Unknown` with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Unknown(String),
    Signals(HealthSignals),
}

impl Health {
    pub fn label(&self) -> String {
        match self {
            Health::Unknown(why) => format!("Health unknown ({why})"),
            Health::Signals(s) => match s.attention() {
                Some(why) => format!(
                    "Needs attention: {why} (kernel signals; SMART/NVMe health log not read)"
                ),
                None => format!("Kernel signals only, no SMART verdict: {}", s.summary()),
            },
        }
    }
    pub fn short_label(&self) -> &'static str {
        match self {
            Health::Unknown(_) => "Unknown",
            Health::Signals(s) if s.attention().is_some() => "Attention",
            Health::Signals(_) => "Signals only",
        }
    }
    pub fn needs_attention(&self) -> bool {
        matches!(self, Health::Signals(s) if s.attention().is_some())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub total_bytes: u64,
    /// Free including blocks reserved for root.
    pub free_bytes: u64,
    /// Free usable by an unprivileged user (what bars should show).
    pub available_bytes: u64,
}

impl Usage {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }
    pub fn used_pct(&self) -> f32 {
        pct(self.used_bytes(), self.total_bytes)
    }
    pub fn free_pct(&self) -> f32 {
        pct(self.available_bytes, self.total_bytes)
    }
    /// Near-full volumes get warning colours in the UI.
    pub fn pressure(&self) -> Pressure {
        let p = self.used_pct();
        if p >= 95.0 {
            Pressure::Critical
        } else if p >= 85.0 {
            Pressure::Warning
        } else {
            Pressure::Normal
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressure {
    Normal,
    Warning,
    Critical,
}

fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0) as f32
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Partition {
    /// Kernel name, e.g. `nvme0n1p2`, `sda1`, `vdc1`.
    pub name: String,
    /// Parent disk kernel name.
    pub parent: String,
    pub number: Option<u32>,
    pub size_bytes: u64,
    /// Start offset in 512-byte sectors when sysfs reports it.
    pub start_sector: Option<u64>,
    /// Filesystem type when known (from a mount); `None` for an
    /// unmounted partition rather than guessing via blkid/root.
    pub filesystem: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub mount_points: Vec<String>,
    /// Usage of the first mount point, when mounted.
    pub usage: Option<Usage>,
    pub read_only: bool,
}

impl Partition {
    pub fn device_path(&self) -> String {
        format!("/dev/{}", self.name)
    }
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty()
    }
    pub fn has_system_mount(&self) -> bool {
        self.mount_points.iter().any(|m| is_system_mount(m))
    }
    pub fn display_name(&self) -> String {
        match &self.label {
            Some(l) if !l.is_empty() => format!("{} ({})", l, self.name),
            _ => self.name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Disk {
    /// Kernel name, e.g. `nvme0n1`, `sda`, `vdc`, `dm-1`.
    pub name: String,
    pub kind: DiskKind,
    pub model: Option<String>,
    pub vendor: Option<String>,
    /// Device-mapper name (`/sys/block/dm-*/dm/name`), e.g. an LVM LV.
    pub mapper_name: Option<String>,
    pub size_bytes: u64,
    pub removable: bool,
    pub read_only: bool,
    /// `Some(true)` spinning, `Some(false)` solid-state, `None` unknown.
    pub rotational: Option<bool>,
    pub partitions: Vec<Partition>,
    /// Mounts of the whole device (no partition table), if any.
    pub mount_points: Vec<String>,
    pub filesystem: Option<String>,
    pub usage: Option<Usage>,
    pub health: Health,
}

impl Disk {
    pub fn device_path(&self) -> String {
        match &self.mapper_name {
            Some(n) => format!("/dev/mapper/{n}"),
            None => format!("/dev/{}", self.name),
        }
    }
    pub fn display_name(&self) -> String {
        if let Some(m) = &self.mapper_name {
            return format!("{m} ({})", self.name);
        }
        match &self.model {
            Some(m) if !m.is_empty() => format!("{m} ({})", self.name),
            _ => self.name.clone(),
        }
    }
    pub fn media_label(&self) -> &'static str {
        match self.rotational {
            Some(true) => "HDD (rotational)",
            Some(false) => "SSD / flash",
            None => "Media type unknown",
        }
    }
    /// Bytes not covered by any partition (alignment, free space,
    /// or a filesystem directly on the device).
    pub fn unallocated_bytes(&self) -> u64 {
        let used: u64 = self
            .partitions
            .iter()
            .fold(0u64, |a, p| a.saturating_add(p.size_bytes));
        self.size_bytes.saturating_sub(used)
    }
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty() || self.partitions.iter().any(|p| p.is_mounted())
    }
    pub fn has_system_mount(&self) -> bool {
        self.mount_points.iter().any(|m| is_system_mount(m))
            || self.partitions.iter().any(|p| p.has_system_mount())
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Volume {
    /// Mount source as reported, e.g. `/dev/mapper/rv`, `overlay`.
    pub source: String,
    pub mount_point: String,
    pub filesystem: String,
    pub options: String,
    pub read_only: bool,
    pub usage: Option<Usage>,
}

impl Volume {
    pub fn is_system(&self) -> bool {
        is_system_mount(&self.mount_point)
    }
    /// Pseudo filesystems (proc, sysfs, cgroup, ...) are not volumes
    /// a disk tool should list.
    pub fn is_pseudo(&self) -> bool {
        is_pseudo_fs(&self.filesystem)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskSnapshot {
    /// Unix seconds when this snapshot was captured (0 = unknown,
    /// e.g. a hand-built fixture). See `freshness_label`.
    pub captured_at: i64,
    pub disks: Vec<Disk>,
    /// Non-pseudo mounted volumes, de-duplicated by mount point.
    pub volumes: Vec<Volume>,
    /// Honest platform note (e.g. why the list is empty off Linux).
    pub note: String,
    pub warnings: Vec<String>,
}

impl DiskSnapshot {
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn total_capacity_bytes(&self) -> u64 {
        // Device-mapper/loop devices usually re-present space that is
        // already counted on a physical/virtual disk; only sum the
        // underlying disks to avoid double counting.
        self.disks
            .iter()
            .filter(|d| {
                matches!(
                    d.kind,
                    DiskKind::Physical | DiskKind::Virtual | DiskKind::PersistentMemory
                )
            })
            .fold(0u64, |a, d| a.saturating_add(d.size_bytes))
    }
    pub fn partition_count(&self) -> usize {
        self.disks.iter().map(|d| d.partitions.len()).sum()
    }
    pub fn mounted_volume_count(&self) -> usize {
        self.volumes.len()
    }
    /// Usage of the volume mounted at `path`, if present.
    pub fn usage_at(&self, path: &str) -> Option<Usage> {
        self.volumes
            .iter()
            .find(|v| v.mount_point == path)
            .and_then(|v| v.usage)
    }
    pub fn find_disk(&self, id: &str) -> Option<&Disk> {
        self.disks.iter().find(|d| d.name == id)
    }
    pub fn find_partition(&self, id: &str) -> Option<(&Disk, &Partition)> {
        self.disks
            .iter()
            .find_map(|d| d.partitions.iter().find(|p| p.name == id).map(|p| (d, p)))
    }
}

// ---------- classification helpers ----------

pub fn classify_disk(name: &str) -> DiskKind {
    if name.starts_with("dm-") {
        DiskKind::DeviceMapper
    } else if name.starts_with("loop") {
        DiskKind::Loop
    } else if name.starts_with("pmem") {
        DiskKind::PersistentMemory
    } else if name.starts_with("vd") || name.starts_with("xvd") {
        DiskKind::Virtual
    } else if name.starts_with("sd")
        || name.starts_with("hd")
        || name.starts_with("nvme")
        || name.starts_with("mmcblk")
        || name.starts_with("sr")
    {
        DiskKind::Physical
    } else {
        DiskKind::Unknown
    }
}

/// Parent disk of a partition kernel name:
/// `sda1 -> sda`, `nvme0n1p2 -> nvme0n1`, `mmcblk0p1 -> mmcblk0`,
/// `pmem0p1 -> pmem0`, `vdc1 -> vdc`, `loop0p1 -> loop0`.
/// Whole disks and dm devices return `None`.
pub fn parent_disk_name(partition: &str) -> Option<String> {
    if partition.starts_with("dm-") {
        return None;
    }
    // Kernel partition numbers start at 1 and never carry leading
    // zeros; "sda0"/"sda01" are not partitions of sda.
    fn canonical_part_num(num: &str) -> bool {
        !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && !num.starts_with('0')
    }
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    // Names whose disk part ends in a digit use a `p` separator,
    // with a per-family disk grammar: nvme<ctl>n<ns>, the rest
    // <prefix><digits>. "nvmen1p1"/"mmcblk0n1p1" name no disk.
    for prefix in ["nvme", "mmcblk", "pmem", "loop", "nbd", "ram"] {
        if let Some(rest) = partition.strip_prefix(prefix) {
            if let Some(idx) = rest.rfind('p') {
                let (disk_rest, num) = rest.split_at(idx);
                let num = &num[1..];
                let disk_ok = if prefix == "nvme" {
                    match disk_rest.split_once('n') {
                        Some((ctl, ns)) => digits(ctl) && digits(ns),
                        None => false,
                    }
                } else {
                    digits(disk_rest)
                };
                if disk_ok && canonical_part_num(num) {
                    return Some(format!("{prefix}{disk_rest}"));
                }
            }
            return None;
        }
    }
    // sd/vd/hd/xvd style: trailing digits are the partition number.
    let trimmed = partition.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() < partition.len()
        && trimmed.chars().all(|c| c.is_ascii_alphabetic())
        && !trimmed.is_empty()
        && canonical_part_num(&partition[trimmed.len()..])
    {
        return Some(trimmed.to_string());
    }
    None
}

pub fn partition_number(partition: &str) -> Option<u32> {
    let parent = parent_disk_name(partition)?;
    let rest = &partition[parent.len()..];
    let rest = rest.strip_prefix('p').unwrap_or(rest);
    rest.parse().ok()
}

/// Mount points whose unmount/format must always be refused.
pub fn is_system_mount(path: &str) -> bool {
    const SYSTEM: &[&str] = &[
        "/",
        "/boot",
        "/boot/efi",
        "/efi",
        "/usr",
        "/var",
        "/etc",
        "/home",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/run",
    ];
    SYSTEM.contains(&path)
        || is_windows_system_mount(path)
        || path == "/System/Volumes/Data"
        || path.starts_with("/boot/")
        || path.starts_with("/usr/")
        || path.starts_with("/etc/")
        || path.starts_with("/sys/")
        || path.starts_with("/proc/")
        || path.starts_with("/dev/")
}

/// `C:\` (or whichever drive holds %SystemRoot%) must never be
/// offered for unmount/format. Pure string check so it is testable
/// on every OS; the env lookup only applies on Windows builds.
pub fn is_windows_system_mount(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_drive_root = bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_drive_root {
        return false;
    }
    #[cfg(windows)]
    {
        if let Ok(root) = std::env::var("SystemRoot") {
            return root
                .get(..2)
                .map(|drive| drive.eq_ignore_ascii_case(&path[..2]))
                .unwrap_or(false);
        }
    }
    // Off Windows (tests, previews) treat C: as the system drive.
    path[..1].eq_ignore_ascii_case("C")
}

pub fn is_pseudo_fs(fs: &str) -> bool {
    matches!(
        fs,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "binfmt_misc"
            | "autofs"
            | "bpf"
            | "nsfs"
            | "ramfs"
            | "efivarfs"
            | "selinuxfs"
            | "rpc_pipefs"
            | "fuse.portal"
    )
}

// ---------- parsers (pure, unit-tested) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcPartition {
    pub major: u32,
    pub minor: u32,
    pub size_bytes: u64,
    pub name: String,
}

/// Parse `/proc/partitions`. `#blocks` is in 1 KiB units.
pub fn parse_proc_partitions(text: &str) -> Vec<ProcPartition> {
    let mut out: Vec<ProcPartition> = Vec::new();
    for line in text.split('\n').take(8192) {
        // Kernel shape only (proof168): ASCII spaces (leading
        // padding is the kernel's column alignment), no tab/
        // NBSP/CR/trailing padding.
        if line.ends_with(' ') || line.chars().any(|c| c != ' ' && c.is_whitespace()) {
            continue;
        }
        let f: Vec<&str> = line.split(' ').filter(|x| !x.is_empty()).collect();
        if f.len() != 4 {
            continue;
        }
        let (Some(major), Some(minor), Some(blocks)) = (
            canonical_u64(f[0]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[1]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[2]),
        ) else {
            continue; // header line / non-canonical
        };
        let Some(size_bytes) = blocks.checked_mul(1024) else {
            continue;
        };
        if !clean_device_name(f[3])
            || out
                .iter()
                .any(|p| p.name == f[3] || (p.major, p.minor) == (major, minor))
        {
            continue;
        }
        out.push(ProcPartition {
            major,
            minor,
            size_bytes,
            name: f[3].to_string(),
        });
    }
    out
}

/// `/proc/mounts` escapes space/tab/newline/backslash as octal.
pub fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            // Kernel escapes only space/tab/newline/backslash.
            // Any other octal (\057 slash, \000 NUL, ...) stays
            // literal: decoding it would mint a path the record
            // never named.
            if matches!(v, 0o040 | 0o011 | 0o012 | 0o134) {
                out.push(v as u8);
            } else {
                out.extend_from_slice(&bytes[i..i + 4]);
            }
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `/proc/mounts` (source target fstype options dump pass).
pub fn parse_proc_mounts(text: &str) -> Vec<Volume> {
    let mut out = Vec::new();
    for line in text.split('\n').take(8192) {
        // Kernel shape only (proof168): single ASCII spaces, no
        // leading/trailing padding, tab/NBSP/CR mint no record.
        if line.starts_with(' ')
            || line.ends_with(' ')
            || line.contains("  ")
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() != 6
            || canonical_u64(f[4]).is_none_or(|v| v > 1)
            || canonical_u64(f[5]).is_none_or(|v| v > 2)
            || f[2].is_empty()
            || !f[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || f[3].split(',').any(|o| o.is_empty())
        {
            continue;
        }
        let source = unescape_mount_field(f[0]);
        let mount_point = unescape_mount_field(f[1]);
        if source.is_empty()
            || source.len() > 4096
            || mount_point.len() > 4096
            || !mount_point.starts_with('/')
            || mount_point.contains("//")
            || (mount_point.len() > 1 && mount_point.ends_with('/'))
            || mount_point.split('/').any(|c| c == "." || c == "..")
            || sanitize_untrusted(&source, 4097) != source
            || sanitize_untrusted(&mount_point, 4097) != mount_point
        {
            continue;
        }
        let options = f[3].to_string();
        // Last ro/rw wins, as the kernel applies options in order;
        // an earlier `ro` must not mask a later `rw` (or vice versa).
        let read_only = options
            .split(',')
            .filter(|o| matches!(*o, "ro" | "rw"))
            .last()
            == Some("ro");
        // Stacked mounts: the last mount on a point is the visible
        // one; an earlier shadowed mount must not be reported as
        // the live volume.
        out.retain(|v: &Volume| v.mount_point != mount_point);
        out.push(Volume {
            source,
            mount_point,
            filesystem: f[2].to_string(),
            options,
            read_only,
            usage: None,
        });
    }
    out
}

/// sysfs `size` files count 512-byte sectors regardless of the
/// device's logical block size.
pub fn parse_sysfs_sectors(text: &str) -> Option<u64> {
    canonical_u64(text.trim_end_matches(['\n', '\r']))?.checked_mul(512)
}

pub fn parse_sysfs_bool(text: &str) -> Option<bool> {
    // sysfs writes exactly "1\n"/"0\n"; Unicode padding, spaces
    // or signs are a different writer, not a boolean.
    match text {
        "1" | "1\n" | "1\r\n" => Some(true),
        "0" | "0\n" | "0\r\n" => Some(false),
        _ => None,
    }
}

/// Clean a sysfs model/vendor string (trailing spaces are common).
pub fn clean_sysfs_string(text: &str) -> Option<String> {
    let s = sanitize_untrusted(text.trim().trim_matches('\0').trim(), 512);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

// ---------- sampling ----------

/// Read the live system. Linux: `/proc` + `/sys/block` + statvfs.
/// Windows: drive-letter volumes via kernel32 FFI. macOS:
/// `diskutil list/info`. Elsewhere: empty snapshot with an honest
/// note rather than invented disks.
pub fn sample_disks() -> DiskSnapshot {
    #[cfg(target_os = "linux")]
    {
        sample_linux()
    }
    #[cfg(target_os = "windows")]
    {
        winmac::sample_windows()
    }
    #[cfg(target_os = "macos")]
    {
        winmac::sample_macos()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        DiskSnapshot {
            captured_at: now_unix_secs(),
            note: "Disk enumeration is not implemented on this platform yet.".into(),
            ..Default::default()
        }
    }
}

/// Raw per-device facts gathered from sysfs, kept separate from
/// assembly so assembly is unit-testable without a real machine.
#[derive(Clone, Debug, Default)]
pub struct RawDevice {
    pub name: String,
    pub size_bytes: u64,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub mapper_name: Option<String>,
    pub removable: bool,
    pub read_only: bool,
    pub rotational: Option<bool>,
    /// Kernel health signals from sysfs, when any were readable.
    pub health_signals: Option<HealthSignals>,
    pub partitions: Vec<RawPartition>,
}

#[derive(Clone, Debug, Default)]
pub struct RawPartition {
    pub name: String,
    pub size_bytes: u64,
    pub start_sector: Option<u64>,
    pub read_only: bool,
}

/// Assemble a snapshot from raw devices + mounts + label/uuid maps +
/// a usage lookup. Pure: the Linux sampler feeds it real data, tests
/// feed it fixtures.
pub fn assemble_snapshot(
    devices: Vec<RawDevice>,
    mounts: Vec<Volume>,
    labels: &HashMap<String, String>,
    uuids: &HashMap<String, String>,
    usage_for: &dyn Fn(&str) -> Option<Usage>,
) -> DiskSnapshot {
    // Volumes: drop pseudo filesystems, de-duplicate mount points
    // (bind mounts / overmounts: keep the last, which is on top),
    // attach usage.
    let mut by_mount: HashMap<String, Volume> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for mut v in mounts {
        if v.is_pseudo() {
            continue;
        }
        if !by_mount.contains_key(&v.mount_point) {
            order.push(v.mount_point.clone());
        }
        v.usage = usage_for(&v.mount_point);
        by_mount.insert(v.mount_point.clone(), v);
    }
    let mut volumes: Vec<Volume> = order.iter().filter_map(|m| by_mount.remove(m)).collect();
    volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

    // Index mounts by the kernel device they came from, resolving
    // /dev/<name> and /dev/mapper/<mapper-name> spellings.
    let mapper_to_kernel: HashMap<String, String> = devices
        .iter()
        .filter_map(|d| d.mapper_name.clone().map(|m| (m, d.name.clone())))
        .collect();
    let mut mounts_by_device: HashMap<String, Vec<&Volume>> = HashMap::new();
    for v in &volumes {
        if let Some(kernel) = kernel_name_for_source(&v.source, &mapper_to_kernel) {
            mounts_by_device.entry(kernel).or_default().push(v);
        }
    }

    let mut disks: Vec<Disk> = Vec::new();
    for dev in devices {
        if dev.size_bytes == 0 {
            continue; // empty loop/ram slots are noise
        }
        let kind = classify_disk(&dev.name);
        let mut partitions: Vec<Partition> = dev
            .partitions
            .iter()
            .map(|rp| {
                let ms = mounts_by_device.get(&rp.name);
                Partition {
                    name: rp.name.clone(),
                    parent: dev.name.clone(),
                    number: partition_number(&rp.name),
                    size_bytes: rp.size_bytes,
                    start_sector: rp.start_sector,
                    filesystem: ms.and_then(|m| m.first()).map(|v| v.filesystem.clone()),
                    label: labels.get(&rp.name).cloned(),
                    uuid: uuids.get(&rp.name).cloned(),
                    mount_points: ms
                        .map(|m| m.iter().map(|v| v.mount_point.clone()).collect())
                        .unwrap_or_default(),
                    usage: ms.and_then(|m| m.first()).and_then(|v| v.usage),
                    read_only: rp.read_only,
                }
            })
            .collect();
        partitions.sort_by_key(|p| p.number.unwrap_or(u32::MAX));

        let own = mounts_by_device.get(&dev.name);
        disks.push(Disk {
            name: dev.name.clone(),
            kind,
            model: dev.model,
            vendor: dev.vendor,
            mapper_name: dev.mapper_name,
            size_bytes: dev.size_bytes,
            removable: dev.removable,
            read_only: dev.read_only,
            rotational: dev.rotational,
            partitions,
            mount_points: own
                .map(|m| m.iter().map(|v| v.mount_point.clone()).collect())
                .unwrap_or_default(),
            filesystem: own.and_then(|m| m.first()).map(|v| v.filesystem.clone()),
            usage: own.and_then(|m| m.first()).and_then(|v| v.usage),
            health: match dev.health_signals {
                Some(sig) if !sig.is_empty() => Health::Signals(sig),
                _ => Health::Unknown(
                    "no kernel health signals readable; SMART/NVMe health logs are not read".into(),
                ),
            },
        });
    }
    disks.sort_by(|a, b| {
        a.kind
            .rank()
            .cmp(&b.kind.rank())
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });

    DiskSnapshot {
        captured_at: now_unix_secs(),
        disks,
        volumes,
        note: String::new(),
        warnings: Vec::new(),
    }
}

/// `/dev/sda1` -> `sda1`; `/dev/mapper/vg-lv` -> kernel `dm-N` via
/// the mapper map; anything else (overlay, tmpfs, network) -> None.
pub fn kernel_name_for_source(
    source: &str,
    mapper_to_kernel: &HashMap<String, String>,
) -> Option<String> {
    if let Some(rest) = source.strip_prefix("/dev/mapper/") {
        return mapper_to_kernel.get(rest).cloned();
    }
    let rest = source.strip_prefix("/dev/")?;
    if rest.contains('/') {
        return None;
    }
    Some(rest.to_string())
}

#[cfg(target_os = "linux")]
fn sample_linux() -> DiskSnapshot {
    let mut mounts = read_bounded_text(std::path::Path::new("/proc/mounts"), 4 * 1024 * 1024)
        .map(|s| parse_proc_mounts(&s))
        .unwrap_or_default();
    // Drop single-file bind mounts (/etc/hosts and friends): they
    // are not volumes a disk tool should list, and they would
    // otherwise flood the volume list in containers.
    mounts.retain(|v| {
        std::fs::metadata(&v.mount_point)
            .map(|m| m.is_dir())
            .unwrap_or(true)
    });
    let labels = read_disk_by("label");
    let uuids = read_disk_by("uuid");

    let mut devices = Vec::new();
    let mut warnings = Vec::new();
    match std::fs::read_dir("/sys/block") {
        Ok(rd) => {
            for entry in rd.flatten().take(8192) {
                let name = entry.file_name().to_string_lossy().into_owned();
                devices.push(read_sysfs_device(&name));
            }
        }
        Err(e) => {
            // Fall back to /proc/partitions: sizes and names only.
            warnings.push(format!(
                "/sys/block unreadable ({e}); using /proc/partitions"
            ));
            if let Some(text) =
                read_bounded_text(std::path::Path::new("/proc/partitions"), 4 * 1024 * 1024)
            {
                devices = devices_from_proc_partitions(&parse_proc_partitions(&text));
            }
        }
    }

    let mut snap = assemble_snapshot(devices, mounts, &labels, &uuids, &|mp| statvfs_usage(mp));
    snap.warnings = warnings;
    if snap.disks.is_empty() {
        snap.note = "No block devices found under /sys/block.".into();
    }
    snap
}

/// Group a flat /proc/partitions list into disks + partitions.
pub fn devices_from_proc_partitions(parts: &[ProcPartition]) -> Vec<RawDevice> {
    let mut disks: Vec<RawDevice> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for p in parts {
        if parent_disk_name(&p.name).is_none() {
            index.insert(p.name.clone(), disks.len());
            disks.push(RawDevice {
                name: p.name.clone(),
                size_bytes: p.size_bytes,
                ..Default::default()
            });
        }
    }
    for p in parts {
        if let Some(parent) = parent_disk_name(&p.name) {
            if let Some(&i) = index.get(&parent) {
                disks[i].partitions.push(RawPartition {
                    name: p.name.clone(),
                    size_bytes: p.size_bytes,
                    start_sector: None,
                    read_only: false,
                });
            }
        }
    }
    disks
}

#[cfg(target_os = "linux")]
fn read_sysfs_device(name: &str) -> RawDevice {
    let base = format!("/sys/block/{name}");
    let read =
        |rel: &str| read_bounded_text(std::path::Path::new(&format!("{base}/{rel}")), 64 * 1024);
    let mut partitions = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&base) {
        for entry in rd.flatten().take(8192) {
            let pname = entry.file_name().to_string_lossy().into_owned();
            // Partition subdirs are named <disk><n> / <disk>p<n> and
            // contain a `partition` file; that file is the reliable
            // test (holders/slaves/power etc. do not have one).
            let pbase = format!("{base}/{pname}");
            if !std::path::Path::new(&format!("{pbase}/partition")).exists() {
                continue;
            }
            let pread = |rel: &str| {
                read_bounded_text(std::path::Path::new(&format!("{pbase}/{rel}")), 64 * 1024)
            };
            partitions.push(RawPartition {
                name: pname,
                size_bytes: pread("size")
                    .and_then(|s| parse_sysfs_sectors(&s))
                    .unwrap_or(0),
                start_sector: pread("start").and_then(|s| s.trim().parse().ok()),
                read_only: pread("ro")
                    .and_then(|s| parse_sysfs_bool(&s))
                    .unwrap_or(false),
            });
        }
    }
    RawDevice {
        name: name.to_string(),
        size_bytes: read("size")
            .and_then(|s| parse_sysfs_sectors(&s))
            .unwrap_or(0),
        model: read("device/model").and_then(|s| clean_sysfs_string(&s)),
        vendor: read("device/vendor").and_then(|s| clean_sysfs_string(&s)),
        mapper_name: read("dm/name").and_then(|s| clean_sysfs_string(&s)),
        removable: read("removable")
            .and_then(|s| parse_sysfs_bool(&s))
            .unwrap_or(false),
        read_only: read("ro")
            .and_then(|s| parse_sysfs_bool(&s))
            .unwrap_or(false),
        rotational: read("queue/rotational").and_then(|s| parse_sysfs_bool(&s)),
        health_signals: Some(read_health_signals(name, &read)),
        partitions,
    }
}

/// Kernel health signals for one block device: SCSI `device/state`,
/// NVMe controller state/firmware/transport from
/// `/sys/class/nvme/nvme<N>/`, and block-layer I/O counters.
/// Read-only sysfs; missing files simply leave fields `None`.
#[cfg(target_os = "linux")]
fn read_health_signals(name: &str, read: &dyn Fn(&str) -> Option<String>) -> HealthSignals {
    let mut state = read("device/state").and_then(|s| clean_sysfs_string(&s));
    let mut firmware = None;
    let mut transport = None;
    // nvme0n1 -> controller nvme0 (namespaces share the controller).
    if let Some(ctrl) = nvme_controller_name(name) {
        let cread = |rel: &str| {
            read_bounded_text(
                std::path::Path::new(&format!("/sys/class/nvme/{ctrl}/{rel}")),
                64 * 1024,
            )
            .and_then(|s| clean_sysfs_string(&s))
        };
        if state.is_none() {
            state = cread("state");
        }
        firmware = cread("firmware_rev");
        transport = cread("transport");
    }
    health_signals_from_parts(state, firmware, transport, read("stat").as_deref())
}

/// `nvme0n1` -> `nvme0`; anything else -> `None`.
pub fn nvme_controller_name(name: &str) -> Option<String> {
    let rest = name.strip_prefix("nvme")?;
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || !rest[digits..].starts_with('n') {
        return None;
    }
    Some(format!("nvme{}", &rest[..digits]))
}

/// Reverse map kernel name -> label/uuid from /dev/disk/by-<kind>
/// symlinks (targets look like `../../sda1`).
#[cfg(target_os = "linux")]
fn read_disk_by(kind: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let dir = format!("/dev/disk/by-{kind}");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten().take(8192) {
            let value = sanitize_untrusted(&entry.file_name().to_string_lossy(), 256);
            if let Ok(target) = std::fs::read_link(entry.path()) {
                if let Some(kernel) = target
                    .file_name()
                    .map(|n| sanitize_untrusted(&n.to_string_lossy(), 256))
                {
                    map.entry(kernel).or_insert(value);
                }
            }
        }
    }
    map
}

/// Usage of a mounted path via statvfs(2). Linux only; other
/// platforms return `None` until their enumerators land.
pub fn statvfs_usage(path: &str) -> Option<Usage> {
    #[cfg(target_os = "linux")]
    {
        statvfs_linux(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

#[cfg(target_os = "linux")]
fn statvfs_linux(path: &str) -> Option<Usage> {
    use std::ffi::CString;
    // glibc/musl `struct statvfs` begins with unsigned-long fields:
    // f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, f_files, ...
    // Only those first five are read; the buffer is oversized so
    // either libc's full struct fits.
    #[repr(C)]
    struct Statvfs {
        fields: [u64; 16],
    }
    extern "C" {
        fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
    }
    let cpath = CString::new(path).ok()?;
    let mut buf = Statvfs { fields: [0; 16] };
    let rc = unsafe { statvfs(cpath.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    let frsize = if buf.fields[1] > 0 {
        buf.fields[1]
    } else {
        buf.fields[0]
    };
    if frsize == 0 {
        return None;
    }
    Some(Usage {
        total_bytes: buf.fields[2].saturating_mul(frsize),
        free_bytes: buf.fields[3].saturating_mul(frsize),
        available_bytes: buf.fields[4].saturating_mul(frsize),
    })
}

// ---------- formatting + partition map ----------

/// Binary units, labelled honestly (GiB, not GB).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// One slice of the graphical partition map.
#[derive(Clone, Debug, PartialEq)]
pub struct MapSegment {
    /// Partition name, or `None` for unallocated space.
    pub partition: Option<String>,
    pub label: String,
    pub size_bytes: u64,
    /// Fraction of the disk width, 0.0..=1.0. Tiny partitions keep
    /// a minimum visible sliver; fractions are renormalised.
    pub fraction: f32,
}

pub fn partition_map(disk: &Disk) -> Vec<MapSegment> {
    if disk.size_bytes == 0 {
        return Vec::new();
    }
    let mut segs: Vec<MapSegment> = disk
        .partitions
        .iter()
        .map(|p| MapSegment {
            partition: Some(p.name.clone()),
            label: p.display_name(),
            size_bytes: p.size_bytes,
            fraction: (p.size_bytes as f64 / disk.size_bytes as f64) as f32,
        })
        .collect();
    let unalloc = disk.unallocated_bytes();
    // Only draw unallocated when it is more than alignment noise,
    // or when there are no partitions at all.
    if unalloc > 4 * 1024 * 1024 || segs.is_empty() {
        segs.push(MapSegment {
            partition: None,
            label: if segs.is_empty() && disk.filesystem.is_some() {
                format!(
                    "Whole-device filesystem ({})",
                    disk.filesystem.as_deref().unwrap_or("")
                )
            } else {
                "Unallocated".into()
            },
            size_bytes: unalloc.max(
                disk.size_bytes
                    .saturating_sub(disk.partitions.iter().map(|p| p.size_bytes).sum::<u64>()),
            ),
            fraction: (unalloc as f64 / disk.size_bytes as f64) as f32,
        });
    }
    // Minimum visible sliver, then renormalise to sum to 1.
    for s in &mut segs {
        s.fraction = s.fraction.max(0.012);
    }
    let total: f32 = segs.iter().map(|s| s.fraction).sum();
    if total > 0.0 {
        for s in &mut segs {
            s.fraction /= total;
        }
    }
    segs
}

// ---------- actions, permissions, audit ----------

/// Master switch for destructive execution. While this is `false`
/// (the shipped default), format/partition/delete/resize can be
/// described, planned and confirmation-checked, but never run.
/// Flipping it is a deliberate future decision that must land with
/// real platform implementations and tests on sacrificial media.
pub const DESTRUCTIVE_ACTIONS_ENABLED: bool = false;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Refresh,
    Mount,
    Unmount,
    CheckFilesystem,
    ChangeLabel,
    Format,
    CreatePartition,
    DeletePartition,
    ResizePartition,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::Refresh => "Refresh",
            ActionKind::Mount => "Mount",
            ActionKind::Unmount => "Unmount",
            ActionKind::CheckFilesystem => "Check filesystem",
            ActionKind::ChangeLabel => "Change label",
            ActionKind::Format => "Format",
            ActionKind::CreatePartition => "Create partition",
            ActionKind::DeletePartition => "Delete partition",
            ActionKind::ResizePartition => "Resize partition",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            ActionKind::Refresh => "refresh",
            ActionKind::Mount => "mount",
            ActionKind::Unmount => "unmount",
            ActionKind::CheckFilesystem => "check_filesystem",
            ActionKind::ChangeLabel => "change_label",
            ActionKind::Format => "format",
            ActionKind::CreatePartition => "create_partition",
            ActionKind::DeletePartition => "delete_partition",
            ActionKind::ResizePartition => "resize_partition",
        }
    }
    pub fn risk(self) -> Risk {
        match self {
            ActionKind::Refresh => Risk::ReadOnly,
            ActionKind::Mount | ActionKind::Unmount => Risk::Safe,
            ActionKind::CheckFilesystem | ActionKind::ChangeLabel => Risk::Caution,
            ActionKind::Format
            | ActionKind::CreatePartition
            | ActionKind::DeletePartition
            | ActionKind::ResizePartition => Risk::Destructive,
        }
    }
    pub fn is_destructive(self) -> bool {
        self.risk() == Risk::Destructive
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    ReadOnly,
    /// Reversible, no data loss (mount/unmount).
    Safe,
    /// Writes metadata; needs care but is not data-destroying.
    Caution,
    /// Destroys data on the target. Always gated.
    Destructive,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::ReadOnly => "Read-only",
            Risk::Safe => "Safe",
            Risk::Caution => "Caution",
            Risk::Destructive => "DANGEROUS - destroys data",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permission {
    Allowed,
    /// Allowed after an explicit confirmation step.
    RequiresConfirmation,
    /// Refused for this target (system mount, read-only, ...).
    Denied(String),
    /// Described for honesty, but not implemented / disabled.
    NotImplemented(String),
}

impl Permission {
    pub fn is_runnable(&self) -> bool {
        matches!(self, Permission::Allowed | Permission::RequiresConfirmation)
    }
    pub fn label(&self) -> String {
        match self {
            Permission::Allowed => "Allowed".into(),
            Permission::RequiresConfirmation => "Requires confirmation".into(),
            Permission::Denied(why) => format!("Denied: {why}"),
            Permission::NotImplemented(why) => format!("Not implemented: {why}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionDescriptor {
    pub kind: ActionKind,
    pub target_id: String,
    pub risk: Risk,
    pub permission: Permission,
    /// Destructive actions require typing the exact target name.
    pub requires_typed_confirmation: bool,
    pub explanation: String,
}

fn destructive_descriptor(
    kind: ActionKind,
    target_id: &str,
    blocked: Option<String>,
) -> ActionDescriptor {
    let permission = match blocked {
        Some(why) => Permission::Denied(why),
        None => Permission::NotImplemented(
            "destructive actions are disabled by default in Crabby Disk Management".into(),
        ),
    };
    ActionDescriptor {
        kind,
        target_id: target_id.to_string(),
        risk: kind.risk(),
        permission,
        requires_typed_confirmation: true,
        explanation: format!(
            "{} {} would permanently destroy data. It is gated behind a typed \
             confirmation and is not executed by this build.",
            kind.label(),
            target_id
        ),
    }
}

/// Every action that could apply to a partition, with permissions
/// evaluated against its current state.
pub fn actions_for_partition(disk: &Disk, part: &Partition) -> Vec<ActionDescriptor> {
    let mut out = Vec::new();
    // Mount / unmount: the only runnable mutations.
    if part.is_mounted() {
        let perm = if part.has_system_mount() {
            Permission::Denied(format!(
                "{} is a system mount and must stay mounted",
                part.mount_points.join(", ")
            ))
        } else {
            Permission::RequiresConfirmation
        };
        out.push(ActionDescriptor {
            kind: ActionKind::Unmount,
            target_id: part.name.clone(),
            risk: Risk::Safe,
            permission: perm,
            requires_typed_confirmation: false,
            explanation: format!(
                "Unmount {} from {} via udisksctl (polkit decides). Open files will block it.",
                part.device_path(),
                part.mount_points.join(", ")
            ),
        });
    } else {
        let perm = if part.filesystem.is_none() && part.label.is_none() {
            // Still attemptable: udisks knows the filesystem even if
            // we could not see it without mounting.
            Permission::RequiresConfirmation
        } else {
            Permission::RequiresConfirmation
        };
        out.push(ActionDescriptor {
            kind: ActionKind::Mount,
            target_id: part.name.clone(),
            risk: Risk::Safe,
            permission: perm,
            requires_typed_confirmation: false,
            explanation: format!(
                "Mount {} via udisksctl (polkit decides, mount point chosen by udisks).",
                part.device_path()
            ),
        });
    }
    out.push(ActionDescriptor {
        kind: ActionKind::CheckFilesystem,
        target_id: part.name.clone(),
        risk: Risk::Caution,
        permission: if part.is_mounted() {
            Permission::Denied(format!(
                "{} is mounted; unmount it before a filesystem check",
                part.name
            ))
        } else {
            Permission::RequiresConfirmation
        },
        requires_typed_confirmation: false,
        explanation: format!(
            "Read-only filesystem consistency check of {} via UDisks2 Check (polkit decides). Repair is never run automatically.",
            part.device_path()
        ),
    });
    out.push(ActionDescriptor {
        kind: ActionKind::ChangeLabel,
        target_id: part.name.clone(),
        risk: Risk::Caution,
        permission: if disk.read_only || part.read_only {
            Permission::Denied(format!("{} is read-only", part.name))
        } else if part.has_system_mount() {
            Permission::Denied(format!(
                "{} holds a system mount ({}); its label is not renamed from here",
                part.name,
                part.mount_points.join(", ")
            ))
        } else {
            Permission::RequiresConfirmation
        },
        requires_typed_confirmation: false,
        explanation: format!(
            "Rename the filesystem label of {} via UDisks2 SetLabel (polkit decides).",
            part.device_path()
        ),
    });
    let blocked = if part.has_system_mount() {
        Some(format!(
            "{} holds a system mount ({})",
            part.name,
            part.mount_points.join(", ")
        ))
    } else if disk.read_only || part.read_only {
        Some(format!("{} is read-only", part.name))
    } else {
        None
    };
    for kind in [
        ActionKind::Format,
        ActionKind::DeletePartition,
        ActionKind::ResizePartition,
    ] {
        out.push(destructive_descriptor(kind, &part.name, blocked.clone()));
    }
    out
}

/// Actions for a whole disk (also used for partition-less devices
/// such as device-mapper volumes).
pub fn actions_for_disk(disk: &Disk) -> Vec<ActionDescriptor> {
    let mut out = Vec::new();
    if disk.partitions.is_empty() {
        // Whole-device filesystem: mount/unmount like a partition.
        let pseudo = Partition {
            name: disk.name.clone(),
            parent: disk.name.clone(),
            size_bytes: disk.size_bytes,
            filesystem: disk.filesystem.clone(),
            mount_points: disk.mount_points.clone(),
            usage: disk.usage,
            read_only: disk.read_only,
            ..Default::default()
        };
        out.extend(actions_for_partition(disk, &pseudo));
        return out;
    }
    let blocked = if disk.has_system_mount() {
        Some(format!(
            "{} holds a system mount and cannot be repartitioned",
            disk.name
        ))
    } else if disk.read_only {
        Some(format!("{} is read-only", disk.name))
    } else {
        None
    };
    out.push(destructive_descriptor(
        ActionKind::CreatePartition,
        &disk.name,
        blocked.clone(),
    ));
    out.push(destructive_descriptor(
        ActionKind::Format,
        &disk.name,
        blocked,
    ));
    out
}

/// Actions for a mounted volume (by mount point).
pub fn actions_for_volume(volume: &Volume) -> Vec<ActionDescriptor> {
    let perm = if volume.is_system() {
        Permission::Denied(format!(
            "{} is a system mount and must stay mounted",
            volume.mount_point
        ))
    } else if !volume.source.starts_with("/dev/") {
        Permission::Denied(format!(
            "{} is not a block-device mount (source {})",
            volume.mount_point, volume.source
        ))
    } else {
        Permission::RequiresConfirmation
    };
    vec![ActionDescriptor {
        kind: ActionKind::Unmount,
        target_id: volume.mount_point.clone(),
        risk: Risk::Safe,
        permission: perm,
        requires_typed_confirmation: false,
        explanation: format!(
            "Unmount {} ({}) via udisksctl (polkit decides).",
            volume.mount_point, volume.source
        ),
    }]
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionRequest {
    pub kind: ActionKind,
    pub target_id: String,
    /// Exact target name typed by the user (destructive actions).
    pub typed_confirmation: Option<String>,
    /// Confirmation dialog was accepted (safe/caution actions).
    pub confirmed: bool,
    /// Plan only; never execute. Always honoured.
    pub dry_run: bool,
    /// Who is asking: "gui", "cli", or an agent identifier.
    pub actor: String,
    /// Proposed label for ChangeLabel; validated at plan time
    /// against the filesystem's real limits.
    pub new_label: Option<String>,
}

impl ActionRequest {
    pub fn new(kind: ActionKind, target_id: &str, actor: &str) -> Self {
        Self {
            kind,
            target_id: target_id.to_string(),
            typed_confirmation: None,
            confirmed: false,
            dry_run: false,
            actor: actor.to_string(),
            new_label: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    UnknownTarget(String),
    Denied(String),
    ConfirmationRequired(String),
    TypedConfirmationMismatch { expected: String },
    NotImplemented(String),
    ExecutionFailed(String),
}

impl std::fmt::Display for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionError::UnknownTarget(id) => write!(f, "unknown disk/partition/volume: {id}"),
            ActionError::Denied(why) => write!(f, "denied: {why}"),
            ActionError::ConfirmationRequired(what) => {
                write!(f, "confirmation required: {what}")
            }
            ActionError::TypedConfirmationMismatch { expected } => {
                write!(f, "typed confirmation must exactly match {expected:?}")
            }
            ActionError::NotImplemented(why) => write!(f, "not implemented: {why}"),
            ActionError::ExecutionFailed(why) => write!(f, "execution failed: {why}"),
        }
    }
}
impl std::error::Error for ActionError {}

/// A concrete, inspectable plan. Agents and the GUI show this before
/// anything runs; `argv` is empty for actions with no command.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionPlan {
    pub descriptor: ActionDescriptor,
    pub argv: Vec<String>,
    pub summary: String,
    pub transport: PlanTransport,
}
/// How a planned action actually runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanTransport {
    /// External command argv (udisksctl mount/unmount).
    Argv,
    /// UDisks2 `Filesystem.SetLabel` on the system bus (polkit
    /// decides), with the exact object path and label.
    UdisksSetLabel { object_path: String, label: String },
    /// UDisks2 `Filesystem.Check` (read-only consistency check;
    /// polkit decides). Never Repair: fixing is a separate,
    /// explicitly destructive-adjacent decision.
    UdisksCheck { object_path: String },
}

/// UDisks2 block-device object path for a kernel device name:
/// `/org/freedesktop/UDisks2/block_devices/<escaped>` where
/// every non-alphanumeric byte is `_XX` hex (dm-0 -> dm_2d0).
/// Refuses names that could escape the block_devices subtree.
pub fn udisks_block_object_path(device_name: &str) -> Option<String> {
    if device_name.is_empty()
        || device_name.len() > 128
        || !device_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || device_name.starts_with('.')
        || device_name.contains("..")
    {
        return None;
    }
    let mut out = String::from("/org/freedesktop/UDisks2/block_devices/");
    for b in device_name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    Some(out)
}

/// Validate a proposed filesystem label against the target
/// filesystem's real limits. Returns the trimmed label.
pub fn validate_label(filesystem: Option<&str>, label: &str) -> Result<String, String> {
    let label = label.trim();
    if label.is_empty() {
        return Err("label must not be empty".into());
    }
    if label
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\' || is_format_spoof(c))
    {
        return Err("label contains control, format, or path characters".into());
    }
    let max_bytes = match filesystem.map(|f| f.to_ascii_lowercase()).as_deref() {
        Some("vfat" | "fat" | "fat32" | "exfat") => 11,
        Some("ext2" | "ext3" | "ext4") => 16,
        Some("xfs") => 12,
        Some("ntfs") => 32,
        Some("btrfs") => 256,
        _ => 64,
    };
    if label.len() > max_bytes {
        return Err(format!(
            "label is {} bytes; {} allows at most {max_bytes}",
            label.len(),
            filesystem.unwrap_or("this filesystem")
        ));
    }
    Ok(label.to_string())
}

#[cfg(unix)]
fn run_udisks_filesystem_call(
    object_path: &str,
    method: &str,
    label: Option<&str>,
) -> Result<String, ActionError> {
    use platform::dbus::Value as V;
    use std::time::Duration;
    let addresses = match std::env::var("DBUS_SYSTEM_BUS_ADDRESS") {
        Ok(addr) if !addr.is_empty() => platform::dbus_client::parse_bus_addresses(&addr)
            .map_err(|e| ActionError::ExecutionFailed(format!("bad system bus address: {e}")))?,
        _ => vec![platform::dbus_client::BusAddress::UnixPath(
            "/run/dbus/system_bus_socket".into(),
        )],
    };
    let mut conn = platform::dbus_client::Connection::connect_any(&addresses).map_err(|e| {
        ActionError::ExecutionFailed(format!(
            "no system bus for UDisks2 ({e}); is dbus/udisks2 installed?"
        ))
    })?;
    let options = V::dict("s", "v", Vec::new());
    let args: Vec<V> = match label {
        Some(label) => vec![V::String(label.to_string()), options],
        None => vec![options],
    };
    // Check can take minutes on large filesystems; SetLabel is
    // quick but may wait on polkit auth.
    let timeout = if method == "Check" {
        Duration::from_secs(1800)
    } else {
        Duration::from_secs(120)
    };
    let reply = conn
        .call_timeout(
            Some("org.freedesktop.UDisks2"),
            object_path,
            Some("org.freedesktop.UDisks2.Filesystem"),
            method,
            &args,
            timeout,
        )
        .map_err(|e| ActionError::ExecutionFailed(format!("UDisks2 {method} failed: {e}")))?;
    Ok(match (method, reply.first()) {
        ("Check", Some(V::Bool(true))) => {
            "Filesystem check passed (UDisks2 Check: consistent)".into()
        }
        ("Check", Some(V::Bool(false))) => {
            return Err(ActionError::ExecutionFailed(
                "filesystem check reported inconsistencies (UDisks2 Check returned false); \
                 repair is not run automatically"
                    .into(),
            ))
        }
        ("SetLabel", _) => format!("Label set to {:?} via UDisks2", label.unwrap_or_default()),
        _ => format!("UDisks2 {method} succeeded"),
    })
}

#[cfg(not(unix))]
fn run_udisks_filesystem_call(
    _object_path: &str,
    method: &str,
    _label: Option<&str>,
) -> Result<String, ActionError> {
    Err(ActionError::NotImplemented(format!(
        "UDisks2 {method} is Linux-only in this build"
    )))
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix_time: u64,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub outcome: String,
    pub detail: String,
}

/// Append-only in-memory audit log. Every plan/execute attempt,
/// including refusals, is recorded.
#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    dropped: u64,
    next_seq: u64,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(
        &mut self,
        actor: &str,
        action: &str,
        target_id: &str,
        outcome: &str,
        detail: &str,
    ) -> &AuditEntry {
        let seq = self.next_seq + 1;
        self.next_seq = seq;
        let unix_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.push(AuditEntry {
            seq,
            unix_time,
            actor: cap_audit_field(actor),
            action: cap_audit_field(action),
            target_id: cap_audit_field(target_id),
            outcome: cap_audit_field(outcome),
            detail: cap_audit_field(detail),
        });
        if self.entries.len() > AUDIT_CAP {
            let excess = self.entries.len() - AUDIT_CAP;
            self.entries.drain(..excess);
            self.dropped += excess as u64;
        }
        self.entries.last().unwrap()
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Older entries dropped by the retention cap (seq stays monotonic).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"seq\":{},\"unix_time\":{},\"actor\":{},\"action\":{},\"target\":{},\"outcome\":{},\"detail\":{}}}",
                    e.seq,
                    e.unix_time,
                    json_str(&e.actor),
                    json_str(&e.action),
                    json_str(&e.target_id),
                    json_str(&e.outcome),
                    json_str(&e.detail),
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

// ---------- semantic agent API ----------

/// Stateful facade for agents and the GUI: one snapshot, one audit
/// log, list/get/usage/actions/plan/execute with permissions.
pub struct DiskManager {
    pub snapshot: DiskSnapshot,
    pub audit: AuditLog,
}

impl Default for DiskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskManager {
    pub fn new() -> Self {
        Self {
            snapshot: sample_disks(),
            audit: AuditLog::new(),
        }
    }
    pub fn with_snapshot(snapshot: DiskSnapshot) -> Self {
        Self {
            snapshot,
            audit: AuditLog::new(),
        }
    }
    pub fn refresh(&mut self) {
        self.snapshot = sample_disks();
        self.audit
            .record("system", "refresh", "", "ok", "snapshot refreshed");
    }
    /// One-line health/pressure summary for agents and CLI.
    pub fn health_summary(&self) -> String {
        let disks = self.snapshot.disks.len();
        let parts = self.snapshot.partition_count();
        let vols = self.snapshot.mounted_volume_count();
        let attention = self
            .snapshot
            .disks
            .iter()
            .filter(|d| d.health.needs_attention())
            .count();
        format!("{disks} disks, {parts} partitions, {vols} mounted volumes, {attention} needing attention")
    }
    pub fn list_disks(&self) -> &[Disk] {
        &self.snapshot.disks
    }
    pub fn get_disk(&self, id: &str) -> Option<&Disk> {
        self.snapshot.find_disk(id)
    }
    pub fn get_partition(&self, id: &str) -> Option<(&Disk, &Partition)> {
        self.snapshot.find_partition(id)
    }
    pub fn list_volumes(&self) -> &[Volume] {
        &self.snapshot.volumes
    }
    /// Usage by partition name, disk name, or mount point.
    pub fn usage_for(&self, id: &str) -> Option<Usage> {
        if let Some((_, p)) = self.get_partition(id) {
            return p.usage;
        }
        if let Some(d) = self.get_disk(id) {
            return d.usage;
        }
        self.snapshot.usage_at(id)
    }
    /// Actions for a disk, partition, or mount point id.
    pub fn actions_for(&self, id: &str) -> Result<Vec<ActionDescriptor>, ActionError> {
        if let Some((disk, part)) = self.get_partition(id) {
            return Ok(actions_for_partition(disk, part));
        }
        if let Some(disk) = self.get_disk(id) {
            return Ok(actions_for_disk(disk));
        }
        if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            return Ok(actions_for_volume(v));
        }
        Err(ActionError::UnknownTarget(id.to_string()))
    }

    /// Validate a request and return its plan without running it.
    pub fn plan(&mut self, req: &ActionRequest) -> Result<ActionPlan, ActionError> {
        let result = self.plan_inner(req);
        match &result {
            Ok(plan) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "planned",
                    &plan.summary,
                );
            }
            Err(e) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &e.to_string(),
                );
            }
        }
        result
    }

    fn plan_inner(&self, req: &ActionRequest) -> Result<ActionPlan, ActionError> {
        if req.kind == ActionKind::Refresh {
            return Ok(ActionPlan {
                descriptor: ActionDescriptor {
                    kind: ActionKind::Refresh,
                    target_id: req.target_id.clone(),
                    risk: Risk::ReadOnly,
                    permission: Permission::Allowed,
                    requires_typed_confirmation: false,
                    explanation: "Re-read disks, partitions and mounts.".into(),
                },
                argv: Vec::new(),
                summary: "Refresh disk snapshot".into(),
                transport: PlanTransport::Argv,
            });
        }
        let descriptor = self
            .actions_for(&req.target_id)?
            .into_iter()
            .find(|a| a.kind == req.kind)
            .ok_or_else(|| {
                ActionError::Denied(format!(
                    "{} does not apply to {}",
                    req.kind.label(),
                    req.target_id
                ))
            })?;

        match &descriptor.permission {
            Permission::Denied(why) => return Err(ActionError::Denied(why.clone())),
            Permission::NotImplemented(why) => {
                // Destructive actions still demand the typed
                // confirmation first, so the gate is exercised and
                // audited exactly as it would be if enabled.
                if descriptor.requires_typed_confirmation {
                    check_typed_confirmation(req)?;
                }
                return Err(ActionError::NotImplemented(why.clone()));
            }
            Permission::Allowed | Permission::RequiresConfirmation => {}
        }
        if descriptor.requires_typed_confirmation {
            check_typed_confirmation(req)?;
        } else if descriptor.permission == Permission::RequiresConfirmation && !req.confirmed {
            return Err(ActionError::ConfirmationRequired(format!(
                "{} {}",
                req.kind.label(),
                req.target_id
            )));
        }

        let device = self.device_path_for(&req.target_id);
        let device_name = device.rsplit('/').next().unwrap_or_default().to_string();
        let (argv, transport, summary) = match req.kind {
            ActionKind::Mount | ActionKind::Unmount => {
                let argv = vec![
                    "udisksctl".into(),
                    if req.kind == ActionKind::Mount {
                        "mount".into()
                    } else {
                        "unmount".into()
                    },
                    "-b".into(),
                    device.clone(),
                ];
                let summary = argv.join(" ");
                (argv, PlanTransport::Argv, summary)
            }
            ActionKind::CheckFilesystem => {
                let object_path = udisks_block_object_path(&device_name).ok_or_else(|| {
                    ActionError::Denied(format!("implausible device name {device_name:?}"))
                })?;
                let summary =
                    format!("UDisks2 Filesystem.Check on {object_path} ({device}, read-only)");
                (
                    Vec::new(),
                    PlanTransport::UdisksCheck { object_path },
                    summary,
                )
            }
            ActionKind::ChangeLabel => {
                let filesystem = self
                    .get_partition(&req.target_id)
                    .and_then(|(_, p)| p.filesystem.clone())
                    .or_else(|| {
                        self.get_disk(&req.target_id)
                            .and_then(|d| d.filesystem.clone())
                    });
                let raw = req
                    .new_label
                    .as_deref()
                    .ok_or_else(|| ActionError::Denied("change_label needs a new_label".into()))?;
                let label =
                    validate_label(filesystem.as_deref(), raw).map_err(ActionError::Denied)?;
                let object_path = udisks_block_object_path(&device_name).ok_or_else(|| {
                    ActionError::Denied(format!("implausible device name {device_name:?}"))
                })?;
                let summary =
                    format!("UDisks2 Filesystem.SetLabel({label:?}) on {object_path} ({device})");
                (
                    Vec::new(),
                    PlanTransport::UdisksSetLabel { object_path, label },
                    summary,
                )
            }
            _ => (
                Vec::new(),
                PlanTransport::Argv,
                format!("{} {}", req.kind.label(), req.target_id),
            ),
        };
        Ok(ActionPlan {
            summary,
            descriptor,
            argv,
            transport,
        })
    }

    fn device_path_for(&self, id: &str) -> String {
        if let Some((_, p)) = self.get_partition(id) {
            return p.device_path();
        }
        if let Some(d) = self.get_disk(id) {
            return d.device_path();
        }
        if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            return v.source.clone();
        }
        format!("/dev/{id}")
    }

    /// Execute a request. Mount/unmount (udisksctl), filesystem
    /// check and label change (UDisks2 D-Bus) can run, all
    /// polkit-gated; everything else is refused by `plan` before
    /// this point, and destructive actions additionally hit the
    /// `DESTRUCTIVE_ACTIONS_ENABLED` gate.
    pub fn execute(&mut self, req: &ActionRequest) -> Result<String, ActionError> {
        if req.kind.is_destructive() && !DESTRUCTIVE_ACTIONS_ENABLED {
            // Still run the full gate (permissions + typed
            // confirmation) so refusals are precise and audited.
            let _ = self.plan(req)?;
            let err =
                ActionError::NotImplemented("destructive actions are disabled by default".into());
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "refused",
                &err.to_string(),
            );
            return Err(err);
        }
        let plan = self.plan(req)?;
        if req.dry_run {
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "dry_run",
                &plan.summary,
            );
            return Ok(format!("Dry run, nothing executed: {}", plan.summary));
        }
        if req.kind == ActionKind::Refresh {
            self.refresh();
            return Ok("Disk snapshot refreshed".into());
        }
        let result = match &plan.transport {
            PlanTransport::UdisksSetLabel { object_path, label } => {
                run_udisks_filesystem_call(object_path, "SetLabel", Some(label))
            }
            PlanTransport::UdisksCheck { object_path } => {
                run_udisks_filesystem_call(object_path, "Check", None)
            }
            PlanTransport::Argv if plan.argv.is_empty() => {
                let err = ActionError::NotImplemented(format!(
                    "{} has no executable implementation yet",
                    req.kind.label()
                ));
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &err.to_string(),
                );
                return Err(err);
            }
            PlanTransport::Argv => run_argv(&plan.argv),
        };
        match result {
            Ok(out) => {
                self.audit
                    .record(&req.actor, req.kind.id(), &req.target_id, "executed", &out);
                self.snapshot = sample_disks();
                Ok(out)
            }
            Err(e) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "failed",
                    &e.to_string(),
                );
                Err(e)
            }
        }
    }
}

fn check_typed_confirmation(req: &ActionRequest) -> Result<(), ActionError> {
    match &req.typed_confirmation {
        Some(t) if t == &req.target_id => Ok(()),
        _ => Err(ActionError::TypedConfirmationMismatch {
            expected: req.target_id.clone(),
        }),
    }
}

fn run_argv(argv: &[String]) -> Result<String, ActionError> {
    let (prog, args) = argv.split_first().expect("argv checked non-empty");
    // udisksctl may wait on polkit auth: generous deadline, bounded
    // drained output, pinned PATH/cleared env (session bus kept).
    match run_bounded_cmd(prog, args, std::time::Duration::from_secs(120), 1024 * 1024) {
        Ok(o) if o.timed_out => Err(ActionError::ExecutionFailed(format!(
            "{prog} timed out after 120s"
        ))),
        Ok(o) if o.status.success() => {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            Ok(if out.is_empty() {
                format!("{} succeeded", argv.join(" "))
            } else {
                out
            })
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            Err(ActionError::ExecutionFailed(if !err.is_empty() {
                err
            } else if !out.is_empty() {
                out
            } else {
                format!("{} exited with {}", prog, o.status)
            }))
        }
        Err(e) => Err(ActionError::ExecutionFailed(format!(
            "could not run {prog} ({e}); is udisks2 installed?"
        ))),
    }
}

// ---------- JSON (hand-rolled, no serde dependency) ----------

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(v: &Option<String>) -> String {
    match v {
        Some(s) => json_str(s),
        None => "null".into(),
    }
}

fn json_usage(u: &Option<Usage>) -> String {
    match u {
        Some(u) => format!(
            "{{\"total_bytes\":{},\"used_bytes\":{},\"free_bytes\":{},\"available_bytes\":{},\"used_pct\":{:.1}}}",
            u.total_bytes,
            u.used_bytes(),
            u.free_bytes,
            u.available_bytes,
            u.used_pct()
        ),
        None => "null".into(),
    }
}

fn json_str_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(","))
}

pub fn snapshot_to_json(snap: &DiskSnapshot) -> String {
    let disks: Vec<String> = snap
        .disks
        .iter()
        .map(|d| {
            let parts: Vec<String> = d
                .partitions
                .iter()
                .map(|p| {
                    format!(
                        "{{\"name\":{},\"device\":{},\"number\":{},\"size_bytes\":{},\"filesystem\":{},\"label\":{},\"uuid\":{},\"mount_points\":{},\"usage\":{},\"read_only\":{}}}",
                        json_str(&p.name),
                        json_str(&p.device_path()),
                        p.number.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        p.size_bytes,
                        json_opt_str(&p.filesystem),
                        json_opt_str(&p.label),
                        json_opt_str(&p.uuid),
                        json_str_list(&p.mount_points),
                        json_usage(&p.usage),
                        p.read_only,
                    )
                })
                .collect();
            format!(
                "{{\"name\":{},\"device\":{},\"kind\":{},\"model\":{},\"vendor\":{},\"mapper_name\":{},\"size_bytes\":{},\"unallocated_bytes\":{},\"removable\":{},\"read_only\":{},\"rotational\":{},\"filesystem\":{},\"mount_points\":{},\"usage\":{},\"health\":{},\"partitions\":[{}]}}",
                json_str(&d.name),
                json_str(&d.device_path()),
                json_str(d.kind.label()),
                json_opt_str(&d.model),
                json_opt_str(&d.vendor),
                json_opt_str(&d.mapper_name),
                d.size_bytes,
                d.unallocated_bytes(),
                d.removable,
                d.read_only,
                d.rotational.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                json_opt_str(&d.filesystem),
                json_str_list(&d.mount_points),
                json_usage(&d.usage),
                json_str(&d.health.label()),
                parts.join(","),
            )
        })
        .collect();
    let volumes: Vec<String> = snap
        .volumes
        .iter()
        .map(|v| {
            format!(
                "{{\"source\":{},\"mount_point\":{},\"filesystem\":{},\"read_only\":{},\"system\":{},\"usage\":{}}}",
                json_str(&v.source),
                json_str(&v.mount_point),
                json_str(&v.filesystem),
                v.read_only,
                v.is_system(),
                json_usage(&v.usage),
            )
        })
        .collect();
    format!(
        "{{\"note\":{},\"warnings\":{},\"total_capacity_bytes\":{},\"disks\":[{}],\"volumes\":[{}]}}",
        json_str(&snap.note),
        json_str_list(&snap.warnings),
        snap.total_capacity_bytes(),
        disks.join(","),
        volumes.join(","),
    )
}

pub fn actions_to_json(actions: &[ActionDescriptor]) -> String {
    let items: Vec<String> = actions
        .iter()
        .map(|a| {
            format!(
                "{{\"action\":{},\"target\":{},\"risk\":{},\"permission\":{},\"runnable\":{},\"requires_typed_confirmation\":{},\"explanation\":{}}}",
                json_str(a.kind.id()),
                json_str(&a.target_id),
                json_str(a.risk.label()),
                json_str(&a.permission.label()),
                a.permission.is_runnable(),
                a.requires_typed_confirmation,
                json_str(&a.explanation),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Canonical extended invisible/format set (proof103): labels and
/// partition names are identities a human reads back, so a
/// format-spoof spelling must refuse, not ride through an
/// is_control-only check.
pub(crate) fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && (*c as u32 & 0xffff) < 0xfffe
                && !matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        })
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let (stdout, t1) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, t2) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--fstab=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    pub actions_for: Option<String>,
    pub locale: Option<String>,
    pub table_for: Option<String>,
    pub fstab: bool,
    pub help: bool,
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--fstab" => "--fstab",
            "--theme" => "--theme",
            "--render" => "--render",
            "--locale" => "--locale",
            "--table" => "--table",
            "--actions" => "--actions",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--fstab" => {
                no_value(&inline, "--fstab")?;
                a.fstab = true;
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                if !["en", "fr", "de", "es"].contains(&v.as_str()) {
                    return Err(format!("--locale needs en|fr|de|es, got {v:?}"));
                }
                a.locale = Some(v);
            }
            "--table" => a.table_for = Some(take_value(inline, &mut it, "--table")?),
            "--actions" => a.actions_for = Some(take_value(inline, &mut it, "--actions")?),
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub const HELP: &str = "\
Crabby Disk Management - disks, partitions and volumes on the Crabby UI engine

Usage: crabby-diskmgr [--theme light|dark|glass] [--render out.png]
                      [--once] [--json] [--actions <id>] [--locale en|fr|de|es]
                      [--table <device-or-image>] [--fstab]

  --theme <name>   Start in Light, Dark or Glass (default: glass;
                   env CRABBY_DISKMGR_THEME works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_DISKMGR_RENDER works too)
  --once           Print a one-shot disk/partition table and exit
  --json           Print the semantic snapshot as JSON and exit
  --actions <id>   Print actions + permissions for a disk, partition
                   or mount point as JSON and exit
  --locale <code>  en/fr/de/es GUI chrome locale (persisted; the header
                   language button cycles it live)
  --table <path>   Read-only GPT/MBR partition-table probe, exit
  --fstab          Print parsed /etc/fstab entries, exit
  --help           This text

Safety: format / create / delete / resize partition are described
and confirmation-gated but DISABLED in this build - they never
execute. Mount/unmount go through udisksctl (polkit decides) and
refuse system mounts.
";
// ---------- PNG writer (no dependencies; same encoder as
// crabby-task-manager, kept per-crate until it moves into render) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB` pixels) as an RGB PNG.
/// Per-row filter choice (None/Sub/Up by signed-byte cost) + a small
/// fixed-Huffman DEFLATE compressor: screenshot-sized output with
/// zero dependencies, readable by every PNG decoder.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let stride = w * 3;
    let mut raw = Vec::with_capacity(h * (1 + stride));
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        // Candidate filters; cost = sum of |signed byte| (standard heuristic).
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// Fixed-Huffman DEFLATE (RFC 1951 §3.2.6) with greedy LZ77 over a
// hash-chain of 3-byte sequences. One block; window 32 KiB.
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}
impl BitWriter {
    fn bits(&mut self, value: u32, n: u32) {
        self.acc |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes are written most-significant-bit first.
    fn code(&mut self, code: u32, n: u32) {
        self.bits(code.reverse_bits() >> (32 - n), n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

fn lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xc0 + (sym as u32 - 280), 8),
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter {
        out: Vec::with_capacity(data.len() / 4 + 16),
        acc: 0,
        nbits: 0,
    };
    bw.bits(1, 1); // BFINAL
    bw.bits(0b01, 2); // BTYPE = fixed Huffman

    const HASH_BITS: u32 = 15;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
    };
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let mut cand = head[hash(i)];
            let mut tries = 0;
            while cand != usize::MAX && i - cand <= 32_768 && tries < 8 {
                let max = (data.len() - i).min(258);
                let mut len = 0;
                while len < max && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_dist = i - cand;
                    if len >= max {
                        break;
                    }
                }
                cand = prev[cand];
                tries += 1;
            }
        }
        if best_len >= 3 {
            // Length symbol.
            let li = (0..29)
                .rev()
                .find(|&k| best_len >= LEN_BASE[k] as usize)
                .unwrap();
            let (code, n) = lit_code(257 + li as u16);
            bw.code(code, n);
            if LEN_EXTRA[li] > 0 {
                bw.bits((best_len - LEN_BASE[li] as usize) as u32, LEN_EXTRA[li]);
            }
            let di = (0..30)
                .rev()
                .find(|&k| best_dist >= DIST_BASE[k] as usize)
                .unwrap();
            bw.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                bw.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]);
            }
            // Index every position we skip so later matches stay good.
            for j in i..(i + best_len).min(data.len().saturating_sub(2)) {
                let hh = hash(j);
                prev[j] = head[hh];
                head[hh] = j;
            }
            i += best_len;
        } else {
            let (code, n) = lit_code(data[i] as u16);
            bw.code(code, n);
            if i + 3 <= data.len() {
                let hh = hash(i);
                prev[i] = head[hh];
                head[hh] = i;
            }
            i += 1;
        }
    }
    let (code, n) = lit_code(256);
    bw.code(code, n);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn fixture() -> DiskSnapshot {
        let devices = vec![
            RawDevice {
                name: "nvme0n1".into(),
                size_bytes: 512 * GIB,
                model: Some("Example NVMe 512".into()),
                rotational: Some(false),
                partitions: vec![
                    RawPartition {
                        name: "nvme0n1p1".into(),
                        size_bytes: GIB,
                        start_sector: Some(2048),
                        read_only: false,
                    },
                    RawPartition {
                        name: "nvme0n1p2".into(),
                        size_bytes: 400 * GIB,
                        start_sector: Some(2_099_200),
                        read_only: false,
                    },
                    RawPartition {
                        name: "nvme0n1p3".into(),
                        size_bytes: 100 * GIB,
                        start_sector: None,
                        read_only: false,
                    },
                ],
                ..Default::default()
            },
            RawDevice {
                name: "sdb".into(),
                size_bytes: 64 * GIB,
                removable: true,
                rotational: Some(false),
                partitions: vec![RawPartition {
                    name: "sdb1".into(),
                    size_bytes: 63 * GIB,
                    start_sector: Some(2048),
                    read_only: false,
                }],
                ..Default::default()
            },
            RawDevice {
                name: "dm-0".into(),
                size_bytes: 100 * GIB,
                mapper_name: Some("vg0-home".into()),
                ..Default::default()
            },
            RawDevice {
                name: "loop0".into(),
                size_bytes: 0, // empty slot: must be dropped
                ..Default::default()
            },
        ];
        let mounts = parse_proc_mounts(
            "/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0\n\
             /dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
             /dev/mapper/vg0-home /home btrfs rw,noatime 0 0\n\
             /dev/sdb1 /run/media/user/USB\\040Stick exfat rw 0 0\n\
             proc /proc proc rw 0 0\n\
             sysfs /sys sysfs ro 0 0\n\
             tmpfs /run tmpfs rw,nosuid 0 0\n",
        );
        let labels: HashMap<String, String> = [
            ("nvme0n1p2".to_string(), "rootfs".to_string()),
            ("sdb1".to_string(), "USB Stick".to_string()),
        ]
        .into_iter()
        .collect();
        let uuids: HashMap<String, String> = [("nvme0n1p2".to_string(), "aaaa-bbbb".to_string())]
            .into_iter()
            .collect();
        assemble_snapshot(devices, mounts, &labels, &uuids, &|mp| match mp {
            "/" => Some(Usage {
                total_bytes: 400 * GIB,
                free_bytes: 100 * GIB,
                available_bytes: 90 * GIB,
            }),
            "/home" => Some(Usage {
                total_bytes: 100 * GIB,
                free_bytes: 4 * GIB,
                available_bytes: 4 * GIB,
            }),
            _ => None,
        })
    }

    #[test]
    fn parent_and_number_parsing() {
        assert_eq!(parent_disk_name("sda1").as_deref(), Some("sda"));
        assert_eq!(parent_disk_name("sda").as_deref(), None);
        assert_eq!(parent_disk_name("nvme0n1p2").as_deref(), Some("nvme0n1"));
        assert_eq!(parent_disk_name("nvme0n1").as_deref(), None);
        assert_eq!(parent_disk_name("mmcblk0p1").as_deref(), Some("mmcblk0"));
        assert_eq!(parent_disk_name("pmem0p4").as_deref(), Some("pmem0"));
        assert_eq!(parent_disk_name("vdc1").as_deref(), Some("vdc"));
        assert_eq!(parent_disk_name("loop0p1").as_deref(), Some("loop0"));
        assert_eq!(parent_disk_name("dm-1").as_deref(), None);
        assert_eq!(partition_number("nvme0n1p12"), Some(12));
        assert_eq!(partition_number("sdb3"), Some(3));
        assert_eq!(partition_number("sdb"), None);
        assert_eq!(classify_disk("nvme0n1"), DiskKind::Physical);
        assert_eq!(classify_disk("vdc"), DiskKind::Virtual);
        assert_eq!(classify_disk("dm-0"), DiskKind::DeviceMapper);
        assert_eq!(classify_disk("loop0"), DiskKind::Loop);
    }

    #[test]
    fn proof116_partition_names_canonical() {
        // Kernel partition numbers start at 1 and never carry
        // leading zeros; disk-part grammar is per-family.
        for bad in [
            "sda0",
            "sda01",
            "nvme0n1p0",
            "nvme0n1p01",
            "nvmen1p1",
            "nvme0np1",
            "nvme0n1n2p1",
            "nvme0p1",
            "mmcblk0n1p1",
            "mmcblkp1",
            "loop0p0",
            "pmem0p01",
        ] {
            assert_eq!(parent_disk_name(bad), None, "{bad}");
            assert_eq!(partition_number(bad), None, "{bad}");
        }
        assert_eq!(partition_number("nvme10n2p3"), Some(3));
        assert_eq!(partition_number("mmcblk1p12"), Some(12));
        assert_eq!(partition_number("sdaa10"), Some(10));
    }

    #[test]
    fn proc_parsers() {
        let parts = parse_proc_partitions(
            "major minor  #blocks  name\n\n 259        0  500107608 nvme0n1\n 259        1    1048576 nvme0n1p1\n",
        );
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].size_bytes, 500_107_608 * 1024);
        let devs = devices_from_proc_partitions(&parts);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].partitions.len(), 1);
        assert_eq!(devs[0].partitions[0].name, "nvme0n1p1");

        let mounts = parse_proc_mounts(
            "/dev/sdb1 /run/media/user/My\\040Disk exfat ro,nosuid 0 0\nbad line\n",
        );
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].mount_point, "/run/media/user/My Disk");
        assert!(mounts[0].read_only);
        assert_eq!(unescape_mount_field("a\\011b\\134c"), "a\tb\\c");

        assert_eq!(parse_sysfs_sectors("2048\n"), Some(2048 * 512));
        assert_eq!(parse_sysfs_sectors("junk"), None);
        assert_eq!(parse_sysfs_bool("1\n"), Some(true));
        assert_eq!(parse_sysfs_bool("0"), Some(false));
        assert_eq!(parse_sysfs_bool(""), None);
        assert_eq!(
            clean_sysfs_string("Samsung SSD 970   \n").as_deref(),
            Some("Samsung SSD 970")
        );
        assert_eq!(clean_sysfs_string("  \n"), None);
    }

    #[test]
    fn assembly_merges_mounts_labels_and_usage() {
        let snap = fixture();
        // Empty loop dropped; physical disks before device-mapper.
        let names: Vec<&str> = snap.disks.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["nvme0n1", "sdb", "dm-0"]);
        // Pseudo filesystems filtered; tmpfs /run is a real volume.
        assert!(snap.volumes.iter().all(|v| v.filesystem != "proc"));
        assert!(snap.volumes.iter().any(|v| v.mount_point == "/run"));

        let (disk, root) = snap.find_partition("nvme0n1p2").unwrap();
        assert_eq!(disk.name, "nvme0n1");
        assert_eq!(root.filesystem.as_deref(), Some("ext4"));
        assert_eq!(root.label.as_deref(), Some("rootfs"));
        assert_eq!(root.uuid.as_deref(), Some("aaaa-bbbb"));
        assert_eq!(root.mount_points, vec!["/".to_string()]);
        assert!(root.has_system_mount());
        assert_eq!(root.usage.unwrap().used_pct(), 75.0);

        let (_, unmounted) = snap.find_partition("nvme0n1p3").unwrap();
        assert!(!unmounted.is_mounted());
        assert_eq!(unmounted.filesystem, None, "no guessing unmounted fs");

        // Mapper source resolves to the dm device.
        let dm = snap.find_disk("dm-0").unwrap();
        assert_eq!(dm.mount_points, vec!["/home".to_string()]);
        assert_eq!(dm.filesystem.as_deref(), Some("btrfs"));
        assert_eq!(dm.device_path(), "/dev/mapper/vg0-home");
        assert_eq!(dm.usage.unwrap().pressure(), Pressure::Critical);

        // Total capacity counts underlying disks only (no dm double).
        assert_eq!(snap.total_capacity_bytes(), (512 + 64) * GIB);
        assert_eq!(snap.partition_count(), 4);
        assert_eq!(snap.usage_at("/").unwrap().available_bytes, 90 * GIB);
        // 512 - (1 + 400 + 100) = 11 GiB unallocated.
        assert_eq!(
            snap.find_disk("nvme0n1").unwrap().unallocated_bytes(),
            11 * GIB
        );
    }

    #[test]
    fn partition_map_fractions() {
        let snap = fixture();
        let disk = snap.find_disk("nvme0n1").unwrap();
        let segs = partition_map(disk);
        assert_eq!(segs.len(), 4); // 3 partitions + unallocated
        assert_eq!(segs[3].partition, None);
        let sum: f32 = segs.iter().map(|s| s.fraction).sum();
        assert!((sum - 1.0).abs() < 0.001, "fractions sum {sum}");
        assert!(segs.iter().all(|s| s.fraction >= 0.01));
        // Whole-device filesystem (dm-0): single segment.
        let segs = partition_map(snap.find_disk("dm-0").unwrap());
        assert_eq!(segs.len(), 1);
        assert!(segs[0].label.contains("Whole-device"));
    }

    #[test]
    fn usage_and_formatting() {
        let u = Usage {
            total_bytes: 200,
            free_bytes: 50,
            available_bytes: 40,
        };
        assert_eq!(u.used_bytes(), 150);
        assert_eq!(u.used_pct(), 75.0);
        assert_eq!(u.free_pct(), 20.0);
        assert_eq!(Usage::default().used_pct(), 0.0);
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(512 * GIB), "512 GiB");
        assert_eq!(human_bytes(2 * 1024 * GIB), "2.0 TiB");
        assert!(is_system_mount("/"));
        assert!(is_system_mount("/boot/efi"));
        assert!(is_system_mount("/home"));
        assert!(!is_system_mount("/run/media/user/USB"));
        assert!(!is_system_mount("/mnt/data"));
        assert!(is_pseudo_fs("proc") && !is_pseudo_fs("ext4"));
    }

    #[test]
    fn destructive_actions_are_gated_and_never_execute() {
        assert!(!DESTRUCTIVE_ACTIONS_ENABLED);
        let mut mgr = DiskManager::with_snapshot(fixture());

        // System partition: denied outright, even with typed name.
        let mut req = ActionRequest::new(ActionKind::Format, "nvme0n1p2", "test");
        req.typed_confirmation = Some("nvme0n1p2".into());
        assert!(matches!(mgr.execute(&req), Err(ActionError::Denied(_))));

        // Non-system partition: typed confirmation is demanded first.
        let req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::TypedConfirmationMismatch { .. })
        ));
        // Wrong typed name: still refused.
        let mut req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        req.typed_confirmation = Some("nvme0n1p2".into());
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::TypedConfirmationMismatch { .. })
        ));
        // Correct typed name: gate passes, execution still disabled.
        let mut req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        req.typed_confirmation = Some("nvme0n1p3".into());
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::NotImplemented(_))
        ));

        // Descriptors advertise the gate honestly.
        let actions = mgr.actions_for("nvme0n1p3").unwrap();
        let del = actions
            .iter()
            .find(|a| a.kind == ActionKind::DeletePartition)
            .unwrap();
        assert_eq!(del.risk, Risk::Destructive);
        assert!(del.requires_typed_confirmation);
        assert!(!del.permission.is_runnable());

        // Every attempt above was audited.
        assert!(mgr.audit.entries().len() >= 4);
        assert!(mgr
            .audit
            .entries()
            .iter()
            .all(|e| e.actor == "test" || e.actor == "system"));
        assert!(mgr.audit.to_json().contains("\"outcome\":\"refused\""));
    }

    #[test]
    fn check_and_label_plans_via_udisks2() {
        let mut mgr = DiskManager::with_snapshot(fixture());
        // Mounted partition: check denied; unmounted: UDisks2 plan.
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "sdb1", "test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "nvme0n1p3", "test");
        req.confirmed = true;
        req.dry_run = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(
            plan.transport,
            PlanTransport::UdisksCheck {
                object_path: "/org/freedesktop/UDisks2/block_devices/nvme0n1p3".into()
            }
        );
        assert!(mgr.execute(&req).unwrap().contains("Dry run"));
        // Label: needs new_label, validated per filesystem.
        let mut req = ActionRequest::new(ActionKind::ChangeLabel, "nvme0n1p3", "test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        req.new_label = Some("  DATA  ".into());
        let plan = mgr.plan(&req).unwrap();
        assert!(matches!(
            plan.transport,
            PlanTransport::UdisksSetLabel { ref label, .. } if label == "DATA"
        ));
        req.new_label = Some("bad/label".into());
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        // Object-path escaping + hostile names.
        assert_eq!(
            udisks_block_object_path("dm-0").unwrap(),
            "/org/freedesktop/UDisks2/block_devices/dm_2d0"
        );
        assert!(udisks_block_object_path("../etc").is_none());
        assert!(udisks_block_object_path("sda1;rm").is_none());
        // Per-filesystem label caps.
        assert!(validate_label(Some("vfat"), "TOOLONG LABEL!").is_err());
        assert!(validate_label(Some("ext4"), "0123456789abcdef").is_ok());
        assert!(validate_label(Some("ext4"), "0123456789abcdefg").is_err());
        assert!(validate_label(None, "").is_err());
    }

    #[test]
    fn mount_unmount_plans_and_system_refusal() {
        let mut mgr = DiskManager::with_snapshot(fixture());

        // Unmounting / is denied; unmounting the USB stick plans
        // an udisksctl command but needs confirmation first.
        let mut req = ActionRequest::new(ActionKind::Unmount, "nvme0n1p2", "agent:test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));

        let req = ActionRequest::new(ActionKind::Unmount, "sdb1", "agent:test");
        assert!(matches!(
            mgr.plan(&req),
            Err(ActionError::ConfirmationRequired(_))
        ));
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "agent:test");
        req.confirmed = true;
        req.dry_run = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(plan.argv, vec!["udisksctl", "unmount", "-b", "/dev/sdb1"]);
        let out = mgr.execute(&req).unwrap();
        assert!(out.contains("Dry run"), "{out}");

        // Mount plan for the unmounted partition.
        let mut req = ActionRequest::new(ActionKind::Mount, "nvme0n1p3", "agent:test");
        req.confirmed = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(
            plan.argv,
            vec!["udisksctl", "mount", "-b", "/dev/nvme0n1p3"]
        );

        // Volume-level actions by mount point.
        let actions = mgr.actions_for("/").unwrap();
        assert!(matches!(actions[0].permission, Permission::Denied(_)));
        let actions = mgr.actions_for("/run/media/user/USB Stick").unwrap();
        assert!(actions[0].permission.is_runnable());

        // Unknown target and inapplicable action.
        assert!(matches!(
            mgr.actions_for("nope0"),
            Err(ActionError::UnknownTarget(_))
        ));
        let req = ActionRequest::new(ActionKind::CreatePartition, "sdb1", "agent:test");
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        // usage_for resolves partition, disk and mount point ids.
        assert!(mgr.usage_for("nvme0n1p2").is_some());
        assert!(mgr.usage_for("dm-0").is_some());
        assert!(mgr.usage_for("/home").is_some());
        assert!(mgr.usage_for("sdb1").is_none());
    }

    #[test]
    fn json_snapshot_and_actions() {
        let snap = fixture();
        let json = snapshot_to_json(&snap);
        assert!(json.contains("\"name\":\"nvme0n1\""));
        assert!(json.contains("\"label\":\"rootfs\""));
        assert!(json.contains("\"health\":\"Health unknown"));
        assert!(json.contains("\"total_capacity_bytes\":"));
        assert_eq!(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        let mgr = DiskManager::with_snapshot(snap);
        let json = actions_to_json(&mgr.actions_for("sdb1").unwrap());
        assert!(json.contains("\"action\":\"unmount\""));
        assert!(json.contains("\"action\":\"format\""));
        assert!(json.contains("DANGEROUS"));
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(["--theme", "dark", "--once"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once);
        let a = parse_args(
            ["--render=/tmp/x.png", "--json"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.render.as_deref(), Some("/tmp/x.png"));
        assert!(a.json);
        let a = parse_args(["--actions", "sda1"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.actions_for.as_deref(), Some("sda1"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn health_signals_parse_and_attention() {
        // Real /sys/block/<dev>/stat shape (17 counters).
        let stat =
            "  309721 0 5820128 473032 254679 0 4807104 900000 3 1200000 1700000 0 0 0 0 0 0";
        assert_eq!(parse_block_stat(stat), Some((309721, 254679, 3)));
        assert_eq!(parse_block_stat("1 2 3"), None);
        assert_eq!(parse_block_stat("a b c d e f g h i"), None);

        let ok = health_signals_from_parts(
            Some("live".into()),
            Some("2B2QEXM7".into()),
            Some("pcie".into()),
            Some(stat),
        );
        assert!(ok.attention().is_none());
        let label = Health::Signals(ok).label();
        assert!(label.contains("no SMART verdict"), "{label}");
        assert!(label.contains("firmware 2B2QEXM7"), "{label}");
        assert!(!label.contains("Healthy"), "{label}");

        // Kernel-reported trouble is surfaced, not smoothed over.
        for state in ["offline", "blocked", "dead", "deleting"] {
            let sig = health_signals_from_parts(Some(state.into()), None, None, None);
            let h = Health::Signals(sig);
            assert!(h.needs_attention(), "{state}");
            assert_eq!(h.short_label(), "Attention");
            assert!(h.label().contains(state), "{}", h.label());
        }
        assert_eq!(nvme_controller_name("nvme0n1"), Some("nvme0".into()));
        assert_eq!(nvme_controller_name("nvme12n3p1"), Some("nvme12".into()));
        assert_eq!(nvme_controller_name("sda"), None);
        assert_eq!(nvme_controller_name("nvmen1"), None);
    }

    #[test]
    fn png_encoder_roundtrip() {
        let mut px = vec![0xff16_2c47u32; 200 * 120];
        for (i, p) in px.iter_mut().enumerate() {
            if i % 200 < 8 || (i / 200) % 20 == 0 {
                *p = 0xfff0_6423;
            }
        }
        let png = encode_png_argb(&px, 200, 120);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let decoded = render::decode_image(&png).expect("decode own png");
        assert_eq!((decoded.width, decoded.height), (200, 120));
        assert_eq!(decoded.pixels, px);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_sample_smoke() {
        let snap = sample_disks();
        assert!(!snap.disks.is_empty(), "expected block devices: {snap:?}");
        assert!(snap.disks.iter().all(|d| d.size_bytes > 0));
        // Root/home usage via statvfs should resolve in this VM.
        let usage = statvfs_usage("/").expect("statvfs /");
        assert!(usage.total_bytes > 0);
        assert!(usage.available_bytes <= usage.total_bytes);
        // Health is kernel signals or honest Unknown, never a
        // fabricated SMART verdict (there is no such variant).
        assert!(matches!(
            snap.disks[0].health,
            Health::Unknown(_) | Health::Signals(_)
        ));
        assert!(!snap.disks[0].health.label().contains("Healthy"));
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut log = AuditLog::new();
        let long = "y".repeat(5000);
        for _ in 0..(AUDIT_CAP + 5) {
            log.record(&long, "act", "tgt", "ok", &long);
        }
        assert_eq!(log.entries().len(), AUDIT_CAP);
        assert_eq!(log.dropped(), 5);
        assert_eq!(log.entries()[0].seq, 6);
        assert_eq!(log.entries().last().unwrap().seq, (AUDIT_CAP + 5) as u64);
        assert!(log.entries()[0].detail.chars().count() <= AUDIT_FIELD_CAP);
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    use super::*;
    #[test]
    fn capacity_sums_saturate() {
        let mk = |name: &str, size: u64| Disk {
            name: name.into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: size,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: vec![],
            mount_points: vec![],
            filesystem: None,
            usage: None,
            health: Health::Unknown("x".into()),
        };
        let snap = DiskSnapshot {
            captured_at: 100,
            disks: vec![mk("sda", u64::MAX), mk("sdb", u64::MAX)],
            volumes: vec![],
            note: String::new(),
            warnings: vec![],
        };
        assert_eq!(snap.total_capacity_bytes(), u64::MAX);
        assert!(snap.freshness_label(105, 30).contains("5s"));
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_canonical_numbers_and_octal_identity() {
        assert_eq!(parse_block_stat("+1 0 0 0 2 0 0 0 3"), None);
        assert_eq!(parse_block_stat("001 0 0 0 2 0 0 0 3"), None);
        assert_eq!(parse_sysfs_sectors("+001\n"), None);
        assert_eq!(parse_sysfs_sectors("18446744073709551615"), None);
        // Only kernel escapes decode; \057 must not mint a slash.
        assert_eq!(unescape_mount_field(r"/mnt/\057etc"), r"/mnt/\057etc");
        assert_eq!(unescape_mount_field(r"a\000b"), r"a\000b");
        assert_eq!(unescape_mount_field(r"a\040b"), "a b");
    }
    #[test]
    fn proof39_mounts_and_partitions_strict() {
        assert!(parse_proc_mounts("/dev/sda1 / ext4 ro,rw 0 1\n")
            .first()
            .is_some_and(|v| !v.read_only));
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw,ro 0 1\n")
            .first()
            .is_some_and(|v| v.read_only));
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw\n").is_empty());
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw 0 1 extra\n").is_empty());
        assert!(parse_proc_mounts("/dev/sda1 relative ext4 rw 0 1\n").is_empty());
        let p = parse_proc_partitions("8 0 100 sda\n8 0 100 sda\n8 1 99999999999999999999 sda1\n8 2 100 ../evil\n+8 3 100 sda3\n");
        assert_eq!(p.len(), 1);
        assert_eq!(
            sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d\u{061c}e", 99),
            "abcde"
        );
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    #[test]
    fn proof90_sysfs_bool_and_diskutil_size_strict() {
        assert_eq!(parse_sysfs_bool("1\n"), Some(true));
        assert_eq!(parse_sysfs_bool("0"), Some(false));
        for bad in ["\u{a0}1", "1 ", " 1\n", "1\n\n", "+1", "01"] {
            assert_eq!(parse_sysfs_bool(bad), None, "{bad:?}");
        }
        assert_eq!(parse_diskutil_size("500.3", "GB"), Some(500_300_000_000));
        assert_eq!(parse_diskutil_size("\u{a0}500.3", "GB"), None);
        assert_eq!(parse_diskutil_size("500.3", "\u{a0}GB"), None);
        assert_eq!(parse_diskutil_size("18446.744074", "PB"), None);
    }
    #[test]
    fn proof90_fstab_and_mounts_strict() {
        assert!(table::parse_fstab("UUID=x / ext4;rm defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x / ext4 defaults,defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x /mnt/../etc ext4 defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x // ext4 defaults 0 1\n").is_empty());
        assert_eq!(table::parse_fstab("UUID=x / ext4 defaults 0 1\n").len(), 1);
        let m = parse_proc_mounts("/dev/sda1 / ext4 ro 0 1\n/dev/sdb1 / ext4 rw 0 1\n");
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].source, "/dev/sdb1");
        assert!(!m[0].read_only);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_validate_label_format_spoof_refused() {
        for c in ['\u{034f}', '\u{202e}', '\u{180b}', '\u{fffc}', '\u{e0001}'] {
            assert!(
                validate_label(Some("ext4"), &format!("DATA{c}")).is_err(),
                "U+{:04X}",
                c as u32
            );
        }
        assert!(validate_label(Some("ext4"), "DATA").is_ok());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?}");
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab");
        }
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_kernel_shape_exact() {
        // block stat: single ASCII spaces, optional one trailing LF only.
        assert_eq!(parse_block_stat("1 0 0 0 2 0 0 0 3\n"), Some((1, 2, 3)));
        assert_eq!(parse_block_stat("  1 0 0 0 2 0 0 0 3"), Some((1, 2, 3)));
        for bad in [
            "1\t0 0 0 2 0 0 0 3",
            "1\u{00a0}0 0 0 2 0 0 0 3",
            "1 0 0 0 2 0 0 0 3 ",
            "1 0 0 0 2 0 0 0 3\r\n",
            "1 0 0 0 2 0 0 0 3\n4 0 0 0 5 0 0 0 6\n",
            "1 0 0 0 2 0 0 0 3\n\n",
        ] {
            assert_eq!(parse_block_stat(bad), None, "{bad:?}");
        }
        // proc partitions/mounts: tab/NBSP/CR separators mint no record.
        assert_eq!(
            parse_proc_partitions("   8        0     100 sda\n").len(),
            1
        );
        for bad in [
            "8\t0 100 sda\n",
            "8\u{00a0}0 100 sda\n",
            "8 0 100 sda\r\n",
            "8 0 100 sda \n",
        ] {
            assert!(parse_proc_partitions(bad).is_empty(), "{bad:?}");
        }
        assert_eq!(parse_proc_mounts("/dev/sda1 / ext4 rw 0 1\n").len(), 1);
        for bad in [
            "/dev/sda1\t/ ext4 rw 0 1\n",
            "/dev/sda1\u{00a0}/ ext4 rw 0 1\n",
            "/dev/sda1 / ext4 rw 0 1\r\n",
            "/dev/sda1  / ext4 rw 0 1\n",
            " /dev/sda1 / ext4 rw 0 1\n",
        ] {
            assert!(parse_proc_mounts(bad).is_empty(), "{bad:?}");
        }
    }
}
