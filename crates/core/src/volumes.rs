//! Volumes / "This PC" service: the drive surface behind Explorer's
//! This PC view — enumerate mounted volumes with kind, filesystem,
//! label, and capacity; classify free-space health the way Explorer's
//! capacity bar does (red when nearly full); group into Devices and
//! drives vs Network locations; and plan (never silently run) eject,
//! unmount, relabel, and format operations as argv vectors with
//! refusals for system/root/network/pseudo volumes.
//!
//! Sources, all parsed here so they are unit-testable offline:
//! - Linux `/proc/self/mounts` and `/proc/self/mountinfo` (octal
//!   escapes, optional fields, bind-mount roots), `/etc/fstab`
//!   (UUID=/LABEL= specs, nofail/automount options, health audit),
//!   and `blkid -o export` blocks for label/UUID/type enrichment.
//! - Live capacity via direct `statvfs(2)` FFI on Unix (no libc
//!   crate, same pattern as the inotify watcher); Windows drive
//!   letters via `GetLogicalDrives`/`GetDriveTypeW`/
//!   `GetDiskFreeSpaceExW`/`GetVolumeInformationW` FFI.
//! - Pure models for the parts that cannot run here: Windows
//!   drive-type codes, drive-letter allocation/conflicts, mapped
//!   network drive (`net use`) output, per-filesystem label rules.
//!
//! Honest gaps: removable vs fixed on Linux is a device-name
//! heuristic (no udev/sysfs walk yet, so a USB SSD looks fixed);
//! macOS enumeration is the root volume only (no diskutil/IOKit
//! walk yet); labels on Linux need blkid enrichment supplied by the
//! caller (reading them needs privileges on some systems); format
//! and relabel are planners only — executing them stays with the
//! OS tools named in the plan and behind caller confirmation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::entry::format_size;

/// What sort of volume this is, Explorer-style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VolumeKind {
    /// Internal fixed disk partition.
    Fixed,
    /// Removable media (USB stick, SD card) — ejectable.
    Removable,
    /// CD/DVD/Blu-ray drive or mounted ISO image.
    Optical,
    /// Network location (NFS/SMB/WebDAV/sshfs, mapped drive).
    Network,
    /// RAM-backed (tmpfs/ramfs).
    RamDisk,
    /// Loop device / disk image file.
    Virtual,
    /// Pseudo filesystem (proc/sys/cgroup/...): not a drive at all.
    Pseudo,
}

impl VolumeKind {
    pub fn describe(self) -> &'static str {
        match self {
            VolumeKind::Fixed => "Local Disk",
            VolumeKind::Removable => "Removable Disk",
            VolumeKind::Optical => "Optical Drive",
            VolumeKind::Network => "Network Location",
            VolumeKind::RamDisk => "RAM Disk",
            VolumeKind::Virtual => "Virtual Disk",
            VolumeKind::Pseudo => "System",
        }
    }

    /// Explorer ejects removable/optical media; fixed disks unmount
    /// only when they are not the system volume.
    pub fn ejectable(self) -> bool {
        matches!(self, VolumeKind::Removable | VolumeKind::Optical)
    }
}

/// Filesystem family, for label rules and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsClass {
    Ntfs,
    Fat,
    ExFat,
    Ext,
    Xfs,
    Btrfs,
    Zfs,
    Apfs,
    HfsPlus,
    Iso9660,
    Udf,
    Network,
    Ram,
    Pseudo,
    Other,
}

pub fn classify_fs(fs_type: &str) -> FsClass {
    match fs_type.to_ascii_lowercase().as_str() {
        "ntfs" | "ntfs3" | "fuseblk" => FsClass::Ntfs,
        "vfat" | "fat" | "msdos" | "fat32" | "fat16" | "fat12" => FsClass::Fat,
        "exfat" => FsClass::ExFat,
        "ext2" | "ext3" | "ext4" => FsClass::Ext,
        "xfs" => FsClass::Xfs,
        "btrfs" => FsClass::Btrfs,
        "zfs" => FsClass::Zfs,
        "apfs" => FsClass::Apfs,
        "hfs" | "hfsplus" => FsClass::HfsPlus,
        "iso9660" => FsClass::Iso9660,
        "udf" => FsClass::Udf,
        "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "afpfs" | "webdav" | "davfs"
        | "fuse.sshfs" | "sshfs" | "9p" | "ceph" | "glusterfs" | "fuse.rclone" => FsClass::Network,
        "tmpfs" | "ramfs" => FsClass::Ram,
        _ if is_pseudo_fs(fs_type) => FsClass::Pseudo,
        _ => FsClass::Other,
    }
}

/// Kernel pseudo filesystems that never belong in This PC.
pub fn is_pseudo_fs(fs_type: &str) -> bool {
    matches!(
        fs_type.to_ascii_lowercase().as_str(),
        "proc"
            | "sysfs"
            | "devpts"
            | "devtmpfs"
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
            | "efivarfs"
            | "bpf"
            | "nsfs"
            | "rpc_pipefs"
            | "selinuxfs"
            | "smackfs"
            | "fuse.portal"
            | "fuse.gvfsd-fuse"
            | "overlay"
            | "squashfs"
    )
}

/// Parsed mount options that matter to a file manager.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MountFlags {
    pub read_only: bool,
    pub noexec: bool,
    pub nosuid: bool,
    pub nodev: bool,
    pub sync: bool,
    pub relatime: bool,
}

pub fn parse_mount_flags(options: &str) -> MountFlags {
    let mut flags = MountFlags::default();
    for opt in options.split(',') {
        match opt.trim() {
            "ro" => flags.read_only = true,
            "rw" => flags.read_only = false,
            "noexec" => flags.noexec = true,
            "nosuid" => flags.nosuid = true,
            "nodev" => flags.nodev = true,
            "sync" => flags.sync = true,
            "relatime" => flags.relatime = true,
            _ => {}
        }
    }
    flags
}

/// One mounted volume, normalized across platforms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Device or source (`/dev/nvme0n1p2`, `//server/share`, `C:`).
    pub device: String,
    /// Where it is mounted (`/`, `/media/usb`, `C:\`).
    pub mount_point: PathBuf,
    /// Filesystem type as reported (`ext4`, `ntfs`, `cifs`).
    pub fs_type: String,
    /// Volume label when known (blkid / GetVolumeInformation).
    pub label: Option<String>,
    /// Filesystem UUID when known.
    pub uuid: Option<String>,
    pub kind: VolumeKind,
    pub flags: MountFlags,
    /// Total capacity in bytes; 0 when unknown.
    pub total_bytes: u64,
    /// Free bytes including reserved blocks; 0 when unknown.
    pub free_bytes: u64,
    /// Free bytes available to unprivileged users (statvfs f_bavail).
    pub available_bytes: u64,
    /// True for the volume holding the running OS (`/` or system drive).
    pub is_system: bool,
    /// Windows drive letter when this volume has one.
    pub drive_letter: Option<char>,
}

impl Volume {
    pub fn fs_class(&self) -> FsClass {
        classify_fs(&self.fs_type)
    }

    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    /// Percent used, 0..=100; `None` when capacity is unknown.
    pub fn used_percent(&self) -> Option<u32> {
        if self.total_bytes == 0 {
            return None;
        }
        Some(((self.used_bytes() as u128 * 100) / self.total_bytes as u128) as u32)
    }

    /// Explorer-style display name: `Label (C:)`, `Label`, or the
    /// kind default (`Local Disk (C:)`, mount basename, ...).
    pub fn display_name(&self) -> String {
        let base = match &self.label {
            Some(label) if !label.trim().is_empty() => label.trim().to_string(),
            _ => match self.mount_point.file_name() {
                Some(name) if self.mount_point != Path::new("/") => {
                    name.to_string_lossy().into_owned()
                }
                _ => self.kind.describe().to_string(),
            },
        };
        match self.drive_letter {
            Some(letter) => format!("{base} ({letter}:)"),
            None => base,
        }
    }

    /// `123 GB free of 456 GB`, or an honest unknown.
    pub fn capacity_line(&self) -> String {
        if self.total_bytes == 0 {
            return "capacity unknown".to_string();
        }
        let free = if self.available_bytes > 0 {
            self.available_bytes
        } else {
            self.free_bytes
        };
        format!(
            "{} free of {}",
            format_size(free),
            format_size(self.total_bytes)
        )
    }

    pub fn space_state(&self) -> SpaceState {
        space_state(self.total_bytes, self.available_bytes)
    }

    /// Filled cells for a capacity bar of `cells` width.
    pub fn capacity_bar_filled(&self, cells: usize) -> usize {
        match self.used_percent() {
            None => 0,
            Some(pct) => (pct as usize * cells).div_ceil(100).min(cells),
        }
    }
}

/// Free-space health, matching Explorer's capacity-bar coloring:
/// the bar turns red when free space drops under ~10%.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceState {
    Unknown,
    Ok,
    /// Under 10% free (Explorer red bar).
    Low,
    /// Under 2% free or under 256 MiB: writes will start failing.
    Critical,
}

pub fn space_state(total_bytes: u64, available_bytes: u64) -> SpaceState {
    if total_bytes == 0 {
        return SpaceState::Unknown;
    }
    if available_bytes < 256 * 1024 * 1024 || available_bytes * 50 < total_bytes {
        return SpaceState::Critical;
    }
    if available_bytes * 10 < total_bytes {
        return SpaceState::Low;
    }
    SpaceState::Ok
}

// ---------------------------------------------------------------------
// /proc/self/mounts and mountinfo parsing
// ---------------------------------------------------------------------

/// Decode the octal escapes the kernel uses in mount tables
/// (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
pub fn unescape_octal(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3].is_ascii_digit()
        {
            let value = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            if value <= 0xff {
                out.push(value as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One raw mount-table row before classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub options: String,
    /// Root of the mount within its filesystem (mountinfo only):
    /// `/` for a whole-filesystem mount, a subpath for bind mounts.
    pub root: Option<String>,
}

pub fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        out.push(MountEntry {
            device: unescape_octal(fields[0]),
            mount_point: PathBuf::from(unescape_octal(fields[1])),
            fs_type: fields[2].to_string(),
            options: fields[3].to_string(),
            root: None,
        });
    }
    out
}

/// Parse `/proc/self/mountinfo`: fixed fields, optional fields up to
/// the `-` separator, then fs type, source, super options.
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let head: Vec<&str> = before.split_whitespace().collect();
        let tail: Vec<&str> = after.split_whitespace().collect();
        // mountinfo head: id parent major:minor root mountpoint options...
        if head.len() < 6 || tail.len() < 2 {
            continue;
        }
        out.push(MountEntry {
            device: unescape_octal(tail[1]),
            mount_point: PathBuf::from(unescape_octal(head[4])),
            fs_type: tail[0].to_string(),
            options: head[5].to_string(),
            root: Some(unescape_octal(head[3])),
        });
    }
    out
}

/// Classify a mount into a volume kind from device/fs/mountpoint.
pub fn volume_kind_for(device: &str, fs_type: &str, mount_point: &Path) -> VolumeKind {
    let class = classify_fs(fs_type);
    match class {
        FsClass::Pseudo => return VolumeKind::Pseudo,
        FsClass::Ram => return VolumeKind::RamDisk,
        FsClass::Network => return VolumeKind::Network,
        FsClass::Iso9660 | FsClass::Udf => return VolumeKind::Optical,
        _ => {}
    }
    if device.starts_with("//") || device.contains(":/") && !device.starts_with("/dev/") {
        return VolumeKind::Network;
    }
    let dev_name = device.rsplit('/').next().unwrap_or(device);
    if dev_name.starts_with("sr") || dev_name.starts_with("cdrom") || dev_name.starts_with("dvd") {
        return VolumeKind::Optical;
    }
    if dev_name.starts_with("loop") || dev_name.starts_with("dm-") && fs_type == "squashfs" {
        return VolumeKind::Virtual;
    }
    if dev_name.starts_with("mmcblk") {
        // SD/eMMC: treat as removable unless it is the root device;
        // the caller refines is_system, and system volumes are
        // never ejectable regardless of kind.
        return VolumeKind::Removable;
    }
    let mount = mount_point.to_string_lossy();
    if (mount.starts_with("/media/") || mount.starts_with("/run/media/"))
        && device.starts_with("/dev/")
    {
        return VolumeKind::Removable;
    }
    VolumeKind::Fixed
}

impl From<&MountEntry> for Volume {
    fn from(entry: &MountEntry) -> Self {
        Volume {
            device: entry.device.clone(),
            mount_point: entry.mount_point.clone(),
            fs_type: entry.fs_type.clone(),
            label: None,
            uuid: None,
            kind: volume_kind_for(&entry.device, &entry.fs_type, &entry.mount_point),
            flags: parse_mount_flags(&entry.options),
            total_bytes: 0,
            free_bytes: 0,
            available_bytes: 0,
            is_system: entry.mount_point == Path::new("/"),
            drive_letter: None,
        }
    }
}

/// Options for building the This PC list from raw mounts.
#[derive(Debug, Clone, Copy)]
pub struct ThisPcOptions {
    pub include_pseudo: bool,
    pub include_ram: bool,
    /// Keep bind mounts (same device mounted again at a subpath).
    pub include_binds: bool,
}

impl Default for ThisPcOptions {
    fn default() -> Self {
        ThisPcOptions {
            include_pseudo: false,
            include_ram: false,
            include_binds: false,
        }
    }
}

/// Filter + dedupe + sort raw mounts into the This PC list.
/// Bind mounts are detected via mountinfo `root != "/"` when
/// available, else by a repeated device whose first mount is an
/// ancestor path. System volume sorts first, then fixed, removable,
/// optical, virtual, network; ties by mount point.
pub fn this_pc_volumes(entries: &[MountEntry], options: ThisPcOptions) -> Vec<Volume> {
    let mut seen_devices: Vec<(String, PathBuf)> = Vec::new();
    let mut out: Vec<Volume> = Vec::new();
    for entry in entries {
        let volume = Volume::from(entry);
        // The system volume always shows, even when its fs looks
        // pseudo (overlay/squashfs roots in containers and live
        // images are still the user's drive).
        if volume.kind == VolumeKind::Pseudo && !options.include_pseudo && !volume.is_system {
            continue;
        }
        if volume.kind == VolumeKind::RamDisk && !options.include_ram && !volume.is_system {
            continue;
        }
        let is_bind = match &entry.root {
            Some(root) => root != "/",
            None => seen_devices.iter().any(|(device, first)| {
                device == &entry.device
                    && entry.mount_point != *first
                    && entry.mount_point.starts_with(first)
            }),
        };
        if is_bind && !options.include_binds && !volume.is_system {
            continue;
        }
        // Exact duplicate mount point: last mount wins (kernel
        // stacks mounts; the top one is what users see).
        if let Some(existing) = out
            .iter_mut()
            .find(|v: &&mut Volume| v.mount_point == volume.mount_point)
        {
            *existing = volume;
            continue;
        }
        seen_devices.push((entry.device.clone(), entry.mount_point.clone()));
        out.push(volume);
    }
    out.sort_by(|a, b| {
        b.is_system
            .cmp(&a.is_system)
            .then(kind_rank(a.kind).cmp(&kind_rank(b.kind)))
            .then(a.mount_point.cmp(&b.mount_point))
    });
    out
}

fn kind_rank(kind: VolumeKind) -> u8 {
    match kind {
        VolumeKind::Fixed => 0,
        VolumeKind::Removable => 1,
        VolumeKind::Optical => 2,
        VolumeKind::Virtual => 3,
        VolumeKind::RamDisk => 4,
        VolumeKind::Network => 5,
        VolumeKind::Pseudo => 6,
    }
}

/// Explorer This PC grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThisPcGroup {
    DevicesAndDrives,
    NetworkLocations,
}

pub fn this_pc_group(volume: &Volume) -> ThisPcGroup {
    if volume.kind == VolumeKind::Network {
        ThisPcGroup::NetworkLocations
    } else {
        ThisPcGroup::DevicesAndDrives
    }
}

// ---------------------------------------------------------------------
// blkid enrichment
// ---------------------------------------------------------------------

/// One `blkid -o export` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlkidInfo {
    pub device: String,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub fs_type: Option<String>,
}

pub fn parse_blkid_export(text: &str) -> Vec<BlkidInfo> {
    let mut out = Vec::new();
    let mut current = BlkidInfo::default();
    let mut have = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            if have {
                out.push(std::mem::take(&mut current));
                have = false;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        have = true;
        match key {
            "DEVNAME" => current.device = value.to_string(),
            "LABEL" => current.label = Some(value.to_string()),
            "UUID" => current.uuid = Some(value.to_string()),
            "TYPE" => current.fs_type = Some(value.to_string()),
            _ => {}
        }
    }
    if have {
        out.push(current);
    }
    out
}

/// Fill label/UUID (and fs type when missing) from blkid blocks,
/// matched by device path. Returns how many volumes were enriched.
pub fn enrich_with_blkid(volumes: &mut [Volume], blocks: &[BlkidInfo]) -> usize {
    let by_device: BTreeMap<&str, &BlkidInfo> =
        blocks.iter().map(|b| (b.device.as_str(), b)).collect();
    let mut enriched = 0;
    for volume in volumes.iter_mut() {
        if let Some(info) = by_device.get(volume.device.as_str()) {
            let mut changed = false;
            if volume.label.is_none() && info.label.is_some() {
                volume.label = info.label.clone();
                changed = true;
            }
            if volume.uuid.is_none() && info.uuid.is_some() {
                volume.uuid = info.uuid.clone();
                changed = true;
            }
            if changed {
                enriched += 1;
            }
        }
    }
    enriched
}

// ---------------------------------------------------------------------
// /etc/fstab
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    /// Raw spec: `/dev/...`, `UUID=...`, `LABEL=...`, `//server/share`.
    pub spec: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub options: String,
    pub dump: u32,
    pub pass: u32,
}

impl FstabEntry {
    pub fn has_option(&self, name: &str) -> bool {
        self.options.split(',').any(|o| o.trim() == name)
    }
    pub fn is_swap(&self) -> bool {
        self.fs_type == "swap"
    }
    pub fn is_network(&self) -> bool {
        classify_fs(&self.fs_type) == FsClass::Network || self.spec.starts_with("//")
    }
}

pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        out.push(FstabEntry {
            spec: unescape_octal(fields[0]),
            mount_point: PathBuf::from(unescape_octal(fields[1])),
            fs_type: fields[2].to_string(),
            options: fields.get(3).unwrap_or(&"defaults").to_string(),
            dump: fields.get(4).and_then(|f| f.parse().ok()).unwrap_or(0),
            pass: fields.get(5).and_then(|f| f.parse().ok()).unwrap_or(0),
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FstabIssue {
    /// Same mount point declared twice (second silently wins).
    DuplicateMountPoint(PathBuf),
    /// Network/removable entry without nofail: boot can hang.
    MissingNofail(String),
    /// Root filesystem with pass != 1 (fsck ordering wrong).
    RootPassNotOne,
    /// Non-root filesystem with pass == 1.
    NonRootPassOne(PathBuf),
    /// Spec is a bare /dev name that can renumber across boots.
    UnstableDeviceName(String),
    /// No root entry at all.
    NoRootEntry,
}

pub fn audit_fstab(entries: &[FstabEntry]) -> Vec<FstabIssue> {
    let mut issues = Vec::new();
    let mut seen: Vec<&Path> = Vec::new();
    let mut has_root = false;
    for entry in entries {
        if entry.is_swap() {
            continue;
        }
        if seen.contains(&entry.mount_point.as_path()) {
            issues.push(FstabIssue::DuplicateMountPoint(entry.mount_point.clone()));
        } else {
            seen.push(&entry.mount_point);
        }
        let is_root = entry.mount_point == Path::new("/");
        has_root |= is_root;
        if is_root && entry.pass != 1 {
            issues.push(FstabIssue::RootPassNotOne);
        }
        if !is_root && entry.pass == 1 {
            issues.push(FstabIssue::NonRootPassOne(entry.mount_point.clone()));
        }
        if (entry.is_network() || entry.has_option("x-systemd.automount"))
            && !entry.has_option("nofail")
            && !is_root
        {
            issues.push(FstabIssue::MissingNofail(entry.spec.clone()));
        }
        let spec = &entry.spec;
        if spec.starts_with("/dev/sd") || spec.starts_with("/dev/hd") || spec.starts_with("/dev/vd")
        {
            issues.push(FstabIssue::UnstableDeviceName(spec.clone()));
        }
    }
    if !has_root {
        issues.push(FstabIssue::NoRootEntry);
    }
    issues
}

// ---------------------------------------------------------------------
// Windows drive letters + mapped drives (pure models)
// ---------------------------------------------------------------------

/// `GetDriveTypeW` return codes.
pub fn windows_drive_kind(code: u32) -> Option<VolumeKind> {
    match code {
        0 | 1 => None, // unknown / no root dir
        2 => Some(VolumeKind::Removable),
        3 => Some(VolumeKind::Fixed),
        4 => Some(VolumeKind::Network),
        5 => Some(VolumeKind::Optical),
        6 => Some(VolumeKind::RamDisk),
        _ => None,
    }
}

/// Letters present in a `GetLogicalDrives` bitmask (bit 0 = A:).
pub fn letters_in_mask(mask: u32) -> Vec<char> {
    (0..26)
        .filter(|i| mask & (1u32 << i) != 0)
        .map(|i| (b'A' + i as u8) as char)
        .collect()
}

/// Free letters, Explorer order (C:..Z: first, then A:/B: floppies).
pub fn free_letters(mask: u32) -> Vec<char> {
    let mut letters: Vec<char> = (2..26)
        .chain(0..2)
        .filter(|i| mask & (1u32 << i) == 0)
        .map(|i| (b'A' + i as u8) as char)
        .collect();
    letters.dedup();
    letters
}

pub fn next_free_letter(mask: u32) -> Option<char> {
    free_letters(mask).into_iter().next()
}

/// Parse `C`, `C:`, or `C:\` into an uppercase letter.
pub fn parse_drive_letter(text: &str) -> Option<char> {
    let mut chars = text.trim().chars();
    let letter = chars.next()?;
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    match chars.next() {
        None => Some(letter.to_ascii_uppercase()),
        Some(':') => match chars.next() {
            None => Some(letter.to_ascii_uppercase()),
            Some('\\' | '/') if chars.next().is_none() => Some(letter.to_ascii_uppercase()),
            _ => None,
        },
        _ => None,
    }
}

/// A mapped network drive from `net use` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedDrive {
    pub letter: Option<char>,
    pub remote: String,
    pub connected: bool,
}

/// Parse `net use` table rows:
/// `OK           Z:        \\server\share    Microsoft Windows Network`
/// and device-less rows `OK                     \\server\share ...`.
pub fn parse_net_use(text: &str) -> Vec<MappedDrive> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(unc_start) = line.find("\\\\") else {
            continue;
        };
        let remote: String = line[unc_start..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        if remote.len() < 3 {
            continue;
        }
        let before = &line[..unc_start];
        let letter = before.split_whitespace().find_map(parse_drive_letter);
        let connected = before.split_whitespace().next() == Some("OK");
        out.push(MappedDrive {
            letter,
            remote,
            connected,
        });
    }
    out
}

// ---------------------------------------------------------------------
// Label rules + operation plans (argv only, never a shell string)
// ---------------------------------------------------------------------

/// Why a proposed volume label is invalid for a filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelIssue {
    TooLong {
        max: usize,
        got: usize,
    },
    InvalidChar(char),
    /// FAT labels are stored uppercase; lowercase would be folded.
    LowercaseFolded,
    LeadingOrTrailingSpace,
    Empty,
}

/// Validate a label against per-filesystem limits:
/// FAT 11, exFAT 15, ext 16, XFS 12, NTFS 32, btrfs 255 chars.
pub fn validate_label(fs_type: &str, label: &str) -> Vec<LabelIssue> {
    let class = classify_fs(fs_type);
    let max = match class {
        FsClass::Fat => 11,
        FsClass::ExFat => 15,
        FsClass::Ext => 16,
        FsClass::Xfs => 12,
        FsClass::Ntfs => 32,
        FsClass::Btrfs => 255,
        _ => 32,
    };
    let mut issues = Vec::new();
    if label.is_empty() {
        issues.push(LabelIssue::Empty);
        return issues;
    }
    if label.starts_with(' ') || label.ends_with(' ') {
        issues.push(LabelIssue::LeadingOrTrailingSpace);
    }
    let count = label.chars().count();
    if count > max {
        issues.push(LabelIssue::TooLong { max, got: count });
    }
    for ch in label.chars() {
        let invalid = crate::dup_detect::is_hostile_char(ch)
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || (class == FsClass::Fat && matches!(ch, '.' | ',' | ';' | '=' | '[' | ']' | '+'));
        if invalid {
            issues.push(LabelIssue::InvalidChar(ch));
            break;
        }
    }
    if class == FsClass::Fat && label.chars().any(|c| c.is_ascii_lowercase()) {
        issues.push(LabelIssue::LowercaseFolded);
    }
    issues
}

/// A planned external operation: argv vector + honesty notes.
/// Plans are data; executing them is the caller's confirmed choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumePlan {
    pub argv: Vec<String>,
    pub notes: Vec<String>,
    /// Confirmation fingerprint for destructive plans: the caller
    /// must show it and get it back before running anything.
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanRefusal {
    SystemVolume,
    RootMount,
    NetworkVolume,
    PseudoVolume,
    NotEjectable(VolumeKind),
    InvalidLabel(Vec<LabelIssue>),
    UnsupportedFs(String),
    /// Format target is mounted somewhere other than a scratch dir.
    StillMounted(PathBuf),
}

impl std::fmt::Display for PlanRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanRefusal::SystemVolume => write!(f, "refusing: this is the system volume"),
            PlanRefusal::RootMount => write!(f, "refusing: volume is mounted at /"),
            PlanRefusal::NetworkVolume => {
                write!(f, "refusing: network location, disconnect it instead")
            }
            PlanRefusal::PseudoVolume => write!(f, "refusing: not a real volume"),
            PlanRefusal::NotEjectable(kind) => {
                write!(f, "refusing: {} volumes do not eject", kind.describe())
            }
            PlanRefusal::InvalidLabel(issues) => {
                write!(f, "refusing: invalid label ({issues:?})")
            }
            PlanRefusal::UnsupportedFs(fs) => {
                write!(f, "refusing: no known tool for filesystem {fs}")
            }
            PlanRefusal::StillMounted(at) => {
                write!(f, "refusing: still mounted at {}", at.display())
            }
        }
    }
}

fn guard_not_system(volume: &Volume) -> Result<(), PlanRefusal> {
    if volume.kind == VolumeKind::Pseudo {
        return Err(PlanRefusal::PseudoVolume);
    }
    if volume.is_system {
        return Err(PlanRefusal::SystemVolume);
    }
    if volume.mount_point == Path::new("/") {
        return Err(PlanRefusal::RootMount);
    }
    Ok(())
}

/// Eject plan for removable/optical media (udisksctl on Linux,
/// diskutil on macOS). Network/fixed/system volumes refuse.
pub fn eject_plan(volume: &Volume) -> Result<VolumePlan, PlanRefusal> {
    guard_not_system(volume)?;
    if volume.kind == VolumeKind::Network {
        return Err(PlanRefusal::NetworkVolume);
    }
    if !volume.kind.ejectable() {
        return Err(PlanRefusal::NotEjectable(volume.kind));
    }
    let argv = if cfg!(target_os = "macos") {
        vec![
            "diskutil".into(),
            "eject".into(),
            volume.mount_point.display().to_string(),
        ]
    } else {
        vec![
            "udisksctl".into(),
            "power-off".into(),
            "-b".into(),
            volume.device.clone(),
        ]
    };
    Ok(VolumePlan {
        argv,
        notes: vec!["flushes and powers off the device; close files on it first".into()],
        fingerprint: None,
    })
}

/// Unmount plan for a non-system volume (network locations get a
/// disconnect-shaped unmount, which is the same argv on Unix).
pub fn unmount_plan(volume: &Volume) -> Result<VolumePlan, PlanRefusal> {
    guard_not_system(volume)?;
    let argv = if cfg!(target_os = "macos") {
        vec![
            "diskutil".into(),
            "unmount".into(),
            volume.mount_point.display().to_string(),
        ]
    } else {
        vec![
            "udisksctl".into(),
            "unmount".into(),
            "-b".into(),
            volume.device.clone(),
        ]
    };
    Ok(VolumePlan {
        argv,
        notes: vec!["fails while files on the volume are open".into()],
        fingerprint: None,
    })
}

/// Relabel plan using the filesystem's own tool. FAT/exFAT/NTFS
/// labels can usually change mounted; ext/XFS want unmounted.
pub fn relabel_plan(volume: &Volume, new_label: &str) -> Result<VolumePlan, PlanRefusal> {
    guard_not_system(volume)?;
    if volume.kind == VolumeKind::Network {
        return Err(PlanRefusal::NetworkVolume);
    }
    let issues: Vec<LabelIssue> = validate_label(&volume.fs_type, new_label)
        .into_iter()
        // Lowercase FAT labels are folded, not fatal.
        .filter(|i| *i != LabelIssue::LowercaseFolded)
        .collect();
    if !issues.is_empty() {
        return Err(PlanRefusal::InvalidLabel(issues));
    }
    let device = volume.device.clone();
    let label = new_label.to_string();
    let (argv, notes): (Vec<String>, Vec<String>) = match volume.fs_class() {
        FsClass::Fat => (
            vec!["fatlabel".into(), device, label.to_ascii_uppercase()],
            vec!["FAT labels are stored uppercase".into()],
        ),
        FsClass::ExFat => (vec!["exfatlabel".into(), device, label], vec![]),
        FsClass::Ext => (
            vec!["e2label".into(), device, label],
            vec!["run while unmounted for a clean result".into()],
        ),
        FsClass::Xfs => (
            vec!["xfs_admin".into(), "-L".into(), label, device],
            vec!["XFS must be unmounted to relabel".into()],
        ),
        FsClass::Btrfs => (
            vec![
                "btrfs".into(),
                "filesystem".into(),
                "label".into(),
                volume.mount_point.display().to_string(),
                label,
            ],
            vec![],
        ),
        FsClass::Ntfs => (
            vec!["ntfslabel".into(), device, label],
            vec!["run while unmounted".into()],
        ),
        _ => return Err(PlanRefusal::UnsupportedFs(volume.fs_type.clone())),
    };
    Ok(VolumePlan {
        argv,
        notes,
        fingerprint: None,
    })
}

/// Format plan: destructive, fingerprint-bound, refuses system,
/// root-mounted, network, pseudo, and still-mounted targets
/// (caller passes every current mount point of the device).
/// The plan names the mkfs tool; nothing here runs it.
pub fn format_plan(
    volume: &Volume,
    new_fs: &str,
    new_label: &str,
    mounted_at: &[PathBuf],
) -> Result<VolumePlan, PlanRefusal> {
    guard_not_system(volume)?;
    if volume.kind == VolumeKind::Network {
        return Err(PlanRefusal::NetworkVolume);
    }
    if let Some(at) = mounted_at.first() {
        return Err(PlanRefusal::StillMounted(at.clone()));
    }
    let issues: Vec<LabelIssue> = validate_label(new_fs, new_label)
        .into_iter()
        .filter(|i| *i != LabelIssue::LowercaseFolded)
        .collect();
    if !issues.is_empty() {
        return Err(PlanRefusal::InvalidLabel(issues));
    }
    let device = volume.device.clone();
    let argv: Vec<String> = match classify_fs(new_fs) {
        FsClass::Fat => vec![
            "mkfs.vfat".into(),
            "-F".into(),
            "32".into(),
            "-n".into(),
            new_label.to_ascii_uppercase(),
            device.clone(),
        ],
        FsClass::ExFat => vec![
            "mkfs.exfat".into(),
            "-n".into(),
            new_label.into(),
            device.clone(),
        ],
        FsClass::Ext => vec![
            "mkfs.ext4".into(),
            "-L".into(),
            new_label.into(),
            device.clone(),
        ],
        FsClass::Xfs => vec![
            "mkfs.xfs".into(),
            "-f".into(),
            "-L".into(),
            new_label.into(),
            device.clone(),
        ],
        FsClass::Btrfs => vec![
            "mkfs.btrfs".into(),
            "-f".into(),
            "-L".into(),
            new_label.into(),
            device.clone(),
        ],
        FsClass::Ntfs => vec![
            "mkfs.ntfs".into(),
            "-Q".into(),
            "-L".into(),
            new_label.into(),
            device.clone(),
        ],
        _ => return Err(PlanRefusal::UnsupportedFs(new_fs.to_string())),
    };
    let fingerprint = crate::sha256::sha256_hex(
        format!("format\n{}\n{}\n{}", volume.device, new_fs, new_label).as_bytes(),
    )[..16]
        .to_string();
    Ok(VolumePlan {
        argv,
        notes: vec![
            "DESTRUCTIVE: every file on the volume is erased".into(),
            format!("confirm fingerprint {fingerprint} before running"),
        ],
        fingerprint: Some(fingerprint),
    })
}

// ---------------------------------------------------------------------
// Live enumeration
// ---------------------------------------------------------------------

/// Fill capacity from statvfs (Unix). Returns false when unknown.
#[cfg(unix)]
pub fn fill_capacity(volume: &mut Volume) -> bool {
    #[repr(C)]
    struct Statvfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        f_spare: [i64; 6],
    }
    extern "C" {
        fn statvfs(path: *const std::ffi::c_char, buf: *mut Statvfs) -> i32;
    }
    let Ok(c_path) = std::ffi::CString::new(volume.mount_point.as_os_str().as_encoded_bytes())
    else {
        return false;
    };
    let mut buf = Statvfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
        f_spare: [0; 6],
    };
    // SAFETY: c_path is NUL-terminated; buf is a valid out-pointer
    // sized for glibc/musl/BSD statvfs (spare tail absorbs layout
    // differences in trailing fields we never read).
    let rc = unsafe { statvfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 || buf.f_frsize == 0 {
        return false;
    }
    volume.total_bytes = buf.f_blocks.saturating_mul(buf.f_frsize);
    volume.free_bytes = buf.f_bfree.saturating_mul(buf.f_frsize);
    volume.available_bytes = buf.f_bavail.saturating_mul(buf.f_frsize);
    true
}

#[cfg(not(unix))]
pub fn fill_capacity(_volume: &mut Volume) -> bool {
    false
}

/// Enumerate This PC volumes on this machine.
/// Linux: /proc/self/mountinfo (mounts fallback) + statvfs.
/// macOS: root volume + /Volumes entries via statvfs (labels from
/// directory names; no diskutil walk yet — honest gap).
/// Windows: drive-letter walk with type/label/capacity FFI.
pub fn enumerate_volumes() -> Vec<Volume> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/mountinfo")
            .map(|t| (t, true))
            .or_else(|_| std::fs::read_to_string("/proc/self/mounts").map(|t| (t, false)));
        let Ok((text, is_mountinfo)) = text else {
            return Vec::new();
        };
        let entries = if is_mountinfo {
            parse_mountinfo(&text)
        } else {
            parse_proc_mounts(&text)
        };
        let mut volumes = this_pc_volumes(&entries, ThisPcOptions::default());
        for volume in &mut volumes {
            fill_capacity(volume);
        }
        volumes
    }
    #[cfg(target_os = "macos")]
    {
        let mut volumes = Vec::new();
        let mut root = Volume {
            device: "/dev/disk1s1".into(),
            mount_point: PathBuf::from("/"),
            fs_type: "apfs".into(),
            label: None,
            uuid: None,
            kind: VolumeKind::Fixed,
            flags: MountFlags::default(),
            total_bytes: 0,
            free_bytes: 0,
            available_bytes: 0,
            is_system: true,
            drive_letter: None,
        };
        fill_capacity(&mut root);
        volumes.push(root);
        if let Ok(read) = std::fs::read_dir("/Volumes") {
            for entry in read.flatten() {
                let path = entry.path();
                if path == Path::new("/") || !path.is_dir() {
                    continue;
                }
                let mut volume = Volume {
                    device: path.display().to_string(),
                    mount_point: path.clone(),
                    fs_type: "apfs".into(),
                    label: path.file_name().map(|n| n.to_string_lossy().into_owned()),
                    uuid: None,
                    kind: VolumeKind::Removable,
                    flags: MountFlags::default(),
                    total_bytes: 0,
                    free_bytes: 0,
                    available_bytes: 0,
                    is_system: false,
                    drive_letter: None,
                };
                fill_capacity(&mut volume);
                volumes.push(volume);
            }
        }
        volumes
    }
    #[cfg(windows)]
    {
        enumerate_volumes_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn enumerate_volumes_windows() -> Vec<Volume> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetDiskFreeSpaceExW(
            root: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
        fn GetVolumeInformationW(
            root: *const u16,
            label: *mut u16,
            label_len: u32,
            serial: *mut u32,
            max_component: *mut u32,
            flags: *mut u32,
            fs_name: *mut u16,
            fs_name_len: u32,
        ) -> i32;
    }
    let system_letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|v| parse_drive_letter(&v));
    // SAFETY: plain kernel32 queries with owned buffers.
    unsafe {
        let mask = GetLogicalDrives();
        let mut volumes = Vec::new();
        for letter in letters_in_mask(mask) {
            let root: Vec<u16> = format!("{letter}:\\")
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let Some(kind) = windows_drive_kind(GetDriveTypeW(root.as_ptr())) else {
                continue;
            };
            let (mut available, mut total, mut free) = (0u64, 0u64, 0u64);
            GetDiskFreeSpaceExW(root.as_ptr(), &mut available, &mut total, &mut free);
            let mut label_buf = [0u16; 261];
            let mut fs_buf = [0u16; 261];
            let ok = GetVolumeInformationW(
                root.as_ptr(),
                label_buf.as_mut_ptr(),
                label_buf.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            );
            let wide_to_string = |buf: &[u16]| -> Option<String> {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let text = String::from_utf16_lossy(&buf[..end]);
                if text.is_empty() {
                    None
                } else {
                    Some(text)
                }
            };
            let (label, fs_type) = if ok != 0 {
                (
                    wide_to_string(&label_buf),
                    wide_to_string(&fs_buf).unwrap_or_else(|| "NTFS".into()),
                )
            } else {
                (None, "NTFS".into())
            };
            volumes.push(Volume {
                device: format!("{letter}:"),
                mount_point: PathBuf::from(format!("{letter}:\\")),
                fs_type,
                label,
                uuid: None,
                kind,
                flags: MountFlags::default(),
                total_bytes: total,
                free_bytes: free,
                available_bytes: available,
                is_system: Some(letter) == system_letter,
                drive_letter: Some(letter),
            });
        }
        volumes.sort_by_key(|v| (!v.is_system, v.drive_letter));
        volumes
    }
}

/// Plain-text This PC report (CLI/agent/diagnostic surface).
pub fn format_volumes_text(volumes: &[Volume]) -> String {
    let mut out = String::new();
    for group in [ThisPcGroup::DevicesAndDrives, ThisPcGroup::NetworkLocations] {
        let rows: Vec<&Volume> = volumes
            .iter()
            .filter(|v| this_pc_group(v) == group)
            .collect();
        if rows.is_empty() {
            continue;
        }
        out.push_str(match group {
            ThisPcGroup::DevicesAndDrives => "Devices and drives\n",
            ThisPcGroup::NetworkLocations => "Network locations\n",
        });
        for volume in rows {
            let pct = volume
                .used_percent()
                .map(|p| format!("{p}% used"))
                .unwrap_or_else(|| "usage unknown".into());
            let state = match volume.space_state() {
                SpaceState::Critical => " [critical free space]",
                SpaceState::Low => " [low free space]",
                _ => "",
            };
            out.push_str(&format!(
                "  {} — {} · {} · {}{}\n",
                volume.display_name(),
                volume.mount_point.display(),
                volume.fs_type,
                volume.capacity_line(),
                state,
            ));
            out.push_str(&format!("      {pct}\n"));
        }
    }
    if out.is_empty() {
        out.push_str("No volumes found\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTS: &str = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime,fmask=0077 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
/dev/sdb1 /media/ros/My\\040Passport exfat rw,nosuid,nodev,relatime 0 0
//nas.local/media /mnt/nas cifs rw,relatime 0 0
nas:/export /mnt/nfs nfs4 rw,relatime 0 0
/dev/sr0 /media/ros/DISC iso9660 ro,nosuid,nodev,noexec,relatime 0 0
/dev/loop3 /snap/core squashfs ro,nodev,relatime 0 0
/dev/nvme0n1p2 /home/ros/bind ext4 rw,relatime 0 0
";

    #[test]
    fn proc_mounts_parse_and_unescape() {
        let entries = parse_proc_mounts(MOUNTS);
        assert_eq!(entries.len(), 11);
        let usb = entries.iter().find(|e| e.device == "/dev/sdb1").unwrap();
        assert_eq!(usb.mount_point, PathBuf::from("/media/ros/My Passport"));
        assert_eq!(usb.fs_type, "exfat");
        assert_eq!(unescape_octal("a\\134b\\011c"), "a\\b\tc");
        assert_eq!(unescape_octal("plain"), "plain");
        assert_eq!(unescape_octal("bad\\999"), "bad\\999");
    }

    #[test]
    fn mountinfo_parse_with_optional_fields_and_binds() {
        let text = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
35 22 259:2 /home/ros /home/ros/bind rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
36 22 8:17 / /media/usb rw,relatime - exfat /dev/sdb1 rw
garbage line without separator
";
        let entries = parse_mountinfo(text);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].root.as_deref(), Some("/"));
        assert_eq!(entries[1].root.as_deref(), Some("/home/ros"));
        let volumes = this_pc_volumes(&entries, ThisPcOptions::default());
        // Bind mount dropped; root first.
        assert_eq!(volumes.len(), 2);
        assert!(volumes[0].is_system);
        assert_eq!(volumes[1].kind, VolumeKind::Removable);
    }

    #[test]
    fn this_pc_filter_sort_group() {
        let entries = parse_proc_mounts(MOUNTS);
        let volumes = this_pc_volumes(&entries, ThisPcOptions::default());
        let names: Vec<String> = volumes
            .iter()
            .map(|v| v.mount_point.display().to_string())
            .collect();
        // proc/sys/tmpfs/squashfs filtered, bind under / dropped.
        assert_eq!(
            names,
            [
                "/",
                "/boot/efi",
                "/media/ros/My Passport",
                "/media/ros/DISC",
                "/mnt/nas",
                "/mnt/nfs"
            ]
        );
        assert_eq!(volumes[0].kind, VolumeKind::Fixed);
        assert!(volumes[0].is_system);
        assert_eq!(volumes[2].kind, VolumeKind::Removable);
        assert_eq!(volumes[3].kind, VolumeKind::Optical);
        assert!(volumes[3].flags.read_only);
        assert_eq!(this_pc_group(&volumes[4]), ThisPcGroup::NetworkLocations);
        // Including ram + pseudo brings them back, sorted last-ish.
        let all = this_pc_volumes(
            &entries,
            ThisPcOptions {
                include_pseudo: true,
                include_ram: true,
                include_binds: true,
            },
        );
        assert!(all.len() > volumes.len());
    }

    #[test]
    fn stacked_mount_last_wins() {
        let text = "/dev/sda1 /mnt ext4 rw 0 0\n/dev/sdb1 /mnt xfs rw 0 0\n";
        let volumes = this_pc_volumes(&parse_proc_mounts(text), ThisPcOptions::default());
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].device, "/dev/sdb1");
    }

    #[test]
    fn kind_classification() {
        assert_eq!(
            volume_kind_for("/dev/mmcblk0p1", "vfat", Path::new("/mnt")),
            VolumeKind::Removable
        );
        assert_eq!(
            volume_kind_for("/dev/loop0", "ext4", Path::new("/mnt/img")),
            VolumeKind::Virtual
        );
        assert_eq!(
            volume_kind_for("tmpfs", "tmpfs", Path::new("/run")),
            VolumeKind::RamDisk
        );
        assert_eq!(
            volume_kind_for("server:/x", "nfs", Path::new("/mnt")),
            VolumeKind::Network
        );
        assert_eq!(classify_fs("ntfs3"), FsClass::Ntfs);
        assert_eq!(classify_fs("fuse.sshfs"), FsClass::Network);
        assert!(is_pseudo_fs("cgroup2"));
        assert!(!is_pseudo_fs("ext4"));
    }

    #[test]
    fn capacity_math_and_space_state() {
        let mut v = Volume {
            device: "/dev/sda1".into(),
            mount_point: PathBuf::from("/"),
            fs_type: "ext4".into(),
            label: Some("System".into()),
            uuid: None,
            kind: VolumeKind::Fixed,
            flags: MountFlags::default(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            free_bytes: 5 * 1024 * 1024 * 1024,
            available_bytes: 5 * 1024 * 1024 * 1024,
            is_system: true,
            drive_letter: None,
        };
        assert_eq!(v.used_percent(), Some(95));
        assert_eq!(v.space_state(), SpaceState::Low);
        assert_eq!(v.capacity_bar_filled(20), 19);
        assert!(v.capacity_line().contains("free of"));
        assert_eq!(v.display_name(), "System");
        v.available_bytes = 100 * 1024 * 1024;
        assert_eq!(v.space_state(), SpaceState::Critical);
        v.total_bytes = 0;
        assert_eq!(v.used_percent(), None);
        assert_eq!(v.space_state(), SpaceState::Unknown);
        assert_eq!(v.capacity_line(), "capacity unknown");
    }

    #[test]
    fn blkid_enrichment() {
        let text = "\
DEVNAME=/dev/nvme0n1p2
LABEL=System
UUID=aaaa-bbbb
TYPE=ext4

DEVNAME=/dev/sdb1
LABEL=My Passport
UUID=1234-5678
TYPE=exfat
";
        let blocks = parse_blkid_export(text);
        assert_eq!(blocks.len(), 2);
        let mut volumes = this_pc_volumes(&parse_proc_mounts(MOUNTS), ThisPcOptions::default());
        assert_eq!(enrich_with_blkid(&mut volumes, &blocks), 2);
        assert_eq!(volumes[0].label.as_deref(), Some("System"));
        assert_eq!(volumes[0].uuid.as_deref(), Some("aaaa-bbbb"));
        // Second pass changes nothing.
        assert_eq!(enrich_with_blkid(&mut volumes, &blocks), 0);
    }

    #[test]
    fn fstab_parse_and_audit() {
        let text = "\
# comment
UUID=root-uuid / ext4 defaults 0 1
UUID=efi-uuid /boot/efi vfat umask=0077 0 2
//nas/media /mnt/nas cifs credentials=/etc/cred 0 0
/dev/sdb1 /mnt/data ext4 defaults 0 2
UUID=data-uuid /mnt/data xfs defaults 0 1
";
        let entries = parse_fstab(text);
        assert_eq!(entries.len(), 5);
        let issues = audit_fstab(&entries);
        assert!(issues.contains(&FstabIssue::DuplicateMountPoint(PathBuf::from("/mnt/data"))));
        assert!(issues.contains(&FstabIssue::MissingNofail("//nas/media".into())));
        assert!(issues.contains(&FstabIssue::UnstableDeviceName("/dev/sdb1".into())));
        assert!(issues.contains(&FstabIssue::NonRootPassOne(PathBuf::from("/mnt/data"))));
        assert!(!issues.contains(&FstabIssue::NoRootEntry));
        let clean = parse_fstab("UUID=r / ext4 defaults 0 1\nUUID=d /data xfs nofail 0 2\n");
        assert!(audit_fstab(&clean).is_empty());
        assert!(audit_fstab(&[]).contains(&FstabIssue::NoRootEntry));
    }

    #[test]
    fn drive_letters() {
        let mask = (1 << 2) | (1 << 3) | (1 << 25); // C, D, Z
        assert_eq!(letters_in_mask(mask), ['C', 'D', 'Z']);
        assert_eq!(next_free_letter(mask), Some('E'));
        assert_eq!(free_letters(0)[0], 'C');
        assert_eq!(parse_drive_letter("c:\\"), Some('C'));
        assert_eq!(parse_drive_letter("Z:"), Some('Z'));
        assert_eq!(parse_drive_letter("CC:"), None);
        assert_eq!(parse_drive_letter("1:"), None);
        assert_eq!(windows_drive_kind(2), Some(VolumeKind::Removable));
        assert_eq!(windows_drive_kind(4), Some(VolumeKind::Network));
        assert_eq!(windows_drive_kind(1), None);
    }

    #[test]
    fn net_use_parse() {
        let text = "\
New connections will be remembered.

Status       Local     Remote                    Network

-------------------------------------------------------------------------------
OK           Z:        \\\\nas\\media              Microsoft Windows Network
Disconnected Y:        \\\\nas\\docs               Microsoft Windows Network
OK                     \\\\nas\\scratch            Microsoft Windows Network
The command completed successfully.
";
        let drives = parse_net_use(text);
        assert_eq!(drives.len(), 3);
        assert_eq!(drives[0].letter, Some('Z'));
        assert_eq!(drives[0].remote, "\\\\nas\\media");
        assert!(drives[0].connected);
        assert!(!drives[1].connected);
        assert_eq!(drives[2].letter, None);
    }

    fn sample(kind: VolumeKind, fs: &str, mount: &str, system: bool) -> Volume {
        Volume {
            device: "/dev/sdb1".into(),
            mount_point: PathBuf::from(mount),
            fs_type: fs.into(),
            label: None,
            uuid: None,
            kind,
            flags: MountFlags::default(),
            total_bytes: 0,
            free_bytes: 0,
            available_bytes: 0,
            is_system: system,
            drive_letter: None,
        }
    }

    #[test]
    fn label_validation() {
        assert!(validate_label("ext4", "Data").is_empty());
        assert!(validate_label("vfat", "MYDISK").is_empty());
        assert!(validate_label("vfat", "lower").contains(&LabelIssue::LowercaseFolded));
        assert!(matches!(
            validate_label("vfat", "TOOLONGNAME1")[0],
            LabelIssue::TooLong { max: 11, .. }
        ));
        assert!(validate_label("ntfs", "bad/name").contains(&LabelIssue::InvalidChar('/')));
        assert!(validate_label("ext4", "").contains(&LabelIssue::Empty));
        assert!(validate_label("xfs", " padded ").contains(&LabelIssue::LeadingOrTrailingSpace));
    }

    #[test]
    fn eject_and_unmount_plans_refuse_system() {
        let usb = sample(VolumeKind::Removable, "exfat", "/media/usb", false);
        let plan = eject_plan(&usb).unwrap();
        assert!(plan
            .argv
            .iter()
            .any(|a| a == "/dev/sdb1" || a == "/media/usb"));
        assert!(unmount_plan(&usb).is_ok());
        let system = sample(VolumeKind::Fixed, "ext4", "/", true);
        assert_eq!(eject_plan(&system), Err(PlanRefusal::SystemVolume));
        assert_eq!(unmount_plan(&system), Err(PlanRefusal::SystemVolume));
        let fixed = sample(VolumeKind::Fixed, "ext4", "/data", false);
        assert_eq!(
            eject_plan(&fixed),
            Err(PlanRefusal::NotEjectable(VolumeKind::Fixed))
        );
        let net = sample(VolumeKind::Network, "cifs", "/mnt/nas", false);
        assert_eq!(eject_plan(&net), Err(PlanRefusal::NetworkVolume));
        assert!(unmount_plan(&net).is_ok());
    }

    #[test]
    fn relabel_plans() {
        let usb = sample(VolumeKind::Removable, "vfat", "/media/usb", false);
        let plan = relabel_plan(&usb, "backup").unwrap();
        assert_eq!(plan.argv[0], "fatlabel");
        assert_eq!(plan.argv[2], "BACKUP");
        let ext = sample(VolumeKind::Fixed, "ext4", "/data", false);
        assert_eq!(relabel_plan(&ext, "Data").unwrap().argv[0], "e2label");
        assert!(matches!(
            relabel_plan(&ext, "way-too-long-label-here"),
            Err(PlanRefusal::InvalidLabel(_))
        ));
        let weird = sample(VolumeKind::Fixed, "reiserfs", "/data", false);
        assert!(matches!(
            relabel_plan(&weird, "Data"),
            Err(PlanRefusal::UnsupportedFs(_))
        ));
    }

    #[test]
    fn format_plan_is_fingerprint_bound_and_refuses_mounted() {
        let usb = sample(VolumeKind::Removable, "exfat", "/media/usb", false);
        // Still mounted: refuse.
        assert!(matches!(
            format_plan(&usb, "exfat", "BACKUP", &[PathBuf::from("/media/usb")]),
            Err(PlanRefusal::StillMounted(_))
        ));
        let plan = format_plan(&usb, "exfat", "BACKUP", &[]).unwrap();
        assert_eq!(plan.argv[0], "mkfs.exfat");
        let fp = plan.fingerprint.clone().unwrap();
        assert_eq!(fp.len(), 16);
        // Deterministic for same target, different for another label.
        let again = format_plan(&usb, "exfat", "BACKUP", &[]).unwrap();
        assert_eq!(again.fingerprint.as_deref(), Some(fp.as_str()));
        let other = format_plan(&usb, "exfat", "OTHER", &[]).unwrap();
        assert_ne!(other.fingerprint.as_deref(), Some(fp.as_str()));
        let system = sample(VolumeKind::Fixed, "ext4", "/", true);
        assert_eq!(
            format_plan(&system, "ext4", "X", &[]),
            Err(PlanRefusal::SystemVolume)
        );
    }

    #[test]
    fn format_text_groups() {
        let volumes = this_pc_volumes(&parse_proc_mounts(MOUNTS), ThisPcOptions::default());
        let text = format_volumes_text(&volumes);
        assert!(text.contains("Devices and drives"));
        assert!(text.contains("Network locations"));
        assert!(text.contains("My Passport"));
        assert_eq!(format_volumes_text(&[]), "No volumes found\n");
    }

    #[test]
    fn live_enumeration_smoke() {
        // Whatever this machine is, enumeration must not panic and
        // any reported volume must have a mount point; on Linux the
        // root volume with real capacity must be present.
        let volumes = enumerate_volumes();
        for v in &volumes {
            assert!(!v.mount_point.as_os_str().is_empty());
        }
        #[cfg(target_os = "linux")]
        {
            let root = volumes.iter().find(|v| v.is_system).expect("root volume");
            assert!(root.total_bytes > 0, "statvfs capacity for /");
            assert!(root.available_bytes <= root.total_bytes);
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_label_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(validate_label("ntfs", &format!("Da{c}ta")).iter().any(|i| matches!(i, LabelIssue::InvalidChar(_))), "{c:?} accepted");
        }
    }
}

