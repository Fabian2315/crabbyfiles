//! Windows drive-letter + macOS `diskutil` backends.
//!
//! Windows enumerates logical drives through direct FFI declarations
//! against `kernel32` (`GetLogicalDrives`, `GetDriveTypeW`,
//! `GetVolumeInformationW`, `GetDiskFreeSpaceExW`; no crates, no C
//! compiled). That is a *volume* view: physical-disk layout via
//! `IOCTL_DISK_GET_DRIVE_LAYOUT` (which needs an elevated handle to
//! `\\.\PhysicalDriveN`) is not read yet, and the snapshot note says
//! so instead of implying a partition map we did not measure.
//!
//! macOS parses `diskutil list` + `diskutil info <id>` (the supported
//! unprivileged inventory tool).
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and parser-tested on Linux, but **not yet
//! run on real Windows/macOS hardware**.

use crate::{Disk, DiskKind, DiskSnapshot, Health, Partition, Usage, Volume};

// ---------- Windows model (pure builder, fixture-tested) ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WindowsVolume {
    /// Drive letter with colon, e.g. "C:".
    pub letter: String,
    pub label: String,
    pub filesystem: String,
    /// GetDriveTypeW code: 2 removable, 3 fixed, 4 remote, 5 CD-ROM,
    /// 6 RAM disk, 0/1 unknown/no root.
    pub drive_type: u32,
    pub usage: Option<Usage>,
    pub serial: Option<u32>,
}

pub fn windows_drive_kind(drive_type: u32) -> DiskKind {
    match drive_type {
        // GetDriveTypeW: 2 removable, 3 fixed, 5 CD-ROM.
        2 | 3 | 5 => DiskKind::Physical,
        4 => DiskKind::Virtual, // network drive
        6 => DiskKind::Loop,    // RAM disk: not physical capacity
        // 0/1 unknown/no-root and anything else: not physical
        // capacity we measured (proof131).
        _ => DiskKind::Unknown,
    }
}

/// Canonical identity text: no padding, no non-space whitespace,
/// no format/control characters repaired away by sanitizing.
fn clean_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
        && s.chars().all(|c| !c.is_whitespace() || c == ' ')
        && crate::sanitize_untrusted(s, 513) == s
}

fn valid_usage(u: Usage) -> Option<Usage> {
    (u.total_bytes > 0 && u.free_bytes <= u.total_bytes && u.available_bytes <= u.total_bytes)
        .then_some(u)
}

/// `disk<N>` / `disk<N>s<M>` with canonical decimal numbers.
fn disk_identifier(s: &str, partition: bool) -> bool {
    let Some(rest) = s.strip_prefix("disk") else {
        return false;
    };
    let (disk, slice) = match rest.split_once('s') {
        Some((d, m)) => (d, Some(m)),
        None => (rest, None),
    };
    let canon = |n: &str| {
        !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n.len() == 1 || !n.starts_with('0'))
            && n.parse::<u32>().is_ok()
    };
    canon(disk) && slice.map_or(!partition, |m| canon(m) && m != "0")
}

/// Build a snapshot from enumerated Windows volumes. Each drive letter
/// becomes one Disk with a single Partition (the volume itself); the
/// note is explicit that this is not a physical partition layout.
pub fn snapshot_from_windows_volumes(volumes: Vec<WindowsVolume>) -> DiskSnapshot {
    let mut disks = Vec::new();
    let mut vols = Vec::new();
    for v in volumes {
        // Exact `X:` letter, first occurrence wins (proof131).
        let letter_ok = v.letter.len() == 2
            && v.letter.as_bytes()[0].is_ascii_uppercase()
            && v.letter.as_bytes()[1] == b':';
        if !letter_ok || disks.iter().any(|d: &Disk| d.name == v.letter) {
            continue;
        }
        let mount = format!("{}\\", v.letter);
        let usage = v.usage.and_then(valid_usage);
        let size = usage.map(|u| u.total_bytes).unwrap_or(0);
        let label = clean_text(&v.label).then(|| v.label.clone());
        let filesystem = clean_text(&v.filesystem).then(|| v.filesystem.clone());
        disks.push(Disk {
            name: v.letter.clone(),
            kind: windows_drive_kind(v.drive_type),
            model: label.clone(),
            vendor: None,
            mapper_name: None,
            size_bytes: size,
            removable: v.drive_type == 2,
            read_only: false,
            rotational: None,
            partitions: vec![Partition {
                name: v.letter.clone(),
                parent: v.letter.clone(),
                number: None,
                size_bytes: size,
                start_sector: None,
                filesystem: filesystem.clone(),
                label,
                uuid: v.serial.map(|s| format!("{s:08X}")),
                mount_points: vec![mount.clone()],
                usage,
                read_only: false,
            }],
            mount_points: vec![mount.clone()],
            filesystem: filesystem.clone(),
            usage,
            health: Health::Unknown("SMART/NVMe health logs are not read yet".into()),
        });
        vols.push(Volume {
            source: mount.clone(),
            mount_point: mount,
            filesystem: filesystem.unwrap_or_default(),
            options: String::new(),
            read_only: false,
            usage,
        });
    }
    DiskSnapshot {
        captured_at: crate::now_unix_secs(),
        disks,
        volumes: vols,
        note: "Windows drive-letter volumes via kernel32 FFI (unverified on hardware). \
               Physical disk/partition layout (IOCTL_DISK_GET_DRIVE_LAYOUT, needs elevation) \
               is not read yet, so each letter is shown as one volume."
            .into(),
        warnings: Vec::new(),
    }
}

// ---------- macOS diskutil parsers ----------

/// Parse a diskutil size token pair like `500.3 GB` / `524.3 MB` /
/// `1024 B`. diskutil uses decimal (SI) units.
pub fn parse_diskutil_size(number: &str, unit: &str) -> Option<u64> {
    // ASCII padding only: NBSP/format padding is not diskutil.
    let number = number.trim_matches(|c| c == ' ' || c == '\t');
    let number = number.strip_prefix('*').unwrap_or(number);
    // diskutil prints plain decimal (no sign/exponent/NaN/inf);
    // anything else is a different writer, not a size.
    let (int, frac) = match number.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (number, None),
    };
    if int.is_empty()
        || int.len() > 15
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac
            .is_some_and(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let value: f64 = number.parse().ok()?;
    let mult: f64 = match unit.trim_matches(|c| c == ' ' || c == '\t') {
        "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    let bytes = (value * mult).round();
    // u64::MAX as f64 is 2^64, so a >= check is required: the
    // saturating cast would otherwise mint u64::MAX for a size
    // that does not fit.
    if !bytes.is_finite() || bytes < 0.0 || bytes >= 18_446_744_073_709_551_616.0 {
        return None;
    }
    Some(bytes as u64)
}

/// Parse `diskutil list` into disks with partitions. Sizes are the
/// printed (rounded, decimal) values; `diskutil info` refines usage
/// for mounted volumes in [`snapshot_from_diskutil`].
pub fn parse_diskutil_list(text: &str) -> Vec<Disk> {
    let mut disks: Vec<Disk> = Vec::new();
    // Current disk index; None after a non-canonical header so its
    // rows cannot attach to the previous disk (proof131).
    let mut current: Option<usize> = None;
    let mut whole_row_seen: Vec<bool> = Vec::new();
    for raw in text.lines().take(65_536) {
        if raw.is_empty() {
            continue;
        }
        if raw.starts_with("/dev/") {
            // Exact "/dev/disk0 (internal, physical):" header with a
            // known descriptor; duplicates cannot rewrite identity.
            let parsed = (|| {
                let body = raw.strip_prefix("/dev/")?.strip_suffix(':')?;
                let (name, desc) = body.split_once(" (")?;
                let desc = desc.strip_suffix(')')?;
                if !disk_identifier(name, false) || name[4..].contains('s') {
                    return None;
                }
                let (kind, removable) = match desc {
                    "internal, physical" => (DiskKind::Physical, false),
                    "external, physical" => (DiskKind::Physical, true),
                    "internal, virtual" => (DiskKind::Virtual, false),
                    "external, virtual" => (DiskKind::Virtual, true),
                    "synthesized" | "disk image" => (DiskKind::Virtual, false),
                    _ => return None,
                };
                Some((name.to_string(), kind, removable))
            })();
            current = match parsed {
                Some((name, kind, removable))
                    if !disks.iter().any(|d| d.name == name) && disks.len() < 1024 =>
                {
                    disks.push(Disk {
                        name,
                        kind,
                        model: None,
                        vendor: None,
                        mapper_name: None,
                        size_bytes: 0,
                        removable,
                        read_only: false,
                        rotational: None,
                        partitions: Vec::new(),
                        mount_points: Vec::new(),
                        filesystem: None,
                        usage: None,
                        health: Health::Unknown("SMART/NVMe health logs are not read yet".into()),
                    });
                    whole_row_seen.push(false);
                    Some(disks.len() - 1)
                }
                _ => None,
            };
            continue;
        }
        // Partition rows are indented three spaces:
        // "   0:      GUID_partition_scheme   *500.3 GB   disk0"
        let Some(idx) = current else { continue };
        let Some(line) = raw.strip_prefix("   ") else {
            current = None;
            continue;
        };
        let Some((num, rest)) = line.split_once(':') else {
            continue;
        };
        // diskutil prints plain row numbers; "+1"/"01" are another
        // writer and must not mint rows (incl. the whole-disk row).
        if num.is_empty()
            || !num.bytes().all(|b| b.is_ascii_digit())
            || (num.len() > 1 && num.starts_with('0'))
        {
            continue;
        }
        let Ok(number) = num.parse::<u32>() else {
            continue;
        };
        // ASCII-space columns only; format/NBSP/tab-bearing rows and
        // trailing padding are not diskutil output.
        if rest.is_empty()
            || !rest.starts_with(' ')
            || rest.ends_with(' ')
            || rest.chars().any(|c| c.is_whitespace() && c != ' ')
            || crate::sanitize_untrusted(rest, rest.chars().count() + 1) != rest
        {
            continue;
        }
        let tokens: Vec<&str> = rest.split(' ').filter(|t| !t.is_empty()).collect();
        if tokens.len() < 4 {
            continue;
        }
        let identifier = tokens[tokens.len() - 1];
        let Some(size) = parse_diskutil_size(tokens[tokens.len() - 3], tokens[tokens.len() - 2])
            .filter(|n| *n > 0)
        else {
            continue;
        };
        let type_and_name = tokens[..tokens.len() - 3].join(" ");
        let (fs_type, label) = match type_and_name.split_once(' ') {
            Some((t, n)) => (t.to_string(), Some(n.to_string())),
            None => (type_and_name.clone(), None),
        };
        if !clean_text(&fs_type) || label.as_deref().is_some_and(|l| l != "-" && !clean_text(l)) {
            continue;
        }
        let disk = &mut disks[idx];
        if number == 0 {
            // Whole-disk row (partition scheme): sets disk size,
            // once, for this disk's own identifier only.
            if whole_row_seen[idx] || identifier != disk.name {
                continue;
            }
            whole_row_seen[idx] = true;
            disk.size_bytes = size;
            if disk.model.is_none() {
                disk.model = label.filter(|l| l != "-");
            }
            continue;
        }
        if !disk_identifier(identifier, true)
            || !identifier.starts_with(&disk.name)
            || identifier[disk.name.len()..].strip_prefix('s').is_none()
            || disk
                .partitions
                .iter()
                .any(|p| p.number == Some(number) || p.name == identifier)
            || disk.partitions.len() >= 1024
        {
            continue;
        }
        disk.partitions.push(Partition {
            name: identifier.to_string(),
            parent: disk.name.clone(),
            number: Some(number),
            size_bytes: size,
            start_sector: None,
            filesystem: Some(fs_type),
            label: label.filter(|l| l != "-"),
            uuid: None,
            mount_points: Vec::new(),
            usage: None,
            read_only: false,
        });
    }
    // Disks whose whole-disk row was absent: sum partitions.
    for disk in &mut disks {
        if disk.size_bytes == 0 {
            disk.size_bytes = disk
                .partitions
                .iter()
                .fold(0u64, |a, p| a.saturating_add(p.size_bytes));
        }
    }
    disks
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskutilInfo {
    pub identifier: String,
    pub volume_name: Option<String>,
    pub mount_point: Option<String>,
    pub filesystem: Option<String>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub uuid: Option<String>,
    pub read_only: bool,
}

/// Extract the exact byte count from a diskutil size field like
/// "500.3 GB (500277792768 Bytes) (exactly 977105264 512-Byte-Units)".
/// The whole field must have that shape (proof131): leading junk or
/// trailing text mints no byte count.
fn exact_bytes(value: &str) -> Option<u64> {
    let (printed, rest) = value.split_once(" (")?;
    let (num, unit) = printed.split_once(' ')?;
    parse_diskutil_size(num, unit)?;
    let (grouped, tail) = rest.split_once(" Bytes)")?;
    if !tail.is_empty() {
        let units = tail
            .strip_prefix(" (exactly ")?
            .strip_suffix(" 512-Byte-Units)")?;
        crate::canonical_u64(units)?;
    }
    // Grouping, when present, must be exact thousands groups with
    // no leading zero; `1,00,0` / `01,000` are not 1000.
    if grouped.contains(',') {
        let groups: Vec<&str> = grouped.split(',').collect();
        if groups[0].is_empty()
            || groups[0].len() > 3
            || groups[0].starts_with('0')
            || groups[1..].iter().any(|g| g.len() != 3)
            || !grouped.bytes().all(|b| b.is_ascii_digit() || b == b',')
        {
            return None;
        }
    }
    crate::canonical_u64(&grouped.replace(',', ""))
}

fn clean_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.chars().all(|c| !c.is_whitespace() || c == ' ')
        && crate::sanitize_untrusted(s, 513) == s
}

fn canonical_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn canonical_mount(s: &str) -> bool {
    clean_value(s)
        && s.starts_with('/')
        && (s == "/" || !s.ends_with('/'))
        && !s.contains("//")
        && s.split('/').all(|part| part != "." && part != "..")
}

/// Parse `diskutil info disk0s2` key: value output.
pub fn parse_diskutil_info(text: &str) -> DiskutilInfo {
    let mut info = DiskutilInfo::default();
    let mut seen: Vec<String> = Vec::new();
    for raw in text.lines().take(512) {
        // Canonical shape (proof131): three-space indent with the
        // value aligned at column 30, or the unindented `Key: value`
        // shorthand. Padded keys, tabs, and unspaced separators are
        // another writer.
        let (indent, line) = match raw.strip_prefix("   ") {
            Some(line) => (3, line),
            None if raw.starts_with(|c: char| c.is_whitespace()) => continue,
            None => (0, raw),
        };
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if !rest.starts_with(' ') {
            continue;
        }
        let spaces = rest.len() - rest.trim_start_matches(' ').len();
        // Single-space shorthand, or alignment padding bringing the
        // value to the diskutil column (~30); 2-space padding is
        // neither.
        if spaces != 1 && indent + key.len() + 1 + spaces < 27 {
            continue;
        }
        let value = rest.trim_start_matches(' ');
        if !clean_text(key) || value.is_empty() || value.ends_with(' ') {
            // A non-canonical read-only row is unknown, not "No".
            if matches!(key, "Read-Only Media" | "Read-Only Volume")
                && !seen.iter().any(|s| s == key)
            {
                seen.push(key.to_string());
                info.read_only = true;
            }
            continue;
        }
        // First wins per slot (total/free/uuid aliases share one):
        // an appended duplicate cannot rewrite identity. Read-Only
        // Media/Volume are distinct facts, so each gets its own
        // slot and either Yes wins.
        let slot = match key {
            "Volume Total Space" | "Disk Size" => "total",
            "Volume Free Space" | "Container Free Space" => "free",
            "Volume UUID" | "Disk / Partition UUID" => "uuid",
            other => other,
        };
        if seen.iter().any(|s| s == slot) {
            continue;
        }
        seen.push(slot.to_string());
        match key {
            "Device Identifier" if disk_identifier(value, false) => {
                info.identifier = value.to_string()
            }
            "Volume Name" if value != "Not applicable (no file system)" && clean_value(value) => {
                info.volume_name = Some(value.to_string())
            }
            "Mount Point" if canonical_mount(value) => info.mount_point = Some(value.to_string()),
            "File System Personality" if clean_value(value) => {
                info.filesystem = Some(value.to_string())
            }
            "Volume Total Space" | "Disk Size" => {
                info.total_bytes = exact_bytes(value);
            }
            "Volume Free Space" | "Container Free Space" => {
                info.free_bytes = exact_bytes(value);
            }
            "Volume UUID" | "Disk / Partition UUID" if canonical_uuid(value) => {
                info.uuid = Some(value.to_string());
            }
            "Read-Only Media" | "Read-Only Volume" => {
                // Exact Yes/No only; anything else is unknown and
                // fails closed to read-only.
                if value != "No" {
                    info.read_only = true;
                }
            }
            _ => {}
        }
    }
    info
}

/// Assemble a macOS snapshot from `diskutil list` text plus per-device
/// `diskutil info` texts. Pure.
pub fn snapshot_from_diskutil(list_text: &str, infos: &[DiskutilInfo]) -> DiskSnapshot {
    let mut disks = parse_diskutil_list(list_text);
    let mut volumes = Vec::new();
    for disk in &mut disks {
        for part in &mut disk.partitions {
            // Duplicate infos for one identifier poison it.
            let mut hits = infos.iter().filter(|i| i.identifier == part.name);
            let (Some(info), None) = (hits.next(), hits.next()) else {
                continue;
            };
            if let Some(total) = info.total_bytes.filter(|n| *n > 0) {
                part.size_bytes = total;
            }
            if info.filesystem.is_some() {
                part.filesystem = info.filesystem.clone();
            }
            if info.volume_name.is_some() {
                part.label = info.volume_name.clone();
            }
            part.uuid = info.uuid.clone();
            part.read_only = info.read_only;
            if let (Some(total), Some(free)) = (info.total_bytes, info.free_bytes) {
                part.usage = valid_usage(Usage {
                    total_bytes: total,
                    free_bytes: free,
                    available_bytes: free,
                });
            }
            if let Some(mount) = &info.mount_point {
                if !mount.is_empty() {
                    part.mount_points = vec![mount.clone()];
                    volumes.push(Volume {
                        source: format!("/dev/{}", part.name),
                        mount_point: mount.clone(),
                        filesystem: info.filesystem.clone().unwrap_or_default(),
                        options: String::new(),
                        read_only: info.read_only,
                        usage: part.usage,
                    });
                }
            }
        }
        let mut hits = infos.iter().filter(|i| i.identifier == disk.name);
        if let (Some(info), None) = (hits.next(), hits.next()) {
            if let Some(total) = info.total_bytes.filter(|n| *n > 0) {
                disk.size_bytes = total;
            }
            disk.read_only = info.read_only;
        }
    }
    volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    DiskSnapshot {
        captured_at: crate::now_unix_secs(),
        disks,
        volumes,
        note: "macOS disks via diskutil list/info (unverified on hardware).".into(),
        warnings: Vec::new(),
    }
}

// ---------- execution ----------

#[cfg(target_os = "macos")]
pub(crate) fn sample_macos() -> DiskSnapshot {
    let run = |args: &[&str]| -> Option<String> {
        let out = crate::run_bounded_cmd(
            "diskutil",
            args,
            std::time::Duration::from_secs(15),
            4 * 1024 * 1024,
        )
        .ok()?;
        out.success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let Some(list) = run(&["list"]) else {
        return DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            note: "macOS disk enumeration failed: `diskutil list` could not be run. \
                   No disks are shown rather than guessed."
                .into(),
            ..Default::default()
        };
    };
    // Refine with per-partition info (bounded: real Macs have a
    // handful of partitions; cap defensively).
    let disks = parse_diskutil_list(&list);
    let mut infos = Vec::new();
    for disk in &disks {
        if infos.len() >= 64 {
            break;
        }
        if let Some(text) = run(&["info", &disk.name]) {
            infos.push(parse_diskutil_info(&text));
        }
        for part in &disk.partitions {
            if infos.len() >= 64 {
                break;
            }
            if let Some(text) = run(&["info", &part.name]) {
                infos.push(parse_diskutil_info(&text));
            }
        }
    }
    snapshot_from_diskutil(&list, &infos)
}

#[cfg(windows)]
mod ffi {
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLogicalDrives() -> u32;
        pub fn GetDriveTypeW(root_path: *const u16) -> u32;
        pub fn GetVolumeInformationW(
            root_path: *const u16,
            volume_name: *mut u16,
            volume_name_size: u32,
            serial: *mut u32,
            max_component_len: *mut u32,
            fs_flags: *mut u32,
            fs_name: *mut u16,
            fs_name_size: u32,
        ) -> i32;
        pub fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_available: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(windows)]
pub(crate) fn sample_windows() -> DiskSnapshot {
    let mask = unsafe { ffi::GetLogicalDrives() };
    let mut volumes = Vec::new();
    for i in 0..26u32 {
        if mask & (1u32 << i) == 0 {
            continue;
        }
        let letter = format!("{}:", (b'A' + i as u8) as char);
        let root = wide(&format!("{letter}\\"));
        let drive_type = unsafe { ffi::GetDriveTypeW(root.as_ptr()) };
        let mut name_buf = [0u16; 261];
        let mut fs_buf = [0u16; 261];
        let mut serial: u32 = 0;
        let ok = unsafe {
            ffi::GetVolumeInformationW(
                root.as_ptr(),
                name_buf.as_mut_ptr(),
                name_buf.len() as u32,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        // An empty optical/removable drive fails volume info; still
        // list the letter with unknown label/filesystem.
        let (label, filesystem, serial) = if ok != 0 {
            (
                wide_to_string(&name_buf),
                wide_to_string(&fs_buf),
                Some(serial),
            )
        } else {
            (String::new(), String::new(), None)
        };
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        let usage = if unsafe {
            ffi::GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free)
        } != 0
            && total > 0
        {
            Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: avail,
            })
        } else {
            None
        };
        volumes.push(WindowsVolume {
            letter,
            label,
            filesystem,
            drive_type,
            usage,
            serial,
        });
    }
    if volumes.is_empty() {
        return DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            note:
                "Windows disk enumeration found no logical drives (GetLogicalDrives returned 0). \
                   No disks are shown rather than guessed."
                    .into(),
            ..Default::default()
        };
    }
    snapshot_from_windows_volumes(volumes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_snapshot_fixture() {
        let snap = snapshot_from_windows_volumes(vec![
            WindowsVolume {
                letter: "C:".into(),
                label: "Windows".into(),
                filesystem: "NTFS".into(),
                drive_type: 3,
                usage: Some(Usage {
                    total_bytes: 500_000_000_000,
                    free_bytes: 200_000_000_000,
                    available_bytes: 200_000_000_000,
                }),
                serial: Some(0x1A2B_3C4D),
            },
            WindowsVolume {
                letter: "D:".into(),
                label: String::new(),
                filesystem: "exFAT".into(),
                drive_type: 2,
                usage: None,
                serial: None,
            },
            WindowsVolume {
                letter: "Z:".into(),
                label: "share".into(),
                filesystem: "NTFS".into(),
                drive_type: 4,
                usage: None,
                serial: None,
            },
        ]);
        assert_eq!(snap.disks.len(), 3);
        assert_eq!(snap.disks[0].kind, DiskKind::Physical);
        assert_eq!(
            snap.disks[0].partitions[0].label.as_deref(),
            Some("Windows")
        );
        assert_eq!(
            snap.disks[0].partitions[0].uuid.as_deref(),
            Some("1A2B3C4D")
        );
        assert!(snap.disks[1].removable);
        assert_eq!(snap.disks[2].kind, DiskKind::Virtual);
        assert_eq!(snap.volumes.len(), 3);
        assert_eq!(snap.volumes[0].mount_point, r"C:\");
        assert!(snap.note.contains("not read yet"));
    }

    const DISKUTIL_LIST: &str = "\
/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:             Apple_APFS_ISC Container disk1         524.3 MB   disk0s1
   2:                 Apple_APFS Container disk3         494.4 GB   disk0s2
   3:        Apple_APFS_Recovery Container disk2         5.4 GB     disk0s3

/dev/disk3 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                      +494.4 GB   disk3
   1:                APFS Volume Macintosh HD            15.1 GB    disk3s1
   2:                APFS Volume Macintosh HD - Data     400.0 GB   disk3s5
";

    #[test]
    fn diskutil_list_fixture() {
        let disks = parse_diskutil_list(DISKUTIL_LIST);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "disk0");
        assert_eq!(disks[0].kind, DiskKind::Physical);
        assert_eq!(disks[0].size_bytes, 500_300_000_000);
        assert_eq!(disks[0].partitions.len(), 3);
        assert_eq!(disks[0].partitions[1].name, "disk0s2");
        assert_eq!(
            disks[0].partitions[1].filesystem.as_deref(),
            Some("Apple_APFS")
        );
        assert_eq!(disks[1].kind, DiskKind::Virtual);
        assert_eq!(
            disks[1].partitions[1].label.as_deref(),
            Some("Volume Macintosh HD - Data")
        );
        assert_eq!(parse_diskutil_size("524.3", "MB"), Some(524_300_000));
        assert_eq!(parse_diskutil_size("*500.3", "GB"), Some(500_300_000_000));
    }

    #[test]
    fn proof116_diskutil_row_number_canonical() {
        // diskutil prints plain row numbers; +1/01 are another writer
        // and must not mint partition rows (or the whole-disk row).
        for bad in ["+1", "01", "+0", "00"] {
            let text = format!(
                "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   {bad}:             Apple_APFS Container disk3         494.4 GB   disk0s2\n"
            );
            let disks = parse_diskutil_list(&text);
            assert_eq!(disks.len(), 1, "{bad}");
            assert!(
                disks[0].partitions.is_empty(),
                "{bad}: {:?}",
                disks[0].partitions
            );
            assert_eq!(disks[0].size_bytes, 500_300_000_000, "{bad}");
        }
    }

    #[test]
    fn diskutil_info_and_snapshot_fixture() {
        let info_text = "\
   Device Identifier:         disk3s5
   Device Node:               /dev/disk3s5
   Volume Name:               Macintosh HD - Data
   Mount Point:               /System/Volumes/Data
   File System Personality:   APFS
   Volume Total Space:        494.4 GB (494384795648 Bytes) (exactly 965595304 512-Byte-Units)
   Volume Free Space:         100.0 GB (100000000000 Bytes) (exactly 195312500 512-Byte-Units)
   Volume UUID:               12345678-1234-1234-1234-1234567890AB
   Read-Only Volume:          No
";
        let info = parse_diskutil_info(info_text);
        assert_eq!(info.identifier, "disk3s5");
        assert_eq!(info.mount_point.as_deref(), Some("/System/Volumes/Data"));
        assert_eq!(info.total_bytes, Some(494_384_795_648));
        assert_eq!(info.free_bytes, Some(100_000_000_000));

        let snap = snapshot_from_diskutil(DISKUTIL_LIST, &[info]);
        assert_eq!(snap.volumes.len(), 1);
        assert_eq!(snap.volumes[0].mount_point, "/System/Volumes/Data");
        assert_eq!(snap.volumes[0].filesystem, "APFS");
        let (_, part) = snap.find_partition("disk3s5").unwrap();
        assert_eq!(part.label.as_deref(), Some("Macintosh HD - Data"));
        assert!(part.is_mounted());
        assert_eq!(part.usage.unwrap().used_bytes(), 394_384_795_648);
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_diskutil_strict() {
        assert_eq!(parse_diskutil_size("NaN", "GB"), None);
        assert_eq!(parse_diskutil_size("inf", "GB"), None);
        assert_eq!(parse_diskutil_size("-5", "GB"), None);
        assert_eq!(parse_diskutil_size("1e3", "GB"), None);
        assert_eq!(parse_diskutil_size("999999999999999999", "PB"), None);
        assert_eq!(parse_diskutil_size("500.3", "GB"), Some(500_300_000_000));
        // Duplicate identity keys: first wins, appended cannot rewrite.
        let info = parse_diskutil_info("Device Identifier: disk0s1\nDevice Identifier: disk9s9\nVolume Name: Data\nVolume Name: Evil\nRead-Only Volume: No\nRead-Only Volume: Yes\nVolume Total Space: 1 GB (1000 Bytes)\nVolume Total Space: 9 GB (9000 Bytes)\n");
        assert_eq!(info.identifier, "disk0s1");
        assert_eq!(info.volume_name.as_deref(), Some("Data"));
        assert!(!info.read_only);
        assert_eq!(info.total_bytes, Some(1000));
        // Exact bytes: malformed grouping refused, not reinterpreted.
        assert_eq!(
            parse_diskutil_info("Disk Size: 1 GB (1,00,0 Bytes)\n").total_bytes,
            None
        );
        assert_eq!(
            parse_diskutil_info("Disk Size: 1 GB (1,000 Bytes)\n").total_bytes,
            Some(1000)
        );
    }
}

#[cfg(test)]
mod proof131_tests {
    use super::*;

    #[test]
    fn proof131_diskutil_list_canonical() {
        for bad_header in [
            "/dev/disk0 (internal, physical)",
            "/dev/disk0: (internal, physical):",
            "/dev/ disk0 (internal, physical):",
            "/dev/disk0;evil (internal, physical):",
            " /dev/disk0 (internal, physical):",
            "/dev/disk0 (internal, physical): ",
            "/dev/disk0 (not external, synthesized-ish):",
            "/dev/disk00 (internal, physical):",
            "/dev/disk0s1 (internal, physical):",
        ] {
            let text = format!(
                "{bad_header}\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n"
            );
            assert!(parse_diskutil_list(&text).is_empty(), "{bad_header:?}");
        }
        // Duplicate header cannot rewrite kind/removable.
        let dup = parse_diskutil_list(
            "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n\n/dev/disk0 (external, synthesized):\n   0:      GUID_partition_scheme                        *9.9 GB   disk0\n",
        );
        assert_eq!(dup.len(), 1);
        assert_eq!(dup[0].kind, DiskKind::Physical);
        assert!(!dup[0].removable);
        assert_eq!(dup[0].size_bytes, 500_300_000_000);
        // Rows: foreign identifier, duplicate number/identifier,
        // unparseable or zero size, second whole-disk row, and
        // format-bearing label mint no partition / rewrite no size.
        for bad_row in [
            "   1:             Apple_APFS Container disk3         494.4 GB   disk9s2",
            "   1:             Apple_APFS Container disk3         494.4 GB   disk0s02",
            "   1:             Apple_APFS Container disk3         bogus GB   disk0s2",
            "   1:             Apple_APFS Container disk3         0 B   disk0s2",
            "   0:      GUID_partition_scheme                        *9.9 GB   disk0",
            "   1:             Apple_APFS Container\u{202e}disk3         494.4 GB   disk0s2",
        ] {
            let text = format!(
                "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n{bad_row}\n"
            );
            let disks = parse_diskutil_list(&text);
            assert_eq!(disks.len(), 1, "{bad_row:?}");
            assert!(
                disks[0].partitions.is_empty(),
                "{bad_row:?}: {:?}",
                disks[0].partitions
            );
            assert_eq!(disks[0].size_bytes, 500_300_000_000, "{bad_row:?}");
        }
        let dup_rows = parse_diskutil_list(
            "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:             Apple_APFS Container disk3         494.4 GB   disk0s2\n   1:             Apple_APFS Other                     1.0 GB   disk0s3\n   2:             Apple_APFS Other                     1.0 GB   disk0s2\n",
        );
        assert_eq!(dup_rows[0].partitions.len(), 1);
    }

    #[test]
    fn proof131_diskutil_info_canonical() {
        // Alias read-only keys are distinct facts: either Yes wins.
        let ro = parse_diskutil_info("Read-Only Media: No\nRead-Only Volume: Yes\n");
        assert!(ro.read_only);
        // Non-canonical Yes is unknown, hence fail-closed read-only.
        for bad in ["yes", "YES", "Yes ", "Yes (locked)", "Maybe"] {
            let info = parse_diskutil_info(&format!("Read-Only Volume: {bad}\n"));
            assert!(info.read_only, "{bad:?}");
        }
        assert!(!parse_diskutil_info("Read-Only Volume: No\n").read_only);
        // Padded keys / unspaced separator / padded values refused.
        for bad in [
            "Device Identifier : disk0s1\n",
            "Device Identifier:disk0s1\n",
            "Device Identifier:\tdisk0s1\n",
            "Device Identifier:  disk0s1\n",
            "\tDevice Identifier: disk0s1\n",
            "Device Identifier: disk0s1 \n",
            "Device Identifier: disk0s01\n",
            "Device Identifier: sda1\n",
        ] {
            assert_eq!(parse_diskutil_info(bad).identifier, "", "{bad:?}");
        }
        // Exact-bytes field needs its printed-size prefix and
        // canonical grouping; leading junk mints nothing.
        for bad in [
            "Disk Size: (1000 Bytes)\n",
            "Disk Size: junk (1000 Bytes)\n",
            "Disk Size: 1 GB (01,000 Bytes)\n",
            "Disk Size: 1 GB (0,001 Bytes)\n",
            "Disk Size: 1 GB (1000 Bytes) trailing\n",
        ] {
            assert_eq!(parse_diskutil_info(bad).total_bytes, None, "{bad:?}");
        }
        assert_eq!(
            parse_diskutil_info(
                "Disk Size: 1.0 GB (1,000,000,000 Bytes) (exactly 1953125 512-Byte-Units)\n"
            )
            .total_bytes,
            Some(1_000_000_000)
        );
        // Mount / UUID / name identity is exact, not sanitized.
        for bad_mount in [
            "/Volumes/Data ",
            "/Volumes//Data",
            "/Volumes/../etc",
            "/Volumes/Da\u{202e}ta",
            "Volumes/Data",
        ] {
            let info = parse_diskutil_info(&format!("Mount Point: {bad_mount}\n"));
            assert_eq!(info.mount_point, None, "{bad_mount:?}");
        }
        assert_eq!(
            parse_diskutil_info("Mount Point: /\n")
                .mount_point
                .as_deref(),
            Some("/")
        );
        for bad_uuid in [
            "12345678-1234-1234-1234-1234567890ab ",
            "not-a-uuid",
            "123456781234123412341234567890AB",
        ] {
            assert_eq!(
                parse_diskutil_info(&format!("Volume UUID: {bad_uuid}\n")).uuid,
                None,
                "{bad_uuid:?}"
            );
        }
        assert_eq!(
            parse_diskutil_info("Volume Name: Da\u{200b}ta\n").volume_name,
            None
        );
        // free > total mints no usage; duplicate infos poison.
        let list = "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:             Apple_APFS Container disk3         494.4 GB   disk0s2\n";
        let info = parse_diskutil_info(
            "Device Identifier: disk0s2\nMount Point: /Volumes/Data\nFile System Personality: APFS\nVolume Total Space: 1.0 GB (1000000000 Bytes)\nVolume Free Space: 2.0 GB (2000000000 Bytes)\n",
        );
        let snap = snapshot_from_diskutil(list, std::slice::from_ref(&info));
        assert_eq!(snap.volumes.len(), 1);
        assert_eq!(snap.volumes[0].usage, None);
        let snap_dup = snapshot_from_diskutil(list, &[info.clone(), info]);
        assert!(snap_dup.volumes.is_empty());
    }

    #[test]
    fn proof131_windows_volume_identity() {
        let vol = |letter: &str, drive_type: u32| WindowsVolume {
            letter: letter.into(),
            label: "Data".into(),
            filesystem: "NTFS".into(),
            drive_type,
            usage: Some(Usage {
                total_bytes: 100,
                free_bytes: 200,
                available_bytes: 200,
            }),
            serial: None,
        };
        // Unknown drive types are not physical; free>total no usage.
        let snap = snapshot_from_windows_volumes(vec![vol("C:", 99)]);
        assert_eq!(snap.disks[0].kind, DiskKind::Unknown);
        assert_eq!(snap.volumes[0].usage, None);
        // Invalid / duplicate letters mint one disk at most.
        let snap = snapshot_from_windows_volumes(vec![
            vol("c:", 3),
            vol("CC:", 3),
            vol("1:", 3),
            vol("D:", 3),
            vol("D:", 2),
        ]);
        assert_eq!(snap.disks.len(), 1);
        assert_eq!(snap.disks[0].name, "D:");
        assert!(!snap.disks[0].removable);
    }
}
