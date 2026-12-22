//! Real disk probing for the distro installer (Leap 6).
//!
//! Until now the installer only had [`crate::model::demo_disks`]:
//! labelled demo data, and the preflight gate refused real
//! execution partly because "target disk identity is unprobed
//! demo data". This module is the read-only probing half of
//! gate 2 in `docs/DISTRO_INSTALLER.md` (real disk probing
//! replacing demo disks):
//!
//! * Pure parsers for `/proc/mounts` and `/proc/partitions`
//!   (fixture-tested, hostile-input tolerant: octal escapes,
//!   duplicate mounts, malformed lines are skipped, never
//!   panic).
//! * A pure classifier that turns sysfs-style facts
//!   (name, size in 512-byte sectors, removable, model,
//!   partition children) plus the mount table into
//!   [`ProbedDisk`]s with explicit safety verdicts: live boot
//!   medium, disk hosting the running root filesystem,
//!   mounted partitions, virtual devices (loop/ram/dm/md)
//!   that must never be install targets.
//! * [`probe_live_system`]: the only impure function. It
//!   *reads* `/proc` and `/sys/block` on Linux and nothing
//!   else. It never opens a block device, never writes, and
//!   on non-Linux it returns an honest empty result.
//!
//! Safety contract unchanged: probing does not make real
//! installation possible. `execute_real` still refuses; the
//! privileged helper, QEMU install and real-hardware gates
//! remain. What probing buys is truthful target identity:
//! the wizard and the preflight gate can distinguish "this
//! is the USB stick we booted from" from demo fiction, and
//! refuse ambiguous targets (e.g. the root filesystem's
//! source cannot be mapped to exactly one disk).

use crate::model::{Disk, ExistingPartition};

/// One line of `/proc/mounts`, unescaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub target: String,
    pub fstype: String,
}

/// `/proc/mounts` escapes space/tab/newline/backslash in the
/// source and target fields as octal (`\040` etc.).
fn unescape_mount_field(s: &str) -> String {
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
            if v < 256 {
                out.push(v as u8);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A filesystem-type token as the kernel spells it
/// (`ext4`, `fuse.sshfs`, `ntfs3`). Anything else is not a
/// type we may report as fact.
fn valid_fstype(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// Fail-closed caps for mount evidence. The live caller
/// already reads at most 4 MiB; the pure parser enforces the
/// same bound itself so no caller can feed it an unbounded
/// table. Exceeding any cap appends
/// [`MOUNT_EVIDENCE_OVERFLOW_SOURCE`] instead of silently
/// truncating: dropped mount evidence could launder a
/// mounted/root disk into an offerable target, while the
/// sentinel's `/dev/<dir>/...` shape is an unresolved device
/// source the classifier refuses every disk for.
const MAX_MOUNT_TEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_MOUNT_LINES: usize = 16_384;
const MAX_MOUNTS: usize = 8_192;
const MAX_MOUNT_FIELD_BYTES: usize = 4096;
const MOUNT_EVIDENCE_OVERFLOW_SOURCE: &str = "/dev/crabby/mount-table-overflow";

fn mount_evidence_overflow() -> Mount {
    Mount {
        source: MOUNT_EVIDENCE_OVERFLOW_SOURCE.into(),
        target: String::new(),
        fstype: "unknown".into(),
    }
}

/// Decoded control characters other than the space/tab/
/// newline the kernel legitimately escapes in paths (NUL
/// above all) are never a real source/target.
/// Canonical kernel decimal: digits only, no sign, no
/// leading zeros (`+8`/`08` are spellings the kernel never
/// emits; accepting them launders ambiguous evidence).
fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn has_forbidden_control(s: &str) -> bool {
    s.chars()
        .any(|c| (c.is_control() && !matches!(c, ' ' | '\t' | '\n')) || c == '\u{7f}')
}

/// Parse `/proc/mounts` text. Duplicate lines collapse.
/// A truncated line is *kept* with the missing fields
/// unknown rather than skipped: dropping a malformed
/// `/dev/sda1 /` line would launder the root disk into an
/// offerable target, so incomplete mount evidence must
/// still reach the classifier's refusals. A hostile fstype
/// token is reported as `unknown`, never echoed as fact,
/// but the mount itself is preserved for the same reason.
pub fn parse_mounts(text: &str) -> Vec<Mount> {
    if text.len() > MAX_MOUNT_TEXT_BYTES {
        return vec![mount_evidence_overflow()];
    }
    let mut mounts: Vec<Mount> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut overflow = false;
    let mut lines = 0usize;
    for line in text.split('\n') {
        // Kernel fields are ASCII-space separated and paths
        // escape real spaces as \040: a NBSP/Unicode-space or
        // format char inside a field is part of that field,
        // never a separator. split_whitespace shifted fields
        // on it and could hide the running-root mount.
        if line.chars().any(|c| {
            (c.is_whitespace() && !matches!(c, ' ' | '\t'))
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        }) {
            overflow = true;
        }
        let field_count = line.split_ascii_whitespace().count();
        if field_count > 6 {
            overflow = true;
        }
        let mut fields = line.split_ascii_whitespace();
        let Some(source) = fields.next() else {
            continue;
        };
        lines += 1;
        if lines > MAX_MOUNT_LINES || mounts.len() >= MAX_MOUNTS {
            overflow = true;
            break;
        }
        let target = fields.next().unwrap_or("");
        let fstype = fields.next().unwrap_or("unknown");
        if source.len() > MAX_MOUNT_FIELD_BYTES
            || target.len() > MAX_MOUNT_FIELD_BYTES
            || fstype.len() > MAX_MOUNT_FIELD_BYTES
        {
            // Never truncate an overlong field into a clean
            // identity; the evidence is unusable, fail closed.
            overflow = true;
            continue;
        }
        // Unescape every field: an escaped fstype spelling
        // (`over\\154ay`) must decode to `overlay`, or the
        // classifier's overlay-root refusal would miss it.
        let m = Mount {
            source: unescape_mount_field(source),
            target: unescape_mount_field(target),
            fstype: {
                let decoded = unescape_mount_field(fstype);
                if valid_fstype(&decoded) {
                    decoded
                } else {
                    "unknown".into()
                }
            },
        };
        if has_forbidden_control(&m.source) || has_forbidden_control(&m.target) {
            overflow = true;
        }
        // Malformed overlay evidence on a critical target
        // (missing/garbled fstype) would otherwise be ignored
        // by the classifier and launder the lower store's
        // disk into an offerable target.
        let critical_target = m.target == "/"
            || m.target == "/boot"
            || m.target == "/boot/efi"
            || LIVE_MEDIUM_TARGETS.contains(&m.target.as_str());
        if critical_target && m.source == "overlay" && m.fstype != "overlay" {
            overflow = true;
        }
        if seen.insert((m.source.clone(), m.target.clone(), m.fstype.clone())) {
            mounts.push(m);
        }
    }
    if overflow
        && !mounts
            .iter()
            .any(|m| m.source == MOUNT_EVIDENCE_OVERFLOW_SOURCE)
    {
        mounts.push(mount_evidence_overflow());
    }
    mounts
}

/// One row of `/proc/partitions` (sizes in 1 KiB blocks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionRow {
    pub name: String,
    pub size_kib: u64,
}

/// A block-device basename as sysfs spells it (`sda`,
/// `nvme0n1`, `dm-0`, `mmcblk0boot0`). Names with path
/// separators, whitespace or control characters are not
/// device identities: formatting one into `/dev/{name}`
/// would be a path traversal, not a device node.
fn valid_block_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parse `/proc/partitions` text. Header and malformed rows
/// are skipped; a truncated final line never panics.
/// Duplicate rows for one name collapse only when they
/// agree: conflicting sizes for the same name are ambiguous
/// evidence, so the name is omitted entirely rather than
/// letting the first row win.
pub fn parse_partitions(text: &str) -> Vec<PartitionRow> {
    let mut order: Vec<String> = Vec::new();
    let mut sizes: std::collections::HashMap<String, Option<u64>> =
        std::collections::HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() != 4 || !valid_block_name(fields[3]) {
            continue;
        }
        let (Some(_major), Some(_minor), Some(blocks)) = (
            canonical_u64(fields[0]),
            canonical_u64(fields[1]),
            canonical_u64(fields[2]),
        ) else {
            continue;
        };
        match sizes.get_mut(fields[3]) {
            None => {
                order.push(fields[3].to_string());
                sizes.insert(fields[3].to_string(), Some(blocks));
            }
            Some(slot) => {
                if *slot != Some(blocks) {
                    *slot = None; // conflicting evidence
                }
            }
        }
    }
    order
        .into_iter()
        .filter_map(|name| {
            sizes
                .get(&name)
                .copied()
                .flatten()
                .map(|size_kib| PartitionRow { name, size_kib })
        })
        .collect()
}

/// Sysfs-style facts about one block device, gathered by
/// [`probe_live_system`] or supplied by tests/fixtures.
/// `size_sectors` is in 512-byte units, as in
/// `/sys/block/<dev>/size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFacts {
    pub name: String,
    pub size_sectors: u64,
    pub removable: bool,
    pub model: String,
    /// Hardware serial / WWN from `device/serial` (else
    /// `device/wwid`), already passed through
    /// [`normalize_serial`]. `None` when the device exposes
    /// neither or neither value is usable; never invented.
    pub serial: Option<String>,
    /// Partition child names (`sda1`, `nvme0n1p2`, ...).
    pub partitions: Vec<String>,
    /// Per-partition size in 512-byte sectors from
    /// `/sys/block/<disk>/<part>/size`, when readable.
    pub partition_sizes: Vec<(String, u64)>,
}

/// Normalise a raw sysfs serial/WWN value into the form the
/// sealed manifest carries and the helper parser accepts
/// (`valid_disk_serial`): ASCII whitespace trimmed from the
/// ends, internal whitespace runs collapsed to one space,
/// 1-64 printable ASCII characters. Anything else — empty,
/// over-long, control characters, non-ASCII — is `None`:
/// an unusable identity is reported as absent, never
/// repaired into an invented one. Real shapes this must
/// accept: `naa.5000c500a1b2c3d4` (NVMe/SCSI wwid) and
/// `t10.ATA     MODEL    SERIAL` (ATA wwid, space-padded).
pub fn normalize_serial(raw: &str) -> Option<String> {
    // The live reader caps at 256 bytes; a far larger raw
    // value is not an identity, and scanning megabytes of
    // padding to find 64 characters is hostile-input work
    // with no legitimate caller.
    if raw.len() > 4096 {
        return None;
    }
    let mut out = String::with_capacity(raw.len().min(64));
    let mut pending_space = false;
    for c in raw.chars() {
        if c.is_ascii_whitespace() {
            // Collapse a run to a single space, and only
            // between real characters (trims both ends).
            pending_space = !out.is_empty();
            continue;
        }
        if !('\u{20}'..='\u{7e}').contains(&c) {
            return None;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
        if out.len() > 64 {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Read a disk's serial identity from its sysfs block
/// directory (`/sys/block/<name>` live, a fixture tree in
/// tests): `device/serial` first, else `device/wwid`. A
/// source that is absent, empty, oversize, non-regular or
/// unnormalisable falls through to the next; both unusable
/// is `None`. Bounded like the other sysfs attribute reads
/// (regular file only, symlinks to one followed — `device`
/// itself is a symlink in sysfs — fifo/device refused),
/// with a tighter 256-byte cap: a real serial/WWN is tens
/// of bytes, anything larger is not an identity.
pub fn read_disk_serial(block_dir: &std::path::Path) -> Option<String> {
    for attr in ["device/serial", "device/wwid"] {
        if let Ok(raw) = crate::read_bounded_text_capped(&block_dir.join(attr), 256) {
            if let Some(serial) = normalize_serial(&raw) {
                return Some(serial);
            }
        }
    }
    None
}

/// Why a probed disk must not be offered as an install
/// target. Every variant is a refusal, not a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRefusal {
    /// The live system booted from this disk (ISO medium or
    /// its persistence partition).
    BootMedium,
    /// The running root filesystem lives on this disk.
    HostsRunningRoot,
    /// At least one partition is currently mounted.
    HasMountedPartitions(Vec<String>),
    /// loop/ram/device-mapper/md/zram etc.: never a target.
    VirtualDevice,
    /// Zero or unreadable size: identity is ambiguous.
    UnknownSize,
}

impl TargetRefusal {
    pub fn describe(&self) -> String {
        match self {
            TargetRefusal::BootMedium => {
                "live boot medium: installing onto the device we booted from is refused".into()
            }
            TargetRefusal::HostsRunningRoot => "hosts the running root filesystem".into(),
            TargetRefusal::HasMountedPartitions(parts) => {
                // Mount sources are hostile input: a decoded
                // newline must not forge extra report lines.
                let clean: Vec<String> = parts
                    .iter()
                    .map(|p| {
                        p.chars()
                            .map(|c| if c.is_control() { '?' } else { c })
                            .collect()
                    })
                    .collect();
                format!("partitions currently mounted: {}", clean.join(", "))
            }
            TargetRefusal::VirtualDevice => {
                "virtual device (loop/ram/dm/md/zram), never an install target".into()
            }
            TargetRefusal::UnknownSize => {
                "size unreadable or zero; target identity is ambiguous".into()
            }
        }
    }
}

/// A probed disk plus its safety verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbedDisk {
    pub disk: Disk,
    pub refusals: Vec<TargetRefusal>,
}

impl ProbedDisk {
    /// Offerable as an install target only with zero
    /// refusals. (Offerable still does not mean installable:
    /// execution gates remain in `manifest::evaluate_preflight`.)
    pub fn offerable(&self) -> bool {
        self.refusals.is_empty()
    }
}

fn is_virtual(name: &str) -> bool {
    [
        "loop", "ram", "dm-", "md", "zram", "nbd", "sr", "brd", "cloop", "scd", "ubd",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

/// Display/sealed model string: whitespace and control
/// characters collapse to single spaces (no report/log line
/// injection), length capped. Empty becomes the honest
/// unknown label.
fn sanitize_model(model: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for c in model.chars().take(4096) {
        if c.is_whitespace() || c.is_control() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
        if out.chars().count() >= 128 {
            break;
        }
    }
    if out.is_empty() {
        "Unknown model (probed)".into()
    } else {
        out
    }
}

/// Mount targets that identify the live boot medium
/// (Debian live-boot layouts).
const LIVE_MEDIUM_TARGETS: [&str; 4] = [
    "/run/live/medium",
    "/lib/live/mount/medium",
    "/run/live/rootfs/filesystem.squashfs",
    "/lib/live/mount/rootfs/filesystem.squashfs",
];

/// Parent disk name for a partition node, or `None` when the
/// name is not a recognisable partition of a known disk.
/// Handles `sda1`/`vda2`/`mmcblk0p1`/`nvme0n1p2` shapes by
/// matching against the probed disk set instead of guessing
/// from suffixes alone: ambiguous matches return `None`.
pub fn parent_disk<'a>(partition: &str, disks: &[&'a str]) -> Option<&'a str> {
    let mut found: Option<&str> = None;
    for disk in disks {
        let Some(rest) = partition.strip_prefix(disk) else {
            continue;
        };
        // Partition suffix: digits, or 'p' + digits (nvme/mmc).
        let suffix = rest.strip_prefix('p').unwrap_or(rest);
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if found.is_some() {
            return None; // ambiguous: refuse to guess
        }
        found = Some(disk);
    }
    found
}

/// Device-node basename of a mount source (`/dev/sda1` ->
/// `sda1`); `None` for non-device sources (`proc`, `tmpfs`,
/// `overlay`, UUID= forms we cannot resolve read-only).
fn source_basename(source: &str) -> Option<&str> {
    source.strip_prefix("/dev/").filter(|s| !s.contains('/'))
}

/// Classify probed block facts against the mount table.
/// Pure: same inputs, same verdicts, no I/O.
///
/// Fail-closed on ambiguous evidence, not just on proven
/// danger: a mounted device whose owner cannot be resolved
/// to exactly one probed physical disk (`/dev/mapper/...`
/// LVM/crypt root, `/dev/disk/by-uuid/...`, `UUID=...`, a
/// loop/dm/md mount whose backing store is unknown, a
/// partition that is also a disk name) could be a partition
/// of *any* candidate, so every disk is refused. Duplicate
/// disk names, duplicate serials, partitions claimed by two
/// disks, malformed names and conflicting partition sizes
/// likewise make identity ambiguous and refuse the disks
/// involved instead of letting one copy win.
pub fn classify(facts: &[BlockFacts], mounts: &[Mount]) -> Vec<ProbedDisk> {
    use std::collections::{HashMap, HashSet};
    let disk_names: Vec<&str> = facts.iter().map(|f| f.name.as_str()).collect();
    let disk_name_set: HashSet<&str> = disk_names.iter().copied().collect();

    // Per-fact identity conflicts (duplicate/conflicting or
    // malformed evidence): refused as UnknownSize, whose
    // description already covers ambiguous identity.
    let mut conflict = vec![false; facts.len()];
    {
        let mut name_count: HashMap<&str, usize> = HashMap::new();
        let mut serial_count: HashMap<String, usize> = HashMap::new();
        for f in facts {
            *name_count.entry(f.name.as_str()).or_default() += 1;
            if let Some(serial) = f.serial.as_deref().and_then(normalize_serial) {
                *serial_count.entry(serial).or_default() += 1;
            }
        }
        // Partition name -> disks claiming it.
        let mut part_claims: HashMap<&str, HashSet<usize>> = HashMap::new();
        for (i, f) in facts.iter().enumerate() {
            for p in &f.partitions {
                part_claims.entry(p.as_str()).or_default().insert(i);
            }
        }
        for (i, f) in facts.iter().enumerate() {
            if !valid_block_name(&f.name) || name_count[f.name.as_str()] > 1 {
                conflict[i] = true;
            }
            if let Some(serial) = f.serial.as_deref().and_then(normalize_serial) {
                if serial_count[&serial] > 1 {
                    conflict[i] = true;
                }
            }
            for p in &f.partitions {
                // A partition must be a recognisable child of
                // this disk, claimed by no other disk, and not
                // itself the name of a probed disk.
                if !valid_block_name(p)
                    || parent_disk(p, &[f.name.as_str()]) != Some(f.name.as_str())
                    || part_claims[p.as_str()].len() > 1
                    || disk_name_set.contains(p.as_str())
                {
                    conflict[i] = true;
                }
            }
            // Conflicting duplicate size rows, or a partition
            // larger than its disk, are impossible evidence.
            let mut sizes: HashMap<&str, u64> = HashMap::new();
            for (n, sectors) in &f.partition_sizes {
                if *sectors > f.size_sectors && f.size_sectors != 0 {
                    conflict[i] = true;
                }
                match sizes.get(n.as_str()) {
                    Some(prev) if prev != sectors => conflict[i] = true,
                    _ => {
                        sizes.insert(n.as_str(), *sectors);
                    }
                }
            }
        }
    }

    // Which disks host the live medium / running root?
    let mut boot_disks: HashSet<String> = HashSet::new();
    let mut root_disks: HashSet<String> = HashSet::new();
    let mut mounted_parts: HashMap<String, Vec<String>> = HashMap::new();
    // Mounted sources whose physical owner is unproven:
    // they refuse every disk (see the doc comment above).
    let mut ambiguous: Vec<String> = Vec::new();
    // Partition basename -> distinct fstypes mounted from it.
    let mut fs_by_part: HashMap<&str, Vec<&str>> = HashMap::new();
    for m in mounts {
        if let Some(base) = source_basename(&m.source) {
            let types = fs_by_part.entry(base).or_default();
            if !types.contains(&m.fstype.as_str()) {
                types.push(m.fstype.as_str());
            }
        }
        let critical_target = m.target == "/"
            || m.target == "/boot"
            || m.target == "/boot/efi"
            || LIVE_MEDIUM_TARGETS.contains(&m.target.as_str());
        // An overlay root/live medium sits on an unknown
        // lower store; it must not launder that store's disk
        // into an offerable target.
        if critical_target && m.fstype == "overlay" {
            ambiguous.push(format!("overlay on {}", m.target));
            continue;
        }
        let device_like = m.source.starts_with("/dev/")
            || ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="]
                .iter()
                .any(|p| m.source.starts_with(p));
        if !device_like {
            continue;
        }
        let owner = match source_basename(&m.source) {
            Some(base) if disk_name_set.contains(base) => {
                // Also a partition of another disk: the same
                // node name is claimed by two identities.
                if parent_disk(base, &disk_names).is_some() {
                    None
                } else {
                    Some(base.to_string())
                }
            }
            Some(base) => parent_disk(base, &disk_names).map(|d| d.to_string()),
            None => None,
        };
        // A virtual owner's backing store (loop file, dm/md
        // members) is not in the facts, so the physical disk
        // at risk is unknown, exactly as for no owner.
        let Some(owner) = owner.filter(|o| !is_virtual(o)) else {
            ambiguous.push(m.source.clone());
            continue;
        };
        if LIVE_MEDIUM_TARGETS.contains(&m.target.as_str()) || m.fstype == "iso9660" {
            boot_disks.insert(owner.clone());
        }
        if m.target == "/" {
            root_disks.insert(owner.clone());
        }
        if let Some(base) = source_basename(&m.source) {
            mounted_parts
                .entry(owner)
                .or_default()
                .push(format!("/dev/{base}"));
        }
    }
    ambiguous.sort();
    ambiguous.dedup();

    facts
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mut refusals = Vec::new();
            if is_virtual(&f.name) {
                refusals.push(TargetRefusal::VirtualDevice);
            }
            // Zero, or too large for the u32 GiB identity the
            // manifest seals: wrapping modulo 2^32 GiB would
            // seal a different disk size than probed.
            // Conflicting/malformed identity evidence (above)
            // refuses under the same ambiguous-identity verdict.
            if f.size_sectors == 0
                || f.size_sectors / 2 / 1024 / 1024 > u64::from(u32::MAX)
                || conflict[i]
            {
                refusals.push(TargetRefusal::UnknownSize);
            }
            if boot_disks.contains(&f.name) {
                refusals.push(TargetRefusal::BootMedium);
            }
            if root_disks.contains(&f.name) {
                refusals.push(TargetRefusal::HostsRunningRoot);
            }
            let mut mounted: Vec<String> = mounted_parts.get(&f.name).cloned().unwrap_or_default();
            mounted.extend(ambiguous.iter().cloned());
            mounted.sort();
            mounted.dedup();
            // Bound the refusal text: a hostile mount table
            // must not produce an unbounded report string.
            // The refusal itself is never truncated away.
            if mounted.len() > 64 {
                let extra = mounted.len() - 64;
                mounted.truncate(64);
                mounted.push(format!("+{extra} more mounted/ambiguous sources"));
            }
            if !mounted.is_empty() {
                refusals.push(TargetRefusal::HasMountedPartitions(mounted));
            }
            let size_gib = u32::try_from(f.size_sectors / 2 / 1024 / 1024).unwrap_or(u32::MAX);
            // Valid, de-duplicated partition children only:
            // malformed names never become `/dev/...` paths
            // the enrichment pass would open.
            let mut seen_parts: HashSet<&str> = HashSet::new();
            let partitions: Vec<ExistingPartition> = f
                .partitions
                .iter()
                .filter(|p| {
                    valid_block_name(p)
                        && parent_disk(p, &[f.name.as_str()]) == Some(f.name.as_str())
                        && seen_parts.insert(p.as_str())
                })
                .map(|p| {
                    let sectors = f
                        .partition_sizes
                        .iter()
                        .find(|(n, _)| n == p)
                        .map(|(_, sectors)| *sectors);
                    ExistingPartition {
                        name: format!("/dev/{p}"),
                        // MiB precision: sectors are 512-byte
                        // units, so MiB = sectors / 2048. A
                        // 512 MiB ESP must not floor to 0 and
                        // block manual UEFI installs.
                        size_mib: sectors.map(|s| s / 2048).unwrap_or(0),
                        size_gib: sectors
                            .map(|s| u32::try_from(s / 2 / 1024 / 1024).unwrap_or(u32::MAX))
                            .unwrap_or(0),
                        // Mounted partitions report their fs
                        // from /proc/mounts, but only when the
                        // evidence agrees: conflicting fstypes
                        // for one partition stay honestly
                        // unknown instead of first-wins.
                        fs: match fs_by_part.get(p.as_str()) {
                            Some(types) if types.len() == 1 && valid_fstype(types[0]) => {
                                types[0].to_string()
                            }
                            _ => "unknown".into(),
                        },
                        label: String::new(),
                        uuid: String::new(),
                    }
                })
                .collect();
            ProbedDisk {
                disk: Disk {
                    device: format!("/dev/{}", f.name),
                    model: sanitize_model(&f.model),
                    // Re-normalise defensively: Disk.serial
                    // must always be the probe-normalised
                    // form the manifest seals, whoever
                    // supplied the facts.
                    serial: f.serial.as_deref().and_then(normalize_serial),
                    size_gib,
                    removable: f.removable,
                    is_boot_medium: boot_disks.contains(&f.name),
                    refusal: if refusals.is_empty() {
                        None
                    } else {
                        Some(
                            refusals
                                .iter()
                                .map(|r| r.describe())
                                .collect::<Vec<_>>()
                                .join("; "),
                        )
                    },
                    partitions,
                },
                refusals,
            }
        })
        .collect()
}

/// Read-only live probe (Linux): `/proc/mounts` +
/// `/sys/block`. Returns an empty vec with the reason in
/// `note` when probing is unavailable — callers must keep
/// using labelled demo data then, never silent fiction.
pub struct ProbeResult {
    pub disks: Vec<ProbedDisk>,
    pub note: String,
}

/// Parse `/proc/swaps` into (filename, type) rows. Header
/// and malformed rows are skipped; never panics.
pub fn parse_swaps(text: &str) -> Vec<(String, String)> {
    // Fail closed on malformed evidence: a truncated or
    // garbled row dropped here launders a disk hosting live
    // swap into an offerable target, so it becomes an
    // unresolved row the classifier refuses every disk for.
    let unresolved = || {
        (
            "/dev/[unresolved-swapfile]".to_string(),
            "unknown".to_string(),
        )
    };
    let mut rows: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        if line.trim_matches([' ', '\t']).is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.first() == Some(&"Filename") {
            if fields != ["Filename", "Type", "Size", "Used", "Priority"]
                && !rows.contains(&unresolved())
            {
                rows.push(unresolved());
            }
            continue;
        }
        let priority_ok = fields.get(4).is_some_and(|p| {
            let digits = p.strip_prefix('-').unwrap_or(p);
            canonical_u64(digits).is_some() && *p != "-0"
        });
        let well_formed = fields.len() == 5
            && matches!(fields[1], "partition" | "file")
            && canonical_u64(fields[2]).is_some()
            && canonical_u64(fields[3]).is_some()
            && priority_ok
            && !fields[0].chars().any(|c| {
                c.is_control()
                    || (c.is_whitespace() && !c.is_ascii_whitespace())
                    || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            });
        if !well_formed {
            if !rows.contains(&unresolved()) {
                rows.push(unresolved());
            }
            continue;
        }
        let row = (unescape_mount_field(fields[0]), fields[1].to_string());
        // Duplicate name with a conflicting kind is ambiguous.
        if rows.iter().any(|(n, k)| *n == row.0 && *k != row.1) {
            if !rows.contains(&unresolved()) {
                rows.push(unresolved());
            }
        } else if !rows.contains(&row) {
            rows.push(row);
        }
    }
    rows
}

/// Active swap is in-use storage the mount table does not
/// show: a disk hosting a live swap partition must be
/// refused exactly like a mounted one. Synthesise mount
/// rows so [`classify`] applies the same owner/ambiguity
/// rules. A swap *file* is attributed to the longest mount
/// target containing its path when that mount is
/// device-backed; otherwise its owner is unproven and the
/// synthetic source is deliberately unresolvable, which
/// refuses every disk rather than guessing.
pub fn swap_mounts(swaps: &[(String, String)], mounts: &[Mount]) -> Vec<Mount> {
    swaps
        .iter()
        .map(|(name, kind)| {
            let source = if kind == "file" {
                mounts
                    .iter()
                    .filter(|m| {
                        m.source.starts_with("/dev/")
                            && (m.target == "/"
                                || name == &m.target
                                || name
                                    .strip_prefix(&m.target)
                                    .is_some_and(|rest| rest.starts_with('/')))
                    })
                    .max_by_key(|m| m.target.len())
                    .map(|m| m.source.clone())
                    .unwrap_or_else(|| "/dev/[unresolved-swapfile]".into())
            } else if kind == "partition" {
                name.clone()
            } else {
                "/dev/[unresolved-swapfile]".into()
            };
            Mount {
                source,
                target: "[swap]".into(),
                fstype: "swap".into(),
            }
        })
        .collect()
}

pub fn probe_live_system() -> ProbeResult {
    #[cfg(target_os = "linux")]
    {
        // Fail closed: without a complete mount table the
        // boot-medium / running-root / mounted-partition
        // refusals cannot be proven, so no disk is offerable
        // (callers keep labelled demo data, never a guess).
        let mut mounts = match crate::read_kernel_text(
            std::path::Path::new("/proc/mounts"),
            4 * 1024 * 1024,
        ) {
            Ok(t) => parse_mounts(&t),
            Err(e) => {
                return ProbeResult {
                    disks: Vec::new(),
                    note: format!(
                        "mount table unreadable ({e}); disk probing unavailable, no target offerable"
                    ),
                };
            }
        };
        // Active swap is equally load-bearing evidence: a
        // swap partition's disk must not look idle. Fail
        // closed the same way when it cannot be read.
        match crate::read_kernel_text(std::path::Path::new("/proc/swaps"), 1024 * 1024) {
            Ok(t) => {
                let extra = swap_mounts(&parse_swaps(&t), &mounts);
                mounts.extend(extra);
            }
            Err(e) => {
                return ProbeResult {
                    disks: Vec::new(),
                    note: format!(
                        "swap table unreadable ({e}); disk probing unavailable, no target offerable"
                    ),
                };
            }
        }
        let mut facts = Vec::new();
        {
            for entry in crate::capped_dir_entries(std::path::Path::new("/sys/block"), 4096) {
                let name = entry.file_name().to_string_lossy().into_owned();
                let base = format!("/sys/block/{name}");
                let read = |p: &str| {
                    crate::read_bounded_text_capped(
                        std::path::Path::new(&format!("{base}/{p}")),
                        4096,
                    )
                    .unwrap_or_default()
                    .trim()
                    .to_string()
                };
                let size_sectors: u64 = read("size").parse().unwrap_or(0);
                let mut partitions: Vec<String> =
                    crate::capped_dir_entries(std::path::Path::new(&base), 4096)
                        .into_iter()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| {
                            n.starts_with(&name)
                                && std::path::Path::new(&format!("{base}/{n}/partition")).exists()
                        })
                        .collect();
                partitions.sort();
                let partition_sizes = partitions
                    .iter()
                    .filter_map(|part| {
                        crate::read_bounded_text_capped(
                            std::path::Path::new(&format!("{base}/{part}/size")),
                            4096,
                        )
                        .ok()
                        .and_then(|t| t.trim().parse::<u64>().ok())
                        .map(|sectors| (part.clone(), sectors))
                    })
                    .collect();
                facts.push(BlockFacts {
                    partition_sizes,
                    removable: read("removable") == "1",
                    model: read("device/model"),
                    serial: read_disk_serial(std::path::Path::new(&base)),
                    name,
                    size_sectors,
                    partitions,
                });
            }
        }
        facts.sort_by(|a, b| a.name.cmp(&b.name));
        if facts.is_empty() {
            return ProbeResult {
                disks: Vec::new(),
                note: "no block devices readable under /sys/block; probing unavailable".into(),
            };
        }
        let mut disks = classify(&facts, &mounts);
        enrich_partition_identities(&mut disks);
        let offerable = disks.iter().filter(|d| d.offerable()).count();
        ProbeResult {
            note: format!(
                "probed {} block device(s) read-only from /sys/block + /proc/mounts + /proc/swaps; {} offerable as install target(s); execution still gated (helper/QEMU/hardware){}",
                disks.len(),
                offerable,
                // The capped listing cannot prove it was not
                // truncated; unresolved mounts already fail
                // closed in classify, and the note says so.
                if disks.len() >= 4096 {
                    "; /sys/block listing hit the entry cap and may be truncated"
                } else {
                    ""
                }
            ),
            disks,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProbeResult {
            disks: Vec::new(),
            note: "disk probing is Linux-only in this prototype; no disks probed".into(),
        }
    }
}

/// Human-readable probe report for `--probe-disks`.
pub fn render_report(result: &ProbeResult) -> String {
    let mut out = format!("{}\n", result.note);
    for d in &result.disks {
        out.push_str(&format!(
            "{}  {}  {} GiB{}{}  partitions: {}\n",
            sanitize_model(&d.disk.device),
            sanitize_model(&d.disk.model),
            d.disk.size_gib,
            if d.disk.removable { "  removable" } else { "" },
            match &d.disk.serial {
                Some(serial) => format!("  serial {}", sanitize_model(serial)),
                None => String::new(),
            },
            if d.disk.partitions.is_empty() {
                "none".to_string()
            } else {
                d.disk
                    .partitions
                    .iter()
                    .map(|p| sanitize_model(&p.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ));
        if d.offerable() {
            out.push_str("  verdict: offerable target (execution still gated)\n");
        } else {
            for r in &d.refusals {
                out.push_str(&format!("  refused: {}\n", r.describe()));
            }
        }
    }
    out
}

/// JSON probe report for `--probe-disks --json`. Hand-built
/// with the model module's string escaper; no new deps.
pub fn render_json(result: &ProbeResult) -> String {
    let esc = crate::model::json_str;
    let mut out = format!("{{\"note\":{},\"disks\":[", esc(&result.note));
    for (i, d) in result.disks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let refusals: Vec<String> = d.refusals.iter().map(|r| esc(&r.describe())).collect();
        out.push_str(&format!(
            "{{\"device\":{},\"model\":{},\"serial\":{},\"size_gib\":{},\"removable\":{},\"boot_medium\":{},\"offerable\":{},\"refusals\":[{}]}}",
            esc(&d.disk.device),
            esc(&d.disk.model),
            esc(d.disk.serial.as_deref().unwrap_or("")),
            d.disk.size_gib,
            d.disk.removable,
            d.disk.is_boot_medium,
            d.offerable(),
            refusals.join(","),
        ));
    }
    out.push_str("]}\n");
    out
}

/// One `/dev/disk/by-*` identity link: kind is "label",
/// "uuid", or "partlabel"; name is the link name (label or
/// UUID, `\xNN` escapes decoded); device is the basename it
/// points at (`sda1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityLink {
    pub kind: String,
    pub name: String,
    pub device: String,
}

/// Decode udev `\xNN` escapes in by-label names. Malformed
/// escapes stay literal; never panics on hostile names.
pub fn decode_udev_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && (bytes[i + 2] as char).is_ascii_hexdigit()
            && (bytes[i + 3] as char).is_ascii_hexdigit()
        {
            let hex = &name[i + 2..i + 4];
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Apply by-* identity links to probed partitions. Pure.
/// Labels prefer by-label over by-partlabel; unknown devices
/// are ignored. Duplicate links that *disagree* are
/// ambiguous evidence: the field is cleared rather than
/// letting directory order pick a winner (previously a
/// later by-label silently overwrote an earlier one, and a
/// conflicting UUID kept whichever came first). Hostile
/// link names (oversize, control characters, path
/// separators in a label/UUID) are ignored as identities.
pub fn apply_identity_links(disks: &mut [ProbedDisk], links: &[IdentityLink]) {
    use std::collections::HashMap;
    // (device, kind) -> Some(value), or None once conflicting.
    let mut resolved: HashMap<(&str, &str), Option<String>> = HashMap::new();
    for link in links {
        if !valid_block_name(&link.device)
            || link.name.is_empty()
            || link.name.len() > 256
            || !matches!(link.kind.as_str(), "uuid" | "label" | "partlabel")
        {
            continue;
        }
        let value = if link.kind == "uuid" {
            link.name.clone()
        } else {
            decode_udev_name(&link.name)
        };
        if value.is_empty()
            || value.len() > 256
            || value.chars().any(|c| c.is_control() || c == '/')
            || (link.kind == "uuid" && value.chars().any(|c| c.is_whitespace()))
        {
            continue;
        }
        match resolved.get_mut(&(link.device.as_str(), link.kind.as_str())) {
            None => {
                resolved.insert((link.device.as_str(), link.kind.as_str()), Some(value));
            }
            Some(slot) => {
                if slot.as_deref() != Some(value.as_str()) {
                    *slot = None; // conflicting evidence
                }
            }
        }
    }
    for disk in disks.iter_mut() {
        for part in disk.disk.partitions.iter_mut() {
            let Some(device) = part.name.strip_prefix("/dev/") else {
                continue;
            };
            if !valid_block_name(device) {
                continue;
            }
            match resolved.get(&(device, "uuid")) {
                Some(Some(uuid)) if part.uuid.is_empty() => part.uuid = uuid.clone(),
                Some(None) => part.uuid.clear(),
                _ => {}
            }
            match resolved.get(&(device, "label")) {
                Some(Some(label)) => part.label = label.clone(),
                // Conflicting by-label evidence: clear, and do
                // not let by-partlabel launder a label back in.
                Some(None) => part.label.clear(),
                None => {
                    if part.label.is_empty() {
                        if let Some(Some(label)) = resolved.get(&(device, "partlabel")) {
                            part.label = label.clone();
                        }
                    }
                }
            }
        }
    }
}

/// Filesystem magic detection over a read-only header
/// buffer (blkid-style signatures). Returns `None` for
/// truncated/unknown buffers — never guesses. Offsets:
/// ext2/3/4 magic 0xEF53 at 1080, btrfs at 65600, XFS at 0,
/// NTFS OEM at 3, FAT32 at 82, FAT12/16 at 54, LUKS at 0,
/// swap signature at 4086, ISO9660 CD001 at 32769.
///
/// Each signature is corroborated by a second structural
/// field (boot signature, superblock counts, version), and
/// a buffer matching two different filesystems — the
/// classic stale-magic-after-reformat case — is ambiguous
/// and returns `None` instead of letting check order pick
/// a winner a manual install might trust as an ESP/root.
pub fn detect_fs_magic(buf: &[u8]) -> Option<&'static str> {
    let has = |off: usize, magic: &[u8]| {
        buf.len() >= off + magic.len() && &buf[off..off + magic.len()] == magic
    };
    let u16be = |off: usize| -> u16 {
        buf.get(off..off + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .unwrap_or(0)
    };
    let u32le = |off: usize| -> u32 {
        buf.get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0)
    };
    let u32be = |off: usize| -> u32 {
        buf.get(off..off + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0)
    };
    let u64le = |off: usize| -> u64 {
        buf.get(off..off + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .unwrap_or(0)
    };
    let u64be = |off: usize| -> u64 {
        buf.get(off..off + 8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .unwrap_or(0)
    };
    let boot_sig = has(510, &[0x55, 0xaa]);
    let mut found: Vec<&'static str> = Vec::new();
    // LUKS version (BE u16 at 6) is 1 or 2.
    if has(0, b"LUKS\xba\xbe") && matches!(u16be(6), 1 | 2) {
        found.push("crypto_LUKS");
    }
    // XFS: block size (BE u32 at 4) is a power of two in
    // 512..=65536 and the block count (BE u64 at 8) nonzero.
    if has(0, b"XFSB") {
        let blocksize = u32be(4);
        if (512..=65536).contains(&blocksize) && blocksize.is_power_of_two() && u64be(8) > 0 {
            found.push("xfs");
        }
    }
    if has(3, b"NTFS    ") && boot_sig {
        found.push("ntfs");
    }
    // Btrfs: superblock bytenr (LE u64 at 65536+56) points
    // at itself and total_bytes (at +112) is nonzero.
    if has(65600, b"_BHRfS_M") && u64le(65536 + 56) == 65536 && u64le(65536 + 112) > 0 {
        found.push("btrfs");
    }
    if has(1080, &[0x53, 0xef]) {
        // Superblock at 1024: inode count, block count and
        // log block size must be sane, not just the magic.
        let inodes = u32le(1024);
        let blocks = u32le(1028);
        let log_block_size = u32le(1048);
        if inodes > 0 && blocks > 0 && log_block_size <= 6 {
            // ext4 vs ext2/3 needs feature flags; report
            // ext4 only with the extents incompat feature
            // (0x40 at superblock+96), else honest ext2/3.
            if buf.len() >= 1080 + 100 && buf[1080 + 96] & 0x40 != 0 {
                found.push("ext4");
            } else {
                found.push("ext2/3");
            }
        }
    }
    if boot_sig && (has(82, b"FAT32   ") || has(54, b"FAT12   ") || has(54, b"FAT16   ")) {
        found.push("vfat");
    }
    if has(4086, b"SWAPSPACE2") || has(4086, b"SWAP-SPACE") {
        found.push("swap");
    }
    // ISO9660 primary volume descriptor: type 1, CD001,
    // version 1.
    if has(32769, b"CD001") && buf.get(32768) == Some(&1) && buf.get(32774) == Some(&1) {
        found.push("iso9660");
    }
    match found.as_slice() {
        [only] => Some(only),
        _ => None,
    }
}

/// Live enrichment (Linux): by-label/by-uuid/by-partlabel
/// links plus read-only header magic for partitions whose
/// fs is still unknown. Opening a device node read-only
/// can fail without privileges — that stays "unknown",
/// never an error and never a write.
fn enrich_partition_identities(disks: &mut [ProbedDisk]) {
    #[cfg(target_os = "linux")]
    {
        let mut links = Vec::new();
        for kind in ["label", "uuid", "partlabel"] {
            {
                for e in crate::capped_dir_entries(
                    std::path::Path::new(&format!("/dev/disk/by-{kind}")),
                    4096,
                ) {
                    if let Ok(target) = std::fs::read_link(e.path()) {
                        if let Some(device) =
                            target.file_name().map(|n| n.to_string_lossy().into_owned())
                        {
                            links.push(IdentityLink {
                                kind: kind.into(),
                                name: e.file_name().to_string_lossy().into_owned(),
                                device,
                            });
                        }
                    }
                }
            }
        }
        apply_identity_links(disks, &links);
        use std::io::Read;
        for disk in disks.iter_mut() {
            for part in disk.disk.partitions.iter_mut() {
                if part.fs != "unknown" {
                    continue;
                }
                let mut buf = vec![0u8; 70 * 1024];
                // O_NONBLOCK: a fifo planted at the device
                // path must not hang the probe (a real block
                // device ignores the flag for this read).
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(0o4000); // O_NONBLOCK (Linux)
                }
                if let Ok(mut f) = opts.open(&part.name) {
                    // Fill the buffer: a single short read
                    // (pipe/character device planted at the
                    // node, signal) must not hide the btrfs
                    // superblock at 64 KiB or truncate a
                    // signature into a false "unknown" that a
                    // later stale signature then fills.
                    let mut filled = 0;
                    while filled < buf.len() {
                        match f.read(&mut buf[filled..]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(_) => break,
                        }
                    }
                    if let Some(fs) = detect_fs_magic(&buf[..filled]) {
                        part.fs = fs.into();
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = disks;
    }
}

/// Wire probe verdicts into wizard state. Pure given inputs:
/// probed disks replace demo disks only when the probe found
/// at least one disk; otherwise labelled demo data stays and
/// the reason is surfaced, never silent fiction. Selected
/// disk defaults to the first offerable disk. Requirements
/// and hardware notes replace demo verdicts when supplied.
pub fn apply_probe_to_state(
    state: &mut crate::model::InstallerState,
    mut result: ProbeResult,
    requirements: Option<(crate::model::Requirements, Vec<String>)>,
    hardware_note: Option<String>,
) {
    let mut notes = Vec::new();
    if result.disks.is_empty() {
        state.data_source = format!("demo data (probe unavailable: {})", result.note);
    } else {
        let offerable = result.disks.iter().filter(|d| d.offerable()).count();
        // Offerable targets first (largest first), refused
        // after: a live system can expose a dozen loop/dm
        // devices that must not bury the real targets.
        let mut disks = result.disks;
        disks.sort_by(|a, b| {
            b.offerable()
                .cmp(&a.offerable())
                .then(b.disk.size_gib.cmp(&a.disk.size_gib))
        });
        state.disk = disks.iter().position(|d| d.offerable()).unwrap_or(0);
        result.disks = disks;
        state.disks = result.disks.into_iter().map(|d| d.disk).collect();
        state.manual_root = None;
        state.manual_esp = None;
        state.data_source =
            format!("probed from this machine (read-only; {offerable} offerable target(s))");
        if offerable == 0 {
            notes.push(
                "no offerable install target found; every probed disk is refused (see Partitions)"
                    .into(),
            );
        }
    }
    if !result.note.is_empty() {
        notes.push(result.note);
    }
    if let Some((req, req_notes)) = requirements {
        state.requirements = req;
        notes.extend(req_notes);
    }
    if let Some(hw) = hardware_note {
        notes.push(hw);
    }
    state.probe_notes = notes;
}

/// Live wizard state: demo-shaped defaults (user fields are
/// still the labelled demo seed; execution is dry-run only)
/// with disks/requirements/hardware replaced by read-only
/// probes where available.
pub fn probed_state() -> crate::model::InstallerState {
    let mut state = crate::model::InstallerState::demo();
    let hw = crate::hardware::probe_hardware();
    let hw_note = format!(
        "hardware: {}; firmware: {}",
        hw.note,
        crate::hardware::firmware_verdict(&hw.firmware)
    );
    apply_probe_to_state(
        &mut state,
        probe_live_system(),
        Some(probe_requirements()),
        Some(hw_note),
    );
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(name: &str, gib: u64, removable: bool, parts: &[&str]) -> BlockFacts {
        BlockFacts {
            name: name.into(),
            size_sectors: gib * 1024 * 1024 * 2,
            removable,
            model: format!("Model {name}"),
            serial: None,
            partitions: parts.iter().map(|s| s.to_string()).collect(),
            partition_sizes: parts
                .iter()
                .map(|s| (s.to_string(), gib * 1024 * 1024))
                .collect(),
        }
    }

    #[test]
    fn mounts_unescape_octal_and_skip_garbage() {
        let mounts = parse_mounts(
            "/dev/sda1 / ext4 rw 0 0\n\
             /dev/sdb1 /media/My\\040USB vfat rw 0 0\n\
             garbage line\n\
             proc /proc proc rw 0 0\n\
             /dev/sda1 / ext4 rw 0 0\n",
        );
        // The truncated `garbage line` is kept as unknown
        // evidence, not silently dropped (see parse_mounts).
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[1].target, "/media/My USB");
    }

    const OVERFLOW_SOURCE: &str = "/dev/crabby/mount-table-overflow";

    #[test]
    fn mounts_caps_fail_closed_with_sentinel() {
        let f = vec![facts("sda", 256, false, &["sda1"])];
        // Distinct-mount cap: truncation must not silently
        // drop later evidence; a sentinel refuses every disk.
        let mut text = String::new();
        for i in 0..9000 {
            text.push_str(&format!("tmpfs /mnt/m{i} tmpfs rw 0 0\n"));
        }
        let mounts = parse_mounts(&text);
        assert!(mounts.len() <= 8193, "len {}", mounts.len());
        assert!(mounts.iter().any(|m| m.source == OVERFLOW_SOURCE));
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        // Line cap even when lines are duplicates.
        let mut text = "tmpfs /run tmpfs rw 0 0\n".repeat(20_000);
        text.push_str("/dev/sda1 / ext4 rw 0 0\n");
        let mounts = parse_mounts(&text);
        assert!(mounts.iter().any(|m| m.source == OVERFLOW_SOURCE));
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        // Overlong source/target fields are bounded and
        // fail closed, never truncated into a clean identity.
        for text in [
            format!("/dev/{} / ext4 rw 0 0\n", "a".repeat(5000)),
            format!("tmpfs /{} tmpfs rw 0 0\n", "a".repeat(5000)),
        ] {
            let mounts = parse_mounts(&text);
            assert!(mounts
                .iter()
                .all(|m| m.source.len() <= 4096 && m.target.len() <= 4096));
            assert!(mounts.iter().any(|m| m.source == OVERFLOW_SOURCE));
            assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        }
        // Oversize table text: sentinel only, no huge alloc.
        let text = "tmpfs /run tmpfs rw 0 0\n".repeat(200_000);
        assert!(text.len() > 4 * 1024 * 1024);
        let mounts = parse_mounts(&text);
        assert!(mounts.len() <= 8193, "len {}", mounts.len());
        assert!(mounts.iter().any(|m| m.source == OVERFLOW_SOURCE));
    }

    #[test]
    fn mounts_escaped_or_malformed_overlay_fails_closed() {
        let f = vec![facts("sda", 256, false, &["sda1"])];
        // Escaped fstype spelling must decode to overlay so
        // the classifier's overlay-root refusal applies.
        let mounts = parse_mounts("overlay / over\\154ay rw 0 0\n");
        assert_eq!(mounts[0].fstype, "overlay");
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        // Malformed/truncated overlay evidence on a critical
        // target must not be laundered into an offerable disk.
        for text in [
            "overlay / garbage! rw 0 0\n",
            "overlay /\n",
            "overlay / overlay\\001 rw 0 0\n",
        ] {
            let mounts = parse_mounts(text);
            assert!(
                mounts.iter().any(|m| m.source == OVERFLOW_SOURCE),
                "{text:?} -> {mounts:?}"
            );
            assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        }
        // NUL/control escapes are never legitimate paths.
        let mounts = parse_mounts("tmpfs /mnt/\\000x tmpfs rw 0 0\n");
        assert!(mounts.iter().any(|m| m.source == OVERFLOW_SOURCE));
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
    }

    #[test]
    fn mounts_duplicate_and_truncated_evidence_stays_refused() {
        let f = vec![facts("sda", 256, false, &["sda1"])];
        // Duplicate mountpoint shadowing does not clear the
        // device mount underneath.
        let mounts = parse_mounts("/dev/sda1 / ext4 rw 0 0\ntmpfs / tmpfs rw 0 0\n");
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        // Truncated final line without newline is kept.
        let mounts = parse_mounts("/dev/sda1 /");
        assert_eq!(mounts.len(), 1);
        assert!(classify(&f, &mounts).iter().all(|d| !d.offerable()));
        // Escaped-spelling duplicates collapse after decoding.
        let mounts = parse_mounts("/dev/sda\\061 / ext4 rw 0 0\n/dev/sda1 / ext4 rw 0 0\n");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].source, "/dev/sda1");
    }

    #[test]
    fn partitions_parse_skips_header_and_truncation() {
        let rows = parse_partitions(
            "major minor  #blocks  name\n\n   8        0  500107608 sda\n   8        1    1048576 sda1\n   8        2  truncated",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "sda");
        // Conflicting duplicate sizes omit the name entirely;
        // agreeing duplicates collapse; traversal names drop.
        let rows = parse_partitions(
            "8 0 100 sda\n8 0 200 sda\n8 16 50 sdb\n8 16 50 sdb\n8 32 50 ../evil\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "sdb");
    }

    #[test]
    fn boot_medium_and_root_disk_are_refused() {
        let f = vec![
            facts("sda", 256, false, &["sda1", "sda2"]),
            facts("sdb", 32, true, &["sdb1"]),
            facts("nvme0n1", 512, false, &["nvme0n1p1"]),
        ];
        let mounts = parse_mounts(
            "/dev/sda2 / ext4 rw 0 0\n\
             /dev/sdb1 /run/live/medium iso9660 ro 0 0\n",
        );
        let disks = classify(&f, &mounts);
        assert!(disks[0].refusals.contains(&TargetRefusal::HostsRunningRoot));
        assert!(disks[1].refusals.contains(&TargetRefusal::BootMedium));
        assert!(disks[1].disk.is_boot_medium);
        assert!(disks[2].offerable(), "unmounted nvme is offerable");
        assert_eq!(disks[2].disk.size_gib, 512);
    }

    #[test]
    fn virtual_and_unknown_size_refused() {
        let mut loop0 = facts("loop0", 4, false, &[]);
        loop0.size_sectors = 0;
        let disks = classify(&[loop0, facts("dm-0", 100, false, &[])], &[]);
        assert!(disks[0].refusals.contains(&TargetRefusal::VirtualDevice));
        assert!(disks[0].refusals.contains(&TargetRefusal::UnknownSize));
        assert!(!disks[1].offerable());
    }

    #[test]
    fn oversized_disk_size_refuses_instead_of_wrapping() {
        // 2^32 GiB + 512 GiB must not wrap to a 512 GiB
        // offerable disk sealing the wrong identity.
        let mut huge = facts("sda", 512, false, &["sda1"]);
        huge.size_sectors = (u64::from(u32::MAX) + 1 + 512) * 1024 * 1024 * 2;
        huge.partition_sizes = vec![("sda1".into(), huge.size_sectors)];
        let disks = classify(&[huge], &[]);
        assert!(!disks[0].offerable());
        assert!(disks[0].refusals.contains(&TargetRefusal::UnknownSize));
        assert_eq!(disks[0].disk.size_gib, u32::MAX);
        assert_eq!(disks[0].disk.partitions[0].size_gib, u32::MAX);
    }

    #[test]
    fn mounted_partition_refuses_whole_disk() {
        let f = vec![facts("vda", 64, false, &["vda1", "vda2"])];
        let mounts = parse_mounts("/dev/vda2 /mnt/data ext4 rw 0 0\n");
        let disks = classify(&f, &mounts);
        assert!(!disks[0].offerable());
        assert!(matches!(
            disks[0].refusals[0],
            TargetRefusal::HasMountedPartitions(_)
        ));
    }

    #[test]
    fn parent_disk_ambiguous_returns_none() {
        // "sda1" could belong to disk "sda" (suffix 1) — and a
        // hypothetical disk literally named "sda1" is itself a
        // disk, not a partition; parent lookup must not guess
        // when two disks both match by suffix rules.
        assert_eq!(
            parent_disk("nvme0n1p2", &["nvme0n1", "sda"]),
            Some("nvme0n1")
        );
        assert_eq!(parent_disk("sda1", &["sda", "sdb"]), Some("sda"));
        assert_eq!(parent_disk("mmcblk0p1", &["mmcblk0"]), Some("mmcblk0"));
        assert_eq!(parent_disk("sda", &["sda"]), None);
        assert_eq!(parent_disk("weird", &["sda"]), None);
    }

    #[test]
    fn non_device_mount_sources_are_ignored() {
        let f = vec![facts("sda", 128, false, &["sda1"])];
        let mounts = parse_mounts("tmpfs /run tmpfs rw 0 0\nproc /proc proc rw 0 0\n");
        let disks = classify(&f, &mounts);
        assert!(disks[0].offerable());
    }

    #[test]
    fn unresolved_device_mounts_refuse_every_disk() {
        // LVM/crypt root, by-uuid root, UUID= root, an overlay
        // root and a loop-mounted live medium all hide the
        // physical owner: no candidate may look offerable.
        let f = vec![
            facts("sda", 256, false, &["sda1", "sda2"]),
            facts("nvme0n1", 512, false, &["nvme0n1p1"]),
            facts("loop0", 4, false, &[]),
        ];
        for text in [
            "/dev/mapper/vg-root / ext4 rw 0 0\n",
            "/dev/disk/by-uuid/1234 / ext4 rw 0 0\n",
            "UUID=abc / ext4 rw 0 0\n",
            "overlay / overlay rw 0 0\n",
            "/dev/loop0 /run/live/rootfs/filesystem.squashfs squashfs ro 0 0\n",
            "/dev/dm-0 /home ext4 rw 0 0\n",
            "/dev/sdz1 /mnt/data ext4 rw 0 0\n",
        ] {
            let disks = classify(&f, &parse_mounts(text));
            assert!(
                disks.iter().all(|d| !d.offerable()),
                "{text:?} left a disk offerable: {disks:?}"
            );
        }
        // The truncated root line still names its disk.
        let disks = classify(&f, &parse_mounts("/dev/sda1 /\n"));
        assert!(disks[0].refusals.contains(&TargetRefusal::HostsRunningRoot));
    }

    #[test]
    fn duplicate_and_conflicting_identity_refused() {
        // Duplicate disk name: the clean copy must not win.
        let disks = classify(
            &[
                facts("sda", 256, false, &["sda1"]),
                facts("sda", 256, false, &["sda1"]),
            ],
            &[],
        );
        assert!(disks.iter().all(|d| !d.offerable()));
        // Duplicate serial across two disks.
        let mut a = facts("sda", 256, false, &["sda1"]);
        a.serial = Some("SAME123".into());
        let mut b = facts("sdb", 256, false, &["sdb1"]);
        b.serial = Some(" SAME123 ".into());
        let disks = classify(&[a, b], &[]);
        assert!(disks.iter().all(|d| !d.offerable()));
        // Partition claimed by two disks / not a child /
        // traversal name / partition larger than its disk.
        let disks = classify(
            &[
                facts("sda", 256, false, &["sda1"]),
                facts("sdb", 256, false, &["sda1"]),
            ],
            &[],
        );
        assert!(disks.iter().all(|d| !d.offerable()));
        let mut evil = facts("sda", 256, false, &["../../dev/sdb"]);
        evil.partition_sizes = vec![];
        let disks = classify(&[evil], &[]);
        assert!(!disks[0].offerable());
        assert!(disks[0].disk.partitions.is_empty());
        let mut big = facts("sda", 16, false, &["sda1"]);
        big.partition_sizes = vec![("sda1".into(), big.size_sectors * 2)];
        assert!(!classify(&[big], &[])[0].offerable());
        // Conflicting fstypes for one partition: fs unknown.
        let mounts =
            parse_mounts("/dev/sda1 /mnt/a ext4 rw 0 0\n/dev/sda1 /mnt/b crypto_LUKS rw 0 0\n");
        let disks = classify(&[facts("sda", 256, false, &["sda1"])], &mounts);
        assert_eq!(disks[0].disk.partitions[0].fs, "unknown");
    }

    #[test]
    fn active_swap_refuses_its_disk() {
        let swaps = parse_swaps(
            "Filename\tType\tSize\tUsed\tPriority\n/dev/sda2 partition 1024 0 -2\n/swapfile file 1024 0 -3\n",
        );
        assert_eq!(swaps.len(), 2);
        let mounts = parse_mounts("/dev/sda1 / ext4 rw 0 0\n");
        let extra = swap_mounts(&swaps, &mounts);
        assert_eq!(extra[0].source, "/dev/sda2");
        // Swapfile under / is attributed to the root source.
        assert_eq!(extra[1].source, "/dev/sda1");
        let f = vec![
            facts("sda", 256, false, &["sda1", "sda2"]),
            facts("sdb", 256, false, &["sdb1"]),
        ];
        let disks = classify(&f, &extra);
        assert!(!disks[0].offerable(), "swap disk refused");
        assert!(disks[1].offerable());
        // Unattributable swapfile refuses everything.
        let extra = swap_mounts(&[("/swapfile".into(), "file".into())], &[]);
        let disks = classify(&f, &extra);
        assert!(disks.iter().all(|d| !d.offerable()));
    }

    #[test]
    fn report_and_json_render_refusals() {
        let f = vec![facts("sdb", 32, true, &["sdb1"])];
        let mounts = parse_mounts("/dev/sdb1 /run/live/medium iso9660 ro 0 0\n");
        let result = ProbeResult {
            disks: classify(&f, &mounts),
            note: "test".into(),
        };
        assert!(render_report(&result).contains("live boot medium"));
        let json = render_json(&result);
        assert!(json.contains("\"boot_medium\":true"));
        assert!(json.contains("\"offerable\":false"));
    }
    #[test]
    fn apply_probe_wires_disks_refusals_and_selection() {
        let mounts = parse_mounts("/dev/sdb1 /run/live/medium iso9660 ro 0 0\n");
        let disks = classify(
            &[
                facts("sdb", 32, true, &["sdb1"]),
                facts("nvme0n1", 512, false, &["nvme0n1p1"]),
                facts("loop0", 4, false, &[]),
            ],
            &mounts,
        );
        let mut state = crate::model::InstallerState::demo();
        apply_probe_to_state(
            &mut state,
            ProbeResult {
                disks,
                note: "fixture".into(),
            },
            None,
            Some("hardware: fixture".into()),
        );
        assert!(state.data_source.contains("probed from this machine"));
        assert_eq!(state.selected_disk().unwrap().device, "/dev/nvme0n1");
        assert_eq!(state.disks[0].device, "/dev/nvme0n1");
        let boot = state
            .disks
            .iter()
            .position(|d| d.device == "/dev/sdb")
            .unwrap();
        assert!(state.disks[boot]
            .refusal
            .as_deref()
            .unwrap()
            .contains("boot medium"));
        let virt = state
            .disks
            .iter()
            .position(|d| d.device == "/dev/loop0")
            .unwrap();
        assert!(state.disks[virt].refusal.is_some());
        // Refused selection blocks the Partitions step.
        state.disk = boot;
        let errs = state.step_errors(crate::model::Step::Partitions);
        assert!(
            errs.iter().any(|e| e.contains("live boot medium")),
            "{errs:?}"
        );
        state.disk = virt;
        let errs = state.step_errors(crate::model::Step::Partitions);
        assert!(
            errs.iter().any(|e| e.contains("refused as target")),
            "{errs:?}"
        );
        assert!(state.probe_notes.iter().any(|n| n.contains("hardware")));
    }

    #[test]
    fn apply_probe_empty_keeps_labelled_demo() {
        let mut state = crate::model::InstallerState::demo();
        apply_probe_to_state(
            &mut state,
            ProbeResult {
                disks: Vec::new(),
                note: "no /sys/block".into(),
            },
            None,
            None,
        );
        assert!(state.data_source.contains("demo data"));
        assert!(state.data_source.contains("no /sys/block"));
        assert_eq!(state.disks.len(), 3);
    }

    #[test]
    fn partition_size_and_mounted_fs_come_from_probe() {
        let mounts = parse_mounts("/dev/sda1 / ext4 rw 0 0\n");
        let disks = classify(&[facts("sda", 256, false, &["sda1", "sda2"])], &mounts);
        let parts = &disks[0].disk.partitions;
        assert_eq!(parts[0].fs, "ext4");
        assert!(parts[0].size_gib > 0);
        assert_eq!(parts[1].fs, "unknown");
        assert!(parts[1].uuid.is_empty());
    }

    #[test]
    fn esp_512mib_keeps_mib_precision() {
        let mut f = facts("nvme0n1", 512, false, &["nvme0n1p1", "nvme0n1p2"]);
        // 512 MiB ESP = 512 * 2048 sectors; 100 GiB root.
        f.partition_sizes = vec![
            ("nvme0n1p1".into(), 512 * 2048),
            ("nvme0n1p2".into(), 100 * 1024 * 2048),
        ];
        let disks = classify(&[f], &[]);
        let esp = &disks[0].disk.partitions[0];
        assert_eq!(esp.size_mib, 512);
        assert_eq!(esp.size_gib, 0, "GiB floor is display-only");
        assert_eq!(esp.effective_size_mib(), 512);
    }

    #[test]
    fn identity_links_fill_label_uuid_and_decode_escapes() {
        let mut disks = classify(&[facts("sda", 256, false, &["sda1"])], &[]);
        apply_identity_links(
            &mut disks,
            &[
                IdentityLink {
                    kind: "partlabel".into(),
                    name: "EFI\\x20System".into(),
                    device: "sda1".into(),
                },
                IdentityLink {
                    kind: "label".into(),
                    name: "CRABBY\\x20ROOT".into(),
                    device: "sda1".into(),
                },
                IdentityLink {
                    kind: "uuid".into(),
                    name: "1234-ABCD".into(),
                    device: "sda1".into(),
                },
                IdentityLink {
                    kind: "uuid".into(),
                    name: "second-ignored".into(),
                    device: "sda1".into(),
                },
                IdentityLink {
                    kind: "label".into(),
                    name: "ghost".into(),
                    device: "sdz9".into(),
                },
            ],
        );
        let part = &disks[0].disk.partitions[0];
        assert_eq!(part.label, "CRABBY ROOT");
        // Two different UUIDs for one partition are
        // conflicting evidence: cleared, not first-wins.
        assert_eq!(part.uuid, "");
        assert_eq!(decode_udev_name("bad\\xZZ\\"), "bad\\xZZ\\");
    }

    #[test]
    fn fs_magic_fixtures_and_truncation() {
        let mut ext4 = vec![0u8; 2048];
        ext4[1024..1028].copy_from_slice(&1000u32.to_le_bytes());
        ext4[1028..1032].copy_from_slice(&100000u32.to_le_bytes());
        ext4[1080] = 0x53;
        ext4[1081] = 0xef;
        ext4[1080 + 96] = 0x40;
        assert_eq!(detect_fs_magic(&ext4), Some("ext4"));
        let mut ext2 = vec![0u8; 2048];
        ext2[1024..1028].copy_from_slice(&1000u32.to_le_bytes());
        ext2[1028..1032].copy_from_slice(&100000u32.to_le_bytes());
        ext2[1080] = 0x53;
        ext2[1081] = 0xef;
        assert_eq!(detect_fs_magic(&ext2), Some("ext2/3"));
        let mut fat = vec![0u8; 512];
        fat[82..90].copy_from_slice(b"FAT32   ");
        fat[510] = 0x55;
        fat[511] = 0xaa;
        assert_eq!(detect_fs_magic(&fat), Some("vfat"));
        let mut ntfs = vec![0u8; 512];
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        ntfs[510] = 0x55;
        ntfs[511] = 0xaa;
        assert_eq!(detect_fs_magic(&ntfs), Some("ntfs"));
        let mut luks = vec![0u8; 512];
        luks[0..6].copy_from_slice(b"LUKS\xba\xbe");
        luks[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(detect_fs_magic(&luks), Some("crypto_LUKS"));
        let mut swap = vec![0u8; 8192];
        swap[4086..4096].copy_from_slice(b"SWAPSPACE2");
        assert_eq!(detect_fs_magic(&swap), Some("swap"));
        let mut iso = vec![0u8; 40000];
        iso[32768] = 1;
        iso[32769..32774].copy_from_slice(b"CD001");
        iso[32774] = 1;
        assert_eq!(detect_fs_magic(&iso), Some("iso9660"));
        // Uncorroborated / stale signatures are not facts:
        // FAT string without boot signature, ext magic with
        // zeroed superblock counts, and a buffer matching
        // two filesystems (stale magic after reformat).
        let mut bare_fat = vec![0u8; 512];
        bare_fat[82..90].copy_from_slice(b"FAT32   ");
        assert_eq!(detect_fs_magic(&bare_fat), None);
        let mut bare_ext = vec![0u8; 2048];
        bare_ext[1080] = 0x53;
        bare_ext[1081] = 0xef;
        assert_eq!(detect_fs_magic(&bare_ext), None);
        let mut both = ext4.clone();
        both[82..90].copy_from_slice(b"FAT32   ");
        both[510] = 0x55;
        both[511] = 0xaa;
        assert_eq!(detect_fs_magic(&both), None);
        assert_eq!(detect_fs_magic(&[]), None);
        assert_eq!(detect_fs_magic(&[0u8; 100]), None);
        assert_eq!(detect_fs_magic(&ext4[..1081]), None);
    }

    /// Fixture sysfs block dir: `<root>/device/{serial,wwid}`
    /// written only when the corresponding value is `Some`.
    fn serial_fixture(tag: &str, serial: Option<&[u8]>, wwid: Option<&[u8]>) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("crabby-serial-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let device = root.join("device");
        std::fs::create_dir_all(&device).unwrap();
        if let Some(bytes) = serial {
            std::fs::write(device.join("serial"), bytes).unwrap();
        }
        if let Some(bytes) = wwid {
            std::fs::write(device.join("wwid"), bytes).unwrap();
        }
        root
    }

    #[test]
    fn normalize_serial_collapses_and_rejects() {
        assert_eq!(
            normalize_serial("  WD-WCC4N1234567 \n").as_deref(),
            Some("WD-WCC4N1234567")
        );
        assert_eq!(
            normalize_serial("t10.ATA     MODEL    SERIAL\n").as_deref(),
            Some("t10.ATA MODEL SERIAL")
        );
        assert_eq!(
            normalize_serial("\tnaa.5000c500a1b2c3d4\r\n").as_deref(),
            Some("naa.5000c500a1b2c3d4")
        );
        assert_eq!(normalize_serial("a\t\tb  c").as_deref(), Some("a b c"));
        // Exactly 64 printable chars is the sealed maximum.
        assert_eq!(normalize_serial(&"A".repeat(64)).unwrap().len(), 64);
        assert_eq!(normalize_serial(&"A".repeat(65)), None);
        assert_eq!(normalize_serial(""), None);
        assert_eq!(normalize_serial("  \t\n "), None);
        assert_eq!(normalize_serial("ABC\u{1}DEF"), None, "control char");
        assert_eq!(normalize_serial("ABC\u{7f}DEF"), None, "DEL");
        assert_eq!(normalize_serial("ABCéDEF"), None, "non-ASCII");
    }

    #[test]
    fn serial_read_prefers_serial_then_wwid() {
        // Both present: serial wins, padding normalised.
        let root = serial_fixture(
            "both",
            Some(b"  S3Z9NB0K123456 \n"),
            Some(b"naa.5000c500a1b2c3d4\n"),
        );
        assert_eq!(read_disk_serial(&root).as_deref(), Some("S3Z9NB0K123456"));
        let _ = std::fs::remove_dir_all(&root);

        // Serial absent: wwid fallback (NVMe/SCSI shape).
        let root = serial_fixture("wwid", None, Some(b"naa.5000c500a1b2c3d4\n"));
        assert_eq!(
            read_disk_serial(&root).as_deref(),
            Some("naa.5000c500a1b2c3d4")
        );
        let _ = std::fs::remove_dir_all(&root);

        // Whitespace-padded ATA wwid collapses cleanly.
        let root = serial_fixture("ata", None, Some(b"t10.ATA     MODEL    SERIAL\n"));
        assert_eq!(
            read_disk_serial(&root).as_deref(),
            Some("t10.ATA MODEL SERIAL")
        );
        let _ = std::fs::remove_dir_all(&root);

        // Neither present: honestly None, never invented.
        let root = serial_fixture("absent", None, None);
        assert_eq!(read_disk_serial(&root), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn serial_read_rejects_unusable_values() {
        // Empty serial file falls through to a usable wwid;
        // empty both is None.
        let root = serial_fixture("empty-serial", Some(b""), Some(b"naa.5000c500a1b2c3d4\n"));
        assert_eq!(
            read_disk_serial(&root).as_deref(),
            Some("naa.5000c500a1b2c3d4")
        );
        let _ = std::fs::remove_dir_all(&root);
        let root = serial_fixture("empty-both", Some(b"\n"), Some(b"  \n"));
        assert_eq!(read_disk_serial(&root), None);
        let _ = std::fs::remove_dir_all(&root);

        // Oversize (>256-byte cap) is refused whole, not
        // truncated into a plausible identity; a usable
        // wwid still rescues the identity.
        let big = vec![b'A'; 257];
        let root = serial_fixture("oversize", Some(&big), None);
        assert_eq!(read_disk_serial(&root), None);
        let _ = std::fs::remove_dir_all(&root);
        let root = serial_fixture("oversize-wwid", Some(&big), Some(b"naa.5000c500a1b2c3d4\n"));
        assert_eq!(
            read_disk_serial(&root).as_deref(),
            Some("naa.5000c500a1b2c3d4")
        );
        let _ = std::fs::remove_dir_all(&root);

        // Control characters, non-ASCII and non-UTF-8 bytes
        // are all unusable identities.
        for (tag, bytes) in [
            ("ctrl", &b"ABC\x01DEF\n"[..]),
            ("nonascii", "ABCéDEF\n".as_bytes()),
            ("nonutf8", &b"ABC\xffDEF\n"[..]),
            (
                "toolong",
                &b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"[..],
            ),
        ] {
            let root = serial_fixture(tag, Some(bytes), None);
            assert_eq!(read_disk_serial(&root), None, "{tag}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn serial_read_fifo_refused_symlink_followed() {
        // A fifo planted at device/serial must refuse (never
        // block) and fall through to wwid, matching the
        // other bounded sysfs attribute reads.
        let root = serial_fixture("fifo", None, Some(b"naa.5000c500a1b2c3d4\n"));
        assert!(std::process::Command::new("mkfifo")
            .arg(root.join("device/serial"))
            .status()
            .unwrap()
            .success());
        assert_eq!(
            read_disk_serial(&root).as_deref(),
            Some("naa.5000c500a1b2c3d4")
        );
        let _ = std::fs::remove_dir_all(&root);

        // A symlink to a regular file is followed, as with
        // the existing probe reads (sysfs `device` is itself
        // a symlink).
        let root = serial_fixture("symlink", None, None);
        let target = root.join("real-serial");
        std::fs::write(&target, "SYMLINKED123\n").unwrap();
        std::os::unix::fs::symlink(&target, root.join("device/serial")).unwrap();
        assert_eq!(read_disk_serial(&root).as_deref(), Some("SYMLINKED123"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn classify_carries_serial_into_disk() {
        let mut with = facts("nvme0n1", 512, false, &["nvme0n1p1"]);
        with.serial = Some("  S3Z9NB0K123456 \n".into());
        let mut invalid = facts("sda", 256, false, &["sda1"]);
        invalid.serial = Some("bad\u{1}serial".into());
        let disks = classify(&[with, invalid, facts("sdb", 32, true, &[])], &[]);
        assert_eq!(disks[0].disk.serial.as_deref(), Some("S3Z9NB0K123456"));
        assert_eq!(disks[1].disk.serial, None, "unnormalisable is dropped");
        assert_eq!(disks[2].disk.serial, None, "absent stays absent");
    }

    #[test]
    fn proof45_probe_ascii_whitespace_and_canonical_numbers() {
        // NBSP in a mounts source shifts fields under
        // split_whitespace and hides the running root.
        let mounts = parse_mounts("/dev/sda1\u{a0}x / ext4 rw 0 0\n");
        assert!(
            mounts
                .iter()
                .any(|m| m.source == MOUNT_EVIDENCE_OVERFLOW_SOURCE),
            "{mounts:?}"
        );
        // Truncated / malformed swap evidence must fail
        // closed, never be dropped.
        for text in [
            "/dev/sda2\n",
            "/dev/sda2 bogus 1 0 -2\n",
            "/dev/sda2 partition extra\n",
        ] {
            let rows = parse_swaps(text);
            let synth = swap_mounts(&rows, &[]);
            assert!(
                synth
                    .iter()
                    .any(|m| m.source == "/dev/[unresolved-swapfile]"),
                "{text} {rows:?}"
            );
        }
        assert!(parse_partitions("+8 0 100 sda\n").is_empty());
        assert!(parse_partitions("08 0 100 sda\n").is_empty());
        assert_eq!(parse_memtotal_gib("MemTotal: +16777216 kB\n"), None);
        assert_eq!(parse_memtotal_gib("MemTotal: 016777216 kB\n"), None);
        assert_eq!(parse_memtotal_gib("MemTotal: 16777216\u{a0}kB\n"), None);
        assert_eq!(parse_memtotal_gib("MemTotal:16777216 kB\n"), None);
    }
}

/// Parse `MemTotal` from `/proc/meminfo` text into whole GiB
/// (rounded down: a 3.9 GiB machine must not pass a 4 GiB
/// gate by rounding). `None` when absent/unparseable.
pub fn parse_memtotal_gib(meminfo: &str) -> Option<u32> {
    let mut found: Option<u64> = None;
    // Kernel meminfo is LF, space-padded (proof166): CRLF,
    // tab separators, trailing/double-space-before-unit and
    // any duplicate MemTotal line are not kernel output.
    for line in meminfo.split('\n') {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if found.is_some() || !rest.starts_with(' ') || rest.contains('\t') {
                return None;
            }
            let rest = rest.trim_start_matches(' ');
            let (num, unit) = rest.split_once(' ')?;
            if unit != "kB" {
                return None;
            }
            found = Some(canonical_u64(num)?);
        }
    }
    // Saturate, never wrap: a wrapped small value could
    // pass (or fail) the RAM gate on fiction.
    found.map(|kib| u32::try_from(kib / 1024 / 1024).unwrap_or(u32::MAX))
}

/// Facts for real requirement checks, gathered read-only.
/// Every field is optional/honest: unknown stays unknown and
/// the corresponding check reports it instead of guessing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequirementFacts {
    pub ram_gib: Option<u32>,
    /// `Some(true)` UEFI, `Some(false)` BIOS, `None` unknown.
    pub uefi: Option<bool>,
    /// (name, operstate) for non-loopback interfaces.
    pub interfaces: Vec<(String, String)>,
    /// (type, online) power supplies; type e.g. "Mains"/"Battery".
    pub power_supplies: Vec<(String, Option<bool>)>,
    /// Largest offerable probed disk, GiB.
    pub largest_offerable_disk_gib: Option<u32>,
}

/// Build model [`crate::model::Requirements`] from probed
/// facts plus a note per unknown. Unknown RAM/disk fail the
/// hard gates (0), unknown network/power report as warnings,
/// matching the model's gate semantics.
pub fn requirements_from_facts(
    facts: &RequirementFacts,
) -> (crate::model::Requirements, Vec<String>) {
    let mut notes = Vec::new();
    if facts.ram_gib.is_none() {
        notes.push("RAM unknown: /proc/meminfo unreadable".into());
    }
    if facts.largest_offerable_disk_gib.is_none() {
        notes.push("no offerable probed disk; disk-space gate cannot pass on demo data".into());
    }
    if facts.uefi.is_none() {
        notes.push("firmware type unknown; assuming BIOS layout".into());
    }
    // One interface reported both up and not-up is
    // conflicting evidence for that interface, not a win
    // for "up"; distinct interfaces still count separately.
    let network = facts.interfaces.iter().any(|(name, state)| {
        state == "up" && !facts.interfaces.iter().any(|(n, s)| n == name && s != "up")
    });
    let mains: Vec<Option<bool>> = facts
        .power_supplies
        .iter()
        .filter(|(t, _)| t == "Mains")
        .map(|(_, online)| *online)
        .collect();
    // Conflicting mains evidence is not on-AC by any()-wins.
    let mains_conflict =
        mains.iter().any(|o| *o == Some(true)) && mains.iter().any(|o| *o == Some(false));
    if mains_conflict {
        notes.push("conflicting mains power evidence; power check is a warning".into());
    }
    let on_ac_power = if !mains_conflict && mains.iter().any(|o| *o == Some(true)) {
        true
    } else if mains_conflict {
        false
    } else {
        if mains.is_empty() {
            notes.push(
                "no mains power supply visible (desktop/VM?); power check is a warning".into(),
            );
        }
        // A machine with no battery and no visible mains is
        // almost certainly on AC (desktop/VM); a battery-only
        // view means discharging. Keep it a warning either way.
        !facts.power_supplies.iter().any(|(t, _)| t == "Battery")
    };
    (
        crate::model::Requirements {
            ram_gib: facts.ram_gib.unwrap_or(0),
            free_disk_gib: facts.largest_offerable_disk_gib.unwrap_or(0),
            uefi: facts.uefi.unwrap_or(false),
            network,
            on_ac_power,
        },
        notes,
    )
}

/// Read-only requirement probe (Linux): meminfo, EFI dir,
/// net operstate, power supplies, plus disk probe verdicts.
pub fn probe_requirements() -> (crate::model::Requirements, Vec<String>) {
    #[cfg(target_os = "linux")]
    {
        let mut facts = RequirementFacts {
            ram_gib: crate::read_bounded_text_capped(
                std::path::Path::new("/proc/meminfo"),
                262_144,
            )
            .ok()
            .and_then(|t| parse_memtotal_gib(&t)),
            uefi: Some(std::path::Path::new("/sys/firmware/efi").is_dir()),
            ..Default::default()
        };
        {
            for e in crate::capped_dir_entries(std::path::Path::new("/sys/class/net"), 4096) {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "lo" {
                    continue;
                }
                let state = crate::read_bounded_text_capped(
                    std::path::Path::new(&format!("/sys/class/net/{name}/operstate")),
                    4096,
                )
                .unwrap_or_default()
                .trim()
                .to_string();
                facts.interfaces.push((name, state));
            }
        }
        {
            for e in
                crate::capped_dir_entries(std::path::Path::new("/sys/class/power_supply"), 4096)
            {
                let name = e.file_name().to_string_lossy().into_owned();
                let base = format!("/sys/class/power_supply/{name}");
                let kind = crate::read_bounded_text_capped(
                    std::path::Path::new(&format!("{base}/type")),
                    4096,
                )
                .unwrap_or_default()
                .trim()
                .to_string();
                let online = crate::read_bounded_text_capped(
                    std::path::Path::new(&format!("{base}/online")),
                    4096,
                )
                .ok()
                .and_then(|s| match s.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                });
                if !kind.is_empty() {
                    facts.power_supplies.push((kind, online));
                }
            }
        }
        facts.largest_offerable_disk_gib = probe_live_system()
            .disks
            .iter()
            .filter(|d| d.offerable())
            .map(|d| d.disk.size_gib)
            .max();
        requirements_from_facts(&facts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        requirements_from_facts(&RequirementFacts::default())
    }
}

#[cfg(test)]
mod requirement_tests {
    use super::*;

    #[test]
    fn memtotal_rounds_down() {
        assert_eq!(
            parse_memtotal_gib("MemTotal:       16384000 kB\nMemFree: 1 kB\n"),
            Some(15)
        );
        assert_eq!(parse_memtotal_gib("nothing here"), None);
        assert_eq!(parse_memtotal_gib("MemTotal: junk kB"), None);
        // Huge values saturate instead of wrapping modulo
        // 2^32 GiB into a plausible-looking RAM size.
        assert_eq!(
            parse_memtotal_gib("MemTotal: 18446744073709551615 kB\n"),
            Some(u32::MAX)
        );
        // Wrong/missing unit and conflicting duplicates must
        // not pass the RAM gate on laundered evidence.
        assert_eq!(parse_memtotal_gib("MemTotal: 16 GB\n"), None);
        assert_eq!(parse_memtotal_gib("MemTotal: 16777216\n"), None);
        assert_eq!(
            parse_memtotal_gib("MemTotal: 67108864 kB\nMemTotal: 1048576 kB\n"),
            None
        );
    }

    #[test]
    fn unknown_facts_fail_hard_gates_honestly() {
        let (req, notes) = requirements_from_facts(&RequirementFacts::default());
        assert!(!req.hard_gates_ok());
        assert_eq!(notes.len(), 4); // RAM, disk, firmware, power
    }

    #[test]
    fn conflicting_interface_state_is_not_up() {
        let facts = RequirementFacts {
            ram_gib: Some(16),
            uefi: Some(true),
            interfaces: vec![
                ("wlan0".into(), "up".into()),
                ("wlan0".into(), "down".into()),
            ],
            power_supplies: vec![],
            largest_offerable_disk_gib: Some(512),
        };
        let (req, _) = requirements_from_facts(&facts);
        assert!(!req.network);
    }

    #[test]
    fn probed_facts_pass_and_battery_warns() {
        let facts = RequirementFacts {
            ram_gib: Some(16),
            uefi: Some(true),
            interfaces: vec![("wlan0".into(), "up".into())],
            power_supplies: vec![("Battery".into(), None)],
            largest_offerable_disk_gib: Some(512),
        };
        let (req, _) = requirements_from_facts(&facts);
        assert!(req.hard_gates_ok());
        assert!(req.network);
        assert!(!req.on_ac_power, "battery-only view = on battery");
    }
}

#[cfg(test)]
mod proof166_tests {
    use super::*;

    #[test]
    fn proof166_memtotal_exact_and_power_conflict_not_ac() {
        // Kernel meminfo is LF, space-padded, no trailing junk:
        // CRLF/tab/trailing-space spellings were repaired into
        // a RAM-gate pass, and a duplicate identical line is
        // not kernel output either.
        assert_eq!(
            parse_memtotal_gib("MemTotal:       16777216 kB\n"),
            Some(16)
        );
        for bad in [
            "MemTotal: 16777216 kB\r\n",
            "MemTotal:\t16777216 kB\n",
            "MemTotal: 16777216 kB \n",
            "MemTotal: 16777216  kB\n",
            "MemTotal: 16777216 kB\nMemTotal: 16777216 kB\n",
        ] {
            assert_eq!(parse_memtotal_gib(bad), None, "{bad:?}");
        }
        // Conflicting mains evidence (one online, one offline)
        // must not read as on-AC by any()-wins.
        let facts = RequirementFacts {
            ram_gib: Some(16),
            uefi: Some(true),
            interfaces: vec![("wlan0".into(), "up".into())],
            power_supplies: vec![
                ("Mains".into(), Some(true)),
                ("Mains".into(), Some(false)),
                ("Battery".into(), None),
            ],
            largest_offerable_disk_gib: Some(512),
        };
        let (req, _) = requirements_from_facts(&facts);
        assert!(!req.on_ac_power);
    }
}
