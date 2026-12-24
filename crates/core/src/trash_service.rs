//! Trash / Recycle Bin service depth over [`crate::trash`].
//!
//! The freedesktop module moves items in and out; this layer is
//! what a Trash *browser* and retention policy need:
//!
//! - deletion-date parsing (ISO 8601 with optional fraction and
//!   `Z`/`±HH:MM` offset, range- and leap-validated) and ages;
//! - enriched entries: recursive size / file count (symlinks are
//!   never followed, the walk is entry-bounded and says when it
//!   truncated), whether something now occupies the original
//!   location, and sorted/filtered listing;
//! - restore policies (fail / unique sibling / replace-file-only)
//!   and batch restore/delete with a per-item report — one bad
//!   item never silently aborts the rest;
//! - retention: a prune *plan* (age / total-size / item-count
//!   caps, oldest first, with the reason each item is in the
//!   plan) bound to a confirmation fingerprint, so execution
//!   only deletes exactly what was reviewed;
//! - health: orphaned payloads, orphaned `.trashinfo` files and
//!   malformed info files, plus a symlink-safe orphan purge;
//! - the freedesktop `directorysizes` cache (read/write);
//! - per-volume trash location (`.Trash/<uid>` under a sticky
//!   shared `.Trash`, else `.Trash-<uid>`, home trash when the
//!   file is on the home volume): mount-point resolution from
//!   the Linux mount table or a Unix device-boundary walk,
//!   with planted symlink/file/other-user candidates refused;
//! - multi-root aggregation for the browser: home plus every
//!   per-volume trash, merged listing/search/stats, actions
//!   routed by root+name so same-named items on two volumes
//!   never cross, one bad root reported without hiding others;
//! - Windows `$Recycle.Bin` `$I` metadata parsing (v1 fixed-path
//!   and v2 length-prefixed records: original size, FILETIME
//!   deletion time, UTF-16 original path) and a plain macOS
//!   `.Trash` scan. Parsing is read-only: CrabbyFiles never
//!   writes another OS's bin metadata, and the app still sends
//!   deletions through the OS on Windows/macOS.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::ops::{move_path, unique_destination, ConflictPolicy};
use crate::trash::{
    os_str_bytes, percent_decode_path, percent_encode_path, strip_os_suffix, Trash, TrashItem,
};

/// Default bound on entries visited while sizing one trashed
/// directory, so a hostile or huge tree cannot stall listing.
pub const TRASH_SIZE_MAX_ENTRIES: usize = 100_000;

// ---------------------------------------------------------------- dates

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm); exact for the full proleptic Gregorian range.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse a `.trashinfo` `DeletionDate` (or any ISO 8601 local
/// timestamp) to Unix seconds. Accepts
/// `YYYY-MM-DDTHH:MM:SS` with an optional `.fraction`, an
/// optional trailing `Z`, or a `±HH:MM` / `±HHMM` offset.
/// A space may replace `T`. Naive timestamps are local time —
/// what the freedesktop spec mandates and GNOME/KDE write, and
/// what [`crate::trash`] now writes — resolved through
/// [`crate::grouping::local_utc_offset_minutes`] at that instant
/// (one refinement pass across a DST boundary). Returns `None`
/// for anything malformed or out of range (month 13, Feb 30,
/// hour 24, leap second 60, …) instead of guessing.
pub fn parse_deletion_date(s: &str) -> Option<i64> {
    let (secs, naive) = parse_deletion_date_inner(s)?;
    if !naive {
        return Some(secs);
    }
    // `secs` is the wall clock read as UTC; shift by the local
    // offset in force at the true instant (refine once: the
    // offset at the wall-clock-as-UTC guess can differ across a
    // DST transition).
    let offset = crate::grouping::local_utc_offset_minutes(secs);
    let shifted = secs - i64::from(offset) * 60;
    let offset2 = crate::grouping::local_utc_offset_minutes(shifted);
    Some(secs - i64::from(offset2) * 60)
}

/// [`parse_deletion_date`] with an explicit naive-timestamp UTC
/// offset in minutes (hosts/tests that already resolved the
/// zone; `Z`/explicit-offset inputs ignore it).
pub fn parse_deletion_date_at(s: &str, naive_offset_minutes: i32) -> Option<i64> {
    let (secs, naive) = parse_deletion_date_inner(s)?;
    Some(if naive {
        secs - i64::from(naive_offset_minutes) * 60
    } else {
        secs
    })
}

/// `(unix_seconds, was_naive)`; naive wall clock is returned
/// read-as-UTC for the caller to shift.
fn parse_deletion_date_inner(s: &str) -> Option<(i64, bool)> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = s.get(from..from + len)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    if bytes[10] != b'T' && bytes[10] != b' ' && bytes[10] != b't' {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: usize = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let naive = rest.is_empty();
    let offset_secs: i64 = if naive || rest == "Z" || rest == "z" {
        0
    } else {
        let sign = match rest.as_bytes().first() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => return None,
        };
        let body = &rest[1..];
        let (oh, om) = if let Some((h, m)) = body.split_once(':') {
            (h, m)
        } else if body.len() == 4 {
            body.split_at(2)
        } else if body.len() == 2 {
            (body, "00")
        } else {
            return None;
        };
        if oh.len() != 2 || om.len() != 2 {
            return None;
        }
        let oh: i64 = oh.parse().ok()?;
        let om: i64 = om.parse().ok()?;
        if oh > 14 || om > 59 || (oh == 14 && om > 0) {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    };
    let days = days_from_civil(year, month, day);
    Some((
        days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs,
        naive,
    ))
}

/// Whole days between a deletion timestamp and `now_unix`
/// (negative ages clamp to 0: a clock-skewed future date is
/// "today", never a negative retention input).
pub fn trash_age_days(deleted_unix: i64, now_unix: i64) -> i64 {
    now_unix.saturating_sub(deleted_unix).max(0) / 86_400
}

impl TrashItem {
    /// Parsed deletion time, when the `.trashinfo` date is valid.
    pub fn deleted_unix(&self) -> Option<i64> {
        parse_deletion_date(&self.deletion_date)
    }

    /// Age in whole days at `now_unix`; `None` when undated.
    pub fn age_days(&self, now_unix: i64) -> Option<i64> {
        self.deleted_unix().map(|d| trash_age_days(d, now_unix))
    }

    /// Display name the item had before trashing.
    pub fn original_name(&self) -> String {
        self.original_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.name.clone())
    }
}

// ---------------------------------------------------------------- sizing

/// Recursive size of one trashed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrashSize {
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
    /// The entry bound was hit; `bytes` is a lower bound.
    pub truncated: bool,
}

/// Size a path without following symlinks (a symlink counts as
/// one file of its own link length, never its target's tree).
pub fn trash_payload_size(path: &Path, max_entries: usize) -> TrashSize {
    let mut size = TrashSize::default();
    if max_entries == 0 {
        size.truncated = true;
        return size;
    }
    // Count entries as they are queued, not as they are popped:
    // one folder with millions of children must not stack them
    // all before the bound is noticed.
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut queued = 1usize;
    while let Some(current) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            size.dirs += 1;
            if let Ok(entries) = fs::read_dir(&current) {
                for entry in entries.flatten() {
                    if queued >= max_entries {
                        size.truncated = true;
                        break;
                    }
                    queued += 1;
                    stack.push(entry.path());
                }
            }
        } else {
            size.files += 1;
            size.bytes = size.bytes.saturating_add(meta.len());
        }
    }
    size
}

/// One trash item enriched for display / policy decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    pub item: TrashItem,
    pub size: TrashSize,
    pub deleted_unix: Option<i64>,
    /// Something (file, dir or broken symlink) now sits where
    /// this item would restore to.
    pub original_occupied: bool,
}

impl TrashEntry {
    pub fn age_days(&self, now_unix: i64) -> Option<i64> {
        self.deleted_unix.map(|d| trash_age_days(d, now_unix))
    }
}

/// Listing order for the Trash browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrashSort {
    #[default]
    DeletedNewest,
    DeletedOldest,
    NameAsc,
    SizeLargest,
    OriginalPathAsc,
}

/// Aggregate over a whole trash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrashStats {
    pub items: usize,
    pub dirs: usize,
    pub total_bytes: u64,
    pub total_files: u64,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
    /// Any entry size hit the walk bound (totals are floors).
    pub truncated: bool,
}

// ---------------------------------------------------------------- restore

/// What restore does when the original location is occupied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestorePolicy {
    /// Restore beside it under a unique sibling name.
    #[default]
    UniqueSibling,
    /// Refuse; leave the item in the trash.
    Fail,
    /// Replace the occupant — only when both sides are plain
    /// files (never a directory tree, never a symlink target).
    ReplaceFile,
}

/// Per-item outcome of a batch restore/delete.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrashBatchReport {
    /// `(trash name, restored-to path)` for restores;
    /// `(trash name, trashed path)` for deletes.
    pub done: Vec<(String, PathBuf)>,
    /// `(trash name, error)` for items left untouched.
    pub failed: Vec<(String, String)>,
}

impl TrashBatchReport {
    pub fn done_count(&self) -> usize {
        self.done.len()
    }
    pub fn failed_count(&self) -> usize {
        self.failed.len()
    }
    pub fn is_clean(&self) -> bool {
        self.failed.is_empty()
    }
}

// ---------------------------------------------------------------- retention

/// Retention caps; `None` disables that cap. All enabled caps
/// apply together, oldest items pruned first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetentionPolicy {
    pub max_age_days: Option<i64>,
    pub max_total_bytes: Option<u64>,
    pub max_items: Option<usize>,
}

impl RetentionPolicy {
    pub fn is_unbounded(&self) -> bool {
        self.max_age_days.is_none() && self.max_total_bytes.is_none() && self.max_items.is_none()
    }
}

/// Why one item is in a prune plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneReason {
    TooOld { age_days: i64 },
    OverSizeCap,
    OverCountCap,
}

/// One reviewed prune candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneCandidate {
    /// Trash root owning the item (multi-volume plans route
    /// deletion by root+name; single-root plans carry their
    /// one root).
    pub root: PathBuf,
    /// Display name (lossy for non-UTF-8); `name_os` is identity.
    pub name: String,
    pub name_os: OsString,
    pub original_path: PathBuf,
    pub deletion_date: String,
    pub bytes: u64,
    pub reason: PruneReason,
}

/// A prune plan: exactly the items execution may delete.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrunePlan {
    pub candidates: Vec<PruneCandidate>,
    pub bytes_to_reclaim: u64,
    pub kept_items: usize,
    pub kept_bytes: u64,
}

impl PrunePlan {
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Stable fingerprint of the reviewed set (names, dates,
    /// sizes). Execution requires the caller to hand this back,
    /// so a plan confirmed in a dialog cannot drift into
    /// deleting a different set.
    pub fn fingerprint(&self) -> String {
        let mut material = String::new();
        for c in &self.candidates {
            material.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{:?}\n",
                c.root.display(),
                // Percent-encoded raw bytes: lossy display twins
                // (names differing only in non-UTF-8 bytes) must
                // not share a fingerprint.
                percent_encode_path(Path::new(&c.name_os)),
                percent_encode_path(&c.original_path),
                c.deletion_date,
                c.bytes,
                c.reason
            ));
        }
        crate::sha256::sha256_hex(material.as_bytes())
    }
}

// ---------------------------------------------------------------- health

/// Structural problems in a trash directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrashHealth {
    /// Payloads in `files/` with no `.trashinfo`.
    pub orphan_files: Vec<String>,
    /// `.trashinfo` files whose payload is gone.
    pub orphan_infos: Vec<String>,
    /// `.trashinfo` files that do not parse to a usable entry
    /// (relative/root original path, unreadable, oversized).
    pub malformed_infos: Vec<String>,
    pub healthy_items: usize,
}

impl TrashHealth {
    pub fn is_clean(&self) -> bool {
        self.orphan_files.is_empty()
            && self.orphan_infos.is_empty()
            && self.malformed_infos.is_empty()
    }
    pub fn problem_count(&self) -> usize {
        self.orphan_files.len() + self.orphan_infos.len() + self.malformed_infos.len()
    }
}

/// What an orphan purge removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OrphanPurge {
    pub files_removed: usize,
    pub infos_removed: usize,
}

// ---------------------------------------------------------------- directorysizes

/// One `directorysizes` cache line (freedesktop trash spec):
/// `<size> <YYYYMMDDTHHMMSS> <percent-encoded trash name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySize {
    /// Display name (lossy for non-UTF-8); `name_os` round-trips
    /// through the cache file byte-exactly.
    pub name: String,
    pub name_os: OsString,
    pub bytes: u64,
    pub stamp: String,
}

pub fn parse_directorysizes(content: &str) -> Vec<DirectorySize> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.splitn(3, ' ');
        let (Some(bytes), Some(stamp), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(bytes) = bytes.trim().parse::<u64>() else {
            continue;
        };
        let decoded = percent_decode_path(name.trim());
        let name_os = decoded.as_os_str().to_os_string();
        let name_bytes = os_str_bytes(&name_os);
        // A cache line names one trash item: bare component only,
        // no separator/NUL/control smuggling into later joins.
        if name_bytes.is_empty()
            || name_bytes.as_ref() == b"."
            || name_bytes.as_ref() == b".."
            || name_bytes.contains(&b'/')
            || name_bytes.iter().any(|b| *b < 0x20 || *b == 0x7f)
            || (cfg!(windows) && name_bytes.contains(&b'\\'))
            || !valid_directorysizes_stamp(stamp.trim())
        {
            continue;
        }
        out.push(DirectorySize {
            name: name_os.to_string_lossy().into_owned(),
            name_os,
            bytes,
            stamp: stamp.trim().to_string(),
        });
    }
    out
}

fn valid_directorysizes_stamp(stamp: &str) -> bool {
    let b = stamp.as_bytes();
    b.len() == 15
        && b[8] == b'T'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 8 || c.is_ascii_digit())
}

pub fn format_directorysizes(entries: &[DirectorySize]) -> String {
    let mut out = String::new();
    for e in entries {
        // A stamp is one token on one line; anything else would
        // inject extra cache lines. Emit the epoch stamp instead.
        let stamp = if valid_directorysizes_stamp(&e.stamp) {
            e.stamp.as_str()
        } else {
            "19700101T000000"
        };
        out.push_str(&format!(
            "{} {} {}\n",
            e.bytes,
            stamp,
            percent_encode_path(Path::new(&e.name_os))
        ));
    }
    out
}

/// `YYYYMMDDTHHMMSS` stamp for a Unix time (UTC; the spec's
/// cache stamp is a freshness token, not a displayed date), the
/// `directorysizes` timestamp shape.
pub fn directorysizes_stamp(unix: i64) -> String {
    let iso = crate::trash::format_datetime(unix);
    // 2026-12-18T18:41:59 -> 20261218T184159
    iso.chars().filter(|c| *c != '-' && *c != ':').collect()
}

// ---------------------------------------------------------------- volume rules

/// Candidate per-volume trash roots for a mount point, in spec
/// preference order: `<mount>/.Trash/<uid>` (admin-created,
/// sticky) then `<mount>/.Trash-<uid>`.
pub fn volume_trash_candidates(mount: &Path, uid: u32) -> Vec<PathBuf> {
    vec![
        mount.join(".Trash").join(uid.to_string()),
        mount.join(format!(".Trash-{uid}")),
    ]
}

/// Mount point governing `path` from a mount table: the longest
/// component-wise prefix match wins, and a later row wins a tie
/// (an overmount shadows the earlier mount at the same point).
/// Component-wise matters: `/home2/x` is not under `/home`.
/// Relative paths and relative mount points never match — a
/// guessed mount would put the trash in an arbitrary place.
pub fn mount_point_for_path(
    entries: &[crate::volumes::MountEntry],
    path: &Path,
) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut best: Option<&Path> = None;
    for entry in entries {
        let mount = entry.mount_point.as_path();
        if !mount.is_absolute() || !path.starts_with(mount) {
            continue;
        }
        let better = match best {
            None => true,
            Some(current) => mount.components().count() >= current.components().count(),
        };
        if better {
            best = Some(mount);
        }
    }
    best.map(Path::to_path_buf)
}

/// Real uid from `/proc/self/status` content (`Uid:\treal\teffective…`).
/// Pure so the hostile/malformed shapes are unit-testable; the
/// effective uid is deliberately not used — the trash directory
/// name must belong to the user, not a setuid elevation.
pub fn parse_proc_status_uid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// This process's real uid on Linux, `None` elsewhere (callers
/// then keep the home trash rather than guessing a uid).
pub fn current_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut file = fs::File::open("/proc/self/status").ok()?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(64 * 1024)
            .read_to_end(&mut bytes)
            .ok()?;
        parse_proc_status_uid(&String::from_utf8_lossy(&bytes))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// What is actually sitting at a volume's trash candidates.
/// `unsafe` means something exists that must never be written
/// through: a symlink, a plain file, or another user's
/// directory planted where this user's trash would go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeTrashProbe {
    /// `<mount>/.Trash` is a real sticky directory owned by
    /// root or this uid (the spec's admin-created shared trash).
    pub shared_trash_usable: bool,
    /// `<mount>/.Trash/<uid>` exists as this uid's real directory.
    pub uid_dir_usable: bool,
    /// `<mount>/.Trash/<uid>` exists but is unsafe to use.
    pub uid_dir_unsafe: bool,
    /// `<mount>/.Trash-<uid>` exists as this uid's real directory.
    pub fallback_usable: bool,
    /// `<mount>/.Trash-<uid>` exists but is unsafe to use.
    pub fallback_unsafe: bool,
}

/// Decide a file's trash root from a probed volume, per the
/// freedesktop spec: home trash on the home volume (or when
/// the volume is unknown); else `<mount>/.Trash/<uid>` when the
/// shared `.Trash` is usable (creating the uid dir if absent),
/// else `<mount>/.Trash-<uid>`. An unsafe candidate is never
/// used; when both are unsafe the home trash (a cross-volume
/// move) beats writing through a planted symlink.
pub fn decide_volume_trash_root(
    home_root: &Path,
    mount: Option<&Path>,
    uid: u32,
    same_volume_as_home: bool,
    probe: &VolumeTrashProbe,
) -> PathBuf {
    if same_volume_as_home {
        return home_root.to_path_buf();
    }
    let Some(mount) = mount else {
        return home_root.to_path_buf();
    };
    let candidates = volume_trash_candidates(mount, uid);
    if probe.shared_trash_usable && !probe.uid_dir_unsafe {
        return candidates[0].clone();
    }
    if !probe.fallback_unsafe {
        return candidates[1].clone();
    }
    home_root.to_path_buf()
}

/// Probe a mount's trash candidates on disk (Unix ownership /
/// sticky / symlink checks; other platforms report all-absent
/// and their callers keep the home/OS trash).
pub fn probe_volume_trash(mount: &Path, uid: u32) -> VolumeTrashProbe {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut probe = VolumeTrashProbe::default();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let candidates = volume_trash_candidates(mount, uid);
        if let Ok(meta) = fs::symlink_metadata(mount.join(".Trash")) {
            probe.shared_trash_usable = meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.mode() & 0o1000 != 0
                && (meta.uid() == 0 || meta.uid() == uid);
        }
        let classify = |path: &Path| -> (bool, bool) {
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    let usable =
                        meta.is_dir() && !meta.file_type().is_symlink() && meta.uid() == uid;
                    (usable, !usable)
                }
                Err(_) => (false, false),
            }
        };
        (probe.uid_dir_usable, probe.uid_dir_unsafe) = classify(&candidates[0]);
        (probe.fallback_usable, probe.fallback_unsafe) = classify(&candidates[1]);
    }
    #[cfg(not(unix))]
    {
        let _ = (mount, uid);
    }
    probe
}

/// Pick where a file's trash lives: the home trash when the
/// file is on the home volume (or volumes are unknown), else
/// the first per-volume candidate that already exists, else
/// `.Trash-<uid>` (the one an unprivileged user may create).
/// Kept for callers with only an existence check; new code
/// should probe with [`probe_volume_trash`] and decide with
/// [`decide_volume_trash_root`], which also refuses planted
/// symlinks and honours a sticky shared `.Trash` whose uid
/// directory does not exist yet.
pub fn choose_trash_root(
    home_root: &Path,
    mount: Option<&Path>,
    uid: u32,
    same_volume_as_home: bool,
    existing: &dyn Fn(&Path) -> bool,
) -> PathBuf {
    let probe = match mount {
        Some(mount) => {
            let candidates = volume_trash_candidates(mount, uid);
            VolumeTrashProbe {
                shared_trash_usable: existing(&candidates[0]) || existing(&mount.join(".Trash")),
                uid_dir_usable: existing(&candidates[0]),
                uid_dir_unsafe: false,
                fallback_usable: existing(&candidates[1]),
                fallback_unsafe: false,
            }
        }
        None => VolumeTrashProbe::default(),
    };
    decide_volume_trash_root(home_root, mount, uid, same_volume_as_home, &probe)
}

// ---------------------------------------------------------------- $Recycle.Bin

/// Parsed Windows `$I…` recycle-bin metadata (read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleInfo {
    /// Record version (1 = Vista–Win8 fixed path, 2 = Win10+).
    pub version: u64,
    pub original_size: u64,
    /// Deletion time as Unix seconds (from FILETIME).
    pub deleted_unix: i64,
    pub original_path: String,
}

/// FILETIME (100 ns ticks since 1601-01-01 UTC) to Unix seconds.
pub fn filetime_to_unix(filetime: u64) -> i64 {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    (filetime / 10_000_000) as i64 - EPOCH_DIFF_SECS
}

fn le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn utf16le_path(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    String::from_utf16(&units).ok()
}

/// Parse a `$I` record. Layout: version u64, original size u64,
/// deletion FILETIME u64, then either a fixed 260-unit UTF-16
/// path (v1) or a u32 character count + that many UTF-16 units
/// (v2). Anything truncated or with an unknown version is
/// `None`, never a partial guess.
pub fn parse_recycle_info(bytes: &[u8]) -> Option<RecycleInfo> {
    let version = le_u64(bytes, 0)?;
    let original_size = le_u64(bytes, 8)?;
    let deleted_unix = filetime_to_unix(le_u64(bytes, 16)?);
    let original_path = match version {
        1 => utf16le_path(bytes.get(24..24 + 520)?)?,
        2 => {
            let chars = le_u32(bytes, 24)? as usize;
            if chars == 0 || chars > 32_768 {
                return None;
            }
            utf16le_path(bytes.get(28..28 + chars * 2)?)?
        }
        _ => return None,
    };
    Some(RecycleInfo {
        version,
        original_size,
        deleted_unix,
        original_path,
    })
}

/// Encode a v2 `$I` record (fixtures, interop tests; the app
/// never writes these into a real bin).
pub fn encode_recycle_info_v2(original_size: u64, deleted_unix: i64, path: &str) -> Vec<u8> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let secs = deleted_unix
        .saturating_add(EPOCH_DIFF_SECS)
        .clamp(0, (u64::MAX / 10_000_000) as i64);
    let filetime = (secs as u64) * 10_000_000;
    // An interior NUL would truncate the path on parse; encode
    // only up to it so encode/parse round-trip honestly.
    let path = path.split('\0').next().unwrap_or("");
    let units: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = Vec::with_capacity(28 + units.len() * 2);
    out.extend_from_slice(&2u64.to_le_bytes());
    out.extend_from_slice(&original_size.to_le_bytes());
    out.extend_from_slice(&filetime.to_le_bytes());
    out.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// One item found by scanning a `$Recycle.Bin/<SID>` directory:
/// `$I…` metadata paired with its `$R…` payload when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecycleBinEntry {
    pub info: RecycleInfo,
    pub info_path: PathBuf,
    pub payload_path: Option<PathBuf>,
    pub payload_present: bool,
}

pub fn scan_recycle_bin(dir: &Path) -> io::Result<Vec<RecycleBinEntry>> {
    let mut entries = Vec::new();
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(entries),
        Err(e) => return Err(e),
    };
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("$I") else {
            continue;
        };
        let Ok(mut file) = fs::File::open(entry.path()) else {
            continue;
        };
        let mut bytes = Vec::new();
        if Read::by_ref(&mut file)
            .take(128 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > 128 * 1024
        {
            continue;
        }
        let Some(info) = parse_recycle_info(&bytes) else {
            continue;
        };
        let payload = dir.join(format!("$R{rest}"));
        let payload_present = fs::symlink_metadata(&payload).is_ok();
        entries.push(RecycleBinEntry {
            info,
            info_path: entry.path(),
            payload_path: payload_present.then_some(payload),
            payload_present,
        });
    }
    entries.sort_by(|a, b| b.info.deleted_unix.cmp(&a.info.deleted_unix));
    Ok(entries)
}

// ---------------------------------------------------------------- macOS .Trash

/// One item in a macOS `~/.Trash` (no metadata files exist
/// there; original location is honestly unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacTrashEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: TrashSize,
    pub modified_unix: Option<i64>,
}

pub fn scan_macos_trash(dir: &Path) -> io::Result<Vec<MacTrashEntry>> {
    let mut entries = Vec::new();
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(entries),
        Err(e) => return Err(e),
    };
    for entry in read.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        entries.push(MacTrashEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: meta.is_dir() && !meta.file_type().is_symlink(),
            size: trash_payload_size(&path, TRASH_SIZE_MAX_ENTRIES),
            path,
            modified_unix,
        });
    }
    entries.sort_by(|a, b| b.modified_unix.cmp(&a.modified_unix));
    Ok(entries)
}

// ---------------------------------------------------------------- Trash impl

impl Trash {
    /// Enriched, sorted listing for the Trash browser.
    pub fn entries(&self, sort: TrashSort) -> io::Result<Vec<TrashEntry>> {
        let mut entries: Vec<TrashEntry> = self
            .list()?
            .into_iter()
            .map(|item| TrashEntry {
                size: trash_payload_size(&item.trashed_path, TRASH_SIZE_MAX_ENTRIES),
                deleted_unix: item.deleted_unix(),
                original_occupied: Self::occupied(&item.original_path),
                item,
            })
            .collect();
        sort_entries(&mut entries, sort);
        Ok(entries)
    }

    /// Case-insensitive substring filter over original name and
    /// original path, in the requested order.
    pub fn search_entries(&self, query: &str, sort: TrashSort) -> io::Result<Vec<TrashEntry>> {
        let needle = query.trim().to_lowercase();
        let mut entries = self.entries(sort)?;
        if !needle.is_empty() {
            entries.retain(|e| {
                e.item.original_name().to_lowercase().contains(&needle)
                    || e.item
                        .original_path
                        .to_string_lossy()
                        .to_lowercase()
                        .contains(&needle)
            });
        }
        Ok(entries)
    }

    pub fn stats(&self) -> io::Result<TrashStats> {
        let entries = self.entries(TrashSort::DeletedNewest)?;
        Ok(stats_of(&entries))
    }

    fn find(&self, name: &str) -> io::Result<TrashItem> {
        // Listed items are already byte-validated; an unlisted
        // name must pass strict string validation first.
        match self
            .list()?
            .into_iter()
            .find(|i| i.name == name || i.name_os == OsStr::new(name))
        {
            Some(item) => Ok(item),
            None => {
                Self::validate_name(name)?;
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} not in trash"),
                ))
            }
        }
    }

    fn find_os(&self, name_os: &OsStr) -> io::Result<TrashItem> {
        Self::validate_name_os(name_os)?;
        self.list()?
            .into_iter()
            .find(|i| i.name_os == name_os)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} not in trash", name_os.to_string_lossy()),
                )
            })
    }

    /// Restore with an explicit conflict policy.
    pub fn restore_with(&self, name: &str, policy: RestorePolicy) -> io::Result<PathBuf> {
        let item = self.find(name)?;
        self.restore_with_item(item, policy)
    }

    /// [`Self::restore_with`] by byte-exact trash name.
    pub fn restore_with_os(&self, name_os: &OsStr, policy: RestorePolicy) -> io::Result<PathBuf> {
        let item = self.find_os(name_os)?;
        self.restore_with_item(item, policy)
    }

    fn restore_with_item(&self, item: TrashItem, policy: RestorePolicy) -> io::Result<PathBuf> {
        if policy == RestorePolicy::Fail && Self::occupied(&item.original_path) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", item.original_path.display()),
            ));
        }
        if let Some(parent) = item.original_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let dest = if !Self::occupied(&item.original_path) {
            item.original_path.clone()
        } else {
            match policy {
                RestorePolicy::UniqueSibling => unique_destination(&item.original_path),
                RestorePolicy::Fail => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} already exists", item.original_path.display()),
                    ));
                }
                RestorePolicy::ReplaceFile => {
                    let occupant = fs::symlink_metadata(&item.original_path)?;
                    let payload = fs::symlink_metadata(&item.trashed_path)?;
                    let both_plain_files = occupant.is_file()
                        && !occupant.file_type().is_symlink()
                        && payload.is_file()
                        && !payload.file_type().is_symlink();
                    if !both_plain_files {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "replace is only allowed file-over-file",
                        ));
                    }
                    // Stage the occupant aside first so a failed
                    // move never leaves both copies gone.
                    let staged = unique_destination(&item.original_path);
                    fs::rename(&item.original_path, &staged)?;
                    let cancel = std::sync::atomic::AtomicBool::new(false);
                    match move_path(
                        &item.trashed_path,
                        &item.original_path,
                        ConflictPolicy::Fail,
                        &cancel,
                        &mut |_| {},
                    ) {
                        Ok(Some(_)) => {
                            let _ = fs::remove_file(&staged);
                            let _ = fs::remove_file(self.info_path_for_name(&item.name_os));
                            return Ok(item.original_path.clone());
                        }
                        _ => {
                            let _ = fs::rename(&staged, &item.original_path);
                            return Err(io::Error::new(
                                io::ErrorKind::Other,
                                "restore failed; original file kept",
                            ));
                        }
                    }
                }
            }
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        move_path(
            &item.trashed_path,
            &dest,
            ConflictPolicy::Fail,
            &cancel,
            &mut |_| {},
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "restore skipped"))?;
        let _ = fs::remove_file(self.info_path_for_name(&item.name_os));
        Ok(dest)
    }

    /// Restore into a chosen directory (keeping the original
    /// file name, unique-sibling on conflict).
    pub fn restore_to(&self, name: &str, dest_dir: &Path) -> io::Result<PathBuf> {
        let item = self.find(name)?;
        self.restore_to_item(item, dest_dir)
    }

    /// [`Self::restore_to`] by byte-exact trash name.
    pub fn restore_to_os(&self, name_os: &OsStr, dest_dir: &Path) -> io::Result<PathBuf> {
        let item = self.find_os(name_os)?;
        self.restore_to_item(item, dest_dir)
    }

    fn restore_to_item(&self, item: TrashItem, dest_dir: &Path) -> io::Result<PathBuf> {
        if crate::ops::is_same_or_descendant(dest_dir, &item.trashed_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "restore destination is inside the trashed item",
            ));
        }
        fs::create_dir_all(dest_dir)?;
        // Original file name byte-exact, not the lossy display.
        let wanted = match item.original_path.file_name() {
            Some(file_name) => dest_dir.join(file_name),
            None => dest_dir.join(item.original_name()),
        };
        let dest = if Self::occupied(&wanted) {
            unique_destination(&wanted)
        } else {
            wanted
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        move_path(
            &item.trashed_path,
            &dest,
            ConflictPolicy::Fail,
            &cancel,
            &mut |_| {},
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "restore skipped"))?;
        let _ = fs::remove_file(self.info_path_for_name(&item.name_os));
        Ok(dest)
    }

    /// Batch restore; failures are reported per item and never
    /// stop the remaining items.
    pub fn restore_many(&self, names: &[String], policy: RestorePolicy) -> TrashBatchReport {
        let mut report = TrashBatchReport::default();
        for name in names {
            match self.restore_with(name, policy) {
                Ok(dest) => report.done.push((name.clone(), dest)),
                Err(e) => report.failed.push((name.clone(), e.to_string())),
            }
        }
        report
    }

    /// Batch permanent delete with the same per-item report.
    pub fn delete_many(&self, names: &[String]) -> TrashBatchReport {
        let mut report = TrashBatchReport::default();
        for name in names {
            let payload = self.files_dir().join(name);
            match self.delete_item(name) {
                Ok(()) => report.done.push((name.clone(), payload)),
                Err(e) => report.failed.push((name.clone(), e.to_string())),
            }
        }
        report
    }

    /// Plan a retention prune at `now_unix`. Undated items are
    /// never age-pruned (no date, no guess) but still count
    /// toward size/count caps, oldest-dated first and undated
    /// last within cap pruning.
    pub fn plan_prune(&self, policy: &RetentionPolicy, now_unix: i64) -> io::Result<PrunePlan> {
        let mut entries = self.entries(TrashSort::DeletedOldest)?;
        // Oldest first for cap pruning; undated sort last.
        entries.sort_by_key(|e| e.deleted_unix.unwrap_or(i64::MAX));
        let total_bytes: u64 = entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.size.bytes));
        let mut plan = PrunePlan {
            kept_items: entries.len(),
            kept_bytes: total_bytes,
            ..PrunePlan::default()
        };
        if policy.is_unbounded() {
            return Ok(plan);
        }
        let mut chosen: HashSet<OsString> = HashSet::new();
        let mut add = |plan: &mut PrunePlan, entry: &TrashEntry, reason: PruneReason| {
            if chosen.insert(entry.item.name_os.clone()) {
                plan.bytes_to_reclaim = plan.bytes_to_reclaim.saturating_add(entry.size.bytes);
                plan.kept_items = plan.kept_items.saturating_sub(1);
                plan.kept_bytes = plan.kept_bytes.saturating_sub(entry.size.bytes);
                plan.candidates.push(PruneCandidate {
                    root: self.root().to_path_buf(),
                    name: entry.item.name.clone(),
                    name_os: entry.item.name_os.clone(),
                    original_path: entry.item.original_path.clone(),
                    deletion_date: entry.item.deletion_date.clone(),
                    bytes: entry.size.bytes,
                    reason,
                });
            }
        };
        if let Some(max_age) = policy.max_age_days.filter(|d| *d >= 0) {
            for entry in &entries {
                if let Some(age) = entry.age_days(now_unix) {
                    if age > max_age {
                        add(&mut plan, entry, PruneReason::TooOld { age_days: age });
                    }
                }
            }
        }
        if let Some(max_items) = policy.max_items {
            for entry in &entries {
                if plan.kept_items <= max_items {
                    break;
                }
                add(&mut plan, entry, PruneReason::OverCountCap);
            }
        }
        if let Some(max_bytes) = policy.max_total_bytes {
            for entry in &entries {
                if plan.kept_bytes <= max_bytes {
                    break;
                }
                add(&mut plan, entry, PruneReason::OverSizeCap);
            }
        }
        Ok(plan)
    }

    /// Execute a reviewed prune plan. `confirm_fingerprint`
    /// must equal `plan.fingerprint()`; a mismatch deletes
    /// nothing.
    pub fn apply_prune(
        &self,
        plan: &PrunePlan,
        confirm_fingerprint: &str,
    ) -> io::Result<TrashBatchReport> {
        if confirm_fingerprint != plan.fingerprint() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "prune confirmation does not match the reviewed plan",
            ));
        }
        // The fingerprint binds the reviewed plan; re-check each
        // candidate against the live trash so an item replaced
        // since review (same name, different payload) is not
        // deleted under the old confirmation.
        let current = self.entries(TrashSort::DeletedOldest)?;
        let mut report = TrashBatchReport::default();
        for candidate in &plan.candidates {
            let matches = current.iter().any(|e| {
                e.item.name_os == candidate.name_os
                    && e.item.original_path == candidate.original_path
                    && e.item.deletion_date == candidate.deletion_date
                    && e.size.bytes == candidate.bytes
            });
            if !matches {
                report.failed.push((
                    candidate.name.clone(),
                    "changed since the prune plan was reviewed".into(),
                ));
                continue;
            }
            match self.delete_item_os(&candidate.name_os) {
                Ok(()) => report.done.push((
                    candidate.name.clone(),
                    self.files_dir().join(&candidate.name_os),
                )),
                Err(e) => report.failed.push((candidate.name.clone(), e.to_string())),
            }
        }
        Ok(report)
    }

    /// Structural health check (orphans / malformed info).
    /// Names are compared byte-exactly (a non-UTF-8 payload and
    /// its info file pair up); the reported lists are display
    /// spellings, lossy for non-UTF-8 names.
    pub fn health(&self) -> io::Result<TrashHealth> {
        let (health, _, _) = self.health_os()?;
        Ok(health)
    }

    /// Health plus the byte-exact orphan name sets purge acts on.
    fn health_os(&self) -> io::Result<(TrashHealth, Vec<OsString>, Vec<OsString>)> {
        let mut health = TrashHealth::default();
        // list() reads info files; an entry is only healthy
        // when its payload is actually present too.
        let healthy: HashSet<OsString> = self
            .list()?
            .into_iter()
            .filter(|i| fs::symlink_metadata(&i.trashed_path).is_ok())
            .map(|i| i.name_os)
            .collect();
        health.healthy_items = healthy.len();
        let mut payloads: HashSet<OsString> = HashSet::new();
        if let Ok(read) = fs::read_dir(self.files_dir()) {
            for entry in read.flatten() {
                payloads.insert(entry.file_name());
            }
        }
        let mut infos: HashSet<OsString> = HashSet::new();
        let mut orphan_infos_os: Vec<OsString> = Vec::new();
        if let Ok(read) = fs::read_dir(self.info_dir()) {
            for entry in read.flatten() {
                let Some(name_os) = strip_os_suffix(&entry.file_name(), ".trashinfo") else {
                    continue;
                };
                infos.insert(name_os.clone());
                if healthy.contains(&name_os) {
                    continue;
                }
                if payloads.contains(&name_os) {
                    health
                        .malformed_infos
                        .push(name_os.to_string_lossy().into_owned());
                } else {
                    health
                        .orphan_infos
                        .push(name_os.to_string_lossy().into_owned());
                    orphan_infos_os.push(name_os);
                }
            }
        }
        // A payload paired with a malformed info file is
        // reported once (as malformed), not also as an orphan.
        let mut orphan_files_os: Vec<OsString> = Vec::new();
        for name_os in &payloads {
            if !healthy.contains(name_os) && !infos.contains(name_os) {
                health
                    .orphan_files
                    .push(name_os.to_string_lossy().into_owned());
                orphan_files_os.push(name_os.clone());
            }
        }
        health.orphan_files.sort();
        health.orphan_infos.sort();
        health.malformed_infos.sort();
        orphan_files_os.sort_by(|a, b| os_str_bytes(a).cmp(&os_str_bytes(b)));
        orphan_infos_os.sort_by(|a, b| os_str_bytes(a).cmp(&os_str_bytes(b)));
        Ok((health, orphan_files_os, orphan_infos_os))
    }

    /// Remove orphaned payloads and info files. Healthy items
    /// and malformed-but-paired entries are left alone (the
    /// payload may still be recoverable by hand). Symlinks are
    /// removed as links, never followed. Acts on the byte-exact
    /// orphan names, so non-UTF-8 orphans purge too.
    pub fn purge_orphans(&self) -> io::Result<OrphanPurge> {
        let (_, orphan_files, orphan_infos) = self.health_os()?;
        let mut purge = OrphanPurge::default();
        for name_os in &orphan_files {
            if Self::validate_name_os(name_os).is_err() {
                continue;
            }
            let path = self.files_dir().join(name_os);
            let removed = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    fs::remove_dir_all(&path).is_ok()
                }
                Ok(_) => fs::remove_file(&path).is_ok(),
                Err(_) => false,
            };
            if removed {
                purge.files_removed += 1;
            }
        }
        for name_os in &orphan_infos {
            if Self::validate_name_os(name_os).is_err() {
                continue;
            }
            if fs::remove_file(self.info_path_for_name(name_os)).is_ok() {
                purge.infos_removed += 1;
            }
        }
        Ok(purge)
    }

    /// Read the `directorysizes` cache (empty when absent).
    pub fn directory_sizes(&self) -> Vec<DirectorySize> {
        let path = self.root().join("directorysizes");
        let Ok(mut file) = fs::File::open(&path) else {
            return Vec::new();
        };
        let mut bytes = Vec::new();
        if Read::by_ref(&mut file)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > 1024 * 1024
        {
            return Vec::new();
        }
        parse_directorysizes(&String::from_utf8_lossy(&bytes))
    }

    /// Rewrite `directorysizes` from the current directory
    /// payloads (spec: only directories are cached), atomically
    /// via a same-directory temp file + rename.
    pub fn refresh_directory_sizes(&self, now_unix: i64) -> io::Result<Vec<DirectorySize>> {
        self.ensure_dirs()?;
        let stamp = directorysizes_stamp(now_unix);
        let mut entries: Vec<DirectorySize> = self
            .entries(TrashSort::NameAsc)?
            .into_iter()
            .filter(|e| e.item.is_dir)
            .map(|e| DirectorySize {
                name: e.item.name,
                name_os: e.item.name_os,
                bytes: e.size.bytes,
                stamp: stamp.clone(),
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        // Unique create-new temp: a planted symlink at a fixed
        // temp name must never be written through.
        let mut attempt = 0u32;
        let (tmp, mut file) = loop {
            let candidate = self.root().join(format!(
                "directorysizes.tmp-{}-{attempt}",
                std::process::id()
            ));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => break (candidate, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        };
        file.write_all(format_directorysizes(&entries).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.root().join("directorysizes"))?;
        Ok(entries)
    }

    /// Trash rooted for a file being deleted: home trash on
    /// the home volume, per-volume trash elsewhere.
    ///
    /// Unix: the file's parent is canonicalized (symlinks in
    /// the path cannot disguise which volume it is on), its
    /// device is compared with the home volume's, and on a
    /// different volume the mount point is found from
    /// `/proc/self/mountinfo` (Linux; longest-prefix, so bind
    /// and nested mounts resolve correctly) or by walking
    /// ancestors to the device boundary (other Unix). The
    /// candidate is then probed — a sticky shared `.Trash`
    /// wins, a planted symlink/file/other-user directory at
    /// either candidate is refused, and any unknown (missing
    /// file, unreadable mount table, no mount) falls back to
    /// the home trash, never a guessed `.Trash-<uid>` in an
    /// arbitrary parent. Non-Unix keeps the home root; the app
    /// routes deletions through the OS bin there anyway.
    pub fn for_path(path: &Path, uid: u32) -> Trash {
        let home = Trash::home();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let parent = path.parent().unwrap_or(path);
            let Ok(canonical) = fs::canonicalize(parent) else {
                return home;
            };
            let dev_of = |p: &Path| fs::metadata(p).map(|m| m.dev()).ok();
            let home_dev =
                dev_of(home.root()).or_else(|| crate::entry::home_dir().and_then(|h| dev_of(&h)));
            let (Some(file_dev), Some(home_dev)) = (dev_of(&canonical), home_dev) else {
                return home;
            };
            if file_dev == home_dev {
                return home;
            }
            let mount = linux_mount_point(&canonical)
                .or_else(|| device_boundary_mount(&canonical, file_dev));
            let Some(mount) = mount else {
                return home;
            };
            let probe = probe_volume_trash(&mount, uid);
            let root = decide_volume_trash_root(home.root(), Some(&mount), uid, false, &probe);
            return Trash::at(root);
        }
        #[cfg(not(unix))]
        {
            let _ = (path, uid);
            home
        }
    }

    /// [`Self::for_path`] with this process's real uid; home
    /// trash when the uid cannot be known on this platform.
    pub fn for_path_current(path: &Path) -> Trash {
        match current_uid() {
            Some(uid) => Self::for_path(path, uid),
            None => Trash::home(),
        }
    }
}

/// Bounded routing cache for batch deletions: resolves each
/// file's trash root once per parent directory instead of
/// re-reading the mount table per file (cleanup and duplicate
/// execution can trash thousands of items from a handful of
/// folders, possibly spanning volumes).
///
/// The resolver is injectable so executors can be tested
/// against fixture roots; production uses
/// [`TrashRouter::per_volume`] ([`Trash::for_path_current`]:
/// home trash on the home volume, the volume's own
/// `.Trash/<uid>` / `.Trash-<uid>` elsewhere, home fallback
/// whenever the volume cannot be established safely).
/// [`TrashRouter::fixed`] pins every file to one root — the
/// pre-routing behaviour, kept for explicit-root callers and
/// tests. The cache is capped; past the cap the oldest parent
/// is evicted and simply re-resolved if it recurs.
pub struct TrashRouter {
    cache: Vec<(PathBuf, PathBuf)>,
    resolver: Box<dyn FnMut(&Path) -> Trash>,
}

/// Cap on cached parent directories in a [`TrashRouter`].
pub const TRASH_ROUTER_CACHE_CAP: usize = 256;

impl TrashRouter {
    /// Route each file to its own volume's trash.
    pub fn per_volume() -> Self {
        Self::with_resolver(|path| Trash::for_path_current(path))
    }

    /// Route every file to `trash`, whatever volume it is on.
    pub fn fixed(trash: Trash) -> Self {
        let root = trash.root().to_path_buf();
        Self::with_resolver(move |_| Trash::at(root.clone()))
    }

    /// Route with a caller-supplied resolver (tests, hosts with
    /// their own volume knowledge).
    pub fn with_resolver(resolver: impl FnMut(&Path) -> Trash + 'static) -> Self {
        Self {
            cache: Vec::new(),
            resolver: Box::new(resolver),
        }
    }

    /// The trash root `path` should be deleted into. Cached by
    /// canonical parent directory, so symlinked spellings of
    /// one folder share a resolution and a file whose parent
    /// was swapped for a symlink to another volume resolves
    /// against where it actually lives now.
    pub fn route(&mut self, path: &Path) -> Trash {
        let parent = path.parent().unwrap_or(path);
        let key = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        if let Some((_, root)) = self.cache.iter().find(|(k, _)| *k == key) {
            return Trash::at(root.clone());
        }
        let trash = (self.resolver)(path);
        if self.cache.len() >= TRASH_ROUTER_CACHE_CAP {
            self.cache.remove(0);
        }
        self.cache.push((key, trash.root().to_path_buf()));
        trash
    }

    /// Parent directories currently cached (bounded by
    /// [`TRASH_ROUTER_CACHE_CAP`]).
    pub fn cached_parents(&self) -> usize {
        self.cache.len()
    }

    /// Distinct trash roots resolved so far, in first-use
    /// order — what a batch summary names when a cleanup
    /// spanned volumes.
    pub fn roots_used(&self) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = Vec::new();
        for (_, root) in &self.cache {
            if !roots.contains(root) {
                roots.push(root.clone());
            }
        }
        roots
    }
}

/// Linux mount point for a canonical path from
/// `/proc/self/mountinfo` (bounded read; `/proc/self/mounts`
/// fallback). `None` when neither table can be read or no row
/// governs the path.
#[cfg(unix)]
fn linux_mount_point(canonical: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        for (table, is_mountinfo) in [("/proc/self/mountinfo", true), ("/proc/self/mounts", false)]
        {
            let Ok(mut file) = fs::File::open(table) else {
                continue;
            };
            let mut bytes = Vec::new();
            if Read::by_ref(&mut file)
                .take(4 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() > 4 * 1024 * 1024
            {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            let entries = if is_mountinfo {
                crate::volumes::parse_mountinfo(&text)
            } else {
                crate::volumes::parse_proc_mounts(&text)
            };
            if let Some(mount) = mount_point_for_path(&entries, canonical) {
                return Some(mount);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = canonical;
        None
    }
}

/// Mount point by device boundary: the highest ancestor still
/// on `dev` (its parent is another device, or it is the root).
/// Misses bind mounts of the same device — Linux prefers the
/// mount table above — but never invents a mount.
#[cfg(unix)]
fn device_boundary_mount(canonical: &Path, dev: u64) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut current = canonical.to_path_buf();
    for _ in 0..256 {
        let Some(parent) = current.parent().map(Path::to_path_buf) else {
            return Some(current);
        };
        match fs::metadata(&parent) {
            Ok(meta) if meta.dev() == dev => current = parent,
            Ok(_) => return Some(current),
            Err(_) => return None,
        }
    }
    None
}

fn sort_entries(entries: &mut [TrashEntry], sort: TrashSort) {
    match sort {
        TrashSort::DeletedNewest => entries.sort_by(|a, b| {
            b.deleted_unix
                .unwrap_or(i64::MIN)
                .cmp(&a.deleted_unix.unwrap_or(i64::MIN))
                .then_with(|| a.item.name.cmp(&b.item.name))
        }),
        TrashSort::DeletedOldest => entries.sort_by(|a, b| {
            a.deleted_unix
                .unwrap_or(i64::MAX)
                .cmp(&b.deleted_unix.unwrap_or(i64::MAX))
                .then_with(|| a.item.name.cmp(&b.item.name))
        }),
        TrashSort::NameAsc => entries.sort_by(|a, b| {
            a.item
                .original_name()
                .to_lowercase()
                .cmp(&b.item.original_name().to_lowercase())
                .then_with(|| a.item.name.cmp(&b.item.name))
        }),
        TrashSort::SizeLargest => entries.sort_by(|a, b| {
            b.size
                .bytes
                .cmp(&a.size.bytes)
                .then_with(|| a.item.name.cmp(&b.item.name))
        }),
        TrashSort::OriginalPathAsc => entries.sort_by(|a, b| {
            a.item
                .original_path
                .cmp(&b.item.original_path)
                .then_with(|| a.item.name.cmp(&b.item.name))
        }),
    }
}

pub fn stats_of(entries: &[TrashEntry]) -> TrashStats {
    let mut stats = TrashStats {
        items: entries.len(),
        ..TrashStats::default()
    };
    for entry in entries {
        if entry.item.is_dir {
            stats.dirs += 1;
        }
        stats.total_bytes = stats.total_bytes.saturating_add(entry.size.bytes);
        stats.total_files = stats.total_files.saturating_add(entry.size.files);
        stats.truncated |= entry.size.truncated;
        if let Some(deleted) = entry.deleted_unix {
            stats.oldest_unix = Some(stats.oldest_unix.map_or(deleted, |o| o.min(deleted)));
            stats.newest_unix = Some(stats.newest_unix.map_or(deleted, |n| n.max(deleted)));
        }
    }
    stats
}

// ---------------------------------------------------------------- multi-root

/// Cap on trash roots one browser aggregates (home + volumes).
/// A hostile or pathological mount table must not turn listing
/// into an unbounded directory walk.
pub const TRASH_MAX_ROOTS: usize = 64;

/// One trash root in a multi-volume aggregation: the home trash
/// or a per-volume `.Trash/<uid>` / `.Trash-<uid>` directory.
/// `mount` names the volume for display; `None` for home.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrashRootRef {
    pub root: PathBuf,
    pub mount: Option<PathBuf>,
    pub home: bool,
}

impl TrashRootRef {
    pub fn home(root: PathBuf) -> Self {
        Self {
            root,
            mount: None,
            home: true,
        }
    }
    pub fn volume(root: PathBuf, mount: PathBuf) -> Self {
        Self {
            root,
            mount: Some(mount),
            home: false,
        }
    }
    /// Short origin label for a browser row: the mount point for
    /// a volume root, empty for home (the unmarked default).
    pub fn origin_label(&self) -> String {
        match &self.mount {
            Some(mount) => mount.display().to_string(),
            None => String::new(),
        }
    }
}

/// Identity of one item across roots. The same trash name on
/// two volumes is two different items; keying by name alone
/// would restore/delete the wrong volume's copy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TrashEntryKey {
    pub root: PathBuf,
    /// Display name (lossy for non-UTF-8); `name_os` is identity,
    /// so lossy twins on one volume stay distinct keys.
    pub name: String,
    pub name_os: OsString,
}

impl TrashEntryKey {
    pub fn label(&self) -> String {
        format!("{}/{}", self.root.display(), self.name)
    }
}

/// One enriched entry plus the root that owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootedTrashEntry {
    pub root: TrashRootRef,
    pub entry: TrashEntry,
}

impl RootedTrashEntry {
    pub fn key(&self) -> TrashEntryKey {
        TrashEntryKey {
            root: self.root.root.clone(),
            name: self.entry.item.name.clone(),
            name_os: self.entry.item.name_os.clone(),
        }
    }
}

impl std::ops::Deref for RootedTrashEntry {
    type Target = TrashEntry;
    fn deref(&self) -> &TrashEntry {
        &self.entry
    }
}

/// A root that could not be listed/acted on. Aggregation never
/// hides the other roots behind one bad volume (unmounted
/// mid-scan, permission, planted file where `files/` belongs);
/// the failure is reported beside the entries that did load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashRootProblem {
    pub root: TrashRootRef,
    pub error: String,
}

/// Merged listing over every root, in the requested order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiTrashListing {
    pub entries: Vec<RootedTrashEntry>,
    pub problems: Vec<TrashRootProblem>,
}

/// Per-root health plus the roots that could not be checked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MultiTrashHealth {
    pub roots: Vec<(TrashRootRef, TrashHealth)>,
    pub problems: Vec<TrashRootProblem>,
}

impl MultiTrashHealth {
    pub fn healthy_items(&self) -> usize {
        self.roots.iter().map(|(_, h)| h.healthy_items).sum()
    }
    pub fn orphan_count(&self) -> usize {
        self.roots
            .iter()
            .map(|(_, h)| h.orphan_files.len() + h.orphan_infos.len())
            .sum()
    }
    pub fn malformed_count(&self) -> usize {
        self.roots
            .iter()
            .map(|(_, h)| h.malformed_infos.len())
            .sum()
    }
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty() && self.roots.iter().all(|(_, h)| h.is_clean())
    }
}

/// Discover the trash roots to aggregate: home first, then every
/// mount whose per-volume candidate already exists as this uid's
/// real directory (both candidates when both hold items — a
/// volume can accumulate in `.Trash/<uid>` and `.Trash-<uid>`
/// across admin changes). Unsafe candidates (symlink, plain
/// file, other user's directory) are never listed, duplicate
/// mounts/roots collapse, and relative mount points are ignored.
/// Pure over the injected probe so hostile mount tables are
/// unit-testable without real volumes.
pub fn discover_trash_roots(
    home_root: &Path,
    mounts: &[crate::volumes::MountEntry],
    uid: u32,
    probe: &dyn Fn(&Path, u32) -> VolumeTrashProbe,
) -> Vec<TrashRootRef> {
    let mut roots = vec![TrashRootRef::home(home_root.to_path_buf())];
    let mut seen_mounts: HashSet<PathBuf> = HashSet::new();
    for entry in mounts.iter().take(4096) {
        if roots.len() >= TRASH_MAX_ROOTS {
            break;
        }
        let mount = &entry.mount_point;
        if !mount.is_absolute() || !seen_mounts.insert(mount.clone()) {
            continue;
        }
        let probed = probe(mount, uid);
        let candidates = volume_trash_candidates(mount, uid);
        for (candidate, usable) in [
            (
                &candidates[0],
                probed.uid_dir_usable && !probed.uid_dir_unsafe,
            ),
            (
                &candidates[1],
                probed.fallback_usable && !probed.fallback_unsafe,
            ),
        ] {
            if usable
                && roots.len() < TRASH_MAX_ROOTS
                && !roots.iter().any(|r| &r.root == candidate)
            {
                roots.push(TrashRootRef::volume(candidate.clone(), mount.clone()));
            }
        }
    }
    roots
}

/// The Trash browser's view of every trash on the machine:
/// home plus per-volume roots, merged. Every action routes to
/// the owning root by [`TrashEntryKey`], so same-named items
/// on different volumes never cross.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiTrash {
    roots: Vec<TrashRootRef>,
}

impl MultiTrash {
    /// Aggregate explicit roots (tests, seeded browsers).
    /// Duplicate roots collapse, first occurrence wins.
    pub fn new(roots: Vec<TrashRootRef>) -> Self {
        let mut deduped: Vec<TrashRootRef> = Vec::new();
        for root in roots.into_iter().take(TRASH_MAX_ROOTS) {
            if !deduped.iter().any(|r| r.root == root.root) {
                deduped.push(root);
            }
        }
        if deduped.is_empty() {
            deduped.push(TrashRootRef::home(Trash::home().root().to_path_buf()));
        }
        Self { roots: deduped }
    }

    pub fn home_only() -> Self {
        Self::new(vec![TrashRootRef::home(Trash::home().root().to_path_buf())])
    }

    /// Home plus every per-volume trash discoverable on this
    /// host (Linux mount table + probe rules). Any unknown —
    /// no uid, unreadable mount table, non-Linux — degrades to
    /// home only rather than guessing volume roots.
    pub fn discover_current() -> Self {
        let home = Trash::home();
        #[cfg(target_os = "linux")]
        {
            if let Some(uid) = current_uid() {
                let mounts = linux_mount_entries();
                if !mounts.is_empty() {
                    return Self::new(discover_trash_roots(
                        home.root(),
                        &mounts,
                        uid,
                        &probe_volume_trash,
                    ));
                }
            }
        }
        Self::new(vec![TrashRootRef::home(home.root().to_path_buf())])
    }

    pub fn roots(&self) -> &[TrashRootRef] {
        &self.roots
    }

    fn trash_for(&self, root: &Path) -> Option<Trash> {
        self.roots
            .iter()
            .find(|r| r.root == root)
            .map(|r| Trash::at(r.root.clone()))
    }

    /// Merged, globally sorted listing. A root that fails to
    /// list lands in `problems`; its siblings still show.
    pub fn entries(&self, sort: TrashSort) -> MultiTrashListing {
        let mut listing = MultiTrashListing::default();
        for root in &self.roots {
            match Trash::at(root.root.clone()).entries(sort) {
                Ok(entries) => {
                    listing
                        .entries
                        .extend(entries.into_iter().map(|entry| RootedTrashEntry {
                            root: root.clone(),
                            entry,
                        }))
                }
                Err(e) => listing.problems.push(TrashRootProblem {
                    root: root.clone(),
                    error: e.to_string(),
                }),
            }
        }
        sort_rooted_entries(&mut listing.entries, sort);
        listing
    }

    /// Filter over original name/path and volume origin, so
    /// searching a mount point narrows to that volume's items.
    pub fn search_entries(&self, query: &str, sort: TrashSort) -> MultiTrashListing {
        let needle = query.trim().to_lowercase();
        let mut listing = self.entries(sort);
        if !needle.is_empty() {
            listing.entries.retain(|e| {
                e.entry
                    .item
                    .original_name()
                    .to_lowercase()
                    .contains(&needle)
                    || e.entry
                        .item
                        .original_path
                        .to_string_lossy()
                        .to_lowercase()
                        .contains(&needle)
                    || e.root.origin_label().to_lowercase().contains(&needle)
            });
        }
        listing
    }

    pub fn stats(&self) -> (TrashStats, Vec<TrashRootProblem>) {
        let listing = self.entries(TrashSort::DeletedNewest);
        (stats_of_rooted(&listing.entries), listing.problems)
    }

    pub fn restore_with(&self, key: &TrashEntryKey, policy: RestorePolicy) -> io::Result<PathBuf> {
        self.trash_for(&key.root)
            .ok_or_else(|| unknown_root(&key.root))?
            .restore_with_os(&key.name_os, policy)
    }

    pub fn restore_to(&self, key: &TrashEntryKey, dest_dir: &Path) -> io::Result<PathBuf> {
        self.trash_for(&key.root)
            .ok_or_else(|| unknown_root(&key.root))?
            .restore_to_os(&key.name_os, dest_dir)
    }

    pub fn delete_item(&self, key: &TrashEntryKey) -> io::Result<()> {
        self.trash_for(&key.root)
            .ok_or_else(|| unknown_root(&key.root))?
            .delete_item_os(&key.name_os)
    }

    /// Batch restore across roots; per-item report keyed by
    /// root+name label, one bad item never stops the rest.
    pub fn restore_many(&self, keys: &[TrashEntryKey], policy: RestorePolicy) -> TrashBatchReport {
        let mut report = TrashBatchReport::default();
        for key in keys {
            match self.restore_with(key, policy) {
                Ok(dest) => report.done.push((key.label(), dest)),
                Err(e) => report.failed.push((key.label(), e.to_string())),
            }
        }
        report
    }

    pub fn delete_many(&self, keys: &[TrashEntryKey]) -> TrashBatchReport {
        let mut report = TrashBatchReport::default();
        for key in keys {
            let payload = key.root.join("files").join(&key.name_os);
            match self.delete_item(key) {
                Ok(()) => report.done.push((key.label(), payload)),
                Err(e) => report.failed.push((key.label(), e.to_string())),
            }
        }
        report
    }

    /// Empty every root. Roots that fail are reported, the
    /// rest still empty; the count is items actually removed.
    pub fn empty_all(&self) -> (usize, Vec<TrashRootProblem>) {
        let mut removed = 0usize;
        let mut problems = Vec::new();
        for root in &self.roots {
            match Trash::at(root.root.clone()).empty() {
                Ok(count) => removed += count,
                Err(e) => problems.push(TrashRootProblem {
                    root: root.clone(),
                    error: e.to_string(),
                }),
            }
        }
        (removed, problems)
    }

    /// Retention prune planned over the merged set: age, size
    /// and count caps are global across volumes (a full USB
    /// trash counts against the same budget as home), oldest
    /// first. Candidates carry their root, and the plan
    /// fingerprint binds it.
    pub fn plan_prune(
        &self,
        policy: &RetentionPolicy,
        now_unix: i64,
    ) -> (PrunePlan, Vec<TrashRootProblem>) {
        let listing = self.entries(TrashSort::DeletedOldest);
        let mut entries = listing.entries;
        entries.sort_by(|a, b| {
            a.entry
                .deleted_unix
                .unwrap_or(i64::MAX)
                .cmp(&b.entry.deleted_unix.unwrap_or(i64::MAX))
                .then_with(|| a.key().cmp(&b.key()))
        });
        let total_bytes: u64 = entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.entry.size.bytes));
        let mut plan = PrunePlan {
            kept_items: entries.len(),
            kept_bytes: total_bytes,
            ..PrunePlan::default()
        };
        if policy.is_unbounded() {
            return (plan, listing.problems);
        }
        let mut chosen: HashSet<TrashEntryKey> = HashSet::new();
        let mut add = |plan: &mut PrunePlan, entry: &RootedTrashEntry, reason: PruneReason| {
            if chosen.insert(entry.key()) {
                plan.bytes_to_reclaim =
                    plan.bytes_to_reclaim.saturating_add(entry.entry.size.bytes);
                plan.kept_items = plan.kept_items.saturating_sub(1);
                plan.kept_bytes = plan.kept_bytes.saturating_sub(entry.entry.size.bytes);
                plan.candidates.push(PruneCandidate {
                    root: entry.root.root.clone(),
                    name: entry.entry.item.name.clone(),
                    name_os: entry.entry.item.name_os.clone(),
                    original_path: entry.entry.item.original_path.clone(),
                    deletion_date: entry.entry.item.deletion_date.clone(),
                    bytes: entry.entry.size.bytes,
                    reason,
                });
            }
        };
        if let Some(max_age) = policy.max_age_days.filter(|d| *d >= 0) {
            for entry in &entries {
                if let Some(age) = entry.entry.age_days(now_unix) {
                    if age > max_age {
                        add(&mut plan, entry, PruneReason::TooOld { age_days: age });
                    }
                }
            }
        }
        if let Some(max_items) = policy.max_items {
            for entry in &entries {
                if plan.kept_items <= max_items {
                    break;
                }
                add(&mut plan, entry, PruneReason::OverCountCap);
            }
        }
        if let Some(max_bytes) = policy.max_total_bytes {
            for entry in &entries {
                if plan.kept_bytes <= max_bytes {
                    break;
                }
                add(&mut plan, entry, PruneReason::OverSizeCap);
            }
        }
        (plan, listing.problems)
    }

    /// Execute a reviewed multi-root prune plan. Fingerprint
    /// must match, and each candidate is re-checked against
    /// its own root's live listing before deletion.
    pub fn apply_prune(
        &self,
        plan: &PrunePlan,
        confirm_fingerprint: &str,
    ) -> io::Result<TrashBatchReport> {
        if confirm_fingerprint != plan.fingerprint() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "prune confirmation does not match the reviewed plan",
            ));
        }
        let mut report = TrashBatchReport::default();
        for candidate in &plan.candidates {
            let key = TrashEntryKey {
                root: candidate.root.clone(),
                name: candidate.name.clone(),
                name_os: candidate.name_os.clone(),
            };
            let Some(trash) = self.trash_for(&candidate.root) else {
                report
                    .failed
                    .push((key.label(), "trash root no longer present".into()));
                continue;
            };
            let matches = trash
                .entries(TrashSort::DeletedOldest)
                .map(|current| {
                    current.iter().any(|e| {
                        e.item.name_os == candidate.name_os
                            && e.item.original_path == candidate.original_path
                            && e.item.deletion_date == candidate.deletion_date
                            && e.size.bytes == candidate.bytes
                    })
                })
                .unwrap_or(false);
            if !matches {
                report.failed.push((
                    key.label(),
                    "changed since the prune plan was reviewed".into(),
                ));
                continue;
            }
            match trash.delete_item_os(&candidate.name_os) {
                Ok(()) => report.done.push((
                    key.label(),
                    candidate.root.join("files").join(&candidate.name_os),
                )),
                Err(e) => report.failed.push((key.label(), e.to_string())),
            }
        }
        Ok(report)
    }

    pub fn health(&self) -> MultiTrashHealth {
        let mut health = MultiTrashHealth::default();
        for root in &self.roots {
            match Trash::at(root.root.clone()).health() {
                Ok(one) => health.roots.push((root.clone(), one)),
                Err(e) => health.problems.push(TrashRootProblem {
                    root: root.clone(),
                    error: e.to_string(),
                }),
            }
        }
        health
    }

    /// Purge orphans in every root; failures reported per root.
    pub fn purge_orphans(&self) -> (OrphanPurge, Vec<TrashRootProblem>) {
        let mut total = OrphanPurge::default();
        let mut problems = Vec::new();
        for root in &self.roots {
            match Trash::at(root.root.clone()).purge_orphans() {
                Ok(one) => {
                    total.files_removed += one.files_removed;
                    total.infos_removed += one.infos_removed;
                }
                Err(e) => problems.push(TrashRootProblem {
                    root: root.clone(),
                    error: e.to_string(),
                }),
            }
        }
        (total, problems)
    }
}

fn unknown_root(root: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("{} is not a known trash root", root.display()),
    )
}

fn sort_rooted_entries(entries: &mut [RootedTrashEntry], sort: TrashSort) {
    // Same primary keys as sort_entries; root+name breaks ties
    // so same-named items on two volumes order deterministically.
    entries.sort_by(|a, b| {
        let primary = match sort {
            TrashSort::DeletedNewest => b
                .entry
                .deleted_unix
                .unwrap_or(i64::MIN)
                .cmp(&a.entry.deleted_unix.unwrap_or(i64::MIN)),
            TrashSort::DeletedOldest => a
                .entry
                .deleted_unix
                .unwrap_or(i64::MAX)
                .cmp(&b.entry.deleted_unix.unwrap_or(i64::MAX)),
            TrashSort::NameAsc => a
                .entry
                .item
                .original_name()
                .to_lowercase()
                .cmp(&b.entry.item.original_name().to_lowercase()),
            TrashSort::SizeLargest => b.entry.size.bytes.cmp(&a.entry.size.bytes),
            TrashSort::OriginalPathAsc => {
                a.entry.item.original_path.cmp(&b.entry.item.original_path)
            }
        };
        primary.then_with(|| a.key().cmp(&b.key()))
    });
}

pub fn stats_of_rooted(entries: &[RootedTrashEntry]) -> TrashStats {
    let plain: Vec<TrashEntry> = entries.iter().map(|e| e.entry.clone()).collect();
    stats_of(&plain)
}

/// Linux mount table rows (bounded read; mountinfo preferred,
/// `/proc/self/mounts` fallback). Empty when neither reads.
#[cfg(target_os = "linux")]
fn linux_mount_entries() -> Vec<crate::volumes::MountEntry> {
    for (table, is_mountinfo) in [("/proc/self/mountinfo", true), ("/proc/self/mounts", false)] {
        let Ok(mut file) = fs::File::open(table) else {
            continue;
        };
        let mut bytes = Vec::new();
        if Read::by_ref(&mut file)
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > 4 * 1024 * 1024
        {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let entries = if is_mountinfo {
            crate::volumes::parse_mountinfo(&text)
        } else {
            crate::volumes::parse_proc_mounts(&text)
        };
        if !entries.is_empty() {
            return entries;
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-trashsvc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed(trash: &Trash, base: &Path, name: &str, content: &[u8], date: &str) -> TrashItem {
        let work = base.join("work");
        fs::create_dir_all(&work).unwrap();
        let file = work.join(name);
        fs::write(&file, content).unwrap();
        let item = trash.trash(&file).unwrap();
        // Rewrite the deletion date for deterministic ages.
        let info = trash.info_dir().join(format!("{}.trashinfo", item.name));
        fs::write(
            &info,
            format!(
                "[Trash Info]\nPath={}\nDeletionDate={date}\n",
                percent_encode_path(&item.original_path)
            ),
        )
        .unwrap();
        item
    }

    #[test]
    fn parse_deletion_dates() {
        // Naive = local wall clock: at offset 0 it reads as UTC,
        // at UTC-5 the same wall clock is 5h later in epoch, at
        // UTC+5:30 it is 5.5h earlier. Explicit Z/offset ignore
        // the naive offset entirely.
        assert_eq!(parse_deletion_date_at("1970-01-01T00:00:00", 0), Some(0));
        assert_eq!(
            parse_deletion_date_at("2023-11-14T22:13:20", 0),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date_at("2023-11-14T17:13:20", -300),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date_at("2023-11-15T03:43:20", 330),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date_at("2023-11-14T22:13:20Z", -300),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date("2023-11-14T22:13:20Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date("2023-11-14T17:13:20-05:00"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date("2023-11-15T03:43:20+0530"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_deletion_date_at("2023-11-14 22:13:20.987", 0),
            Some(1_700_000_000)
        );
        // Leap day valid in 2024, invalid in 2023 / 2100.
        assert!(parse_deletion_date("2024-02-29T12:00:00").is_some());
        assert_eq!(parse_deletion_date("2023-02-29T12:00:00"), None);
        assert_eq!(parse_deletion_date("2100-02-29T12:00:00"), None);
        assert!(parse_deletion_date("2000-02-29T12:00:00").is_some());
        for bad in [
            "",
            "2023-13-01T00:00:00",
            "2023-04-31T00:00:00",
            "2023-01-01T24:00:00",
            "2023-01-01T00:00:60",
            "2023/01/01T00:00:00",
            "2023-01-01",
            "2023-01-01T00:00:00+15:00",
            "2023-01-01T00:00:00.",
            "not a date at all....",
        ] {
            assert_eq!(parse_deletion_date(bad), None, "{bad}");
        }
        assert_eq!(trash_age_days(0, 10 * 86_400 + 5), 10);
        assert_eq!(trash_age_days(100, 50), 0);
    }

    #[test]
    fn entries_stats_sort_search() {
        let base = temp_dir("entries");
        let trash = Trash::at(base.join("Trash"));
        seed(&trash, &base, "old.txt", b"12345", "2026-01-01T00:00:00");
        seed(
            &trash,
            &base,
            "new report.txt",
            b"1234567890",
            "2026-12-01T00:00:00",
        );
        let dir = base.join("work/folder");
        fs::create_dir_all(dir.join("inner")).unwrap();
        fs::write(dir.join("inner/a.bin"), [7u8; 100]).unwrap();
        trash.trash(&dir).unwrap();

        let newest = trash.entries(TrashSort::DeletedNewest).unwrap();
        assert_eq!(newest.len(), 3);
        assert_eq!(newest[1].item.original_name(), "new report.txt");
        assert_eq!(newest[2].item.original_name(), "old.txt");
        let by_size = trash.entries(TrashSort::SizeLargest).unwrap();
        assert_eq!(by_size[0].item.original_name(), "folder");
        assert_eq!(by_size[0].size.bytes, 100);
        assert_eq!(by_size[0].size.files, 1);
        assert!(by_size[0].size.dirs >= 2);
        let stats = trash.stats().unwrap();
        assert_eq!(stats.items, 3);
        assert_eq!(stats.dirs, 1);
        assert_eq!(stats.total_bytes, 115);
        assert!(stats.oldest_unix.is_some() && stats.newest_unix.is_some());
        let found = trash.search_entries("REPORT", TrashSort::NameAsc).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].age_days(parse_deletion_date("2026-12-11T00:00:00").unwrap()),
            Some(10)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_policies_and_batches() {
        let base = temp_dir("restore");
        let trash = Trash::at(base.join("Trash"));
        let a = seed(&trash, &base, "a.txt", b"from-trash", "2026-12-01T00:00:00");
        fs::write(&a.original_path, b"occupant").unwrap();
        // Fail leaves everything untouched.
        assert!(trash.restore_with(&a.name, RestorePolicy::Fail).is_err());
        assert_eq!(fs::read(&a.original_path).unwrap(), b"occupant");
        assert_eq!(trash.list().unwrap().len(), 1);
        // ReplaceFile swaps contents.
        let dest = trash
            .restore_with(&a.name, RestorePolicy::ReplaceFile)
            .unwrap();
        assert_eq!(dest, a.original_path);
        assert_eq!(fs::read(&dest).unwrap(), b"from-trash");
        assert!(trash.list().unwrap().is_empty());

        // Replace refuses directory payloads.
        let dir = base.join("work/d");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), b"x").unwrap();
        let d = trash.trash(&dir).unwrap();
        fs::create_dir_all(&d.original_path).unwrap();
        assert!(trash
            .restore_with(&d.name, RestorePolicy::ReplaceFile)
            .is_err());
        let sibling = trash
            .restore_with(&d.name, RestorePolicy::UniqueSibling)
            .unwrap();
        assert_ne!(sibling, d.original_path);
        assert!(sibling.join("x").exists());

        // restore_to + batch report with one bad name.
        let b = seed(&trash, &base, "b.txt", b"b", "2026-12-02T00:00:00");
        let c = seed(&trash, &base, "c.txt", b"c", "2026-12-03T00:00:00");
        let elsewhere = base.join("elsewhere");
        let restored = trash.restore_to(&b.name, &elsewhere).unwrap();
        assert_eq!(restored, elsewhere.join("b.txt"));
        let report = trash.restore_many(
            &[c.name.clone(), "missing".to_string()],
            RestorePolicy::UniqueSibling,
        );
        assert_eq!(report.done_count(), 1);
        assert_eq!(report.failed_count(), 1);
        assert!(!report.is_clean());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn retention_prune_plan_and_fingerprint() {
        let base = temp_dir("prune");
        let trash = Trash::at(base.join("Trash"));
        seed(
            &trash,
            &base,
            "ancient.txt",
            &[1u8; 10],
            "2026-01-01T00:00:00",
        );
        seed(&trash, &base, "mid.txt", &[2u8; 20], "2026-11-01T00:00:00");
        seed(
            &trash,
            &base,
            "fresh.txt",
            &[3u8; 30],
            "2026-12-17T00:00:00",
        );
        let now = parse_deletion_date("2026-12-18T00:00:00").unwrap();

        let unbounded = trash.plan_prune(&RetentionPolicy::default(), now).unwrap();
        assert!(unbounded.is_empty());
        assert_eq!(unbounded.kept_items, 3);

        let age = trash
            .plan_prune(
                &RetentionPolicy {
                    max_age_days: Some(30),
                    ..RetentionPolicy::default()
                },
                now,
            )
            .unwrap();
        assert_eq!(age.candidates.len(), 2);
        assert_eq!(age.bytes_to_reclaim, 30);
        assert!(matches!(
            age.candidates[0].reason,
            PruneReason::TooOld { .. }
        ));

        let count = trash
            .plan_prune(
                &RetentionPolicy {
                    max_items: Some(1),
                    ..RetentionPolicy::default()
                },
                now,
            )
            .unwrap();
        assert_eq!(count.candidates.len(), 2);
        assert_eq!(count.kept_items, 1);

        let size = trash
            .plan_prune(
                &RetentionPolicy {
                    max_total_bytes: Some(35),
                    ..RetentionPolicy::default()
                },
                now,
            )
            .unwrap();
        // Oldest first until <= 35: drop 10 + 20, keep 30.
        assert_eq!(size.candidates.len(), 2);
        assert_eq!(size.kept_bytes, 30);

        // Wrong fingerprint deletes nothing.
        assert!(trash.apply_prune(&age, "bogus").is_err());
        assert_eq!(trash.list().unwrap().len(), 3);
        let report = trash.apply_prune(&age, &age.fingerprint()).unwrap();
        assert_eq!(report.done_count(), 2);
        let left = trash.list().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].original_name(), "fresh.txt");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn health_and_orphan_purge() {
        let base = temp_dir("health");
        let trash = Trash::at(base.join("Trash"));
        seed(&trash, &base, "ok.txt", b"ok", "2026-12-01T00:00:00");
        fs::write(base.join("Trash/files/orphan.bin"), b"lost").unwrap();
        fs::write(
            base.join("Trash/info/gone.trashinfo"),
            "[Trash Info]\nPath=/tmp/gone.txt\nDeletionDate=2026-12-01T00:00:00\n",
        )
        .unwrap();
        fs::write(base.join("Trash/files/broken"), b"data").unwrap();
        fs::write(
            base.join("Trash/info/broken.trashinfo"),
            "[Trash Info]\nPath=relative/x.txt\nDeletionDate=2026-12-01T00:00:00\n",
        )
        .unwrap();
        let health = trash.health().unwrap();
        assert_eq!(health.healthy_items, 1);
        assert_eq!(health.orphan_files, vec!["orphan.bin".to_string()]);
        assert_eq!(health.orphan_infos, vec!["gone".to_string()]);
        assert_eq!(health.malformed_infos, vec!["broken".to_string()]);
        assert!(!health.is_clean());
        let purge = trash.purge_orphans().unwrap();
        assert_eq!(purge.files_removed, 1);
        assert_eq!(purge.infos_removed, 1);
        // Malformed-but-paired payload survives for manual rescue.
        assert!(base.join("Trash/files/broken").exists());
        assert_eq!(trash.list().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn directorysizes_round_trip() {
        let entries = vec![
            DirectorySize {
                name: "my folder".to_string(),
                name_os: OsString::from("my folder"),
                bytes: 4096,
                stamp: "20261218T184159".to_string(),
            },
            DirectorySize {
                name: "plain".to_string(),
                name_os: OsString::from("plain"),
                bytes: 0,
                stamp: "20261218T184159".to_string(),
            },
        ];
        let text = format_directorysizes(&entries);
        assert!(text.contains("4096 20261218T184159 my%20folder"));
        assert_eq!(parse_directorysizes(&text), entries);
        assert!(parse_directorysizes("garbage\n1 2 ../escape\n").is_empty());
        assert_eq!(directorysizes_stamp(1_700_000_000), "20231114T221320");

        let base = temp_dir("dirsizes");
        let trash = Trash::at(base.join("Trash"));
        let dir = base.join("work/big dir");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.bin"), [9u8; 50]).unwrap();
        trash.trash(&dir).unwrap();
        seed(&trash, &base, "file.txt", b"x", "2026-12-01T00:00:00");
        let written = trash.refresh_directory_sizes(1_700_000_000).unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].bytes, 50);
        assert_eq!(trash.directory_sizes(), written);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn volume_trash_choice() {
        let mount = Path::new("/media/usb");
        let candidates = volume_trash_candidates(mount, 1000);
        assert_eq!(candidates[0], PathBuf::from("/media/usb/.Trash/1000"));
        assert_eq!(candidates[1], PathBuf::from("/media/usb/.Trash-1000"));
        let home = Path::new("/home/u/.local/share/Trash");
        assert_eq!(
            choose_trash_root(home, Some(mount), 1000, true, &|_| false),
            home
        );
        assert_eq!(
            choose_trash_root(home, Some(mount), 1000, false, &|p| p
                == Path::new("/media/usb/.Trash/1000")),
            PathBuf::from("/media/usb/.Trash/1000")
        );
        assert_eq!(
            choose_trash_root(home, Some(mount), 1000, false, &|_| false),
            PathBuf::from("/media/usb/.Trash-1000")
        );
        assert_eq!(choose_trash_root(home, None, 1000, false, &|_| false), home);
    }

    #[test]
    fn mount_point_longest_prefix_overmount_and_prefix_trap() {
        let text = "\
36 25 8:1 / / rw,relatime - ext4 /dev/sda1 rw
37 36 8:2 / /home rw,relatime - ext4 /dev/sdb1 rw
38 36 0:40 / /media/usb\\040stick rw - vfat /dev/sdc1 rw
39 37 0:41 /sub /home/bind rw - ext4 /dev/sdb1 rw
40 36 8:3 / /media rw - ext4 /dev/sdd1 rw
41 36 8:4 / /media rw - ext4 /dev/sde1 rw
";
        let entries = crate::volumes::parse_mountinfo(text);
        let at = |p: &str| mount_point_for_path(&entries, Path::new(p));
        assert_eq!(at("/home/u/file.txt"), Some(PathBuf::from("/home")));
        assert_eq!(at("/home/bind/x"), Some(PathBuf::from("/home/bind")));
        // Prefix trap: /home2 is governed by /, not /home.
        assert_eq!(at("/home2/file.txt"), Some(PathBuf::from("/")));
        // Octal-escaped space in the mount point decodes.
        assert_eq!(
            at("/media/usb stick/photo.jpg"),
            Some(PathBuf::from("/media/usb stick"))
        );
        // Overmount: the later /media row shadows the earlier.
        assert_eq!(at("/media/other/x"), Some(PathBuf::from("/media")));
        assert_eq!(at("/etc/hosts"), Some(PathBuf::from("/")));
        // Relative paths never resolve to a guessed mount.
        assert_eq!(at("relative/file.txt"), None);
        assert_eq!(mount_point_for_path(&[], Path::new("/x")), None);
    }

    #[test]
    fn volume_trash_decision_matrix() {
        let home = Path::new("/home/u/.local/share/Trash");
        let mount = Path::new("/media/usb");
        let decide = |probe: VolumeTrashProbe| {
            decide_volume_trash_root(home, Some(mount), 1000, false, &probe)
        };
        // Nothing there: unprivileged fallback.
        assert_eq!(
            decide(VolumeTrashProbe::default()),
            PathBuf::from("/media/usb/.Trash-1000")
        );
        // Sticky shared .Trash, uid dir not yet created: spec
        // still prefers .Trash/<uid> (it will be created).
        assert_eq!(
            decide(VolumeTrashProbe {
                shared_trash_usable: true,
                ..Default::default()
            }),
            PathBuf::from("/media/usb/.Trash/1000")
        );
        // Planted unsafe uid dir: fall through to the fallback.
        assert_eq!(
            decide(VolumeTrashProbe {
                shared_trash_usable: true,
                uid_dir_unsafe: true,
                ..Default::default()
            }),
            PathBuf::from("/media/usb/.Trash-1000")
        );
        // Both candidates unsafe: home beats writing through a
        // planted symlink, even cross-volume.
        assert_eq!(
            decide(VolumeTrashProbe {
                shared_trash_usable: true,
                uid_dir_unsafe: true,
                fallback_unsafe: true,
                ..Default::default()
            }),
            home
        );
        assert_eq!(
            decide(VolumeTrashProbe {
                fallback_unsafe: true,
                ..Default::default()
            }),
            home
        );
        // Same volume / unknown mount always home.
        assert_eq!(
            decide_volume_trash_root(
                home,
                Some(mount),
                1000,
                true,
                &VolumeTrashProbe {
                    shared_trash_usable: true,
                    ..Default::default()
                }
            ),
            home
        );
        assert_eq!(
            decide_volume_trash_root(home, None, 1000, false, &VolumeTrashProbe::default()),
            home
        );
    }

    #[test]
    fn proc_status_uid_is_real_uid_only() {
        assert_eq!(
            parse_proc_status_uid("Name:\tcrabby\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        // Setuid elevation: real uid wins, not effective.
        assert_eq!(parse_proc_status_uid("Uid:\t1000\t0\t0\t0\n"), Some(1000));
        assert_eq!(parse_proc_status_uid("Uid:\n"), None);
        assert_eq!(parse_proc_status_uid("Uid:\troot\n"), None);
        assert_eq!(parse_proc_status_uid("Gid:\t1000\n"), None);
        assert_eq!(parse_proc_status_uid(""), None);
        #[cfg(target_os = "linux")]
        assert!(current_uid().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_planted_symlink_and_nonsticky_shared() {
        use std::os::unix::fs::PermissionsExt;
        let base = temp_dir("probe");
        let mount = base.join("mnt");
        fs::create_dir_all(&mount).unwrap();
        let uid = current_uid().unwrap_or(0);
        // Absent candidates: nothing usable, nothing unsafe.
        assert_eq!(probe_volume_trash(&mount, uid), VolumeTrashProbe::default());
        // Non-sticky shared .Trash is not the spec's shared trash.
        fs::create_dir_all(mount.join(".Trash")).unwrap();
        fs::set_permissions(mount.join(".Trash"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!probe_volume_trash(&mount, uid).shared_trash_usable);
        fs::set_permissions(mount.join(".Trash"), fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(probe_volume_trash(&mount, uid).shared_trash_usable);
        // Planted symlink at the fallback: unsafe, never used.
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, mount.join(format!(".Trash-{uid}"))).unwrap();
        let probe = probe_volume_trash(&mount, uid);
        assert!(probe.fallback_unsafe);
        assert!(!probe.fallback_usable);
        // A real uid-owned fallback dir is usable.
        fs::remove_file(mount.join(format!(".Trash-{uid}"))).unwrap();
        fs::create_dir_all(mount.join(format!(".Trash-{uid}"))).unwrap();
        assert!(probe_volume_trash(&mount, uid).fallback_usable);
        // End to end on this volume: trashing into the probed
        // root round-trips and restores.
        let root = decide_volume_trash_root(
            Path::new("/home/u/.local/share/Trash"),
            Some(&mount),
            uid,
            false,
            &probe_volume_trash(&mount, uid),
        );
        assert_eq!(root, mount.join(".Trash").join(uid.to_string()));
        let trash = Trash::at(&root);
        let victim = base.join("victim.txt");
        fs::write(&victim, b"v").unwrap();
        let item = trash.trash(&victim).unwrap();
        assert_eq!(trash.restore(&item.name).unwrap(), victim);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn for_path_missing_and_home_volume_stay_home() {
        // Missing file: no volume can be proven, home fallback.
        assert_eq!(
            Trash::for_path(Path::new("/definitely/not/here-0241.txt"), 1000).root(),
            Trash::home().root()
        );
        assert_eq!(
            Trash::for_path_current(Path::new("/definitely/not/here-0241.txt")).root(),
            Trash::home().root()
        );
    }

    #[test]
    fn recycle_info_v1_v2_and_scan() {
        // v2 round trip.
        let bytes = encode_recycle_info_v2(1234, 1_700_000_000, r"C:\Users\me\report.pdf");
        let info = parse_recycle_info(&bytes).unwrap();
        assert_eq!(info.version, 2);
        assert_eq!(info.original_size, 1234);
        assert_eq!(info.deleted_unix, 1_700_000_000);
        assert_eq!(info.original_path, r"C:\Users\me\report.pdf");
        // v1 fixed 260-unit path.
        let mut v1 = Vec::new();
        v1.extend_from_slice(&1u64.to_le_bytes());
        v1.extend_from_slice(&99u64.to_le_bytes());
        let filetime = (1_700_000_000i64 + 11_644_473_600) as u64 * 10_000_000;
        v1.extend_from_slice(&filetime.to_le_bytes());
        let mut units: Vec<u16> = r"D:\old.txt".encode_utf16().collect();
        units.resize(260, 0);
        for unit in units {
            v1.extend_from_slice(&unit.to_le_bytes());
        }
        let info = parse_recycle_info(&v1).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.original_path, r"D:\old.txt");
        // Truncated / unknown version rejected.
        assert!(parse_recycle_info(&bytes[..20]).is_none());
        let mut bad = bytes.clone();
        bad[0] = 9;
        assert!(parse_recycle_info(&bad).is_none());
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);

        let base = temp_dir("recycle");
        fs::write(base.join("$IABC123.pdf"), &bytes).unwrap();
        fs::write(base.join("$RABC123.pdf"), b"payload").unwrap();
        fs::write(base.join("$IORPHAN.txt"), &bytes).unwrap();
        fs::write(base.join("desktop.ini"), b"x").unwrap();
        let scanned = scan_recycle_bin(&base).unwrap();
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned.iter().filter(|e| e.payload_present).count(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn macos_trash_scan() {
        let base = temp_dir("mactrash");
        fs::write(base.join("a.txt"), b"hello").unwrap();
        fs::create_dir_all(base.join("folder")).unwrap();
        fs::write(base.join("folder/b.bin"), [1u8; 10]).unwrap();
        let entries = scan_macos_trash(&base).unwrap();
        assert_eq!(entries.len(), 2);
        let folder = entries.iter().find(|e| e.name == "folder").unwrap();
        assert!(folder.is_dir);
        assert_eq!(folder.size.bytes, 10);
        assert!(scan_macos_trash(&base.join("missing")).unwrap().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn sizing_never_follows_symlinks() {
        let base = temp_dir("links");
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("big.bin"), [5u8; 10_000]).unwrap();
        let dir = base.join("payload");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link")).unwrap();
        let size = trash_payload_size(&dir, TRASH_SIZE_MAX_ENTRIES);
        assert!(size.bytes < 1_000, "bytes {}", size.bytes);
        let bounded = trash_payload_size(&base, 1);
        assert!(bounded.truncated);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief_lane1_age_and_encode_extremes_no_overflow() {
        assert_eq!(trash_age_days(i64::MIN, i64::MAX), i64::MAX / 86_400);
        let bytes = encode_recycle_info_v2(1, i64::MAX, "C:\\a\0b.txt");
        let info = parse_recycle_info(&bytes).unwrap();
        assert!(!info.original_path.contains('\0'));
    }
    #[test]
    fn chief_lane1_directorysizes_rejects_traversal_and_bad_stamp() {
        let parsed = parse_directorysizes(
            "10 20260101T000000 ..\n10 bad stamp name\n10 20260101T000000 good\n",
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "good");
        let out = format_directorysizes(&[DirectorySize {
            name: "x".into(),
            name_os: OsString::from("x"),
            bytes: 1,
            stamp: "a\n999 20260101T000000 evil".into(),
        }]);
        assert_eq!(out.lines().count(), 1);
    }
    #[test]
    fn chief_lane1_prune_fingerprint_binds_original_path() {
        let mut a = PrunePlan::default();
        a.candidates.push(PruneCandidate {
            root: PathBuf::from("/trash"),
            name: "x".into(),
            name_os: OsString::from("x"),
            original_path: PathBuf::from("/a/x"),
            deletion_date: "d".into(),
            bytes: 1,
            reason: PruneReason::OverSizeCap,
        });
        let mut b = a.clone();
        b.candidates[0].original_path = PathBuf::from("/b/x");
        assert_ne!(a.fingerprint(), b.fingerprint());
    }
    #[test]
    fn chief_lane1_payload_size_bound_counts_before_stacking() {
        let dir = temp_dir("lane1-sizebound");
        for i in 0..50 {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }
        let size = trash_payload_size(&dir, 5);
        assert!(size.truncated);
        assert!(size.files <= 5, "{size:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn mount_entry(mount: &str) -> crate::volumes::MountEntry {
        crate::volumes::MountEntry {
            device: "/dev/x".into(),
            mount_point: PathBuf::from(mount),
            fs_type: "ext4".into(),
            options: "rw".into(),
            root: None,
        }
    }

    #[test]
    fn chief1011_discover_roots_hostile_mounts() {
        let home = PathBuf::from("/home/u/.local/share/Trash");
        let mounts = vec![
            mount_entry("/"),
            mount_entry("/media/usb"),
            mount_entry("/media/usb"), // duplicate mount collapses
            mount_entry("relative/mount"),
            mount_entry("/media/planted"),
            mount_entry("/media/both"),
            mount_entry("/media/none"),
        ];
        let probe = |mount: &Path, _uid: u32| match mount.to_str() {
            Some("/media/usb") => VolumeTrashProbe {
                fallback_usable: true,
                ..Default::default()
            },
            // Planted symlink at fallback, usable-looking shared
            // dir but unsafe uid dir: nothing listed.
            Some("/media/planted") => VolumeTrashProbe {
                shared_trash_usable: true,
                uid_dir_unsafe: true,
                fallback_unsafe: true,
                ..Default::default()
            },
            Some("/media/both") => VolumeTrashProbe {
                uid_dir_usable: true,
                fallback_usable: true,
                ..Default::default()
            },
            _ => VolumeTrashProbe::default(),
        };
        let roots = discover_trash_roots(&home, &mounts, 1000, &probe);
        let labels: Vec<String> = roots.iter().map(|r| r.root.display().to_string()).collect();
        assert_eq!(
            labels,
            vec![
                "/home/u/.local/share/Trash",
                "/media/usb/.Trash-1000",
                "/media/both/.Trash/1000",
                "/media/both/.Trash-1000",
            ]
        );
        assert!(roots[0].home);
        assert_eq!(roots[1].origin_label(), "/media/usb");
        // Cap: a mount table full of usable volumes stops at max.
        let many: Vec<_> = (0..500).map(|i| mount_entry(&format!("/m{i}"))).collect();
        let all = |_: &Path, _: u32| VolumeTrashProbe {
            fallback_usable: true,
            ..Default::default()
        };
        assert_eq!(
            discover_trash_roots(&home, &many, 1000, &all).len(),
            TRASH_MAX_ROOTS
        );
    }

    fn two_root_fixture(tag: &str) -> (PathBuf, MultiTrash, Trash, Trash) {
        let base = temp_dir(tag);
        let home_trash = Trash::at(base.join("home/Trash"));
        let usb_trash = Trash::at(base.join("usb/.Trash-1000"));
        let multi = MultiTrash::new(vec![
            TrashRootRef::home(base.join("home/Trash")),
            TrashRootRef::volume(base.join("usb/.Trash-1000"), base.join("usb")),
        ]);
        (base, multi, home_trash, usb_trash)
    }

    #[test]
    fn chief1341_router_caches_per_parent_and_bounds() {
        let base = temp_dir("chief1341-router");
        let vol_a = base.join("volA");
        let vol_b = base.join("volB");
        fs::create_dir_all(vol_a.join("sub")).unwrap();
        fs::create_dir_all(vol_b.join("sub")).unwrap();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let counter = calls.clone();
        let (a_root, b_root) = (base.join("trashA"), base.join("trashB"));
        let (a2, b2) = (a_root.clone(), b_root.clone());
        let vol_b_marker = vol_b.clone();
        let mut router = TrashRouter::with_resolver(move |path| {
            counter.set(counter.get() + 1);
            if path.starts_with(&vol_b_marker) {
                Trash::at(b2.clone())
            } else {
                Trash::at(a2.clone())
            }
        });
        // Same parent twice: one resolution.
        assert_eq!(router.route(&vol_a.join("sub/one.txt")).root(), a_root);
        assert_eq!(router.route(&vol_a.join("sub/two.txt")).root(), a_root);
        assert_eq!(calls.get(), 1);
        // Other volume: its own root; roots_used names both.
        assert_eq!(router.route(&vol_b.join("sub/three.txt")).root(), b_root);
        assert_eq!(router.roots_used(), vec![a_root.clone(), b_root]);
        assert_eq!(router.cached_parents(), 2);
        // Fixed router pins everything to one root.
        let mut fixed = TrashRouter::fixed(Trash::at(base.join("only")));
        assert_eq!(
            fixed.route(&vol_b.join("sub/x.txt")).root(),
            base.join("only")
        );
        // Cache is bounded: flooding parents evicts, never grows
        // past the cap.
        let mut flood = TrashRouter::fixed(Trash::at(base.join("only")));
        for n in 0..(TRASH_ROUTER_CACHE_CAP + 40) {
            flood.route(&base.join(format!("missing-{n}/file.txt")));
        }
        assert_eq!(flood.cached_parents(), TRASH_ROUTER_CACHE_CAP);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1011_same_name_two_volumes_never_cross() {
        let (base, multi, home_trash, usb_trash) = two_root_fixture("chief1011-cross");
        // Same original name, same trash name, different content
        // and different original locations per volume.
        seed(
            &home_trash,
            &base.join("h"),
            "report.txt",
            b"home-copy",
            "2026-12-01T00:00:00",
        );
        seed(
            &usb_trash,
            &base.join("u"),
            "report.txt",
            b"usb-copy!",
            "2026-12-02T00:00:00",
        );
        let listing = multi.entries(TrashSort::DeletedNewest);
        assert!(listing.problems.is_empty(), "{:?}", listing.problems);
        assert_eq!(listing.entries.len(), 2);
        assert_eq!(
            listing.entries[0].root.origin_label(),
            base.join("usb").display().to_string()
        );
        let keys: Vec<_> = listing.entries.iter().map(|e| e.key()).collect();
        assert_ne!(keys[0], keys[1]);
        assert_eq!(keys[0].name, keys[1].name);
        // Delete the USB copy only; home copy survives intact.
        multi.delete_item(&keys[0]).unwrap();
        let after = multi.entries(TrashSort::DeletedNewest);
        assert_eq!(after.entries.len(), 1);
        assert!(after.entries[0].root.home);
        // Restore routes to the home item's original location.
        let dest = multi
            .restore_with(&after.entries[0].key(), RestorePolicy::Fail)
            .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"home-copy");
        // Unknown root is refused by name, never guessed.
        let bogus = TrashEntryKey {
            root: base.join("elsewhere"),
            name: "report.txt".into(),
            name_os: OsString::from("report.txt"),
        };
        assert!(multi.delete_item(&bogus).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1011_bad_root_reported_others_still_list() {
        let (base, _multi, home_trash, _usb) = two_root_fixture("chief1011-badroot");
        seed(
            &home_trash,
            &base.join("h"),
            "keep.txt",
            b"x",
            "2026-12-01T00:00:00",
        );
        // A root whose info/ is a plain file: listing must fail
        // for that root only. (list() errors on unreadable info
        // dir only if it exists as non-dir on this platform;
        // either way the healthy root must still show.)
        let bad_root = base.join("bad/.Trash-1000");
        fs::create_dir_all(bad_root.join("files")).unwrap();
        fs::write(bad_root.join("info"), b"not a dir").unwrap();
        let multi = MultiTrash::new(vec![
            TrashRootRef::home(base.join("home/Trash")),
            TrashRootRef::volume(bad_root.clone(), base.join("bad")),
            // Duplicate root collapses.
            TrashRootRef::home(base.join("home/Trash")),
        ]);
        assert_eq!(multi.roots().len(), 2);
        let listing = multi.entries(TrashSort::DeletedNewest);
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].entry.item.original_name(), "keep.txt");
        let (stats, _) = multi.stats();
        assert_eq!(stats.items, 1);
        // Search by volume origin and by name.
        assert_eq!(
            multi
                .search_entries("keep", TrashSort::NameAsc)
                .entries
                .len(),
            1
        );
        assert_eq!(
            multi
                .search_entries("no-match-zzz", TrashSort::NameAsc)
                .entries
                .len(),
            0
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1011_global_prune_health_empty_across_roots() {
        let (base, multi, home_trash, usb_trash) = two_root_fixture("chief1011-prune");
        seed(
            &home_trash,
            &base.join("h"),
            "old-home.txt",
            b"1234567890",
            "2026-01-01T00:00:00",
        );
        seed(
            &usb_trash,
            &base.join("u"),
            "old-usb.txt",
            b"1234567890",
            "2026-01-02T00:00:00",
        );
        seed(
            &usb_trash,
            &base.join("u"),
            "new-usb.txt",
            b"12",
            "2026-12-20T00:00:00",
        );
        // Orphan payload on the USB root only.
        fs::write(usb_trash.files_dir().join("orphan.bin"), b"junk").unwrap();
        let health = multi.health();
        assert_eq!(health.healthy_items(), 3);
        assert_eq!(health.orphan_count(), 1);
        let (purge, problems) = multi.purge_orphans();
        assert!(problems.is_empty());
        assert_eq!(purge.files_removed, 1);
        // Global count cap of 1 keeps only the newest overall.
        let now = parse_deletion_date("2026-12-22T00:00:00").unwrap();
        let policy = RetentionPolicy {
            max_items: Some(1),
            ..Default::default()
        };
        let (plan, problems) = multi.plan_prune(&policy, now);
        assert!(problems.is_empty());
        assert_eq!(plan.candidates.len(), 2);
        assert!(plan
            .candidates
            .iter()
            .any(|c| c.root == base.join("home/Trash")));
        assert!(plan
            .candidates
            .iter()
            .any(|c| c.root == base.join("usb/.Trash-1000")));
        // Wrong fingerprint deletes nothing.
        assert!(multi.apply_prune(&plan, "bogus").is_err());
        assert_eq!(multi.entries(TrashSort::DeletedNewest).entries.len(), 3);
        let report = multi.apply_prune(&plan, &plan.fingerprint()).unwrap();
        assert_eq!(report.done_count(), 2, "{report:?}");
        let left = multi.entries(TrashSort::DeletedNewest);
        assert_eq!(left.entries.len(), 1);
        assert_eq!(left.entries[0].entry.item.original_name(), "new-usb.txt");
        // Empty sweeps every root.
        let (removed, problems) = multi.empty_all();
        assert!(problems.is_empty());
        assert_eq!(removed, 1);
        assert!(multi.entries(TrashSort::DeletedNewest).entries.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1011_seeded_multi_root_model() {
        // Seeded scatter over 4 roots; merged listing must equal
        // the naive concatenation sorted by (date desc, key),
        // and batch delete of a seeded subset removes exactly it.
        let base = temp_dir("chief1011-seeded");
        let mut roots = Vec::new();
        let mut expected: Vec<(i64, TrashEntryKey)> = Vec::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for r in 0..4 {
            let root = base.join(format!("vol{r}/.Trash-1000"));
            roots.push(TrashRootRef::volume(
                root.clone(),
                base.join(format!("vol{r}")),
            ));
            let trash = Trash::at(&root);
            for i in 0..12 {
                let day = 1 + (next() % 28);
                let date = format!("2026-11-{day:02}T00:00:00");
                // Same name in every root on purpose.
                let item = seed(
                    &trash,
                    &base.join(format!("work{r}-{i}")),
                    &format!("file{i}.txt"),
                    b"data",
                    &date,
                );
                expected.push((
                    parse_deletion_date(&date).unwrap(),
                    TrashEntryKey {
                        root: root.clone(),
                        name: item.name.clone(),
                        name_os: item.name_os.clone(),
                    },
                ));
            }
        }
        let multi = MultiTrash::new(roots);
        let listing = multi.entries(TrashSort::DeletedNewest);
        assert!(listing.problems.is_empty(), "{:?}", listing.problems);
        expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let got: Vec<_> = listing.entries.iter().map(|e| e.key()).collect();
        let want: Vec<_> = expected.iter().map(|(_, k)| k.clone()).collect();
        assert_eq!(got, want);
        let subset: Vec<_> = want.iter().step_by(3).cloned().collect();
        let report = multi.delete_many(&subset);
        assert_eq!(report.done_count(), subset.len(), "{report:?}");
        let left: Vec<_> = multi
            .entries(TrashSort::DeletedNewest)
            .entries
            .iter()
            .map(|e| e.key())
            .collect();
        assert_eq!(left.len(), want.len() - subset.len());
        for key in &subset {
            assert!(!left.contains(key));
        }
        let _ = fs::remove_dir_all(&base);
    }
    #[cfg(unix)]
    #[test]
    fn directorysizes_non_utf8_round_trip() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(b"dir-\xff".to_vec());
        let entries = vec![DirectorySize {
            name: raw.to_string_lossy().into_owned(),
            name_os: raw,
            bytes: 42,
            stamp: "20261218T184159".to_string(),
        }];
        let text = format_directorysizes(&entries);
        assert!(text.contains("dir-%FF"), "text: {text}");
        assert_eq!(parse_directorysizes(&text), entries);
        // Control-byte and separator names never parse back in.
        assert!(parse_directorysizes("1 20260101T000000 a%00b\n").is_empty());
        assert!(parse_directorysizes("1 20260101T000000 a%2Fb\n").is_empty());
        assert!(parse_directorysizes("1 20260101T000000 a%0Ab\n").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn health_and_purge_non_utf8_orphans() {
        use std::os::unix::ffi::OsStringExt;
        let base = temp_dir("health-nonutf8");
        let trash = Trash::at(base.join("Trash"));
        seed(&trash, &base, "ok.txt", b"ok", "2026-12-01T00:00:00");
        let raw = OsString::from_vec(b"orphan-\xff.bin".to_vec());
        fs::write(base.join("Trash/files").join(&raw), b"lost").unwrap();
        let raw_info = OsString::from_vec(b"gone-\xfe.trashinfo".to_vec());
        fs::write(
            base.join("Trash/info").join(&raw_info),
            "[Trash Info]\nPath=/tmp/gone.txt\nDeletionDate=2026-12-01T00:00:00\n",
        )
        .unwrap();
        let health = trash.health().unwrap();
        assert_eq!(health.healthy_items, 1);
        assert_eq!(health.orphan_files.len(), 1);
        assert_eq!(health.orphan_infos.len(), 1);
        let purge = trash.purge_orphans().unwrap();
        assert_eq!(purge.files_removed, 1);
        assert_eq!(purge.infos_removed, 1);
        assert!(trash.health().unwrap().is_clean());
        assert_eq!(trash.list().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prune_fingerprint_distinguishes_lossy_twins() {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mk = |raw: &[u8]| {
                let mut plan = PrunePlan::default();
                plan.candidates.push(PruneCandidate {
                    root: PathBuf::from("/trash"),
                    name: "a-\u{fffd}".into(),
                    name_os: OsString::from_vec(raw.to_vec()),
                    original_path: PathBuf::from("/a/x"),
                    deletion_date: "d".into(),
                    bytes: 1,
                    reason: PruneReason::OverSizeCap,
                });
                plan
            };
            assert_ne!(mk(b"a-\xff").fingerprint(), mk(b"a-\xfe").fingerprint());
        }
    }

    #[test]
    fn local_deletion_date_round_trips_through_parse() {
        // Writer spelling (local wall clock) parsed back at the
        // same offset is the original instant, both hemispheres.
        for offset in [-720, -300, 0, 330, 840] {
            for unix in [0, 1_700_000_000, 1_800_000_000] {
                let written = crate::trash::format_local_datetime(unix, offset);
                assert_eq!(parse_deletion_date_at(&written, offset), Some(unix));
            }
        }
    }
}
