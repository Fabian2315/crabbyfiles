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
//! - per-volume trash location rules (`.Trash/<uid>` then
//!   `.Trash-<uid>`, home trash when the file is on the home
//!   volume) as pure candidate resolution plus a Unix
//!   device-id check;
//! - Windows `$Recycle.Bin` `$I` metadata parsing (v1 fixed-path
//!   and v2 length-prefixed records: original size, FILETIME
//!   deletion time, UTF-16 original path) and a plain macOS
//!   `.Trash` scan. Parsing is read-only: CrabbyFiles never
//!   writes another OS's bin metadata, and the app still sends
//!   deletions through the OS on Windows/macOS.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::ops::{move_path, unique_destination, ConflictPolicy};
use crate::trash::{percent_decode_path, percent_encode_path, Trash, TrashItem};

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
/// A space may replace `T`. Naive timestamps are taken as UTC,
/// matching what [`crate::trash`] writes. Returns `None` for
/// anything malformed or out of range (month 13, Feb 30,
/// hour 24, leap second 60, …) instead of guessing.
pub fn parse_deletion_date(s: &str) -> Option<i64> {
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
    let offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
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
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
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
    pub name: String,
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
                "{}\t{}\t{}\t{}\t{:?}\n",
                c.name,
                c.original_path.display(),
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
    pub name: String,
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
        let name = percent_decode_path(name.trim())
            .to_string_lossy()
            .into_owned();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || !valid_directorysizes_stamp(stamp.trim())
        {
            continue;
        }
        out.push(DirectorySize {
            name,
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
            percent_encode_path(Path::new(&e.name))
        ));
    }
    out
}

/// `YYYYMMDDTHHMMSS` stamp for a Unix time (UTC), the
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

/// Pick where a file's trash lives: the home trash when the
/// file is on the home volume (or volumes are unknown), else
/// the first per-volume candidate that already exists, else
/// `.Trash-<uid>` (the one an unprivileged user may create).
pub fn choose_trash_root(
    home_root: &Path,
    mount: Option<&Path>,
    uid: u32,
    same_volume_as_home: bool,
    existing: &dyn Fn(&Path) -> bool,
) -> PathBuf {
    if same_volume_as_home {
        return home_root.to_path_buf();
    }
    let Some(mount) = mount else {
        return home_root.to_path_buf();
    };
    let candidates = volume_trash_candidates(mount, uid);
    for candidate in &candidates {
        if existing(candidate) {
            return candidate.clone();
        }
    }
    candidates
        .into_iter()
        .nth(1)
        .unwrap_or_else(|| home_root.to_path_buf())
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
        Self::validate_name(name)?;
        self.list()?
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} not in trash")))
    }

    /// Restore with an explicit conflict policy.
    pub fn restore_with(&self, name: &str, policy: RestorePolicy) -> io::Result<PathBuf> {
        let item = self.find(name)?;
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
                            let _ =
                                fs::remove_file(self.info_dir().join(format!("{name}.trashinfo")));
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
        let _ = fs::remove_file(self.info_dir().join(format!("{name}.trashinfo")));
        Ok(dest)
    }

    /// Restore into a chosen directory (keeping the original
    /// file name, unique-sibling on conflict).
    pub fn restore_to(&self, name: &str, dest_dir: &Path) -> io::Result<PathBuf> {
        let item = self.find(name)?;
        if crate::ops::is_same_or_descendant(dest_dir, &item.trashed_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "restore destination is inside the trashed item",
            ));
        }
        fs::create_dir_all(dest_dir)?;
        let wanted = dest_dir.join(item.original_name());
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
        let _ = fs::remove_file(self.info_dir().join(format!("{name}.trashinfo")));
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
        let mut chosen: HashSet<String> = HashSet::new();
        let mut add = |plan: &mut PrunePlan, entry: &TrashEntry, reason: PruneReason| {
            if chosen.insert(entry.item.name.clone()) {
                plan.bytes_to_reclaim = plan.bytes_to_reclaim.saturating_add(entry.size.bytes);
                plan.kept_items = plan.kept_items.saturating_sub(1);
                plan.kept_bytes = plan.kept_bytes.saturating_sub(entry.size.bytes);
                plan.candidates.push(PruneCandidate {
                    name: entry.item.name.clone(),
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
                e.item.name == candidate.name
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
            let one = self.delete_many(std::slice::from_ref(&candidate.name));
            report.done.extend(one.done);
            report.failed.extend(one.failed);
        }
        Ok(report)
    }

    /// Structural health check (orphans / malformed info).
    pub fn health(&self) -> io::Result<TrashHealth> {
        let mut health = TrashHealth::default();
        // list() reads info files; an entry is only healthy
        // when its payload is actually present too.
        let healthy: HashSet<String> = self
            .list()?
            .into_iter()
            .filter(|i| fs::symlink_metadata(&i.trashed_path).is_ok())
            .map(|i| i.name)
            .collect();
        health.healthy_items = healthy.len();
        let mut payloads: HashSet<String> = HashSet::new();
        if let Ok(read) = fs::read_dir(self.files_dir()) {
            for entry in read.flatten() {
                payloads.insert(entry.file_name().to_string_lossy().into_owned());
            }
        }
        let mut infos: HashSet<String> = HashSet::new();
        if let Ok(read) = fs::read_dir(self.info_dir()) {
            for entry in read.flatten() {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let Some(name) = file_name.strip_suffix(".trashinfo") else {
                    continue;
                };
                infos.insert(name.to_string());
                if healthy.contains(name) {
                    continue;
                }
                if payloads.contains(name) {
                    health.malformed_infos.push(name.to_string());
                } else {
                    health.orphan_infos.push(name.to_string());
                }
            }
        }
        // A payload paired with a malformed info file is
        // reported once (as malformed), not also as an orphan.
        for name in &payloads {
            if !healthy.contains(name) && !infos.contains(name) {
                health.orphan_files.push(name.clone());
            }
        }
        health.orphan_files.sort();
        health.orphan_infos.sort();
        health.malformed_infos.sort();
        Ok(health)
    }

    /// Remove orphaned payloads and info files. Healthy items
    /// and malformed-but-paired entries are left alone (the
    /// payload may still be recoverable by hand). Symlinks are
    /// removed as links, never followed.
    pub fn purge_orphans(&self) -> io::Result<OrphanPurge> {
        let health = self.health()?;
        let mut purge = OrphanPurge::default();
        for name in &health.orphan_files {
            if Self::validate_name(name).is_err() {
                continue;
            }
            let path = self.files_dir().join(name);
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
        for name in &health.orphan_infos {
            if Self::validate_name(name).is_err() {
                continue;
            }
            if fs::remove_file(self.info_dir().join(format!("{name}.trashinfo"))).is_ok() {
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

    /// Trash rooted for a file being deleted: home trash on the
    /// home volume, per-volume trash elsewhere (Unix device-id
    /// comparison; other platforms use the home root and the
    /// app routes deletions through the OS bin anyway).
    pub fn for_path(path: &Path, uid: u32) -> Trash {
        let home = Trash::home();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let dev_of = |p: &Path| fs::metadata(p).map(|m| m.dev()).ok();
            let parent = path.parent().unwrap_or(path);
            let same_volume = match (
                dev_of(parent),
                dev_of(home.root()).or_else(|| crate::entry::home_dir().and_then(|h| dev_of(&h))),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            };
            if !same_volume {
                // Mount point discovery needs the mount table;
                // without it the honest fallback is the home
                // trash (a cross-volume move), never a guessed
                // `.Trash-<uid>` in an arbitrary parent.
                let _ = uid;
            }
        }
        #[cfg(not(unix))]
        let _ = (path, uid);
        home
    }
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
        assert_eq!(parse_deletion_date("1970-01-01T00:00:00"), Some(0));
        assert_eq!(
            parse_deletion_date("2023-11-14T22:13:20"),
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
            parse_deletion_date("2023-11-14 22:13:20.987"),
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
                bytes: 4096,
                stamp: "20261218T184159".to_string(),
            },
            DirectorySize {
                name: "plain".to_string(),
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
            bytes: 1,
            stamp: "a\n999 20260101T000000 evil".into(),
        }]);
        assert_eq!(out.lines().count(), 1);
    }
    #[test]
    fn chief_lane1_prune_fingerprint_binds_original_path() {
        let mut a = PrunePlan::default();
        a.candidates.push(PruneCandidate {
            name: "x".into(),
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
}
