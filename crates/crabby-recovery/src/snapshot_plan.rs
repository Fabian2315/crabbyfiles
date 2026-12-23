//! Snapshot / restore *planning*: manifests, diffs, integrity
//! verification planning, retention thinning and restore plans.
//!
//! Honesty boundary (same posture as the rest of crabby-recovery):
//! this module computes what *would* be captured, changed, kept,
//! pruned or restored, and verifies checksums of data it is handed.
//! It never copies, deletes or restores a single byte, and every
//! plan it produces says so. Execution needs a privileged helper
//! that does not exist yet; a plan is the reviewable artifact that
//! helper would one day consume.

use std::collections::BTreeMap;

use crate::{format_bytes, now_unix, sane_point_time, sanitize_text, RestorePoint, SnapshotKind};

/// One file in a snapshot manifest. `sha256_hex` is `None` when the
/// source provider did not record a checksum — verification then
/// reports the entry as unverifiable instead of pretending it
/// checked something.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub size_bytes: u64,
    pub modified_unix: i64,
    pub sha256_hex: Option<String>,
}

impl ManifestEntry {
    /// Build an entry from in-memory contents, hashing with the
    /// workspace's audited pure-Rust SHA-256 (foundation::crypto).
    pub fn from_contents(path: &str, contents: &[u8], modified_unix: i64) -> Self {
        Self {
            path: path.to_string(),
            size_bytes: contents.len() as u64,
            modified_unix,
            sha256_hex: Some(sha256_hex(contents)),
        }
    }
}

/// SHA-256 of `data` as lower-case hex.
pub fn sha256_hex(data: &[u8]) -> String {
    foundation::audit::to_hex(&foundation::crypto::sha256(data))
}

/// A point-in-time file manifest for one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub snapshot_id: String,
    pub created_unix: i64,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    pub fn total_bytes(&self) -> u64 {
        // Saturating: hostile sizes must not overflow-panic or wrap.
        self.entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes))
    }
    /// Paths appearing more than once (sorted, unique). A
    /// duplicate is reported, never silently collapsed.
    pub fn duplicate_paths(&self) -> Vec<String> {
        // Exact duplicates AND aliases that collide on the
        // filesystems a restore may land on: case-insensitive
        // (Windows/macOS), separator-insensitive, trailing
        // dot/space stripping (Windows), and decomposed vs
        // precomposed accents (macOS). Two entries that would
        // write the same file are duplicates, however spelled.
        let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for e in &self.entries {
            groups
                .entry(path_alias_key(&e.path))
                .or_default()
                .push(e.path.clone());
        }
        let mut dup = std::collections::BTreeSet::new();
        for paths in groups.values() {
            if paths.len() > 1 {
                // Exact-duplicate spelling collapses to one
                // reported path; distinct alias spellings are
                // each reported so the collision is visible.
                for p in paths {
                    dup.insert(p.clone());
                }
            }
        }
        dup.into_iter().collect()
    }
    /// Entries whose recorded checksum is present but malformed
    /// (not 64 lower-case hex): present-but-unusable is not
    /// "checksummed", and must never verify or diff as equal.
    pub fn malformed_checksum_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .entries
            .iter()
            .filter(|e| {
                e.sha256_hex
                    .as_deref()
                    .is_some_and(|h| !valid_sha256_hex(h))
            })
            .map(|e| e.path.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }
    /// Paths that escape the snapshot root or are unusable:
    /// absolute, `..` components, empty, or control characters.
    /// Manifest paths are relative to the snapshot root.
    pub fn invalid_paths(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .entries
            .iter()
            .map(|e| e.path.clone())
            .filter(|path| !manifest_path_ok(path))
            .collect();
        out.sort();
        out.dedup();
        out
    }
    pub fn checksummed_entries(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.sha256_hex.as_deref().is_some_and(valid_sha256_hex))
            .count()
    }
    fn by_path(&self) -> BTreeMap<&str, &ManifestEntry> {
        // First occurrence wins; duplicates are reported via
        // duplicate_paths(), not collapsed silently.
        let mut map = BTreeMap::new();
        for e in &self.entries {
            map.entry(e.path.as_str()).or_insert(e);
        }
        map
    }
}

pub fn valid_sha256_hex(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn path_alias_key(path: &str) -> String {
    // Fold spellings that collide on case-insensitive /
    // normalization-insensitive filesystems a restore may land
    // on: case, precomposed vs decomposed accents (Latin-1 and
    // Latin Extended-A), ß/ss, æ/ae, œ/oe, ligatures, and
    // fullwidth ASCII. Two entries that would write the same
    // file are duplicates, however spelled.
    fn fold(c: char, out: &mut String) {
        // Fullwidth ASCII folds to ASCII (incl. separators,
        // handled by the split below via their folded form).
        let c = if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
            char::from_u32(c as u32 - 0xfee0).unwrap_or(c)
        } else {
            c
        };
        for c in c.to_lowercase() {
            match c {
                // Combining marks: decomposed accents alias the
                // precomposed spelling folded below.
                '\u{300}'..='\u{36f}'
                | '\u{1ab0}'..='\u{1aff}'
                | '\u{1dc0}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20ff}'
                | '\u{fe20}'..='\u{fe2f}' => {}
                '\u{df}' => out.push_str("ss"),
                '\u{e6}' => out.push_str("ae"),
                '\u{153}' => out.push_str("oe"),
                '\u{133}' => out.push_str("ij"),
                '\u{fe}' => out.push_str("th"),
                '\u{fb00}' => out.push_str("ff"),
                '\u{fb01}' => out.push_str("fi"),
                '\u{fb02}' => out.push_str("fl"),
                '\u{fb03}' => out.push_str("ffi"),
                '\u{fb04}' => out.push_str("ffl"),
                '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
                '\u{e0}'..='\u{e5}' | '\u{100}'..='\u{105}' => out.push('a'),
                '\u{e7}' | '\u{106}'..='\u{10d}' => out.push('c'),
                '\u{f0}' | '\u{10e}'..='\u{111}' => out.push('d'),
                '\u{e8}'..='\u{eb}' | '\u{112}'..='\u{11b}' => out.push('e'),
                '\u{11c}'..='\u{123}' => out.push('g'),
                '\u{124}'..='\u{127}' => out.push('h'),
                '\u{ec}'..='\u{ef}' | '\u{128}'..='\u{131}' => out.push('i'),
                '\u{134}' | '\u{135}' => out.push('j'),
                '\u{136}'..='\u{138}' => out.push('k'),
                '\u{139}'..='\u{142}' => out.push('l'),
                '\u{f1}' | '\u{143}'..='\u{14b}' => out.push('n'),
                '\u{f2}'..='\u{f6}' | '\u{f8}' | '\u{14c}'..='\u{151}' => out.push('o'),
                '\u{154}'..='\u{159}' => out.push('r'),
                '\u{15a}'..='\u{161}' | '\u{17f}' => out.push('s'),
                '\u{162}'..='\u{167}' => out.push('t'),
                '\u{f9}'..='\u{fc}' | '\u{168}'..='\u{173}' => out.push('u'),
                '\u{174}' | '\u{175}' => out.push('w'),
                '\u{fd}' | '\u{ff}' | '\u{176}'..='\u{178}' => out.push('y'),
                '\u{179}'..='\u{17e}' => out.push('z'),
                c => out.push(c),
            }
        }
    }
    path.split(['/', '\\', '\u{ff0f}', '\u{ff3c}'])
        .map(|part| {
            let mut key = String::new();
            for c in part.trim_end_matches(['.', ' ']).chars() {
                fold(c, &mut key);
            }
            key
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn manifest_path_ok(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 {
        return false;
    }
    // ':' (ADS/drive) and the rest of the Windows-invalid set:
    // a restore landing on Windows cannot create these names,
    // so the manifest entry is invalid, not merely unusual.
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains([':', '<', '>', '"', '|', '?', '*'])
    {
        return false;
    }
    if path
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return false;
    }
    // No empty, `.` or `..` components, no trailing dot/space
    // (Windows strips them, aliasing another file), no reserved
    // device names, no over-long components.
    path.split(['/', '\\']).all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.len() <= 255
            && !part.ends_with('.')
            && !part.ends_with(' ')
            && !matches!(
                part.split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(['.', ' '])
                    .to_ascii_uppercase()
                    .as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "CONIN$"
                    | "CONOUT$"
                    | "CLOCK$"
                    | "COM0"
                    | "COM\u{b9}"
                    | "COM\u{b2}"
                    | "COM\u{b3}"
                    | "LPT0"
                    | "LPT\u{b9}"
                    | "LPT\u{b2}"
                    | "LPT\u{b3}"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            )
    })
}

/// What changed between two manifests (older -> newer). This is
/// the "what would a restore actually touch" answer: restoring
/// `older` over a system matching `newer` reverts `changed`,
/// brings back `removed`, and deletes `added` (which is exactly
/// why restore stays gated).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: usize,
    /// Bytes that differ (added + removed + new size of changed).
    pub differing_bytes: u64,
    /// Duplicate paths in either manifest (reported, not collapsed).
    pub duplicates: Vec<String>,
    /// Escaping/invalid paths in either manifest.
    pub invalid_paths: Vec<String>,
}

impl ManifestDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.duplicates.is_empty()
            && self.invalid_paths.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return format!("No differences ({} files unchanged)", self.unchanged);
        }
        format!(
            "{} added, {} removed, {} changed, {} unchanged ({} differ)",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged,
            format_bytes(self.differing_bytes)
        )
    }
}

/// Diff two manifests. An entry counts as changed when its size or
/// checksum differs; when neither side has a checksum, mtime is
/// the fallback signal and is labelled as such by callers.
pub fn diff_manifests(older: &Manifest, newer: &Manifest) -> ManifestDiff {
    let old = older.by_path();
    let new = newer.by_path();
    let mut diff = ManifestDiff::default();
    for (path, entry) in &new {
        match old.get(path) {
            None => {
                diff.added.push(path.to_string());
                diff.differing_bytes = diff.differing_bytes.saturating_add(entry.size_bytes);
            }
            Some(prev) => {
                let changed = prev.size_bytes != entry.size_bytes
                    || match (&prev.sha256_hex, &entry.sha256_hex) {
                        // Malformed checksums prove nothing:
                        // identical garbage on both sides is
                        // changed/unproven, never unchanged.
                        (Some(a), Some(b)) if valid_sha256_hex(a) && valid_sha256_hex(b) => a != b,
                        (Some(_), Some(_)) => true,
                        (None, None) => prev.modified_unix != entry.modified_unix,
                        // One-sided checksum: content equality is
                        // unproven, never "unchanged" by mtime.
                        _ => true,
                    };
                if changed {
                    diff.changed.push(path.to_string());
                    diff.differing_bytes = diff.differing_bytes.saturating_add(entry.size_bytes);
                } else {
                    diff.unchanged += 1;
                }
            }
        }
    }
    for (path, entry) in &old {
        if !new.contains_key(path) {
            diff.removed.push(path.to_string());
            diff.differing_bytes = diff.differing_bytes.saturating_add(entry.size_bytes);
        }
    }
    diff.added.sort();
    diff.removed.sort();
    diff.changed.sort();
    let mut duplicates = older.duplicate_paths();
    duplicates.extend(newer.duplicate_paths());
    // Alias collisions across the two manifests: 'Docs/A.txt'
    // vs 'docs/a.txt' write the same file on a case-insensitive
    // restore target, however clean each side looks alone.
    {
        let mut by_alias: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for e in older.entries.iter().chain(newer.entries.iter()) {
            by_alias
                .entry(path_alias_key(&e.path))
                .or_default()
                .push(e.path.clone());
        }
        for paths in by_alias.values() {
            let mut distinct: Vec<&String> = paths.iter().collect();
            distinct.sort();
            distinct.dedup();
            if distinct.len() > 1 {
                duplicates.extend(distinct.into_iter().cloned());
            }
        }
    }
    duplicates.sort();
    duplicates.dedup();
    diff.duplicates = duplicates;
    let mut invalid = older.invalid_paths();
    invalid.extend(newer.invalid_paths());
    // Malformed-checksum entries ride in invalid_paths so
    // is_empty()/summary consumers cannot read the diff clean.
    invalid.extend(older.malformed_checksum_paths());
    invalid.extend(newer.malformed_checksum_paths());
    invalid.sort();
    invalid.dedup();
    diff.invalid_paths = invalid;
    diff
}

/// Outcome of verifying a manifest against actual contents handed
/// to us (path -> bytes). Planning-grade verification: it proves
/// the bytes we were given match the manifest, nothing more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub verified: usize,
    pub mismatched: Vec<String>,
    pub missing: Vec<String>,
    /// Entries with no recorded checksum: cannot be verified.
    pub unverifiable: Vec<String>,
    /// Duplicate paths (only the first occurrence is verified).
    pub duplicates: Vec<String>,
    /// Escaping/invalid manifest paths.
    pub invalid_paths: Vec<String>,
    /// Files present in `actual` but absent from the manifest:
    /// a superset tree is not the snapshot that was verified.
    pub extra: Vec<String>,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        // Unverifiable, duplicate or escaping entries mean the
        // manifest is NOT clean, however the rest checked out.
        self.verified > 0
            && self.mismatched.is_empty()
            && self.missing.is_empty()
            && self.unverifiable.is_empty()
            && self.duplicates.is_empty()
            && self.invalid_paths.is_empty()
            && self.extra.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} verified, {} mismatched, {} missing, {} without checksum, {} extra, {} duplicate, {} invalid",
            self.verified,
            self.mismatched.len(),
            self.missing.len(),
            self.unverifiable.len(),
            self.extra.len(),
            self.duplicates.len(),
            self.invalid_paths.len()
        )
    }
}

pub fn verify_manifest(manifest: &Manifest, actual: &BTreeMap<String, Vec<u8>>) -> VerifyReport {
    let mut report = VerifyReport {
        duplicates: manifest.duplicate_paths(),
        invalid_paths: manifest.invalid_paths(),
        ..VerifyReport::default()
    };
    let mut seen = std::collections::BTreeSet::new();
    for entry in &manifest.entries {
        if !seen.insert(entry.path.as_str()) {
            continue; // duplicate: reported above, not re-verified
        }
        let Some(expected) = &entry.sha256_hex else {
            report.unverifiable.push(entry.path.clone());
            continue;
        };
        if !valid_sha256_hex(expected) {
            report.unverifiable.push(entry.path.clone());
            continue;
        }
        match actual.get(&entry.path) {
            None => report.missing.push(entry.path.clone()),
            Some(bytes) => {
                if bytes.len() as u64 == entry.size_bytes && &sha256_hex(bytes) == expected {
                    report.verified += 1;
                } else {
                    report.mismatched.push(entry.path.clone());
                }
            }
        }
    }
    let manifest_paths: std::collections::BTreeSet<&str> =
        manifest.entries.iter().map(|e| e.path.as_str()).collect();
    report.extra = actual
        .keys()
        .filter(|k| !manifest_paths.contains(k.as_str()))
        .cloned()
        .collect();
    report
}

/// Retention policy: how many snapshots to keep, with grandfather-
/// father-son style thinning. Planning only — the output is a
/// keep/prune *proposal* with a reason per point; nothing is
/// deleted by this crate, ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Always keep this many newest points.
    pub keep_last: usize,
    /// Then keep one point per day for this many days back.
    pub keep_daily_days: i64,
    /// Then keep one point per week for this many weeks back.
    pub keep_weekly_weeks: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_last: 3,
            keep_daily_days: 14,
            keep_weekly_weeks: 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionDecision {
    pub point_id: String,
    pub keep: bool,
    pub reason: String,
}

/// Plan retention over `points` at `now_unix`. Safety rules that
/// override thinning: the newest point is always kept, manual
/// points are always kept (a human made them on purpose), and
/// points with unknown creation time are kept (never prune what
/// you cannot date).
pub fn plan_retention(
    points: &[RestorePoint],
    policy: &RetentionPolicy,
    now_unix: i64,
) -> Vec<RetentionDecision> {
    // A negative window is a malformed policy, not "prune
    // everything": never emit prune decisions from it.
    if policy.keep_daily_days < 0 || policy.keep_weekly_weeks < 0 {
        return points
            .iter()
            .map(|p| RetentionDecision {
                point_id: p.id.clone(),
                keep: true,
                reason: "Invalid retention policy (negative window); nothing pruned".into(),
            })
            .collect();
    }
    let day = 86_400i64;
    // Index-based throughout: duplicate point ids each get their
    // own decision (reported, kept), never collapsed into one.
    let mut dated: Vec<usize> = points
        .iter()
        .enumerate()
        .filter(|(_, p)| p.created_unix.is_some())
        .map(|(i, _)| i)
        .collect();
    dated.sort_by_key(|&i| std::cmp::Reverse(points[i].created_unix.unwrap()));
    // Newest *sane* point: a future-dated point is kept by its
    // own rule and must not displace the newest real point
    // (parity with crabby-backup retention).
    // Every point sharing a duplicated id is kept: pruning the
    // first occurrence while keeping a later one would emit
    // keep+prune decisions for the same point_id.
    // Ids collide case-insensitively on the tools/filesystems
    // they name (VSS GUIDs, Time Machine paths): a case-variant
    // spelling is the same identity, not a second point that
    // can be pruned while its twin is kept.
    let mut id_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for point in points {
        *id_counts.entry(point.id.to_lowercase()).or_default() += 1;
    }
    let duplicate_idx: std::collections::BTreeSet<usize> = points
        .iter()
        .enumerate()
        .filter(|(_, p)| id_counts.get(&p.id.to_lowercase()).copied().unwrap_or(0) > 1)
        .map(|(i, _)| i)
        .collect();
    let newest_idx = dated
        .iter()
        .copied()
        .find(|&i| points[i].created_unix.unwrap() <= now_unix);
    // keep_last rank counts only eligible points: future-dated
    // and duplicate-id points are kept by their own rules and
    // must not shrink the window for real points.
    let mut eligible_rank: std::collections::BTreeMap<usize, usize> =
        std::collections::BTreeMap::new();
    for &i in &dated {
        if points[i].created_unix.unwrap() <= now_unix && !duplicate_idx.contains(&i) {
            let rank = eligible_rank.len();
            eligible_rank.insert(i, rank);
        }
    }
    let daily_window = policy.keep_daily_days;
    let weekly_window = policy
        .keep_daily_days
        .saturating_add(policy.keep_weekly_weeks.saturating_mul(7));
    let mut kept_days: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut kept_weeks: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut decisions: Vec<Option<RetentionDecision>> = vec![None; points.len()];
    for &idx in &dated {
        let rank = eligible_rank.get(&idx).copied().unwrap_or(usize::MAX);
        let point = &points[idx];
        let created = point.created_unix.unwrap();
        let age_days = now_unix.saturating_sub(created) / day;
        let (keep, reason) = if duplicate_idx.contains(&idx) {
            (
                true,
                "Duplicate point id (reported, never pruned on ambiguous identity)".to_string(),
            )
        } else if created > now_unix {
            (
                true,
                "Future-dated point (never prune what cannot be dated sanely)".to_string(),
            )
        } else if Some(idx) == newest_idx {
            (true, "Newest restore point (always kept)".to_string())
        } else if point.kind == SnapshotKind::Manual {
            (true, "Manual restore point (always kept)".to_string())
        } else if rank < policy.keep_last {
            (true, format!("Within newest {} points", policy.keep_last))
        } else if age_days <= daily_window {
            let day_bucket = created.div_euclid(day);
            if kept_days.contains(&day_bucket) {
                (
                    false,
                    "Older same-day snapshot (daily thinning)".to_string(),
                )
            } else {
                kept_days.insert(day_bucket);
                (true, "Daily keeper".to_string())
            }
        } else if age_days <= weekly_window {
            let week_bucket = created.div_euclid(day * 7);
            if kept_weeks.contains(&week_bucket) {
                (
                    false,
                    "Older same-week snapshot (weekly thinning)".to_string(),
                )
            } else {
                kept_weeks.insert(week_bucket);
                (true, "Weekly keeper".to_string())
            }
        } else {
            (false, "Beyond retention window".to_string())
        };
        decisions[idx] = Some(RetentionDecision {
            point_id: point.id.clone(),
            keep,
            reason,
        });
    }
    for (idx, point) in points.iter().enumerate() {
        if point.created_unix.is_none() {
            decisions[idx] = Some(RetentionDecision {
                point_id: point.id.clone(),
                keep: true,
                reason: if duplicate_idx.contains(&idx) {
                    "Duplicate point id (reported, never pruned on ambiguous identity)".into()
                } else {
                    "Creation time unknown (never prune undated points)".into()
                },
            });
        }
    }
    decisions.into_iter().map(|d| d.unwrap()).collect()
}

/// A reviewable restore plan. `executable` is always false in this
/// build: the privileged helper that could apply it does not exist,
/// and the plan states that instead of faking a completed restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePlan {
    pub snapshot_id: String,
    pub steps: Vec<String>,
    pub files_to_restore: usize,
    pub files_to_remove: usize,
    pub bytes_to_write: u64,
    pub blockers: Vec<String>,
    pub executable: bool,
}

/// Plan restoring `target` over a system currently matching
/// `current` (when a current manifest is available). Without a
/// current manifest the plan covers the full snapshot and says the
/// diff is unknown.
pub fn plan_restore(target: &Manifest, current: Option<&Manifest>) -> RestorePlan {
    let mut steps = vec![
        format!(
            "Verify {} checksums in snapshot {} before touching anything",
            target.checksummed_entries(),
            sanitize_text(&target.snapshot_id)
        ),
        "Create a fresh pre-restore snapshot of the current state".to_string(),
    ];
    let (files_to_restore, files_to_remove, bytes_to_write) = match current {
        Some(current) => {
            let diff = diff_manifests(target, current);
            steps.push(format!(
                "Revert {} changed file(s), bring back {} removed file(s)",
                diff.changed.len(),
                diff.removed.len()
            ));
            if !diff.added.is_empty() {
                steps.push(format!(
                    "Remove {} file(s) added since the snapshot (listed for review first)",
                    diff.added.len()
                ));
            }
            steps.push("Re-verify checksums after restore and report mismatches".to_string());
            // Bytes to write are target-side (changed + removed
            // target sizes); differing_bytes also counts files
            // being removed, which are not written.
            let target_by_path = target.by_path();
            let bytes_to_write = diff
                .changed
                .iter()
                .chain(diff.removed.iter())
                .filter_map(|path| target_by_path.get(path.as_str()))
                .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
            (
                diff.changed.len().saturating_add(diff.removed.len()),
                diff.added.len(),
                bytes_to_write,
            )
        }
        None => {
            steps.push(
                "No current-state manifest: full snapshot would be written; \
                 exact diff unknown until one is captured"
                    .to_string(),
            );
            steps.push("Re-verify checksums after restore and report mismatches".to_string());
            (target.entries.len(), 0, target.total_bytes())
        }
    };
    let mut blockers = vec![
        "Planning only: no privileged restore helper exists yet, so this plan \
         cannot be executed from Crabby Recovery"
            .to_string(),
    ];
    if target.snapshot_id.trim().is_empty() {
        blockers.push(
            "Snapshot manifest has an empty snapshot id; which snapshot this is cannot be verified"
                .to_string(),
        );
    }
    if !sane_point_time(target.created_unix, now_unix()) {
        blockers.push(
            "Snapshot manifest creation time is not sane (before 2000 or future-dated); which snapshot this is cannot be verified"
                .to_string(),
        );
    }
    if target.entries.is_empty() {
        blockers.push(
            "Snapshot manifest is empty: restoring it would write nothing and proves no coverage"
                .to_string(),
        );
    }
    let malformed = target.malformed_checksum_paths();
    if !malformed.is_empty() {
        blockers.push(format!(
            "{} file(s) carry a malformed checksum (e.g. {}) and cannot be integrity-checked",
            malformed.len(),
            sanitize_text(&malformed[0])
        ));
    }
    let unverifiable = target.entries.len() - target.checksummed_entries();
    if unverifiable > 0 {
        blockers.push(format!(
            "{unverifiable} file(s) have no recorded checksum and cannot be integrity-checked"
        ));
    }
    let invalid = target.invalid_paths();
    if !invalid.is_empty() {
        blockers.push(format!(
            "{} manifest path(s) escape the snapshot root or are invalid (e.g. {}); restore refused for those entries",
            invalid.len(),
            sanitize_text(&invalid[0])
        ));
    }
    let duplicates = target.duplicate_paths();
    if !duplicates.is_empty() {
        blockers.push(format!(
            "{} duplicate manifest path(s) (e.g. {}); which entry is authoritative is ambiguous",
            duplicates.len(),
            sanitize_text(&duplicates[0])
        ));
    }
    if let Some(current) = current {
        if current.snapshot_id.trim().is_empty()
            || !sane_point_time(current.created_unix, now_unix())
        {
            blockers.push(
                "Current-state manifest has an empty snapshot id or insane creation time; which state the diff describes cannot be verified"
                    .to_string(),
            );
        }
        if !current.invalid_paths().is_empty() || !current.duplicate_paths().is_empty() {
            blockers.push(
                "Current-state manifest has escaping or duplicate paths; diff cannot be trusted"
                    .to_string(),
            );
        }
        if !current.malformed_checksum_paths().is_empty() {
            blockers.push(
                "Current-state manifest has malformed checksum(s); which files actually changed cannot be proven"
                    .to_string(),
            );
        }
    }
    RestorePlan {
        snapshot_id: sanitize_text(&target.snapshot_id.chars().take(256).collect::<String>()),
        steps,
        files_to_restore,
        files_to_remove,
        bytes_to_write,
        blockers,
        executable: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(id: &str, files: &[(&str, &[u8], i64)]) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: 1_800_000_000,
            entries: files
                .iter()
                .map(|(p, c, t)| ManifestEntry::from_contents(p, c, *t))
                .collect(),
        }
    }

    fn point(id: &str, created: Option<i64>, kind: SnapshotKind) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    #[test]
    fn diff_added_removed_changed_unchanged() {
        let older = manifest(
            "snap-1",
            &[
                ("etc/a", b"aaa", 100),
                ("etc/b", b"bbb", 100),
                ("etc/c", b"ccc", 100),
            ],
        );
        let newer = manifest(
            "snap-2",
            &[
                ("etc/a", b"aaa", 100),
                ("etc/b", b"BBB!", 200),
                ("etc/d", b"ddd", 200),
            ],
        );
        let diff = diff_manifests(&older, &newer);
        assert_eq!(diff.added, vec!["etc/d"]);
        assert_eq!(diff.removed, vec!["etc/c"]);
        assert_eq!(diff.changed, vec!["etc/b"]);
        assert_eq!(diff.unchanged, 1);
        assert!(!diff.is_empty());
        assert!(diff.summary().contains("1 added"));
        // Identical manifests diff to nothing.
        assert!(diff_manifests(&older, &older).is_empty());
    }

    #[test]
    fn verify_detects_mismatch_missing_and_unverifiable() {
        let mut m = manifest("snap-1", &[("a", b"hello", 1), ("b", b"world", 1)]);
        m.entries.push(ManifestEntry {
            path: "c".into(),
            size_bytes: 3,
            modified_unix: 1,
            sha256_hex: None,
        });
        let mut actual = BTreeMap::new();
        actual.insert("a".to_string(), b"hello".to_vec());
        actual.insert("b".to_string(), b"tampered".to_vec());
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.verified, 1);
        assert_eq!(report.mismatched, vec!["b"]);
        assert_eq!(report.unverifiable, vec!["c"]);
        assert!(!report.is_clean());
        // Known SHA-256 test vector ("abc").
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn retention_thins_but_protects_newest_manual_and_undated() {
        let now = 1_800_000_000;
        let day = 86_400;
        let points = vec![
            point("newest", Some(now - 3600), SnapshotKind::Scheduled),
            point("same-day-a", Some(now - 2 * 3600), SnapshotKind::Scheduled),
            point("same-day-b", Some(now - 3 * 3600), SnapshotKind::Scheduled),
            point("manual-old", Some(now - 300 * day), SnapshotKind::Manual),
            point("ancient", Some(now - 300 * day), SnapshotKind::Scheduled),
            point("undated", None, SnapshotKind::Unknown),
        ];
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 14,
            keep_weekly_weeks: 8,
        };
        let decisions = plan_retention(&points, &policy, now);
        let get = |id: &str| decisions.iter().find(|d| d.point_id == id).unwrap();
        assert!(get("newest").keep);
        assert!(get("manual-old").keep, "manual points are never thinned");
        assert!(get("undated").keep, "undated points are never pruned");
        assert!(!get("ancient").keep);
        assert!(get("ancient").reason.contains("Beyond retention"));
        // Same-day thinning keeps at most one of the pair beyond keep_last.
        assert!(
            !(get("same-day-a").keep && get("same-day-b").keep)
                || get("same-day-a").reason.contains("newest")
        );
    }

    #[test]
    fn restore_plan_is_honest_and_never_executable() {
        let target = manifest("snap-1", &[("a", b"aaa", 1), ("b", b"bbb", 1)]);
        let current = manifest("now", &[("a", b"changed!", 2), ("c", b"new", 2)]);
        let plan = plan_restore(&target, Some(&current));
        assert!(
            !plan.executable,
            "planning build must not claim executability"
        );
        assert_eq!(plan.files_to_restore, 2); // /a reverted, /b brought back
        assert_eq!(plan.files_to_remove, 1); // /c added since snapshot
        assert!(plan.blockers.iter().any(|b| b.contains("Planning only")));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.contains("pre-restore snapshot")));
        // Without a current manifest the diff is stated unknown.
        let full = plan_restore(&target, None);
        assert_eq!(full.files_to_restore, 2);
        assert!(full.steps.iter().any(|s| s.contains("diff unknown")));
    }

    #[test]
    fn hostile_manifests_reported_not_collapsed() {
        let entry = |path: &str, size: u64| ManifestEntry {
            path: path.into(),
            size_bytes: size,
            modified_unix: 1,
            sha256_hex: None,
        };
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 1,
            entries: vec![
                entry("a", u64::MAX),
                entry("a", 1),
                entry("../escape", 1),
                entry("/absolute", 1),
                entry("ok", u64::MAX),
            ],
        };
        assert_eq!(m.total_bytes(), u64::MAX);
        assert_eq!(m.duplicate_paths(), vec!["a"]);
        assert_eq!(m.invalid_paths(), vec!["../escape", "/absolute"]);
        let diff = diff_manifests(&m, &m);
        assert!(!diff.is_empty());
        assert_eq!(diff.duplicates, vec!["a"]);
        let report = verify_manifest(&m, &BTreeMap::new());
        assert!(!report.is_clean());
        assert_eq!(report.duplicates, vec!["a"]);
        let plan = plan_restore(&m, None);
        assert!(
            plan.blockers.iter().any(|b| b.contains("escape")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.blockers.iter().any(|b| b.contains("duplicate")),
            "{:?}",
            plan.blockers
        );
        assert_eq!(plan.bytes_to_write, u64::MAX);
        let now = 1_800_000_000;
        let pts = vec![
            point("dup", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("dup", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("future", Some(now + 86_400), SnapshotKind::Scheduled),
        ];
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: i64::MAX,
            keep_weekly_weeks: i64::MAX,
        };
        let decisions = plan_retention(&pts, &policy, now);
        assert_eq!(decisions.len(), 3);
        assert!(decisions[1].keep && decisions[1].reason.contains("Duplicate"));
        assert!(decisions[2].keep && decisions[2].reason.contains("Future"));
        let policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: -5,
            keep_weekly_weeks: i64::MIN,
        };
        assert_eq!(plan_retention(&pts, &policy, now).len(), 3);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn point(id: &str, created: Option<i64>, kind: SnapshotKind) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    fn entry(path: &str, size: u64, hash: Option<String>) -> ManifestEntry {
        ManifestEntry {
            path: path.into(),
            size_bytes: size,
            modified_unix: 100,
            sha256_hex: hash,
        }
    }

    #[test]
    fn verify_extra_empty_and_malformed_hash_not_clean() {
        let empty = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![],
        };
        assert!(!verify_manifest(&empty, &BTreeMap::new()).is_clean());
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![ManifestEntry::from_contents("a.txt", b"hi", 100)],
        };
        let mut actual = BTreeMap::new();
        actual.insert("a.txt".to_string(), b"hi".to_vec());
        actual.insert("extra.txt".to_string(), b"x".to_vec());
        let report = verify_manifest(&m, &actual);
        assert_eq!(report.extra, vec!["extra.txt".to_string()]);
        assert!(!report.is_clean());
        let bad = Manifest {
            snapshot_id: "s".into(),
            created_unix: 0,
            entries: vec![entry("a.txt", 2, Some("ZZZ".into()))],
        };
        assert!(!verify_manifest(&bad, &actual).is_clean());
    }

    #[test]
    fn diff_one_sided_checksum_and_path_rules() {
        let older = Manifest {
            snapshot_id: "o".into(),
            created_unix: 0,
            entries: vec![entry("a", 2, Some(sha256_hex(b"hi")))],
        };
        let newer = Manifest {
            snapshot_id: "n".into(),
            created_unix: 0,
            entries: vec![entry("a", 2, None)],
        };
        assert_eq!(
            diff_manifests(&older, &newer).changed,
            vec!["a".to_string()]
        );
        for bad in [".", "a/./b", "ab:c", "CON.txt", "a/b.", "a/b ", "nul"] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        assert!(manifest_path_ok("etc/hosts"));
    }

    #[test]
    fn alias_duplicates_and_malformed_checksums_block() {
        let m = Manifest {
            snapshot_id: "s\u{1b}[31m".into(),
            created_unix: 0,
            entries: vec![
                entry("Docs/A.txt", 2, Some("ZZZ".into())),
                entry("docs\\a.txt", 2, Some("ZZZ".into())),
                entry("cafe\u{301}.txt", 2, None),
                entry("caf\u{e9}.txt", 2, None),
            ],
        };
        assert_eq!(m.duplicate_paths().len(), 4, "{:?}", m.duplicate_paths());
        assert_eq!(m.checksummed_entries(), 0);
        assert_eq!(m.malformed_checksum_paths().len(), 2);
        assert!(!diff_manifests(&m, &m).is_empty());
        let plan = plan_restore(&m, None);
        assert!(plan
            .blockers
            .iter()
            .any(|b| b.contains("malformed checksum")));
        assert!(!plan.snapshot_id.contains('\u{1b}'));
        for bad in ["COM0", "com\u{b9}.txt", "CONIN$", "LPT0.log", "CLOCK$"] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        let empty = Manifest {
            snapshot_id: "e".into(),
            created_unix: 0,
            entries: vec![],
        };
        assert!(plan_restore(&empty, None)
            .blockers
            .iter()
            .any(|b| b.contains("empty")));
        // Negative policy prunes nothing.
        let now = 1_800_000_000;
        let pts = vec![
            point("old", Some(now - 400 * 86_400), SnapshotKind::Scheduled),
            point("new", Some(now), SnapshotKind::Scheduled),
        ];
        let bad_policy = RetentionPolicy {
            keep_last: 0,
            keep_daily_days: -1,
            keep_weekly_weeks: 0,
        };
        assert!(plan_retention(&pts, &bad_policy, now)
            .iter()
            .all(|d| d.keep));
    }

    #[test]
    fn proof33_future_and_duplicate_do_not_displace_retention() {
        let now = 1_800_000_000;
        let day = 86_400;
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let pts = vec![
            point("future", Some(now + 400 * day), SnapshotKind::Scheduled),
            point(
                "sane-newest",
                Some(now - 400 * day),
                SnapshotKind::Scheduled,
            ),
            point("older", Some(now - 401 * day), SnapshotKind::Scheduled),
        ];
        let d = plan_retention(&pts, &policy, now);
        assert!(d[0].keep && d[1].keep && !d[2].keep, "{d:?}");
        let pts = vec![
            point("dup", Some(now - day), SnapshotKind::Scheduled),
            point("dup", Some(now - 2 * day), SnapshotKind::Scheduled),
            point("sane", Some(now - 400 * day), SnapshotKind::Scheduled),
        ];
        let d = plan_retention(&pts, &policy, now);
        assert!(d.iter().all(|x| x.keep), "{d:?}");
    }

    #[test]
    fn proof33_alias_and_path_format_depth() {
        let m = Manifest {
            snapshot_id: "s".into(),
            created_unix: 1_800_000_000,
            entries: vec![
                entry("\u{101}.txt", 1, None),
                entry("a\u{304}.txt", 1, None),
                entry("stra\u{df}e.txt", 1, None),
                entry("strasse.txt", 1, None),
                entry("\u{ff21}.txt", 1, None),
                entry("a.txt", 1, None),
            ],
        };
        assert_eq!(m.duplicate_paths().len(), 6, "{:?}", m.duplicate_paths());
        for bad in [
            "CON .txt",
            "con..txt",
            "a\u{61c}b",
            "a\u{206a}b",
            "a\u{180e}b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        // Current-state malformed checksum + empty target id block.
        let target = Manifest {
            snapshot_id: String::new(),
            created_unix: 1_800_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        let mut current = Manifest {
            snapshot_id: "cur".into(),
            created_unix: 1_800_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        current.entries[0].sha256_hex = Some("ZZZ".into());
        let plan = plan_restore(&target, Some(&current));
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("Current-state") && b.contains("malformed")),
            "{:?}",
            plan.blockers
        );
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("empty snapshot id")),
            "{:?}",
            plan.blockers
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    fn point(id: &str, created: Option<i64>) -> RestorePoint {
        RestorePoint {
            id: id.into(),
            provider_id: "timeshift".into(),
            label: id.into(),
            created_unix: created,
            created_label: String::new(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: String::new(),
            verified: false,
            tags: Vec::new(),
        }
    }

    #[test]
    fn proof49_retention_case_variant_duplicate_ids_kept() {
        // Provider ids collide case-insensitively on the
        // filesystems/tools they name (VSS GUIDs, TM paths):
        // pruning one spelling while keeping the other emits
        // keep+prune for one identity.
        let now = 1_800_000_000;
        let day = 86_400;
        let pts = vec![
            point("timeshift:2025-01-01", Some(now - 400 * day)),
            point("TIMESHIFT:2025-01-01", Some(now - 400 * day)),
            point("newest", Some(now - day)),
        ];
        let policy = RetentionPolicy {
            keep_last: 1,
            keep_daily_days: 0,
            keep_weekly_weeks: 0,
        };
        let d = plan_retention(&pts, &policy, now);
        assert!(d[0].keep && d[1].keep, "{d:?}");
        assert!(d[0].reason.contains("Duplicate"), "{d:?}");
    }

    #[test]
    fn proof49_restore_plan_insane_creation_time_blocked() {
        for created in [0, -1, i64::MAX / 2] {
            let target = Manifest {
                snapshot_id: "snap".into(),
                created_unix: created,
                entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
            };
            let plan = plan_restore(&target, None);
            assert!(
                plan.blockers.iter().any(|b| b.contains("creation time")),
                "{created}: {:?}",
                plan.blockers
            );
        }
        let sane = Manifest {
            snapshot_id: "snap".into(),
            created_unix: 1_700_000_000,
            entries: vec![ManifestEntry::from_contents("a", b"x", 1)],
        };
        assert!(!plan_restore(&sane, None)
            .blockers
            .iter()
            .any(|b| b.contains("creation time")));
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    fn one(id: &str, created: i64, path: &str) -> Manifest {
        Manifest {
            snapshot_id: id.into(),
            created_unix: created,
            entries: vec![ManifestEntry::from_contents(path, b"x", 1)],
        }
    }
    #[test]
    fn proof65_snapshot_format_alias_and_current_identity() {
        for bad in [
            "a\u{2061}b",
            "a\u{fff9}b",
            "a\u{3164}b",
            "a\u{ffa0}b",
            "a\u{2800}b",
            "a\u{17b4}b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad:?}");
        }
        let older = one("old", 1_700_000_000, "Docs/A.txt");
        let newer = one("new", 1_700_000_100, "docs/a.txt");
        let diff = diff_manifests(&older, &newer);
        assert!(!diff.duplicates.is_empty(), "{diff:?}");
        let current = one("", 0, "Docs/A.txt");
        let plan = plan_restore(&older, Some(&current));
        assert!(
            plan.blockers.iter().any(|b| b.contains("Current-state")),
            "{:?}",
            plan.blockers
        );
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_manifest_windows_invalid_chars() {
        for bad in [
            "a<b.txt", "a>b.txt", "a\"b.txt", "a|b.txt", "a?b.txt", "a*b.txt", "dir/a|b",
        ] {
            assert!(!manifest_path_ok(bad), "{bad}");
        }
        assert!(manifest_path_ok("dir/ok-name_1.txt"));
    }
}
