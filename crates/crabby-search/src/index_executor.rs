//! Real executor for the index-maintenance planner.
//!
//! `index_maintenance` (Leap-13) decides purely: which roots
//! are fresh, stale, need rebuild, or must purge excluded
//! entries. This module is the half that touches the disk:
//!
//! - **Bounded root scan**: walks a root with entry/depth
//!   caps, never follows symlinks, records (relative path,
//!   size, mtime) per file, counts unreadable entries as
//!   errors instead of aborting, and reports truncation
//!   honestly when a cap hits.
//! - **Manifest**: the per-root index segment as plain text
//!   (`size\tmtime\trelpath` lines under a versioned header),
//!   saved atomically (write temp + rename) where the caller
//!   asks, loaded tolerantly (bad lines skipped and counted).
//! - **Diff**: added / changed (size or mtime) / removed /
//!   now-excluded, computed against the manifest; this feeds
//!   real `RootState` statistics back into the planner so
//!   plan -> execute -> re-plan converges.
//! - **Execute**: runs a `MaintenancePlan` root by root —
//!   Incremental merges the diff, FullRebuild replaces the
//!   manifest from a fresh scan, PurgeExcluded drops excluded
//!   entries without rescanning, Skip/Defer/Unavailable touch
//!   nothing and say why. Exclusion patterns are enforced at
//!   scan time too, so excluded files never enter a manifest
//!   in the first place (privacy at index time, per Leap-13).
//! - **Query**: term + `ext:` search over manifests with
//!   name-quality ranking, so an executed index is immediately
//!   answerable without the overlay. Content search stays in
//!   `file_search` (crabby-core index); this segment stores
//!   metadata only and labels itself as such.
//!
//! Honest limits: mtime+size change detection misses in-place
//! edits that preserve both (same blind spot `file_search`
//! documents; a full rebuild covers it). The host half
//! ([`IndexHost`]) arms the planner's `next_run_at` timer and
//! watches roots with the native `crabby-core` watcher
//! (pure-Rust OS FFI, no new dependency) on every platform
//! that has one: inotify on Linux (one watch per directory,
//! bounded depth/dir count, excluded subtrees unwatched),
//! `ReadDirectoryChangesW` on Windows and FSEvents on macOS
//! (one recursive kernel watch per root; excluded-subtree
//! events are filtered before they can dirty the index,
//! because a subtree watch cannot prune). Where the native
//! backend is unavailable, fails (descriptor limits), or
//! overflows, the host degrades all-or-nothing to the
//! bounded directory-mtime signature poll and the status
//! line labels which mechanism is actually live, never
//! claiming OS notifications it does not have. The Windows
//! and macOS backends are compile-checked in `crabby-core`
//! but not yet verified on real hardware; any runtime
//! failure there degrades to polling the same way. No
//! telemetry; the manifest contains only paths the user
//! chose to index.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crabby_core::watch::{native_backend, WatchBackend, WatchEvent, WatchKind, Watcher};

use crate::index_maintenance::{
    exclusion_for, plan_index_maintenance, MaintenanceConditions, MaintenancePlan,
    MaintenancePolicy, RootAction, RootKind, RootState,
};

pub const MANIFEST_VERSION: u32 = 1;
pub const MAX_SCAN_ENTRIES: usize = 200_000;
pub const MAX_SCAN_DEPTH: usize = 24;
pub const MAX_REL_PATH_CHARS: usize = 1024;
pub const MAX_QUERY_RESULTS: usize = 200;

fn valid_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && rel.chars().count() <= MAX_REL_PATH_CHARS
        && !rel.starts_with('/')
        // Backslash is a separator on Windows: `a\..\evil`
        // and drive-spelled `C:/evil` are not relative paths.
        && !rel.contains('\\')
        && !(rel.len() >= 2 && rel.as_bytes()[1] == b':' && rel.as_bytes()[0].is_ascii_alphabetic())
        && !rel
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        && rel
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Root-relative path, `/`-separated on every OS.
    pub rel_path: String,
    pub size: u64,
    pub mtime_unix: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub root_label: String,
    pub built_at_unix: i64,
    pub schema_version: u32,
    pub entries: BTreeMap<String, ManifestEntry>,
    /// Lines skipped as malformed on load (honesty counter).
    pub skipped_lines: usize,
}

impl Manifest {
    pub fn new(root_label: &str) -> Self {
        Self {
            root_label: root_label.to_string(),
            built_at_unix: 0,
            schema_version: MANIFEST_VERSION,
            entries: BTreeMap::new(),
            skipped_lines: 0,
        }
    }
    pub fn to_text(&self) -> String {
        // Label/path text can never forge manifest lines:
        // separators and controls are replaced, and entries
        // whose path is not a usable relative path are omitted
        // rather than written as evidence a load would trust.
        let clean = |v: &str| -> String {
            v.chars()
                .map(|c| {
                    if c.is_control() || crate::model::is_format_char(c) {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect()
        };
        let label: String = clean(&self.root_label).chars().take(512).collect();
        let label = if label.trim().is_empty() {
            "root"
        } else {
            &label
        };
        let mut s = format!(
            "crabby-index-manifest\t{}\t{}\t{}\n",
            MANIFEST_VERSION,
            self.built_at_unix.max(0),
            label
        );
        for e in self.entries.values().take(MAX_SCAN_ENTRIES) {
            if valid_rel_path(&e.rel_path) && e.mtime_unix >= 0 {
                s.push_str(&format!("{}\t{}\t{}\n", e.size, e.mtime_unix, e.rel_path));
            }
        }
        s
    }
    pub fn from_text(text: &str) -> Manifest {
        let mut m = Manifest::default();
        let mut lines = text.lines();
        // Exact v1 header or nothing is trusted: entries under
        // a foreign/future/malformed header are not an index
        // this build can claim to have read.
        let header_ok = match lines.next() {
            Some(header) => {
                let parts: Vec<&str> = header.split('\t').collect();
                match parts.as_slice() {
                    ["crabby-index-manifest", schema, built, label]
                        if crate::model::canonical_u64(schema)
                            == Some(u64::from(MANIFEST_VERSION))
                            && crate::model::canonical_i64(built).is_some_and(|t| t >= 0)
                            && !label.trim().is_empty()
                            && !label
                                .chars()
                                .any(|c| c.is_control() || crate::model::is_format_char(c)) =>
                    {
                        m.schema_version = MANIFEST_VERSION;
                        m.built_at_unix = crate::model::canonical_i64(built).unwrap_or(0);
                        m.root_label = label.to_string();
                        true
                    }
                    _ => false,
                }
            }
            None => return m,
        };
        if !header_ok {
            m.skipped_lines = 1 + lines.count();
            return m;
        }
        for line in lines {
            let parts: Vec<&str> = line.splitn(3, '\t').collect();
            let parsed = (|| {
                let [size, mtime, rel] = parts.as_slice() else {
                    return None;
                };
                let size = crate::model::canonical_u64(size)?;
                let mtime = crate::model::canonical_i64(mtime).filter(|t| *t >= 0)?;
                if !valid_rel_path(rel) {
                    return None;
                }
                Some(ManifestEntry {
                    rel_path: rel.to_string(),
                    size,
                    mtime_unix: mtime,
                })
            })();
            match parsed {
                // First duplicate wins; a later line for the
                // same path is skipped evidence, not an update.
                Some(e)
                    if !m.entries.contains_key(&e.rel_path)
                        && m.entries.len() < MAX_SCAN_ENTRIES =>
                {
                    m.entries.insert(e.rel_path.clone(), e);
                }
                _ => m.skipped_lines += 1,
            }
        }
        m
    }
    /// Atomic save: temp file in the same directory + rename,
    /// so a crash mid-write keeps the previous manifest.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Unique create_new temp: a planted symlink at a
        // predictable temp name is never written through.
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manifest".into());
        let mut attempt = 0u32;
        let (tmp, mut file) = loop {
            let cand = path.with_file_name(format!(
                ".{file_name}.tmp-{}-{}-{attempt}",
                std::process::id(),
                COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cand)
            {
                Ok(f) => break (cand, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        };
        use std::io::Write;
        let result = file
            .write_all(self.to_text().as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                drop(file);
                std::fs::rename(&tmp, path)
            });
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
    pub fn load(path: &Path) -> std::io::Result<Manifest> {
        use std::io::Read;
        // Bounded read: the entry cap bounds a real manifest
        // far below this; a runaway file is truncated and its
        // partial tail fails validation line by line.
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(256 * 1024 * 1024)
            .read_to_end(&mut bytes)?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(t) => t.to_string(),
            Err(e) => String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned(),
        };
        Ok(Manifest::from_text(&text))
    }
    pub fn total_bytes(&self) -> u64 {
        self.entries
            .values()
            .fold(0u64, |acc, e| acc.saturating_add(e.size))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub entries: Vec<ManifestEntry>,
    pub dirs_visited: u64,
    pub error_entries: u64,
    /// Files skipped because an exclusion pattern matched.
    pub excluded_skipped: u64,
    pub symlinks_skipped: u64,
    /// True when a cap stopped the walk early.
    pub truncated: bool,
}

/// Bounded recursive scan. Excluded paths are pruned at
/// directory level when the pattern matches the directory
/// label, so `node_modules` costs one match, not a subtree.
pub fn scan_root(root: &Path, exclusion_patterns: &[String]) -> ScanReport {
    let mut report = ScanReport::default();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        // Breadth bound: millions of empty dirs must not keep
        // the walk (and stack) growing past the entry cap.
        if report.dirs_visited >= 50_000 {
            report.truncated = true;
            break;
        }
        report.dirs_visited += 1;
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                report.error_entries += 1;
                continue;
            }
        };
        let mut children: Vec<_> = Vec::new();
        for child in read {
            if children.len() >= MAX_SCAN_ENTRIES + 1024 {
                report.truncated = true;
                break;
            }
            children.push(child);
        }
        // Deterministic order regardless of FS enumeration.
        children.sort_by_key(|c| c.as_ref().map(|e| e.file_name()).unwrap_or_default());
        for child in children {
            if report.entries.len() >= MAX_SCAN_ENTRIES {
                report.truncated = true;
                return report;
            }
            let Ok(entry) = child else {
                report.error_entries += 1;
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let Ok(ft) = entry.file_type() else {
                report.error_entries += 1;
                continue;
            };
            if ft.is_symlink() {
                report.symlinks_skipped += 1;
                continue;
            }
            if exclusion_for(exclusion_patterns, &child_rel).is_some() {
                report.excluded_skipped += 1;
                continue;
            }
            if ft.is_dir() {
                if depth + 1 > MAX_SCAN_DEPTH {
                    report.truncated = true;
                    continue;
                }
                stack.push((entry.path(), child_rel, depth + 1));
            } else if ft.is_file() {
                if child_rel.chars().count() > MAX_REL_PATH_CHARS {
                    report.error_entries += 1;
                    continue;
                }
                match entry.metadata() {
                    Ok(md) => {
                        let mtime = md
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        report.entries.push(ManifestEntry {
                            rel_path: child_rel,
                            size: md.len(),
                            mtime_unix: mtime,
                        });
                    }
                    Err(_) => report.error_entries += 1,
                }
            }
        }
    }
    report.entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    report
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestDiff {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    /// In the manifest but now covered by exclusion patterns.
    pub now_excluded: Vec<String>,
}

impl ManifestDiff {
    pub fn changed_total(&self) -> u64 {
        (self.added.len() + self.changed.len() + self.removed.len()) as u64
    }
    pub fn is_clean(&self) -> bool {
        self.changed_total() == 0 && self.now_excluded.is_empty()
    }
}

pub fn diff_manifest(
    manifest: &Manifest,
    scan: &ScanReport,
    exclusion_patterns: &[String],
) -> ManifestDiff {
    let mut diff = ManifestDiff::default();
    let scanned: BTreeMap<&str, &ManifestEntry> = scan
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    for e in &scan.entries {
        match manifest.entries.get(&e.rel_path) {
            None => diff.added.push(e.rel_path.clone()),
            Some(old) if old.size != e.size || old.mtime_unix != e.mtime_unix => {
                diff.changed.push(e.rel_path.clone())
            }
            Some(_) => {}
        }
    }
    for rel in manifest.entries.keys() {
        if exclusion_for(exclusion_patterns, rel).is_some() {
            diff.now_excluded.push(rel.clone());
        } else if !scanned.contains_key(rel.as_str()) && !scan.truncated {
            // A truncated scan cannot prove absence; only a
            // complete scan may declare removals.
            diff.removed.push(rel.clone());
        }
    }
    diff
}

/// Real planner input for one root: scan + diff against the
/// stored manifest. This is what makes the planner's numbers
/// measured instead of caller-guessed.
pub fn root_state_from_disk(
    label: &str,
    kind: RootKind,
    root: &Path,
    manifest: &Manifest,
    exclusion_patterns: &[String],
) -> (RootState, ScanReport, ManifestDiff) {
    let available = root.is_dir();
    let scan = if available {
        scan_root(root, exclusion_patterns)
    } else {
        ScanReport::default()
    };
    let diff = diff_manifest(manifest, &scan, exclusion_patterns);
    let state = RootState {
        label: label.to_string(),
        kind,
        indexed_files: manifest.entries.len() as u64,
        changed_files: diff.changed_total(),
        error_files: scan.error_entries,
        excluded_indexed_files: diff.now_excluded.len() as u64,
        last_indexed_at: if manifest.built_at_unix > 0 {
            Some(manifest.built_at_unix)
        } else {
            None
        },
        schema_version: manifest.schema_version,
        recent_query_hits: 0,
        available,
    };
    (state, scan, diff)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootExecution {
    pub label: String,
    pub action: RootAction,
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
    pub purged: usize,
    pub indexed_after: usize,
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionReport {
    pub roots: Vec<RootExecution>,
}

impl ExecutionReport {
    pub fn summary(&self) -> String {
        let acted = self
            .roots
            .iter()
            .filter(|r| {
                matches!(
                    r.action,
                    RootAction::Incremental | RootAction::FullRebuild | RootAction::PurgeExcluded
                )
            })
            .count();
        let total: usize = self.roots.iter().map(|r| r.indexed_after).sum();
        format!(
            "index execution: {} root(s), {} acted, {} entries indexed",
            self.roots.len(),
            acted,
            total
        )
    }
}

/// One root the executor manages: where it lives, where its
/// manifest persists, and the in-memory manifest itself.
pub struct ManagedRoot {
    pub label: String,
    pub kind: RootKind,
    pub root: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: Manifest,
}

impl ManagedRoot {
    pub fn open(label: &str, kind: RootKind, root: PathBuf, manifest_path: PathBuf) -> Self {
        let manifest = Manifest::load(&manifest_path).unwrap_or_else(|_| Manifest::new(label));
        Self {
            label: label.to_string(),
            kind,
            root,
            manifest_path,
            manifest,
        }
    }
}

/// Plan + execute one maintenance run over managed roots.
/// Returns the plan that was executed (for display) and the
/// per-root results. Manifests persist only for roots that
/// acted; a save failure is reported in the root note and
/// the in-memory manifest still advances (next run re-diffs
/// against disk truth either way).
pub fn run_maintenance(
    roots: &mut [ManagedRoot],
    policy: &MaintenancePolicy,
    conditions: MaintenanceConditions,
) -> (MaintenancePlan, ExecutionReport) {
    // Measure every root first so the planner sees real stats.
    let mut measured = Vec::with_capacity(roots.len());
    for r in roots.iter() {
        measured.push(root_state_from_disk(
            &r.label,
            r.kind,
            &r.root,
            &r.manifest,
            &policy.exclusion_patterns,
        ));
    }
    let states: Vec<RootState> = measured.iter().map(|(s, _, _)| s.clone()).collect();
    let plan = plan_index_maintenance(&states, &conditions, policy);
    let mut report = ExecutionReport::default();

    let mut used = vec![false; roots.len()];
    for root_plan in &plan.roots {
        // Plan labels are truncated to MAX_LABEL_CHARS; match
        // on the truncated form (first unused) so a long-label
        // root is executed, not silently skipped.
        let Some(idx) = roots.iter().enumerate().position(|(i, r)| {
            !used[i]
                && r.label
                    .chars()
                    .take(crate::index_maintenance::MAX_LABEL_CHARS)
                    .collect::<String>()
                    == root_plan.label
        }) else {
            continue;
        };
        used[idx] = true;
        let (_, scan, diff) = &measured[idx];
        let root = &mut roots[idx];
        let mut exec = RootExecution {
            label: root.label.clone(),
            action: root_plan.action,
            added: 0,
            changed: 0,
            removed: 0,
            purged: 0,
            indexed_after: root.manifest.entries.len(),
            note: root_plan.reason.clone(),
        };
        let acted = match root_plan.action {
            RootAction::Incremental => {
                for e in &scan.entries {
                    root.manifest.entries.insert(e.rel_path.clone(), e.clone());
                }
                for rel in diff.removed.iter().chain(diff.now_excluded.iter()) {
                    root.manifest.entries.remove(rel);
                }
                exec.added = diff.added.len();
                exec.changed = diff.changed.len();
                exec.removed = diff.removed.len();
                exec.purged = diff.now_excluded.len();
                true
            }
            RootAction::FullRebuild => {
                root.manifest.entries = scan
                    .entries
                    .iter()
                    .map(|e| (e.rel_path.clone(), e.clone()))
                    .collect();
                exec.added = scan.entries.len();
                exec.purged = diff.now_excluded.len();
                if scan.truncated {
                    exec.note = format!(
                        "{} (scan truncated at {} entries; index is partial)",
                        root_plan.reason, MAX_SCAN_ENTRIES
                    );
                }
                true
            }
            RootAction::PurgeExcluded => {
                for rel in &diff.now_excluded {
                    root.manifest.entries.remove(rel);
                }
                exec.purged = diff.now_excluded.len();
                true
            }
            RootAction::SkipFresh | RootAction::Defer | RootAction::Unavailable => false,
        };
        if acted {
            root.manifest.built_at_unix = conditions.now;
            root.manifest.schema_version = MANIFEST_VERSION;
            root.manifest.root_label = root.label.clone();
            if let Err(e) = root.manifest.save(&root.manifest_path) {
                exec.note = format!("{} (manifest save failed: {e})", exec.note);
            }
        }
        exec.indexed_after = root.manifest.entries.len();
        report.roots.push(exec);
    }
    (plan, report)
}

// ---------- query over manifests ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexHit {
    pub root_label: String,
    pub rel_path: String,
    pub size: u64,
    pub mtime_unix: i64,
    pub score: i64,
}

/// Metadata query: whitespace terms must all match the path
/// (case-insensitive substring), `ext:pdf` filters extension.
/// Ranking: exact file-name match > name prefix > name
/// substring > path substring, then newest first.
pub fn query_manifests(roots: &[ManagedRoot], query: &str, limit: usize) -> Vec<IndexHit> {
    let limit = limit.clamp(1, MAX_QUERY_RESULTS);
    let mut terms: Vec<String> = Vec::new();
    let mut ext: Option<String> = None;
    // Strict: extra tokens and empty/invalid ext are not
    // silently dropped — dropping a constraint widens results.
    let tokens: Vec<&str> = query.split_whitespace().collect();
    if tokens.len() > 16 {
        return Vec::new();
    }
    for tok in tokens {
        if let Some(e) = tok.strip_prefix("ext:") {
            let e = e.trim_start_matches('.').to_lowercase();
            if e.is_empty()
                || e.chars().count() > 16
                || !e.chars().all(|c| c.is_ascii_alphanumeric())
                || ext.is_some()
            {
                return Vec::new();
            }
            ext = Some(e);
        } else {
            terms.push(tok.to_lowercase());
        }
    }
    let mut hits = Vec::new();
    for root in roots {
        for e in root.manifest.entries.values() {
            let path_l = e.rel_path.to_lowercase();
            let name_l = path_l.rsplit('/').next().unwrap_or(&path_l).to_string();
            if let Some(ext) = &ext {
                if !name_l.ends_with(&format!(".{ext}")) {
                    continue;
                }
            }
            if !terms.iter().all(|t| path_l.contains(t.as_str())) {
                continue;
            }
            let mut score: i64 = 0;
            for t in &terms {
                if name_l == *t {
                    score += 100;
                } else if name_l.starts_with(t.as_str()) {
                    score += 60;
                } else if name_l.contains(t.as_str()) {
                    score += 40;
                } else {
                    score += 10;
                }
            }
            hits.push(IndexHit {
                root_label: root.label.clone(),
                rel_path: e.rel_path.clone(),
                size: e.size,
                mtime_unix: e.mtime_unix,
                score,
            });
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.mtime_unix.cmp(&a.mtime_unix))
            .then(a.rel_path.cmp(&b.rel_path))
    });
    hits.truncate(limit);
    hits
}

// ---------- host: watcher + next_run_at arming ----------

/// How often the host polls root signatures for changes on
/// the polling fallback path (native hosts drain events on
/// every tick instead).
pub const WATCH_POLL_SECS: i64 = 5;
/// Directory watches armed per host (all roots combined).
/// Beyond this the host degrades to signature polling
/// rather than holding unbounded kernel descriptors.
pub const MAX_WATCH_DIRS: usize = 512;
/// Watch recursion depth below each root, matching the
/// signature fallback's reach.
pub const WATCH_DEPTH: usize = 4;
/// Quiet period after the last detected change before the
/// maintenance run fires, so a burst of writes (an unzip, a
/// build) coalesces into one run.
pub const WATCH_DEBOUNCE_SECS: i64 = 10;
/// Directory entries folded into one root signature.
pub const MAX_SIGNATURE_DIRS: usize = 512;
/// Fallback re-arm when a plan carries no next_run_at (all
/// roots acted or unavailable): retry on the stale cadence,
/// never busy-loop.
pub const MIN_REARM_SECS: i64 = 60;

/// Bounded signature of a root: (relative dir, mtime) for
/// the root and its subdirectories, depth-capped, symlinks
/// never followed. Directory mtimes move on create/delete/
/// rename inside them, which is what an index refresh needs
/// to notice; in-place content edits are caught by the
/// scheduled stale run's size+mtime diff, not the watcher,
/// and the label says so.
pub fn root_signature(root: &Path) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        if out.len() >= MAX_SIGNATURE_DIRS {
            break;
        }
        let mtime = std::fs::metadata(&dir)
            .and_then(|md| md.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push((rel.clone(), mtime));
        if depth >= 4 {
            continue;
        }
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = read.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let Ok(ft) = child.file_type() else { continue };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = child.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            stack.push((child.path(), child_rel, depth + 1));
        }
    }
    out.sort();
    out
}

/// What one host tick did, for the status line / log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostTick {
    /// Nothing due; next run armed at the given time.
    Armed { next_run_at: Option<i64> },
    /// A change was seen; run scheduled after the debounce.
    ChangeDetected { run_at: i64 },
    /// Maintenance ran; summary + re-armed time.
    Ran {
        summary: String,
        next_run_at: Option<i64>,
    },
}

/// Directories to watch under one root: the root plus
/// subdirectories to [`WATCH_DEPTH`], symlinks never
/// followed, excluded subtrees pruned (privacy: an excluded
/// tree is not even watched). Bounded by the caller's
/// remaining budget; `truncated` says the bound cut the set.
pub fn collect_watch_dirs(
    root: &Path,
    exclusion_patterns: &[String],
    budget: usize,
) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, rel, depth)) = stack.pop() {
        if out.len() >= budget {
            truncated = true;
            break;
        }
        if !dir.is_dir() {
            continue;
        }
        out.push(dir.clone());
        if depth >= WATCH_DEPTH {
            continue;
        }
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<_> = read.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let Ok(ft) = child.file_type() else { continue };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = child.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if exclusion_for(exclusion_patterns, &child_rel).is_some() {
                continue;
            }
            stack.push((child.path(), child_rel, depth + 1));
        }
    }
    out.sort();
    (out, truncated)
}

/// Which change-notification mechanism is actually live.
/// The status line renders this verbatim; polling is never
/// dressed up as OS notifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchMode {
    Native {
        backend: WatchBackend,
        /// Directories covered. Linux: inotify watches
        /// armed. Windows/macOS: roots under a recursive
        /// kernel watch (one handle/stream each).
        dirs: usize,
        /// Coverage is partial (a recursive watch reported
        /// truncation/skipped dirs): the scheduled stale
        /// run is the backstop and the label says so.
        partial: bool,
    },
    Polling {
        reason: String,
    },
}

impl WatchMode {
    pub fn is_native(&self) -> bool {
        matches!(self, WatchMode::Native { .. })
    }
    pub fn backend(&self) -> Option<WatchBackend> {
        match self {
            WatchMode::Native { backend, .. } => Some(*backend),
            WatchMode::Polling { .. } => None,
        }
    }
    pub fn label(&self) -> String {
        match self {
            WatchMode::Native {
                backend,
                dirs,
                partial,
            } => {
                let unit = match backend {
                    WatchBackend::NativeInotify => "dirs",
                    _ => "root(s)",
                };
                let partial = if *partial {
                    ", partial coverage - periodic rescan covers the rest"
                } else {
                    ""
                };
                format!("watching ({}, {dirs} {unit}{partial})", backend.label())
            }
            WatchMode::Polling { reason } => format!("watching (polling: {reason})"),
        }
    }
}

/// How the host arms native watching for one backend. Pure
/// decision, unit-tested for every backend on any platform,
/// so the Windows/macOS paths are exercised logically even
/// where they cannot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchStrategy {
    /// Linux inotify: one watch per directory, walked by
    /// the host so excluded subtrees are never watched and
    /// depth/count stay bounded; new directories are armed
    /// as they appear.
    PerDirectoryPruned,
    /// Windows `ReadDirectoryChangesW` / macOS FSEvents:
    /// one recursive kernel watch per root via
    /// `Watcher::watch_recursive`. New subdirectories are
    /// covered natively; excluded subtrees cannot be pruned
    /// from a subtree watch, so their events are filtered
    /// in `event_is_relevant` instead.
    RecursiveSubtree,
    /// No native backend on this platform.
    Polling,
}

pub fn watch_strategy(backend: WatchBackend) -> WatchStrategy {
    match backend {
        WatchBackend::NativeInotify => WatchStrategy::PerDirectoryPruned,
        WatchBackend::NativeReadDirectoryChanges | WatchBackend::NativeFsEvents => {
            WatchStrategy::RecursiveSubtree
        }
        WatchBackend::PollingFallback { .. } => WatchStrategy::Polling,
    }
}

/// The long-lived host the overlay/shell drives: managed
/// roots + policy + the armed timer + the watcher.
/// `tick(now, conditions)` is the whole contract: call it
/// on the UI loop's existing timeout; it drains native
/// watcher events (or polls signatures at most every
/// [`WATCH_POLL_SECS`] on the fallback path), runs
/// maintenance when the armed time passes or a debounced
/// change settles, and re-arms from the executed plan's
/// `next_run_at`.
pub struct IndexHost {
    pub roots: Vec<ManagedRoot>,
    pub policy: MaintenancePolicy,
    next_run_at: Option<i64>,
    signatures: Vec<Vec<(String, i64)>>,
    last_poll_at: i64,
    dirty_since: Option<i64>,
    pub last_summary: String,
    watcher: Option<Watcher>,
    /// Per-directory watches (Linux strategy only):
    /// directory -> core watch token.
    watched: HashMap<PathBuf, u32>,
    /// Recursive root watches (Windows/macOS strategy):
    /// root -> core watch token.
    watched_roots: HashMap<PathBuf, u32>,
    watch_mode: WatchMode,
}

impl IndexHost {
    pub fn new(roots: Vec<ManagedRoot>, policy: MaintenancePolicy) -> Self {
        let signatures = roots.iter().map(|r| root_signature(&r.root)).collect();
        let mut host = Self {
            roots,
            policy,
            // Due immediately: the first tick plans against
            // real disk state and arms from the result.
            next_run_at: Some(0),
            signatures,
            last_poll_at: i64::MIN / 2,
            dirty_since: None,
            last_summary: "index host not run yet".into(),
            watcher: None,
            watched: HashMap::new(),
            watched_roots: HashMap::new(),
            watch_mode: WatchMode::Polling {
                reason: "not armed yet".into(),
            },
        };
        host.arm_watcher();
        host
    }

    pub fn watch_mode(&self) -> &WatchMode {
        &self.watch_mode
    }

    /// Arm (or re-arm) native watching over every root.
    /// All-or-nothing: a partial watch set would silently
    /// miss changes, so any failure drops the whole host to
    /// signature polling with the reason kept for the
    /// status line. The one exception is a recursive watch
    /// reporting partial coverage (truncated/skipped): the
    /// watch stays native, the label says partial, and the
    /// scheduled stale run rescans the rest.
    fn arm_watcher(&mut self) {
        self.watcher = None;
        self.watched.clear();
        self.watched_roots.clear();
        let backend = native_backend();
        match watch_strategy(backend) {
            WatchStrategy::Polling => {
                self.watch_mode = WatchMode::Polling {
                    reason: backend.describe().into(),
                };
            }
            WatchStrategy::PerDirectoryPruned => self.arm_per_directory(backend),
            WatchStrategy::RecursiveSubtree => self.arm_recursive(backend),
        }
    }

    fn degrade_to_polling(&mut self, reason: String) {
        self.watcher = None;
        self.watched.clear();
        self.watched_roots.clear();
        self.watch_mode = WatchMode::Polling { reason };
    }

    /// Linux: walk each root (bounded, excluded subtrees
    /// pruned) and arm one inotify watch per directory.
    fn arm_per_directory(&mut self, backend: WatchBackend) {
        let label = backend.label();
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for root in &self.roots {
            let budget = MAX_WATCH_DIRS.saturating_sub(dirs.len());
            let (found, truncated) =
                collect_watch_dirs(&root.root, &self.policy.exclusion_patterns, budget);
            if truncated {
                self.degrade_to_polling(format!("more than {MAX_WATCH_DIRS} directories to watch"));
                return;
            }
            dirs.extend(found);
        }
        if dirs.is_empty() {
            self.degrade_to_polling("no root directory available to watch".into());
            return;
        }
        let mut watcher = match Watcher::new() {
            Ok(w) => w,
            Err(e) => {
                self.degrade_to_polling(format!("{label} unavailable ({e})"));
                return;
            }
        };
        let mut watched: HashMap<PathBuf, u32> = HashMap::new();
        for dir in &dirs {
            match watcher.watch(dir.clone()) {
                Ok(token) => {
                    watched.insert(dir.clone(), token);
                }
                Err(e) => {
                    self.degrade_to_polling(format!("{label} watch failed ({e})"));
                    return;
                }
            }
        }
        self.watch_mode = WatchMode::Native {
            backend,
            dirs: watched.len(),
            partial: false,
        };
        self.watched = watched;
        self.watcher = Some(watcher);
    }

    /// Windows/macOS: one recursive kernel watch per root
    /// (`ReadDirectoryChangesW` subtree / FSEvents stream).
    /// Roots that do not exist yet are skipped (the next
    /// maintenance run re-arms); a watch failure on a root
    /// that does exist degrades the whole host, same
    /// all-or-nothing rule as Linux.
    fn arm_recursive(&mut self, backend: WatchBackend) {
        let label = backend.label();
        let roots: Vec<PathBuf> = self
            .roots
            .iter()
            .map(|r| r.root.clone())
            .filter(|r| r.is_dir())
            .collect();
        if roots.is_empty() {
            self.degrade_to_polling("no root directory available to watch".into());
            return;
        }
        let mut watcher = match Watcher::new() {
            Ok(w) => w,
            Err(e) => {
                self.degrade_to_polling(format!("{label} unavailable ({e})"));
                return;
            }
        };
        let mut watched_roots: HashMap<PathBuf, u32> = HashMap::new();
        let mut partial = false;
        for root in &roots {
            if watched_roots.contains_key(root) {
                continue;
            }
            match watcher.watch_recursive(root.clone()) {
                Ok(report) => {
                    partial |= report.truncated || report.skipped_dirs > 0;
                    watched_roots.insert(root.clone(), report.token);
                }
                Err(e) => {
                    self.degrade_to_polling(format!("{label} watch failed ({e})"));
                    return;
                }
            }
        }
        self.watch_mode = WatchMode::Native {
            backend,
            dirs: watched_roots.len(),
            partial,
        };
        self.watched_roots = watched_roots;
        self.watcher = Some(watcher);
    }

    /// Is this event a change the index cares about?
    /// Manifest writes (the host's own output, when the
    /// state dir sits inside a root) and excluded paths
    /// never dirty the index; opens and unknown kinds are
    /// noise.
    fn event_is_relevant(&self, ev: &WatchEvent) -> bool {
        match ev.kind {
            WatchKind::Opened | WatchKind::Other => return false,
            _ => {}
        }
        for root in &self.roots {
            if ev.path == root.manifest_path
                || ev.path == root.manifest_path.with_extension("manifest.tmp")
            {
                return false;
            }
            if let Ok(rel) = ev.path.strip_prefix(&root.root) {
                let rel = rel.to_string_lossy().replace('\\', "/");
                if !rel.is_empty() && exclusion_for(&self.policy.exclusion_patterns, &rel).is_some()
                {
                    return false;
                }
            }
        }
        true
    }

    /// Drain pending native watcher events. Returns true
    /// when a relevant change arrived. On the per-directory
    /// (Linux) strategy new directories get watches armed
    /// recursively so tomorrow's files are seen; recursive
    /// subtree watches (Windows/macOS) cover new directories
    /// natively. Overflow or a drain error degrades the host
    /// to polling (and counts as a change: events were lost,
    /// so the next run must re-diff from disk).
    fn drain_watcher(&mut self) -> bool {
        let label = self
            .watch_mode
            .backend()
            .map(|b| b.label())
            .unwrap_or("native watcher");
        let per_directory = matches!(
            self.watch_mode.backend().map(watch_strategy),
            Some(WatchStrategy::PerDirectoryPruned)
        );
        let Some(watcher) = &mut self.watcher else {
            return false;
        };
        let events = match watcher.poll(Duration::ZERO) {
            Ok(events) => events,
            Err(e) => {
                self.degrade_to_polling(format!("{label} drain failed ({e})"));
                self.refresh_signatures();
                return true;
            }
        };
        if events.iter().any(|e| e.kind == WatchKind::Overflow) {
            self.degrade_to_polling(format!("{label} queue overflowed; re-diffing from disk"));
            self.refresh_signatures();
            return true;
        }
        let mut changed = false;
        let mut new_dirs: Vec<PathBuf> = Vec::new();
        for ev in &events {
            if !self.event_is_relevant(ev) {
                continue;
            }
            changed = true;
            if per_directory
                && ev.is_dir
                && matches!(ev.kind, WatchKind::Created | WatchKind::MovedTo)
                && !self.watched.contains_key(&ev.path)
            {
                new_dirs.push(ev.path.clone());
            }
            if matches!(ev.kind, WatchKind::Deleted | WatchKind::SelfDeleted) {
                self.watched.remove(&ev.path);
                // A recursive root watch whose root vanished
                // is dead; drop it so the label stops claiming
                // coverage. The next maintenance run re-arms
                // (and degrades honestly if no root remains).
                if self.watched_roots.remove(&ev.path).is_some() && self.watched_roots.is_empty() {
                    self.degrade_to_polling("watched root was removed".into());
                    self.refresh_signatures();
                    return true;
                }
            }
        }
        if changed {
            self.sync_watch_mode_dirs();
        }
        for dir in new_dirs {
            let budget = MAX_WATCH_DIRS.saturating_sub(self.watched.len());
            let (found, truncated) =
                collect_watch_dirs(&dir, &self.policy.exclusion_patterns, budget);
            if truncated {
                self.degrade_to_polling(format!("more than {MAX_WATCH_DIRS} directories to watch"));
                self.refresh_signatures();
                return true;
            }
            let Some(watcher) = &mut self.watcher else {
                break;
            };
            for d in found {
                if self.watched.contains_key(&d) {
                    continue;
                }
                match watcher.watch(d.clone()) {
                    Ok(token) => {
                        self.watched.insert(d, token);
                    }
                    Err(e) => {
                        self.degrade_to_polling(format!("{label} watch failed ({e})"));
                        self.refresh_signatures();
                        return true;
                    }
                }
            }
            self.sync_watch_mode_dirs();
        }
        changed
    }

    /// Keep the status label's coverage count in step with
    /// the watches actually armed.
    fn sync_watch_mode_dirs(&mut self) {
        if let WatchMode::Native { backend, dirs, .. } = &mut self.watch_mode {
            *dirs = match watch_strategy(*backend) {
                WatchStrategy::PerDirectoryPruned => self.watched.len(),
                WatchStrategy::RecursiveSubtree => self.watched_roots.len(),
                WatchStrategy::Polling => 0,
            };
        }
    }

    pub fn next_run_at(&self) -> Option<i64> {
        self.next_run_at
    }
    /// Seconds until the armed run (None = nothing armed,
    /// 0 = due now). The host loop can sleep this long.
    pub fn arm_in_secs(&self, now: i64) -> Option<i64> {
        self.next_run_at.map(|at| at.saturating_sub(now).max(0))
    }
    pub fn dirty(&self) -> bool {
        self.dirty_since.is_some()
    }

    fn refresh_signatures(&mut self) {
        self.signatures = self.roots.iter().map(|r| root_signature(&r.root)).collect();
    }

    /// One host tick. Conditions carry the caller's clock /
    /// battery / disk facts; `now` must match
    /// `conditions.now`.
    pub fn tick(&mut self, now: i64, conditions: MaintenanceConditions) -> HostTick {
        // Change detection: drain the native watcher when armed (every
        // tick; the UI loop's timeout bounds the rate), else
        // poll signatures at a bounded cadence.
        let changed = if self.watcher.is_some() {
            self.drain_watcher()
        } else if now.saturating_sub(self.last_poll_at) >= WATCH_POLL_SECS {
            self.last_poll_at = now;
            let fresh: Vec<Vec<(String, i64)>> =
                self.roots.iter().map(|r| root_signature(&r.root)).collect();
            if fresh != self.signatures {
                self.signatures = fresh;
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            let first = self.dirty_since.is_none();
            // Still changing extends the quiet period.
            self.dirty_since = Some(now);
            if first {
                return HostTick::ChangeDetected {
                    run_at: now.saturating_add(WATCH_DEBOUNCE_SECS),
                };
            }
        }
        let change_due = self
            .dirty_since
            .map(|since| now.saturating_sub(since) >= WATCH_DEBOUNCE_SECS)
            .unwrap_or(false);
        let timer_due = self.next_run_at.map(|at| now >= at).unwrap_or(false);
        if !change_due && !timer_due {
            return HostTick::Armed {
                next_run_at: match (self.next_run_at, self.dirty_since) {
                    (Some(at), Some(since)) => {
                        Some(at.min(since.saturating_add(WATCH_DEBOUNCE_SECS)))
                    }
                    (Some(at), None) => Some(at),
                    (None, Some(since)) => Some(since.saturating_add(WATCH_DEBOUNCE_SECS)),
                    (None, None) => None,
                },
            };
        }
        let (plan, report) = run_maintenance(&mut self.roots, &self.policy, conditions);
        self.dirty_since = None;
        self.refresh_signatures();
        self.last_poll_at = now;
        // Re-arm so directories created since the last run
        // (or roots that appeared) are watched, and drain
        // the events our own manifest writes just caused.
        if self.watcher.is_some() {
            self.arm_watcher();
            let _ = self.drain_watcher();
        }
        // Re-arm: the plan's next stale time when it has one,
        // else the stale cadence from now (floored so a
        // pathological policy cannot busy-loop the host).
        let fallback = now.saturating_add(self.policy.stale_after_secs.max(MIN_REARM_SECS));
        self.next_run_at = Some(match plan.next_run_at {
            Some(at) if at > now => at,
            _ => fallback,
        });
        self.last_summary = format!("{}; {}", plan.summary(), report.summary());
        HostTick::Ran {
            summary: self.last_summary.clone(),
            next_run_at: self.next_run_at,
        }
    }

    /// Status line: armed time + watcher state, labelled
    /// with the mechanism actually live (native backend vs the
    /// polling fallback and why).
    pub fn status_line(&self, now: i64) -> String {
        let armed = match self.arm_in_secs(now) {
            Some(0) => "due now".to_string(),
            Some(secs) => format!("next run in {secs}s"),
            None => "no run armed".to_string(),
        };
        let watch = if self.dirty() {
            "change detected, debouncing".to_string()
        } else {
            self.watch_mode.label()
        };
        format!(
            "Index: {} root(s), {armed}, {watch}. {}",
            self.roots.len(),
            self.last_summary
        )
    }
}

/// Default manifest path for a root label under a state dir:
/// label sanitized to a file name, never a path escape.
pub fn manifest_path_for(state_dir: &Path, label: &str) -> PathBuf {
    let safe: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let safe = if safe.trim_matches('-').is_empty() {
        "root".to_string()
    } else {
        safe
    };
    // Sanitizing/truncating alone collides (`a/b` vs `a-b`,
    // long labels sharing a prefix): distinct roots sharing
    // one manifest overwrite each other. A deterministic
    // FNV-1a suffix over the full label keeps them apart.
    // (Existing manifests under the old name are simply
    // rebuilt on next run; nothing is trusted from them.)
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in label.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    state_dir.join(format!("{safe}-{hash:016x}.manifest"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-index-executor-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write(root: &Path, rel: &str, contents: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, contents).unwrap();
    }
    fn policy() -> MaintenancePolicy {
        MaintenancePolicy {
            stale_after_secs: 0, // everything is due
            ..Default::default()
        }
    }
    fn conditions(now: i64) -> MaintenanceConditions {
        MaintenanceConditions {
            now,
            ..Default::default()
        }
    }

    #[test]
    fn scan_diff_and_incremental_cycle() {
        let dir = temp_root("cycle");
        write(&dir, "docs/report.pdf", "hello");
        write(&dir, "docs/notes.txt", "notes");
        write(&dir, "src/main.rs", "fn main() {}");
        for i in 0..10 {
            write(&dir, &format!("filler/f{i}.txt"), "filler");
        }
        let manifest_path = dir.with_extension("index.manifest");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            manifest_path.clone(),
        )];
        let (_plan, report) = run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(report.roots[0].indexed_after, 13);
        assert!(manifest_path.exists());
        // Clean re-run: planner sees no changes.
        let (state, _scan, diff) =
            root_state_from_disk("home", RootKind::Documents, &dir, &roots[0].manifest, &[]);
        assert!(diff.is_clean(), "{diff:?}");
        assert_eq!(state.changed_files, 0);
        // Add + change + remove, then incremental.
        write(&dir, "docs/new.txt", "new");
        write(&dir, "docs/notes.txt", "notes, longer now");
        std::fs::remove_file(dir.join("src/main.rs")).unwrap();
        let (_plan, report) = run_maintenance(&mut roots, &policy(), conditions(2_000));
        let r = &report.roots[0];
        assert_eq!(r.action, RootAction::Incremental);
        assert_eq!((r.added, r.removed), (1, 1));
        assert_eq!(r.indexed_after, 13);
        assert!(roots[0].manifest.entries.contains_key("docs/new.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclusions_never_enter_and_purge_works() {
        let dir = temp_root("excl");
        write(&dir, "keep.txt", "k");
        write(&dir, "node_modules/pkg/index.js", "x");
        write(&dir, "secret.key", "x");
        let mut pol = policy();
        pol.exclusion_patterns = vec!["node_modules".into(), "*.key".into()];
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        let (_p, report) = run_maintenance(&mut roots, &pol, conditions(1_000));
        assert_eq!(report.roots[0].indexed_after, 1);
        // Now index without exclusions, then re-add them: the
        // planner must purge, and purge must not need a rescan
        // of file contents.
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m2.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 3);
        let (_p, report) = run_maintenance(&mut roots, &pol, conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::PurgeExcluded);
        assert_eq!(report.roots[0].purged, 2);
        assert_eq!(roots[0].manifest.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_round_trip_and_tolerance() {
        let mut m = Manifest::new("home");
        m.built_at_unix = 42;
        m.entries.insert(
            "a/b.txt".into(),
            ManifestEntry {
                rel_path: "a/b.txt".into(),
                size: 5,
                mtime_unix: 7,
            },
        );
        let back = Manifest::from_text(&m.to_text());
        assert_eq!(back.entries, m.entries);
        assert_eq!(back.built_at_unix, 42);
        let bad = Manifest::from_text("crabby-index-manifest\t1\t9\thome\ngarbage\n1\t2\tok.txt\n");
        assert_eq!(bad.entries.len(), 1);
        assert_eq!(bad.skipped_lines, 1);
    }

    #[test]
    fn query_ranks_and_filters() {
        let dir = temp_root("query");
        write(&dir, "docs/report.pdf", "x");
        write(&dir, "docs/report-final.pdf", "x");
        write(&dir, "other/report.txt", "x");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        let hits = query_manifests(&roots, "report ext:pdf", 10);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.rel_path.ends_with(".pdf")));
        let hits = query_manifests(&roots, "docs report", 10);
        assert_eq!(hits.len(), 2);
        assert!(query_manifests(&roots, "nonexistent", 10).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_root_keeps_manifest() {
        let dir = temp_root("gone");
        write(&dir, "a.txt", "x");
        let mut roots = vec![ManagedRoot::open(
            "home",
            RootKind::Documents,
            dir.clone(),
            dir.with_extension("m.manifest"),
        )];
        run_maintenance(&mut roots, &policy(), conditions(1_000));
        assert_eq!(roots[0].manifest.entries.len(), 1);
        roots[0].root = dir.join("does-not-exist");
        let (_p, report) = run_maintenance(&mut roots, &policy(), conditions(2_000));
        assert_eq!(report.roots[0].action, RootAction::Unavailable);
        assert_eq!(roots[0].manifest.entries.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn host_arms_runs_and_rearms() {
        let dir = temp_root("host");
        std::fs::write(dir.join("a.txt"), "hello").unwrap();
        let state = temp_root("host-state");
        let manifest = state.join("docs.manifest");
        let root = ManagedRoot::open("docs", RootKind::Documents, dir.clone(), manifest);
        let mut host = IndexHost::new(vec![root], MaintenancePolicy::default());
        assert_eq!(host.arm_in_secs(1_000), Some(0), "due immediately");
        let cond = MaintenanceConditions {
            now: 1_000,
            ..Default::default()
        };
        match host.tick(1_000, cond) {
            HostTick::Ran { next_run_at, .. } => {
                let at = next_run_at.expect("re-armed");
                assert!(at > 1_000, "next run in the future: {at}");
            }
            other => panic!("expected Ran, got {other:?}"),
        }
        assert_eq!(host.roots[0].manifest.entries.len(), 1);
        // Not due again right away.
        let cond = MaintenanceConditions {
            now: 1_010,
            ..Default::default()
        };
        assert!(matches!(host.tick(1_010, cond), HostTick::Armed { .. }));
        assert!(host.status_line(1_010).contains("watching ("));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_watcher_debounces_changes() {
        let dir = temp_root("watch");
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        let state = temp_root("watch-state");
        let manifest = state.join("docs.manifest");
        let root = ManagedRoot::open("docs", RootKind::Documents, dir.clone(), manifest);
        let mut host = IndexHost::new(vec![root], MaintenancePolicy::default());
        let cond = |now| MaintenanceConditions {
            now,
            ..Default::default()
        };
        assert!(matches!(
            host.tick(2_000, cond(2_000)),
            HostTick::Ran { .. }
        ));
        // New file in a new subdir moves the signature.
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), "two").unwrap();
        let poll_at = 2_000 + WATCH_POLL_SECS + 1;
        match host.tick(poll_at, cond(poll_at)) {
            HostTick::ChangeDetected { run_at } => {
                assert_eq!(run_at, poll_at + WATCH_DEBOUNCE_SECS);
            }
            other => panic!("expected ChangeDetected, got {other:?}"),
        }
        assert!(host.dirty());
        // Inside the debounce window: armed, not run.
        let early = poll_at + 2;
        assert!(matches!(
            host.tick(early, cond(early)),
            HostTick::Armed { .. }
        ));
        // After the quiet period the run lands and indexes b.txt.
        // Native backends (ReadDirectoryChangesW) deliver the
        // subdir/file events asynchronously, so a late event can
        // legitimately extend the quiet period past `due`;
        // advance the fake clock until the run lands instead of
        // assuming every event arrived in the first drain.
        let mut due = poll_at + WATCH_DEBOUNCE_SECS + 1;
        loop {
            match host.tick(due, cond(due)) {
                HostTick::Ran { .. } => break,
                HostTick::Armed { .. } | HostTick::ChangeDetected { .. } => {
                    due += WATCH_DEBOUNCE_SECS + 1;
                    assert!(
                        due <= poll_at + 10 * (WATCH_DEBOUNCE_SECS + 1),
                        "debounced run never landed"
                    );
                    // Give async delivery a real moment to land
                    // before the next fake-clock tick.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => panic!("expected Ran/Armed, got {other:?}"),
            }
        }
        assert!(!host.dirty());
        assert!(host.roots[0].manifest.entries.contains_key("sub/b.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_watches_with_inotify_and_catches_edits() {
        let dir = temp_root("inotify");
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        let state = temp_root("inotify-state");
        let root = ManagedRoot::open(
            "docs",
            RootKind::Documents,
            dir.clone(),
            state.join("docs.manifest"),
        );
        let mut pol = MaintenancePolicy::default();
        pol.exclusion_patterns = vec!["node_modules".into()];
        let mut host = IndexHost::new(vec![root], pol);
        assert!(
            host.watch_mode().is_native(),
            "expected inotify, got {:?}",
            host.watch_mode()
        );
        assert!(host.status_line(0).contains("inotify"));
        let cond = |now| MaintenanceConditions {
            now,
            ..Default::default()
        };
        assert!(matches!(
            host.tick(3_000, cond(3_000)),
            HostTick::Ran { .. }
        ));
        // Excluded subtree is not watched: writes there do
        // not dirty the index.
        std::fs::write(dir.join("node_modules/pkg/index.js"), "x").unwrap();
        assert!(matches!(
            host.tick(3_001, cond(3_001)),
            HostTick::Armed { .. }
        ));
        assert!(!host.dirty());
        // In-place content edit (directory mtime unmoved,
        // the old signature's blind spot) is caught.
        std::fs::write(dir.join("a.txt"), "one, edited longer").unwrap();
        match host.tick(3_002, cond(3_002)) {
            HostTick::ChangeDetected { run_at } => {
                assert_eq!(run_at, 3_002 + WATCH_DEBOUNCE_SECS)
            }
            other => panic!("expected ChangeDetected, got {other:?}"),
        }
        let due = 3_002 + WATCH_DEBOUNCE_SECS + 1;
        assert!(matches!(host.tick(due, cond(due)), HostTick::Ran { .. }));
        // A brand-new nested directory gets watched, so a
        // later file inside it is seen without a rescan.
        std::fs::create_dir_all(dir.join("fresh/deep")).unwrap();
        std::fs::write(dir.join("fresh/deep/b.txt"), "two").unwrap();
        assert!(matches!(
            host.tick(due + 1, cond(due + 1)),
            HostTick::ChangeDetected { .. }
        ));
        let due2 = due + 1 + WATCH_DEBOUNCE_SECS + 1;
        assert!(matches!(host.tick(due2, cond(due2)), HostTick::Ran { .. }));
        assert!(host.roots[0]
            .manifest
            .entries
            .contains_key("fresh/deep/b.txt"));
        std::fs::write(dir.join("fresh/deep/c.txt"), "three").unwrap();
        assert!(matches!(
            host.tick(due2 + 1, cond(due2 + 1)),
            HostTick::ChangeDetected { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_strategy_covers_every_backend() {
        assert_eq!(
            watch_strategy(WatchBackend::NativeInotify),
            WatchStrategy::PerDirectoryPruned
        );
        assert_eq!(
            watch_strategy(WatchBackend::NativeReadDirectoryChanges),
            WatchStrategy::RecursiveSubtree
        );
        assert_eq!(
            watch_strategy(WatchBackend::NativeFsEvents),
            WatchStrategy::RecursiveSubtree
        );
        assert_eq!(
            watch_strategy(WatchBackend::PollingFallback {
                native_name: "native watcher"
            }),
            WatchStrategy::Polling
        );
        // Labels name the mechanism actually live, per backend.
        let win = WatchMode::Native {
            backend: WatchBackend::NativeReadDirectoryChanges,
            dirs: 2,
            partial: false,
        };
        assert!(win.is_native());
        assert_eq!(win.label(), "watching (ReadDirectoryChangesW, 2 root(s))");
        let mac = WatchMode::Native {
            backend: WatchBackend::NativeFsEvents,
            dirs: 1,
            partial: true,
        };
        assert!(mac.label().contains("FSEvents"));
        assert!(mac.label().contains("partial coverage"));
        let linux = WatchMode::Native {
            backend: WatchBackend::NativeInotify,
            dirs: 7,
            partial: false,
        };
        assert_eq!(linux.label(), "watching (inotify, 7 dirs)");
        assert!(!WatchMode::Polling { reason: "x".into() }.is_native());
    }

    #[test]
    fn recursive_watch_filters_excluded_events() {
        // Exercises the Windows/macOS arming strategy's host
        // logic (one recursive watch per root, excluded
        // events filtered rather than pruned) on whatever
        // native backend this platform has; the kernel
        // mechanism itself is crabby-core's.
        if !native_backend().is_native() {
            return;
        }
        let dir = temp_root("recursive");
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        std::fs::write(dir.join("a.txt"), "one").unwrap();
        let state = temp_root("recursive-state");
        let root = ManagedRoot::open(
            "docs",
            RootKind::Documents,
            dir.clone(),
            state.join("docs.manifest"),
        );
        let mut pol = MaintenancePolicy::default();
        pol.exclusion_patterns = vec!["node_modules".into()];
        let mut host = IndexHost::new(vec![root], pol);
        host.arm_recursive(native_backend());
        assert!(host.watch_mode().is_native(), "{:?}", host.watch_mode());
        assert_eq!(host.watched_roots.len(), 1);
        let _ = host.drain_watcher();
        // Excluded subtree: the kernel watch sees it, the
        // host must not dirty the index for it.
        std::fs::write(dir.join("node_modules/pkg/index.js"), "x").unwrap();
        // Native delivery is asynchronous on Windows/macOS:
        // give the excluded event time to arrive, then it must
        // still not dirty the index.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!host.drain_watcher(), "excluded write dirtied the index");
        // Included edit, including in a brand-new nested
        // directory the recursive watch covers natively.
        std::fs::create_dir_all(dir.join("fresh/deep")).unwrap();
        std::fs::write(dir.join("fresh/deep/b.txt"), "two").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !host.drain_watcher() {
            assert!(
                std::time::Instant::now() < deadline,
                "recursive watch missed a change"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn watch_dirs_prune_exclusions_and_bound() {
        let dir = temp_root("watchdirs");
        std::fs::create_dir_all(dir.join("keep/sub")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        let (dirs, truncated) = collect_watch_dirs(&dir, &["node_modules".into()], 512);
        assert!(!truncated);
        assert!(dirs.iter().any(|d| d.ends_with("keep/sub")));
        assert!(!dirs
            .iter()
            .any(|d| d.to_string_lossy().contains("node_modules")));
        let (dirs, truncated) = collect_watch_dirs(&dir, &[], 2);
        assert!(truncated);
        assert_eq!(dirs.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_path_is_sanitized() {
        let p = manifest_path_for(Path::new("/state"), "../etc/passwd");
        assert_eq!(p.parent(), Some(Path::new("/state")));
        assert!(!p.to_string_lossy().contains(".."));
        let fallback = manifest_path_for(Path::new("/state"), "///");
        assert_eq!(fallback.parent(), Some(Path::new("/state")));
        assert!(fallback
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("root-"));
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_manifest_strict_header_entries_and_total() {
        for text in [
            "crabby-index-manifest\t2\t9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t01\t9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t1\t+9\thome\n1\t2\tok.txt\n",
            "crabby-index-manifest\t1\t9\thome\textra\n1\t2\tok.txt\n",
            "wrong\t1\t9\thome\n1\t2\tok.txt\n",
        ] {
            let m = Manifest::from_text(text);
            assert!(m.entries.is_empty(), "{text}");
            assert!(m.skipped_lines >= 1, "{text}");
        }
        let m = Manifest::from_text(
            "crabby-index-manifest\t1\t9\thome\n\
             1\t2\tok.txt\n\
             9\t9\tok.txt\n\
             1\t2\t../escape.txt\n\
             1\t2\t/abs.txt\n\
             01\t2\tlead.txt\n\
             1\t+2\tplus.txt\n\
             1\t2\tbad\u{202e}name.txt\n",
        );
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.entries["ok.txt"].size, 1, "first duplicate wins");
        assert_eq!(m.skipped_lines, 6);
        let mut big = Manifest::new("home");
        for name in ["a", "b"] {
            big.entries.insert(
                name.into(),
                ManifestEntry {
                    rel_path: name.into(),
                    size: u64::MAX,
                    mtime_unix: 0,
                },
            );
        }
        assert_eq!(big.total_bytes(), u64::MAX);
        // Forged tab/newline in label/path cannot create entries.
        let mut forged = Manifest::new("home\n1\t2\tforged.txt");
        forged.entries.insert(
            "x".into(),
            ManifestEntry {
                rel_path: "x\n1\t2\tforged2.txt".into(),
                size: 1,
                mtime_unix: 2,
            },
        );
        let back = Manifest::from_text(&forged.to_text());
        assert!(!back.entries.contains_key("forged.txt"));
        assert!(!back.entries.contains_key("forged2.txt"));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_manifest_strictness_query_and_path_collisions() {
        // Negative mtimes and backslash traversal are not
        // manifest evidence.
        let text = "crabby-index-manifest\t1\t100\troot\n\
                    10\t-5\tneg.txt\n\
                    10\t5\ta\\..\\..\\evil.txt\n\
                    10\t5\tC:/evil.txt\n\
                    10\t5\tgood.txt\n";
        let m = Manifest::from_text(text);
        assert_eq!(
            m.entries.len(),
            1,
            "{:?}",
            m.entries.keys().collect::<Vec<_>>()
        );
        assert!(m.entries.contains_key("good.txt"));
        // Query: empty ext and >16 tokens must not silently
        // widen into matches.
        let mut root = ManagedRoot::open(
            "r",
            RootKind::Documents,
            PathBuf::from("/nonexistent-proof82"),
            PathBuf::from("/nonexistent-proof82/manifest"),
        );
        root.manifest.entries.insert(
            "report.".into(),
            ManifestEntry {
                rel_path: "report.".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        root.manifest.entries.insert(
            "report.pdf".into(),
            ManifestEntry {
                rel_path: "report.pdf".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        assert!(query_manifests(&[root], "ext:", 10).is_empty());
        let mut root2 = ManagedRoot::open(
            "r",
            RootKind::Documents,
            PathBuf::from("/nonexistent-proof82"),
            PathBuf::from("/nonexistent-proof82/manifest"),
        );
        root2.manifest.entries.insert(
            "a b c d e f g h i j k l m n o p.pdf".into(),
            ManifestEntry {
                rel_path: "a b c d e f g h i j k l m n o p.pdf".into(),
                size: 1,
                mtime_unix: 1,
            },
        );
        // 17th token is a real constraint, not dropped.
        assert!(
            query_manifests(&[root2], "a b c d e f g h i j k l m n o p zzzmissing", 10).is_empty()
        );
        // Distinct labels must not share one manifest file.
        assert_ne!(
            manifest_path_for(Path::new("/state"), "a/b"),
            manifest_path_for(Path::new("/state"), "a-b")
        );
        let long_a = format!("{}a", "x".repeat(100));
        let long_b = format!("{}b", "x".repeat(100));
        assert_ne!(
            manifest_path_for(Path::new("/state"), &long_a),
            manifest_path_for(Path::new("/state"), &long_b)
        );
    }
}
