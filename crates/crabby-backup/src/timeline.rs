//! Cross-snapshot timeline (Leap-4): file history, deleted-file
//! recovery candidates, point-in-time state, restore-to-time
//! planning, churn and storage-growth forecasting over the
//! manifests of one job.
//!
//! Everything here is a pure function over already-parsed
//! [`SnapshotManifest`] values: no filesystem access, no clock,
//! no network. Callers load manifests (see
//! [`crate::list_snapshots`] / manifest parsing) and hand them
//! in; the timeline sorts them, refuses mixed jobs and duplicate
//! snapshot ids, and answers questions a single manifest cannot:
//!
//! * "Show every version of this file, and when did each appear
//!   and disappear?" ([`Timeline::file_history`])
//! * "What was deleted, and what is the last copy I can get
//!   back?" ([`Timeline::deleted_files`])
//! * "What did the tree look like at time T, and what must a
//!   restore copy/delete to get back there?"
//!   ([`Timeline::point_in_time`],
//!   [`Timeline::plan_restore_to_time`])
//! * "How fast is the chunk store really growing, and when does
//!   it hit my quota?" ([`Timeline::growth`],
//!   [`Timeline::forecast_quota`]) — growth counts *unique chunk
//!   bytes* introduced per snapshot, so deduplication is
//!   reflected honestly instead of logical file sizes.
//! * "Is the parent chain intact?" ([`Timeline::chain_health`])
//!
//! Honest limits: manifests are digest-chained, not signed (see
//! GAPS.md); the timeline trusts manifest contents exactly as
//! much as verify/restore do. Legacy (non-chunked) files count
//! their full size as new bytes in every snapshot that carries
//! them, because a legacy snapshot really does store its own
//! copy. A file that changes and changes back shows both
//! versions; identical consecutive content collapses into one
//! version spanning the snapshots that carried it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::{BackupError, FileEntry, Result, SnapshotManifest};

/// Most snapshots one timeline will index. Above any real job's
/// retention; a spliced input past it is refused, not indexed
/// into unbounded memory.
pub const MAX_TIMELINE_SNAPSHOTS: usize = 100_000;
/// Most results a bounded query (search, largest changes,
/// deleted files) returns unless the caller asks for fewer.
pub const MAX_TIMELINE_RESULTS: usize = 10_000;

/// One distinct content version of a path across the timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileVersion {
    pub rel_path: String,
    pub sha256_hex: String,
    pub size: u64,
    pub modified_unix: u64,
    /// First snapshot (id + creation time) carrying this exact
    /// content at this path.
    pub first_snapshot_id: String,
    pub first_seen_unix: u64,
    /// Last snapshot carrying it (same as first when it appears
    /// in exactly one snapshot).
    pub last_snapshot_id: String,
    pub last_seen_unix: u64,
    /// How many snapshots carry this version (not necessarily
    /// consecutive: a revert re-uses the earlier version entry
    /// only when it is adjacent in the version list; see
    /// [`Timeline::file_history`]).
    pub snapshot_count: usize,
    /// True when the newest snapshot still carries this version.
    pub present_in_latest: bool,
}

/// A path that existed in some snapshot but is absent from the
/// reference snapshot (latest, or the point-in-time one), with
/// the last recoverable version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedFile {
    pub rel_path: String,
    pub last_version: FileVersion,
    /// Creation time of the first snapshot after the last one
    /// carrying the file in which it is absent, when such a
    /// snapshot exists (the deletion was observed then).
    pub deletion_observed_unix: Option<u64>,
}

/// Per-snapshot storage accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotGrowth {
    pub snapshot_id: String,
    pub created_unix: u64,
    pub file_count: usize,
    /// Sum of logical file sizes in this snapshot.
    pub logical_bytes: u64,
    /// Unique chunk bytes first introduced by this snapshot
    /// (plus full size of legacy non-chunked files it carries).
    /// This is what the snapshot actually added to the store.
    pub new_store_bytes: u64,
    /// Running total of unique store bytes up to and including
    /// this snapshot.
    pub cumulative_store_bytes: u64,
}

/// Linear storage forecast from the growth series.
#[derive(Clone, Debug, PartialEq)]
pub struct QuotaForecast {
    /// Least-squares slope of cumulative store bytes, per day.
    /// Negative slopes clamp to 0 (the store only grows until
    /// retention/GC, which this forecast does not model).
    pub bytes_per_day: f64,
    pub current_store_bytes: u64,
    pub quota_bytes: u64,
    /// Days from the newest snapshot until the quota is reached
    /// at the forecast rate; `None` when the rate is zero (or
    /// there is not enough history to fit), `Some(0.0)` when the
    /// quota is already met or exceeded.
    pub days_until_quota: Option<f64>,
    /// Snapshots the fit used.
    pub samples: usize,
}

/// What changed between two snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Churn {
    pub from_snapshot_id: String,
    pub to_snapshot_id: String,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    /// Bytes of the new versions of changed files.
    pub changed_bytes: u64,
    /// Largest individual changes (added/changed by new size,
    /// removed by old size), bounded by the caller's limit.
    pub largest: Vec<ChurnEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChurnKind {
    Added,
    Removed,
    Changed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChurnEntry {
    pub rel_path: String,
    pub kind: ChurnKind,
    pub old_size: u64,
    pub new_size: u64,
}

/// One action in a restore-to-time plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineRestoreAction {
    pub rel_path: String,
    pub kind: TimelineRestoreKind,
    /// Bytes a restore would copy (0 for deletions/unchanged).
    pub copy_bytes: u64,
    pub sha256_hex: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimelineRestoreKind {
    /// Target version differs from (or is absent in) the
    /// current listing: copy it from the snapshot.
    Copy,
    /// Present now, absent at the target time: a strict
    /// point-in-time restore removes it.
    Delete,
    /// Already identical.
    Unchanged,
}

/// Plan to bring a current listing back to a point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineRestorePlan {
    pub snapshot_id: String,
    pub snapshot_created_unix: u64,
    pub actions: Vec<TimelineRestoreAction>,
    pub copy_count: usize,
    pub delete_count: usize,
    pub unchanged_count: usize,
    pub copy_bytes: u64,
}

/// Parent-chain integrity over the timeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainHealth {
    pub snapshots: usize,
    /// Snapshots whose recorded parent id is not in the
    /// timeline (pruned parent, or the first snapshot naming a
    /// parent that was never loaded). The first snapshot with
    /// no parent is healthy and not counted.
    pub missing_parents: Vec<String>,
    /// Snapshots whose parent was created *after* them
    /// (clock skew or splicing).
    pub parent_newer_than_child: Vec<String>,
    /// Snapshots (after the first) with no parent recorded at
    /// all, where the chain should link.
    pub unlinked: Vec<String>,
    /// Snapshots whose recorded parent-manifest digest does not
    /// match the loaded parent manifest's digest. Only checked
    /// when both the digest and the parent are present.
    pub digest_mismatches: Vec<String>,
}

impl ChainHealth {
    pub fn is_healthy(&self) -> bool {
        self.missing_parents.is_empty()
            && self.parent_newer_than_child.is_empty()
            && self.unlinked.is_empty()
            && self.digest_mismatches.is_empty()
    }
}

/// Sorted, validated view over one job's manifests.
#[derive(Clone, Debug)]
pub struct Timeline {
    job_id: String,
    /// Oldest first; ties broken by snapshot id so ordering is
    /// deterministic even for same-second snapshots.
    snapshots: Vec<SnapshotManifest>,
}

impl Timeline {
    /// Build from parsed manifests of a single job, in any
    /// order. Refuses an empty input, mixed job ids, duplicate
    /// snapshot ids, and inputs past
    /// [`MAX_TIMELINE_SNAPSHOTS`].
    pub fn new(mut manifests: Vec<SnapshotManifest>) -> Result<Timeline> {
        if manifests.is_empty() {
            return Err(BackupError::Invalid(
                "timeline needs at least one snapshot manifest".into(),
            ));
        }
        if manifests.len() > MAX_TIMELINE_SNAPSHOTS {
            return Err(BackupError::Invalid(format!(
                "timeline input has {} snapshots, over the {MAX_TIMELINE_SNAPSHOTS} cap",
                manifests.len()
            )));
        }
        let job_id = manifests[0].job_id.clone();
        let mut seen: HashSet<&str> = HashSet::new();
        for m in &manifests {
            if m.job_id != job_id {
                return Err(BackupError::Invalid(format!(
                    "timeline mixes jobs {job_id:?} and {:?}",
                    m.job_id
                )));
            }
            if !seen.insert(m.snapshot_id.as_str()) {
                return Err(BackupError::Invalid(format!(
                    "duplicate snapshot id {:?} in timeline input",
                    m.snapshot_id
                )));
            }
        }
        manifests.sort_by(|a, b| {
            a.created_unix
                .cmp(&b.created_unix)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });
        Ok(Timeline {
            job_id,
            snapshots: manifests,
        })
    }

    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn snapshots(&self) -> &[SnapshotManifest] {
        &self.snapshots
    }

    pub fn latest(&self) -> &SnapshotManifest {
        // Non-empty by construction.
        self.snapshots.last().expect("timeline is non-empty")
    }

    pub fn oldest(&self) -> &SnapshotManifest {
        self.snapshots.first().expect("timeline is non-empty")
    }

    /// The newest snapshot created at or before `at_unix`, or
    /// `None` when the timeline starts after it.
    pub fn snapshot_at(&self, at_unix: u64) -> Option<&SnapshotManifest> {
        self.snapshots
            .iter()
            .rev()
            .find(|m| m.created_unix <= at_unix)
    }

    /// Every distinct content version of `rel_path`, oldest
    /// first. Consecutive snapshots carrying identical content
    /// collapse into one version; a revert to earlier content
    /// after a change is a new version entry (it is a new
    /// period of that content being current). Absence between
    /// appearances also splits versions, so each entry is one
    /// continuous run.
    pub fn file_history(&self, rel_path: &str) -> Vec<FileVersion> {
        let latest_id = &self.latest().snapshot_id;
        let mut out: Vec<FileVersion> = Vec::new();
        let mut present_prev = false;
        for m in &self.snapshots {
            match m.get(rel_path) {
                Some(f) => {
                    let extend = present_prev
                        && out
                            .last()
                            .map(|v: &FileVersion| v.sha256_hex == f.sha256_hex)
                            .unwrap_or(false);
                    if extend {
                        let v = out.last_mut().expect("checked above");
                        v.last_snapshot_id = m.snapshot_id.clone();
                        v.last_seen_unix = m.created_unix;
                        v.snapshot_count += 1;
                        v.present_in_latest = &m.snapshot_id == latest_id;
                    } else {
                        out.push(FileVersion {
                            rel_path: rel_path.to_string(),
                            sha256_hex: f.sha256_hex.clone(),
                            size: f.size,
                            modified_unix: f.modified_unix,
                            first_snapshot_id: m.snapshot_id.clone(),
                            first_seen_unix: m.created_unix,
                            last_snapshot_id: m.snapshot_id.clone(),
                            last_seen_unix: m.created_unix,
                            snapshot_count: 1,
                            present_in_latest: &m.snapshot_id == latest_id,
                        });
                    }
                    present_prev = true;
                }
                None => present_prev = false,
            }
        }
        out
    }

    /// Paths present in some snapshot at or before `at_unix`
    /// (default: the whole timeline) but absent from the
    /// snapshot in effect at that time, each with its last
    /// recoverable version. Sorted by path, bounded by `limit`
    /// (clamped to [`MAX_TIMELINE_RESULTS`]).
    pub fn deleted_files(&self, at_unix: Option<u64>, limit: usize) -> Vec<DeletedFile> {
        let limit = limit.min(MAX_TIMELINE_RESULTS);
        let upto = match at_unix {
            Some(t) => self
                .snapshots
                .iter()
                .take_while(|m| m.created_unix <= t)
                .count(),
            None => self.snapshots.len(),
        };
        if upto == 0 {
            return Vec::new();
        }
        let reference = &self.snapshots[upto - 1];
        let present: HashSet<&str> = reference
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        // Last appearance of every path before the reference.
        let mut last: BTreeMap<&str, (usize, &FileEntry)> = BTreeMap::new();
        for (idx, m) in self.snapshots[..upto].iter().enumerate() {
            for f in &m.files {
                last.insert(f.rel_path.as_str(), (idx, f));
            }
        }
        let mut out = Vec::new();
        for (path, (idx, f)) in last {
            if present.contains(path) {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            // Walk back over the continuous run of this exact
            // content so first_seen/count describe the run, not
            // just its final snapshot.
            let mut run_start = idx;
            while run_start > 0 {
                match self.snapshots[run_start - 1].get(path) {
                    Some(prev) if prev.sha256_hex == f.sha256_hex => run_start -= 1,
                    _ => break,
                }
            }
            let first = &self.snapshots[run_start];
            let last_snap = &self.snapshots[idx];
            out.push(DeletedFile {
                rel_path: path.to_string(),
                last_version: FileVersion {
                    rel_path: path.to_string(),
                    sha256_hex: f.sha256_hex.clone(),
                    size: f.size,
                    modified_unix: f.modified_unix,
                    first_snapshot_id: first.snapshot_id.clone(),
                    first_seen_unix: first.created_unix,
                    last_snapshot_id: last_snap.snapshot_id.clone(),
                    last_seen_unix: last_snap.created_unix,
                    snapshot_count: idx - run_start + 1,
                    present_in_latest: false,
                },
                deletion_observed_unix: self.snapshots.get(idx + 1).map(|m| m.created_unix),
            });
        }
        out
    }

    /// File-picker candidates for the timeline dialog
    /// (Leap-28): every path that ever appears in the
    /// timeline (latest files plus deleted/recoverable ones),
    /// most-changed first then alphabetical, filtered by a
    /// case-insensitive substring (empty filter matches all).
    /// Returns (bounded rows, exact matching total) so the
    /// picker never silently truncates. Read-only.
    pub fn picker_candidates(&self, filter: &str, limit: usize) -> (Vec<String>, usize) {
        let needle = filter.trim().to_lowercase();
        let mut versions: BTreeMap<String, usize> = BTreeMap::new();
        for m in &self.snapshots {
            for f in &m.files {
                *versions.entry(f.rel_path.clone()).or_insert(0) += 1;
            }
        }
        let mut paths: Vec<(String, usize)> = versions
            .into_iter()
            .filter(|(path, _)| needle.is_empty() || path.to_lowercase().contains(&needle))
            .collect();
        paths.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let total = paths.len();
        (
            paths
                .into_iter()
                .take(limit.clamp(1, MAX_TIMELINE_RESULTS))
                .map(|(path, _)| path)
                .collect(),
            total,
        )
    }

    /// Case-insensitive substring search over paths in the
    /// snapshot in effect at `at_unix` (default latest).
    /// Bounded by `limit` (clamped). An empty query matches
    /// nothing rather than dumping the whole tree.
    pub fn search(&self, query: &str, at_unix: Option<u64>, limit: usize) -> Vec<FileEntry> {
        if query.is_empty() {
            return Vec::new();
        }
        let Some(m) = (match at_unix {
            Some(t) => self.snapshot_at(t),
            None => Some(self.latest()),
        }) else {
            return Vec::new();
        };
        let needle = query.to_lowercase();
        m.files
            .iter()
            .filter(|f| f.rel_path.to_lowercase().contains(&needle))
            .take(limit.min(MAX_TIMELINE_RESULTS))
            .cloned()
            .collect()
    }

    /// The full file listing in effect at `at_unix`.
    pub fn point_in_time(&self, at_unix: u64) -> Option<(&SnapshotManifest, &[FileEntry])> {
        self.snapshot_at(at_unix).map(|m| (m, m.files.as_slice()))
    }

    /// Plan bringing `current` (path -> sha256 of what is on
    /// disk now) back to the state at `at_unix`: copy what
    /// differs or is missing, delete what did not exist then,
    /// leave identical files alone. Pure planning — executing
    /// it is the existing restore machinery's job, fed the
    /// chosen snapshot.
    pub fn plan_restore_to_time(
        &self,
        at_unix: u64,
        current: &BTreeMap<String, String>,
    ) -> Result<TimelineRestorePlan> {
        let Some(m) = self.snapshot_at(at_unix) else {
            return Err(BackupError::Invalid(format!(
                "no snapshot at or before {at_unix}; oldest is {}",
                self.oldest().created_unix
            )));
        };
        let mut actions = Vec::new();
        let (mut copy_count, mut delete_count, mut unchanged_count, mut copy_bytes) =
            (0usize, 0usize, 0usize, 0u64);
        let target: HashMap<&str, &FileEntry> =
            m.files.iter().map(|f| (f.rel_path.as_str(), f)).collect();
        for f in &m.files {
            match current.get(&f.rel_path) {
                Some(sha) if sha == &f.sha256_hex => {
                    unchanged_count += 1;
                    actions.push(TimelineRestoreAction {
                        rel_path: f.rel_path.clone(),
                        kind: TimelineRestoreKind::Unchanged,
                        copy_bytes: 0,
                        sha256_hex: f.sha256_hex.clone(),
                    });
                }
                _ => {
                    copy_count += 1;
                    copy_bytes = copy_bytes.saturating_add(f.size);
                    actions.push(TimelineRestoreAction {
                        rel_path: f.rel_path.clone(),
                        kind: TimelineRestoreKind::Copy,
                        copy_bytes: f.size,
                        sha256_hex: f.sha256_hex.clone(),
                    });
                }
            }
        }
        for (path, sha) in current {
            if !target.contains_key(path.as_str()) {
                delete_count += 1;
                actions.push(TimelineRestoreAction {
                    rel_path: path.clone(),
                    kind: TimelineRestoreKind::Delete,
                    copy_bytes: 0,
                    sha256_hex: sha.clone(),
                });
            }
        }
        actions.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(TimelineRestorePlan {
            snapshot_id: m.snapshot_id.clone(),
            snapshot_created_unix: m.created_unix,
            actions,
            copy_count,
            delete_count,
            unchanged_count,
            copy_bytes,
        })
    }

    /// Churn between two snapshots by id (either order; the
    /// older is `from`). `largest_limit` bounds the largest-
    /// changes list (clamped to [`MAX_TIMELINE_RESULTS`]).
    pub fn churn(&self, a_id: &str, b_id: &str, largest_limit: usize) -> Result<Churn> {
        let find = |id: &str| {
            self.snapshots
                .iter()
                .find(|m| m.snapshot_id == id)
                .ok_or_else(|| BackupError::Invalid(format!("unknown snapshot id {id:?}")))
        };
        let (x, y) = (find(a_id)?, find(b_id)?);
        let (from, to) = if x.created_unix <= y.created_unix {
            (x, y)
        } else {
            (y, x)
        };
        let from_map: HashMap<&str, &FileEntry> = from
            .files
            .iter()
            .map(|f| (f.rel_path.as_str(), f))
            .collect();
        let to_map: HashMap<&str, &FileEntry> =
            to.files.iter().map(|f| (f.rel_path.as_str(), f)).collect();
        let mut churn = Churn {
            from_snapshot_id: from.snapshot_id.clone(),
            to_snapshot_id: to.snapshot_id.clone(),
            ..Churn::default()
        };
        let mut entries: Vec<ChurnEntry> = Vec::new();
        for f in &to.files {
            match from_map.get(f.rel_path.as_str()) {
                None => {
                    churn.added += 1;
                    churn.added_bytes = churn.added_bytes.saturating_add(f.size);
                    entries.push(ChurnEntry {
                        rel_path: f.rel_path.clone(),
                        kind: ChurnKind::Added,
                        old_size: 0,
                        new_size: f.size,
                    });
                }
                Some(old) if old.sha256_hex != f.sha256_hex => {
                    churn.changed += 1;
                    churn.changed_bytes = churn.changed_bytes.saturating_add(f.size);
                    entries.push(ChurnEntry {
                        rel_path: f.rel_path.clone(),
                        kind: ChurnKind::Changed,
                        old_size: old.size,
                        new_size: f.size,
                    });
                }
                Some(_) => churn.unchanged += 1,
            }
        }
        for f in &from.files {
            if !to_map.contains_key(f.rel_path.as_str()) {
                churn.removed += 1;
                churn.removed_bytes = churn.removed_bytes.saturating_add(f.size);
                entries.push(ChurnEntry {
                    rel_path: f.rel_path.clone(),
                    kind: ChurnKind::Removed,
                    old_size: f.size,
                    new_size: 0,
                });
            }
        }
        entries.sort_by(|a, b| {
            b.new_size
                .max(b.old_size)
                .cmp(&a.new_size.max(a.old_size))
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        entries.truncate(largest_limit.min(MAX_TIMELINE_RESULTS));
        churn.largest = entries;
        Ok(churn)
    }

    /// Per-snapshot storage growth (unique chunk bytes).
    pub fn growth(&self) -> Vec<SnapshotGrowth> {
        let mut seen_chunks: HashMap<&str, u64> = HashMap::new();
        let mut cumulative: u64 = 0;
        let mut out = Vec::with_capacity(self.snapshots.len());
        for m in &self.snapshots {
            let mut new_bytes: u64 = 0;
            for f in &m.files {
                if f.chunks.is_empty() {
                    // Legacy plain file: this snapshot stores its
                    // own copy, so it counts in full each time.
                    new_bytes = new_bytes.saturating_add(f.size);
                } else {
                    for c in &f.chunks {
                        if seen_chunks.insert(&c.sha256_hex, c.len as u64).is_none() {
                            new_bytes = new_bytes.saturating_add(c.len as u64);
                        }
                    }
                }
            }
            cumulative = cumulative.saturating_add(new_bytes);
            out.push(SnapshotGrowth {
                snapshot_id: m.snapshot_id.clone(),
                created_unix: m.created_unix,
                file_count: m.files.len(),
                logical_bytes: m.total_bytes(),
                new_store_bytes: new_bytes,
                cumulative_store_bytes: cumulative,
            });
        }
        out
    }

    /// Least-squares forecast of when cumulative store bytes
    /// reach `quota_bytes`. Needs at least two snapshots at
    /// distinct times; otherwise the rate is reported as zero
    /// with no ETA rather than inventing one.
    pub fn forecast_quota(&self, quota_bytes: u64) -> QuotaForecast {
        let growth = self.growth();
        let current = growth.last().map(|g| g.cumulative_store_bytes).unwrap_or(0);
        let mut forecast = QuotaForecast {
            bytes_per_day: 0.0,
            current_store_bytes: current,
            quota_bytes,
            days_until_quota: None,
            samples: growth.len(),
        };
        if current >= quota_bytes {
            forecast.days_until_quota = Some(0.0);
        }
        if growth.len() < 2 {
            return forecast;
        }
        let t0 = growth[0].created_unix as f64;
        let xs: Vec<f64> = growth
            .iter()
            .map(|g| (g.created_unix as f64 - t0) / 86_400.0)
            .collect();
        let ys: Vec<f64> = growth
            .iter()
            .map(|g| g.cumulative_store_bytes as f64)
            .collect();
        let n = xs.len() as f64;
        let mean_x = xs.iter().sum::<f64>() / n;
        let mean_y = ys.iter().sum::<f64>() / n;
        let denom: f64 = xs.iter().map(|x| (x - mean_x).powi(2)).sum();
        if denom <= 0.0 {
            return forecast;
        }
        let slope: f64 = xs
            .iter()
            .zip(&ys)
            .map(|(x, y)| (x - mean_x) * (y - mean_y))
            .sum::<f64>()
            / denom;
        forecast.bytes_per_day = slope.max(0.0);
        if forecast.days_until_quota.is_none() && forecast.bytes_per_day > 0.0 {
            forecast.days_until_quota =
                Some((quota_bytes - current) as f64 / forecast.bytes_per_day);
        }
        forecast
    }

    /// Paths whose content changed in at least `min_versions`
    /// distinct runs, most versions first (ties by path) — the
    /// "what churns most" view. Bounded by `limit`.
    pub fn most_changed_paths(&self, min_versions: usize, limit: usize) -> Vec<(String, usize)> {
        let mut paths: BTreeSet<&str> = BTreeSet::new();
        for m in &self.snapshots {
            for f in &m.files {
                paths.insert(f.rel_path.as_str());
            }
        }
        let mut out: Vec<(String, usize)> = paths
            .into_iter()
            .map(|p| (p.to_string(), self.file_history(p).len()))
            .filter(|(_, n)| *n >= min_versions.max(1))
            .collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.truncate(limit.min(MAX_TIMELINE_RESULTS));
        out
    }

    /// Parent-chain integrity (see [`ChainHealth`]).
    pub fn chain_health(&self) -> ChainHealth {
        let by_id: HashMap<&str, &SnapshotManifest> = self
            .snapshots
            .iter()
            .map(|m| (m.snapshot_id.as_str(), m))
            .collect();
        let mut health = ChainHealth {
            snapshots: self.snapshots.len(),
            ..ChainHealth::default()
        };
        for (i, m) in self.snapshots.iter().enumerate() {
            match &m.parent_id {
                None => {
                    if i > 0 {
                        health.unlinked.push(m.snapshot_id.clone());
                    }
                }
                Some(parent_id) => match by_id.get(parent_id.as_str()) {
                    None => health.missing_parents.push(m.snapshot_id.clone()),
                    Some(parent) => {
                        if parent.created_unix > m.created_unix {
                            health.parent_newer_than_child.push(m.snapshot_id.clone());
                        }
                        if let Some(recorded) = &m.parent_manifest_sha256 {
                            if *recorded != parent.digest() {
                                health.digest_mismatches.push(m.snapshot_id.clone());
                            }
                        }
                    }
                },
            }
        }
        health
    }
}

/// Options for [`Timeline::report_lines`] (Leap-7 CLI surface).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimelineReportOptions {
    /// Show every version of this relative path.
    pub file: Option<String>,
    /// Point-in-time / restore-to-time target (epoch seconds).
    pub at_unix: Option<u64>,
    /// Quota for the storage forecast, in bytes.
    pub quota_bytes: Option<u64>,
    /// Cap on listed deleted/most-changed rows (clamped).
    pub limit: usize,
}

impl Timeline {
    /// Human-readable timeline report (Leap-7): snapshot span,
    /// chain health, per-snapshot growth, most-changed paths,
    /// deleted-file recovery candidates, and — when asked — one
    /// file's version history, the point-in-time state with a
    /// restore-to-time plan against the latest snapshot, and a
    /// quota forecast. Pure formatting over the queries above;
    /// lists are bounded by `options.limit` with exact totals,
    /// and nothing is read or written.
    pub fn report_lines(&self, options: &TimelineReportOptions) -> Vec<String> {
        let limit = options.limit.clamp(1, MAX_TIMELINE_RESULTS);
        let mut lines = vec![format!(
            "timeline: job {} - {} snapshot(s), {} .. {} (epoch seconds)",
            self.job_id,
            self.snapshots.len(),
            self.oldest().created_unix,
            self.latest().created_unix
        )];
        let health = self.chain_health();
        if health.is_healthy() {
            lines.push("chain: healthy (parents linked, digests match)".into());
        } else {
            lines.push(format!(
                "chain: {} missing parent(s), {} parent-newer, {} unlinked, {} digest mismatch(es)",
                health.missing_parents.len(),
                health.parent_newer_than_child.len(),
                health.unlinked.len(),
                health.digest_mismatches.len()
            ));
            for (label, ids) in [
                ("missing-parent", &health.missing_parents),
                ("parent-newer", &health.parent_newer_than_child),
                ("unlinked", &health.unlinked),
                ("digest-mismatch", &health.digest_mismatches),
            ] {
                for id in ids.iter().take(limit) {
                    lines.push(format!("chain: {label} {id}"));
                }
            }
        }
        for g in self.growth() {
            lines.push(format!(
                "snapshot: {} at {} - {} file(s), {} logical byte(s), +{} new store byte(s), {} cumulative",
                g.snapshot_id, g.created_unix, g.file_count, g.logical_bytes,
                g.new_store_bytes, g.cumulative_store_bytes
            ));
        }
        if self.snapshots.len() > 1 {
            if let Ok(c) = self.churn(
                &self.oldest().snapshot_id,
                &self.latest().snapshot_id,
                limit,
            ) {
                lines.push(format!(
                    "churn: {} -> {}: {} added, {} removed, {} changed, {} unchanged",
                    c.from_snapshot_id,
                    c.to_snapshot_id,
                    c.added,
                    c.removed,
                    c.changed,
                    c.unchanged
                ));
            }
        }
        let changed = self.most_changed_paths(2, limit);
        for (path, versions) in &changed {
            lines.push(format!("most-changed: {path} ({versions} version(s))"));
        }
        let deleted = self.deleted_files(options.at_unix, limit);
        let deleted_total = self
            .deleted_files(options.at_unix, MAX_TIMELINE_RESULTS)
            .len();
        lines.push(format!(
            "deleted: {deleted_total} recoverable path(s) absent from the reference snapshot"
        ));
        for d in &deleted {
            lines.push(format!(
                "deleted: {} - last version {} byte(s) in {} at {}{}",
                d.rel_path,
                d.last_version.size,
                d.last_version.last_snapshot_id,
                d.last_version.last_seen_unix,
                d.deletion_observed_unix
                    .map(|t| format!(", deletion observed at {t}"))
                    .unwrap_or_default()
            ));
        }
        if deleted_total > deleted.len() {
            lines.push(format!(
                "deleted: ... {} more (raise --timeline-limit)",
                deleted_total - deleted.len()
            ));
        }
        if let Some(file) = &options.file {
            let history = self.file_history(file);
            if history.is_empty() {
                lines.push(format!("history: {file} never appears in this timeline"));
            }
            for v in &history {
                lines.push(format!(
                    "history: {} {} byte(s) sha256={} in {} snapshot(s), {} .. {}{}",
                    v.rel_path,
                    v.size,
                    v.sha256_hex,
                    v.snapshot_count,
                    v.first_seen_unix,
                    v.last_seen_unix,
                    if v.present_in_latest {
                        " (present in latest)"
                    } else {
                        ""
                    }
                ));
            }
        }
        if let Some(at) = options.at_unix {
            match self.point_in_time(at) {
                None => lines.push(format!(
                    "point-in-time: no snapshot at or before {at} (oldest {})",
                    self.oldest().created_unix
                )),
                Some((m, files)) => {
                    lines.push(format!(
                        "point-in-time: {} at {} - {} file(s)",
                        m.snapshot_id,
                        m.created_unix,
                        files.len()
                    ));
                    // Plan against the latest snapshot's listing:
                    // what a strict restore-to-time would change
                    // relative to the newest backed-up state.
                    let current: BTreeMap<String, String> = self
                        .latest()
                        .files
                        .iter()
                        .map(|f| (f.rel_path.clone(), f.sha256_hex.clone()))
                        .collect();
                    if let Ok(plan) = self.plan_restore_to_time(at, &current) {
                        lines.push(format!(
                            "restore-to-time plan (vs latest): {} copy ({} byte(s)), {} delete, {} unchanged - plan only, nothing restored",
                            plan.copy_count, plan.copy_bytes, plan.delete_count, plan.unchanged_count
                        ));
                    }
                }
            }
        }
        if let Some(quota) = options.quota_bytes {
            let f = self.forecast_quota(quota);
            lines.push(match f.days_until_quota {
                Some(days) => format!(
                    "quota: {} of {} byte(s) used, growing {:.1} byte(s)/day over {} sample(s); quota in {days:.1} day(s)",
                    f.current_store_bytes, f.quota_bytes, f.bytes_per_day, f.samples
                ),
                None => format!(
                    "quota: {} of {} byte(s) used; no growth rate to forecast from ({} sample(s))",
                    f.current_store_bytes, f.quota_bytes, f.samples
                ),
            });
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChunkRef;

    fn file(path: &str, sha: &str, size: u64) -> FileEntry {
        FileEntry {
            rel_path: path.into(),
            size,
            modified_unix: 0,
            sha256_hex: sha.into(),
            chunks: vec![ChunkRef {
                sha256_hex: format!("chunk-{sha}"),
                len: size as u32,
            }],
            mode: None,
            hardlink_of: None,
        }
    }

    fn manifest(
        id: &str,
        created: u64,
        parent: Option<&str>,
        files: Vec<FileEntry>,
    ) -> SnapshotManifest {
        SnapshotManifest {
            version: 1,
            snapshot_id: id.into(),
            job_id: "job".into(),
            job_name: "Job".into(),
            created_unix: created,
            parent_id: parent.map(str::to_string),
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files,
        }
    }

    fn sample() -> Timeline {
        // Deliberately unordered input.
        Timeline::new(vec![
            manifest(
                "s3",
                300,
                Some("s2"),
                vec![file("a.txt", "aaa", 10), file("c.txt", "ccc", 30)],
            ),
            manifest(
                "s1",
                100,
                None,
                vec![file("a.txt", "aaa", 10), file("b.txt", "bbb", 20)],
            ),
            manifest(
                "s2",
                200,
                Some("s1"),
                vec![file("a.txt", "aa2", 12), file("b.txt", "bbb", 20)],
            ),
        ])
        .unwrap()
    }

    #[test]
    fn leap28_picker_candidates_include_deleted_and_filter() {
        let t = sample();
        // a.txt in 3 snapshots first; b.txt (deleted in latest)
        // and c.txt alphabetical after. Exact total kept.
        let (rows, total) = t.picker_candidates("", 2);
        assert_eq!(rows, vec!["a.txt".to_string(), "b.txt".to_string()]);
        assert_eq!(total, 3);
        let (rows, total) = t.picker_candidates("B.TXT", 5);
        assert_eq!(rows, vec!["b.txt".to_string()]);
        assert_eq!(total, 1);
        let (rows, total) = t.picker_candidates("nope", 5);
        assert!(rows.is_empty() && total == 0);
    }

    #[test]
    fn sorts_and_validates() {
        let t = sample();
        assert_eq!(t.oldest().snapshot_id, "s1");
        assert_eq!(t.latest().snapshot_id, "s3");
        assert_eq!(t.snapshot_at(250).unwrap().snapshot_id, "s2");
        assert!(t.snapshot_at(50).is_none());
        assert!(Timeline::new(vec![]).is_err());
        let mut other = manifest("x", 1, None, vec![]);
        other.job_id = "other".into();
        assert!(Timeline::new(vec![manifest("y", 1, None, vec![]), other]).is_err());
        assert!(Timeline::new(vec![
            manifest("y", 1, None, vec![]),
            manifest("y", 2, None, vec![]),
        ])
        .is_err());
    }

    #[test]
    fn file_history_collapses_and_splits() {
        let t = sample();
        let h = t.file_history("a.txt");
        assert_eq!(h.len(), 3, "aaa -> aa2 -> aaa is three runs");
        assert_eq!(h[0].sha256_hex, "aaa");
        assert_eq!(h[1].snapshot_count, 1);
        assert!(h[2].present_in_latest);
        let b = t.file_history("b.txt");
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].snapshot_count, 2);
        assert!(!b[0].present_in_latest);
        assert!(t.file_history("nope").is_empty());
    }

    #[test]
    fn deleted_files_and_search() {
        let t = sample();
        let d = t.deleted_files(None, 10);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].rel_path, "b.txt");
        assert_eq!(d[0].deletion_observed_unix, Some(300));
        assert!(t.deleted_files(Some(150), 10).is_empty());
        assert_eq!(t.search("A.TXT", None, 10).len(), 1);
        assert!(t.search("", None, 10).is_empty());
        assert_eq!(t.search(".txt", Some(150), 1).len(), 1);
    }

    #[test]
    fn restore_to_time_plan() {
        let t = sample();
        let current: BTreeMap<String, String> = [
            ("a.txt".into(), "aa2".into()),
            ("c.txt".into(), "ccc".into()),
            ("extra.txt".into(), "eee".into()),
        ]
        .into_iter()
        .collect();
        let plan = t.plan_restore_to_time(250, &current).unwrap();
        assert_eq!(plan.snapshot_id, "s2");
        assert_eq!(plan.unchanged_count, 1, "a.txt already aa2");
        assert_eq!(plan.copy_count, 1, "b.txt missing now");
        assert_eq!(plan.delete_count, 2, "c.txt and extra.txt postdate s2");
        assert_eq!(plan.copy_bytes, 20);
        assert!(t.plan_restore_to_time(50, &current).is_err());
    }

    #[test]
    fn churn_and_growth_and_forecast() {
        let t = sample();
        let c = t.churn("s3", "s1", 10).unwrap();
        assert_eq!(c.from_snapshot_id, "s1");
        assert_eq!((c.added, c.removed, c.changed, c.unchanged), (1, 1, 0, 1));
        assert_eq!(c.largest[0].rel_path, "c.txt");
        assert!(t.churn("s1", "nope", 1).is_err());

        let g = t.growth();
        assert_eq!(g[0].new_store_bytes, 30);
        assert_eq!(g[1].new_store_bytes, 12, "only the new a.txt chunk");
        assert_eq!(g[2].new_store_bytes, 30, "c.txt chunk; aaa already stored");
        assert_eq!(g[2].cumulative_store_bytes, 72);

        // Two snapshots a day apart growing 100 bytes/day.
        let t2 = Timeline::new(vec![
            manifest("d1", 0, None, vec![file("f", "s1", 100)]),
            manifest(
                "d2",
                86_400,
                Some("d1"),
                vec![file("f", "s1", 100), file("g", "s2", 100)],
            ),
        ])
        .unwrap();
        let f = t2.forecast_quota(400);
        assert!((f.bytes_per_day - 100.0).abs() < 1e-9);
        assert!((f.days_until_quota.unwrap() - 2.0).abs() < 1e-9);
        assert_eq!(t2.forecast_quota(200).days_until_quota, Some(0.0));
        let single = Timeline::new(vec![manifest("only", 0, None, vec![])]).unwrap();
        assert_eq!(single.forecast_quota(10).days_until_quota, None);
    }

    #[test]
    fn chain_health_and_most_changed() {
        let t = sample();
        assert!(t.chain_health().is_healthy());
        assert_eq!(t.most_changed_paths(2, 10), vec![("a.txt".to_string(), 3)]);

        let broken = Timeline::new(vec![
            manifest("s1", 100, None, vec![]),
            manifest("s2", 200, Some("ghost"), vec![]),
            manifest("s3", 300, None, vec![]),
        ])
        .unwrap();
        let h = broken.chain_health();
        assert_eq!(h.missing_parents, vec!["s2".to_string()]);
        assert_eq!(h.unlinked, vec!["s3".to_string()]);
        assert!(!h.is_healthy());

        // Digest mismatch against the loaded parent.
        let parent = manifest("p", 100, None, vec![]);
        let mut child = manifest("c", 200, Some("p"), vec![]);
        child.parent_manifest_sha256 = Some("0".repeat(64));
        let t3 = Timeline::new(vec![parent, child]).unwrap();
        assert_eq!(t3.chain_health().digest_mismatches, vec!["c".to_string()]);
    }

    #[test]
    fn leap7_report_lines_cover_queries_and_bounds() {
        let t = sample();
        let lines = t.report_lines(&TimelineReportOptions {
            file: Some("a.txt".into()),
            at_unix: Some(250),
            quota_bytes: Some(10_000),
            limit: 1,
        });
        let text = lines.join("\n");
        assert!(
            text.contains("timeline: job job - 3 snapshot(s), 100 .. 300"),
            "{text}"
        );
        assert!(text.contains("chain: healthy"), "{text}");
        assert!(text.contains("snapshot: s3 at 300"), "{text}");
        assert!(
            text.contains("churn: s1 -> s3: 1 added, 1 removed, 0 changed, 1 unchanged"),
            "{text}"
        );
        assert!(
            text.contains("most-changed: a.txt (3 version(s))"),
            "{text}"
        );
        // Reference snapshot is s2 (at=250): nothing deleted yet.
        assert!(text.contains("deleted: 0 recoverable"), "{text}");
        assert_eq!(text.matches("history: a.txt").count(), 3, "{text}");
        assert!(
            text.contains("point-in-time: s2 at 200 - 2 file(s)"),
            "{text}"
        );
        assert!(
            text.contains("restore-to-time plan (vs latest): 2 copy"),
            "{text}"
        );
        assert!(text.contains("quota: 72 of 10000 byte(s) used"), "{text}");
        // Unknown file / pre-history time are honest lines, and
        // the deleted list is bounded with an exact total.
        let lines = t.report_lines(&TimelineReportOptions {
            file: Some("nope.txt".into()),
            at_unix: Some(50),
            quota_bytes: None,
            limit: 0,
        });
        let text = lines.join("\n");
        assert!(text.contains("history: nope.txt never appears"), "{text}");
        assert!(
            text.contains("point-in-time: no snapshot at or before 50"),
            "{text}"
        );
        // Reference time predates every snapshot: no deleted rows.
        assert!(text.contains("deleted: 0 recoverable"), "{text}");
        // Without --timeline-at the deleted list is vs latest.
        let text = t
            .report_lines(&TimelineReportOptions {
                limit: 1,
                ..Default::default()
            })
            .join("\n");
        assert!(text.contains("deleted: 1 recoverable"), "{text}");
        assert!(text.contains("deleted: b.txt"), "{text}");
    }
}
