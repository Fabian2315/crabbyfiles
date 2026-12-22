//! Retention / GFS prune planner depth (Leap-11): the dry-run
//! layer a user (or agent) reviews *before* any snapshot is
//! deleted.
//!
//! [`crate::planning::plan_gfs_retention`] is the original
//! age-window GFS planner (keep the newest snapshot of each
//! day/week/month bucket inside a trailing window). This module
//! is the fuller planner built on the same idea, for the
//! surfaces that need more than ids and timestamps:
//!
//! * **Bucket-count tiers** — daily / weekly / monthly /
//!   **yearly**: keep the newest snapshot of each of the N most
//!   recent buckets that actually contain snapshots. A job that
//!   was off for a month does not lose its monthly tail just
//!   because the calendar moved; bucket-count semantics thin
//!   what exists instead of expiring by wall clock.
//! * **Protections that always win** — pinned and locked
//!   snapshots are never pruned, whatever the tiers say. So are
//!   the newest snapshot, the newest *verified* snapshot, any
//!   future-dated snapshot (clock skew), anything younger than
//!   the minimum-age floor, and anything with an empty id (an
//!   unidentifiable snapshot must never be deleted by a plan).
//! * **Space-reclaim estimate** — per-snapshot unique bytes
//!   (bytes no other snapshot references) summed over the prune
//!   set, with an explicit unknown count when the caller cannot
//!   supply unique bytes. Logical bytes are reported separately
//!   and never passed off as reclaimable: with deduplication,
//!   deleting a snapshot frees only its unique chunks, and only
//!   after garbage collection runs.
//! * **Safety gates** — a plan can be `Blocked` (pruning more
//!   than the configured share of all snapshots in one run, or
//!   pruning while no verified snapshot would be kept when the
//!   policy requires one) or carry warnings (per-run cap
//!   deferring candidates, stale newest snapshot, coverage gap
//!   in what remains, parent-chain links the prune would break,
//!   clock-skewed or verification-failed snapshots being kept).
//!   The plan is still shown in full when blocked: the gate is
//!   information for the caller, who must not apply a blocked
//!   plan.
//! * **Dry-run explanation** — every snapshot gets a decision
//!   with structured keep reasons and a one-line explanation;
//!   [`PrunePlan::explain_lines`] renders the whole dry run.
//! * **What-if tools** — [`compare_policies`] diffs two policies
//!   over the same set, and [`project_prune`] shows what becomes
//!   prunable at a future horizon if no new backup runs.
//!
//! Everything is a pure function over caller-supplied metadata:
//! no filesystem, no clock, no network, no deletion. Applying a
//! plan stays with the existing retention executor behind its
//! own grants; this module only decides and explains.
//!
//! Hostile-input posture: snapshot count is capped, duplicate
//! ids merge keep-wins with an anomaly note, duplicate
//! timestamps order deterministically by id, all byte sums
//! saturate, policy numbers are range-validated, and the policy
//! text codec refuses unknown/duplicate keys and oversized
//! input instead of guessing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::civil_from_unix;
use crate::planning::GfsPolicy;

/// Most snapshots one prune plan will consider. Above any real
/// job's retention; a spliced input past it is refused rather
/// than planned into unbounded memory.
pub const MAX_RETENTION_SNAPSHOTS: usize = 100_000;
/// Longest policy text [`PrunePolicy::from_text`] will parse.
pub const MAX_POLICY_TEXT_BYTES: usize = 4_096;

const DAY: u64 = 86_400;

/// Caller-supplied facts about one snapshot. The planner trusts
/// these exactly as much as the caller does; unknown unique
/// bytes stay `None` and are reported as unknown, never
/// estimated from logical size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_unix: u64,
    /// Sum of logical file sizes in the snapshot.
    pub logical_bytes: u64,
    /// Bytes only this snapshot references (freed, after GC, if
    /// it is pruned). `None` when the caller has not computed
    /// chunk ownership.
    pub unique_bytes: Option<u64>,
    /// User pinned this snapshot ("keep forever"). Never pruned.
    pub pinned: bool,
    /// Locked by a hold (legal/compliance/manual lock). Never
    /// pruned, and reported distinctly from a pin so the UI can
    /// say *who* is holding it back.
    pub locked: bool,
    /// Verification state: `Some(true)` verified good,
    /// `Some(false)` verification failed, `None` never verified
    /// or unknown.
    pub verified: Option<bool>,
    /// Parent snapshot id in the manifest chain, when known.
    /// Used only to warn when pruning would break a kept
    /// snapshot's chain link.
    pub parent_id: Option<String>,
}

impl SnapshotMeta {
    pub fn new(id: impl Into<String>, created_unix: u64) -> Self {
        Self {
            id: id.into(),
            created_unix,
            logical_bytes: 0,
            unique_bytes: None,
            pinned: false,
            locked: false,
            verified: None,
            parent_id: None,
        }
    }
}

/// Retention policy for [`plan_prune`]. Tier numbers are bucket
/// counts (0 disables a tier); `keep_last` counts newest
/// snapshots regardless of buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrunePolicy {
    pub keep_last: usize,
    pub keep_daily: usize,
    pub keep_weekly: usize,
    pub keep_monthly: usize,
    pub keep_yearly: usize,
    /// Nothing younger than this many days is pruned, whatever
    /// the tiers say. Guards against a policy typo deleting
    /// yesterday's backups.
    pub min_age_days: u64,
    /// Cap on snapshots pruned in one run; excess candidates
    /// are deferred (oldest pruned first), never silently
    /// dropped from the plan. `None` = no cap.
    pub max_prune_per_run: Option<usize>,
    /// Block the plan when one run would prune more than this
    /// percentage of all snapshots. 100 effectively disables
    /// the gate; the default 50 catches "policy typo wipes the
    /// job" before it runs.
    pub max_prune_percent: u32,
    /// Block pruning when no verified snapshot would remain.
    pub require_verified_kept: bool,
    /// Warn when the kept set has a coverage gap (between
    /// consecutive kept snapshots) larger than this many days.
    /// `None` disables the check.
    pub max_coverage_gap_days: Option<u64>,
}

impl Default for PrunePolicy {
    fn default() -> Self {
        Self {
            keep_last: 3,
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 6,
            keep_yearly: 2,
            min_age_days: 1,
            max_prune_per_run: Some(100),
            max_prune_percent: 50,
            require_verified_kept: false,
            max_coverage_gap_days: Some(370),
        }
    }
}

/// Canonical policy number: digits only, no sign, no leading
/// zeros. `+5`/`05` parse in Rust but are not spellings the
/// policy writers emit; accepting them lets a spliced file
/// smuggle values past a reader that compares text.
fn parse_policy_u64(v: &str) -> Option<u64> {
    if v.is_empty()
        || v.len() > 20
        || !v.bytes().all(|b| b.is_ascii_digit())
        || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

impl PrunePolicy {
    /// Bridge from the original age-window GFS policy, keeping
    /// its numbers and filling the new fields with defaults.
    pub fn from_gfs(gfs: &GfsPolicy) -> Self {
        Self {
            keep_last: gfs.keep_last,
            keep_daily: usize::try_from(gfs.keep_daily).unwrap_or(usize::MAX),
            keep_weekly: usize::try_from(gfs.keep_weekly).unwrap_or(usize::MAX),
            keep_monthly: usize::try_from(gfs.keep_monthly).unwrap_or(usize::MAX),
            ..Self::default()
        }
    }

    /// Range-check every number. Policy values come from files
    /// and editor text, so an absurd value is a typo or a
    /// hostile file, not a policy.
    pub fn validate(&self) -> Result<(), String> {
        let tiers = [
            ("keep_last", self.keep_last, 10_000usize),
            ("keep_daily", self.keep_daily, 3_660),
            ("keep_weekly", self.keep_weekly, 520),
            ("keep_monthly", self.keep_monthly, 600),
            ("keep_yearly", self.keep_yearly, 100),
        ];
        for (name, value, max) in tiers {
            if value > max {
                return Err(format!("{name} {value} over the {max} limit"));
            }
        }
        if self.min_age_days > 36_500 {
            return Err(format!(
                "min_age_days {} over the 36500 limit",
                self.min_age_days
            ));
        }
        if let Some(cap) = self.max_prune_per_run {
            if cap == 0 || cap > MAX_RETENTION_SNAPSHOTS {
                return Err(format!(
                    "max_prune_per_run {cap} outside 1..={MAX_RETENTION_SNAPSHOTS}"
                ));
            }
        }
        if self.max_prune_percent > 100 {
            return Err(format!(
                "max_prune_percent {} over 100",
                self.max_prune_percent
            ));
        }
        if let Some(gap) = self.max_coverage_gap_days {
            if gap == 0 || gap > 36_500 {
                return Err(format!("max_coverage_gap_days {gap} outside 1..=36500"));
            }
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        format!(
            "Keep last {}, daily {}, weekly {}, monthly {}, yearly {}, min age {}d",
            self.keep_last,
            self.keep_daily,
            self.keep_weekly,
            self.keep_monthly,
            self.keep_yearly,
            self.min_age_days
        )
    }

    /// Strict `key=value` text form (space separated), for hosts
    /// to persist next to the job. Round-trips through
    /// [`PrunePolicy::from_text`].
    pub fn to_text(&self) -> String {
        let cap = match self.max_prune_per_run {
            Some(n) => n.to_string(),
            None => "none".into(),
        };
        let gap = match self.max_coverage_gap_days {
            Some(n) => n.to_string(),
            None => "none".into(),
        };
        format!(
            "keep_last={} keep_daily={} keep_weekly={} keep_monthly={} keep_yearly={} \
             min_age_days={} max_prune_per_run={cap} max_prune_percent={} \
             require_verified_kept={} max_coverage_gap_days={gap}",
            self.keep_last,
            self.keep_daily,
            self.keep_weekly,
            self.keep_monthly,
            self.keep_yearly,
            self.min_age_days,
            self.max_prune_percent,
            u8::from(self.require_verified_kept),
        )
    }

    /// Parse [`PrunePolicy::to_text`] output. Unknown or
    /// duplicate keys, missing values and out-of-range numbers
    /// are errors, never silently defaulted: a retention policy
    /// that parses "approximately" deletes approximately the
    /// right snapshots.
    pub fn from_text(text: &str) -> Result<PrunePolicy, String> {
        if text.len() > MAX_POLICY_TEXT_BYTES {
            return Err(format!(
                "policy text over the {MAX_POLICY_TEXT_BYTES}-byte limit"
            ));
        }
        let mut policy = PrunePolicy::default();
        let mut seen: HashSet<&str> = HashSet::new();
        for field in text.split_whitespace() {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| format!("policy field {field:?} is not key=value"))?;
            if !seen.insert(key) {
                return Err(format!("duplicate policy key {key:?}"));
            }
            let num = |v: &str| -> Result<u64, String> {
                parse_policy_u64(v)
                    .ok_or(())
                    .map_err(|_| format!("policy {key}={v:?} is not a non-negative number"))
            };
            let count = |v: &str| -> Result<usize, String> {
                usize::try_from(num(v)?).map_err(|_| format!("policy {key}={v:?} is too large"))
            };
            match key {
                "keep_last" => policy.keep_last = count(value)?,
                "keep_daily" => policy.keep_daily = count(value)?,
                "keep_weekly" => policy.keep_weekly = count(value)?,
                "keep_monthly" => policy.keep_monthly = count(value)?,
                "keep_yearly" => policy.keep_yearly = count(value)?,
                "min_age_days" => policy.min_age_days = num(value)?,
                "max_prune_per_run" => {
                    policy.max_prune_per_run = match value {
                        "none" => None,
                        v => Some(count(v)?),
                    }
                }
                "max_prune_percent" => {
                    policy.max_prune_percent =
                        u32::try_from(num(value)?).map_err(|_| "max_prune_percent too large")?;
                }
                "require_verified_kept" => {
                    policy.require_verified_kept = match value {
                        "0" | "false" => false,
                        "1" | "true" => true,
                        v => return Err(format!("require_verified_kept={v:?} is not 0/1")),
                    }
                }
                "max_coverage_gap_days" => {
                    policy.max_coverage_gap_days = match value {
                        "none" => None,
                        v => Some(num(v)?),
                    }
                }
                other => return Err(format!("unknown policy key {other:?}")),
            }
        }
        if seen.is_empty() {
            return Err("empty policy text".into());
        }
        policy.validate()?;
        Ok(policy)
    }
}

/// Why a snapshot is kept. A snapshot can carry several; the
/// first is the headline reason in explanations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepReason {
    Pinned,
    Locked,
    Newest,
    NewestVerified,
    FutureDated,
    WithinMinAge,
    KeepLast,
    DailyTier,
    WeeklyTier,
    MonthlyTier,
    YearlyTier,
    /// Empty id: unidentifiable, never deleted by a plan.
    Unidentifiable,
}

impl KeepReason {
    pub fn label(self) -> &'static str {
        match self {
            KeepReason::Pinned => "pinned",
            KeepReason::Locked => "locked",
            KeepReason::Newest => "newest snapshot",
            KeepReason::NewestVerified => "newest verified snapshot",
            KeepReason::FutureDated => "future-dated (clock skew)",
            KeepReason::WithinMinAge => "younger than the minimum age",
            KeepReason::KeepLast => "within keep-last",
            KeepReason::DailyTier => "daily tier",
            KeepReason::WeeklyTier => "weekly tier",
            KeepReason::MonthlyTier => "monthly tier",
            KeepReason::YearlyTier => "yearly tier",
            KeepReason::Unidentifiable => "empty id (unidentifiable)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneAction {
    Keep,
    Prune,
    /// Would prune, but the per-run cap deferred it to a later
    /// run. Deferred snapshots are kept for now and excluded
    /// from the reclaim estimate.
    Deferred,
}

impl PruneAction {
    pub fn label(self) -> &'static str {
        match self {
            PruneAction::Keep => "keep",
            PruneAction::Prune => "prune",
            PruneAction::Deferred => "defer",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneDecision {
    pub snapshot_id: String,
    pub created_unix: u64,
    pub action: PruneAction,
    pub keep_reasons: Vec<KeepReason>,
    pub logical_bytes: u64,
    pub unique_bytes: Option<u64>,
    pub pinned: bool,
    pub locked: bool,
    /// One-line dry-run explanation of this decision.
    pub explanation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateSeverity {
    Block,
    Warn,
}

/// One safety-gate finding. `code` is stable for UI/tests;
/// `message` is the human sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyGate {
    pub severity: GateSeverity,
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanVerdict {
    Ready,
    ReadyWithWarnings,
    Blocked,
}

impl PlanVerdict {
    pub fn label(self) -> &'static str {
        match self {
            PlanVerdict::Ready => "ready",
            PlanVerdict::ReadyWithWarnings => "ready with warnings",
            PlanVerdict::Blocked => "blocked",
        }
    }
}

/// A complete dry-run prune plan. Decisions are oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrunePlan {
    pub decisions: Vec<PruneDecision>,
    pub verdict: PlanVerdict,
    pub gates: Vec<SafetyGate>,
    /// Input anomalies the planner absorbed (duplicate ids,
    /// conflicting flags). Surfaced, never hidden.
    pub anomalies: Vec<String>,
    pub kept_count: usize,
    pub prune_count: usize,
    pub deferred_count: usize,
    /// Unique bytes the prune set would free after GC, summed
    /// only over snapshots whose unique bytes are known.
    pub reclaim_unique_bytes: u64,
    /// Prune-set snapshots with unknown unique bytes; the
    /// reclaim figure is a floor while this is non-zero.
    pub reclaim_unknown_count: usize,
    /// Logical bytes in the prune set (not reclaimable as-is
    /// under deduplication).
    pub prune_logical_bytes: u64,
    /// Logical bytes remaining after the prune.
    pub kept_logical_bytes: u64,
    pub oldest_kept_unix: Option<u64>,
    pub newest_kept_unix: Option<u64>,
    /// Largest gap in days between consecutive kept snapshots.
    pub largest_kept_gap_days: u64,
}

impl PrunePlan {
    /// May a caller apply this plan? Blocked plans are shown
    /// for review but must not be applied.
    pub fn is_safe_to_apply(&self) -> bool {
        self.verdict != PlanVerdict::Blocked
    }

    pub fn prune_ids(&self) -> Vec<String> {
        self.decisions
            .iter()
            .filter(|d| d.action == PruneAction::Prune)
            .map(|d| d.snapshot_id.clone())
            .collect()
    }

    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} kept, {} to prune, {} deferred; reclaim at least {} unique bytes",
            self.kept_count, self.prune_count, self.deferred_count, self.reclaim_unique_bytes
        );
        if self.reclaim_unknown_count > 0 {
            out.push_str(&format!(
                " ({} pruned snapshot(s) with unknown unique bytes)",
                self.reclaim_unknown_count
            ));
        }
        out.push_str(&format!("; verdict {}", self.verdict.label()));
        out
    }

    /// Full dry-run rendering: summary, gates, anomalies, then
    /// one line per snapshot, oldest first.
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for gate in &self.gates {
            let tag = match gate.severity {
                GateSeverity::Block => "BLOCKED",
                GateSeverity::Warn => "warning",
            };
            lines.push(format!("{tag} [{}]: {}", gate.code, gate.message));
        }
        for anomaly in &self.anomalies {
            lines.push(format!("anomaly: {anomaly}"));
        }
        lines.extend(self.decisions.iter().map(|d| d.explanation.clone()));
        lines
    }
}

fn day_bucket(created: u64) -> i64 {
    (created / DAY) as i64
}

/// Monday-aligned week bucket. 1970-01-01 was a Thursday, so
/// the Monday of its week is day -3.
fn week_bucket(created: u64) -> i64 {
    ((created / DAY) as i64 + 3).div_euclid(7)
}

fn month_bucket(created: u64) -> i64 {
    let (y, m, ..) = civil_from_unix(created);
    y.saturating_mul(12).saturating_add(m as i64)
}

fn year_bucket(created: u64) -> i64 {
    civil_from_unix(created).0
}

/// Escape a snapshot id for one-line dry-run text: control,
/// bidi/format and line-separator characters in a hostile id
/// must not forge extra explanation lines (e.g. a fake
/// BLOCKED verdict) or spoof the id a human reviews. The
/// decision's `snapshot_id` itself stays byte-exact for the
/// caller; only the rendered explanation is escaped, and
/// over-long ids are truncated in the rendering.
fn sanitize_id_for_explain(id: &str) -> String {
    let mut out = String::new();
    for c in id.chars().take(128) {
        if c.is_control() || crate::has_invisible_format(&c.to_string()) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    if id.chars().count() > 128 {
        out.push_str("...");
    }
    out
}

/// Merge duplicate ids keep-wins: protections OR together, the
/// newest timestamp wins (safer for age math), byte figures
/// take the max, and every merge is an anomaly. Empty ids are
/// never merged (they are distinct unidentifiable entries).
fn merge_duplicates(input: &[SnapshotMeta]) -> (Vec<SnapshotMeta>, Vec<String>) {
    let mut by_id: HashMap<&str, usize> = HashMap::new();
    let mut parent_conflicts: HashSet<&str> = HashSet::new();
    let mut out: Vec<SnapshotMeta> = Vec::with_capacity(input.len());
    let mut anomalies = Vec::new();
    for snap in input {
        if snap.id.is_empty() {
            out.push(snap.clone());
            anomalies.push("snapshot with empty id kept (unidentifiable)".into());
            continue;
        }
        match by_id.get(snap.id.as_str()) {
            None => {
                by_id.insert(snap.id.as_str(), out.len());
                out.push(snap.clone());
            }
            Some(&idx) => {
                anomalies.push(format!(
                    "duplicate snapshot id {:?} merged keep-wins",
                    snap.id
                ));
                let kept = &mut out[idx];
                kept.created_unix = kept.created_unix.max(snap.created_unix);
                kept.logical_bytes = kept.logical_bytes.max(snap.logical_bytes);
                kept.unique_bytes = match (kept.unique_bytes, snap.unique_bytes) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
                kept.pinned |= snap.pinned;
                kept.locked |= snap.locked;
                kept.verified = match (kept.verified, snap.verified) {
                    (Some(a), Some(b)) if a != b => {
                        anomalies.push(format!(
                            "snapshot {:?} has conflicting verification states; treated as failed",
                            snap.id
                        ));
                        Some(false)
                    }
                    (Some(a), _) => Some(a),
                    (None, b) => b,
                };
                match (&kept.parent_id, &snap.parent_id) {
                    (Some(a), Some(b)) if a != b => {
                        // Ambiguous chain link: report it and
                        // treat the parent as unknown rather
                        // than silently keeping the first.
                        anomalies.push(format!(
                            "snapshot {:?} has conflicting parent ids; parent treated as unknown",
                            snap.id
                        ));
                        kept.parent_id = None;
                        parent_conflicts.insert(snap.id.as_str());
                    }
                    (None, Some(_)) if !parent_conflicts.contains(snap.id.as_str()) => {
                        kept.parent_id = snap.parent_id.clone();
                    }
                    _ => {}
                }
            }
        }
    }
    (out, anomalies)
}

/// Newest snapshot index per bucket, restricted to the `keep`
/// most recent buckets that contain snapshots. Future-dated
/// snapshots never compete: they are kept by protection and
/// must not displace a real tier winner.
fn tier_winners(
    sorted: &[SnapshotMeta],
    now_unix: u64,
    keep: usize,
    bucket: fn(u64) -> i64,
) -> HashSet<usize> {
    if keep == 0 {
        return HashSet::new();
    }
    let mut newest_in_bucket: BTreeMap<i64, usize> = BTreeMap::new();
    for (i, snap) in sorted.iter().enumerate() {
        if snap.created_unix > now_unix {
            continue;
        }
        // Sorted oldest first, so later writes are newer.
        newest_in_bucket.insert(bucket(snap.created_unix), i);
    }
    newest_in_bucket
        .values()
        .rev()
        .take(keep)
        .copied()
        .collect()
}

/// Plan retention over `snapshots` (any order) at `now_unix`.
/// Pure: decides and explains, deletes nothing.
pub fn plan_prune(
    snapshots: &[SnapshotMeta],
    policy: &PrunePolicy,
    now_unix: u64,
) -> Result<PrunePlan, String> {
    policy.validate()?;
    if snapshots.len() > MAX_RETENTION_SNAPSHOTS {
        return Err(format!(
            "{} snapshots over the {MAX_RETENTION_SNAPSHOTS} planner limit",
            snapshots.len()
        ));
    }
    let (mut sorted, mut anomalies) = merge_duplicates(snapshots);
    // Deterministic even with duplicate timestamps.
    sorted.sort_by(|a, b| {
        a.created_unix
            .cmp(&b.created_unix)
            .then_with(|| a.id.cmp(&b.id))
    });
    let n = sorted.len();

    let daily = tier_winners(&sorted, now_unix, policy.keep_daily, day_bucket);
    let weekly = tier_winners(&sorted, now_unix, policy.keep_weekly, week_bucket);
    let monthly = tier_winners(&sorted, now_unix, policy.keep_monthly, month_bucket);
    let yearly = tier_winners(&sorted, now_unix, policy.keep_yearly, year_bucket);

    // keep_last counts newest non-future snapshots; future ones
    // are protected separately and must not shrink the window.
    let non_future: Vec<usize> = (0..n)
        .filter(|&i| sorted[i].created_unix <= now_unix)
        .collect();
    let keep_last_set: HashSet<usize> = non_future
        .iter()
        .rev()
        .take(policy.keep_last)
        .copied()
        .collect();
    let newest_idx = non_future.last().copied();
    let newest_verified_idx = non_future
        .iter()
        .rev()
        .find(|&&i| sorted[i].verified == Some(true))
        .copied();
    let min_age_secs = policy.min_age_days.saturating_mul(DAY);

    let mut reasons: Vec<Vec<KeepReason>> = vec![Vec::new(); n];
    for (i, snap) in sorted.iter().enumerate() {
        let r = &mut reasons[i];
        if snap.id.is_empty() {
            r.push(KeepReason::Unidentifiable);
        }
        if snap.pinned {
            r.push(KeepReason::Pinned);
        }
        if snap.locked {
            r.push(KeepReason::Locked);
        }
        if Some(i) == newest_idx {
            r.push(KeepReason::Newest);
        }
        if Some(i) == newest_verified_idx {
            r.push(KeepReason::NewestVerified);
        }
        if snap.created_unix > now_unix {
            r.push(KeepReason::FutureDated);
        } else if now_unix - snap.created_unix < min_age_secs {
            r.push(KeepReason::WithinMinAge);
        }
        if keep_last_set.contains(&i) {
            r.push(KeepReason::KeepLast);
        }
        if daily.contains(&i) {
            r.push(KeepReason::DailyTier);
        }
        if weekly.contains(&i) {
            r.push(KeepReason::WeeklyTier);
        }
        if monthly.contains(&i) {
            r.push(KeepReason::MonthlyTier);
        }
        if yearly.contains(&i) {
            r.push(KeepReason::YearlyTier);
        }
    }

    // Candidates oldest first; the per-run cap prunes the
    // oldest and defers the rest.
    let candidates: Vec<usize> = (0..n).filter(|&i| reasons[i].is_empty()).collect();
    let cap = policy.max_prune_per_run.unwrap_or(usize::MAX);
    let prune_set: HashSet<usize> = candidates.iter().take(cap).copied().collect();
    let deferred_set: HashSet<usize> = candidates.iter().skip(cap).copied().collect();

    let mut decisions = Vec::with_capacity(n);
    let (mut kept_count, mut prune_count, mut deferred_count) = (0usize, 0usize, 0usize);
    let (mut reclaim, mut reclaim_unknown) = (0u64, 0usize);
    let (mut prune_logical, mut kept_logical) = (0u64, 0u64);
    let mut kept_times: Vec<u64> = Vec::new();
    for (i, snap) in sorted.iter().enumerate() {
        let action = if prune_set.contains(&i) {
            PruneAction::Prune
        } else if deferred_set.contains(&i) {
            PruneAction::Deferred
        } else {
            PruneAction::Keep
        };
        match action {
            PruneAction::Prune => {
                prune_count += 1;
                prune_logical = prune_logical.saturating_add(snap.logical_bytes);
                match snap.unique_bytes {
                    Some(u) => reclaim = reclaim.saturating_add(u),
                    None => reclaim_unknown += 1,
                }
            }
            PruneAction::Deferred => {
                deferred_count += 1;
                kept_logical = kept_logical.saturating_add(snap.logical_bytes);
                kept_times.push(snap.created_unix);
            }
            PruneAction::Keep => {
                kept_count += 1;
                kept_logical = kept_logical.saturating_add(snap.logical_bytes);
                kept_times.push(snap.created_unix);
            }
        }
        let age_days = now_unix.saturating_sub(snap.created_unix) / DAY;
        let explanation = match action {
            PruneAction::Keep => format!(
                "keep {} ({}d old): {}",
                sanitize_id_for_explain(&snap.id),
                age_days,
                reasons[i]
                    .iter()
                    .map(|r| r.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            PruneAction::Prune => format!(
                "prune {} ({}d old): no tier or protection keeps it",
                sanitize_id_for_explain(&snap.id),
                age_days
            ),
            PruneAction::Deferred => format!(
                "defer {} ({}d old): prunable, but the per-run cap defers it",
                sanitize_id_for_explain(&snap.id),
                age_days
            ),
        };
        decisions.push(PruneDecision {
            snapshot_id: snap.id.clone(),
            created_unix: snap.created_unix,
            action,
            keep_reasons: reasons[i].clone(),
            logical_bytes: snap.logical_bytes,
            unique_bytes: snap.unique_bytes,
            pinned: snap.pinned,
            locked: snap.locked,
            explanation,
        });
    }

    // ---- safety gates ----
    let mut gates: Vec<SafetyGate> = Vec::new();
    let mut gate = |severity, code, message: String| {
        gates.push(SafetyGate {
            severity,
            code,
            message,
        });
    };
    if n > 0 && (prune_count as u128) * 100 > (policy.max_prune_percent as u128) * (n as u128) {
        gate(
            GateSeverity::Block,
            "prune-share",
            format!(
                "one run would prune {prune_count} of {n} snapshots, over the {}% limit",
                policy.max_prune_percent
            ),
        );
    }
    let verified_kept = sorted
        .iter()
        .enumerate()
        .any(|(i, s)| !prune_set.contains(&i) && s.verified == Some(true));
    if policy.require_verified_kept && prune_count > 0 && !verified_kept {
        gate(
            GateSeverity::Block,
            "no-verified-kept",
            "policy requires a verified snapshot to remain, but none would be kept".into(),
        );
    }
    if deferred_count > 0 {
        gate(
            GateSeverity::Warn,
            "per-run-cap",
            format!(
                "{deferred_count} prunable snapshot(s) deferred by the per-run cap; \
                 run retention again to continue"
            ),
        );
    }
    if policy.keep_last == 0
        && policy.keep_daily == 0
        && policy.keep_weekly == 0
        && policy.keep_monthly == 0
        && policy.keep_yearly == 0
        && prune_count > 0
    {
        gate(
            GateSeverity::Warn,
            "empty-policy",
            "policy keeps no tiers; only protections (newest, pinned, locked, \
             minimum age) survive"
                .into(),
        );
    }
    let future_count = sorted.iter().filter(|s| s.created_unix > now_unix).count();
    if future_count > 0 {
        gate(
            GateSeverity::Warn,
            "clock-skew",
            format!(
                "{future_count} future-dated snapshot(s) kept; check the clock \
                 that created them"
            ),
        );
    }
    if let Some(i) = newest_idx {
        let stale_days = now_unix.saturating_sub(sorted[i].created_unix) / DAY;
        if stale_days > 30 && prune_count > 0 {
            gate(
                GateSeverity::Warn,
                "stale-newest",
                format!(
                    "newest snapshot is {stale_days}d old; pruning history while \
                     backups are stale removes fallback points"
                ),
            );
        }
    }
    let failed_kept = sorted
        .iter()
        .enumerate()
        .filter(|(i, s)| !prune_set.contains(i) && s.verified == Some(false))
        .count();
    if failed_kept > 0 {
        gate(
            GateSeverity::Warn,
            "verification-failed-kept",
            format!("{failed_kept} kept snapshot(s) failed verification"),
        );
    }
    // Parent-chain links a prune would break.
    let prune_ids: HashSet<&str> = prune_set.iter().map(|&i| sorted[i].id.as_str()).collect();
    let broken_links = sorted
        .iter()
        .enumerate()
        .filter(|(i, s)| {
            !prune_set.contains(i)
                && s.parent_id
                    .as_deref()
                    .is_some_and(|p| prune_ids.contains(p))
        })
        .count();
    if broken_links > 0 {
        gate(
            GateSeverity::Warn,
            "chain-links",
            format!(
                "pruning breaks the parent-chain link of {broken_links} kept snapshot(s); \
                 chain verification will report the gap"
            ),
        );
    }
    let largest_gap_days = kept_times
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]) / DAY)
        .max()
        .unwrap_or(0);
    if let Some(max_gap) = policy.max_coverage_gap_days {
        if largest_gap_days > max_gap {
            gate(
                GateSeverity::Warn,
                "coverage-gap",
                format!(
                    "kept snapshots have a {largest_gap_days}d coverage gap, \
                     over the {max_gap}d limit"
                ),
            );
        }
    }
    if !anomalies.is_empty() {
        // Anomalies already ride along in the plan; no extra gate.
        anomalies.sort();
        anomalies.dedup();
    }

    let verdict = if gates.iter().any(|g| g.severity == GateSeverity::Block) {
        PlanVerdict::Blocked
    } else if gates.is_empty() {
        PlanVerdict::Ready
    } else {
        PlanVerdict::ReadyWithWarnings
    };

    Ok(PrunePlan {
        decisions,
        verdict,
        gates,
        anomalies,
        kept_count,
        prune_count,
        deferred_count,
        reclaim_unique_bytes: reclaim,
        reclaim_unknown_count: reclaim_unknown,
        prune_logical_bytes: prune_logical,
        kept_logical_bytes: kept_logical,
        oldest_kept_unix: kept_times.first().copied(),
        newest_kept_unix: kept_times.last().copied(),
        largest_kept_gap_days: largest_gap_days,
    })
}

/// What-if diff between two policies over the same snapshot set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDiff {
    /// Kept under A, pruned/deferred under B.
    pub only_a_keeps: Vec<String>,
    /// Kept under B, pruned/deferred under A.
    pub only_b_keeps: Vec<String>,
    pub a_kept: usize,
    pub b_kept: usize,
    pub a_reclaim_unique_bytes: u64,
    pub b_reclaim_unique_bytes: u64,
    pub a_verdict: PlanVerdict,
    pub b_verdict: PlanVerdict,
}

pub fn compare_policies(
    snapshots: &[SnapshotMeta],
    a: &PrunePolicy,
    b: &PrunePolicy,
    now_unix: u64,
) -> Result<PolicyDiff, String> {
    let plan_a = plan_prune(snapshots, a, now_unix)?;
    let plan_b = plan_prune(snapshots, b, now_unix)?;
    let kept = |plan: &PrunePlan| -> BTreeSet<String> {
        plan.decisions
            .iter()
            // Deferred is kept-for-now (and counted in
            // a_kept/b_kept): it must not read as pruned here.
            .filter(|d| d.action != PruneAction::Prune)
            .map(|d| d.snapshot_id.clone())
            .collect()
    };
    let (ka, kb) = (kept(&plan_a), kept(&plan_b));
    Ok(PolicyDiff {
        only_a_keeps: ka.difference(&kb).cloned().collect(),
        only_b_keeps: kb.difference(&ka).cloned().collect(),
        a_kept: plan_a.kept_count + plan_a.deferred_count,
        b_kept: plan_b.kept_count + plan_b.deferred_count,
        a_reclaim_unique_bytes: plan_a.reclaim_unique_bytes,
        b_reclaim_unique_bytes: plan_b.reclaim_unique_bytes,
        a_verdict: plan_a.verdict,
        b_verdict: plan_b.verdict,
    })
}

/// Projection: what becomes prunable `horizon_days` from now if
/// no new backup runs and nothing is pruned meanwhile. Note
/// bucket-count tiers do not expire by wall clock, so movement
/// comes from the minimum-age floor and future-dated snapshots
/// becoming ordinary; the projection says so honestly instead
/// of inventing expiries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneProjection {
    pub horizon_unix: u64,
    pub plan: PrunePlan,
    /// Prunable at the horizon but not prunable now.
    pub newly_prunable: Vec<String>,
}

pub fn project_prune(
    snapshots: &[SnapshotMeta],
    policy: &PrunePolicy,
    now_unix: u64,
    horizon_days: u64,
) -> Result<PruneProjection, String> {
    if horizon_days > 36_500 {
        return Err(format!("horizon {horizon_days}d over the 36500d limit"));
    }
    let horizon_unix = now_unix
        .checked_add(horizon_days.saturating_mul(DAY))
        .ok_or("projection horizon overflows the clock")?;
    let now_plan = plan_prune(snapshots, policy, now_unix)?;
    let plan = plan_prune(snapshots, policy, horizon_unix)?;
    let prunable_now: HashSet<&str> = now_plan
        .decisions
        .iter()
        .filter(|d| d.action != PruneAction::Keep)
        .map(|d| d.snapshot_id.as_str())
        .collect();
    let newly_prunable = plan
        .decisions
        .iter()
        .filter(|d| d.action != PruneAction::Keep && !prunable_now.contains(d.snapshot_id.as_str()))
        .map(|d| d.snapshot_id.clone())
        .collect();
    Ok(PruneProjection {
        horizon_unix,
        plan,
        newly_prunable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-15 12:00:00 UTC.
    const NOW: u64 = 1_797_336_000;

    fn meta(id: &str, age_days: u64) -> SnapshotMeta {
        SnapshotMeta::new(id, NOW - age_days * DAY)
    }

    fn daily_series(days: u64) -> Vec<SnapshotMeta> {
        (0..days)
            .map(|d| {
                let mut m = meta(&format!("day-{d}"), days - 1 - d);
                m.logical_bytes = 1_000;
                m.unique_bytes = Some(100);
                m
            })
            .collect()
    }

    #[test]
    fn gfs_tiers_thin_and_yearly_keeps_old_tail() {
        // Daily snapshots for three years.
        let snaps = daily_series(3 * 365);
        let policy = PrunePolicy {
            keep_yearly: 4,
            max_prune_per_run: None,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        let kept: Vec<&PruneDecision> = plan
            .decisions
            .iter()
            .filter(|d| d.action == PruneAction::Keep)
            .collect();
        assert!(kept.len() < 40, "kept {}", kept.len());
        // Yearly tier keeps a snapshot from each of the last two
        // year buckets, so something ~2 years old survives.
        assert!(kept
            .iter()
            .any(|d| d.keep_reasons.contains(&KeepReason::YearlyTier)
                && NOW - d.created_unix > 700 * DAY));
        // Newest always kept; reclaim counts unique, not logical.
        assert_eq!(plan.decisions.last().unwrap().action, PruneAction::Keep);
        assert_eq!(plan.reclaim_unique_bytes, plan.prune_count as u64 * 100);
        assert_eq!(plan.prune_logical_bytes, plan.prune_count as u64 * 1_000);
        assert_eq!(plan.reclaim_unknown_count, 0);
    }

    #[test]
    fn bucket_count_survives_a_month_off() {
        // Monthly snapshots, newest 60 days ago (machine off).
        // Age-window GFS would expire the monthly tail; bucket
        // counts keep the six most recent monthly buckets.
        let snaps: Vec<SnapshotMeta> = (0..12)
            .map(|i| meta(&format!("m-{i}"), 60 + (11 - i) * 30))
            .collect();
        let policy = PrunePolicy {
            keep_last: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 6,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_per_run: None,
            max_prune_percent: 100,
            max_coverage_gap_days: None,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        let monthly_kept = plan
            .decisions
            .iter()
            .filter(|d| d.keep_reasons.contains(&KeepReason::MonthlyTier))
            .count();
        assert_eq!(monthly_kept, 6);
    }

    #[test]
    fn pinned_locked_future_and_min_age_never_prune() {
        let mut pinned = meta("pinned", 900);
        pinned.pinned = true;
        let mut locked = meta("locked", 800);
        locked.locked = true;
        let future = SnapshotMeta::new("future", NOW + 10 * DAY);
        let young = meta("young", 0);
        let snaps = vec![pinned, locked, future, young, meta("old", 700)];
        let policy = PrunePolicy {
            keep_last: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 7,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        let action = |id: &str| {
            plan.decisions
                .iter()
                .find(|d| d.snapshot_id == id)
                .unwrap()
                .action
        };
        assert_eq!(action("pinned"), PruneAction::Keep);
        assert_eq!(action("locked"), PruneAction::Keep);
        assert_eq!(action("future"), PruneAction::Keep);
        assert_eq!(action("young"), PruneAction::Keep);
        assert_eq!(action("old"), PruneAction::Prune);
        assert!(plan
            .gates
            .iter()
            .any(|g| g.code == "clock-skew" && g.severity == GateSeverity::Warn));
        // Future snapshot did not steal the newest slot from young.
        let young_d = plan
            .decisions
            .iter()
            .find(|d| d.snapshot_id == "young")
            .unwrap();
        assert!(young_d.keep_reasons.contains(&KeepReason::Newest));
    }

    #[test]
    fn safety_gates_block_and_defer() {
        let snaps = daily_series(100);
        // Default policy: >50% prunable blocks, cap defers.
        let plan = plan_prune(&snaps, &PrunePolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, PlanVerdict::Blocked);
        assert!(!plan.is_safe_to_apply());
        assert!(plan.gates.iter().any(|g| g.code == "prune-share"));

        let capped = PrunePolicy {
            max_prune_per_run: Some(5),
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&snaps, &capped, NOW).unwrap();
        assert_eq!(plan.prune_count, 5);
        assert!(plan.deferred_count > 0);
        // Oldest pruned first; deferred are newer than pruned.
        let newest_pruned = plan
            .decisions
            .iter()
            .filter(|d| d.action == PruneAction::Prune)
            .map(|d| d.created_unix)
            .max()
            .unwrap();
        let oldest_deferred = plan
            .decisions
            .iter()
            .filter(|d| d.action == PruneAction::Deferred)
            .map(|d| d.created_unix)
            .min()
            .unwrap();
        assert!(newest_pruned < oldest_deferred);
        assert!(plan.gates.iter().any(|g| g.code == "per-run-cap"));
    }

    #[test]
    fn verified_gate_and_newest_verified_protection() {
        let mut snaps = daily_series(30);
        // Only the oldest is verified; it must be protected as
        // newest-verified, satisfying the gate.
        snaps[0].verified = Some(true);
        let policy = PrunePolicy {
            require_verified_kept: true,
            max_prune_per_run: None,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        assert_eq!(plan.decisions[0].action, PruneAction::Keep);
        assert!(plan.decisions[0]
            .keep_reasons
            .contains(&KeepReason::NewestVerified));
        assert_ne!(plan.verdict, PlanVerdict::Blocked);

        // No verified snapshot at all: pruning blocks.
        let snaps = daily_series(30);
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        assert_eq!(plan.verdict, PlanVerdict::Blocked);
        assert!(plan.gates.iter().any(|g| g.code == "no-verified-kept"));
    }

    #[test]
    fn duplicates_merge_keep_wins_and_empty_id_kept() {
        let mut a = meta("dup", 500);
        a.logical_bytes = 10;
        let mut b = meta("dup", 400);
        b.pinned = true;
        b.verified = Some(true);
        let mut c = meta("dup", 450);
        c.verified = Some(false);
        let empty = SnapshotMeta::new("", NOW - 900 * DAY);
        let policy = PrunePolicy {
            keep_last: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&[a, b, c, empty, meta("new", 0)], &policy, NOW).unwrap();
        let dup = plan
            .decisions
            .iter()
            .find(|d| d.snapshot_id == "dup")
            .unwrap();
        assert_eq!(dup.action, PruneAction::Keep); // pinned wins
        assert_eq!(dup.created_unix, NOW - 400 * DAY); // newest wins
        assert!(plan.anomalies.iter().any(|a| a.contains("duplicate")));
        assert!(plan.anomalies.iter().any(|a| a.contains("conflicting")));
        assert_eq!(
            plan.decisions
                .iter()
                .find(|d| d.snapshot_id.is_empty())
                .unwrap()
                .action,
            PruneAction::Keep
        );
    }

    #[test]
    fn hostile_inputs_are_bounded_and_saturating() {
        // Over-cap input refused.
        let many: Vec<SnapshotMeta> = (0..=MAX_RETENTION_SNAPSHOTS)
            .map(|i| SnapshotMeta::new(format!("s{i}"), NOW))
            .collect();
        assert!(plan_prune(&many, &PrunePolicy::default(), NOW).is_err());
        // Absurd policy refused, not overflowed.
        let bad = PrunePolicy {
            keep_daily: usize::MAX,
            ..PrunePolicy::default()
        };
        assert!(plan_prune(&[], &bad, NOW).is_err());
        // Byte sums saturate.
        let mut a = meta("a", 500);
        a.logical_bytes = u64::MAX;
        a.unique_bytes = Some(u64::MAX);
        let mut b = meta("b", 400);
        b.logical_bytes = u64::MAX;
        b.unique_bytes = Some(u64::MAX);
        let policy = PrunePolicy {
            keep_last: 0,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_percent: 100,
            max_prune_per_run: None,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&[a, b, meta("new", 0)], &policy, NOW).unwrap();
        assert_eq!(plan.reclaim_unique_bytes, u64::MAX);
        assert_eq!(plan.prune_logical_bytes, u64::MAX);
        // Duplicate timestamps: deterministic order by id.
        let snaps = vec![meta("z", 10), meta("a", 10), meta("m", 10)];
        let plan = plan_prune(&snaps, &PrunePolicy::default(), NOW).unwrap();
        let ids: Vec<&str> = plan
            .decisions
            .iter()
            .map(|d| d.snapshot_id.as_str())
            .collect();
        assert_eq!(ids, ["a", "m", "z"]);
        // Empty set is a ready, empty plan.
        let plan = plan_prune(&[], &PrunePolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, PlanVerdict::Ready);
        assert_eq!(plan.kept_count + plan.prune_count, 0);
    }

    #[test]
    fn chain_gap_and_stale_warnings() {
        let mut child = meta("child", 10);
        child.parent_id = Some("parent".into());
        let snaps = vec![meta("ancient", 900), meta("parent", 400), child];
        let policy = PrunePolicy {
            keep_last: 1,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_percent: 100,
            max_prune_per_run: None,
            max_coverage_gap_days: Some(30),
            ..PrunePolicy::default()
        };
        // ancient+parent pruned, child kept: chain link breaks.
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        assert!(plan.gates.iter().any(|g| g.code == "chain-links"));

        // Kept set with a big hole warns on coverage.
        let mut pinned = meta("pinned", 900);
        pinned.pinned = true;
        let plan = plan_prune(&[pinned, meta("new", 0)], &policy, NOW).unwrap();
        assert_eq!(plan.largest_kept_gap_days, 900);
        assert!(plan.gates.iter().any(|g| g.code == "coverage-gap"));

        // Stale newest + pruning warns.
        let snaps = vec![meta("a", 200), meta("b", 100), meta("c", 60)];
        let plan = plan_prune(&snaps, &policy, NOW).unwrap();
        assert!(plan.gates.iter().any(|g| g.code == "stale-newest"));
    }

    #[test]
    fn policy_text_roundtrip_and_strictness() {
        let policy = PrunePolicy {
            keep_yearly: 5,
            max_prune_per_run: None,
            require_verified_kept: true,
            max_coverage_gap_days: None,
            ..PrunePolicy::default()
        };
        assert_eq!(PrunePolicy::from_text(&policy.to_text()).unwrap(), policy);
        assert!(PrunePolicy::from_text("keep_last=3 bogus=1").is_err());
        assert!(PrunePolicy::from_text("keep_last=3 keep_last=4").is_err());
        assert!(PrunePolicy::from_text("keep_last=-1").is_err());
        assert!(PrunePolicy::from_text("keep_last=999999").is_err());
        assert!(PrunePolicy::from_text("").is_err());
        assert!(PrunePolicy::from_text(&"x".repeat(MAX_POLICY_TEXT_BYTES + 1)).is_err());
        // Partial text fills defaults for the rest.
        let p = PrunePolicy::from_text("keep_daily=14").unwrap();
        assert_eq!(p.keep_daily, 14);
        assert_eq!(p.keep_last, PrunePolicy::default().keep_last);
    }

    #[test]
    fn compare_and_project() {
        let snaps = daily_series(365);
        let lean = PrunePolicy {
            keep_daily: 3,
            keep_weekly: 2,
            keep_monthly: 3,
            keep_yearly: 1,
            max_prune_per_run: None,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let generous = PrunePolicy {
            keep_daily: 30,
            keep_weekly: 12,
            keep_monthly: 12,
            keep_yearly: 3,
            max_prune_per_run: None,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let diff = compare_policies(&snaps, &lean, &generous, NOW).unwrap();
        assert!(diff.b_kept > diff.a_kept);
        assert!(!diff.only_b_keeps.is_empty());
        assert!(diff.a_reclaim_unique_bytes > diff.b_reclaim_unique_bytes);

        // A snapshot inside the min-age floor becomes prunable
        // after the horizon passes it.
        let snaps = vec![meta("a", 3), meta("b", 2), meta("c", 0)];
        let policy = PrunePolicy {
            keep_last: 1,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 7,
            max_prune_percent: 100,
            max_prune_per_run: None,
            ..PrunePolicy::default()
        };
        let proj = project_prune(&snaps, &policy, NOW, 10).unwrap();
        assert_eq!(proj.newly_prunable, ["a", "b"]);
        assert!(project_prune(&snaps, &policy, NOW, u64::MAX).is_err());
        assert!(project_prune(&snaps, &policy, u64::MAX - 10, 365).is_err());
    }

    #[test]
    fn explain_lines_are_a_complete_dry_run() {
        let snaps = daily_series(10);
        let plan = plan_prune(&snaps, &PrunePolicy::default(), NOW).unwrap();
        let lines = plan.explain_lines();
        assert!(lines[0].contains("verdict"));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("keep ")).count()
                + lines.iter().filter(|l| l.starts_with("prune ")).count()
                + lines.iter().filter(|l| l.starts_with("defer ")).count(),
            10
        );
        assert!(plan.summary().contains("unique bytes"));
    }
    #[test]
    fn proof16_policy_noncanonical_numbers_refused() {
        assert!(PrunePolicy::from_text("keep_last=+3").is_err());
        assert!(PrunePolicy::from_text("keep_last=03").is_err());
        assert!(PrunePolicy::from_text("keep_last=3").is_ok());
        assert!(PrunePolicy::from_text("keep_last=0").is_ok());
    }

    #[test]
    fn proof33_deferred_parent_conflict_and_explain_sanitized() {
        let snaps = vec![meta("z", 101), meta("x", 100), meta("y", 0)];
        let a = PrunePolicy {
            keep_last: 3,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_per_run: None,
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        let b = PrunePolicy {
            keep_last: 1,
            max_prune_per_run: Some(1),
            ..a.clone()
        };
        let diff = compare_policies(&snaps, &a, &b, NOW).unwrap();
        assert_eq!(diff.only_a_keeps, ["z"], "{diff:?}");
        // Duplicate parent conflict is an anomaly, not silent first-wins.
        let mut s1 = meta("s", 1);
        s1.parent_id = Some("p1".into());
        let mut s2 = meta("s", 1);
        s2.parent_id = Some("p2".into());
        let plan = plan_prune(&[s1, s2], &PrunePolicy::default(), NOW).unwrap();
        assert!(
            plan.anomalies.iter().any(|a| a.contains("parent")),
            "{:?}",
            plan.anomalies
        );
        // Hostile id cannot forge explain lines / bidi-spoof.
        let evil = meta("evil\nBLOCKED fake\u{202e}\u{1b}[31m", 0);
        let plan = plan_prune(&[evil], &PrunePolicy::default(), NOW).unwrap();
        for line in plan.explain_lines() {
            assert!(
                !line.contains('\n') && !line.contains('\u{202e}') && !line.contains('\u{1b}'),
                "{line:?}"
            );
        }
    }

    #[test]
    fn seeded_model_invariants_hold() {
        // Seeded hostile-ish sets: duplicate timestamps, future
        // snapshots, pins/locks, verified mix. Invariants are
        // the naive spec: protections never prune, counts add
        // up, prune set is exactly the no-reason set (modulo
        // cap deferral), reclaim is the prune set's unique sum.
        let mut seed = 0x1234_5678u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 33
        };
        for _round in 0..60 {
            let n = (next() % 80) as usize;
            let snaps: Vec<SnapshotMeta> = (0..n)
                .map(|i| {
                    let age = next() % 900;
                    let mut m = if next() % 19 == 0 {
                        SnapshotMeta::new(format!("s{i}"), NOW + (next() % 10 + 1) * DAY)
                    } else {
                        meta(&format!("s{i}"), age)
                    };
                    m.logical_bytes = next() % 10_000;
                    m.unique_bytes = if next() % 4 == 0 {
                        None
                    } else {
                        Some(next() % 1_000)
                    };
                    m.pinned = next() % 23 == 0;
                    m.locked = next() % 29 == 0;
                    m.verified = match next() % 3 {
                        0 => Some(true),
                        1 => Some(false),
                        _ => None,
                    };
                    m
                })
                .collect();
            let policy = PrunePolicy {
                keep_last: (next() % 6) as usize,
                keep_daily: (next() % 10) as usize,
                keep_weekly: (next() % 6) as usize,
                keep_monthly: (next() % 8) as usize,
                keep_yearly: (next() % 4) as usize,
                min_age_days: next() % 30,
                max_prune_per_run: if next() % 3 == 0 {
                    None
                } else {
                    Some(1 + (next() % 20) as usize)
                },
                max_prune_percent: 100,
                require_verified_kept: false,
                max_coverage_gap_days: None,
            };
            let plan = plan_prune(&snaps, &policy, NOW).unwrap();
            assert_eq!(
                plan.kept_count + plan.prune_count + plan.deferred_count,
                plan.decisions.len()
            );
            assert_eq!(plan.decisions.len(), n);
            // Oldest first.
            assert!(plan
                .decisions
                .windows(2)
                .all(|w| w[0].created_unix <= w[1].created_unix));
            let by_id: std::collections::HashMap<&str, &SnapshotMeta> =
                snaps.iter().map(|m| (m.id.as_str(), m)).collect();
            let mut reclaim = 0u64;
            let mut unknown = 0usize;
            for d in &plan.decisions {
                let m = by_id[d.snapshot_id.as_str()];
                if m.pinned || m.locked || m.created_unix > NOW {
                    assert_eq!(d.action, PruneAction::Keep, "{d:?}");
                }
                if NOW.saturating_sub(m.created_unix) < policy.min_age_days * DAY
                    && m.created_unix <= NOW
                {
                    assert_eq!(d.action, PruneAction::Keep, "{d:?}");
                }
                match d.action {
                    PruneAction::Prune => {
                        assert!(d.keep_reasons.is_empty(), "{d:?}");
                        match d.unique_bytes {
                            Some(u) => reclaim += u,
                            None => unknown += 1,
                        }
                    }
                    PruneAction::Deferred => assert!(d.keep_reasons.is_empty(), "{d:?}"),
                    PruneAction::Keep => assert!(!d.keep_reasons.is_empty(), "{d:?}"),
                }
            }
            assert_eq!(plan.reclaim_unique_bytes, reclaim);
            assert_eq!(plan.reclaim_unknown_count, unknown);
            // Newest non-future snapshot always kept.
            if let Some(newest) = snaps
                .iter()
                .filter(|m| m.created_unix <= NOW)
                .max_by(|a, b| {
                    a.created_unix
                        .cmp(&b.created_unix)
                        .then_with(|| a.id.cmp(&b.id))
                })
            {
                let d = plan
                    .decisions
                    .iter()
                    .find(|d| d.snapshot_id == newest.id)
                    .unwrap();
                assert_eq!(d.action, PruneAction::Keep);
            }
            // Deterministic: same input, same plan.
            assert_eq!(plan, plan_prune(&snaps, &policy, NOW).unwrap());
        }
    }
}
