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
//!   the newest *usable* snapshot (complete and not
//!   verification-failed; if none is usable, the newest
//!   snapshot overall, so a plan never deletes the last restore
//!   point), the newest *verified* snapshot, any future-dated
//!   snapshot (clock skew), anything younger than the
//!   minimum-age floor, and anything with an empty id (an
//!   unidentifiable snapshot must never be deleted by a plan).
//! * **Failed/incomplete snapshots do not compete** — a
//!   snapshot that did not complete, or that failed
//!   verification, never wins a tier bucket, a keep-last slot,
//!   or the newest slot ahead of a usable snapshot: a run of
//!   failed backups must not thin away the good history behind
//!   it. Such snapshots are prunable on the normal terms
//!   (protections and the minimum-age floor still apply).
//! * **Calendar buckets have a zone** — [`plan_prune`] buckets
//!   by UTC calendar; [`plan_prune_in_zone`] buckets by the
//!   local calendar of a [`crate::service::TimeZone`] (fixed
//!   offset or US/EU DST rules), so an evening backup counts
//!   toward the local day/week/month it was taken on, including
//!   across DST transitions.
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

use crate::planning::GfsPolicy;
use crate::service::TimeZone;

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
    /// Whether the backup run completed and wrote a whole
    /// snapshot. Incomplete snapshots (interrupted run, partial
    /// copy) are not restore points: they never win tier,
    /// keep-last, or newest slots ahead of a usable snapshot.
    pub complete: bool,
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
            complete: true,
            parent_id: None,
        }
    }

    /// A usable restore point for retention competition:
    /// complete and not known-bad. Unverified (`None`) counts
    /// as usable — most snapshots are never verified, and
    /// treating unknown as failed would thin real history.
    pub fn is_usable(&self) -> bool {
        self.complete && self.verified != Some(false)
    }
}

/// Retention policy for [`plan_prune`]. Tier numbers are bucket
/// counts (0 disables a tier); `keep_last` counts newest
/// usable snapshots regardless of buckets.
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
    pub complete: bool,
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

/// Days from civil date (Howard Hinnant), in i128 so hostile
/// timestamps near `u64::MAX` cannot overflow the calendar
/// math the way an i64 unix-seconds conversion would.
fn days_from_civil(year: i128, month: u32, day: u32) -> i128 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i128;
    let doy = (153 * mp + 2) / 5 + day as i128 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil (year, month) for a day count since 1970-01-01,
/// exact for negative days (pre-epoch local dates west of UTC)
/// and for day counts far beyond i64 unix seconds.
fn civil_year_month_from_days(days: i128) -> (i128, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m)
}

/// Day of month of the `nth` `weekday` (0 = Sunday) of a month.
fn nth_weekday_day(year: i128, month: u32, weekday: i128, nth: i128) -> u32 {
    // 1970-01-01 (day 0) was a Thursday (weekday 4).
    let first = days_from_civil(year, month, 1);
    let first_wd = (first + 4).rem_euclid(7);
    (1 + (weekday - first_wd).rem_euclid(7) + (nth - 1) * 7) as u32
}

/// Day of month of the last `weekday` (0 = Sunday) of a month.
fn last_weekday_day(year: i128, month: u32, weekday: i128) -> u32 {
    let next = if month == 12 {
        days_from_civil(year + 1, 1, 1)
    } else {
        days_from_civil(year, month + 1, 1)
    };
    let last = next - 1;
    let last_wd = (last + 4).rem_euclid(7);
    let dim = (next - days_from_civil(year, month, 1)) as u32;
    dim - (last_wd - weekday).rem_euclid(7) as u32
}

/// UTC offset minutes in force at `created_unix` under `zone`,
/// computed in i128. This mirrors `TimeZone::offset_mins_at`
/// (same US/EU rules; cross-checked against it in tests) but
/// stays exact and panic-free for hostile timestamps beyond
/// the i64-seconds range, where the service conversion wraps.
/// Callers must range-validate the zone first
/// ([`validate_zone`]).
fn zone_offset_mins_at(zone: TimeZone, created_unix: u64) -> i64 {
    let (standard, kind) = match zone {
        TimeZone::Fixed { offset_mins } => return offset_mins as i64,
        TimeZone::UsDst { standard_mins } => (standard_mins as i128, 1),
        TimeZone::EuDst { standard_mins } => (standard_mins as i128, 2),
    };
    let t = created_unix as i128;
    let (year, _) = civil_year_month_from_days(t.div_euclid(DAY as i128));
    let (start, end) = if kind == 1 {
        // US: second Sunday of March 02:00 local standard to
        // first Sunday of November 02:00 local daylight.
        let s_day = days_from_civil(year, 3, nth_weekday_day(year, 3, 0, 2));
        let e_day = days_from_civil(year, 11, nth_weekday_day(year, 11, 0, 1));
        (
            s_day * DAY as i128 + 2 * 3_600 - standard * 60,
            e_day * DAY as i128 + 2 * 3_600 - (standard + 60) * 60,
        )
    } else {
        // EU: last Sunday of March 01:00 UTC to last Sunday of
        // October 01:00 UTC.
        let s_day = days_from_civil(year, 3, last_weekday_day(year, 3, 0));
        let e_day = days_from_civil(year, 10, last_weekday_day(year, 10, 0));
        (s_day * DAY as i128 + 3_600, e_day * DAY as i128 + 3_600)
    };
    // Northern-hemisphere rules only, matching the service
    // layer: DST is the interval [start, end) of the UTC year.
    (standard + if t >= start && t < end { 60 } else { 0 }) as i64
}

/// A zone is caller/host supplied and its variants are public,
/// so a hostile standard offset (e.g. `i32::MAX`) must be
/// refused by name instead of overflowing offset math. Real
/// offsets are -12:00..=+14:00 in quarter hours, matching the
/// service layer's parser.
fn validate_zone(zone: TimeZone) -> Result<(), String> {
    let mins = match zone {
        TimeZone::Fixed { offset_mins } => offset_mins,
        TimeZone::UsDst { standard_mins } | TimeZone::EuDst { standard_mins } => standard_mins,
    };
    if !(-12 * 60..=14 * 60).contains(&mins) || mins % 15 != 0 {
        return Err(format!(
            "time zone offset {mins} minutes is not a real zone offset (-12:00..=+14:00, quarter hours)"
        ));
    }
    Ok(())
}

/// Local day count (days since 1970-01-01 in `zone`) holding
/// `created_unix`. Negative west of UTC near the epoch.
fn local_day(zone: TimeZone, created_unix: u64) -> i128 {
    let shifted = created_unix as i128 + zone_offset_mins_at(zone, created_unix) as i128 * 60;
    shifted.div_euclid(DAY as i128)
}

fn day_bucket(zone: TimeZone, created: u64) -> i128 {
    local_day(zone, created)
}

/// Monday-aligned local week bucket. Local day 0
/// (1970-01-01) was a Thursday, so the Monday of its week is
/// day -3.
fn week_bucket(zone: TimeZone, created: u64) -> i128 {
    (local_day(zone, created) + 3).div_euclid(7)
}

fn month_bucket(zone: TimeZone, created: u64) -> i128 {
    let (y, m) = civil_year_month_from_days(local_day(zone, created));
    y * 12 + m as i128
}

fn year_bucket(zone: TimeZone, created: u64) -> i128 {
    civil_year_month_from_days(local_day(zone, created)).0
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
                if kept.complete != snap.complete {
                    anomalies.push(format!(
                        "snapshot {:?} has conflicting completeness; treated as incomplete",
                        snap.id
                    ));
                    kept.complete = false;
                }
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

/// Newest usable snapshot index per bucket, restricted to the
/// `keep` most recent buckets that contain usable snapshots.
/// Future-dated snapshots never compete: they are kept by
/// protection and must not displace a real tier winner.
/// Failed/incomplete snapshots never compete either: they must
/// not displace the usable snapshot a bucket exists to keep.
fn tier_winners(
    sorted: &[SnapshotMeta],
    now_unix: u64,
    zone: TimeZone,
    keep: usize,
    bucket: fn(TimeZone, u64) -> i128,
) -> HashSet<usize> {
    if keep == 0 {
        return HashSet::new();
    }
    let mut newest_in_bucket: BTreeMap<i128, usize> = BTreeMap::new();
    for (i, snap) in sorted.iter().enumerate() {
        if snap.created_unix > now_unix || !snap.is_usable() {
            continue;
        }
        // Sorted oldest first, so later writes are newer.
        newest_in_bucket.insert(bucket(zone, snap.created_unix), i);
    }
    newest_in_bucket
        .values()
        .rev()
        .take(keep)
        .copied()
        .collect()
}

/// Plan retention over `snapshots` (any order) at `now_unix`,
/// bucketing daily/weekly/monthly/yearly tiers by the UTC
/// calendar. Pure: decides and explains, deletes nothing.
pub fn plan_prune(
    snapshots: &[SnapshotMeta],
    policy: &PrunePolicy,
    now_unix: u64,
) -> Result<PrunePlan, String> {
    plan_prune_in_zone(
        snapshots,
        policy,
        now_unix,
        TimeZone::Fixed { offset_mins: 0 },
    )
}

/// [`plan_prune`] with tier buckets taken from `zone`'s local
/// calendar (fixed offset or US/EU DST rules), so a backup
/// taken on a local evening counts toward that local
/// day/week/month even when UTC has rolled over, and DST
/// transition days (23/25-hour local days, repeated fall-back
/// hour) bucket by local date, never by elapsed hours.
/// Ages, the minimum-age floor, and future-dated (clock-skew)
/// detection stay in absolute unix time; only the calendar
/// buckets are zoned.
pub fn plan_prune_in_zone(
    snapshots: &[SnapshotMeta],
    policy: &PrunePolicy,
    now_unix: u64,
    zone: TimeZone,
) -> Result<PrunePlan, String> {
    policy.validate()?;
    validate_zone(zone)?;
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

    let daily = tier_winners(&sorted, now_unix, zone, policy.keep_daily, day_bucket);
    let weekly = tier_winners(&sorted, now_unix, zone, policy.keep_weekly, week_bucket);
    let monthly = tier_winners(&sorted, now_unix, zone, policy.keep_monthly, month_bucket);
    let yearly = tier_winners(&sorted, now_unix, zone, policy.keep_yearly, year_bucket);

    // keep_last counts newest usable non-future snapshots;
    // future ones are protected separately and must not shrink
    // the window, and failed/incomplete ones must not shrink
    // it either — a streak of failed runs would otherwise
    // evict the last good restore points from keep-last.
    let non_future: Vec<usize> = (0..n)
        .filter(|&i| sorted[i].created_unix <= now_unix)
        .collect();
    let usable_non_future: Vec<usize> = non_future
        .iter()
        .copied()
        .filter(|&i| sorted[i].is_usable())
        .collect();
    let keep_last_set: HashSet<usize> = usable_non_future
        .iter()
        .rev()
        .take(policy.keep_last)
        .copied()
        .collect();
    // Newest protection belongs to the newest usable snapshot.
    // Only when nothing usable exists does it fall back to the
    // newest snapshot overall: a plan must never delete the
    // last restore point, even a failed one, but a failed
    // newest run must not shield itself while good history
    // behind it is thinned.
    let newest_idx = usable_non_future
        .last()
        .copied()
        .or_else(|| non_future.last().copied());
    let newest_verified_idx = usable_non_future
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
            complete: snap.complete,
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
                    "newest usable snapshot is {stale_days}d old; pruning history while \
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
    let incomplete_kept = sorted
        .iter()
        .enumerate()
        .filter(|(i, s)| !prune_set.contains(i) && !s.complete)
        .count();
    if incomplete_kept > 0 {
        gate(
            GateSeverity::Warn,
            "incomplete-kept",
            format!(
                "{incomplete_kept} kept snapshot(s) are incomplete and are not                  restore points"
            ),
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
    compare_policies_in_zone(
        snapshots,
        a,
        b,
        now_unix,
        TimeZone::Fixed { offset_mins: 0 },
    )
}

/// [`compare_policies`] with both policies bucketed by
/// `zone`'s local calendar.
pub fn compare_policies_in_zone(
    snapshots: &[SnapshotMeta],
    a: &PrunePolicy,
    b: &PrunePolicy,
    now_unix: u64,
    zone: TimeZone,
) -> Result<PolicyDiff, String> {
    let plan_a = plan_prune_in_zone(snapshots, a, now_unix, zone)?;
    let plan_b = plan_prune_in_zone(snapshots, b, now_unix, zone)?;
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
    project_prune_in_zone(
        snapshots,
        policy,
        now_unix,
        horizon_days,
        TimeZone::Fixed { offset_mins: 0 },
    )
}

/// [`project_prune`] with tier buckets taken from `zone`'s
/// local calendar at both instants.
pub fn project_prune_in_zone(
    snapshots: &[SnapshotMeta],
    policy: &PrunePolicy,
    now_unix: u64,
    horizon_days: u64,
    zone: TimeZone,
) -> Result<PruneProjection, String> {
    if horizon_days > 36_500 {
        return Err(format!("horizon {horizon_days}d over the 36500d limit"));
    }
    let horizon_unix = now_unix
        .checked_add(horizon_days.saturating_mul(DAY))
        .ok_or("projection horizon overflows the clock")?;
    let now_plan = plan_prune_in_zone(snapshots, policy, now_unix, zone)?;
    let plan = plan_prune_in_zone(snapshots, policy, horizon_unix, zone)?;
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
                    m.complete = next() % 17 != 0;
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
            // Newest usable non-future snapshot always kept
            // (newest overall when none is usable).
            let newest = snaps
                .iter()
                .filter(|m| m.created_unix <= NOW && m.is_usable())
                .max_by(|a, b| {
                    a.created_unix
                        .cmp(&b.created_unix)
                        .then_with(|| a.id.cmp(&b.id))
                })
                .or_else(|| {
                    snaps
                        .iter()
                        .filter(|m| m.created_unix <= NOW)
                        .max_by(|a, b| {
                            a.created_unix
                                .cmp(&b.created_unix)
                                .then_with(|| a.id.cmp(&b.id))
                        })
                });
            if let Some(newest) = newest {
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
    // ---- brute-force keep-set model (#851) ----
    //
    // An independent, deliberately naive reimplementation of
    // the documented rules: every question ("is this the
    // newest usable in its bucket?", "how many usable buckets
    // are newer?", "how many candidates are older?") is
    // answered by scanning the whole history, with no shared
    // planner code. Calendar buckets are derived from the
    // service layer's own offset (`TimeZone::offset_mins_at`)
    // plus `civil_from_unix`, not from the planner's bucket
    // functions, so a bucket-math bug cannot cancel out.

    fn model_bucket(zone: TimeZone, created: u64, tier: u8) -> i128 {
        let shifted = created as i128 + zone.offset_mins_at(created) as i128 * 60;
        let local_day = shifted.div_euclid(DAY as i128);
        match tier {
            0 => local_day,
            1 => (local_day + 3).div_euclid(7),
            _ => {
                // Civil year/month of the local day via the
                // crate's UTC civil conversion on the shifted
                // instant (test timestamps stay in range).
                let (y, m, ..) = crate::civil_from_unix(shifted.max(0) as u64);
                if tier == 2 {
                    y as i128 * 12 + m as i128
                } else {
                    y as i128
                }
            }
        }
    }

    /// Naive model: id -> (action, keep-reason labels sorted).
    /// Assumes unique non-empty ids (duplicate merging has its
    /// own tests); everything else is generated hostile.
    fn brute_force(
        snaps: &[SnapshotMeta],
        policy: &PrunePolicy,
        now: u64,
        zone: TimeZone,
    ) -> std::collections::BTreeMap<String, (PruneAction, Vec<&'static str>)> {
        let usable = |m: &SnapshotMeta| m.complete && m.verified != Some(false);
        let order = |a: &SnapshotMeta, b: &SnapshotMeta| {
            a.created_unix
                .cmp(&b.created_unix)
                .then_with(|| a.id.cmp(&b.id))
        };
        let newest_usable = snaps
            .iter()
            .filter(|m| m.created_unix <= now && usable(m))
            .max_by(|a, b| order(a, b));
        let newest_any = snaps
            .iter()
            .filter(|m| m.created_unix <= now)
            .max_by(|a, b| order(a, b));
        let newest_protected = newest_usable.or(newest_any);
        let newest_verified = snaps
            .iter()
            .filter(|m| m.created_unix <= now && usable(m) && m.verified == Some(true))
            .max_by(|a, b| order(a, b));

        let tier_keep = [
            policy.keep_daily,
            policy.keep_weekly,
            policy.keep_monthly,
            policy.keep_yearly,
        ];
        let tier_reason = [
            KeepReason::DailyTier,
            KeepReason::WeeklyTier,
            KeepReason::MonthlyTier,
            KeepReason::YearlyTier,
        ];

        let mut reasons: Vec<Vec<&'static str>> = Vec::new();
        for m in snaps {
            let mut r: Vec<&'static str> = Vec::new();
            if m.pinned {
                r.push(KeepReason::Pinned.label());
            }
            if m.locked {
                r.push(KeepReason::Locked.label());
            }
            if newest_protected.is_some_and(|x| x.id == m.id) {
                r.push(KeepReason::Newest.label());
            }
            if newest_verified.is_some_and(|x| x.id == m.id) {
                r.push(KeepReason::NewestVerified.label());
            }
            if m.created_unix > now {
                r.push(KeepReason::FutureDated.label());
            } else if now - m.created_unix < policy.min_age_days * DAY {
                r.push(KeepReason::WithinMinAge.label());
            }
            if m.created_unix <= now && usable(m) {
                // keep-last: fewer than keep_last usable
                // non-future snapshots are strictly newer.
                let newer = snaps
                    .iter()
                    .filter(|x| {
                        x.created_unix <= now
                            && usable(x)
                            && order(x, m) == std::cmp::Ordering::Greater
                    })
                    .count();
                if newer < policy.keep_last {
                    r.push(KeepReason::KeepLast.label());
                }
                for tier in 0..4u8 {
                    let keep = tier_keep[tier as usize];
                    if keep == 0 {
                        continue;
                    }
                    let bucket = model_bucket(zone, m.created_unix, tier);
                    // Newest usable in this bucket?
                    let is_winner = !snaps.iter().any(|x| {
                        x.created_unix <= now
                            && usable(x)
                            && model_bucket(zone, x.created_unix, tier) == bucket
                            && order(x, m) == std::cmp::Ordering::Greater
                    });
                    if !is_winner {
                        continue;
                    }
                    // Among the `keep` most recent buckets that
                    // contain a usable snapshot?
                    let mut newer_buckets: Vec<i128> = snaps
                        .iter()
                        .filter(|x| x.created_unix <= now && usable(x))
                        .map(|x| model_bucket(zone, x.created_unix, tier))
                        .filter(|b| *b > bucket)
                        .collect();
                    newer_buckets.sort_unstable();
                    newer_buckets.dedup();
                    if newer_buckets.len() < keep {
                        r.push(tier_reason[tier as usize].label());
                    }
                }
            }
            r.sort_unstable();
            reasons.push(r);
        }

        // Candidates (no reason) oldest first; cap prunes the
        // oldest, defers the rest.
        let cap = policy.max_prune_per_run.unwrap_or(usize::MAX);
        let mut out = std::collections::BTreeMap::new();
        for (i, m) in snaps.iter().enumerate() {
            let action = if !reasons[i].is_empty() {
                PruneAction::Keep
            } else {
                let older_candidates = snaps
                    .iter()
                    .enumerate()
                    .filter(|(j, x)| {
                        reasons[*j].is_empty() && order(x, m) == std::cmp::Ordering::Less
                    })
                    .count();
                if older_candidates < cap {
                    PruneAction::Prune
                } else {
                    PruneAction::Deferred
                }
            };
            out.insert(m.id.clone(), (action, reasons[i].clone()));
        }
        out
    }

    #[test]
    fn brute_force_model_agrees_on_generated_histories() {
        let zones = [
            TimeZone::Fixed { offset_mins: 0 },
            TimeZone::Fixed { offset_mins: -300 },
            TimeZone::Fixed { offset_mins: 330 },
            TimeZone::parse("us:-05:00").unwrap(),
            TimeZone::parse("eu:+01:00").unwrap(),
        ];
        // Anchor instants chosen to straddle DST transitions,
        // month/year boundaries, and leap day, so generated
        // histories cluster where bucket math breaks.
        let anchors: [u64; 6] = [
            NOW,
            crate::unix_from_civil(2026, 3, 8, 12, 0), // US spring forward
            crate::unix_from_civil(2026, 11, 1, 12, 0), // US fall back
            crate::unix_from_civil(2026, 10, 25, 12, 0), // EU fall back
            crate::unix_from_civil(2027, 1, 1, 0, 30), // year boundary
            crate::unix_from_civil(2028, 2, 29, 23, 30), // leap day
        ];
        let mut seed = 0x8510_2026_1222u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 33
        };
        let mut histories = 0usize;
        for round in 0..420 {
            let now = anchors[(next() % anchors.len() as u64) as usize];
            let zone = zones[(next() % zones.len() as u64) as usize];
            let n = (next() % 45) as usize;
            let snaps: Vec<SnapshotMeta> = (0..n)
                .map(|i| {
                    // Cluster near the anchor (hours), spread
                    // over ~2 years, some future (clock skew),
                    // many exact-duplicate timestamps.
                    let created = match next() % 5 {
                        0 => now - (next() % 72) * 3_600,
                        1 => now + (next() % 72 + 1) * 3_600,
                        2 => now - (next() % 40) * DAY,
                        3 => now - (next() % 760) * DAY - (next() % 24) * 3_600,
                        _ => now - (next() % 10) * DAY, // duplicates likely
                    };
                    let mut m = SnapshotMeta::new(format!("s{i:02}"), created);
                    m.logical_bytes = next() % 10_000;
                    m.unique_bytes = if next() % 4 == 0 {
                        None
                    } else {
                        Some(next() % 1_000)
                    };
                    m.pinned = next() % 19 == 0;
                    m.locked = next() % 23 == 0;
                    m.complete = next() % 13 != 0;
                    m.verified = match next() % 4 {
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
                    Some(1 + (next() % 15) as usize)
                },
                max_prune_percent: 100,
                require_verified_kept: false,
                max_coverage_gap_days: None,
            };
            let plan = plan_prune_in_zone(&snaps, &policy, now, zone).unwrap();
            let model = brute_force(&snaps, &policy, now, zone);
            assert_eq!(plan.decisions.len(), n, "round {round}");
            for d in &plan.decisions {
                let (action, labels) = &model[&d.snapshot_id];
                assert_eq!(&d.action, action, "round {round} {d:?} zone {zone:?}");
                let mut got: Vec<&str> = d.keep_reasons.iter().map(|r| r.label()).collect();
                got.sort_unstable();
                assert_eq!(&got, labels, "round {round} {d:?} zone {zone:?}");
                // Pinned/locked/future always kept, asserted
                // separately from model agreement.
                let m = snaps.iter().find(|x| x.id == d.snapshot_id).unwrap();
                if m.pinned || m.locked || m.created_unix > now {
                    assert_eq!(d.action, PruneAction::Keep, "round {round} {d:?}");
                }
            }
            // Newest usable (fallback newest overall) kept,
            // asserted separately.
            let protected = snaps
                .iter()
                .filter(|m| m.created_unix <= now && m.is_usable())
                .max_by(|a, b| {
                    a.created_unix
                        .cmp(&b.created_unix)
                        .then_with(|| a.id.cmp(&b.id))
                })
                .or_else(|| {
                    snaps
                        .iter()
                        .filter(|m| m.created_unix <= now)
                        .max_by(|a, b| {
                            a.created_unix
                                .cmp(&b.created_unix)
                                .then_with(|| a.id.cmp(&b.id))
                        })
                });
            if let Some(m) = protected {
                let d = plan
                    .decisions
                    .iter()
                    .find(|d| d.snapshot_id == m.id)
                    .unwrap();
                assert_eq!(d.action, PruneAction::Keep, "round {round} {d:?}");
            }
            histories += 1;
        }
        assert!(histories >= 200, "{histories}");
    }

    #[test]
    fn failed_and_incomplete_never_displace_usable() {
        // Good snapshot Monday, then a failed and an incomplete
        // run later the same day, all old. The good one must
        // win daily + keep-last + newest; the bad ones prune.
        let mut good = meta("good", 100);
        good.verified = Some(true);
        let mut failed = SnapshotMeta::new("failed", NOW - 100 * DAY + 3_600);
        failed.verified = Some(false);
        let mut incomplete = SnapshotMeta::new("incomplete", NOW - 100 * DAY + 7_200);
        incomplete.complete = false;
        let policy = PrunePolicy {
            keep_last: 1,
            keep_daily: 1,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_per_run: None,
            max_prune_percent: 100,
            max_coverage_gap_days: None,
            ..PrunePolicy::default()
        };
        let plan = plan_prune(&[good, failed, incomplete], &policy, NOW).unwrap();
        let d = |id: &str| plan.decisions.iter().find(|d| d.snapshot_id == id).unwrap();
        assert_eq!(d("good").action, PruneAction::Keep);
        assert!(d("good").keep_reasons.contains(&KeepReason::Newest));
        assert!(d("good").keep_reasons.contains(&KeepReason::DailyTier));
        assert!(d("good").keep_reasons.contains(&KeepReason::KeepLast));
        assert_eq!(d("failed").action, PruneAction::Prune);
        assert_eq!(d("incomplete").action, PruneAction::Prune);
        assert!(!d("incomplete").complete);

        // Nothing usable: newest overall still never prunes.
        let mut only_failed = meta("only-failed", 100);
        only_failed.verified = Some(false);
        let mut older_incomplete = meta("older-incomplete", 200);
        older_incomplete.complete = false;
        let plan = plan_prune(&[only_failed, older_incomplete], &policy, NOW).unwrap();
        let d = |id: &str| plan.decisions.iter().find(|d| d.snapshot_id == id).unwrap();
        assert_eq!(d("only-failed").action, PruneAction::Keep);
        assert!(d("only-failed").keep_reasons.contains(&KeepReason::Newest));

        // Pinned incomplete is kept and warned about, not hidden.
        let mut pinned_bad = meta("pinned-bad", 100);
        pinned_bad.complete = false;
        pinned_bad.pinned = true;
        let plan = plan_prune(&[pinned_bad, meta("new", 0)], &policy, NOW).unwrap();
        assert!(plan.gates.iter().any(|g| g.code == "incomplete-kept"));

        // Duplicate completeness conflict: treated incomplete,
        // anomaly surfaced.
        let a = meta("dup", 100);
        let mut b = meta("dup", 100);
        b.complete = false;
        let plan = plan_prune(&[a, b, meta("new", 0)], &policy, NOW).unwrap();
        let dup = plan
            .decisions
            .iter()
            .find(|d| d.snapshot_id == "dup")
            .unwrap();
        assert!(!dup.complete);
        assert!(plan.anomalies.iter().any(|x| x.contains("completeness")));
    }

    #[test]
    fn zoned_buckets_use_local_calendar_across_dst() {
        let us_east = TimeZone::parse("us:-05:00").unwrap();
        // 2026-12-14 20:00 EST = 2026-12-15 01:00 UTC and
        // 2026-12-15 08:00 EST = 13:00 UTC: same UTC day,
        // different local days. Daily keep 2 keeps both in
        // zone; UTC bucketing keeps only the later.
        let evening = SnapshotMeta::new("evening", crate::unix_from_civil(2026, 12, 15, 1, 0));
        let morning = SnapshotMeta::new("morning", crate::unix_from_civil(2026, 12, 15, 13, 0));
        let policy = PrunePolicy {
            keep_last: 0,
            keep_daily: 2,
            keep_weekly: 0,
            keep_monthly: 0,
            keep_yearly: 0,
            min_age_days: 0,
            max_prune_per_run: None,
            max_prune_percent: 100,
            max_coverage_gap_days: None,
            ..PrunePolicy::default()
        };
        let zoned = plan_prune_in_zone(
            &[evening.clone(), morning.clone()],
            &policy,
            crate::unix_from_civil(2026, 12, 20, 0, 0),
            us_east,
        )
        .unwrap();
        assert!(
            zoned
                .decisions
                .iter()
                .all(|d| d.action == PruneAction::Keep),
            "{zoned:?}"
        );
        let utc = plan_prune(
            &[evening, morning],
            &policy,
            crate::unix_from_civil(2026, 12, 20, 0, 0),
        )
        .unwrap();
        assert_eq!(utc.prune_count, 1);

        // Fall-back 2026-11-01: 01:30 EDT (05:30 UTC) and the
        // repeated 01:30 EST (06:30 UTC) are the same local
        // day; with daily keep 1 only the later wins the day.
        let first = SnapshotMeta::new("first-0130", crate::unix_from_civil(2026, 11, 1, 5, 30));
        let second = SnapshotMeta::new("second-0130", crate::unix_from_civil(2026, 11, 1, 6, 30));
        let later = SnapshotMeta::new("next-day", crate::unix_from_civil(2026, 11, 2, 12, 0));
        let now = crate::unix_from_civil(2026, 12, 1, 0, 0);
        // keep_daily=2 so the fall-back day bucket is in range
        // and its winner is decided.
        let two_daily = PrunePolicy {
            keep_daily: 2,
            ..policy
        };
        let plan = plan_prune_in_zone(&[first, second, later], &two_daily, now, us_east).unwrap();
        let d = |id: &str| plan.decisions.iter().find(|d| d.snapshot_id == id).unwrap();
        assert_eq!(d("first-0130").action, PruneAction::Prune);
        assert_eq!(d("second-0130").action, PruneAction::Keep);
        assert_eq!(d("next-day").action, PruneAction::Keep);

        // Spring-forward 2026-03-08 is a 23-hour local day:
        // 01:30 EST (06:30 UTC) and 03:30 EDT (07:30 UTC) share
        // the local day, so one daily winner, not two.
        let before = SnapshotMeta::new("before-gap", crate::unix_from_civil(2026, 3, 8, 6, 30));
        let after = SnapshotMeta::new("after-gap", crate::unix_from_civil(2026, 3, 8, 7, 30));
        let next = SnapshotMeta::new("mar-9", crate::unix_from_civil(2026, 3, 9, 12, 0));
        let now = crate::unix_from_civil(2026, 4, 1, 0, 0);
        let plan = plan_prune_in_zone(&[before, after, next], &two_daily, now, us_east).unwrap();
        let d = |id: &str| plan.decisions.iter().find(|d| d.snapshot_id == id).unwrap();
        assert_eq!(d("before-gap").action, PruneAction::Prune);
        assert_eq!(d("after-gap").action, PruneAction::Keep);
    }

    #[test]
    fn hostile_timestamps_and_zones_never_panic() {
        let us_east = TimeZone::parse("us:-05:00").unwrap();
        let policy = PrunePolicy {
            max_prune_percent: 100,
            ..PrunePolicy::default()
        };
        // u64::MAX created/now under a DST zone: calendar math
        // must not overflow or wrap.
        let snaps = vec![
            SnapshotMeta::new("epoch", 0),
            SnapshotMeta::new("max", u64::MAX),
            SnapshotMeta::new("near-max", u64::MAX - 1),
        ];
        let plan = plan_prune_in_zone(&snaps, &policy, u64::MAX, us_east).unwrap();
        assert_eq!(plan.decisions.len(), 3);
        // Future-dated max vs a sane now: kept by protection.
        let plan = plan_prune_in_zone(&snaps, &policy, NOW, us_east).unwrap();
        assert_eq!(
            plan.decisions
                .iter()
                .find(|d| d.snapshot_id == "max")
                .unwrap()
                .action,
            PruneAction::Keep
        );
        // Epoch west of UTC is local 1969-12-31: its monthly
        // bucket differs from a 1970-01-01 UTC snapshot's.
        let west = TimeZone::Fixed { offset_mins: -720 };
        assert_ne!(
            month_bucket(west, 0),
            month_bucket(TimeZone::Fixed { offset_mins: 0 }, 0)
        );
        assert_eq!(year_bucket(west, 0), 1969);
        // Hostile zone offsets refused by name.
        for zone in [
            TimeZone::Fixed {
                offset_mins: i32::MAX,
            },
            TimeZone::UsDst {
                standard_mins: i32::MIN,
            },
            TimeZone::EuDst { standard_mins: 61 },
            TimeZone::Fixed {
                offset_mins: 14 * 60 + 15,
            },
        ] {
            assert!(
                plan_prune_in_zone(&snaps, &policy, NOW, zone).is_err(),
                "{zone:?}"
            );
        }
        // Planner offset mirrors the service layer across DST
        // years (the i128 copy must not drift from the rules).
        for zone in [us_east, TimeZone::parse("eu:+01:00").unwrap()] {
            let mut t = crate::unix_from_civil(2024, 1, 1, 0, 0);
            let end = crate::unix_from_civil(2031, 1, 1, 0, 0);
            while t < end {
                assert_eq!(
                    zone_offset_mins_at(zone, t),
                    zone.offset_mins_at(t) as i64,
                    "{zone:?} at {t}"
                );
                t += 6 * 3_600;
            }
        }
    }
}
