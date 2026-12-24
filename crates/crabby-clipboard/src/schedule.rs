//! Leap-12 retention *scheduling* depth: not just "what
//! expires when" (`insights::retention_forecast`,
//! `collections::plan_retention`, `analytics` policy
//! simulation) but *when pruning should run* and how a
//! per-kind policy plays out over a calendar.
//!
//! Provided here:
//!
//! * per-kind / per-source TTL rules layered over a
//!   default, with pinned exemption and a grace period
//!   (entries become *eligible* at TTL, *prunable* after
//!   grace — the window a UI uses for "expiring soon"
//! Privacy: sensitive entries/inputs are refused or
//! excluded-and-uncounted in every path here.
//! Hostile-input caps + checked arithmetic; no panics.

use crate::model::{EntryKind, History, Source};

/// Entries scanned per schedule.
pub const MAX_SCHEDULE_ENTRIES: usize = 10_000;
/// Per-kind/source rules per policy.
pub const MAX_SCHEDULE_RULES: usize = 32;
/// Projection horizon cap in days.
pub const MAX_PROJECTION_DAYS: usize = 366;
/// Ids listed in any one bucket.
pub const MAX_LISTED_IDS: usize = 256;
const DAY_SECS: i64 = 86_400;

/// One TTL override for a kind or a source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleScope {
    Kind(EntryKind),
    Source(Source),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlRule {
    pub scope: RuleScope,
    /// `None` = keep forever under this rule.
    pub ttl_secs: Option<i64>,
}

/// A retention schedule policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulePolicy {
    /// Default TTL for non-sensitive entries.
    pub default_ttl_secs: Option<i64>,
    pub rules: Vec<TtlRule>,
    /// Pinned entries exempt (usual) or not.
    pub pinned_exempt: bool,
    /// Grace between eligibility and prunability.
    pub grace_secs: i64,
    /// Quiet window in local minutes-of-day [start, end);
    /// wraps midnight when start > end. `None` disables.
    pub quiet: Option<(u32, u32)>,
    /// Caller UTC offset in seconds for quiet hours.
    pub utc_offset_secs: i64,
    /// Pinned entries older than this are review-due.
    pub pin_review_age_secs: Option<i64>,
}

impl Default for SchedulePolicy {
    fn default() -> Self {
        Self {
            default_ttl_secs: Some(30 * DAY_SECS),
            rules: Vec::new(),
            pinned_exempt: true,
            grace_secs: DAY_SECS,
            quiet: Some((23 * 60, 7 * 60)),
            utc_offset_secs: 0,
            pin_review_age_secs: Some(90 * DAY_SECS),
        }
    }
}

impl SchedulePolicy {
    /// Validate + normalise: cap rules, reject negative
    /// TTLs, out-of-range grace/offset and malformed
    /// quiet windows. Returns the normalised policy.
    pub fn validated(mut self) -> Result<SchedulePolicy, String> {
        if self.rules.len() > MAX_SCHEDULE_RULES {
            return Err(format!(
                "{} rules; the limit is {MAX_SCHEDULE_RULES}",
                self.rules.len()
            ));
        }
        let check_ttl = |ttl: Option<i64>| -> Result<(), String> {
            match ttl {
                Some(secs) if secs < 0 => Err("TTL must not be negative".into()),
                _ => Ok(()),
            }
        };
        check_ttl(self.default_ttl_secs)?;
        for rule in &self.rules {
            check_ttl(rule.ttl_secs)?;
        }
        check_ttl(self.pin_review_age_secs)?;
        if self.grace_secs < 0 {
            return Err("grace must not be negative".into());
        }
        if self.grace_secs > 365 * DAY_SECS {
            return Err("grace exceeds one year".into());
        }
        if !(-14 * 3600..=14 * 3600).contains(&self.utc_offset_secs) {
            return Err("UTC offset out of range".into());
        }
        if let Some((start, end)) = self.quiet {
            if start >= 24 * 60 || end >= 24 * 60 {
                return Err("quiet window minutes out of range".into());
            }
            if start == end {
                self.quiet = None; // empty window = disabled
            }
        }
        Ok(self)
    }

    /// Effective TTL for an entry: first matching rule
    /// (kind rules before source rules), else default.
    pub fn ttl_for(&self, kind: EntryKind, source: Source) -> Option<i64> {
        for rule in &self.rules {
            if let RuleScope::Kind(k) = rule.scope {
                if k == kind {
                    return rule.ttl_secs;
                }
            }
        }
        for rule in &self.rules {
            if let RuleScope::Source(s) = rule.scope {
                if s == source {
                    return rule.ttl_secs;
                }
            }
        }
        self.default_ttl_secs
    }

    /// Named presets for agent/UI use.
    pub fn preset(name: &str) -> Option<SchedulePolicy> {
        match name {
            "default" => Some(SchedulePolicy::default()),
            "short" => Some(SchedulePolicy {
                default_ttl_secs: Some(7 * DAY_SECS),
                grace_secs: 3600,
                ..SchedulePolicy::default()
            }),
            "long" => Some(SchedulePolicy {
                default_ttl_secs: Some(180 * DAY_SECS),
                grace_secs: 7 * DAY_SECS,
                ..SchedulePolicy::default()
            }),
            "keep-forever" => Some(SchedulePolicy {
                default_ttl_secs: None,
                grace_secs: 0,
                quiet: None,
                ..SchedulePolicy::default()
            }),
            "code-longer" => Some(SchedulePolicy {
                rules: vec![
                    TtlRule {
                        scope: RuleScope::Kind(EntryKind::Code),
                        ttl_secs: Some(90 * DAY_SECS),
                    },
                    TtlRule {
                        scope: RuleScope::Kind(EntryKind::Number),
                        ttl_secs: Some(DAY_SECS),
                    },
                ],
                ..SchedulePolicy::default()
            }),
            _ => None,
        }
    }
}

/// Lifecycle stage of one entry under a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Within TTL (or kept forever / pinned-exempt).
    Fresh,
    /// Past TTL, inside grace: warn, do not prune yet.
    Grace,
    /// Past TTL + grace: prunable at the next window.
    Prunable,
    /// Pinned and exempt.
    PinnedExempt,
}

impl Stage {
    pub fn label(self) -> &'static str {
        match self {
            Stage::Fresh => "fresh",
            Stage::Grace => "grace",
            Stage::Prunable => "prunable",
            Stage::PinnedExempt => "pinned-exempt",
        }
    }
}

/// Per-entry schedule facts (non-sensitive only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntrySchedule {
    pub id: u64,
    pub stage: Stage,
    /// When the entry became/will become eligible.
    pub eligible_unix: Option<i64>,
    /// When it became/will become prunable (eligible +
    /// grace, deferred out of quiet hours).
    pub prunable_unix: Option<i64>,
    pub bytes: usize,
}

/// Is `unix` inside the quiet window (local time)?
pub fn in_quiet_hours(policy: &SchedulePolicy, unix: i64) -> bool {
    // Validate like the report paths: a degenerate
    // window (start == end) is disabled, and an extreme
    // UTC offset clamps instead of saturating into a
    // wrong minute.
    let Ok(policy) = policy.clone().validated() else {
        return false;
    };
    let Some((start, end)) = policy.quiet else {
        return false;
    };
    let local = unix.saturating_add(policy.utc_offset_secs);
    let minute = (local.rem_euclid(DAY_SECS) / 60) as u32;
    if start < end {
        minute >= start && minute < end
    } else {
        minute >= start || minute < end
    }
}

/// Defer an instant out of quiet hours: the end of the
/// current quiet window (same or next local day).
pub fn defer_out_of_quiet(policy: &SchedulePolicy, unix: i64) -> i64 {
    let Ok(validated) = policy.clone().validated() else {
        return unix;
    };
    let policy = &validated;
    let Some((_, end)) = policy.quiet else {
        return unix;
    };
    if !in_quiet_hours(policy, unix) {
        return unix;
    }
    let local = unix.saturating_add(policy.utc_offset_secs);
    let day_start = local - local.rem_euclid(DAY_SECS);
    let mut candidate_local = day_start.saturating_add(end as i64 * 60);
    if candidate_local <= local {
        candidate_local = candidate_local.saturating_add(DAY_SECS);
    }
    candidate_local.saturating_sub(policy.utc_offset_secs)
}

/// Schedule facts for one entry. Sensitive entries are
/// refused (`None` would be ambiguous with kept-forever,
/// and a stage would leak timing metadata).
pub fn schedule_entry(
    policy: &SchedulePolicy,
    entry: &crate::model::Entry,
    now_unix: i64,
) -> Result<EntrySchedule, String> {
    if entry.is_sensitive() {
        return Err("sensitive entry refused".into());
    }
    let policy = policy.clone().validated()?;
    Ok(schedule_entry_inner(&policy, entry, now_unix))
}

fn schedule_entry_inner(
    policy: &SchedulePolicy,
    entry: &crate::model::Entry,
    now_unix: i64,
) -> EntrySchedule {
    if entry.pinned && policy.pinned_exempt {
        return EntrySchedule {
            id: entry.id,
            stage: Stage::PinnedExempt,
            eligible_unix: None,
            prunable_unix: None,
            bytes: entry.text.len(),
        };
    }
    let Some(ttl) = policy.ttl_for(entry.kind, entry.source) else {
        return EntrySchedule {
            id: entry.id,
            stage: Stage::Fresh,
            eligible_unix: None,
            prunable_unix: None,
            bytes: entry.text.len(),
        };
    };
    // Future-dated entries (clock skew) are fresh until
    // their creation + TTL, never instantly prunable.
    let eligible = entry.created_unix.saturating_add(ttl.max(0));
    let prunable_raw = eligible.saturating_add(policy.grace_secs.max(0));
    let prunable = defer_out_of_quiet(policy, prunable_raw);
    let stage = if now_unix >= prunable {
        Stage::Prunable
    } else if now_unix >= eligible {
        Stage::Grace
    } else {
        Stage::Fresh
    };
    EntrySchedule {
        id: entry.id,
        stage,
        eligible_unix: Some(eligible),
        prunable_unix: Some(prunable),
        bytes: entry.text.len(),
    }
}

/// One day of the projection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayBucket {
    /// Day start (unix, UTC) of this bucket.
    pub day_start_unix: i64,
    pub becoming_prunable: usize,
    pub bytes: usize,
    pub ids: Vec<u64>,
}

/// A full schedule report over a history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduleReport {
    pub scanned: usize,
    pub fresh: usize,
    pub grace: usize,
    pub prunable: usize,
    pub pinned_exempt: usize,
    pub prunable_bytes: usize,
    pub grace_bytes: usize,
    /// Ids prunable right now (capped).
    pub prunable_ids: Vec<u64>,
    /// Ids in grace right now (capped).
    pub grace_ids: Vec<u64>,
    /// Next instant at which anything becomes prunable.
    pub next_prune_unix: Option<i64>,
    /// Day buckets starting today (UTC) for the horizon.
    pub projection: Vec<DayBucket>,
    /// Pinned entries due a review (ids, capped).
    pub pin_review_ids: Vec<u64>,
    pub truncated: bool,
}

impl ScheduleReport {
    pub fn summary(&self) -> String {
        format!(
            "{} scanned: {} fresh, {} in grace, {} prunable ({} bytes), {} pinned-exempt, {} pin review(s) due{}",
            self.scanned,
            self.fresh,
            self.grace,
            self.prunable,
            self.prunable_bytes,
            self.pinned_exempt,
            self.pin_review_ids.len(),
            match self.next_prune_unix {
                Some(at) => format!(", next prune at {at}"),
                None => String::new(),
            }
        )
    }
}

/// Build the schedule report. Sensitive entries are
/// excluded and not counted.
pub fn schedule_report(
    history: &History,
    policy: &SchedulePolicy,
    now_unix: i64,
    projection_days: usize,
) -> Result<ScheduleReport, String> {
    let policy = policy.clone().validated()?;
    if !(1..=MAX_PROJECTION_DAYS).contains(&projection_days) {
        return Err(format!(
            "projection days must be within 1..={MAX_PROJECTION_DAYS}"
        ));
    }
    let days = projection_days;
    let today_start = now_unix - now_unix.rem_euclid(DAY_SECS);
    let mut report = ScheduleReport {
        projection: (0..days)
            .map(|d| DayBucket {
                day_start_unix: today_start.saturating_add(d as i64 * DAY_SECS),
                ..DayBucket::default()
            })
            .collect(),
        ..ScheduleReport::default()
    };
    for entry in history.entries.iter().take(MAX_SCHEDULE_ENTRIES) {
        if entry.is_sensitive() {
            continue;
        }
        report.scanned += 1;
        let facts = schedule_entry_inner(&policy, entry, now_unix);
        match facts.stage {
            Stage::Fresh => report.fresh += 1,
            Stage::Grace => {
                report.grace += 1;
                report.grace_bytes = report.grace_bytes.saturating_add(facts.bytes);
                if report.grace_ids.len() < MAX_LISTED_IDS {
                    report.grace_ids.push(entry.id);
                }
            }
            Stage::Prunable => {
                report.prunable += 1;
                report.prunable_bytes = report.prunable_bytes.saturating_add(facts.bytes);
                if report.prunable_ids.len() < MAX_LISTED_IDS {
                    report.prunable_ids.push(entry.id);
                }
            }
            Stage::PinnedExempt => report.pinned_exempt += 1,
        }
        if let Some(prunable) = facts.prunable_unix {
            if prunable > now_unix {
                report.next_prune_unix = Some(match report.next_prune_unix {
                    Some(current) => current.min(prunable),
                    None => prunable,
                });
            }
            // Projection bucket by prunable day.
            let offset = prunable.saturating_sub(today_start);
            if offset >= 0 {
                let bucket = (offset / DAY_SECS) as usize;
                if bucket < report.projection.len() {
                    let day = &mut report.projection[bucket];
                    day.becoming_prunable += 1;
                    day.bytes = day.bytes.saturating_add(facts.bytes);
                    if day.ids.len() < MAX_LISTED_IDS {
                        day.ids.push(entry.id);
                    }
                }
            }
        }
        // Pin review: pinned, non-sensitive, older than
        // the review age (regardless of exemption).
        if entry.pinned {
            if let Some(review_age) = policy.pin_review_age_secs {
                if now_unix.saturating_sub(entry.created_unix) >= review_age.max(0)
                    && report.pin_review_ids.len() < MAX_LISTED_IDS
                {
                    report.pin_review_ids.push(entry.id);
                }
            }
        }
    }
    if history.entries.len() > MAX_SCHEDULE_ENTRIES {
        report.truncated = true;
    }
    Ok(report)
}

/// Side-by-side outcome of two policies at a horizon:
/// what each retains of today's non-sensitive history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyOutcome {
    pub retained_entries: usize,
    pub retained_bytes: usize,
    pub pruned_entries: usize,
    pub pruned_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleComparison {
    pub horizon_unix: i64,
    pub a: PolicyOutcome,
    pub b: PolicyOutcome,
    /// Entries pruned under A but retained under B.
    pub only_a_prunes: usize,
    /// Entries pruned under B but retained under A.
    pub only_b_prunes: usize,
}

fn outcome_at(
    history: &History,
    policy: &SchedulePolicy,
    horizon_unix: i64,
) -> (PolicyOutcome, Vec<u64>) {
    let mut outcome = PolicyOutcome {
        retained_entries: 0,
        retained_bytes: 0,
        pruned_entries: 0,
        pruned_bytes: 0,
    };
    let mut pruned_ids = Vec::new();
    for entry in history.entries.iter().take(MAX_SCHEDULE_ENTRIES) {
        if entry.is_sensitive() {
            continue;
        }
        let facts = schedule_entry_inner(policy, entry, horizon_unix);
        if facts.stage == Stage::Prunable {
            outcome.pruned_entries += 1;
            outcome.pruned_bytes = outcome.pruned_bytes.saturating_add(facts.bytes);
            pruned_ids.push(entry.id);
        } else {
            outcome.retained_entries += 1;
            outcome.retained_bytes = outcome.retained_bytes.saturating_add(facts.bytes);
        }
    }
    (outcome, pruned_ids)
}

/// Compare two policies at `now + horizon_days`.
pub fn compare_schedules(
    history: &History,
    a: &SchedulePolicy,
    b: &SchedulePolicy,
    now_unix: i64,
    horizon_days: usize,
) -> Result<ScheduleComparison, String> {
    // No truncation channel in the result: an over-cap
    // history refuses whole instead of comparing a
    // silent prefix.
    if history.entries.len() > MAX_SCHEDULE_ENTRIES {
        return Err(format!(
            "history holds {} entries; the limit is {MAX_SCHEDULE_ENTRIES}",
            history.entries.len()
        ));
    }
    let a = a.clone().validated()?;
    let b = b.clone().validated()?;
    if horizon_days > MAX_PROJECTION_DAYS {
        return Err(format!(
            "horizon days must be within 0..={MAX_PROJECTION_DAYS}"
        ));
    }
    let horizon = now_unix.saturating_add(horizon_days as i64 * DAY_SECS);
    let (outcome_a, pruned_a) = outcome_at(history, &a, horizon);
    let (outcome_b, pruned_b) = outcome_at(history, &b, horizon);
    let only_a = pruned_a.iter().filter(|id| !pruned_b.contains(id)).count();
    let only_b = pruned_b.iter().filter(|id| !pruned_a.contains(id)).count();
    Ok(ScheduleComparison {
        horizon_unix: horizon,
        a: outcome_a,
        b: outcome_b,
        only_a_prunes: only_a,
        only_b_prunes: only_b,
    })
}

/// Next `count` prune instants strictly after `now`
/// (distinct, ascending), for scheduling a timer.
pub fn next_prune_instants(
    history: &History,
    policy: &SchedulePolicy,
    now_unix: i64,
    count: usize,
) -> Result<Vec<i64>, String> {
    if history.entries.len() > MAX_SCHEDULE_ENTRIES {
        return Err(format!(
            "history holds {} entries; the limit is {MAX_SCHEDULE_ENTRIES}",
            history.entries.len()
        ));
    }
    let policy = policy.clone().validated()?;
    if !(1..=64).contains(&count) {
        return Err("prune instant count must be within 1..=64".into());
    }
    let mut instants: Vec<i64> = Vec::new();
    for entry in history.entries.iter().take(MAX_SCHEDULE_ENTRIES) {
        if entry.is_sensitive() {
            continue;
        }
        if let Some(prunable) = schedule_entry_inner(&policy, entry, now_unix).prunable_unix {
            if prunable > now_unix {
                instants.push(prunable);
            }
        }
    }
    instants.sort_unstable();
    instants.dedup();
    instants.truncate(count);
    Ok(instants)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    fn entry(id: u64, kind: EntryKind, created: i64, pinned: bool, sensitive: bool) -> Entry {
        Entry {
            id,
            text: format!("entry {id}"),
            kind,
            pinned,
            created_unix: created,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(100);
        history.entries = entries;
        history
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn stages_follow_ttl_and_grace() {
        let policy = SchedulePolicy {
            default_ttl_secs: Some(10 * DAY_SECS),
            grace_secs: 2 * DAY_SECS,
            quiet: None,
            ..SchedulePolicy::default()
        };
        let fresh = entry(1, EntryKind::Text, NOW - DAY_SECS, false, false);
        let grace = entry(2, EntryKind::Text, NOW - 11 * DAY_SECS, false, false);
        let prunable = entry(3, EntryKind::Text, NOW - 13 * DAY_SECS, false, false);
        assert_eq!(
            schedule_entry(&policy, &fresh, NOW).unwrap().stage,
            Stage::Fresh
        );
        assert_eq!(
            schedule_entry(&policy, &grace, NOW).unwrap().stage,
            Stage::Grace
        );
        assert_eq!(
            schedule_entry(&policy, &prunable, NOW).unwrap().stage,
            Stage::Prunable
        );
    }

    #[test]
    fn per_kind_rules_override_default() {
        let policy = SchedulePolicy::preset("code-longer").unwrap();
        assert_eq!(
            policy.ttl_for(EntryKind::Code, Source::Manual),
            Some(90 * DAY_SECS)
        );
        assert_eq!(
            policy.ttl_for(EntryKind::Number, Source::Manual),
            Some(DAY_SECS)
        );
        assert_eq!(
            policy.ttl_for(EntryKind::Text, Source::Manual),
            Some(30 * DAY_SECS)
        );
        assert!(SchedulePolicy::preset("bogus").is_none());
    }

    #[test]
    fn quiet_hours_defer_pruning() {
        // Quiet 23:00-07:00 UTC.
        let policy = SchedulePolicy::default();
        // 2027-01-15T03:00:00Z-ish: construct from a known
        // midnight. NOW's day start:
        let day_start = NOW - NOW.rem_euclid(DAY_SECS);
        let three_am = day_start + 3 * 3600;
        assert!(in_quiet_hours(&policy, three_am));
        assert_eq!(defer_out_of_quiet(&policy, three_am), day_start + 7 * 3600);
        let noon = day_start + 12 * 3600;
        assert!(!in_quiet_hours(&policy, noon));
        assert_eq!(defer_out_of_quiet(&policy, noon), noon);
        let late = day_start + 23 * 3600 + 1800;
        assert_eq!(
            defer_out_of_quiet(&policy, late),
            day_start + DAY_SECS + 7 * 3600
        );
    }

    #[test]
    fn report_counts_projection_and_pin_review() {
        let policy = SchedulePolicy {
            default_ttl_secs: Some(10 * DAY_SECS),
            grace_secs: 0,
            quiet: None,
            pin_review_age_secs: Some(30 * DAY_SECS),
            ..SchedulePolicy::default()
        };
        let history = history(vec![
            entry(1, EntryKind::Text, NOW - DAY_SECS, false, false), // fresh
            entry(2, EntryKind::Text, NOW - 20 * DAY_SECS, false, false), // prunable
            entry(3, EntryKind::Text, NOW - 40 * DAY_SECS, true, false), // pinned + review
            entry(4, EntryKind::Text, NOW - 9 * DAY_SECS, false, false), // prunable tomorrow
        ]);
        let report = schedule_report(&history, &policy, NOW, 7).unwrap();
        assert_eq!(report.scanned, 4);
        assert_eq!(report.fresh, 2);
        assert_eq!(report.prunable, 1);
        assert_eq!(report.pinned_exempt, 1);
        assert_eq!(report.pin_review_ids, vec![3]);
        assert_eq!(report.projection.len(), 7);
        let projected: usize = report.projection.iter().map(|d| d.becoming_prunable).sum();
        assert_eq!(projected, 1); // entry 4 within the week
        assert!(report.next_prune_unix.is_some());
        assert!(report.summary().contains("1 prunable"));
    }

    #[test]
    fn comparison_shows_policy_difference() {
        let history = history(vec![
            entry(1, EntryKind::Text, NOW - 20 * DAY_SECS, false, false),
            entry(2, EntryKind::Text, NOW - DAY_SECS, false, false),
        ]);
        let short = SchedulePolicy::preset("short").unwrap();
        let long = SchedulePolicy::preset("long").unwrap();
        let comparison = compare_schedules(&history, &short, &long, NOW, 0).unwrap();
        assert_eq!(comparison.a.pruned_entries, 1);
        assert_eq!(comparison.b.pruned_entries, 0);
        assert_eq!(comparison.only_a_prunes, 1);
        assert_eq!(comparison.only_b_prunes, 0);
    }

    #[test]
    fn sensitive_entries_excluded_and_refused() {
        let policy = SchedulePolicy::default();
        let mut secret = entry(9, EntryKind::Text, NOW - 100 * DAY_SECS, false, false);
        secret.text = "password: hunter2secret".into();
        assert!(schedule_entry(&policy, &secret, NOW).is_err());
        let flagged = entry(10, EntryKind::Text, NOW - 100 * DAY_SECS, true, true);
        let history = history(vec![
            entry(1, EntryKind::Text, NOW, false, false),
            secret,
            flagged,
        ]);
        let report = schedule_report(&history, &policy, NOW, 7).unwrap();
        assert_eq!(report.scanned, 1);
        assert_eq!(report.prunable, 0);
        assert!(report.pin_review_ids.is_empty());
        let instants = next_prune_instants(&history, &policy, NOW, 5).unwrap();
        assert_eq!(instants.len(), 1); // only the visible entry
    }

    #[test]
    fn validation_and_extreme_timestamps() {
        let bad = SchedulePolicy {
            default_ttl_secs: Some(-1),
            ..SchedulePolicy::default()
        };
        assert!(bad.validated().is_err());
        let bad_quiet = SchedulePolicy {
            quiet: Some((25 * 60, 60)),
            ..SchedulePolicy::default()
        };
        assert!(bad_quiet.validated().is_err());
        // Extreme creation times do not overflow.
        let policy = SchedulePolicy::default();
        let ancient = entry(1, EntryKind::Text, i64::MIN + 5, false, false);
        let _ = schedule_entry(&policy, &ancient, NOW).unwrap();
        let future = entry(2, EntryKind::Text, i64::MAX - 5, false, false);
        assert_eq!(
            schedule_entry(&policy, &future, NOW).unwrap().stage,
            Stage::Fresh
        );
    }
}
