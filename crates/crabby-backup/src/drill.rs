//! Restore-drill (recovery rehearsal) planner (Leap-14).
//!
//! The neighbouring planners each answer one question:
//! [`crate::coverage`] says how much work a disaster would
//! lose (RPO/RTO), [`crate::verify_plan`] says what to re-hash
//! and quarantine, [`crate::retention`] says what may be
//! pruned, and [`crate::timeline`] answers file-history
//! questions. None of them answers the operational question
//! that decides whether any of that matters in practice:
//! *"when did we last prove a restore actually works, which
//! restore point should the next rehearsal use, and what
//! exactly must it check to count as proof?"* A backup that
//! has never been restored is a hope; this module is the
//! pure planner for turning it into evidence on a cadence.
//!
//! * **Due assessment** — from the last *successful* drill
//!   across all points and the policy interval: never drilled,
//!   due, overdue by an exact amount, or not due until an
//!   exact time. A failed most-recent drill makes the next
//!   drill due immediately (a failure is not a rehearsal).
//! * **Point selection with rotation** — eligible points are
//!   ranked deterministically: never-drilled points first,
//!   then the location class whose most recent drill is
//!   oldest (so local / removable / offsite copies all get
//!   rehearsed instead of the convenient local one every
//!   time), then least-recently drilled, then oldest point
//!   inside the age window. Verification-failed and
//!   future-dated points are never selected; unknown
//!   verification is selectable but named, and a policy may
//!   require a verified point (fail-closed when none exists).
//! * **Drill script** — the ordered checklist a host runs:
//!   isolate scratch space, verify the manifest, restore,
//!   spot-check a bounded deterministic sample count, measure
//!   against the RTO budget, record the outcome, clean up.
//!   Scratch-space and duration budgets are checked in the
//!   plan, before anything is copied.
//! * **Outcome assessment** — [`assess_drill_outcome`] judges
//!   a finished drill fail-closed: any checksum mismatch or
//!   missing file fails it, missing measurements make it
//!   inconclusive (never a pass), and only a complete,
//!   measured, mismatch-free restore counts as proof and
//!   resets the cadence clock.
//!
//! Everything is a pure function over caller-supplied
//! metadata: no filesystem, no clock, no network, and it
//! restores, copies and deletes nothing. Executing a drill
//! stays with the existing restore path behind its own
//! grants; this module only decides, scripts and judges.
//!
//! Leap-15 persistence + wiring: assessed outcomes are
//! recorded per job in `drill-history.log` inside the job
//! folder ([`append_drill_record`] / [`load_drill_history`],
//! symlink-refusing append like `history.log`, bounded tail
//! read, malformed lines skipped never fatal), and
//! [`drill_points_for_job`] folds that history into the
//! points the planner sees, so the agent verb and the
//! `--drill-plan` / `--drill-record` CLI report real cadence
//! instead of honestly-never-drilled. The log is unsigned
//! local evidence (same trust as `history.log`): it proves
//! what this machine recorded, not who ran the drill.
//!
//! Hostile-input posture matches the sibling planners: point
//! count and id length are capped, duplicate ids merge
//! keep-worst (a duplicate claiming verified-good or a
//! passed drill never upgrades a failed twin) with an
//! anomaly finding, future-dated points are excluded and
//! named, empty/control-character ids are excluded and
//! named, byte sums saturate, policy numbers are
//! range-validated, and the policy text codec refuses
//! unknown/duplicate keys and oversized input.

use std::collections::BTreeMap;

use crate::coverage::{FindingSeverity, LocationClass};

/// Most restore points one drill plan will consider.
pub const MAX_DRILL_POINTS: usize = 100_000;
/// Longest policy text [`DrillPolicy::from_text`] will parse.
pub const MAX_DRILL_POLICY_TEXT_BYTES: usize = 4_096;
const MAX_ID_CHARS: usize = 128;
const DAY: u64 = 86_400;

/// How often drills must succeed, and what a drill must
/// respect. All numbers are range-validated by
/// [`DrillPolicy::validate`]; a plan is never built on an
/// out-of-range policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillPolicy {
    /// Days between successful drills before the next is due.
    pub interval_days: u32,
    /// Points older than this are not selected while a
    /// younger eligible point exists (rehearsing only ancient
    /// points proves little about today's restore path).
    pub max_point_age_days: u32,
    /// Files the spot-check step must sample (bounded by the
    /// point's file count; 0 = full-restore comparison only).
    pub sample_files: u32,
    /// Refuse to select a point whose verification is not
    /// known-good. Fail-closed: no verified point, no drill.
    pub require_verified: bool,
    /// Rotate across location classes (see module docs).
    /// Off = purely least-recently-drilled order.
    pub rotate_locations: bool,
    /// Scratch bytes the host can offer the drill, if known.
    /// `None` = unknown, reported as such, never assumed.
    pub scratch_bytes_available: Option<u64>,
    /// Restore rate for the duration estimate, if known.
    pub restore_rate_bytes_per_sec: Option<u64>,
    /// Duration budget for one drill, if set.
    pub max_drill_secs: Option<u64>,
}

impl Default for DrillPolicy {
    fn default() -> Self {
        Self {
            interval_days: 30,
            max_point_age_days: 90,
            sample_files: 25,
            require_verified: false,
            rotate_locations: true,
            scratch_bytes_available: None,
            restore_rate_bytes_per_sec: None,
            max_drill_secs: None,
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

impl DrillPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.interval_days == 0 || self.interval_days > 3_650 {
            return Err(format!(
                "interval_days {} outside 1..=3650",
                self.interval_days
            ));
        }
        if self.max_point_age_days == 0 || self.max_point_age_days > 36_500 {
            return Err(format!(
                "max_point_age_days {} outside 1..=36500",
                self.max_point_age_days
            ));
        }
        if self.sample_files > 100_000 {
            return Err(format!("sample_files {} over 100000", self.sample_files));
        }
        if self.restore_rate_bytes_per_sec == Some(0) {
            return Err("restore_rate_bytes_per_sec must be positive".into());
        }
        if self.max_drill_secs == Some(0) {
            return Err("max_drill_secs must be positive".into());
        }
        Ok(())
    }

    /// Strict `key=value` lines; unknown/duplicate keys and
    /// oversized input are refused, never guessed at.
    pub fn from_text(text: &str) -> Result<Self, String> {
        if text.len() > MAX_DRILL_POLICY_TEXT_BYTES {
            return Err(format!(
                "drill policy text over {MAX_DRILL_POLICY_TEXT_BYTES} bytes"
            ));
        }
        let mut policy = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Exact `key=value` only (proof130): writers emit
            // no padding, and trim-repair would let a spliced
            // line carry a second spelling past a reader that
            // compares text. A single CRLF is line ending, not
            // padding; doubled CR stays in the line and fails.
            if line.trim() != line {
                return Err(format!("padded drill policy line {line:?}"));
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("bad drill policy line {line:?}"))?;
            if key.trim() != key || value.trim() != value {
                return Err(format!("padded drill policy line {line:?}"));
            }
            if seen.contains(&key) {
                return Err(format!("duplicate drill policy key {key:?}"));
            }
            seen.push(key);
            let num = |v: &str| -> Result<u64, String> {
                parse_policy_u64(v)
                    .ok_or(())
                    .map_err(|_| format!("drill policy {key} is not a number: {v:?}"))
            };
            let boolean = |v: &str| -> Result<bool, String> {
                match v {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    _ => Err(format!("drill policy {key} is not true/false: {v:?}")),
                }
            };
            match key {
                "interval_days" => {
                    policy.interval_days = u32::try_from(num(value)?)
                        .map_err(|_| "interval_days too large".to_string())?
                }
                "max_point_age_days" => {
                    policy.max_point_age_days = u32::try_from(num(value)?)
                        .map_err(|_| "max_point_age_days too large".to_string())?
                }
                "sample_files" => {
                    policy.sample_files = u32::try_from(num(value)?)
                        .map_err(|_| "sample_files too large".to_string())?
                }
                "require_verified" => policy.require_verified = boolean(value)?,
                "rotate_locations" => policy.rotate_locations = boolean(value)?,
                "scratch_bytes_available" => policy.scratch_bytes_available = Some(num(value)?),
                "restore_rate_bytes_per_sec" => {
                    policy.restore_rate_bytes_per_sec = Some(num(value)?)
                }
                "max_drill_secs" => policy.max_drill_secs = Some(num(value)?),
                other => return Err(format!("unknown drill policy key {other:?}")),
            }
        }
        if seen.is_empty() {
            // An empty/comment-only file is a truncated policy,
            // not a request for defaults.
            return Err("empty drill policy text".into());
        }
        policy.validate()?;
        Ok(policy)
    }

    pub fn to_text(&self) -> String {
        let mut out = format!(
            "interval_days={}\nmax_point_age_days={}\nsample_files={}\nrequire_verified={}\nrotate_locations={}\n",
            self.interval_days,
            self.max_point_age_days,
            self.sample_files,
            self.require_verified,
            self.rotate_locations
        );
        if let Some(v) = self.scratch_bytes_available {
            out.push_str(&format!("scratch_bytes_available={v}\n"));
        }
        if let Some(v) = self.restore_rate_bytes_per_sec {
            out.push_str(&format!("restore_rate_bytes_per_sec={v}\n"));
        }
        if let Some(v) = self.max_drill_secs {
            out.push_str(&format!("max_drill_secs={v}\n"));
        }
        out
    }
}

/// Caller-supplied facts about one restore point. Drill
/// history is per point: when this point was last rehearsed
/// and whether that rehearsal passed (`None` = never, or
/// outcome unknown — unknown never counts as proof).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillPoint {
    pub id: String,
    pub created_unix: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    /// `Some(true)` verified good, `Some(false)` verification
    /// failed (never selected), `None` unknown.
    pub verified: Option<bool>,
    pub location: LocationClass,
    pub last_drill_unix: Option<u64>,
    pub last_drill_ok: Option<bool>,
}

/// Where the cadence stands, independent of which point a
/// drill would use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillDue {
    /// No successful drill on record at all.
    NeverDrilled,
    /// The most recent drill failed; retry is due now.
    RetryAfterFailure {
        failed_unix: u64,
    },
    Due {
        since_unix: u64,
    },
    Overdue {
        since_unix: u64,
        overdue_secs: u64,
    },
    NotDue {
        next_due_unix: u64,
    },
}

impl DrillDue {
    pub fn is_due(self) -> bool {
        !matches!(self, DrillDue::NotDue { .. })
    }
    pub fn label(self) -> String {
        match self {
            DrillDue::NeverDrilled => "never drilled".into(),
            DrillDue::RetryAfterFailure { failed_unix } => {
                format!("retry due after failed drill at {failed_unix}")
            }
            DrillDue::Due { since_unix } => format!("due since {since_unix}"),
            DrillDue::Overdue {
                since_unix,
                overdue_secs,
            } => format!("overdue by {overdue_secs}s (due since {since_unix})"),
            DrillDue::NotDue { next_due_unix } => format!("not due until {next_due_unix}"),
        }
    }
}

/// One step of the drill script, in execution order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillStepKind {
    IsolateScratch,
    VerifyManifest,
    RestoreToScratch,
    SpotCheckSample,
    MeasureDuration,
    RecordOutcome,
    CleanupScratch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillStep {
    pub kind: DrillStepKind,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrillFinding {
    NoEligiblePoint,
    NoVerifiedPoint,
    OnlyStalePoints {
        newest_age_secs: u64,
    },
    SelectedUnverified {
        id: String,
    },
    SelectedUnknownLocation {
        id: String,
    },
    NeverDrilled,
    LastDrillFailed {
        id: String,
        failed_unix: u64,
    },
    LocationNeverDrilled {
        location: LocationClass,
    },
    ScratchUnknown,
    ScratchInsufficient {
        needed: u64,
        available: u64,
    },
    DurationUnknown,
    DurationOverBudget {
        estimated_secs: u64,
        budget_secs: u64,
    },
    FuturePointExcluded {
        id: String,
    },
    InvalidPointExcluded {
        id: String,
    },
    VerificationFailedExcluded {
        id: String,
    },
    DuplicatePointMerged {
        id: String,
    },
    DrillHistoryInFuture {
        id: String,
    },
}

impl DrillFinding {
    pub fn severity(&self) -> FindingSeverity {
        match self {
            DrillFinding::NoEligiblePoint
            | DrillFinding::NoVerifiedPoint
            | DrillFinding::ScratchInsufficient { .. } => FindingSeverity::Critical,
            DrillFinding::OnlyStalePoints { .. }
            | DrillFinding::NeverDrilled
            | DrillFinding::LastDrillFailed { .. }
            | DrillFinding::DurationOverBudget { .. } => FindingSeverity::Warning,
            _ => FindingSeverity::Info,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            DrillFinding::NoEligiblePoint => "no eligible restore point to drill".into(),
            DrillFinding::NoVerifiedPoint => {
                "policy requires a verified point and none exists".into()
            }
            DrillFinding::OnlyStalePoints { newest_age_secs } => format!(
                "every eligible point is older than the age window (newest age {newest_age_secs}s)"
            ),
            DrillFinding::SelectedUnverified { id } => {
                format!("selected point {id} is not known-verified")
            }
            DrillFinding::SelectedUnknownLocation { id } => {
                format!("selected point {id} has unknown location class")
            }
            DrillFinding::NeverDrilled => "no successful restore drill on record".into(),
            DrillFinding::LastDrillFailed { id, failed_unix } => {
                format!("most recent drill (point {id} at {failed_unix}) failed")
            }
            DrillFinding::LocationNeverDrilled { location } => {
                format!("no {} point has ever been drilled", location.name())
            }
            DrillFinding::ScratchUnknown => {
                "scratch space unknown; host must confirm before running".into()
            }
            DrillFinding::ScratchInsufficient { needed, available } => format!(
                "scratch space {available} bytes is below the {needed} bytes this drill needs"
            ),
            DrillFinding::DurationUnknown => {
                "no restore rate supplied; duration not estimated".into()
            }
            DrillFinding::DurationOverBudget {
                estimated_secs,
                budget_secs,
            } => format!(
                "estimated drill duration {estimated_secs}s exceeds the {budget_secs}s budget"
            ),
            DrillFinding::FuturePointExcluded { id } => {
                format!("future-dated point {id} excluded (clock skew)")
            }
            DrillFinding::InvalidPointExcluded { id } => {
                format!("point with invalid id {id:?} excluded")
            }
            DrillFinding::VerificationFailedExcluded { id } => {
                format!("verification-failed point {id} never selected")
            }
            DrillFinding::DuplicatePointMerged { id } => {
                format!("duplicate point id {id} merged keep-worst")
            }
            DrillFinding::DrillHistoryInFuture { id } => {
                format!("point {id} claims a drill in the future; history ignored")
            }
        }
    }
}

/// The plan verdict: may a drill run, and is one owed?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillVerdict {
    /// Due/overdue/never and a point is selected: run it.
    RunNow,
    /// Not due yet; the selection is a preview only.
    NotDue,
    /// Due, but no point may be selected (or scratch is
    /// provably insufficient): fix the blocker first.
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillPlan {
    pub verdict: DrillVerdict,
    pub due: DrillDue,
    /// Selected point id, when one may be drilled.
    pub selected_id: Option<String>,
    /// Why this point, in ranking order (human-readable).
    pub selection_reasons: Vec<String>,
    pub steps: Vec<DrillStep>,
    /// Scratch bytes the drill needs (logical bytes + 5%
    /// headroom, saturating).
    pub scratch_needed_bytes: u64,
    pub estimated_secs: Option<u64>,
    /// Files the spot-check step samples.
    pub sample_files: u64,
    pub eligible_points: usize,
    pub last_successful_drill_unix: Option<u64>,
    pub next_due_unix: Option<u64>,
    pub findings: Vec<DrillFinding>,
}

impl DrillPlan {
    pub fn summary(&self) -> String {
        format!(
            "drill {:?}: {}; selected {}; {} eligible point(s), {} finding(s)",
            self.verdict,
            self.due.label(),
            self.selected_id.as_deref().unwrap_or("none"),
            self.eligible_points,
            self.findings.len()
        )
    }
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for reason in &self.selection_reasons {
            lines.push(format!("selected because: {reason}"));
        }
        for (i, step) in self.steps.iter().enumerate() {
            lines.push(format!("step {}: {}", i + 1, step.detail));
        }
        for finding in &self.findings {
            lines.push(format!("[{:?}] {}", finding.severity(), finding.describe()));
        }
        lines
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && !id.chars().any(|c| c.is_control())
        && !crate::has_invisible_format(id)
}

/// Merge duplicate ids keep-worst: verification failure and
/// drill failure win, the older creation time wins, and the
/// larger byte/file counts win (a drill must plan for the
/// worst claim about its scratch needs).
fn merge_worst(into: &mut DrillPoint, other: DrillPoint) {
    into.created_unix = into.created_unix.min(other.created_unix);
    into.logical_bytes = into.logical_bytes.max(other.logical_bytes);
    into.file_count = into.file_count.max(other.file_count);
    into.verified = match (into.verified, other.verified) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    };
    // Keep the most recent drill claim, but a failure at the
    // same-or-later time wins over a pass.
    match (into.last_drill_unix, other.last_drill_unix) {
        (None, Some(_)) => {
            into.last_drill_unix = other.last_drill_unix;
            into.last_drill_ok = other.last_drill_ok;
        }
        (Some(a), Some(b)) if b > a => {
            into.last_drill_unix = other.last_drill_unix;
            into.last_drill_ok = other.last_drill_ok;
        }
        (Some(a), Some(b)) if a == b && other.last_drill_ok == Some(false) => {
            into.last_drill_ok = Some(false);
        }
        _ => {}
    }
    if into.location == LocationClass::Unknown {
        into.location = other.location;
    }
}

/// Build the drill plan for one job's restore points.
pub fn plan_drill(
    points: &[DrillPoint],
    policy: &DrillPolicy,
    now_unix: u64,
) -> Result<DrillPlan, String> {
    policy.validate()?;
    if points.len() > MAX_DRILL_POINTS {
        return Err(format!(
            "{} restore points over the {MAX_DRILL_POINTS} drill-plan cap",
            points.len()
        ));
    }
    let mut findings: Vec<DrillFinding> = Vec::new();
    let mut by_id: BTreeMap<String, DrillPoint> = BTreeMap::new();
    for point in points {
        if !valid_id(&point.id) {
            findings.push(DrillFinding::InvalidPointExcluded {
                id: point.id.chars().take(32).collect(),
            });
            continue;
        }
        match by_id.get_mut(&point.id) {
            Some(existing) => {
                findings.push(DrillFinding::DuplicatePointMerged {
                    id: point.id.clone(),
                });
                merge_worst(existing, point.clone());
            }
            None => {
                by_id.insert(point.id.clone(), point.clone());
            }
        }
    }

    // Cadence facts come from every identifiable point, even
    // ones no longer eligible: a past successful drill is
    // still proof of when rehearsal last happened. Future
    // drill claims are ignored (clock skew cannot fake proof).
    let mut last_success: Option<u64> = None;
    let mut last_attempt: Option<(u64, bool, String)> = None;
    for point in by_id.values() {
        if let Some(at) = point.last_drill_unix {
            if at > now_unix {
                findings.push(DrillFinding::DrillHistoryInFuture {
                    id: point.id.clone(),
                });
                continue;
            }
            if point.last_drill_ok == Some(true) {
                last_success = Some(last_success.map_or(at, |s: u64| s.max(at)));
            }
            if let Some(ok) = point.last_drill_ok {
                let newer = last_attempt.as_ref().map_or(true, |(t, _, _)| at >= *t);
                if newer {
                    last_attempt = Some((at, ok, point.id.clone()));
                }
            }
        }
    }
    let interval_secs = u64::from(policy.interval_days).saturating_mul(DAY);
    let (due, next_due_unix) = match last_success {
        None => {
            findings.push(DrillFinding::NeverDrilled);
            (DrillDue::NeverDrilled, None)
        }
        Some(last) => {
            let next = last.saturating_add(interval_secs);
            if now_unix < next {
                (
                    DrillDue::NotDue {
                        next_due_unix: next,
                    },
                    Some(next),
                )
            } else if now_unix == next {
                (DrillDue::Due { since_unix: next }, Some(next))
            } else {
                (
                    DrillDue::Overdue {
                        since_unix: next,
                        overdue_secs: now_unix - next,
                    },
                    Some(next),
                )
            }
        }
    };
    let due = match (&last_attempt, due) {
        (Some((at, false, id)), _) => {
            findings.push(DrillFinding::LastDrillFailed {
                id: id.clone(),
                failed_unix: *at,
            });
            // A failure after the last success (or with no
            // success) is due now; a failure older than the
            // last success is history, not a retry trigger.
            if last_success.map_or(true, |s| *at > s) {
                DrillDue::RetryAfterFailure { failed_unix: *at }
            } else {
                due
            }
        }
        _ => due,
    };

    // Eligibility: never future, never verification-failed.
    let mut eligible: Vec<&DrillPoint> = Vec::new();
    for point in by_id.values() {
        if point.created_unix > now_unix {
            findings.push(DrillFinding::FuturePointExcluded {
                id: point.id.clone(),
            });
        } else if point.verified == Some(false) {
            findings.push(DrillFinding::VerificationFailedExcluded {
                id: point.id.clone(),
            });
        } else {
            eligible.push(point);
        }
    }
    let eligible_points = eligible.len();

    // Location rotation facts: most recent drill per class.
    let mut location_last_drill: BTreeMap<&'static str, Option<u64>> = BTreeMap::new();
    for point in &eligible {
        let entry = location_last_drill
            .entry(point.location.name())
            .or_insert(None);
        if let Some(at) = point.last_drill_unix.filter(|at| *at <= now_unix) {
            *entry = Some(entry.map_or(at, |e: u64| e.max(at)));
        }
    }
    for (name, last) in &location_last_drill {
        if last.is_none() {
            let location = eligible
                .iter()
                .find(|p| p.location.name() == *name)
                .map(|p| p.location)
                .unwrap_or(LocationClass::Unknown);
            findings.push(DrillFinding::LocationNeverDrilled { location });
        }
    }

    let max_age_secs = u64::from(policy.max_point_age_days).saturating_mul(DAY);
    let in_window: Vec<&DrillPoint> = eligible
        .iter()
        .copied()
        .filter(|p| now_unix - p.created_unix <= max_age_secs)
        .collect();
    let pool: Vec<&DrillPoint> = if in_window.is_empty() {
        if let Some(newest) = eligible.iter().map(|p| p.created_unix).max() {
            findings.push(DrillFinding::OnlyStalePoints {
                newest_age_secs: now_unix - newest,
            });
        }
        eligible.clone()
    } else {
        in_window
    };

    let verified_pool: Vec<&DrillPoint> = pool
        .iter()
        .copied()
        .filter(|p| p.verified == Some(true))
        .collect();
    let pool: Vec<&DrillPoint> = if policy.require_verified {
        if verified_pool.is_empty() && !pool.is_empty() {
            findings.push(DrillFinding::NoVerifiedPoint);
        }
        verified_pool
    } else {
        pool
    };

    // Deterministic ranking, best first (see module docs).
    let rank = |p: &DrillPoint| {
        let drilled = p
            .last_drill_unix
            .filter(|at| *at <= now_unix && p.last_drill_ok.is_some());
        let never = u8::from(drilled.is_some());
        let location_rank = if policy.rotate_locations {
            location_last_drill
                .get(p.location.name())
                .copied()
                .flatten()
                .unwrap_or(0)
        } else {
            0
        };
        (
            never,
            location_rank,
            drilled.unwrap_or(0),
            p.created_unix,
            p.id.clone(),
        )
    };
    let selected = pool.iter().copied().min_by_key(|p| rank(p));

    let mut selection_reasons: Vec<String> = Vec::new();
    let mut steps: Vec<DrillStep> = Vec::new();
    let mut scratch_needed_bytes = 0u64;
    let mut estimated_secs = None;
    let mut sample_files = 0u64;
    let mut blocked = false;

    match selected {
        None => {
            findings.push(DrillFinding::NoEligiblePoint);
            blocked = true;
        }
        Some(point) => {
            if point.last_drill_unix.is_none() || point.last_drill_ok.is_none() {
                selection_reasons.push("this point has never been drilled".into());
            } else {
                selection_reasons.push(format!(
                    "least recently drilled eligible point (last at {})",
                    point.last_drill_unix.unwrap_or(0)
                ));
            }
            if policy.rotate_locations {
                selection_reasons.push(format!(
                    "{} location class is next in rotation",
                    point.location.name()
                ));
            }
            if point.verified != Some(true) {
                findings.push(DrillFinding::SelectedUnverified {
                    id: point.id.clone(),
                });
            }
            if point.location == LocationClass::Unknown {
                findings.push(DrillFinding::SelectedUnknownLocation {
                    id: point.id.clone(),
                });
            }
            scratch_needed_bytes = point.logical_bytes.saturating_add(point.logical_bytes / 20);
            match policy.scratch_bytes_available {
                None => findings.push(DrillFinding::ScratchUnknown),
                Some(available) if available < scratch_needed_bytes => {
                    findings.push(DrillFinding::ScratchInsufficient {
                        needed: scratch_needed_bytes,
                        available,
                    });
                    blocked = true;
                }
                Some(_) => {}
            }
            match policy.restore_rate_bytes_per_sec {
                None => findings.push(DrillFinding::DurationUnknown),
                Some(rate) => {
                    let secs = point.logical_bytes.div_ceil(rate);
                    estimated_secs = Some(secs);
                    if let Some(budget) = policy.max_drill_secs {
                        if secs > budget {
                            findings.push(DrillFinding::DurationOverBudget {
                                estimated_secs: secs,
                                budget_secs: budget,
                            });
                        }
                    }
                }
            }
            sample_files = u64::from(policy.sample_files).min(point.file_count);
            steps = vec![
                DrillStep {
                    kind: DrillStepKind::IsolateScratch,
                    detail: format!(
                        "prepare isolated scratch space of at least {scratch_needed_bytes} bytes (never restore over live data)"
                    ),
                },
                DrillStep {
                    kind: DrillStepKind::VerifyManifest,
                    detail: format!(
                        "verify the manifest and chain of point {} before restoring",
                        point.id
                    ),
                },
                DrillStep {
                    kind: DrillStepKind::RestoreToScratch,
                    detail: format!(
                        "restore point {} ({} files, {} bytes) into scratch",
                        point.id, point.file_count, point.logical_bytes
                    ),
                },
                DrillStep {
                    kind: DrillStepKind::SpotCheckSample,
                    detail: format!(
                        "spot-check {sample_files} sampled file(s) byte-for-byte against the manifest"
                    ),
                },
                DrillStep {
                    kind: DrillStepKind::MeasureDuration,
                    detail: match estimated_secs {
                        Some(secs) => format!(
                            "record wall-clock duration (estimate {secs}s) against the RTO budget"
                        ),
                        None => "record wall-clock duration against the RTO budget".into(),
                    },
                },
                DrillStep {
                    kind: DrillStepKind::RecordOutcome,
                    detail:
                        "record pass/fail with file/byte counts and mismatches; only a measured mismatch-free restore resets the cadence"
                            .into(),
                },
                DrillStep {
                    kind: DrillStepKind::CleanupScratch,
                    detail: "remove the scratch restore; keep the outcome record".into(),
                },
            ];
        }
    }

    let verdict = if blocked {
        DrillVerdict::Blocked
    } else if due.is_due() {
        DrillVerdict::RunNow
    } else {
        DrillVerdict::NotDue
    };

    Ok(DrillPlan {
        verdict,
        due,
        selected_id: selected.map(|p| p.id.clone()),
        selection_reasons,
        steps,
        scratch_needed_bytes,
        estimated_secs,
        sample_files,
        eligible_points,
        last_successful_drill_unix: last_success,
        next_due_unix,
        findings,
    })
}

/// Facts a host reports after running a drill. `None`
/// measurements are honest unknowns and can never pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillOutcome {
    pub point_id: String,
    pub finished_unix: u64,
    pub expected_files: u64,
    pub restored_files: Option<u64>,
    pub expected_bytes: u64,
    pub restored_bytes: Option<u64>,
    pub checksum_mismatches: Option<u64>,
    pub sample_checked: u64,
    pub sample_failed: u64,
    pub duration_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillOutcomeVerdict {
    /// Complete, measured, mismatch-free: counts as proof.
    Passed,
    Failed,
    /// Missing measurements: not proof, not (yet) failure.
    Inconclusive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillOutcomeAssessment {
    pub verdict: DrillOutcomeVerdict,
    pub reasons: Vec<String>,
    /// Cadence reset only on a pass.
    pub next_due_unix: Option<u64>,
}

/// Judge a finished drill fail-closed (see module docs).
pub fn assess_drill_outcome(
    outcome: &DrillOutcome,
    policy: &DrillPolicy,
    now_unix: u64,
) -> Result<DrillOutcomeAssessment, String> {
    policy.validate()?;
    if !valid_id(&outcome.point_id) {
        return Err("drill outcome has an invalid point id".into());
    }
    if outcome.finished_unix > now_unix {
        return Err("drill outcome is dated in the future".into());
    }
    if outcome.sample_failed > outcome.sample_checked {
        return Err("sample_failed exceeds sample_checked".into());
    }
    let mut reasons: Vec<String> = Vec::new();
    let mut failed = false;
    let mut inconclusive = false;

    match outcome.checksum_mismatches {
        Some(0) => {}
        Some(n) => {
            failed = true;
            reasons.push(format!("{n} checksum mismatch(es)"));
        }
        None => {
            inconclusive = true;
            reasons.push("checksum verification was not measured".into());
        }
    }
    match outcome.restored_files {
        Some(n) if n >= outcome.expected_files => {}
        Some(n) => {
            failed = true;
            reasons.push(format!(
                "restored {n} of {} expected files",
                outcome.expected_files
            ));
        }
        None => {
            inconclusive = true;
            reasons.push("restored file count was not measured".into());
        }
    }
    match outcome.restored_bytes {
        Some(n) if n >= outcome.expected_bytes => {}
        Some(n) => {
            failed = true;
            reasons.push(format!(
                "restored {n} of {} expected bytes",
                outcome.expected_bytes
            ));
        }
        None => {
            inconclusive = true;
            reasons.push("restored byte count was not measured".into());
        }
    }
    if outcome.sample_failed > 0 {
        failed = true;
        reasons.push(format!(
            "{} of {} sampled files failed spot-check",
            outcome.sample_failed, outcome.sample_checked
        ));
    }
    if u64::from(policy.sample_files) > 0 && outcome.sample_checked == 0 {
        inconclusive = true;
        reasons.push("policy requires a spot-check sample and none was checked".into());
    }
    match (outcome.duration_secs, policy.max_drill_secs) {
        (Some(secs), Some(budget)) if secs > budget => {
            failed = true;
            reasons.push(format!(
                "drill took {secs}s, over the {budget}s budget (RTO not proven)"
            ));
        }
        (None, Some(_)) => {
            inconclusive = true;
            reasons.push("duration was not measured against the budget".into());
        }
        _ => {}
    }
    if outcome.expected_files == 0 && outcome.expected_bytes == 0 {
        inconclusive = true;
        reasons.push("drilled point was empty; an empty restore proves nothing".into());
    }

    let verdict = if failed {
        DrillOutcomeVerdict::Failed
    } else if inconclusive {
        DrillOutcomeVerdict::Inconclusive
    } else {
        reasons.push("complete measured mismatch-free restore".into());
        DrillOutcomeVerdict::Passed
    };
    let next_due_unix = (verdict == DrillOutcomeVerdict::Passed).then(|| {
        outcome
            .finished_unix
            .saturating_add(u64::from(policy.interval_days).saturating_mul(DAY))
    });
    Ok(DrillOutcomeAssessment {
        verdict,
        reasons,
        next_due_unix,
    })
}

// ------------------------------------------------- drill history (Leap-15)

/// Per-job drill outcome log, inside the job folder next to
/// `history.log`.
pub const DRILL_HISTORY_NAME: &str = "drill-history.log";
/// Largest tail of the drill log [`load_drill_history`] reads.
pub const MAX_DRILL_HISTORY_READ_BYTES: u64 = 1_048_576;
/// Most records [`load_drill_history`] returns (newest kept).
pub const MAX_DRILL_HISTORY_ENTRIES: usize = 10_000;

/// One assessed drill outcome, as persisted. Measurements
/// stay `Option`: an unmeasured drill is recorded as
/// inconclusive evidence, never upgraded to a pass on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillRecord {
    pub point_id: String,
    pub finished_unix: u64,
    pub verdict: DrillOutcomeVerdict,
    pub expected_files: u64,
    pub restored_files: Option<u64>,
    pub expected_bytes: u64,
    pub restored_bytes: Option<u64>,
    pub checksum_mismatches: Option<u64>,
    pub sample_checked: u64,
    pub sample_failed: u64,
    pub duration_secs: Option<u64>,
}

impl DrillRecord {
    pub fn from_outcome(outcome: &DrillOutcome, assessment: &DrillOutcomeAssessment) -> Self {
        Self {
            point_id: outcome.point_id.clone(),
            finished_unix: outcome.finished_unix,
            verdict: assessment.verdict,
            expected_files: outcome.expected_files,
            restored_files: outcome.restored_files,
            expected_bytes: outcome.expected_bytes,
            restored_bytes: outcome.restored_bytes,
            checksum_mismatches: outcome.checksum_mismatches,
            sample_checked: outcome.sample_checked,
            sample_failed: outcome.sample_failed,
            duration_secs: outcome.duration_secs,
        }
    }

    fn verdict_code(&self) -> &'static str {
        match self.verdict {
            DrillOutcomeVerdict::Passed => "passed",
            DrillOutcomeVerdict::Failed => "failed",
            DrillOutcomeVerdict::Inconclusive => "inconclusive",
        }
    }

    fn to_line(&self) -> String {
        fn opt(v: Option<u64>) -> String {
            v.map(|n| n.to_string()).unwrap_or_else(|| "-".into())
        }
        // point_id passed valid_id (no tab/control), so the
        // tab-separated line is unambiguous.
        format!(
            "drill1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.finished_unix,
            self.point_id,
            self.verdict_code(),
            self.expected_files,
            opt(self.restored_files),
            self.expected_bytes,
            opt(self.restored_bytes),
            opt(self.checksum_mismatches),
            self.sample_checked,
            self.sample_failed,
            opt(self.duration_secs),
        )
    }

    fn from_line(line: &str) -> Option<Self> {
        fn opt(s: &str) -> Option<Option<u64>> {
            if s == "-" {
                Some(None)
            } else {
                crate::parse_canonical_u64(s).map(Some)
            }
        }
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() != 12 || p[0] != "drill1" || !valid_id(p[2]) {
            return None;
        }
        let verdict = match p[3] {
            "passed" => DrillOutcomeVerdict::Passed,
            "failed" => DrillOutcomeVerdict::Failed,
            "inconclusive" => DrillOutcomeVerdict::Inconclusive,
            _ => return None,
        };
        let record = Self {
            finished_unix: crate::parse_canonical_u64(p[1])?,
            point_id: p[2].to_string(),
            verdict,
            expected_files: crate::parse_canonical_u64(p[4])?,
            restored_files: opt(p[5])?,
            expected_bytes: crate::parse_canonical_u64(p[6])?,
            restored_bytes: opt(p[7])?,
            checksum_mismatches: opt(p[8])?,
            sample_checked: crate::parse_canonical_u64(p[9])?,
            sample_failed: crate::parse_canonical_u64(p[10])?,
            duration_secs: opt(p[11])?,
        };
        // A line claiming a pass its own measurements refute
        // (or an impossible sample) is corrupt, not evidence:
        // drop it rather than let it reset the cadence clock.
        if record.sample_failed > record.sample_checked {
            return None;
        }
        if record.verdict == DrillOutcomeVerdict::Passed
            && (record.checksum_mismatches != Some(0)
                || record
                    .restored_files
                    .is_none_or(|n| n < record.expected_files)
                || record
                    .restored_bytes
                    .is_none_or(|n| n < record.expected_bytes)
                || record.sample_failed > 0
                || (record.expected_files == 0 && record.expected_bytes == 0))
        {
            return None;
        }
        Some(record)
    }
}

/// Append one assessed outcome to `<job_dir>/drill-history.log`.
/// Same posture as `history.log`: a planted symlink at the job
/// dir or the log is refused, the file is created 0600 on
/// Unix, and the line is fsynced before success is reported.
pub fn append_drill_record(job_dir: &std::path::Path, record: &DrillRecord) -> Result<(), String> {
    use std::io::Write as _;
    if !valid_id(&record.point_id) {
        return Err("drill record has an invalid point id".into());
    }
    std::fs::create_dir_all(job_dir).map_err(|e| e.to_string())?;
    if std::fs::symlink_metadata(job_dir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return Err(format!(
            "refusing to append drill history: {} is not a real directory",
            job_dir.display()
        ));
    }
    let path = job_dir.join(DRILL_HISTORY_NAME);
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(format!(
                "refusing to append drill history: {} is not a regular file",
                path.display()
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        // O_NOFOLLOW closes the check-then-open race: a symlink
        // swapped in after the metadata check above is refused
        // by the kernel instead of followed. The flag value is
        // OS-specific (Linux 0o400000, macOS/BSD 0x0100); other
        // Unixes keep the metadata check only.
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o400000);
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
        opts.custom_flags(0x0100);
    }
    let mut f = opts.open(&path).map_err(|e| e.to_string())?;
    f.write_all(record.to_line().as_bytes())
        .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

/// Oldest first, newest [`MAX_DRILL_HISTORY_ENTRIES`] kept.
/// Missing log = no drills recorded. Malformed lines are
/// skipped, never fatal: a corrupt log must not brick the
/// planner, and a skipped line can only make cadence look
/// *less* proven, never more.
pub fn load_drill_history(job_dir: &std::path::Path) -> Vec<DrillRecord> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    // Same posture as the append side: a symlinked job folder
    // is not this job's evidence, however regular the log
    // inside it looks.
    if std::fs::symlink_metadata(job_dir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return Vec::new();
    }
    let path = job_dir.join(DRILL_HISTORY_NAME);
    if std::fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Vec::new();
    }
    let Ok(mut file) = crate::open_regular_no_follow(&path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_DRILL_HISTORY_READ_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_DRILL_HISTORY_READ_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let text = if start > 0 {
        match text.find('\n') {
            Some(i) => &text[i + 1..],
            None => "",
        }
    } else {
        &text
    };
    let mut records: Vec<DrillRecord> = text.lines().filter_map(DrillRecord::from_line).collect();
    if records.len() > MAX_DRILL_HISTORY_ENTRIES {
        records.drain(..records.len() - MAX_DRILL_HISTORY_ENTRIES);
    }
    records
}

/// Fold recorded outcomes into planner points: each point's
/// most recent *decisive* record (pass or failure) sets its
/// last-drill time and verdict; an inconclusive record only
/// shows when no decisive record exists for the point, as an
/// attempt that is neither proof nor failure. A later
/// inconclusive attempt must not erase an earlier pass's
/// cadence proof (or a failure's retry trigger) — the point
/// model carries one slot, and proof/retry outrank an
/// unmeasured attempt. Records for points that no longer
/// exist are dropped here, because rotation must never
/// select a deleted snapshot; cadence from a deleted point's
/// pass is honestly lost with the point.
pub fn apply_drill_history(points: &mut [DrillPoint], records: &[DrillRecord]) {
    for point in points.iter_mut() {
        let mine = || records.iter().filter(|r| r.point_id == point.id);
        let latest = mine()
            .filter(|r| r.verdict != DrillOutcomeVerdict::Inconclusive)
            .max_by_key(|r| r.finished_unix)
            .or_else(|| mine().max_by_key(|r| r.finished_unix));
        if let Some(record) = latest {
            point.last_drill_unix = Some(record.finished_unix);
            point.last_drill_ok = match record.verdict {
                DrillOutcomeVerdict::Passed => Some(true),
                DrillOutcomeVerdict::Failed => Some(false),
                DrillOutcomeVerdict::Inconclusive => None,
            };
        }
    }
}

/// Planner points for a real job: its snapshots on disk plus
/// the recorded drill history in its job folder. Location
/// stays unknown and verification stays `None` — this crate
/// persists neither registry, and unknown is never upgraded
/// to offsite/verified by assumption.
pub fn drill_points_for_job(job: &crate::BackupJob) -> Vec<DrillPoint> {
    let mut points: Vec<DrillPoint> = crate::list_snapshots(job)
        .iter()
        .map(|s| DrillPoint {
            id: s.id.clone(),
            created_unix: s.manifest.created_unix,
            logical_bytes: s.manifest.total_bytes(),
            file_count: s.manifest.files.len() as u64,
            verified: None,
            location: LocationClass::Unknown,
            last_drill_unix: None,
            last_drill_ok: None,
        })
        .collect();
    let records = load_drill_history(&job.job_dir());
    apply_drill_history(&mut points, &records);
    points
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn point(id: &str, created_days_ago: u64) -> DrillPoint {
        DrillPoint {
            id: id.into(),
            created_unix: NOW - created_days_ago * DAY,
            logical_bytes: 1_000_000,
            file_count: 100,
            verified: Some(true),
            location: LocationClass::Local,
            last_drill_unix: None,
            last_drill_ok: None,
        }
    }

    #[test]
    fn proof79_drill_record_canonical_numbers() {
        let good = "drill1\t10\tp1\tpassed\t2\t2\t3\t3\t0\t1\t0\t5";
        assert!(DrillRecord::from_line(good).is_some());
        for bad in [
            good.replace("\t10\t", "\t010\t"),
            good.replace("\t2\t2\t", "\t02\t2\t"),
            good.replace("\t0\t1\t0\t5", "\t00\t1\t0\t5"),
            good.replace("\t5", "\t+5"),
        ] {
            assert!(DrillRecord::from_line(&bad).is_none(), "{bad:?}");
        }
    }
    #[test]
    fn never_drilled_is_run_now_and_selects_never_drilled_oldest() {
        let mut recent = point("recent", 1);
        recent.last_drill_unix = Some(NOW - DAY);
        recent.last_drill_ok = Some(true);
        let plan = plan_drill(
            &[recent, point("older", 10), point("newer", 2)],
            &DrillPolicy::default(),
            NOW,
        )
        .unwrap();
        // A success exists, so cadence is not-due, but the
        // preview selection still prefers never-drilled.
        assert_eq!(plan.verdict, DrillVerdict::NotDue);
        assert_eq!(plan.selected_id.as_deref(), Some("older"));
        assert_eq!(plan.steps.len(), 7);
        assert_eq!(plan.sample_files, 25);

        let plan = plan_drill(&[point("a", 1)], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::RunNow);
        assert_eq!(plan.due, DrillDue::NeverDrilled);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::NeverDrilled)));
    }

    #[test]
    fn overdue_math_is_exact() {
        let mut p = point("a", 1);
        p.last_drill_unix = Some(NOW - 40 * DAY);
        p.last_drill_ok = Some(true);
        let plan = plan_drill(&[p], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(
            plan.due,
            DrillDue::Overdue {
                since_unix: NOW - 10 * DAY,
                overdue_secs: 10 * DAY
            }
        );
        assert_eq!(plan.next_due_unix, Some(NOW - 10 * DAY));
        assert_eq!(plan.verdict, DrillVerdict::RunNow);
    }

    #[test]
    fn failed_last_drill_retries_now_even_inside_interval() {
        let mut ok = point("ok", 20);
        ok.last_drill_unix = Some(NOW - 5 * DAY);
        ok.last_drill_ok = Some(true);
        let mut bad = point("bad", 1);
        bad.last_drill_unix = Some(NOW - DAY);
        bad.last_drill_ok = Some(false);
        let plan = plan_drill(&[ok, bad], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(
            plan.due,
            DrillDue::RetryAfterFailure {
                failed_unix: NOW - DAY
            }
        );
        assert_eq!(plan.verdict, DrillVerdict::RunNow);
    }

    #[test]
    fn rotation_prefers_location_not_recently_drilled() {
        let mut local = point("local", 5);
        local.last_drill_unix = Some(NOW - DAY);
        local.last_drill_ok = Some(true);
        let mut offsite = point("offsite", 5);
        offsite.location = LocationClass::Offsite;
        offsite.last_drill_unix = Some(NOW - 20 * DAY);
        offsite.last_drill_ok = Some(true);
        let plan = plan_drill(&[local, offsite], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.selected_id.as_deref(), Some("offsite"));
    }

    #[test]
    fn failed_and_future_points_never_selected() {
        let mut failed = point("failed", 1);
        failed.verified = Some(false);
        let mut future = point("future", 0);
        future.created_unix = NOW + DAY;
        let plan = plan_drill(&[failed, future], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::Blocked);
        assert_eq!(plan.selected_id, None);
        assert_eq!(plan.eligible_points, 0);
    }

    #[test]
    fn require_verified_fails_closed() {
        let mut p = point("a", 1);
        p.verified = None;
        let policy = DrillPolicy {
            require_verified: true,
            ..DrillPolicy::default()
        };
        let plan = plan_drill(&[p], &policy, NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::Blocked);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::NoVerifiedPoint)));
    }

    #[test]
    fn stale_only_pool_still_selects_with_warning() {
        let plan = plan_drill(&[point("ancient", 400)], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.selected_id.as_deref(), Some("ancient"));
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::OnlyStalePoints { .. })));
    }

    #[test]
    fn scratch_and_duration_budgets_checked() {
        let policy = DrillPolicy {
            scratch_bytes_available: Some(10),
            restore_rate_bytes_per_sec: Some(1_000),
            max_drill_secs: Some(60),
            ..DrillPolicy::default()
        };
        let plan = plan_drill(&[point("a", 1)], &policy, NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::Blocked);
        assert_eq!(plan.scratch_needed_bytes, 1_050_000);
        assert_eq!(plan.estimated_secs, Some(1_000));
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::DurationOverBudget { .. })));
    }

    #[test]
    fn duplicate_ids_merge_keep_worst() {
        let good = point("a", 1);
        let mut bad = point("a", 1);
        bad.verified = Some(false);
        let plan = plan_drill(&[good, bad], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.selected_id, None);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::DuplicatePointMerged { .. })));
    }

    #[test]
    fn future_drill_history_ignored() {
        let mut p = point("a", 1);
        p.last_drill_unix = Some(NOW + DAY);
        p.last_drill_ok = Some(true);
        let plan = plan_drill(&[p], &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.due, DrillDue::NeverDrilled);
        assert_eq!(plan.last_successful_drill_unix, None);
    }

    #[test]
    fn policy_codec_round_trip_and_refusals() {
        let policy = DrillPolicy {
            interval_days: 14,
            scratch_bytes_available: Some(5_000),
            ..DrillPolicy::default()
        };
        assert_eq!(DrillPolicy::from_text(&policy.to_text()).unwrap(), policy);
        assert!(DrillPolicy::from_text("nope=1\n").is_err());
        assert!(DrillPolicy::from_text("interval_days=1\ninterval_days=2\n").is_err());
        assert!(DrillPolicy::from_text("interval_days=0\n").is_err());
        assert!(DrillPolicy::from_text(&"x".repeat(MAX_DRILL_POLICY_TEXT_BYTES + 1)).is_err());
    }

    fn outcome() -> DrillOutcome {
        DrillOutcome {
            point_id: "a".into(),
            finished_unix: NOW,
            expected_files: 100,
            restored_files: Some(100),
            expected_bytes: 1_000_000,
            restored_bytes: Some(1_000_000),
            checksum_mismatches: Some(0),
            sample_checked: 25,
            sample_failed: 0,
            duration_secs: Some(120),
        }
    }

    #[test]
    fn outcome_pass_resets_cadence() {
        let a = assess_drill_outcome(&outcome(), &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(a.verdict, DrillOutcomeVerdict::Passed);
        assert_eq!(a.next_due_unix, Some(NOW + 30 * DAY));
    }

    #[test]
    fn outcome_mismatch_or_missing_files_fail() {
        let mut o = outcome();
        o.checksum_mismatches = Some(1);
        assert_eq!(
            assess_drill_outcome(&o, &DrillPolicy::default(), NOW)
                .unwrap()
                .verdict,
            DrillOutcomeVerdict::Failed
        );
        let mut o = outcome();
        o.restored_files = Some(99);
        assert_eq!(
            assess_drill_outcome(&o, &DrillPolicy::default(), NOW)
                .unwrap()
                .verdict,
            DrillOutcomeVerdict::Failed
        );
    }

    #[test]
    fn outcome_unmeasured_is_inconclusive_never_pass() {
        let mut o = outcome();
        o.checksum_mismatches = None;
        o.duration_secs = None;
        let policy = DrillPolicy {
            max_drill_secs: Some(600),
            ..DrillPolicy::default()
        };
        let a = assess_drill_outcome(&o, &policy, NOW).unwrap();
        assert_eq!(a.verdict, DrillOutcomeVerdict::Inconclusive);
        assert_eq!(a.next_due_unix, None);
    }

    #[test]
    fn outcome_over_duration_budget_fails_and_future_refused() {
        let mut o = outcome();
        o.duration_secs = Some(9_999);
        let policy = DrillPolicy {
            max_drill_secs: Some(600),
            ..DrillPolicy::default()
        };
        assert_eq!(
            assess_drill_outcome(&o, &policy, NOW).unwrap().verdict,
            DrillOutcomeVerdict::Failed
        );
        let mut o = outcome();
        o.finished_unix = NOW + 1;
        assert!(assess_drill_outcome(&o, &DrillPolicy::default(), NOW).is_err());
    }

    #[test]
    fn caps_and_invalid_ids() {
        let many: Vec<DrillPoint> = (0..=MAX_DRILL_POINTS)
            .map(|i| point(&format!("p{i}"), 1))
            .collect();
        assert!(plan_drill(&many, &DrillPolicy::default(), NOW).is_err());
        let plan = plan_drill(
            &[point("", 1), point("ok", 1)],
            &DrillPolicy::default(),
            NOW,
        )
        .unwrap();
        assert_eq!(plan.selected_id.as_deref(), Some("ok"));
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, DrillFinding::InvalidPointExcluded { .. })));
    }

    fn record(point: &str, finished: u64, verdict: DrillOutcomeVerdict) -> DrillRecord {
        DrillRecord {
            point_id: point.into(),
            finished_unix: finished,
            verdict,
            expected_files: 10,
            restored_files: Some(10),
            expected_bytes: 1000,
            restored_bytes: Some(1000),
            checksum_mismatches: Some(0),
            sample_checked: 5,
            sample_failed: 0,
            duration_secs: Some(42),
        }
    }

    #[test]
    fn drill_record_codec_round_trips_and_refuses_fake_pass() {
        let r = record("snap-1", NOW - DAY, DrillOutcomeVerdict::Passed);
        assert_eq!(DrillRecord::from_line(r.to_line().trim_end()), Some(r));
        // A pass line whose measurements refute it is dropped.
        let mut fake = record("snap-1", NOW, DrillOutcomeVerdict::Passed);
        fake.checksum_mismatches = Some(2);
        assert_eq!(DrillRecord::from_line(fake.to_line().trim_end()), None);
        fake.checksum_mismatches = None;
        assert_eq!(DrillRecord::from_line(fake.to_line().trim_end()), None);
        // Unknown verdict / wrong field count / bad id refused.
        assert_eq!(
            DrillRecord::from_line("drill1\t1\tsnap\tmaybe\t1\t1\t1\t1\t0\t0\t0\t-"),
            None
        );
        assert_eq!(DrillRecord::from_line("drill1\t1\tsnap"), None);
        assert_eq!(DrillRecord::from_line("garbage"), None);
    }

    #[test]
    fn drill_history_persists_and_drives_cadence() {
        let dir = std::env::temp_dir().join(format!("crabby-drill-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_drill_history(&dir).is_empty());
        append_drill_record(
            &dir,
            &record("snap-1", NOW - 2 * DAY, DrillOutcomeVerdict::Failed),
        )
        .unwrap();
        append_drill_record(
            &dir,
            &record("snap-1", NOW - DAY, DrillOutcomeVerdict::Passed),
        )
        .unwrap();
        // Corrupt lines are skipped, never fatal.
        std::fs::write(
            dir.join(DRILL_HISTORY_NAME),
            format!(
                "{}not a record\n{}",
                record("snap-1", NOW - 2 * DAY, DrillOutcomeVerdict::Failed).to_line(),
                record("snap-1", NOW - DAY, DrillOutcomeVerdict::Passed).to_line()
            ),
        )
        .unwrap();
        let records = load_drill_history(&dir);
        assert_eq!(records.len(), 2);
        let mut points = vec![point("snap-1", 3)];
        apply_drill_history(&mut points, &records);
        assert_eq!(points[0].last_drill_unix, Some(NOW - DAY));
        assert_eq!(points[0].last_drill_ok, Some(true));
        let plan = plan_drill(&points, &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::NotDue);
        assert_eq!(plan.last_successful_drill_unix, Some(NOW - DAY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inconclusive_record_is_attempt_not_proof() {
        let mut points = vec![point("snap-1", 3)];
        apply_drill_history(
            &mut points,
            &[record(
                "snap-1",
                NOW - DAY,
                DrillOutcomeVerdict::Inconclusive,
            )],
        );
        assert_eq!(points[0].last_drill_ok, None);
        let plan = plan_drill(&points, &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.due, DrillDue::NeverDrilled);
    }

    #[test]
    fn inconclusive_after_decisive_keeps_proof_and_retry() {
        // A later unmeasured attempt must not erase cadence
        // proof from an earlier pass on the same point.
        let mut points = vec![point("snap-1", 3)];
        apply_drill_history(
            &mut points,
            &[
                record("snap-1", NOW - 2 * DAY, DrillOutcomeVerdict::Passed),
                record("snap-1", NOW - DAY, DrillOutcomeVerdict::Inconclusive),
            ],
        );
        assert_eq!(points[0].last_drill_unix, Some(NOW - 2 * DAY));
        assert_eq!(points[0].last_drill_ok, Some(true));
        let plan = plan_drill(&points, &DrillPolicy::default(), NOW).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::NotDue);
        // Nor may it clear a failure's retry trigger.
        let mut points = vec![point("snap-1", 3)];
        apply_drill_history(
            &mut points,
            &[
                record("snap-1", NOW - 2 * DAY, DrillOutcomeVerdict::Failed),
                record("snap-1", NOW - DAY, DrillOutcomeVerdict::Inconclusive),
            ],
        );
        assert_eq!(points[0].last_drill_ok, Some(false));
        let plan = plan_drill(&points, &DrillPolicy::default(), NOW).unwrap();
        assert!(matches!(plan.due, DrillDue::RetryAfterFailure { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn drill_history_refuses_symlinked_log() {
        let dir = std::env::temp_dir().join(format!("crabby-drill-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, "x").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(DRILL_HISTORY_NAME)).unwrap();
        assert!(
            append_drill_record(&dir, &record("snap-1", NOW, DrillOutcomeVerdict::Passed)).is_err()
        );
        assert!(load_drill_history(&dir).is_empty());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "x");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof16_policy_empty_and_noncanonical_numbers_refused() {
        assert!(DrillPolicy::from_text("").is_err());
        assert!(DrillPolicy::from_text("# only a comment\n").is_err());
        assert!(DrillPolicy::from_text("interval_days=+30\n").is_err());
        assert!(DrillPolicy::from_text("interval_days=030\n").is_err());
        assert!(DrillPolicy::from_text("interval_days=30\n").is_ok());
    }
    #[test]
    fn proof130_policy_text_exact_no_trim_repair() {
        for bad in [
            " interval_days=30\n",
            "interval_days=30 \n",
            "interval_days =30\n",
            "interval_days= 30\n",
            "\tinterval_days=30\n",
            "interval_days=30\r\r\n",
            " # comment\ninterval_days=30\n",
            "\u{feff}interval_days=30\n",
            "interval_days\u{200b}=30\n",
            " \ninterval_days=30\n",
        ] {
            assert!(DrillPolicy::from_text(bad).is_err(), "{bad:?}");
        }
        assert!(DrillPolicy::from_text("# comment\n\ninterval_days=30\n").is_ok());
    }
}
