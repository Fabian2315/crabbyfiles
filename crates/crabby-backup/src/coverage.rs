//! Restore-point coverage / recovery-readiness planner (Leap-13).
//!
//! The neighbouring planners each answer one question:
//! [`crate::retention`] decides what may be pruned,
//! [`crate::verify_plan`] decides what must be re-hashed and
//! quarantined, [`crate::timeline`] answers file-history and
//! restore-to-time questions, and [`crate::planning`] decides
//! whether a job is due. None of them answers the question a
//! user actually asks after setting a job up: *"if this machine
//! dies right now, how much work do I lose, how long does the
//! restore take, and where are the holes?"*
//!
//! This module is that pure planner over caller-supplied
//! restore-point facts — no filesystem, no clock, no network,
//! and it deletes, copies and verifies nothing:
//!
//! * **RPO (recovery point objective)** — age of the newest
//!   usable point against the policy budget, the exact breach
//!   moment, and the deadline by which the next backup must
//!   land to stay inside budget.
//! * **Coverage gaps** — every interval between consecutive
//!   usable points longer than the budget is a named breach
//!   window (start, end, excess), plus the worst gap and the
//!   share of the covered span that was inside budget. A job
//!   that ran daily for a month and then stopped for a month
//!   shows the hole instead of averaging it away.
//! * **Verified coverage** — the same age math restricted to
//!   points whose verification is known-good, because an
//!   unverified newest point is a hope, not a restore point.
//!   Verification-failed points are excluded from *usable*
//!   coverage entirely and named; unknown-verification points
//!   count as usable but never as verified.
//! * **Location redundancy** — usable/verified counts per
//!   location class (local / removable / offsite / unknown),
//!   single-location and no-offsite findings. This is a count
//!   of caller-declared classes, honestly not a 3-2-1 audit:
//!   the planner cannot see media, so `Unknown` is reported as
//!   unknown rather than assumed local or offsite.
//! * **RTO (recovery time objective) estimate** — logical bytes
//!   of the newest verified (else newest usable) point divided
//!   by a caller-supplied restore rate, compared with the RTO
//!   budget. No rate supplied means no estimate is invented.
//! * **Structured findings + recommendations** — every problem
//!   is a typed [`CoverageFinding`] with severity; the plan
//!   verdict is `Ready` / `AtRisk` / `Breached` / `NoCoverage`.
//!
//! Hostile-input posture matches the sibling planners: point
//! count and id length are capped, duplicate ids merge
//! keep-worst (a duplicate claiming verified-good never upgrades
//! a failed twin) with an anomaly finding, future-dated points
//! are excluded from coverage and named (clock skew must not
//! fake freshness), empty ids are excluded and named, byte sums
//! saturate, policy numbers are range-validated, and the policy
//! text codec refuses unknown/duplicate keys and oversized input.

use std::collections::{BTreeMap, HashSet};

/// Most restore points one coverage plan will consider.
pub const MAX_COVERAGE_POINTS: usize = 100_000;
/// Longest policy text [`CoveragePolicy::from_text`] will parse.
pub const MAX_COVERAGE_POLICY_TEXT_BYTES: usize = 4_096;
const MAX_ID_CHARS: usize = 256;
/// Gaps listed individually; totals stay exact past the cap.
pub const MAX_GAPS_LISTED: usize = 512;

/// Where a restore point lives, as declared by the caller.
/// The planner never probes media; `Unknown` stays unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocationClass {
    Local,
    Removable,
    Offsite,
    Unknown,
}

impl LocationClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Removable => "removable",
            Self::Offsite => "offsite",
            Self::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "local" => Self::Local,
            "removable" => Self::Removable,
            "offsite" => Self::Offsite,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

/// Caller-supplied facts about one restore point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveragePoint {
    pub id: String,
    pub created_unix: u64,
    /// Logical bytes a restore would write.
    pub logical_bytes: u64,
    /// `Some(true)` verified good, `Some(false)` verification
    /// failed (excluded from usable coverage), `None` unknown.
    pub verified: Option<bool>,
    pub location: LocationClass,
}

impl CoveragePoint {
    pub fn new(id: impl Into<String>, created_unix: u64) -> Self {
        Self {
            id: id.into(),
            created_unix,
            logical_bytes: 0,
            verified: None,
            location: LocationClass::Unknown,
        }
    }
}

/// Recovery objectives the plan is judged against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoveragePolicy {
    /// Maximum acceptable age of the newest usable point, and
    /// maximum acceptable gap between consecutive usable points.
    pub rpo_secs: u64,
    /// Maximum acceptable age of the newest *verified* point.
    /// `0` disables the verified-age check.
    pub verified_rpo_secs: u64,
    /// Restore-time budget. `0` disables the RTO check.
    pub rto_secs: u64,
    /// Caller-measured restore throughput (bytes/sec) used for
    /// the RTO estimate. `0` = unknown, no estimate invented.
    pub restore_rate_bps: u64,
    /// Require at least one usable offsite point.
    pub require_offsite: bool,
    /// Require usable points in at least this many distinct
    /// known location classes (unknown never counts). 0/1 = off.
    pub min_location_classes: u32,
    /// Minimum usable points expected (depth of history).
    pub min_usable_points: u32,
}

impl Default for CoveragePolicy {
    fn default() -> Self {
        Self {
            rpo_secs: 86_400,
            verified_rpo_secs: 7 * 86_400,
            rto_secs: 0,
            restore_rate_bps: 0,
            require_offsite: false,
            min_location_classes: 0,
            min_usable_points: 1,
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

impl CoveragePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.rpo_secs == 0 {
            return Err("rpo_secs must be at least 1".into());
        }
        // Ten years: past any sane objective, catches unit slips
        // (milliseconds passed as seconds and the like).
        const MAX_OBJECTIVE: u64 = 10 * 365 * 86_400;
        for (name, v) in [
            ("rpo_secs", self.rpo_secs),
            ("verified_rpo_secs", self.verified_rpo_secs),
            ("rto_secs", self.rto_secs),
        ] {
            if v > MAX_OBJECTIVE {
                return Err(format!("{name} {v} over the {MAX_OBJECTIVE}s sanity cap"));
            }
        }
        if self.min_location_classes > 3 {
            return Err("min_location_classes over the 3 known classes".into());
        }
        if self.min_usable_points as usize > MAX_COVERAGE_POINTS {
            return Err("min_usable_points over the point cap".into());
        }
        Ok(())
    }

    /// Strict `key=value` lines; unknown/duplicate keys refused.
    pub fn to_text(&self) -> String {
        format!(
            "rpo_secs={}\nverified_rpo_secs={}\nrto_secs={}\nrestore_rate_bps={}\nrequire_offsite={}\nmin_location_classes={}\nmin_usable_points={}\n",
            self.rpo_secs,
            self.verified_rpo_secs,
            self.rto_secs,
            self.restore_rate_bps,
            self.require_offsite,
            self.min_location_classes,
            self.min_usable_points
        )
    }

    pub fn from_text(text: &str) -> Result<Self, String> {
        if text.len() > MAX_COVERAGE_POLICY_TEXT_BYTES {
            return Err(format!(
                "coverage policy text over {MAX_COVERAGE_POLICY_TEXT_BYTES} bytes"
            ));
        }
        let mut p = Self::default();
        let mut seen: HashSet<&str> = HashSet::new();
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
                return Err(format!("padded coverage policy line {line:?}"));
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("bad coverage policy line {line:?}"))?;
            if key.trim() != key || value.trim() != value {
                return Err(format!("padded coverage policy line {line:?}"));
            }
            if !seen.insert(key) {
                return Err(format!("duplicate coverage policy key {key:?}"));
            }
            let num = |v: &str| -> Result<u64, String> {
                parse_policy_u64(v)
                    .ok_or(())
                    .map_err(|_| format!("bad number for {key}: {v:?}"))
            };
            match key {
                "rpo_secs" => p.rpo_secs = num(value)?,
                "verified_rpo_secs" => p.verified_rpo_secs = num(value)?,
                "rto_secs" => p.rto_secs = num(value)?,
                "restore_rate_bps" => p.restore_rate_bps = num(value)?,
                "require_offsite" => {
                    p.require_offsite = match value {
                        "true" => true,
                        "false" => false,
                        _ => return Err(format!("bad bool for require_offsite: {value:?}")),
                    }
                }
                "min_location_classes" => {
                    p.min_location_classes =
                        u32::try_from(num(value)?).map_err(|_| "min_location_classes too big")?
                }
                "min_usable_points" => {
                    p.min_usable_points =
                        u32::try_from(num(value)?).map_err(|_| "min_usable_points too big")?
                }
                _ => return Err(format!("unknown coverage policy key {key:?}")),
            }
        }
        if seen.is_empty() {
            // An empty/comment-only file is a truncated policy,
            // not a request for defaults.
            return Err("empty coverage policy text".into());
        }
        p.validate()?;
        Ok(p)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverageVerdict {
    /// Inside every enabled objective.
    Ready,
    /// Covered, but a soft objective (verified age, redundancy,
    /// depth, RTO estimate) is missed or unprovable.
    AtRisk,
    /// Newest usable point is older than the RPO budget (or a
    /// required offsite copy does not exist).
    Breached,
    /// No usable restore point at all.
    NoCoverage,
}

impl CoverageVerdict {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::AtRisk => "at-risk",
            Self::Breached => "breached",
            Self::NoCoverage => "no-coverage",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageFinding {
    NoUsablePoints,
    RpoBreached {
        age_secs: u64,
        budget_secs: u64,
    },
    /// Inside budget but the deadline is near (< 25% left).
    RpoDeadlineNear {
        deadline_unix: u64,
    },
    VerifiedStale {
        age_secs: u64,
        budget_secs: u64,
    },
    NoVerifiedPoint,
    GapBreaches {
        count: usize,
        worst_secs: u64,
    },
    VerificationFailedExcluded {
        count: usize,
    },
    FutureDatedExcluded {
        count: usize,
    },
    EmptyIdExcluded {
        count: usize,
    },
    DuplicateIdsMerged {
        count: usize,
    },
    NoOffsiteCopy,
    SingleLocationClass {
        class: LocationClass,
    },
    LocationUnknown {
        count: usize,
    },
    TooFewUsablePoints {
        have: usize,
        want: u32,
    },
    TooFewLocationClasses {
        have: usize,
        want: u32,
    },
    RtoEstimateOverBudget {
        estimate_secs: u64,
        budget_secs: u64,
    },
    RtoUnprovable,
}

impl CoverageFinding {
    pub fn severity(&self) -> FindingSeverity {
        use CoverageFinding::*;
        match self {
            NoUsablePoints | RpoBreached { .. } | NoOffsiteCopy => FindingSeverity::Critical,
            RpoDeadlineNear { .. }
            | VerifiedStale { .. }
            | NoVerifiedPoint
            | GapBreaches { .. }
            | VerificationFailedExcluded { .. }
            | FutureDatedExcluded { .. }
            | EmptyIdExcluded { .. }
            | DuplicateIdsMerged { .. }
            | SingleLocationClass { .. }
            | TooFewUsablePoints { .. }
            | TooFewLocationClasses { .. }
            | RtoEstimateOverBudget { .. } => FindingSeverity::Warning,
            LocationUnknown { .. } | RtoUnprovable => FindingSeverity::Info,
        }
    }
    pub fn explain(&self) -> String {
        use CoverageFinding::*;
        match self {
            NoUsablePoints => "no usable restore point exists".into(),
            RpoBreached {
                age_secs,
                budget_secs,
            } => format!(
                "newest usable point is {age_secs}s old, over the {budget_secs}s RPO budget"
            ),
            RpoDeadlineNear { deadline_unix } => {
                format!("next backup must land by unix {deadline_unix} to stay inside RPO")
            }
            VerifiedStale {
                age_secs,
                budget_secs,
            } => format!(
                "newest verified point is {age_secs}s old, over the {budget_secs}s verified budget"
            ),
            NoVerifiedPoint => "no point is known verified-good".into(),
            GapBreaches { count, worst_secs } => {
                format!("{count} historical gap(s) exceeded the RPO budget; worst {worst_secs}s")
            }
            VerificationFailedExcluded { count } => {
                format!("{count} verification-failed point(s) excluded from coverage")
            }
            FutureDatedExcluded { count } => {
                format!("{count} future-dated point(s) excluded (clock skew?)")
            }
            EmptyIdExcluded { count } => {
                format!("{count} point(s) with empty id excluded")
            }
            DuplicateIdsMerged { count } => {
                format!("{count} duplicate id(s) merged keep-worst")
            }
            NoOffsiteCopy => "policy requires an offsite copy; none is usable".into(),
            SingleLocationClass { class } => format!(
                "all usable points with a known location are {} only",
                class.name()
            ),
            LocationUnknown { count } => {
                format!("{count} usable point(s) have unknown location class")
            }
            TooFewUsablePoints { have, want } => {
                format!("{have} usable point(s), policy wants at least {want}")
            }
            TooFewLocationClasses { have, want } => {
                format!("{have} known location class(es), policy wants at least {want} (unknown never counts)")
            }
            RtoEstimateOverBudget {
                estimate_secs,
                budget_secs,
            } => format!("estimated restore {estimate_secs}s over the {budget_secs}s RTO budget"),
            RtoUnprovable => {
                "RTO budget set but no restore rate supplied; estimate not invented".into()
            }
        }
    }
}

/// One interval between consecutive usable points that exceeded
/// the RPO budget: work created in `(start+budget, end)` would
/// have been lost had the machine died then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageGap {
    pub from_id: String,
    pub to_id: String,
    pub start_unix: u64,
    pub end_unix: u64,
    pub gap_secs: u64,
    pub excess_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveragePlan {
    pub verdict: CoverageVerdict,
    pub total_points: usize,
    pub usable_points: usize,
    pub verified_points: usize,
    pub excluded_points: usize,
    pub newest_usable_id: Option<String>,
    pub newest_usable_age_secs: Option<u64>,
    pub newest_verified_id: Option<String>,
    pub newest_verified_age_secs: Option<u64>,
    /// When the RPO budget is/was breached if no new backup
    /// lands (newest usable + budget). `None` with no coverage.
    pub rpo_deadline_unix: Option<u64>,
    /// Seconds of budget left; 0 once breached.
    pub rpo_headroom_secs: u64,
    pub gaps: Vec<CoverageGap>,
    pub gap_breach_count: usize,
    pub worst_gap_secs: u64,
    /// Permille of the span from oldest usable point to now
    /// that was covered inside budget (1000 = fully). `None`
    /// when there is no usable point.
    pub covered_permille: Option<u32>,
    /// Usable / verified counts per location class.
    pub usable_by_location: BTreeMap<LocationClass, usize>,
    pub verified_by_location: BTreeMap<LocationClass, usize>,
    /// Estimated restore seconds for the newest verified (else
    /// newest usable) point; `None` without a supplied rate.
    pub rto_estimate_secs: Option<u64>,
    pub rto_estimate_point_id: Option<String>,
    pub findings: Vec<CoverageFinding>,
}

impl CoveragePlan {
    pub fn summary(&self) -> String {
        format!(
            "coverage {}: {}/{} usable ({} verified), newest age {}, gaps {}, findings {}",
            self.verdict.name(),
            self.usable_points,
            self.total_points,
            self.verified_points,
            self.newest_usable_age_secs
                .map(|a| format!("{a}s"))
                .unwrap_or_else(|| "none".into()),
            self.gap_breach_count,
            self.findings.len()
        )
    }
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for f in &self.findings {
            lines.push(format!("{:?}: {}", f.severity(), f.explain()));
        }
        for g in &self.gaps {
            lines.push(format!(
                "gap {} -> {}: {}s ({}s over budget)",
                g.from_id, g.to_id, g.gap_secs, g.excess_secs
            ));
        }
        lines
    }
}

/// Plan coverage over `points` judged at `now_unix`.
pub fn plan_coverage(
    points: &[CoveragePoint],
    policy: &CoveragePolicy,
    now_unix: u64,
) -> Result<CoveragePlan, String> {
    policy.validate()?;
    if points.len() > MAX_COVERAGE_POINTS {
        return Err(format!(
            "{} points over the {MAX_COVERAGE_POINTS} cap",
            points.len()
        ));
    }
    let mut findings = Vec::new();
    // Merge duplicate ids keep-worst: failed beats unknown beats
    // verified; earliest timestamp wins (a duplicate must not
    // fake freshness); largest logical size wins (RTO honesty).
    let mut by_id: BTreeMap<String, CoveragePoint> = BTreeMap::new();
    let mut duplicates = 0usize;
    let mut empty_ids = 0usize;
    for p in points {
        if p.id.trim().is_empty() {
            empty_ids += 1;
            continue;
        }
        if p.id.chars().count() > MAX_ID_CHARS {
            return Err(format!("restore point id over {MAX_ID_CHARS} chars"));
        }
        match by_id.get_mut(&p.id) {
            None => {
                by_id.insert(p.id.clone(), p.clone());
            }
            Some(existing) => {
                duplicates += 1;
                existing.created_unix = existing.created_unix.min(p.created_unix);
                existing.logical_bytes = existing.logical_bytes.max(p.logical_bytes);
                existing.verified = match (existing.verified, p.verified) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
                if existing.location == LocationClass::Unknown {
                    existing.location = p.location;
                } else if p.location != LocationClass::Unknown && p.location != existing.location {
                    // Conflicting declarations: trust neither.
                    existing.location = LocationClass::Unknown;
                }
            }
        }
    }
    if duplicates > 0 {
        findings.push(CoverageFinding::DuplicateIdsMerged { count: duplicates });
    }
    if empty_ids > 0 {
        findings.push(CoverageFinding::EmptyIdExcluded { count: empty_ids });
    }

    let mut future = 0usize;
    let mut failed = 0usize;
    let mut usable: Vec<CoveragePoint> = Vec::new();
    for p in by_id.into_values() {
        if p.created_unix > now_unix {
            future += 1;
        } else if p.verified == Some(false) {
            failed += 1;
        } else {
            usable.push(p);
        }
    }
    if future > 0 {
        findings.push(CoverageFinding::FutureDatedExcluded { count: future });
    }
    if failed > 0 {
        findings.push(CoverageFinding::VerificationFailedExcluded { count: failed });
    }
    usable.sort_by(|a, b| (a.created_unix, &a.id).cmp(&(b.created_unix, &b.id)));

    let verified: Vec<&CoveragePoint> =
        usable.iter().filter(|p| p.verified == Some(true)).collect();
    let newest = usable.last();
    let newest_verified = verified.last().copied();
    let age = |p: &CoveragePoint| now_unix.saturating_sub(p.created_unix);

    let mut usable_by_location: BTreeMap<LocationClass, usize> = BTreeMap::new();
    let mut verified_by_location: BTreeMap<LocationClass, usize> = BTreeMap::new();
    for p in &usable {
        *usable_by_location.entry(p.location).or_default() += 1;
        if p.verified == Some(true) {
            *verified_by_location.entry(p.location).or_default() += 1;
        }
    }

    // Gaps + covered share of [oldest, now].
    let mut gaps = Vec::new();
    let mut gap_breach_count = 0usize;
    let mut worst_gap_secs = 0u64;
    let mut uncovered_secs = 0u64;
    for pair in usable.windows(2) {
        let gap = pair[1].created_unix.saturating_sub(pair[0].created_unix);
        worst_gap_secs = worst_gap_secs.max(gap);
        if gap > policy.rpo_secs {
            gap_breach_count += 1;
            uncovered_secs = uncovered_secs.saturating_add(gap - policy.rpo_secs);
            if gaps.len() < MAX_GAPS_LISTED {
                gaps.push(CoverageGap {
                    from_id: pair[0].id.clone(),
                    to_id: pair[1].id.clone(),
                    start_unix: pair[0].created_unix,
                    end_unix: pair[1].created_unix,
                    gap_secs: gap,
                    excess_secs: gap - policy.rpo_secs,
                });
            }
        }
    }
    if let Some(n) = newest {
        // Tail: now past the deadline is uncovered time too.
        let tail = age(n);
        worst_gap_secs = worst_gap_secs.max(tail);
        if tail > policy.rpo_secs {
            uncovered_secs = uncovered_secs.saturating_add(tail - policy.rpo_secs);
        }
    }
    let covered_permille = usable.first().map(|oldest| {
        let span = now_unix.saturating_sub(oldest.created_unix).max(1);
        let covered = span.saturating_sub(uncovered_secs.min(span));
        ((covered as u128 * 1000) / span as u128) as u32
    });
    if gap_breach_count > 0 {
        findings.push(CoverageFinding::GapBreaches {
            count: gap_breach_count,
            worst_secs: worst_gap_secs,
        });
    }

    let rpo_deadline_unix = newest.map(|n| n.created_unix.saturating_add(policy.rpo_secs));
    let rpo_headroom_secs = rpo_deadline_unix
        .map(|d| d.saturating_sub(now_unix))
        .unwrap_or(0);

    if usable.is_empty() {
        findings.push(CoverageFinding::NoUsablePoints);
    } else {
        let a = age(newest.unwrap());
        if a > policy.rpo_secs {
            findings.push(CoverageFinding::RpoBreached {
                age_secs: a,
                budget_secs: policy.rpo_secs,
            });
        } else if rpo_headroom_secs * 4 <= policy.rpo_secs {
            findings.push(CoverageFinding::RpoDeadlineNear {
                deadline_unix: rpo_deadline_unix.unwrap(),
            });
        }
        if (usable.len() as u64) < policy.min_usable_points as u64 {
            findings.push(CoverageFinding::TooFewUsablePoints {
                have: usable.len(),
                want: policy.min_usable_points,
            });
        }
    }
    if policy.verified_rpo_secs > 0 {
        match newest_verified {
            None => findings.push(CoverageFinding::NoVerifiedPoint),
            Some(v) if age(v) > policy.verified_rpo_secs => {
                findings.push(CoverageFinding::VerifiedStale {
                    age_secs: age(v),
                    budget_secs: policy.verified_rpo_secs,
                })
            }
            _ => {}
        }
    }
    let known_classes: Vec<LocationClass> = usable_by_location
        .keys()
        .copied()
        .filter(|c| *c != LocationClass::Unknown)
        .collect();
    if policy.require_offsite && !usable_by_location.contains_key(&LocationClass::Offsite) {
        findings.push(CoverageFinding::NoOffsiteCopy);
    }
    if known_classes.len() == 1 && (policy.min_location_classes >= 2 || policy.require_offsite) {
        findings.push(CoverageFinding::SingleLocationClass {
            class: known_classes[0],
        });
    } else if policy.min_location_classes >= 2
        && (known_classes.len() as u32) < policy.min_location_classes
        && !usable.is_empty()
    {
        findings.push(CoverageFinding::TooFewLocationClasses {
            have: known_classes.len(),
            want: policy.min_location_classes,
        });
    }
    if let Some(&unknown) = usable_by_location.get(&LocationClass::Unknown) {
        findings.push(CoverageFinding::LocationUnknown { count: unknown });
    }

    // RTO estimate from the point a careful restore would use.
    let rto_point = newest_verified.or(newest);
    let rto_estimate_secs = match (rto_point, policy.restore_rate_bps) {
        (Some(p), rate) if rate > 0 => Some(p.logical_bytes.div_ceil(rate)),
        _ => None,
    };
    if policy.rto_secs > 0 {
        match rto_estimate_secs {
            Some(est) if est > policy.rto_secs => {
                findings.push(CoverageFinding::RtoEstimateOverBudget {
                    estimate_secs: est,
                    budget_secs: policy.rto_secs,
                })
            }
            None if !usable.is_empty() => findings.push(CoverageFinding::RtoUnprovable),
            _ => {}
        }
    }

    let verdict = if usable.is_empty() {
        CoverageVerdict::NoCoverage
    } else if findings
        .iter()
        .any(|f| f.severity() == FindingSeverity::Critical)
    {
        CoverageVerdict::Breached
    } else if findings
        .iter()
        .any(|f| f.severity() == FindingSeverity::Warning)
    {
        CoverageVerdict::AtRisk
    } else {
        CoverageVerdict::Ready
    };

    Ok(CoveragePlan {
        verdict,
        total_points: points.len(),
        usable_points: usable.len(),
        verified_points: verified.len(),
        excluded_points: points.len().saturating_sub(usable.len()),
        newest_usable_id: newest.map(|p| p.id.clone()),
        newest_usable_age_secs: newest.map(age),
        newest_verified_id: newest_verified.map(|p| p.id.clone()),
        newest_verified_age_secs: newest_verified.map(age),
        rpo_deadline_unix,
        rpo_headroom_secs,
        gaps,
        gap_breach_count,
        worst_gap_secs,
        covered_permille,
        usable_by_location,
        verified_by_location,
        rto_estimate_secs,
        rto_estimate_point_id: rto_point.map(|p| p.id.clone()),
        findings,
    })
}

/// What changes if a backup lands at `hypothetical_unix`
/// (projected verdict/age), without mutating anything. The
/// hypothetical point is unverified and location-unknown, so a
/// projection can never claim verified/offsite credit.
pub fn project_coverage(
    points: &[CoveragePoint],
    policy: &CoveragePolicy,
    now_unix: u64,
    hypothetical_unix: u64,
) -> Result<CoveragePlan, String> {
    if hypothetical_unix < now_unix {
        return Err("hypothetical backup time is in the past".into());
    }
    let mut projected: Vec<CoveragePoint> = points.to_vec();
    projected.push(CoveragePoint::new("__projected__", hypothetical_unix));
    plan_coverage(&projected, policy, hypothetical_unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pt(id: &str, t: u64) -> CoveragePoint {
        CoveragePoint::new(id, t)
    }
    fn verified(id: &str, t: u64, loc: LocationClass) -> CoveragePoint {
        let mut p = pt(id, t);
        p.verified = Some(true);
        p.location = loc;
        p
    }

    #[test]
    fn ready_when_fresh_verified_and_redundant() {
        let now = 1_000_000;
        let points = vec![
            verified("a", now - 2 * 86_400, LocationClass::Local),
            verified("b", now - 86_400, LocationClass::Offsite),
            verified("c", now - 3_600, LocationClass::Local),
        ];
        let policy = CoveragePolicy {
            require_offsite: true,
            min_location_classes: 2,
            ..Default::default()
        };
        let plan = plan_coverage(&points, &policy, now).unwrap();
        assert_eq!(plan.verdict, CoverageVerdict::Ready, "{:?}", plan.findings);
        assert_eq!(plan.newest_usable_id.as_deref(), Some("c"));
        assert_eq!(plan.covered_permille, Some(1000));
        assert_eq!(plan.rpo_headroom_secs, 86_400 - 3_600);
    }

    #[test]
    fn rpo_breach_and_gap_windows_named() {
        let now = 10 * 86_400;
        let points = vec![pt("a", 0), pt("b", 86_400), pt("c", 5 * 86_400)];
        let plan = plan_coverage(&points, &CoveragePolicy::default(), now).unwrap();
        assert_eq!(plan.verdict, CoverageVerdict::Breached);
        assert_eq!(plan.gap_breach_count, 1);
        assert_eq!(plan.gaps[0].from_id, "b");
        assert_eq!(plan.gaps[0].excess_secs, 3 * 86_400);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::RpoBreached { .. })));
        assert!(plan.covered_permille.unwrap() < 1000);
        assert_eq!(plan.rpo_headroom_secs, 0);
    }

    #[test]
    fn failed_and_future_points_never_fake_coverage() {
        let now = 500_000;
        let mut failed = pt("bad", now - 60);
        failed.verified = Some(false);
        let points = vec![
            pt("old", now - 3 * 86_400),
            failed,
            pt("skew", now + 86_400),
        ];
        let plan = plan_coverage(&points, &CoveragePolicy::default(), now).unwrap();
        assert_eq!(plan.usable_points, 1);
        assert_eq!(plan.newest_usable_id.as_deref(), Some("old"));
        assert_eq!(plan.verdict, CoverageVerdict::Breached);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::VerificationFailedExcluded { count: 1 })));
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::FutureDatedExcluded { count: 1 })));
    }

    #[test]
    fn duplicate_ids_merge_keep_worst() {
        let now = 500_000;
        let mut good = pt("x", now - 60);
        good.verified = Some(true);
        let mut bad = pt("x", now - 120);
        bad.verified = Some(false);
        let plan = plan_coverage(&[good, bad], &CoveragePolicy::default(), now).unwrap();
        assert_eq!(plan.usable_points, 0);
        assert_eq!(plan.verdict, CoverageVerdict::NoCoverage);
    }

    #[test]
    fn verified_staleness_is_at_risk_not_breached() {
        let now = 30 * 86_400;
        let points = vec![
            verified("v", now - 10 * 86_400, LocationClass::Local),
            pt("fresh", now - 60),
        ];
        let plan = plan_coverage(&points, &CoveragePolicy::default(), now).unwrap();
        assert_eq!(plan.verdict, CoverageVerdict::AtRisk);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::VerifiedStale { .. })));
    }

    #[test]
    fn offsite_requirement_and_unknown_location_honesty() {
        let now = 500_000;
        let points = vec![pt("a", now - 60)];
        let policy = CoveragePolicy {
            require_offsite: true,
            ..Default::default()
        };
        let plan = plan_coverage(&points, &policy, now).unwrap();
        assert_eq!(plan.verdict, CoverageVerdict::Breached);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::LocationUnknown { count: 1 })));
    }

    #[test]
    fn rto_estimate_needs_a_rate() {
        let now = 500_000;
        let mut p = verified("a", now - 60, LocationClass::Local);
        p.logical_bytes = 10_000_000;
        let policy = CoveragePolicy {
            rto_secs: 60,
            restore_rate_bps: 100_000,
            ..Default::default()
        };
        let plan = plan_coverage(&[p.clone()], &policy, now).unwrap();
        assert_eq!(plan.rto_estimate_secs, Some(100));
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::RtoEstimateOverBudget { .. })));
        let no_rate = CoveragePolicy {
            restore_rate_bps: 0,
            ..policy
        };
        let plan = plan_coverage(&[p], &no_rate, now).unwrap();
        assert_eq!(plan.rto_estimate_secs, None);
        assert!(plan
            .findings
            .iter()
            .any(|f| matches!(f, CoverageFinding::RtoUnprovable)));
    }

    #[test]
    fn policy_text_round_trip_and_refusals() {
        let p = CoveragePolicy {
            rpo_secs: 3_600,
            require_offsite: true,
            min_location_classes: 2,
            ..Default::default()
        };
        assert_eq!(CoveragePolicy::from_text(&p.to_text()).unwrap(), p);
        assert!(CoveragePolicy::from_text("bogus=1").is_err());
        assert!(CoveragePolicy::from_text("rpo_secs=1\nrpo_secs=2").is_err());
        assert!(CoveragePolicy::from_text("rpo_secs=0").is_err());
        assert!(
            CoveragePolicy::from_text(&"x".repeat(MAX_COVERAGE_POLICY_TEXT_BYTES + 1)).is_err()
        );
    }

    #[test]
    fn projection_gets_no_verified_credit() {
        let now = 10 * 86_400;
        let points = vec![verified("a", now - 5 * 86_400, LocationClass::Local)];
        let plan = project_coverage(&points, &CoveragePolicy::default(), now, now).unwrap();
        // Fresh projected point fixes RPO age but verified age
        // (5 days, inside 7) and location stay honest.
        assert_eq!(plan.newest_usable_age_secs, Some(0));
        assert_eq!(plan.newest_verified_id.as_deref(), Some("a"));
        assert!(project_coverage(&points, &CoveragePolicy::default(), now, now - 1).is_err());
    }

    #[test]
    fn empty_and_caps() {
        let plan = plan_coverage(&[], &CoveragePolicy::default(), 100).unwrap();
        assert_eq!(plan.verdict, CoverageVerdict::NoCoverage);
        assert_eq!(plan.covered_permille, None);
        let many: Vec<_> = (0..=MAX_COVERAGE_POINTS)
            .map(|i| pt(&format!("p{i}"), 1))
            .collect();
        assert!(plan_coverage(&many, &CoveragePolicy::default(), 100).is_err());
    }
    #[test]
    fn proof16_policy_empty_and_noncanonical_numbers_refused() {
        assert!(CoveragePolicy::from_text("").is_err());
        assert!(CoveragePolicy::from_text("# only a comment\n").is_err());
        assert!(CoveragePolicy::from_text("rpo_secs=+3600\n").is_err());
        assert!(CoveragePolicy::from_text("rpo_secs=03600\n").is_err());
        assert!(CoveragePolicy::from_text("rpo_secs=3600\n").is_ok());
    }
    #[test]
    fn proof130_policy_text_exact_no_trim_repair() {
        // Writers emit exact `key=value`; padding is a second
        // spelling a text-comparing reader would miss.
        for bad in [
            " rpo_secs=3600\n",
            "rpo_secs=3600 \n",
            "rpo_secs =3600\n",
            "rpo_secs= 3600\n",
            "\trpo_secs=3600\n",
            "rpo_secs=3600\r\r\n",
            " # comment\nrpo_secs=3600\n",
            "\u{feff}rpo_secs=3600\n",
            "rpo_secs\u{200b}=3600\n",
            " \nrpo_secs=3600\n",
        ] {
            assert!(CoveragePolicy::from_text(bad).is_err(), "{bad:?}");
        }
        assert!(CoveragePolicy::from_text("# comment\n\nrpo_secs=3600\n").is_ok());
    }
}
