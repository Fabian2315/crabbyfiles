//! Fleet rollout-wave planner (Leap-13): should the next wave
//! advance, hold, halt, or roll back?
//!
//! What already existed is per-device: [`crate::channels`]
//! buckets one device against one rollout percentage, and
//! [`crate::update_plan`] / [`crate::entitlement`] compose that
//! into a single device's offer decision. What was missing is
//! the publisher-side wave discipline over a *fleet*: a wave
//! schedule (1% -> 10% -> 50% -> 100%), a soak time per wave, a
//! minimum outcome sample before failure rates mean anything, a
//! failure budget that halts expansion, and a rollback trigger
//! that is stricter than the halt trigger. This module is that
//! pure planner over caller-supplied aggregate outcomes:
//!
//! * [`plan_rollout`] — given the wave schedule, when the
//!   current wave started, and aggregate outcomes so far
//!   (offered / installed / failed / rolled back), decide
//!   `Advance` / `Hold` (soak or sample not met, with the exact
//!   earliest advance time and missing sample) / `Halt`
//!   (failure budget exceeded: stop expanding, keep the current
//!   wave) / `RollbackRecommended` (rollback-trigger failure
//!   rate: the plan recommends withdrawing the wave; executing
//!   a rollback stays with the signed-manifest rollback planner
//!   in [`crate::channels`], never with this module) /
//!   `Complete` (100% wave soaked clean).
//! * [`device_wave_decision`] — whether one device is inside
//!   the current wave, the next wave, or beyond, reusing the
//!   existing deterministic [`crate::rollout_bucket`] so the
//!   fleet plan and the per-device gate can never disagree
//!   about bucketing. The device id is hashed locally only;
//!   nothing here transmits or records it (no telemetry).
//! * [`plan_channel_promotion`] — the beta -> stable gate:
//!   soak days, minimum installs, failure ceiling and open
//!   critical-issue count, each named when unmet, so promotion
//!   is a checklist with evidence instead of a date on a wall.
//!
//! Honest limits: outcomes are caller-supplied aggregates. This
//! module cannot verify them, fetches nothing, installs
//! nothing, and its `Advance` is advice to a publisher/host —
//! the signed manifest's rollout percentage remains the
//! enforcement point on each device. Failure rates use integer
//! permille over *completed* attempts (installed + failed);
//! offered-but-not-attempted devices never dilute the rate.
//!
//! Hostile-input posture: wave schedules are validated
//! (strictly increasing, 1..=100, ends at 100, capped count),
//! outcome counts are checked for internal consistency
//! (installed+failed cannot exceed offered; rolled back cannot
//! exceed installed), app ids are length-capped, and all rate
//! math is integer with saturating/widening arithmetic.

use crate::channels::rollout_bucket;
use crate::state::valid_app_id;

/// Most waves one schedule may carry.
pub const MAX_ROLLOUT_WAVES: usize = 16;
/// Longest app id the planner accepts.
pub const MAX_ROLLOUT_APP_ID_CHARS: usize = 128;

/// One wave of a staged rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RolloutWaveSpec {
    /// Cumulative percent of devices included at this wave.
    pub percent: u8,
    /// Minimum seconds this wave must soak before advancing.
    pub soak_secs: u64,
    /// Minimum completed attempts (installed+failed) before
    /// the failure rate is trusted for an advance decision.
    pub min_sample: u64,
}

/// The full wave discipline for one release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloutSchedule {
    pub waves: Vec<RolloutWaveSpec>,
    /// Failure permille (of completed attempts) above which
    /// expansion halts. 50 = 5%.
    pub halt_failure_permille: u32,
    /// Failure permille above which rollback is recommended.
    /// Must be >= the halt threshold.
    pub rollback_failure_permille: u32,
    /// Rolled-back permille (of installed) above which rollback
    /// is recommended regardless of install failures.
    pub rollback_rolled_back_permille: u32,
}

impl Default for RolloutSchedule {
    fn default() -> Self {
        Self {
            waves: vec![
                RolloutWaveSpec {
                    percent: 1,
                    soak_secs: 86_400,
                    min_sample: 20,
                },
                RolloutWaveSpec {
                    percent: 10,
                    soak_secs: 86_400,
                    min_sample: 100,
                },
                RolloutWaveSpec {
                    percent: 50,
                    soak_secs: 2 * 86_400,
                    min_sample: 500,
                },
                RolloutWaveSpec {
                    percent: 100,
                    soak_secs: 0,
                    min_sample: 0,
                },
            ],
            halt_failure_permille: 50,
            rollback_failure_permille: 200,
            rollback_rolled_back_permille: 100,
        }
    }
}

impl RolloutSchedule {
    pub fn validate(&self) -> Result<(), String> {
        if self.waves.is_empty() {
            return Err("rollout schedule has no waves".into());
        }
        if self.waves.len() > MAX_ROLLOUT_WAVES {
            return Err(format!("rollout schedule over {MAX_ROLLOUT_WAVES} waves"));
        }
        let mut prev = 0u8;
        for wave in &self.waves {
            if wave.percent == 0 || wave.percent > 100 {
                return Err(format!("wave percent {} outside 1..=100", wave.percent));
            }
            if wave.percent <= prev {
                return Err("wave percents must strictly increase".into());
            }
            prev = wave.percent;
        }
        if prev != 100 {
            return Err("final rollout wave must reach 100%".into());
        }
        for (name, v) in [
            ("halt_failure_permille", self.halt_failure_permille),
            ("rollback_failure_permille", self.rollback_failure_permille),
            (
                "rollback_rolled_back_permille",
                self.rollback_rolled_back_permille,
            ),
        ] {
            if v > 1000 {
                return Err(format!("{name} {v} over 1000 permille"));
            }
        }
        if self.rollback_failure_permille < self.halt_failure_permille {
            return Err("rollback threshold below halt threshold".into());
        }
        Ok(())
    }
}

/// Aggregate outcomes for the current wave, caller-supplied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaveOutcomes {
    pub offered: u64,
    pub installed: u64,
    pub failed: u64,
    pub rolled_back: u64,
}

impl WaveOutcomes {
    pub fn completed(&self) -> u64 {
        self.installed.saturating_add(self.failed)
    }
    pub fn failure_permille(&self) -> Option<u32> {
        // Widen before adding: saturating u64 addition would
        // let hostile counts (installed = u64::MAX, failed = 1)
        // report a 1000-permille rate for a ~0% failure share.
        let completed = self.installed as u128 + self.failed as u128;
        if completed == 0 {
            None
        } else {
            Some(((self.failed as u128 * 1000) / completed) as u32)
        }
    }
    pub fn rolled_back_permille(&self) -> Option<u32> {
        if self.installed == 0 {
            None
        } else {
            Some(((self.rolled_back as u128 * 1000) / self.installed as u128) as u32)
        }
    }
    fn validate(&self) -> Result<(), String> {
        if self.installed as u128 + self.failed as u128 > self.offered as u128 {
            return Err(format!(
                "outcomes inconsistent: {} completed over {} offered",
                self.completed(),
                self.offered
            ));
        }
        if self.rolled_back > self.installed {
            return Err("outcomes inconsistent: rolled back over installed".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RolloutDecision {
    /// Soak + sample met, failure budget intact: expand to
    /// `next_percent` (advice; the signed manifest enforces).
    Advance { next_percent: u8 },
    /// Keep the current wave; named blockers say why and when.
    Hold,
    /// Failure budget exceeded: stop expanding, keep current
    /// wave devices as they are, investigate.
    Halt,
    /// Rollback trigger exceeded: recommend withdrawing via
    /// the signed rollback path; this plan executes nothing.
    RollbackRecommended,
    /// Final 100% wave reached and clean.
    Complete,
}

impl RolloutDecision {
    pub fn name(self) -> &'static str {
        match self {
            Self::Advance { .. } => "advance",
            Self::Hold => "hold",
            Self::Halt => "halt",
            Self::RollbackRecommended => "rollback-recommended",
            Self::Complete => "complete",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RolloutBlocker {
    SoakRemaining {
        ready_unix: u64,
        remaining_secs: u64,
    },
    SampleShort {
        have: u64,
        need: u64,
    },
    FailureBudgetExceeded {
        permille: u32,
        budget_permille: u32,
    },
    RollbackTrigger {
        permille: u32,
        budget_permille: u32,
    },
    RolledBackTrigger {
        permille: u32,
        budget_permille: u32,
    },
    WaveStartedInFuture,
}

impl RolloutBlocker {
    pub fn explain(&self) -> String {
        match self {
            Self::SoakRemaining {
                ready_unix,
                remaining_secs,
            } => format!("soak not met: {remaining_secs}s left (ready at unix {ready_unix})"),
            Self::SampleShort { have, need } => {
                format!("outcome sample {have} under the {need} minimum")
            }
            Self::FailureBudgetExceeded {
                permille,
                budget_permille,
            } => format!("failure rate {permille} permille over the {budget_permille} halt budget"),
            Self::RollbackTrigger {
                permille,
                budget_permille,
            } => format!(
                "failure rate {permille} permille over the {budget_permille} rollback trigger"
            ),
            Self::RolledBackTrigger {
                permille,
                budget_permille,
            } => format!("rolled-back rate {permille} permille over the {budget_permille} trigger"),
            Self::WaveStartedInFuture => {
                "wave start is in the future (clock skew?); holding".into()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloutPlan {
    pub app_id: String,
    pub current_wave: usize,
    pub current_percent: u8,
    pub decision: RolloutDecision,
    pub blockers: Vec<RolloutBlocker>,
    pub failure_permille: Option<u32>,
    pub rolled_back_permille: Option<u32>,
    pub completed: u64,
    /// Earliest time an advance could be reconsidered on soak
    /// grounds alone (sample/failure may still block).
    pub earliest_advance_unix: Option<u64>,
}

impl RolloutPlan {
    pub fn summary(&self) -> String {
        format!(
            "rollout {} wave {} ({}%): {} ({} completed, failure {} permille, {} blocker(s))",
            self.app_id,
            self.current_wave,
            self.current_percent,
            self.decision.name(),
            self.completed,
            self.failure_permille
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".into()),
            self.blockers.len()
        )
    }
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(self.blockers.iter().map(|b| b.explain()));
        lines
    }
}

/// Decide the next step for the wave currently at
/// `current_wave` (index into `schedule.waves`), started at
/// `wave_started_unix`, judged at `now_unix`.
pub fn plan_rollout(
    app_id: &str,
    schedule: &RolloutSchedule,
    current_wave: usize,
    wave_started_unix: u64,
    outcomes: &WaveOutcomes,
    now_unix: u64,
) -> Result<RolloutPlan, String> {
    if !valid_app_id(app_id) {
        return Err("app id is not a valid store app id".into());
    }
    schedule.validate()?;
    outcomes.validate()?;
    let wave = schedule
        .waves
        .get(current_wave)
        .ok_or_else(|| format!("wave index {current_wave} outside the schedule"))?;

    let failure = outcomes.failure_permille();
    let rolled = outcomes.rolled_back_permille();
    let mut blockers = Vec::new();

    // Rollback triggers first: they outrank soak/sample, and a
    // small-but-catastrophic sample still counts once it clears
    // the wave's minimum sample (below it, rates are noise and
    // the decision is Hold, never a panic rollback).
    // Zero completed attempts is zero evidence: it never
    // advances and never completes, even when a wave's
    // configured minimum sample is 0 (the default final wave).
    let sample_met = outcomes.completed() > 0 && outcomes.completed() >= wave.min_sample;
    if sample_met {
        if let Some(p) = failure {
            if p > schedule.rollback_failure_permille {
                blockers.push(RolloutBlocker::RollbackTrigger {
                    permille: p,
                    budget_permille: schedule.rollback_failure_permille,
                });
            } else if p > schedule.halt_failure_permille {
                blockers.push(RolloutBlocker::FailureBudgetExceeded {
                    permille: p,
                    budget_permille: schedule.halt_failure_permille,
                });
            }
        }
        if let Some(p) = rolled {
            if p > schedule.rollback_rolled_back_permille {
                blockers.push(RolloutBlocker::RolledBackTrigger {
                    permille: p,
                    budget_permille: schedule.rollback_rolled_back_permille,
                });
            }
        }
    }

    let earliest_advance_unix = wave_started_unix.checked_add(wave.soak_secs);
    if wave_started_unix > now_unix {
        blockers.push(RolloutBlocker::WaveStartedInFuture);
    } else {
        match earliest_advance_unix {
            Some(ready) if now_unix < ready => {
                blockers.push(RolloutBlocker::SoakRemaining {
                    ready_unix: ready,
                    remaining_secs: ready - now_unix,
                });
            }
            // Ready time overflows u64: the soak cannot have
            // elapsed at any representable now. Saturating
            // addition would call it elapsed at u64::MAX.
            None => blockers.push(RolloutBlocker::SoakRemaining {
                ready_unix: u64::MAX,
                remaining_secs: u64::MAX.saturating_sub(now_unix).max(1),
            }),
            _ => {}
        }
    }
    if !sample_met {
        blockers.push(RolloutBlocker::SampleShort {
            have: outcomes.completed(),
            need: wave.min_sample.max(1),
        });
    }

    let has_rollback = blockers.iter().any(|b| {
        matches!(
            b,
            RolloutBlocker::RollbackTrigger { .. } | RolloutBlocker::RolledBackTrigger { .. }
        )
    });
    let has_halt = blockers
        .iter()
        .any(|b| matches!(b, RolloutBlocker::FailureBudgetExceeded { .. }));
    let decision = if has_rollback {
        RolloutDecision::RollbackRecommended
    } else if has_halt {
        RolloutDecision::Halt
    } else if !blockers.is_empty() {
        RolloutDecision::Hold
    } else if wave.percent >= 100 {
        RolloutDecision::Complete
    } else {
        RolloutDecision::Advance {
            next_percent: schedule.waves[current_wave + 1].percent,
        }
    };

    Ok(RolloutPlan {
        app_id: app_id.into(),
        current_wave,
        current_percent: wave.percent,
        decision,
        blockers,
        failure_permille: failure,
        rolled_back_permille: rolled,
        completed: outcomes.completed(),
        earliest_advance_unix,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceWave {
    /// Bucket inside the current wave percent.
    InCurrentWave { bucket: u8 },
    /// Outside current, inside the next wave percent.
    InNextWave { bucket: u8 },
    /// Beyond the next wave (or no next wave exists).
    Later { bucket: u8 },
}

/// Where one device falls relative to the current/next wave,
/// using the same bucket math as the per-device gate.
pub fn device_wave_decision(
    app_id: &str,
    device_id: &str,
    schedule: &RolloutSchedule,
    current_wave: usize,
) -> Result<DeviceWave, String> {
    if !valid_app_id(app_id) {
        return Err("app id is not a valid store app id".into());
    }
    if device_id.is_empty() {
        // Matches the facade rule: no device id, no partial-wave
        // guess. The caller must supply the persisted id.
        return Err("device id required for wave bucketing".into());
    }
    schedule.validate()?;
    let wave = schedule
        .waves
        .get(current_wave)
        .ok_or_else(|| format!("wave index {current_wave} outside the schedule"))?;
    let bucket = rollout_bucket(app_id, device_id);
    if bucket < wave.percent {
        Ok(DeviceWave::InCurrentWave { bucket })
    } else if schedule
        .waves
        .get(current_wave + 1)
        .is_some_and(|next| bucket < next.percent)
    {
        Ok(DeviceWave::InNextWave { bucket })
    } else {
        Ok(DeviceWave::Later { bucket })
    }
}

/// Beta -> stable promotion gate inputs (caller-supplied
/// aggregates from the beta channel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromotionGate {
    pub min_soak_secs: u64,
    pub min_installs: u64,
    pub max_failure_permille: u32,
    pub max_open_critical: u64,
}

impl Default for PromotionGate {
    fn default() -> Self {
        Self {
            min_soak_secs: 7 * 86_400,
            min_installs: 100,
            max_failure_permille: 20,
            max_open_critical: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PromotionFacts {
    pub beta_started_unix: u64,
    pub installs: u64,
    pub failures: u64,
    pub open_critical: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionPlan {
    pub promotable: bool,
    pub unmet: Vec<String>,
    pub failure_permille: Option<u32>,
    pub soak_secs: u64,
}

impl PromotionPlan {
    pub fn summary(&self) -> String {
        if self.promotable {
            format!(
                "promotion: promotable (soak {}s, failure {} permille)",
                self.soak_secs,
                self.failure_permille
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "unknown".into())
            )
        } else {
            format!("promotion: held: {}", self.unmet.join("; "))
        }
    }
}

/// Judge beta -> stable promotion. Pure checklist; promoting
/// (signing/publishing a stable manifest) stays with the
/// publisher pipeline, never this planner.
pub fn plan_channel_promotion(
    gate: &PromotionGate,
    facts: &PromotionFacts,
    now_unix: u64,
) -> Result<PromotionPlan, String> {
    if gate.max_failure_permille > 1000 {
        return Err("max_failure_permille over 1000".into());
    }
    // Any (installs, failures) pair is consistent as counts;
    // the rate below widens to u128 so hostile extremes
    // cannot saturate into a false 1000-permille rate.
    let mut unmet = Vec::new();
    let soak_secs = now_unix.saturating_sub(facts.beta_started_unix);
    if facts.beta_started_unix > now_unix {
        unmet.push("beta start is in the future (clock skew?)".into());
    } else if soak_secs < gate.min_soak_secs {
        unmet.push(format!(
            "soak {soak_secs}s under the {}s minimum",
            gate.min_soak_secs
        ));
    }
    if facts.installs < gate.min_installs {
        unmet.push(format!(
            "installs {} under the {} minimum",
            facts.installs, gate.min_installs
        ));
    }
    let attempts = facts.installs as u128 + facts.failures as u128;
    let failure_permille = if attempts == 0 {
        None
    } else {
        Some(((facts.failures as u128 * 1000) / attempts) as u32)
    };
    match failure_permille {
        None => unmet.push("no completed attempts; failure rate unknown".into()),
        Some(p) if p > gate.max_failure_permille => unmet.push(format!(
            "failure rate {p} permille over the {} ceiling",
            gate.max_failure_permille
        )),
        _ => {}
    }
    if facts.open_critical > gate.max_open_critical {
        unmet.push(format!(
            "{} open critical issue(s) over the {} allowed",
            facts.open_critical, gate.max_open_critical
        ));
    }
    Ok(PromotionPlan {
        promotable: unmet.is_empty(),
        unmet,
        failure_permille,
        soak_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcomes(offered: u64, installed: u64, failed: u64, rolled_back: u64) -> WaveOutcomes {
        WaveOutcomes {
            offered,
            installed,
            failed,
            rolled_back,
        }
    }

    #[test]
    fn advance_after_soak_and_sample_clean() {
        let schedule = RolloutSchedule::default();
        let plan = plan_rollout(
            "crabby-files",
            &schedule,
            0,
            1_000_000,
            &outcomes(100, 97, 1, 0),
            1_000_000 + 86_400,
        )
        .unwrap();
        assert_eq!(plan.decision, RolloutDecision::Advance { next_percent: 10 });
        assert!(plan.blockers.is_empty());
    }

    #[test]
    fn hold_names_soak_and_sample() {
        let schedule = RolloutSchedule::default();
        let plan = plan_rollout(
            "app",
            &schedule,
            1,
            1_000_000,
            &outcomes(10, 5, 0, 0),
            1_000_000 + 3_600,
        )
        .unwrap();
        assert_eq!(plan.decision, RolloutDecision::Hold);
        assert!(plan
            .blockers
            .iter()
            .any(|b| matches!(b, RolloutBlocker::SoakRemaining { .. })));
        assert!(plan
            .blockers
            .iter()
            .any(|b| matches!(b, RolloutBlocker::SampleShort { have: 5, need: 100 })));
        assert_eq!(plan.earliest_advance_unix, Some(1_000_000 + 86_400));
    }

    #[test]
    fn halt_and_rollback_thresholds() {
        let schedule = RolloutSchedule::default();
        // 10% failures: over 5% halt, under 20% rollback.
        let halt = plan_rollout(
            "app",
            &schedule,
            0,
            0,
            &outcomes(200, 90, 10, 0),
            10 * 86_400,
        )
        .unwrap();
        assert_eq!(halt.decision, RolloutDecision::Halt);
        // 30% failures: rollback recommended.
        let rb = plan_rollout(
            "app",
            &schedule,
            0,
            0,
            &outcomes(200, 70, 30, 0),
            10 * 86_400,
        )
        .unwrap();
        assert_eq!(rb.decision, RolloutDecision::RollbackRecommended);
        // Rolled-back trigger alone also recommends rollback.
        let rbb = plan_rollout(
            "app",
            &schedule,
            0,
            0,
            &outcomes(200, 100, 0, 20),
            10 * 86_400,
        )
        .unwrap();
        assert_eq!(rbb.decision, RolloutDecision::RollbackRecommended);
    }

    #[test]
    fn tiny_sample_never_panic_rollbacks() {
        let schedule = RolloutSchedule::default();
        // 1/1 failed but under min_sample 20: Hold, not rollback.
        let plan =
            plan_rollout("app", &schedule, 0, 0, &outcomes(5, 0, 1, 0), 10 * 86_400).unwrap();
        assert_eq!(plan.decision, RolloutDecision::Hold);
        assert_eq!(plan.failure_permille, Some(1000));
    }

    #[test]
    fn offered_never_dilutes_failure_rate() {
        let o = outcomes(10_000, 90, 10, 0);
        assert_eq!(o.failure_permille(), Some(100));
    }

    #[test]
    fn complete_at_full_wave() {
        let schedule = RolloutSchedule::default();
        let plan =
            plan_rollout("app", &schedule, 3, 0, &outcomes(1_000, 990, 2, 0), 86_400).unwrap();
        assert_eq!(plan.decision, RolloutDecision::Complete);
    }

    #[test]
    fn schedule_and_outcome_validation() {
        let mut bad = RolloutSchedule::default();
        bad.waves[3].percent = 90;
        assert!(bad.validate().is_err());
        let mut bad2 = RolloutSchedule::default();
        bad2.rollback_failure_permille = 10;
        assert!(bad2.validate().is_err());
        assert!(plan_rollout(
            "app",
            &RolloutSchedule::default(),
            0,
            0,
            &outcomes(10, 9, 2, 0),
            0
        )
        .is_err());
        assert!(plan_rollout(
            "app",
            &RolloutSchedule::default(),
            99,
            0,
            &outcomes(0, 0, 0, 0),
            0
        )
        .is_err());
    }

    #[test]
    fn device_wave_matches_bucket_gate() {
        let schedule = RolloutSchedule::default();
        // At the 100% wave every device is in-wave.
        for device in ["dev-a", "dev-b", "dev-c"] {
            assert!(matches!(
                device_wave_decision("app", device, &schedule, 3).unwrap(),
                DeviceWave::InCurrentWave { .. }
            ));
        }
        assert!(device_wave_decision("app", "", &schedule, 0).is_err());
        // Bucket consistency with the per-device gate.
        let bucket = rollout_bucket("app", "dev-a");
        match device_wave_decision("app", "dev-a", &schedule, 0).unwrap() {
            DeviceWave::InCurrentWave { bucket: b } => {
                assert_eq!(b, bucket);
                assert!(b < 1);
            }
            DeviceWave::InNextWave { bucket: b } => {
                assert_eq!(b, bucket);
                assert!((1..10).contains(&b));
            }
            DeviceWave::Later { bucket: b } => assert!(b >= 10),
        }
    }

    #[test]
    fn promotion_gate_checklist() {
        let gate = PromotionGate::default();
        let now = 30 * 86_400;
        let good = PromotionFacts {
            beta_started_unix: now - 8 * 86_400,
            installs: 500,
            failures: 5,
            open_critical: 0,
        };
        assert!(
            plan_channel_promotion(&gate, &good, now)
                .unwrap()
                .promotable
        );
        let bad = PromotionFacts {
            beta_started_unix: now - 86_400,
            installs: 10,
            failures: 5,
            open_critical: 2,
        };
        let plan = plan_channel_promotion(&gate, &bad, now).unwrap();
        assert!(!plan.promotable);
        assert_eq!(plan.unmet.len(), 4, "{:?}", plan.unmet);
    }

    #[test]
    fn proof56_zero_evidence_never_advances_or_completes() {
        let schedule = RolloutSchedule::default();
        // Final wave, zero outcomes: not "soaked clean".
        let plan = plan_rollout("app", &schedule, 3, 0, &outcomes(0, 0, 0, 0), 86_400).unwrap();
        assert_eq!(plan.decision, RolloutDecision::Hold, "{plan:?}");
        // A schedule whose waves demand no sample still needs
        // some evidence before advancing.
        let lax = RolloutSchedule {
            waves: vec![
                RolloutWaveSpec {
                    percent: 50,
                    soak_secs: 0,
                    min_sample: 0,
                },
                RolloutWaveSpec {
                    percent: 100,
                    soak_secs: 0,
                    min_sample: 0,
                },
            ],
            ..RolloutSchedule::default()
        };
        let plan = plan_rollout("app", &lax, 0, 0, &outcomes(0, 0, 0, 0), 0).unwrap();
        assert_eq!(plan.decision, RolloutDecision::Hold, "{plan:?}");
        // Soak arithmetic must not wrap/saturate into "elapsed".
        let plan = plan_rollout(
            "app",
            &schedule,
            0,
            u64::MAX - 10,
            &outcomes(100, 99, 0, 0),
            u64::MAX,
        )
        .unwrap();
        assert_eq!(plan.decision, RolloutDecision::Hold, "{plan:?}");
        // Hostile app ids and overflowing outcome counts refuse.
        assert!(plan_rollout("app\nfake", &schedule, 0, 0, &outcomes(0, 0, 0, 0), 0).is_err());
        assert!(device_wave_decision("../app", "dev", &schedule, 0).is_err());
        assert!(plan_rollout(
            "app",
            &schedule,
            0,
            0,
            &outcomes(u64::MAX, u64::MAX, 1, 0),
            10 * 86_400
        )
        .is_err());
    }
}
