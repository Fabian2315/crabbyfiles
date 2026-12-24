//! Drift reconciliation between the quick-settings model and
//! probed hardware reality.
//!
//! `probe::Probe::seed_state` runs once at startup. After
//! that, the world moves without asking: the user toggles
//! Wi-Fi in another tool, a hardware brightness key changes
//! the backlight, rfkill blocks radios, the governor changes.
//! The panel then shows stale state as if it were measured.
//!
//! This module is the periodic re-sync:
//! - [`detect_drift`] compares model vs probe field by field
//!   and reports each divergence with its source, distinguishing
//!   "hardware changed under us" from "hardware absent" (absent
//!   is not drift; the model value is a preference, labelled).
//! - Two resolution policies: [`ReconcilePolicy::AdoptActual`]
//!   (default; reality wins, model updated, no commands run)
//!   and [`ReconcilePolicy::EnforceModel`] (model wins;
//!   returns the [`Change`] list the caller must still plan +
//!   confirm through the existing mutation/backend path —
//!   reconcile never executes anything itself).
//! - Slider tolerance: brightness within a few percent is
//!   rounding between sysfs steps, not drift worth flapping
//!   the UI over.
//! - Schedule evaluation: night-light / DND day schedules are
//!   evaluated against a caller-supplied minute-of-day and
//!   folded into the same drift report, so one tick function
//!   drives probe sync + schedules together.
//! - Battery guard: on low battery with a performance
//!   profile, a suggestion (not a change) is reported.
//!
//! Honest limits: probe fields are only as real as their
//! sources (see `probe`); volume/mute have no probe source
//! yet and are reported `Unprobed`, never assumed in sync.
//! No telemetry; everything is local state comparison.

use crate::model::{Change, PowerProfile, QuickState, Slider, Toggle};
use crate::probe::Probe;

/// Brightness differences at or below this are sysfs step
/// rounding, not drift.
pub const BRIGHTNESS_TOLERANCE_PCT: u8 = 3;
pub const LOW_BATTERY_PCT: u8 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcilePolicy {
    /// Hardware reality wins; update the model.
    AdoptActual,
    /// Model wins; return changes to plan + confirm.
    EnforceModel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriftKind {
    Toggle {
        toggle: Toggle,
        model: bool,
        actual: bool,
    },
    Brightness {
        model: u8,
        actual: u8,
    },
    PowerProfile {
        model: PowerProfile,
        actual: PowerProfile,
    },
    /// A schedule says this local toggle should be on/off now.
    Schedule {
        toggle: Toggle,
        should_be: bool,
    },
    /// No probe source exists; sync state unknown.
    Unprobed {
        what: &'static str,
    },
    /// Advice only; never auto-applied under either policy.
    Suggestion {
        text: String,
    },
}

impl DriftKind {
    pub fn label(&self) -> String {
        match self {
            DriftKind::Toggle {
                toggle,
                model,
                actual,
            } => format!(
                "{}: panel shows {}, hardware is {}",
                toggle.label(),
                if *model { "on" } else { "off" },
                if *actual { "on" } else { "off" }
            ),
            DriftKind::Brightness { model, actual } => {
                format!(
                    "Brightness: panel shows {}%, hardware is {}%",
                    (*model).min(100),
                    (*actual).min(100)
                )
            }
            DriftKind::PowerProfile { model, actual } => format!(
                "Power profile: panel shows {}, governor implies {}",
                model.label(),
                actual.label()
            ),
            DriftKind::Schedule { toggle, should_be } => format!(
                "{} schedule: should be {} now",
                toggle.label(),
                if *should_be { "on" } else { "off" }
            ),
            DriftKind::Unprobed { what } => format!("{what}: no probe source, sync unknown"),
            DriftKind::Suggestion { text } => text.clone(),
        }
    }
    /// Drift that a policy can resolve (vs informational).
    pub fn actionable(&self) -> bool {
        matches!(
            self,
            DriftKind::Toggle { .. }
                | DriftKind::Brightness { .. }
                | DriftKind::PowerProfile { .. }
                | DriftKind::Schedule { .. }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriftReport {
    pub entries: Vec<DriftKind>,
}

impl DriftReport {
    pub fn actionable(&self) -> usize {
        self.entries.iter().filter(|e| e.actionable()).count()
    }
    pub fn in_sync(&self) -> bool {
        self.actionable() == 0
    }
    pub fn summary(&self) -> String {
        if self.in_sync() {
            "No drift in probed fields (volume/mute/bluetooth unprobed)".into()
        } else {
            format!(
                "{} setting{} drifted from hardware",
                self.actionable(),
                if self.actionable() == 1 { "" } else { "s" }
            )
        }
    }
}

/// Compare model vs probe (+ schedules at `minute_of_day`,
/// when supplied). Pure: mutates nothing.
pub fn detect_drift(state: &QuickState, probe: &Probe, minute_of_day: Option<u32>) -> DriftReport {
    let mut entries = Vec::new();
    // Wifi operstate is association, not radio power, and the
    // CPU governor is not the power profile: neither is drift
    // evidence (see probe). rfkill/brightness/schedules are.
    if let Some(blocked) = probe.rfkill_blocked {
        if state.airplane != blocked {
            entries.push(DriftKind::Toggle {
                toggle: Toggle::Airplane,
                model: state.airplane,
                actual: blocked,
            });
        }
    }
    if let Some(actual) = probe.brightness_pct {
        // Clamp the model through the slider accessor and
        // only the top of the probe value: a forged probe
        // over 100 would otherwise drift forever (adoption
        // clamps to 100, the next tick still compares
        // against 255). Actual 0 is a real dark panel, not
        // the slider floor (proof15): clamping it up to the
        // floor reported a model at the floor as in sync
        // with a dark screen.
        let actual = actual.min(100);
        // Likewise the model side: a forged pub-field value
        // over 100 must never be announced (or, under
        // EnforceModel, enforced) raw (proof17). The slider
        // accessor caps only the top, preserving the
        // model-floor vs actual-0 distinction above.
        let model = state.slider(Slider::Brightness);
        if model.abs_diff(actual) > BRIGHTNESS_TOLERANCE_PCT {
            entries.push(DriftKind::Brightness { model, actual });
        }
    }
    // An out-of-range minute is a broken clock reading, not
    // a time to wrap into the day and flip schedules on.
    if let Some(minute) = minute_of_day.filter(|m| *m < 24 * 60) {
        if let Some(sched) = &state.night_schedule.filter(|s| !s.is_empty()) {
            let should_be = sched.is_active(minute);
            if state.night_light != should_be {
                entries.push(DriftKind::Schedule {
                    toggle: Toggle::NightLight,
                    should_be,
                });
            }
        }
        if let Some(sched) = &state.dnd_schedule.filter(|s| !s.is_empty()) {
            let should_be = sched.is_active(minute);
            if state.dnd != should_be {
                entries.push(DriftKind::Schedule {
                    toggle: Toggle::DoNotDisturb,
                    should_be,
                });
            }
        }
    }
    // Battery guard: advice, never a change.
    if let Some(b) = &probe.battery {
        if b.percent.min(100) <= LOW_BATTERY_PCT
            && !b.plugged
            && state.power_profile == PowerProfile::Performance
        {
            entries.push(DriftKind::Suggestion {
                text: format!(
                    "Battery {}% and unplugged on Performance profile; Power Saver would extend runtime",
                    b.percent
                ),
            });
        }
    }
    entries.push(DriftKind::Unprobed {
        what: "Volume/mute/bluetooth/wifi-power/power-profile",
    });
    DriftReport { entries }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReconcileOutcome {
    pub report: DriftReport,
    /// Changes the caller must plan + confirm (EnforceModel
    /// hardware drift only; schedule/local changes are
    /// applied directly and listed in `applied_local`).
    pub changes_to_confirm: Vec<Change>,
    /// Local-preference changes already applied to the model
    /// (schedules, AdoptActual updates are not listed here;
    /// they are model sync, not user changes).
    pub applied_local: Vec<Change>,
    pub model_updated: bool,
}

/// Resolve drift under a policy. AdoptActual mutates the
/// model to match hardware (and applies due schedules, which
/// are Crabby-local preferences). EnforceModel leaves
/// hardware fields alone and returns the changes to confirm;
/// schedules still apply locally under both policies because
/// they are the user's own stated preference.
pub fn reconcile(
    state: &mut QuickState,
    probe: &Probe,
    minute_of_day: Option<u32>,
    policy: ReconcilePolicy,
) -> ReconcileOutcome {
    let report = detect_drift(state, probe, minute_of_day);
    let mut outcome = ReconcileOutcome {
        report: report.clone(),
        ..Default::default()
    };
    for entry in &report.entries {
        match entry {
            DriftKind::Toggle { toggle, actual, .. } => match policy {
                ReconcilePolicy::AdoptActual => {
                    if *toggle == Toggle::Airplane {
                        // Save/restore radios like a real toggle.
                        state.apply(&Change::Toggle(*toggle, *actual));
                    } else {
                        state.set_persisted_toggle(*toggle, *actual);
                    }
                    outcome.model_updated = true;
                }
                ReconcilePolicy::EnforceModel => {
                    outcome
                        .changes_to_confirm
                        .push(Change::Toggle(*toggle, state.get(*toggle)));
                }
            },
            DriftKind::Brightness { actual, .. } => match policy {
                ReconcilePolicy::AdoptActual => {
                    // Only claim an update that changed the
                    // model (proof22): adopting a dark panel
                    // (0) clamps back to the floor, and
                    // claiming updated every tick never
                    // converges.
                    let before = state.brightness;
                    state.set_persisted_slider(Slider::Brightness, *actual);
                    if state.brightness != before {
                        outcome.model_updated = true;
                    }
                }
                ReconcilePolicy::EnforceModel => {
                    // A below-floor model value is not a
                    // confirmable change (proof22): the
                    // backend refuses it.
                    if state.brightness >= Slider::Brightness.floor() {
                        outcome.changes_to_confirm.push(Change::Slider(
                            Slider::Brightness,
                            state.slider(Slider::Brightness),
                        ));
                    }
                }
            },
            DriftKind::PowerProfile { actual, .. } => match policy {
                ReconcilePolicy::AdoptActual => {
                    state.power_profile = *actual;
                    outcome.model_updated = true;
                }
                ReconcilePolicy::EnforceModel => {
                    outcome
                        .changes_to_confirm
                        .push(Change::PowerProfile(state.power_profile));
                }
            },
            DriftKind::Schedule { toggle, should_be } => {
                state.apply(&Change::Toggle(*toggle, *should_be));
                outcome
                    .applied_local
                    .push(Change::Toggle(*toggle, *should_be));
                outcome.model_updated = true;
            }
            DriftKind::Unprobed { .. } | DriftKind::Suggestion { .. } => {}
        }
    }
    if outcome.model_updated {
        state.repair_invariants();
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Battery, DaySchedule};

    fn probe() -> Probe {
        Probe {
            wifi_present: true,
            wifi_up: true,
            brightness_pct: Some(70),
            ..Default::default()
        }
    }

    #[test]
    fn in_sync_when_matching() {
        let state = QuickState::default();
        let report = detect_drift(&state, &probe(), None);
        assert!(report.in_sync(), "{:?}", report.entries);
        assert!(report.summary().contains("No drift in probed fields"));
    }

    #[test]
    fn adopt_actual_updates_model() {
        let mut state = QuickState::default();
        let mut p = probe();
        p.rfkill_blocked = Some(true);
        p.brightness_pct = Some(30);
        let out = reconcile(&mut state, &p, None, ReconcilePolicy::AdoptActual);
        assert_eq!(out.report.actionable(), 2);
        assert!(state.airplane && !state.wifi);
        assert_eq!(state.brightness, 30);
        assert!(out.changes_to_confirm.is_empty());
        assert!(detect_drift(&state, &p, None).in_sync());
    }

    #[test]
    fn enforce_model_returns_changes_without_mutating() {
        let mut state = QuickState::default();
        let mut p = probe();
        p.rfkill_blocked = Some(true);
        p.brightness_pct = Some(30);
        // Operstate/governor are hints, not drift evidence.
        p.wifi_up = false;
        p.cpu_governor = Some("powersave".into());
        let out = reconcile(&mut state, &p, None, ReconcilePolicy::EnforceModel);
        assert!(state.wifi && !state.airplane);
        assert_eq!(out.changes_to_confirm.len(), 2);
        assert!(out
            .changes_to_confirm
            .contains(&Change::Toggle(Toggle::Airplane, false)));
    }

    #[test]
    fn brightness_tolerance_and_absent_hardware() {
        let state = QuickState::default(); // brightness 70
        let mut p = probe();
        p.brightness_pct = Some(72);
        assert!(detect_drift(&state, &p, None).in_sync());
        p.brightness_pct = None;
        p.wifi_present = false;
        p.wifi_up = false;
        assert!(detect_drift(&state, &p, None).in_sync());
    }

    #[test]
    fn schedules_apply_under_both_policies() {
        let mut state = QuickState::default();
        state.night_schedule = Some(DaySchedule::new(19 * 60, 7 * 60));
        // 21:00 is inside 19:00-07:00.
        let out = reconcile(
            &mut state,
            &probe(),
            Some(21 * 60),
            ReconcilePolicy::EnforceModel,
        );
        assert!(state.night_light);
        assert_eq!(out.applied_local.len(), 1);
        // Outside the window it turns back off.
        let out = reconcile(
            &mut state,
            &probe(),
            Some(12 * 60),
            ReconcilePolicy::AdoptActual,
        );
        assert!(!state.night_light);
        assert_eq!(out.applied_local.len(), 1);
    }

    #[test]
    fn depth_summary_never_claims_full_sync_with_unprobed_fields() {
        let report = detect_drift(&QuickState::default(), &probe(), None);
        assert!(report.in_sync());
        assert!(
            !report.summary().contains("in sync with hardware"),
            "{}",
            report.summary()
        );
        assert!(
            report.summary().contains("unprobed"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn low_battery_suggestion_is_not_a_change() {
        let mut state = QuickState::default();
        state.power_profile = PowerProfile::Performance;
        let mut p = probe();
        p.cpu_governor = Some("performance".into());
        p.battery = Some(Battery {
            percent: 12,
            charging: false,
            plugged: false,
            minutes_left: Some(40),
            source: "BAT0".into(),
        });
        let out = reconcile(&mut state, &p, None, ReconcilePolicy::EnforceModel);
        assert!(out.report.in_sync());
        assert!(out.changes_to_confirm.is_empty());
        assert!(out
            .report
            .entries
            .iter()
            .any(|e| matches!(e, DriftKind::Suggestion { .. })));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    use crate::model::DaySchedule;
    #[test]
    fn invalid_minute_of_day_never_flips_schedules() {
        let mut state = QuickState::default();
        state.night_schedule = Some(DaySchedule {
            start_min: 0,
            end_min: 60,
        });
        state.night_light = false;
        let probe = Probe::default();
        // 1440 would wrap to 00:00 (active) if taken modulo.
        let report = detect_drift(&state, &probe, Some(24 * 60));
        assert!(!report
            .entries
            .iter()
            .any(|e| matches!(e, DriftKind::Schedule { .. })));
        let report = detect_drift(&state, &probe, Some(30));
        assert!(report
            .entries
            .iter()
            .any(|e| matches!(e, DriftKind::Schedule { .. })));
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_enforce_model_changes_are_plannable() {
        let mut state = QuickState::default(); // airplane off, brightness 70
        let p = Probe {
            rfkill_blocked: Some(true),
            brightness_pct: Some(30),
            ..Default::default()
        };
        let out = reconcile(&mut state, &p, None, ReconcilePolicy::EnforceModel);
        assert_eq!(out.changes_to_confirm.len(), 2);
        // The contract is "plan + confirm these": every returned
        // change must actually produce a plan, even though it
        // equals the model value (hardware is what differs).
        for change in &out.changes_to_confirm {
            assert!(
                state.plan_forced(change.clone()).is_some(),
                "{change:?} unplannable"
            );
        }
    }
    #[test]
    fn proof7_forged_brightness_over_100_does_not_drift_forever() {
        let mut state = QuickState::default();
        let p = Probe {
            brightness_pct: Some(255),
            ..Default::default()
        };
        let out = reconcile(&mut state, &p, None, ReconcilePolicy::AdoptActual);
        assert_eq!(state.brightness, 100);
        let out2 = reconcile(&mut state, &p, None, ReconcilePolicy::AdoptActual);
        assert!(
            out2.report.in_sync(),
            "perpetual drift: {:?}",
            out2.report.entries
        );
        assert!(!out2.model_updated);
        let _ = out;
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_brightness_actual_zero_vs_model_floor_is_drift() {
        // Hardware at 0% is a real readout (parse_brightness
        // returns Some(0)), not the slider floor: a model
        // showing the 5% floor while the panel is actually
        // dark is drift, not in-sync.
        assert_eq!(crate::probe::parse_brightness("0", "255"), Some(0));
        let mut state = QuickState::default();
        state.brightness = Slider::Brightness.floor();
        let probe = Probe {
            brightness_pct: Some(0),
            ..Default::default()
        };
        let report = detect_drift(&state, &probe, None);
        assert!(
            !report.in_sync(),
            "actual 0% vs model {}% reported in sync: {:?}",
            state.brightness,
            report.entries
        );
        assert!(
            report.entries.iter().any(|e| matches!(
                e,
                DriftKind::Brightness {
                    model,
                    actual: 0
                } if *model == state.brightness
            )),
            "no Brightness drift entry with actual 0: {:?}",
            report.entries
        );
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_out_of_range_probe_brightness_converges() {
        let mut state = QuickState::default();
        let probe = Probe {
            brightness_pct: Some(200),
            ..Default::default()
        };
        let out = reconcile(&mut state, &probe, None, ReconcilePolicy::AdoptActual);
        assert!(out.model_updated);
        assert_eq!(state.brightness, 100);
        assert!(
            detect_drift(&state, &probe, None).in_sync(),
            "adopted state must converge, not drift forever"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_forged_brightness_never_announced_or_enforced_raw() {
        let mut state = QuickState::default();
        state.brightness = 255;
        let probe = Probe {
            brightness_pct: Some(30),
            ..Default::default()
        };
        let out = reconcile(&mut state, &probe, None, ReconcilePolicy::EnforceModel);
        for entry in &out.report.entries {
            assert!(
                !entry.label().contains("255"),
                "impossible percent announced: {}",
                entry.label()
            );
        }
        for change in &out.changes_to_confirm {
            assert!(
                !matches!(change, Change::Slider(_, v) if *v > 100),
                "impossible percent enforced: {change:?}"
            );
            assert!(
                !change.describe().contains("255"),
                "impossible percent described: {}",
                change.describe()
            );
        }
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_adopt_dark_panel_does_not_claim_update_forever() {
        let mut state = QuickState::default();
        state.brightness = 5;
        let probe = Probe {
            brightness_pct: Some(0),
            ..Default::default()
        };
        let first = reconcile(&mut state, &probe, None, ReconcilePolicy::AdoptActual);
        let second = reconcile(&mut state, &probe, None, ReconcilePolicy::AdoptActual);
        assert!(
            !first.model_updated && !second.model_updated,
            "non-convergent adoption claimed update"
        );
    }
    #[test]
    fn proof22_enforce_below_floor_brightness_not_confirmable() {
        let mut state = QuickState::default();
        state.brightness = 0;
        let probe = Probe {
            brightness_pct: Some(70),
            ..Default::default()
        };
        let out = reconcile(&mut state, &probe, None, ReconcilePolicy::EnforceModel);
        assert!(
            !out.changes_to_confirm
                .iter()
                .any(|c| matches!(c, Change::Slider(Slider::Brightness, 0))),
            "{:?}",
            out.changes_to_confirm
        );
    }
}
