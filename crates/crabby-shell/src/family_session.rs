//! Session watcher model over [`crate::family_usage`].
//!
//! [`FamilySessionWatcher`] is the ticking half the usage
//! accounting module left owed: a caller that believes a
//! child's session is active calls [`FamilySessionWatcher::tick`]
//! periodically with the current time, and the watcher accrues
//! the elapsed seconds, records whole minutes through
//! `family_usage::record_usage` (at most one guarded write per
//! minute of session time, remainder carried), and reports the
//! current [`FamilyDecision`] plus the events a shell would
//! surface: decision-kind transitions, once-per-threshold
//! low-remaining-time warnings, and entry into a blocked state.
//!
//! Semantics worth knowing:
//!
//! * The first tick only seeds the baseline; it records
//!   nothing. Time before the watcher starts is not counted.
//! * A backwards clock step accrues nothing and rebases the
//!   baseline, so a later tick measures from the stepped-to
//!   time rather than double-counting or going negative.
//! * Minutes are attributed to the `date` of the tick that
//!   records them; a session spanning midnight books the
//!   whole recorded chunk to the later date. The caller owns
//!   the calendar (this module never reads a clock).
//! * Usage keeps accruing and recording while the decision is
//!   blocked: the accounting records time actually spent, and
//!   ending the session is the enforcer's job, not the
//!   watcher's.
//! * If recording fails (corrupt or hostile usage state), the
//!   error propagates, the accrued seconds are kept for retry
//!   on the next tick or [`FamilySessionWatcher::flush`], and
//!   the decision is still computed fail-closed via
//!   `family_decision_now`; its events are queued and delivered
//!   with the next successful tick, so a blocked transition
//!   during an outage is not silently swallowed.
//!
//! App identity: a watcher may carry the exact app being
//! launched/foregrounded ([`FamilySessionWatcher::new_with_app`]
//! / [`FamilySessionWatcher::set_app`]; the session-services
//! tick refreshes it each tick from the foreground-app feed
//! seam, [`crate::foreground_app`]). Ticks then consult
//! the allowed-apps list via `family_launch_decision_now` and
//! surface the full [`FamilyLaunchDecision`] in
//! [`SessionTick::launch_decision`]; the legacy `decision`
//! field is its lossy mapping (app refusal reads as
//! `CategoryBlocked(app)`, corrupt state as `Bedtime`), so
//! existing event consumers keep working. With no app
//! identity configured, `launch_decision` is `None` — the
//! allowlist was not consulted and no pass is fabricated.
//!
//! Honest limits: this is a model, not a session observer.
//! Nothing here watches a live login session, proves the child
//! is the one at the keyboard, notices idle/lock/switch-user,
//! or enforces anything at login or lock. A caller must decide
//! when a session is active, tick while it is, and act on the
//! decision and events; that live wiring and the login/lock
//! enforcement are still owed. Minutes between the last tick
//! and a crash are simply not counted.

use std::io;

use crate::family_usage::{
    family_decision_now, family_launch_decision_now, legacy_decision, record_usage,
};
use crate::settings_applet_backends::BackendRoots;
use crate::settings_applet_consumers::{FamilyDecision, FamilyLaunchDecision};

/// Remaining-minutes thresholds that raise a one-shot
/// [`SessionEvent::Warning`], highest first. A warning re-arms
/// when the remaining time rises back above its threshold
/// (for example on a new date), so it can fire again.
pub const WARNING_THRESHOLDS_MINS: [u32; 2] = [15, 5];

/// Most screen time one tick may accrue (15 minutes): gaps
/// longer than this are sleep/clock jumps, not usage.
pub const MAX_ACCRUE_PER_TICK_SECS: u64 = 15 * 60;

/// Something a shell would surface to the child or parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// The decision *kind* changed (for example `Allowed` to
    /// `Bedtime`). A change in `remaining_mins` alone, or in
    /// which category is blocked, is not a kind change and
    /// does not raise this.
    DecisionChanged {
        from: FamilyDecision,
        to: FamilyDecision,
    },
    /// Remaining screen time crossed a warning threshold
    /// downwards. Carries the remaining minutes at crossing;
    /// a jump across both thresholds in one tick raises a
    /// single warning with the current remainder.
    Warning { remaining_mins: u32 },
    /// The decision entered a blocked state (`Bedtime`,
    /// `ScreenTimeExhausted`, or `CategoryBlocked`), including
    /// a watcher whose very first tick is already blocked.
    Blocked(FamilyDecision),
}

/// Outcome of one [`FamilySessionWatcher::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTick {
    /// Decision after any minutes recorded by this tick.
    /// Legacy enum: when an app identity is configured this
    /// is the lossy mapping of `launch_decision`.
    pub decision: FamilyDecision,
    /// Full launch decision for the configured app identity,
    /// or `None` when no app identity is configured (the
    /// allowed-apps list was not consulted this tick).
    pub launch_decision: Option<FamilyLaunchDecision>,
    /// Whole minutes this tick wrote to the usage state.
    pub recorded_mins: u32,
    /// Events raised by this tick (plus any queued during an
    /// earlier recording outage), in the order they arose.
    pub events: Vec<SessionEvent>,
}

/// Decision kind for transition detection: payloads
/// (`remaining_mins`, blocked category) do not count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DecisionKind {
    NoProfile,
    Allowed,
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked,
}

fn kind(decision: &FamilyDecision) -> DecisionKind {
    match decision {
        FamilyDecision::NoProfile => DecisionKind::NoProfile,
        FamilyDecision::Allowed { .. } => DecisionKind::Allowed,
        FamilyDecision::Bedtime => DecisionKind::Bedtime,
        FamilyDecision::ScreenTimeExhausted => DecisionKind::ScreenTimeExhausted,
        FamilyDecision::CategoryBlocked(_) => DecisionKind::CategoryBlocked,
    }
}

fn is_blocked(decision: &FamilyDecision) -> bool {
    matches!(
        kind(decision),
        DecisionKind::Bedtime | DecisionKind::ScreenTimeExhausted | DecisionKind::CategoryBlocked
    )
}

/// Watcher for one child's session. See the module docs for
/// the accrual, warning, and failure semantics.
#[derive(Clone, Debug)]
pub struct FamilySessionWatcher {
    child: String,
    category: Option<String>,
    /// Exact app identity being launched/foregrounded, when
    /// the caller knows it; `None` = identity unknown, so no
    /// allowed-apps check is claimed.
    app: Option<String>,
    last_launch_decision: Option<FamilyLaunchDecision>,
    last_tick_secs: Option<i64>,
    accrued_unrecorded_secs: u64,
    last_decision: Option<FamilyDecision>,
    warned: [bool; WARNING_THRESHOLDS_MINS.len()],
    pending_events: Vec<SessionEvent>,
}

impl FamilySessionWatcher {
    /// A watcher for `child`, optionally launching `category`
    /// (checked against the profile's blocked categories).
    /// No time is counted until the first tick seeds the
    /// baseline.
    pub fn new(child: &str, category: Option<&str>) -> Self {
        Self::new_with_app(child, category, None)
    }

    /// A watcher for `child` launching exactly `app` (checked
    /// against the profile's allowed-apps list each tick), or
    /// `None` when the app identity is genuinely unknown.
    pub fn new_with_app(child: &str, category: Option<&str>, app: Option<&str>) -> Self {
        Self {
            child: child.to_string(),
            category: category.map(str::to_string),
            app: app.map(str::to_string),
            last_launch_decision: None,
            last_tick_secs: None,
            accrued_unrecorded_secs: 0,
            last_decision: None,
            warned: [false; WARNING_THRESHOLDS_MINS.len()],
            pending_events: Vec::new(),
        }
    }

    pub fn child(&self) -> &str {
        &self.child
    }

    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// The configured app identity, if any.
    pub fn app(&self) -> Option<&str> {
        self.app.as_deref()
    }

    /// Switch the app identity being checked (foreground app
    /// changed). Decision history is kept, so a switch from
    /// an allowed to a refused app raises the blocked
    /// transition on the next tick; `None` clears the
    /// identity and stops claiming an allowed-apps check.
    pub fn set_app(&mut self, app: Option<&str>) {
        // Any identity change clears the stale decision
        // (proof24), not only clearing to None.
        if self.app.as_deref() != app {
            self.last_launch_decision = None;
        }
        self.app = app.map(str::to_string);
    }

    /// Most recently computed launch decision, when an app
    /// identity is configured and a tick ran.
    pub fn last_launch_decision(&self) -> Option<&FamilyLaunchDecision> {
        self.last_launch_decision.as_ref()
    }

    /// Compute the current decision(s) for `date`/`hour`:
    /// with an app identity, the launch decision (allowlist
    /// consulted) plus its legacy mapping; without one, the
    /// legacy session decision and no launch decision.
    fn decide(
        &mut self,
        roots: &BackendRoots,
        date: &str,
        hour: u8,
    ) -> (FamilyDecision, Option<FamilyLaunchDecision>) {
        match &self.app {
            Some(app) => {
                let launch = family_launch_decision_now(
                    roots,
                    &self.child,
                    hour,
                    date,
                    self.category(),
                    app,
                );
                let legacy = legacy_decision(&launch);
                self.last_launch_decision = Some(launch.clone());
                (legacy, Some(launch))
            }
            None => {
                self.last_launch_decision = None;
                (
                    family_decision_now(roots, &self.child, hour, date, self.category()),
                    None,
                )
            }
        }
    }

    /// Seconds accrued but not yet recorded as whole minutes
    /// (the sub-minute remainder, plus whole minutes whose
    /// recording is waiting on a retry after an error).
    pub fn accrued_unrecorded_secs(&self) -> u64 {
        self.accrued_unrecorded_secs
    }

    /// Most recently computed decision, if any tick ran.
    pub fn last_decision(&self) -> Option<&FamilyDecision> {
        self.last_decision.as_ref()
    }

    /// Accrue elapsed time up to `now_secs` into the
    /// unrecorded balance. The first call seeds the baseline
    /// and accrues nothing; a backwards step accrues nothing
    /// and rebases.
    fn accrue_to(&mut self, now_secs: i64) {
        if let Some(prev) = self.last_tick_secs {
            // Cap one tick's accrual: the gap since the last
            // tick includes sleep/suspend and wall-clock
            // jumps, which are not screen time. Charging an
            // overnight sleep (~480 min) against the new
            // date would exhaust the child before breakfast;
            // the cap bounds that to a quarter hour while
            // staying far above the loop's tick cadence.
            let elapsed = now_secs
                .saturating_sub(prev)
                .clamp(0, MAX_ACCRUE_PER_TICK_SECS as i64);
            self.accrued_unrecorded_secs =
                self.accrued_unrecorded_secs.saturating_add(elapsed as u64);
        }
        self.last_tick_secs = Some(now_secs);
    }

    /// Record the whole minutes in the accrued balance for
    /// `date`, keeping the sub-minute remainder. On error the
    /// balance is untouched, so a retry records the same
    /// minutes. Recording zero minutes writes nothing.
    fn record_accrued(&mut self, roots: &BackendRoots, date: &str) -> io::Result<u32> {
        let whole = (self.accrued_unrecorded_secs / 60).min(u64::from(u32::MAX)) as u32;
        if whole == 0 {
            return Ok(0);
        }
        record_usage(roots, &self.child, date, whole)?;
        self.accrued_unrecorded_secs -= u64::from(whole) * 60;
        Ok(whole)
    }

    /// Fold a freshly computed decision into the transition
    /// and warning state, returning the events it raises.
    fn observe(&mut self, decision: &FamilyDecision) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        match &self.last_decision {
            Some(prev) if kind(prev) != kind(decision) => {
                events.push(SessionEvent::DecisionChanged {
                    from: prev.clone(),
                    to: decision.clone(),
                });
                if is_blocked(decision) {
                    events.push(SessionEvent::Blocked(decision.clone()));
                }
            }
            // A watcher that starts already blocked still
            // reports it; there is just no `from` to name.
            None if is_blocked(decision) => {
                events.push(SessionEvent::Blocked(decision.clone()));
            }
            _ => {}
        }
        match decision {
            FamilyDecision::Allowed {
                remaining_mins: Some(remaining),
            } => {
                // Re-arm thresholds the remainder has risen
                // back above; fire once for the lowest
                // threshold newly crossed downwards.
                let mut crossed = false;
                for (i, threshold) in WARNING_THRESHOLDS_MINS.iter().enumerate() {
                    if remaining > threshold {
                        self.warned[i] = false;
                    } else if !self.warned[i] {
                        self.warned[i] = true;
                        crossed = true;
                    }
                }
                if crossed {
                    events.push(SessionEvent::Warning {
                        remaining_mins: *remaining,
                    });
                }
            }
            // No cap (or no profile): nothing to warn about,
            // and any earlier warnings re-arm.
            FamilyDecision::Allowed {
                remaining_mins: None,
            }
            | FamilyDecision::NoProfile => {
                self.warned = [false; WARNING_THRESHOLDS_MINS.len()];
            }
            // Blocked: keep warning state as-is; the Blocked
            // event above is the signal that matters.
            _ => {}
        }
        self.last_decision = Some(decision.clone());
        events
    }

    /// Advance the watcher to `now_secs` (epoch seconds, the
    /// caller's clock) on local `date` at local `hour`.
    ///
    /// Accrues the elapsed time, records whole minutes when
    /// at least 60 unrecorded seconds have built up, then
    /// computes the decision from the updated usage. A
    /// recording error propagates with the accrued seconds
    /// retained and the fail-closed decision's events queued
    /// for the next successful tick (see module docs).
    pub fn tick(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        hour: u8,
    ) -> io::Result<SessionTick> {
        self.accrue_to(now_secs);
        let recorded = match self.record_accrued(roots, date) {
            Ok(recorded) => recorded,
            Err(e) => {
                let (decision, _launch) = self.decide(roots, date, hour);
                let events = self.observe(&decision);
                self.pending_events.extend(events);
                return Err(e);
            }
        };
        let (decision, launch_decision) = self.decide(roots, date, hour);
        let mut events = std::mem::take(&mut self.pending_events);
        events.extend(self.observe(&decision));
        Ok(SessionTick {
            decision,
            launch_decision,
            recorded_mins: recorded,
            events,
        })
    }

    /// Record any accrued whole minutes for `date` without
    /// accruing new time (tick first to count up to now).
    /// Returns the minutes recorded; a second flush with only
    /// a sub-minute remainder records nothing and writes
    /// nothing. On error the balance is retained for retry.
    pub fn flush(&mut self, roots: &BackendRoots, date: &str) -> io::Result<u32> {
        self.record_accrued(roots, date)
    }

    /// Switch the watcher to another child and/or category at
    /// `now_secs`: accrues up to now, flushes the old child's
    /// accrued whole minutes for `date`, then resets the
    /// baseline, warnings, and decision history for the new
    /// child. Returns the minutes flushed to the old child.
    ///
    /// The old child's sub-minute remainder is discarded
    /// (under 60 seconds, never attributed to the new child).
    /// If the flush fails the error propagates and the switch
    /// does not happen: the watcher still belongs to the old
    /// child with its accrued balance retained for retry.
    pub fn switch(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        child: &str,
        category: Option<&str>,
    ) -> io::Result<u32> {
        // No app identity supplied for the new child: clear
        // it rather than carry the old child's checked app
        // across accounts.
        self.switch_with_app(roots, now_secs, date, child, category, None)
    }

    /// [`Self::switch`] with the new child's app identity.
    pub fn switch_with_app(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        child: &str,
        category: Option<&str>,
        app: Option<&str>,
    ) -> io::Result<u32> {
        self.accrue_to(now_secs);
        let flushed = self.record_accrued(roots, date)?;
        self.child = child.to_string();
        self.category = category.map(str::to_string);
        self.app = app.map(str::to_string);
        self.last_launch_decision = None;
        self.last_tick_secs = Some(now_secs);
        self.accrued_unrecorded_secs = 0;
        self.last_decision = None;
        self.warned = [false; WARNING_THRESHOLDS_MINS.len()];
        self.pending_events.clear();
        Ok(flushed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family_usage::{record_usage, usage_file, used_minutes};

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familysession-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    /// Kid: 60-minute cap, bedtime 20:00-07:00, games blocked
    /// (unless `block_games` is false). Teen: unlimited, games
    /// blocked. Jo: 15-minute cap.
    fn seed_family(r: &BackendRoots, block_games: bool) {
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(crate::settings_family::BedtimeWindow::new(20, 7).unwrap());
        if block_games {
            kid.blocked_categories = vec!["games".into()];
        }
        s.add_child(kid).unwrap();
        let mut teen = crate::settings_family::ChildProfile::new(
            "Teen",
            crate::settings_family::AgeBand::Teen,
        )
        .unwrap();
        teen.blocked_categories = vec!["games".into()];
        s.add_child(teen).unwrap();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(15);
        s.add_child(jo).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    const DATE: &str = "2026-12-18";

    #[test]
    fn seed_tick_records_nothing_and_raises_no_events() {
        let r = roots("seed");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        assert_eq!(t.recorded_mins, 0);
        assert!(t.events.is_empty());
        // Same instant again: still nothing accrued.
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert!(t.events.is_empty());
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 0);
        assert_eq!(w.accrued_unrecorded_secs(), 0);
    }

    #[test]
    fn minute_accrual_cadence_and_remainder() {
        let r = roots("cadence");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        // 30s: below the write cadence, nothing recorded.
        let t = w.tick(&r, 30, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 0);
        // 60s total: one whole minute lands; remaining drops
        // but that alone is not a DecisionChanged.
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(59)
            }
        );
        assert!(t.events.is_empty());
        // +119s: one more minute, 59s remainder carried.
        let t = w.tick(&r, 179, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(w.accrued_unrecorded_secs(), 59);
        assert_eq!(w.flush(&r, DATE).unwrap(), 0);
        // The carried remainder completes the next minute.
        let t = w.tick(&r, 180, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 3);
        assert_eq!(w.accrued_unrecorded_secs(), 0);
    }

    #[test]
    fn backwards_clock_clamps_and_rebases() {
        let r = roots("backwards");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 1_000, DATE, 12).unwrap();
        w.tick(&r, 1_030, DATE, 12).unwrap();
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        // Clock steps back: no negative accrual, no recording.
        let t = w.tick(&r, 500, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        // Baseline rebased to 500, so +60s from there accrues
        // a full minute on top of the carried 30s.
        let t = w.tick(&r, 560, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 1);
    }

    #[test]
    fn warning_thresholds_fire_once_and_rearm() {
        let r = roots("warnings");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 44).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // 16 remaining: above both thresholds, no warning.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // Cross to 15: one warning.
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        // 14: already warned at this threshold, silent.
        let t = w.tick(&r, 120, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // Jump straight to 5: the second threshold fires once.
        let t = w.tick(&r, 120 + 9 * 60, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 5 }]);
        let t = w.tick(&r, 120 + 10 * 60, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // New date: remainder rises above the thresholds,
        // re-arming them.
        let t = w.tick(&r, 120 + 11 * 60, "2026-12-19", 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(59)
            }
        );
        assert!(t.events.is_empty());
        record_usage(&r, "Kid", "2026-12-19", 44).unwrap();
        let t = w.tick(&r, 120 + 11 * 60, "2026-12-19", 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
    }

    #[test]
    fn bedtime_transition_events() {
        let r = roots("bedtime");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 0, DATE, 19).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        assert!(t.events.is_empty());
        let t = w.tick(&r, 60, DATE, 20).unwrap();
        assert_eq!(t.decision, FamilyDecision::Bedtime);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::Bedtime,
                },
                SessionEvent::Blocked(FamilyDecision::Bedtime),
            ]
        );
        // Staying in bedtime raises nothing further.
        let t = w.tick(&r, 120, DATE, 21).unwrap();
        assert_eq!(t.decision, FamilyDecision::Bedtime);
        assert!(t.events.is_empty());
        // Morning: kind change back, no Blocked.
        let t = w.tick(&r, 180, DATE, 8).unwrap();
        assert_eq!(
            t.events,
            vec![SessionEvent::DecisionChanged {
                from: FamilyDecision::Bedtime,
                to: FamilyDecision::Allowed {
                    remaining_mins: Some(57)
                },
            }]
        );
    }

    #[test]
    fn exhausted_transition_and_first_tick_warning_coalesces() {
        let r = roots("exhausted");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 59).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // First tick already below both thresholds: a single
        // warning with the current remainder.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 1 }]);
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::ScreenTimeExhausted);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(1)
                    },
                    to: FamilyDecision::ScreenTimeExhausted,
                },
                SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted),
            ]
        );
        // Time spent while blocked is still accounted, with
        // no repeat events.
        let t = w.tick(&r, 120, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert!(t.events.is_empty());
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 61);
    }

    #[test]
    fn category_blocked_first_tick_and_transition() {
        let r = roots("category");
        seed_family(&r, false);
        let mut w = FamilySessionWatcher::new("Kid", Some("games"));
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        assert!(t.events.is_empty());
        // Profile gains the block mid-session.
        seed_family(&r, true);
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::CategoryBlocked("games".into()));
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::CategoryBlocked("games".into()),
                },
                SessionEvent::Blocked(FamilyDecision::CategoryBlocked("games".into())),
            ]
        );
        // A watcher starting inside the block reports Blocked
        // with no DecisionChanged (no previous decision).
        let mut w2 = FamilySessionWatcher::new("Teen", Some("games"));
        let t = w2.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(
            t.events,
            vec![SessionEvent::Blocked(FamilyDecision::CategoryBlocked(
                "games".into()
            ))]
        );
    }

    #[test]
    fn switch_flushes_old_child_and_resets_warnings() {
        let r = roots("switch");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 45).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // 15 remaining: warning fires for Kid.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        w.tick(&r, 30, DATE, 12).unwrap();
        // Switch at +90s: 90s accrued for Kid, one whole
        // minute flushed, 30s remainder discarded.
        let flushed = w.switch(&r, 90, DATE, "Jo", None).unwrap();
        assert_eq!(flushed, 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 46);
        assert_eq!(w.child(), "Jo");
        assert_eq!(w.accrued_unrecorded_secs(), 0);
        assert_eq!(w.last_decision(), None);
        // Jo's cap is 15, so the first tick warns afresh:
        // warnings were reset by the switch, and no
        // DecisionChanged is raised against Kid's decision.
        let t = w.tick(&r, 90, DATE, 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(15)
            }
        );
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        // Further time accrues to Jo, not Kid.
        let t = w.tick(&r, 150, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(used_minutes(&r, "Jo", DATE).unwrap(), 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 46);
    }

    #[test]
    fn corrupt_state_retains_accrual_fails_closed_and_queues_events() {
        let r = roots("corrupt");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        // Recording fails and propagates; accrued minutes are
        // not dropped.
        assert!(w.tick(&r, 120, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 120);
        // The decision was still computed fail-closed.
        assert_eq!(
            w.last_decision(),
            Some(&FamilyDecision::ScreenTimeExhausted)
        );
        assert!(w.tick(&r, 180, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 180);
        // Corrupt state was never overwritten.
        assert_eq!(
            std::fs::read_to_string(usage_file(&r)).unwrap(),
            "garbage\n"
        );
        // Human repairs the state; the retry records all three
        // retained minutes and delivers the queued blocked
        // transition ahead of the recovery transition.
        std::fs::remove_file(usage_file(&r)).unwrap();
        let t = w.tick(&r, 180, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 3);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 3);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::ScreenTimeExhausted,
                },
                SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted),
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::ScreenTimeExhausted,
                    to: FamilyDecision::Allowed {
                        remaining_mins: Some(57)
                    },
                },
            ]
        );
    }

    #[test]
    fn flush_is_idempotent_and_retains_on_error() {
        let r = roots("flush");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        assert!(w.tick(&r, 120, DATE, 12).is_err());
        // Flush against corrupt state fails the same way and
        // keeps the balance.
        assert!(w.flush(&r, DATE).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 120);
        std::fs::remove_file(usage_file(&r)).unwrap();
        assert_eq!(w.flush(&r, DATE).unwrap(), 2);
        // Idempotent: nothing left, nothing written.
        assert_eq!(w.flush(&r, DATE).unwrap(), 0);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 2);
        // Switch against corrupt state does not switch.
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        assert!(w.tick(&r, 180, DATE, 12).is_err());
        assert!(w.switch(&r, 240, DATE, "Jo", None).is_err());
        assert_eq!(w.child(), "Kid");
        assert_eq!(w.accrued_unrecorded_secs(), 120);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_usage_state_refused_victim_intact() {
        let r = roots("symlink");
        seed_family(&r, true);
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "Kid\t2026-12-18\t999\n").unwrap();
        std::os::unix::fs::symlink(&victim, usage_file(&r)).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // Seed tick records nothing; the decision fails closed
        // rather than trusting the planted file.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::ScreenTimeExhausted);
        assert_eq!(
            t.events,
            vec![SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted)]
        );
        // Recording refuses to write through the link and the
        // accrued minute is retained.
        assert!(w.tick(&r, 60, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 60);
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "Kid\t2026-12-18\t999\n"
        );
    }
    #[test]
    fn app_identity_threads_through_ticks_and_switches() {
        let r = roots("app-identity");
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();

        // No identity: no launch decision is fabricated.
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(t.launch_decision, None);
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));

        // Allowed app passes end to end.
        w.set_app(Some("Paint"));
        let t = w.tick(&r, 1_060, DATE, 12).unwrap();
        assert_eq!(
            t.launch_decision,
            Some(FamilyLaunchDecision::Allowed {
                remaining_mins: None
            })
        );
        assert_eq!(w.app(), Some("Paint"));

        // Switching foreground identity to a refused app
        // raises the blocked transition (legacy mapping) and
        // carries the exact refusal in the launch decision.
        w.set_app(Some("Browser"));
        let t = w.tick(&r, 1_120, DATE, 12).unwrap();
        assert_eq!(
            t.launch_decision,
            Some(FamilyLaunchDecision::AppNotAllowed("Browser".into()))
        );
        assert_eq!(
            t.decision,
            FamilyDecision::CategoryBlocked("Browser".into())
        );
        assert!(t
            .events
            .contains(&SessionEvent::Blocked(FamilyDecision::CategoryBlocked(
                "Browser".into()
            ))));
        assert_eq!(
            w.last_launch_decision(),
            Some(&FamilyLaunchDecision::AppNotAllowed("Browser".into()))
        );

        // Corrupt family state fails closed as CorruptState,
        // mapped to a blocked legacy decision.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        let t = w.tick(&r, 1_180, DATE, 12).unwrap();
        assert!(matches!(
            t.launch_decision,
            Some(FamilyLaunchDecision::CorruptState(_))
        ));
        assert_eq!(t.decision, FamilyDecision::Bedtime);

        // Clearing identity stops claiming an allowlist check.
        w.set_app(None);
        assert_eq!(w.last_launch_decision(), None);
        let t = w.tick(&r, 1_240, DATE, 12).unwrap();
        assert_eq!(t.launch_decision, None);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn sleep_or_clock_jump_gap_accrual_is_capped() {
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.accrue_to(1_000);
        // 8h sleep / forward clock jump: at most the per-tick cap
        // is charged, never 480 minutes against the new date.
        w.accrue_to(1_000 + 8 * 3600);
        assert!(w.accrued_unrecorded_secs() <= MAX_ACCRUE_PER_TICK_SECS);
        assert!(w.accrued_unrecorded_secs() > 0);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_set_app_clears_stale_launch_decision() {
        let base =
            std::env::temp_dir().join(format!("crabby-proof24-famsess-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let r = crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.set_app(Some("Paint"));
        w.tick(&r, 1_000, "2026-12-23", 12).unwrap();
        assert!(w.last_launch_decision().is_some());
        w.set_app(Some("Browser"));
        assert_eq!(
            w.last_launch_decision(),
            None,
            "stale Allowed survived app switch"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
