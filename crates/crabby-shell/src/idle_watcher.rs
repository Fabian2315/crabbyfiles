//! Idle watcher model: turns power-plan timeouts plus the lock
//! policy's idle timeout into deadline-ordered action requests
//! the shell session loop can drive.
//!
//! The loop feeds it activity (`note_activity`), power-source
//! changes (`set_on_ac`), and periodic `tick`s; each tick returns
//! the actions whose deadline has passed since the last activity
//! and that have not already fired in this idle period.
//! `next_deadline_secs` tells the loop how long it may sleep
//! before the next tick is due.
//!
//! Honest limits: this is a model only. It does not blank the
//! display, lock the session, or suspend/hibernate the machine —
//! `IdleAction`s are requests, and the real actuators (compositor
//! blanking, `LockSession` wiring, logind suspend/hibernate) plus
//! live-session proof that they fire in a running shell are still
//! owed. Lid-close, power-button, and processor power actions are
//! not applied here either; they need a privileged helper, as the
//! power-plans consumer already reports. Activity detection itself
//! (input events, inhibitors such as video playback or a held
//! wake lock) is the loop's job: this module only believes what
//! `note_activity` tells it.

use crate::lock_screen_policy::LockPolicy;
use crate::settings_applet_backends::BackendRoots;
use crate::settings_applet_consumers::effective_timeouts_now;
use crate::settings_power_plans::EffectiveTimeouts;

/// One idle action the session loop is asked to perform.
///
/// These are requests, not effects: the watcher never blanks,
/// locks, or suspends anything itself. Declaration order is the
/// tie-break order when two deadlines coincide (display first,
/// hibernate last).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdleAction {
    /// Blank the display.
    DisplayOff,
    /// Lock the session (idle timeout from the lock policy).
    Lock,
    /// Ask the platform to sleep (suspend).
    SleepRequest,
    /// Ask the platform to hibernate.
    HibernateRequest,
}

/// Every action, in tie-break order.
const ACTIONS: [IdleAction; 4] = [
    IdleAction::DisplayOff,
    IdleAction::Lock,
    IdleAction::SleepRequest,
    IdleAction::HibernateRequest,
];

/// Idle deadline tracker for one session.
///
/// Deadlines are always derived from the last recorded activity
/// plus the current timeouts, so a power-source switch re-derives
/// them without any stored deadline going stale. A timeout of 0
/// (or, for the lock timeout, negative) means "never".
#[derive(Clone, Debug)]
pub struct IdleWatcher {
    timeouts: EffectiveTimeouts,
    lock_idle_timeout_secs: i64,
    on_ac: bool,
    /// `None` until the first activity (or first tick, which
    /// seeds the baseline): a watcher that has seen no activity
    /// must not fire against an epoch it knows nothing about.
    last_activity_secs: Option<i64>,
    /// Per-action "already fired in this idle period" flags,
    /// indexed like `ACTIONS`.
    fired: [bool; 4],
    /// Per-action earliest retry time after a rearmed
    /// failure, indexed like `ACTIONS`.
    retry_not_before: [i64; 4],
}

/// How long a failed idle action waits before the watcher
/// offers it again. Long enough not to spin a broken
/// actuator every loop tick, short enough that a transient
/// lock/sleep failure still lands while the user is away.
pub const IDLE_RETRY_BACKOFF_SECS: i64 = 60;

impl IdleWatcher {
    /// A watcher for the given power-plan timeouts (minutes,
    /// 0 = never), lock idle timeout (seconds, 0 = never), and
    /// current power source. No activity is recorded yet; the
    /// loop should call `note_activity` at startup/unlock (a
    /// first `tick` also seeds the baseline and fires nothing).
    pub fn new(
        timeouts: EffectiveTimeouts,
        lock_idle_timeout_secs: i64,
        on_ac: bool,
    ) -> IdleWatcher {
        IdleWatcher {
            timeouts,
            lock_idle_timeout_secs,
            on_ac,
            last_activity_secs: None,
            fired: [false; 4],
            retry_not_before: [i64::MIN; 4],
        }
    }

    /// Load from the synced power plan for the current power
    /// source (falling back to backend state, then Balanced
    /// defaults, exactly as `effective_timeouts_now` does) plus
    /// the lock policy's idle timeout.
    pub fn load(roots: &BackendRoots, on_ac: bool, lock_policy: &LockPolicy) -> IdleWatcher {
        IdleWatcher::new(
            effective_timeouts_now(roots, on_ac),
            lock_policy.idle_timeout_secs,
            on_ac,
        )
    }

    pub fn timeouts(&self) -> EffectiveTimeouts {
        self.timeouts
    }

    pub fn lock_idle_timeout_secs(&self) -> i64 {
        self.lock_idle_timeout_secs
    }

    pub fn on_ac(&self) -> bool {
        self.on_ac
    }

    pub fn last_activity_secs(&self) -> Option<i64> {
        self.last_activity_secs
    }

    /// Record user activity at `now_secs`: a new idle period
    /// starts, so every fired flag resets. Activity always
    /// rebases the anchor to `now_secs`, even if the clock has
    /// moved backwards since the previous activity — the input
    /// happened at the clock's current reading.
    pub fn note_activity(&mut self, now_secs: i64) {
        self.last_activity_secs = Some(now_secs);
        self.fired = [false; 4];
        self.retry_not_before = [i64::MIN; 4];
    }

    /// Re-arm an action whose actuator failed, so a transient
    /// lock/sleep/display failure is retried (after
    /// [`IDLE_RETRY_BACKOFF_SECS`]) instead of leaving the
    /// session unlocked for the whole idle period. Returns
    /// false when the action had not fired (nothing to
    /// re-arm). Success needs no call: fired stays fired.
    pub fn rearm(&mut self, action: IdleAction, now_secs: i64) -> bool {
        let Some(i) = ACTIONS.iter().position(|a| *a == action) else {
            return false;
        };
        if !self.fired[i] {
            return false;
        }
        self.fired[i] = false;
        self.retry_not_before[i] = now_secs.saturating_add(IDLE_RETRY_BACKOFF_SECS);
        true
    }

    /// Switch power source, adopting the timeouts effective on
    /// the new source (the caller re-reads them, e.g. via
    /// `effective_timeouts_now`). Deadlines re-derive from the
    /// last activity, and fired flags are kept: an action that
    /// already fired this idle period does not fire again just
    /// because the plug moved. If the new source's timeout is
    /// shorter and its deadline has already passed, the action
    /// fires on the next tick — that is the honest reading of
    /// "idle longer than the battery timeout", not a spurious
    /// fire to suppress.
    pub fn set_on_ac(&mut self, on_ac: bool, timeouts: EffectiveTimeouts) {
        self.on_ac = on_ac;
        self.timeouts = timeouts;
    }

    /// Idle timeout for one action in seconds; `None` = never.
    fn timeout_secs(&self, action: IdleAction) -> Option<i64> {
        let mins = match action {
            IdleAction::DisplayOff => self.timeouts.display_mins,
            IdleAction::SleepRequest => self.timeouts.sleep_mins,
            IdleAction::HibernateRequest => self.timeouts.hibernate_mins,
            IdleAction::Lock => {
                return (self.lock_idle_timeout_secs > 0).then_some(self.lock_idle_timeout_secs);
            }
        };
        (mins > 0).then(|| i64::from(mins) * 60)
    }

    /// Seconds idle at `now_secs`, or `None` before any activity
    /// is recorded. A clock reading earlier than the last
    /// activity (backwards step) counts as no elapsed time:
    /// deadlines stay anchored to the recorded activity, so a
    /// backwards jump can neither fire an action early nor make
    /// a fired action fire again when the clock recovers. The
    /// cost is that a permanent backwards correction delays
    /// pending actions by the size of the step until the loop
    /// rebases with `note_activity` (e.g. on unlock or a
    /// clock-change event); delaying is the safe direction for
    /// sleep/hibernate requests.
    fn idle_secs(&self, now_secs: i64) -> Option<i64> {
        self.last_activity_secs
            .map(|last| now_secs.saturating_sub(last).max(0))
    }

    /// Activity/retry stamps absurdly far in the future are
    /// poison (or a clock that was wrong when stamped), not
    /// a small backwards step: beyond this skew they stop
    /// suppressing lock/sleep actions.
    const MAX_FUTURE_SKEW_SECS: i64 = 7 * 24 * 3600;

    /// Advance the watcher to `now_secs`, returning every action
    /// whose deadline has passed and that has not yet fired in
    /// this idle period, in deadline order (ties break by
    /// `IdleAction` declaration order). Each action fires at
    /// most once per idle period; `note_activity` re-arms all.
    /// The first tick before any recorded activity only seeds
    /// the baseline and returns nothing.
    pub fn tick(&mut self, now_secs: i64) -> Vec<IdleAction> {
        if let Some(last) = self.last_activity_secs {
            if last > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS) {
                self.last_activity_secs = Some(now_secs);
            }
        }
        for retry in &mut self.retry_not_before {
            if *retry
                > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS + IDLE_RETRY_BACKOFF_SECS)
            {
                *retry = i64::MIN;
            }
        }
        let Some(idle) = self.idle_secs(now_secs) else {
            self.last_activity_secs = Some(now_secs);
            return Vec::new();
        };
        let mut due: Vec<(i64, IdleAction)> = ACTIONS
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.fired[*i] && now_secs >= self.retry_not_before[*i])
            .filter_map(|(_, action)| {
                self.timeout_secs(*action)
                    .filter(|timeout| idle >= *timeout)
                    .map(|timeout| (timeout, *action))
            })
            .collect();
        due.sort();
        for (_, action) in &due {
            if let Some(i) = ACTIONS.iter().position(|a| a == action) {
                self.fired[i] = true;
            }
        }
        due.into_iter().map(|(_, action)| action).collect()
    }

    /// Seconds from `now_secs` until the next unfired deadline —
    /// how long the loop may sleep before ticking again. `Some(0)`
    /// means an action is already due: tick now. `None` means
    /// nothing is pending (no activity recorded yet, every
    /// timeout is "never", or everything already fired), so the
    /// loop need not wake for the watcher at all.
    pub fn next_deadline_secs(&self, now_secs: i64) -> Option<i64> {
        // Poison stamps must agree with tick (proof20): a
        // far-future activity/retry stamp is due now, not a
        // sleep of centuries that never reaches tick.
        if self
            .last_activity_secs
            .is_some_and(|last| last > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS))
        {
            return ACTIONS
                .iter()
                .enumerate()
                .any(|(i, action)| !self.fired[i] && self.timeout_secs(*action).is_some())
                .then_some(0);
        }
        let idle = self.idle_secs(now_secs)?;
        ACTIONS
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.fired[*i])
            .filter_map(|(i, action)| {
                self.timeout_secs(*action).map(|timeout| {
                    let retry = self.retry_not_before[i];
                    let retry_wait = if retry
                        > now_secs
                            .saturating_add(Self::MAX_FUTURE_SKEW_SECS + IDLE_RETRY_BACKOFF_SECS)
                    {
                        0
                    } else {
                        retry.saturating_sub(now_secs)
                    };
                    timeout.saturating_sub(idle).max(retry_wait).max(0)
                })
            })
            .min()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_future_poisoned_activity_still_locks() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(10_000_000_000);
        // Wall clock is far behind the recorded activity: the
        // anchor is poison, not a small clock step, so idle
        // time accrues from now instead of never.
        assert!(w.tick(1_000).is_empty());
        assert_eq!(w.tick(1_300), vec![IdleAction::Lock]);
    }

    #[test]
    fn proof8_future_poisoned_retry_still_retries() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock]);
        assert!(w.rearm(IdleAction::Lock, 10_000_000_000));
        assert_eq!(w.tick(400), vec![IdleAction::Lock]);
    }
    use super::*;

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    #[test]
    fn fires_in_deadline_order_not_declaration_order() {
        // Lock 60s, hibernate 5m, sleep 10m, display 30m: one
        // long jump returns all four sorted by deadline.
        let mut w = IdleWatcher::new(timeouts(30, 10, 5), 60, true);
        w.note_activity(1_000);
        assert_eq!(
            w.tick(1_000 + 31 * 60),
            vec![
                IdleAction::Lock,
                IdleAction::HibernateRequest,
                IdleAction::SleepRequest,
                IdleAction::DisplayOff,
            ]
        );
    }

    #[test]
    fn stepwise_ticks_and_tie_break() {
        // Display and lock share a 300s deadline: display first.
        let mut w = IdleWatcher::new(timeouts(5, 10, 20), 300, false);
        w.note_activity(0);
        assert!(w.tick(299).is_empty());
        assert_eq!(w.tick(300), vec![IdleAction::DisplayOff, IdleAction::Lock]);
        assert!(w.tick(599).is_empty());
        assert_eq!(w.tick(600), vec![IdleAction::SleepRequest]);
        assert_eq!(w.tick(1200), vec![IdleAction::HibernateRequest]);
    }

    #[test]
    fn each_action_fires_once_per_idle_period() {
        let mut w = IdleWatcher::new(timeouts(5, 10, 0), 0, true);
        w.note_activity(0);
        assert_eq!(w.tick(600).len(), 2);
        assert!(w.tick(601).is_empty());
        assert!(w.tick(1_000_000).is_empty());
    }

    #[test]
    fn activity_resets_fired_flags_and_anchor() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 120, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock, IdleAction::DisplayOff]);
        w.note_activity(10_000);
        assert!(w.tick(10_119).is_empty());
        assert_eq!(w.tick(10_120), vec![IdleAction::Lock]);
        assert_eq!(w.tick(10_300), vec![IdleAction::DisplayOff]);
    }

    #[test]
    fn zero_timeouts_never_fire() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 0, true);
        w.note_activity(0);
        assert!(w.tick(i64::MAX / 2).is_empty());
        assert_eq!(w.next_deadline_secs(0), None);
        // A negative lock timeout (hand-built policy) is "never"
        // too, and a lone enabled action still fires.
        let mut w = IdleWatcher::new(timeouts(0, 1, 0), -5, false);
        w.note_activity(0);
        assert_eq!(w.tick(60), vec![IdleAction::SleepRequest]);
        assert_eq!(w.next_deadline_secs(60), None);
    }

    #[test]
    fn ac_dc_switch_shorter_deadline_fires_on_next_tick() {
        // On AC the display timeout is 30m; unplugged at 10m
        // idle, the 5m battery deadline is already passed, so
        // the next tick fires it (documented, honest behaviour).
        let mut w = IdleWatcher::new(timeouts(30, 0, 0), 0, true);
        w.note_activity(0);
        assert!(w.tick(600).is_empty());
        w.set_on_ac(false, timeouts(5, 0, 0));
        assert!(!w.on_ac());
        assert_eq!(w.next_deadline_secs(600), Some(0));
        assert_eq!(w.tick(600), vec![IdleAction::DisplayOff]);
        // Switching back does not refire within the idle period.
        w.set_on_ac(true, timeouts(30, 0, 0));
        assert!(w.tick(3600).is_empty());
    }

    #[test]
    fn ac_dc_switch_longer_deadline_delays() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 0, false);
        w.note_activity(0);
        assert!(w.tick(240).is_empty());
        w.set_on_ac(true, timeouts(30, 0, 0));
        assert!(w.tick(300).is_empty(), "AC deadline not reached");
        assert_eq!(w.next_deadline_secs(300), Some(1500));
        assert_eq!(w.tick(1800), vec![IdleAction::DisplayOff]);
    }

    #[test]
    fn backwards_clock_neither_fires_nor_refires() {
        let mut w = IdleWatcher::new(timeouts(5, 10, 0), 0, true);
        w.note_activity(10_000);
        assert!(w.tick(5_000).is_empty(), "backwards step: no fire");
        assert_eq!(
            w.next_deadline_secs(5_000),
            Some(300),
            "elapsed clamps to zero"
        );
        assert_eq!(w.tick(10_300), vec![IdleAction::DisplayOff]);
        // Another backwards step, then recovery past both
        // deadlines: only the unfired action fires.
        assert!(w.tick(0).is_empty());
        assert_eq!(w.tick(10_600), vec![IdleAction::SleepRequest]);
        // Activity itself rebases even onto a backwards clock.
        w.note_activity(100);
        assert_eq!(w.last_activity_secs(), Some(100));
        assert_eq!(
            w.tick(400),
            vec![IdleAction::DisplayOff],
            "re-armed from the rebased anchor"
        );
    }

    #[test]
    fn first_tick_seeds_baseline_without_firing() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 60, true);
        assert_eq!(w.next_deadline_secs(1_000_000), None);
        assert!(w.tick(1_000_000).is_empty());
        assert_eq!(w.last_activity_secs(), Some(1_000_000));
        assert_eq!(w.tick(1_000_060), vec![IdleAction::Lock]);
    }

    #[test]
    fn next_deadline_tracks_nearest_unfired() {
        let mut w = IdleWatcher::new(timeouts(10, 30, 0), 120, true);
        w.note_activity(1_000);
        assert_eq!(w.next_deadline_secs(1_000), Some(120));
        assert_eq!(w.next_deadline_secs(1_060), Some(60));
        assert_eq!(w.tick(1_120), vec![IdleAction::Lock]);
        assert_eq!(w.next_deadline_secs(1_120), Some(480));
        // Overdue but not yet ticked: wake immediately.
        assert_eq!(w.next_deadline_secs(5_000), Some(0));
        assert_eq!(
            w.tick(5_000),
            vec![IdleAction::DisplayOff, IdleAction::SleepRequest]
        );
        assert_eq!(w.next_deadline_secs(5_000), None, "all fired");
    }

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-idlewatcher-{tag}-{}-{}",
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

    #[test]
    fn loader_reads_synced_plan_and_lock_policy() {
        let r = roots("load");
        let plan_file = crate::settings_applet_consumers::power_plan_file(&r);
        std::fs::create_dir_all(plan_file.parent().unwrap()).unwrap();
        std::fs::write(
            &plan_file,
            "plan.id=test\nac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\n\
             dc.display_mins=2\ndc.sleep_mins=3\ndc.hibernate_mins=0\n",
        )
        .unwrap();
        let mut policy = LockPolicy::default();
        policy.idle_timeout_secs = 90;

        let mut w = IdleWatcher::load(&r, false, &policy);
        assert!(!w.on_ac());
        assert_eq!(w.timeouts(), timeouts(2, 3, 0));
        assert_eq!(w.lock_idle_timeout_secs(), 90);
        w.note_activity(0);
        assert_eq!(w.tick(90), vec![IdleAction::Lock]);
        assert_eq!(w.tick(120), vec![IdleAction::DisplayOff]);
        assert_eq!(w.tick(180), vec![IdleAction::SleepRequest]);

        let w_ac = IdleWatcher::load(&r, true, &policy);
        assert_eq!(w_ac.timeouts(), timeouts(7, 0, 0));

        // Empty roots fall back exactly as effective_timeouts_now
        // does (Balanced defaults), never to invented values.
        let empty = roots("empty");
        let w = IdleWatcher::load(&empty, true, &policy);
        assert_eq!(w.timeouts(), effective_timeouts_now(&empty, true));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn failed_action_can_be_rearmed_and_refires() {
        let timeouts = EffectiveTimeouts {
            display_mins: 0,
            sleep_mins: 0,
            hibernate_mins: 0,
        };
        let mut w = IdleWatcher::new(timeouts, 60, true);
        w.note_activity(1_000);
        assert_eq!(w.tick(1_061), vec![IdleAction::Lock]);
        // Actuator failed: rearm, next tick offers Lock again.
        assert!(w.rearm(IdleAction::Lock, 1_061));
        // Backoff: not offered again immediately...
        assert!(w.tick(1_062).is_empty());
        // ...but retries after the backoff window.
        assert_eq!(
            w.tick(1_061 + IDLE_RETRY_BACKOFF_SECS),
            vec![IdleAction::Lock]
        );
        // Without rearm it does not refire this idle period.
        assert!(w.tick(1_200).is_empty());
        // Rearming an action that never fired is a no-op.
        assert!(!w.rearm(IdleAction::SleepRequest, 1_200));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }
    #[test]
    fn proof20_next_deadline_retry_poison_is_due_now() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock]);
        assert!(w.rearm(IdleAction::Lock, 10_000_000_000));
        // tick() treats the far-future retry stamp as poison and
        // refires; the sleep deadline must agree, not park the
        // loop for ~317 years so tick is never called again.
        assert_eq!(w.next_deadline_secs(400), Some(0));
    }
}
