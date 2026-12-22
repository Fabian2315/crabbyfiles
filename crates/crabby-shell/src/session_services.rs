//! Session services orchestrator: the runner that drives the
//! idle watcher, idle actuators, family session watcher, and
//! policy audit log together on one tick.
//!
//! Each of those modules is a model or seam with no caller:
//! [`crate::idle_watcher`] only requests actions,
//! [`crate::idle_actuators`] only plans and executes argv
//! batches, [`crate::family_session`] only accrues and reports,
//! and [`crate::policy_audit`] only records what it is handed.
//! [`SessionServices`] is the composition: constructed once
//! from a [`SessionServicesConfig`], then ticked by the shell
//! loop with injected inputs ([`TickInput`]: current time,
//! whether activity was seen, current power source, local
//! date/hour for the family watcher, and an optional wake cap).
//! One tick, in order:
//!
//! 1. A power-source change re-derives idle deadlines from the
//!    stored timeouts for the new source (AC and DC timeouts
//!    are both captured at construction, so a plug event needs
//!    no file read; [`SessionServices::refresh_timeouts_from_roots`]
//!    re-reads them when settings change).
//! 2. Reported activity rebases the idle watcher *before* the
//!    idle tick, so activity arriving at a deadline prevents
//!    that deadline firing.
//! 3. Due idle actions are planned as one batch
//!    ([`plan_batch`]: lock before suspend, display-off
//!    coalesced into a suspend, fail-closed locking) and run
//!    through the caller's [`ActuatorExecutor`]
//!    ([`execute_batch`]).
//! 4. The family watcher, when a child and roots are
//!    configured, ticks and its decision/events are surfaced.
//!    Before it ticks, the foreground-app identity is
//!    refreshed from the configured feed
//!    ([`crate::foreground_app`]): by default the
//!    `applets/foreground-app.txt` producer seam under the
//!    roots, so a launcher/compositor (or operator) publishing
//!    that file drives the allowed-apps check with no
//!    operator flag on this loop; a fixed `FamilyConfig::app`
//!    or an explicitly configured feed overrides the default.
//!    A missing seam is an unknown identity (no check
//!    claimed, gate records `app none`, launch readers fail
//!    closed); a present-but-unusable seam is unknown too and
//!    its reason is surfaced in the report.
//!    A recording error is reported, not fatal: idle handling
//!    in the same tick still stands, and the watcher's queued
//!    events arrive with its next successful tick. The tick's
//!    decision is then published to the family-gate seam
//!    ([`crate::family_gate`], `applets/family-gate.txt`) that
//!    login/lock consult, unless publishing was opted out in
//!    the config: publishing follows the family-child
//!    configuration, so no family child or no roots means
//!    nothing is published and that is not an error. An
//!    unchanged rendered snapshot is not rewritten; a render
//!    or write failure is reported in the tick report, never
//!    fatal, and retried on the next tick. Gate publishing is
//!    separate from actuator execution: it happens regardless
//!    of any executor dry-run, because keeping the seam
//!    current for login/lock enforcement is the point — the
//!    opt-out is the config flag (and whatever CLI flag maps
//!    to it), not dry-run.
//! 5. Consequential outcomes are written to the policy audit
//!    log when roots are configured: a family block
//!    transition, and each idle lock/sleep/hibernate dispatch
//!    (`allowed`), plan refusal, or execution failure
//!    (`denied`). Display-off is not audited. Audit is written
//!    after the outcome it records, and an audit failure never
//!    breaks ticking — it is collected into the report so the
//!    loop can surface it.
//! 6. The next wake delay is the minimum of the idle watcher's
//!    next deadline, the family watcher's next meaningful
//!    tick, and the caller's cap, ignoring absent candidates.
//!    The family watcher exposes no deadline of its own, so
//!    its candidate is the time until its next whole minute
//!    accrues (its recording/warning cadence; `0` when whole
//!    minutes are waiting on a recording retry).
//!
//! Determinism: `tick` reads no clock, environment, or process
//! state; time, activity, power source, and calendar all arrive
//! in [`TickInput`], and execution goes through the injected
//! executor, so tests drive everything with a fake and never
//! run a real `systemctl`/`loginctl`/`xset`. The only IO a tick
//! can do is the family usage record, the family-gate seam
//! publish, and the audit append, all through the configured
//! [`BackendRoots`].
//!
//! Honest limits: this is still a model/seam composition, not
//! a running session service. Nothing calls it from the shell
//! loop yet: activity detection, power-source observation, the
//! loop's sleep/wake scheduling, and acting on family events
//! (warning UI, ending or locking a blocked session) are the
//! loop's job and are owed. The tick now keeps the family-gate
//! seam current, but enforcement is login/lock reading that
//! seam — a `Blocked` event here is surfaced, audited, and
//! published, not itself enforced against the live session —
//! and there is no live-session proof that a dispatched
//! lock/sleep/hibernate or a family block does anything in a
//! running Crabby session. The published snapshot also goes
//! stale between ticks (and change dedup means an externally
//! deleted seam file is not rewritten until the rendered
//! snapshot next changes), so readers must check the
//! date/hour it was computed for. Audit entries record
//! outcomes after the fact; a failed audit write does not
//! undo or block the action (see step 5), so this is a trace,
//! not a gate.

use crate::family_session::{FamilySessionWatcher, SessionEvent};
use crate::foreground_app::{FileForegroundAppSource, ForegroundAppFeed, ForegroundAppSource};
use crate::idle_actuators::{
    execute_batch, plan_batch, ActuatorExecutor, ActuatorOptions, ActuatorPlan, SessionKind,
};
use crate::idle_watcher::{IdleAction, IdleWatcher};
use crate::policy_audit::record_decision;
use crate::settings_applet_backends::BackendRoots;
use crate::settings_applet_consumers::{
    effective_timeouts_now, FamilyDecision, FamilyLaunchDecision, PolicyGate,
};
use crate::settings_power_plans::EffectiveTimeouts;

/// Actor name written to the policy audit log for every entry
/// this orchestrator records.
pub const AUDIT_ACTOR: &str = "session-services";

/// Which child the family watcher follows, the app category
/// being launched, if any (checked against the profile's
/// blocked categories, as in [`FamilySessionWatcher::new`]),
/// and optionally a fixed exact app identity being
/// launched/foregrounded (checked against the profile's
/// allowed-apps list). `app: None` no longer means identity
/// permanently unknown: unless the config's foreground feed
/// says otherwise, each tick then reads the
/// `applets/foreground-app.txt` producer seam
/// ([`crate::foreground_app`]) and checks whatever identity
/// it freshly names; a missing/stale/unusable seam is
/// unknown for that tick, so no allowed-apps check is
/// claimed and the published gate records `app none`. A
/// fixed `app` is an explicit override and the seam is not
/// consulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyConfig {
    pub child: String,
    pub category: Option<String>,
    pub app: Option<String>,
}

impl FamilyConfig {
    pub fn new(child: &str, category: Option<&str>) -> FamilyConfig {
        FamilyConfig::new_with_app(child, category, None)
    }

    pub fn new_with_app(child: &str, category: Option<&str>, app: Option<&str>) -> FamilyConfig {
        FamilyConfig {
            child: child.to_string(),
            category: category.map(str::to_string),
            app: app.map(str::to_string),
        }
    }

    /// Set/clear the app identity (builder form).
    pub fn with_app(mut self, app: Option<&str>) -> FamilyConfig {
        self.app = app.map(str::to_string);
        self
    }
}

/// Construction inputs for [`SessionServices`].
///
/// `timeouts_ac` / `timeouts_dc` are the idle timeouts
/// effective on each power source (minutes, 0 = never, as in
/// [`EffectiveTimeouts`]); capturing both up front is what
/// lets a power-source switch re-derive deadlines without IO.
/// `lock_idle_timeout_secs` is the lock policy's idle timeout
/// (seconds, 0 = never). `roots` enables the family usage
/// record and the policy audit log; without it, a configured
/// family child cannot tick (surfaced per tick, not silently
/// dropped) and nothing is audited. `publish_family_gate`
/// (default `true`) controls publishing each tick's family
/// decision to the family-gate seam login/lock consult;
/// publishing follows the family-child configuration, so it
/// only ever writes when a family child and roots are both
/// configured, and it is independent of actuator dry-run.
#[derive(Clone, Debug)]
pub struct SessionServicesConfig {
    pub timeouts_ac: EffectiveTimeouts,
    pub timeouts_dc: EffectiveTimeouts,
    pub lock_idle_timeout_secs: i64,
    pub on_ac: bool,
    pub session_kind: SessionKind,
    pub actuator_options: ActuatorOptions,
    pub family: Option<FamilyConfig>,
    pub roots: Option<BackendRoots>,
    pub publish_family_gate: bool,
    /// Foreground-app identity feed. `None` (the default)
    /// resolves at construction: a fixed `FamilyConfig::app`
    /// wins, otherwise the `applets/foreground-app.txt`
    /// producer seam under `roots` is read every tick
    /// (disabled when there are no roots to locate it under).
    /// `Some(ForegroundAppFeed::Disabled)` opts out of
    /// identity entirely; `Some(File(..))` points the feed
    /// at an explicit path. Only consulted when a family
    /// child is configured.
    pub foreground_app_feed: Option<ForegroundAppFeed>,
}

impl SessionServicesConfig {
    /// A config with default actuator options (hibernate not
    /// established as available), no family child, no roots,
    /// and family-gate publishing on (it writes only once a
    /// family child and roots are set); set the public fields
    /// to change those.
    pub fn new(
        timeouts_ac: EffectiveTimeouts,
        timeouts_dc: EffectiveTimeouts,
        lock_idle_timeout_secs: i64,
        on_ac: bool,
        session_kind: SessionKind,
    ) -> SessionServicesConfig {
        SessionServicesConfig {
            timeouts_ac,
            timeouts_dc,
            lock_idle_timeout_secs,
            on_ac,
            session_kind,
            actuator_options: ActuatorOptions::default(),
            family: None,
            roots: None,
            publish_family_gate: true,
            foreground_app_feed: None,
        }
    }
}

/// Injected inputs for one [`SessionServices::tick`]. The loop
/// owns every observation behind these values; the tick itself
/// reads nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickInput<'a> {
    /// Current epoch seconds (the loop's clock).
    pub now_secs: i64,
    /// User activity was seen since the last tick (input
    /// events, unlock, …). Rebases the idle watcher before it
    /// ticks, so activity at a deadline suppresses that fire.
    pub activity: bool,
    /// Current power source. A change from the previous tick
    /// re-derives idle deadlines from the stored timeouts for
    /// the new source.
    pub on_ac: bool,
    /// Local date (`YYYY-MM-DD`) for family usage attribution.
    /// Only read when a family child is configured.
    pub date: &'a str,
    /// Local hour, 0..=23, for the family bedtime check. Only
    /// read when a family child is configured.
    pub hour: u8,
    /// Caller cap on the reported next wake delay (for
    /// example the loop's own heartbeat). Negative values are
    /// clamped to 0. `None` means no cap.
    pub max_wake_delay_secs: Option<i64>,
}

impl<'a> TickInput<'a> {
    /// An input with no activity, no calendar, and no wake cap;
    /// set the public fields for the rest.
    pub fn new(now_secs: i64, on_ac: bool) -> TickInput<'a> {
        TickInput {
            now_secs,
            activity: false,
            on_ac,
            date: "",
            hour: 0,
            max_wake_delay_secs: None,
        }
    }
}

/// Outcome of one [`SessionServices::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTickReport {
    /// Idle actions whose deadline passed this tick, in the
    /// watcher's deadline order, before batch coalescing.
    pub idle_actions: Vec<IdleAction>,
    /// Actuator plans the executor ran successfully, in
    /// execution order (lock before any suspend).
    pub executed: Vec<ActuatorPlan>,
    /// Plans the executor was asked to run that failed,
    /// including suspends `execute_batch` refused to attempt
    /// after a lock failure.
    pub execution_failures: Vec<(IdleAction, String)>,
    /// Actions the batch planner refused (for example Wayland
    /// display-off, unavailable hibernate, or a suspend gated
    /// by an unplannable lock), with reasons.
    pub refusals: Vec<(IdleAction, String)>,
    /// Actions dropped by batch coalescing (display-off into
    /// a suspend, sleep superseded by hibernate), with
    /// reasons. Coalesced actions are neither executed nor
    /// refused and are not audited.
    pub coalesced: Vec<(IdleAction, String)>,
    /// Family decision after this tick, when a family child
    /// ticked (or its last known decision when recording
    /// failed). `None` when no family child is configured, or
    /// one is configured without roots to tick against.
    pub family_decision: Option<FamilyDecision>,
    /// Full launch decision for the configured app identity
    /// after this tick, or `None` when no app identity is
    /// configured (allowed-apps list not consulted) or no
    /// family child ticked. When present, `family_decision`
    /// is its lossy legacy mapping and this field is
    /// authoritative (it distinguishes an app refusal and
    /// corrupt state from category/bedtime blocks).
    pub family_launch_decision: Option<FamilyLaunchDecision>,
    /// The app identity checked this tick, from the
    /// foreground feed (`None` = unknown identity: no
    /// producer, explicit none, stale/unusable seam, or feed
    /// disabled).
    pub family_app: Option<String>,
    /// Why the foreground-app seam was present but unusable
    /// this tick (malformed, stale, clock-skewed, symlinked,
    /// oversize), in which case the identity read as unknown.
    /// `None` when the identity was known, explicitly none,
    /// merely absent, fixed, or the feed is disabled. Never
    /// fatal to the tick.
    pub family_foreground_error: Option<String>,
    /// Whole usage minutes the family watcher recorded this
    /// tick (0 when unconfigured or recording failed).
    pub family_recorded_mins: u32,
    /// Family events raised this tick (warnings, decision
    /// changes, block entry), in the order they arose.
    pub family_events: Vec<SessionEvent>,
    /// Why the family watcher could not tick (recording
    /// error, or a child configured without roots). Never
    /// fatal to the tick.
    pub family_error: Option<String>,
    /// This tick wrote the family-gate seam
    /// (`applets/family-gate.txt`). `false` when publishing
    /// is opted out, no family child/roots/decision, the
    /// rendered snapshot was unchanged since the last
    /// publish (dedup), or publishing failed.
    pub family_gate_published: bool,
    /// Why the family-gate seam could not be published this
    /// tick (render or write failure). Never fatal; the
    /// publish is retried next tick. `None` when published,
    /// deduped, opted out, or nothing was publishable.
    pub family_gate_error: Option<String>,
    /// Audit writes that failed, as `policy_id: error`. The
    /// outcomes they would have recorded still stand; an
    /// empty vec with roots configured means every
    /// consequential outcome was recorded.
    pub audit_errors: Vec<String>,
    /// Seconds the loop may sleep before the next tick is
    /// due: the minimum of the idle next deadline, the family
    /// minute cadence, and the caller's cap. `Some(0)` means
    /// tick again now. `None` means nothing is pending and
    /// no cap was given.
    pub next_wake_delay_secs: Option<i64>,
}

/// The orchestrator. See the module docs for the tick order
/// and the honest limits.
#[derive(Clone, Debug)]
pub struct SessionServices {
    timeouts_ac: EffectiveTimeouts,
    timeouts_dc: EffectiveTimeouts,
    session_kind: SessionKind,
    actuator_options: ActuatorOptions,
    roots: Option<BackendRoots>,
    publish_family_gate: bool,
    /// Dedup key (unstamped body) of the last successful
    /// family-gate publish. Only updated on success, so a
    /// failed publish retries next tick.
    last_family_gate_text: Option<String>,
    /// Tick epoch of the last successful publish; an
    /// unchanged verdict is republished once the stamp is
    /// [`crate::family_gate::GATE_REFRESH_SECS`] old
    /// so readers never see it age out under a live loop.
    last_family_gate_publish_secs: Option<i64>,
    idle: IdleWatcher,
    family: Option<FamilySessionWatcher>,
    /// Resolved foreground-app feed (see
    /// [`SessionServicesConfig::foreground_app_feed`]).
    foreground_app_feed: ForegroundAppFeed,
}

/// Resolve the config's foreground feed: an explicitly
/// configured feed wins; else a fixed `FamilyConfig::app`
/// is the identity; else the default producer seam under
/// the roots; else disabled (nowhere to read identity from).
fn resolve_foreground_feed(
    configured: Option<ForegroundAppFeed>,
    family: Option<&FamilyConfig>,
    roots: Option<&BackendRoots>,
) -> ForegroundAppFeed {
    if let Some(feed) = configured {
        return feed;
    }
    if let Some(app) = family.and_then(|family| family.app.as_ref()) {
        return ForegroundAppFeed::Fixed(Some(app.clone()));
    }
    match roots {
        Some(roots) => ForegroundAppFeed::File(FileForegroundAppSource::for_roots(roots)),
        None => ForegroundAppFeed::Disabled,
    }
}

impl SessionServices {
    pub fn new(config: SessionServicesConfig) -> SessionServices {
        let timeouts = if config.on_ac {
            config.timeouts_ac
        } else {
            config.timeouts_dc
        };
        SessionServices {
            timeouts_ac: config.timeouts_ac,
            timeouts_dc: config.timeouts_dc,
            session_kind: config.session_kind,
            actuator_options: config.actuator_options,
            publish_family_gate: config.publish_family_gate,
            last_family_gate_text: None,
            last_family_gate_publish_secs: None,
            idle: IdleWatcher::new(timeouts, config.lock_idle_timeout_secs, config.on_ac),
            foreground_app_feed: resolve_foreground_feed(
                config.foreground_app_feed,
                config.family.as_ref(),
                config.roots.as_ref(),
            ),
            roots: config.roots,
            family: config.family.map(|family| {
                FamilySessionWatcher::new_with_app(
                    &family.child,
                    family.category.as_deref(),
                    family.app.as_deref(),
                )
            }),
        }
    }

    /// Construct from backend roots: idle timeouts for both
    /// power sources via `effective_timeouts_now` (synced
    /// power plan, then backend state, then Balanced
    /// defaults), and the same roots retained for family usage
    /// and policy audit. Family-gate publishing is on, as in
    /// [`SessionServicesConfig::new`]. The lock timeout,
    /// session kind, and actuator options remain the caller's
    /// to establish (lock policy, session detection, hibernate
    /// probe).
    pub fn load(
        roots: BackendRoots,
        lock_idle_timeout_secs: i64,
        on_ac: bool,
        session_kind: SessionKind,
        actuator_options: ActuatorOptions,
        family: Option<FamilyConfig>,
    ) -> SessionServices {
        let mut config = SessionServicesConfig::new(
            effective_timeouts_now(&roots, true),
            effective_timeouts_now(&roots, false),
            lock_idle_timeout_secs,
            on_ac,
            session_kind,
        );
        config.actuator_options = actuator_options;
        config.family = family;
        config.roots = Some(roots);
        SessionServices::new(config)
    }

    pub fn idle_watcher(&self) -> &IdleWatcher {
        &self.idle
    }

    pub fn family_watcher(&self) -> Option<&FamilySessionWatcher> {
        self.family.as_ref()
    }

    /// The resolved foreground-app feed each tick consults
    /// (when a family child is configured).
    pub fn foreground_app_feed(&self) -> &ForegroundAppFeed {
        &self.foreground_app_feed
    }

    pub fn on_ac(&self) -> bool {
        self.idle.on_ac()
    }

    /// Replace the stored AC/DC timeouts (settings changed)
    /// and re-derive the current source's deadlines from the
    /// last activity. Fired flags are kept, exactly as a
    /// power-source switch keeps them.
    pub fn set_idle_timeouts(
        &mut self,
        timeouts_ac: EffectiveTimeouts,
        timeouts_dc: EffectiveTimeouts,
    ) {
        self.timeouts_ac = timeouts_ac;
        self.timeouts_dc = timeouts_dc;
        let on_ac = self.idle.on_ac();
        self.idle.set_on_ac(on_ac, self.timeouts_for(on_ac));
    }

    /// Re-read both sources' timeouts from the configured
    /// roots via `effective_timeouts_now`. Returns false (and
    /// changes nothing) when no roots are configured.
    pub fn refresh_timeouts_from_roots(&mut self) -> bool {
        let Some(roots) = &self.roots else {
            return false;
        };
        let timeouts_ac = effective_timeouts_now(roots, true);
        let timeouts_dc = effective_timeouts_now(roots, false);
        self.set_idle_timeouts(timeouts_ac, timeouts_dc);
        true
    }

    /// Record any accrued whole family minutes for `date`
    /// without accruing new time (session end / shutdown).
    /// `Ok(0)` when no family child is configured; an error
    /// when one is configured without roots, or recording
    /// fails (the balance is retained for retry, as in
    /// [`FamilySessionWatcher::flush`]).
    pub fn flush_family(&mut self, date: &str) -> std::io::Result<u32> {
        match (&mut self.family, &self.roots) {
            (Some(family), Some(roots)) => family.flush(roots, date),
            (Some(_), None) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "family child configured without roots; cannot record usage",
            )),
            (None, _) => Ok(0),
        }
    }

    fn timeouts_for(&self, on_ac: bool) -> EffectiveTimeouts {
        if on_ac {
            self.timeouts_ac
        } else {
            self.timeouts_dc
        }
    }

    /// Advance every service to `input.now_secs`. See the
    /// module docs for the order of operations. The executor
    /// is the only way anything runs; pass
    /// [`crate::idle_actuators::CommandExecutor`] in the real
    /// loop and a fake in tests.
    pub fn tick<E: ActuatorExecutor + ?Sized>(
        &mut self,
        input: &TickInput,
        executor: &mut E,
    ) -> SessionTickReport {
        // 1-2. Power source, then activity, then idle tick.
        if input.on_ac != self.idle.on_ac() {
            self.idle
                .set_on_ac(input.on_ac, self.timeouts_for(input.on_ac));
        }
        if input.activity {
            self.idle.note_activity(input.now_secs);
        }
        let idle_actions = self.idle.tick(input.now_secs);

        // 3. Plan and execute the batch.
        let batch = plan_batch(&idle_actions, self.session_kind, &self.actuator_options);
        let results = execute_batch(executor, &batch);
        let mut executed = Vec::new();
        let mut execution_failures = Vec::new();
        for (plan, (_, result)) in batch.plans.iter().zip(results) {
            match result {
                Ok(()) => executed.push(plan.clone()),
                Err(reason) => {
                    // A failed actuator must not consume the
                    // action for the whole idle period (a
                    // transient lock failure would leave the
                    // session unlocked while the user is
                    // away): re-arm with backoff and retry.
                    self.idle.rearm(plan.action, input.now_secs);
                    execution_failures.push((plan.action, reason));
                }
            }
        }

        // 4-pre. Refresh the foreground-app identity from
        // the feed, so a foreground change (or a seam going
        // stale/absent) takes effect on this tick's decision
        // and gate publish, not the next. Unknown clears any
        // previous identity: a stale known app must not keep
        // being checked after its producer stops refreshing.
        let mut family_foreground_error = None;
        if let Some(family) = &mut self.family {
            let reading = self
                .foreground_app_feed
                .current_foreground_app(input.now_secs);
            family.set_app(reading.app.as_deref());
            family_foreground_error = reading.error;
        }

        // 4. Family watcher.
        let mut family_decision = None;
        let mut family_launch_decision = None;
        let mut family_recorded_mins = 0;
        let mut family_events = Vec::new();
        let mut family_error = None;
        match (&mut self.family, &self.roots) {
            (Some(family), Some(roots)) => {
                match family.tick(roots, input.now_secs, input.date, input.hour) {
                    Ok(tick) => {
                        family_decision = Some(tick.decision);
                        family_launch_decision = tick.launch_decision;
                        family_recorded_mins = tick.recorded_mins;
                        family_events = tick.events;
                    }
                    Err(error) => {
                        // Events from the fail-closed decision
                        // stay queued in the watcher for its
                        // next successful tick; surface the
                        // last known decision and the error.
                        family_decision = family.last_decision().cloned();
                        family_launch_decision = family.last_launch_decision().cloned();
                        family_error = Some(error.to_string());
                    }
                }
            }
            (Some(_), None) => {
                family_error = Some(
                    "family child configured without roots; usage and decision not ticked"
                        .to_string(),
                );
            }
            (None, _) => {}
        }

        // 4b. Publish the family decision to the gate seam
        // login/lock consult, when configured. No family
        // child, no roots, or no decision publishes nothing
        // and is not an error; an unchanged snapshot is not
        // rewritten; a failure is reported, never fatal, and
        // leaves the dedup state untouched so the next tick
        // retries. Independent of executor dry-run (see the
        // module docs).
        let mut family_gate_published = false;
        let mut family_gate_error = None;
        if self.publish_family_gate {
            if let (Some(decision), Some(family), Some(roots)) =
                (&family_decision, &self.family, &self.roots)
            {
                let child = family.child().to_string();
                let category = family.category().map(str::to_string);
                let app = family.app().map(str::to_string);
                let decision = decision.clone();
                let launch_decision = family_launch_decision.clone();
                let roots = roots.clone();
                // With an app identity, publish the launch
                // decision (app refusal / corrupt state keep
                // their own tokens and the checked identity);
                // without one, the legacy session verdict with
                // `app none`.
                let dedup = match &launch_decision {
                    Some(launch) => crate::family_gate::family_gate_launch_dedup_key(
                        &child,
                        input.date,
                        input.hour,
                        launch,
                        category.as_deref(),
                        app.as_deref(),
                    ),
                    None => crate::family_gate::family_gate_dedup_key(
                        &child,
                        input.date,
                        input.hour,
                        &decision,
                        category.as_deref(),
                    ),
                };
                match dedup {
                    Ok(key)
                        if self.last_family_gate_text.as_deref() == Some(key.as_str())
                            && self.last_family_gate_publish_secs.is_some_and(|last| {
                                input.now_secs.saturating_sub(last)
                                    < crate::family_gate::GATE_REFRESH_SECS as i64
                            }) =>
                    {
                        // Unchanged and stamp still young: dedup.
                    }
                    Ok(key) => match match &launch_decision {
                        Some(launch) => crate::family_gate::publish_family_gate_launch_decision_at(
                            &roots,
                            &child,
                            input.date,
                            input.hour,
                            launch,
                            category.as_deref(),
                            app.as_deref(),
                            std::process::id(),
                            input.now_secs.max(0) as u64,
                        ),
                        None => crate::family_gate::publish_family_gate_decision_at(
                            &roots,
                            &child,
                            input.date,
                            input.hour,
                            &decision,
                            category.as_deref(),
                            std::process::id(),
                            input.now_secs.max(0) as u64,
                        ),
                    } {
                        Ok(_) => {
                            self.last_family_gate_text = Some(key);
                            self.last_family_gate_publish_secs = Some(input.now_secs);
                            family_gate_published = true;
                        }
                        Err(error) => family_gate_error = Some(error.to_string()),
                    },
                    Err(error) => family_gate_error = Some(error),
                }
            }
        }

        // 5. Audit consequential outcomes. Failures collect;
        // they never break the tick or undo an outcome.
        let mut audit_errors = Vec::new();
        if let Some(roots) = &self.roots {
            let mut audit = |policy_id: &str, gate: &PolicyGate| {
                if let Err(error) =
                    record_decision(roots, input.now_secs, policy_id, gate, AUDIT_ACTOR)
                {
                    audit_errors.push(format!("{policy_id}: {error}"));
                }
            };
            for plan in &executed {
                if let Some(policy_id) = idle_audit_policy_id(plan.action) {
                    audit(
                        policy_id,
                        &PolicyGate::Allowed(Some("dispatched".to_string())),
                    );
                }
            }
            for (action, _) in batch.refusals.iter().chain(execution_failures.iter()) {
                if let Some(policy_id) = idle_audit_policy_id(*action) {
                    audit(policy_id, &PolicyGate::Denied);
                }
            }
            for event in &family_events {
                if matches!(event, SessionEvent::Blocked(_)) {
                    audit("family.session.blocked", &PolicyGate::Denied);
                }
            }
        }

        // 6. Next wake: idle deadline, family minute cadence,
        // caller cap — minimum of whichever are present.
        let mut next_wake_delay_secs = self.idle.next_deadline_secs(input.now_secs);
        if let (Some(family), Some(_)) = (&self.family, &self.roots) {
            let accrued = family.accrued_unrecorded_secs();
            // Whole minutes still unrecorded means a recording
            // retry is due now; otherwise wake when the next
            // whole minute accrues.
            let family_delay = if accrued >= 60 {
                0
            } else {
                60 - accrued as i64
            };
            next_wake_delay_secs = Some(match next_wake_delay_secs {
                Some(idle_delay) => idle_delay.min(family_delay),
                None => family_delay,
            });
        }
        if let Some(cap) = input.max_wake_delay_secs {
            let cap = cap.max(0);
            next_wake_delay_secs = Some(match next_wake_delay_secs {
                Some(delay) => delay.min(cap),
                None => cap,
            });
        }

        SessionTickReport {
            idle_actions,
            executed,
            execution_failures,
            refusals: batch.refusals,
            coalesced: batch.coalesced,
            family_decision,
            family_launch_decision,
            family_app: self
                .family
                .as_ref()
                .and_then(|f| f.app().map(str::to_string)),
            family_foreground_error,
            family_recorded_mins,
            family_events,
            family_error,
            family_gate_published,
            family_gate_error,
            audit_errors,
            next_wake_delay_secs,
        }
    }
}

/// Audit policy id for a consequential idle action, or `None`
/// for display-off, which is not audited.
fn idle_audit_policy_id(action: IdleAction) -> Option<&'static str> {
    match action {
        IdleAction::DisplayOff => None,
        IdleAction::Lock => Some("session.idle.lock"),
        IdleAction::SleepRequest => Some("session.idle.sleep"),
        IdleAction::HibernateRequest => Some("session.idle.hibernate"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_audit::{read_decisions, AuditVerdict};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Records every argv it is asked to run; optionally fails
    /// one action. Never spawns anything.
    #[derive(Default)]
    struct FakeExecutor {
        ran: Vec<Vec<String>>,
        fail: Option<IdleAction>,
    }

    impl ActuatorExecutor for FakeExecutor {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.argv.clone());
            if self.fail == Some(plan.action) {
                Err(format!("fake failure for {:?}", plan.action))
            } else {
                Ok(())
            }
        }
    }

    /// Unique temp roots, removed on drop.
    struct TempRoots {
        base: PathBuf,
        roots: BackendRoots,
    }

    impl TempRoots {
        fn new(tag: &str) -> TempRoots {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "crabby-sessionservices-{tag}-{}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let roots = BackendRoots {
                state_dir: base.join("applets"),
                config_home: base.join("config"),
            };
            TempRoots { base, roots }
        }
    }

    impl Drop for TempRoots {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    /// X11, on AC, no family, no roots; tests opt into more.
    fn services(ac: EffectiveTimeouts, dc: EffectiveTimeouts, lock_secs: i64) -> SessionServices {
        SessionServices::new(SessionServicesConfig::new(
            ac,
            dc,
            lock_secs,
            true,
            SessionKind::X11,
        ))
    }

    fn activity_tick(
        services: &mut SessionServices,
        executor: &mut FakeExecutor,
        now_secs: i64,
    ) -> SessionTickReport {
        let mut input = TickInput::new(now_secs, true);
        input.activity = true;
        services.tick(&input, executor)
    }

    /// Jo: 15-minute daily cap, no bedtime. Mirrors the
    /// family_session test seeding.
    fn seed_family(roots: &BackendRoots) {
        let mut settings = crate::settings_family::FamilySettings::default();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(15);
        settings.add_child(jo).unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(roots, "family"),
            settings.to_text(),
        )
        .unwrap();
    }

    /// Jo with a Paint-only allowed-apps list.
    fn seed_family_allowlist(roots: &BackendRoots) {
        let mut settings = crate::settings_family::FamilySettings::default();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(15);
        jo.allowed_apps = vec!["Paint".into()];
        settings.add_child(jo).unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(roots, "family"),
            settings.to_text(),
        )
        .unwrap();
    }

    fn family_services(roots: BackendRoots) -> SessionServices {
        family_services_with(roots, true, None)
    }

    fn family_services_with(
        roots: BackendRoots,
        publish_family_gate: bool,
        category: Option<&str>,
    ) -> SessionServices {
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", category));
        config.roots = Some(roots);
        config.publish_family_gate = publish_family_gate;
        SessionServices::new(config)
    }

    fn family_input(now_secs: i64) -> TickInput<'static> {
        let mut input = TickInput::new(now_secs, true);
        input.date = "2026-12-18";
        input.hour = 12;
        input
    }

    #[test]
    fn idle_display_off_dispatches_through_executor() {
        let mut svc = services(timeouts(5, 0, 0), timeouts(5, 0, 0), 0);
        let mut exec = FakeExecutor::default();
        // First tick seeds the baseline and fires nothing.
        let report = svc.tick(&TickInput::new(1_000, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        assert!(exec.ran.is_empty());

        let report = svc.tick(&TickInput::new(1_300, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::DisplayOff]);
        assert_eq!(report.executed.len(), 1);
        assert_eq!(report.executed[0].action, IdleAction::DisplayOff);
        assert_eq!(exec.ran, vec![vec!["xset", "dpms", "force", "off"]]);
        assert!(report.refusals.is_empty());
        assert!(report.execution_failures.is_empty());
        // Everything fired, no family, no cap: no wake needed.
        assert_eq!(report.next_wake_delay_secs, None);
    }

    #[test]
    fn lock_before_sleep_and_display_coalesced_through_orchestrator() {
        let temp = TempRoots::new("lock-sleep");
        let mut config = SessionServicesConfig::new(
            timeouts(5, 10, 0),
            timeouts(5, 10, 0),
            120,
            true,
            SessionKind::X11,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);

        // One long jump: display, lock, and sleep all due.
        let report = svc.tick(&TickInput::new(600, true), &mut exec);
        assert_eq!(
            report.idle_actions,
            vec![
                IdleAction::Lock,
                IdleAction::DisplayOff,
                IdleAction::SleepRequest
            ]
        );
        // Batch order locks before suspending; display-off is
        // coalesced into the suspend, not executed or refused.
        let executed: Vec<IdleAction> = report.executed.iter().map(|p| p.action).collect();
        assert_eq!(executed, vec![IdleAction::Lock, IdleAction::SleepRequest]);
        assert_eq!(
            exec.ran,
            vec![
                vec!["loginctl", "lock-session"],
                vec!["systemctl", "suspend"]
            ]
        );
        assert_eq!(report.coalesced.len(), 1);
        assert_eq!(report.coalesced[0].0, IdleAction::DisplayOff);
        assert!(report.refusals.is_empty());
        // Both consequential dispatches audited as allowed.
        assert!(report.audit_errors.is_empty());
        let entries = read_decisions(&temp.roots).unwrap();
        let audited: Vec<(&str, AuditVerdict)> = entries
            .iter()
            .map(|e| (e.policy_id.as_str(), e.verdict))
            .collect();
        assert_eq!(
            audited,
            vec![
                ("session.idle.lock", AuditVerdict::Allowed),
                ("session.idle.sleep", AuditVerdict::Allowed)
            ]
        );
        assert!(entries
            .iter()
            .all(|e| e.actor == AUDIT_ACTOR && e.secs == 600));
    }

    #[test]
    fn wayland_display_off_refusal_surfaced_not_executed_not_audited() {
        let temp = TempRoots::new("wayland");
        let mut config = SessionServicesConfig::new(
            timeouts(5, 0, 0),
            timeouts(5, 0, 0),
            0,
            true,
            SessionKind::Wayland,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);

        let report = svc.tick(&TickInput::new(300, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::DisplayOff]);
        assert!(report.executed.is_empty());
        assert!(exec.ran.is_empty(), "refused plan never reaches executor");
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].0, IdleAction::DisplayOff);
        assert!(report.refusals[0].1.contains("Wayland"));
        // Display-off is not consequential: no audit entry.
        assert!(report.audit_errors.is_empty());
        assert!(read_decisions(&temp.roots).unwrap().is_empty());
    }

    #[test]
    fn activity_resets_idle_and_suppresses_deadline_fire() {
        let mut svc = services(timeouts(5, 0, 0), timeouts(5, 0, 0), 120);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);
        // Activity exactly at the lock deadline: no fire.
        let report = activity_tick(&mut svc, &mut exec, 120);
        assert!(report.idle_actions.is_empty());
        assert!(exec.ran.is_empty());
        // Deadlines re-derive from the new anchor.
        let report = svc.tick(&TickInput::new(239, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        let report = svc.tick(&TickInput::new(240, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::Lock]);
        // Activity re-arms fired actions for the next period.
        activity_tick(&mut svc, &mut exec, 10_000);
        let report = svc.tick(&TickInput::new(10_120, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::Lock]);
    }

    #[test]
    fn ac_dc_switch_rederives_deadlines() {
        // AC display 30m, DC display 5m.
        let mut svc = services(timeouts(30, 0, 0), timeouts(5, 0, 0), 0);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);
        let report = svc.tick(&TickInput::new(600, true), &mut exec);
        assert!(report.idle_actions.is_empty(), "AC deadline not reached");
        // Unplug at 10m idle: the 5m battery deadline is
        // already passed, so this tick fires it.
        let report = svc.tick(&TickInput::new(600, false), &mut exec);
        assert!(!svc.on_ac());
        assert_eq!(report.idle_actions, vec![IdleAction::DisplayOff]);
        assert_eq!(exec.ran.len(), 1);
        // Plugging back in does not refire this idle period.
        let report = svc.tick(&TickInput::new(3_600, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        assert_eq!(exec.ran.len(), 1);
    }

    #[test]
    fn family_warn_block_events_surfaced_and_block_audited() {
        let temp = TempRoots::new("family");
        seed_family(&temp.roots);
        let mut svc = family_services(temp.roots.clone());
        let mut exec = FakeExecutor::default();

        // Seed tick: allowed with the full 15 minutes, which
        // is already at the 15-minute warning threshold.
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(
            report.family_decision,
            Some(FamilyDecision::Allowed {
                remaining_mins: Some(15)
            })
        );
        assert_eq!(
            report.family_events,
            vec![SessionEvent::Warning { remaining_mins: 15 }]
        );
        assert_eq!(report.family_error, None);

        // 14 minutes later: 1 minute remains, the 5-minute
        // warning fires.
        let report = svc.tick(&family_input(1_000_000 + 14 * 60), &mut exec);
        assert_eq!(report.family_recorded_mins, 14);
        assert_eq!(
            report.family_events,
            vec![SessionEvent::Warning { remaining_mins: 1 }]
        );
        assert!(read_decisions(&temp.roots).unwrap().is_empty());

        // One more minute: exhausted, block transition audited.
        let report = svc.tick(&family_input(1_000_000 + 15 * 60), &mut exec);
        assert_eq!(
            report.family_decision,
            Some(FamilyDecision::ScreenTimeExhausted)
        );
        assert!(report
            .family_events
            .contains(&SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted)));
        assert!(report.audit_errors.is_empty());
        let entries = read_decisions(&temp.roots).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].policy_id, "family.session.blocked");
        assert_eq!(entries[0].verdict, AuditVerdict::Denied);
        assert_eq!(entries[0].actor, AUDIT_ACTOR);
        assert_eq!(entries[0].secs, 1_000_000 + 15 * 60);
        assert!(exec.ran.is_empty(), "idle timeouts are all never");
    }

    #[test]
    fn audit_failure_surfaced_not_fatal() {
        let temp = TempRoots::new("audit-failure");
        // Corrupt audit log: record_decision must refuse and
        // leave the evidence untouched.
        std::fs::create_dir_all(&temp.roots.state_dir).unwrap();
        let audit_path = crate::policy_audit::audit_file(&temp.roots);
        std::fs::write(&audit_path, "not an audit line\n").unwrap();

        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            60,
            true,
            SessionKind::X11,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);

        let report = svc.tick(&TickInput::new(60, true), &mut exec);
        // The lock still dispatched; only the trace failed.
        assert_eq!(report.executed.len(), 1);
        assert_eq!(report.executed[0].action, IdleAction::Lock);
        assert_eq!(exec.ran, vec![vec!["loginctl", "lock-session"]]);
        assert_eq!(report.audit_errors.len(), 1);
        assert!(report.audit_errors[0].starts_with("session.idle.lock:"));
        assert_eq!(
            std::fs::read_to_string(&audit_path).unwrap(),
            "not an audit line\n",
            "corrupt log preserved"
        );
        // Ticking continues cleanly afterwards.
        let report = svc.tick(&TickInput::new(120, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        assert!(report.audit_errors.is_empty());
    }

    #[test]
    fn no_family_no_audit_config_ticks_clean() {
        let mut svc = services(timeouts(0, 0, 0), timeouts(0, 0, 0), 60);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);
        let report = svc.tick(&TickInput::new(60, true), &mut exec);
        assert_eq!(report.executed.len(), 1);
        assert_eq!(report.family_decision, None);
        assert_eq!(report.family_recorded_mins, 0);
        assert!(report.family_events.is_empty());
        assert_eq!(report.family_error, None);
        assert!(
            report.audit_errors.is_empty(),
            "no roots, no audit, no error"
        );
        assert_eq!(svc.flush_family("2026-12-18").unwrap(), 0);
    }

    #[test]
    fn next_wake_is_min_of_idle_family_and_cap() {
        // Idle lock in 120s, no family: idle deadline wins
        // over a larger cap, cap wins when smaller.
        let mut svc = services(timeouts(10, 0, 0), timeouts(10, 0, 0), 120);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 1_000);
        let mut input = TickInput::new(1_000, true);
        input.max_wake_delay_secs = Some(3_600);
        assert_eq!(svc.tick(&input, &mut exec).next_wake_delay_secs, Some(120));
        input.max_wake_delay_secs = Some(30);
        assert_eq!(svc.tick(&input, &mut exec).next_wake_delay_secs, Some(30));
        input.max_wake_delay_secs = None;
        assert_eq!(svc.tick(&input, &mut exec).next_wake_delay_secs, Some(120));

        // Family minute cadence beats a distant idle deadline:
        // seed tick accrues nothing, next minute in 60s; after
        // 25s accrued, 35s remain.
        let temp = TempRoots::new("wake-family");
        seed_family(&temp.roots);
        let mut config = SessionServicesConfig::new(
            timeouts(60, 0, 0),
            timeouts(60, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut input = family_input(2_000_000);
        input.activity = true;
        assert_eq!(svc.tick(&input, &mut exec).next_wake_delay_secs, Some(60));
        let report = svc.tick(&family_input(2_000_025), &mut exec);
        assert_eq!(report.next_wake_delay_secs, Some(35));
        // A negative cap clamps to tick-now.
        let mut input = family_input(2_000_025);
        input.max_wake_delay_secs = Some(-5);
        assert_eq!(svc.tick(&input, &mut exec).next_wake_delay_secs, Some(0));
    }

    #[test]
    fn backwards_clock_no_early_fire() {
        let mut svc = services(timeouts(5, 10, 0), timeouts(5, 10, 0), 0);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 10_000);
        // Clock steps backwards: nothing fires, wake delay is
        // the full display timeout (elapsed clamps to zero).
        let report = svc.tick(&TickInput::new(5_000, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        assert!(exec.ran.is_empty());
        assert_eq!(report.next_wake_delay_secs, Some(300));
        // Recovery to the real deadline fires exactly once.
        let report = svc.tick(&TickInput::new(10_300, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::DisplayOff]);
        let report = svc.tick(&TickInput::new(0, true), &mut exec);
        assert!(report.idle_actions.is_empty());
        let report = svc.tick(&TickInput::new(10_600, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::SleepRequest]);
    }

    #[test]
    fn lock_execution_failure_blocks_sleep_and_audits_denied() {
        let temp = TempRoots::new("lock-failure");
        let mut config = SessionServicesConfig::new(
            timeouts(0, 10, 0),
            timeouts(0, 10, 0),
            120,
            true,
            SessionKind::X11,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor {
            ran: Vec::new(),
            fail: Some(IdleAction::Lock),
        };
        activity_tick(&mut svc, &mut exec, 0);

        let report = svc.tick(&TickInput::new(600, true), &mut exec);
        assert!(report.executed.is_empty());
        // Executor saw the lock only; sleep was not attempted.
        assert_eq!(exec.ran, vec![vec!["loginctl", "lock-session"]]);
        let failed: Vec<IdleAction> = report.execution_failures.iter().map(|(a, _)| *a).collect();
        assert_eq!(failed, vec![IdleAction::Lock, IdleAction::SleepRequest]);
        assert!(report.execution_failures[1].1.contains("not attempted"));
        let entries = read_decisions(&temp.roots).unwrap();
        let audited: Vec<(&str, AuditVerdict)> = entries
            .iter()
            .map(|e| (e.policy_id.as_str(), e.verdict))
            .collect();
        assert_eq!(
            audited,
            vec![
                ("session.idle.lock", AuditVerdict::Denied),
                ("session.idle.sleep", AuditVerdict::Denied)
            ]
        );
    }

    #[test]
    fn hibernate_refusal_falls_back_to_sleep_and_audits_both() {
        let temp = TempRoots::new("hibernate-refusal");
        // Hibernate timeout set but availability not
        // established (default options): refused, sleep kept.
        let mut config = SessionServicesConfig::new(
            timeouts(0, 5, 5),
            timeouts(0, 5, 5),
            0,
            true,
            SessionKind::X11,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);

        let report = svc.tick(&TickInput::new(300, true), &mut exec);
        let executed: Vec<IdleAction> = report.executed.iter().map(|p| p.action).collect();
        assert_eq!(executed, vec![IdleAction::SleepRequest]);
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].0, IdleAction::HibernateRequest);
        let entries = read_decisions(&temp.roots).unwrap();
        let audited: Vec<(&str, AuditVerdict)> = entries
            .iter()
            .map(|e| (e.policy_id.as_str(), e.verdict))
            .collect();
        assert_eq!(
            audited,
            vec![
                ("session.idle.sleep", AuditVerdict::Allowed),
                ("session.idle.hibernate", AuditVerdict::Denied)
            ]
        );
    }

    #[test]
    fn family_without_roots_surfaces_error_idle_still_ticks() {
        let mut config = SessionServicesConfig::new(
            timeouts(5, 0, 0),
            timeouts(5, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        // No roots: family cannot tick, idle still works.
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        activity_tick(&mut svc, &mut exec, 0);
        let report = svc.tick(&TickInput::new(300, true), &mut exec);
        assert_eq!(report.executed.len(), 1);
        assert_eq!(report.family_decision, None);
        assert!(report
            .family_error
            .as_deref()
            .is_some_and(|e| e.contains("without roots")));
        assert!(svc.flush_family("2026-12-18").is_err());
        assert!(!svc.refresh_timeouts_from_roots());
    }

    #[test]
    fn load_reads_timeouts_for_both_sources_and_refreshes() {
        let temp = TempRoots::new("load");
        let plan_file = crate::settings_applet_consumers::power_plan_file(&temp.roots);
        std::fs::create_dir_all(plan_file.parent().unwrap()).unwrap();
        std::fs::write(
            &plan_file,
            "plan.id=test\nac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\n\
             dc.display_mins=2\ndc.sleep_mins=3\ndc.hibernate_mins=0\n",
        )
        .unwrap();
        let mut svc = SessionServices::load(
            temp.roots.clone(),
            90,
            false,
            SessionKind::X11,
            ActuatorOptions::default(),
            None,
        );
        assert!(!svc.on_ac());
        assert_eq!(svc.idle_watcher().timeouts(), timeouts(2, 3, 0));
        let mut exec = FakeExecutor::default();
        let mut input = TickInput::new(0, false);
        input.activity = true;
        svc.tick(&input, &mut exec);
        // DC: lock 90s, display 2m, sleep 3m.
        let report = svc.tick(&TickInput::new(90, false), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::Lock]);
        // Switch to AC timeouts without touching files.
        let report = svc.tick(&TickInput::new(120, true), &mut exec);
        assert!(report.idle_actions.is_empty(), "AC display is 7m");
        assert_eq!(svc.idle_watcher().timeouts(), timeouts(7, 0, 0));
        // Refresh re-reads the synced plan after an edit.
        std::fs::write(
            &plan_file,
            "plan.id=test\nac.display_mins=1\nac.sleep_mins=0\nac.hibernate_mins=0\n\
             dc.display_mins=2\ndc.sleep_mins=3\ndc.hibernate_mins=0\n",
        )
        .unwrap();
        assert!(svc.refresh_timeouts_from_roots());
        assert_eq!(svc.idle_watcher().timeouts(), timeouts(1, 0, 0));
        let report = svc.tick(&TickInput::new(120, true), &mut exec);
        assert_eq!(report.idle_actions, vec![IdleAction::DisplayOff]);
    }

    #[test]
    fn family_gate_published_first_tick_deduped_then_republished_on_change() {
        // Publishing is on by default in a fresh config.
        assert!(
            SessionServicesConfig::new(
                timeouts(0, 0, 0),
                timeouts(0, 0, 0),
                0,
                true,
                SessionKind::X11,
            )
            .publish_family_gate
        );
        let temp = TempRoots::new("gate-publish");
        seed_family(&temp.roots);
        let mut svc = family_services(temp.roots.clone());
        let mut exec = FakeExecutor::default();
        let gate = crate::family_gate::family_gate_file(&temp.roots);
        assert!(!gate.exists());

        // First tick publishes the exact seam snapshot.
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert!(report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        assert_eq!(
            std::fs::read_to_string(&gate).unwrap(),
            format!(
                "crabby-family-gate 3\n\
                 child\tJo\n\
                 date\t2026-12-18\n\
                 hour\t12\n\
                 decision\tallowed\n\
                 remaining-mins\t15\n\
                 category\tnone\n\
                 app\tnone\n\
                 writer-pid\t{}\n\
                 updated-epoch-secs\t1000000\n",
                std::process::id()
            )
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&gate).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Identical tick: deduped, no rewrite (proved by the
        // externally deleted file staying deleted).
        std::fs::remove_file(&gate).unwrap();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert!(!report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        assert!(!gate.exists(), "unchanged snapshot is not rewritten");

        // Stamp refresh: by GATE_REFRESH_SECS the seam is
        // republished with a fresh stamp (here usage accrual
        // also moves remaining-mins; the isolated refresh
        // cadence is pinned in the loop dedup test).
        let mut input = family_input(1_000_120);
        input.hour = 12;
        let report = svc.tick(&input, &mut exec);
        assert!(report.family_gate_published);
        let text = std::fs::read_to_string(&gate).unwrap();
        assert!(text.contains("updated-epoch-secs\t1000120\n"), "{text:?}");

        // Hour change republishes even at the same instant.
        let mut input = family_input(1_000_000);
        input.hour = 13;
        let report = svc.tick(&input, &mut exec);
        assert!(report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        let text = std::fs::read_to_string(&gate).unwrap();
        assert!(text.contains("hour\t13\n"), "{text:?}");
        assert!(text.contains("decision\tallowed\n"), "{text:?}");

        // Decision change republishes: 15 minutes of usage
        // exhausts Jo's cap.
        let mut input = family_input(1_000_000 + 15 * 60);
        input.hour = 13;
        let report = svc.tick(&input, &mut exec);
        assert_eq!(
            report.family_decision,
            Some(FamilyDecision::ScreenTimeExhausted)
        );
        assert!(report.family_gate_published);
        let text = std::fs::read_to_string(&gate).unwrap();
        assert!(
            text.contains("decision\tscreen-time-exhausted\n"),
            "{text:?}"
        );
        assert!(text.contains("remaining-mins\tnone\n"), "{text:?}");
    }

    #[test]
    fn family_gate_opt_out_writes_nothing() {
        let temp = TempRoots::new("gate-opt-out");
        seed_family(&temp.roots);
        let mut svc = family_services_with(temp.roots.clone(), false, None);
        let mut exec = FakeExecutor::default();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        // The family decision still ticks and is surfaced;
        // only the seam publish is off, and that is no error.
        assert_eq!(
            report.family_decision,
            Some(FamilyDecision::Allowed {
                remaining_mins: Some(15)
            })
        );
        assert!(!report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        assert!(!crate::family_gate::family_gate_file(&temp.roots).exists());
    }

    #[test]
    fn family_gate_no_family_or_no_roots_writes_nothing() {
        // Roots but no family child: nothing publishable.
        let temp = TempRoots::new("gate-no-family");
        seed_family(&temp.roots);
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(report.family_decision, None);
        assert!(!report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        assert!(!crate::family_gate::family_gate_file(&temp.roots).exists());

        // Family child without roots: the family error is
        // surfaced as before, and the gate adds no error of
        // its own.
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        let mut svc = SessionServices::new(config);
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert!(report.family_error.is_some());
        assert!(!report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
    }

    #[test]
    fn family_gate_render_error_surfaced_not_fatal() {
        // Category "none" is reserved in the seam format, so
        // rendering fails every tick: surfaced, not fatal,
        // nothing written, decision still reported.
        let temp = TempRoots::new("gate-render-error");
        seed_family(&temp.roots);
        let mut svc = family_services_with(temp.roots.clone(), true, Some("none"));
        let mut exec = FakeExecutor::default();
        for _ in 0..2 {
            let report = svc.tick(&family_input(1_000_000), &mut exec);
            assert!(report.family_decision.is_some());
            assert!(!report.family_gate_published);
            assert!(
                report
                    .family_gate_error
                    .as_deref()
                    .is_some_and(|e| e.contains("none")),
                "{:?}",
                report.family_gate_error
            );
            assert!(!crate::family_gate::family_gate_file(&temp.roots).exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn family_gate_write_error_surfaced_retried_victim_intact() {
        let temp = TempRoots::new("gate-write-error");
        seed_family(&temp.roots);
        // Symlinked gate target: the guarded write must
        // refuse and leave the victim untouched.
        let victim = temp.base.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        let gate = crate::family_gate::family_gate_file(&temp.roots);
        std::os::unix::fs::symlink(&victim, &gate).unwrap();

        let mut svc = family_services(temp.roots.clone());
        let mut exec = FakeExecutor::default();
        // Two identical ticks both attempt and both fail:
        // the failure is surfaced, never fatal, and does not
        // update the dedup state.
        for _ in 0..2 {
            let report = svc.tick(&family_input(1_000_000), &mut exec);
            assert!(report.family_decision.is_some());
            assert!(!report.family_gate_published);
            assert!(report.family_gate_error.is_some());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        }
        // Clearing the obstruction lets the next identical
        // tick publish.
        std::fs::remove_file(&gate).unwrap();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert!(report.family_gate_published);
        assert_eq!(report.family_gate_error, None);
        assert!(std::fs::read_to_string(&gate)
            .unwrap()
            .contains("decision\tallowed\n"));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
    }
    #[test]
    fn family_app_identity_threads_to_report_and_gate_seam() {
        // Jo with a Paint-only allowlist (seed_family's cap
        // profile plus allowed_apps), app identity configured.
        for (app, expected_launch, gate_needle) in [
            (
                "Paint",
                FamilyLaunchDecision::Allowed {
                    remaining_mins: Some(15),
                },
                "decision\tallowed\nremaining-mins\t15\ncategory\tnone\napp\tPaint\n",
            ),
            (
                "Browser",
                FamilyLaunchDecision::AppNotAllowed("Browser".into()),
                "decision\tapp-not-allowed\nremaining-mins\tnone\ncategory\tnone\napp\tBrowser\n",
            ),
        ] {
            let temp = TempRoots::new("gate-app");
            let mut settings = crate::settings_family::FamilySettings::default();
            let mut jo = crate::settings_family::ChildProfile::new(
                "Jo",
                crate::settings_family::AgeBand::Under13,
            )
            .unwrap();
            jo.screen_time_daily_limit_mins = Some(15);
            jo.allowed_apps = vec!["Paint".into()];
            settings.add_child(jo).unwrap();
            std::fs::create_dir_all(&temp.roots.state_dir).unwrap();
            std::fs::write(
                crate::settings_applet_backends::state_file(&temp.roots, "family"),
                settings.to_text(),
            )
            .unwrap();
            let mut config = SessionServicesConfig::new(
                timeouts(0, 0, 0),
                timeouts(0, 0, 0),
                0,
                true,
                SessionKind::X11,
            );
            config.family = Some(FamilyConfig::new_with_app("Jo", None, Some(app)));
            config.roots = Some(temp.roots.clone());
            let mut svc = SessionServices::new(config);
            let mut exec = FakeExecutor::default();
            let report = svc.tick(&family_input(1_000_000), &mut exec);
            assert_eq!(report.family_app.as_deref(), Some(app));
            assert_eq!(report.family_launch_decision, Some(expected_launch));
            assert!(report.family_gate_published, "{app}");
            assert_eq!(report.family_gate_error, None);
            let text =
                std::fs::read_to_string(crate::family_gate::family_gate_file(&temp.roots)).unwrap();
            assert!(text.contains(gate_needle), "{app}: {text:?}");
        }
        // Corrupt family state: launch decision and seam both
        // say corrupt-state (fail closed), not bedtime.
        let temp = TempRoots::new("gate-corrupt");
        std::fs::create_dir_all(&temp.roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&temp.roots, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None).with_app(Some("Paint")));
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert!(matches!(
            report.family_launch_decision,
            Some(FamilyLaunchDecision::CorruptState(_))
        ));
        assert_eq!(report.family_decision, Some(FamilyDecision::Bedtime));
        let text =
            std::fs::read_to_string(crate::family_gate::family_gate_file(&temp.roots)).unwrap();
        assert!(text.contains("decision\tcorrupt-state\n"), "{text:?}");
        assert!(text.contains("app\tPaint\n"), "{text:?}");
    }

    #[test]
    fn foreground_feed_file_drives_identity_without_fixed_app() {
        // No FamilyConfig app, no explicit feed: the default
        // applets/foreground-app.txt seam under the roots is
        // the producer, re-read every tick.
        let temp = TempRoots::new("fg-feed");
        seed_family_allowlist(&temp.roots);
        let mut svc = family_services(temp.roots.clone());
        assert!(matches!(
            svc.foreground_app_feed(),
            ForegroundAppFeed::File(_)
        ));
        let mut exec = FakeExecutor::default();
        let gate = crate::family_gate::family_gate_file(&temp.roots);
        let seam = crate::foreground_app::foreground_app_file(&temp.roots);

        // No producer yet: unknown identity, no error, gate
        // records app none and no launch check is claimed.
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(report.family_app, None);
        assert_eq!(report.family_foreground_error, None);
        assert_eq!(report.family_launch_decision, None);
        assert!(std::fs::read_to_string(&gate)
            .unwrap()
            .contains("app\tnone\n"));

        // Producer publishes Paint: allowed, named in gate.
        crate::foreground_app::publish_foreground_app(&seam, Some("Paint"), 4242, 1_000_030)
            .unwrap();
        let report = svc.tick(&family_input(1_000_030), &mut exec);
        assert_eq!(report.family_app.as_deref(), Some("Paint"));
        assert_eq!(
            report.family_launch_decision,
            Some(FamilyLaunchDecision::Allowed {
                remaining_mins: Some(15)
            })
        );
        assert!(std::fs::read_to_string(&gate)
            .unwrap()
            .contains("decision\tallowed\nremaining-mins\t15\ncategory\tnone\napp\tPaint\n"));

        // Foreground switches to Browser: refused by name.
        crate::foreground_app::publish_foreground_app(&seam, Some("Browser"), 4242, 1_000_050)
            .unwrap();
        let report = svc.tick(&family_input(1_000_050), &mut exec);
        assert_eq!(report.family_app.as_deref(), Some("Browser"));
        assert_eq!(
            report.family_launch_decision,
            Some(FamilyLaunchDecision::AppNotAllowed("Browser".into()))
        );
        assert!(std::fs::read_to_string(&gate).unwrap().contains(
            "decision\tapp-not-allowed\nremaining-mins\tnone\ncategory\tnone\napp\tBrowser\n"
        ));

        // Producer stops refreshing: past the freshness bound
        // the identity clears to unknown (never pinned), the
        // error is surfaced, and the gate returns to app none.
        let report = svc.tick(&family_input(1_000_050 + 601), &mut exec);
        assert_eq!(report.family_app, None);
        assert!(report
            .family_foreground_error
            .as_deref()
            .is_some_and(|e| e.contains("stale")));
        assert_eq!(report.family_launch_decision, None);
        assert!(std::fs::read_to_string(&gate)
            .unwrap()
            .contains("app\tnone\n"));

        // Explicit none from the producer: unknown, no error.
        crate::foreground_app::publish_foreground_app(&seam, None, 4242, 1_000_800).unwrap();
        let report = svc.tick(&family_input(1_000_800), &mut exec);
        assert_eq!(report.family_app, None);
        assert_eq!(report.family_foreground_error, None);
    }

    #[test]
    fn foreground_feed_disabled_explicit_path_and_fixed_precedence() {
        // Disabled: a published seam is not consulted.
        let temp = TempRoots::new("fg-disabled");
        seed_family_allowlist(&temp.roots);
        crate::foreground_app::publish_foreground_app(
            &crate::foreground_app::foreground_app_file(&temp.roots),
            Some("Browser"),
            7,
            1_000_000,
        )
        .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        config.roots = Some(temp.roots.clone());
        config.foreground_app_feed = Some(ForegroundAppFeed::Disabled);
        let mut svc = SessionServices::new(config);
        let mut exec = FakeExecutor::default();
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(report.family_app, None);
        assert_eq!(report.family_launch_decision, None);

        // Explicit file path outside the roots is honoured.
        let explicit = temp.base.join("elsewhere-foreground.txt");
        crate::foreground_app::publish_foreground_app(&explicit, Some("Browser"), 7, 1_000_000)
            .unwrap();
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new("Jo", None));
        config.roots = Some(temp.roots.clone());
        config.foreground_app_feed = Some(ForegroundAppFeed::File(FileForegroundAppSource::new(
            explicit,
        )));
        let mut svc = SessionServices::new(config);
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(report.family_app.as_deref(), Some("Browser"));

        // A fixed FamilyConfig app overrides the default seam
        // (the seam says Browser, the fixed identity Paint
        // is what gets checked).
        let mut config = SessionServicesConfig::new(
            timeouts(0, 0, 0),
            timeouts(0, 0, 0),
            0,
            true,
            SessionKind::X11,
        );
        config.family = Some(FamilyConfig::new_with_app("Jo", None, Some("Paint")));
        config.roots = Some(temp.roots.clone());
        let mut svc = SessionServices::new(config);
        assert!(matches!(
            svc.foreground_app_feed(),
            ForegroundAppFeed::Fixed(_)
        ));
        let report = svc.tick(&family_input(1_000_000), &mut exec);
        assert_eq!(report.family_app.as_deref(), Some("Paint"));
    }
}
