//! Leap-13: login / crash session-restore planner.
//!
//! Distinct from the neighbours, deliberately:
//! - `workspace_layouts` is a library of NAMED arrangements a
//!   user applies on demand (`plan_restore` moves/launches to
//!   match one layout). This module plans restoring the ONE
//!   previous session at login: what was open when the shell
//!   last stopped, in what order it may come back, and what
//!   must NOT come back automatically.
//! - `crabby_wm::persist` serializes the live WM model. This
//!   module consumes an already-loaded snapshot value and
//!   decides; it reads and writes no files.
//! - `workspaces` is the live Alt-Tab/workspace adapter; it
//!   has no notion of a previous session, crash history, or
//!   relaunch pacing.
//!
//! What the planner decides, purely and deterministically:
//! - Session freshness: a snapshot older than the policy age
//!   cap, or saved implausibly in the future, restores
//!   nothing (reported, never silently applied).
//! - Crash-loop quarantine: an app that crashed repeatedly
//!   inside the policy window is not relaunched
//!   automatically after an unclean shutdown; it is skipped
//!   with a user-facing reason. A clean shutdown clears the
//!   quarantine (the user closed things deliberately).
//! - Relaunch ordering: `depends_on` edges (e.g. a terminal
//!   session after its VPN client) are topologically sorted
//!   into waves; cycles are broken deterministically with a
//!   warning instead of deadlocking the login. Waves are
//!   chunked by the parallel-launch cap and paced by a
//!   stagger delay so login does not fork-bomb the machine.
//! - Monitor topology change: windows saved on a monitor
//!   that is no longer connected fall back to the primary
//!   monitor, geometry stays monitor-relative (per-mille, via
//!   `workspace_layouts::RelativeGeo`), and a scale-factor
//!   change is reported per window so the host can re-render
//!   at the new DPI instead of stretching.
//! - Workspace reconciliation: saved workspace indexes clamp
//!   to the workspaces that exist now; the active workspace
//!   and the focus target (lowest saved focus rank among
//!   windows that actually restore) are planned explicitly.
//! - Already-running and not-installed apps: running apps
//!   get a place-existing step (never a second launch),
//!   missing apps are skipped with a reason.
//!
//! Honest planner only: nothing here spawns processes, talks
//! to a compositor, or moves real windows. The host executes
//! the waves and reports outcomes back; a step is a request,
//! not a claim that a window appeared. No telemetry; titles
//! are caller-supplied snapshot data, truncated in labels.

use std::collections::{BTreeMap, BTreeSet};

use crabby_wm::model::Geo;

use crate::workspace_layouts::{LayoutWindowState, MonitorProfile, RelativeGeo};

pub const MAX_SAVED_WINDOWS: usize = 256;
pub const MAX_APP_ID_CHARS: usize = 128;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_DEPENDS_ON: usize = 8;
pub const MAX_MONITORS: usize = 16;
pub const MAX_WORKSPACES: usize = 32;
/// Default snapshot age cap: a week-old session is history,
/// not something to resurrect at login unasked.
pub const DEFAULT_MAX_AGE_SECS: i64 = 7 * 24 * 3600;
/// Clock-skew allowance for a snapshot timestamped slightly
/// in the future (NTP step at boot); beyond it, distrust.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

// ---------------------------------------------------------------- snapshot

/// One window as saved at the end of the previous session.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedWindow {
    pub app_id: String,
    pub title: String,
    /// Workspace index at save time (clamped at plan time).
    pub workspace: usize,
    /// Monitor name at save time; empty = primary.
    pub monitor_name: String,
    /// Scale factor at save time, per-mille (1000 = 100%).
    pub scale_milli: u32,
    pub geometry: RelativeGeo,
    pub state: LayoutWindowState,
    pub sticky: bool,
    /// 0 = was focused; higher = less recently focused.
    /// `u32::MAX` = unknown / never focused.
    pub focus_rank: u32,
    /// App ids that must be launched in an earlier wave.
    pub depends_on: Vec<String>,
    /// Crashes attributed to this app in the recent past.
    pub crash_count: u32,
    /// Unix seconds of the most recent crash, if any.
    pub last_crash_at: Option<i64>,
}

impl SavedWindow {
    pub fn new(app_id: &str, workspace: usize, geometry: RelativeGeo) -> Self {
        Self {
            app_id: app_id.to_string(),
            title: String::new(),
            workspace,
            monitor_name: String::new(),
            scale_milli: 1000,
            geometry,
            state: LayoutWindowState::Normal,
            sticky: false,
            focus_rank: u32::MAX,
            depends_on: Vec::new(),
            crash_count: 0,
            last_crash_at: None,
        }
    }
}

/// The previous session as loaded by the host.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedSession {
    pub saved_at: i64,
    /// True when the shell shut down deliberately; false
    /// after a crash / power loss (enables quarantine).
    pub clean_shutdown: bool,
    pub active_workspace: usize,
    pub windows: Vec<SavedWindow>,
    /// App ids, most-recently-used first, for Alt-Tab order.
    pub mru_apps: Vec<String>,
}

impl SavedSession {
    pub fn new(saved_at: i64, clean_shutdown: bool) -> Self {
        Self {
            saved_at,
            clean_shutdown,
            active_workspace: 0,
            windows: Vec::new(),
            mru_apps: Vec::new(),
        }
    }
}

/// The machine as it is now, at login.
#[derive(Clone, Debug, PartialEq)]
pub struct RestoreEnvironment {
    pub monitors: Vec<MonitorInfo>,
    pub workspace_count: usize,
    pub installed_apps: BTreeSet<String>,
    /// Apps already running (autostart beat us to it).
    pub running_apps: BTreeSet<String>,
    pub now: i64,
}

/// A currently-connected monitor.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorInfo {
    pub profile: MonitorProfile,
    /// Current scale factor, per-mille (1000 = 100%).
    pub scale_milli: u32,
}

impl MonitorInfo {
    pub fn new(name: &str, work_area: Geo, primary: bool, scale_milli: u32) -> Self {
        Self {
            profile: MonitorProfile::new(name, work_area, primary),
            scale_milli: scale_milli.clamp(500, 4000),
        }
    }
}

// ---------------------------------------------------------------- policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRestorePolicy {
    /// Snapshots older than this restore nothing.
    pub max_age_secs: i64,
    /// Delay added per wave, milliseconds.
    pub stagger_ms: u32,
    /// Max launches started in one wave.
    pub max_parallel_launches: usize,
    /// Crashes at/above this count inside the window
    /// quarantine the app after an unclean shutdown.
    pub crash_loop_threshold: u32,
    pub crash_loop_window_secs: i64,
    /// Restore minimized windows (as minimized) or skip.
    pub restore_minimized: bool,
    /// Plan a final focus step for the previously focused app.
    pub restore_focus: bool,
}

impl Default for SessionRestorePolicy {
    fn default() -> Self {
        Self {
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            stagger_ms: 400,
            max_parallel_launches: 4,
            crash_loop_threshold: 3,
            crash_loop_window_secs: 3600,
            restore_minimized: true,
            restore_focus: true,
        }
    }
}

// ---------------------------------------------------------------- plan

#[derive(Clone, Debug, PartialEq)]
pub enum SessionStep {
    /// Host should launch the app, then place its window.
    Launch {
        app_id: String,
        title: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        state: LayoutWindowState,
        sticky: bool,
        /// Saved monitor is gone; placed on primary instead.
        monitor_fallback: bool,
        /// Scale changed since save; host must re-render.
        scale_changed: bool,
    },
    /// App already running; host only places its window.
    PlaceExisting {
        app_id: String,
        title: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        state: LayoutWindowState,
        sticky: bool,
        monitor_fallback: bool,
        scale_changed: bool,
    },
    /// Window will not come back automatically; reason is
    /// user-facing and safe to show verbatim.
    Skip { app_id: String, reason: String },
}

impl SessionStep {
    pub fn app_id(&self) -> &str {
        match self {
            Self::Launch { app_id, .. }
            | Self::PlaceExisting { app_id, .. }
            | Self::Skip { app_id, .. } => app_id,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Launch {
                app_id,
                workspace,
                monitor_fallback,
                ..
            } => format!(
                "launch {app_id} on workspace {workspace}{}",
                if *monitor_fallback {
                    " (saved monitor gone; primary)"
                } else {
                    ""
                }
            ),
            Self::PlaceExisting {
                app_id, workspace, ..
            } => format!("place running {app_id} on workspace {workspace}"),
            Self::Skip { app_id, reason } => format!("skip {app_id}: {reason}"),
        }
    }
}

/// One paced batch of steps. Waves run in order; steps
/// inside a wave may start together.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchWave {
    /// Delay after login (or after the previous wave's
    /// start) before this wave may start, milliseconds.
    pub delay_ms: u32,
    pub steps: Vec<SessionStep>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionVerdict {
    /// Everything restorable is planned.
    Full,
    /// Some windows skipped (quarantine/missing/etc.).
    Partial,
    /// Nothing restores (stale/untrusted/empty snapshot).
    None,
}

impl SessionVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionRestorePlan {
    pub verdict: SessionVerdict,
    pub waves: Vec<LaunchWave>,
    /// Skips are kept out of waves: they need no pacing and
    /// the host shows them as one report, not timed steps.
    pub skips: Vec<SessionStep>,
    pub warnings: Vec<String>,
    /// Workspace to show first, clamped to what exists.
    pub active_workspace: usize,
    /// App to focus after the last wave, if any restores.
    pub focus_app: Option<String>,
    /// MRU order restricted to apps that actually restore.
    pub mru_apps: Vec<String>,
    /// Snapshot age at plan time, seconds (negative = skew).
    pub session_age_secs: i64,
    pub clean_shutdown: bool,
}

impl SessionRestorePlan {
    pub fn launches(&self) -> usize {
        self.waves
            .iter()
            .flat_map(|w| &w.steps)
            .filter(|s| matches!(s, SessionStep::Launch { .. }))
            .count()
    }
    pub fn placements(&self) -> usize {
        self.waves
            .iter()
            .flat_map(|w| &w.steps)
            .filter(|s| matches!(s, SessionStep::PlaceExisting { .. }))
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "session restore ({}): {} launch(es) in {} wave(s), {} placement(s), {} skip(s), {} warning(s)",
            self.verdict.label(),
            self.launches(),
            self.waves.len(),
            self.placements(),
            self.skips.len(),
            self.warnings.len()
        )
    }
    /// Total pacing span, first wave start to last wave start.
    pub fn total_stagger_ms(&self) -> u32 {
        // Forged waves saturate, never wrap (proof23).
        self.waves
            .iter()
            .fold(0u32, |acc, w| acc.saturating_add(w.delay_ms))
    }
}

// ---------------------------------------------------------------- health

/// Snapshot health, independent of the current machine:
/// how much of the saved session is even a candidate.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionHealth {
    /// 0..=100. 100 = fresh, clean, no crash history.
    pub score: u32,
    pub age_secs: i64,
    pub stale: bool,
    pub future_dated: bool,
    pub crash_loop_apps: Vec<String>,
    pub duplicate_windows: usize,
    pub notes: Vec<String>,
}

fn quarantined(w: &SavedWindow, clean: bool, policy: &SessionRestorePolicy, now: i64) -> bool {
    if clean || policy.crash_loop_threshold == 0 {
        return false;
    }
    if w.crash_count < policy.crash_loop_threshold {
        return false;
    }
    match w.last_crash_at {
        Some(at) => now.saturating_sub(at) <= policy.crash_loop_window_secs.max(0),
        // Count without a timestamp: treat as recent. A
        // snapshot that lost the timestamp must not lose the
        // quarantine with it.
        None => true,
    }
}

pub fn assess_session_health(
    session: &SavedSession,
    policy: &SessionRestorePolicy,
    now: i64,
) -> SessionHealth {
    let age = now.saturating_sub(session.saved_at);
    let future = age < -MAX_FUTURE_SKEW_SECS;
    let stale = age > policy.max_age_secs.max(0);
    let mut notes = Vec::new();
    let mut score: i64 = 100;
    if future {
        score = 0;
        notes.push("snapshot is dated in the future; not trusted".into());
    } else if stale {
        score -= 60;
        notes.push(format!(
            "snapshot is {age}s old, beyond the {}s restore window",
            policy.max_age_secs.max(0)
        ));
    } else if age > policy.max_age_secs.max(0) / 2 {
        score -= 15;
        notes.push("snapshot is more than half the restore window old".into());
    }
    if !session.clean_shutdown {
        score -= 10;
        notes.push("previous session ended uncleanly".into());
    }
    let mut crash_loop_apps: Vec<String> = Vec::new();
    for w in &session.windows {
        if quarantined(w, session.clean_shutdown, policy, now)
            && !crash_loop_apps.contains(&w.app_id)
        {
            crash_loop_apps.push(w.app_id.clone());
        }
    }
    score -= (crash_loop_apps.len() as i64 * 10).min(40);
    if !crash_loop_apps.is_empty() {
        notes.push(format!(
            "{} app(s) in a crash loop: {}",
            crash_loop_apps.len(),
            crash_loop_apps.join(", ")
        ));
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut duplicates = 0usize;
    for w in &session.windows {
        if !seen.insert((w.app_id.to_ascii_lowercase(), w.title.clone())) {
            duplicates += 1;
        }
    }
    score -= (duplicates as i64 * 2).min(10);
    if session.windows.len() > MAX_SAVED_WINDOWS {
        score -= 10;
        notes.push(format!(
            "snapshot lists {} windows; only the first {MAX_SAVED_WINDOWS} are considered",
            session.windows.len()
        ));
    }
    SessionHealth {
        score: score.clamp(0, 100) as u32,
        age_secs: age,
        stale,
        future_dated: future,
        crash_loop_apps,
        duplicate_windows: duplicates,
        notes,
    }
}

// ---------------------------------------------------------------- planner

fn sanitize_id(raw: &str) -> String {
    raw.trim().chars().take(MAX_APP_ID_CHARS).collect()
}

fn truncate_title(raw: &str) -> String {
    raw.chars().take(MAX_TITLE_CHARS).collect()
}

/// Plan restoring `session` onto `env` under `policy`.
/// Pure and deterministic: equal inputs give equal plans,
/// ordering ties break on (focus_rank, app_id, title).
pub fn plan_session_restore(
    session: &SavedSession,
    env: &RestoreEnvironment,
    policy: &SessionRestorePolicy,
) -> SessionRestorePlan {
    let workspace_count = env.workspace_count.clamp(1, MAX_WORKSPACES);
    let health = assess_session_health(session, policy, env.now);
    let mut plan = SessionRestorePlan {
        verdict: SessionVerdict::None,
        waves: Vec::new(),
        skips: Vec::new(),
        warnings: Vec::new(),
        active_workspace: session.active_workspace.min(workspace_count - 1),
        focus_app: None,
        mru_apps: Vec::new(),
        session_age_secs: health.age_secs,
        clean_shutdown: session.clean_shutdown,
    };
    if session.active_workspace >= workspace_count {
        plan.warnings.push(format!(
            "saved active workspace {} no longer exists; using workspace {}",
            session.active_workspace,
            workspace_count - 1
        ));
    }

    // Untrusted / stale snapshot: restore nothing, say why.
    // Every saved window is reported as a skip so the user
    // sees what was NOT resurrected, not a silent no-op.
    if health.future_dated || health.stale {
        let reason = if health.future_dated {
            "saved session is dated in the future and is not trusted".to_string()
        } else {
            format!(
                "saved session is {}s old, beyond the {}s restore window",
                health.age_secs,
                policy.max_age_secs.max(0)
            )
        };
        plan.warnings.push(reason.clone());
        for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
            plan.skips.push(SessionStep::Skip {
                app_id: sanitize_id(&w.app_id),
                reason: reason.clone(),
            });
        }
        return plan;
    }
    if env.monitors.is_empty() {
        plan.warnings
            .push("no monitors reported; nothing can be placed".into());
        for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
            plan.skips.push(SessionStep::Skip {
                app_id: sanitize_id(&w.app_id),
                reason: "no monitors available".into(),
            });
        }
        return plan;
    }
    let monitors: Vec<&MonitorInfo> = env.monitors.iter().take(MAX_MONITORS).collect();
    let primary = monitors.iter().position(|m| m.profile.primary).unwrap_or(0);

    // Deduplicate identical (app, title) windows, keeping
    // the best (lowest) focus rank; a snapshot written twice
    // must not launch everything twice.
    let mut by_key: BTreeMap<(String, String), SavedWindow> = BTreeMap::new();
    for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
        let mut w = w.clone();
        w.app_id = sanitize_id(&w.app_id);
        w.title = truncate_title(&w.title);
        w.depends_on = w
            .depends_on
            .iter()
            .take(MAX_DEPENDS_ON)
            .map(|d| sanitize_id(d))
            .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case(&w.app_id))
            .collect();
        if w.app_id.is_empty() {
            plan.skips.push(SessionStep::Skip {
                app_id: String::new(),
                reason: "saved window has no app id".into(),
            });
            continue;
        }
        let key = (w.app_id.to_ascii_lowercase(), w.title.clone());
        // Merge crash metadata across duplicates (worst
        // wins): keeping only the clean better-ranked copy
        // let it bypass crash-loop quarantine that the
        // health assessment still reported.
        match by_key.get_mut(&key) {
            Some(existing) if existing.focus_rank <= w.focus_rank => {
                existing.crash_count = existing.crash_count.max(w.crash_count);
                existing.last_crash_at = match (existing.last_crash_at, w.last_crash_at) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                plan.warnings
                    .push(format!("duplicate saved window for {:?} ignored", w.app_id));
            }
            _ => {
                if let Some(old) = by_key.get(&key) {
                    w.crash_count = w.crash_count.max(old.crash_count);
                    w.last_crash_at = match (w.last_crash_at, old.last_crash_at) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                }
                if by_key.insert(key, w).is_some() {
                    plan.warnings
                        .push("duplicate saved window replaced by better-ranked copy".into());
                }
            }
        }
    }
    let mut windows: Vec<SavedWindow> = by_key.into_values().collect();
    windows.sort_by(|a, b| {
        a.focus_rank
            .cmp(&b.focus_rank)
            .then_with(|| a.app_id.cmp(&b.app_id))
            .then_with(|| a.title.cmp(&b.title))
    });

    // Per-window eligibility, before ordering.
    #[derive(Clone)]
    struct Candidate {
        window: SavedWindow,
        step: SessionStep,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    for w in windows {
        let skip = |plan: &mut SessionRestorePlan, reason: String| {
            plan.skips.push(SessionStep::Skip {
                app_id: w.app_id.clone(),
                reason,
            });
        };
        if quarantined(&w, session.clean_shutdown, policy, env.now) {
            skip(
                &mut plan,
                format!(
                    "crashed {} time(s) recently; not relaunched automatically after an unclean shutdown",
                    w.crash_count
                ),
            );
            continue;
        }
        if w.state == LayoutWindowState::Minimized && !policy.restore_minimized {
            skip(
                &mut plan,
                "was minimized and minimized restore is off".into(),
            );
            continue;
        }
        let running = env
            .running_apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&w.app_id));
        let installed = env
            .installed_apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&w.app_id));
        if !running && !installed {
            skip(&mut plan, "app is not installed".into());
            continue;
        }
        let (monitor_index, monitor_fallback) = if w.monitor_name.is_empty() {
            (primary, false)
        } else {
            match monitors
                .iter()
                .position(|m| m.profile.name == w.monitor_name)
            {
                Some(i) => (i, false),
                None => (primary, true),
            }
        };
        if monitor_fallback {
            plan.warnings.push(format!(
                "{:?} was on monitor {:?}, which is not connected; using the primary monitor",
                w.app_id, w.monitor_name
            ));
        }
        let monitor = monitors[monitor_index];
        let scale_changed = w.scale_milli != 0 && w.scale_milli != monitor.scale_milli;
        if scale_changed {
            plan.warnings.push(format!(
                "{:?} was saved at {}% scale, monitor is now {}%; geometry rescaled",
                w.app_id,
                w.scale_milli / 10,
                monitor.scale_milli / 10
            ));
        }
        let workspace = if w.sticky {
            plan.active_workspace
        } else if w.workspace >= workspace_count {
            plan.warnings.push(format!(
                "{:?} targets workspace {} but only {workspace_count} exist; using workspace {}",
                w.app_id,
                w.workspace,
                workspace_count - 1
            ));
            workspace_count - 1
        } else {
            w.workspace
        };
        let target = w.geometry.to_absolute(monitor.profile.work_area);
        let step = if running {
            SessionStep::PlaceExisting {
                app_id: w.app_id.clone(),
                title: w.title.clone(),
                workspace,
                monitor_index,
                target,
                state: w.state,
                sticky: w.sticky,
                monitor_fallback,
                scale_changed,
            }
        } else {
            SessionStep::Launch {
                app_id: w.app_id.clone(),
                title: w.title.clone(),
                workspace,
                monitor_index,
                target,
                state: w.state,
                sticky: w.sticky,
                monitor_fallback,
                scale_changed,
            }
        };
        candidates.push(Candidate { window: w, step });
    }

    // Dependency levels (Kahn). Edges only count when the
    // dependency itself restores; a dependency on a skipped
    // or absent app warns and does not block.
    let restoring: BTreeSet<String> = candidates
        .iter()
        .map(|c| c.window.app_id.to_ascii_lowercase())
        .collect();
    let n = candidates.len();
    let mut level = vec![0usize; n];
    let mut deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (i, c) in candidates.iter().enumerate() {
        for dep in &c.window.depends_on {
            let dep_l = dep.to_ascii_lowercase();
            if !restoring.contains(&dep_l) {
                plan.warnings.push(format!(
                    "{:?} depends on {:?}, which is not restoring; launching without it",
                    c.window.app_id, dep
                ));
                continue;
            }
            for (j, other) in candidates.iter().enumerate() {
                if j != i && other.window.app_id.eq_ignore_ascii_case(dep) {
                    deps[i].insert(j);
                }
            }
        }
    }
    // Longest-path levels with cycle breaking: iterate to a
    // fixed point; nodes still rising after n rounds are in
    // (or downstream of) a cycle and are pinned with a
    // warning instead of looping forever.
    for _ in 0..n {
        let mut changed = false;
        for i in 0..n {
            for &j in &deps[i] {
                if level[i] <= level[j] {
                    level[i] = level[j] + 1;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let max_level = level.iter().copied().max().unwrap_or(0);
    if n > 0 && max_level >= n {
        // A genuine cycle pushes levels to n-1+; cap and warn.
        let mut warned: BTreeSet<String> = BTreeSet::new();
        for (i, c) in candidates.iter().enumerate() {
            if level[i] >= n && warned.insert(c.window.app_id.clone()) {
                plan.warnings.push(format!(
                    "dependency cycle involving {:?}; order broken deterministically",
                    c.window.app_id
                ));
            }
            level[i] = level[i].min(n - 1);
        }
    }

    // Waves: by level, launches chunked by the parallel cap.
    // PlaceExisting steps ride the first wave of their level
    // (no process start, no pacing cost).
    let cap = policy.max_parallel_launches.max(1);
    let max_level = level.iter().copied().max().unwrap_or(0);
    let mut wave_index = 0u32;
    for lv in 0..=max_level {
        let mut launches: Vec<SessionStep> = Vec::new();
        let mut placements: Vec<SessionStep> = Vec::new();
        for (i, c) in candidates.iter().enumerate() {
            if level[i] != lv {
                continue;
            }
            match &c.step {
                SessionStep::Launch { .. } => launches.push(c.step.clone()),
                _ => placements.push(c.step.clone()),
            }
        }
        if launches.is_empty() && placements.is_empty() {
            continue;
        }
        let mut first = true;
        if launches.is_empty() {
            plan.waves.push(LaunchWave {
                delay_ms: if wave_index == 0 {
                    0
                } else {
                    policy.stagger_ms
                },
                steps: placements,
            });
            wave_index += 1;
            continue;
        }
        for chunk in launches.chunks(cap) {
            let mut steps: Vec<SessionStep> = Vec::new();
            if first {
                steps.extend(placements.drain(..));
                first = false;
            }
            steps.extend(chunk.iter().cloned());
            plan.waves.push(LaunchWave {
                delay_ms: if wave_index == 0 {
                    0
                } else {
                    policy.stagger_ms
                },
                steps,
            });
            wave_index += 1;
        }
    }

    // Focus + MRU restricted to what actually restores.
    if policy.restore_focus {
        plan.focus_app = candidates
            .iter()
            .filter(|c| c.window.focus_rank != u32::MAX)
            .min_by_key(|c| c.window.focus_rank)
            .map(|c| c.window.app_id.clone());
    }
    let mut mru_seen: BTreeSet<String> = BTreeSet::new();
    for app in &session.mru_apps {
        let id = sanitize_id(app);
        if restoring.contains(&id.to_ascii_lowercase()) && mru_seen.insert(id.to_ascii_lowercase())
        {
            plan.mru_apps.push(id);
        }
    }

    plan.verdict = if candidates.is_empty() {
        SessionVerdict::None
    } else if plan.skips.is_empty() && session.windows.len() <= MAX_SAVED_WINDOWS {
        SessionVerdict::Full
    } else {
        // Windows past the cap were omitted unconsidered;
        // that is a partial restore, not a full one.
        SessionVerdict::Partial
    };
    plan
}

// ---------------------------------------------------------------- persistence
//
// Shell-next14: the planner consumed a host-loaded snapshot but
// nothing could save/load one, so the GUI/CLI/agent had no real
// previous session to show. Versioned tab-separated text, same
// family as workspace layouts: bounded counts, escaped fields,
// control characters stripped on capture, every parse problem
// collected with its line number and the whole load refused on
// any error (never a silent partial session). Titles are
// snapshot data the user can clear from Settings; they are
// never sent to the agent (state verb is counts/health only).

pub const SESSION_HEADER: &str = "crabby-session-restore\t1";
pub const MAX_SESSION_TEXT_BYTES: usize = 512 * 1024;

fn esc_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Only the escapes `esc_field` emits are canonical
/// (proof20): `%65ditor` must not manufacture the app
/// identity `editor` the file never literally named.
fn unesc_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let decoded = match s.get(i + 1..i + 3) {
                Some("25") => '%',
                Some("09") => '\t',
                Some("0A") => '\n',
                Some("0D") => '\r',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
            continue;
        }
        let len = s[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&s[i..i + len]);
        i += len;
    }
    Some(out)
}

/// Strip control characters and cap length: a crafted window
/// title can never inject lines/fields into the store.
pub fn sanitize_snapshot_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

impl SavedSession {
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "{SESSION_HEADER}\nsession\t{}\t{}\t{}\n",
            self.saved_at,
            if self.clean_shutdown { 1 } else { 0 },
            self.active_workspace.min(MAX_WORKSPACES - 1)
        );
        for app in self.mru_apps.iter().take(MAX_SAVED_WINDOWS) {
            out.push_str(&format!(
                "mru\t{}\n",
                esc_field(&sanitize_snapshot_text(app, MAX_APP_ID_CHARS))
            ));
        }
        for w in self.windows.iter().take(MAX_SAVED_WINDOWS) {
            out.push_str(&format!(
                "window\t{}\t{}\t{}\t{}\t{}\t{},{},{},{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc_field(&sanitize_snapshot_text(&w.app_id, MAX_APP_ID_CHARS)),
                esc_field(&sanitize_snapshot_text(&w.title, MAX_TITLE_CHARS)),
                w.workspace.min(MAX_WORKSPACES - 1),
                esc_field(&sanitize_snapshot_text(&w.monitor_name, 64)),
                w.scale_milli.clamp(500, 4000),
                w.geometry.x_milli,
                w.geometry.y_milli,
                w.geometry.w_milli,
                w.geometry.h_milli,
                w.state.as_str(),
                if w.sticky { 1 } else { 0 },
                w.focus_rank,
                w.crash_count,
                w.last_crash_at
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "-".into()),
                w.depends_on
                    .iter()
                    .take(MAX_DEPENDS_ON)
                    .map(|d| esc_field(&sanitize_snapshot_text(d, MAX_APP_ID_CHARS)))
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
        out.push_str("end\n");
        out
    }

    /// Parse a saved snapshot. Any error refuses the whole
    /// load with every problem named (line numbers included).
    pub fn from_text(text: &str) -> Result<Self, Vec<String>> {
        if text.len() > MAX_SESSION_TEXT_BYTES {
            return Err(vec![format!(
                "session snapshot is {} bytes, over the {MAX_SESSION_TEXT_BYTES} byte cap",
                text.len()
            )]);
        }
        let mut errors: Vec<String> = Vec::new();
        let mut session: Option<SavedSession> = None;
        let mut saw_end = false;
        for (idx, line) in text.lines().enumerate() {
            let n = idx + 1;
            if idx == 0 {
                if line != SESSION_HEADER {
                    errors.push(format!("line {n}: bad header {line:?}"));
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            if saw_end {
                errors.push(format!("line {n}: row after end"));
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "session" if f.len() == 4 => {
                    let saved_at = f[1].parse::<i64>();
                    let clean = match f[2] {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    };
                    let active = f[3].parse::<usize>();
                    match (saved_at, clean, active) {
                        (Ok(at), Some(clean), Ok(active))
                            if active < MAX_WORKSPACES && session.is_none() =>
                        {
                            let mut s = SavedSession::new(at, clean);
                            s.active_workspace = active;
                            session = Some(s);
                        }
                        (Ok(_), Some(_), Ok(_)) if session.is_some() => {
                            errors.push(format!("line {n}: duplicate session row"))
                        }
                        _ => errors.push(format!("line {n}: malformed session row")),
                    }
                }
                "mru" if f.len() == 2 => match &mut session {
                    Some(s) if s.mru_apps.len() < MAX_SAVED_WINDOWS => match unesc_field(f[1]) {
                        Some(raw) => {
                            let app = sanitize_snapshot_text(&raw, MAX_APP_ID_CHARS);
                            if app.is_empty() {
                                errors.push(format!("line {n}: empty mru app id"));
                            } else {
                                s.mru_apps.push(app);
                            }
                        }
                        None => errors.push(format!("line {n}: noncanonical escape in mru app id")),
                    },
                    Some(_) => errors.push(format!("line {n}: too many mru rows")),
                    None => errors.push(format!("line {n}: mru before session row")),
                },
                "window" if f.len() == 13 => {
                    // Exact geometry: junk fields must not be
                    // filtered out, shifting the remaining
                    // numbers into different slots.
                    let geo_parts: Vec<&str> = f[6].split(',').collect();
                    let geo: Vec<u32> = if geo_parts.len() == 4
                        && geo_parts.iter().all(|v| {
                            !v.is_empty()
                                && v.bytes().all(|b| b.is_ascii_digit())
                                && !(v.len() > 1 && v.starts_with('0'))
                        }) {
                        geo_parts
                            .iter()
                            .filter_map(|v| v.parse::<u32>().ok())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let parsed = (
                        f[3].parse::<usize>(),
                        f[5].parse::<u32>(),
                        LayoutWindowState::parse(f[7]),
                        f[9].parse::<u32>(),
                        f[10].parse::<u32>(),
                    );
                    match (&mut session, geo.len(), parsed) {
                        (Some(s), 4, (Ok(ws), Ok(scale), Some(state), Ok(rank), Ok(crashes)))
                            if ws < MAX_WORKSPACES && s.windows.len() < MAX_SAVED_WINDOWS =>
                        {
                            let (Some(app_raw), Some(title_raw), Some(monitor_raw)) =
                                (unesc_field(f[1]), unesc_field(f[2]), unesc_field(f[4]))
                            else {
                                errors.push(format!("line {n}: noncanonical escape in window row"));
                                continue;
                            };
                            let app_id = sanitize_snapshot_text(&app_raw, MAX_APP_ID_CHARS);
                            if app_id.is_empty() {
                                errors.push(format!("line {n}: empty app id"));
                                continue;
                            }
                            let geometry = RelativeGeo::new(geo[0], geo[1], geo[2], geo[3]);
                            if !geometry.is_valid() {
                                errors.push(format!("line {n}: invalid geometry"));
                                continue;
                            }
                            let mut w = SavedWindow::new(&app_id, ws, geometry);
                            w.title = sanitize_snapshot_text(&title_raw, MAX_TITLE_CHARS);
                            w.monitor_name = sanitize_snapshot_text(&monitor_raw, 64);
                            w.scale_milli = scale.clamp(500, 4000);
                            w.state = state;
                            w.sticky = match f[8] {
                                "0" => false,
                                "1" => true,
                                _ => {
                                    errors.push(format!("line {n}: bad sticky flag"));
                                    continue;
                                }
                            };
                            w.focus_rank = rank;
                            w.crash_count = crashes;
                            w.last_crash_at = if f[11] == "-" {
                                None
                            } else {
                                match f[11].parse::<i64>() {
                                    Ok(t) => Some(t),
                                    Err(_) => {
                                        errors.push(format!("line {n}: bad crash time"));
                                        None
                                    }
                                }
                            };
                            // Over-cap depends-on refuses the
                            // load; silently truncating it
                            // restores in the wrong order.
                            let deps: Vec<&str> = if f[12].is_empty() {
                                Vec::new()
                            } else {
                                f[12].split(',').collect()
                            };
                            if deps.len() > MAX_DEPENDS_ON || deps.iter().any(|d| d.is_empty()) {
                                errors.push(format!("line {n}: bad depends-on list"));
                                continue;
                            }
                            let Some(dep_raw): Option<Vec<String>> =
                                deps.iter().map(|d| unesc_field(d)).collect()
                            else {
                                errors.push(format!(
                                    "line {n}: noncanonical escape in depends-on list"
                                ));
                                continue;
                            };
                            w.depends_on = dep_raw
                                .iter()
                                .map(|d| sanitize_snapshot_text(d, MAX_APP_ID_CHARS))
                                .collect();
                            if w.depends_on.iter().any(|d| d.is_empty()) {
                                errors.push(format!("line {n}: bad depends-on list"));
                                continue;
                            }
                            s.windows.push(w);
                        }
                        (None, _, _) => errors.push(format!("line {n}: window before session row")),
                        _ => errors.push(format!("line {n}: malformed window row")),
                    }
                }
                "end" if f.len() == 1 => saw_end = true,
                other => errors.push(format!("line {n}: unknown row {other:?}")),
            }
        }
        if !saw_end {
            errors.push("missing end row (truncated snapshot)".into());
        }
        match (session, errors.is_empty()) {
            (Some(s), true) => Ok(s),
            (None, true) => Err(vec!["no session row".into()]),
            (_, false) => Err(errors),
        }
    }
}

/// Capture the live WM model as a saved-session snapshot:
/// workspace/monitor indices, monitor-relative geometry,
/// focus rank from MRU order (focused = 0), active workspace
/// from the primary monitor. Crash history is not invented:
/// counts stay 0 until a host that tracks crashes supplies
/// them, so quarantine never fires on fabricated data.
pub fn capture_session_from_wm(
    wm: &crabby_wm::Wm,
    saved_at: i64,
    clean_shutdown: bool,
) -> SavedSession {
    let mut session = SavedSession::new(saved_at, clean_shutdown);
    session.active_workspace = wm
        .primary_monitor()
        .and_then(|m| wm.workspaces.iter().position(|ws| ws.id == m.workspace))
        .unwrap_or(0)
        .min(MAX_WORKSPACES - 1);
    // MRU apps, most recent first, deduplicated.
    for id in &wm.mru {
        if let Some(w) = wm.window(*id) {
            let app = sanitize_snapshot_text(&w.app, MAX_APP_ID_CHARS);
            if !app.is_empty() && !session.mru_apps.contains(&app) {
                session.mru_apps.push(app);
            }
        }
    }
    for (i, w) in wm.windows.iter().take(MAX_SAVED_WINDOWS).enumerate() {
        let monitor = wm.monitors.iter().find(|m| m.id == w.monitor);
        let work_area = monitor.map(|m| m.work_area).unwrap_or(w.rect);
        let mut saved = SavedWindow::new(
            &sanitize_snapshot_text(&w.app, MAX_APP_ID_CHARS),
            wm.workspaces
                .iter()
                .position(|ws| ws.id == w.workspace)
                .unwrap_or(0)
                .min(MAX_WORKSPACES - 1),
            RelativeGeo::from_absolute(w.rect, work_area),
        );
        if saved.app_id.is_empty() {
            continue;
        }
        saved.title = sanitize_snapshot_text(&w.title, MAX_TITLE_CHARS);
        saved.monitor_name = monitor
            .map(|m| sanitize_snapshot_text(&m.name, 64))
            .unwrap_or_default();
        saved.state = w.state.into();
        saved.sticky = w.sticky;
        saved.focus_rank = if wm.focused == Some(w.id) {
            0
        } else {
            wm.mru
                .iter()
                .position(|id| *id == w.id)
                .map(|pos| pos as u32 + 1)
                .unwrap_or(1000 + i as u32)
        };
        session.windows.push(saved);
    }
    session
}

/// Persisted restore policy (the two user toggles plus caps),
/// same escaped-text family. Unknown keys are refused so a
/// typo never silently resets a safety cap.
impl SessionRestorePolicy {
    pub fn to_text(&self) -> String {
        format!(
            "crabby-session-policy\t1\nmax_age_secs\t{}\nstagger_ms\t{}\nmax_parallel_launches\t{}\ncrash_loop_threshold\t{}\ncrash_loop_window_secs\t{}\nrestore_minimized\t{}\nrestore_focus\t{}\nend\n",
            self.max_age_secs,
            self.stagger_ms,
            self.max_parallel_launches,
            self.crash_loop_threshold,
            self.crash_loop_window_secs,
            if self.restore_minimized { 1 } else { 0 },
            if self.restore_focus { 1 } else { 0 },
        )
    }
    pub fn from_text(text: &str) -> Result<Self, Vec<String>> {
        let mut policy = SessionRestorePolicy::default();
        let mut errors = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        let mut saw_end = false;
        for (idx, line) in text.lines().enumerate() {
            let n = idx + 1;
            if idx == 0 {
                if line != "crabby-session-policy\t1" {
                    errors.push(format!("line {n}: bad header"));
                }
                continue;
            }
            if saw_end {
                if !line.is_empty() {
                    errors.push(format!("line {n}: row after end"));
                }
                continue;
            }
            if line == "end" {
                saw_end = true;
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('\t') else {
                errors.push(format!("line {n}: malformed row"));
                continue;
            };
            if value.contains('\t') {
                errors.push(format!("line {n}: malformed row"));
                continue;
            }
            // Duplicate keys are ambiguous: an appended row
            // must not last-win over a safety cap.
            if seen.contains(&key) {
                errors.push(format!("line {n}: duplicate key {key}"));
                continue;
            }
            seen.push(key);
            let canonical = !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && !(value.len() > 1 && value.starts_with('0'));
            let bad = |errors: &mut Vec<String>| {
                errors.push(format!("line {n}: bad value for {key}"));
            };
            match key {
                "max_age_secs" => match value.parse::<i64>() {
                    Ok(v) if canonical && (0..=366 * 24 * 3600).contains(&v) => {
                        policy.max_age_secs = v
                    }
                    _ => bad(&mut errors),
                },
                "stagger_ms" => match value.parse::<u32>() {
                    Ok(v) if canonical && v <= 60_000 => policy.stagger_ms = v,
                    _ => bad(&mut errors),
                },
                "max_parallel_launches" => match value.parse::<usize>() {
                    Ok(v) if canonical && (1..=64).contains(&v) => policy.max_parallel_launches = v,
                    _ => bad(&mut errors),
                },
                "crash_loop_threshold" => match value.parse::<u32>() {
                    Ok(v) if canonical && v <= 100 => policy.crash_loop_threshold = v,
                    _ => bad(&mut errors),
                },
                "crash_loop_window_secs" => match value.parse::<i64>() {
                    Ok(v) if canonical && (0..=366 * 24 * 3600).contains(&v) => {
                        policy.crash_loop_window_secs = v
                    }
                    _ => bad(&mut errors),
                },
                "restore_minimized" => match value {
                    "1" => policy.restore_minimized = true,
                    "0" => policy.restore_minimized = false,
                    _ => bad(&mut errors),
                },
                "restore_focus" => match value {
                    "1" => policy.restore_focus = true,
                    "0" => policy.restore_focus = false,
                    _ => bad(&mut errors),
                },
                other => errors.push(format!("line {n}: unknown key {other:?}")),
            }
        }
        if !saw_end {
            errors.push("missing end row (truncated policy)".into());
        }
        if errors.is_empty() {
            Ok(policy)
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn env() -> RestoreEnvironment {
        RestoreEnvironment {
            monitors: vec![
                MonitorInfo::new("DP-1", Geo::new(0, 0, 1920, 1080), true, 1000),
                MonitorInfo::new("HDMI-1", Geo::new(1920, 0, 2560, 1440), false, 1500),
            ],
            workspace_count: 4,
            installed_apps: ["editor", "browser", "terminal", "vpn", "chat"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            running_apps: BTreeSet::new(),
            now: NOW,
        }
    }

    fn win(app: &str, rank: u32) -> SavedWindow {
        let mut w = SavedWindow::new(app, 0, RelativeGeo::new(100, 100, 600, 700));
        w.focus_rank = rank;
        w
    }

    fn session(windows: Vec<SavedWindow>) -> SavedSession {
        let mut s = SavedSession::new(NOW - 600, true);
        s.windows = windows;
        s
    }

    #[test]
    fn clean_session_restores_all_with_focus_and_mru() {
        let mut s = session(vec![win("browser", 1), win("editor", 0)]);
        s.mru_apps = vec!["editor".into(), "gone".into(), "browser".into()];
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::Full);
        assert_eq!(plan.launches(), 2);
        assert_eq!(plan.focus_app.as_deref(), Some("editor"));
        assert_eq!(plan.mru_apps, vec!["editor", "browser"]);
        // Focus rank orders the wave: editor first.
        assert_eq!(plan.waves[0].steps[0].app_id(), "editor");
    }

    #[test]
    fn stale_and_future_snapshots_restore_nothing() {
        let mut s = session(vec![win("editor", 0)]);
        s.saved_at = NOW - DEFAULT_MAX_AGE_SECS - 1;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips.len(), 1);
        s.saved_at = NOW + MAX_FUTURE_SKEW_SECS + 60;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert!(plan.warnings[0].contains("future"));
        // Small skew is tolerated.
        s.saved_at = NOW + 60;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
    }

    #[test]
    fn crash_loop_quarantined_only_after_unclean_shutdown() {
        let mut bad = win("chat", 0);
        bad.crash_count = 5;
        bad.last_crash_at = Some(NOW - 300);
        let mut s = session(vec![bad.clone(), win("editor", 1)]);
        s.clean_shutdown = false;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::Partial);
        assert_eq!(plan.launches(), 1);
        assert!(plan.skips[0].label().contains("crashed 5"));
        // Clean shutdown clears quarantine.
        s.clean_shutdown = true;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 2);
        // Old crashes outside the window do not quarantine.
        bad.last_crash_at = Some(NOW - 7200);
        s.clean_shutdown = false;
        s.windows = vec![bad];
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
    }

    #[test]
    fn dependencies_form_ordered_waves_with_stagger() {
        let mut term = win("terminal", 0);
        term.depends_on = vec!["vpn".into()];
        let s = session(vec![term, win("vpn", 1), win("editor", 2)]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.waves.len(), 2);
        assert_eq!(plan.waves[0].delay_ms, 0);
        assert_eq!(plan.waves[1].delay_ms, 400);
        assert!(plan.waves[0].steps.iter().any(|st| st.app_id() == "vpn"));
        assert_eq!(plan.waves[1].steps[0].app_id(), "terminal");
        assert_eq!(plan.total_stagger_ms(), 400);
    }

    #[test]
    fn dependency_cycle_breaks_deterministically() {
        let mut a = win("editor", 0);
        a.depends_on = vec!["browser".into()];
        let mut b = win("browser", 1);
        b.depends_on = vec!["editor".into()];
        let s = session(vec![a, b]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 2);
        assert!(plan.warnings.iter().any(|w| w.contains("cycle")));
        // Deterministic: same input, same plan.
        let again = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan, again);
    }

    #[test]
    fn missing_dependency_warns_but_does_not_block() {
        let mut term = win("terminal", 0);
        term.depends_on = vec!["notinstalled".into()];
        let s = session(vec![term]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
        assert!(plan.warnings.iter().any(|w| w.contains("depends on")));
    }

    #[test]
    fn parallel_cap_chunks_launches_into_waves() {
        let s = session(vec![
            win("editor", 0),
            win("browser", 1),
            win("terminal", 2),
            win("chat", 3),
            win("vpn", 4),
        ]);
        let policy = SessionRestorePolicy {
            max_parallel_launches: 2,
            stagger_ms: 250,
            ..SessionRestorePolicy::default()
        };
        let plan = plan_session_restore(&s, &env(), &policy);
        assert_eq!(plan.waves.len(), 3);
        assert_eq!(plan.waves[0].steps.len(), 2);
        assert_eq!(plan.waves[2].steps.len(), 1);
        assert_eq!(plan.total_stagger_ms(), 500);
    }

    #[test]
    fn monitor_fallback_and_scale_change_reported() {
        let mut w = win("editor", 0);
        w.monitor_name = "DP-9".into(); // unplugged
        w.scale_milli = 1500;
        let s = session(vec![w]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        match &plan.waves[0].steps[0] {
            SessionStep::Launch {
                monitor_index,
                monitor_fallback,
                scale_changed,
                target,
                ..
            } => {
                assert_eq!(*monitor_index, 0);
                assert!(monitor_fallback);
                assert!(scale_changed);
                // Inside primary work area.
                assert!(target.x >= 0 && target.right() <= 1920);
            }
            other => panic!("expected launch, got {other:?}"),
        }
        assert!(plan.warnings.iter().any(|w| w.contains("not connected")));
        assert!(plan.warnings.iter().any(|w| w.contains("scale")));
    }

    #[test]
    fn running_app_placed_not_relaunched_and_missing_skipped() {
        let mut e = env();
        e.running_apps.insert("browser".into());
        let s = session(vec![win("browser", 0), win("gone", 1)]);
        let plan = plan_session_restore(&s, &e, &SessionRestorePolicy::default());
        assert_eq!(plan.placements(), 1);
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips.len(), 1);
        assert!(plan.skips[0].label().contains("not installed"));
    }

    #[test]
    fn workspace_and_active_clamp_and_sticky_follows_active() {
        let mut w = win("editor", 0);
        w.workspace = 9;
        let mut sticky = win("chat", 1);
        sticky.sticky = true;
        sticky.workspace = 3;
        let mut s = session(vec![w, sticky]);
        s.active_workspace = 2;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.active_workspace, 2);
        let ws_of = |app: &str| match plan.waves[0]
            .steps
            .iter()
            .find(|st| st.app_id() == app)
            .unwrap()
        {
            SessionStep::Launch { workspace, .. } => *workspace,
            _ => panic!(),
        };
        assert_eq!(ws_of("editor"), 3);
        assert_eq!(ws_of("chat"), 2);
    }

    #[test]
    fn duplicates_deduped_keeping_best_focus_rank() {
        let mut a = win("editor", 5);
        a.title = "notes".into();
        let mut b = win("editor", 1);
        b.title = "notes".into();
        let s = session(vec![a, b]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
        assert_eq!(plan.focus_app.as_deref(), Some("editor"));
    }

    #[test]
    fn minimized_policy_and_no_monitors() {
        let mut w = win("editor", 0);
        w.state = LayoutWindowState::Minimized;
        let s = session(vec![w]);
        let policy = SessionRestorePolicy {
            restore_minimized: false,
            ..SessionRestorePolicy::default()
        };
        let plan = plan_session_restore(&s, &env(), &policy);
        assert_eq!(plan.launches(), 0);
        assert!(plan.skips[0].label().contains("minimized"));
        let mut e = env();
        e.monitors.clear();
        let plan = plan_session_restore(&s, &e, &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert_eq!(plan.skips.len(), 1);
    }

    #[test]
    fn health_score_reflects_age_crashes_and_duplicates() {
        let mut bad = win("chat", 0);
        bad.crash_count = 9;
        bad.last_crash_at = Some(NOW - 60);
        let mut s = session(vec![bad.clone(), bad]);
        s.clean_shutdown = false;
        let h = assess_session_health(&s, &SessionRestorePolicy::default(), NOW);
        assert!(h.score < 80, "score {}", h.score);
        assert_eq!(h.crash_loop_apps, vec!["chat"]);
        assert_eq!(h.duplicate_windows, 1);
        let fresh = session(vec![win("editor", 0)]);
        let h = assess_session_health(&fresh, &SessionRestorePolicy::default(), NOW);
        assert_eq!(h.score, 100);
    }

    #[test]
    fn hostile_snapshot_is_capped() {
        let mut s = session((0..1000).map(|i| win(&format!("app{i}"), i)).collect());
        s.windows[0].app_id = "x".repeat(10_000);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        // Only MAX_SAVED_WINDOWS considered; none installed.
        assert!(plan.skips.len() <= MAX_SAVED_WINDOWS);
        assert!(plan.skips[0].app_id().chars().count() <= MAX_APP_ID_CHARS);
    }

    #[test]
    fn snapshot_text_roundtrips_and_refuses_corruption() {
        let mut w = win("editor", 0);
        w.title = "Notes 100% done".into();
        w.monitor_name = "DP-1".into();
        w.depends_on = vec!["vpn".into()];
        w.crash_count = 2;
        w.last_crash_at = Some(NOW - 10);
        let mut s = session(vec![w, win("browser", 1)]);
        s.mru_apps = vec!["editor".into(), "browser".into()];
        s.active_workspace = 2;
        let text = s.to_text();
        let back = SavedSession::from_text(&text).unwrap();
        assert_eq!(back, s);
        // Corruption refuses whole, naming lines.
        let bad = text.replace("window\teditor", "window\t");
        assert!(SavedSession::from_text(&bad).is_err());
        let truncated = text.replace("end\n", "");
        let errs = SavedSession::from_text(&truncated).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("truncated")), "{errs:?}");
        assert!(SavedSession::from_text("nope\n").is_err());
        // Policy roundtrip + unknown key refused.
        let mut pol = SessionRestorePolicy::default();
        pol.restore_minimized = false;
        pol.max_parallel_launches = 2;
        assert_eq!(
            SessionRestorePolicy::from_text(&pol.to_text()).unwrap(),
            pol
        );
        assert!(SessionRestorePolicy::from_text(
            "crabby-session-policy\t1\nunlock_everything\t1\nend\n"
        )
        .is_err());
    }

    #[test]
    fn capture_from_wm_sanitizes_and_ranks_focus() {
        let mut wm = crabby_wm::Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        for (id, app, title) in [(101u64, "editor", "A\nB"), (102, "browser", "Web")] {
            wm.upsert_external_window(crabby_wm::ExternalWindow {
                id,
                title: title.into(),
                app: app.into(),
                workspace: ws,
                monitor: mon,
                rect: Some(Geo::new(10, 10, 800, 600)),
                sticky: false,
                urgent: false,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
            });
        }
        wm.focus(102);
        let s = capture_session_from_wm(&wm, NOW, true);
        assert_eq!(s.windows.len(), 2);
        assert!(
            !s.windows[0].title.contains('\n'),
            "control chars stripped: {:?}",
            s.windows[0].title
        );
        let focused = s.windows.iter().find(|w| w.app_id == "browser").unwrap();
        assert_eq!(focused.focus_rank, 0);
        assert_eq!(s.mru_apps.first().map(String::as_str), Some("browser"));
        assert!(SavedSession::from_text(&s.to_text()).is_ok());
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn duplicate_session_row_and_rows_after_end_refused() {
        let dup = format!("{SESSION_HEADER}\nsession\t100\t0\t0\nsession\t100\t1\t0\nend\n");
        assert!(SavedSession::from_text(&dup).is_err());
        let after = format!("{SESSION_HEADER}\nsession\t100\t1\t0\nend\nsession\t100\t1\t0\n");
        assert!(SavedSession::from_text(&after).is_err());
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    fn env(installed: &[&str]) -> RestoreEnvironment {
        RestoreEnvironment {
            monitors: vec![MonitorInfo::new(
                "Primary",
                Geo::new(0, 0, 1920, 1080),
                true,
                1000,
            )],
            workspace_count: 4,
            installed_apps: installed.iter().map(|s| s.to_string()).collect(),
            running_apps: BTreeSet::new(),
            now: 10_000,
        }
    }
    #[test]
    fn proof7_duplicate_clean_copy_cannot_bypass_quarantine() {
        let mut session = SavedSession::new(9_000, false);
        let mut clean = SavedWindow::new("code", 0, RelativeGeo::new(0, 0, 500, 500));
        clean.title = "main".into();
        clean.focus_rank = 0;
        let mut crashed = clean.clone();
        crashed.focus_rank = 1;
        crashed.crash_count = 5;
        crashed.last_crash_at = Some(9_500);
        session.windows = vec![clean, crashed];
        let plan =
            plan_session_restore(&session, &env(&["code"]), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None, "{plan:?}");
        assert!(plan
            .skips
            .iter()
            .any(|s| matches!(s, SessionStep::Skip { reason, .. } if reason.contains("crashed"))));
    }
    #[test]
    fn proof7_truncated_snapshot_verdict_not_full() {
        let mut session = SavedSession::new(9_000, true);
        for i in 0..=MAX_SAVED_WINDOWS {
            let mut w = SavedWindow::new(&format!("app{i}"), 0, RelativeGeo::new(0, 0, 100, 100));
            w.title = format!("t{i}");
            session.windows.push(w);
        }
        let installed: Vec<String> = (0..=MAX_SAVED_WINDOWS).map(|i| format!("app{i}")).collect();
        let mut e = env(&[]);
        e.installed_apps = installed.into_iter().collect();
        let plan = plan_session_restore(&session, &e, &SessionRestorePolicy::default());
        assert_ne!(plan.verdict, SessionVerdict::Full);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_policy_duplicate_and_after_end_refused() {
        let dup =
            "crabby-session-policy\t1\ncrash_loop_threshold\t3\ncrash_loop_threshold\t0\nend\n";
        assert!(
            SessionRestorePolicy::from_text(dup).is_err(),
            "duplicate key last-won"
        );
        let after =
            "crabby-session-policy\t1\ncrash_loop_threshold\t3\nend\ncrash_loop_threshold\t0\n";
        assert!(
            SessionRestorePolicy::from_text(after).is_err(),
            "row after end"
        );
        let no_end = "crabby-session-policy\t1\ncrash_loop_threshold\t3\n";
        assert!(
            SessionRestorePolicy::from_text(no_end).is_err(),
            "missing end"
        );
        let ok = "crabby-session-policy\t1\ncrash_loop_threshold\t3\nend\n";
        assert_eq!(
            SessionRestorePolicy::from_text(ok)
                .unwrap()
                .crash_loop_threshold,
            3
        );
    }

    #[test]
    fn proof10_window_geometry_junk_not_shifted() {
        let mk = |geo: &str, sticky: &str| {
            format!(
                "{SESSION_HEADER}\nsession\t100\t1\t0\n\
                 window\teditor\tTitle\t0\tDP-1\t1000\t{geo}\tnormal\t{sticky}\t0\t0\t-\t\nend\n"
            )
        };
        assert!(SavedSession::from_text(&mk("100,junk,200,600,700", "0")).is_err());
        assert!(SavedSession::from_text(&mk("100,100,600,700", "yes")).is_err());
        assert!(SavedSession::from_text(&mk("100,100,600,700", "0")).is_ok());
        // Over-cap depends-on must refuse, not silently truncate.
        let deps = (0..20)
            .map(|i| format!("app{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(
            "{SESSION_HEADER}\nsession\t100\t1\t0\n\
             window\teditor\tT\t0\tDP-1\t1000\t100,100,600,700\tnormal\t0\t0\t0\t-\t{deps}\nend\n"
        );
        assert!(
            SavedSession::from_text(&text).is_err(),
            "depends-on truncated"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_session_noncanonical_escape_refused() {
        let mut s = SavedSession::new(1_700_000_000, true);
        let mut w = SavedWindow::new("editor", 0, RelativeGeo::new(100, 100, 600, 700));
        w.focus_rank = 0;
        s.windows = vec![w];
        let text = s.to_text().replace("window\teditor", "window\t%65ditor");
        assert!(
            SavedSession::from_text(&text).is_err(),
            "noncanonical %65 escape manufactured app identity"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_total_stagger_saturates() {
        let plan = SessionRestorePlan {
            waves: vec![
                LaunchWave {
                    delay_ms: u32::MAX,
                    steps: vec![],
                },
                LaunchWave {
                    delay_ms: u32::MAX,
                    steps: vec![],
                },
            ],
            verdict: SessionVerdict::Full,
            skips: vec![],
            warnings: vec![],
            active_workspace: 0,
            focus_app: None,
            mru_apps: vec![],
            session_age_secs: 0,
            clean_shutdown: true,
        };
        assert_eq!(plan.total_stagger_ms(), u32::MAX);
    }
}
