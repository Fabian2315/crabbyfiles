//! Crabby Login — greeter / login-screen preview on the Crabby
//! UI engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-login [--theme light|dark|glass] [--demo] [--real]
//!                [--greetd]
//!                [--state greeter|password|pin|error|lockout|power|signed-in]
//!                [--offset-min N] [--now UNIX]
//!   crabby-login --render out.png   (headless screenshot, demo)
//! Env equivalents: CRABBY_LOGIN_THEME / CRABBY_LOGIN_RENDER.
//!
//! SECURITY: by default this is a preview that does not log you
//! in: the authenticator is the unavailable-backend stub and
//! sign-in fails closed, typed characters are discarded (length
//! only), and power actions are planned/confirmed, never
//! executed. `--demo` uses a labelled stub and sample data.
//! `--greetd` is the real greeter mode (requires `GREETD_SOCK`,
//! refused honestly when absent): typed answers live in a wiped
//! secure buffer, PAM prompts are relayed from greetd, and on
//! success the selected session's `Exec` argv is handed to
//! greetd `start_session`; confirmed power actions go to logind.
//! Users/sessions come from a real `/etc/passwd` + XDG session
//! readout unless `--demo` (or an empty readout) selects the
//! labelled sample data, which greetd mode refuses to use.
//! Live accessibility toggles launch allowlisted tools and
//! keyboard changes apply via `setxkbmap`; demo is model-only.
//! See docs/LOGIN_SCREEN.md.

use crabby_suite_ui::chrome;

use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_auth::greetd::AuthMessageKind;
use crabby_login::discover::{discover_sessions, discover_users};
use crabby_login::encode_png_argb;
use crabby_login::live::{
    apply_keyboard, build_session_env, logind_power, parse_exec_argv, resolve_program,
    A11yLauncher, A11yTool, GreetdSession, GreetdStep, GreetdStream,
};
use crabby_login::model::{
    caps_lock_hint, load_family_gate, sample_sessions, sample_users, shake_offset_ms,
    AccessibilitySettings, CredentialKind, DemoAuthenticator, EntryFeedback, FamilyGate,
    GreeterController, GreeterPhase, LocalePicker, PowerAction, PowerMenu, PowerPhase,
    SubmitResult, UnavailableAuthenticator,
};
use crabby_login::persist::{default_path, GreeterPrefs};

/// Family-limits gate from `CRABBY_FAMILY_GATE_FILE`, when set:
/// `(gate, load_error)`. An explicitly configured file that
/// fails to load is a printed warning plus a recorded error
/// the controller fails closed on (corrupt-state block) —
/// never silently "no gate", and never a crash.
fn family_gate_from_env() -> (Option<FamilyGate>, Option<String>) {
    family_gate_from_path(std::env::var_os("CRABBY_FAMILY_GATE_FILE"))
}

/// Pure core: an explicitly configured gate path is honoured
/// even when it is not valid UTF-8 (`env::var` would error
/// and silently disable the gate -- fail-open). Only an unset
/// or empty value means "no gate".
fn family_gate_from_path(
    configured: Option<std::ffi::OsString>,
) -> (Option<FamilyGate>, Option<String>) {
    let Some(path) = configured.filter(|p| !p.is_empty()) else {
        return (None, None);
    };
    let path = std::path::PathBuf::from(path);
    match load_family_gate(&path) {
        Ok(gate) => (Some(gate), None),
        Err(e) => {
            eprintln!(
                "crabby-login: warning: family gate file {path:?} failed to load: {e}; \
                 failing closed"
            );
            (None, Some(e.to_string()))
        }
    }
}
use crabby_login::time::{
    civil_from_unix, discover_offset_min, format_countdown, format_date_long, format_time,
    OffsetSource,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

struct TimeSource {
    base_unix: i64,
    start: Instant,
    frozen: bool,
}

impl TimeSource {
    fn real() -> Self {
        Self {
            base_unix: crabby_login::now_unix(),
            start: Instant::now(),
            frozen: false,
        }
    }
    fn frozen(unix_secs: i64) -> Self {
        Self {
            base_unix: unix_secs,
            start: Instant::now(),
            frozen: true,
        }
    }
    fn now_unix(&self) -> i64 {
        if self.frozen {
            self.base_unix
        } else {
            self.base_unix
                .saturating_add(self.start.elapsed().as_secs() as i64)
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SeedState {
    Greeter,
    Password,
    Pin,
    Lockout,
    Error,
    Power,
    SignedIn,
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    /// Real greeter mode (`--greetd`): PAM via greetd, session
    /// start, logind power. Never combined with demo/render.
    greetd: bool,
    // UnixStream on Unix; on non-Unix a stub stream whose
    // connect_env always refuses (greetd is Unix-only).
    greetd_session: Option<GreetdSession<GreetdStream>>,
    /// Outstanding PAM prompt kind awaiting an answer.
    prompt: Option<AuthMessageKind>,
    a11y_launcher: A11yLauncher,
    should_exit: bool,
    time: TimeSource,
    offset_min: i32,
    offset_source: OffsetSource,
    hour12: bool,
    controller: GreeterController,
    locale: LocalePicker,
    a11y: AccessibilitySettings,
    power: PowerMenu,
    reject_demo: bool,
    /// Simulated Caps Lock state (labelled in the UI; the
    /// preview does not sense the real keyboard state).
    caps_lock: bool,
    /// When the last entry was rejected, for the shake.
    shake_started: Option<Instant>,
    /// Remembered-choices prefs file (live mode only; demo and
    /// render never load or save it). Non-credential choices
    /// only — see persist module security note.
    prefs_path: Option<std::path::PathBuf>,
    prefs_dirty: bool,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        greetd: bool,
        real: bool,
        offset_min: i32,
        offset_source: OffsetSource,
        frozen_now: Option<i64>,
        seed: SeedState,
        prefs_path: Option<std::path::PathBuf>,
    ) -> Self {
        let time = match frozen_now {
            Some(t) => TimeSource::frozen(t),
            None if demo => TimeSource::frozen(DEMO_NOW_UNIX),
            None => TimeSource::real(),
        };
        let now = time.now_unix();
        // Real readout unless demo; empty readout falls back to
        // labelled sample data, and the source line says so.
        let (users, users_source, sessions, sessions_source) = if demo && !real {
            (
                sample_users(),
                "Sample users (demo)".to_string(),
                sample_sessions(),
                "Sample sessions (demo)".to_string(),
            )
        } else {
            let (mut users, ulabel) = discover_users();
            let users_source = if users.is_empty() {
                users = sample_users();
                format!("{ulabel} - sample users shown")
            } else {
                ulabel
            };
            let (mut sessions, slabel) = discover_sessions();
            let sessions_source = if sessions.is_empty() {
                sessions = sample_sessions();
                format!("{slabel} - sample sessions shown")
            } else {
                slabel
            };
            (users, users_source, sessions, sessions_source)
        };
        let locale = std::env::var("LANG")
            .map(|l| LocalePicker::from_lang(&l))
            .unwrap_or_default();
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status: if demo {
                "Preview only: does not log you in. Demo stub accepts any entry.".into()
            } else if greetd {
                "greetd mode: sign-in relays PAM prompts from greetd and starts the selected session.".into()
            } else {
                "Preview only: does not log you in. No auth backend wired; sign-in fails closed."
                    .into()
            },
            demo,
            greetd: greetd && !demo,
            greetd_session: None,
            prompt: None,
            a11y_launcher: A11yLauncher::new(),
            should_exit: false,
            time,
            offset_min,
            offset_source,
            hour12: true,
            controller: GreeterController::new(users, sessions, users_source, sessions_source),
            locale,
            a11y: AccessibilitySettings::default(),
            power: PowerMenu {
                phase: PowerPhase::Idle,
                other_sessions: 1,
                confirm_deadline_unix: None,
            },
            reject_demo: false,
            caps_lock: false,
            shake_started: None,
            prefs_path: if demo { None } else { prefs_path },
            prefs_dirty: false,
        };
        app.apply_prefs();
        let (family_gate, family_gate_error) = family_gate_from_env();
        match family_gate_error {
            Some(error) => app
                .controller
                .set_family_gate_load_error(Some(error), offset_min),
            None => app.controller.set_family_gate(family_gate, offset_min),
        }
        // Lockout backoff + configured methods from the shell
        // lock policy file (fail-closed defaults when absent).
        // This never signs anyone in: no auth backend is wired.
        app.controller.policy = crabby_auth::lock_policy::load_enforced().lockout_policy();
        if let Some(reason) = app.controller.family_blocked_reason(now) {
            app.status = format!("Family limits: {reason}");
            app.controller.announcement = format!("{reason}");
        }
        if app.greetd {
            app.controller.enable_secure_entry();
            let sample_user = app
                .controller
                .current_user()
                .map(|u| u.sample)
                .unwrap_or(true);
            let sample_session = app
                .controller
                .current_session()
                .map(|s| s.is_sample())
                .unwrap_or(true);
            if sample_user || sample_session {
                app.status =
                    "greetd mode: sample users/sessions cannot log in; real /etc/passwd and session files are required."
                        .into();
            }
        }
        app.seed(seed, now);
        app
    }

    /// Load remembered choices and apply them, validated
    /// against the discovered user/session lists and the
    /// known locale/keyboard codes. A remembered user/session
    /// that no longer exists falls back to the first entry
    /// and says so; auth behaviour is unchanged (preview
    /// authenticator still fails closed / demo stub labelled).
    fn apply_prefs(&mut self) {
        let Some(path) = &self.prefs_path else {
            return;
        };
        let prefs = GreeterPrefs::load_from(path);
        let mut notes = Vec::new();
        if prefs.remembered_user_missing(&self.controller.users) {
            notes.push("remembered user no longer exists".to_string());
        }
        if prefs.remembered_session_missing(&self.controller.sessions) {
            notes.push("remembered session no longer exists".to_string());
        }
        self.controller.selected_user = prefs.user_index(&self.controller.users);
        self.controller.selected_session = prefs.session_index(&self.controller.sessions);
        let remembered = prefs.locale_picker();
        if prefs.locale_code.is_some() {
            self.locale.locale = remembered.locale;
        }
        if prefs.keyboard_code.is_some() {
            self.locale.keyboard = remembered.keyboard;
        }
        self.a11y = prefs.accessibility;
        // Remembered keyboard/a11y must actually apply at
        // startup, not just render ON (proof18): a label
        // showing `de` over a `us` XKB layout makes password
        // entry fail toward lockout, and a screen-reader
        // toggle shown on with no reader running is
        // false-ready. Failures roll the toggle/layout back
        // and are reported in status.
        if !self.demo {
            if prefs.keyboard_code.is_some() {
                match apply_keyboard(self.locale.keyboard().code) {
                    Ok(msg) => notes.push(msg),
                    Err(e) => {
                        self.locale.keyboard = 0;
                        notes.push(format!("remembered keyboard not applied: {e}"));
                    }
                }
            }
            for (tool, on, label) in [
                (
                    A11yTool::ScreenReader,
                    self.a11y.screen_reader,
                    "screen reader",
                ),
                (
                    A11yTool::OnScreenKeyboard,
                    self.a11y.on_screen_keyboard,
                    "on-screen keyboard",
                ),
                (A11yTool::Magnifier, self.a11y.magnifier, "magnifier"),
            ] {
                if on {
                    match self.a11y_launcher.set(tool, true) {
                        Ok(msg) => notes.push(msg),
                        Err(e) => {
                            match tool {
                                A11yTool::ScreenReader => self.a11y.screen_reader = false,
                                A11yTool::OnScreenKeyboard => self.a11y.on_screen_keyboard = false,
                                A11yTool::Magnifier => self.a11y.magnifier = false,
                            }
                            notes.push(format!("remembered {label} not applied: {e}"));
                        }
                    }
                }
            }
        }
        if !notes.is_empty() {
            self.status = format!("Preview only: does not log you in. {}.", notes.join("; "));
        }
    }

    /// Save remembered choices after an explicit change
    /// (user/session/locale/keyboard/accessibility). Never
    /// saves on a plain close with no change, so a missing
    /// remembered user is not silently overwritten.
    fn persist_prefs(&mut self) {
        if self.demo || !self.prefs_dirty {
            return;
        }
        let Some(path) = self.prefs_path.clone() else {
            return;
        };
        let prefs = GreeterPrefs {
            last_user: self.controller.current_user().map(|u| u.username.clone()),
            last_session: self.controller.current_session().map(|s| s.id.clone()),
            locale_code: Some(self.locale.locale().code.to_string()),
            keyboard_code: Some(self.locale.keyboard().code.to_string()),
            accessibility: self.a11y,
        };
        match prefs.save_to(&path) {
            Ok(()) => self.prefs_dirty = false,
            Err(e) => {
                self.status = format!("Could not save remembered choices: {e}");
            }
        }
    }

    fn seed(&mut self, seed: SeedState, now: i64) {
        match seed {
            SeedState::Greeter => {}
            SeedState::Password => {
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "Password entered. Press Sign in, or Backspace to correct.".into();
            }
            SeedState::Pin => {
                self.controller.entry.set_kind(CredentialKind::Pin);
                for c in "1234".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "PIN entered. Press Sign in, or Backspace to correct.".into();
            }
            SeedState::Lockout => {
                self.reject_demo = true;
                let mut auth = DemoAuthenticator::new(
                    true,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                for i in 0..4 {
                    for c in "password".chars() {
                        self.controller.entry.push(c);
                    }
                    self.controller.submit(&mut auth, now - 4 + i);
                }
                self.status =
                    "Demo lockout preview: entry is throttled after repeated failures.".into();
            }
            SeedState::Error => {
                self.reject_demo = true;
                let mut auth = DemoAuthenticator::new(
                    true,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.submit(&mut auth, now);
                self.caps_lock = true;
                self.shake_started = Some(Instant::now() - Duration::from_millis(30));
                self.status = "Incorrect password (demo). Nothing was verified; try again.".into();
            }
            SeedState::Power => {
                self.power.request_at(PowerAction::ShutDown, now);
                self.status =
                    "Power actions are planned and confirmed, never executed here.".into();
            }
            SeedState::SignedIn => {
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                let mut auth = DemoAuthenticator::new(
                    false,
                    "Preview only: does not log you in (demo stub, verifies nothing)",
                );
                self.controller.submit(&mut auth, now);
            }
        }
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn submit(&mut self) {
        if self.greetd {
            self.greetd_submit();
            return;
        }
        let now = self.time.now_unix();
        let result = if self.demo {
            let mut auth = DemoAuthenticator::new(
                self.reject_demo,
                "Preview only: does not log you in (demo stub, verifies nothing)",
            );
            self.controller.submit(&mut auth, now)
        } else {
            let mut auth = UnavailableAuthenticator::new(
                "Preview only: does not log you in (no auth backend wired)",
            );
            self.controller.submit(&mut auth, now)
        };
        if matches!(result, SubmitResult::Rejected { .. }) {
            self.shake_started = Some(Instant::now());
        }
        self.status = match result {
            SubmitResult::AcceptedDemo => {
                "Preview only: does not log you in. Demo stub accepted the entry.".into()
            }
            SubmitResult::Rejected {
                failures,
                lockout_secs,
            } => {
                if lockout_secs > 0 {
                    format!(
                        "Incorrect entry ({failures} failures). Locked out for {}.",
                        format_countdown(lockout_secs)
                    )
                } else {
                    format!("Incorrect entry ({failures} failures). Try again.")
                }
            }
            SubmitResult::BackendUnavailable => {
                "Preview only: does not log you in. No authentication backend is wired (stub)."
                    .into()
            }
            SubmitResult::LockedOut { remaining_secs } => {
                format!(
                    "Too many attempts. Try again in {}.",
                    format_countdown(remaining_secs)
                )
            }
            SubmitResult::EntryTooShort => format!(
                "Enter at least {} characters first.",
                self.controller.entry.kind.min_len()
            ),
            SubmitResult::NoUserSelected => "No user selected.".into(),
            SubmitResult::NoSessionSelected => "No desktop session available.".into(),
            SubmitResult::AlreadySignedInDemo => {
                "Already signed in (demo). Preview only: does not log you in.".into()
            }
            SubmitResult::FamilyBlocked { reason } => {
                format!("Family limits: {reason}")
            }
        };
    }

    /// Cancel any in-progress greetd conversation (user/session
    /// switch, Escape, exit). The secure buffer is wiped.
    fn cancel_greetd(&mut self, reason: &str) {
        self.controller.entry_clear();
        self.prompt = None;
        if let Some(session) = &mut self.greetd_session {
            if session.is_active() {
                match session.cancel() {
                    Ok(_) => self.status = format!("greetd conversation cancelled ({reason})."),
                    Err(e) => {
                        self.status = format!("greetd cancel failed ({reason}): {e}");
                        self.greetd_session = None;
                    }
                }
            }
        }
    }

    fn greetd_submit(&mut self) {
        let now = self.time.now_unix();
        // Answering an outstanding PAM prompt.
        if let Some(kind) = self.prompt {
            let Some(session) = &mut self.greetd_session else {
                self.prompt = None;
                self.controller.entry_clear();
                self.status = "greetd connection lost; press Sign in to retry.".into();
                return;
            };
            // Take the secure entry out of the controller borrow:
            // answer_* wipes it.
            let mut entry = self
                .controller
                .secure_entry_mut()
                .map(|e| std::mem::take(e))
                .unwrap_or_default();
            let result = match kind {
                AuthMessageKind::Secret => session.answer_secret(&mut entry),
                AuthMessageKind::Visible => session.answer_visible(&mut entry),
                AuthMessageKind::Info | AuthMessageKind::Error => session.answer_none(),
            };
            entry.clear();
            self.controller.entry_clear();
            self.prompt = None;
            match result {
                Ok(step) => self.handle_greetd_step(step, now),
                Err(e) => {
                    self.greetd_session = None;
                    self.status = format!("greetd answer failed: {e}. Press Sign in to retry.");
                }
            }
            return;
        }
        // Starting a new conversation: validate everything that
        // can fail before the user types a password.
        let Some(user) = self.controller.current_user().cloned() else {
            self.status = "No user selected.".into();
            return;
        };
        if user.sample {
            self.status =
                "Refused: sample users cannot log in via greetd. Real /etc/passwd users are required."
                    .into();
            return;
        }
        let Some(session_info) = self.controller.current_session().cloned() else {
            self.status = "No desktop session selected.".into();
            return;
        };
        if session_info.is_sample() {
            self.status =
                "Refused: sample sessions cannot be started. A real session .desktop file is required."
                    .into();
            return;
        }
        if let Err(e) = parse_exec_argv(&session_info.exec).and_then(|argv| resolve_program(&argv))
        {
            self.status = format!("Refused: selected session cannot be started: {e}");
            return;
        }
        if let Some(reason) = self.controller.greetd_blocked_reason(now) {
            self.controller.entry_clear();
            self.status = format!("Family limits: {reason}");
            self.controller.announcement = reason.into();
            return;
        }
        let remaining = self.controller.current_lockout().remaining_secs(now);
        if remaining > 0 {
            self.controller.entry_clear();
            self.status = format!(
                "Too many attempts. Try again in {}.",
                format_countdown(remaining)
            );
            return;
        }
        if self.greetd_session.is_none() {
            match GreetdSession::connect_env() {
                Ok(session) => self.greetd_session = Some(session),
                Err(e) => {
                    self.status = format!("greetd unavailable: {e}");
                    return;
                }
            }
        }
        // Anything typed before the first prompt is not an answer
        // to anything; wipe it rather than sending it as one.
        self.controller.entry_clear();
        let session = self.greetd_session.as_mut().expect("connected above");
        match session.begin(&user.username) {
            Ok(step) => self.handle_greetd_step(step, now),
            Err(e) => {
                self.greetd_session = None;
                self.status = format!("greetd create_session failed: {e}");
            }
        }
    }

    fn handle_greetd_step(&mut self, step: GreetdStep, now: i64) {
        let mut step = step;
        // Info/error prompts are shown, then acknowledged; loop
        // (bounded by the conversation prompt cap) to the next
        // real prompt or outcome.
        for _ in 0..40 {
            match step {
                GreetdStep::Prompt { kind, message } => {
                    let message = if message.is_empty() {
                        match kind {
                            AuthMessageKind::Secret => "Password:".into(),
                            AuthMessageKind::Visible => "Answer:".into(),
                            _ => String::new(),
                        }
                    } else {
                        message
                    };
                    self.controller.announcement = message.clone();
                    match kind {
                        AuthMessageKind::Info | AuthMessageKind::Error => {
                            self.status = format!("greetd/PAM: {message}");
                            let Some(session) = &mut self.greetd_session else {
                                return;
                            };
                            match session.answer_none() {
                                Ok(next) => step = next,
                                Err(e) => {
                                    self.greetd_session = None;
                                    self.status = format!("greetd acknowledgement failed: {e}");
                                    return;
                                }
                            }
                        }
                        AuthMessageKind::Secret | AuthMessageKind::Visible => {
                            self.prompt = Some(kind);
                            self.controller.entry_clear();
                            self.status = if kind == AuthMessageKind::Secret {
                                "greetd/PAM secret prompt: type your answer and press Sign in."
                                    .into()
                            } else {
                                "greetd/PAM visible prompt: type your answer and press Sign in."
                                    .into()
                            };
                            return;
                        }
                    }
                }
                GreetdStep::Authenticated => {
                    // Re-check family limits with a fresh
                    // timestamp before starting the session:
                    // the PAM prompt may have stayed open
                    // across a bedtime/screen-time boundary
                    // that began after the pre-auth check.
                    if let Some(reason) =
                        self.controller.greetd_blocked_reason(self.time.now_unix())
                    {
                        self.cancel_greetd("family limits at session start");
                        self.controller.entry_clear();
                        self.prompt = None;
                        self.status = format!("Family limits: {reason}");
                        self.controller.announcement = reason.into();
                        return;
                    }
                    let username = self
                        .controller
                        .current_user()
                        .map(|u| u.username.clone())
                        .unwrap_or_default();
                    self.controller.note_auth_success(&username);
                    let Some(session_info) = self.controller.current_session().cloned() else {
                        self.cancel_greetd("no session selected after authentication");
                        return;
                    };
                    let cmd = match parse_exec_argv(&session_info.exec)
                        .and_then(|argv| resolve_program(&argv))
                    {
                        Ok(cmd) => cmd,
                        Err(e) => {
                            self.cancel_greetd("session Exec refused after authentication");
                            self.status = format!("Authenticated, but session refused: {e}");
                            return;
                        }
                    };
                    let env = build_session_env(self.locale.locale().code, session_info.kind);
                    let Some(session) = &mut self.greetd_session else {
                        self.status = "greetd connection lost after authentication.".into();
                        return;
                    };
                    match session.start(&cmd, &env) {
                        Ok(next) => step = next,
                        Err(e) => {
                            self.greetd_session = None;
                            self.status = format!("greetd start_session failed: {e}");
                            return;
                        }
                    }
                }
                GreetdStep::Started => {
                    self.prompt = None;
                    self.controller.entry_clear();
                    self.status = "Session started by greetd. Exiting the greeter.".into();
                    self.controller.announcement = "Session started.".into();
                    self.should_exit = true;
                    return;
                }
                GreetdStep::AuthFailed { description } => {
                    let username = self
                        .controller
                        .current_user()
                        .map(|u| u.username.clone())
                        .unwrap_or_default();
                    let (failures, lockout_secs) =
                        self.controller.note_auth_failure(&username, now);
                    self.shake_started = Some(Instant::now());
                    self.prompt = None;
                    self.controller.entry_clear();
                    self.status = if lockout_secs > 0 {
                        format!(
                            "Authentication failed ({failures} failures). Try again in {}.",
                            format_countdown(lockout_secs)
                        )
                    } else if description.is_empty() {
                        format!("Authentication failed ({failures} failures). Try again.")
                    } else {
                        format!("{description} ({failures} failures). Try again.")
                    };
                    self.controller.announcement = "Authentication failed.".into();
                    return;
                }
                GreetdStep::Failed { description } => {
                    self.prompt = None;
                    self.controller.entry_clear();
                    // Stream may be desynced; reconnect on retry.
                    self.greetd_session = None;
                    self.status = format!("greetd failed: {description}. Press Sign in to retry.");
                    return;
                }
                GreetdStep::Cancelled => {
                    self.prompt = None;
                    self.controller.entry_clear();
                    self.status = "greetd conversation cancelled.".into();
                    return;
                }
            }
        }
        self.cancel_greetd("too many PAM messages");
        self.status = "greetd conversation exceeded the message cap; cancelled.".into();
    }

    fn activate(&mut self, id: &str) {
        // Persist only when the click actually changed the
        // persisted state (proof15, mirroring crabby-lock):
        // a modal-blocked or invalid/out-of-range id changes
        // nothing, and rewriting the prefs file then would
        // clobber an external change with stale in-memory
        // choices.
        let before = (
            self.controller.selected_user,
            self.controller.selected_session,
            self.locale,
            self.a11y,
        );
        self.activate_inner(id);
        let after = (
            self.controller.selected_user,
            self.controller.selected_session,
            self.locale,
            self.a11y,
        );
        if after != before {
            self.prefs_dirty = true;
            self.persist_prefs();
        }
    }

    fn activate_inner(&mut self, id: &str) {
        // The power confirmation is modal: while it is up,
        // only its own buttons act. Underlying user/session/
        // sign-in/locale/keyboard/a11y/power hits must not
        // cancel or retarget the greetd conversation, switch
        // the pending action, or start PAM behind the dialog.
        if self.power.phase != PowerPhase::Idle
            && !matches!(id, "power-confirm" | "power-cancel" | "power-ok")
        {
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(d) = id.strip_prefix("pin:") {
            // Same gate as keyboard text: no entry after the
            // demo sign-in or under a power dialog.
            if self.controller.phase != GreeterPhase::Greeter
                || self.power.phase != PowerPhase::Idle
            {
                return;
            }
            match d {
                "back" => {
                    self.controller.entry_backspace();
                }
                "clear" => self.controller.entry_clear(),
                _ => {
                    if let Some(c) = d.chars().next() {
                        self.controller.entry_push(c);
                    }
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("user:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.greetd && i != self.controller.selected_user {
                    self.cancel_greetd("user switch");
                }
                if self.controller.select_user(i) {
                    self.status = format!(
                        "Selected {}. Entry cleared; lockout counters are per user.",
                        self.controller
                            .current_user()
                            .map(|u| u.display_name.as_str())
                            .unwrap_or("")
                    );
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("session:") {
            if let Ok(i) = n.parse::<usize>() {
                if self.greetd && i != self.controller.selected_session {
                    self.cancel_greetd("session switch");
                }
                if self.controller.select_session(i) {
                    let s = self.controller.current_session();
                    self.status = format!(
                        "Session: {} ({}){}",
                        s.map(|s| s.name.as_str()).unwrap_or(""),
                        s.map(|s| s.kind.label()).unwrap_or(""),
                        if s.map(|s| s.is_sample()).unwrap_or(false) {
                            " - sample, not a real desktop file"
                        } else {
                            ""
                        }
                    );
                }
            }
            return;
        }
        if let Some(a) = id.strip_prefix("power:") {
            let action = match a {
                "sleep" => Some(PowerAction::Sleep),
                "restart" => Some(PowerAction::Restart),
                "shutdown" => Some(PowerAction::ShutDown),
                _ => None,
            };
            if let Some(action) = action {
                // Deadline-bound confirmation: a stale dialog
                // must not be confirmable minutes later.
                self.power.request_at(action, self.time.now_unix());
                self.status = if self.greetd {
                    format!(
                        "{}: confirmation required. Confirming asks logind to {}.",
                        action.label(),
                        action.label().to_lowercase()
                    )
                } else {
                    format!(
                        "{}: confirmation required. Nothing will be executed.",
                        action.label()
                    )
                };
            }
            return;
        }
        match id {
            "signin" => self.submit(),
            "signout" => {
                self.controller.sign_out_demo();
                self.status = "Back at the greeter preview. No session was started.".into();
            }
            "kind-set:password" | "kind-set:pin" => {
                if self.greetd {
                    self.status =
                        "greetd mode: PAM decides what to ask; entry kind is not switchable."
                            .into();
                    return;
                }
                let next = if id.ends_with("pin") {
                    CredentialKind::Pin
                } else {
                    CredentialKind::Password
                };
                if next != self.controller.entry.kind {
                    self.controller.entry_set_kind(next);
                    self.controller.announcement =
                        format!("{} entry. Type to enter.", next.label());
                }
            }
            "kind-toggle" => {
                if self.greetd {
                    self.status =
                        "greetd mode: PAM decides what to ask; entry kind is not switchable."
                            .into();
                    return;
                }
                let next = self.controller.entry.kind.other();
                self.controller.entry_set_kind(next);
                self.controller.announcement = format!("{} entry. Type to enter.", next.label());
            }
            "hour12" => self.hour12 = !self.hour12,
            "caps-toggle" => {
                self.caps_lock = !self.caps_lock;
                self.status = if self.caps_lock {
                    "Caps Lock simulation on (preview does not sense the keyboard).".into()
                } else {
                    "Caps Lock simulation off.".into()
                };
            }
            "reject-toggle" => {
                self.reject_demo = !self.reject_demo;
                self.status = if self.reject_demo {
                    "Demo stub will reject entries, to preview lockout.".into()
                } else {
                    "Demo stub will accept any entry. It verifies nothing.".into()
                };
            }
            "locale-prev" => {
                self.locale.cycle_locale(false);
                self.status = if self.demo {
                    format!(
                        "Language model: {} ({}). Demo: not applied.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else if self.greetd {
                    format!(
                        "Language: {} ({}). Passed as LANG to the session greetd starts.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else {
                    format!(
                        "Language: {} ({}). Stored for the next session; not applied to this preview process.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                };
            }
            "locale-next" => {
                self.locale.cycle_locale(true);
                self.status = if self.demo {
                    format!(
                        "Language model: {} ({}). Demo: not applied.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else if self.greetd {
                    format!(
                        "Language: {} ({}). Passed as LANG to the session greetd starts.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                } else {
                    format!(
                        "Language: {} ({}). Stored for the next session; not applied to this preview process.",
                        self.locale.locale().name,
                        self.locale.locale().code
                    )
                };
            }
            "kb-prev" => {
                let prev_keyboard = self.locale.keyboard;
                self.locale.cycle_keyboard(false);
                self.status = if self.demo {
                    format!(
                        "Keyboard model: {} ({}). Demo: layout not applied.",
                        self.locale.keyboard().name,
                        self.locale.keyboard().code
                    )
                } else {
                    match apply_keyboard(self.locale.keyboard().code) {
                        Ok(msg) => msg,
                        Err(e) => {
                            // Roll back (proof18): a failed
                            // layout must not stay in the UI
                            // or be persisted as remembered.
                            let failed = self.locale.keyboard();
                            let msg = format!(
                                "Keyboard {} ({}) not applied: {e}",
                                failed.name, failed.code
                            );
                            self.locale.keyboard = prev_keyboard;
                            msg
                        }
                    }
                };
            }
            "kb-next" => {
                let prev_keyboard = self.locale.keyboard;
                self.locale.cycle_keyboard(true);
                self.status = if self.demo {
                    format!(
                        "Keyboard model: {} ({}). Demo: layout not applied.",
                        self.locale.keyboard().name,
                        self.locale.keyboard().code
                    )
                } else {
                    match apply_keyboard(self.locale.keyboard().code) {
                        Ok(msg) => msg,
                        Err(e) => {
                            // Roll back (proof18): a failed
                            // layout must not stay in the UI
                            // or be persisted as remembered.
                            let failed = self.locale.keyboard();
                            let msg = format!(
                                "Keyboard {} ({}) not applied: {e}",
                                failed.name, failed.code
                            );
                            self.locale.keyboard = prev_keyboard;
                            msg
                        }
                    }
                };
            }
            "a11y-large" => self.a11y.large_text = !self.a11y.large_text,
            "a11y-contrast" => self.a11y.high_contrast = !self.a11y.high_contrast,
            "a11y-motion" => self.a11y.reduce_motion = !self.a11y.reduce_motion,
            "a11y-announce" => self.a11y.announcements = !self.a11y.announcements,
            "a11y-reader" => {
                self.a11y.screen_reader = !self.a11y.screen_reader;
                if self.demo {
                    self.status =
                        "Screen reader toggle is a model only in demo; no reader is started."
                            .into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::ScreenReader, self.a11y.screen_reader)
                    {
                        Ok(msg) => self.status = msg,
                        Err(e) => {
                            self.a11y.screen_reader = false;
                            self.status = e;
                        }
                    }
                }
            }
            "a11y-osk" => {
                self.a11y.on_screen_keyboard = !self.a11y.on_screen_keyboard;
                if self.demo {
                    self.status = "On-screen keyboard toggle is a model only in demo.".into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::OnScreenKeyboard, self.a11y.on_screen_keyboard)
                    {
                        Ok(msg) => self.status = msg,
                        Err(e) => {
                            self.a11y.on_screen_keyboard = false;
                            self.status = e;
                        }
                    }
                }
            }
            "a11y-magnifier" => {
                self.a11y.magnifier = !self.a11y.magnifier;
                if self.demo {
                    self.status = "Magnifier toggle is a model only in demo.".into();
                } else {
                    match self
                        .a11y_launcher
                        .set(A11yTool::Magnifier, self.a11y.magnifier)
                    {
                        Ok(msg) => self.status = msg,
                        Err(e) => {
                            self.a11y.magnifier = !self.a11y.magnifier;
                            self.status = e;
                        }
                    }
                }
            }
            "power-cancel" => {
                self.power.cancel();
                self.status = "Power action cancelled. Nothing was executed.".into();
            }
            "power-confirm" => {
                let action = match self.power.phase {
                    PowerPhase::Confirming(a) => Some(a),
                    _ => None,
                };
                if let Some(plan) = self.power.confirm_at(self.time.now_unix()) {
                    if self.greetd {
                        // Real execution path: logind, interactive=false.
                        self.power.cancel();
                        self.status = match action {
                            Some(action) => match logind_power(action) {
                                Ok(msg) => msg,
                                Err(e) => e,
                            },
                            None => "Power action lost; nothing was executed.".into(),
                        };
                    } else {
                        self.status = format!("Planned, not executed: {plan}");
                    }
                } else {
                    self.status =
                        "Power confirmation expired; nothing was planned or executed.".into();
                }
            }
            "power-ok" => {
                self.power.cancel();
                self.status = "Preview only: no power action was executed.".into();
            }
            _ => {}
        }
    }
}

// ---------- drawing ----------

/// Rich OS-style hero backdrop inside the main panel: a soft
/// vertical gradient wash, two translucent glow orbs (Crabby
/// orange + teal), concentric horizon arcs and a fine dot
/// field. Drawn after the card, before any text, at low alpha
/// so contrast of the clock/avatar/field is preserved in
/// Light, Dark and Glass. Pure painter shapes, no images.
fn draw_hero(p: &mut Painter, card: Rect, pal: &Pal, glass: bool) {
    let inset = Rect::new(
        card.x() + 1.0,
        card.y() + 1.0,
        card.width() - 2.0,
        card.height() - 2.0,
    );
    p.push_clip(inset);
    if !glass {
        p.rounded_rect_gradient(
            inset,
            14.0,
            pal.surface2.with_alpha(120),
            pal.surface0.with_alpha(40),
        );
    }
    let (x, y, w, h) = (card.x(), card.y(), card.width(), card.height());
    // Glow orbs.
    for (cx, cy, r, color, alpha) in [
        (x + w * 0.92, y + h * 0.06, 190.0, CRAB, 15u8),
        (x + w * 0.92, y + h * 0.06, 120.0, CRAB, 18),
        (x + w * 0.04, y + h * 0.30, 170.0, chrome::hex(0x2a9d8f), 13),
        (x + w * 0.50, y + h * 1.02, 260.0, chrome::hex(0x3a6ea5), 15),
    ] {
        p.circle(Point::new(cx, cy), r, color.with_alpha(alpha));
    }
    // Concentric arcs sweeping from the bottom centre.
    for (r, alpha) in [(300.0, 46u8), (380.0, 34), (470.0, 24)] {
        p.circle_border(
            Point::new(x + w / 2.0, y + h + 120.0),
            r,
            1.4,
            CRAB.with_alpha(alpha),
        );
    }
    // Fine dot field in the top corners (wallpaper texture).
    for row in 0..5 {
        for col in 0..9 {
            let dx = x + 22.0 + col as f32 * 16.0;
            let dy = y + h - 34.0 - row as f32 * 16.0;
            p.circle(Point::new(dx, dy), 1.6, pal.ink.with_alpha(26));
            p.circle(
                Point::new(x + w - 22.0 - col as f32 * 16.0, dy),
                1.6,
                pal.ink.with_alpha(26),
            );
        }
    }
    // Accent keyline along the top edge.
    p.fill_rect(
        Rect::new(x + 24.0, y + 1.0, w - 48.0, 2.0),
        CRAB.with_alpha(170),
    );
    p.pop_clip();
}

/// Caps-Lock chip inside the credential field (right end).
/// Amber and explicit when on; a faint outline otherwise so
/// the simulation toggle is discoverable. Returns its rect
/// for hit registration. The preview cannot read the real
/// Caps Lock state everywhere, so clicking toggles a labelled
/// simulation rather than pretending to sense the keyboard.
fn draw_caps_chip(text: &Text, p: &mut Painter, field: Rect, caps_on: bool, pal: &Pal) -> Rect {
    let chip = Rect::new(field.right() - 64.0, field.y() + 11.0, 52.0, 26.0);
    if caps_on {
        p.rounded_rect(chip, 8.0, pal.warn.with_alpha(46));
        p.border(chip, 8.0, 1.4, pal.warn);
        text.draw_center(
            p,
            "CAPS",
            chip.x() + 26.0,
            chip.y() + 18.0,
            11.5,
            pal.warn,
            true,
        );
    } else {
        p.border(chip, 8.0, 1.0, pal.border.with_alpha(150));
        text.draw_center(
            p,
            "caps",
            chip.x() + 26.0,
            chip.y() + 18.0,
            11.5,
            pal.faint,
            false,
        );
    }
    chip
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let mut pal = chrome::palette(app.kind);
    if app.a11y.high_contrast {
        pal.muted = pal.ink;
        pal.faint = pal.muted;
        pal.border = pal.ink.with_alpha(160);
    }
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Login",
        if app.greetd {
            "greetd greeter - PAM sign-in, starts your session"
        } else if app.demo {
            "Greeter demo - sample data, does not log you in"
        } else {
            "Greeter preview - preview only: does not log you in"
        },
        app.kind,
        &pal,
        &mut app.hits,
    );
    let cy = chrome::title_h() + 12.0;
    let ch = h - chrome::status_h() - cy - 12.0;
    let left_w = 520.0f32.min(w * 0.42);
    draw_greeter_panel(app, text, &mut p, 16.0, cy, left_w, ch, &pal, glass);
    let rx = 16.0 + left_w + 16.0;
    let rw = w - rx - 16.0;
    draw_side_cards(app, text, &mut p, rx, cy, rw, ch, &pal, glass);
    if app.controller.phase == GreeterPhase::SignedInDemo {
        draw_signed_in_dialog(app, text, &mut p, w, h);
    }
    if app.power.phase != PowerPhase::Idle {
        draw_power_dialog(app, text, &mut p, w, h);
    }
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        if app.greetd {
            "greetd mode: real sign-in"
        } else {
            "Preview only: does not log you in"
        },
        app.kind,
        &pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_greeter_panel(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    let card = Rect::new(x, y, w, h);
    chrome::card(p, card, pal, glass);
    draw_hero(p, card, pal, glass);
    let ts = app.a11y.text_scale();
    let cx = x + w / 2.0;
    let chip_label = if app.demo {
        "DEMO AUTH STUB"
    } else if app.greetd {
        "GREETD / PAM"
    } else {
        "PREVIEW ONLY"
    };
    let cw = text.width(chip_label, 11.0) + 18.0;
    let chip = Rect::new(x + 14.0, y + 12.0, cw, 22.0);
    p.rounded_rect(chip, 11.0, CRAB.with_alpha(36));
    p.border(chip, 11.0, 1.0, CRAB.with_alpha(150));
    text.draw_center(
        p,
        chip_label,
        chip.x() + cw / 2.0,
        y + 27.0,
        11.0,
        CRAB,
        true,
    );
    let toggle = Rect::new(x + w - 14.0 - 84.0, y + 10.0, 84.0, 26.0);
    chrome::button(
        text,
        p,
        toggle,
        if app.hour12 { "12-hour" } else { "24-hour" },
        Btn::Normal,
        pal,
        toggle.contains(app.hover),
        12.0,
    );
    app.hits.push(toggle, "hour12");

    let now = app.time.now_unix();
    let local = civil_from_unix(now, app.offset_min);
    text.draw_center(
        p,
        &format_time(&local, app.hour12, false),
        cx,
        y + 82.0,
        54.0 * ts,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format_date_long(&local),
        cx,
        y + 108.0,
        15.5 * ts,
        pal.muted,
        false,
    );
    text.draw_center(
        p,
        &format!("Local time ({})", app.offset_source.label()),
        cx,
        y + 126.0,
        11.5,
        pal.faint,
        false,
    );

    if let Some(user) = app.controller.current_user().cloned() {
        let center = Point::new(cx, y + 166.0);
        // Layered avatar: soft halo, accent disc, white ring.
        p.circle(center, 40.0, CRAB.with_alpha(36));
        p.circle(center, 34.0, CRAB);
        p.circle_border(center, 34.0, 2.0, Color::WHITE.with_alpha(200));
        p.circle_border(center, 40.0, 1.2, CRAB.with_alpha(120));
        text.draw_center(p, &user.initials(), cx, y + 176.0, 22.0, Color::WHITE, true);
        text.draw_center(
            p,
            &user.display_name,
            cx,
            y + 218.0,
            21.0 * ts,
            pal.ink,
            true,
        );
        let sub = format!(
            "{}{} - {}",
            user.username,
            if user.sample { " (sample)" } else { "" },
            user.hint
        );
        text.draw_center(
            p,
            &text.fit(&sub, 12.5, w - 40.0),
            cx,
            y + 238.0,
            12.5,
            pal.muted,
            false,
        );
    }

    // Credential field: opaque in every theme. Border turns
    // danger-red after a rejected entry; the field shakes
    // briefly (suppressed by Reduce motion).
    let feedback = app.controller.feedback(now);
    let shake = app
        .shake_started
        .map(|t| shake_offset_ms(t.elapsed().as_millis() as u64, app.a11y.reduce_motion))
        .unwrap_or(0.0);
    let field = Rect::new(cx - 180.0 + shake, y + 252.0, 360.0, 48.0);
    p.shadow(
        field,
        10.0,
        Point::new(0.0, 3.0),
        8.0,
        Color::BLACK.with_alpha(36),
    );
    p.rounded_rect(field, 10.0, pal.paper);
    let field_border = match feedback {
        EntryFeedback::WrongEntry { .. } | EntryFeedback::LockedOut { .. } => pal.danger,
        EntryFeedback::Ready => CRAB,
    };
    p.border(field, 10.0, 1.8, field_border);
    let lx = field.x() + 26.0;
    let ly = field.y() + 24.0;
    p.circle_border(Point::new(lx, ly - 5.0), 7.0, 2.4, pal.muted);
    p.rounded_rect(Rect::new(lx - 9.0, ly - 5.0, 18.0, 15.0), 3.0, pal.muted);
    p.circle(Point::new(lx, ly + 2.0), 2.6, pal.paper);
    let entry = &app.controller.entry;
    let visible_answer = if app.prompt == Some(AuthMessageKind::Visible) {
        app.controller
            .secure_entry()
            .map(|e| e.as_str().to_string())
            .filter(|t| !t.is_empty())
    } else {
        None
    };
    if let Some(visible) = &visible_answer {
        // Visible PAM prompt: the answer is shown, by definition.
        text.draw_center(
            p,
            &text.fit(visible, 16.0, 280.0),
            cx + 14.0,
            field.y() + 31.0,
            16.0,
            pal.ink,
            false,
        );
    } else if entry.is_empty() {
        text.draw_center(
            p,
            &format!("Enter {}", entry.kind.label().to_lowercase()),
            cx + 14.0,
            field.y() + 31.0,
            16.0,
            pal.faint,
            false,
        );
    } else {
        let dots = entry.len().min(24);
        let spacing = 18.0;
        let start = cx + 14.0 - (dots as f32 - 1.0) * spacing / 2.0;
        for i in 0..dots {
            p.circle(
                Point::new(start + i as f32 * spacing, field.y() + 24.0),
                5.5,
                pal.ink,
            );
        }
    }

    let caps_chip = draw_caps_chip(text, p, field, app.caps_lock, pal);
    app.hits.push(caps_chip, "caps-toggle");
    let kind_btn = Rect::new(cx - 180.0, y + 314.0, 170.0, 32.0);
    chrome::button(
        text,
        p,
        kind_btn,
        &format!("Use {} instead", entry.kind.other().label()),
        Btn::Normal,
        pal,
        kind_btn.contains(app.hover),
        13.0,
    );
    app.hits.push(kind_btn, "kind-toggle");
    if app.demo {
        let r = Rect::new(cx, y + 314.0, 180.0, 32.0);
        chrome::button(
            text,
            p,
            r,
            if app.reject_demo {
                "Simulate reject: On"
            } else {
                "Simulate reject: Off"
            },
            if app.reject_demo {
                Btn::Selected
            } else {
                Btn::Normal
            },
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push(r, "reject-toggle");
    } else {
        text.draw(
            p,
            if app.greetd {
                "Auth: greetd / PAM"
            } else {
                "Auth backend: none (stub)"
            },
            cx + 12.0,
            y + 335.0,
            12.5,
            pal.faint,
        );
    }

    if app.a11y.announcements {
        let announcement = match caps_lock_hint(app.caps_lock, entry.kind) {
            Some(hint) => format!("{} · {hint}.", app.controller.announcement),
            None => app.controller.announcement.clone(),
        };
        let msg = text.fit(&announcement, 13.0 * ts, w - 48.0);
        let (color, bold) = match feedback {
            EntryFeedback::Ready => (pal.muted, false),
            _ => (pal.danger, true),
        };
        text.draw_center(p, &msg, cx, y + 366.0, 13.0 * ts, color, bold);
    }

    let pad_y = y + 378.0;
    if entry.kind == CredentialKind::Pin {
        let labels = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "Clear", "0", "Back",
        ];
        let (bw, bh, gap) = (104.0, 40.0, 7.0);
        let start_x = cx - (bw * 3.0 + gap * 2.0) / 2.0;
        for (i, label) in labels.iter().enumerate() {
            let r = Rect::new(
                start_x + (i % 3) as f32 * (bw + gap),
                pad_y + (i / 3) as f32 * (bh + gap),
                bw,
                bh,
            );
            let style = if *label == "Clear" || *label == "Back" {
                Btn::Op
            } else {
                Btn::Normal
            };
            chrome::button(text, p, r, label, style, pal, r.contains(app.hover), 17.0);
            let id = match *label {
                "Clear" => "pin:clear".to_string(),
                "Back" => "pin:back".to_string(),
                d => format!("pin:{d}"),
            };
            app.hits.push(r, id);
        }
    } else {
        let panel = Rect::new(cx - 164.0, pad_y, 328.0, 181.0);
        p.rounded_rect(panel, 10.0, pal.chip);
        p.border(panel, 10.0, 1.0, pal.border);
        let session_name = app
            .controller
            .current_session()
            .map(|s| format!("{} ({})", s.name, s.kind.label()))
            .unwrap_or_else(|| "none".into());
        let lines: [String; 8] = if app.greetd {
            [
                "Press Sign in; greetd/PAM will prompt.".into(),
                "Answers are held in a secure buffer,".into(),
                "wiped on submit, switch and cancel,".into(),
                "and relayed only to greetd.".into(),
                String::new(),
                format!("Session: {session_name}"),
                "Enter answers, Escape cancels the".into(),
                "conversation, Tab switches user.".into(),
            ]
        } else {
            [
                "Type your password on the keyboard.".to_string(),
                "Characters are masked and, in this".into(),
                "preview, discarded immediately:".into(),
                "only the entry length is tracked.".into(),
                String::new(),
                format!("Session: {session_name}"),
                "Backspace corrects, Enter signs in,".into(),
                "Escape clears, Tab switches user.".into(),
            ]
        };
        for (i, line) in lines.iter().enumerate() {
            text.draw_center(
                p,
                &text.fit(line, 13.5, 308.0),
                cx,
                pad_y + 32.0 + i as f32 * 20.0,
                13.5,
                pal.muted,
                false,
            );
        }
    }

    // Sign-in options row (Windows-familiar): password / PIN
    // switch the entry kind; biometrics are honestly marked
    // not wired instead of implying they work.
    {
        let oy = y + h - 146.0;
        let options: [(&str, Option<&str>, bool); 3] = [
            (
                "Password",
                Some("kind-set:password"),
                entry.kind == CredentialKind::Password,
            ),
            (
                "PIN",
                Some("kind-set:pin"),
                entry.kind == CredentialKind::Pin,
            ),
            ("Face / fingerprint: not wired", None, false),
        ];
        let widths = [104.0f32, 72.0, 196.0];
        let total: f32 = widths.iter().sum::<f32>() + 16.0;
        let mut ox = cx - total / 2.0;
        for (i, (label, id, selected)) in options.iter().enumerate() {
            let r = Rect::new(ox, oy, widths[i], 34.0);
            chrome::button(
                text,
                p,
                r,
                label,
                if *selected {
                    Btn::Selected
                } else {
                    Btn::Normal
                },
                pal,
                r.contains(app.hover) && id.is_some(),
                12.5,
            );
            if let Some(id) = id {
                app.hits.push(r, *id);
            }
            ox += widths[i] + 8.0;
        }
    }
    let remaining = app.controller.current_lockout().remaining_secs(now);
    let signin = Rect::new(cx - 164.0, y + h - 104.0, 328.0, 46.0);
    if remaining > 0 {
        p.rounded_rect(signin, 9.0, pal.chip);
        p.border(signin, 9.0, 1.2, pal.border);
        text.draw_center(
            p,
            &format!("Try again in {}", format_countdown(remaining)),
            cx,
            signin.y() + 29.0,
            15.0,
            pal.muted,
            true,
        );
    } else {
        chrome::button_ex(
            text,
            p,
            signin,
            "Sign in",
            Btn::Accent,
            pal,
            chrome::BtnState {
                hover: signin.contains(app.hover),
                pressed: false,
                focused: true,
            },
            16.0,
        );
        app.hits.push(signin, "signin");
    }
    text.draw_center(
        p,
        &text.fit(&app.controller.users_source, 11.5, w - 32.0),
        cx,
        y + h - 40.0,
        11.5,
        pal.faint,
        false,
    );
    text.draw_center(
        p,
        if app.greetd {
            "Answers go only to greetd; buffer wiped on submit/cancel."
        } else {
            "Typed characters are never stored in this preview."
        },
        cx,
        y + h - 18.0,
        11.5,
        pal.faint,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_side_cards(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
) {
    // Users.
    let users_h = 196.0;
    chrome::card(p, Rect::new(x, y, w, users_h), pal, glass);
    chrome::heading(text, p, "Users", x + 16.0, y + 28.0, pal);
    text.draw_right(
        p,
        &text.fit(&app.controller.users_source, 11.5, w - 140.0),
        x + w - 16.0,
        y + 28.0,
        11.5,
        pal.faint,
        false,
    );
    let mut ry = y + 42.0;
    for (i, u) in app.controller.users.iter().take(3).enumerate() {
        let row = Rect::new(x + 12.0, ry, w - 24.0, 44.0);
        let selected = i == app.controller.selected_user;
        if selected {
            chrome::card_selected(p, row, pal, glass);
        } else {
            chrome::list_row(p, row, pal, row.contains(app.hover), false);
        }
        p.circle(
            Point::new(row.x() + 26.0, ry + 22.0),
            15.0,
            chrome::hex(0x10243e),
        );
        text.draw_center(
            p,
            &u.initials(),
            row.x() + 26.0,
            ry + 27.0,
            11.0,
            Color::WHITE,
            true,
        );
        text.draw_bold(p, &u.display_name, row.x() + 52.0, ry + 20.0, 14.5, pal.ink);
        text.draw(
            p,
            &format!(
                "{}{} - {}",
                u.username,
                if u.sample { " (sample)" } else { "" },
                u.hint
            ),
            row.x() + 52.0,
            ry + 37.0,
            12.0,
            pal.muted,
        );
        if selected {
            text.draw_right(
                p,
                "Selected",
                row.x() + row.width() - 14.0,
                ry + 27.0,
                12.0,
                CRAB,
                true,
            );
        }
        app.hits.push(row, format!("user:{i}"));
        ry += 50.0;
    }
    if app.controller.users.len() > 3 {
        text.draw(
            p,
            &format!(
                "+ {} more user(s) (Tab cycles)",
                app.controller.users.len() - 3
            ),
            x + 16.0,
            y + users_h - 8.0,
            11.5,
            pal.faint,
        );
    }

    // Sessions.
    let sy = y + users_h + 12.0;
    let sessions_h = 164.0;
    chrome::card(p, Rect::new(x, sy, w, sessions_h), pal, glass);
    chrome::heading(text, p, "Desktop session", x + 16.0, sy + 28.0, pal);
    text.draw_right(
        p,
        &text.fit(&app.controller.sessions_source, 11.5, w - 220.0),
        x + w - 16.0,
        sy + 28.0,
        11.5,
        pal.faint,
        false,
    );
    let mut ry = sy + 42.0;
    for (i, s) in app.controller.sessions.iter().take(3).enumerate() {
        let row = Rect::new(x + 12.0, ry, w - 24.0, 36.0);
        let selected = i == app.controller.selected_session;
        if selected {
            chrome::card_selected(p, row, pal, glass);
        } else {
            chrome::list_row(p, row, pal, row.contains(app.hover), false);
        }
        p.border(
            row,
            8.0,
            if selected { 1.6 } else { 1.0 },
            if selected { CRAB } else { pal.border },
        );
        // Monitor glyph: screen + stand.
        let mx = row.x() + 16.0;
        p.border(
            Rect::new(mx, ry + 8.0, 26.0, 17.0),
            3.0,
            1.8,
            if selected { CRAB } else { pal.muted },
        );
        p.line(
            Point::new(mx + 13.0, ry + 25.0),
            Point::new(mx + 13.0, ry + 30.0),
            2.0,
            pal.muted,
        );
        text.draw_bold(p, &s.name, row.x() + 54.0, ry + 23.0, 14.0, pal.ink);
        let right = if s.is_sample() {
            format!("{} - sample", s.kind.label())
        } else {
            format!("{} - {}", s.kind.label(), s.id)
        };
        text.draw_right(
            p,
            &right,
            row.x() + row.width() - 14.0,
            ry + 23.0,
            12.0,
            pal.muted,
            false,
        );
        app.hits.push(row, format!("session:{i}"));
        ry += 40.0;
    }

    // Language/keyboard + accessibility + power.
    let by = sy + sessions_h + 12.0;
    let bh = y + h - by;
    chrome::card(p, Rect::new(x, by, w, bh), pal, glass);
    let col_w = (w - 48.0) / 2.0;
    chrome::heading(text, p, "Language and keyboard", x + 16.0, by + 28.0, pal);
    // Globe glyph.
    let g = Point::new(
        x + 16.0 + text.width("Language and keyboard", 13.5) + 30.0,
        by + 22.0,
    );
    p.circle_border(g, 8.0, 1.6, pal.muted);
    p.line(
        Point::new(g.x - 8.0, g.y),
        Point::new(g.x + 8.0, g.y),
        1.2,
        pal.muted,
    );
    p.line(
        Point::new(g.x, g.y - 8.0),
        Point::new(g.x, g.y + 8.0),
        1.2,
        pal.muted,
    );

    let stepper = |app: &mut App,
                   p: &mut Painter,
                   label: &str,
                   value: String,
                   row_y: f32,
                   prev: &str,
                   next: &str| {
        text.draw(p, label, x + 16.0, row_y + 21.0, 13.0, pal.muted);
        let minus = Rect::new(x + 16.0 + col_w - 150.0, row_y, 34.0, 30.0);
        let plus = Rect::new(x + 16.0 + col_w - 34.0, row_y, 34.0, 30.0);
        chrome::button(
            text,
            p,
            minus,
            "-",
            Btn::Normal,
            pal,
            minus.contains(app.hover),
            15.0,
        );
        chrome::button(
            text,
            p,
            plus,
            "+",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            15.0,
        );
        app.hits.push(minus, prev);
        app.hits.push(plus, next);
        text.draw_center(
            p,
            &text.fit(&value, 12.5, 76.0),
            x + 16.0 + col_w - 75.0,
            row_y + 20.0,
            12.5,
            pal.ink,
            true,
        );
    };
    stepper(
        app,
        p,
        "Language",
        app.locale.locale().name.to_string(),
        by + 44.0,
        "locale-prev",
        "locale-next",
    );
    stepper(
        app,
        p,
        "Keyboard",
        app.locale.keyboard().name.to_string(),
        by + 84.0,
        "kb-prev",
        "kb-next",
    );
    let notes = [
        format!("Locale: {}", app.locale.locale().code),
        format!("Layout: {}", app.locale.keyboard().code),
        if app.demo {
            "Demo: model only, not applied.".into()
        } else if app.greetd {
            "Keyboard applies via setxkbmap;".into()
        } else {
            "Keyboard applies via setxkbmap".into()
        },
        if app.demo {
            String::new()
        } else if app.greetd {
            "language is passed to the session.".into()
        } else {
            "on explicit change (live mode).".into()
        },
    ];
    for (i, line) in notes.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 16.0,
            by + 140.0 + i as f32 * 19.0,
            12.0,
            pal.faint,
        );
    }

    // Accessibility column.
    let ax = x + 32.0 + col_w;
    chrome::heading(text, p, "Accessibility", ax, by + 28.0, pal);
    let toggles: [(&str, bool, &str); 7] = [
        ("Large text", app.a11y.large_text, "a11y-large"),
        ("High contrast", app.a11y.high_contrast, "a11y-contrast"),
        ("Reduce motion", app.a11y.reduce_motion, "a11y-motion"),
        ("Announcements", app.a11y.announcements, "a11y-announce"),
        ("Screen reader", app.a11y.screen_reader, "a11y-reader"),
        ("On-screen kbd", app.a11y.on_screen_keyboard, "a11y-osk"),
        ("Magnifier", app.a11y.magnifier, "a11y-magnifier"),
    ];
    let bw = (col_w - 8.0) / 2.0;
    for (i, (label, on, id)) in toggles.iter().enumerate() {
        let r = Rect::new(
            ax + (i % 2) as f32 * (bw + 8.0),
            by + 44.0 + (i / 2) as f32 * 40.0,
            bw,
            32.0,
        );
        chrome::button(
            text,
            p,
            r,
            label,
            if *on { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            12.0,
        );
        app.hits.push(r, *id);
    }
    text.draw(
        p,
        if app.demo {
            "Reader / keyboard / magnifier are model toggles (demo)."
        } else {
            "Reader / keyboard / magnifier launch real tools."
        },
        ax,
        by + 44.0 + 4.0 * 40.0 + 14.0,
        11.5,
        pal.faint,
    );

    // Power row.
    let py = by + bh - 78.0;
    p.fill_rect(Rect::new(x + 16.0, py - 12.0, w - 32.0, 1.0), pal.border);
    // Power glyph: ring + stem.
    let pc = Point::new(x + 26.0, py + 20.0);
    p.circle_border(pc, 10.0, 2.2, pal.danger);
    p.line(
        Point::new(pc.x, pc.y - 14.0),
        Point::new(pc.x, pc.y - 2.0),
        2.6,
        pal.danger,
    );
    text.draw_bold(p, "Power", x + 46.0, py + 25.0, 13.5, pal.ink);
    text.draw(
        p,
        if app.greetd {
            "Confirm, then logind executes"
        } else {
            "Plan + confirm, never executed here"
        },
        x + 46.0,
        py + 43.0,
        11.5,
        pal.faint,
    );
    let mut bx = x + w - 16.0 - 118.0 * 3.0 - 16.0;
    for (label, id) in [
        ("Sleep", "power:sleep"),
        ("Restart", "power:restart"),
        ("Shut down", "power:shutdown"),
    ] {
        let r = Rect::new(bx, py, 118.0, 42.0);
        chrome::button(
            text,
            p,
            r,
            label,
            Btn::Danger,
            pal,
            r.contains(app.hover),
            13.5,
        );
        app.hits.push(r, id);
        bx += 126.0;
    }
}

/// Opaque dialog (suite rule: dialogs never use glass).
fn opaque_dialog(p: &mut Painter, w: f32, h: f32, dw: f32, dh: f32) -> Rect {
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(90));
    let r = Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh);
    p.shadow(
        r,
        14.0,
        Point::new(0.0, 6.0),
        16.0,
        Color::BLACK.with_alpha(80),
    );
    p.rounded_rect(r, 14.0, chrome::hex(0x10243e));
    p.border(r, 14.0, 1.6, CRAB);
    r
}

fn dialog_button(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    accent: bool,
    id: &str,
) {
    if accent {
        p.rounded_rect(r, 9.0, CRAB);
        text.draw_center(
            p,
            label,
            r.x() + r.width() / 2.0,
            r.y() + 27.0,
            14.5,
            Color::WHITE,
            true,
        );
    } else {
        p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(22));
        p.border(r, 9.0, 1.0, Color::WHITE.with_alpha(60));
        text.draw_center(
            p,
            label,
            r.x() + r.width() / 2.0,
            r.y() + 27.0,
            14.5,
            Color::WHITE,
            false,
        );
    }
    app.hits.push(r, id);
}

fn draw_signed_in_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let dw = 560.0f32.min(w - 48.0);
    let r = opaque_dialog(p, w, h, dw, 300.0);
    chrome::crab_mark(p, Point::new(r.x() + 52.0, r.y() + 58.0), 22.0, CRAB);
    text.draw_bold(
        p,
        "Preview only: does not log you in",
        r.x() + 96.0,
        r.y() + 52.0,
        19.0,
        Color::WHITE,
    );
    let user = app
        .controller
        .current_user()
        .map(|u| u.display_name.clone())
        .unwrap_or_default();
    let session = app
        .controller
        .current_session()
        .map(|s| format!("{} ({})", s.name, s.kind.label()))
        .unwrap_or_default();
    let lines = [
        "The demo stub accepted the entry without verifying".to_string(),
        "anything. No credential was checked, nothing was".into(),
        "stored, and no session was started.".into(),
        String::new(),
        format!("Would sign in: {user}"),
        format!("Would start: {session}"),
        "Real login needs greetd/PAM, Winlogon or".into(),
        "loginwindow. See docs/LOGIN_SCREEN.md.".into(),
    ];
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            &text.fit(line, 13.5, dw - 120.0),
            r.x() + 96.0,
            r.y() + 82.0 + i as f32 * 20.0,
            13.5,
            Color::WHITE.with_alpha(205),
        );
    }
    let btn = Rect::new(r.x() + dw - 16.0 - 170.0, r.y() + 300.0 - 58.0, 170.0, 42.0);
    dialog_button(app, text, p, btn, "Back to greeter", true, "signout");
}

fn draw_power_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let dw = 560.0f32.min(w - 48.0);
    let r = opaque_dialog(p, w, h, dw, 344.0);
    let (action, confirming) = match app.power.phase {
        PowerPhase::Confirming(a) => (a, true),
        PowerPhase::PlannedNotExecuted(a) => (a, false),
        PowerPhase::Idle => return,
    };
    // Power glyph in a ring.
    let pc = Point::new(r.x() + 52.0, r.y() + 54.0);
    p.circle_border(pc, 17.0, 3.0, CRAB);
    p.line(
        Point::new(pc.x, pc.y - 23.0),
        Point::new(pc.x, pc.y - 4.0),
        4.0,
        CRAB,
    );
    let title = if confirming {
        format!("{} this computer?", action.label())
    } else {
        format!("{} planned - not executed", action.label())
    };
    text.draw_bold(p, &title, r.x() + 96.0, r.y() + 52.0, 19.0, Color::WHITE);
    let mut lines: Vec<String> = Vec::new();
    if confirming {
        if app.greetd {
            lines.push("Confirming asks logind to do this now".into());
            lines.push("(interactive=false). A refusal is".into());
            lines.push("reported, not hidden.".into());
        } else {
            lines.push("This preview will only record the plan.".into());
            lines.push("It cannot sleep, restart or shut down".into());
            lines.push("anything - there is no execution path.".into());
        }
        if let Some(warning) = app.power.warning() {
            lines.push(String::new());
            for l in text.wrap(&warning, 13.5, dw - 120.0, 3) {
                lines.push(l);
            }
        }
        lines.push(String::new());
        lines.push("Production plan:".into());
        for l in text.wrap(action.plan(), 12.5, dw - 120.0, 3) {
            lines.push(l);
        }
    } else {
        lines.push("Confirmed in the model, deliberately not".into());
        lines.push("executed. A real greeter would now hand".into());
        lines.push("off to logind / Winlogon / loginwindow.".into());
        lines.push(String::new());
        for l in text.wrap(action.plan(), 12.5, dw - 120.0, 3) {
            lines.push(l);
        }
    }
    for (i, line) in lines.iter().take(11).enumerate() {
        text.draw(
            p,
            line,
            r.x() + 96.0,
            r.y() + 82.0 + i as f32 * 20.0,
            13.5,
            Color::WHITE.with_alpha(205),
        );
    }
    let by = r.y() + 344.0 - 58.0;
    if confirming {
        let cancel = Rect::new(r.x() + dw - 16.0 - 150.0 - 12.0 - 170.0, by, 150.0, 42.0);
        dialog_button(app, text, p, cancel, "Cancel", false, "power-cancel");
        let confirm = Rect::new(r.x() + dw - 16.0 - 170.0, by, 170.0, 42.0);
        dialog_button(
            app,
            text,
            p,
            confirm,
            action.confirm_label(),
            true,
            "power-confirm",
        );
    } else {
        let ok = Rect::new(r.x() + dw - 16.0 - 150.0, by, 150.0, 42.0);
        dialog_button(app, text, p, ok, "OK", true, "power-ok");
    }
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    greetd: bool,
    real: bool,
    help: bool,
    state: SeedState,
    offset_min: Option<i32>,
    now: Option<i64>,
    prefs: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        greetd: false,
        help: false,
        real: false,
        state: SeedState::Greeter,
        offset_min: None,
        now: None,
        prefs: None,
    };
    let mut seen_state = false;
    let mut seen_demo = false;
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    // Boolean flags take no inline value; value flags refuse repeats,
    // empty values, and flag-shaped values (a following --flag is a
    // missing value, not a path/theme/state).
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn dup(seen: bool, name: &str) -> Result<(), String> {
        if seen {
            Err(format!("{name} given more than once"))
        } else {
            Ok(())
        }
    }
    // Canonical decimal only (proof17): no `+` sign, no
    // leading zeros, no negative zero -- one spelling per
    // value, whether inline (`--now=1`) or separate.
    fn canonical_number(v: &str) -> bool {
        let digits = v.strip_prefix('-').unwrap_or(v);
        !digits.is_empty()
            && digits.chars().all(|c| c.is_ascii_digit())
            && ((digits == "0" && !v.starts_with('-')) || !digits.starts_with('0'))
    }
    while let Some(arg) = it.next() {
        count += 1;
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                     name: &str,
                     neg: bool|
         -> Result<String, String> {
            let v = match &inline {
                Some(v) => v.clone(),
                None => match it.peek() {
                    Some(n)
                        if !n.starts_with('-')
                            || n.as_str() == "-"
                            || (neg
                                && n.len() > 1
                                && n[1..].chars().all(|c| c.is_ascii_digit())) =>
                    {
                        it.next().unwrap()
                    }
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
            }
            // Inline values get the same strictness as
            // separate ones (proof17): `--render=--demo`
            // is a missing value, not a flag-shaped path.
            // A lone `-` and a negative number for the
            // numeric flags stay accepted, as separate.
            if v.starts_with('-')
                && v != "-"
                && !(neg && v.len() > 1 && v[1..].chars().all(|c| c.is_ascii_digit()))
            {
                return Err(format!("{name} needs a value"));
            }
            Ok(v)
        };
        match key.as_str() {
            "--help" | "-h" => {
                flag(&inline, "--help")?;
                dup(a.help, "--help")?;
                a.help = true;
            }
            "--demo" => {
                flag(&inline, "--demo")?;
                dup(seen_demo, "--demo")?;
                seen_demo = true;
                a.demo = true;
            }
            "--greetd" => {
                flag(&inline, "--greetd")?;
                dup(a.greetd, "--greetd")?;
                a.greetd = true;
            }
            "--real" => {
                flag(&inline, "--real")?;
                dup(a.real, "--real")?;
                a.real = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(value(&mut it, "--render", false)?);
            }
            "--state" => {
                dup(seen_state, "--state")?;
                seen_state = true;
                let v = value(&mut it, "--state", false)?;
                // Documented lowercase state names only
                // (proof17): no case-folded aliases.
                a.state = match v.as_str() {
                    "greeter" => SeedState::Greeter,
                    "password" => SeedState::Password,
                    "pin" => SeedState::Pin,
                    "lockout" => SeedState::Lockout,
                    "error" => SeedState::Error,
                    "power" => SeedState::Power,
                    "signed-in" => SeedState::SignedIn,
                    _ => return Err(format!("unknown state {v:?}")),
                };
                a.demo = true;
            }
            "--offset-min" => {
                dup(a.offset_min.is_some(), "--offset-min")?;
                let v = value(&mut it, "--offset-min", true)?;
                if !canonical_number(&v) {
                    return Err(format!("--offset-min needs minutes, got {v:?}"));
                }
                let n: i32 = v
                    .parse()
                    .map_err(|_| format!("--offset-min needs minutes, got {v:?}"))?;
                if !(-720..=840).contains(&n) {
                    return Err(format!("--offset-min out of range -720..=840, got {n}"));
                }
                a.offset_min = Some(n);
            }
            "--prefs" => {
                dup(a.prefs.is_some(), "--prefs")?;
                a.prefs = Some(value(&mut it, "--prefs", false)?);
            }
            "--now" => {
                dup(a.now.is_some(), "--now")?;
                let v = value(&mut it, "--now", true)?;
                if !canonical_number(&v) {
                    return Err(format!("--now needs Unix seconds, got {v:?}"));
                }
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--now needs Unix seconds, got {v:?}"))?;
                // Bounded so civil-date conversion and seed
                // arithmetic stay in range: an i64::MAX freeze
                // time is a panic path, not a QA clock.
                if !(0..=253_402_300_799).contains(&n) {
                    return Err(format!("--now out of range 0..=253402300799, got {n}"));
                }
                a.now = Some(n);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    if a.greetd && (a.demo || a.render.is_some()) {
        return Err("--greetd cannot be combined with --demo/--state/--render".into());
    }
    if a.greetd && a.now.is_some() {
        // A frozen clock would freeze family-gate evaluation,
        // lockout timing, and power-confirm deadlines in the
        // real greeter.
        return Err("--now cannot be combined with --greetd".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Login - greeter (preview by default; --greetd logs you in)

Usage: crabby-login [--theme light|dark|glass] [--demo] [--real]
                    [--greetd]
                    [--state greeter|password|pin|error|lockout|power|signed-in]
                    [--offset-min N] [--now UNIX]
                    [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LOGIN_THEME works too)
  --demo           Frozen clock, sample users/sessions and the
                   labelled demo auth stub (accepts any entry,
                   verifies nothing; Simulate reject previews
                   lockout). Accessibility/keyboard are model-only.
  --greetd         Real greeter mode. Requires GREETD_SOCK
                   (refused honestly when absent). Relays PAM
                   prompts from greetd, answers from a wiped
                   secure buffer, starts the selected session
                   via greetd, and sends confirmed power actions
                   to logind. Cannot combine with
                   --demo/--state/--render.
  --real           Force the real /etc/passwd + XDG session
                   readout even with --demo/--render
  --state <name>   Seed a preview state (implies --demo)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else UTC)
  --now <unix>     Freeze the clock at this Unix time (QA)
  --prefs <path>   Remembered user/session/locale/keyboard/
                   accessibility file (env CRABBY_LOGIN_PREFS;
                   default: Crabby config directory; live
                   mode only, never in demo/render)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LOGIN_RENDER too)
  --help           This text

Security: without --greetd this window does not log you in,
start a session, verify any credential, or execute power
actions; typed characters are discarded (length only) and
sign-in fails closed. In live mode, accessibility toggles
launch allowlisted tools (orca, onboard/squeekboard, magnifier
via gsettings) and keyboard changes apply via setxkbmap with
read-back. See docs/LOGIN_SCREEN.md.
";

/// Refuse a render destination that would be written through a symlink:
/// the destination file itself and every existing parent component must
/// be plain (macOS canonical /tmp, /var, /etc links exempt).
fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            // A missing component must not stop the walk: a
            // symlinked ancestor above it would otherwise be
            // missed until create_dir_all had already created
            // directories inside the link target.
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    // Open with O_NOFOLLOW on Unix so a destination swapped
    // for a symlink after the check above is refused at open
    // instead of written through.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100;
        options.custom_flags(flags);
    }
    use std::io::Write;
    let mut file = options
        .open(dest)
        .map_err(|e| format!("write screenshot png: {e}"))?;
    file.write_all(png)
        .map_err(|e| format!("write screenshot png: {e}"))
}

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-login: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-login: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_LOGIN_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_LOGIN_RENDER")
            .ok()
            .filter(|v| !v.is_empty())
    });
    let demo = args.demo || render.is_some();
    if args.greetd && demo {
        eprintln!("crabby-login: --greetd cannot be combined with --demo/--render");
        std::process::exit(2);
    }
    if args.greetd
        && std::env::var_os("GREETD_SOCK")
            .map(|v| v.is_empty())
            .unwrap_or(true)
    {
        eprintln!(
            "crabby-login: --greetd requires GREETD_SOCK (set by greetd); refusing to fake a greeter"
        );
        std::process::exit(2);
    }
    let (offset_min, offset_source) = match args.offset_min {
        Some(n) => (n, OffsetSource::Explicit),
        None if demo => (-300, OffsetSource::Explicit),
        None => discover_offset_min(),
    };
    let prefs_path = if demo {
        None
    } else {
        args.prefs
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                std::env::var("CRABBY_LOGIN_PREFS")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .map(std::path::PathBuf::from)
            .or_else(default_path)
    };
    let mut app = App::new(
        kind,
        demo,
        args.greetd,
        args.real,
        offset_min,
        offset_source,
        args.now,
        args.state,
        prefs_path,
    );
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-login: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: if args.greetd {
            "Crabby Login (greetd)".into()
        } else {
            "Crabby Login (preview - does not log you in)".into()
        },
        width: 1280,
        height: 820,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-login: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    loop {
        match window.next_event(Duration::from_millis(250)) {
            Some(Event::Close) => {
                if app.greetd {
                    app.cancel_greetd("exit");
                }
                app.persist_prefs();
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
            }
            Some(Event::Text(s)) => {
                // Counted for masked dots; stored only in the
                // secure buffer in greetd mode.
                if app.controller.phase == GreeterPhase::Greeter
                    && app.power.phase == PowerPhase::Idle
                {
                    for c in s.chars().take(256) {
                        app.controller.entry_push(c);
                    }
                }
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => match key {
                PKey::Backspace => {
                    if app.power.phase == PowerPhase::Idle {
                        app.controller.entry_backspace();
                    }
                }
                PKey::Enter => {
                    if app.power.phase == PowerPhase::Idle
                        && app.controller.phase == GreeterPhase::Greeter
                    {
                        app.submit();
                    }
                }
                PKey::Escape => {
                    if app.power.phase != PowerPhase::Idle {
                        app.activate("power-cancel");
                    } else if app.greetd && app.prompt.is_some() {
                        app.cancel_greetd("Escape");
                    } else if app.controller.phase == GreeterPhase::SignedInDemo {
                        app.activate("signout");
                    } else {
                        app.controller.entry_clear();
                    }
                }
                PKey::Tab => {
                    if app.power.phase == PowerPhase::Idle {
                        let next =
                            (app.controller.selected_user + 1) % app.controller.users.len().max(1);
                        app.activate(&format!("user:{next}"));
                    }
                }
                _ => {}
            },
            _ => {}
        }
        let scale = window.scale_factor();
        let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
        let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
        draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
        window.present(fb.pixels(), pw, ph);
        if app.should_exit {
            // greetd started the session; the greeter exits.
            app.persist_prefs();
            break;
        }
    }
}

#[cfg(test)]
mod args_tests {
    use super::{check_render_destination, parse_args};
    fn p(v: &[&str]) -> Result<super::Args, String> {
        parse_args(v.iter().map(|s| s.to_string()).collect())
    }
    #[test]
    fn strict_args() {
        assert!(p(&[]).is_ok());
        assert!(p(&["--demo", "--theme", "dark", "--render", "x.png"]).is_ok());
        assert!(p(&["--state", "password"]).is_ok());
        assert!(p(&["--offset-min", "-300", "--now", "0"]).is_ok());
        for bad in [
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--render", "a.png", "--render", "b.png"],
            vec!["--demo", "--demo"],
            vec!["--state", "greeter", "--state", "password"],
            vec!["--help", "--demo"],
            vec!["--demo=x"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--theme="],
            vec!["--offset-min", "9999"],
            vec!["--now", "-1"],
            vec!["--now", "253402300800"],
            vec!["--now", "9223372036854775807"],
            vec!["--state", "greeter", "--demo", "--demo"],
            vec!["--bogus"],
            vec!["--prefs", "a", "--prefs", "b"],
            vec!["--prefs", "--demo"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        assert!(p(&["--prefs", "x.txt"]).is_ok());
        assert!(p(&["--greetd"]).is_ok());
        for bad in [
            vec!["--greetd", "--demo"],
            vec!["--greetd", "--render", "x.png"],
            vec!["--greetd", "--greetd"],
            vec!["--greetd=x"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn symlinked_render_destination_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-login-render-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(check_render_destination(&base.join("link.png")).is_err());
            assert!(check_render_destination(&base.join("linkdir/new.png")).is_err());
            // A not-yet-created subdirectory must not stop the
            // ancestor walk before the symlinked component.
            assert!(
                check_render_destination(&base.join("linkdir/newsub/new.png")).is_err(),
                "symlinked ancestor above a missing directory still refuses"
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(check_render_destination(&base.join("real/new.png")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn power_confirmation_expires_in_the_binary() {
        use super::{App, SeedState};
        use crabby_login::model::PowerPhase;
        use crabby_login::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        );
        app.activate("power:shutdown");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        assert!(
            app.power.confirm_deadline_unix.is_some(),
            "binary must set the confirmation deadline"
        );
        // Simulate the dialog sitting past its deadline.
        app.power.confirm_deadline_unix = Some(app.time.now_unix() - 1);
        app.activate("power-confirm");
        assert_eq!(
            app.power.phase,
            PowerPhase::Idle,
            "stale dialog plans nothing"
        );
        assert!(app.status.contains("expired"), "{}", app.status);
    }

    #[test]
    fn pin_pad_cannot_enter_after_demo_sign_in() {
        use super::{App, SeedState};
        use crabby_login::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::SignedIn,
            None,
        );
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn family_gate_non_utf8_path_fails_closed_not_open() {
        use std::os::unix::ffi::OsStringExt;
        // A configured but non-UTF-8 (and nonexistent) gate
        // path must be a load error that fails closed, never
        // silently "no gate".
        let path = std::ffi::OsString::from_vec(b"/nonexistent/gate-\xff".to_vec());
        let (gate, error) = super::family_gate_from_path(Some(path));
        assert!(gate.is_none());
        assert!(error.is_some(), "configured gate must not vanish");
        let (gate, error) = super::family_gate_from_path(None);
        assert!(gate.is_none() && error.is_none());
        let (gate, error) = super::family_gate_from_path(Some(std::ffi::OsString::new()));
        assert!(gate.is_none() && error.is_none());
    }

    #[test]
    fn prefs_load_apply_save_live_only() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_login::persist::GreeterPrefs;
        use crabby_login::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-prefs-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("login-prefs.txt");
        let mut prefs = GreeterPrefs::default();
        prefs.last_user = Some("ghost-user".into());
        prefs.last_session = Some("no-such-session".into());
        prefs.locale_code = Some("es_ES.UTF-8".into());
        prefs.accessibility.large_text = true;
        prefs.save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        assert_eq!(app.controller.selected_user, 0);
        assert_eq!(app.locale.locale().code, "es_ES.UTF-8");
        assert!(app.a11y.large_text);
        assert!(app.status.contains("remembered user"), "{}", app.status);
        app.activate("a11y-contrast");
        let saved = GreeterPrefs::load_from(&path);
        assert!(saved.accessibility.high_contrast);
        assert_eq!(
            saved.last_user,
            app.controller.current_user().map(|u| u.username.clone())
        );
        let demo_app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            Some(path.clone()),
        );
        assert!(demo_app.prefs_path.is_none());
        assert!(!demo_app.a11y.large_text);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

#[cfg(test)]
mod utf8_args_tests {
    use super::utf8_args;
    use std::ffi::OsString;

    #[test]
    fn valid_utf8_args_pass_through() {
        let got = utf8_args([OsString::from("--help"), OsString::from("x")].into_iter()).unwrap();
        assert_eq!(got, vec!["--help".to_string(), "x".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(utf8_args([OsString::from("ok"), bad].into_iter()).is_err());
    }
}

#[cfg(test)]
mod proof5_args_tests {
    use super::parse_args;
    #[test]
    fn proof5_greetd_refuses_frozen_clock() {
        let args = vec![
            "--greetd".to_string(),
            "--now".to_string(),
            "1000".to_string(),
        ];
        assert!(
            parse_args(args).is_err(),
            "frozen clock in real greeter mode"
        );
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::{App, SeedState};
    use crabby_login::model::PowerPhase;
    use crabby_login::time::OffsetSource;

    #[test]
    fn proof6_power_dialog_is_modal_for_activate() {
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Greeter,
            None,
        );
        let user0 = app.controller.selected_user;
        let session0 = app.controller.selected_session;
        app.activate("power:shutdown");
        assert!(matches!(app.power.phase, PowerPhase::Confirming(_)));
        for id in [
            "user:1",
            "session:1",
            "signin",
            "kb-next",
            "power:sleep",
            "a11y-large",
            "locale-next",
        ] {
            app.activate(id);
        }
        assert_eq!(
            app.controller.selected_user, user0,
            "user switched under dialog"
        );
        assert_eq!(app.controller.selected_session, session0);
        assert!(
            matches!(app.power.phase, PowerPhase::Confirming(a) if format!("{a:?}").contains("ShutDown")),
            "pending action replaced: {:?}",
            app.power.phase
        );
        // Cancel still works, then normal activation resumes.
        app.activate("power-cancel");
        assert_eq!(app.power.phase, PowerPhase::Idle);
    }
}

#[cfg(test)]
mod proof15_tests {
    #[test]
    fn proof15_modal_blocked_or_invalid_activate_does_not_rewrite_prefs() {
        // Mirror lock proof5: an activation that changes
        // nothing (blocked by the modal power dialog, or an
        // invalid/out-of-range id) must not rewrite the
        // prefs file with stale in-memory choices.
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_login::persist::GreeterPrefs;
        use crabby_login::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof15-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("login-prefs.txt");
        GreeterPrefs::default().save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        // External change after startup.
        let mut external = GreeterPrefs::default();
        external.last_user = Some("external-user".into());
        external.save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        // Modal-blocked prefs-relevant ids.
        app.activate("power:shutdown");
        for id in ["user:1", "session:1", "a11y-large", "locale-next"] {
            app.activate(id);
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "modal-blocked activate rewrote prefs"
        );
        app.activate("power-cancel");
        // Invalid / out-of-range prefs-relevant ids.
        for id in ["user:999", "session:999", "a11y-bogus", "locale-bogus"] {
            app.activate(id);
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "invalid activate {id} rewrote prefs"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof17_tests {
    fn p(v: &[&str]) -> Result<super::Args, String> {
        super::parse_args(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn proof17_args_refuse_inline_flag_values_and_noncanonical_numbers() {
        // Canonical forms stay accepted.
        for good in [
            vec!["--render=x.png"],
            vec!["--offset-min=60"],
            vec!["--offset-min=-60"],
            vec!["--offset-min=0"],
            vec!["--now=1"],
            vec!["--state=greeter"],
        ] {
            assert!(p(&good).is_ok(), "canonical {good:?} refused");
        }
        // Inline values get the same strictness as separate
        // ones: a flag-shaped render path is a missing
        // value, numbers are canonical decimal (no sign
        // padding, leading zeros or negative zero), and
        // state names are the documented lowercase forms.
        let mut accepted = Vec::new();
        for bad in [
            vec!["--render=--demo"],
            vec!["--offset-min=+60"],
            vec!["--offset-min=060"],
            vec!["--offset-min=-0"],
            vec!["--now=0001"],
            vec!["--state=GREETER"],
        ] {
            if p(&bad).is_ok() {
                accepted.push(bad);
            }
        }
        assert!(
            accepted.is_empty(),
            "non-canonical args accepted: {accepted:?}"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::{App, SeedState, DEMO_NOW_UNIX};
    use crabby_login::persist::GreeterPrefs;
    use crabby_login::time::OffsetSource;

    fn app_with_prefs(tag: &str, prefs: GreeterPrefs) -> (App, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("crabby-login-proof18-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("login-prefs.txt");
        prefs.save_to(&path).unwrap();
        let app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Greeter,
            Some(path.clone()),
        );
        (app, path)
    }

    #[test]
    fn proof18_remembered_a11y_not_shown_on_unless_applied() {
        let mut prefs = GreeterPrefs::default();
        prefs.accessibility.screen_reader = true;
        prefs.keyboard_code = Some("de".into());
        let (app, _path) = app_with_prefs("startup", prefs);
        assert!(
            !app.a11y.screen_reader || app.status.contains("launched"),
            "remembered screen reader shown on but never launched: {}",
            app.status
        );
        assert!(
            app.locale.keyboard().code != "de" || app.status.contains("applied"),
            "remembered keyboard shown but never applied: {}",
            app.status
        );
    }

    #[test]
    fn proof18_keyboard_cycle_failed_apply_rolls_back_unpersisted() {
        let (mut app, path) = app_with_prefs("kb", GreeterPrefs::default());
        let before_code = app.locale.keyboard().code;
        let before_file = std::fs::read(&path).unwrap();
        app.activate("kb-next");
        if app.status.contains("not applied") {
            assert_eq!(
                app.locale.keyboard().code,
                before_code,
                "failed layout kept in UI: {}",
                app.status
            );
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before_file,
                "failed layout persisted"
            );
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    #[test]
    fn proof23_offset_below_minus_twelve_hours_refused() {
        let p = |v: &[&str]| super::parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-800"]).is_err());
        assert!(p(&["--offset-min", "-720"]).is_ok());
        assert!(p(&["--offset-min", "840"]).is_ok());
    }
}
