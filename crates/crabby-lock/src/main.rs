//! Crabby Lock — lock-screen preview on the Crabby UI engine
//! (own platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//!   crabby-lock [--theme light|dark|glass] [--demo]
//!               [--auth=unix-chkpwd]
//!               [--state locked|pin|password|error|lockout|unlocked]
//!               [--offset-min N] [--now UNIX]
//!   crabby-lock --render out.png   (headless screenshot, demo)
//! Env equivalents: CRABBY_LOCK_THEME / CRABBY_LOCK_RENDER.
//!
//! SECURITY: this window does not lock the session or grab
//! input. Live mode (the default) shows real feeds — `/etc/passwd`
//! users, sysfs battery, /proc network, Crabby Shell notification
//! history, MPRIS media — each labelled with its source; sample
//! data appears only in `--demo`/`--render`, labelled as sample.
//! Without `--auth`, the authenticator is the unavailable-backend
//! stub and unlock fails closed; typed characters are discarded
//! and only entry length is tracked. With the explicit
//! `--auth=unix-chkpwd` opt-in, typed characters enter a capped
//! secure buffer (wiped on clear/switch/submit) and are verified
//! for the current user only via `/usr/sbin/unix_chkpwd`. The
//! "Request system lock" action asks logind to lock; the system
//! owns the real lock surface. See docs/LOCK_SCREEN.md.

use crabby_suite_ui::chrome;

use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_lock::encode_png_argb;
use crabby_lock::live::{
    discover_users, mpris_control, mpris_refresh, mpris_set_volume, read_battery, read_network,
    read_notifications, request_system_lock, session_bus, Connection, UnixChkpwdAuthenticator,
};
use crabby_lock::model::{
    caps_lock_hint, format_media_time, load_family_gate, preview_notification, relative_age,
    shake_offset_ms, AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus,
    CredentialKind, DemoAuthenticator, EntryFeedback, FamilyGate, LockController, LockNotification,
    LockPhase, MediaSession, NetworkKind, NetworkStatus, NotificationPrivacy, PlaybackState,
    SubmitResult, UnavailableAuthenticator, UserAccount,
};
use crabby_lock::persist::{default_path, LockPrefs};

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
                "crabby-lock: warning: family gate file {path:?} failed to load: {e}; \
                 failing closed"
            );
            (None, Some(e.to_string()))
        }
    }
}
use crabby_lock::time::{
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
            base_unix: crabby_lock::now_unix(),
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
    Locked,
    Pin,
    Password,
    Lockout,
    Error,
    Unlocked,
}

struct App {
    kind: ThemeKind,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    /// Opt-in `--auth=unix-chkpwd` real verification (live only).
    auth_chkpwd: bool,
    current_user: Option<String>,
    users_source: String,
    notifications_source: String,
    media_source: String,
    battery_source: String,
    network_source: String,
    time: TimeSource,
    offset_min: i32,
    offset_source: OffsetSource,
    hour12: bool,
    controller: LockController,
    notifications: Vec<LockNotification>,
    media: Option<MediaSession>,
    mpris_bus: Option<String>,
    dbus: Option<Connection>,
    last_feed_refresh: Instant,
    last_media_refresh: Instant,
    battery: BatteryStatus,
    network: NetworkStatus,
    policy: AutoLockPolicy,
    a11y: AccessibilitySettings,
    reject_demo: bool,
    last_media_tick: i64,
    caps_lock: bool,
    shake_started: Option<Instant>,
    /// Auto-lock policy/accessibility prefs file (live mode
    /// only; demo/render never load or save it).
    prefs_path: Option<std::path::PathBuf>,
    prefs_dirty: bool,
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        auth_chkpwd: bool,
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
        // Demo/render: labelled sample data. Live: real feeds,
        // honest empty states when a source is absent.
        let sample_user = |id: &str, name: &str, hint: &str, signed: bool| {
            let mut u = UserAccount::new(id, name, hint, signed);
            u.sample = true;
            u
        };
        let (
            users,
            users_source,
            current_user,
            notifications,
            notifications_source,
            media,
            media_source,
            battery,
            battery_source,
            network,
            network_source,
        ) = if demo {
            (
                vec![
                    sample_user(
                        "roshan",
                        "Roshan Kumar Singh",
                        "Signed in · 3 apps running",
                        true,
                    ),
                    sample_user("guest", "Guest", "Not signed in", false),
                    sample_user("family", "Family", "Signed in · paused", true),
                ],
                "Sample users (demo)".to_string(),
                None,
                vec![
                    LockNotification {
                        id: 1,
                        app: "Mail".into(),
                        title: "Design review moved to Thursday".into(),
                        body: "The review now starts at 10:30 in room 4.".into(),
                        at_unix: now - 12 * 60,
                        sensitive: false,
                    },
                    LockNotification {
                        id: 2,
                        app: "Messages".into(),
                        title: "Alex".into(),
                        body: "Running 10 minutes late, start without me.".into(),
                        at_unix: now - 47 * 60,
                        sensitive: false,
                    },
                    LockNotification {
                        id: 3,
                        app: "Calendar".into(),
                        title: "Dentist appointment tomorrow".into(),
                        body: "9:00 AM, bring your insurance card.".into(),
                        at_unix: now - 3 * 3600,
                        sensitive: false,
                    },
                ],
                "Sample notifications (demo)".to_string(),
                Some(MediaSession {
                    title: "Midnight City Lights".into(),
                    artist: "The Paper Cranes".into(),
                    album: "Northbound".into(),
                    state: PlaybackState::Playing,
                    position_secs: 84,
                    duration_secs: 214,
                    volume: Some(60),
                    can_next: true,
                    can_previous: true,
                    can_play_pause: true,
                    can_control: true,
                }),
                "Sample media (demo)".to_string(),
                BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
                "Sample battery (demo)".to_string(),
                NetworkStatus {
                    kind: NetworkKind::Wifi,
                    ssid: Some("HomeNet".into()),
                    signal_bars: 3,
                    vpn_active: true,
                },
                "Sample network (demo)".to_string(),
            )
        } else {
            let (users, users_source, current_user) = discover_users();
            let (notifications, notifications_source) = read_notifications();
            let (battery, battery_source) = read_battery();
            let (network, network_source) = read_network();
            (
                users,
                users_source,
                current_user,
                notifications,
                notifications_source,
                None,
                "MPRIS: checking session bus".to_string(),
                battery,
                battery_source,
                network,
                network_source,
            )
        };
        let mut controller = LockController::new(
            users,
            if auth_chkpwd && !demo {
                CredentialKind::Password
            } else {
                CredentialKind::Pin
            },
        );
        if auth_chkpwd && !demo {
            controller.enable_secure_entry();
        }
        let status = if demo {
            "Demo auth stub: any entry is accepted. This does not lock your session.".into()
        } else if auth_chkpwd {
            match &current_user {
                Some(user) => format!(
                    "unix_chkpwd auth for current user {user} only. This window did not lock your session."
                ),
                None => "unix_chkpwd auth requested but the current user is unknown; unlock fails closed.".into(),
            }
        } else if controller.users.is_empty() {
            "Live feeds: no login users found in /etc/passwd. No auth backend; unlock fails closed."
                .into()
        } else {
            "Live feeds. No auth backend wired; unlock fails closed (see --auth=unix-chkpwd)."
                .into()
        };
        let mut app = Self {
            kind,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            demo,
            auth_chkpwd: auth_chkpwd && !demo,
            current_user,
            users_source,
            notifications_source,
            media_source,
            battery_source,
            network_source,
            time,
            offset_min,
            offset_source,
            hour12: true,
            controller,
            notifications,
            media,
            mpris_bus: None,
            dbus: None,
            last_feed_refresh: Instant::now(),
            last_media_refresh: Instant::now(),
            battery,
            network,
            policy: {
                // Enforce the shell lock policy file (Settings):
                // idle/lock-on-sleep/preview/media come from the
                // same file shell.lock_policy_* writes; missing
                // or forged file = restrictive defaults. A
                // present policy file is re-applied after
                // apply_prefs() below so local prefs cannot
                // weaken it.
                let enforced = crabby_auth::lock_policy::load_enforced();
                AutoLockPolicy {
                    idle_minutes: if enforced.idle_timeout_secs == 0 {
                        None
                    } else {
                        Some(((enforced.idle_timeout_secs + 59) / 60) as u32)
                    },
                    lock_on_suspend: enforced.lock_on_sleep,
                    privacy: enforced.preview_mode.notification_privacy(),
                    show_media_controls: enforced.media_controls_on_lock,
                    ..AutoLockPolicy::default()
                }
            },
            a11y: AccessibilitySettings::default(),
            reject_demo: false,
            last_media_tick: now,
            caps_lock: false,
            shake_started: None,
            prefs_path: if demo { None } else { prefs_path },
            prefs_dirty: false,
        };
        if !app.demo {
            app.refresh_media();
        }
        app.apply_prefs();
        let (family_gate, family_gate_error) = family_gate_from_env();
        match family_gate_error {
            Some(error) => app
                .controller
                .set_family_gate_load_error(Some(error), offset_min),
            None => app.controller.set_family_gate(family_gate, offset_min),
        }
        // Lockout backoff from the enforced policy file. When a
        // Settings policy file is actually present it also wins
        // over the local prefs apply_prefs() just loaded for the
        // enforced fields (idle/lock-on-sleep/preview/media);
        // prefs still supply accessibility and the remaining
        // policy fields. No policy file = prefs/defaults stand.
        let enforced = crabby_auth::lock_policy::load_enforced();
        if enforced.from_file {
            app.policy.idle_minutes = if enforced.idle_timeout_secs == 0 {
                None
            } else {
                Some(((enforced.idle_timeout_secs + 59) / 60) as u32)
            };
            app.policy.lock_on_suspend = enforced.lock_on_sleep;
            app.policy.privacy = enforced.preview_mode.notification_privacy();
            app.policy.show_media_controls = enforced.media_controls_on_lock;
        }
        app.controller.policy = enforced.lockout_policy();
        if let Some(reason) = app.controller.family_blocked_reason(now) {
            app.status = format!("Family limits: {reason}");
            app.controller.announcement =
                format!("{reason} This window does not lock your session.");
        }
        app.seed(seed, now);
        app
    }

    /// Load persisted auto-lock policy + accessibility.
    /// Deserialize is fail-safe (corrupt values keep safe
    /// defaults, never weaken locking); auth behaviour is
    /// unchanged.
    fn apply_prefs(&mut self) {
        let Some(path) = &self.prefs_path else {
            return;
        };
        let prefs = LockPrefs::load_from(path);
        self.policy = prefs.policy;
        self.a11y = prefs.accessibility;
    }

    fn persist_prefs(&mut self) {
        if self.demo || !self.prefs_dirty {
            return;
        }
        let Some(path) = self.prefs_path.clone() else {
            return;
        };
        let prefs = LockPrefs {
            policy: self.policy.clone(),
            accessibility: self.a11y,
        };
        match prefs.save_to(&path) {
            Ok(()) => self.prefs_dirty = false,
            Err(e) => {
                self.status = format!("Could not save lock preferences: {e}");
            }
        }
    }

    fn seed(&mut self, seed: SeedState, now: i64) {
        match seed {
            SeedState::Locked => {}
            SeedState::Pin => {
                for c in "1234".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "PIN entered. Press Unlock, or Backspace to correct.".into();
            }
            SeedState::Password => {
                self.controller.entry.set_kind(CredentialKind::Password);
                for c in "password".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.announcement =
                    "Password entered. Press Unlock, or Backspace to correct.".into();
            }
            SeedState::Lockout => {
                self.reject_demo = true;
                let mut auth =
                    DemoAuthenticator::new(true, "Demo stub: accepts any entry, verifies nothing");
                for i in 0..4 {
                    for c in "1234".chars() {
                        self.controller.entry.push(c);
                    }
                    self.controller.submit(&mut auth, now - 4 + i);
                }
                // 4th failure at now-1: 5 s lockout, 4 s remaining.
                self.status =
                    "Demo lockout preview: entry is throttled after repeated failures.".into();
            }
            SeedState::Error => {
                self.reject_demo = true;
                let mut auth =
                    DemoAuthenticator::new(true, "Demo stub: accepts any entry, verifies nothing");
                for c in "1234".chars() {
                    self.controller.entry.push(c);
                }
                self.controller.submit(&mut auth, now);
                self.caps_lock = true;
                self.shake_started = Some(Instant::now() - Duration::from_millis(30));
                self.status = "Incorrect PIN (demo). Nothing was verified; try again.".into();
            }
            SeedState::Unlocked => {
                for c in "1234".chars() {
                    self.controller.entry.push(c);
                }
                let mut auth =
                    DemoAuthenticator::new(false, "Demo stub: accepts any entry, verifies nothing");
                self.controller.submit(&mut auth, now);
            }
        }
    }

    fn tick(&mut self) {
        let now = self.time.now_unix();
        if now > self.last_media_tick {
            if let Some(media) = &mut self.media {
                media.tick(now - self.last_media_tick);
            }
            self.last_media_tick = now;
        }
        if !self.demo {
            if self.last_media_refresh.elapsed() >= Duration::from_secs(2) {
                self.refresh_media();
            }
            if self.last_feed_refresh.elapsed() >= Duration::from_secs(5) {
                self.refresh_feeds();
            }
        }
    }

    /// Re-read the file-based live feeds, preserving the selected
    /// user by id. Demo data is never refreshed from the OS.
    fn refresh_feeds(&mut self) {
        self.last_feed_refresh = Instant::now();
        let (users, users_source, current_user) = discover_users();
        self.users_source = users_source;
        self.current_user = current_user;
        // Always reconcile full rows; if the selected
        // identity vanished, the controller clears the
        // typed secret and relocks instead of transferring
        // them to whoever is now first.
        self.controller.reconcile_users(users);
        let (notifications, source) = read_notifications();
        self.notifications = notifications;
        self.notifications_source = source;
        let (battery, source) = read_battery();
        self.battery = battery;
        self.battery_source = source;
        let (network, source) = read_network();
        self.network = network;
        self.network_source = source;
    }

    /// Re-read the MPRIS player on the session bus. Absence is an
    /// honest empty state, not sample media.
    fn refresh_media(&mut self) {
        self.last_media_refresh = Instant::now();
        if self.dbus.is_none() {
            match session_bus() {
                Ok(conn) => self.dbus = Some(conn),
                Err(e) => {
                    self.media = None;
                    self.mpris_bus = None;
                    self.media_source = format!("MPRIS unavailable: {e}");
                    return;
                }
            }
        }
        let conn = self.dbus.as_mut().expect("just connected");
        match mpris_refresh(conn) {
            Ok(Some(player)) => {
                self.media_source = format!(
                    "MPRIS: {}",
                    player
                        .bus_name
                        .strip_prefix("org.mpris.MediaPlayer2.")
                        .unwrap_or(&player.bus_name)
                );
                self.mpris_bus = Some(player.bus_name);
                self.media = Some(player.session);
            }
            Ok(None) => {
                self.media = None;
                self.mpris_bus = None;
                self.media_source = "MPRIS: no media player on the session bus".into();
            }
            Err(e) => {
                self.dbus = None;
                self.media = None;
                self.mpris_bus = None;
                self.media_source = format!("MPRIS unavailable: {e}");
            }
        }
    }

    fn media_control(&mut self, method: &str) {
        if self.demo {
            if let Some(media) = &mut self.media {
                match method {
                    "PlayPause" => media.toggle(),
                    "Next" => {
                        media.next();
                    }
                    "Previous" => {
                        media.previous();
                    }
                    _ => {}
                }
            }
            return;
        }
        let Some(session) = self.media.clone() else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        let (Some(conn), Some(bus)) = (&mut self.dbus, self.mpris_bus.clone()) else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        match mpris_control(conn, &bus, &session, method) {
            Ok(()) => {
                self.status = format!("Sent {method} to the MPRIS player.");
                self.refresh_media();
            }
            Err(e) => self.status = format!("MPRIS {method} failed: {e}"),
        }
    }

    fn media_volume(&mut self, delta: i32) {
        let Some(current) = self.media.as_ref().and_then(|m| m.volume) else {
            self.status = "This player does not report a volume.".into();
            return;
        };
        let next = (current as i32 + delta).clamp(0, 100) as u8;
        if self.demo {
            if let Some(media) = &mut self.media {
                media.set_volume(next as i32);
            }
            return;
        }
        let Some(session) = self.media.clone() else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        let (Some(conn), Some(bus)) = (&mut self.dbus, self.mpris_bus.clone()) else {
            self.status = "No MPRIS player to control.".into();
            return;
        };
        match mpris_set_volume(conn, &bus, &session, next) {
            Ok(()) => {
                self.status = format!("MPRIS volume set to {next}%.");
                self.refresh_media();
            }
            Err(e) => self.status = format!("MPRIS volume failed: {e}"),
        }
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn submit(&mut self) {
        let now = self.time.now_unix();
        let result = if self.demo {
            let mut auth = DemoAuthenticator::new(
                self.reject_demo,
                "Demo stub: accepts any entry, verifies nothing",
            );
            self.controller.submit(&mut auth, now)
        } else if self.auth_chkpwd {
            // unix_chkpwd can only verify the invoking user.
            let selected = self.controller.current_user().map(|u| u.id.clone());
            match (&self.current_user, &selected) {
                (Some(current), Some(selected)) if current == selected => {
                    let mut auth = UnixChkpwdAuthenticator::new(current.clone());
                    self.controller.submit_secure(&mut auth, now)
                }
                _ => {
                    self.controller.entry_clear();
                    self.status = format!(
                        "Refused: unix_chkpwd can only verify the current user ({}), not {}. Entry wiped.",
                        self.current_user.as_deref().unwrap_or("unknown"),
                        selected.as_deref().unwrap_or("none selected")
                    );
                    return;
                }
            }
        } else {
            let mut auth = UnavailableAuthenticator::new("No authentication backend wired (stub)");
            self.controller.submit(&mut auth, now)
        };
        if matches!(result, SubmitResult::Rejected { .. }) {
            self.shake_started = Some(Instant::now());
        }
        self.status = match result {
            SubmitResult::AcceptedDemo => {
                "Demo unlock accepted. Nothing was verified and no session was locked.".into()
            }
            SubmitResult::Accepted => {
                "Verified by unix_chkpwd for the current user. This window did not lock your session.".into()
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
                if self.auth_chkpwd {
                    "Unlock unavailable: unix_chkpwd helper missing or failed; failing closed.".into()
                } else {
                    "Unlock unavailable: no authentication backend is wired up (stub).".into()
                }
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
            SubmitResult::AlreadyUnlockedDemo => {
                "Already unlocked. This window does not lock your session.".into()
            }
            SubmitResult::FamilyBlocked { reason } => {
                format!("Family limits: {reason}")
            }
        };
    }

    fn activate(&mut self, id: &str) {
        // Persist only when the click actually changed the
        // persisted state. A refused policy click while
        // locked (or an unknown a11y id) changes nothing, and
        // rewriting the prefs file then would clobber an
        // external change with stale in-memory state.
        let before = (self.policy, self.a11y);
        self.activate_inner(id);
        if (self.policy, self.a11y) != before {
            self.prefs_dirty = true;
            self.persist_prefs();
        }
    }

    fn activate_inner(&mut self, id: &str) {
        // Policy controls are settings, not lock-screen
        // actions: an unauthenticated person at a live locked
        // screen must not weaken privacy/idle/suspend policy
        // (and persist it). Demo and post-unlock may.
        let policy_id = matches!(
            id,
            "privacy-cycle"
                | "idle-prev"
                | "idle-next"
                | "toggle-suspend"
                | "toggle-lid"
                | "grace-cycle"
                | "toggle-media"
                | "toggle-switching"
        );
        if policy_id && !self.demo && self.controller.phase == LockPhase::Locked {
            self.status = "Lock settings cannot be changed while locked.".into();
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
            // demo unlock (or while not locked).
            if self.controller.phase != LockPhase::Locked {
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
                if self.policy.allow_user_switching && self.controller.select_user(i) {
                    self.status = format!(
                        "Switched to {}. Entry cleared; lockout counters are per user.",
                        self.controller
                            .current_user()
                            .map(|u| u.display_name.as_str())
                            .unwrap_or("")
                    );
                }
            }
            return;
        }
        match id {
            "unlock" => self.submit(),
            "relock" => {
                self.controller.relock();
                self.status = if self.demo {
                    "Locked preview. Demo stub only; no session was locked.".into()
                } else {
                    "Locked. This window does not lock your session.".into()
                };
            }
            "lock-request" => {
                if self.demo {
                    self.status =
                        "Demo: logind lock request not sent. Run live to request a system lock."
                            .into();
                } else {
                    self.status = match request_system_lock() {
                        Ok(msg) => msg,
                        Err(e) => e,
                    };
                }
            }
            "kind-toggle" => {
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
            "privacy-cycle" => {
                self.policy.privacy = self.policy.privacy.next();
                self.status = format!("Notifications: {}.", self.policy.privacy.label());
            }
            "media-prev" => self.media_control("Previous"),
            "media-play" => self.media_control("PlayPause"),
            "media-next" => self.media_control("Next"),
            "vol-down" => self.media_volume(-10),
            "vol-up" => self.media_volume(10),
            "idle-prev" => self.policy.cycle_idle(false),
            "idle-next" => self.policy.cycle_idle(true),
            "toggle-suspend" => self.policy.lock_on_suspend = !self.policy.lock_on_suspend,
            "toggle-lid" => self.policy.lock_on_lid_close = !self.policy.lock_on_lid_close,
            "grace-cycle" => self.policy.cycle_grace(),
            "toggle-media" => self.policy.show_media_controls = !self.policy.show_media_controls,
            "toggle-switching" => {
                self.policy.allow_user_switching = !self.policy.allow_user_switching
            }
            "a11y-large" => self.a11y.large_text = !self.a11y.large_text,
            "a11y-contrast" => self.a11y.high_contrast = !self.a11y.high_contrast,
            "a11y-motion" => self.a11y.reduce_motion = !self.a11y.reduce_motion,
            "a11y-announce" => self.a11y.announcements = !self.a11y.announcements,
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
    // Fine dot field in the top corners (wallpaper texture),
    // clear of the clock and of the switch-user row below.
    for row in 0..5 {
        for col in 0..7 {
            let dx = x + 24.0 + col as f32 * 16.0;
            let dy = y + 56.0 + row as f32 * 16.0;
            p.circle(Point::new(dx, dy), 1.6, pal.ink.with_alpha(26));
            p.circle(
                Point::new(x + w - 24.0 - col as f32 * 16.0, dy),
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
    let chip = Rect::new(field.right() - 68.0, field.y() + 11.0, 56.0, 26.0);
    if caps_on {
        p.rounded_rect(chip, 8.0, pal.warn.with_alpha(46));
        p.border(chip, 8.0, 1.4, pal.warn);
        text.draw_center(
            p,
            "CAPS",
            chip.x() + 28.0,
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
            chip.x() + 28.0,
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
        "Crabby Lock",
        if app.demo {
            "Lock screen demo - sample data, not a secure session lock"
        } else if app.auth_chkpwd {
            "Live feeds - unix_chkpwd auth, not a secure session lock"
        } else {
            "Live feeds - not a secure session lock"
        },
        app.kind,
        &pal,
        &mut app.hits,
    );
    let cy = chrome::title_h() + 12.0;
    let ch = h - chrome::status_h() - cy - 12.0;
    let left_w = 540.0f32.min(w * 0.44);
    draw_lock_panel(app, text, &mut p, 20.0, cy, left_w, ch, &pal, glass);
    let rx = 20.0 + left_w + 16.0;
    let rw = w - rx - 20.0;
    draw_side_cards(app, text, &mut p, rx, cy, rw, ch, &pal, glass);
    if app.controller.phase != LockPhase::Locked {
        draw_unlocked_dialog(app, text, &mut p, w, h, &pal);
    }
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        if app.demo {
            "Demo: sample data, does not lock your session"
        } else {
            "Does not lock your session (logind request available)"
        },
        app.kind,
        &pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_lock_panel(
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
    // Preview chip, top-left.
    let chip_label = if app.demo {
        "DEMO AUTH STUB"
    } else if app.auth_chkpwd {
        "UNIX_CHKPWD AUTH"
    } else {
        "LIVE FEEDS"
    };
    let cw = text.width(chip_label, 11.5) + 24.0;
    let chip = Rect::new(x + 18.0, y + 14.0, cw, 24.0);
    p.rounded_rect(chip, 11.0, CRAB.with_alpha(36));
    p.border(chip, 11.0, 1.0, CRAB.with_alpha(150));
    text.draw_center(
        p,
        chip_label,
        chip.x() + cw / 2.0,
        y + 30.0,
        11.5,
        CRAB,
        true,
    );
    // 12/24h toggle, top-right.
    let toggle = Rect::new(x + w - 18.0 - 94.0, y + 12.0, 94.0, 28.0);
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

    // Clock and date.
    let now = app.time.now_unix();
    let local = civil_from_unix(now, app.offset_min);
    text.draw_center(
        p,
        &format_time(&local, app.hour12, false),
        cx,
        y + 82.0,
        58.0 * ts,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &format_date_long(&local),
        cx,
        y + 110.0,
        16.0 * ts,
        pal.muted,
        false,
    );
    text.draw_center(
        p,
        &format!("Local time ({})", app.offset_source.label()),
        cx,
        y + 128.0,
        11.5,
        pal.faint,
        false,
    );

    // Avatar, name, hint.
    let user = app.controller.current_user().cloned();
    if let Some(user) = &user {
        let center = Point::new(cx, y + 172.0);
        p.circle(center, 42.0, CRAB.with_alpha(36));
        p.circle(center, 36.0, CRAB);
        p.circle_border(center, 36.0, 2.0, Color::WHITE.with_alpha(200));
        p.circle_border(center, 42.0, 1.2, CRAB.with_alpha(120));
        text.draw_center(p, &user.initials(), cx, y + 182.0, 23.0, Color::WHITE, true);
        text.draw_center(
            p,
            &user.display_name,
            cx,
            y + 226.0,
            21.0 * ts,
            pal.ink,
            true,
        );
        text.draw_center(p, &user.session_hint, cx, y + 246.0, 12.5, pal.muted, false);
    }

    // Credential field (opaque in every theme), danger-red
    // border + brief shake after a rejected entry.
    let feedback = app.controller.feedback(now);
    let shake = app
        .shake_started
        .map(|t| shake_offset_ms(t.elapsed().as_millis() as u64, app.a11y.reduce_motion))
        .unwrap_or(0.0);
    let field = Rect::new(cx - 180.0 + shake, y + 258.0, 360.0, 48.0);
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
    // Lock mark: shackle + body.
    let lx = field.x() + 26.0;
    let ly = field.y() + 24.0;
    p.circle_border(Point::new(lx, ly - 5.0), 7.0, 2.4, pal.muted);
    p.rounded_rect(Rect::new(lx - 9.0, ly - 5.0, 18.0, 15.0), 3.0, pal.muted);
    p.circle(Point::new(lx, ly + 2.0), 2.6, pal.paper);
    let entry = &app.controller.entry;
    if entry.is_empty() {
        text.draw_center(
            p,
            &format!("Enter {}", entry.kind.label()),
            cx + 14.0,
            field.y() + 31.0,
            16.0,
            pal.faint,
            false,
        );
    } else {
        // Masked dots are drawn shapes: the UI font has no
        // bullet glyph, and shapes scale cleanly.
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
    // Kind switch + demo reject toggle.
    let kind_btn = Rect::new(cx - 180.0, y + 318.0, 176.0, 34.0);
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
        let r = Rect::new(cx + 4.0, y + 318.0, 176.0, 34.0);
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
            if app.auth_chkpwd {
                "Auth: unix_chkpwd (current user)"
            } else {
                "Auth backend: none (fails closed)"
            },
            cx + 12.0,
            y + 340.0,
            12.5,
            pal.faint,
        );
    }
    // Announcement line (screen-reader text, shown when enabled).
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
        text.draw_center(p, &msg, cx, y + 372.0, 13.0 * ts, color, bold);
    }

    // PIN pad or password keyboard hint.
    let pad_y = y + 380.0;
    if entry.kind == CredentialKind::Pin {
        let labels = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "Clear", "0", "Back",
        ];
        let bw = 104.0;
        let bh = 42.0;
        let gap = 8.0;
        let start_x = cx - (bw * 3.0 + gap * 2.0) / 2.0;
        for (i, label) in labels.iter().enumerate() {
            let col = (i % 3) as f32;
            let row = (i / 3) as f32;
            let r = Rect::new(start_x + col * (bw + gap), pad_y + row * (bh + gap), bw, bh);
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
        let panel = Rect::new(cx - 164.0, pad_y, 328.0, 188.0);
        p.rounded_rect(panel, 10.0, pal.chip);
        p.border(panel, 10.0, 1.0, pal.border);
        let lines: [&str; 7] = if app.auth_chkpwd {
            [
                "Type your password on the keyboard.",
                "Characters are masked and held in a",
                "secure buffer, wiped on submit,",
                "clear, user switch and exit.",
                "",
                "Verified by unix_chkpwd (current",
                "user only). Escape clears.",
            ]
        } else {
            [
                "Type your password on the keyboard.",
                "Characters are masked and",
                "discarded immediately:",
                "only the entry length is tracked.",
                "",
                "Backspace corrects, Enter submits,",
                "Escape clears the entry.",
            ]
        };
        for (i, line) in lines.iter().enumerate() {
            text.draw_center(
                p,
                line,
                cx,
                pad_y + 42.0 + i as f32 * 22.0,
                13.5,
                pal.muted,
                false,
            );
        }
    }

    // Unlock button, with lockout countdown when throttled.
    let remaining = app.controller.current_lockout().remaining_secs(now);
    let unlock = Rect::new(cx - 164.0, y + h - 124.0, 328.0, 46.0);
    if remaining > 0 {
        p.rounded_rect(unlock, 9.0, pal.chip);
        p.border(unlock, 9.0, 1.2, pal.border);
        text.draw_center(
            p,
            &format!("Try again in {}", format_countdown(remaining)),
            cx,
            unlock.y() + 29.0,
            15.0,
            pal.muted,
            true,
        );
    } else {
        chrome::button_ex(
            text,
            p,
            unlock,
            "Unlock",
            Btn::Accent,
            pal,
            chrome::BtnState {
                hover: unlock.contains(app.hover),
                pressed: false,
                focused: true,
            },
            16.0,
        );
        app.hits.push(unlock, "unlock");
    }

    // User switching row.
    let uy = y + h - 68.0;
    text.draw(p, "Switch user", x + 28.0, uy + 22.0, 13.0, pal.muted);
    let mut ux = x + 120.0;
    for (i, u) in app.controller.users.iter().take(4).enumerate() {
        let first = u.display_name.split_whitespace().next().unwrap_or("");
        let label_owned = if u.sample {
            format!("{first} (sample)")
        } else {
            first.to_string()
        };
        let label = label_owned.as_str();
        let bw = text.width(label, 13.0) + 42.0;
        let r = Rect::new(ux, uy, bw, 34.0);
        let selected = i == app.controller.selected;
        let style = if selected {
            chrome::Btn::Selected
        } else if app.policy.allow_user_switching {
            chrome::Btn::Normal
        } else {
            chrome::Btn::Disabled
        };
        chrome::button_surface(
            p,
            r,
            style,
            pal,
            chrome::BtnState {
                hover: r.contains(app.hover),
                ..Default::default()
            },
        );
        // Avatar dot inside the chip, label left-aligned after it.
        p.circle(Point::new(ux + 16.0, uy + 17.0), 9.0, chrome::hex(0x10243e));
        text.draw_center(
            p,
            &u.initials(),
            ux + 16.0,
            uy + 21.0,
            8.5,
            Color::WHITE,
            true,
        );
        text.draw(
            p,
            label,
            ux + 30.0,
            uy + 22.0,
            13.0,
            if app.policy.allow_user_switching || selected {
                pal.ink
            } else {
                pal.faint
            },
        );
        if app.policy.allow_user_switching && !selected {
            app.hits.push(r, format!("user:{i}"));
        }
        ux += bw + 8.0;
    }
    text.draw_center(
        p,
        &text.fit(
            &format!(
                "{} · {}",
                app.users_source,
                if app.auth_chkpwd {
                    "secure buffer wiped on submit/clear"
                } else {
                    "typed characters are never stored"
                }
            ),
            11.5,
            w - 32.0,
        ),
        cx,
        y + h - 14.0,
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
    let now = app.time.now_unix();
    // Notifications.
    let notif_h = 204.0;
    let card = Rect::new(x, y, w, notif_h);
    chrome::card(p, card, pal, glass);
    chrome::heading(text, p, "Notifications", x + 20.0, y + 30.0, pal);
    text.draw(
        p,
        &text.fit(
            &format!(
                "{} waiting · {}",
                app.notifications.len(),
                app.notifications_source
            ),
            12.0,
            w - 340.0,
        ),
        x + 156.0,
        y + 30.0,
        12.0,
        pal.faint,
    );
    let priv_label = app.policy.privacy.label();
    let pw = text.width(priv_label, 12.5) + 68.0;
    let priv_btn = Rect::new(x + w - 20.0 - pw, y + 12.0, pw, 32.0);
    chrome::button(
        text,
        p,
        priv_btn,
        priv_label,
        Btn::Normal,
        pal,
        priv_btn.contains(app.hover),
        12.5,
    );
    app.hits.push(priv_btn, "privacy-cycle");
    if app.policy.privacy == NotificationPrivacy::HideAll {
        text.draw_center(
            p,
            &format!(
                "{} notifications hidden by privacy setting",
                app.notifications.len()
            ),
            x + w / 2.0,
            y + 112.0,
            15.0,
            pal.muted,
            false,
        );
        text.draw_center(
            p,
            "Unlock to see them. Counts only are exposed to agents.",
            x + w / 2.0,
            y + 136.0,
            12.5,
            pal.faint,
            false,
        );
    } else if app.notifications.is_empty() {
        text.draw_center(
            p,
            if app.demo {
                "No sample notifications."
            } else {
                "No unread notifications in Crabby Shell history."
            },
            x + w / 2.0,
            y + 112.0,
            14.0,
            pal.muted,
            false,
        );
    } else {
        let mut ry = y + 54.0;
        for n in app.notifications.iter().take(3) {
            let preview = preview_notification(n, app.policy.privacy);
            let row = Rect::new(x + 16.0, ry, w - 32.0, 44.0);
            p.rounded_rect(row, 8.0, pal.chip);
            // App tile with initial.
            let tile = Rect::new(row.x() + 9.0, ry + 7.0, 30.0, 30.0);
            p.rounded_rect(tile, 7.0, chrome::hex(0x10243e));
            let initial = preview
                .app
                .as_deref()
                .and_then(|a| a.chars().next())
                .map(|c| c.to_string())
                .unwrap_or_default();
            text.draw_center(
                p,
                &initial,
                tile.x() + 15.0,
                ry + 28.0,
                14.0,
                Color::WHITE,
                true,
            );
            let title = preview.title.clone().unwrap_or_default();
            text.draw_bold(
                p,
                &text.fit(&title, 13.5, w - 220.0),
                row.x() + 52.0,
                ry + 20.0,
                13.5,
                pal.ink,
            );
            let sub = match &preview.body {
                Some(body) => body.clone(),
                None => "Content hidden on lock screen".to_string(),
            };
            text.draw(
                p,
                &text.fit(&sub, 12.0, w - 220.0),
                row.x() + 52.0,
                ry + 38.0,
                12.0,
                pal.muted,
            );
            text.draw_right(
                p,
                &relative_age(n.at_unix, now),
                row.x() + row.width() - 14.0,
                ry + 20.0,
                11.5,
                pal.faint,
                false,
            );
            if let Some(app_name) = &preview.app {
                text.draw_right(
                    p,
                    app_name,
                    row.x() + row.width() - 14.0,
                    ry + 38.0,
                    11.5,
                    pal.faint,
                    false,
                );
            }
            ry += 50.0;
        }
    }

    // Media.
    let media_y = y + notif_h + 12.0;
    let media_h = 144.0;
    let card = Rect::new(x, media_y, w, media_h);
    chrome::card(p, card, pal, glass);
    chrome::heading(text, p, "Media", x + 20.0, media_y + 28.0, pal);
    text.draw_right(
        p,
        &text.fit(&app.media_source, 11.5, w - 160.0),
        x + w - 20.0,
        media_y + 28.0,
        11.5,
        pal.faint,
        false,
    );
    if !app.policy.show_media_controls {
        text.draw(
            p,
            "Media controls are hidden by policy.",
            x + 20.0,
            media_y + 62.0,
            13.5,
            pal.muted,
        );
    } else if app.media.is_none() {
        text.draw(
            p,
            "No media player found. Start a player and it will appear here (MPRIS).",
            x + 20.0,
            media_y + 68.0,
            13.5,
            pal.muted,
        );
    } else if let Some(media) = app.media.clone() {
        // Album tile with drawn note.
        let tile = Rect::new(x + 20.0, media_y + 42.0, 62.0, 62.0);
        p.rounded_rect(tile, 10.0, chrome::hex(0x10243e));
        p.circle(Point::new(tile.x() + 26.0, tile.y() + 46.0), 7.0, CRAB);
        p.line(
            Point::new(tile.x() + 33.0, tile.y() + 46.0),
            Point::new(tile.x() + 33.0, tile.y() + 20.0),
            3.0,
            CRAB,
        );
        p.line(
            Point::new(tile.x() + 33.0, tile.y() + 20.0),
            Point::new(tile.x() + 46.0, tile.y() + 26.0),
            3.0,
            CRAB,
        );
        text.draw_bold(
            p,
            &text.fit(&media.title, 16.0, w - 360.0),
            x + 100.0,
            media_y + 62.0,
            16.0,
            pal.ink,
        );
        text.draw(
            p,
            &text.fit(
                &format!("{} · {}", media.artist, media.album),
                13.0,
                w - 360.0,
            ),
            x + 100.0,
            media_y + 84.0,
            13.0,
            pal.muted,
        );
        // Progress.
        let bar = Rect::new(x + 100.0, media_y + 94.0, w - 100.0 - 190.0, 7.0);
        p.rounded_rect(bar, 3.5, pal.chip);
        let frac = media.progress();
        if frac > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), (bar.width() * frac).max(7.0), 7.0),
                3.5,
                CRAB,
            );
        }
        text.draw(
            p,
            &format!(
                "{} / {}",
                format_media_time(media.position_secs),
                format_media_time(media.duration_secs)
            ),
            x + 100.0,
            media_y + 120.0,
            12.0,
            pal.faint,
        );
        // Transport controls (drawn shapes).
        let controls_y = media_y + 48.0;
        let mut bx = x + w - 20.0 - 52.0 * 3.0 - 16.0;
        for (id, kind) in [("media-prev", 0), ("media-play", 1), ("media-next", 2)] {
            let r = Rect::new(bx, controls_y, 52.0, 44.0);
            chrome::button(
                text,
                p,
                r,
                "",
                Btn::Normal,
                pal,
                r.contains(app.hover),
                14.0,
            );
            let c = Point::new(bx + 26.0, controls_y + 22.0);
            match kind {
                0 => {
                    p.fill_rect(Rect::new(c.x - 13.0, c.y - 9.0, 3.5, 18.0), pal.ink);
                    triangle(p, c.x + 2.0, c.y, 11.0, true, pal.ink);
                }
                2 => {
                    triangle(p, c.x - 2.0, c.y, 11.0, false, pal.ink);
                    p.fill_rect(Rect::new(c.x + 10.0, c.y - 9.0, 3.5, 18.0), pal.ink);
                }
                _ => {
                    if media.state == PlaybackState::Playing {
                        p.fill_rect(Rect::new(c.x - 9.0, c.y - 10.0, 6.0, 20.0), CRAB);
                        p.fill_rect(Rect::new(c.x + 3.0, c.y - 10.0, 6.0, 20.0), CRAB);
                    } else {
                        triangle(p, c.x + 1.0, c.y, 12.0, false, CRAB);
                    }
                }
            }
            app.hits.push(r, id);
            bx += 60.0;
        }
        // Volume.
        let vy = media_y + 102.0;
        let plus = Rect::new(x + w - 58.0, vy, 38.0, 32.0);
        let minus = Rect::new(x + w - 146.0, vy, 38.0, 32.0);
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
            "",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            15.0,
        );
        // Plus drawn as shapes: the button font fit drops it.
        let pc = Point::new(plus.x() + plus.width() / 2.0, plus.y() + 16.0);
        p.line(
            Point::new(pc.x - 6.0, pc.y),
            Point::new(pc.x + 6.0, pc.y),
            2.2,
            pal.ink,
        );
        p.line(
            Point::new(pc.x, pc.y - 6.0),
            Point::new(pc.x, pc.y + 6.0),
            2.2,
            pal.ink,
        );
        app.hits.push(minus, "vol-down");
        app.hits.push(plus, "vol-up");
        text.draw_center(
            p,
            &match media.volume {
                Some(v) => format!("{v}%"),
                None => "--".into(),
            },
            x + w - 83.0,
            vy + 21.0,
            13.0,
            pal.muted,
            true,
        );
        text.draw_right(
            p,
            "Volume",
            x + w - 154.0,
            vy + 21.0,
            12.0,
            pal.faint,
            false,
        );
    }

    // Status + policy + accessibility.
    let sy = media_y + media_h + 12.0;
    let sh = y + h - sy;
    let card = Rect::new(x, sy, w, sh);
    chrome::card(p, card, pal, glass);
    let col_w = (w - 56.0) / 2.0;
    chrome::heading(text, p, "System status", x + 20.0, sy + 30.0, pal);
    // Battery bar + label.
    let by = sy + 52.0;
    let batt = Rect::new(x + 20.0, by, 64.0, 26.0);
    p.border(batt, 5.0, 1.6, pal.muted);
    p.fill_rect(Rect::new(batt.x() + 66.0, by + 7.0, 4.0, 12.0), pal.muted);
    let fill_w = 60.0 * app.battery.percent.unwrap_or(0) as f32 / 100.0;
    let fill_color = if app.battery.is_low() {
        pal.danger
    } else if app.battery.state == BatteryState::Charging {
        pal.good
    } else {
        CRAB
    };
    if fill_w > 0.0 {
        p.rounded_rect(
            Rect::new(batt.x() + 2.0, by + 2.0, fill_w.max(2.0), 22.0),
            4.0,
            fill_color,
        );
    }
    text.draw(
        p,
        &text.fit(&app.battery.label(), 13.0, col_w - 90.0),
        x + 100.0,
        by + 18.0,
        13.0,
        pal.ink,
    );
    // Network: signal bars + label.
    let ny = by + 52.0;
    for i in 0..4 {
        let bh = 6.0 + i as f32 * 5.0;
        let on = app.network.kind == NetworkKind::Wifi && i < app.network.signal_bars;
        p.rounded_rect(
            Rect::new(x + 20.0 + i as f32 * 11.0, ny + 24.0 - bh, 7.0, bh),
            2.0,
            if on { CRAB } else { pal.chip },
        );
    }
    text.draw(
        p,
        &text.fit(&app.network.label(), 13.0, col_w - 80.0),
        x + 72.0,
        ny + 18.0,
        13.0,
        pal.ink,
    );
    text.draw(
        p,
        &text.fit(
            &format!("Battery: {}", app.battery_source),
            11.5,
            col_w - 8.0,
        ),
        x + 20.0,
        ny + 54.0,
        11.5,
        pal.faint,
    );
    text.draw(
        p,
        &text.fit(
            &format!("Network: {}", app.network_source),
            11.5,
            col_w - 8.0,
        ),
        x + 20.0,
        ny + 72.0,
        11.5,
        pal.faint,
    );
    // Explicit logind lock request (request-only; the system
    // owns the real lock surface).
    let lock_btn = Rect::new(x + 20.0, ny + 84.0, col_w - 8.0, 34.0);
    chrome::button(
        text,
        p,
        lock_btn,
        if app.demo {
            "Request system lock (demo: not sent)"
        } else {
            "Request system lock (logind)"
        },
        Btn::Normal,
        pal,
        lock_btn.contains(app.hover),
        12.5,
    );
    app.hits.push(lock_btn, "lock-request");
    text.draw(
        p,
        "Agent API: read-only, no unlock action.",
        x + 20.0,
        ny + 136.0,
        11.5,
        pal.faint,
    );

    // Policy column.
    let px = x + 36.0 + col_w;
    chrome::heading(text, p, "Auto-lock policy", px, sy + 30.0, pal);
    let mut ry = sy + 42.0;
    // Idle timeout stepper.
    text.draw(p, "Lock after idle", px, ry + 21.0, 13.0, pal.muted);
    let minus = Rect::new(px + col_w - 158.0, ry, 36.0, 32.0);
    let plus = Rect::new(px + col_w - 36.0, ry, 36.0, 32.0);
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
        "",
        Btn::Normal,
        pal,
        plus.contains(app.hover),
        15.0,
    );
    let pc = Point::new(plus.x() + plus.width() / 2.0, plus.y() + 16.0);
    p.line(
        Point::new(pc.x - 6.0, pc.y),
        Point::new(pc.x + 6.0, pc.y),
        2.2,
        pal.ink,
    );
    p.line(
        Point::new(pc.x, pc.y - 6.0),
        Point::new(pc.x, pc.y + 6.0),
        2.2,
        pal.ink,
    );
    app.hits.push(minus, "idle-prev");
    app.hits.push(plus, "idle-next");
    text.draw_center(
        p,
        &app.policy.idle_label(),
        px + col_w - 79.0,
        ry + 21.0,
        13.0,
        pal.ink,
        true,
    );
    ry += 36.0;
    for (label, on, id) in [
        (
            "Lock on suspend",
            app.policy.lock_on_suspend,
            "toggle-suspend",
        ),
        (
            "Lock on lid close",
            app.policy.lock_on_lid_close,
            "toggle-lid",
        ),
        (
            "Show media controls",
            app.policy.show_media_controls,
            "toggle-media",
        ),
        (
            "Allow user switching",
            app.policy.allow_user_switching,
            "toggle-switching",
        ),
    ] {
        text.draw(p, label, px, ry + 20.0, 13.0, pal.muted);
        draw_switch(
            app,
            p,
            Rect::new(px + col_w - 52.0, ry + 2.0, 52.0, 28.0),
            on,
            pal,
        );
        app.hits
            .push(Rect::new(px + col_w - 52.0, ry + 2.0, 52.0, 28.0), id);
        ry += 32.0;
    }
    text.draw(p, "Require credential", px, ry + 21.0, 13.0, pal.muted);
    let grace_label = app.policy.grace_label();
    let gw = text.width(&grace_label, 12.5) + 68.0;
    let grace = Rect::new(px + col_w - gw, ry, gw, 32.0);
    chrome::button(
        text,
        p,
        grace,
        &grace_label,
        Btn::Normal,
        pal,
        grace.contains(app.hover),
        12.5,
    );
    app.hits.push(grace, "grace-cycle");

    // Accessibility row across the bottom of the card.
    let ay = sy + sh - 70.0;
    p.fill_rect(Rect::new(x + 20.0, ay - 14.0, w - 40.0, 1.0), pal.border);
    chrome::heading(text, p, "Accessibility", x + 20.0, ay + 12.0, pal);
    text.draw_right(
        p,
        "Focus starts on the credential field",
        x + w - 20.0,
        ay + 12.0,
        12.0,
        pal.faint,
        false,
    );
    let mut ax = x + 20.0;
    for (label, on, id) in [
        ("Large text", app.a11y.large_text, "a11y-large"),
        ("High contrast", app.a11y.high_contrast, "a11y-contrast"),
        ("Reduce motion", app.a11y.reduce_motion, "a11y-motion"),
        ("Announcements", app.a11y.announcements, "a11y-announce"),
    ] {
        let bw = text.width(label, 12.5) + 64.0;
        let r = Rect::new(ax, ay + 22.0, bw, 34.0);
        chrome::button(
            text,
            p,
            r,
            label,
            if on { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            12.5,
        );
        app.hits.push(r, id);
        ax += bw + 10.0;
    }
}

fn draw_switch(app: &App, p: &mut Painter, r: Rect, on: bool, pal: &Pal) {
    let _ = app;
    p.rounded_rect(r, 14.0, if on { CRAB } else { pal.chip });
    p.border(r, 14.0, 1.0, pal.border);
    let knob_x = if on {
        r.x() + r.width() - 14.0
    } else {
        r.x() + 14.0
    };
    p.circle(Point::new(knob_x, r.y() + 14.0), 10.0, Color::WHITE);
}

/// Filled triangle pointing left or right, centered at (cx, cy).
fn triangle(p: &mut Painter, cx: f32, cy: f32, half: f32, left: bool, color: Color) {
    let dir = if left { -1.0 } else { 1.0 };
    let steps = 14;
    for i in 0..steps {
        let t = i as f32 / steps as f32;
        let x = cx - dir * half + dir * 2.0 * half * t;
        let hh = half * (1.0 - t);
        p.line(
            Point::new(x, cy - hh),
            Point::new(x, cy + hh),
            2.0 * half / steps as f32 + 0.6,
            color,
        );
    }
}

/// Opaque dialog (suite rule: dialogs never use glass).
fn draw_unlocked_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let _ = pal;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(90));
    let dw = 520.0f32.min(w - 48.0);
    let dh = 248.0;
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
    chrome::crab_mark(p, Point::new(r.x() + 52.0, r.y() + 58.0), 22.0, CRAB);
    let verified = app.controller.phase == LockPhase::UnlockedVerified;
    text.draw_bold(
        p,
        if verified {
            "Verified by unix_chkpwd"
        } else {
            "Demo unlock accepted"
        },
        r.x() + 96.0,
        r.y() + 52.0,
        20.0,
        Color::WHITE,
    );
    let lines: [&str; 7] = if verified {
        [
            "The system unix_chkpwd helper verified the",
            "current user. The secure buffer was wiped.",
            "This window did not lock your session, so",
            "there is no compositor lock to release.",
            "",
            "Use Request system lock for a real logind",
            "lock. See docs/LOCK_SCREEN.md.",
        ]
    } else {
        [
            "The demo stub accepted the entry without verifying",
            "anything. No session was locked, no credential was",
            "checked, and nothing was stored.",
            "",
            "A real unlock must come from the OS authentication",
            "stack (PAM, Winlogon, loginwindow). See",
            "docs/LOCK_SCREEN.md.",
        ]
    };
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            line,
            r.x() + 96.0,
            r.y() + 82.0 + i as f32 * 20.0,
            13.5,
            Color::WHITE.with_alpha(205),
        );
    }
    let relock = Rect::new(r.x() + dw - 16.0 - 150.0, r.y() + dh - 58.0, 150.0, 42.0);
    // Opaque accent button on the navy dialog.
    p.rounded_rect(relock, 9.0, CRAB);
    text.draw_center(
        p,
        "Lock again",
        relock.x() + 75.0,
        relock.y() + 27.0,
        15.0,
        Color::WHITE,
        true,
    );
    app.hits.push(relock, "relock");
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    auth_chkpwd: bool,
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
        auth_chkpwd: false,
        help: false,
        state: SeedState::Locked,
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
            "--auth" => {
                dup(a.auth_chkpwd, "--auth")?;
                let v = value(&mut it, "--auth", false)?;
                if v != "unix-chkpwd" {
                    return Err(format!("unknown auth backend {v:?} (only unix-chkpwd)"));
                }
                a.auth_chkpwd = true;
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
                    "locked" => SeedState::Locked,
                    "pin" => SeedState::Pin,
                    "password" => SeedState::Password,
                    "lockout" => SeedState::Lockout,
                    "error" => SeedState::Error,
                    "unlocked" => SeedState::Unlocked,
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
    if a.auth_chkpwd && (a.demo || a.render.is_some()) {
        return Err("--auth=unix-chkpwd cannot be combined with --demo/--state/--render".into());
    }
    if a.auth_chkpwd && a.now.is_some() {
        // A frozen clock would freeze family-gate evaluation
        // and lockout timing against the real backend.
        return Err("--now cannot be combined with --auth=unix-chkpwd".into());
    }
    Ok(a)
}

const HELP: &str = "\
Crabby Lock — live lock-screen feeds (not a secure session lock)

Usage: crabby-lock [--theme light|dark|glass] [--demo]
                   [--auth=unix-chkpwd]
                   [--state locked|pin|password|error|lockout|unlocked]
                   [--offset-min N] [--now UNIX]
                   [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_LOCK_THEME works too)
  --demo           Frozen clock, labelled sample data and demo
                   auth stub (accepts any entry, verifies
                   nothing; Simulate reject previews lockout)
  --auth=unix-chkpwd
                   Opt-in real verification of the CURRENT user
                   only via /usr/sbin/unix_chkpwd. Typed
                   characters enter a capped secure buffer,
                   wiped on submit/clear/switch/exit. Refused
                   for any other selected user. Cannot combine
                   with --demo/--state/--render.
  --state <name>   Seed a preview state (implies --demo)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else UTC)
  --now <unix>     Freeze the clock at this Unix time (QA)
  --prefs <path>   Auto-lock policy/accessibility prefs file
                   (env CRABBY_LOCK_PREFS; default: Crabby
                   config directory; live mode only)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_LOCK_RENDER too)
  --help           This text

Live mode shows real feeds with source labels: /etc/passwd
users, /sys/class/power_supply battery, /proc network, Crabby
Shell notification history and MPRIS media. Sample data appears
only in demo/render. The Request system lock button asks logind
to lock (request-only; the system owns the lock surface).
Security: this window does not lock your session or grab input.
Without --auth, unlock fails closed and typed characters are
discarded (length only). See docs/LOCK_SCREEN.md.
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
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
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
            std::env::var("CRABBY_LOCK_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_LOCK_RENDER")
            .ok()
            .filter(|v| !v.is_empty())
    });
    let demo = args.demo || render.is_some();
    if args.auth_chkpwd && demo {
        eprintln!("crabby-lock: --auth=unix-chkpwd cannot be combined with --demo/--render");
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
                std::env::var("CRABBY_LOCK_PREFS")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .map(std::path::PathBuf::from)
            .or_else(default_path)
    };
    let mut app = App::new(
        kind,
        demo,
        args.auth_chkpwd,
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
            eprintln!("crabby-lock: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Lock".into(),
        width: 1280,
        height: 820,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-lock: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    loop {
        match window.next_event(Duration::from_millis(250)) {
            Some(Event::Close) => {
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
                // Counted for the masked dots; stored only in the
                // secure buffer in --auth=unix-chkpwd mode.
                if app.controller.phase == LockPhase::Locked {
                    for c in s.chars().take(256) {
                        app.controller.entry_push(c);
                    }
                }
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => match key {
                PKey::Backspace => {
                    app.controller.entry_backspace();
                }
                PKey::Enter => app.submit(),
                PKey::Escape => {
                    if app.controller.phase != LockPhase::Locked {
                        app.activate("relock");
                    } else {
                        app.controller.entry_clear();
                    }
                }
                PKey::Tab => {
                    if app.policy.allow_user_switching {
                        let next =
                            (app.controller.selected + 1) % app.controller.users.len().max(1);
                        app.activate(&format!("user:{next}"));
                    }
                }
                _ => {}
            },
            _ => {}
        }
        app.tick();
        // Clock, media progress and lockout countdown move with
        // time, so redraw every tick (250 ms).
        let scale = window.scale_factor();
        let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
        let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
        draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
        window.present(fb.pixels(), pw, ph);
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
        assert!(p(&["--state", "pin"]).is_ok());
        assert!(p(&["--auth=unix-chkpwd"]).is_ok());
        assert!(p(&["--auth", "unix-chkpwd"]).is_ok());
        assert!(p(&["--offset-min", "-300", "--now", "0"]).is_ok());
        for bad in [
            vec!["--theme", "dark", "--theme", "light"],
            vec!["--render", "a.png", "--render", "b.png"],
            vec!["--demo", "--demo"],
            vec!["--state", "locked", "--state", "pin"],
            vec!["--help", "--demo"],
            vec!["--demo=x"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--theme="],
            vec!["--offset-min", "9999"],
            vec!["--now", "-1"],
            vec!["--now", "253402300800"],
            vec!["--now", "9223372036854775807"],
            vec!["--state", "locked", "--demo", "--demo"],
            vec!["--bogus"],
            vec!["--prefs", "a", "--prefs", "b"],
            vec!["--auth=pam"],
            vec!["--auth=unix-chkpwd", "--demo"],
            vec!["--auth=unix-chkpwd", "--render", "x.png"],
            vec!["--auth=unix-chkpwd", "--auth=unix-chkpwd"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn symlinked_render_destination_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-lock-render-guard-{}", std::process::id()));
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
    fn pin_pad_cannot_enter_after_demo_unlock() {
        use super::{App, SeedState};
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Unlocked,
            None,
        );
        app.activate("pin:1");
        assert_eq!(app.controller.entry.len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn family_gate_non_utf8_path_fails_closed_not_open() {
        use std::os::unix::ffi::OsStringExt;
        let path = std::ffi::OsString::from_vec(b"/nonexistent/gate-\xff".to_vec());
        let (gate, error) = super::family_gate_from_path(Some(path));
        assert!(gate.is_none());
        assert!(error.is_some(), "configured gate must not vanish");
        let (gate, error) = super::family_gate_from_path(None);
        assert!(gate.is_none() && error.is_none());
    }

    #[test]
    fn prefs_load_apply_save_live_only() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::model::NotificationPrivacy;
        use crabby_lock::persist::LockPrefs;
        use crabby_lock::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-prefs-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        let mut prefs = LockPrefs::default();
        prefs.policy.idle_minutes = Some(5);
        prefs.policy.privacy = NotificationPrivacy::HideAll;
        prefs.accessibility.large_text = true;
        prefs.save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            Some(path.clone()),
        );
        assert_eq!(app.policy.idle_minutes, Some(5));
        assert_eq!(app.policy.privacy, NotificationPrivacy::HideAll);
        assert!(app.a11y.large_text);
        // Policy changes require unlock in live mode.
        app.controller.phase = crabby_lock::model::LockPhase::UnlockedVerified;
        app.activate("toggle-suspend");
        let saved = LockPrefs::load_from(&path);
        assert_eq!(saved.policy.lock_on_suspend, app.policy.lock_on_suspend);
        assert_eq!(saved.policy.idle_minutes, Some(5));
        let demo_app = App::new(
            ui::ThemeKind::Light,
            true,
            false,
            -300,
            OffsetSource::Explicit,
            None,
            SeedState::Locked,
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
    fn proof5_chkpwd_refuses_frozen_clock() {
        let args = vec![
            "--auth=unix-chkpwd".to_string(),
            "--now".to_string(),
            "1000".to_string(),
        ];
        assert!(parse_args(args).is_err(), "frozen clock in real auth mode");
    }
}
#[cfg(test)]
mod proof5_policy_tests {
    #[test]
    fn proof5_locked_live_policy_controls_refuse() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::time::OffsetSource;
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            None,
        );
        let before = app.policy.clone();
        for id in [
            "privacy-cycle",
            "idle-next",
            "toggle-suspend",
            "toggle-lid",
            "grace-cycle",
            "toggle-switching",
        ] {
            app.activate(id);
        }
        // Privacy starts at the enforced policy value (HideAll
        // restrictive default when no Settings policy file is
        // present); locked controls must not move it.
        assert_eq!(app.policy.privacy, before.privacy);
        assert_eq!(app.policy.idle_minutes, before.idle_minutes);
        assert_eq!(app.policy.lock_on_suspend, before.lock_on_suspend);
        assert_eq!(app.policy.lock_on_lid_close, before.lock_on_lid_close);
        assert_eq!(app.policy.grace_secs, before.grace_secs);
        assert_eq!(app.policy.allow_user_switching, before.allow_user_switching);
    }
}

#[cfg(test)]
mod proof5_tests {
    #[test]
    fn proof5_refused_policy_click_does_not_rewrite_prefs() {
        use super::{App, SeedState, DEMO_NOW_UNIX};
        use crabby_lock::persist::LockPrefs;
        use crabby_lock::time::OffsetSource;
        let dir =
            std::env::temp_dir().join(format!("crabby-lock-proof5-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lock-prefs.txt");
        LockPrefs::default().save_to(&path).unwrap();
        let mut app = App::new(
            ui::ThemeKind::Light,
            false,
            false,
            0,
            OffsetSource::Explicit,
            Some(DEMO_NOW_UNIX),
            SeedState::Locked,
            Some(path.clone()),
        );
        // External change after startup; a refused click while
        // locked must not overwrite it with stale in-memory prefs.
        let mut external = LockPrefs::default();
        external.policy.idle_minutes = Some(7);
        external.save_to(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        app.activate("privacy-cycle");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "refused click rewrote prefs"
        );
        // An unknown a11y id is likewise not a prefs change.
        app.activate("a11y-bogus");
        assert_eq!(std::fs::read(&path).unwrap(), before);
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
            vec!["--state=locked"],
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
            vec!["--state=LOCKED"],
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
mod proof23_tests {
    #[test]
    fn proof23_offset_below_minus_twelve_hours_refused() {
        let p = |v: &[&str]| super::parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-800"]).is_err());
        assert!(p(&["--offset-min", "-720"]).is_ok());
        assert!(p(&["--offset-min", "840"]).is_ok());
    }
}
