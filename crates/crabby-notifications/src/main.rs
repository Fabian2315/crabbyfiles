//! Crabby Notifications — notification center on the Crabby UI
//! engine (own platform/render/text/theme crates, no
//! frameworks, no new dependencies, no emojis: icons are drawn
//! vector shapes).
//!
//!   crabby-notifications [--theme light|dark|glass] [--demo]
//!                        [--store PATH] [--focus off|dnd|focus]
//!                        [--tab inbox|history|apps|platform]
//!                        [--dialog details|clear]
//!   crabby-notifications --render out.png  (headless screenshot)
//! Env equivalents: CRABBY_NOTIFICATIONS_THEME / _RENDER / _STORE.
//! Env CRABBY_NOTIFICATIONS_RENDER_STATE=history|apps|dnd renders
//! those demo states for screenshots (see apply_render_state).
//!
//! Honest limits, labelled in the window (Platform tab): Linux
//! D-Bus is wired opt-in (`--serve-dbus`); Windows toast and
//! macOS bridges are designed stubs with tested payload
//! conversion. Banners are drawn by this window.

use crabby_suite_ui::chrome;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_notifications::model::{
    future_label, relative_label, seed_demo, Center, Delivery, FocusMode, NewNotification,
    Notification, Source, Urgency,
};
use crabby_notifications::{all_bridges, encode_png_argb, LocalClock, Locale};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const TABS: [&str; 4] = ["Inbox", "History", "Apps", "Platform"];
const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

#[derive(Clone, PartialEq)]
enum Dialog {
    None,
    Details(u64),
    ClearAll,
    ClearHistory,
}

struct App {
    kind: ThemeKind,
    tab: usize,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    center: Center,
    store_path: Option<PathBuf>,
    frozen_now: Option<i64>,
    start: Instant,
    selected: Option<u64>,
    dialog: Dialog,
    toast: Option<u64>,
    scroll: f32,
    test_counter: usize,
    collapsed_groups: std::collections::HashSet<String>,
    locale: Locale,
    /// Shared-store sync: merges external `--post`/`--serve-dbus`
    /// writes instead of clobbering them on save, and preserves
    /// unsaved local edits across a tick reload.
    store_sync: Option<crabby_notifications::StoreSync>,
    /// Cheap stat gate for the tick fingerprint check, plus
    /// when it last ran (same-stat rewrites are still caught
    /// by the periodic fingerprint).
    store_stat: Option<(Option<std::time::SystemTime>, u64, bool)>,
    last_store_check: Instant,
    /// Local clock for quiet hours/schedules: a DST-aware
    /// timezone when zone data is available, else the legacy
    /// fixed offset. Re-evaluated every tick, so a DST
    /// transition applies without a restart.
    clock: LocalClock,
    /// Shared-store reload failed; retry next tick and never
    /// persist over a store we could not read.
    store_reload_failed: bool,
    /// Sound engine honouring recorded decisions for posts
    /// made in this window. Disabled in demo/render and by
    /// `--no-sound` / `CRABBY_NOTIFICATIONS_SOUND=off`.
    sound: crabby_notifications::SoundEngine,
}

fn store_stat_of(path: &std::path::Path) -> Option<(Option<std::time::SystemTime>, u64, bool)> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.modified().ok(), m.len(), m.file_type().is_symlink()))
}

impl App {
    fn new(
        kind: ThemeKind,
        demo: bool,
        store_path: Option<PathBuf>,
        focus: Option<FocusMode>,
        clock: LocalClock,
        no_sound: bool,
    ) -> Self {
        let mut center = Center::default();
        let mut status: String;
        let mut store_path = store_path;
        let mut store_sync = None;
        if demo {
            seed_demo(&mut center, DEMO_NOW_UNIX);
            status =
                "Demo data: seeded notifications. Linux D-Bus wired opt-in - see Platform.".into();
        } else if let Some(path) = &store_path {
            let existed = crabby_notifications::store_entry_exists(path);
            match crabby_notifications::StoreSync::open(path) {
                Ok((loaded, sync)) => {
                    center = loaded;
                    store_sync = Some(sync);
                    status = if existed {
                        format!("Loaded from {}.", path.display())
                    } else {
                        "No store yet; notifications you receive will be saved.".into()
                    };
                }
                Err(e) => {
                    // Never clobber a corrupt/oversized/symlinked
                    // store: run session-only until it is repaired.
                    status = format!("Store unreadable ({e}); not overwriting it.");
                    store_path = None;
                }
            }
        } else {
            status =
                "Session only. Start with --store PATH to persist, --demo for sample data.".into();
        }
        center.set_clock(
            if demo {
                DEMO_NOW_UNIX
            } else {
                crabby_notifications::now_unix()
            },
            &clock,
        );
        if let Some(mode) = focus {
            center.focus = mode;
            if mode != FocusMode::Off {
                status = format!(
                    "{} is on: only {} notifications banner.",
                    mode.label(),
                    if mode == FocusMode::Focus {
                        "critical and allow-listed"
                    } else {
                        "critical"
                    }
                );
            }
        }
        // Demo opens with the newest banner-worthy item as a
        // toast, unless a focus mode would have held it back.
        let toast = if demo && center.effective_focus() == FocusMode::Off {
            center
                .items()
                .iter()
                .find(|n| n.app_id == "crabby-calendar")
                .map(|n| n.id)
        } else {
            None
        };
        let selected = center.items().first().map(|n| n.id);
        let store_stat = store_path.as_ref().and_then(|p| store_stat_of(p));
        Self {
            kind,
            tab: 0,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            demo,
            center,
            store_path,
            frozen_now: if demo { Some(DEMO_NOW_UNIX) } else { None },
            start: Instant::now(),
            selected,
            dialog: Dialog::None,
            toast,
            scroll: 0.0,
            test_counter: 0,
            collapsed_groups: std::collections::HashSet::new(),
            locale: Locale::En,
            store_sync,
            store_stat,
            // First tick checks the fingerprint immediately.
            last_store_check: Instant::now() - Duration::from_secs(60),
            clock,
            store_reload_failed: false,
            sound: crabby_notifications::SoundEngine::new(no_sound || demo),
        }
    }

    fn now(&self) -> i64 {
        match self.frozen_now {
            Some(t) => t,
            None => crabby_notifications::now_unix(),
        }
    }

    fn persist(&mut self) {
        if self.demo || self.store_reload_failed {
            // Never clobber a shared store whose reload failed;
            // tick retries the merge first, then persists any
            // local edits made meanwhile.
            return;
        }
        if let Some(sync) = &mut self.store_sync {
            // Merge-before-save: an external write since our
            // last sync is merged in, never overwritten. A
            // corrupt newer store refuses the save outright.
            match sync.save(&mut self.center) {
                Ok(()) => {
                    self.store_stat = self.store_path.as_ref().and_then(|p| store_stat_of(p));
                    self.last_store_check = Instant::now();
                    self.prune_selection();
                }
                Err(e) => {
                    self.store_reload_failed = true;
                    self.status = format!("Could not save: {e}");
                }
            }
        }
    }

    /// Selection/dialog/toast must not point at notifications
    /// an external merge removed.
    fn prune_selection(&mut self) {
        let live = |id: u64| self.center.get(id).is_some();
        if self.selected.map(|id| !live(id)).unwrap_or(false) {
            self.selected = self.center.items().first().map(|n| n.id);
        }
        if self.toast.map(|id| !live(id)).unwrap_or(false) {
            self.toast = None;
        }
        if let Dialog::Details(id) = self.dialog {
            if !live(id) {
                self.dialog = Dialog::None;
            }
        }
        let apps: std::collections::HashSet<&str> = self
            .center
            .items()
            .iter()
            .map(|n| n.app_id.as_str())
            .collect();
        self.collapsed_groups.retain(|a| apps.contains(a.as_str()));
    }

    /// Per-tick housekeeping: shared-store merge, expiry and
    /// snooze wake-ups. The merge is three-way, so unsaved
    /// local edits (read flags, focus override) survive an
    /// external write instead of being reloaded away.
    fn tick(&mut self) {
        if self.demo {
            return;
        }
        let mut was_reload_failed = false;
        if let Some(path) = self.store_path.clone() {
            let stat = store_stat_of(&path);
            // Stat gate keeps the per-frame tick cheap; the
            // periodic fingerprint catches same-stat rewrites.
            if stat != self.store_stat || self.last_store_check.elapsed() >= Duration::from_secs(2)
            {
                self.store_stat = stat;
                self.last_store_check = Instant::now();
                if let Some(sync) = &mut self.store_sync {
                    match sync.reload_if_changed(&mut self.center) {
                        Ok(merged) => {
                            was_reload_failed = self.store_reload_failed;
                            self.store_reload_failed = false;
                            if merged {
                                self.status = "Merged shared notification store changes.".into();
                                self.prune_selection();
                            }
                        }
                        Err(e) => {
                            // Fail closed: keep local state, do
                            // not persist over the unreadable
                            // store, retry on a later tick. The
                            // sync fingerprint has not advanced,
                            // so the change is not consumed.
                            self.store_reload_failed = true;
                            self.status = format!("Shared store reload failed ({e}); will retry.");
                        }
                    }
                }
            }
        }
        let now = self.now();
        // Weekday + minute-of-day for quiet hours/schedules
        // from the local clock (DST-aware zone when available).
        self.center.set_clock(now, &self.clock);
        let expired = self.center.expire_due(now);
        let woken = self.center.wake_due(now);
        if expired > 0 || !woken.is_empty() {
            if let Some(id) = woken.first() {
                self.toast = Some(*id);
                self.status = "A snoozed notification is back.".into();
            }
        }
        // Digest timer: a due summary delivers once focus is
        // off (deliver_due_digest defers under focus/DND and
        // never drains into a blocked digest app). A banner
        // outcome becomes the toast; a silent one still lands
        // in the inbox and is named in the status line.
        let digest_before = self.center.digest.len();
        let digest_outcome = self.center.deliver_due_digest(now, false);
        let digest_delivered = digest_outcome.delivered().is_some();
        if let Some((summary, outcome)) = digest_outcome.delivered() {
            if outcome.delivery.is_banner() {
                self.toast = outcome.id;
            }
            self.status = format!(
                "Digest: {} notification{} while you were away ({}).",
                summary.total,
                if summary.total == 1 { "" } else { "s" },
                outcome.delivery.label()
            );
            self.prune_selection();
        }
        if expired > 0
            || !woken.is_empty()
            || was_reload_failed
            || digest_delivered
            || self.center.digest.len() != digest_before
        {
            self.persist();
        }
        let _ = self.start;
    }

    fn click(&mut self, pt: Point) {
        if let Some(id) = self.hits.hit(pt).map(str::to_string) {
            self.activate(&id);
        }
    }

    fn send_test(&mut self) {
        const SAMPLES: [(&str, &str, &str, &str, Urgency); 4] = [
            (
                "crabby-mail",
                "Crabby Mail",
                "New message",
                "A teammate replied to the release checklist thread.",
                Urgency::Normal,
            ),
            (
                "crabby-backup",
                "Crabby Backup",
                "Snapshot verified",
                "The latest backup passed its integrity check.",
                Urgency::Low,
            ),
            (
                "crabby-calendar",
                "Crabby Calendar",
                "Standup in 10 minutes",
                "Daily sync with the shell team.",
                Urgency::Normal,
            ),
            (
                "crabby-security",
                "Crabby Security",
                "Password expires soon",
                "Your password expires in 3 days. Update it to keep access.",
                Urgency::Critical,
            ),
        ];
        let (app_id, app_name, title, body, urgency) = SAMPLES[self.test_counter % SAMPLES.len()];
        self.test_counter = self.test_counter.saturating_add(1);
        let now = self.now();
        let mut new = NewNotification::new(app_id, app_name, title, body)
            .urgency(urgency)
            .action("open", "Open");
        if self.demo {
            new.source = Source::Demo;
        }
        match self.center.post(new, now) {
            Ok(outcome) => {
                self.selected = outcome.id.or(self.selected);
                self.scroll = 0.0;
                let sound = self.sound.play_decision(
                    &outcome.sound,
                    urgency,
                    crabby_notifications::sound::now_ms(),
                );
                match &outcome.delivery {
                    Delivery::Banner => {
                        self.toast = outcome.id;
                        self.status = format!("{app_name}: {title} ({})", sound.label());
                    }
                    Delivery::Silent(why) => {
                        self.toast = None;
                        self.status = format!("Held silently: {why}. It is in the inbox.");
                    }
                    Delivery::Suppressed(why) => {
                        self.toast = None;
                        self.status = format!("Suppressed: {why}. Recorded in history.");
                    }
                }
            }
            Err(e) => self.status = e,
        }
        self.persist();
    }

    fn activate(&mut self, id: &str) {
        let now = self.now();
        if let Some(t) = id.strip_prefix("theme:") {
            if let Some(kind) = chrome::theme_from_str(t) {
                self.kind = kind;
            }
            return;
        }
        if let Some(app_id) = id.strip_prefix("toggle-group:") {
            if !self.collapsed_groups.remove(app_id) {
                self.collapsed_groups.insert(app_id.to_string());
            }
            return;
        }
        if let Some(t) = id.strip_prefix("tab:") {
            if let Ok(n) = t.parse::<usize>() {
                self.tab = n.min(TABS.len() - 1);
                self.scroll = 0.0;
            }
            return;
        }
        // Dialogs swallow everything except their own controls.
        if self.dialog != Dialog::None && !id.starts_with("dialog-") && !id.starts_with("confirm-")
        {
            return;
        }
        match id {
            "focus:off" => self.set_focus(FocusMode::Off),
            "focus:dnd" => self.set_focus(FocusMode::DoNotDisturb),
            "focus:focus" => self.set_focus(FocusMode::Focus),
            "quiet-toggle" => {
                self.center.quiet_hours.enabled = !self.center.quiet_hours.enabled;
                self.status = format!(
                    "Quiet hours {} ({}).",
                    if self.center.quiet_hours.enabled {
                        "on"
                    } else {
                        "off"
                    },
                    self.center.quiet_hours.label()
                );
                self.persist();
            }
            "send-test" => self.send_test(),
            "mark-all-read" => {
                let n = self.center.mark_all_read();
                self.status = format!("Marked {n} as read.");
                self.persist();
            }
            "clear-all" => self.dialog = Dialog::ClearAll,
            "clear-history" => self.dialog = Dialog::ClearHistory,
            "dialog-close" => self.dialog = Dialog::None,
            "confirm-clear-nocrit" => {
                let n = self.center.clear_all(now, false);
                self.dialog = Dialog::None;
                self.toast = None;
                self.status = format!("Cleared {n}; critical items kept. See History.");
                self.persist();
            }
            "confirm-clear-all" => {
                let n = self.center.clear_all(now, true);
                self.dialog = Dialog::None;
                self.toast = None;
                self.selected = None;
                self.status = format!("Cleared {n} notifications. See History.");
                self.persist();
            }
            "confirm-clear-history" => {
                let n = self.center.clear_history();
                self.dialog = Dialog::None;
                self.status = format!("History cleared ({n} entries).");
                self.persist();
            }
            "toast-close" => self.toast = None,
            _ => self.activate_item(id, now),
        }
    }

    fn set_focus(&mut self, mode: FocusMode) {
        self.center.focus = mode;
        self.toast = None;
        self.status = match mode {
            FocusMode::Off => "Focus off: banners show normally.".into(),
            FocusMode::DoNotDisturb => {
                "Do not disturb on: only critical notifications banner.".into()
            }
            FocusMode::Focus => {
                "Focus on: critical and allow-listed apps (Apps tab) banner.".into()
            }
        };
        self.persist();
    }

    fn activate_item(&mut self, id: &str, now: i64) {
        let mut parts = id.splitn(3, ':');
        let (verb, a, b) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        match verb {
            "card" => {
                if let Ok(nid) = a.parse::<u64>() {
                    self.selected = Some(nid);
                    self.center.mark_read(nid);
                }
            }
            "details" | "toast-open" => {
                if let Ok(nid) = a.parse::<u64>() {
                    self.selected = Some(nid);
                    self.dialog = Dialog::Details(nid);
                    self.toast = None;
                }
            }
            "dismiss" => {
                if let Ok(nid) = a.parse::<u64>() {
                    if self.center.dismiss(nid, now) {
                        self.status = "Dismissed. It is in History.".into();
                    }
                    if self.toast == Some(nid) {
                        self.toast = None;
                    }
                    self.persist();
                }
            }
            "snooze" => {
                if let Ok(nid) = a.parse::<u64>() {
                    match self.center.snooze(nid, 15, now) {
                        Ok(_) => self.status = "Snoozed for 15 minutes.".into(),
                        Err(e) => self.status = e,
                    }
                    if self.toast == Some(nid) {
                        self.toast = None;
                    }
                    self.persist();
                }
            }
            "action" => {
                if let Ok(nid) = a.parse::<u64>() {
                    match self.center.invoke_action(nid, b, now) {
                        Ok(action) => {
                            self.status = format!(
                                "Action \"{}\" recorded. App callback is not wired yet.",
                                action.label
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    if self.toast == Some(nid) {
                        self.toast = None;
                    }
                    self.persist();
                }
            }
            "clear-group" => {
                let n = self.center.clear_group(a, now);
                self.status = format!("Cleared {n} from that app. See History.");
                self.persist();
            }
            "app-toggle" => {
                // a = app_id (no colons), b = field
                if !matches!(
                    b,
                    "allowed" | "banners" | "allow_in_focus" | "keep_history" | "digest" | "sound"
                ) {
                    self.status = format!("Unknown permission field {b}.");
                    return;
                }
                if self.center.permission(a).is_none()
                    && self.center.permissions.len() >= crabby_notifications::model::MAX_PERMISSIONS
                {
                    self.status = "Permission table is full; cannot add that app.".into();
                    return;
                }
                let app_name = self
                    .center
                    .permission(a)
                    .map(|p| p.app_name.clone())
                    .unwrap_or_else(|| a.to_string());
                if b == "digest" {
                    let on = !self.center.permission(a).map(|p| p.digest).unwrap_or(true);
                    match self.center.set_app_digest(a, &app_name, on) {
                        Ok(dropped) => {
                            self.status = format!(
                                "{app_name}: Digest {}{}.",
                                if on { "on" } else { "off" },
                                if dropped > 0 {
                                    format!(" ({dropped} queued dropped)")
                                } else {
                                    String::new()
                                }
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    self.persist();
                    return;
                }
                let perm = self.center.permission_mut(a, &app_name);
                let (label, value) = match b {
                    "allowed" => {
                        perm.allowed = !perm.allowed;
                        ("Allowed", perm.allowed)
                    }
                    "banners" => {
                        perm.banners = !perm.banners;
                        ("Banners", perm.banners)
                    }
                    "allow_in_focus" => {
                        perm.allow_in_focus = !perm.allow_in_focus;
                        ("Banners in Focus", perm.allow_in_focus)
                    }
                    "sound" => {
                        perm.sound = !perm.sound;
                        ("Sound", perm.sound)
                    }
                    _ => {
                        perm.keep_history = !perm.keep_history;
                        ("Keep history", perm.keep_history)
                    }
                };
                self.status = format!("{app_name}: {label} {}.", if value { "on" } else { "off" });
                self.persist();
            }
            "digest-flush" => {
                let outcome = self.center.deliver_due_digest(now, true);
                if let Some((_, post)) = outcome.delivered() {
                    if post.delivery.is_banner() {
                        self.toast = post.id;
                    }
                    self.selected = post.id.or(self.selected);
                }
                self.status = outcome.label();
                self.persist();
            }
            "dialog-dismiss" => {
                if let Dialog::Details(nid) = self.dialog {
                    self.center.dismiss(nid, now);
                    self.status = "Dismissed. It is in History.".into();
                    self.persist();
                }
                self.dialog = Dialog::None;
            }
            "dialog-snooze" => {
                if let Dialog::Details(nid) = self.dialog {
                    let mins: i64 = a.parse().unwrap_or(15);
                    match self.center.snooze(nid, mins, now) {
                        Ok(_) => self.status = format!("Snoozed for {mins} minutes."),
                        Err(e) => self.status = e,
                    }
                    self.persist();
                }
                self.dialog = Dialog::None;
            }
            "dialog-action" => {
                if let Dialog::Details(nid) = self.dialog {
                    match self.center.invoke_action(nid, a, now) {
                        Ok(action) => {
                            self.status = format!(
                                "Action \"{}\" recorded. App callback is not wired yet.",
                                action.label
                            );
                        }
                        Err(e) => self.status = e,
                    }
                    self.persist();
                }
                self.dialog = Dialog::None;
            }
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let ids: Vec<u64> = self.center.items().iter().map(|n| n.id).collect();
        if ids.is_empty() {
            return;
        }
        let idx = self
            .selected
            .and_then(|s| ids.iter().position(|i| *i == s))
            .unwrap_or(0);
        let next = (idx as i32 + delta).clamp(0, ids.len() as i32 - 1) as usize;
        self.selected = Some(ids[next]);
        self.center.mark_read(ids[next]);
    }
}

// ---------- drawing ----------

fn urgency_color(u: Urgency, pal: &Pal) -> Color {
    // Normal blue lightens on dark surfaces (ink is light there).
    let dark_surface = pal.ink == chrome::hex(0xe9eff7) || pal.ink == chrome::hex(0xf2f6fb);
    match u {
        Urgency::Low => pal.faint,
        Urgency::Normal => {
            if dark_surface {
                chrome::hex(0x7fb2e8)
            } else {
                chrome::hex(0x2e6fb8)
            }
        }
        Urgency::Critical => pal.danger,
    }
}

/// Width a chrome button needs so its label never truncates:
/// measured label plus the density button padding on both
/// sides (the same padding `chrome::button` fits the label
/// inside) plus a small breathing margin for fake-bold.
/// Hardcoding `label + 40` broke as soon as the user's
/// padding slider moved `button_pad_x` past 20px.
fn btn_w(text: &Text, label: &str, size: f32) -> f32 {
    let pad_x = crabby_suite_ui::density::metrics().button_pad_x;
    text.width(label, size) + pad_x * 2.0 + 6.0
}

/// Deterministic per-app avatar color from the app id.
fn app_color(app_id: &str) -> Color {
    const COLORS: [u32; 6] = [0x2e6fb8, 0x1f7a4d, 0x7a4fa3, 0xb26a00, 0x0e7c86, 0xa03d63];
    let hash: usize = app_id.bytes().map(|b| b as usize).sum();
    chrome::hex(COLORS[hash % COLORS.len()])
}

fn avatar(text: &Text, p: &mut Painter, app_id: &str, app_name: &str, cx: f32, cy: f32, r: f32) {
    // Suite apps show their shared per-app tile icon (same as
    // the launcher); other apps keep the initial-letter disc.
    if let Some(icon) = crabby_suite_ui::icons::suite_icon_for_app_id(app_id) {
        crabby_suite_ui::icons::draw_app_tile_icon(
            text,
            p,
            icon.glyph,
            None,
            icon.tint(),
            Point::new(cx, cy),
            r * 2.0,
        );
        return;
    }
    p.circle(Point::new(cx, cy), r, app_color(app_id));
    let initial = app_name.chars().next().unwrap_or('?').to_string();
    text.draw_center(p, &initial, cx, cy + r * 0.38, r * 1.05, Color::WHITE, true);
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Notifications",
        "Inbox, focus modes, history and per-app permissions",
        app.kind,
        &pal,
        &mut app.hits,
    );
    let tabs_y = chrome::title_h() + 12.0;
    chrome::tab_strip(
        text,
        &mut p,
        16.0,
        tabs_y,
        &app.locale.tabs(),
        app.tab,
        &pal,
        app.hover,
        &mut app.hits,
    );
    // Unread badge on the Inbox tab area + demo chip.
    let now = app.now();
    let unread = app.center.unread(now);
    if unread > 0 {
        let label = format!("{unread} {}", app.locale.t("unread"));
        let cw = text.width(&label, 11.5) + 20.0;
        let r = Rect::new(w - 16.0 - cw, tabs_y + 5.0, cw, 24.0);
        p.rounded_rect(r, 12.0, CRAB);
        text.draw_center(
            &mut p,
            &label,
            r.x() + cw / 2.0,
            tabs_y + 21.5,
            11.5,
            Color::WHITE,
            true,
        );
    }
    if app.demo {
        let label = "DEMO DATA";
        let cw = text.width(label, 11.0) + 42.0;
        let unread_w = if unread > 0 {
            text.width(&format!("{unread} {}", app.locale.t("unread")), 11.5) + 28.0
        } else {
            0.0
        };
        let r = Rect::new(w - 16.0 - unread_w - cw, tabs_y + 6.0, cw, 22.0);
        p.rounded_rect(r, 11.0, CRAB.with_alpha(36));
        p.border(r, 11.0, 1.0, CRAB.with_alpha(140));
        text.draw_center(
            &mut p,
            label,
            r.x() + cw / 2.0,
            tabs_y + 21.0,
            11.0,
            CRAB,
            true,
        );
    }
    let cy = tabs_y + 46.0;
    let ch = h - chrome::status_h() - cy - 14.0;
    match app.tab {
        0 => draw_inbox(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        1 => draw_history(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        2 => draw_apps(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        _ => draw_platform(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
    }
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        "Linux D-Bus wired opt-in - see Platform tab",
        app.kind,
        &pal,
    );
    draw_toast(app, text, &mut p, w, &pal);
    draw_dialog(app, text, &mut p, w, h, &pal);
}

fn toggle(
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    on: bool,
    pal: &Pal,
    label: &str,
    label_w: f32,
) -> Rect {
    // Label left, switch right-aligned within label_w.
    let shown = text.fit(label, 12.5, label_w - 56.0);
    text.draw(p, &shown, x, y + 16.0, 12.5, pal.ink);
    let r = Rect::new(x + label_w - 46.0, y, 46.0, 24.0);
    p.rounded_rect(r, 12.0, if on { CRAB } else { pal.chip });
    if !on {
        p.border(r, 12.0, 1.0, pal.border);
    }
    let knob_x = if on { r.x() + 34.0 } else { r.x() + 12.0 };
    p.circle(Point::new(knob_x, y + 12.0), 9.0, Color::WHITE);
    r
}

#[allow(clippy::too_many_arguments)]
fn draw_inbox(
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
    let now = app.now();
    let side_w = 292.0;
    // ---- left column: focus + summary + actions ----
    let focus_card = Rect::new(x, y, side_w, 216.0);
    chrome::card(p, focus_card, pal, glass);
    chrome::heading(text, p, "Focus", x + 16.0, y + 30.0, pal);
    let effective = app.center.effective_focus();
    let modes = [
        (FocusMode::Off, "Off", "focus:off"),
        (FocusMode::DoNotDisturb, "Do not disturb", "focus:dnd"),
        (FocusMode::Focus, "Focus", "focus:focus"),
    ];
    let mut mx = x + 16.0;
    for (mode, label, id) in modes.iter() {
        let bw = btn_w(text, label, 12.0);
        let r = Rect::new(mx, y + 44.0, bw, 34.0);
        mx += bw + 6.0;
        let style = if app.center.focus == *mode {
            Btn::Accent
        } else {
            Btn::Normal
        };
        chrome::button(text, p, r, label, style, pal, r.contains(app.hover), 12.0);
        app.hits.push(r, *id);
    }
    let focus_note = match effective {
        FocusMode::Off => "Banners show for every allowed app.",
        FocusMode::DoNotDisturb => {
            "Only critical notifications banner. The rest wait here silently."
        }
        FocusMode::Focus => "Critical plus allow-listed apps banner (set per app in Apps).",
    };
    for (i, line) in text
        .wrap(focus_note, 12.5, side_w - 32.0, 2)
        .iter()
        .enumerate()
    {
        text.draw(
            p,
            line,
            x + 16.0,
            y + 102.0 + i as f32 * 17.0,
            12.5,
            pal.muted,
        );
    }
    // Quiet hours toggle.
    let qy = y + 140.0;
    let quiet_label = format!("Quiet hours {}", app.center.quiet_hours.label());
    let r = toggle(
        text,
        p,
        x + 16.0,
        qy,
        app.center.quiet_hours.enabled,
        pal,
        &quiet_label,
        side_w - 32.0,
    );
    app.hits.push(r, "quiet-toggle");
    text.draw(
        p,
        "Acts as do not disturb on schedule.",
        x + 16.0,
        qy + 44.0,
        11.5,
        pal.faint,
    );
    if effective != app.center.focus {
        text.draw(
            p,
            "Quiet hours are active right now.",
            x + 16.0,
            qy + 64.0,
            11.5,
            pal.warn,
        );
    }
    // Summary counts.
    let sy = y + 228.0;
    let summary = Rect::new(x, sy, side_w, 118.0);
    chrome::card(p, summary, pal, glass);
    chrome::heading(text, p, "Summary", x + 16.0, sy + 30.0, pal);
    let rows = [
        ("Unread", app.center.unread(now)),
        ("Snoozed", app.center.snoozed_count(now)),
        ("Critical", app.center.critical_count()),
        ("In history", app.center.history().len()),
    ];
    for (i, (label, value)) in rows.iter().enumerate() {
        let ry = sy + 52.0 + i as f32 * 17.0;
        text.draw(p, label, x + 16.0, ry, 12.5, pal.muted);
        text.draw_right(
            p,
            &value.to_string(),
            x + side_w - 16.0,
            ry,
            12.5,
            pal.ink,
            true,
        );
    }
    // Actions.
    let ay = sy + 130.0;
    let send = Rect::new(x, ay, side_w, 40.0);
    chrome::button_ex(
        text,
        p,
        send,
        "Send test notification",
        Btn::Accent,
        pal,
        chrome::BtnState {
            hover: send.contains(app.hover),
            pressed: false,
            focused: true,
        },
        13.5,
    );
    app.hits.push(send, "send-test");
    let half = (side_w - 8.0) / 2.0;
    let mark = Rect::new(x, ay + 48.0, half, 36.0);
    chrome::button(
        text,
        p,
        mark,
        "Mark all read",
        Btn::Normal,
        pal,
        mark.contains(app.hover),
        12.5,
    );
    app.hits.push(mark, "mark-all-read");
    let clear = Rect::new(x + half + 8.0, ay + 48.0, half, 36.0);
    chrome::button(
        text,
        p,
        clear,
        "Clear all",
        Btn::Danger,
        pal,
        clear.contains(app.hover),
        12.5,
    );
    app.hits.push(clear, "clear-all");
    // Digest card: queued silenced items, policy state and
    // a manual flush. Automatic delivery runs on the tick
    // once focus is off; this button forces it now.
    let dy = ay + 96.0;
    if dy + 150.0 <= y + h {
        let dcard = Rect::new(x, dy, side_w, 150.0);
        chrome::card(p, dcard, pal, glass);
        chrome::heading(text, p, app.locale.t("digest"), x + 16.0, dy + 30.0, pal);
        let status = app.center.digest_status(now);
        let queued_line = if !status.enabled {
            "Digest is off; silenced items wait in the inbox.".to_string()
        } else if status.queued == 0 {
            "Nothing silenced is waiting for a summary.".to_string()
        } else if status.deferred_by_focus {
            format!(
                "{} silenced waiting; summary delivers when focus ends.",
                status.queued
            )
        } else if status.due {
            format!("{} silenced waiting; summary is due.", status.queued)
        } else {
            format!("{} silenced waiting for the next summary.", status.queued)
        };
        for (i, line) in text
            .wrap(&queued_line, 12.5, side_w - 32.0, 2)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                x + 16.0,
                dy + 56.0 + i as f32 * 17.0,
                12.5,
                pal.muted,
            );
        }
        let policy_line = format!(
            "Every {} min, or at {} queued. Opt-out in Apps.",
            status.interval_secs / 60,
            status.flush_threshold
        );
        text.draw(
            p,
            &text.fit(&policy_line, 11.5, side_w - 32.0),
            x + 16.0,
            dy + 94.0,
            11.5,
            pal.faint,
        );
        let flush = Rect::new(x + 16.0, dy + 104.0, side_w - 32.0, 34.0);
        chrome::button(
            text,
            p,
            flush,
            app.locale.t("show_digest_now"),
            if status.queued > 0 {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            flush.contains(app.hover),
            12.5,
        );
        app.hits.push(flush, "digest-flush");
    }

    // ---- right column: grouped list ----
    let lx = x + side_w + 16.0;
    let lw = w - side_w - 16.0;
    if app.center.items().is_empty() {
        let r = Rect::new(lx, y, lw, 180.0);
        chrome::card(p, r, pal, glass);
        // Drawn bell: dome, clapper, slash-free (empty, not muted).
        let c = Point::new(lx + lw / 2.0, y + 62.0);
        p.circle(c, 26.0, pal.chip);
        p.circle_border(c, 26.0, 1.5, pal.border);
        p.rounded_rect(
            Rect::new(c.x - 11.0, c.y - 14.0, 22.0, 24.0),
            10.0,
            pal.muted,
        );
        p.fill_rect(Rect::new(c.x - 15.0, c.y + 8.0, 30.0, 4.0), pal.muted);
        p.circle(Point::new(c.x, c.y + 18.0), 4.0, pal.muted);
        text.draw_center(
            p,
            "All caught up",
            lx + lw / 2.0,
            y + 122.0,
            16.0,
            pal.ink,
            true,
        );
        text.draw_center(
            p,
            "No live notifications. Send a test, or check History.",
            lx + lw / 2.0,
            y + 146.0,
            12.5,
            pal.muted,
            false,
        );
        return;
    }
    let groups = app.center.groups();
    // Measure total height for scroll clamping.
    let card_h = 108.0;
    let group_h = 34.0;
    let total: f32 = groups
        .iter()
        .map(|g| {
            let shown = g
                .visible_ids(app.collapsed_groups.contains(&g.app_id))
                .len();
            group_h
                + shown as f32 * (card_h + 8.0)
                + if shown < g.notification_ids.len() {
                    24.0
                } else {
                    0.0
                }
                + 10.0
        })
        .sum();
    app.scroll = app.scroll.clamp(0.0, (total - h).max(0.0));
    p.push_clip(Rect::new(lx - 4.0, y - 4.0, lw + 8.0, h + 8.0));
    let mut cy = y - app.scroll;
    for group in &groups {
        if cy + group_h > y - 4.0 && cy < y + h {
            avatar(
                text,
                p,
                &group.app_id,
                &group.app_name,
                lx + 13.0,
                cy + 15.0,
                13.0,
            );
            text.draw_bold(p, &group.app_name, lx + 34.0, cy + 20.0, 14.0, pal.ink);
            let count = format!(
                "{} notification{}",
                group.notification_ids.len(),
                if group.notification_ids.len() == 1 {
                    ""
                } else {
                    "s"
                }
            );
            let name_w = text.width(&group.app_name, 14.0);
            text.draw(p, &count, lx + 42.0 + name_w, cy + 20.0, 12.0, pal.faint);
            if group.unread > 0 {
                p.circle(
                    Point::new(lx + 50.0 + name_w + text.width(&count, 12.0), cy + 15.0),
                    4.0,
                    CRAB,
                );
            }
            // Collapse/expand chevron on the group header,
            // left of the Clear button (sized to its label).
            let clear_w = btn_w(text, "Clear", 12.0);
            let collapsed = app.collapsed_groups.contains(&group.app_id);
            if group.notification_ids.len() > 1 {
                let chev = Rect::new(lx + lw - clear_w - 36.0, cy + 2.0, 28.0, 28.0);
                let c = chev.center();
                let ink = pal.muted;
                if collapsed {
                    p.line(
                        Point::new(c.x - 3.0, c.y - 5.0),
                        Point::new(c.x + 4.0, c.y),
                        1.8,
                        ink,
                    );
                    p.line(
                        Point::new(c.x + 4.0, c.y),
                        Point::new(c.x - 3.0, c.y + 5.0),
                        1.8,
                        ink,
                    );
                } else {
                    p.line(
                        Point::new(c.x - 5.0, c.y - 3.0),
                        Point::new(c.x, c.y + 4.0),
                        1.8,
                        ink,
                    );
                    p.line(
                        Point::new(c.x, c.y + 4.0),
                        Point::new(c.x + 5.0, c.y - 3.0),
                        1.8,
                        ink,
                    );
                }
                app.hits
                    .push(chev, format!("toggle-group:{}", group.app_id));
            }
            let clear_r = Rect::new(lx + lw - clear_w, cy + 2.0, clear_w, 28.0);
            chrome::button(
                text,
                p,
                clear_r,
                "Clear",
                Btn::Ghost,
                pal,
                clear_r.contains(app.hover),
                12.0,
            );
            if clear_r.y() >= y - 4.0 && clear_r.y() + 28.0 <= y + h + 4.0 {
                app.hits
                    .push(clear_r, format!("clear-group:{}", group.app_id));
            }
        }
        cy += group_h;
        let collapsed = app.collapsed_groups.contains(&group.app_id);
        let shown_ids: &[u64] = group.visible_ids(collapsed);
        for nid in shown_ids {
            let Some(n) = app.center.get(*nid).cloned() else {
                continue;
            };
            if cy + card_h > y - 4.0 && cy < y + h {
                draw_notification_card(app, text, p, &n, lx, cy, lw, card_h, pal, glass, now);
            }
            cy += card_h + 8.0;
        }
        if collapsed && group.notification_ids.len() > 1 {
            let label = format!("+{} more from {}", group.hidden_count(true), group.app_name);
            let pill_w = text.width(&label, 11.5) + 28.0;
            let pill = Rect::new(lx + 18.0, cy - 4.0, pill_w, 22.0);
            if pill.y() < y + h {
                p.rounded_rect(pill, 11.0, pal.chip);
                p.border(pill, 11.0, 1.0, pal.border);
                text.draw_center(
                    p,
                    &label,
                    pill.center().x,
                    pill.y() + 15.5,
                    11.5,
                    pal.muted,
                    false,
                );
                app.hits
                    .push(pill, format!("toggle-group:{}", group.app_id));
            }
            cy += 24.0;
        }
        cy += 10.0;
    }
    p.pop_clip();
    // Scrollbar.
    if total > h {
        let track = Rect::new(lx + lw + 2.0, y, 5.0, h);
        p.rounded_rect(track, 2.5, pal.chip);
        let thumb_h = (h * h / total).max(40.0);
        let thumb_y = y + (h - thumb_h) * (app.scroll / (total - h).max(1.0));
        p.rounded_rect(Rect::new(track.x(), thumb_y, 5.0, thumb_h), 2.5, pal.faint);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_notification_card(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    n: &Notification,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    pal: &Pal,
    glass: bool,
    now: i64,
) {
    let r = Rect::new(x, y, w, h);
    chrome::card(p, r, pal, glass);
    if app.selected == Some(n.id) {
        p.border(r, 10.0, 1.8, CRAB);
    }
    // Urgency stripe.
    p.rounded_rect(
        Rect::new(x, y + 10.0, 5.0, h - 20.0),
        2.5,
        urgency_color(n.urgency, pal),
    );
    let tx = x + 18.0;
    let snoozed = n.is_snoozed(now);
    // Title row: title left, urgency chip + time right.
    let time_label = if snoozed {
        format!(
            "Snoozed {}",
            future_label(now, n.snoozed_until_unix.unwrap_or(now))
        )
    } else {
        relative_label(now, n.created_unix)
    };
    let chip_label = n.urgency.label();
    let chip_w = text.width(chip_label, 11.0) + 16.0;
    let time_w = text.width(&time_label, 11.5);
    let title_max = w - 36.0 - chip_w - time_w - 24.0;
    let title = text.fit(&n.title, 14.5, title_max);
    text.draw_bold(
        p,
        &title,
        tx,
        y + 26.0,
        14.5,
        if n.read { pal.muted } else { pal.ink },
    );
    if !n.read {
        p.circle(Point::new(tx - 8.0, y + 21.0), 3.5, CRAB);
    }
    let chip_r = Rect::new(x + w - 14.0 - chip_w, y + 12.0, chip_w, 20.0);
    p.rounded_rect(chip_r, 10.0, urgency_color(n.urgency, pal).with_alpha(30));
    text.draw_center(
        p,
        chip_label,
        chip_r.x() + chip_w / 2.0,
        y + 26.0,
        11.0,
        urgency_color(n.urgency, pal),
        true,
    );
    text.draw_right(
        p,
        &time_label,
        chip_r.x() - 10.0,
        y + 26.0,
        11.5,
        pal.faint,
        false,
    );
    // Body, two lines max.
    let body_lines = text.wrap(&n.body, 12.5, w - 36.0, 2);
    for (i, line) in body_lines.iter().enumerate() {
        text.draw(p, line, tx, y + 47.0 + i as f32 * 15.0, 12.5, pal.muted);
    }
    // Footer: actions left, Details/Snooze/Dismiss right.
    // Measure the right cluster first so the inline actions
    // get the remaining budget instead of a fixed cap that
    // truncated long labels.
    let fy = y + h - 42.0;
    let right_labels = [
        ("Dismiss", format!("dismiss:{}", n.id)),
        ("Snooze 15m", format!("snooze:{}", n.id)),
        ("Details", format!("details:{}", n.id)),
    ];
    let right_w: f32 = right_labels
        .iter()
        .map(|(label, _)| btn_w(text, label, 12.0) + 8.0)
        .sum();
    let actions_right = x + w - 14.0 - right_w - 12.0;
    let mut bx = tx;
    for action in n.actions.iter().take(2) {
        let bw = btn_w(text, &action.label, 12.0).min((actions_right - bx).max(0.0));
        if bw < 48.0 {
            break;
        }
        let br = Rect::new(bx, fy, bw, 30.0);
        chrome::button(
            text,
            p,
            br,
            &action.label,
            Btn::Selected,
            pal,
            br.contains(app.hover),
            12.0,
        );
        app.hits.push(br, format!("action:{}:{}", n.id, action.id));
        bx += bw + 8.0;
    }
    if let Some(key) = &n.group_key {
        let thread = format!("Thread: {key}");
        if bx + 2.0 + text.width(&thread, 11.5) <= actions_right {
            text.draw(p, &thread, bx + 2.0, fy + 19.0, 11.5, pal.faint);
        }
    }
    let mut rx = x + w - 14.0;
    for (label, id) in right_labels {
        let bw = btn_w(text, label, 12.0);
        rx -= bw;
        let br = Rect::new(rx, fy, bw, 30.0);
        let style = if label == "Dismiss" {
            Btn::Danger
        } else {
            Btn::Normal
        };
        chrome::button(text, p, br, label, style, pal, br.contains(app.hover), 12.0);
        app.hits.push(br, id);
        rx -= 8.0;
    }
    // Whole card selects (registered last in draw order would
    // win hits, so register first next frame is impossible;
    // instead the card hit is only added when the click misses
    // buttons because Hits prefers the last pushed. Push the
    // card rect now and re-push buttons is wasteful; the title
    // area hit below covers selection.)
    let title_hit = Rect::new(x, y, w, 36.0);
    app.hits.push(title_hit, format!("card:{}", n.id));
}

#[allow(clippy::too_many_arguments)]
fn draw_history(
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
    let now = app.now();
    chrome::heading(text, p, "Closed notifications", x, y + 16.0, pal);
    let note = "Dismissed, expired, cleared and suppressed items land here. \
                Apps can opt out of history in the Apps tab.";
    text.draw(
        p,
        &text.fit(note, 12.5, w - 190.0),
        x,
        y + 38.0,
        12.5,
        pal.muted,
    );
    let clear_w = btn_w(text, "Clear history", 12.5).max(150.0);
    let clear = Rect::new(x + w - clear_w, y, clear_w, 34.0);
    chrome::button(
        text,
        p,
        clear,
        "Clear history",
        Btn::Danger,
        pal,
        clear.contains(app.hover),
        12.5,
    );
    app.hits.push(clear, "clear-history");
    let list_y = y + 54.0;
    let list_h = h - 54.0;
    if app.center.history().is_empty() {
        let r = Rect::new(x, list_y, w, 120.0);
        chrome::card(p, r, pal, glass);
        text.draw_center(
            p,
            "No history yet",
            x + w / 2.0,
            list_y + 54.0,
            15.0,
            pal.ink,
            true,
        );
        text.draw_center(
            p,
            "Closed notifications will appear here with the reason they closed.",
            x + w / 2.0,
            list_y + 78.0,
            12.5,
            pal.muted,
            false,
        );
        return;
    }
    let row_h = 58.0;
    let total = app.center.history().len() as f32 * (row_h + 8.0);
    app.scroll = app.scroll.clamp(0.0, (total - list_h).max(0.0));
    p.push_clip(Rect::new(x - 4.0, list_y - 4.0, w + 8.0, list_h + 8.0));
    let mut cy = list_y - app.scroll;
    for entry in app.center.history().to_vec() {
        if cy + row_h > list_y - 4.0 && cy < list_y + list_h {
            let r = Rect::new(x, cy, w, row_h);
            chrome::card(p, r, pal, glass);
            p.rounded_rect(
                Rect::new(x, cy + 9.0, 5.0, row_h - 18.0),
                2.5,
                urgency_color(entry.urgency, pal),
            );
            avatar(
                text,
                p,
                &entry.app_id,
                &entry.app_name,
                x + 34.0,
                cy + row_h / 2.0,
                15.0,
            );
            let reason = entry.reason.label();
            let reason_w = text.width(&reason, 11.5) + 20.0;
            let title = text.fit(&entry.title, 14.0, w - 220.0 - reason_w);
            text.draw_bold(p, &title, x + 60.0, cy + 25.0, 14.0, pal.ink);
            let sub = format!(
                "{}  ·  {}  ·  closed {}",
                entry.app_name,
                entry.source.label(),
                relative_label(now, entry.closed_unix)
            );
            text.draw(
                p,
                &text.fit(&sub, 12.0, w - 220.0 - reason_w),
                x + 60.0,
                cy + 45.0,
                12.0,
                pal.muted,
            );
            let chip = Rect::new(x + w - 14.0 - reason_w, cy + 17.0, reason_w, 24.0);
            p.rounded_rect(chip, 12.0, pal.chip);
            text.draw_center(
                p,
                &reason,
                chip.x() + reason_w / 2.0,
                cy + 33.0,
                11.5,
                pal.muted,
                false,
            );
        }
        cy += row_h + 8.0;
    }
    p.pop_clip();
}

#[allow(clippy::too_many_arguments)]
fn draw_apps(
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
    chrome::heading(text, p, "Per-app permissions", x, y + 16.0, pal);
    // Demo/render never plays, but its Apps note shows the
    // product copy, not the demo kill switch.
    let note = if app.demo || app.sound.enabled() {
        "Unknown apps are allowed on first post and appear here. Blocked apps \
         are recorded in History. Sound on plays a chime (or the sender's theme \
         sound); sound off banners silently."
    } else {
        "Unknown apps are allowed on first post and appear here. Blocked apps \
         are recorded in History. Sound is disabled (--no-sound or environment)."
    };
    text.draw(p, &text.fit(note, 12.5, w), x, y + 38.0, 12.5, pal.muted);
    let list_y = y + 54.0;
    let list_h = h - 54.0;
    // Column headers for the six toggles.
    let cols = [
        app.locale.t("allowed"),
        app.locale.t("banners"),
        app.locale.t("in_focus"),
        app.locale.t("keep_history"),
        app.locale.t("digest"),
        app.locale.t("sound"),
    ];
    let col_w = 96.0;
    let cols_x = x + w - col_w * 6.0 - 8.0;
    for (i, label) in cols.iter().enumerate() {
        text.draw_right(
            p,
            label,
            cols_x + (i as f32 + 1.0) * col_w - 14.0,
            list_y + 14.0,
            12.0,
            pal.faint,
            true,
        );
    }
    let rows_y = list_y + 24.0;
    let row_h = 62.0;
    let perms = app.center.permissions.clone();
    let total = perms.len() as f32 * (row_h + 8.0);
    app.scroll = app.scroll.clamp(0.0, (total - (list_h - 24.0)).max(0.0));
    p.push_clip(Rect::new(x - 4.0, rows_y - 4.0, w + 8.0, list_h - 20.0));
    let mut cy = rows_y - app.scroll;
    for perm in &perms {
        if cy + row_h > rows_y - 4.0 && cy < rows_y + list_h {
            let r = Rect::new(x, cy, w, row_h);
            chrome::card(p, r, pal, glass);
            avatar(
                text,
                p,
                &perm.app_id,
                &perm.app_name,
                x + 34.0,
                cy + row_h / 2.0,
                16.0,
            );
            let name = text.fit(&perm.app_name, 14.5, cols_x - x - 76.0);
            text.draw_bold(p, &name, x + 62.0, cy + 28.0, 14.5, pal.ink);
            text.draw(p, &perm.app_id, x + 62.0, cy + 48.0, 11.5, pal.faint);
            let values = [
                ("allowed", perm.allowed),
                ("banners", perm.banners),
                ("allow_in_focus", perm.allow_in_focus),
                ("keep_history", perm.keep_history),
                ("digest", perm.digest),
                ("sound", perm.sound),
            ];
            for (i, (field, on)) in values.iter().enumerate() {
                let tx = cols_x + i as f32 * col_w;
                // Switch only (label is the column header).
                let sr = Rect::new(tx + col_w - 60.0, cy + 19.0, 46.0, 24.0);
                p.rounded_rect(sr, 12.0, if *on { CRAB } else { pal.chip });
                if !on {
                    p.border(sr, 12.0, 1.0, pal.border);
                }
                let knob_x = if *on { sr.x() + 34.0 } else { sr.x() + 12.0 };
                p.circle(Point::new(knob_x, cy + 31.0), 9.0, Color::WHITE);
                if sr.y() >= rows_y - 4.0 && sr.y() + 24.0 <= rows_y + list_h {
                    app.hits
                        .push(sr, format!("app-toggle:{}:{}", perm.app_id, field));
                }
            }
        }
        cy += row_h + 8.0;
    }
    p.pop_clip();
    if perms.is_empty() {
        text.draw(
            p,
            "No apps have posted yet.",
            x,
            rows_y + 24.0,
            13.0,
            pal.muted,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_platform(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    _h: f32,
    pal: &Pal,
    glass: bool,
) {
    chrome::heading(text, p, "Platform bridges", x, y + 16.0, pal);
    let note = "Honest status: Linux D-Bus is wired opt-in (--serve-dbus owns the name \
                politely; GUI and server centers not merged yet). Windows/macOS are stubs.";
    text.draw(p, &text.fit(note, 12.5, w), x, y + 38.0, 12.5, pal.muted);
    let mut cy = y + 54.0;
    for bridge in all_bridges() {
        let summary_lines = text.wrap(bridge.summary, 12.5, w - 36.0, 2);
        let card_h = 140.0 + summary_lines.len() as f32 * 17.0;
        let r = Rect::new(x, cy, w, card_h);
        chrome::card(p, r, pal, glass);
        text.draw_bold(p, bridge.platform, x + 18.0, cy + 30.0, 16.0, pal.ink);
        let mech_x = x + 18.0 + text.width(bridge.platform, 16.0) + 12.0;
        text.draw(p, bridge.mechanism, mech_x, cy + 30.0, 12.5, pal.muted);
        // Stub chip, top right.
        let label = bridge.status.label();
        let cw = text.width(label, 11.0) + 20.0;
        let chip = Rect::new(x + w - 16.0 - cw, cy + 14.0, cw, 24.0);
        p.rounded_rect(chip, 12.0, pal.warn.with_alpha(32));
        p.border(chip, 12.0, 1.0, pal.warn.with_alpha(150));
        text.draw_center(
            p,
            label,
            chip.x() + cw / 2.0,
            cy + 30.0,
            11.0,
            pal.warn,
            true,
        );
        for (i, line) in summary_lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 18.0,
                cy + 56.0 + i as f32 * 17.0,
                12.5,
                pal.muted,
            );
        }
        // Next steps, two columns.
        let steps_y = cy + 72.0 + summary_lines.len() as f32 * 17.0;
        text.draw_bold(p, "Next steps", x + 18.0, steps_y, 12.0, pal.ink);
        let col_w = (w - 48.0) / 2.0;
        for (i, step) in bridge.next_steps.iter().enumerate() {
            let sx = x + 18.0 + (i % 2) as f32 * (col_w + 12.0);
            let sy = steps_y + 22.0 + (i / 2) as f32 * 20.0;
            p.circle(Point::new(sx + 4.0, sy - 4.0), 2.5, CRAB);
            text.draw(
                p,
                &text.fit(step, 12.0, col_w - 18.0),
                sx + 14.0,
                sy,
                12.0,
                pal.muted,
            );
        }
        cy += card_h + 12.0;
    }
    let _ = app;
}

/// Banner toast, top-right. Opaque navy in every theme so it
/// reads over any content, like an OS banner.
fn draw_toast(app: &mut App, text: &Text, p: &mut Painter, w: f32, pal: &Pal) {
    if app.dialog != Dialog::None || app.tab != 0 {
        return;
    }
    let Some(n) = app.toast.and_then(|id| app.center.get(id).cloned()) else {
        return;
    };
    let tw = 384.0;
    let th = 114.0;
    let x = w - 16.0 - tw;
    let y = chrome::title_h() + 56.0;
    let r = Rect::new(x, y, tw, th);
    p.shadow(
        r,
        14.0,
        Point::new(0.0, 5.0),
        14.0,
        Color::BLACK.with_alpha(70),
    );
    p.rounded_rect(r, 14.0, chrome::hex(0x10243e));
    p.border(r, 14.0, 1.4, CRAB);
    avatar(text, p, &n.app_id, &n.app_name, x + 30.0, y + 32.0, 16.0);
    let app_label = text.fit(&n.app_name.to_ascii_uppercase(), 10.5, tw - 120.0);
    text.draw_bold(p, &app_label, x + 56.0, y + 24.0, 10.5, CRAB);
    text.draw_right(
        p,
        "now",
        x + tw - 42.0,
        y + 24.0,
        11.0,
        Color::WHITE.with_alpha(160),
        false,
    );
    // Close X (drawn lines, no emoji/glyph font reliance).
    let cx = x + tw - 22.0;
    let cy = y + 20.0;
    p.line(
        Point::new(cx - 5.0, cy - 5.0),
        Point::new(cx + 5.0, cy + 5.0),
        2.0,
        Color::WHITE.with_alpha(200),
    );
    p.line(
        Point::new(cx + 5.0, cy - 5.0),
        Point::new(cx - 5.0, cy + 5.0),
        2.0,
        Color::WHITE.with_alpha(200),
    );
    app.hits
        .push(Rect::new(cx - 12.0, cy - 12.0, 24.0, 24.0), "toast-close");
    let title = text.fit(&n.title, 14.5, tw - 72.0);
    text.draw_bold(p, &title, x + 56.0, y + 46.0, 14.5, Color::WHITE);
    let body = text.fit(&n.body, 12.5, tw - 72.0);
    text.draw(
        p,
        &body,
        x + 56.0,
        y + 66.0,
        12.5,
        Color::WHITE.with_alpha(205),
    );
    // Footer actions.
    let fy = y + th - 42.0;
    let mut bx = x + 16.0;
    if let Some(action) = n.actions.first() {
        let bw = btn_w(text, &action.label, 12.0);
        let br = Rect::new(bx, fy, bw, 28.0);
        chrome::button(
            text,
            p,
            br,
            &action.label,
            Btn::Accent,
            pal,
            br.contains(app.hover),
            12.0,
        );
        app.hits.push(br, format!("action:{}:{}", n.id, action.id));
        bx += bw + 8.0;
    }
    let open = Rect::new(bx, fy, btn_w(text, "Open", 12.0), 28.0);
    chrome::button(
        text,
        p,
        open,
        "Open",
        Btn::Normal,
        pal,
        open.contains(app.hover),
        12.0,
    );
    app.hits.push(open, format!("toast-open:{}", n.id));
    let snooze_label = "Snooze";
    let sw = btn_w(text, snooze_label, 12.0);
    let sr = Rect::new(x + tw - 16.0 - sw, fy, sw, 28.0);
    chrome::button(
        text,
        p,
        sr,
        snooze_label,
        Btn::Normal,
        pal,
        sr.contains(app.hover),
        12.0,
    );
    app.hits.push(sr, format!("snooze:{}", n.id));
}

/// Modal dialog. Always opaque (paper surface), including in
/// Glass, per the suite rule: glass chrome only.
fn draw_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    if app.dialog == Dialog::None {
        return;
    }
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(96));
    // Only dialog controls are clickable: drop earlier hits.
    app.hits.clear();
    let now = app.now();
    match &app.dialog.clone() {
        Dialog::Details(nid) => {
            let Some(n) = app.center.get(*nid).cloned() else {
                return;
            };
            let dw = 580.0f32.min(w - 48.0);
            let dh = 416.0;
            let x = (w - dw) / 2.0;
            let y = (h - dh) / 2.0;
            let r = Rect::new(x, y, dw, dh);
            p.shadow(
                r,
                16.0,
                Point::new(0.0, 6.0),
                18.0,
                Color::BLACK.with_alpha(80),
            );
            p.rounded_rect(r, 16.0, pal.paper);
            p.border(r, 16.0, 1.0, pal.border);
            avatar(text, p, &n.app_id, &n.app_name, x + 38.0, y + 40.0, 19.0);
            let title = text.fit(&n.title, 17.0, dw - 110.0);
            text.draw_bold(p, &title, x + 70.0, y + 38.0, 17.0, pal.ink);
            let sub = format!(
                "{}  ·  {}  ·  {}",
                n.app_name,
                n.urgency.label(),
                relative_label(now, n.created_unix)
            );
            text.draw(p, &sub, x + 70.0, y + 60.0, 12.5, pal.muted);
            let body_lines = text.wrap(&n.body, 13.5, dw - 56.0, 4);
            for (i, line) in body_lines.iter().enumerate() {
                text.draw(p, line, x + 28.0, y + 98.0 + i as f32 * 19.0, 13.5, pal.ink);
            }
            // Metadata rows.
            let meta = [
                ("Source", n.source.label().to_string()),
                (
                    "Category",
                    n.category.clone().unwrap_or_else(|| "none".into()),
                ),
                (
                    "Expires",
                    match n.expires_unix {
                        Some(t) if n.urgency != Urgency::Critical => future_label(now, t),
                        _ => "never (critical or persistent)".into(),
                    },
                ),
                ("Sound", n.sound.label()),
                (
                    "State",
                    if n.is_snoozed(now) {
                        format!(
                            "snoozed {}",
                            future_label(now, n.snoozed_until_unix.unwrap_or(now))
                        )
                    } else if n.read {
                        "read".into()
                    } else {
                        "unread".into()
                    },
                ),
            ];
            let my = y + 98.0 + body_lines.len() as f32 * 19.0 + 22.0;
            for (i, (label, value)) in meta.iter().enumerate() {
                let ry = my + i as f32 * 22.0;
                text.draw(p, label, x + 28.0, ry, 12.5, pal.faint);
                text.draw(p, value, x + 128.0, ry, 12.5, pal.ink);
            }
            // Action buttons row.
            let ay = y + dh - 104.0;
            let mut bx = x + 28.0;
            for action in n.actions.iter().take(3) {
                let bw = btn_w(text, &action.label, 12.5).min(240.0);
                let br = Rect::new(bx, ay, bw, 34.0);
                chrome::button(
                    text,
                    p,
                    br,
                    &action.label,
                    Btn::Selected,
                    pal,
                    br.contains(app.hover),
                    12.5,
                );
                app.hits.push(br, format!("dialog-action:{}", action.id));
                bx += bw + 8.0;
            }
            if n.actions.is_empty() {
                text.draw(
                    p,
                    "No actions on this notification.",
                    x + 28.0,
                    ay + 22.0,
                    12.5,
                    pal.faint,
                );
            }
            // Bottom row: snooze options, dismiss, close.
            let by = y + dh - 54.0;
            let mut bx = x + 28.0;
            for (label, id) in [
                ("Snooze 15m", "dialog-snooze:15"),
                ("Snooze 1h", "dialog-snooze:60"),
            ] {
                let bw = btn_w(text, label, 12.5);
                let br = Rect::new(bx, by, bw, 36.0);
                chrome::button(
                    text,
                    p,
                    br,
                    label,
                    Btn::Normal,
                    pal,
                    br.contains(app.hover),
                    12.5,
                );
                app.hits.push(br, id);
                bx += bw + 8.0;
            }
            let close_w = btn_w(text, "Close", 12.5).max(92.0);
            let dismiss_w = btn_w(text, "Dismiss", 12.5).max(104.0);
            let dismiss_r = Rect::new(
                x + dw - 28.0 - close_w - 8.0 - dismiss_w,
                by,
                dismiss_w,
                36.0,
            );
            chrome::button(
                text,
                p,
                dismiss_r,
                "Dismiss",
                Btn::Danger,
                pal,
                dismiss_r.contains(app.hover),
                12.5,
            );
            app.hits.push(dismiss_r, "dialog-dismiss");
            let close_r = Rect::new(x + dw - 28.0 - close_w, by, close_w, 36.0);
            chrome::button(
                text,
                p,
                close_r,
                "Close",
                Btn::Accent,
                pal,
                close_r.contains(app.hover),
                12.5,
            );
            app.hits.push(close_r, "dialog-close");
        }
        Dialog::ClearAll => {
            let critical = app.center.critical_count();
            let total = app.center.items().len();
            confirm_dialog(
                app,
                text,
                p,
                w,
                h,
                pal,
                "Clear all notifications?",
                &format!(
                    "{total} live notifications will move to History. \
                     {critical} critical item(s) can be kept."
                ),
                &[
                    ("Keep critical", "confirm-clear-nocrit", Btn::Accent),
                    ("Clear everything", "confirm-clear-all", Btn::Danger),
                    ("Cancel", "dialog-close", Btn::Normal),
                ],
            );
        }
        Dialog::ClearHistory => {
            let total = app.center.history().len();
            confirm_dialog(
                app,
                text,
                p,
                w,
                h,
                pal,
                "Clear history?",
                &format!("{total} history entries will be deleted permanently."),
                &[
                    ("Clear history", "confirm-clear-history", Btn::Danger),
                    ("Cancel", "dialog-close", Btn::Normal),
                ],
            );
        }
        Dialog::None => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn confirm_dialog(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    pal: &Pal,
    title: &str,
    body: &str,
    buttons: &[(&str, &str, Btn)],
) {
    let dw = 520.0f32.min(w - 48.0);
    let dh = 212.0;
    let x = (w - dw) / 2.0;
    let y = (h - dh) / 2.0;
    let r = Rect::new(x, y, dw, dh);
    p.shadow(
        r,
        16.0,
        Point::new(0.0, 6.0),
        18.0,
        Color::BLACK.with_alpha(80),
    );
    p.rounded_rect(r, 16.0, pal.paper);
    p.border(r, 16.0, 1.0, pal.border);
    chrome::crab_mark(p, Point::new(x + 36.0, y + 40.0), 14.0, CRAB);
    text.draw_bold(p, title, x + 64.0, y + 46.0, 16.5, pal.ink);
    for (i, line) in text.wrap(body, 13.0, dw - 56.0, 3).iter().enumerate() {
        text.draw(
            p,
            line,
            x + 28.0,
            y + 84.0 + i as f32 * 19.0,
            13.0,
            pal.muted,
        );
    }
    let by = y + dh - 58.0;
    let mut bx = x + dw - 28.0;
    for (label, id, style) in buttons.iter().rev() {
        let bw = btn_w(text, label, 12.5);
        bx -= bw;
        let br = Rect::new(bx, by, bw, 38.0);
        chrome::button(
            text,
            p,
            br,
            label,
            *style,
            pal,
            br.contains(app.hover),
            12.5,
        );
        app.hits.push(br, *id);
        bx -= 8.0;
    }
}

/// Drive the frozen demo app into a named screenshot state.
/// Unknown names (and None) leave the demo untouched. Each
/// state goes through the same fields/actions the window
/// uses, so the render cannot show a state the app cannot
/// reach. The canonical suite shot already covers the demo
/// Inbox with its banner toast; these cover the surfaces it
/// does not: History, per-app permissions, and Do Not
/// Disturb holding a new arrival silently.
fn apply_render_state(app: &mut App, state: Option<&str>) {
    match state {
        Some("history") => {
            // Demo seed closes items by expiry, dismissal and
            // action, so the reason chips differ per row.
            app.tab = 1;
            app.toast = None;
            app.scroll = 0.0;
            app.status = "History: closed notifications keep the reason they closed.".into();
        }
        Some("apps") => {
            app.tab = 2;
            app.toast = None;
            app.scroll = 0.0;
            // Tighten two rows through the real toggle path so
            // the shot shows more than the all-allowed default:
            // Store blocked outright, Backup bannerless. The
            // Calendar row keeps its seeded allow-in-Focus.
            app.activate("app-toggle:crabby-store:allowed");
            app.activate("app-toggle:crabby-backup:banners");
            app.activate("app-toggle:crabby-backup:sound");
            app.status = "Per-app permissions: Store blocked, Backup banners and sound off.".into();
        }
        Some("dnd") => {
            app.tab = 0;
            app.scroll = 0.0;
            // Real activation paths: Do Not Disturb on, quiet
            // hours on, then a test arrival, which the model
            // holds silently instead of bannering (critical
            // items still would). Status is send_test's own.
            app.activate("focus:dnd");
            app.activate("quiet-toggle");
            app.send_test();
        }
        _ => {}
    }
}

// ---------- args + main ----------

struct Args {
    serve_dbus: bool,
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    tab: Option<usize>,
    store: Option<PathBuf>,
    focus: Option<FocusMode>,
    dialog: Option<String>,
    locale: Option<Locale>,
    post: Option<PostArgs>,
    summary: bool,
    digest: Option<String>,
    digest_interval: Option<i64>,
    digest_threshold: Option<usize>,
    digest_max_age: Option<i64>,
    digest_opt: Option<(String, bool)>,
    sound_opt: Option<(String, bool)>,
    no_sound: bool,
    sound_volume: Option<u8>,
    sound_device: Option<String>,
    sound_test: Option<Urgency>,
    sound_test_name: Option<String>,
    digest_daemon: bool,
    digest_once: bool,
    digest_poll_secs: Option<u64>,
    digest_dry_run: bool,
    dump_a11y: bool,
    offset_min: Option<i32>,
    tz_name: Option<String>,
}

#[derive(Default)]
struct PostArgs {
    app_id: String,
    app_name: Option<String>,
    title: String,
    body: String,
    urgency: Option<Urgency>,
    group: Option<String>,
    category: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        serve_dbus: false,
        theme: None,
        render: None,
        demo: false,
        help: false,
        tab: None,
        store: None,
        focus: None,
        dialog: None,
        locale: None,
        post: None,
        summary: false,
        digest: None,
        digest_interval: None,
        digest_threshold: None,
        digest_max_age: None,
        digest_opt: None,
        sound_opt: None,
        no_sound: false,
        sound_volume: None,
        sound_device: None,
        sound_test: None,
        sound_test_name: None,
        digest_daemon: false,
        digest_once: false,
        digest_poll_secs: None,
        digest_dry_run: false,
        dump_a11y: false,
        offset_min: None,
        tz_name: None,
    };
    // Bounded argv: count and per-argument length caps, and
    // error messages never echo a hostile value wholesale.
    fn echo(v: &str) -> String {
        let capped: String = v.chars().take(64).collect();
        if v.chars().count() > 64 {
            format!("{capped:?}...")
        } else {
            format!("{capped:?}")
        }
    }
    fn flag(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {}", echo(v))),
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
    let mut seen_post_fields: Vec<&'static str> = Vec::new();
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    while let Some(arg) = it.next() {
        count += 1;
        if count > 64 {
            return Err("too many arguments (try --help)".into());
        }
        if arg.len() > 16_384 {
            return Err("argument too long".into());
        }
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
            if v.len() > 16_384 {
                return Err(format!("{name} value too long"));
            }
            Ok(v)
        };
        // Post sub-fields: each at most once.
        macro_rules! post_field {
            ($name:literal) => {{
                dup(seen_post_fields.contains(&$name), $name)?;
                seen_post_fields.push($name);
                value(&mut it, $name, false)?
            }};
        }
        match key.as_str() {
            "--help" | "-h" => {
                flag(&inline, "--help")?;
                dup(a.help, "--help")?;
                a.help = true;
            }
            "--serve-dbus" => {
                flag(&inline, "--serve-dbus")?;
                dup(a.serve_dbus, "--serve-dbus")?;
                a.serve_dbus = true;
            }
            "--demo" => {
                flag(&inline, "--demo")?;
                dup(a.demo, "--demo")?;
                a.demo = true;
            }
            "--summary" => {
                flag(&inline, "--summary")?;
                dup(a.summary, "--summary")?;
                a.summary = true;
            }
            "--dump-a11y" => {
                flag(&inline, "--dump-a11y")?;
                dup(a.dump_a11y, "--dump-a11y")?;
                a.dump_a11y = true;
            }
            "--post" => {
                flag(&inline, "--post")?;
                dup(a.post.is_some(), "--post")?;
                a.post = Some(PostArgs::default());
            }
            "--digest" => {
                dup(a.digest.is_some(), "--digest")?;
                let v = value(&mut it, "--digest", false)?.to_ascii_lowercase();
                match v.as_str() {
                    "status" | "flush" | "on" | "off" => a.digest = Some(v),
                    _ => {
                        return Err(format!(
                            "unknown digest action {} (status|flush|on|off)",
                            echo(&v)
                        ))
                    }
                }
            }
            "--digest-interval" => {
                dup(a.digest_interval.is_some(), "--digest-interval")?;
                let v = value(&mut it, "--digest-interval", false)?;
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--digest-interval needs seconds, got {}", echo(&v)))?;
                if !(60..=7 * 24 * 3600).contains(&n) {
                    return Err(format!(
                        "--digest-interval out of range 60..=604800, got {n}"
                    ));
                }
                a.digest_interval = Some(n);
            }
            "--digest-threshold" => {
                dup(a.digest_threshold.is_some(), "--digest-threshold")?;
                let v = value(&mut it, "--digest-threshold", false)?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("--digest-threshold needs a count, got {}", echo(&v)))?;
                if !(1..=500).contains(&n) {
                    return Err(format!("--digest-threshold out of range 1..=500, got {n}"));
                }
                a.digest_threshold = Some(n);
            }
            "--digest-max-age" => {
                dup(a.digest_max_age.is_some(), "--digest-max-age")?;
                let v = value(&mut it, "--digest-max-age", false)?;
                let n: i64 = v
                    .parse()
                    .map_err(|_| format!("--digest-max-age needs seconds, got {}", echo(&v)))?;
                if !(3600..=30 * 24 * 3600).contains(&n) {
                    return Err(format!(
                        "--digest-max-age out of range 3600..=2592000, got {n}"
                    ));
                }
                a.digest_max_age = Some(n);
            }
            "--digest-opt-out" | "--digest-opt-in" => {
                dup(a.digest_opt.is_some(), "--digest-opt-out/--digest-opt-in")?;
                let v = value(&mut it, key.as_str(), false)?;
                a.digest_opt = Some((v, key == "--digest-opt-in"));
            }
            "--sound-off" | "--sound-on" => {
                dup(a.sound_opt.is_some(), "--sound-off/--sound-on")?;
                let v = value(&mut it, &key, false)?;
                a.sound_opt = Some((v, key == "--sound-on"));
            }
            "--no-sound" => {
                flag(&inline, "--no-sound")?;
                dup(a.no_sound, "--no-sound")?;
                a.no_sound = true;
            }
            "--sound-volume" => {
                dup(a.sound_volume.is_some(), "--sound-volume")?;
                let v = value(&mut it, "--sound-volume", false)?;
                let n: u8 = v
                    .parse()
                    .map_err(|_| format!("--sound-volume needs 0..=100, got {}", echo(&v)))?;
                if n > 100 {
                    return Err(format!("--sound-volume needs 0..=100, got {n}"));
                }
                a.sound_volume = Some(n);
            }
            "--sound-device" => {
                dup(a.sound_device.is_some(), "--sound-device")?;
                let v = value(&mut it, "--sound-device", false)?;
                if !crabby_notifications::valid_output_device(&v) {
                    return Err(format!(
                        "--sound-device needs an output device name like \
                         alsa_output.pci-0000_00_1f.3.analog-stereo or hw:0,0, got {}",
                        echo(&v)
                    ));
                }
                a.sound_device = Some(v);
            }
            "--sound-test" => {
                dup(a.sound_test.is_some(), "--sound-test")?;
                let v = value(&mut it, "--sound-test", false)?;
                a.sound_test = Some(match v.to_ascii_lowercase().as_str() {
                    "low" => Urgency::Low,
                    "normal" => Urgency::Normal,
                    "critical" => Urgency::Critical,
                    _ => {
                        return Err(format!(
                            "--sound-test needs low|normal|critical, got {}",
                            echo(&v)
                        ))
                    }
                });
            }
            "--sound-name" => {
                dup(a.sound_test_name.is_some(), "--sound-name")?;
                let v = value(&mut it, "--sound-name", false)?;
                if !crabby_notifications::valid_sound_name(&v) {
                    return Err(format!(
                        "--sound-name needs a theme sound name like bell or \
                         message-new-instant, got {}",
                        echo(&v)
                    ));
                }
                a.sound_test_name = Some(v);
            }
            "--digest-daemon" => {
                flag(&inline, "--digest-daemon")?;
                dup(a.digest_daemon, "--digest-daemon")?;
                a.digest_daemon = true;
            }
            "--digest-once" => {
                flag(&inline, "--digest-once")?;
                dup(a.digest_once, "--digest-once")?;
                a.digest_once = true;
            }
            "--digest-dry-run" => {
                flag(&inline, "--digest-dry-run")?;
                dup(a.digest_dry_run, "--digest-dry-run")?;
                a.digest_dry_run = true;
            }
            "--digest-poll-secs" => {
                dup(a.digest_poll_secs.is_some(), "--digest-poll-secs")?;
                let v = value(&mut it, "--digest-poll-secs", false)?;
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("--digest-poll-secs needs seconds, got {}", echo(&v)))?;
                if !(crabby_notifications::MIN_DIGEST_POLL_SECS
                    ..=crabby_notifications::MAX_DIGEST_POLL_SECS)
                    .contains(&n)
                {
                    return Err(format!(
                        "--digest-poll-secs out of range {}..={}, got {n}",
                        crabby_notifications::MIN_DIGEST_POLL_SECS,
                        crabby_notifications::MAX_DIGEST_POLL_SECS
                    ));
                }
                a.digest_poll_secs = Some(n);
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme", false)?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {} (light|dark|glass)", echo(&v)))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(value(&mut it, "--render", false)?);
            }
            "--tab" => {
                dup(a.tab.is_some(), "--tab")?;
                let v = value(&mut it, "--tab", false)?;
                a.tab = Some(match v.to_ascii_lowercase().as_str() {
                    "inbox" => 0,
                    "history" => 1,
                    "apps" => 2,
                    "platform" => 3,
                    _ => return Err(format!("unknown tab {}", echo(&v))),
                });
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                a.store = Some(PathBuf::from(value(&mut it, "--store", false)?));
            }
            "--focus" => {
                dup(a.focus.is_some(), "--focus")?;
                let v = value(&mut it, "--focus", false)?;
                a.focus = Some(
                    FocusMode::parse(&v)
                        .ok_or_else(|| format!("unknown focus {} (off|dnd|focus)", echo(&v)))?,
                );
            }
            "--dialog" => {
                dup(a.dialog.is_some(), "--dialog")?;
                let v = value(&mut it, "--dialog", false)?;
                match v.to_ascii_lowercase().as_str() {
                    "details" | "clear" => a.dialog = Some(v.to_ascii_lowercase()),
                    _ => return Err(format!("unknown dialog {} (details|clear)", echo(&v))),
                }
            }
            "--locale" => {
                dup(a.locale.is_some(), "--locale")?;
                let v = value(&mut it, "--locale", false)?;
                a.locale = Some(
                    Locale::parse(&v)
                        .ok_or_else(|| format!("unknown locale {} (en|fr|de|es)", echo(&v)))?,
                );
            }
            "--offset-min" => {
                dup(a.offset_min.is_some(), "--offset-min")?;
                let v = value(&mut it, "--offset-min", true)?;
                let n: i32 = v
                    .parse()
                    .map_err(|_| format!("--offset-min needs minutes, got {}", echo(&v)))?;
                if !(-840..=840).contains(&n) {
                    return Err(format!("--offset-min out of range -840..=840, got {n}"));
                }
                a.offset_min = Some(n);
            }
            "--tz" => {
                dup(a.tz_name.is_some(), "--tz")?;
                let v = value(&mut it, "--tz", false)?;
                if !crabby_notifications::valid_zone_name(&v) {
                    return Err(format!(
                        "--tz needs a zone name like America/New_York, got {}",
                        echo(&v)
                    ));
                }
                a.tz_name = Some(v);
            }
            "--app-id" => {
                let v = post_field!("--app-id");
                a.post.get_or_insert_with(PostArgs::default).app_id = v;
            }
            "--app-name" => {
                let v = post_field!("--app-name");
                a.post.get_or_insert_with(PostArgs::default).app_name = Some(v);
            }
            "--title" => {
                let v = post_field!("--title");
                a.post.get_or_insert_with(PostArgs::default).title = v;
            }
            "--body" => {
                let v = post_field!("--body");
                a.post.get_or_insert_with(PostArgs::default).body = v;
            }
            "--urgency" => {
                let v = post_field!("--urgency");
                a.post.get_or_insert_with(PostArgs::default).urgency = Some(
                    Urgency::parse(&v).ok_or_else(|| format!("unknown urgency {}", echo(&v)))?,
                );
            }
            "--group" => {
                let v = post_field!("--group");
                a.post.get_or_insert_with(PostArgs::default).group = Some(v);
            }
            "--category" => {
                let v = post_field!("--category");
                a.post.get_or_insert_with(PostArgs::default).category = Some(v);
            }
            other => return Err(format!("unknown argument {} (try --help)", echo(other))),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    let digest_policy_flags =
        a.digest_interval.is_some() || a.digest_threshold.is_some() || a.digest_max_age.is_some();
    let digest_mode = a.digest.is_some() || digest_policy_flags || a.digest_opt.is_some();
    if digest_mode
        && (a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--digest modes cannot be combined with --post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    if digest_policy_flags && matches!(a.digest.as_deref(), Some("status" | "flush")) {
        return Err(
            "--digest-interval/--digest-threshold/--digest-max-age need --digest on|off or no --digest action"
                .into(),
        );
    }
    if (a.digest_daemon || a.digest_once)
        && (digest_mode
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--digest-daemon/--digest-once cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    if a.digest_daemon && a.digest_once {
        return Err("--digest-daemon and --digest-once cannot be combined".into());
    }
    if a.digest_dry_run && !a.digest_once {
        return Err("--digest-dry-run needs --digest-once".into());
    }
    if a.digest_poll_secs.is_some() && !a.digest_daemon {
        return Err("--digest-poll-secs needs --digest-daemon".into());
    }
    if a.digest_opt.is_some() && (a.digest.is_some() || digest_policy_flags) {
        return Err(
            "--digest-opt-out/--digest-opt-in cannot be combined with other --digest flags".into(),
        );
    }
    if a.sound_opt.is_some()
        && (digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y
            || a.sound_test.is_some())
    {
        return Err(
            "--sound-off/--sound-on cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y/--sound-test"
                .into(),
        );
    }
    if a.sound_test_name.is_some() && a.sound_test.is_none() {
        return Err("--sound-name needs --sound-test".into());
    }
    if a.sound_test.is_some()
        && (digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.post.is_some()
            || a.summary
            || a.serve_dbus
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--sound-test cannot be combined with --digest/--post/--summary/--serve-dbus/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    if (a.sound_volume.is_some() || a.sound_device.is_some())
        && (a.no_sound
            || digest_mode
            || a.digest_daemon
            || a.digest_once
            || a.summary
            || a.sound_opt.is_some()
            || a.demo
            || a.render.is_some()
            || a.dump_a11y)
    {
        return Err(
            "--sound-volume/--sound-device cannot be combined with --no-sound/--digest/--summary/--sound-off/--sound-on/--demo/--render/--dump-a11y"
                .into(),
        );
    }
    Ok(a)
}

/// Effective volume/device settings: environment base
/// (`CRABBY_NOTIFICATIONS_SOUND_VOLUME` / `_DEVICE`),
/// overridden field-by-field by `--sound-volume` /
/// `--sound-device`.
fn sound_settings(args: &Args) -> crabby_notifications::SoundSettings {
    let mut settings = crabby_notifications::SoundSettings::from_env();
    if let Some(volume) = args.sound_volume {
        settings.volume_percent = volume;
    }
    if let Some(device) = &args.sound_device {
        settings.output_device = Some(device.clone());
    }
    settings
}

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
            Err(_) => break,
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
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

const HELP: &str = "\
Crabby Notifications - notification center with focus modes

Usage: crabby-notifications [--theme light|dark|glass] [--demo]
                            [--store PATH] [--focus off|dnd|focus]
                            [--tab inbox|history|apps|platform]
                            [--dialog details|clear]
                            [--render out.png]
                            [--serve-dbus]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_NOTIFICATIONS_THEME works too)
  --demo           Seeded demo notifications (labelled)
  --store <path>   Persist inbox/history/permissions to this file
                   (env CRABBY_NOTIFICATIONS_STORE works too)
  --focus <mode>   Start with focus mode off, dnd or focus
  --tab <name>     Start on inbox, history, apps or platform
  --dialog <name>  Open the details or clear-all dialog (QA)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_NOTIFICATIONS_RENDER;
                   env CRABBY_NOTIFICATIONS_RENDER_STATE=
                   history|apps|dnd picks a screenshot state)
  --serve-dbus     Serve org.freedesktop.Notifications on the
                   session bus (headless; Ctrl-C stops). Owns
                   the name politely: if another daemon has it,
                   exits instead of stealing it. ActionInvoked
                   is emitted when actions are invoked through
                   the server API; this headless mode logs
                   Notify/close/expire events.
  --post --app-id ID --title T [--app-name N] [--body B]
                   [--urgency low|normal|critical] [--group K]
                   Post into the shared store (default path or
                   --store) and exit; prints id + delivery.
  --summary        Print store counts (no bodies) and exit
  --digest status  Print digest queue/policy counts (no titles)
  --digest flush   Deliver the queued digest summary into the
                   store now and exit (prints counts + delivery)
  --digest on|off  Enable/disable the digest in the store;
                   combine with --digest-interval <secs>
                   (60..=604800), --digest-threshold <n>
                   (1..=500), --digest-max-age <secs>
                   (3600..=2592000), or give those alone to
                   retune the current policy
  --digest-opt-out <app-id>
                   Keep an app's silenced items out of the
                   digest (drops its queued entries)
  --digest-opt-in <app-id>
                   Include an app in the digest again
  --sound-off <app-id>
                   Record sound off for an app (future posts
                   banner silently, critical included)
  --sound-on <app-id>
                   Allow sound for an app again (future posts
                   play a chime or the sender's theme sound)
  --no-sound       Never play notification sound in this
                   process (GUI, --serve-dbus, --post);
                   env CRABBY_NOTIFICATIONS_SOUND=off too
  --sound-volume <0..=100>
                   Notification sound volume percent
                   (GUI, --serve-dbus, --post, --sound-test;
                   env CRABBY_NOTIFICATIONS_SOUND_VOLUME;
                   0 is silence). Default 100
  --sound-device <name>
                   Output device for notification sound,
                   e.g. alsa_output...analog-stereo or
                   hw:0,0 (env
                   CRABBY_NOTIFICATIONS_SOUND_DEVICE).
                   Default: player default output;
                   unsupported on macOS/Windows players
  --sound-test <low|normal|critical>
                   Play the notification chime once and exit
                   (audition; combine with --sound-name NAME
                   to try a freedesktop theme sound instead,
                   falling back to the chime if unresolvable)
  --digest-once    One headless digest tick (expire/wake, then
                   deliver if due; never force-flushes) and
                   exit; for cron/systemd timers. A missing
                   store creates nothing. Combine with
                   --digest-dry-run to report without writing
  --digest-daemon  Headless digest daemon: tick on the poll
                   interval (default 60s, --digest-poll-secs
                   5..=3600), waking early for a due digest,
                   so summaries deliver while the GUI is
                   closed. Single-instance per store; Ctrl-C
                   stops. Counts-only logging
  --dump-a11y      Print semantic accessibility tree and exit
  --locale <name>  Chrome locale en|fr|de|es (content untranslated)
  --tz <name>      Timezone for quiet hours/focus schedules,
                   e.g. America/New_York (host zoneinfo;
                   DST-aware). Default: env TZ, else
                   /etc/localtime, else a fixed offset.
  --offset-min <n> Fixed local UTC offset in minutes for
                   quiet hours/focus schedules (mutually
                   exclusive with --tz; env
                   CRABBY_TZ_OFFSET_SECS also pins a fixed
                   offset, else system date, else UTC)
  --help           This text

GUI, --serve-dbus and --post share one store file (writers
serialize on an advisory <store>.lock and external writes
are three-way merged, never clobbered; see
docs/NOTIFICATIONS.md).
Windows toast and macOS bridges are designed
stubs with tested payload conversion; see the Platform tab.
";

/// `--serve-dbus`: headless freedesktop notification server.
#[cfg(unix)]
fn run_serve_dbus(
    store: Option<PathBuf>,
    clock: LocalClock,
    no_sound: bool,
    settings: crabby_notifications::SoundSettings,
) -> i32 {
    use crabby_notifications::dbus_server::transport;
    let mut conn = match transport::connect_and_own() {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            return 1;
        }
    };
    println!(
        "serving org.freedesktop.Notifications as {} (Ctrl-C stops)",
        conn.unique_name()
    );
    println!("stdin commands: action <id> <action-key> | dismiss <id>");
    // Stdin commands stand in for UI clicks in headless mode, so
    // ActionInvoked is reachable end to end without the GUI.
    // Bounded channel: a flooding stdin blocks its reader
    // thread instead of queueing unbounded lines in memory.
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(64);
    std::thread::spawn(move || {
        use std::io::{BufRead, Read};
        // Bounded line reads: a hostile stdin cannot force an
        // unbounded allocation with one endless line.
        let mut reader = std::io::stdin().lock();
        loop {
            let mut line = String::new();
            match reader.by_ref().take(4097).read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.len() > 4096 {
                        // Drain the rest of the overlong line.
                        let mut sink = String::new();
                        while !line.ends_with('\n') {
                            sink.clear();
                            match reader.by_ref().take(4096).read_line(&mut sink) {
                                Ok(0) => break,
                                Ok(_) => line = sink.clone(),
                                Err(_) => break,
                            }
                        }
                        if tx.send("__overlong__".to_string()).is_err() {
                            break;
                        }
                    } else if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let Some(store) = store.or_else(crabby_notifications::default_store_path) else {
        eprintln!(
            "crabby-notifications: no shared store path (set --store, CRABBY_NOTIFICATIONS_STORE, or an absolute XDG_DATA_HOME/HOME)"
        );
        return 1;
    };
    // StoreSync, not load-once/save-blindly: GUI/--post writes
    // during our lifetime are merged in, and a corrupt newer
    // store stops the server instead of being overwritten.
    let (mut center, mut sync) = match crabby_notifications::StoreSync::open(&store) {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!("crabby-notifications: refusing to overwrite unreadable store: {e}");
            return 1;
        }
    };
    center.set_clock(crabby_notifications::now_unix(), &clock);
    let mut server = crabby_notifications::NotificationServer::new(center).with_sound(
        crabby_notifications::SoundEngine::new_with_settings(no_sound, settings),
    );
    loop {
        // Reload-before-serve: pick up external writes (new
        // posts, permission/focus changes, dismissals) before
        // handling the next call, so delivery decisions and
        // ids are based on current state, not startup state.
        match sync.reload_if_changed(&mut server.center) {
            Ok(true) => server.retain_live(),
            Ok(false) => {}
            Err(e) => {
                eprintln!(
                    "crabby-notifications: shared store unreadable ({e}); stopping rather than overwriting it"
                );
                return 1;
            }
        }
        while let Ok(line) = rx.try_recv() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let now = crabby_notifications::now_unix();
            let result = match parts.as_slice() {
                ["action", id, key] => id
                    .parse::<u64>()
                    .map_err(|_| "bad id".to_string())
                    .and_then(|id| server.invoke_action(id, key, now)),
                ["dismiss", id] => id
                    .parse::<u64>()
                    .map_err(|_| "bad id".to_string())
                    .and_then(|id| {
                        if server.dismiss(id, now) {
                            Ok(())
                        } else {
                            Err(format!("no live notification {id}"))
                        }
                    }),
                [] => Ok(()),
                ["__overlong__"] => Err("command line too long".to_string()),
                _ => Err("unknown command (action <id> <key> | dismiss <id>)".to_string()),
            };
            let mutated = result.is_ok() && !parts.is_empty();
            if let Err(e) = result {
                eprintln!("crabby-notifications: {e}");
            }
            for line in server.event_log.drain(..) {
                println!("{line}");
            }
            if mutated {
                if let Err(e) = sync.save(&mut server.center) {
                    eprintln!(
                        "crabby-notifications: could not save store ({e}); stopping rather than overwriting it"
                    );
                    return 1;
                }
                server.retain_live();
            }
            // Flush queued signals promptly, not on next bus call.
            for signal in server.drain_signals() {
                if let Err(e) = conn.send_signal(
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    signal.member,
                    &signal.args,
                ) {
                    eprintln!("crabby-notifications: signal send failed: {e}");
                    return 1;
                }
            }
        }
        let now = crabby_notifications::now_unix();
        server.center.set_clock(now, &clock);
        match transport::serve_once(
            &mut server,
            &mut conn,
            std::time::Duration::from_millis(500),
            now,
        ) {
            Ok(handled) => {
                // Only persist on actual change (handled call
                // or expiry events), and merge-before-save so a
                // concurrent GUI/--post write is never clobbered
                // by this server's older center.
                if handled || !server.event_log.is_empty() {
                    if let Err(e) = sync.save(&mut server.center) {
                        eprintln!(
                            "crabby-notifications: could not save store ({e}); stopping rather than overwriting it"
                        );
                        return 1;
                    }
                    server.retain_live();
                }
                for line in server.event_log.drain(..) {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                return 1;
            }
        }
    }
}

#[cfg(not(unix))]
fn run_serve_dbus(
    store: Option<PathBuf>,
    clock: LocalClock,
    no_sound: bool,
    settings: crabby_notifications::SoundSettings,
) -> i32 {
    let _ = (clock, no_sound, settings);
    eprintln!("crabby-notifications: --serve-dbus is Linux/Unix only");
    1
}

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let clock = match crabby_notifications::discover_local_clock(
        args.offset_min,
        args.tz_name.as_deref(),
    ) {
        Ok(clock) => clock,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
    };
    if args.serve_dbus {
        std::process::exit(run_serve_dbus(
            args.store.clone(),
            clock,
            args.no_sound,
            sound_settings(&args),
        ));
    }
    // Explicit --store/env wins; otherwise the absolute-XDG
    // default, or None (session-only GUI; --post/--summary
    // then require --store rather than writing into the cwd).
    let shared_store: Option<PathBuf> = args
        .store
        .clone()
        .or_else(|| {
            std::env::var_os("CRABBY_NOTIFICATIONS_STORE")
                .map(PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty())
        })
        .or_else(crabby_notifications::default_store_path);
    let require_store = |shared: &Option<PathBuf>| -> PathBuf {
        match shared {
            Some(p) => p.clone(),
            None => {
                eprintln!(
                    "crabby-notifications: no shared store path (set --store, CRABBY_NOTIFICATIONS_STORE, or an absolute XDG_DATA_HOME/HOME)"
                );
                std::process::exit(2);
            }
        }
    };
    if let Some(urgency) = args.sound_test {
        let mut engine = crabby_notifications::SoundEngine::new_with_settings(
            args.no_sound,
            sound_settings(&args),
        );
        let outcome = engine.play_test(
            args.sound_test_name.as_deref(),
            urgency,
            crabby_notifications::sound::now_ms(),
            true,
        );
        println!("{}", outcome.label());
        if matches!(outcome, crabby_notifications::SoundOutcome::Played { .. }) {
            return;
        }
        std::process::exit(1);
    }
    if let Some(post) = &args.post {
        if post.app_id.is_empty() || post.title.is_empty() {
            eprintln!("crabby-notifications: --post needs --app-id and --title");
            std::process::exit(2);
        }
        let mut new = NewNotification::new(
            &post.app_id,
            post.app_name.as_deref().unwrap_or(&post.app_id),
            &post.title,
            &post.body,
        );
        if let Some(u) = post.urgency {
            new.urgency = u;
        }
        if let Some(g) = &post.group {
            new = new.group(g);
        }
        if let Some(c) = &post.category {
            new = new.category(c);
        }
        match crabby_notifications::post_to_store_with_clock(
            &require_store(&shared_store),
            new,
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(out) => {
                // A one-shot poster plays its own sound
                // decision before exiting (blocking, bounded);
                // silent decisions and --no-sound stay silent.
                let mut engine = crabby_notifications::SoundEngine::new_with_settings(
                    args.no_sound,
                    sound_settings(&args),
                );
                let sound = match &out.sound {
                    crabby_notifications::SoundDecision::Play(name) => engine.play_test(
                        name.as_deref(),
                        post.urgency.unwrap_or(Urgency::Normal),
                        crabby_notifications::sound::now_ms(),
                        true,
                    ),
                    crabby_notifications::SoundDecision::Silent(why) => {
                        crabby_notifications::SoundOutcome::Silent(why.clone())
                    }
                };
                println!(
                    "id={} delivery={} replaced={} sound={}",
                    out.id
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into()),
                    out.delivery.label(),
                    out.replaced,
                    sound.label()
                );
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.summary {
        match crabby_notifications::store_summary_line_with_clock(
            &require_store(&shared_store),
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(line) => {
                println!("{line}");
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some((app_id, enabled)) = &args.sound_opt {
        let store = require_store(&shared_store);
        match crabby_notifications::set_app_sound_in_store(
            &store,
            app_id,
            *enabled,
            crabby_notifications::now_unix(),
            &clock,
        ) {
            Ok(()) => {
                println!(
                    "sound_{}={} (applies to future posts)",
                    if *enabled { "on" } else { "off" },
                    app_id
                );
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest.is_some()
        || args.digest_interval.is_some()
        || args.digest_threshold.is_some()
        || args.digest_max_age.is_some()
        || args.digest_opt.is_some()
    {
        let store = require_store(&shared_store);
        let now = crabby_notifications::now_unix();
        let result: Result<String, String> = (|| {
            if let Some((app_id, enabled)) = &args.digest_opt {
                let dropped = crabby_notifications::set_app_digest_in_store(
                    &store, app_id, *enabled, now, &clock,
                )?;
                return Ok(format!(
                    "digest_opt_{}={} dropped={dropped}",
                    if *enabled { "in" } else { "out" },
                    app_id
                ));
            }
            match args.digest.as_deref() {
                Some("flush") => {
                    let outcome = crabby_notifications::flush_digest_in_store(&store, now, &clock)?;
                    Ok(match outcome.delivered() {
                        Some((summary, post)) => format!(
                            "digest_flushed={} digest_critical={} id={} delivery={}",
                            summary.total,
                            summary.critical,
                            post.id
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "none".into()),
                            post.delivery.label()
                        ),
                        None => outcome.label(),
                    })
                }
                Some("status") => {
                    Ok(crabby_notifications::digest_status_in_store(&store, now, &clock)?.line())
                }
                action => {
                    // on/off and/or policy retune: start from
                    // the stored policy, apply what was given.
                    let mut policy = crabby_notifications::digest_status_in_store(
                        &store, now, &clock,
                    )
                    .map(|st| crabby_notifications::DigestPolicy {
                        enabled: st.enabled,
                        interval_secs: st.interval_secs,
                        flush_threshold: st.flush_threshold,
                        max_age_secs: st.max_age_secs,
                    })?;
                    if let Some(action) = action {
                        policy.enabled = action == "on";
                    }
                    if let Some(n) = args.digest_interval {
                        policy.interval_secs = n;
                    }
                    if let Some(n) = args.digest_threshold {
                        policy.flush_threshold = n;
                    }
                    if let Some(n) = args.digest_max_age {
                        policy.max_age_secs = n;
                    }
                    crabby_notifications::set_digest_policy_in_store(&store, policy, now, &clock)?;
                    Ok(crabby_notifications::digest_status_in_store(&store, now, &clock)?.line())
                }
            }
        })();
        match result {
            Ok(line) => {
                println!("{line}");
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest_once {
        let store = require_store(&shared_store);
        match crabby_notifications::digest_tick_in_store(
            &store,
            crabby_notifications::now_unix(),
            &clock,
            args.digest_dry_run,
        ) {
            Ok(tick) => {
                println!("{}", tick.line());
                return;
            }
            Err(e) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.digest_daemon {
        let store = require_store(&shared_store);
        let offset_min = args.offset_min;
        let tz_name = args.tz_name.clone();
        let result = crabby_notifications::run_digest_daemon(
            &store,
            args.digest_poll_secs
                .unwrap_or(crabby_notifications::DEFAULT_DIGEST_POLL_SECS),
            || crabby_notifications::discover_local_clock(offset_min, tz_name.as_deref()),
            |line| println!("{line}"),
        );
        if let Err(e) = result {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.dump_a11y {
        let shared_store = require_store(&shared_store);
        let center = match crabby_notifications::load(&shared_store) {
            Ok(center) => center,
            Err(e) if crabby_notifications::store_entry_exists(&shared_store) => {
                eprintln!("crabby-notifications: {e}");
                std::process::exit(1);
            }
            Err(_) => Center::default(),
        };
        for line in crabby_notifications::inbox_lines(
            &center,
            crabby_notifications::now_unix(),
            args.locale.unwrap_or(Locale::En),
        ) {
            println!("{line}");
        }
        return;
    }
    let kind = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_NOTIFICATIONS_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args.render.clone().or_else(|| {
        std::env::var("CRABBY_NOTIFICATIONS_RENDER")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    let demo = args.demo || render.is_some();
    // GUI shares the default store with --post/--serve-dbus
    // unless demo/render (seeded, never persisted).
    let store = if demo { None } else { shared_store.clone() };
    // Demo/render stay deterministic (frozen clock at UTC-5)
    // unless the user explicitly pinned an offset or zone.
    let app_clock = if demo && args.offset_min.is_none() && args.tz_name.is_none() {
        LocalClock::FixedOffsetMin(-300)
    } else {
        clock
    };
    let mut app = App::new(kind, demo, store, args.focus, app_clock, args.no_sound);
    app.sound.set_settings(sound_settings(&args));
    if let Some(locale) = args.locale {
        app.locale = locale;
    }
    if let Some(tab) = args.tab {
        app.tab = tab;
    }
    if let Some(dialog) = &args.dialog {
        app.dialog = match dialog.as_str() {
            "details" => app
                .center
                .items()
                .iter()
                .find(|n| n.urgency == Urgency::Critical)
                .or_else(|| app.center.items().first())
                .map(|n| Dialog::Details(n.id))
                .unwrap_or(Dialog::None),
            _ => Dialog::ClearAll,
        };
        app.toast = None;
    }
    if render.is_some() {
        apply_render_state(
            &mut app,
            std::env::var("CRABBY_NOTIFICATIONS_RENDER_STATE")
                .ok()
                .as_deref(),
        );
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Notifications".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-notifications: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        match window.next_event(Duration::from_millis(250)) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.dialog == Dialog::None {
                    app.scroll = (app.scroll + delta_y * 42.0).max(0.0);
                    dirty = true;
                }
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Escape => {
                        if app.dialog != Dialog::None {
                            app.dialog = Dialog::None;
                        } else {
                            app.toast = None;
                        }
                    }
                    PKey::Tab => {
                        if app.dialog == Dialog::None {
                            app.tab = (app.tab + 1) % TABS.len();
                            app.scroll = 0.0;
                        }
                    }
                    PKey::Down => app.move_selection(1),
                    PKey::Up => app.move_selection(-1),
                    PKey::Delete | PKey::Backspace => {
                        if app.dialog == Dialog::None {
                            if let Some(id) = app.selected {
                                app.activate(&format!("dismiss:{id}"));
                            }
                        }
                    }
                    PKey::Enter => {
                        if app.dialog == Dialog::None {
                            if let Some(id) = app.selected {
                                app.dialog = Dialog::Details(id);
                            }
                        }
                    }
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        app.tick();
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
    app.persist();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> App {
        App::new(
            ThemeKind::Light,
            true,
            None,
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        )
    }

    #[test]
    fn render_states_drive_real_demo_fields() {
        // History: seeded closed items with distinct reasons.
        let mut app = demo();
        apply_render_state(&mut app, Some("history"));
        assert_eq!(app.tab, 1);
        assert!(app.toast.is_none());
        let reasons: std::collections::HashSet<String> = app
            .center
            .history()
            .iter()
            .map(|e| e.reason.label())
            .collect();
        assert!(
            app.center.history().len() >= 3 && reasons.len() >= 3,
            "history {:?}",
            app.center.history()
        );

        // Apps: Store blocked, Backup bannerless, Calendar
        // keeps its seeded allow-in-Focus.
        let mut app = demo();
        apply_render_state(&mut app, Some("apps"));
        assert_eq!(app.tab, 2);
        assert!(app.toast.is_none());
        assert!(!app.center.permission("crabby-store").unwrap().allowed);
        let backup = app.center.permission("crabby-backup").unwrap();
        assert!(backup.allowed && !backup.banners);
        assert!(
            app.center
                .permission("crabby-calendar")
                .unwrap()
                .allow_in_focus
        );

        // DND: focus + quiet hours on, and the test arrival is
        // held silently in the inbox instead of bannering.
        let mut app = demo();
        let before = app.center.items().len();
        apply_render_state(&mut app, Some("dnd"));
        assert_eq!(app.tab, 0);
        assert_eq!(app.center.focus, FocusMode::DoNotDisturb);
        assert!(app.center.quiet_hours.enabled);
        assert!(app.toast.is_none());
        assert_eq!(app.center.items().len(), before + 1);
        assert!(app.status.contains("Held silently"), "{}", app.status);

        // Unknown names and None are inert.
        let mut app = demo();
        let (tab, toast, items) = (app.tab, app.toast, app.center.items().len());
        apply_render_state(&mut app, Some("no-such-state"));
        apply_render_state(&mut app, None);
        assert_eq!(app.tab, tab);
        assert_eq!(app.toast, toast);
        assert_eq!(app.center.items().len(), items);
        assert_eq!(app.center.focus, FocusMode::Off);
    }

    #[test]
    fn strict_args_offset_utf8_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--offset-min", "-300"]).is_ok());
        assert!(p(&["--tz", "America/New_York"]).is_ok());
        assert!(p(&["--tz=Europe/London"]).is_ok());
        assert!(p(&["--post", "--app-id", "a", "--title", "t"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--summary=x"],
            vec!["--post", "--post"],
            vec!["--title", "a", "--title", "b"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--offset-min", "9999"],
            vec!["--tz", "../../etc/passwd"],
            vec!["--tz", "/etc/passwd"],
            vec!["--tz", "America/New_York", "--tz", "UTC"],
            vec!["--tz"],
            vec!["--help", "--demo"],
            vec!["--bogus"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(utf8_args([std::ffi::OsString::from_vec(vec![0xff])].into_iter()).is_err());
            let base = std::env::temp_dir().join(format!(
                "crabby-notifications-render-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join("real")).unwrap();
            std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"x").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"x").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn sound_cli_parse() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--no-sound"]).unwrap().no_sound);
        assert!(p(&["--no-sound", "--serve-dbus"]).is_ok());
        assert_eq!(
            p(&["--sound-test", "critical"]).unwrap().sound_test,
            Some(Urgency::Critical)
        );
        assert_eq!(
            p(&["--sound-test=low", "--sound-name", "bell"])
                .unwrap()
                .sound_test_name
                .as_deref(),
            Some("bell")
        );
        for bad in [
            vec!["--no-sound", "--no-sound"],
            vec!["--no-sound=x"],
            vec!["--sound-test"],
            vec!["--sound-test", "loud"],
            vec!["--sound-test", "normal", "--sound-test", "low"],
            vec!["--sound-name", "bell"],
            vec!["--sound-test", "normal", "--sound-name", "../etc/passwd"],
            vec!["--sound-test", "normal", "--sound-name", "Bell"],
            vec!["--sound-test", "normal", "--demo"],
            vec!["--sound-test", "normal", "--serve-dbus"],
            vec!["--sound-test", "normal", "--sound-off", "mail"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        // Demo apps never play, whatever the flags say.
        assert!(!demo().sound.enabled());
    }

    #[test]
    fn chief1141_sound_volume_device_cli_parse() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        let a = p(&["--sound-volume", "40", "--sound-device", "hw:1,0"]).unwrap();
        assert_eq!(a.sound_volume, Some(40));
        assert_eq!(a.sound_device.as_deref(), Some("hw:1,0"));
        // CLI overrides env base field-by-field.
        let settings = sound_settings(&a);
        assert_eq!(settings.volume_percent, 40);
        assert_eq!(settings.output_device.as_deref(), Some("hw:1,0"));
        assert_eq!(p(&["--sound-volume=0"]).unwrap().sound_volume, Some(0));
        assert_eq!(
            p(&["--sound-volume", "100"]).unwrap().sound_volume,
            Some(100)
        );
        assert!(p(&["--sound-volume", "50", "--serve-dbus"]).is_ok());
        assert!(p(&["--sound-volume", "50", "--sound-test", "low"]).is_ok());
        assert!(p(&["--sound-device", "alsa_output.test.analog-stereo"]).is_ok());
        for bad in [
            vec!["--sound-volume"],
            vec!["--sound-volume", "101"],
            vec!["--sound-volume", "-1"],
            vec!["--sound-volume", "loud"],
            vec!["--sound-volume", "50%"],
            vec!["--sound-volume", "50", "--sound-volume", "60"],
            vec!["--sound-device"],
            vec!["--sound-device", "-D"],
            vec!["--sound-device", "sink name"],
            vec!["--sound-device", "/dev/dsp"],
            vec!["--sound-device", "hw:0", "--sound-device", "hw:1"],
            vec!["--sound-volume", "50", "--no-sound"],
            vec!["--sound-device", "hw:0", "--demo"],
            vec!["--sound-volume", "50", "--render", "x.png"],
            vec!["--sound-volume", "50", "--sound-off", "mail"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn digest_cli_parse_and_gui_flush_and_optout_toggle() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert_eq!(
            p(&["--digest", "status"]).unwrap().digest.as_deref(),
            Some("status")
        );
        assert!(p(&["--digest", "flush"]).is_ok());
        assert!(p(&["--digest", "on", "--digest-interval", "1800"]).is_ok());
        assert!(p(&["--digest-threshold", "5"]).is_ok());
        assert!(p(&["--digest-opt-out", "mail"]).is_ok());
        assert_eq!(
            p(&["--sound-off", "mail"]).unwrap().sound_opt,
            Some(("mail".into(), false))
        );
        assert!(p(&["--sound-on", "mail"]).is_ok());
        assert!(p(&["--sound-off", "mail", "--sound-on", "mail"]).is_err());
        assert!(p(&["--sound-off", "mail", "--digest", "status"]).is_err());
        assert!(p(&["--sound-off", "mail", "--demo"]).is_err());
        assert!(p(&["--digest-once"]).is_ok());
        assert!(p(&["--digest-once", "--digest-dry-run"]).is_ok());
        assert!(p(&["--digest-daemon", "--digest-poll-secs", "30"]).is_ok());
        for bad in [
            vec!["--digest", "later"],
            vec!["--digest", "status", "--digest-interval", "1800"],
            vec!["--digest", "flush", "--summary"],
            vec!["--digest-interval", "30"],
            vec!["--digest-threshold", "0"],
            vec!["--digest-max-age", "60"],
            vec!["--digest-opt-out", "mail", "--digest", "off"],
            vec!["--digest", "on", "--digest", "off"],
            vec!["--digest-daemon", "--digest-once"],
            vec!["--digest-daemon", "--digest-dry-run"],
            vec!["--digest-dry-run"],
            vec!["--digest-poll-secs", "30"],
            vec!["--digest-daemon", "--digest-poll-secs", "1"],
            vec!["--digest-daemon", "--digest-poll-secs", "99999"],
            vec!["--digest-once", "--digest", "flush"],
            vec!["--digest-once", "--summary"],
            vec!["--digest-daemon", "--digest-daemon"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        // GUI: silenced item queues, Apps digest toggle drops
        // it, manual flush delivers the rest as a summary.
        let mut app = demo();
        app.demo = false;
        app.frozen_now = Some(DEMO_NOW_UNIX);
        app.center = Center::default();
        app.center.focus = FocusMode::DoNotDisturb;
        app.center
            .post(
                NewNotification::new("mail", "Mail", "One", ""),
                DEMO_NOW_UNIX,
            )
            .unwrap();
        app.center
            .post(
                NewNotification::new("chat", "Chat", "Two", ""),
                DEMO_NOW_UNIX,
            )
            .unwrap();
        assert_eq!(app.center.digest.len(), 2);
        app.activate("app-toggle:mail:digest");
        assert!(!app.center.permission("mail").unwrap().digest);
        assert_eq!(app.center.digest.len(), 1);
        assert!(app.status.contains("Digest off"), "{}", app.status);
        app.activate("digest-flush");
        assert!(app.center.digest.is_empty());
        assert!(app
            .center
            .items()
            .iter()
            .any(|n| n.app_id == crabby_notifications::DIGEST_APP_ID));
        assert!(app.status.contains("digest delivered"), "{}", app.status);
    }

    #[test]
    fn shared_store_reload_retries_after_failure() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-notifications-reload-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        crabby_notifications::save(&Center::default(), &store).unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            false,
            Some(store.clone()),
            None,
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        // External writer corrupts the store; reload fails
        // closed and the sync fingerprint must NOT advance, so
        // the next tick retries instead of consuming the change.
        std::fs::write(&store, "not a store").unwrap();
        app.tick();
        assert!(app.store_reload_failed);
        // Persist must not clobber the unreadable store.
        app.persist();
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "not a store");
        // Writer repairs it with a marker notification; the
        // retry reloads it.
        let mut center = Center::default();
        center
            .post(
                NewNotification::new("app", "App", "Marker", "body"),
                crabby_notifications::now_unix(),
            )
            .unwrap();
        crabby_notifications::save(&center, &store).unwrap();
        app.tick();
        assert!(!app.store_reload_failed);
        assert_eq!(app.center.items().len(), 1);
        assert_eq!(app.center.items()[0].title, "Marker");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn depth_gui_tick_merges_external_and_keeps_unsaved_edits() {
        let dir =
            std::env::temp_dir().join(format!("crabby-notifications-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        let mut seed = Center::default();
        seed.post(
            NewNotification::new("mail", "Mail", "Seed", "b"),
            crabby_notifications::now_unix(),
        )
        .unwrap();
        crabby_notifications::save(&seed, &store).unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            false,
            Some(store.clone()),
            Some(FocusMode::Focus),
            LocalClock::FixedOffsetMin(-300),
            true,
        );
        // Unsaved local edit (card click marks read, no persist).
        assert!(app.center.mark_read(1));
        app.selected = Some(1);
        // External --post lands while the GUI is open.
        crabby_notifications::post_to_store(
            &store,
            NewNotification::new("cal", "Cal", "External", "b"),
            crabby_notifications::now_unix(),
        )
        .unwrap();
        app.tick();
        assert_eq!(app.center.items().len(), 2, "external post merged in");
        assert!(
            app.center.get(1).unwrap().read,
            "unsaved edit survived tick"
        );
        assert_eq!(
            app.center.focus,
            FocusMode::Focus,
            "focus override survived"
        );
        // Persisting now must not clobber the external post.
        app.persist();
        let on_disk = crabby_notifications::load(&store).unwrap();
        assert_eq!(on_disk.items().len(), 2);
        assert!(on_disk.items().iter().any(|n| n.title == "External"));
        // External dismissal of the selected item prunes selection.
        let mut external = crabby_notifications::load(&store).unwrap();
        assert!(external.dismiss(1, crabby_notifications::now_unix()));
        crabby_notifications::save(&external, &store).unwrap();
        app.tick();
        assert!(app.center.get(1).is_none());
        assert_ne!(app.selected, Some(1));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
