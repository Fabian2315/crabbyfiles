//! Crabby Quick Settings + System Tray — quick toggles,
//! brightness/volume sliders, battery/power profile, the
//! StatusNotifierItem tray registry and the calendar/clock
//! flyout, on the Crabby UI engine (own platform/render/text/
//! theme crates, no frameworks, no new dependencies, no
//! emojis: icons are drawn vector shapes).
//!
//!   crabby-quicksettings [--theme light|dark|glass] [--demo]
//!                        [--view quick|tray|calendar|confirm|overflow]
//!                        [--render out.png]
//! Env equivalents: CRABBY_QS_THEME / CRABBY_QS_RENDER, plus
//! CRABBY_QS_RENDER_STATE for the headless screenshot states
//! (quick|tray|calendar|confirm|overflow).
//!
//! Honest limits, labelled in the window: readouts are real
//! /proc + /sys values where the hardware exposes them and
//! labelled unavailable where it does not; system mutations are
//! plan + confirm into the real backend executor (allowlisted
//! unprivileged argv, fallbacks, read-back verification, model
//! folds only on success, never sudo; demo mode dry-runs);
//! the tray is live SNI over the session bus (watcher owner
//! when the name is free, else host of the existing watcher;
//! demo items only in --demo). Live mode
//! re-probes hardware every 30s and reconciles drift
//! (AdoptActual: reality wins, schedules apply locally,
//! volume/mute honestly unprobed).

use crabby_suite_ui::chrome;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_quicksettings::backend::{execute_and_apply, SystemRunner};
use crabby_quicksettings::model::{Change, MutationPlan, UndoEntry};
use crabby_quicksettings::persist::{
    default_store_path, load_state_with_tray_pins, save_state_with_tray_pins,
};
use crabby_quicksettings::reconcile::{reconcile, ReconcilePolicy};
use crabby_quicksettings::tray_dbus::SniTransport;
use crabby_quicksettings::{
    add_months, civil_from_unix, demo_registry, discover_offset_min, encode_png_argb, month_grid,
    now_unix, probe_linux, Battery, PowerProfile, QuickState, Readout, Slider, Toggle, TrayItem,
    TrayRegistry, TrayStatus, MONTHS, WEEKDAYS, WEEKDAYS_SHORT,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const TABS: [&str; 3] = ["Quick Settings", "System Tray", "Calendar"];
const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

struct App {
    kind: ThemeKind,
    tab: usize,
    hover: Point,
    hits: Hits,
    status: String,
    demo: bool,
    state: QuickState,
    readouts: Vec<Readout>,
    tray: TrayRegistry,
    /// Live SNI transport (None in demo, or when the session
    /// bus is unreachable — `tray_source` says which).
    tray_live: Option<SniTransport>,
    tray_source: String,
    selected_tray: Option<String>, // service+path key
    overflow_open: bool,
    pending: Option<MutationPlan>,
    undo_stack: Vec<UndoEntry>,
    audit: Vec<String>,
    offset_min: i32,
    frozen_now: Option<i64>,
    hour12: bool,
    cal_year: i64,
    cal_month: u32,
    selected_day: (i64, u32, u32),
    slider_rects: Vec<(Slider, Rect)>,
    dragging: Option<Slider>,
    drag_value: Option<u8>,
    /// Last hardware reconcile tick (live mode only).
    last_reconcile: Option<Instant>,
}

impl App {
    fn new(kind: ThemeKind, demo: bool) -> Self {
        let offset_min = if demo { -300 } else { discover_offset_min() };
        let now = if demo { DEMO_NOW_UNIX } else { now_unix() };
        let civil = civil_from_unix(now, offset_min);
        let mut state = QuickState::default();
        state.dark_mode = kind == ThemeKind::Dark;
        let (readouts, status) = if demo {
            state.wifi = true;
            state.bluetooth = true;
            state.night_light = true;
            state.brightness = 72;
            state.volume = 45;
            state.battery = Some(Battery {
                percent: 82,
                charging: false,
                plugged: false,
                minutes_left: Some(245),
                source: "demo data".into(),
            });
            (
                demo_readouts(),
                "Demo data: seeded toggles, battery and tray. System changes plan + confirm as a dry run; hardware is not touched in demo.".to_string(),
            )
        } else {
            let probe = probe_linux();
            probe.seed_state(&mut state);
            state.dark_mode = kind == ThemeKind::Dark;
            (
                probe.readouts.clone(),
                "Live /proc + /sys readouts. System changes plan + confirm, then run through the real unprivileged backend with read-back verification.".to_string(),
            )
        };
        let (tray, tray_live, tray_source) = if demo {
            (
                demo_registry(),
                None,
                "Demo tray items (labelled; bus untouched)".to_string(),
            )
        } else {
            match SniTransport::connect() {
                Ok(t) => {
                    let source = format!("Live SNI tray: {}", t.role.label());
                    let registry = t.registry.clone();
                    (registry, Some(t), source)
                }
                Err(e) => (
                    TrayRegistry::new(),
                    None,
                    format!("Tray unavailable: session bus unreachable ({e})"),
                ),
            }
        };
        let selected_tray = tray.ordered().first().map(|i| i.key());
        Self {
            kind,
            tab: 0,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            status,
            demo,
            state,
            readouts,
            tray,
            tray_live,
            tray_source,
            selected_tray,
            overflow_open: false,
            pending: None,
            undo_stack: Vec::new(),
            audit: if demo {
                vec![
                    "[demo] Night light on (Crabby-local preference)".into(),
                    "[demo] Brightness set to 72% (demo dry run)".into(),
                ]
            } else {
                vec!["No changes yet this session.".into()]
            },
            offset_min,
            frozen_now: if demo { Some(DEMO_NOW_UNIX) } else { None },
            hour12: true,
            cal_year: civil.year,
            cal_month: civil.month,
            selected_day: (civil.year, civil.month, civil.day),
            slider_rects: Vec::new(),
            dragging: None,
            drag_value: None,
            last_reconcile: None,
        }
    }

    fn now(&self) -> i64 {
        self.frozen_now.unwrap_or_else(now_unix)
    }

    /// Periodic drift reconcile against a fresh probe
    /// (AdoptActual). Returns true when the model changed,
    /// so the caller persists + redraws. Demo mode never
    /// reconciles: its state is frozen and labelled.
    fn reconcile_tick(&mut self, force: bool) -> bool {
        if self.demo {
            return false;
        }
        if !force {
            if let Some(last) = self.last_reconcile {
                if last.elapsed() < Duration::from_secs(30) {
                    return false;
                }
            }
        }
        self.last_reconcile = Some(Instant::now());
        let probe = probe_linux();
        self.readouts = probe.readouts.clone();
        let civil = civil_from_unix(self.now(), self.offset_min);
        let minute_of_day = civil.hour * 60 + civil.minute;
        let outcome = reconcile(
            &mut self.state,
            &probe,
            Some(minute_of_day),
            ReconcilePolicy::AdoptActual,
        );
        if outcome.model_updated {
            let labels: Vec<String> = outcome
                .report
                .entries
                .iter()
                .filter(|e| e.actionable())
                .map(|e| e.label())
                .collect();
            self.status = format!(
                "Reconciled with hardware: {}",
                if labels.is_empty() {
                    outcome.report.summary()
                } else {
                    labels.join("; ")
                }
            );
            self.log(format!("Reconcile: {}", outcome.report.summary()));
        }
        outcome.model_updated
    }

    fn log(&mut self, entry: String) {
        self.audit.push(entry);
        if self.audit.len() > 24 {
            self.audit.remove(0);
        }
    }

    /// Route a change: Crabby-local preferences apply now,
    /// system changes become a confirmable plan (modal).
    /// Copy the live registry into the display registry,
    /// preserving user pins by service+path.
    fn sync_tray(&mut self) {
        if let Some(live) = &self.tray_live {
            let pins: Vec<(String, String)> = self
                .tray
                .ordered()
                .iter()
                .filter(|i| i.pinned)
                .map(|i| (i.service.clone(), i.path.clone()))
                .collect();
            self.tray = live.registry.clone();
            for (service, path) in pins {
                self.tray.set_pinned(&service, &path, true);
            }
            if self
                .selected_tray
                .as_ref()
                .is_some_and(|k| !self.tray.ordered().iter().any(|i| &i.key() == k))
            {
                self.selected_tray = self.tray.ordered().first().map(|i| i.key());
            }
        }
    }

    /// Drain SNI bus traffic; true when the tray changed.
    fn tray_tick(&mut self) -> bool {
        match &mut self.tray_live {
            Some(live) => {
                let changed = live.poll(Duration::ZERO);
                if changed {
                    self.status = live.last_event.clone();
                    self.sync_tray();
                }
                changed
            }
            None => false,
        }
    }

    fn request(&mut self, change: Change) {
        let local = matches!(
            change,
            Change::Toggle(
                Toggle::DoNotDisturb | Toggle::NightLight | Toggle::DarkMode,
                _
            )
        );
        if local {
            let desc = change.describe();
            let prior = self.state.clone();
            let inverse = self.state.apply(&change);
            self.undo_stack.push(UndoEntry { inverse, prior });
            if let Change::Toggle(Toggle::DarkMode, on) = change {
                self.kind = if on {
                    ThemeKind::Dark
                } else {
                    ThemeKind::Light
                };
            }
            self.log(format!("{desc} (Crabby-local preference)"));
            self.status = format!("{desc}. Undo is available.");
            return;
        }
        match self.state.plan(change) {
            Some(plan) => {
                self.status = format!("Review the plan: {}", plan.title);
                self.pending = Some(plan);
            }
            None => self.status = "Already set that way; nothing to change.".into(),
        }
    }

    fn confirm_pending(&mut self) {
        if let Some(plan) = self.pending.take() {
            if self.demo {
                // Demo state is seeded fiction: dry-run the plan
                // for the audit trail, fold the demo model, and
                // never touch hardware.
                let prior = self.state.clone();
                let inverse = self.state.apply(&plan.change);
                self.undo_stack.push(UndoEntry { inverse, prior });
                self.log(format!(
                    "{} (demo dry run, would run: {})",
                    plan.title, plan.command
                ));
                self.status = format!(
                    "{} applied to the demo model only (dry run). Real backend would run: {}",
                    plan.title, plan.command
                );
                return;
            }
            let mut runner = SystemRunner;
            let prior = self.state.clone();
            let (outcome, inverse) = execute_and_apply(
                &mut self.state,
                &plan,
                &mut runner,
                std::path::Path::new("/sys/class/backlight"),
                false,
            );
            match inverse {
                Some(inverse) => {
                    self.undo_stack.push(UndoEntry { inverse, prior });
                    self.log(format!("{} ({})", plan.title, outcome.label()));
                    self.status = format!("{}. Undo is available.", plan.title);
                }
                None => {
                    self.log(format!("{} not applied: {}", plan.title, outcome.label()));
                    self.status = format!("{} not applied: {}", plan.title, outcome.label());
                }
            }
            // Reality check after a real mutation attempt.
            self.reconcile_tick(true);
        }
    }

    fn undo(&mut self) {
        match self.undo_stack.pop() {
            Some(entry) => {
                let UndoEntry { inverse, prior } = entry;
                let desc = inverse.describe();
                if self.demo {
                    self.state.apply(&inverse);
                    self.state.restore_undo_fields(&prior);
                    if let Change::Toggle(Toggle::DarkMode, on) = inverse {
                        self.kind = if on {
                            ThemeKind::Dark
                        } else {
                            ThemeKind::Light
                        };
                    }
                    self.log(format!("Undo: restored {desc} (demo)"));
                    self.status = format!("Undone. Restored: {desc}.");
                    return;
                }
                // System inverses run through the same backend;
                // a failed undo keeps its entry for retry.
                // Forced: side-effect fields may need restoring
                // even when the model already equals the inverse.
                let Some(plan) = self.state.plan_forced(inverse.clone()) else {
                    self.undo_stack.push(UndoEntry { inverse, prior });
                    self.status = format!("Undo of {desc} could not be planned; entry kept.");
                    return;
                };
                let mut runner = SystemRunner;
                let (outcome, applied) = execute_and_apply(
                    &mut self.state,
                    &plan,
                    &mut runner,
                    std::path::Path::new("/sys/class/backlight"),
                    false,
                );
                match applied {
                    Some(_) => {
                        self.state.restore_undo_fields(&prior);
                        if let Change::Toggle(Toggle::DarkMode, on) = inverse {
                            self.kind = if on {
                                ThemeKind::Dark
                            } else {
                                ThemeKind::Light
                            };
                        }
                        self.log(format!("Undo: restored {desc} ({})", outcome.label()));
                        self.status = format!("Undone. Restored: {desc}.");
                    }
                    None => {
                        self.undo_stack.push(UndoEntry { inverse, prior });
                        self.log(format!(
                            "Undo of {desc} not applied: {}; entry kept",
                            outcome.label()
                        ));
                        self.status = format!(
                            "Undo not applied: {}. Entry kept for retry.",
                            outcome.label()
                        );
                    }
                }
                self.reconcile_tick(true);
            }
            None => self.status = "Nothing to undo.".into(),
        }
    }

    fn slider_display(&self, s: Slider) -> u8 {
        if self.dragging == Some(s) {
            self.drag_value.unwrap_or_else(|| self.state.slider(s))
        } else {
            self.state.slider(s)
        }
    }

    fn click(&mut self, pt: Point) {
        // Slider tracks first: press starts a drag.
        if self.pending.is_none() && self.tab == 0 {
            for (s, r) in self.slider_rects.clone() {
                if r.contains(pt) {
                    self.dragging = Some(s);
                    self.drag_value = Some(slider_value_at(s, r, pt.x));
                    return;
                }
            }
        }
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            if self.overflow_open {
                self.overflow_open = false;
            }
            return;
        };
        self.activate(&id);
    }

    fn drag_to(&mut self, pt: Point) {
        if let Some(s) = self.dragging {
            if let Some((_, r)) = self.slider_rects.iter().find(|(k, _)| *k == s) {
                self.drag_value = Some(slider_value_at(s, *r, pt.x));
            }
        }
    }

    fn end_drag(&mut self) {
        if let (Some(s), Some(v)) = (self.dragging.take(), self.drag_value.take()) {
            if v != self.state.slider(s) {
                self.request(Change::Slider(s, v));
            }
        }
    }

    fn activate(&mut self, id: &str) {
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
                self.state.dark_mode = k == ThemeKind::Dark;
                self.status = format!("{} theme", chrome::theme_name(k));
            }
            return;
        }
        if let Some(n) = id.strip_prefix("tab:") {
            if let Ok(i) = n.parse::<usize>() {
                self.tab = i.min(TABS.len() - 1);
            }
            return;
        }
        if let Some(tid) = id.strip_prefix("toggle:") {
            if let Some(t) = Toggle::from_id(tid) {
                let on = !self.state.get(t);
                self.request(Change::Toggle(t, on));
            }
            return;
        }
        if let Some(pid) = id.strip_prefix("profile:") {
            if let Some(p) = PowerProfile::from_id(pid) {
                self.request(Change::PowerProfile(p));
            }
            return;
        }
        if let Some(entry_id) = id.strip_prefix("tray-menu-item:") {
            if let (Some(item), Ok(entry_id)) =
                (self.selected_item().cloned(), entry_id.parse::<i32>())
            {
                self.status = match &mut self.tray_live {
                    Some(live) => match live.menu_click(&item, entry_id) {
                        Ok(()) => format!("Menu item clicked on {}.", item.title),
                        Err(e) => e,
                    },
                    None => format!("Menu item on {} (demo; nothing sent).", item.title),
                };
                self.log(format!("Tray menu click: {} #{entry_id}", item.title));
            }
            return;
        }
        if let Some(key) = id.strip_prefix("tray:") {
            self.selected_tray = Some(key.to_string());
            if let Some(item) = self.tray.ordered().into_iter().find(|i| i.key() == key) {
                self.status = format!("{} - {}", item.title, item.tooltip);
            }
            return;
        }
        if let Some(cell) = id.strip_prefix("cal:") {
            let parts: Vec<i64> = cell.split('-').filter_map(|s| s.parse().ok()).collect();
            if parts.len() == 3 {
                self.selected_day = (parts[0], parts[1] as u32, parts[2] as u32);
                self.cal_year = parts[0];
                self.cal_month = parts[1] as u32;
            }
            return;
        }
        match id {
            "plan-confirm" => self.confirm_pending(),
            "plan-cancel" => {
                if let Some(plan) = self.pending.take() {
                    self.log(format!("Cancelled plan: {}", plan.title));
                    self.status = format!("Cancelled: {}. Nothing changed.", plan.title);
                }
            }
            "undo" => self.undo(),
            "mute" => self.request(Change::Muted(!self.state.muted)),
            "refresh" => {
                if self.demo {
                    self.status =
                        "Demo data is frozen; run without --demo for live /proc + /sys readouts."
                            .into();
                } else {
                    let probe = probe_linux();
                    self.readouts = probe.readouts.clone();
                    self.status = "Readouts refreshed from /proc and /sys.".into();
                    self.reconcile_tick(true);
                }
            }
            "overflow" => self.overflow_open = !self.overflow_open,
            "tray-activate" => {
                if let Some(item) = self.selected_item().cloned() {
                    self.status = match &mut self.tray_live {
                        Some(live) => match live.activate(&item, 0, 0) {
                            Ok(()) => {
                                format!("Activate sent to {} ({}).", item.title, item.service)
                            }
                            Err(e) => e,
                        },
                        None => format!("Activate not sent: {} (demo/no bus).", item.title),
                    };
                    self.log(format!("Tray Activate: {}", item.title));
                }
            }
            "tray-secondary" => {
                if let Some(item) = self.selected_item().cloned() {
                    self.status = match &mut self.tray_live {
                        Some(live) => match live.secondary_activate(&item, 0, 0) {
                            Ok(()) => format!("SecondaryActivate sent to {}.", item.title),
                            Err(e) => e,
                        },
                        None => "SecondaryActivate not sent: demo/no bus.".into(),
                    };
                }
            }
            "tray-menu" => {
                if let Some(item) = self.selected_item().cloned() {
                    self.status = match &mut self.tray_live {
                        Some(live) => match live.context_menu(&item, 0, 0) {
                            Ok(()) => format!(
                                "ContextMenu sent to {}; {} dbusmenu item(s) listed below.",
                                item.title,
                                item.menu_entries.len()
                            ),
                            Err(e) => e,
                        },
                        None => format!(
                            "Context menu for {} (demo): {} item(s).",
                            item.title,
                            item.menu_items.len()
                        ),
                    };
                }
            }
            "tray-attention" => {
                if self.tray_live.is_some() {
                    self.status =
                        "Status comes from the app's NewStatus signal in live mode.".into();
                } else if let Some(item) = self.selected_item().cloned() {
                    let next = if item.status == TrayStatus::NeedsAttention {
                        TrayStatus::Active
                    } else {
                        TrayStatus::NeedsAttention
                    };
                    self.tray.set_status(&item.service, &item.path, next);
                    self.status = format!(
                        "{} is now {} (simulated NewStatus signal).",
                        item.title,
                        next.label()
                    );
                    self.log(format!(
                        "Tray status: {} -> {}",
                        item.title,
                        next.sni_value()
                    ));
                }
            }
            "tray-unregister" => {
                if self.tray_live.is_some() {
                    self.status =
                        "Live items unregister when their app exits; Crabby cannot unregister another app.".into();
                } else if let Some(item) = self.selected_item().cloned() {
                    self.tray.unregister(&item.service, &item.path);
                    self.selected_tray = self.tray.ordered().first().map(|i| i.key());
                    self.status =
                        format!("{} unregistered (simulated watcher signal).", item.title);
                    self.log(format!("Tray unregistered: {}", item.title));
                }
            }
            "tray-reregister" => {
                if self.tray_live.is_some() {
                    self.tray_tick();
                    self.status = self.tray_source.clone();
                    return;
                }
                let demo = demo_registry();
                let mut added = 0;
                for item in demo.ordered() {
                    if self.tray.get(&item.service, &item.path).is_none() {
                        self.tray.register(item.clone());
                        added += 1;
                    }
                }
                self.status = if added == 0 {
                    "All demo tray items are already registered.".into()
                } else {
                    format!("Re-registered {added} demo tray item(s).")
                };
            }
            "cal-prev" => {
                let (y, m) = add_months(self.cal_year, self.cal_month, -1);
                self.cal_year = y;
                self.cal_month = m;
            }
            "cal-next" => {
                let (y, m) = add_months(self.cal_year, self.cal_month, 1);
                self.cal_year = y;
                self.cal_month = m;
            }
            "cal-today" => {
                let c = civil_from_unix(self.now(), self.offset_min);
                self.cal_year = c.year;
                self.cal_month = c.month;
                self.selected_day = (c.year, c.month, c.day);
            }
            "hour12" => {
                self.hour12 = !self.hour12;
                self.status = if self.hour12 {
                    "12-hour clock.".into()
                } else {
                    "24-hour clock.".into()
                };
            }
            _ => {}
        }
    }

    fn selected_item(&self) -> Option<&crabby_quicksettings::TrayItem> {
        let key = self.selected_tray.as_ref()?;
        self.tray.ordered().into_iter().find(|i| &i.key() == key)
    }
}

fn slider_value_at(s: Slider, track: Rect, x: f32) -> u8 {
    let frac = ((x - track.x()) / track.width()).clamp(0.0, 1.0);
    s.clamp((frac * 100.0).round() as i32)
}

fn demo_readouts() -> Vec<Readout> {
    let mk = |label: &str, value: &str, source: &str, available: bool| Readout {
        label: label.into(),
        value: value.into(),
        source: source.into(),
        available,
    };
    vec![
        mk(
            "Battery",
            "82% - On battery, about 4 h 05 min",
            "demo data",
            true,
        ),
        mk("Brightness", "72%", "demo data", true),
        mk("Wi-Fi", "wlan0 (up), CrabbyNet 78%", "demo data", true),
        mk("Bluetooth", "Adapter hci0", "demo data", true),
        mk(
            "Airplane (rfkill)",
            "2 radio(s), not all blocked",
            "demo data",
            true,
        ),
        mk("CPU governor", "schedutil", "demo data", true),
        mk(
            "Volume",
            "No /proc/sys readout; PipeWire",
            "wpctl (planned backend)",
            false,
        ),
        mk("Load average", "0.52 0.58 0.59", "demo data", true),
    ]
}

// ---------- vector icons (no emojis) ----------

fn fill_tri(p: &mut Painter, a: Point, b: Point, c: Point, color: Color) {
    let steps = 24;
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let left = Point::new(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t);
        let right = Point::new(a.x + (c.x - a.x) * t, a.y + (c.y - a.y) * t);
        p.line(left, right, 1.6, color);
    }
}

fn arc(p: &mut Painter, c: Point, r: f32, width: f32, color: Color) {
    let mut prev: Option<Point> = None;
    for i in 0..=16 {
        let a = (-150.0 + i as f32 * 7.5).to_radians();
        let pt = Point::new(c.x + r * a.cos(), c.y + r * a.sin());
        if let Some(prev) = prev {
            p.line(prev, pt, width, color);
        }
        prev = Some(pt);
    }
}

/// Toggle/slider glyph centred on `c`, roughly 34px box.
/// `cut` is the colour behind the icon (for crescent cutouts).
fn glyph(p: &mut Painter, name: &str, c: Point, color: Color, cut: Color) {
    let (x, y) = (c.x, c.y);
    match name {
        "wifi" => {
            for r in [7.0, 12.5, 18.0] {
                arc(p, Point::new(x, y + 10.0), r, 2.6, color);
            }
            p.circle(Point::new(x, y + 10.0), 2.8, color);
        }
        "bluetooth" => {
            let pts = [
                (Point::new(x, y - 15.0), Point::new(x + 9.0, y - 7.0)),
                (Point::new(x + 9.0, y - 7.0), Point::new(x - 8.0, y + 9.0)),
                (Point::new(x - 8.0, y - 9.0), Point::new(x + 9.0, y + 7.0)),
                (Point::new(x + 9.0, y + 7.0), Point::new(x, y + 15.0)),
                (Point::new(x, y - 15.0), Point::new(x, y + 15.0)),
            ];
            for (a, b) in pts {
                p.line(a, b, 2.6, color);
            }
        }
        "airplane" => {
            // Top-view plane: nose up, swept wings, tail fins.
            fill_tri(
                p,
                Point::new(x - 16.0, y + 6.0),
                Point::new(x + 16.0, y + 6.0),
                Point::new(x, y - 5.0),
                color,
            );
            fill_tri(
                p,
                Point::new(x - 9.0, y + 15.0),
                Point::new(x + 9.0, y + 15.0),
                Point::new(x, y + 7.0),
                color,
            );
            p.line(Point::new(x, y - 16.0), Point::new(x, y + 13.0), 7.0, color);
            p.circle(Point::new(x, y - 14.0), 3.5, color);
        }
        "dnd" => {
            // Bell with a slash.
            p.circle(Point::new(x, y - 2.0), 10.0, color);
            p.fill_rect(Rect::new(x - 10.0, y - 2.0, 20.0, 9.0), color);
            p.circle(Point::new(x, y + 11.0), 3.0, color);
            p.line(
                Point::new(x - 14.0, y + 14.0),
                Point::new(x + 14.0, y - 14.0),
                3.2,
                cut,
            );
            p.line(
                Point::new(x - 14.0, y + 14.0),
                Point::new(x + 14.0, y - 14.0),
                1.6,
                color,
            );
        }
        "night-light" => {
            p.circle(c, 12.0, color);
            p.circle(Point::new(x + 6.0, y - 5.0), 10.0, cut);
        }
        "dark-mode" => {
            p.circle_border(c, 13.0, 2.4, color);
            for i in -12..=12 {
                let dy = i as f32;
                let dx = (169.0 - dy * dy).max(0.0).sqrt();
                p.line(
                    Point::new(x, y + dy),
                    Point::new(x + dx - 1.0, y + dy),
                    1.4,
                    color,
                );
            }
        }
        "brightness" => {
            p.circle(c, 7.0, color);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                p.line(
                    Point::new(x + 11.0 * a.cos(), y + 11.0 * a.sin()),
                    Point::new(x + 15.5 * a.cos(), y + 15.5 * a.sin()),
                    2.6,
                    color,
                );
            }
        }
        "volume" => {
            p.fill_rect(Rect::new(x - 14.0, y - 4.0, 6.0, 8.0), color);
            fill_tri(
                p,
                Point::new(x - 8.0, y - 4.0),
                Point::new(x + 2.0, y - 12.0),
                Point::new(x + 2.0, y + 12.0),
                color,
            );
            for r in [8.0, 13.0] {
                let mut prev: Option<Point> = None;
                for i in 0..=10 {
                    let a = (-55.0 + i as f32 * 11.0).to_radians();
                    let pt = Point::new(x + 3.0 + r * a.cos(), y + r * a.sin());
                    if let Some(prev) = prev {
                        p.line(prev, pt, 2.4, color);
                    }
                    prev = Some(pt);
                }
            }
        }
        "muted" => {
            glyph(p, "volume", c, color, cut);
            p.line(
                Point::new(x - 15.0, y + 15.0),
                Point::new(x + 15.0, y - 15.0),
                3.0,
                CRAB,
            );
        }
        "battery" => {
            let r = Rect::new(x - 17.0, y - 9.0, 30.0, 18.0);
            p.border(r, 4.0, 2.2, color);
            p.fill_rect(Rect::new(x + 14.0, y - 4.0, 4.0, 8.0), color);
            p.fill_rect(Rect::new(x - 14.0, y - 6.0, 20.0, 12.0), color);
        }
        _ => {
            p.circle_border(c, 10.0, 2.4, color);
            p.circle(c, 3.0, color);
        }
    }
}

/// Draw a tray item's real decoded pixmap (attention/overlay
/// composited) centred at `c`, fit into a 26px box preserving
/// aspect; glyph fallback only when no usable pixmap arrived.
fn tray_icon(p: &mut Painter, item: &TrayItem, c: Point, color: Color, cut: Color) {
    let Some(icon) = item.display_icon() else {
        tray_glyph(p, item.display_icon_name(), c, color, cut);
        return;
    };
    let dim = icon.width.max(icon.height) as f32;
    let tw = ((icon.width as f32 / dim) * 26.0).round().max(1.0) as u32;
    let th = ((icon.height as f32 / dim) * 26.0).round().max(1.0) as u32;
    let Some(small) = icon.scaled(tw, th) else {
        tray_glyph(p, item.display_icon_name(), c, color, cut);
        return;
    };
    let (x0, y0) = (c.x - tw as f32 / 2.0, c.y - th as f32 / 2.0);
    for y in 0..th {
        let mut x = 0;
        while x < tw {
            let i = ((y * tw + x) * 4) as usize;
            let px = &small.rgba[i..i + 4];
            if px[3] == 0 {
                x += 1;
                continue;
            }
            // Merge horizontal runs of one colour into one rect.
            let mut run = 1;
            while x + run < tw {
                let j = ((y * tw + x + run) * 4) as usize;
                if &small.rgba[j..j + 4] != px {
                    break;
                }
                run += 1;
            }
            p.fill_rect(
                Rect::new(x0 + x as f32, y0 + y as f32, run as f32, 1.0),
                Color::rgb(px[0], px[1], px[2]).with_alpha(px[3]),
            );
            x += run;
        }
    }
}

/// Small tray icon by themed name family.
fn tray_glyph(p: &mut Painter, icon_name: &str, c: Point, color: Color, cut: Color) {
    let name = if icon_name.contains("network") {
        "wifi"
    } else if icon_name.contains("bluetooth") {
        "bluetooth"
    } else if icon_name.contains("mail") {
        "mail"
    } else if icon_name.contains("update") {
        "update"
    } else if icon_name.contains("chat") {
        "chat"
    } else if icon_name.contains("backup") {
        "backup"
    } else {
        "crab"
    };
    match name {
        "mail" => {
            let r = Rect::new(c.x - 11.0, c.y - 8.0, 22.0, 16.0);
            p.border(r, 2.0, 2.0, color);
            p.line(
                Point::new(c.x - 11.0, c.y - 8.0),
                Point::new(c.x, c.y + 1.0),
                2.0,
                color,
            );
            p.line(
                Point::new(c.x + 11.0, c.y - 8.0),
                Point::new(c.x, c.y + 1.0),
                2.0,
                color,
            );
        }
        "update" => {
            p.circle_border(c, 10.0, 2.4, color);
            p.line(
                Point::new(c.x, c.y - 6.0),
                Point::new(c.x, c.y + 4.0),
                2.6,
                color,
            );
            fill_tri(
                p,
                Point::new(c.x - 5.0, c.y + 2.0),
                Point::new(c.x + 5.0, c.y + 2.0),
                Point::new(c.x, c.y + 8.0),
                color,
            );
        }
        "chat" => {
            let r = Rect::new(c.x - 11.0, c.y - 9.0, 22.0, 15.0);
            p.rounded_rect(r, 5.0, color);
            fill_tri(
                p,
                Point::new(c.x - 6.0, c.y + 6.0),
                Point::new(c.x + 2.0, c.y + 6.0),
                Point::new(c.x - 6.0, c.y + 12.0),
                color,
            );
            p.circle(Point::new(c.x - 5.0, c.y - 1.5), 1.8, cut);
            p.circle(Point::new(c.x, c.y - 1.5), 1.8, cut);
            p.circle(Point::new(c.x + 5.0, c.y - 1.5), 1.8, cut);
        }
        "backup" => {
            p.circle_border(c, 10.0, 2.4, color);
            p.line(Point::new(c.x, c.y), Point::new(c.x, c.y - 6.0), 2.4, color);
            p.line(
                Point::new(c.x, c.y),
                Point::new(c.x + 5.0, c.y + 2.0),
                2.4,
                color,
            );
        }
        "crab" => chrome::crab_mark(p, Point::new(c.x, c.y + 1.0), 9.0, CRAB),
        other => glyph(p, other, c, color, cut),
    }
}

// ---------- drawing ----------

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = chrome::palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    app.slider_rects.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Quick Settings",
        "Quick toggles, tray and calendar flyout",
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
        &TABS,
        app.tab,
        &pal,
        app.hover,
        &mut app.hits,
    );
    if app.demo {
        let label = "DEMO DATA";
        let cw = text.width(label, 11.0) + 18.0;
        let r = Rect::new(w - 16.0 - cw, tabs_y + 6.0, cw, 22.0);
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
        0 => draw_quick(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        1 => draw_tray(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        _ => draw_calendar(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
    }
    if app.pending.is_some() {
        draw_plan_modal(app, text, &mut p, w, h, &pal);
    }
    let right = match app.tab {
        0 => "System changes plan + confirm into the real backend (never sudo)",
        1 => "StatusNotifierItem registry model; D-Bus transport in crabby-shell",
        _ => "Fixed UTC offset, no timezone database",
    };
    chrome::draw_statusbar(
        text,
        &mut p,
        w,
        h,
        &app.status.clone(),
        right,
        app.kind,
        &pal,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_quick(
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
    let left_w = (w * 0.52).min(660.0);
    let right_x = x + left_w + 16.0;
    let right_w = w - left_w - 16.0;

    // Toggle tiles 3 x 2.
    let gap = 12.0;
    let tile_w = (left_w - gap * 2.0) / 3.0;
    let tile_h = 104.0;
    for (i, t) in Toggle::ALL.iter().enumerate() {
        let col = (i % 3) as f32;
        let row = (i / 3) as f32;
        let r = Rect::new(
            x + col * (tile_w + gap),
            y + row * (tile_h + gap),
            tile_w,
            tile_h,
        );
        let on = app.state.get(*t);
        if on {
            p.shadow(
                r,
                14.0,
                Point::new(0.0, 2.0),
                6.0,
                Color::BLACK.with_alpha(24),
            );
            p.rounded_rect(r, 14.0, CRAB);
        } else {
            chrome::card(p, r, pal, glass);
        }
        if r.contains(app.hover) {
            p.border(
                r,
                14.0,
                1.6,
                if on {
                    Color::WHITE.with_alpha(160)
                } else {
                    CRAB
                },
            );
        }
        let ink = if on { Color::WHITE } else { pal.ink };
        let sub = if on {
            Color::WHITE.with_alpha(215)
        } else {
            pal.muted
        };
        let cut = if on { CRAB } else { pal.card };
        let icon_c = Point::new(r.x() + 34.0, r.y() + 36.0);
        p.circle(
            icon_c,
            24.0,
            if on {
                Color::WHITE.with_alpha(46)
            } else {
                pal.chip
            },
        );
        glyph(p, t.id(), icon_c, ink, cut);
        // ON/OFF pill.
        let pill = if on { "ON" } else { "OFF" };
        let pw = text.width(pill, 11.0) + 16.0;
        let pr = Rect::new(r.right() - pw - 12.0, r.y() + 12.0, pw, 20.0);
        p.rounded_rect(
            pr,
            10.0,
            if on {
                Color::WHITE.with_alpha(52)
            } else {
                pal.chip
            },
        );
        text.draw_center(p, pill, pr.x() + pw / 2.0, pr.y() + 14.5, 11.0, ink, true);
        text.draw_bold(
            p,
            &text.fit(t.label(), 15.5, tile_w - 28.0),
            r.x() + 16.0,
            r.y() + 78.0,
            15.5,
            ink,
        );
        let detail = if t.is_system() {
            format!("{} - plan + confirm", t.detail(on))
        } else {
            t.detail(on).to_string()
        };
        text.draw(
            p,
            &text.fit(&detail, 12.0, tile_w - 28.0),
            r.x() + 16.0,
            r.y() + 95.0,
            12.0,
            sub,
        );
        app.hits.push(r, format!("toggle:{}", t.id()));
    }

    // Sliders card.
    let sy = y + tile_h * 2.0 + gap + 16.0;
    let sliders = Rect::new(x, sy, left_w, 158.0);
    chrome::card(p, sliders, pal, glass);
    chrome::heading(text, p, "Brightness and volume", x + 18.0, sy + 30.0, pal);
    for (i, s) in [Slider::Brightness, Slider::Volume].iter().enumerate() {
        let ry = sy + 54.0 + i as f32 * 50.0;
        let value = app.slider_display(*s);
        let muted = *s == Slider::Volume && app.state.muted;
        let icon_c = Point::new(x + 36.0, ry + 12.0);
        glyph(
            p,
            if muted { "muted" } else { s.id() },
            icon_c,
            pal.ink,
            pal.card,
        );
        text.draw(p, s.label(), x + 62.0, ry + 5.0, 13.0, pal.muted);
        let track_w = if *s == Slider::Volume {
            left_w - 62.0 - 196.0
        } else {
            left_w - 62.0 - 92.0
        };
        let track = Rect::new(x + 62.0, ry + 14.0, track_w, 22.0);
        let bar = Rect::new(track.x(), track.y() + 6.0, track.width(), 10.0);
        p.rounded_rect(bar, 5.0, pal.chip);
        let fill_w = bar.width() * value as f32 / 100.0;
        if fill_w > 8.0 {
            p.rounded_rect(Rect::new(bar.x(), bar.y(), fill_w, 10.0), 5.0, CRAB);
        }
        let knob_x = bar.x() + fill_w;
        p.circle(Point::new(knob_x, bar.y() + 5.0), 11.0, Color::WHITE);
        p.circle_border(Point::new(knob_x, bar.y() + 5.0), 11.0, 1.4, pal.border);
        app.slider_rects.push((*s, track));
        let label = if muted {
            "Muted".to_string()
        } else {
            format!("{value}%")
        };
        text.draw_bold(p, &label, track.right() + 16.0, ry + 18.0, 15.0, pal.ink);
        if *s == Slider::Volume {
            let br = Rect::new(left_w + x - 100.0, ry - 2.0, 86.0, 32.0);
            chrome::button(
                text,
                p,
                br,
                if app.state.muted { "Unmute" } else { "Mute" },
                Btn::Normal,
                pal,
                br.contains(app.hover),
                12.5,
            );
            app.hits.push(br, "mute");
        }
    }
    text.draw(
        p,
        "Drag, then confirm the plan. Brightness floors at 5% so the panel never goes black.",
        x + 18.0,
        sy + 150.0,
        11.5,
        pal.faint,
    );

    // Battery + power profile card.
    let by = sy + 158.0 + 16.0;
    let bh = (y + h - by).max(120.0);
    let card = Rect::new(x, by, left_w, bh);
    chrome::card(p, card, pal, glass);
    chrome::heading(
        text,
        p,
        "Battery and power profile",
        x + 18.0,
        by + 30.0,
        pal,
    );
    match &app.state.battery {
        Some(b) => {
            let color = if b.is_low() { pal.danger } else { pal.good };
            glyph(
                p,
                "battery",
                Point::new(x + 40.0, by + 62.0),
                color,
                pal.card,
            );
            text.draw_bold(p, &b.label(), x + 68.0, by + 58.0, 15.5, pal.ink);
            text.draw(
                p,
                &format!("Source: {}", b.source),
                x + 68.0,
                by + 78.0,
                12.0,
                pal.faint,
            );
            let bar = Rect::new(x + 18.0, by + 92.0, left_w - 36.0, 12.0);
            p.rounded_rect(bar, 6.0, pal.chip);
            p.rounded_rect(
                Rect::new(
                    bar.x(),
                    bar.y(),
                    bar.width() * b.percent as f32 / 100.0,
                    12.0,
                ),
                6.0,
                color,
            );
        }
        None => {
            glyph(
                p,
                "battery",
                Point::new(x + 40.0, by + 62.0),
                pal.faint,
                pal.card,
            );
            text.draw_bold(p, "No battery found", x + 68.0, by + 58.0, 15.5, pal.ink);
            text.draw(
                p,
                "Desktop or VM: /sys/class/power_supply has no battery. Nothing invented.",
                x + 68.0,
                by + 78.0,
                12.0,
                pal.muted,
            );
        }
    }
    // Info rows fill the card between the charge bar and profile.
    let info: Vec<(&str, String)> = match &app.state.battery {
        Some(b) => vec![
            (
                "Power source",
                if b.plugged {
                    "AC adapter".into()
                } else {
                    "Battery".into()
                },
            ),
            ("Charge", format!("{}%", b.percent)),
            (
                "Profile",
                format!(
                    "{} - {}",
                    app.state.power_profile.label(),
                    app.state.power_profile.detail()
                ),
            ),
        ],
        None => vec![
            ("Power source", "AC (assumed, no battery)".into()),
            (
                "Profile",
                format!(
                    "{} - {}",
                    app.state.power_profile.label(),
                    app.state.power_profile.detail()
                ),
            ),
        ],
    };
    let mut iy = by + 136.0;
    for (k, v) in info {
        if iy > by + bh - 84.0 {
            break;
        }
        text.draw(p, k, x + 18.0, iy, 12.5, pal.faint);
        text.draw(p, &v, x + 150.0, iy, 13.0, pal.ink);
        iy += 26.0;
    }
    let seg_y = by + bh - 52.0;
    let seg_w = (left_w - 36.0 - 16.0) / 3.0;
    for (i, prof) in PowerProfile::ALL.iter().enumerate() {
        let r = Rect::new(x + 18.0 + i as f32 * (seg_w + 8.0), seg_y, seg_w, 36.0);
        let active = app.state.power_profile == *prof;
        chrome::button(
            text,
            p,
            r,
            prof.label(),
            if active { Btn::Accent } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push(r, format!("profile:{}", prof.id()));
    }
    text.draw(
        p,
        app.state.power_profile.detail(),
        x + 18.0,
        seg_y - 10.0,
        12.0,
        pal.muted,
    );

    // Right: live readouts.
    let readout_h = 322.0;
    let rc = Rect::new(right_x, y, right_w, readout_h);
    chrome::card(p, rc, pal, glass);
    chrome::heading(
        text,
        p,
        if app.demo {
            "System readout (demo values)"
        } else {
            "System readout (live)"
        },
        right_x + 18.0,
        y + 30.0,
        pal,
    );
    let refresh = Rect::new(right_x + right_w - 96.0, y + 12.0, 80.0, 28.0);
    chrome::button(
        text,
        p,
        refresh,
        "Refresh",
        Btn::Normal,
        pal,
        refresh.contains(app.hover),
        12.5,
    );
    app.hits.push(refresh, "refresh");
    let mut ry = y + 52.0;
    for row in app.readouts.clone() {
        let dot = if row.available { pal.good } else { pal.warn };
        p.circle(Point::new(right_x + 26.0, ry + 8.0), 4.5, dot);
        text.draw_bold(p, &row.label, right_x + 40.0, ry + 13.0, 13.0, pal.ink);
        let value = text.fit(&row.value, 12.5, right_w - 168.0 - 176.0);
        text.draw(p, &value, right_x + 168.0, ry + 13.0, 12.5, pal.muted);
        text.draw_right(
            p,
            &text.fit(&row.source, 11.0, 150.0),
            right_x + right_w - 16.0,
            ry + 13.0,
            11.0,
            pal.faint,
            false,
        );
        ry += 32.0;
        if ry > y + readout_h - 12.0 {
            break;
        }
    }

    // Right: changes, audit, undo.
    let ay = y + readout_h + 16.0;
    let ah = y + h - ay;
    let ac = Rect::new(right_x, ay, right_w, ah);
    chrome::card(p, ac, pal, glass);
    chrome::heading(
        text,
        p,
        "Changes, audit and undo",
        right_x + 18.0,
        ay + 30.0,
        pal,
    );
    let undo_r = Rect::new(right_x + right_w - 150.0, ay + 12.0, 134.0, 30.0);
    let undo_label = format!("Undo ({})", app.undo_stack.len());
    chrome::button(
        text,
        p,
        undo_r,
        &undo_label,
        Btn::Normal,
        pal,
        undo_r.contains(app.hover),
        12.5,
    );
    app.hits.push(undo_r, "undo");
    let note = "Local preferences (Do Not Disturb, night light, dark mode) apply at once. System changes show a plan with the exact unprivileged command, then the real backend runs it (fallbacks + read-back verification; model updates only on success, never sudo). Demo mode dry-runs.";
    let mut ly = ay + 56.0;
    for line in text.wrap(note, 12.5, right_w - 36.0, 3) {
        text.draw(p, &line, right_x + 18.0, ly, 12.5, pal.muted);
        ly += 18.0;
    }
    ly += 8.0;
    let audit_start = ly;
    let _ = audit_start;
    for entry in app.audit.iter().rev().take(6) {
        p.circle(Point::new(right_x + 24.0, ly - 4.0), 3.5, CRAB);
        text.draw(
            p,
            &text.fit(entry, 12.5, right_w - 56.0),
            right_x + 38.0,
            ly,
            12.5,
            pal.ink,
        );
        ly += 24.0;
        if ly > ay + ah - 12.0 {
            break;
        }
    }
    // Agent API summary pinned near the card bottom.
    let fy = ay + ah - 74.0;
    if fy > ly + 6.0 {
        p.fill_rect(
            Rect::new(right_x + 18.0, fy - 14.0, right_w - 36.0, 1.0),
            pal.border,
        );
        text.draw_bold(p, "Agent API", right_x + 18.0, fy + 8.0, 13.0, pal.ink);
        text.draw(p, "get_state / plan_change / set_toggle / set_slider / set_power_profile / tray_list / undo", right_x + 18.0, fy + 30.0, 12.0, pal.muted);
        text.draw(p, &text.fit("Read on, control off by default; system sets need confirmation; every attempt audited. Keys: 1/2/3, U, Esc.", 12.0, right_w - 36.0), right_x + 18.0, fy + 50.0, 12.0, pal.muted);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_tray(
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
    // Taskbar preview strip (opaque navy in every theme).
    let bar = Rect::new(x, y, w, 58.0);
    p.shadow(
        bar,
        12.0,
        Point::new(0.0, 2.0),
        8.0,
        Color::BLACK.with_alpha(30),
    );
    p.rounded_rect(bar, 12.0, chrome::hex(0x10243e));
    p.fill_rect(Rect::new(x + 14.0, y + 56.0, w - 28.0, 2.0), CRAB);
    chrome::crab_mark(p, Point::new(x + 34.0, y + 30.0), 13.0, CRAB);
    text.draw_bold(
        p,
        "Crabby Shell taskbar preview",
        x + 60.0,
        y + 26.0,
        13.5,
        Color::WHITE,
    );
    text.draw(
        p,
        &app.tray_source,
        x + 60.0,
        y + 44.0,
        11.5,
        Color::WHITE.with_alpha(170),
    );

    let (visible, overflow) = app.tray.split_visible(4);
    let civil = civil_from_unix(app.now(), app.offset_min);
    let clock = civil.time_label(app.hour12);
    let clock_w = text.width(&clock, 15.0) + 24.0;
    text.draw_bold(
        p,
        &clock,
        x + w - clock_w + 6.0,
        y + 36.0,
        15.0,
        Color::WHITE,
    );
    // Chevron for overflow.
    let mut ix = x + w - clock_w - 40.0;
    if !overflow.is_empty() {
        let chev = Rect::new(ix, y + 11.0, 36.0, 36.0);
        if app.overflow_open || chev.contains(app.hover) {
            p.rounded_rect(chev, 9.0, Color::WHITE.with_alpha(36));
        }
        let c = Point::new(ix + 18.0, y + 29.0);
        let dir = if app.overflow_open { -1.0 } else { 1.0 };
        p.line(
            Point::new(c.x - 7.0, c.y - 3.0 * dir),
            Point::new(c.x, c.y + 4.0 * dir),
            2.6,
            Color::WHITE,
        );
        p.line(
            Point::new(c.x + 7.0, c.y - 3.0 * dir),
            Point::new(c.x, c.y + 4.0 * dir),
            2.6,
            Color::WHITE,
        );
        if overflow
            .iter()
            .any(|i| i.status == TrayStatus::NeedsAttention)
        {
            p.circle(Point::new(ix + 30.0, y + 15.0), 4.0, CRAB);
        }
        app.hits.push(chev, "overflow");
        ix -= 44.0;
    }
    // Visible icons, right to left.
    for item in visible.iter().rev() {
        let r = Rect::new(ix - 36.0, y + 11.0, 36.0, 36.0);
        let selected = app.selected_tray.as_deref() == Some(item.key().as_str());
        if selected || r.contains(app.hover) {
            p.rounded_rect(
                r,
                9.0,
                Color::WHITE.with_alpha(if selected { 52 } else { 30 }),
            );
        }
        tray_icon(
            p,
            item,
            Point::new(r.x() + 18.0, r.y() + 18.0),
            Color::WHITE,
            chrome::hex(0x10243e),
        );
        if item.status == TrayStatus::NeedsAttention {
            p.circle(Point::new(r.right() - 6.0, r.y() + 6.0), 5.0, CRAB);
            p.circle_border(
                Point::new(r.right() - 6.0, r.y() + 6.0),
                5.0,
                1.4,
                Color::WHITE,
            );
        }
        app.hits.push(r, format!("tray:{}", item.key()));
        ix -= 44.0;
    }

    let cy = y + 74.0;
    let ch = h - 74.0;
    let left_w = (w * 0.56).min(700.0);
    let right_x = x + left_w + 16.0;
    let right_w = w - left_w - 16.0;

    // Registry list.
    let list = Rect::new(x, cy, left_w, ch);
    chrome::card(p, list, pal, glass);
    chrome::heading(
        text,
        p,
        &format!(
            "Tray registry - {} item(s), {} need attention",
            app.tray.len(),
            app.tray.attention_count()
        ),
        x + 18.0,
        cy + 30.0,
        pal,
    );
    let mut ry = cy + 48.0;
    for item in app.tray.ordered() {
        let r = Rect::new(x + 12.0, ry, left_w - 24.0, 58.0);
        if ry + 58.0 > cy + ch - 10.0 {
            break;
        }
        let selected = app.selected_tray.as_deref() == Some(item.key().as_str());
        chrome::list_row(p, r, pal, r.contains(app.hover), selected);
        tray_icon(
            p,
            item,
            Point::new(r.x() + 30.0, r.y() + 29.0),
            pal.ink,
            pal.card,
        );
        if item.status == TrayStatus::NeedsAttention {
            p.circle(Point::new(r.x() + 44.0, r.y() + 14.0), 5.0, CRAB);
        }
        text.draw_bold(p, &item.title, r.x() + 58.0, r.y() + 25.0, 14.5, pal.ink);
        text.draw(
            p,
            &text.fit(&item.tooltip, 12.5, left_w - 320.0),
            r.x() + 58.0,
            r.y() + 45.0,
            12.5,
            pal.muted,
        );
        // Status pill.
        let pill = item.status.label();
        let pw = text.width(pill, 11.5) + 18.0;
        let pr = Rect::new(r.right() - pw - 12.0, r.y() + 10.0, pw, 22.0);
        let (fill, ink) = match item.status {
            TrayStatus::NeedsAttention => (CRAB, Color::WHITE),
            TrayStatus::Active => (pal.good.with_alpha(36), pal.good),
            TrayStatus::Passive => (pal.chip, pal.muted),
        };
        p.rounded_rect(pr, 11.0, fill);
        text.draw_center(p, pill, pr.x() + pw / 2.0, pr.y() + 15.5, 11.5, ink, true);
        text.draw_right(
            p,
            item.category.label(),
            r.right() - 12.0,
            r.y() + 48.0,
            11.5,
            pal.faint,
            false,
        );
        app.hits.push(r, format!("tray:{}", item.key()));
        ry += 64.0;
    }
    if app.tray.is_empty() {
        text.draw(
            p,
            if app.demo {
            "No tray items registered. Re-register the demo set from the detail panel."
        } else {
            "No tray items registered yet. Apps appear here when they register with the watcher."
        },
            x + 18.0,
            cy + 80.0,
            13.0,
            pal.muted,
        );
    }

    // Detail + actions + design notes.
    let detail_h = (ch * 0.62).min(396.0);
    let dc = Rect::new(right_x, cy, right_w, detail_h);
    chrome::card(p, dc, pal, glass);
    chrome::heading(text, p, "Selected item", right_x + 18.0, cy + 30.0, pal);
    if let Some(item) = app.selected_item().cloned() {
        tray_icon(
            p,
            &item,
            Point::new(right_x + 40.0, cy + 68.0),
            pal.ink,
            pal.card,
        );
        text.draw_bold(p, &item.title, right_x + 68.0, cy + 64.0, 17.0, pal.ink);
        text.draw(
            p,
            &text.fit(&item.tooltip, 12.5, right_w - 86.0),
            right_x + 68.0,
            cy + 84.0,
            12.5,
            pal.muted,
        );
        let rows = [
            ("Service", item.service.clone()),
            ("Path", item.path.clone()),
            (
                "Id / icon",
                format!(
                    "{} / {}{}",
                    item.app_id,
                    if item.icon_name.is_empty() {
                        "(no themed name)"
                    } else {
                        &item.icon_name
                    },
                    match &item.icon {
                        Some(icon) => format!(" + pixmap {}x{}", icon.width, icon.height),
                        None => String::new(),
                    }
                ),
            ),
            (
                "Category",
                format!("{} ({})", item.category.label(), item.category.sni_value()),
            ),
            (
                "Status",
                format!("{} ({})", item.status.label(), item.status.sni_value()),
            ),
        ];
        let mut ly = cy + 108.0;
        for (k, v) in rows {
            text.draw(p, k, right_x + 18.0, ly, 12.5, pal.faint);
            text.draw(
                p,
                &text.fit(&v, 12.5, right_w - 130.0),
                right_x + 112.0,
                ly,
                12.5,
                pal.ink,
            );
            ly += 20.0;
        }
        text.draw_bold(
            p,
            "Context menu (dbusmenu)",
            right_x + 18.0,
            ly + 8.0,
            13.0,
            pal.ink,
        );
        ly += 30.0;
        if item.menu_entries.is_empty() {
            for m in &item.menu_items {
                p.circle(Point::new(right_x + 24.0, ly - 4.0), 3.0, CRAB);
                text.draw(p, m, right_x + 36.0, ly, 13.0, pal.ink);
                ly += 22.0;
            }
        } else {
            for entry in &item.menu_entries {
                if !entry.visible {
                    continue;
                }
                if entry.separator {
                    p.fill_rect(
                        Rect::new(right_x + 18.0, ly - 6.0, right_w - 36.0, 1.0),
                        pal.border,
                    );
                    ly += 12.0;
                    continue;
                }
                let indent = entry.depth as f32 * 16.0;
                let row = Rect::new(right_x + 14.0, ly - 16.0, right_w - 28.0, 22.0);
                if entry.clickable() && row.contains(app.hover) {
                    p.rounded_rect(row, 6.0, pal.card);
                }
                text.draw(
                    p,
                    &entry.label,
                    right_x + 36.0 + indent,
                    ly,
                    13.0,
                    if entry.clickable() {
                        pal.ink
                    } else {
                        pal.faint
                    },
                );
                if entry.clickable() {
                    app.hits.push(row, format!("tray-menu-item:{}", entry.id));
                }
                ly += 22.0;
            }
        }
    } else {
        text.draw(
            p,
            "Select a tray item to inspect it.",
            right_x + 18.0,
            cy + 70.0,
            13.0,
            pal.muted,
        );
    }
    // Action buttons pinned to the detail card bottom.
    let actions: [(&str, &str); 4] = [
        ("Activate", "tray-activate"),
        ("Context menu", "tray-menu"),
        ("Toggle attention", "tray-attention"),
        ("Unregister", "tray-unregister"),
    ];
    let bw = (right_w - 36.0 - 8.0) / 2.0;
    for (i, (label, id)) in actions.iter().enumerate() {
        let r = Rect::new(
            right_x + 18.0 + (i % 2) as f32 * (bw + 8.0),
            cy + detail_h - 92.0 + (i / 2) as f32 * 42.0,
            bw,
            34.0,
        );
        let style = if *id == "tray-unregister" {
            Btn::Danger
        } else {
            Btn::Normal
        };
        chrome::button(text, p, r, label, style, pal, r.contains(app.hover), 12.5);
        app.hits.push(r, *id);
    }

    let ny = cy + detail_h + 16.0;
    let nc = Rect::new(right_x, ny, right_w, cy + ch - ny);
    chrome::card(p, nc, pal, glass);
    chrome::heading(
        text,
        p,
        "StatusNotifierItem design",
        right_x + 18.0,
        ny + 30.0,
        pal,
    );
    let notes = [
        "Watcher: org.kde.StatusNotifierWatcher on the session bus; apps RegisterStatusNotifierItem, host reads RegisteredStatusNotifierItems.",
        "Item: org.kde.StatusNotifierItem - Id, Title, Category, Status, IconName/IconPixmap, ToolTip, Menu; Activate / ContextMenu / Scroll.",
        "Attention items are never hidden in overflow; the bar grows to fit them.",
        "Transport is live in this window: watcher owner when the name is free, else host of the existing watcher; Activate/ContextMenu/Scroll and dbusmenu clicks are sent for real.",
    ];
    let mut ly = ny + 56.0;
    for note in notes {
        for line in text.wrap(note, 12.5, right_w - 36.0, 3) {
            text.draw(p, &line, right_x + 18.0, ly, 12.5, pal.muted);
            ly += 18.0;
        }
        ly += 6.0;
        if ly > ny + (cy + ch - ny) - 14.0 {
            break;
        }
    }
    let rr = Rect::new(x + 18.0, cy + ch - 50.0, 220.0, 34.0);
    chrome::button(
        text,
        p,
        rr,
        if app.demo {
            "Re-register demo items"
        } else {
            "Refresh tray"
        },
        Btn::Normal,
        pal,
        rr.contains(app.hover),
        12.5,
    );
    app.hits.push(rr, "tray-reregister");

    // Overflow flyout (opaque, above everything else in the tab).
    if app.overflow_open && !overflow.is_empty() {
        let fw = 320.0;
        let fh = 44.0 + overflow.len() as f32 * 52.0;
        let fr = Rect::new(x + w - fw - 8.0, y + 66.0, fw, fh);
        p.shadow(
            fr,
            14.0,
            Point::new(0.0, 4.0),
            12.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(fr, 14.0, chrome::hex(0x10243e));
        p.border(fr, 14.0, 1.2, CRAB);
        text.draw_bold(
            p,
            "Hidden icons",
            fr.x() + 18.0,
            fr.y() + 28.0,
            14.0,
            Color::WHITE,
        );
        text.draw_right(
            p,
            "overflow flyout",
            fr.right() - 16.0,
            fr.y() + 28.0,
            11.5,
            Color::WHITE.with_alpha(160),
            false,
        );
        let mut oy = fr.y() + 44.0;
        for item in &overflow {
            let r = Rect::new(fr.x() + 10.0, oy, fw - 20.0, 46.0);
            if r.contains(app.hover) {
                p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(36));
            }
            tray_icon(
                p,
                item,
                Point::new(r.x() + 26.0, r.y() + 23.0),
                Color::WHITE,
                chrome::hex(0x10243e),
            );
            text.draw_bold(
                p,
                &item.title,
                r.x() + 52.0,
                r.y() + 20.0,
                13.5,
                Color::WHITE,
            );
            text.draw(
                p,
                &text.fit(&item.tooltip, 11.5, fw - 90.0),
                r.x() + 52.0,
                r.y() + 38.0,
                11.5,
                Color::WHITE.with_alpha(175),
            );
            app.hits.push(r, format!("tray:{}", item.key()));
            oy += 52.0;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_calendar(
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
    let civil = civil_from_unix(app.now(), app.offset_min);
    let left_w = (w * 0.54).min(680.0);
    let right_x = x + left_w + 16.0;
    let right_w = w - left_w - 16.0;

    // Clock flyout panel (opaque paper in every theme).
    let fly = Rect::new(x, y, left_w, h);
    p.shadow(
        fly,
        16.0,
        Point::new(0.0, 3.0),
        10.0,
        Color::BLACK.with_alpha(28),
    );
    p.rounded_rect(fly, 16.0, pal.paper);
    p.border(fly, 16.0, 1.0, pal.border);
    text.draw_bold(
        p,
        &civil.time_label(app.hour12),
        x + 28.0,
        y + 72.0,
        54.0,
        pal.ink,
    );
    text.draw(p, &civil.date_long(), x + 30.0, y + 100.0, 16.0, pal.muted);
    let fmt_r = Rect::new(x + left_w - 118.0, y + 28.0, 92.0, 32.0);
    chrome::button(
        text,
        p,
        fmt_r,
        if app.hour12 { "12-hour" } else { "24-hour" },
        Btn::Normal,
        pal,
        fmt_r.contains(app.hover),
        12.5,
    );
    app.hits.push(fmt_r, "hour12");

    // Month header + navigation.
    let my = y + 138.0;
    let title = format!("{} {}", MONTHS[(app.cal_month - 1) as usize], app.cal_year);
    text.draw_bold(p, &title, x + 28.0, my + 8.0, 19.0, pal.ink);
    for (label, id, dx) in [
        ("<", "cal-prev", -168.0),
        ("Today", "cal-today", -124.0),
        (">", "cal-next", -52.0),
    ] {
        let bw = if id == "cal-today" { 64.0 } else { 36.0 };
        let r = Rect::new(x + left_w + dx, my - 16.0, bw, 32.0);
        chrome::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push(r, id);
    }

    // Weekday header + grid.
    let gx = x + 28.0;
    let gw = left_w - 56.0;
    let cell_w = gw / 7.0;
    let gy = my + 34.0;
    for (i, d) in WEEKDAYS_SHORT.iter().enumerate() {
        text.draw_center(
            p,
            d,
            gx + cell_w * (i as f32 + 0.5),
            gy + 14.0,
            12.5,
            pal.faint,
            true,
        );
    }
    let grid = month_grid(app.cal_year, app.cal_month);
    let cell_h = ((y + h - (gy + 26.0) - 18.0) / 6.0).min(64.0);
    for (i, cell) in grid.iter().enumerate() {
        let col = (i % 7) as f32;
        let row = (i / 7) as f32;
        let r = Rect::new(
            gx + col * cell_w + 3.0,
            gy + 26.0 + row * cell_h + 3.0,
            cell_w - 6.0,
            cell_h - 6.0,
        );
        let is_today = (cell.year, cell.month, cell.day) == (civil.year, civil.month, civil.day);
        let is_selected = (cell.year, cell.month, cell.day) == app.selected_day;
        if is_today {
            chrome::button_surface(p, r, chrome::Btn::Accent, pal, chrome::BtnState::default());
        } else {
            chrome::list_row(p, r, pal, r.contains(app.hover), is_selected);
        }
        let ink = if is_today {
            Color::WHITE
        } else if cell.in_month {
            pal.ink
        } else {
            pal.faint
        };
        text.draw_center(
            p,
            &cell.day.to_string(),
            r.x() + r.width() / 2.0,
            r.y() + r.height() / 2.0 + 6.0,
            16.0,
            ink,
            is_today || is_selected,
        );
        // Demo event dot on the demo "today".
        if app.demo && is_today {
            p.circle(
                Point::new(r.x() + r.width() / 2.0, r.bottom() - 10.0),
                3.0,
                Color::WHITE,
            );
        }
        app.hits
            .push(r, format!("cal:{}-{}-{}", cell.year, cell.month, cell.day));
    }

    // Right: selected day agenda.
    let agenda_h = (h * 0.52).min(340.0);
    let ac = Rect::new(right_x, y, right_w, agenda_h);
    chrome::card(p, ac, pal, glass);
    let (sy, sm, sd) = app.selected_day;
    let sel_wd = crabby_quicksettings::weekday(sy, sm, sd);
    chrome::heading(
        text,
        p,
        &format!(
            "{}, {} {} {}",
            WEEKDAYS[sel_wd as usize],
            MONTHS[(sm - 1) as usize],
            sd,
            sy
        ),
        right_x + 18.0,
        y + 30.0,
        pal,
    );
    let is_today = app.selected_day == (civil.year, civil.month, civil.day);
    let mut ly = y + 66.0;
    if app.demo && is_today {
        let events = [
            ("09:00", "Team standup", "Demo event"),
            (
                "13:30",
                "Design review: quick settings flyout",
                "Demo event",
            ),
            ("17:05", "Now - frozen demo clock", "Demo event"),
            ("19:00", "Evening walk", "Demo event"),
        ];
        for (time, title, note) in events {
            p.fill_rect(Rect::new(right_x + 18.0, ly - 14.0, 4.0, 34.0), CRAB);
            text.draw_bold(p, time, right_x + 34.0, ly, 13.5, pal.ink);
            text.draw_bold(
                p,
                &text.fit(title, 14.0, right_w - 140.0),
                right_x + 92.0,
                ly,
                14.0,
                pal.ink,
            );
            text.draw(p, note, right_x + 92.0, ly + 19.0, 12.0, pal.faint);
            ly += 52.0;
        }
        text.draw(
            p,
            "Demo agenda. Real events arrive with the Crabby Calendar source.",
            right_x + 18.0,
            ly + 6.0,
            12.0,
            pal.muted,
        );
    } else {
        let msg = if app.demo {
            "No demo events on this day. Pick the highlighted today to see the demo agenda."
        } else {
            "No calendar source connected yet, so no events are shown. Crabby Calendar integration will feed this flyout; nothing is invented here."
        };
        for line in text.wrap(msg, 13.5, right_w - 36.0, 4) {
            text.draw(p, &line, right_x + 18.0, ly, 13.5, pal.muted);
            ly += 21.0;
        }
    }

    // Right: clock details.
    let dy = y + agenda_h + 16.0;
    let dc = Rect::new(right_x, dy, right_w, y + h - dy);
    chrome::card(p, dc, pal, glass);
    chrome::heading(text, p, "Clock details", right_x + 18.0, dy + 30.0, pal);
    let offset_label = {
        let sign = if app.offset_min < 0 { "-" } else { "+" };
        let a = app.offset_min.abs();
        format!("UTC{sign}{:02}:{:02} (fixed offset)", a / 60, a % 60)
    };
    let rows = [
        (
            "Local time",
            format!("{}:{:02}:{:02}", civil.hour, civil.minute, civil.second),
        ),
        ("Offset", offset_label),
        ("Weekday", WEEKDAYS[civil.weekday as usize].to_string()),
        (
            "Day of month",
            format!(
                "{} of {}",
                civil.day,
                crabby_quicksettings::days_in_month(civil.year, civil.month)
            ),
        ),
        (
            "Source",
            if app.demo {
                "Frozen demo clock".into()
            } else {
                "System clock".into()
            },
        ),
    ];
    let mut ly = dy + 64.0;
    for (k, v) in rows {
        text.draw(p, k, right_x + 18.0, ly, 13.0, pal.faint);
        text.draw(p, &v, right_x + 150.0, ly, 13.5, pal.ink);
        ly += 28.0;
    }
    let note = "No timezone database: the flyout uses one fixed UTC offset (env CRABBY_TZ_OFFSET_SECS or the system date), so DST transitions are not modelled. Alarms and timers live in Crabby Clock.";
    for line in text.wrap(note, 12.5, right_w - 36.0, 4) {
        text.draw(p, &line, right_x + 18.0, ly + 8.0, 12.5, pal.muted);
        ly += 18.0;
    }
}

/// Opaque plan-confirm dialog (never translucent, any theme).
fn draw_plan_modal(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let plan = app.pending.clone().expect("modal only with pending plan");
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let mw = 600.0f32.min(w - 48.0);
    let mh = 344.0;
    let r = Rect::new((w - mw) / 2.0, (h - mh) / 2.0, mw, mh);
    p.shadow(
        r,
        16.0,
        Point::new(0.0, 6.0),
        16.0,
        Color::BLACK.with_alpha(90),
    );
    p.rounded_rect(r, 16.0, chrome::hex(0xfffdf6));
    p.border(r, 16.0, 1.6, CRAB);
    p.fill_rect(Rect::new(r.x(), r.y(), mw, 6.0), CRAB);
    chrome::crab_mark(p, Point::new(r.x() + 38.0, r.y() + 44.0), 14.0, CRAB);
    text.draw_bold(
        p,
        &plan.title,
        r.x() + 70.0,
        r.y() + 40.0,
        19.0,
        chrome::hex(0x1c2b3a),
    );
    text.draw(
        p,
        &plan.summary,
        r.x() + 70.0,
        r.y() + 62.0,
        13.5,
        chrome::hex(0x5d6b7a),
    );
    let mut ly = r.y() + 96.0;
    text.draw_bold(p, "Plan", r.x() + 28.0, ly, 13.5, chrome::hex(0x1c2b3a));
    ly += 24.0;
    for step in &plan.steps {
        for (j, line) in text.wrap(step, 13.0, mw - 84.0, 2).iter().enumerate() {
            if j == 0 {
                p.circle(Point::new(r.x() + 36.0, ly - 4.0), 3.5, CRAB);
            }
            text.draw(p, line, r.x() + 50.0, ly, 13.0, chrome::hex(0x1c2b3a));
            ly += 20.0;
        }
    }
    ly += 8.0;
    text.draw_bold(
        p,
        "Command the backend will run (unprivileged, no sudo)",
        r.x() + 28.0,
        ly,
        12.5,
        chrome::hex(0x5d6b7a),
    );
    ly += 10.0;
    let chip = Rect::new(r.x() + 28.0, ly, mw - 56.0, 36.0);
    p.rounded_rect(chip, 8.0, chrome::hex(0x10243e));
    text.draw(
        p,
        &text.fit(&plan.command, 13.5, mw - 84.0),
        chip.x() + 14.0,
        chip.y() + 23.0,
        13.5,
        Color::WHITE,
    );
    ly += 58.0;
    let note = if app.demo {
        format!(
            "Demo dry run: confirming updates the demo model only; hardware is not touched. {}",
            plan.reversible
        )
    } else {
        format!(
            "Confirming runs this through the real backend (fallback tools if needed) and verifies by read-back; the model updates only on success. {}",
            plan.reversible
        )
    };
    for line in text.wrap(&note, 12.5, mw - 56.0, 2) {
        text.draw(p, &line, r.x() + 28.0, ly, 12.5, chrome::hex(0xb26a00));
        ly += 18.0;
    }
    let cancel = Rect::new(r.right() - 28.0 - 250.0, r.bottom() - 62.0, 118.0, 40.0);
    let confirm = Rect::new(r.right() - 28.0 - 124.0, r.bottom() - 62.0, 124.0, 40.0);
    // Buttons drawn with a light palette so the opaque dialog
    // reads identically in Light, Dark and Glass.
    let light = chrome::palette(ThemeKind::Light);
    let _ = pal;
    chrome::button(
        text,
        p,
        cancel,
        "Cancel",
        Btn::Normal,
        &light,
        cancel.contains(app.hover),
        14.0,
    );
    chrome::button(
        text,
        p,
        confirm,
        "Confirm",
        Btn::Accent,
        &light,
        confirm.contains(app.hover),
        14.0,
    );
    app.hits.push(cancel, "plan-cancel");
    app.hits.push(confirm, "plan-confirm");
}

/// Screenshot / start-view dispatch (issue #13): drive the
/// demo app into a named state through the same fields and
/// actions the window uses, so a render cannot show a state
/// the app cannot reach. Returns false for unknown names and
/// leaves the app untouched; callers decide whether that is
/// a CLI error. `confirm` goes through `request`, so the
/// pending plan is the real plan + confirm modal (airplane
/// mode not yet applied), not a hand-built dialog.
fn apply_render_state(app: &mut App, state: &str) -> bool {
    match state {
        "quick" => app.tab = 0,
        "tray" => app.tab = 1,
        "calendar" => app.tab = 2,
        "confirm" => {
            app.tab = 0;
            app.request(Change::Toggle(Toggle::Airplane, true));
        }
        "overflow" => {
            app.tab = 1;
            app.overflow_open = true;
        }
        _ => return false,
    }
    true
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    demo: bool,
    help: bool,
    view: Option<String>,
    store: Option<String>,
}

fn parse_args(args: Vec<String>) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        view: None,
        store: None,
    };
    let mut count = 0usize;
    let mut it = args.into_iter().peekable();
    // Strict (login/lock pattern): boolean flags take no inline
    // value; value flags refuse repeats, empty values, and
    // flag-shaped values.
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
    while let Some(arg) = it.next() {
        count += 1;
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |it: &mut std::iter::Peekable<std::vec::IntoIter<String>>,
                     name: &str|
         -> Result<String, String> {
            let v = match &inline {
                Some(v) => v.clone(),
                None => match it.peek() {
                    Some(n) if !n.starts_with('-') || n.as_str() == "-" => it.next().unwrap(),
                    _ => return Err(format!("{name} needs a value")),
                },
            };
            if v.is_empty() {
                return Err(format!("{name} needs a non-empty value"));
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
                dup(a.demo, "--demo")?;
                a.demo = true;
            }
            "--theme" => {
                dup(a.theme.is_some(), "--theme")?;
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => {
                dup(a.render.is_some(), "--render")?;
                a.render = Some(value(&mut it, "--render")?);
            }
            "--view" => {
                dup(a.view.is_some(), "--view")?;
                a.view = Some(value(&mut it, "--view")?);
            }
            "--store" => {
                dup(a.store.is_some(), "--store")?;
                a.store = Some(value(&mut it, "--store")?);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.help && count > 1 {
        return Err("--help cannot be combined with other arguments".into());
    }
    Ok(a)
}

/// Refuse a render destination written through a symlink
/// (login/lock pattern; macOS canonical links exempt).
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

/// Collect argv as UTF-8 strings; non-UTF8 is a usage error,
/// never the `std::env::args()` panic.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

const HELP: &str = "\
Crabby Quick Settings + System Tray

Usage: crabby-quicksettings [--theme light|dark|glass] [--demo]
                            [--view quick|tray|calendar|confirm|overflow]
                            [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_QS_THEME works too)
  --demo           Seeded demo toggles, battery, tray and clock (labelled)
  --view <name>    Start on a tab/state: quick, tray, calendar,
                   confirm (plan dialog), overflow (tray flyout)
  --store <path>   Persist toggles/sliders/profile/tray pins
                   to this file (loaded at start, saved after
                   each change; env CRABBY_QS_STORE too;
                   default: Crabby config directory; ignored
                   in demo)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_QS_RENDER too;
                   CRABBY_QS_RENDER_STATE picks the same
                   quick|tray|calendar|confirm|overflow state
                   as --view for screenshot renders)
  --help           This text

Honest limits: readouts are real /proc + /sys values where the
hardware exposes them and labelled unavailable where it does not
(volume; battery/backlight/Bluetooth in most VMs). System
mutations are plan + confirm into the real backend executor:
allowlisted unprivileged argv with fallbacks and read-back
verification, the model updates only on success, sudo is
never used (demo mode dry-runs). The tray is live SNI
StatusNotifierItem registry model; the D-Bus watcher/host
transport is crabby-shell integration.
";

fn main() {
    platform::enable_dpi_awareness();
    let argv = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-quicksettings: {e}");
            std::process::exit(2);
        }
    };
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-quicksettings: {e}");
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
            std::env::var("CRABBY_QS_THEME")
                .ok()
                .and_then(|v| chrome::theme_from_str(&v))
        })
        .unwrap_or(ThemeKind::Light);
    let render = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_QS_RENDER").ok());
    let demo = args.demo || render.is_some();
    let mut app = App::new(kind, demo);
    // Persistence: restore saved toggles/sliders/profile in live
    // mode. Battery stays the live probe readout (never restored
    // from disk), and demo/render state is never persisted.
    let store_path: Option<PathBuf> = args
        .store
        .clone()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("CRABBY_QS_STORE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .map(PathBuf::from)
        .or_else(default_store_path);
    if !demo {
        if let Some(path) = &store_path {
            match load_state_with_tray_pins(path) {
                Ok((saved, repairs, tray_pins)) => {
                    let battery = app.state.battery.take();
                    app.state = saved;
                    app.state.battery = battery;
                    // Persisted tray pins are exact: items not in
                    // the file are unpinned (so unpinning all
                    // survives a restart).
                    let items: Vec<(String, String)> = app
                        .tray
                        .ordered()
                        .iter()
                        .map(|i| (i.service.clone(), i.path.clone()))
                        .collect();
                    for (service, item_path) in items {
                        let pinned = tray_pins
                            .iter()
                            .any(|(s, p)| s == &service && p == &item_path);
                        app.tray.set_pinned(&service, &item_path, pinned);
                    }
                    if repairs.is_empty() {
                        app.status =
                            format!("Restored saved quick settings from {}.", path.display());
                    } else {
                        app.status = format!(
                            "Restored saved settings with repairs: {}",
                            repairs.join("; ")
                        );
                    }
                }
                Err(e) => {
                    app.status = format!(
                        "No saved quick settings loaded ({e}); starting from live readouts."
                    );
                }
            }
        }
    }
    // Restored state may be stale against current hardware:
    // reconcile once before first paint (live mode only).
    app.reconcile_tick(true);
    if let Some(view) = args.view.as_deref() {
        if !apply_render_state(&mut app, view) {
            eprintln!("crabby-quicksettings: unknown view {view:?} (quick|tray|calendar|confirm|overflow)");
            std::process::exit(2);
        }
    }
    // Screenshot renders may pick the state by env instead of
    // --view (same dispatch, so gallery shots stay reachable
    // states). Unknown names are an error, not a silent
    // canonical shot filed under the wrong name.
    if render.is_some() && args.view.is_none() {
        if let Ok(state) = std::env::var("CRABBY_QS_RENDER_STATE") {
            if !apply_render_state(&mut app, &state) {
                eprintln!("crabby-quicksettings: unknown render state {state:?} (quick|tray|calendar|confirm|overflow)");
                std::process::exit(2);
            }
        }
    }
    let text = Text::load();

    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-quicksettings: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Quick Settings".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-quicksettings: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    let persist = |app: &App| {
        if !demo {
            if let Some(path) = &store_path {
                let pins: Vec<(String, String)> = app
                    .tray
                    .ordered()
                    .iter()
                    .filter(|i| i.pinned)
                    .map(|i| (i.service.clone(), i.path.clone()))
                    .collect();
                if let Err(e) = save_state_with_tray_pins(&app.state, &pins, path) {
                    eprintln!("crabby-quicksettings: could not save settings: {e}");
                }
            }
        }
    };
    loop {
        match window.next_event(Duration::from_millis(250)) {
            Some(Event::Close) => {
                persist(&app);
                break;
            }
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                app.drag_to(app.hover);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                persist(&app);
                dirty = true;
            }
            Some(Event::MouseUp {
                button: MouseButton::Left,
                ..
            }) => {
                app.end_drag();
                persist(&app);
                dirty = true;
            }
            Some(Event::Key {
                key, pressed: true, ..
            }) => {
                match key {
                    PKey::Escape => {
                        if app.pending.is_some() {
                            app.activate("plan-cancel");
                        } else {
                            app.overflow_open = false;
                        }
                    }
                    PKey::Enter if app.pending.is_some() => app.activate("plan-confirm"),
                    PKey::Tab => app.tab = (app.tab + 1) % TABS.len(),
                    PKey::Char('u') | PKey::Char('U') => app.undo(),
                    PKey::Char('1') => app.tab = 0,
                    PKey::Char('2') => app.tab = 1,
                    PKey::Char('3') => app.tab = 2,
                    _ => {}
                }
                dirty = true;
            }
            _ => {}
        }
        // Calendar clock ticks once a second in live mode.
        if app.tab == 2 && !app.demo {
            dirty = true;
        }
        if app.tray_tick() {
            dirty = true;
        }
        // Hardware drift reconcile every 30s in live mode.
        if app.reconcile_tick(false) {
            persist(&app);
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo() -> App {
        App::new(ThemeKind::Light, true)
    }

    #[test]
    fn render_states_drive_real_demo_fields() {
        let mut app = demo();
        assert!(apply_render_state(&mut app, "quick"));
        assert_eq!(app.tab, 0);
        assert!(app.pending.is_none());

        let mut app = demo();
        assert!(apply_render_state(&mut app, "tray"));
        assert_eq!(app.tab, 1);
        assert!(!app.overflow_open);
        // A real demo tray item is selected for the detail pane.
        let selected = app.selected_tray.clone().expect("tray selection");
        assert!(app.tray.ordered().iter().any(|i| i.key() == selected));

        let mut app = demo();
        assert!(apply_render_state(&mut app, "calendar"));
        assert_eq!(app.tab, 2);
        // Frozen demo clock: Tue 2026-12-15 at UTC-5.
        assert_eq!((app.cal_year, app.cal_month), (2026, 12));
        assert_eq!(app.selected_day, (2026, 12, 15));

        let mut app = demo();
        assert!(apply_render_state(&mut app, "overflow"));
        assert_eq!(app.tab, 1);
        assert!(app.overflow_open);
    }

    #[test]
    fn confirm_render_state_is_a_real_pending_plan() {
        let mut app = demo();
        assert!(apply_render_state(&mut app, "confirm"));
        assert_eq!(app.tab, 0);
        // The plan is pending, not applied: airplane still off,
        // Wi-Fi/Bluetooth still on, exact command shown.
        assert!(!app.state.airplane);
        assert!(app.state.wifi && app.state.bluetooth);
        let plan = app.pending.as_ref().expect("pending plan");
        assert_eq!(plan.change, Change::Toggle(Toggle::Airplane, true));
        assert!(plan.title.contains("Airplane"), "{}", plan.title);
        assert_eq!(plan.command, "rfkill block all");
        assert!(app.status.contains("Review the plan"), "{}", app.status);
    }

    #[test]
    fn unknown_render_state_is_inert() {
        let mut app = demo();
        assert!(!apply_render_state(&mut app, "no-such-state"));
        assert_eq!(app.tab, 0);
        assert!(app.pending.is_none());
        assert!(!app.overflow_open);
    }

    #[test]
    fn strict_args_and_utf8_and_render_guard() {
        let p = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()).collect());
        assert!(p(&["--demo", "--store", "x.txt"]).is_ok());
        for bad in [
            vec!["--demo", "--demo"],
            vec!["--demo=x"],
            vec!["--store", "a", "--store", "b"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--help", "--demo"],
            vec!["--bogus"],
        ] {
            assert!(p(&bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert!(utf8_args([std::ffi::OsString::from_vec(vec![0xff])].into_iter()).is_err());
            let base =
                std::env::temp_dir().join(format!("crabby-qs-render-guard-{}", std::process::id()));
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
            assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"x").is_ok());
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}
