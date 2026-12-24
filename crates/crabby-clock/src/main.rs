//! Crabby Clock — world clock, stopwatch, timers, alarms and focus on
//! the Crabby UI engine (own platform/render/text/theme crates,
//! no frameworks, no new dependencies, no emojis: icons are
//! drawn vector shapes).
//!
//!   crabby-clock [--theme light|dark|glass] [--demo]
//!                [--store PATH] [--offset-min N] [--now UNIX]
//!   crabby-clock --render out.png   (headless screenshot)
//! Env equivalents: CRABBY_CLOCK_THEME / _RENDER / _STORE.
//!
//! World-clock DST uses current rule families (US/EU/AU/NZ/Egypt),
//! not a full timezone database. Honest limit, labelled in the
//! window: alarms ring only while Crabby Clock is running.
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme switcher, tab strip, then the active
//! tab's controls) with a visible focus ring; arrow keys move
//! within the tab strip and between controls; Enter or Space
//! activates the focused control. Controls register accessible
//! names/roles/states via `push_semantic`, so the same registry
//! serves pointer, keyboard and the semantics tree, which is
//! published to the AT-SPI bridge on Unix (issue #9: Orca
//! screen-reader pass) so AT can browse roles and invoke
//! actions. Not yet verified with a real screen reader.

use crabby_suite_ui::chrome;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrome::{Btn, Hits, Pal, Text, CRAB};
use crabby_clock::dst::{business_overlap, cities_by_offset, next_transitions};
use crabby_clock::model::{
    alarm_collisions, parse_duration, pinned_first, search_cities, upcoming_alarms, Alarm,
    CountdownTimer, FocusPhase, FocusSession, Stopwatch, TimerState, TIMER_PRESETS, WORLD_CITIES,
};
use crabby_clock::strings::Locale;
use crabby_clock::time::{
    civil_from_unix, discover_offset_min, format_duration_ms, format_offset, format_relative_secs,
    format_remaining, format_time, OffsetSource,
};
use crabby_clock::{
    backup_path, daylight_summary, deserialize_store_at, effective_offset, encode_png_argb,
    format_sun_minute, load_store, load_store_at, missed_alarms, relative_day_label,
    save_store_full, serialize_store_full, sun_times, ClockPrefs, DayPart, Store, SunTimes,
};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

const TABS: [&str; 5] = ["Clock", "Stopwatch", "Timer", "Alarms", "Focus"];
const DEMO_NOW_UNIX: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5
/// GUI caps matching the agent facade (200 alarms/timers), so
/// held keys / AT activation cannot grow the lists (and every
/// persist/draw/tick pass over them) without bound. Laps are
/// capped well below the store sanity cap for the same reason.
const MAX_GUI_ALARMS: usize = 200;
const MAX_GUI_TIMERS: usize = 200;
const MAX_GUI_LAPS: usize = 1_000;
const MAX_LABEL_CHARS: usize = 48;
const MAX_QUERY_CHARS: usize = 32;
/// Timer duration ceiling matching the agent facade (7 days);
/// repeated "+1 min" extends refuse past it instead of
/// overflowing the model's end/duration arithmetic.
const MAX_TIMER_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Characters that must never reach a label, status line or
/// accessible name: C0/C1/DEL controls, bidi overrides and
/// isolates, zero-width/directional marks, BOM, soft hyphen.
/// Store labels are user/hostile input, not trusted text.
fn is_spoof_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// Display form of a stored label: spoof characters stripped,
/// whitespace collapsed, capped at 64 chars with an ellipsis,
/// empty falls back. Used for every status/banner/card/a11y
/// rendering of alarm and timer labels in this module.
fn sanitize_display(text: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in text.chars() {
        if is_spoof_char(c) {
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(c);
        last_space = false;
    }
    let out = out.trim_end().to_string();
    if out.is_empty() {
        return fallback.to_string();
    }
    if out.chars().count() > 64 {
        let mut capped: String = out.chars().take(63).collect();
        capped.push('\u{2026}');
        capped
    } else {
        out
    }
}

/// Input form for typed/AT text fields: spoof characters
/// stripped, capped by chars (not bytes, so multibyte text
/// gets the same budget on every input path).
fn sanitize_input(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !is_spoof_char(*c))
        .take(max_chars)
        .collect()
}

/// Honest truncation note for list panels that cannot scroll:
/// items past the visible area are named, not silently hidden.
fn hidden_note(shown: usize, total: usize, kind: &str) -> Option<String> {
    (total > shown).then(|| {
        format!("Showing {shown} of {total} {kind}; the rest still run but are not shown.")
    })
}

/// Time source: real wall clock, or frozen for demo/render QA.
struct TimeSource {
    base_unix_ms: i64,
    start: Instant,
    frozen: bool,
}

impl TimeSource {
    fn real() -> Self {
        Self {
            base_unix_ms: crabby_clock::now_unix_ms(),
            start: Instant::now(),
            frozen: false,
        }
    }
    fn frozen(unix_secs: i64) -> Self {
        Self {
            base_unix_ms: unix_secs.saturating_mul(1000),
            start: Instant::now(),
            frozen: true,
        }
    }
    fn now_ms(&self) -> i64 {
        if self.frozen {
            self.base_unix_ms
        } else {
            self.base_unix_ms + self.start.elapsed().as_millis() as i64
        }
    }
    fn now_unix(&self) -> i64 {
        self.now_ms() / 1000
    }
}

struct App {
    kind: ThemeKind,
    tab: usize,
    hover: Point,
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix; see issue #9).
    a11y_shared: ui::A11yShared,
    status: String,
    demo: bool,
    time: TimeSource,
    offset_min: i32,
    offset_source: OffsetSource,
    hour12: bool,
    /// UI locale (chrome strings + long date). Chosen by
    /// --locale / CRABBY_CLOCK_LOCALE / CRABBY_LOCALE /
    /// persisted pref / LC_ALL / LANG.
    locale: Locale,
    /// Locale from the persisted prefs, if one was chosen;
    /// feeds Locale::resolve at startup.
    locale_persisted: Option<Locale>,
    /// Whether hour12 came from a persisted prefs record.
    /// When false, hour12 defaults from the resolved locale;
    /// when true, --lang/env locale changes must not clobber
    /// the user's hour-format choice.
    hour12_persisted: bool,
    /// Selected world-clock city (index into WORLD_CITIES).
    selected_city: usize,
    /// World list sorted west-to-east by effective offset.
    sort_by_offset: bool,
    /// Pinned world cities by name, in pin order; shown first.
    pinned_cities: Vec<String>,
    stopwatch: Stopwatch,
    timers: Vec<CountdownTimer>,
    alarms: Vec<Alarm>,
    focus: FocusSession,
    focus_finished: Option<FocusPhase>,
    next_id: u64,
    store_path: Option<PathBuf>,
    /// The store file exists but neither it nor its last-good
    /// backup could be read. Starting empty must not silently
    /// overwrite it on the next save, so persistence is held
    /// (and labelled) until the user moves/fixes it and
    /// restarts.
    store_unreadable: bool,
    last_tick_unix: i64,
    ringing: Option<u64>,
    /// Alarms that came due while another was ringing (or
    /// were missed while closed beyond the first): promoted
    /// one at a time on snooze/dismiss instead of being lost.
    ringing_queue: Vec<u64>,
    finished_timer: Option<u64>,
    // Alarm editor
    edit_id: Option<u64>,
    edit_hour: u32,
    edit_minute: u32,
    edit_label: String,
    edit_days: [bool; 7],
    focus_label: bool,
    /// World-clock city search (name/country substring).
    city_query: String,
    city_search_focus: bool,
    /// World-clock list page (the 88-city catalogue does not
    /// fit one screen; Prev/Next page through it).
    city_page: usize,
    // Custom timer
    custom_minutes: i64,
    /// Typed custom-timer duration (`1h30m`, `1:30`, `90s`);
    /// empty = use the stepper minutes.
    custom_duration: String,
    custom_duration_focus: bool,
    /// Typed custom-timer label; empty = auto label.
    custom_label: String,
    custom_label_focus: bool,
    /// Repeat cycles for the next custom timer (1 = once).
    custom_cycles: u32,
    /// Analog seconds hand visibility (persisted pref).
    show_seconds: bool,
}

/// Repair duplicate/zero/u64::MAX ids across alarms+timers
/// (shared allocation space). Returns (repaired, dropped):
/// fresh ids are assigned above the current maximum; when no
/// fresh id remains the excess records are dropped rather
/// than aliasing an existing alarm/timer.
fn repair_ids(alarms: &mut Vec<Alarm>, timers: &mut Vec<CountdownTimer>) -> (usize, usize) {
    let mut seen = std::collections::HashSet::new();
    let mut fresh = alarms
        .iter()
        .map(|a| a.id)
        .chain(timers.iter().map(|t| t.id))
        .filter(|id| *id != 0 && *id != u64::MAX)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let (mut repaired, mut dropped) = (0usize, 0usize);
    let mut fix = |id: &mut u64, seen: &mut std::collections::HashSet<u64>| -> bool {
        if *id != 0 && *id != u64::MAX && seen.insert(*id) {
            return true;
        }
        while fresh != u64::MAX && seen.contains(&fresh) {
            fresh += 1;
        }
        if fresh == u64::MAX {
            dropped += 1;
            return false;
        }
        *id = fresh;
        seen.insert(fresh);
        fresh = fresh.saturating_add(1);
        repaired += 1;
        true
    };
    alarms.retain_mut(|a| fix(&mut a.id, &mut seen));
    timers.retain_mut(|t| fix(&mut t.id, &mut seen));
    (repaired, dropped)
}

impl App {
    /// Local day number (days since epoch in the app offset),
    /// for focus daily totals rolling at local midnight.
    fn local_day(&self) -> i64 {
        (self.time.now_unix() + self.offset_min as i64 * 60).div_euclid(86_400)
    }

    fn strings(&self) -> &'static crabby_clock::strings::Strings {
        self.locale.strings()
    }

    fn new(
        kind: ThemeKind,
        demo: bool,
        offset_min: i32,
        offset_source: OffsetSource,
        store_path: Option<PathBuf>,
        frozen_now: Option<i64>,
    ) -> Self {
        let time = match frozen_now {
            Some(t) => TimeSource::frozen(t),
            None if demo => TimeSource::frozen(DEMO_NOW_UNIX),
            None => TimeSource::real(),
        };
        let now_ms = time.now_ms();
        let mut app = Self {
            kind,
            tab: 0,
            hover: Point::new(-10.0, -10.0),
            hits: Hits::default(),
            a11y: SuiteA11y::load(),
            a11y_shared: ui::A11yShared::new(),
            status: String::new(),
            demo,
            time,
            offset_min,
            offset_source,
            hour12: true,
            locale: Locale::En,
            locale_persisted: None,
            hour12_persisted: false,
            selected_city: WORLD_CITIES
                .iter()
                .position(|c| c.name == "London")
                .unwrap_or(0),
            sort_by_offset: false,
            pinned_cities: Vec::new(),
            stopwatch: Stopwatch::new(),
            timers: Vec::new(),
            alarms: Vec::new(),
            focus: FocusSession::default(),
            focus_finished: None,
            next_id: 1,
            store_path,
            store_unreadable: false,
            last_tick_unix: 0,
            ringing: None,
            ringing_queue: Vec::new(),
            finished_timer: None,
            edit_id: None,
            edit_hour: 7,
            edit_minute: 30,
            edit_label: "Alarm".into(),
            edit_days: [false, true, true, true, true, true, false],
            focus_label: false,
            city_query: String::new(),
            city_search_focus: false,
            city_page: 0,
            custom_minutes: 5,
            custom_duration: String::new(),
            custom_duration_focus: false,
            custom_label: String::new(),
            custom_label_focus: false,
            custom_cycles: 1,
            show_seconds: true,
        };
        app.last_tick_unix = app.time.now_unix();
        if demo {
            app.seed_demo(now_ms);
            app.status = "Demo data: frozen clock, seeded stopwatch, timers and alarms.".into();
        } else if let Some(path) = &app.store_path {
            match load_store_at(path, now_ms, app.offset_min) {
                Ok(mut store) => {
                    // Hostile/legacy stores can carry duplicate,
                    // zero or u64::MAX ids: actions find by id,
                    // so duplicates would alias two alarms, and
                    // max+1 would overflow. Repair in place and
                    // say so; unrepairable excess is dropped.
                    let (repaired, dropped_ids) = repair_ids(&mut store.alarms, &mut store.timers);
                    app.next_id = store
                        .alarms
                        .iter()
                        .map(|a| a.id)
                        .chain(store.timers.iter().map(|t| t.id))
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    let missed = missed_alarms(
                        &store.alarms,
                        store.last_seen_unix,
                        app.time.now_unix(),
                        app.offset_min,
                    );
                    let missed_note = if missed.is_empty() {
                        None
                    } else {
                        let first = missed[0];
                        app.ringing = Some(first.id);
                        app.ringing_queue = missed[1..].iter().map(|a| a.id).collect();
                        Some(if missed.len() == 1 {
                            format!(
                                "Missed alarm while Crabby Clock was closed: {} ({}).",
                                sanitize_display(&first.label, "Alarm"),
                                first.time_label()
                            )
                        } else {
                            format!(
                                "Missed {} alarms while closed, first: {} ({}).",
                                missed.len(),
                                sanitize_display(&first.label, "Alarm"),
                                first.time_label()
                            )
                        })
                    };
                    app.alarms = store.alarms;
                    app.timers = store.timers;
                    // A focus phase that ended while closed raises
                    // the same finished banner as one ending live;
                    // a resumed/paused phase is named in the status
                    // so the restore is never silent.
                    let focus_note = match store.focus_finished_while_closed {
                        Some(finished) => {
                            app.focus_finished = Some(finished);
                            Some(format!(
                                "{} finished while Crabby Clock was closed; {} is ready when you are.",
                                finished.label(),
                                store
                                    .focus
                                    .as_ref()
                                    .map(|f| f.phase.label())
                                    .unwrap_or("The next phase")
                            ))
                        }
                        None => store.focus.as_ref().and_then(|f| match f.state {
                            TimerState::Running => Some(format!(
                                "Focus resumed after restart: {} running, {} left.",
                                f.phase.label(),
                                format_duration_ms(f.remaining_ms(now_ms), false)
                            )),
                            TimerState::Paused => Some(format!(
                                "Focus restored paused: {} with {} left.",
                                f.phase.label(),
                                format_duration_ms(f.remaining_ms(now_ms), false)
                            )),
                            _ => None,
                        }),
                    };
                    if let Some(focus) = store.focus {
                        app.focus = focus;
                    }
                    app.hour12 = store.prefs.hour12;
                    app.hour12_persisted = store.prefs_present;
                    app.locale_persisted = Locale::parse(&store.prefs.locale);
                    app.sort_by_offset = store.prefs.sort_by_offset;
                    app.show_seconds = store.prefs.show_seconds;
                    if let Some(locale) = Locale::parse(&store.prefs.locale) {
                        app.locale = locale;
                    }
                    app.custom_minutes = store.prefs.custom_minutes.clamp(1, 24 * 60);
                    if let Some(name) = &store.prefs.selected_city {
                        if let Some(i) = WORLD_CITIES.iter().position(|c| c.name == name) {
                            app.selected_city = i;
                        }
                    }
                    // Unknown/duplicate pins from a hostile store
                    // would sit in the list forever, unremovable
                    // from the GUI: keep only known cities, once.
                    let mut seen_pins = std::collections::HashSet::new();
                    app.pinned_cities = store
                        .pinned_cities
                        .into_iter()
                        .filter(|name| {
                            WORLD_CITIES.iter().any(|c| c.name == name)
                                && seen_pins.insert(name.clone())
                        })
                        .collect();
                    if let Some(stopwatch) = store.stopwatch {
                        app.stopwatch = stopwatch;
                    }
                    // Recovery is never silent: a corrupt
                    // primary supplied nothing, the last-good
                    // backup supplied everything, and the next
                    // save rewrites both files.
                    let recovered_note = store.recovered_from_backup.then(|| {
                        format!(
                            "Store was unreadable; recovered from last-good backup {}. Next save rewrites both.",
                            backup_path(path).display()
                        )
                    });
                    let repair_note = (repaired > 0 || dropped_ids > 0).then(|| {
                        format!(
                            "Store had {repaired} duplicate/invalid alarm/timer ids repaired{}; next save rewrites them.",
                            if dropped_ids > 0 {
                                format!(", {dropped_ids} dropped (id space exhausted)")
                            } else {
                                String::new()
                            }
                        )
                    });
                    let notes: Vec<String> = [recovered_note, repair_note, missed_note, focus_note]
                        .into_iter()
                        .flatten()
                        .collect();
                    app.status = if notes.is_empty() {
                        format!(
                            "Alarms, timers, focus, stopwatch, pins and preferences loaded from {}.",
                            path.display()
                        )
                    } else {
                        notes.join(" ")
                    };
                }
                Err(e) => {
                    if path.exists() || backup_path(path).exists() {
                        // A store is there but neither copy
                        // parses. Do not call that "no store
                        // yet" and do not overwrite it: hold
                        // persistence until it is moved/fixed.
                        app.store_unreadable = true;
                        app.status = format!(
                            "Store at {} could not be read ({e}); starting empty and not overwriting it. Move it aside or fix it, then restart to save again.",
                            path.display()
                        );
                    } else {
                        app.status =
                            "No store yet; alarms, timers, focus, stopwatch, pins and preferences will be saved."
                                .into();
                    }
                }
            }
        } else {
            app.status =
                "Alarms ring while Crabby Clock runs. Start with --store PATH to persist alarms, timers, focus, stopwatch, pins and preferences."
                    .into();
        }
        app
    }

    fn seed_demo(&mut self, now_ms: i64) {
        // Stopwatch running with three laps.
        let start = now_ms - 92_340;
        self.stopwatch.start(start);
        self.stopwatch.lap(start + 28_120);
        self.stopwatch.lap(start + 57_890);
        self.stopwatch.lap(start + 86_450);
        // Timers: one running, one paused, one idle.
        let mut focus = CountdownTimer::new(1, "25 min focus", 1_500_000);
        focus.start(now_ms - 378_000); // 18:42 remaining
        let mut tea = CountdownTimer::new(2, "Tea", 180_000);
        tea.start(now_ms - 60_000);
        tea.pause(now_ms - 15_000);
        let pasta = CountdownTimer::new(3, "Pasta", 600_000);
        let mut intervals = CountdownTimer::new(8, "Intervals", 60_000);
        intervals.set_cycles_total(4);
        intervals.start(now_ms - 20_000);
        intervals.cycles_done = 1; // second cycle running
        self.timers = vec![focus, tea, pasta, intervals];
        // Alarms.
        let mut wake = Alarm::new(4, "Wake up", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let mut gym = Alarm::new(5, "Gym", 18, 15);
        gym.days = [false, true, false, true, false, true, false];
        let mut meds = Alarm::new(6, "Take medication", 21, 0);
        meds.days = [true; 7];
        let mut flight = Alarm::new(7, "Leave for airport", 5, 45);
        flight.enabled = false;
        self.alarms = vec![wake, gym, meds, flight];
        self.next_id = 9;
        // Focus: two sessions done, third running with 17:32 left.
        self.focus.completed_total = 2;
        self.focus.completed_in_set = 2;
        self.focus.focused_ms_total = 50 * 60_000;
        self.focus.completed_today = 2;
        self.focus.focused_ms_today = 50 * 60_000;
        self.focus.today_stamp = self.local_day();
        self.focus
            .start(now_ms - (25 * 60_000 - (17 * 60_000 + 32_000)));
    }

    /// Next unused alarm/timer id, skipping ids already in
    /// use; None when the u64 space is exhausted (a store
    /// containing u64::MAX must not overflow the counter).
    fn alloc_id(&mut self) -> Option<u64> {
        let mut candidate = self.next_id.max(1);
        loop {
            let used = self.alarms.iter().any(|a| a.id == candidate)
                || self.timers.iter().any(|t| t.id == candidate);
            if !used {
                self.next_id = candidate.saturating_add(1);
                return Some(candidate);
            }
            candidate = candidate.checked_add(1)?;
        }
    }

    /// Promote the next queued ringing alarm, skipping ones
    /// deleted or disabled while they waited. Returns its
    /// display label when one starts ringing.
    fn promote_ringing(&mut self) -> Option<String> {
        while let Some(id) = self.ringing_queue.first().copied() {
            self.ringing_queue.remove(0);
            if let Some(a) = self.alarms.iter().find(|a| a.id == id && a.enabled) {
                self.ringing = Some(id);
                return Some(sanitize_display(&a.label, "Alarm"));
            }
        }
        None
    }

    /// Cities matching the search query, in display order.
    fn visible_cities(&self) -> Vec<(usize, &'static crabby_clock::model::WorldCity)> {
        let now = self.time.now_unix();
        let matched: Vec<&'static crabby_clock::model::WorldCity> = search_cities(&self.city_query);
        let ordered: Vec<&'static crabby_clock::model::WorldCity> = if self.sort_by_offset {
            cities_by_offset(&matched, now)
        } else {
            matched
        };
        let ordered = pinned_first(ordered, &self.pinned_cities);
        ordered
            .into_iter()
            .map(|c| {
                (
                    WORLD_CITIES
                        .iter()
                        .position(|x| x.name == c.name)
                        .unwrap_or(0),
                    c,
                )
            })
            .collect()
    }

    /// Next alarm occurrences merged across alarms, soonest
    /// first; a repeating alarm appears once per occurrence,
    /// so the next-up panel is a schedule preview rather than
    /// one row per alarm.
    fn upcoming_alarms(&self) -> Vec<(i64, String)> {
        let now = self.time.now_unix();
        upcoming_alarms(&self.alarms, now, self.offset_min, 6)
            .into_iter()
            .map(|(id, t)| {
                let label = self
                    .alarms
                    .iter()
                    .find(|a| a.id == id)
                    .map(|a| sanitize_display(&a.label, "Alarm"))
                    .unwrap_or_else(|| "Alarm".into());
                (t, label)
            })
            .collect()
    }

    fn snooze_ringing(&mut self, minutes: i64) {
        let now_unix = self.time.now_unix();
        if let Some(rid) = self.ringing.take() {
            match self.alarms.iter_mut().find(|a| a.id == rid) {
                Some(a) => {
                    a.snooze(now_unix, minutes);
                    // The model refuses a disabled/invalid
                    // alarm; claiming the snooze anyway was
                    // a false-ready status (proof 22).
                    self.status = if a.snooze_until_unix.is_some() {
                        format!(
                            "Snoozed {} for {minutes} minutes.",
                            sanitize_display(&a.label, "Alarm")
                        )
                    } else {
                        format!(
                            "{} could not be snoozed (disabled or invalid).",
                            sanitize_display(&a.label, "Alarm")
                        )
                    };
                }
                None => self.status = "That alarm no longer exists.".into(),
            }
            if let Some(next) = self.promote_ringing() {
                self.status = format!("{} Next ringing: {next}.", self.status);
            }
            self.persist();
        }
    }

    fn persist(&mut self) {
        // Demo state is never persisted (proof 23): the CLI
        // refuses --store with --demo, but a demo app that
        // somehow carries a store path must not write seeded
        // demo data over a real store.
        if self.demo {
            if self.store_path.is_some() {
                self.status = "Demo data is not saved.".into();
            }
            return;
        }
        // An out-of-range selected city would write
        // selected_city: None, silently clobbering the
        // persisted choice; refuse the save instead.
        if self.store_path.is_some() && WORLD_CITIES.get(self.selected_city).is_none() {
            self.status = "Selected city is invalid; changes are not saved.".into();
            return;
        }
        if self.store_unreadable {
            self.status =
                "Store unreadable; changes are not being saved over it. Move it aside or fix it, then restart."
                    .into();
            return;
        }
        if let Some(path) = &self.store_path {
            let now_ms = self.time.now_ms();
            let store = Store {
                alarms: self.alarms.clone(),
                timers: self.timers.clone(),
                focus: Some(self.focus.clone()),
                last_seen_unix: now_ms / 1000,
                prefs: ClockPrefs {
                    hour12: self.hour12,
                    sort_by_offset: self.sort_by_offset,
                    locale: self.locale.code().to_string(),
                    show_seconds: self.show_seconds,
                    selected_city: WORLD_CITIES
                        .get(self.selected_city)
                        .map(|c| c.name.to_string()),
                    custom_minutes: self.custom_minutes,
                },
                pinned_cities: self.pinned_cities.clone(),
                stopwatch: Some(self.stopwatch.clone()),
                prefs_present: true,
                focus_finished_while_closed: None,
                recovered_from_backup: false,
                primary_error: None,
            };
            if let Err(e) = save_store_full(&store, now_ms, path) {
                self.status = format!("Could not save store: {e}");
            }
        }
    }

    /// Per-tick checks: timer finishes and alarm rings.
    fn tick(&mut self) {
        let now_ms = self.time.now_ms();
        let now_unix = self.time.now_unix();
        let mut finished_labels: Vec<String> = Vec::new();
        for timer in &mut self.timers {
            if timer.poll(now_ms) {
                self.finished_timer = Some(timer.id);
                let label = sanitize_display(&timer.label, "Timer");
                finished_labels.push(if timer.cycles_total > 1 {
                    format!(
                        "{label} (cycle {} of {}{})",
                        timer.cycles_done,
                        timer.cycles_total,
                        if timer.state == TimerState::Finished {
                            ", done"
                        } else {
                            ", restarted"
                        }
                    )
                } else {
                    label
                });
            }
        }
        if !finished_labels.is_empty() {
            // Every finish is named/counted: with several
            // timers ending on one tick, only the last banner
            // can show, so the status must not imply one.
            self.status = if finished_labels.len() == 1 {
                format!("Timer finished: {}.", finished_labels[0])
            } else {
                format!(
                    "{} timers finished: {}.",
                    finished_labels.len(),
                    finished_labels.join(", ")
                )
            };
            self.persist();
        }
        if let Some(finished) = self.focus.poll_on_day(now_ms, self.local_day()) {
            self.focus_finished = Some(finished);
            let note = format!(
                "{} finished. {} is ready when you are.",
                finished.label(),
                self.focus.phase.label()
            );
            self.status = if finished_labels.is_empty() {
                note
            } else {
                format!("{} {note}", self.status)
            };
            self.persist();
        }
        if now_unix > self.last_tick_unix {
            // Alarms due while another rings queue instead of
            // being silently dropped as last_tick advances.
            let due: Vec<u64> = self
                .alarms
                .iter()
                .filter(|a| a.triggered_between(self.last_tick_unix, now_unix, self.offset_min))
                .map(|a| a.id)
                .collect();
            for id in due {
                if self.ringing == Some(id) || self.ringing_queue.contains(&id) {
                    continue;
                }
                if self.ringing.is_none() {
                    self.ringing = Some(id);
                    if let Some(a) = self.alarms.iter().find(|a| a.id == id) {
                        self.status =
                            format!("Alarm ringing: {}.", sanitize_display(&a.label, "Alarm"));
                    }
                } else {
                    self.ringing_queue.push(id);
                }
            }
        }
        self.last_tick_unix = now_unix;
    }

    fn click(&mut self, pt: Point) {
        let Some(id) = self.hits.hit(pt).map(str::to_string) else {
            self.focus_label = false;
            return;
        };
        // Focus follows the pointer so a following Tab continues
        // from the clicked control (ring stays suppressed for
        // pointer modality unless always-visible is set).
        self.a11y.pointer_focus(&id);
        self.activate(&id);
    }

    /// Keyboard routing: Tab/Shift+Tab/arrows/Home/End move
    /// focus through the registered controls, Enter/Space
    /// activates the focused one. Text fields keep their
    /// editing keys, and the legacy shortcuts (Space start/
    /// pause, L lap) still work when nothing is focused.
    /// Returns true when the key was consumed.
    fn handle_key(&mut self, key: PKey, modifiers: Modifiers) -> bool {
        let editing = self.city_search_focus
            || self.focus_label
            || self.custom_duration_focus
            || self.custom_label_focus;
        match key {
            PKey::Backspace if self.city_search_focus => {
                self.city_query.pop();
                self.city_page = 0;
                true
            }
            PKey::Enter if self.city_search_focus => {
                match self.visible_cities().first().copied() {
                    Some((i, _)) => self.activate(&format!("city:{i}")),
                    None => {
                        self.status =
                            "No cities match that search. Clear it to see every city.".into()
                    }
                }
                self.city_search_focus = false;
                true
            }
            PKey::Backspace if self.focus_label => {
                self.edit_label.pop();
                true
            }
            PKey::Backspace if self.custom_duration_focus => {
                self.custom_duration.pop();
                true
            }
            PKey::Backspace if self.custom_label_focus => {
                self.custom_label.pop();
                true
            }
            PKey::Enter if self.custom_duration_focus || self.custom_label_focus => {
                self.custom_duration_focus = false;
                self.custom_label_focus = false;
                self.activate("custom-add");
                true
            }
            PKey::Enter if self.focus_label => {
                self.focus_label = false;
                self.save_edited_alarm();
                true
            }
            PKey::Escape => {
                self.focus_label = false;
                self.city_search_focus = false;
                self.custom_duration_focus = false;
                self.custom_label_focus = false;
                true
            }
            PKey::Tab => {
                // Tabbing onto the tab strip must not switch
                // tabs; only arrowing inside it activates.
                let _ = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                true
            }
            PKey::Left | PKey::Right | PKey::Up | PKey::Down | PKey::Home | PKey::End
                if !editing =>
            {
                let nav = match key {
                    PKey::Left => A11yKey::Left,
                    PKey::Right => A11yKey::Right,
                    PKey::Up => A11yKey::Up,
                    PKey::Down => A11yKey::Down,
                    PKey::Home => A11yKey::Home,
                    _ => A11yKey::End,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            PKey::Enter | PKey::Space if !editing => {
                let outcome = self.a11y.handle_key(if key == PKey::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                });
                match outcome {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    // Nothing focused: keep the legacy Space
                    // start/pause shortcut on stopwatch/focus.
                    _ if key == PKey::Space => match self.tab {
                        1 => {
                            self.activate("sw-toggle");
                            true
                        }
                        4 => {
                            self.activate("focus-toggle");
                            true
                        }
                        _ => false,
                    },
                    _ => false,
                }
            }
            PKey::Char(c) if !editing && !modifiers.ctrl && !modifiers.alt && !modifiers.meta => {
                match (self.tab, c) {
                    (1, 'l') | (1, 'L') => {
                        self.activate("sw-lap");
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Automatic activation for the tab strip: arrowing onto a
    /// tab selects it, matching the platform tab pattern.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            if id.starts_with("tab:") {
                self.activate(&id);
            }
        }
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection, issue #9) and route them
    /// through the same activation paths as keyboard input, so
    /// Orca operation cannot diverge from keyboard behaviour.
    /// Returns true when anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) && action_id.starts_with("tab:") {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "city-search" => {
                        self.city_query = sanitize_input(&text, MAX_QUERY_CHARS);
                        self.city_page = 0;
                        self.tab = 0;
                    }
                    "edit-label" => {
                        self.edit_label = sanitize_input(&text, MAX_LABEL_CHARS);
                        self.tab = 3;
                    }
                    "custom-duration" => {
                        self.custom_duration = sanitize_input(&text, 24);
                        self.tab = 2;
                    }
                    "custom-label" => {
                        self.custom_label = sanitize_input(&text, MAX_LABEL_CHARS);
                        self.tab = 2;
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Tabs, Theme, World clock cities,
                    // Repeat days): resolve child index to its
                    // control id through the published tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Clock", Rect::new(0.0, 0.0, 1180.0, 780.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        self.a11y.pointer_focus(&id);
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Clock: honestly unhandled rather
                // than faked (the bridge only advertises the
                // interfaces the tree supports).
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    fn activate(&mut self, id: &str) {
        let now_ms = self.time.now_ms();
        if let Some(name) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(name) {
                self.kind = k;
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
        if let Some(n) = id.strip_prefix("city:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < WORLD_CITIES.len() {
                    self.selected_city = i;
                    self.status = format!(
                        "{} selected. DST detail under the local clock.",
                        WORLD_CITIES[i].name
                    );
                    self.persist();
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("pin:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(city) = WORLD_CITIES.get(i) {
                    if let Some(pos) = self.pinned_cities.iter().position(|p| p == city.name) {
                        self.pinned_cities.remove(pos);
                        self.status = format!("{} unpinned.", city.name);
                    } else {
                        self.pinned_cities.push(city.name.to_string());
                        self.status =
                            format!("{} pinned. Pinned cities stay at the top.", city.name);
                    }
                    self.persist();
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("alarm-snooze:") {
            if let Ok(minutes) = n.parse::<i64>() {
                self.snooze_ringing(minutes.clamp(1, 120));
            }
            return;
        }
        match id {
            "city-search" => {
                self.city_search_focus = true;
                self.status =
                    "Type to filter cities by name or country. Enter selects the first match."
                        .into();
            }
            "city-search-clear" => {
                self.city_query.clear();
                self.city_page = 0;
                self.city_search_focus = false;
                self.status = "City search cleared.".into();
            }
            "sort-offset" => {
                self.sort_by_offset = !self.sort_by_offset;
                self.city_page = 0;
                self.status = if self.sort_by_offset {
                    "World clock sorted west to east by effective offset (pinned first).".into()
                } else {
                    "World clock in curated order (pinned first).".into()
                };
                self.persist();
            }
            "city-page-prev" => {
                self.city_page = self.city_page.saturating_sub(1);
                self.status = format!("World clock page {}.", self.city_page + 1);
            }
            "city-page-next" => {
                self.city_page = self.city_page.saturating_add(1);
                self.status = format!("World clock page {}.", self.city_page + 1);
            }
            "hour12" => {
                self.hour12 = !self.hour12;
                self.status = if self.hour12 {
                    "12-hour clock.".into()
                } else {
                    "24-hour clock.".into()
                };
                self.persist();
            }
            "sw-toggle" => {
                if self.stopwatch.is_running() {
                    self.stopwatch.pause(now_ms);
                } else {
                    self.stopwatch.start(now_ms);
                }
                self.persist();
            }
            "sw-lap" => {
                if !self.stopwatch.is_running() {
                    // A lap while paused records a zero/duplicate
                    // split and can become the "fastest" lap.
                    self.status = "Stopwatch is not running; lap not recorded.".into();
                } else if self.stopwatch.laps.len() >= MAX_GUI_LAPS {
                    self.status = format!(
                        "Lap limit reached ({MAX_GUI_LAPS}); reset the stopwatch to record more."
                    );
                } else if let Some(lap) = self.stopwatch.lap(now_ms) {
                    self.status = format!(
                        "Lap {}: {}.",
                        lap.index,
                        format_duration_ms(lap.lap_ms, true)
                    );
                    self.persist();
                } else {
                    // The model refused (inconsistent laps,
                    // elapsed past the cap, or no time since
                    // the last lap): say so instead of
                    // silently doing nothing (proof 22).
                    self.status =
                        "Lap not recorded: stopwatch state is inconsistent; reset it first.".into();
                }
            }
            "sw-reset" => {
                self.stopwatch.reset();
                self.status = "Stopwatch reset.".into();
                self.persist();
            }
            "alarm-snooze" => self.snooze_ringing(10),
            "alarm-dismiss" => {
                if let Some(rid) = self.ringing.take() {
                    match self.alarms.iter_mut().find(|a| a.id == rid) {
                        Some(a) => {
                            a.acknowledge();
                            self.status =
                                format!("Dismissed {}.", sanitize_display(&a.label, "Alarm"));
                        }
                        None => self.status = "That alarm no longer exists.".into(),
                    }
                    if let Some(next) = self.promote_ringing() {
                        self.status = format!("{} Next ringing: {next}.", self.status);
                    }
                    self.persist();
                }
            }
            "timer-dismiss" => {
                if let Some(tid) = self.finished_timer.take() {
                    match self.timers.iter_mut().find(|t| t.id == tid) {
                        Some(t) if t.state == TimerState::Running => {
                            // Intermediate repeat cycle: dismiss
                            // the banner, keep counting.
                            self.status = format!(
                                "{} cycle {} of {} done; next cycle running.",
                                sanitize_display(&t.label, "Timer"),
                                t.cycles_done,
                                t.cycles_total
                            );
                        }
                        Some(t) if t.state == TimerState::Finished => {
                            t.reset();
                            self.status = format!(
                                "Dismissed finished timer {}.",
                                sanitize_display(&t.label, "Timer")
                            );
                        }
                        Some(t) => {
                            // A stale banner over a timer that
                            // is not finished must not reset
                            // it or claim a finished dismissal
                            // (proof 22).
                            self.status = format!(
                                "{} is not finished; banner cleared.",
                                sanitize_display(&t.label, "Timer")
                            );
                        }
                        None => self.status = "That timer no longer exists.".into(),
                    }
                    // The reset must persist, or a restart
                    // resurrects the finished banner.
                    self.persist();
                }
            }
            "focus-toggle" => {
                if self.focus.state == TimerState::Running {
                    self.focus.pause(now_ms);
                    self.status = "Focus paused.".into();
                } else {
                    self.focus_finished = None;
                    self.focus.start(now_ms);
                    // start() no-ops over a forged config;
                    // only claim a start that happened
                    // (proof 22).
                    self.status = if self.focus.state == TimerState::Running {
                        format!("{} started.", self.focus.phase.label())
                    } else {
                        "Focus could not start: session state is invalid.".into()
                    };
                }
                self.persist();
            }
            "focus-skip" => {
                let day = self.local_day();
                self.focus.skip_on_day(day);
                self.focus_finished = None;
                self.status = format!("Skipped to {}.", self.focus.phase.label());
                self.persist();
            }
            "focus-reset" => {
                self.focus.reset_set();
                self.focus_finished = None;
                self.status = "Focus set reset (totals kept).".into();
                self.persist();
            }
            "focus-dismiss" => {
                self.focus_finished = None;
            }
            "edit-label" => self.focus_label = true,
            "edit-hour-up" => self.edit_hour = (self.edit_hour + 1) % 24,
            "edit-hour-down" => self.edit_hour = (self.edit_hour + 23) % 24,
            "edit-min-up" => self.edit_minute = (self.edit_minute + 5) % 60,
            "edit-min-down" => self.edit_minute = (self.edit_minute + 55) % 60,
            "edit-save" => self.save_edited_alarm(),
            "edit-new" => {
                self.edit_id = None;
                self.edit_label = "Alarm".into();
                self.status = "New alarm: set time, days and label, then Add.".into();
            }
            "custom-add" => {
                // Typed duration wins over the stepper; a parse
                // error is shown, never silently replaced.
                let typed = self.custom_duration.trim().to_string();
                let duration_ms = if typed.is_empty() {
                    Ok(self.custom_minutes.clamp(1, 24 * 60) * 60_000)
                } else {
                    parse_duration(&typed)
                };
                match duration_ms {
                    Err(e) => {
                        self.status = format!("Custom duration not added: {e}.");
                    }
                    Ok(duration_ms) if self.timers.len() >= MAX_GUI_TIMERS => {
                        self.status = format!(
                            "Timer limit reached ({MAX_GUI_TIMERS}); delete a timer before adding another."
                        );
                        let _ = duration_ms;
                    }
                    Ok(duration_ms) => match self.alloc_id() {
                        Some(id) => {
                            let label = {
                                let typed_label =
                                    sanitize_input(self.custom_label.trim(), MAX_LABEL_CHARS);
                                if typed_label.trim().is_empty() {
                                    format!("{} timer", format_duration_ms(duration_ms, false))
                                } else {
                                    typed_label.trim().to_string()
                                }
                            };
                            let mut timer = CountdownTimer::new(id, label, duration_ms);
                            timer.set_cycles_total(self.custom_cycles);
                            self.timers.push(timer);
                            self.status = if self.custom_cycles > 1 {
                                format!(
                                    "Repeating timer added ({} cycles). Press Start on its card.",
                                    self.custom_cycles
                                )
                            } else {
                                "Timer added. Press Start on its card.".into()
                            };
                            self.persist();
                        }
                        None => {
                            self.status = "No timer ids left; delete a timer first.".into();
                        }
                    },
                }
            }
            "custom-duration" => {
                self.custom_duration_focus = true;
                self.custom_label_focus = false;
                self.status =
                    "Type a duration like 1h30m, 90s or 1:30, then Add timer. Empty uses the stepper."
                        .into();
            }
            "custom-label" => {
                self.custom_label_focus = true;
                self.custom_duration_focus = false;
                self.status = "Type a label for the custom timer, then Add timer.".into();
            }
            "custom-cycles" => {
                self.custom_cycles = match self.custom_cycles {
                    1 => 2,
                    2 => 3,
                    3 => 4,
                    4 => 5,
                    5 => 10,
                    _ => 1,
                };
                self.status = if self.custom_cycles == 1 {
                    "Custom timer will run once.".into()
                } else {
                    format!("Custom timer will repeat {} cycles.", self.custom_cycles)
                };
            }
            "seconds-toggle" => {
                self.show_seconds = !self.show_seconds;
                self.status = if self.show_seconds {
                    "Seconds hand shown.".into()
                } else {
                    "Seconds hand hidden.".into()
                };
                self.persist();
            }
            _ => {
                if let Some(rest) = id.strip_prefix("focus-step:") {
                    let parts: Vec<&str> = rest.split(':').collect();
                    if parts.len() == 2 {
                        if let Ok(delta) = parts[1].parse::<i64>() {
                            let (mut f, mut sh, mut lo, mut cy) = (
                                self.focus.focus_minutes,
                                self.focus.short_break_minutes,
                                self.focus.long_break_minutes,
                                self.focus.cycles_before_long as i64,
                            );
                            match parts[0] {
                                "focus" => f += delta,
                                "short" => sh += delta,
                                "long" => lo += delta,
                                "cycles" => cy += delta,
                                _ => {}
                            }
                            self.focus.configure_at(
                                self.time.now_ms(),
                                f,
                                sh,
                                lo,
                                cy.clamp(1, 12) as u32,
                            );
                            self.persist();
                        }
                    }
                } else if let Some(n) = id.strip_prefix("preset:") {
                    if let Ok(i) = n.parse::<usize>() {
                        if let Some((label, ms)) = TIMER_PRESETS.get(i) {
                            if self.timers.len() >= MAX_GUI_TIMERS {
                                self.status = format!(
                                    "Timer limit reached ({MAX_GUI_TIMERS}); delete a timer before adding another."
                                );
                            } else if let Some(tid) = self.alloc_id() {
                                let mut t = CountdownTimer::new(tid, *label, *ms);
                                t.start(now_ms);
                                self.timers.push(t);
                                self.status = format!("{label} timer started.");
                                self.persist();
                            } else {
                                self.status = "No timer ids left; delete a timer first.".into();
                            }
                        }
                    }
                } else if let Some(rest) = id.strip_prefix("timer-") {
                    if let Some((action, n)) = rest.split_once(':') {
                        if let Ok(tid) = n.parse::<u64>() {
                            self.timer_action(action, tid, now_ms);
                        }
                    }
                } else if let Some(rest) = id.strip_prefix("alarm-") {
                    if let Some((action, n)) = rest.split_once(':') {
                        if let Ok(aid) = n.parse::<u64>() {
                            self.alarm_action(action, aid);
                        }
                    }
                } else if let Some(n) = id.strip_prefix("edit-day:") {
                    if let Ok(i) = n.parse::<usize>() {
                        if i < 7 {
                            self.edit_days[i] = !self.edit_days[i];
                        }
                    }
                } else if let Some(n) = id.strip_prefix("custom-step:") {
                    if let Ok(step) = n.parse::<i64>() {
                        self.custom_minutes = (self.custom_minutes + step).clamp(1, 24 * 60);
                        self.persist();
                    }
                }
            }
        }
        if id != "edit-label" {
            self.focus_label = false;
        }
        if id != "city-search" {
            self.city_search_focus = false;
        }
        if id != "custom-duration" {
            self.custom_duration_focus = false;
        }
        if id != "custom-label" {
            self.custom_label_focus = false;
        }
    }

    fn timer_action(&mut self, action: &str, tid: u64, now_ms: i64) {
        let Some(t) = self.timers.iter_mut().find(|t| t.id == tid) else {
            if action == "delete" {
                self.status = "That timer no longer exists.".into();
            }
            return;
        };
        match action {
            "toggle" => {
                let was = t.state;
                match t.state {
                    TimerState::Running => t.pause(now_ms),
                    _ => t.start(now_ms),
                }
                let now_state = t.state;
                // Restarting/pausing clears a stale finished
                // banner for this timer (proof 22).
                if self.finished_timer == Some(tid) && now_state != TimerState::Finished {
                    self.finished_timer = None;
                }
                self.status = if now_state == was && was != TimerState::Running {
                    // start() no-oped over a forged duration:
                    // do not claim it started (proof 22).
                    format!(
                        "{} could not start: timer state is invalid.",
                        sanitize_display(&t.label, "Timer")
                    )
                } else {
                    format!(
                        "{} {}.",
                        sanitize_display(&t.label, "Timer"),
                        match now_state {
                            TimerState::Running => "running",
                            TimerState::Paused => "paused",
                            _ => "started",
                        }
                    )
                };
            }
            "extend" => {
                if t.state == TimerState::Finished {
                    // The model leaves finished timers alone;
                    // claiming an extension would be a lie.
                    self.status = format!(
                        "{} already finished; restart it instead of extending.",
                        sanitize_display(&t.label, "Timer")
                    );
                    return;
                }
                if t.duration_ms.saturating_add(60_000) > MAX_TIMER_MS {
                    self.status = format!(
                        "{} is at the 7-day timer limit; not extended.",
                        sanitize_display(&t.label, "Timer")
                    );
                    return;
                }
                let remaining = t.extend(now_ms, 60_000);
                self.status = format!(
                    "{} extended by 1 min ({} left).",
                    sanitize_display(&t.label, "Timer"),
                    format_duration_ms(remaining, false)
                );
                if self.finished_timer == Some(tid) {
                    self.finished_timer = None;
                }
            }
            "reset" => {
                t.reset();
                self.status = format!("{} reset.", sanitize_display(&t.label, "Timer"));
                if self.finished_timer == Some(tid) {
                    self.finished_timer = None;
                }
            }
            "delete" => {
                let label = sanitize_display(&t.label, "Timer");
                self.timers.retain(|t| t.id != tid);
                if self.finished_timer == Some(tid) {
                    self.finished_timer = None;
                }
                self.status = format!("Deleted timer {label}.");
            }
            _ => return,
        }
        self.persist();
    }

    fn alarm_action(&mut self, action: &str, aid: u64) {
        match action {
            "toggle" => {
                match self.alarms.iter_mut().find(|a| a.id == aid) {
                    Some(a) => {
                        a.enabled = !a.enabled;
                        if a.enabled {
                            a.snooze_until_unix = None;
                        } else {
                            // A disabled alarm must not keep
                            // ringing or wait in the queue.
                            if self.ringing == Some(aid) {
                                self.ringing = None;
                            }
                            self.ringing_queue.retain(|id| *id != aid);
                        }
                        self.status = format!(
                            "{} {}.",
                            sanitize_display(&a.label, "Alarm"),
                            if a.enabled { "enabled" } else { "disabled" }
                        );
                        // Disabling the ringing alarm strands
                        // the queue unless the next queued
                        // alarm is promoted, as delete,
                        // snooze and dismiss already do
                        // (proof 22).
                        if self.ringing.is_none() {
                            if let Some(next) = self.promote_ringing() {
                                self.status = format!("{} Next ringing: {next}.", self.status);
                            }
                        }
                    }
                    None => {
                        self.status = "That alarm no longer exists.".into();
                        return;
                    }
                }
                self.persist();
            }
            "delete" => {
                let Some(a) = self.alarms.iter().find(|a| a.id == aid) else {
                    self.status = "That alarm no longer exists.".into();
                    return;
                };
                let label = sanitize_display(&a.label, "Alarm");
                self.alarms.retain(|a| a.id != aid);
                if self.edit_id == Some(aid) {
                    self.edit_id = None;
                }
                if self.ringing == Some(aid) {
                    self.ringing = None;
                    self.promote_ringing();
                }
                self.ringing_queue.retain(|id| *id != aid);
                self.status = format!("Deleted alarm {label}.");
                self.persist();
            }
            "edit" => {
                match self.alarms.iter().find(|a| a.id == aid).cloned() {
                    Some(a) => {
                        self.edit_id = Some(a.id);
                        // Hostile store values must not put the
                        // editor into 25:99 territory.
                        self.edit_hour = a.hour % 24;
                        self.edit_minute = a.minute % 60;
                        self.edit_label = sanitize_input(&a.label, MAX_LABEL_CHARS);
                        self.edit_days = a.days;
                        self.status = "Editing alarm. Save applies the changes.".into();
                    }
                    None => self.status = "That alarm no longer exists.".into(),
                }
            }
            _ => {}
        }
    }

    fn save_edited_alarm(&mut self) {
        let cleaned = sanitize_input(self.edit_label.trim(), MAX_LABEL_CHARS);
        let label = if cleaned.trim().is_empty() {
            "Alarm".to_string()
        } else {
            cleaned.trim().to_string()
        };
        let hour = self.edit_hour % 24;
        let minute = self.edit_minute % 60;
        match self.edit_id {
            Some(aid) => {
                match self.alarms.iter_mut().find(|a| a.id == aid) {
                    Some(a) => {
                        let was_disabled = !a.enabled;
                        a.hour = hour;
                        a.minute = minute;
                        a.label = label;
                        a.days = self.edit_days;
                        a.enabled = true;
                        a.snooze_until_unix = None;
                        self.status = if was_disabled {
                            "Alarm saved and enabled.".into()
                        } else {
                            "Alarm saved.".into()
                        };
                    }
                    None => {
                        // Deleted under the editor: do not claim
                        // a save that changed nothing.
                        self.edit_id = None;
                        self.status = "That alarm no longer exists; nothing was saved.".into();
                        return;
                    }
                }
            }
            None => {
                if self.alarms.len() >= MAX_GUI_ALARMS {
                    self.status = format!(
                        "Alarm limit reached ({MAX_GUI_ALARMS}); delete an alarm before adding another."
                    );
                    return;
                }
                let Some(id) = self.alloc_id() else {
                    self.status = "No alarm ids left; delete an alarm first.".into();
                    return;
                };
                let mut a = Alarm::new(id, label, hour, minute);
                a.days = self.edit_days;
                self.alarms.push(a);
                self.edit_id = Some(id);
                self.status = "Alarm added.".into();
            }
        }
        self.alarms.sort_by_key(|a| (a.hour, a.minute));
        self.persist();
    }
}

// ---------- drawing ----------

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    // Accessibility settings (high contrast, reduced
    // transparency) resolve through the shared surface.
    let pal = app.a11y.palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background(&mut p, w, h, app.kind, &pal);
    chrome::draw_titlebar(
        text,
        &mut p,
        w,
        "Crabby Clock",
        app.strings().subtitle,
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
        &app.strings().tabs,
        app.tab,
        &pal,
        app.hover,
        &mut app.hits,
    );
    if app.demo {
        let label = app.strings().demo_data;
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
        0 => draw_clock_tab(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        1 => draw_stopwatch_tab(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        2 => draw_timer_tab(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        3 => draw_alarms_tab(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
        _ => draw_focus_tab(app, text, &mut p, 16.0, cy, w - 32.0, ch, &pal, glass),
    }
    draw_banners(app, text, &mut p, w, h, &pal);
    let right = match app.tab {
        0 => "DST rules applied (not a full tz database)",
        3 => "Alarms ring only while Crabby Clock runs",
        4 => "Focus phase persists across restarts",
        _ => "Space start/pause  ·  L lap",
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
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, then paint the focus ring on top.
    app.a11y.sync_hits(&app.hits);
    app.a11y.draw_focus_ring(&mut p, &pal);
    // Publish the audited snapshot for the AT-SPI bridge
    // (issue #9). Audit issues are a test concern; publishing
    // never blocks drawing.
    if let (Some(node), _issues) = app.a11y.publish("Crabby Clock", Rect::new(0.0, 0.0, w, h)) {
        app.a11y_shared.set(node);
    }
}

fn draw_banners(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    // Ringing alarm / finished timer banner above the status bar.
    let (title, body, primary, secondary) = if let Some(rid) = app.ringing {
        let label = app
            .alarms
            .iter()
            .find(|a| a.id == rid)
            .map(|a| sanitize_display(&a.label, "Alarm"))
            .unwrap_or_else(|| "Alarm".into());
        (
            "Alarm — snooze:".to_string(),
            label,
            (format!("{} 10 min", app.strings().snooze), "alarm-snooze"),
            (app.strings().dismiss.to_string(), "alarm-dismiss"),
        )
    } else if let Some(phase) = app.focus_finished {
        (
            format!("{} finished", phase.label()),
            format!("{} is ready", app.focus.phase.label()),
            (app.strings().start_next.to_string(), "focus-toggle"),
            (app.strings().dismiss.to_string(), "focus-dismiss"),
        )
    } else if let Some(tid) = app.finished_timer {
        let label = app
            .timers
            .iter()
            .find(|t| t.id == tid)
            .map(|t| sanitize_display(&t.label, "Timer"))
            .unwrap_or_else(|| "Timer".into());
        (
            "Timer finished".to_string(),
            label,
            (app.strings().dismiss.to_string(), "timer-dismiss"),
            (String::new(), ""),
        )
    } else {
        return;
    };
    let bw = if app.ringing.is_some() {
        680.0f32
    } else {
        520.0
    }
    .min(w - 32.0);
    let r = Rect::new((w - bw) / 2.0, h - chrome::status_h() - 92.0, bw, 78.0);
    p.shadow(
        r,
        14.0,
        Point::new(0.0, 4.0),
        12.0,
        Color::BLACK.with_alpha(60),
    );
    p.rounded_rect(r, 14.0, chrome::hex(0x10243e));
    p.border(r, 14.0, 1.6, CRAB);
    chrome::crab_mark(p, Point::new(r.x() + 36.0, r.y() + 40.0), 15.0, CRAB);
    text.draw_bold(p, &title, r.x() + 66.0, r.y() + 32.0, 15.0, Color::WHITE);
    text.draw(
        p,
        &text.fit(&body, 14.0, (bw - 420.0).max(80.0)),
        r.x() + 66.0,
        r.y() + 56.0,
        14.0,
        Color::WHITE.with_alpha(200),
    );
    let mut bx = r.x() + bw - 16.0;
    // Ringing alarms offer 5/10/30-minute snoozes, not just 10.
    let snooze_choices: Vec<(&str, &str)> = if app.ringing.is_some() {
        vec![
            ("5 min", "alarm-snooze:5"),
            ("10 min", "alarm-snooze:10"),
            ("30 min", "alarm-snooze:30"),
        ]
    } else {
        vec![(primary.0.as_str(), primary.1)]
    };
    let mut buttons: Vec<(&str, &str)> = vec![(secondary.0.as_str(), secondary.1)];
    buttons.extend(snooze_choices);
    for (label, id) in buttons.into_iter().rev() {
        if label.is_empty() {
            continue;
        }
        let btn_w = text.width(label, 13.5) + 52.0;
        bx -= btn_w;
        let br = Rect::new(bx, r.y() + 22.0, btn_w, 34.0);
        chrome::button(
            text,
            p,
            br,
            label,
            if id == primary.1 || id == "alarm-snooze:10" {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            br.contains(app.hover),
            13.5,
        );
        app.hits
            .push_semantic(br, id, HitMeta::button(label.to_string()));
        bx -= 10.0;
    }
}

fn analog_clock(
    text: &Text,
    p: &mut Painter,
    center: Point,
    radius: f32,
    hour: u32,
    minute: u32,
    second: u32,
    show_seconds: bool,
    pal: &Pal,
) {
    p.circle(center, radius, pal.paper);
    p.circle_border(center, radius, 2.0, pal.border);
    p.circle_border(center, radius - 6.0, 1.0, pal.border.with_alpha(120));
    for i in 0..60 {
        let a = i as f32 / 60.0 * std::f32::consts::TAU;
        let (sin, cos) = (a.sin(), a.cos());
        let major = i % 5 == 0;
        let inner = radius - if major { 20.0 } else { 13.0 };
        p.line(
            Point::new(center.x + sin * inner, center.y - cos * inner),
            Point::new(
                center.x + sin * (radius - 9.0),
                center.y - cos * (radius - 9.0),
            ),
            if major { 3.0 } else { 1.4 },
            if major { pal.ink } else { pal.faint },
        );
    }
    for (label, dx, dy) in [
        ("12", 0.0, -1.0),
        ("3", 1.0, 0.0),
        ("6", 0.0, 1.0),
        ("9", -1.0, 0.0),
    ] {
        text.draw_center(
            p,
            label,
            center.x + dx * (radius - 38.0),
            center.y + dy * (radius - 38.0) + 7.0,
            17.0,
            pal.muted,
            true,
        );
    }
    let hand = |p: &mut Painter, frac: f32, len: f32, width: f32, color: Color| {
        let a = frac * std::f32::consts::TAU;
        p.line(
            center,
            Point::new(center.x + a.sin() * len, center.y - a.cos() * len),
            width,
            color,
        );
    };
    hand(
        p,
        ((hour % 12) as f32 + minute as f32 / 60.0) / 12.0,
        radius * 0.52,
        7.0,
        pal.ink,
    );
    hand(
        p,
        (minute as f32 + second as f32 / 60.0) / 60.0,
        radius * 0.74,
        4.5,
        pal.ink,
    );
    if show_seconds {
        hand(p, second as f32 / 60.0, radius * 0.82, 2.0, CRAB);
    }
    p.circle(center, 7.0, CRAB);
    p.circle(center, 3.0, Color::WHITE);
}

fn day_part_icon(p: &mut Painter, c: Point, part: DayPart, pal: &Pal) {
    match part {
        DayPart::Night => {
            // Crescent: moon disc with a paper-coloured cutout.
            p.circle(c, 8.0, chrome::hex(0xe8c95a));
            p.circle(Point::new(c.x + 4.5, c.y - 3.0), 6.5, pal.card);
        }
        _ => {
            let color = if part == DayPart::Evening {
                CRAB
            } else {
                chrome::hex(0xe8a33d)
            };
            p.circle(c, 6.0, color);
            for i in 0..8 {
                let a = i as f32 / 8.0 * std::f32::consts::TAU;
                p.line(
                    Point::new(c.x + a.sin() * 8.5, c.y - a.cos() * 8.5),
                    Point::new(c.x + a.sin() * 11.5, c.y - a.cos() * 11.5),
                    2.0,
                    color,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_clock_tab(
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
    let local = civil_from_unix(now, app.offset_min);
    let left_w = (w * 0.38).min(460.0);
    let card_r = Rect::new(x, y, left_w, h);
    chrome::card(p, card_r, pal, glass);
    let radius = (left_w / 2.0 - 34.0).min(h * 0.272);
    analog_clock(
        text,
        p,
        Point::new(x + left_w / 2.0, y + radius + 30.0),
        radius,
        local.hour,
        local.minute,
        local.second,
        app.show_seconds,
        pal,
    );
    let digital = format_time(&local, app.hour12, true);
    text.draw_center(
        p,
        &digital,
        x + left_w / 2.0,
        y + radius * 2.0 + 76.0,
        42.0,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &app.locale.format_date_long(&local),
        x + left_w / 2.0,
        y + radius * 2.0 + 104.0,
        15.0,
        pal.muted,
        false,
    );
    let offset_note = format!(
        "Local {} ({})",
        format_offset(app.offset_min),
        app.offset_source.label()
    );
    text.draw_center(
        p,
        &offset_note,
        x + left_w / 2.0,
        y + radius * 2.0 + 126.0,
        12.5,
        pal.faint,
        false,
    );
    let next_alarm = app
        .alarms
        .iter()
        .filter_map(|a| {
            a.next_trigger(now, app.offset_min)
                .map(|t| (t, sanitize_display(&a.label, "Alarm")))
        })
        .min_by_key(|(t, _)| *t);
    if let Some((when, label)) = next_alarm {
        text.draw_center(
            p,
            &text.fit(
                &format!("Next alarm: {label} in {}", format_remaining(when - now)),
                12.5,
                left_w - 28.0,
            ),
            x + left_w / 2.0,
            y + radius * 2.0 + 148.0,
            12.5,
            CRAB,
            true,
        );
    }
    // Selected-city DST detail (engine dst module): next
    // transition + today's 9-17 business overlap with local.
    {
        let city = &WORLD_CITIES[app.selected_city.min(WORLD_CITIES.len() - 1)];
        let dy = y + radius * 2.0 + 166.0;
        if dy + 24.0 < y + h - 54.0 {
            let transitions = next_transitions(city, now, 2);
            let dst_line = match transitions.first() {
                Some((when, to_dst)) => {
                    let civil = civil_from_unix(*when, effective_offset(city, *when).0);
                    let short_month = |month: u32| {
                        app.locale
                            .month_name(month)
                            .chars()
                            .take(3)
                            .collect::<String>()
                    };
                    let mut line = format!(
                        "{}: {} {} {} {} ({})",
                        city.name,
                        if *to_dst { "DST starts" } else { "DST ends" },
                        civil.day,
                        short_month(civil.month),
                        format_time(&civil, app.hour12, false),
                        format_relative_secs(when - now)
                    );
                    // The transition after next, so a planner sees
                    // the whole coming DST season at a glance.
                    if let Some((then, then_dst)) = transitions.get(1) {
                        let then_civil = civil_from_unix(*then, effective_offset(city, *then).0);
                        line.push_str(&format!(
                            "; then {} {} {}",
                            if *then_dst { "starts" } else { "ends" },
                            then_civil.day,
                            short_month(then_civil.month)
                        ));
                    }
                    line
                }
                None => format!("{}: no DST rule for this city", city.name),
            };
            text.draw_center(
                p,
                &text.fit(&dst_line, 12.0, left_w - 28.0),
                x + left_w / 2.0,
                dy,
                12.0,
                pal.muted,
                false,
            );
            // Business overlap needs a local-city proxy: use the
            // selected city against itself is meaningless, so pair
            // it with the first city at the local offset if any.
            let local_city = WORLD_CITIES
                .iter()
                .find(|c| effective_offset(c, now).0 == app.offset_min && c.name != city.name);
            let overlap_line = match local_city {
                Some(local) => match business_overlap(&[local, city], now, 9, 17) {
                    Some((a, b)) => format!(
                        "9-17 overlap with {}: {}-{} local",
                        local.name,
                        format_time(&civil_from_unix(a, app.offset_min), app.hour12, false),
                        format_time(&civil_from_unix(b, app.offset_min), app.hour12, false)
                    ),
                    None => format!("No 9-17 overlap with {} today", local.name),
                },
                None => "No listed city at the local offset for overlap".to_string(),
            };
            text.draw_center(
                p,
                &text.fit(&overlap_line, 12.0, left_w - 28.0),
                x + left_w / 2.0,
                dy + 20.0,
                12.0,
                pal.muted,
                false,
            );
            // Approximate sunrise/sunset for the selected city
            // today (NOAA estimate from city-centre coords).
            let (city_offset, _) = effective_offset(city, now);
            let city_civil = civil_from_unix(now, city_offset);
            let sun = sun_times(
                city,
                city_civil.year,
                city_civil.month,
                city_civil.day,
                city_offset,
            );
            let sun_line = match sun {
                SunTimes::RiseSet {
                    sunrise_min,
                    sunset_min,
                } => format!(
                    "{} sunrise ~{} sunset ~{} (day {})",
                    city.name,
                    format_sun_minute(sunrise_min),
                    format_sun_minute(sunset_min),
                    sun_day_length_label(&sun)
                ),
                SunTimes::PolarDay => format!("{}: polar day (sun up all day)", city.name),
                SunTimes::PolarNight => {
                    format!("{}: polar night (sun down all day)", city.name)
                }
            };
            if dy + 40.0 < y + h - 56.0 {
                text.draw_center(
                    p,
                    &text.fit(&sun_line, 12.0, left_w - 28.0),
                    x + left_w / 2.0,
                    dy + 40.0,
                    12.0,
                    pal.muted,
                    false,
                );
            }
            // Civil dawn/dusk and solar noon from the same NOAA
            // estimate; white nights name the missing dusk
            // instead of inventing one.
            if dy + 60.0 < y + h - 56.0 {
                if let Some(day) = daylight_summary(
                    city,
                    city_civil.year,
                    city_civil.month,
                    city_civil.day,
                    city_offset,
                ) {
                    let strings = app.strings();
                    let part = |label: &str, minute: Option<f64>| match minute {
                        Some(m) => format!("{label} ~{}", format_sun_minute(m)),
                        None => format!("{label} --:--"),
                    };
                    let twilight_line = format!(
                        "{} · {} ~{} · {}",
                        part(strings.dawn, day.dawn_min),
                        strings.solar_noon,
                        format_sun_minute(day.solar_noon_min),
                        part(strings.dusk, day.dusk_min)
                    );
                    text.draw_center(
                        p,
                        &text.fit(&twilight_line, 12.0, left_w - 28.0),
                        x + left_w / 2.0,
                        dy + 60.0,
                        12.0,
                        pal.muted,
                        false,
                    );
                }
            }
        }
    }
    let toggle = Rect::new(x + left_w / 2.0 - 128.0, y + h - 52.0, 124.0, 34.0);
    chrome::button(
        text,
        p,
        toggle,
        if app.hour12 {
            app.strings().hour12
        } else {
            app.strings().hour24
        },
        Btn::Normal,
        pal,
        toggle.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        toggle,
        "hour12",
        HitMeta::button(if app.hour12 {
            "12-hour clock"
        } else {
            "24-hour clock"
        })
        .role(ui::Role::ToggleButton)
        .checked(app.hour12),
    );
    let seconds_r = Rect::new(x + left_w / 2.0 + 4.0, y + h - 52.0, 124.0, 34.0);
    chrome::button(
        text,
        p,
        seconds_r,
        if app.show_seconds {
            "Seconds on"
        } else {
            "Seconds off"
        },
        Btn::Normal,
        pal,
        seconds_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        seconds_r,
        "seconds-toggle",
        HitMeta::button("Show seconds hand")
            .role(ui::Role::ToggleButton)
            .checked(app.show_seconds),
    );

    // World clock: two columns of city cards.
    let wx = x + left_w + 16.0;
    let ww = x + w - wx;
    chrome::heading(text, p, app.strings().world_clock, wx, y + 18.0, pal);
    text.draw_right(
        p,
        app.strings().dst_note,
        x + w - 118.0,
        y + 18.0,
        12.0,
        pal.faint,
        false,
    );
    let sort_r = Rect::new(
        x + w - 108.0,
        y - 2.0,
        108.0,
        crabby_suite_ui::density_metrics()
            .control_h
            .clamp(26.0, 32.0),
    );
    chrome::button(
        text,
        p,
        sort_r,
        if app.sort_by_offset {
            app.strings().curated
        } else {
            app.strings().sort_w_e
        },
        Btn::Normal,
        pal,
        sort_r.contains(app.hover),
        12.0,
    );
    app.hits.push_semantic(
        sort_r,
        "sort-offset",
        HitMeta::button(if app.sort_by_offset {
            "Curated city order"
        } else {
            "Sort cities west to east"
        })
        .role(ui::Role::ToggleButton)
        .checked(app.sort_by_offset),
    );
    // City search field (filters by name or country).
    let search_r = Rect::new(
        wx,
        y + 28.0,
        ww - if app.city_query.is_empty() { 0.0 } else { 84.0 },
        36.0,
    );
    p.rounded_rect(search_r, 9.0, pal.field);
    p.border(
        search_r,
        9.0,
        if app.city_search_focus { 1.8 } else { 1.0 },
        if app.city_search_focus {
            CRAB
        } else {
            pal.border
        },
    );
    let shown = if app.city_query.is_empty() {
        app.strings().search_placeholder.to_string()
    } else {
        format!(
            "{}{}",
            app.city_query,
            if app.city_search_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&shown, 13.5, search_r.width() - 28.0),
        search_r.x() + 14.0,
        search_r.center().y + 4.5,
        13.5,
        if app.city_query.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        search_r,
        "city-search",
        HitMeta::button("Search cities or countries").role(ui::Role::TextField),
    );
    if !app.city_query.is_empty() {
        let clear_r = Rect::new(search_r.right() + 8.0, y + 28.0, 76.0, 36.0);
        chrome::button(
            text,
            p,
            clear_r,
            app.strings().clear,
            Btn::Normal,
            pal,
            clear_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            clear_r,
            "city-search-clear",
            HitMeta::button("Clear city search"),
        );
    }
    let ordered = app.visible_cities();
    if ordered.is_empty() {
        text.draw(
            p,
            &text.fit(
                &format!(
                    "No cities match {:?}.",
                    sanitize_display(&app.city_query, "")
                ),
                14.0,
                ww - 8.0,
            ),
            wx + 4.0,
            y + 104.0,
            14.0,
            pal.muted,
        );
        return;
    }
    let cols = 2usize;
    let gap = 10.0;
    let cw = (ww - gap) / cols as f32;
    // Fixed card height with paging: the full catalogue is
    // far taller than one screen, so page through it with
    // Prev/Next instead of shrinking cards off-screen.
    let chh = 62.0f32;
    let rows_fit = (((h - 74.0 - 44.0 + gap) / (chh + gap)).floor() as usize).max(1);
    let per_page = rows_fit * cols;
    let pages = ((ordered.len() + per_page - 1) / per_page).max(1);
    if app.city_page >= pages {
        app.city_page = pages - 1;
    }
    let page = app.city_page;
    let start = page * per_page;
    let end = (start + per_page).min(ordered.len());
    // Footer: page indicator + Prev/Next (always shown when
    // more than one page, so the rest of the catalogue is
    // discoverable; search narrows to fewer pages).
    {
        let fy = y + h - 38.0;
        let label = if app.city_query.trim().is_empty() {
            format!(
                "Page {} of {} \u{b7} {} cities \u{b7} {}-{} shown",
                page + 1,
                pages,
                ordered.len(),
                if ordered.is_empty() { 0 } else { start + 1 },
                end
            )
        } else {
            format!(
                "Page {} of {} \u{b7} {} of {} cities match \u{2014} Clear to see all",
                page + 1,
                pages,
                ordered.len(),
                WORLD_CITIES.len()
            )
        };
        text.draw(
            p,
            &text.fit(&label, 12.5, ww - 218.0),
            wx + 4.0,
            fy + 22.0,
            12.5,
            pal.muted,
        );
        if pages > 1 {
            let prev_r = Rect::new(x + w - 204.0, fy, 98.0, 34.0);
            let next_r = Rect::new(x + w - 98.0, fy, 98.0, 34.0);
            chrome::button(
                text,
                p,
                prev_r,
                app.strings().prev,
                Btn::Normal,
                pal,
                prev_r.contains(app.hover),
                12.5,
            );
            chrome::button(
                text,
                p,
                next_r,
                app.strings().next,
                Btn::Normal,
                pal,
                next_r.contains(app.hover),
                12.5,
            );
            app.hits.push_semantic(
                prev_r,
                "city-page-prev",
                HitMeta::button("Previous page of world cities"),
            );
            app.hits.push_semantic(
                next_r,
                "city-page-next",
                HitMeta::button("Next page of world cities"),
            );
        }
    }
    for (slot, (i, city)) in ordered[start..end].iter().enumerate() {
        let i = *i;
        let city = *city;
        let col = slot % cols;
        let row = slot / cols;
        let r = Rect::new(
            wx + col as f32 * (cw + gap),
            y + 74.0 + row as f32 * (chh + gap),
            cw,
            chh,
        );
        chrome::card(p, r, pal, glass);
        if i == app.selected_city {
            p.border(r, 12.0, 1.8, CRAB);
        }
        app.hits.push_semantic(
            r,
            format!("city:{i}"),
            HitMeta::button(format!("{}, {}", city.name, city.country))
                .role(ui::Role::ListItem)
                .selected(i == app.selected_city)
                .group("World clock cities"),
        );
        let (offset_min, is_dst) = effective_offset(city, now);
        let civil = civil_from_unix(now, offset_min);
        // Day/night marker from the solar estimate for this
        // city today, not a fixed hour bucket (a 17:00 winter
        // sunset and a 21:00 summer sunset differ).
        let minute_of_day = civil.hour as f64 * 60.0 + civil.minute as f64;
        let daylight = sun_times(city, civil.year, civil.month, civil.day, offset_min)
            .is_daylight(minute_of_day);
        let part = if daylight {
            match civil.hour {
                5..=10 => DayPart::Morning,
                11..=16 => DayPart::Afternoon,
                _ => DayPart::Evening,
            }
        } else {
            DayPart::Night
        };
        day_part_icon(p, Point::new(r.x() + 26.0, r.y() + chh / 2.0), part, pal);
        let compact = chh < 58.0;
        text.draw_bold(
            p,
            city.name,
            r.x() + 48.0,
            r.y() + if compact { chh / 2.0 - 2.0 } else { 26.0 },
            if compact { 13.5 } else { 15.0 },
            pal.ink,
        );
        let country = match city.country {
            "New Zealand" => "NZ",
            "United Kingdom" => "UK",
            other => other,
        };
        let sub = format!(
            "{} · {}{} · {}",
            country,
            format_offset(offset_min),
            if is_dst { " DST" } else { "" },
            relative_day_label(now, app.offset_min, offset_min)
        );
        // Long country + DST + Tomorrow subs would truncate
        // against the time/pin column; drop the country segment
        // (still in the accessible name) instead of ellipsising.
        let sub = if text.width(&sub, 11.5) > cw - 196.0 {
            format!(
                "{}{} · {}",
                format_offset(offset_min),
                if is_dst { " DST" } else { "" },
                relative_day_label(now, app.offset_min, offset_min)
            )
        } else {
            sub
        };
        text.draw(
            p,
            &text.fit(&sub, 11.5, cw - 196.0),
            r.x() + 48.0,
            r.y() + if compact { chh / 2.0 + 14.0 } else { 46.0 },
            11.5,
            pal.muted,
        );
        text.draw_right(
            p,
            &format_time(&civil, app.hour12, false),
            r.x() + cw - 46.0,
            r.y() + chh / 2.0 + 8.0,
            21.0,
            pal.ink,
            true,
        );
        // Pin toggle: star at the card's right edge; pinned
        // cities stay at the top of the list (and in the store).
        let pinned = app.pinned_cities.iter().any(|name| name == city.name);
        let pin_r = Rect::new(r.x() + cw - 38.0, r.y() + chh / 2.0 - 15.0, 30.0, 30.0);
        if pin_r.contains(app.hover) || pinned {
            p.circle(pin_r.center(), 14.0, pal.chip);
        }
        pin_star(p, pin_r.center(), 9.0, pinned, pal);
        app.hits.push_semantic(
            pin_r,
            format!("pin:{i}"),
            HitMeta::button(format!(
                "{} {} {}",
                if pinned { "Unpin" } else { "Pin" },
                city.name,
                city.country
            ))
            .role(ui::Role::ToggleButton)
            .checked(pinned),
        );
    }
}

/// Five-point star, filled when pinned, outlined otherwise.
/// Drawn vector shape, like the day-part icons (no emoji).
fn pin_star(p: &mut Painter, c: Point, radius: f32, filled: bool, pal: &Pal) {
    let mut points = Vec::with_capacity(10);
    for k in 0..10 {
        let r = if k % 2 == 0 { radius } else { radius * 0.45 };
        let a = -std::f32::consts::FRAC_PI_2 + k as f32 * std::f32::consts::TAU / 10.0;
        points.push(Point::new(c.x + a.cos() * r, c.y + a.sin() * r));
    }
    if filled {
        p.polygon(&points, CRAB);
    } else {
        for k in 0..10 {
            p.line(points[k], points[(k + 1) % 10], 1.6, pal.faint);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_stopwatch_tab(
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
    let now_ms = app.time.now_ms();
    let left_w = (w * 0.52).min(620.0);
    let card_r = Rect::new(x, y, left_w, h);
    chrome::card(p, card_r, pal, glass);
    let elapsed = app.stopwatch.elapsed_ms(now_ms);
    let label = format_duration_ms(elapsed, true);
    let mut size = 76.0;
    while size > 36.0 && text.width(&label, size) > left_w - 48.0 {
        size -= 4.0;
    }
    text.draw_center(
        p,
        &label,
        x + left_w / 2.0,
        y + h * 0.42,
        size,
        pal.ink,
        true,
    );
    let state = if app.stopwatch.is_running() {
        "Running"
    } else if elapsed > 0 {
        "Paused"
    } else {
        "Ready"
    };
    text.draw_center(
        p,
        state,
        x + left_w / 2.0,
        y + h * 0.42 + 34.0,
        14.0,
        pal.muted,
        false,
    );
    // Controls.
    let bw = 132.0;
    let by = y + h * 0.42 + 64.0;
    let start_r = Rect::new(x + left_w / 2.0 - bw - 12.0, by, bw, 46.0);
    chrome::button(
        text,
        p,
        start_r,
        if app.stopwatch.is_running() {
            app.strings().pause
        } else if elapsed > 0 {
            app.strings().resume
        } else {
            app.strings().start
        },
        Btn::Accent,
        pal,
        start_r.contains(app.hover),
        16.0,
    );
    app.hits.push_semantic(
        start_r,
        "sw-toggle",
        HitMeta::button(if app.stopwatch.is_running() {
            "Pause stopwatch"
        } else if elapsed > 0 {
            "Resume stopwatch"
        } else {
            "Start stopwatch"
        })
        .shortcut("Space"),
    );
    let lap_r = Rect::new(x + left_w / 2.0 + 12.0, by, bw, 46.0);
    chrome::button(
        text,
        p,
        lap_r,
        app.strings().lap,
        if elapsed > 0 {
            Btn::Normal
        } else {
            Btn::Disabled
        },
        pal,
        lap_r.contains(app.hover),
        16.0,
    );
    if elapsed > 0 {
        app.hits
            .push_semantic(lap_r, "sw-lap", HitMeta::button("Record lap").shortcut("L"));
    }
    let reset_r = Rect::new(x + left_w / 2.0 - 56.0, by + 58.0, 112.0, 36.0);
    chrome::button(
        text,
        p,
        reset_r,
        app.strings().reset,
        Btn::Ghost,
        pal,
        reset_r.contains(app.hover),
        14.0,
    );
    app.hits
        .push_semantic(reset_r, "sw-reset", HitMeta::button("Reset stopwatch"));
    if let (Some(fast), Some(slow), Some(avg)) = (
        app.stopwatch.fastest_lap(),
        app.stopwatch.slowest_lap(),
        app.stopwatch.average_lap_ms(),
    ) {
        if app.stopwatch.laps.len() > 1 {
            let stats = format!(
                "Fastest lap {} · Slowest lap {} · Average {}",
                fast.index,
                slow.index,
                format_duration_ms(avg, true)
            );
            text.draw_center(
                p,
                &stats,
                x + left_w / 2.0,
                by + 126.0,
                13.0,
                pal.muted,
                false,
            );
            if let (Some((_, _, _, spread)), Some(projected)) = (
                app.stopwatch.lap_stats(),
                app.stopwatch.projected_total_ms(10),
            ) {
                text.draw_center(
                    p,
                    &format!(
                        "Spread (stdev) {} · Projected 10 laps {} at average pace",
                        format_duration_ms(spread, true),
                        format_duration_ms(projected, true)
                    ),
                    x + left_w / 2.0,
                    by + 150.0,
                    12.5,
                    pal.faint,
                    false,
                );
            }
            if let Some(insights) = app.stopwatch.lap_insights() {
                let trend = match insights.trend_ms {
                    Some(t) if t < 0 => format!(
                        "negative split (second half {} faster)",
                        format_duration_ms(-t, true)
                    ),
                    Some(t) if t > 0 => {
                        format!("second half {} slower", format_duration_ms(t, true))
                    }
                    _ => "even halves".to_string(),
                };
                text.draw_center(
                    p,
                    &format!(
                        "Median {} · Consistency {:.0}% · {}",
                        format_duration_ms(insights.median_ms, true),
                        insights.consistency_percent,
                        trend
                    ),
                    x + left_w / 2.0,
                    by + 174.0,
                    12.5,
                    pal.faint,
                    false,
                );
            }
        }
    }

    // Laps panel.
    let lx = x + left_w + 16.0;
    let lw = x + w - lx;
    let panel = Rect::new(lx, y, lw, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(text, p, app.strings().laps, lx + 16.0, y + 28.0, pal);
    if app.stopwatch.laps.is_empty() {
        let lines = text.wrap(app.strings().no_laps, 13.0, lw - 32.0, 4);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                lx + 16.0,
                y + 62.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        return;
    }
    let fastest = app.stopwatch.fastest_lap().map(|l| l.index);
    let slowest = app.stopwatch.slowest_lap().map(|l| l.index);
    text.draw(p, app.strings().lap, lx + 20.0, y + 56.0, 12.0, pal.faint);
    text.draw_right(p, "Split", lx + lw * 0.50, y + 56.0, 12.0, pal.faint, false);
    text.draw_right(
        p,
        "Vs fastest",
        lx + lw * 0.76,
        y + 56.0,
        12.0,
        pal.faint,
        false,
    );
    text.draw_right(p, "Total", lx + lw - 20.0, y + 56.0, 12.0, pal.faint, false);
    let deltas = app.stopwatch.lap_deltas_ms();
    let mut shown_laps = 0usize;
    let mut cy = y + 66.0;
    for lap in app.stopwatch.laps.iter().rev() {
        if cy + 36.0 > y + h - 8.0 {
            break;
        }
        let row = Rect::new(lx + 10.0, cy, lw - 20.0, 34.0);
        let tag = if Some(lap.index) == fastest && app.stopwatch.laps.len() > 1 {
            Some(("Fastest", pal.good))
        } else if Some(lap.index) == slowest && app.stopwatch.laps.len() > 1 {
            Some(("Slowest", pal.danger))
        } else {
            None
        };
        chrome::list_row(p, row, pal, false, tag.is_some());
        text.draw_bold(
            p,
            &lap.index.to_string(),
            lx + 20.0,
            cy + 23.0,
            14.0,
            pal.ink,
        );
        if let Some((label, color)) = tag {
            text.draw(p, label, lx + 52.0, cy + 23.0, 12.0, color);
        }
        text.draw_right(
            p,
            &format_duration_ms(lap.lap_ms, true),
            lx + lw * 0.50,
            cy + 23.0,
            14.0,
            pal.ink,
            false,
        );
        // A forged index-0 lap underflowed lap.index - 1
        // (proof 23); it has no delta to show.
        let delta = lap
            .index
            .checked_sub(1)
            .and_then(|i| deltas.get(i).copied())
            .unwrap_or(0);
        text.draw_right(
            p,
            &if delta == 0 {
                "—".to_string()
            } else {
                format!("+{}", format_duration_ms(delta, true))
            },
            lx + lw * 0.76,
            cy + 23.0,
            13.0,
            if delta == 0 { pal.good } else { pal.muted },
            false,
        );
        text.draw_right(
            p,
            &format_duration_ms(lap.total_ms, true),
            lx + lw - 20.0,
            cy + 23.0,
            14.0,
            pal.muted,
            false,
        );
        cy += 38.0;
        shown_laps += 1;
    }
    if let Some(note) = hidden_note(shown_laps, app.stopwatch.laps.len(), "laps") {
        text.draw(p, &note, lx + 16.0, y + h - 14.0, 12.0, pal.muted);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_timer_tab(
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
    let now_ms = app.time.now_ms();
    chrome::heading(text, p, app.strings().quick_timers, x, y + 18.0, pal);
    let mut cx = x;
    for (i, (label, _)) in TIMER_PRESETS.iter().enumerate() {
        let bw = text.width(label, 13.5) + 44.0;
        let r = Rect::new(cx, y + 30.0, bw, 36.0);
        chrome::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.5,
        );
        app.hits.push_semantic(
            r,
            format!("preset:{i}"),
            HitMeta::button(format!("Start {label} timer")),
        );
        cx += bw + 10.0;
    }
    // Custom timer row.
    let cy = y + 82.0;
    text.draw(p, "Custom:", x, cy + 24.0, 14.0, pal.muted);
    let mut cx = x + 76.0;
    for (label, step) in [("-10", -10i64), ("-1", -1), ("+1", 1), ("+10", 10)] {
        let r = Rect::new(cx, cy, 60.0, 36.0);
        chrome::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.5,
        );
        app.hits.push_semantic(
            r,
            format!("custom-step:{step}"),
            HitMeta::button(format!(
                "{} custom timer by {} minutes",
                if step < 0 { "Decrease" } else { "Increase" },
                step.unsigned_abs()
            )),
        );
        cx += 68.0;
    }
    let value = format!("{} min", app.custom_minutes);
    text.draw_bold(p, &value, cx + 6.0, cy + 24.0, 16.0, pal.ink);
    cx += text.width(&value, 16.0) + 26.0;
    let add_r = Rect::new(cx, cy, 110.0, 36.0);
    chrome::button(
        text,
        p,
        add_r,
        "Add timer",
        Btn::Accent,
        pal,
        add_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        add_r,
        "custom-add",
        HitMeta::button(format!("Add {} minute timer", app.custom_minutes)),
    );
    // Typed duration / label / repeat cycles for the custom
    // timer (second row). Empty duration = stepper minutes;
    // empty label = auto label.
    let fy = cy + 44.0;
    let dur_r = Rect::new(x + 76.0, fy, 190.0, 36.0);
    p.rounded_rect(dur_r, 9.0, pal.field);
    p.border(
        dur_r,
        9.0,
        if app.custom_duration_focus { 1.8 } else { 1.0 },
        if app.custom_duration_focus {
            CRAB
        } else {
            pal.border
        },
    );
    let dur_shown = if app.custom_duration.is_empty() {
        "Duration: 1h30m / 1:30".to_string()
    } else {
        format!(
            "{}{}",
            app.custom_duration,
            if app.custom_duration_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&dur_shown, 13.5, dur_r.width() - 24.0),
        dur_r.x() + 12.0,
        fy + 23.0,
        13.5,
        if app.custom_duration.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        dur_r,
        "custom-duration",
        HitMeta::button("Custom timer duration, like 1h30m or 1:30").role(ui::Role::TextField),
    );
    let label_r = Rect::new(x + 278.0, fy, 230.0, 36.0);
    p.rounded_rect(label_r, 9.0, pal.field);
    p.border(
        label_r,
        9.0,
        if app.custom_label_focus { 1.8 } else { 1.0 },
        if app.custom_label_focus {
            CRAB
        } else {
            pal.border
        },
    );
    let label_shown = if app.custom_label.is_empty() {
        "Label (optional)".to_string()
    } else {
        format!(
            "{}{}",
            app.custom_label,
            if app.custom_label_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&label_shown, 13.5, label_r.width() - 24.0),
        label_r.x() + 12.0,
        fy + 23.0,
        13.5,
        if app.custom_label.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        label_r,
        "custom-label",
        HitMeta::button("Custom timer label").role(ui::Role::TextField),
    );
    let cycles_r = Rect::new(x + 520.0, fy, 150.0, 36.0);
    let cycles_label = if app.custom_cycles == 1 {
        "Repeat: once".to_string()
    } else {
        format!("Repeat: {} cycles", app.custom_cycles)
    };
    chrome::button(
        text,
        p,
        cycles_r,
        &cycles_label,
        Btn::Normal,
        pal,
        cycles_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        cycles_r,
        "custom-cycles",
        HitMeta::button(format!(
            "Custom timer repeat cycles, currently {}",
            app.custom_cycles
        )),
    );

    // Timer cards grid.
    let gy = cy + 100.0;
    if app.timers.is_empty() {
        let lines = text.wrap(app.strings().no_timers, 14.0, w - 32.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x, gy + 24.0 + i as f32 * 21.0, 14.0, pal.muted);
        }
        return;
    }
    let cols = 3;
    let gap = 14.0;
    let cw = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    let chh = 192.0;
    for (i, timer) in app.timers.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let r = Rect::new(
            x + col as f32 * (cw + gap),
            gy + row as f32 * (chh + gap),
            cw,
            chh,
        );
        if r.y() + chh > y + h {
            if let Some(note) = hidden_note(i, app.timers.len(), "timers") {
                text.draw(p, &note, x, y + h - 6.0, 12.5, pal.muted);
            }
            break;
        }
        chrome::card(p, r, pal, glass);
        if timer.state == TimerState::Finished {
            p.border(r, 10.0, 2.0, CRAB);
        }
        text.draw_bold(
            p,
            &text.fit(&sanitize_display(&timer.label, "Timer"), 15.0, cw - 90.0),
            r.x() + 16.0,
            r.y() + 30.0,
            15.0,
            pal.ink,
        );
        let state_label = match timer.state {
            TimerState::Idle => "Ready".to_string(),
            TimerState::Running => "Running".to_string(),
            TimerState::Paused => "Paused".to_string(),
            TimerState::Finished => "Finished".to_string(),
        };
        let state_label = if timer.cycles_total > 1 {
            format!(
                "{state_label} · cycle {}/{}",
                timer.cycles_done.saturating_add(1).min(timer.cycles_total),
                timer.cycles_total
            )
        } else {
            state_label
        };
        text.draw_right(
            p,
            &state_label,
            r.x() + cw - 16.0,
            r.y() + 30.0,
            12.5,
            if timer.state == TimerState::Finished {
                CRAB
            } else {
                pal.muted
            },
            timer.state == TimerState::Finished,
        );
        let remaining = format_duration_ms(timer.remaining_ms(now_ms), false);
        text.draw_center(
            p,
            &remaining,
            r.x() + cw / 2.0,
            r.y() + 92.0,
            44.0,
            pal.ink,
            true,
        );
        // Progress bar.
        let bar = Rect::new(r.x() + 16.0, r.y() + 108.0, cw - 32.0, 8.0);
        p.rounded_rect(bar, 4.0, pal.chip);
        let frac = timer.progress(now_ms);
        if frac > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), (bar.width() * frac).max(8.0), 8.0),
                4.0,
                CRAB,
            );
        }
        // Projected finish across all remaining cycles: exact
        // while running, labelled as a resume/start-now
        // projection otherwise.
        if let Some(finish_ms) = timer.projected_finish_ms(now_ms) {
            let finish = civil_from_unix(finish_ms.div_euclid(1000), app.offset_min);
            let day_note = if finish_ms - now_ms > 86_400_000 {
                format!(
                    "{} ",
                    ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][finish.weekday as usize]
                )
            } else {
                String::new()
            };
            let qualifier = match timer.state {
                TimerState::Running => String::new(),
                TimerState::Paused => " if resumed now".to_string(),
                _ => " if started now".to_string(),
            };
            text.draw_center(
                p,
                &text.fit(
                    &format!(
                        "{} {day_note}{} ({}){qualifier}",
                        app.strings().finishes,
                        format_time(&finish, app.hour12, false),
                        format_relative_secs((finish_ms - now_ms).div_euclid(1000))
                    ),
                    12.0,
                    cw - 32.0,
                ),
                r.x() + cw / 2.0,
                r.y() + 134.0,
                12.0,
                pal.muted,
                false,
            );
        }
        let bw = (cw - 32.0 - 24.0) / 4.0;
        let by = r.y() + chh - 48.0;
        let toggle_label = match timer.state {
            TimerState::Running => app.strings().pause,
            TimerState::Paused => app.strings().resume,
            TimerState::Finished => app.strings().restart,
            TimerState::Idle => app.strings().start,
        };
        for (j, (label, action, style)) in [
            (toggle_label, "toggle", Btn::Accent),
            ("+1 min", "extend", Btn::Normal),
            (app.strings().reset, "reset", Btn::Normal),
            ("Delete", "delete", Btn::Danger),
        ]
        .iter()
        .enumerate()
        {
            let br = Rect::new(r.x() + 16.0 + j as f32 * (bw + 8.0), by, bw, 34.0);
            chrome::button(
                text,
                p,
                br,
                label,
                *style,
                pal,
                br.contains(app.hover),
                13.0,
            );
            app.hits.push_semantic(
                br,
                format!("timer-{action}:{}", timer.id),
                HitMeta::button(format!(
                    "{label} timer {}",
                    sanitize_display(&timer.label, "Timer")
                )),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_focus_tab(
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
    let now_ms = app.time.now_ms();
    let left_w = (w * 0.56).min(680.0);
    let card_r = Rect::new(x, y, left_w, h);
    chrome::card(p, card_r, pal, glass);
    let center = Point::new(x + left_w / 2.0, y + h * 0.40);
    let radius = (left_w / 2.0 - 70.0).min(h * 0.30).max(90.0);
    // Progress ring: track + elapsed arc (segmented polyline).
    p.circle_border(center, radius, 14.0, pal.chip);
    let frac = app.focus.progress(now_ms);
    if frac > 0.001 {
        let steps = 96;
        let mut prev: Option<Point> = None;
        for i in 0..=steps {
            let t = i as f32 / steps as f32 * frac;
            let a = -std::f32::consts::FRAC_PI_2 + t * std::f32::consts::TAU;
            let pt = Point::new(center.x + a.cos() * radius, center.y + a.sin() * radius);
            if let Some(prev) = prev {
                p.line(prev, pt, 14.0, CRAB);
            }
            prev = Some(pt);
        }
    }
    let phase_color = match app.focus.phase {
        FocusPhase::Focus => CRAB,
        _ => chrome::hex(0x1f7a4d),
    };
    text.draw_center(
        p,
        app.focus.phase.label(),
        center.x,
        center.y - 34.0,
        17.0,
        phase_color,
        true,
    );
    let remaining = format_duration_ms(app.focus.remaining_ms(now_ms), false);
    text.draw_center(
        p,
        &remaining,
        center.x,
        center.y + 22.0,
        56.0,
        pal.ink,
        true,
    );
    let state = match app.focus.state {
        TimerState::Running => "Running",
        TimerState::Paused => "Paused",
        TimerState::Finished => "Finished",
        TimerState::Idle => "Ready",
    };
    text.draw_center(p, state, center.x, center.y + 52.0, 14.0, pal.muted, false);
    // Cycle dots for the current set. A forged cycle count
    // drove an unbounded dot loop (proof 23); valid focus
    // configs cap at 12, so draw at most that many.
    let cycles = (app.focus.cycles_before_long as usize).min(12);
    let dot_gap = 26.0;
    let dots_x = center.x - (cycles.saturating_sub(1)) as f32 * dot_gap / 2.0;
    for i in 0..cycles {
        let c = Point::new(dots_x + i as f32 * dot_gap, y + h * 0.40 + radius + 42.0);
        if (i as u32) < app.focus.completed_in_set {
            p.circle(c, 7.0, CRAB);
        } else {
            p.circle_border(c, 7.0, 2.0, pal.muted);
        }
    }
    text.draw_center(
        p,
        &format!(
            "Session {} of {} in this set",
            app.focus
                .completed_in_set
                .saturating_add(1)
                .min(app.focus.cycles_before_long),
            app.focus.cycles_before_long
        ),
        center.x,
        y + h * 0.40 + radius + 72.0,
        13.0,
        pal.muted,
        false,
    );
    // Controls.
    let by = y + h - 68.0;
    let toggle_label = match app.focus.state {
        TimerState::Running => app.strings().pause,
        TimerState::Paused => app.strings().resume,
        _ => app.strings().start,
    };
    let mut bx = center.x - 212.0;
    for (label, id, style, bw) in [
        (toggle_label, "focus-toggle", Btn::Accent, 150.0),
        (app.strings().skip_phase, "focus-skip", Btn::Normal, 132.0),
        (app.strings().reset_set, "focus-reset", Btn::Normal, 132.0),
    ] {
        let r = Rect::new(bx, by, bw, 42.0);
        chrome::button(text, p, r, label, style, pal, r.contains(app.hover), 14.5);
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(match id {
                "focus-toggle" => format!("{label} focus session"),
                "focus-skip" => "Skip focus phase".to_string(),
                _ => "Reset focus set".to_string(),
            }),
        );
        bx += bw + 12.0;
    }

    // Right: configuration + totals.
    let rx = x + left_w + 16.0;
    let rw = x + w - rx;
    let right = Rect::new(rx, y, rw, h);
    chrome::card(p, right, pal, glass);
    chrome::heading(text, p, app.strings().focus_cycle, rx + 20.0, y + 32.0, pal);
    let mut cy = y + 56.0;
    for (label, value, key, step) in [
        (
            "Focus",
            format!("{} min", app.focus.focus_minutes),
            "focus",
            5i64,
        ),
        (
            "Short break",
            format!("{} min", app.focus.short_break_minutes),
            "short",
            1,
        ),
        (
            "Long break",
            format!("{} min", app.focus.long_break_minutes),
            "long",
            5,
        ),
        (
            "Sessions per set",
            format!("{}", app.focus.cycles_before_long),
            "cycles",
            1,
        ),
    ] {
        text.draw(p, label, rx + 20.0, cy + 22.0, 14.0, pal.muted);
        text.draw_bold(p, &value, rx + 170.0, cy + 22.0, 15.0, pal.ink);
        let mut bx = rx + rw - 96.0;
        for (sign, delta) in [("-", -step), ("+", step)] {
            let r = Rect::new(bx, cy, 40.0, 32.0);
            // Small custom button: chrome padding truncates +/-.
            p.rounded_rect(
                r,
                8.0,
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, 8.0, 1.0, pal.border);
            text.draw_center(p, sign, bx + 20.0, cy + 21.0, 15.0, pal.ink, true);
            app.hits.push_semantic(
                r,
                format!("focus-step:{key}:{delta}"),
                HitMeta::button(format!(
                    "{} {label} (currently {value})",
                    if delta < 0 { "Decrease" } else { "Increase" }
                )),
            );
            bx += 46.0;
        }
        cy += 48.0;
    }
    cy += 10.0;
    p.line(
        Point::new(rx + 20.0, cy),
        Point::new(rx + rw - 20.0, cy),
        1.0,
        pal.border,
    );
    cy += 18.0;
    chrome::heading(text, p, app.strings().totals, rx + 20.0, cy + 14.0, pal);
    cy += 34.0;
    let (today_done, today_ms) = app.focus.today_totals(app.local_day());
    for (label, value) in [
        (
            "Focus sessions completed",
            format!("{}", app.focus.completed_total),
        ),
        (
            "Focused time (completed)",
            format_duration_ms(app.focus.focused_ms_total, false),
        ),
        ("Completed today", format!("{today_done}")),
        ("Focused today", format_duration_ms(today_ms, false)),
    ] {
        text.draw(p, label, rx + 20.0, cy + 16.0, 13.5, pal.muted);
        text.draw_right(p, &value, rx + rw - 20.0, cy + 16.0, 15.0, pal.ink, true);
        cy += 36.0;
    }
    // Daily goal of two full sets, with the earliest-finish
    // ETA if phases run back to back.
    {
        let goal_sessions = app.focus.cycles_before_long.saturating_mul(2).max(1);
        let goal = app
            .focus
            .goal_progress(app.local_day(), goal_sessions, now_ms);
        let eta = match goal.eta_ms {
            Some(eta_ms) => format!(
                " · done by {} back to back",
                format_time(
                    &civil_from_unix(eta_ms.div_euclid(1000), app.offset_min),
                    app.hour12,
                    false
                )
            ),
            None => " · goal met".to_string(),
        };
        text.draw(
            p,
            &format!(
                "Daily goal ({goal_sessions} sessions): {:.0}%{eta}",
                goal.percent
            ),
            rx + 20.0,
            cy + 16.0,
            12.5,
            pal.muted,
        );
        cy += 30.0;
    }
    // Back-to-back plan for the next phases and the set finish:
    // an earliest-finish projection, since real phases wait to
    // be started.
    if cy + 150.0 < y + h {
        cy += 10.0;
        chrome::heading(text, p, app.strings().plan, rx + 20.0, cy + 14.0, pal);
        cy += 34.0;
        let plan = app.focus.plan(now_ms, 3);
        let plan_line = plan
            .iter()
            .map(|entry| {
                format!(
                    "{} -> {}",
                    entry.phase.label(),
                    format_time(
                        &civil_from_unix(entry.ends_at_ms.div_euclid(1000), app.offset_min),
                        app.hour12,
                        false
                    )
                )
            })
            .collect::<Vec<_>>()
            .join(" · ");
        for line in text.wrap(&plan_line, 12.5, rw - 40.0, 3) {
            text.draw(p, &line, rx + 20.0, cy + 16.0, 12.5, pal.muted);
            cy += 20.0;
        }
        let set_finish = civil_from_unix(
            app.focus.set_finish_ms(now_ms).div_euclid(1000),
            app.offset_min,
        );
        text.draw(
            p,
            &format!(
                "Set finishes {} if phases run back to back",
                format_time(&set_finish, app.hour12, false)
            ),
            rx + 20.0,
            cy + 16.0,
            12.5,
            pal.muted,
        );
        cy += 26.0;
    }
    let note = text.wrap(
        "With --store, a running phase keeps counting across a restart and a paused phase keeps its remaining time. If a phase ends while Crabby Clock is closed, only that phase completes; the next waits for you to start it.",
        12.5,
        rw - 40.0,
        6,
    );
    for (i, line) in note.iter().enumerate() {
        text.draw(
            p,
            line,
            rx + 20.0,
            cy + 22.0 + i as f32 * 18.0,
            12.5,
            pal.faint,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_alarms_tab(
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
    let editor_w = 360.0;
    let list_w = w - editor_w - 16.0;
    chrome::heading(text, p, app.strings().alarms, x, y + 18.0, pal);
    text.draw_right(
        p,
        "Ring only while the app runs",
        x + list_w,
        y + 18.0,
        12.0,
        pal.faint,
        false,
    );
    if app.alarms.is_empty() {
        let lines = text.wrap(app.strings().no_alarms, 14.0, list_w - 16.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x, y + 56.0 + i as f32 * 21.0, 14.0, pal.muted);
        }
    }
    let mut cy = y + 32.0;
    for (alarm_index, alarm) in app.alarms.clone().into_iter().enumerate() {
        let r = Rect::new(x, cy, list_w, 84.0);
        if cy + 84.0 > y + h {
            if let Some(note) = hidden_note(alarm_index, app.alarms.len(), "alarms") {
                text.draw(p, &note, x, y + h - 6.0, 12.5, pal.muted);
            }
            break;
        }
        chrome::card(p, r, pal, glass);
        if app.edit_id == Some(alarm.id) {
            p.border(r, 10.0, 1.6, CRAB);
        }
        let ink = if alarm.enabled { pal.ink } else { pal.faint };
        text.draw_bold(
            p,
            &alarm.time_label(),
            r.x() + 18.0,
            r.y() + 44.0,
            32.0,
            ink,
        );
        text.draw_bold(
            p,
            &text.fit(
                &sanitize_display(&alarm.label, "Alarm"),
                15.0,
                list_w - 320.0,
            ),
            r.x() + 140.0,
            r.y() + 34.0,
            15.0,
            ink,
        );
        let next = if alarm.enabled {
            match alarm.next_trigger(now, app.offset_min) {
                Some(t) => format!(
                    "{} · in {}",
                    alarm.repeat_label(),
                    format_remaining(t - now)
                ),
                None => alarm.repeat_label(),
            }
        } else {
            format!("{} · off", alarm.repeat_label())
        };
        text.draw(p, &next, r.x() + 140.0, r.y() + 58.0, 12.5, pal.muted);
        if alarm.snooze_until_unix.map(|s| s > now).unwrap_or(false) {
            let label = format!(
                "Snoozed until {}",
                format_time(
                    &civil_from_unix(alarm.snooze_until_unix.unwrap(), app.offset_min),
                    app.hour12,
                    false
                )
            );
            text.draw(p, &label, r.x() + 140.0, r.y() + 76.0, 12.0, CRAB);
        }
        // Toggle switch.
        let sw = Rect::new(r.x() + list_w - 232.0, r.y() + 26.0, 52.0, 30.0);
        p.rounded_rect(sw, 15.0, if alarm.enabled { CRAB } else { pal.chip });
        p.border(sw, 15.0, 1.0, pal.border);
        let knob_x = if alarm.enabled {
            sw.x() + sw.width() - 15.0
        } else {
            sw.x() + 15.0
        };
        p.circle(Point::new(knob_x, sw.y() + 15.0), 11.0, Color::WHITE);
        app.hits.push_semantic(
            sw,
            format!("alarm-toggle:{}", alarm.id),
            HitMeta::button(format!(
                "Alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            ))
            .role(ui::Role::ToggleButton)
            .checked(alarm.enabled),
        );
        let edit_r = Rect::new(r.x() + list_w - 172.0, r.y() + 24.0, 72.0, 34.0);
        chrome::button(
            text,
            p,
            edit_r,
            "Edit",
            Btn::Normal,
            pal,
            edit_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            edit_r,
            format!("alarm-edit:{}", alarm.id),
            HitMeta::button(format!(
                "Edit alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            )),
        );
        let del_r = Rect::new(r.x() + list_w - 92.0, r.y() + 24.0, 84.0, 34.0);
        chrome::button(
            text,
            p,
            del_r,
            "Delete",
            Btn::Danger,
            pal,
            del_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            del_r,
            format!("alarm-delete:{}", alarm.id),
            HitMeta::button(format!(
                "Delete alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            )),
        );
        cy += 96.0;
    }

    // Editor panel.
    let ex = x + list_w + 16.0;
    let panel = Rect::new(ex, y, editor_w, h);
    chrome::card(p, panel, pal, glass);
    chrome::heading(
        text,
        p,
        if app.edit_id.is_some() {
            "Edit alarm"
        } else {
            "New alarm"
        },
        ex + 18.0,
        y + 30.0,
        pal,
    );
    // Time steppers.
    let time_label = format!("{:02}:{:02}", app.edit_hour, app.edit_minute);
    text.draw_center(
        p,
        &time_label,
        ex + editor_w / 2.0,
        y + 104.0,
        52.0,
        pal.ink,
        true,
    );
    for (label, id, dx) in [
        ("+1 h", "edit-hour-up", -162.0),
        ("-1 h", "edit-hour-down", -162.0),
        ("+5 min", "edit-min-up", 82.0),
        ("-5 min", "edit-min-down", 82.0),
    ] {
        let dy = if id.ends_with("up") { 52.0 } else { 94.0 };
        let r = Rect::new(ex + editor_w / 2.0 + dx, y + dy, 80.0, 36.0);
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
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(match id {
                "edit-hour-up" => "Increase alarm hour",
                "edit-hour-down" => "Decrease alarm hour",
                "edit-min-up" => "Increase alarm minutes by 5",
                _ => "Decrease alarm minutes by 5",
            }),
        );
    }
    // Label field.
    text.draw(p, "Label", ex + 18.0, y + 168.0, 13.0, pal.muted);
    let field = Rect::new(ex + 18.0, y + 178.0, editor_w - 36.0, 40.0);
    p.rounded_rect(field, 9.0, pal.field);
    p.border(
        field,
        9.0,
        if app.focus_label { 1.8 } else { 1.0 },
        if app.focus_label { CRAB } else { pal.border },
    );
    let shown = if app.edit_label.is_empty() {
        "Alarm".to_string()
    } else {
        sanitize_display(&app.edit_label, "Alarm")
    };
    let shown = text.fit(&shown, 15.0, editor_w - 64.0);
    text.draw(
        p,
        &shown,
        field.x() + 14.0,
        field.y() + 26.0,
        15.0,
        if app.edit_label.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        field,
        "edit-label",
        HitMeta::button("Alarm label").role(ui::Role::TextField),
    );
    // Day toggles (Sunday first to match the model).
    text.draw(p, "Repeat", ex + 18.0, y + 250.0, 13.0, pal.muted);
    let day_labels = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
    let dw = (editor_w - 36.0 - 36.0) / 7.0;
    for (i, label) in day_labels.iter().enumerate() {
        let r = Rect::new(ex + 18.0 + i as f32 * (dw + 6.0), y + 262.0, dw, 40.0);
        let on = app.edit_days[i];
        // Manual button: chrome padding truncates 2-letter labels.
        p.rounded_rect(
            r,
            8.0,
            if on {
                CRAB
            } else if r.contains(app.hover) {
                pal.card_sel
            } else {
                pal.key
            },
        );
        p.border(r, 8.0, 1.0, pal.border);
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            13.5,
            if on { Color::WHITE } else { pal.ink },
            on,
        );
        app.hits.push_semantic(
            r,
            format!("edit-day:{i}"),
            HitMeta::button(format!(
                "Repeat on {}",
                [
                    "Sunday",
                    "Monday",
                    "Tuesday",
                    "Wednesday",
                    "Thursday",
                    "Friday",
                    "Saturday"
                ][i]
            ))
            .role(ui::Role::ToggleButton)
            .checked(on)
            .group("Repeat days"),
        );
    }
    let repeat_note = if app.edit_days.iter().all(|d| !d) {
        "One-shot: rings at the next occurrence, then turns off."
    } else {
        "Repeats on the selected days."
    };
    text.draw(p, repeat_note, ex + 18.0, y + 330.0, 12.5, pal.muted);
    // Next-up schedule: merged occurrences across enabled alarms.
    {
        let ny = y + 356.0;
        if ny + 120.0 < y + h - 104.0 {
            chrome::heading(text, p, app.strings().next_up, ex + 18.0, ny, pal);
            let upcoming = app.upcoming_alarms();
            if upcoming.is_empty() {
                text.draw(
                    p,
                    app.strings().no_enabled_alarms,
                    ex + 18.0,
                    ny + 26.0,
                    12.5,
                    pal.muted,
                );
            }
            for (i, (when, label)) in upcoming.iter().take(4).enumerate() {
                let ry = ny + 28.0 + i as f32 * 30.0;
                let civil = civil_from_unix(*when, app.offset_min);
                text.draw_bold(
                    p,
                    &text.fit(label, 13.0, editor_w - 220.0),
                    ex + 18.0,
                    ry,
                    13.0,
                    pal.ink,
                );
                text.draw_right(
                    p,
                    &format!(
                        "{} {} · {}",
                        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][civil.weekday as usize],
                        format_time(&civil, app.hour12, false),
                        format_relative_secs(when - now)
                    ),
                    ex + editor_w - 18.0,
                    ry,
                    12.0,
                    pal.muted,
                    false,
                );
            }
            // Warn about alarms due within 10 minutes of each
            // other in the next day (likely double bookings).
            let collisions = alarm_collisions(&app.alarms, now, app.offset_min, 86_400, 600);
            if let Some(collision) = collisions.first() {
                let label_of = |id: u64| {
                    app.alarms
                        .iter()
                        .find(|a| a.id == id)
                        .map(|a| sanitize_display(&a.label, "Alarm"))
                        .unwrap_or_else(|| "Alarm".to_string())
                };
                let warning = format!(
                    "{} and {} ring {} apart — double booking?",
                    label_of(collision.first_id),
                    label_of(collision.second_id),
                    format_remaining(collision.gap_secs)
                );
                for (i, line) in text
                    .wrap(&warning, 12.0, editor_w - 36.0, 2)
                    .iter()
                    .enumerate()
                {
                    text.draw(p, line, ex + 18.0, ny + 152.0 + i as f32 * 17.0, 12.0, CRAB);
                }
            }
        }
    }
    let save_r = Rect::new(ex + 18.0, y + h - 104.0, editor_w - 36.0, 44.0);
    chrome::button(
        text,
        p,
        save_r,
        if app.edit_id.is_some() {
            "Save alarm"
        } else {
            "Add alarm"
        },
        Btn::Accent,
        pal,
        save_r.contains(app.hover),
        15.0,
    );
    app.hits.push_semantic(
        save_r,
        "edit-save",
        HitMeta::button(if app.edit_id.is_some() {
            "Save alarm"
        } else {
            "Add alarm"
        }),
    );
    let new_r = Rect::new(ex + 18.0, y + h - 50.0, editor_w - 36.0, 36.0);
    chrome::button(
        text,
        p,
        new_r,
        "New alarm",
        Btn::Ghost,
        pal,
        new_r.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(new_r, "edit-new", HitMeta::button("New alarm"));
}

// ---------- args + main ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<PathBuf>,
    demo: bool,
    help: bool,
    tab: Option<usize>,
    store: Option<PathBuf>,
    offset_min: Option<i32>,
    now: Option<i64>,
    lang: Option<Locale>,
}

/// Split one argv entry at the first `=`, keeping a
/// non-UTF8 inline value intact for path flags. A
/// non-UTF8 key is an error, never a panic (the old
/// `std::env::args` panicked on invalid Unicode).
fn split_arg(arg: std::ffi::OsString) -> Result<(String, Option<std::ffi::OsString>), String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = arg.as_os_str().as_bytes();
        if let Some(pos) = bytes.iter().position(|b| *b == b'=') {
            let key = std::str::from_utf8(&bytes[..pos])
                .map_err(|_| "argument is not valid UTF-8".to_string())?
                .to_string();
            let value = std::ffi::OsString::from_vec(bytes[pos + 1..].to_vec());
            return Ok((key, Some(value)));
        }
        let key = arg
            .into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())?;
        Ok((key, None))
    }
    #[cfg(not(unix))]
    {
        let arg = arg
            .into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())?;
        match arg.split_once('=') {
            Some((k, v)) => Ok((k.to_string(), Some(v.into()))),
            None => Ok((arg, None)),
        }
    }
}

/// Canonical integer flag value: no `+`, no leading
/// zeros, no `-0` (proof 19).
fn parse_canonical_i64(v: &str) -> Option<i64> {
    let digits = v.strip_prefix('-').unwrap_or(v);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || v == "-0"
    {
        return None;
    }
    v.parse().ok()
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args_os().skip(1))
}

/// Strict flag parsing (proof 19): boolean flags take no
/// `=value` (`--demo=false` enabled demo), duplicate
/// single-value flags refuse instead of last-wins, a
/// value flag does not swallow the next flag as its
/// value, empty path values refuse, and `--demo`/
/// `--render` with an explicit `--store` refuse instead
/// of silently dropping the store.
fn parse_args_from<I, S>(argv: I) -> Result<Args, String>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut a = Args {
        theme: None,
        render: None,
        demo: false,
        help: false,
        tab: None,
        store: None,
        offset_min: None,
        now: None,
        lang: None,
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = argv.into_iter().map(Into::into).peekable();
    while let Some(arg) = it.next() {
        let (key, inline) = split_arg(arg)?;
        // Fetch a flag value: inline `=value`, else the
        // next entry unless it looks like another flag
        // (negative numbers for --offset-min/--now are
        // values, not flags).
        let mut value = |name: &str| -> Result<std::ffi::OsString, String> {
            if let Some(v) = &inline {
                if v.is_empty() {
                    return Err(format!("{name} needs a non-empty value"));
                }
                return Ok(v.clone());
            }
            match it.peek() {
                Some(next) => {
                    let text = next.to_string_lossy();
                    let looks_like_flag = text.starts_with("--")
                        && !(matches!(name, "--offset-min" | "--now")
                            && parse_canonical_i64(&text).is_some());
                    if looks_like_flag {
                        return Err(format!("{name} needs a value"));
                    }
                    Ok(it.next().unwrap())
                }
                None => Err(format!("{name} needs a value")),
            }
        };
        let mut text_value = |name: &str| -> Result<String, String> {
            value(name)?
                .into_string()
                .map_err(|_| format!("{name} value is not valid UTF-8"))
        };
        let mut once = |name: &'static str| -> Result<(), String> {
            if seen.contains(&name) {
                return Err(format!("{name} given more than once"));
            }
            seen.push(name);
            Ok(())
        };
        match key.as_str() {
            "--help" | "-h" | "--demo" => {
                if inline.is_some() {
                    return Err(format!("{key} takes no value"));
                }
                if key == "--demo" {
                    a.demo = true;
                } else {
                    a.help = true;
                }
            }
            "--theme" => {
                once("--theme")?;
                let v = text_value("--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => {
                once("--render")?;
                a.render = Some(PathBuf::from(value("--render")?));
            }
            "--locale" | "--lang" => {
                // --locale is the suite spelling (Leap-1);
                // --lang stays as a legacy alias. Both are
                // strict: unsupported/malformed exits 2.
                once("--locale")?;
                let v = text_value("--locale")?;
                a.lang = Some(Locale::parse_strict(&v).ok_or_else(|| {
                    format!("unknown locale {v:?} (en|es|de|fr|pt, regional tags ok)")
                })?);
            }
            "--tab" => {
                once("--tab")?;
                let v = text_value("--tab")?;
                a.tab = Some(match v.to_ascii_lowercase().as_str() {
                    "clock" => 0,
                    "stopwatch" => 1,
                    "timer" => 2,
                    "alarms" => 3,
                    "focus" => 4,
                    _ => return Err(format!("unknown tab {v:?}")),
                });
            }
            "--store" => {
                once("--store")?;
                a.store = Some(PathBuf::from(value("--store")?));
            }
            "--offset-min" => {
                once("--offset-min")?;
                let v = text_value("--offset-min")?;
                let n: i32 = parse_canonical_i64(&v)
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| format!("--offset-min needs minutes, got {v:?}"))?;
                // Real UTC offsets span -12:00..=+14:00; anything
                // wider is a typo that would skew every civil
                // conversion in the window.
                if !(-720..=840).contains(&n) {
                    return Err(format!("--offset-min must be within -720..=840, got {n}"));
                }
                a.offset_min = Some(n);
            }
            "--now" => {
                once("--now")?;
                let v = text_value("--now")?;
                let n: i64 = parse_canonical_i64(&v)
                    .ok_or_else(|| format!("--now needs Unix seconds, got {v:?}"))?;
                // 0000-01-01..=9999-12-31: outside this the
                // frozen millisecond clock and civil conversion
                // overflow instead of rendering.
                if !(-62_167_219_200..=253_402_300_799).contains(&n) {
                    return Err(format!("--now out of supported range: {n}"));
                }
                a.now = Some(n);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    if a.store.is_some() && (a.demo || a.render.is_some()) {
        return Err(
            "--store cannot be combined with --demo/--render (demo state is not persisted)".into(),
        );
    }
    Ok(a)
}

/// An env path value: empty means unset, not `Some("")`
/// (render panicked writing "", store silently never
/// saved; proof 19).
fn env_path_value(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// A theme env value: bogus refuses like the flag
/// instead of silently starting Light (proof 19).
fn env_theme_value(value: Option<String>) -> Result<Option<ThemeKind>, String> {
    match value {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Ok(None),
        Some(v) => chrome::theme_from_str(&v)
            .map(Some)
            .ok_or_else(|| format!("unknown CRABBY_CLOCK_THEME {v:?} (light|dark|glass)")),
    }
}

/// Day-length label from the wrapped-aware solar value:
/// a sunset past midnight (Reykjavik midsummer) read as
/// a negative length and rendered "now" (proof 19).
fn sun_day_length_label(sun: &SunTimes) -> String {
    match sun.day_length_min() {
        Some(minutes) => format_remaining((minutes * 60.0) as i64),
        None => "--".to_string(),
    }
}

const HELP: &str = "\
Crabby Clock — world clock, stopwatch, timers, alarms and focus

Usage: crabby-clock [--theme light|dark|glass] [--demo]
                    [--store PATH] [--offset-min N] [--now UNIX]
                    [--tab clock|stopwatch|timer|alarms|focus]
                    [--locale en|es|de|fr|pt] [--render out.png]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_CLOCK_THEME works too)
  --demo           Frozen demo clock with seeded data (labelled)
  --locale <tag>   UI language en|es|de|fr|pt, regional tags
                   ok; unsupported exits 2 (alias --lang;
                   default: CRABBY_CLOCK_LOCALE,
                   CRABBY_CLOCK_LANG, CRABBY_LOCALE, persisted
                   pref, LC_ALL, LANG, en)
  --store <path>   Persist alarms (incl. snooze), timers, focus,
                   stopwatch, pinned cities and preferences
                   (env CRABBY_CLOCK_STORE works too)
  --offset-min <n> Local UTC offset in minutes (default: env
                   CRABBY_TZ_OFFSET_SECS, else system date, else UTC)
  --now <unix>     Freeze the clock at this Unix time (QA)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (demo state; env CRABBY_CLOCK_RENDER too)
  --help           This text

World-clock DST uses current US/EU/AU/NZ/Egypt/Israel/Chile/Cuba rule families, not a
full timezone database. Alarms ring only while Crabby Clock
is running. Search filters cities; the star pins a city to
the top of the world list; stopwatch laps show the
gap to the fastest lap; ringing alarms snooze 5/10/30 min.
Next-up lists merged alarm occurrences; timer cards show the
projected finish across repeat cycles; the focus tab plans
the coming phases; city detail adds dawn/dusk, solar noon
and the following DST transition.
Env CRABBY_CLOCK_RENDER_STATE=stopwatch|alarms|city-search|
city-no-matches|ringing|alarm-snoozed|focus-break|a11y-focus|
world-sorted|world-pinned|timer-finished|focus-finished|focus-finished-while-closed|store-recovered|spanish|locale-fr|world-page2|timer-custom|clock-no-seconds
renders those states for screenshots.
Keyboard: Tab/Shift+Tab move focus, arrows move within the
tab strip and between controls, Enter/Space activates.
";

/// Drive the frozen demo app into a named screenshot state
/// (issue #11). Unknown names leave the demo untouched. Each
/// state goes through the same fields/actions the window uses,
/// so the render cannot show a state the app cannot reach.
fn apply_render_state(app: &mut App, state: &str) {
    match state {
        "stopwatch" => app.tab = 1,
        "alarms" => {
            app.tab = 3;
            if let Some(first) = app.alarms.first().map(|a| a.id) {
                app.activate(&format!("alarm-edit:{first}"));
            }
        }
        "city-search" => {
            app.tab = 0;
            app.city_query = "aus".into();
            app.city_search_focus = true;
            if let Some((i, _)) = app.visible_cities().first() {
                app.selected_city = *i;
            }
            app.status =
                "City search: name or country substring, Enter selects first match.".into();
        }
        "a11y-focus" => {
            app.tab = 1;
            app.status =
                "Keyboard focus on the stopwatch toggle. Tab moves, Enter or Space activates."
                    .into();
        }
        "ringing" => {
            app.tab = 3;
            app.ringing = app
                .alarms
                .iter()
                .find(|a| a.label.contains("medication"))
                .map(|a| a.id);
            app.status = "Alarm ringing: snooze 5, 10 or 30 minutes, or dismiss.".into();
        }
        "world-sorted" => {
            app.tab = 0;
            app.activate("sort-offset");
        }
        "world-pinned" => {
            app.tab = 0;
            // Pin through the real activation path so the
            // order and status are the user's, not staged.
            for name in ["Tokyo", "Mumbai"] {
                if let Some(i) = WORLD_CITIES.iter().position(|c| c.name == name) {
                    app.activate(&format!("pin:{i}"));
                }
            }
            app.status =
                "Tokyo and Mumbai pinned: pinned cities stay at the top and persist with --store."
                    .into();
        }
        "timer-finished" => {
            app.tab = 2;
            // Run the demo Tea timer past its end through the
            // real tick/poll path so the finished banner and
            // status are the ones a user would see.
            let now_ms = app.time.now_ms();
            if let Some(tea) = app.timers.iter_mut().find(|t| t.label == "Tea") {
                tea.start(now_ms - tea.duration_ms - 1_000);
            }
            app.tick();
        }
        "focus-finished" => {
            app.tab = 4;
            // Restart the demo focus phase already elapsed and
            // tick, so poll advances to the break and raises
            // the finished banner through the real path.
            let now_ms = app.time.now_ms();
            app.focus
                .start(now_ms - app.focus.phase_duration_ms() - 1_000);
            app.tick();
        }
        "focus-finished-while-closed" => {
            app.tab = 4;
            // Round-trip the demo focus through the real store
            // format and reopen after its end, so the banner,
            // armed break and totals are the restore path's,
            // not staged fields.
            let now_ms = app.time.now_ms();
            let text = serialize_store_full(
                &Store {
                    focus: Some(app.focus.clone()),
                    ..Store::default()
                },
                now_ms,
            );
            if let Ok(store) = deserialize_store_at(&text, now_ms + 20 * 60_000, app.offset_min) {
                if let Some(focus) = store.focus {
                    app.focus = focus;
                }
                app.focus_finished = store.focus_finished_while_closed;
            }
            app.status =
                "Focus finished while Crabby Clock was closed; short break is ready.".into();
        }
        "store-recovered" => {
            app.tab = 3;
            // Save the demo state through the real store,
            // corrupt the primary, and load it back, so the
            // alarms and status are the recovery path's, not
            // staged fields. The temp store is removed after.
            let now_ms = app.time.now_ms();
            let dir = std::env::temp_dir().join(format!(
                "crabby-clock-render-store-recovered-{}",
                std::process::id()
            ));
            let path = dir.join("clock.crabby");
            let store = Store {
                alarms: app.alarms.clone(),
                timers: app.timers.clone(),
                focus: Some(app.focus.clone()),
                pinned_cities: app.pinned_cities.clone(),
                stopwatch: Some(app.stopwatch.clone()),
                ..Store::default()
            };
            let recovered = save_store_full(&store, now_ms, &path)
                .and_then(|()| {
                    std::fs::write(&path, "crabby-clock-store 4\nbogus 1\n")
                        .map_err(|e| e.to_string())
                })
                .and_then(|()| load_store(&path, now_ms));
            match recovered {
                Ok(store) if store.recovered_from_backup => {
                    app.alarms = store.alarms;
                    app.timers = store.timers;
                    if let Some(focus) = store.focus {
                        app.focus = focus;
                    }
                    app.status =
                        "Store was unreadable; recovered from last-good backup clock.crabby.bak. Next save rewrites both."
                            .into();
                }
                _ => {
                    app.status = "Store recovery failed in render state.".into();
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
        "city-no-matches" => {
            app.tab = 0;
            app.city_query = "atlantis".into();
            app.city_search_focus = true;
            app.status = "No cities match that search. Clear it to see every city.".into();
        }
        "alarm-snoozed" => {
            app.tab = 3;
            app.ringing = app
                .alarms
                .iter()
                .find(|a| a.label.contains("medication"))
                .map(|a| a.id);
            app.activate("alarm-snooze:10");
        }
        "alarm-new" => {
            app.tab = 3;
            // Open the new-alarm editor through the real
            // activation path, pick weekend days and focus
            // the label field as a user starting an alarm.
            app.activate("edit-new");
            // Default editor days are weekdays; toggle them
            // off and the weekend on for a weekend alarm.
            for day in 1..=5 {
                app.activate(&format!("edit-day:{day}"));
            }
            app.activate("edit-day:0");
            app.activate("edit-day:6");
            app.activate("edit-label");
        }
        "focus-paused" => {
            app.tab = 4;
            // Pause the running demo focus phase through the
            // real toggle so remaining time and status are
            // the paused user's.
            app.activate("focus-toggle");
        }
        "24-hour" => {
            app.tab = 0;
            // Toggle the demo's 12-hour preference through
            // the real activation so every digital time and
            // the toggle state render in 24-hour form.
            app.activate("hour12");
        }
        "spanish" => {
            app.locale = Locale::Es;
            app.hour12 = false;
            app.tab = 0;
        }
        "locale-fr" => {
            app.locale = Locale::Fr;
            app.hour12 = false;
            app.tab = 0;
        }
        "world-page2" => {
            app.tab = 0;
            app.city_page = 1;
        }
        "timer-custom" => {
            app.tab = 2;
            app.custom_duration = "1h30m".into();
            app.custom_label = "Deep work".into();
            app.custom_cycles = 3;
        }
        "clock-no-seconds" => {
            app.tab = 0;
            app.show_seconds = false;
        }
        "focus-break" => {
            app.tab = 4;
            app.activate("focus-skip");
            let now_ms = app.time.now_ms();
            app.focus.start(now_ms - 123_000);
            app.status = "Short break running. It waits for you to start the next focus.".into();
        }
        _ => {}
    }
}

fn main() {
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-clock: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    let kind = match args.theme {
        Some(kind) => kind,
        None => match env_theme_value(std::env::var("CRABBY_CLOCK_THEME").ok()) {
            Ok(kind) => kind.unwrap_or(ThemeKind::Light),
            Err(e) => {
                eprintln!("crabby-clock: {e}");
                std::process::exit(2);
            }
        },
    };
    let render = args
        .render
        .clone()
        .or_else(|| env_path_value(std::env::var_os("CRABBY_CLOCK_RENDER")));
    let demo = args.demo || render.is_some();
    let (offset_min, offset_source) = match args.offset_min {
        Some(n) => (n, OffsetSource::Explicit),
        None if demo => (-300, OffsetSource::Explicit),
        None => discover_offset_min(),
    };
    let store = if demo {
        None
    } else {
        args.store
            .clone()
            .or_else(|| env_path_value(std::env::var_os("CRABBY_CLOCK_STORE")))
    };
    let mut app = App::new(kind, demo, offset_min, offset_source, store, args.now);
    // Locale priority: --locale, CRABBY_CLOCK_LOCALE,
    // CRABBY_CLOCK_LANG, CRABBY_LOCALE, persisted preference,
    // LC_ALL/LANG, English. The hour format is decoupled: it
    // defaults from the resolved locale only when no prefs
    // record persisted a choice, so --locale never clobbers
    // a saved 12/24-hour preference.
    app.locale = Locale::resolve_with_system(
        args.lang,
        &[
            std::env::var("CRABBY_CLOCK_LOCALE").ok(),
            std::env::var("CRABBY_CLOCK_LANG").ok(),
            std::env::var("CRABBY_LOCALE").ok(),
        ],
        app.locale_persisted,
        Locale::from_system_env(
            std::env::var("LC_ALL").ok().as_deref(),
            std::env::var("LC_MESSAGES").ok().as_deref(),
            std::env::var("LANGUAGE").ok().as_deref(),
            std::env::var("LANG").ok().as_deref(),
        ),
    );
    if !app.hour12_persisted {
        app.hour12 = app.locale.default_hour12();
    }
    if let Some(tab) = args.tab {
        app.tab = tab;
    }
    let text = Text::load();

    if render.is_some() {
        if let Ok(state) = std::env::var("CRABBY_CLOCK_RENDER_STATE") {
            apply_render_state(&mut app, &state);
        }
    }
    if let Some(path) = render {
        let (w, h) = (1280u32, 820u32);
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_CLOCK_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            // Warm draw registers the controls; Tab through to
            // the stopwatch Start button so the ring is visible.
            draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("sw-toggle") {
                    break;
                }
                app.handle_key(PKey::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, png).expect("write screenshot png");
        println!("rendered {} ({w}x{h})", path.display());
        return;
    }

    let config = WindowConfig {
        title: "Crabby Clock".into(),
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-clock: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection commands back to
    // the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Explorer.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Clock"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut dirty = true;
    loop {
        // Tick fast enough for centiseconds/second hand, slower idle.
        let active = app.stopwatch.is_running()
            || app.focus.state == TimerState::Running
            || app.timers.iter().any(|t| t.state == TimerState::Running)
            || app.tab == 0
            || app.ringing.is_some();
        let timeout = if active { 50 } else { 250 };
        match window.next_event(Duration::from_millis(timeout)) {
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
            Some(Event::Text(s)) => {
                if app.city_search_focus && app.tab == 0 {
                    for c in s.chars() {
                        if !is_spoof_char(c) && app.city_query.chars().count() < MAX_QUERY_CHARS {
                            app.city_query.push(c);
                        }
                    }
                    dirty = true;
                } else if app.custom_duration_focus && app.tab == 2 {
                    for c in s.chars() {
                        if !is_spoof_char(c) && app.custom_duration.chars().count() < 24 {
                            app.custom_duration.push(c);
                        }
                    }
                    dirty = true;
                } else if app.custom_label_focus && app.tab == 2 {
                    for c in s.chars() {
                        if !is_spoof_char(c) && app.custom_label.chars().count() < MAX_LABEL_CHARS {
                            app.custom_label.push(c);
                        }
                    }
                    dirty = true;
                } else if app.focus_label && app.tab == 3 {
                    for c in s.chars() {
                        if !is_spoof_char(c) && app.edit_label.chars().count() < MAX_LABEL_CHARS {
                            app.edit_label.push(c);
                        }
                    }
                    dirty = true;
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.handle_key(key, modifiers);
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        app.tick();
        // Clock/stopwatch/timer displays change with time.
        if active {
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
    app.persist();
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    fn city_index(name: &str) -> usize {
        WORLD_CITIES.iter().position(|c| c.name == name).unwrap()
    }

    #[test]
    fn city_selection_and_sort_toggle() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        let ny = city_index("New York");
        app.activate(&format!("city:{ny}"));
        assert_eq!(app.selected_city, ny);
        assert!(app.status.contains("New York"), "{}", app.status);
        app.activate("sort-offset");
        assert!(app.sort_by_offset);
        // Engine DST detail for the selected city resolves.
        let city = &WORLD_CITIES[app.selected_city];
        assert!(crabby_clock::dst::next_transition(city, DEMO_NOW_UNIX).is_some());
    }
    #[test]
    fn help_lists_every_dst_family_including_egypt() {
        // dst.rs implements US/EU/Australia/NewZealand/Egypt;
        // the help text must not omit Egypt (Cairo) again.
        assert!(
            HELP.contains("US/EU/AU/NZ/Egypt/Israel/Chile/Cuba"),
            "{HELP}"
        );
        let cairo = WORLD_CITIES
            .iter()
            .find(|c| c.name == "Cairo")
            .expect("Cairo world-clock entry");
        assert!(crabby_clock::dst::next_transition(cairo, DEMO_NOW_UNIX).is_some());
    }
    // Proof19 seeded (compile-failing pre-fix): arg/env
    // strictness. Boolean flags took `=anything` (so
    // `--demo=false` enabled demo), duplicates silently
    // last-won, value flags swallowed the next flag as a
    // path, empty paths panicked/silently unsaved, and
    // non-UTF8 argv panicked in std::env::args.
    #[test]
    fn proof19_args_bool_values_and_duplicates_refused() {
        for argv in [
            vec!["--demo=false"],
            vec!["--help=foo"],
            vec!["-h=x"],
            vec!["--store", "a", "--store", "b"],
            vec!["--locale", "en", "--lang", "fr"],
            vec!["--now", "1", "--now", "2"],
            vec!["--demo", "--store", "a"],
        ] {
            assert!(
                parse_args_from(argv.clone()).is_err(),
                "{argv:?} must refuse"
            );
        }
        assert!(parse_args_from(["--demo"]).is_ok());
        assert!(parse_args_from(["--offset-min", "-300"]).is_ok());
    }

    #[test]
    fn proof19_args_value_swallows_flag_and_empty_paths() {
        for argv in [
            vec!["--render", "--demo"],
            vec!["--store", "--help"],
            vec!["--render="],
            vec!["--store="],
            vec!["--theme="],
        ] {
            assert!(
                parse_args_from(argv.clone()).is_err(),
                "{argv:?} must refuse"
            );
        }
        let args = parse_args_from(["--render=out.png"]).unwrap();
        assert_eq!(args.render, Some(PathBuf::from("out.png")));
    }

    #[cfg(unix)]
    #[test]
    fn proof19_args_non_utf8_paths_not_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(parse_args_from([bad.clone()]).is_err());
        // A non-UTF8 store path is a real path: accept it.
        let args = parse_args_from([std::ffi::OsString::from("--store"), bad.clone()]).unwrap();
        assert_eq!(args.store, Some(PathBuf::from(bad)));
    }

    #[test]
    fn proof19_env_empty_paths_and_bogus_theme() {
        // Empty env paths behaved as Some(""): render
        // panicked on write, store silently never saved.
        assert_eq!(env_path_value(Some(std::ffi::OsString::new())), None);
        assert_eq!(
            env_path_value(Some(std::ffi::OsString::from("x.store"))),
            Some(PathBuf::from("x.store"))
        );
        // A bogus theme env silently started Light while
        // the flag equivalent exits 2.
        assert!(env_theme_value(Some("bogus".into())).is_err());
        assert_eq!(env_theme_value(None).unwrap(), None);
        assert!(env_theme_value(Some("dark".into())).unwrap().is_some());
    }

    #[test]
    fn proof19_sun_day_length_wrapped_sunset() {
        // Reykjavik midsummer: sunset wraps past midnight;
        // (sunset - sunrise) read as negative -> "now".
        let sun = SunTimes::RiseSet {
            sunrise_min: 175.0,
            sunset_min: 4.0,
        };
        assert_eq!(sun_day_length_label(&sun), "21 h 9 min");
    }

    #[test]
    fn city_search_filters_and_upcoming_alarms_sort() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.city_query = "aus".into();
        let names: Vec<&str> = app.visible_cities().iter().map(|(_, c)| c.name).collect();
        assert!(
            names.contains(&"Sydney") && names.contains(&"Perth"),
            "{names:?}"
        );
        assert!(!names.contains(&"London"));
        app.activate("city-search-clear");
        assert_eq!(app.visible_cities().len(), WORLD_CITIES.len());
        // Next-up is soonest-first, excludes the disabled alarm,
        // and lists repeating alarms once per occurrence.
        let upcoming = app.upcoming_alarms();
        assert_eq!(upcoming.len(), 6);
        assert!(upcoming.windows(2).all(|w| w[0].0 <= w[1].0));
        assert_eq!(upcoming[0].1, "Take medication");
        assert_eq!(
            upcoming
                .iter()
                .filter(|(_, l)| l == "Take medication")
                .count(),
            3
        );
        assert!(!upcoming.iter().any(|(_, l)| l == "Leave for airport"));
    }

    #[test]
    fn snooze_choices_and_lap_deltas() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        let meds = app
            .alarms
            .iter()
            .find(|a| a.label.contains("medication"))
            .map(|a| a.id)
            .unwrap();
        app.ringing = Some(meds);
        app.activate("alarm-snooze:30");
        assert!(app.ringing.is_none());
        let until = app
            .alarms
            .iter()
            .find(|a| a.id == meds)
            .unwrap()
            .snooze_until_unix
            .unwrap();
        assert_eq!(until - DEMO_NOW_UNIX, 30 * 60);
        // Demo laps: deltas are gaps to the fastest lap.
        let deltas = app.stopwatch.lap_deltas_ms();
        assert_eq!(deltas.len(), 3);
        assert_eq!(*deltas.iter().min().unwrap(), 0);
        assert!(app.stopwatch.projected_total_ms(10).unwrap() > 0);
    }

    #[test]
    fn pinning_and_preferences_survive_restart() {
        let path =
            std::env::temp_dir().join(format!("crabby-clock-r8-test-{}.store", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
        let mut app = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        // Pin Tokyo then Mumbai: pin order wins over catalogue.
        let tokyo = city_index("Tokyo");
        let mumbai = city_index("Mumbai");
        app.activate(&format!("pin:{tokyo}"));
        app.activate(&format!("pin:{mumbai}"));
        let names: Vec<&str> = app.visible_cities().iter().map(|(_, c)| c.name).collect();
        assert_eq!(&names[..3], &["Tokyo", "Mumbai", "Pago Pago"]);
        app.activate("hour12"); // -> 24-hour
        app.activate(&format!("city:{tokyo}")); // select Tokyo
        app.activate("sw-toggle"); // stopwatch running
        app.activate("custom-step:10");
        // A fresh app over the same store restores everything.
        let back = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        assert_eq!(back.pinned_cities, vec!["Tokyo", "Mumbai"]);
        assert!(!back.hour12);
        assert_eq!(WORLD_CITIES[back.selected_city].name, "Tokyo");
        assert!(back.stopwatch.is_running());
        assert_eq!(back.custom_minutes, 15);
        // Unpinning persists too.
        let mut back = back;
        back.activate(&format!("pin:{}", city_index("Tokyo")));
        let again = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        assert_eq!(again.pinned_cities, vec!["Mumbai"]);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn render_states_drive_real_demo_fields() {
        let demo = || {
            App::new(
                ThemeKind::Light,
                true,
                -300,
                OffsetSource::Explicit,
                None,
                None,
            )
        };
        let mut app = demo();
        apply_render_state(&mut app, "city-no-matches");
        assert_eq!(app.tab, 0);
        assert!(app.visible_cities().is_empty());
        assert!(app.city_search_focus);

        let mut app = demo();
        apply_render_state(&mut app, "alarm-snoozed");
        assert_eq!(app.tab, 3);
        assert!(app.ringing.is_none());
        let meds = app
            .alarms
            .iter()
            .find(|a| a.label.contains("medication"))
            .unwrap();
        assert_eq!(meds.snooze_until_unix, Some(DEMO_NOW_UNIX + 10 * 60));
        assert!(app.status.contains("Snoozed"), "{}", app.status);

        let mut app = demo();
        apply_render_state(&mut app, "focus-break");
        assert_eq!(app.tab, 4);
        assert_eq!(app.focus.phase, FocusPhase::ShortBreak);
        assert_eq!(app.focus.state, TimerState::Running);
        assert_eq!(app.focus.remaining_ms(app.time.now_ms()), 177_000);

        let mut app = demo();
        apply_render_state(&mut app, "focus-finished-while-closed");
        assert_eq!(app.tab, 4);
        assert_eq!(app.focus_finished, Some(FocusPhase::Focus));
        assert_eq!(app.focus.phase, FocusPhase::ShortBreak);
        assert_eq!(app.focus.state, TimerState::Idle);
        assert_eq!(app.focus.completed_total, 3);

        let mut app = demo();
        apply_render_state(&mut app, "alarm-new");
        assert_eq!(app.tab, 3);
        assert_eq!(app.edit_id, None);
        assert!(app.focus_label);
        assert_eq!(
            app.edit_days,
            [true, false, false, false, false, false, true]
        );
        assert!(app.status.contains("New alarm"), "{}", app.status);

        let mut app = demo();
        let remaining = app.focus.remaining_ms(app.time.now_ms());
        apply_render_state(&mut app, "focus-paused");
        assert_eq!(app.tab, 4);
        assert_eq!(app.focus.state, TimerState::Paused);
        assert_eq!(app.focus.remaining_ms(app.time.now_ms()), remaining);
        assert_eq!(app.status, "Focus paused.");

        let mut app = demo();
        assert!(app.hour12);
        apply_render_state(&mut app, "24-hour");
        assert_eq!(app.tab, 0);
        assert!(!app.hour12);
        assert_eq!(app.status, "24-hour clock.");

        let mut app = demo();
        let alarm_labels: Vec<String> = app.alarms.iter().map(|a| a.label.clone()).collect();
        apply_render_state(&mut app, "store-recovered");
        assert_eq!(app.tab, 3);
        assert_eq!(
            app.alarms
                .iter()
                .map(|a| a.label.clone())
                .collect::<Vec<_>>(),
            alarm_labels
        );
        assert!(
            app.status.contains("recovered from last-good backup"),
            "{}",
            app.status
        );

        // Unknown names are inert.
        let mut app = demo();
        let tab = app.tab;
        apply_render_state(&mut app, "no-such-state");
        assert_eq!(app.tab, tab);
        assert!(app.city_query.is_empty());
    }

    #[test]
    fn focus_phase_survives_restart_through_store() {
        let path = std::env::temp_dir().join(format!(
            "crabby-clock-r11-focus-{}.store",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
        let mut app = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        app.activate("focus-toggle"); // start 25:00 focus, persists
        assert_eq!(app.focus.state, TimerState::Running);
        // Reopen 10 minutes later: still running, 15:00 left.
        let back = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX + 600),
        );
        assert_eq!(back.focus.state, TimerState::Running);
        assert_eq!(back.focus.remaining_ms(back.time.now_ms()), 15 * 60_000);
        assert!(back.status.contains("Focus resumed"), "{}", back.status);
        assert!(back.focus_finished.is_none());
        // Reopen after the end: banner raised, break armed Idle.
        let back = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX + 26 * 60),
        );
        assert_eq!(back.focus_finished, Some(FocusPhase::Focus));
        assert_eq!(back.focus.phase, FocusPhase::ShortBreak);
        assert_eq!(back.focus.state, TimerState::Idle);
        assert!(
            back.status
                .contains("finished while Crabby Clock was closed"),
            "{}",
            back.status
        );
        // Paused remaining time survives too.
        let mut app = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        app.focus.reset_set();
        app.activate("focus-toggle"); // start a fresh phase
        app.focus.pause(app.time.now_ms() + 18 * 60_000);
        app.persist();
        let back = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX + 3600),
        );
        assert_eq!(back.focus.state, TimerState::Paused);
        assert_eq!(back.focus.remaining_ms(back.time.now_ms()), 7 * 60_000);
        assert!(back.status.contains("restored paused"), "{}", back.status);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn unreadable_store_is_not_overwritten() {
        let path = std::env::temp_dir().join(format!(
            "crabby-clock-r13-unreadable-{}.store",
            std::process::id()
        ));
        std::fs::write(&path, "crabby-clock-store 4\nbogus 1\n").unwrap();
        let _ = std::fs::remove_file(backup_path(&path));
        let mut app = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        assert!(app.store_unreadable);
        assert!(app.status.contains("not overwriting it"), "{}", app.status);
        // A change that would normally persist must leave the
        // unreadable store (and absent backup) exactly as found.
        app.activate("focus-toggle");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store 4\nbogus 1\n"
        );
        assert!(!backup_path(&path).exists());
        assert!(
            app.status.contains("not being saved over it"),
            "{}",
            app.status
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    fn drawn_app(tab: usize) -> App {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.tab = tab;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
        app
    }

    #[test]
    fn keyboard_tab_arrows_and_activation_parity() {
        // Stopwatch tab: Tab reaches the controls, Enter/Space
        // activates the focused one (issue #9 keyboard pass).
        let mut app = drawn_app(1);
        let text = Text::load();
        let mut seen = Vec::new();
        for _ in 0..24 {
            app.handle_key(PKey::Tab, Modifiers::NONE);
            // Redraw between keys, as the event loop does: tab
            // traversal must not switch the active tab.
            let mut fb = Framebuffer::new(1280, 820);
            draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
            assert_eq!(app.tab, 1);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if app.a11y.focused_id() == Some("sw-toggle") {
                break;
            }
        }
        assert_eq!(app.a11y.focused_id(), Some("sw-toggle"), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("theme:")), "{seen:?}");
        assert!(seen.iter().any(|id| id.starts_with("tab:")), "{seen:?}");
        let was_running = app.stopwatch.is_running();
        assert!(app.handle_key(PKey::Enter, Modifiers::NONE));
        assert_ne!(app.stopwatch.is_running(), was_running);
        // Shift+Tab moves backwards.
        let before = app.a11y.focused_id().unwrap().to_string();
        app.handle_key(
            PKey::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        assert_ne!(app.a11y.focused_id(), Some(before.as_str()));
        // Legacy Space shortcut still works with nothing focused.
        let mut fresh = drawn_app(1);
        let was = fresh.stopwatch.is_running();
        assert!(fresh.handle_key(PKey::Space, Modifiers::NONE));
        assert_ne!(fresh.stopwatch.is_running(), was);
    }

    #[test]
    fn tab_strip_arrows_select_tab() {
        let mut app = drawn_app(0);
        // Tab to the tab strip (theme group is the first stop).
        for _ in 0..8 {
            if app.a11y.focused_id() == Some("tab:0") {
                break;
            }
            app.handle_key(PKey::Tab, Modifiers::NONE);
        }
        assert_eq!(app.a11y.focused_id(), Some("tab:0"));
        app.handle_key(PKey::Right, Modifiers::NONE);
        assert_eq!(app.a11y.focused_id(), Some("tab:1"));
        assert_eq!(app.tab, 1, "arrowing onto a tab selects it");
    }

    #[test]
    fn atspi_tree_roles_names_and_audit() {
        // Issue #9: the published tree must carry AT-SPI roles
        // and names Orca can announce, with no audit errors.
        let app = drawn_app(0);
        let (node, issues) = app
            .a11y
            .publish("Crabby Clock", Rect::new(0.0, 0.0, 1280.0, 820.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let role_name = |id: &str| {
            let n = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"));
            (
                ui::atspi::AtspiRole::from_role(n.role).name(),
                n.name.clone(),
                n.state.selected,
                n.state.checked,
            )
        };
        assert_eq!(role_name("tab:0").0, "page tab");
        assert!(role_name("tab:0").2, "active tab selected");
        assert_eq!(role_name("theme:light").0, "radio button");
        assert!(role_name("theme:light").3, "active theme checked");
        assert_eq!(role_name("city-search").0, "entry");
        assert_eq!(role_name("hour12").0, "toggle button");
        // First page shows the westernmost cities; Pago Pago
        // leads the catalogue.
        let city = role_name(&format!("city:{}", city_index("Pago Pago")));
        assert_eq!(city.0, "list item");
        assert!(city.1.contains("Pago Pago"), "{}", city.1);
        // The bridge snapshot is the same tree.
        let (snapshot, _gen) = app.a11y_shared.snapshot();
        assert!(snapshot
            .expect("bridge snapshot")
            .find_by_action_id("sw-toggle")
            .is_none());
    }

    #[test]
    fn at_commands_route_through_activation() {
        // AT-SPI Action / EditableText / Selection commands
        // (issue #9) land on the same paths as keyboard input.
        let mut app = drawn_app(1);
        let was_running = app.stopwatch.is_running();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "sw-toggle".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_ne!(app.stopwatch.is_running(), was_running);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "city-search".into(),
            text: "aus".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.city_query, "aus");
        assert_eq!(app.tab, 0);
        // Selection on the Tabs group selects that tab.
        let mut app = drawn_app(0);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Tabs".into(),
            index: 3,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 3);
        // Focus command on a tab also selects it.
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "tab:2".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.tab, 2);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn every_tab_publishes_named_controls() {
        // No plain-push controls left in Clock: every registered
        // hit carries a human accessible name, and every tab's
        // tree passes the semantics audit without errors.
        for tab in 0..TABS.len() {
            let app = drawn_app(tab);
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "tab {tab}: unnamed control {id}");
                assert!(!meta.label.trim().is_empty(), "tab {tab}: {id}");
            }
            let (_node, issues) = app
                .a11y
                .publish("Crabby Clock", Rect::new(0.0, 0.0, 1280.0, 820.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "tab {tab}: {issues:?}"
            );
        }
    }

    #[test]
    fn hostile_labels_sanitized_and_caps_refuse() {
        // Bidi/control/zero-width spoofing never reaches display.
        let hostile = "Wake\u{202e}pu\u{200b}\u{1b}[31m  up";
        assert_eq!(sanitize_display(hostile, "Alarm"), "Wakepu[31m up");
        assert_eq!(sanitize_display("\u{202e}\u{200b}", "Alarm"), "Alarm");
        assert_eq!(
            sanitize_display(&"x".repeat(100), "Alarm").chars().count(),
            64
        );
        assert_eq!(sanitize_input("a\u{202e}bcdef", 3), "abc");
        assert!(hidden_note(3, 3, "timers").is_none());
        assert!(hidden_note(3, 9, "timers").unwrap().contains("3 of 9"));

        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        // Timer/alarm caps refuse with a status, adding nothing.
        while app.timers.len() < MAX_GUI_TIMERS {
            let id = app.alloc_id().unwrap();
            app.timers.push(CountdownTimer::new(id, "t", 60_000));
        }
        app.activate("preset:0");
        assert_eq!(app.timers.len(), MAX_GUI_TIMERS);
        assert!(app.status.contains("Timer limit"), "{}", app.status);
        while app.alarms.len() < MAX_GUI_ALARMS {
            let id = app.alloc_id().unwrap();
            app.alarms.push(Alarm::new(id, "a", 7, 0));
        }
        app.edit_id = None;
        app.activate("edit-save");
        assert_eq!(app.alarms.len(), MAX_GUI_ALARMS);
        assert!(app.status.contains("Alarm limit"), "{}", app.status);
        // Lap cap + paused lap refusal.
        app.stopwatch.reset();
        app.activate("sw-lap");
        assert!(app.status.contains("not running"), "{}", app.status);
        assert!(app.stopwatch.laps.is_empty());
    }

    #[test]
    fn ringing_queue_and_honest_actions() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        let ids: Vec<u64> = app.alarms.iter().map(|a| a.id).collect();
        app.ringing = Some(ids[0]);
        app.ringing_queue = vec![ids[1], 999_999];
        app.activate("alarm-dismiss");
        assert_eq!(app.ringing, Some(ids[1]), "queued alarm rings next");
        assert!(app.status.contains("Next ringing"), "{}", app.status);
        app.activate("alarm-snooze:5");
        assert!(app.ringing.is_none(), "missing queued id skipped");

        // Not-found actions do not claim success.
        app.activate("alarm-delete:424242");
        assert!(app.status.contains("no longer exists"), "{}", app.status);
        app.activate("timer-delete:424242");
        assert!(app.status.contains("no longer exists"), "{}", app.status);
        app.edit_id = Some(424242);
        app.activate("edit-save");
        assert!(app.status.contains("nothing was saved"), "{}", app.status);
        assert!(app.edit_id.is_none());

        // Extending a finished timer is refused honestly.
        let tea = app.timers.iter().find(|t| t.label == "Tea").unwrap().id;
        let now = app.time.now_ms();
        app.timers
            .iter_mut()
            .find(|t| t.id == tea)
            .unwrap()
            .start(now - 999_999);
        app.tick();
        assert!(app.status.contains("Timer finished: Tea"), "{}", app.status);
        app.activate(&format!("timer-extend:{tea}"));
        assert!(app.status.contains("already finished"), "{}", app.status);
        // Dismiss resets and clears the banner.
        app.activate("timer-dismiss");
        assert!(app.finished_timer.is_none());
        assert!(
            app.status.contains("Dismissed finished timer Tea"),
            "{}",
            app.status
        );
    }

    #[test]
    fn duplicate_ids_repaired_and_alloc_exhaustion() {
        let mut alarms = vec![
            Alarm::new(5, "a", 7, 0),
            Alarm::new(5, "b", 8, 0),
            Alarm::new(0, "c", 9, 0),
            Alarm::new(u64::MAX, "d", 10, 0),
        ];
        let mut timers = vec![CountdownTimer::new(5, "t", 1_000)];
        let (repaired, dropped) = repair_ids(&mut alarms, &mut timers);
        assert_eq!((repaired, dropped), (4, 0));
        let mut all: Vec<u64> = alarms
            .iter()
            .map(|a| a.id)
            .chain(timers.iter().map(|t| t.id))
            .collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 5);
        assert!(all.iter().all(|id| *id != 0 && *id != u64::MAX));

        // Allocator skips in-use ids and reports exhaustion.
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.next_id = u64::MAX;
        app.alarms.push(Alarm::new(u64::MAX, "max", 7, 0));
        assert!(app.alloc_id().is_none());
    }
    #[test]
    fn whole_app_gui_states() {
        let demo = || {
            App::new(
                ThemeKind::Light,
                true,
                -300,
                OffsetSource::Explicit,
                None,
                None,
            )
        };
        // Spanish render state localises chrome + 24-hour.
        let mut app = demo();
        apply_render_state(&mut app, "spanish");
        assert_eq!(app.locale, Locale::Es);
        assert!(!app.hour12);
        assert_eq!(app.strings().tabs[0], "Reloj");
        // World paging + accent search through real fields.
        let mut app = demo();
        apply_render_state(&mut app, "world-page2");
        assert_eq!(app.city_page, 1);
        app.activate("city-page-next");
        assert_eq!(app.city_page, 2);
        app.activate("city-page-prev");
        assert_eq!(app.city_page, 1);
        app.city_query = "sao paulo".into();
        assert!(app
            .visible_cities()
            .iter()
            .any(|(_, c)| c.name == "Sao Paulo"));
        // Custom timer typed duration/label/cycles.
        let mut app = demo();
        apply_render_state(&mut app, "timer-custom");
        let before = app.timers.len();
        app.activate("custom-add");
        assert_eq!(app.timers.len(), before + 1);
        let t = app.timers.last().unwrap();
        assert_eq!(t.label, "Deep work");
        assert_eq!(t.duration_ms, 90 * 60_000);
        assert_eq!(t.cycles_total, 3);
        // Bad typed duration is refused with the reason.
        app.custom_duration = "banana".into();
        app.activate("custom-add");
        assert_eq!(app.timers.len(), before + 1);
        assert!(app.status.contains("not added"), "{}", app.status);
        // Seconds toggle + render state.
        let mut app = demo();
        assert!(app.show_seconds);
        apply_render_state(&mut app, "clock-no-seconds");
        assert!(!app.show_seconds);
        app.activate("seconds-toggle");
        assert!(app.show_seconds);
        // Demo focus today totals + repeating timer seeded.
        let app = demo();
        assert_eq!(app.focus.today_totals(app.local_day()), (2, 50 * 60_000));
        assert!(app.timers.iter().any(|t| t.cycles_total == 4));
    }
    // ---- proof22 main.rs forged store-state wiring seeds:
    // ---- each reproduced failing before its fix.

    #[test]
    fn proof22_disabling_ringing_alarm_promotes_queue() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        let ids: Vec<u64> = app.alarms.iter().map(|a| a.id).collect();
        app.ringing = Some(ids[0]);
        app.ringing_queue = vec![ids[1]];
        app.activate(&format!("alarm-toggle:{}", ids[0]));
        assert_eq!(
            app.ringing,
            Some(ids[1]),
            "queued alarm must ring when the ringing one is disabled"
        );
        assert!(app.ringing_queue.is_empty());
    }

    #[test]
    fn proof22_sw_lap_refusal_is_honest() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        // Forged laps: the model refuses to append, and the
        // GUI must say so instead of staying silent.
        app.stopwatch = Stopwatch::restore(
            60_000,
            Some(app.time.now_ms()),
            vec![crabby_clock::model::Lap {
                index: 7,
                lap_ms: 60_000,
                total_ms: 60_000,
            }],
        );
        app.status = "before".into();
        app.activate("sw-lap");
        assert_ne!(app.status, "before", "lap refusal must be reported");
        assert!(app.status.contains("not recorded"), "{}", app.status);
    }

    #[test]
    fn proof22_finished_banner_clears_on_restart_and_dismiss_guards() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        let tea = app.timers.iter().find(|t| t.label == "Tea").unwrap().id;
        let now = app.time.now_ms();
        {
            let t = app.timers.iter_mut().find(|t| t.id == tea).unwrap();
            t.start(now - 999_999);
        }
        app.tick();
        assert_eq!(app.finished_timer, Some(tea));
        // Restarting the finished timer clears the banner.
        app.activate(&format!("timer-toggle:{tea}"));
        assert_eq!(app.finished_timer, None, "stale finished banner");
        // Dismiss over a non-finished timer must not reset
        // it or claim a finished dismissal.
        let pasta = app.timers.iter().find(|t| t.label == "Pasta").unwrap().id;
        app.finished_timer = Some(pasta);
        app.activate("timer-dismiss");
        let t = app.timers.iter().find(|t| t.id == pasta).unwrap();
        assert_eq!(t.state, TimerState::Idle);
        assert!(
            !app.status.contains("Dismissed finished timer"),
            "{}",
            app.status
        );
    }

    #[test]
    fn proof22_toggle_and_snooze_claims_are_honest() {
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        // Forged focus config: start() no-ops, so the GUI
        // must not claim it started.
        app.focus.focus_minutes = 999;
        app.focus.state = TimerState::Idle;
        app.activate("focus-toggle");
        assert!(!app.status.contains("started"), "{}", app.status);
        // Forged idle timer duration: start() no-ops.
        let tea = app.timers.iter().find(|t| t.label == "Tea").unwrap().id;
        {
            let t = app.timers.iter_mut().find(|t| t.id == tea).unwrap();
            t.duration_ms = 0;
            t.state = TimerState::Idle;
        }
        app.activate(&format!("timer-toggle:{tea}"));
        assert!(
            !app.status.contains("started") && !app.status.contains("running"),
            "{}",
            app.status
        );
        // Snoozing a disabled ringing alarm is refused by
        // the model; the GUI must not claim it snoozed.
        let wake = app.alarms[0].id;
        app.alarms[0].enabled = false;
        app.ringing = Some(wake);
        app.activate("alarm-snooze:5");
        assert!(!app.status.contains("Snoozed"), "{}", app.status);
        assert!(app.alarms[0].snooze_until_unix.is_none());
    }

    // ---- proof23 main.rs forged-state wiring seeds:
    // ---- each reproduced failing before its fix.

    #[test]
    fn proof23_demo_persist_never_overwrites_store() {
        // Demo state is labelled not-persisted; a demo app
        // that somehow carries a store path must not write
        // seeded demo data over a real store.
        let path = std::env::temp_dir().join(format!(
            "crabby-clock-proof23-demo-{}.store",
            std::process::id()
        ));
        std::fs::write(&path, "real store sentinel\n").unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            None,
        );
        app.persist();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "real store sentinel\n"
        );
        assert!(app.status.to_lowercase().contains("demo"), "{}", app.status);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn proof23_forged_selected_city_persist_refuses() {
        // An out-of-range selected city wrote
        // selected_city: None, silently clobbering the
        // persisted choice on the next save.
        let path = std::env::temp_dir().join(format!(
            "crabby-clock-proof23-city-{}.store",
            std::process::id()
        ));
        std::fs::write(&path, "real store sentinel\n").unwrap();
        let mut app = App::new(
            ThemeKind::Light,
            false,
            -300,
            OffsetSource::Explicit,
            Some(path.clone()),
            Some(DEMO_NOW_UNIX),
        );
        app.selected_city = usize::MAX;
        app.store_unreadable = false;
        app.persist();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "real store sentinel\n"
        );
        assert!(
            app.status.to_lowercase().contains("not saved")
                || app.status.to_lowercase().contains("not being saved"),
            "{}",
            app.status
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(backup_path(&path));
    }

    #[test]
    fn proof23_draw_forged_lap_index_zero_does_not_panic() {
        // lap.index - 1 underflowed for a forged index-0 lap.
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.tab = 1;
        app.stopwatch = Stopwatch::restore(
            60_000,
            None,
            vec![crabby_clock::model::Lap {
                index: 0,
                lap_ms: 60_000,
                total_ms: 60_000,
            }],
        );
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
    }

    #[test]
    fn proof23_draw_forged_focus_cycles_bounded() {
        // cycles_before_long drove an unbounded dot loop and
        // completed_in_set + 1 overflowed at u32::MAX.
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.tab = 4;
        app.focus.cycles_before_long = 100_000;
        app.focus.completed_in_set = u32::MAX;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
    }

    #[test]
    fn proof25_draw_forged_timer_cycles_done_max() {
        // cycles_done + 1 overflowed for a forged
        // cycles_done = u32::MAX with cycles_total > 1.
        let mut app = App::new(
            ThemeKind::Light,
            true,
            -300,
            OffsetSource::Explicit,
            None,
            None,
        );
        app.tab = 2;
        app.timers[0].cycles_total = 4;
        app.timers[0].cycles_done = u32::MAX;
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 820);
        draw(&mut app, &text, &mut fb, 1280.0, 820.0, 1.0);
    }
}
