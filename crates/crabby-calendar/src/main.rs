//! Crabby Calendar — standalone app on the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//! Month / week / day / agenda views over multiple coloured
//! calendars, recurrence, reminders, search, new-event and
//! event-detail dialogs (opaque overlays even in the Glass theme,
//! where only the chrome is translucent), and ICS import/export.
//! By default it opens the persistent local store (per-OS app
//! data dir, CRABBY_CAL_DATA_DIR overrides) and autosaves;
//! `--demo` opens clearly-labelled sample data, `--ics` alone
//! imports in memory, `--ics` + `--store` merges into the store.
//! The sidebar Sync card configures live CalDAV sync (password
//! session-only); due reminders surface in an in-app banner.
//!
//!   crabby-calendar [--theme light|dark|glass] [--view month|week|day|agenda|year]
//!                   [--date YYYY-MM-DD] [--ics file.ics] [--store store.crabby]
//!   crabby-calendar --render out.png    (headless screenshot)
//!   crabby-calendar --once              (agenda text, then exit)
//!   crabby-calendar --export-ics out.ics
//! Env equivalents: CRABBY_CAL_THEME, CRABBY_CAL_RENDER, CRABBY_CAL_VIEW.
//!
//! Keyboard / assistive tech: Tab and Shift+Tab move through
//! every control (theme, search, toolbar, sidebar, visible
//! days/events, dialogs) with a visible focus ring; arrows
//! move within roving groups (theme/view switches, mini and
//! main day grids, calendar toggles, event/search lists,
//! dialog fields) while plain arrows elsewhere keep moving
//! the selected day; Enter or Space activates the focused
//! control, and Alt+letter mnemonics jump to search, today,
//! views and New event. Controls register accessible
//! names/roles/states via `push_semantic`, so the same
//! registry serves pointer, keyboard and the semantics tree,
//! which is published to the AT-SPI bridge on Unix (issue
//! #9) so AT can browse roles and invoke actions. Dialogs
//! are modal in the registry: only dialog controls are
//! reachable while one is open. Not yet verified with a real
//! screen reader.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

use crabby_calendar::datetime::{now_utc, today_utc};
use crabby_calendar::demo::{demo_store, DEMO_BADGE};
use crabby_calendar::views::{agenda_view, day_view, month_view, week_view, year_view, DayColumn};
use crabby_calendar::*;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event as WindowEvent, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

mod leap29_gui;
mod leap30_gui;
mod leap31_gui;
mod leap32_gui;
mod leap33_gui;
mod leap34_gui;
use leap29_gui::*;
use leap30_gui::*;
use leap31_gui::*;
use leap32_gui::*;
use leap33_gui::*;
use leap34_gui::*;

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23); // crab orange
const NAVY: Color = Color::rgb(0x12, 0x22, 0x38);
const NAVY_2: Color = Color::rgb(0x1e, 0x3a, 0x5f);
const DAY_START_HOUR: i64 = 6;
const DAY_END_HOUR: i64 = 22;

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if max <= 0.0 {
            return String::new();
        }
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
    /// Word-wrap to `max` px lines (hard-breaking a word
    /// longer than a whole line). Leap-25 sharing hint.
    fn wrap(&self, s: &str, size: f32, max: f32) -> Vec<String> {
        if max <= 0.0 {
            return Vec::new();
        }
        let mut lines: Vec<String> = Vec::new();
        let mut line = String::new();
        for word in s.split_whitespace() {
            let mut word = word.to_string();
            while self.width(&word, size) > max {
                let mut head = String::new();
                for ch in word.chars() {
                    if self.width(&head, size) + self.width(&ch.to_string(), size) > max {
                        break;
                    }
                    head.push(ch);
                }
                if head.is_empty() {
                    break;
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                word = word[head.len()..].to_string();
                lines.push(head);
            }
            let cand = if line.is_empty() {
                word.clone()
            } else {
                format!("{line} {word}")
            };
            if self.width(&cand, size) <= max {
                line = cand;
            } else {
                lines.push(std::mem::take(&mut line));
                line = word;
            }
        }
        if !line.is_empty() {
            lines.push(line);
        }
        lines
    }
}

// ---------- app state ----------
#[derive(Clone, Copy, PartialEq)]
enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

impl ThemeChoice {
    fn kind(self) -> ThemeKind {
        match self {
            ThemeChoice::Light => ThemeKind::Light,
            ThemeChoice::Dark => ThemeKind::Dark,
            ThemeChoice::Glass => ThemeKind::Glass,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RecurrenceChoice {
    /// Imported complex rule (BYxxx parts the form does not
    /// edit): preserved exactly unless the user cycles away.
    Custom,
    None,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

struct NewEventForm {
    title: String,
    location: String,
    description: String,
    /// Comma-separated attendee addresses/names as typed.
    attendees: String,
    all_day: bool,
    recurrence_choice: RecurrenceChoice,
    recurrence_interval: u32,
    recurrence_count: Option<u32>,
    /// Original complex rule when choice is Custom.
    custom_recurrence: Option<RecurrenceRule>,
    status: EventStatus,
    busy: bool,
    /// 0 = Event page, 1 = Reminders page.
    page: usize,
    date: Date,
    start_hour: u32,
    start_minute: u32,
    duration_minutes: i64,
    calendar_idx: usize,
    reminder_minutes: Option<i64>,
    /// VALARM `REPEAT` count as typed: blank = no repeat
    /// schedule (clears an imported one), `0` keeps an imported
    /// `REPEAT:0` round-tripping. Validated against
    /// `MAX_REMINDER_REPEATS` on save (and live in the hint line).
    repeat_count: String,
    /// VALARM `DURATION` interval amount as typed, in
    /// `repeat_interval_unit`. Only used when `repeat_count` is
    /// non-blank; validated positive and within
    /// `MAX_REMINDER_REPEAT_INTERVAL_SECONDS`.
    repeat_interval_amount: String,
    repeat_interval_unit: RepeatUnit,
    /// Absolute (single-instant) reminder as typed wall time
    /// `YYYY-MM-DD HH:MM` (optional `:SS` when an imported
    /// trigger carries seconds, so editing never truncates it);
    /// blank = no absolute reminder (clearing the text clears
    /// the alarm on save). The instant is read in
    /// `abs_timezone`, preserved exactly as imported (UTC /
    /// `TZID=` / floating) — the form edits the wall time, never
    /// silently re-zones it.
    abs_at: String,
    abs_timezone: TimeZone,
    /// VALARM actions of the edited relative / absolute
    /// reminders, preserved across edits and conversions.
    rel_action: ReminderAction,
    abs_action: ReminderAction,
    /// Absolute reminder's VALARM `REPEAT`/`DURATION` buffers,
    /// same blank/cap semantics as the relative pair above.
    abs_repeat_count: String,
    abs_repeat_interval_amount: String,
    abs_repeat_interval_unit: RepeatUnit,
    /// Event timezone (not form-editable): a relative ->
    /// absolute conversion names the instant in this zone, and
    /// absolute -> relative must relate the instant to it.
    event_timezone: TimeZone,
    /// Outcome of the last Convert-row click (success or why
    /// conversion is not model-clean), shown in the hint line.
    convert_note: String,
    /// Keyboard focus: 0 = title, 1 = repeat count,
    /// 2 = repeat interval amount, 3 = absolute instant,
    /// 4 = absolute repeat count, 5 = absolute interval amount,
    /// 6 = location, 7 = notes, 8 = attendees.
    /// Click a row (or Tab) to move.
    field: usize,
    /// `Some(id)` when editing an existing series/event.
    editing_id: Option<String>,
}

/// Unit for the repeat-interval amount in the event form. The
/// core model stores plain seconds; the form decomposes an
/// imported interval into the largest unit that divides it
/// evenly, so editing never silently changes the schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
enum RepeatUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
}

impl RepeatUnit {
    fn seconds(self) -> i64 {
        match self {
            RepeatUnit::Seconds => 1,
            RepeatUnit::Minutes => 60,
            RepeatUnit::Hours => 3_600,
            RepeatUnit::Days => 86_400,
            RepeatUnit::Weeks => 604_800,
        }
    }
    fn label(self, locale: LocaleNames, amount: i64) -> &'static str {
        match (self, amount == 1) {
            (RepeatUnit::Seconds, true) => locale.unit_second,
            (RepeatUnit::Seconds, false) => locale.unit_seconds,
            (RepeatUnit::Minutes, true) => locale.unit_minute,
            (RepeatUnit::Minutes, false) => locale.unit_minutes,
            (RepeatUnit::Hours, true) => locale.unit_hour,
            (RepeatUnit::Hours, false) => locale.unit_hours,
            (RepeatUnit::Days, true) => locale.unit_day,
            (RepeatUnit::Days, false) => locale.unit_days,
            (RepeatUnit::Weeks, true) => locale.unit_week,
            (RepeatUnit::Weeks, false) => locale.unit_weeks,
        }
    }
    fn next(self) -> RepeatUnit {
        match self {
            RepeatUnit::Minutes => RepeatUnit::Hours,
            RepeatUnit::Hours => RepeatUnit::Days,
            RepeatUnit::Days => RepeatUnit::Weeks,
            RepeatUnit::Weeks => RepeatUnit::Seconds,
            RepeatUnit::Seconds => RepeatUnit::Minutes,
        }
    }
}

/// Form buffers for an existing repeat schedule (blank count,
/// 5 minutes when there is none, ready to create one).
fn repeat_form_fields(repeat: Option<ReminderRepeat>) -> (String, String, RepeatUnit) {
    let Some(repeat) = repeat else {
        return (String::new(), "5".into(), RepeatUnit::Minutes);
    };
    let interval = repeat.interval_seconds.max(1);
    let unit = [
        RepeatUnit::Weeks,
        RepeatUnit::Days,
        RepeatUnit::Hours,
        RepeatUnit::Minutes,
    ]
    .into_iter()
    .find(|u| interval % u.seconds() == 0)
    .unwrap_or(RepeatUnit::Seconds);
    (
        repeat.count.to_string(),
        (interval / unit.seconds()).to_string(),
        unit,
    )
}

/// Parse one VALARM `REPEAT`/`DURATION` buffer pair. Blank
/// count = no repeat schedule; otherwise the count and a
/// positive interval must sit within the core caps, or the
/// error is shown in the dialog and the save is refused rather
/// than guessing a schedule. Shared by the relative and
/// absolute reminder rows so both enforce identical caps.
fn parse_repeat_schedule(
    repeat_count: &str,
    repeat_interval_amount: &str,
    repeat_interval_unit: RepeatUnit,
) -> Result<Option<ReminderRepeat>, String> {
    let count_text = repeat_count.trim();
    if count_text.is_empty() {
        return Ok(None);
    }
    let count: u32 = count_text
        .parse()
        .map_err(|_| "Repeat count must be a whole number.".to_string())?;
    if count > MAX_REMINDER_REPEATS {
        return Err(format!(
            "Repeat count is at most {MAX_REMINDER_REPEATS} more times."
        ));
    }
    let amount: i64 = repeat_interval_amount
        .trim()
        .parse()
        .map_err(|_| "Repeat interval must be a whole number.".to_string())?;
    if amount <= 0 {
        return Err("Repeat interval must be at least 1.".into());
    }
    let interval_seconds = amount
        .checked_mul(repeat_interval_unit.seconds())
        .filter(|secs| *secs <= MAX_REMINDER_REPEAT_INTERVAL_SECONDS)
        .ok_or_else(|| "Repeat interval is at most 10 years.".to_string())?;
    ReminderRepeat::new(count, interval_seconds)
        .map(Some)
        .ok_or_else(|| "That repeat schedule is out of range.".to_string())
}

/// Build the form's relative reminder (with its VALARM
/// `REPEAT`/`DURATION` schedule) from the typed buffers.
/// Blank count = single firing / cleared schedule; a count
/// needs a reminder to repeat.
fn form_reminder(
    reminder_minutes: Option<i64>,
    repeat_count: &str,
    repeat_interval_amount: &str,
    repeat_interval_unit: RepeatUnit,
) -> Result<Option<Reminder>, String> {
    let repeat = parse_repeat_schedule(repeat_count, repeat_interval_amount, repeat_interval_unit)?;
    let Some(minutes) = reminder_minutes else {
        if repeat.is_some() {
            return Err("Set a reminder before adding repeat firings.".into());
        }
        return Ok(None);
    };
    let mut reminder = Reminder::display(minutes);
    reminder.repeat = repeat;
    Ok(Some(reminder))
}

/// Absolute-instant buffer text for a stored trigger: seconds
/// are shown only when present, so an imported `:30` trigger
/// round-trips through the form untruncated.
fn format_absolute_at(at: DateTime) -> String {
    if at.time.second == 0 {
        at.iso()
    } else {
        format!("{}:{:02}", at.iso(), at.time.second)
    }
}

/// Parse the absolute-instant buffer (`YYYY-MM-DD HH:MM`,
/// optional `:SS`; `T` also accepted as the separator). Blank
/// = no absolute reminder. Anything else malformed — bad
/// month/day (including Feb 30), hour 24, missing time — is
/// refused with the reason, never clamped or guessed.
fn parse_absolute_at(text: &str) -> Result<Option<DateTime>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let bad = || "Absolute reminder must be YYYY-MM-DD HH:MM (blank for none).".to_string();
    let (date_text, time_text) = text.split_once([' ', 'T']).ok_or_else(bad)?;
    let mut d = date_text.split('-');
    let (year, month, day) = (
        d.next().and_then(|v| v.parse::<i32>().ok()),
        d.next().and_then(|v| v.parse::<u32>().ok()),
        d.next().and_then(|v| v.parse::<u32>().ok()),
    );
    if d.next().is_some() {
        return Err(bad());
    }
    let date = Date::new(
        year.ok_or_else(bad)?,
        month.ok_or_else(bad)?,
        day.ok_or_else(bad)?,
    )
    .ok_or_else(|| "Absolute reminder date does not exist.".to_string())?;
    let mut t = time_text.trim().split(':');
    let hour: u32 = t.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let minute: u32 = t.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let second: u32 = match t.next() {
        Some(v) => v.parse().map_err(|_| bad())?,
        None => 0,
    };
    if t.next().is_some() {
        return Err(bad());
    }
    let time = TimeOfDay::new(hour, minute, second)
        .ok_or_else(|| "Absolute reminder time must be 00:00-23:59.".to_string())?;
    Ok(Some(DateTime::new(date, time)))
}

/// Build the form's absolute reminder from the typed instant
/// (read in the preserved `timezone` form) plus its VALARM
/// `REPEAT`/`DURATION` buffers, validated with exactly the
/// relative rows' caps. Blank instant clears the alarm; a
/// repeat schedule without an instant is refused.
fn form_absolute_reminder(
    abs_at: &str,
    timezone: &TimeZone,
    repeat_count: &str,
    repeat_interval_amount: &str,
    repeat_interval_unit: RepeatUnit,
) -> Result<Option<Reminder>, String> {
    let repeat = parse_repeat_schedule(repeat_count, repeat_interval_amount, repeat_interval_unit)?;
    let Some(at) = parse_absolute_at(abs_at)? else {
        if repeat.is_some() {
            return Err("Set an absolute time before adding repeat firings.".into());
        }
        return Ok(None);
    };
    let mut reminder = Reminder::display_at(at, timezone.clone());
    reminder.repeat = repeat;
    Ok(Some(reminder))
}

/// Short zone suffix for the absolute row: the stored form
/// (`UTC`, a `TZID` name, a fixed offset) or `local time` for
/// floating, matching `Reminder::label`.
fn absolute_zone_suffix(timezone: &TimeZone) -> String {
    match timezone.kind {
        TzKind::Floating => "local time".into(),
        _ => timezone.id.clone(),
    }
}

/// Convert the form's one reminder between relative and
/// absolute, carrying its repeat schedule and action over.
/// Only model-clean conversions happen; anything that would
/// guess is refused with the reason (shown in the hint line):
/// both reminders present (converting would overwrite one),
/// an absolute instant that cannot be related to the event
/// zone, or an offset that is not a whole number of minutes
/// (the relative model stores whole minutes). Note the
/// semantic change is the point of the action and is labelled
/// on the row: relative fires before every occurrence,
/// absolute fires once at the named instant.
fn convert_form_reminder(form: &mut NewEventForm) -> Result<String, String> {
    let start = DateTime::at(form.date, form.start_hour, form.start_minute);
    let has_relative = form.reminder_minutes.is_some();
    let has_absolute = !form.abs_at.trim().is_empty();
    match (has_relative, has_absolute) {
        (true, true) => Err("Both reminders are set - clear one before converting.".into()),
        (false, false) => Err("Set a reminder before converting it.".into()),
        (true, false) => {
            // Validate the source schedule before moving it.
            form_reminder(
                form.reminder_minutes,
                &form.repeat_count,
                &form.repeat_interval_amount,
                form.repeat_interval_unit,
            )?;
            let minutes = form.reminder_minutes.unwrap_or(0);
            form.abs_at = format_absolute_at(start.add_minutes(-minutes));
            form.abs_timezone = form.event_timezone.clone();
            form.abs_action = form.rel_action;
            form.abs_repeat_count = std::mem::take(&mut form.repeat_count);
            form.abs_repeat_interval_amount = std::mem::take(&mut form.repeat_interval_amount);
            form.abs_repeat_interval_unit = form.repeat_interval_unit;
            form.reminder_minutes = None;
            form.repeat_interval_amount = "5".into();
            form.repeat_interval_unit = RepeatUnit::Minutes;
            Ok(format!(
                "Converted to an absolute reminder: fires once at {} {}.",
                form.abs_at,
                absolute_zone_suffix(&form.abs_timezone)
            ))
        }
        (false, true) => {
            let absolute = form_absolute_reminder(
                &form.abs_at,
                &form.abs_timezone,
                &form.abs_repeat_count,
                &form.abs_repeat_interval_amount,
                form.abs_repeat_interval_unit,
            )?
            .ok_or_else(|| "Set a reminder before converting it.".to_string())?;
            let wall = absolute
                .trigger_for(start, &form.event_timezone)
                .ok_or_else(|| {
                    format!(
                        "Cannot convert: {} cannot be related to the event timezone {}.",
                        absolute_zone_suffix(&form.abs_timezone),
                        absolute_zone_suffix(&form.event_timezone)
                    )
                })?;
            let seconds_before = wall.seconds_until(start);
            if seconds_before % 60 != 0 {
                return Err(
                    "Cannot convert: the absolute time is not a whole number of minutes from the start."
                        .into(),
                );
            }
            form.reminder_minutes = Some(seconds_before / 60);
            form.rel_action = form.abs_action;
            form.repeat_count = std::mem::take(&mut form.abs_repeat_count);
            form.repeat_interval_amount = std::mem::take(&mut form.abs_repeat_interval_amount);
            form.repeat_interval_unit = form.abs_repeat_interval_unit;
            form.abs_at.clear();
            form.abs_repeat_interval_amount = "5".into();
            form.abs_repeat_interval_unit = RepeatUnit::Minutes;
            Ok(format!(
                "Converted to a relative reminder: {} (every occurrence).",
                Reminder::display(seconds_before / 60).label()
            ))
        }
    }
}

/// Splice the form's edited relative / absolute reminders into
/// an event's reminder list: each replaces the first existing
/// reminder of its kind in place (or is dropped when cleared,
/// or appended when the event had none of that kind). Any
/// further reminders — extra relative or absolute alarms the
/// form does not edit — are preserved untouched.
fn merge_form_reminders(
    existing: &[Reminder],
    edited_relative: Option<Reminder>,
    edited_absolute: Option<Reminder>,
) -> Vec<Reminder> {
    let mut relative = edited_relative;
    let mut absolute = edited_absolute;
    let mut seen_relative = false;
    let mut seen_absolute = false;
    let mut out = Vec::with_capacity(existing.len() + 2);
    for reminder in existing {
        if reminder.is_absolute() {
            if seen_absolute {
                out.push(reminder.clone());
            } else {
                seen_absolute = true;
                if let Some(edited) = absolute.take() {
                    out.push(edited);
                }
            }
        } else if seen_relative {
            out.push(reminder.clone());
        } else {
            seen_relative = true;
            if let Some(edited) = relative.take() {
                out.push(edited);
            }
        }
    }
    if let Some(edited) = relative {
        out.push(edited);
    }
    if let Some(edited) = absolute {
        out.push(edited);
    }
    out
}

/// One-line summary / validation message under the form rows,
/// covering both reminders (first error wins).
fn repeat_hint(form: &NewEventForm) -> (String, bool) {
    let relative = form_reminder(
        form.reminder_minutes,
        &form.repeat_count,
        &form.repeat_interval_amount,
        form.repeat_interval_unit,
    );
    if let Err(e) = &relative {
        return (e.clone(), true);
    }
    let absolute = form_absolute_reminder(
        &form.abs_at,
        &form.abs_timezone,
        &form.abs_repeat_count,
        &form.abs_repeat_interval_amount,
        form.abs_repeat_interval_unit,
    );
    if let Err(e) = &absolute {
        return (e.clone(), true);
    }
    if !form.convert_note.is_empty() {
        return (form.convert_note.clone(), false);
    }
    let mut parts: Vec<String> = Vec::new();
    if let Ok(Some(reminder)) = &relative {
        parts.push(match reminder.repeat {
            Some(r) if r.count > 0 => format!(
                "Relative fires {} times in total, {} apart.",
                r.count + 1,
                format_interval_seconds(r.interval_seconds)
            ),
            Some(_) => "Relative repeat count 0: fires once.".into(),
            None => "Relative reminder fires before each occurrence.".into(),
        });
    }
    if let Ok(Some(reminder)) = &absolute {
        parts.push(match reminder.repeat {
            Some(r) if r.count > 0 => format!(
                "Absolute fires {} times from {} {}.",
                r.count + 1,
                form.abs_at.trim(),
                absolute_zone_suffix(&form.abs_timezone)
            ),
            _ => format!(
                "Absolute fires once at {} {}.",
                form.abs_at.trim(),
                absolute_zone_suffix(&form.abs_timezone)
            ),
        });
    }
    if parts.is_empty() {
        ("No reminder set for this event.".into(), false)
    } else {
        (parts.join(" "), false)
    }
}

/// Classify an event's rule for the form: plain freq/interval/
/// count rules are form-editable; anything with BYxxx parts or
/// UNTIL is Custom and preserved exactly unless cycled away.
fn recurrence_choice_of(event: &Event) -> RecurrenceChoice {
    let Some(rule) = &event.recurrence else {
        return RecurrenceChoice::None;
    };
    let simple = rule.until.is_none()
        && rule.by_weekday.is_empty()
        && rule.by_month_day.is_empty()
        && rule.by_month.is_empty()
        && rule.by_year_day.is_empty()
        && rule.by_week_no.is_empty()
        && rule.by_set_pos.is_empty()
        && rule.by_hour.is_empty()
        && rule.by_minute.is_empty()
        && rule.by_second.is_empty();
    if !simple {
        return RecurrenceChoice::Custom;
    }
    match rule.freq {
        // The form has no sub-daily choice; preserve the rule
        // exactly as Custom instead of rewriting it on save.
        Frequency::Secondly | Frequency::Minutely | Frequency::Hourly => RecurrenceChoice::Custom,
        Frequency::Daily => RecurrenceChoice::Daily,
        Frequency::Weekly => RecurrenceChoice::Weekly,
        Frequency::Monthly => RecurrenceChoice::Monthly,
        Frequency::Yearly => RecurrenceChoice::Yearly,
    }
}

fn form_recurrence(form: &NewEventForm) -> Option<RecurrenceRule> {
    let freq = match form.recurrence_choice {
        RecurrenceChoice::Custom => return form.custom_recurrence.clone(),
        RecurrenceChoice::None => return None,
        RecurrenceChoice::Daily => Frequency::Daily,
        RecurrenceChoice::Weekly => Frequency::Weekly,
        RecurrenceChoice::Monthly => Frequency::Monthly,
        RecurrenceChoice::Yearly => Frequency::Yearly,
    };
    let mut rule = RecurrenceRule::every(freq, form.recurrence_interval.max(1));
    rule.count = form.recurrence_count;
    Some(rule)
}

fn recurrence_choice_label(form: &NewEventForm, locale: LocaleNames) -> String {
    match form.recurrence_choice {
        RecurrenceChoice::Custom => form
            .custom_recurrence
            .as_ref()
            .map(|r| r.describe())
            .unwrap_or_else(|| locale.custom_rule.into()),
        RecurrenceChoice::None => locale.does_not_repeat.into(),
        RecurrenceChoice::Daily => locale.daily.into(),
        RecurrenceChoice::Weekly => locale.weekly.into(),
        RecurrenceChoice::Monthly => locale.monthly.into(),
        RecurrenceChoice::Yearly => locale.yearly.into(),
    }
}

/// Zones the Timezone row cycles through: the current zone first
/// (so an imported custom/fixed zone is never silently lost),
/// then floating, UTC and every embedded-rule named zone.
fn timezone_cycle(current: &TimeZone) -> Vec<TimeZone> {
    let mut zones = vec![current.clone(), TimeZone::floating(), TimeZone::utc()];
    for id in known_zone_ids() {
        zones.push(TimeZone::named(id));
    }
    let mut seen: Vec<(String, TzKind)> = Vec::new();
    zones.retain(|z| {
        let key = (z.id.clone(), z.kind);
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    zones
}

struct CalDavForm {
    server_url: String,
    username: String,
    password: String,
    /// Leap-19 HTTP auth mode (Auto/Basic/Digest/Bearer).
    auth_mode: DavAuthMode,
    /// 0 = server, 1 = username, 3 = password/token
    /// (2 = auth mode and 4 = local calendar are cyclers).
    field: usize,
    local_calendar_idx: usize,
}

const CALENDAR_COLORS: [&str; 8] = [
    "#F06423", "#2563EB", "#1E9E6A", "#9333EA", "#E11D48", "#0E7490", "#B45309", "#334155",
];

struct CalendarForm {
    name: String,
    color_hex: String,
    default_reminder_minutes: Option<i64>,
    visible: bool,
    editing_idx: Option<usize>,
    confirm_delete: bool,
}

/// Scheduling-assistant dialog state: the tested
/// `SchedulingAssistantModel` plus the event form to return
/// to (Apply writes the chosen slot back into it).
struct SchedulingForm {
    model: SchedulingAssistantModel,
    return_form: Box<NewEventForm>,
    window_days: i64,
}

/// Leap-25 sharing/delegation dialog state. Grants are
/// local (persisted in store meta); the dialog states
/// plainly that no server permission changes. Editor is
/// the delegate level; Owner is not grantable locally.
struct SharingForm {
    calendar_idx: usize,
    grantee: String,
    permission: SharePermission,
    /// 0 never, 1 = 30 days, 2 = 90 days, 3 = 1 year.
    expiry_idx: usize,
    selected_grant: usize,
    /// Zero-based page of the 4-row grant list.
    page: usize,
    confirm_revoke: bool,
    notice: String,
}

/// Leap-28 WebCal subscriptions dialog state. Subscriptions
/// persist in store meta; refresh runs on a worker thread
/// (HTTPS, host-pinned) and swaps store+subs on completion.
struct SubscriptionsForm {
    name: String,
    url: String,
    field: usize,
    selected: usize,
    confirm_remove: bool,
    notice: String,
}

enum Dialog {
    New(Box<NewEventForm>),
    Scheduling(Box<SchedulingForm>),
    Subscriptions(Box<SubscriptionsForm>),
    Calendar(Box<CalendarForm>),
    Sharing(Box<SharingForm>),
    Presence(Box<PresenceForm>),
    Tasks(Box<TasksForm>),
    Journal(Box<JournalForm>),
    Detail {
        event_id: String,
        occurrence_start: DateTime,
    },
    CalDav(CalDavForm),
    ImportPreview(Box<ImportForm>),
}

/// Leap-24 timeline drag state (week/day). A press on a
/// timed block becomes a drag candidate; below the move
/// threshold it stays a click (opens the event), above it
/// a ghost preview follows the pointer and the drop
/// moves/resizes through the same save path as the editor
/// (persist + Microsoft queue mirror). Recurring and
/// all-day occurrences are refused by name.
struct EventDrag {
    event_id: String,
    title: String,
    calendar_id: String,
    orig_start: DateTime,
    orig_end: DateTime,
    mode: DragMode,
    /// Minutes from event start to the grab point (move).
    grab_offset_minutes: i64,
    start_pt: Point,
    current_pt: Point,
    target_date: Date,
    target_minute: i64,
    moved: bool,
    refusal: Option<String>,
}

impl EventDrag {
    fn plan(&self) -> DragPlan {
        plan_drag(
            self.orig_start,
            self.orig_end,
            self.mode,
            self.target_date,
            self.target_minute,
            DAY_START_HOUR * 60,
            DAY_END_HOUR * 60,
        )
    }
}

/// Timeline geometry cached by the last draw so pointer
/// handling converts pixels to (date, minute) with the
/// exact same numbers the user saw.
#[derive(Clone)]
struct TimelineGeom {
    area: Rect,
    gutter: f32,
    col_w: f32,
    grid_y: f32,
    hour_h: f32,
    dates: Vec<Date>,
}

impl TimelineGeom {
    fn minute_at(&self, y: f32) -> i64 {
        DAY_START_HOUR * 60 + (((y - self.grid_y) / self.hour_h) * 60.0) as i64
    }
    fn date_at(&self, x: f32) -> Option<Date> {
        if self.dates.is_empty() {
            return None;
        }
        let idx = ((x - self.area.x() - self.gutter) / self.col_w).floor() as i64;
        let idx = idx.clamp(0, self.dates.len() as i64 - 1) as usize;
        Some(self.dates[idx])
    }
    fn y_for(&self, minute: i64) -> f32 {
        self.grid_y + ((minute - DAY_START_HOUR * 60) as f32 / 60.0) * self.hour_h
    }
    fn column_x(&self, date: Date) -> Option<f32> {
        self.dates
            .iter()
            .position(|d| *d == date)
            .map(|i| self.area.x() + self.gutter + self.col_w * i as f32)
    }
}

struct App {
    theme: Theme,
    store: CalendarStore,
    view: ViewKind,
    focus: Date, // selected day; its month/week is what is shown
    today: Date,
    query: String,
    hover: Point,
    dialog: Option<Dialog>,
    status: String,
    demo: bool,
    next_id: u32,
    /// Local store file to autosave to; `None` for demo /
    /// ICS-only sessions, which stay in memory.
    store_path: Option<std::path::PathBuf>,
    meta: StoreMeta,
    reminder_engine: ReminderEngine,
    /// Reminders currently shown in the banner (first is live).
    due_reminders: Vec<ReminderDue>,
    caldav_session: SyncSession,
    /// Session-only CalDAV password / pasted Bearer token
    /// (never persisted). Empty in Bearer mode means mint
    /// from the shared OAuth vault instead.
    caldav_password: String,
    /// Shared OAuth vault for CalDAV Bearer minting
    /// (Leap-20); travels to the sync worker and back so
    /// the cached token and rotation state survive.
    caldav_oauth_vault: Option<CalendarOAuthVault>,
    sync_rx: Option<
        std::sync::mpsc::Receiver<(
            CalendarStore,
            StoreMeta,
            SyncSession,
            Option<CalendarOAuthVault>,
            ComponentLists,
            Result<String, String>,
        )>,
    >,
    /// Leap-22: event id whose Microsoft delete is armed
    /// (first Delete click); the second click confirms.
    graph_delete_armed: Option<String>,
    /// Semantic hit registry rebuilt each draw: the single
    /// source for pointer, keyboard and AT (issue #9).
    hits: suite::Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix; see issue #9).
    a11y_shared: ui::A11yShared,
    /// True while typing goes to the focused text field
    /// (search, or the dialog field named by the form state).
    /// Starts true: type-to-search before any Tab, as before.
    editing: bool,
    /// Control to focus after the next draw registers it
    /// (dialog open/close focus management).
    pending_focus: Option<String>,
    win_w: f32,
    win_h: f32,
    locale: LocaleNames,
    /// Leap-24 in-flight timeline drag, when pressing a
    /// timed block in week/day view.
    drag: Option<EventDrag>,
    /// Geometry of the last drawn timeline (drag input).
    timeline_geom: Option<TimelineGeom>,
    /// Leap-25 sharing grants (persisted via store meta).
    shares: ShareList,
    /// Leap-25 series-split arm: (event id, occurrence)
    /// awaiting the confirming second click.
    split_armed: Option<(String, DateTime)>,
    /// Leap-26 presence profile (persisted via meta).
    presence: PresenceProfile,
    /// Leap-26 VTODO tasks (persisted via meta ICS).
    tasks: Vec<Task>,
    /// Leap-26 VJOURNAL entries (persisted via meta ICS).
    journal: Vec<JournalEntry>,
    /// Leap-27 presence publishing policy (off by default).
    presence_publish: PresencePublishPolicy,
    /// Leap-28 WebCal subscriptions (persisted via meta).
    webcal_subscriptions: Vec<WebCalSubscription>,
    /// Leap-30 scheduling polls (persisted via meta JSON).
    polls: Vec<SchedulingPoll>,
    /// Leap-30 event templates (persisted via meta JSON).
    templates: Vec<EventTemplate>,
    /// Leap-30 poll/template/scope dialog, when open.
    leap30: Option<Leap30Dialog>,
    /// Leap-31 category book + calendar sets (persisted meta).
    category_book: CategoryBook,
    /// Leap-31 per-calendar working hours (persisted meta).
    working_hours: WorkingHoursBook,
    /// Leap-31 categories/work-hours/agenda dialog.
    leap31: Option<Leap31Dialog>,
    /// Leap-32 resources/sharing/year dialog.
    leap32: Option<Leap32Dialog>,
    /// Leap-32 resource book (persisted meta JSON).
    resources: ResourceBook,
    /// Leap-32 sharing invitees/delegation (persisted meta).
    sharing_book: SharingBook,
    /// Leap-33 picker/attach/planner/escalate dialog.
    leap33: Option<Leap33Dialog>,
    /// Leap-33 attachments/filters/travel/escalations.
    leap33_state: crabby_calendar::Leap33State,
    /// Leap-34 load/focus-blocks/RSVP/series dialog.
    leap34: Option<Leap34Dialog>,
    /// Background feed refresh result: updated subs + store.
    webcal_rx: Option<
        std::sync::mpsc::Receiver<(
            Vec<WebCalSubscription>,
            CalendarStore,
            Result<String, String>,
        )>,
    >,
}

impl App {
    fn period_title(&self) -> String {
        match self.view {
            ViewKind::Month => format!(
                "{} {}",
                self.locale.month_name(self.focus.month),
                self.focus.year
            ),
            ViewKind::Year => format!("{}", self.focus.year),
            ViewKind::Week => {
                week_view(&self.store, self.focus, self.meta.week_start, self.today).title()
            }
            ViewKind::Day => format!(
                "{}, {} {} {}",
                self.locale.weekday_long(self.focus.weekday()),
                self.locale.month_name(self.focus.month),
                self.focus.day,
                self.focus.year
            ),
            ViewKind::Agenda => self
                .locale
                .fill(self.locale.from_template, &[&self.focus.pretty()]),
        }
    }

    fn step_period(&mut self, dir: i64) {
        self.focus = match self.view {
            ViewKind::Month => self.focus.add_months_clamped(dir),
            ViewKind::Year => self.focus.add_months_clamped(dir * 12),
            ViewKind::Week | ViewKind::Agenda => self.focus.add_days(dir * 7),
            ViewKind::Day => self.focus.add_days(dir),
        };
    }

    fn calendar_color(&self, calendar_id: &str) -> Color {
        self.store
            .calendar(calendar_id)
            .and_then(|c| Color::from_hex(&c.color_hex))
            .unwrap_or(BRAND)
    }

    fn search_hits(&self) -> Vec<(String, String, Option<DateTime>)> {
        // (event_id, label, next occurrence start)
        let from = DateTime::midnight(self.today);
        self.store
            .search(&self.query, from)
            .iter()
            .take(8)
            .map(|e| {
                let next = e.next_occurrence(from).map(|o| o.start);
                let when = next
                    .map(|s| {
                        format!(
                            "{} {} · {}",
                            self.locale.weekday_short(s.date.weekday()),
                            s.date.day,
                            s.time.pretty12()
                        )
                    })
                    .unwrap_or_else(|| self.locale.no_upcoming.into());
                (e.id.clone(), format!("{}  ·  {}", e.title, when), next)
            })
            .collect()
    }

    fn week_start(&self) -> Weekday {
        self.meta.week_start
    }

    fn is_syncing(&self) -> bool {
        self.sync_rx.is_some()
    }

    /// True when the next CalDAV round will be an RFC 6578
    /// incremental sync-collection (a token is stored and the
    /// server has not refused the report).
    fn incremental_sync(&self) -> bool {
        self.caldav_session.sync_token.is_some() && !self.caldav_session.sync_unsupported
    }

    fn sync_label(&self) -> String {
        let base = self.sync_label_base();
        // Persisted tentative holds stay visible in the
        // sidebar/header status instead of silently blocking
        // scheduling searches.
        let active = self.meta.holds.active_count() + self.meta.holds.confirmed_count();
        if active == 0 {
            base
        } else {
            format!(
                "{base} · {}",
                self.locale
                    .fill(self.locale.tentative_holds_template, &[&active.to_string()])
            )
        }
    }

    fn sync_label_base(&self) -> String {
        if self.is_syncing() {
            return self.locale.caldav_syncing.into();
        }
        match &self.meta.caldav {
            None => self.locale.local_only.into(),
            Some(c) if !c.last_error.is_empty() => self
                .locale
                .fill(self.locale.caldav_error_template, &[&c.last_error]),
            Some(c) => match c.last_sync_unix {
                Some(t) => self.locale.fill(
                    if self.is_graph_account() {
                        self.locale.graph_synced_template
                    } else {
                        self.locale.caldav_synced_template
                    },
                    &[
                        if c.calendar_name.is_empty() {
                            self.locale.calendar_lower
                        } else {
                            &c.calendar_name
                        },
                        &DateTime::from_epoch_seconds_utc(t).time.hhmm(),
                    ],
                ),
                None => {
                    if self.is_graph_account() {
                        self.locale.graph_not_synced.into()
                    } else {
                        self.locale.caldav_not_synced.into()
                    }
                }
            },
        }
    }

    fn open_new_event(&mut self) {
        self.dialog = Some(Dialog::New(Box::new(NewEventForm {
            title: String::new(),
            location: String::new(),
            description: String::new(),
            attendees: String::new(),
            all_day: false,
            recurrence_choice: RecurrenceChoice::None,
            recurrence_interval: 1,
            recurrence_count: None,
            custom_recurrence: None,
            status: EventStatus::Confirmed,
            busy: true,
            page: 0,
            date: self.focus,
            start_hour: 9,
            start_minute: 0,
            duration_minutes: 60,
            calendar_idx: 0,
            reminder_minutes: self
                .store
                .calendars
                .first()
                .and_then(|c| c.default_reminder_minutes)
                .or(Some(15)),
            repeat_count: String::new(),
            repeat_interval_amount: "5".into(),
            repeat_interval_unit: RepeatUnit::Minutes,
            abs_at: String::new(),
            // New events start floating (local wall time); the
            // Timezone row can pin a named zone. An absolute
            // reminder typed here names its instant in the
            // same zone.
            abs_timezone: TimeZone::floating(),
            rel_action: ReminderAction::Display,
            abs_action: ReminderAction::Display,
            abs_repeat_count: String::new(),
            abs_repeat_interval_amount: "5".into(),
            abs_repeat_interval_unit: RepeatUnit::Minutes,
            event_timezone: TimeZone::floating(),
            convert_note: String::new(),
            field: 0,
            editing_id: None,
        })));
    }

    fn open_edit_event(&mut self, event_id: &str) {
        let Some(event) = self.store.event(event_id).cloned() else {
            return;
        };
        let calendar_idx = self
            .store
            .calendars
            .iter()
            .position(|c| c.id == event.calendar_id)
            .unwrap_or(0);
        let relative = event.reminders.iter().find(|r| !r.is_absolute());
        let (repeat_count, repeat_interval_amount, repeat_interval_unit) =
            repeat_form_fields(relative.and_then(|r| r.repeat));
        // The first absolute reminder is form-editable too
        // (instant in its preserved zone form + its repeat
        // schedule); any further reminders of either kind are
        // preserved untouched on save.
        let absolute = event.reminders.iter().find(|r| r.is_absolute());
        let (abs_at, abs_timezone, abs_action) = match absolute {
            Some(Reminder {
                trigger: ReminderTrigger::Absolute { at, timezone },
                action,
                ..
            }) => (format_absolute_at(*at), timezone.clone(), *action),
            _ => (
                String::new(),
                event.timezone.clone(),
                ReminderAction::Display,
            ),
        };
        let (abs_repeat_count, abs_repeat_interval_amount, abs_repeat_interval_unit) =
            repeat_form_fields(absolute.and_then(|r| r.repeat));
        self.dialog = Some(Dialog::New(Box::new(NewEventForm {
            title: event.title.clone(),
            location: event.location.clone(),
            description: event.description.clone(),
            attendees: event.attendees.join(", "),
            all_day: event.all_day,
            recurrence_choice: recurrence_choice_of(&event),
            recurrence_interval: event.recurrence.as_ref().map(|r| r.interval).unwrap_or(1),
            recurrence_count: event.recurrence.as_ref().and_then(|r| r.count),
            custom_recurrence: match recurrence_choice_of(&event) {
                RecurrenceChoice::Custom => event.recurrence.clone(),
                _ => None,
            },
            status: event.status,
            busy: event.busy,
            page: 0,
            date: event.start.date,
            start_hour: event.start.time.hour,
            start_minute: event.start.time.minute,
            duration_minutes: (event.duration_seconds() / 60).max(15),
            calendar_idx,
            reminder_minutes: event.reminders.iter().find_map(|r| r.minutes_before()),
            repeat_count,
            repeat_interval_amount,
            repeat_interval_unit,
            abs_at,
            abs_timezone,
            rel_action: relative
                .map(|r| r.action)
                .unwrap_or(ReminderAction::Display),
            abs_action,
            abs_repeat_count,
            abs_repeat_interval_amount,
            abs_repeat_interval_unit,
            event_timezone: event.timezone.clone(),
            convert_note: String::new(),
            field: 0,
            editing_id: Some(event.id.clone()),
        })));
    }

    fn open_sharing(&mut self) {
        self.dialog = Some(Dialog::Sharing(Box::new(SharingForm {
            calendar_idx: 0,
            grantee: String::new(),
            permission: SharePermission::Viewer,
            expiry_idx: 0,
            selected_grant: 0,
            page: 0,
            confirm_revoke: false,
            notice: String::new(),
        })));
    }

    fn open_subscriptions(&mut self) {
        self.dialog = Some(Dialog::Subscriptions(Box::new(SubscriptionsForm {
            name: String::new(),
            url: String::new(),
            field: 1,
            selected: 0,
            confirm_remove: false,
            notice: String::new(),
        })));
    }

    fn subscriptions_notice(&mut self, notice: String) {
        self.status = notice.clone();
        if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
            form.notice = notice;
        }
    }

    /// Subscribe (Leap-28): validate the feed URL, create
    /// the read-only calendar, persist, then refresh on the
    /// worker. Credential-bearing/plain-HTTP URLs refused.
    fn subscriptions_add(&mut self) {
        let Some(Dialog::Subscriptions(form)) = &self.dialog else {
            return;
        };
        let (name, url) = (form.name.trim().to_string(), form.url.trim().to_string());
        if self.webcal_subscriptions.len() >= MAX_WEBCAL_SUBSCRIPTIONS {
            self.subscriptions_notice("Subscription limit reached.".into());
            return;
        }
        let normalized = match normalize_feed_url(&url) {
            Ok(u) => u,
            Err(e) => {
                self.subscriptions_notice(format!("Feed refused: {e}"));
                return;
            }
        };
        if self
            .webcal_subscriptions
            .iter()
            .any(|s| s.url == normalized)
        {
            self.subscriptions_notice("Already subscribed to that feed.".into());
            return;
        }
        self.next_id += 1;
        let calendar_id = format!("webcal-{}", self.next_id);
        let sub = match WebCalSubscription::new(&calendar_id, &name, &normalized) {
            Ok(s) => s,
            Err(e) => {
                self.subscriptions_notice(format!("Feed refused: {e}"));
                return;
            }
        };
        self.store.calendars.push(Calendar::new(
            calendar_id,
            if name.is_empty() {
                "Subscribed calendar".to_string()
            } else {
                name
            },
            "#3366cc",
        ));
        self.webcal_subscriptions.push(sub);
        if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
            form.selected = self.webcal_subscriptions.len() - 1;
            form.name.clear();
            form.url.clear();
            form.confirm_remove = false;
        }
        self.persist();
        self.subscriptions_refresh_selected();
    }

    /// Refresh the selected feed on a worker thread (HTTPS,
    /// host-pinned, conditional). The dialog stays usable;
    /// completion swaps store+subs and persists.
    fn subscriptions_refresh_selected(&mut self) {
        if self.webcal_rx.is_some() {
            self.subscriptions_notice("A feed refresh is already running.".into());
            return;
        }
        let selected = match &self.dialog {
            Some(Dialog::Subscriptions(form)) => form.selected,
            _ => 0,
        };
        let Some(sub) = self.webcal_subscriptions.get(selected).cloned() else {
            self.subscriptions_notice("No subscription selected to refresh.".into());
            return;
        };
        let mut subs = self.webcal_subscriptions.clone();
        let mut store = self.store.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.webcal_rx = Some(rx);
        self.subscriptions_notice(format!("Refreshing {} ...", sub.url));
        std::thread::spawn(move || {
            let now = now_utc().epoch_seconds_as_utc();
            let result = subs
                .iter_mut()
                .find(|s| s.calendar_id == sub.calendar_id)
                .ok_or_else(|| "subscription vanished".to_string())
                .and_then(|target| {
                    refresh_subscription(&HttpsFeedTransport, target, &mut store, "#3366cc", now)
                        .map(|outcome| match outcome {
                            FeedOutcome::NotModified => {
                                format!("{} unchanged (304).", target.url)
                            }
                            FeedOutcome::Updated { event_count, .. } => format!(
                                "Feed refreshed: {event_count} event(s) from {}.",
                                target.url
                            ),
                        })
                });
            let _ = tx.send((subs, store, result));
        });
    }

    fn poll_webcal(&mut self) -> bool {
        let Some(rx) = &self.webcal_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((subs, store, result)) => {
                self.webcal_rx = None;
                self.webcal_subscriptions = subs;
                self.store = store;
                let notice = match result {
                    Ok(summary) => summary,
                    Err(e) => format!("Feed refresh failed: {e} (previous events kept)"),
                };
                self.subscriptions_notice(notice);
                self.persist();
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.webcal_rx = None;
                self.subscriptions_notice("Feed refresh worker stopped.".into());
                true
            }
        }
    }

    /// Remove the selected subscription with its calendar
    /// and events; first click arms, second confirms.
    fn subscriptions_remove(&mut self) {
        let Some(Dialog::Subscriptions(form)) = &self.dialog else {
            return;
        };
        let (selected, armed) = (form.selected, form.confirm_remove);
        let Some(sub) = self.webcal_subscriptions.get(selected).cloned() else {
            self.subscriptions_notice("No subscription selected to remove.".into());
            return;
        };
        if !armed {
            if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
                form.confirm_remove = true;
            }
            self.subscriptions_notice(format!(
                "Remove subscription {} and its {} event(s)? Click Remove again to confirm.",
                sub.url, sub.event_count
            ));
            return;
        }
        remove_subscription(
            &mut self.webcal_subscriptions,
            &mut self.store,
            &sub.calendar_id,
        );
        if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
            form.confirm_remove = false;
            form.selected = 0;
        }
        self.persist();
        self.subscriptions_notice(format!("Subscription {} removed.", sub.url));
    }

    /// Screenshot-only subscriptions seed (Leap-28): two
    /// demo feeds with sync state; nothing is contacted.
    fn seed_demo_subscriptions(&mut self) {
        let now = now_utc().epoch_seconds_as_utc();
        for (id, name, url, count, ago) in [
            (
                "webcal-demo-holidays",
                "Holidays",
                "https://example.com/holidays.ics",
                12usize,
                3600i64,
            ),
            (
                "webcal-demo-team",
                "Team calendar",
                "https://example.com/team.ics",
                48usize,
                7200i64,
            ),
        ] {
            if self.store.calendars.iter().all(|c| c.id != id) {
                self.store
                    .calendars
                    .push(Calendar::new(id, name, "#3366cc"));
            }
            if self
                .webcal_subscriptions
                .iter()
                .all(|s| s.calendar_id != id)
            {
                let mut sub = WebCalSubscription::new(id, name, url).unwrap();
                sub.event_count = count;
                sub.last_sync_unix = Some(now - ago);
                sub.etag = Some("\"demo\"".into());
                self.webcal_subscriptions.push(sub);
            }
        }
        self.open_subscriptions();
        if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
            form.notice =
                "Feeds are read-only; refresh replaces their events (screenshot demo, nothing is contacted)."
                    .into();
        }
        self.status = "Calendar subscriptions (screenshot demo)".into();
    }

    fn sharing_grant(&mut self) {
        let Some(Dialog::Sharing(form)) = &self.dialog else {
            return;
        };
        let Some(cal) = self.store.calendars.get(form.calendar_idx).cloned() else {
            return;
        };
        let grantee = form.grantee.trim().to_string();
        let permission = form.permission;
        let now = now_utc().epoch_seconds_as_utc();
        let expires = match form.expiry_idx {
            1 => Some(now + 30 * 86_400),
            2 => Some(now + 90 * 86_400),
            3 => Some(now + 365 * 86_400),
            _ => None,
        };
        if self
            .shares
            .grant(&cal.id, &grantee, permission, now, expires)
        {
            self.status = format!(
                "{} shared with {} as {} (local grant; no server permission changed)",
                cal.name,
                grantee,
                permission.label()
            );
            if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                form.notice = self.status.clone();
                form.grantee.clear();
                form.confirm_revoke = false;
            }
            self.persist();
        } else if let Some(Dialog::Sharing(form)) = &mut self.dialog {
            form.notice =
                "Grant refused: enter a valid email address (or the grant list is full).".into();
        }
    }

    fn sharing_revoke(&mut self) {
        let Some(Dialog::Sharing(form)) = &self.dialog else {
            return;
        };
        let Some(cal) = self.store.calendars.get(form.calendar_idx).cloned() else {
            return;
        };
        let grants: Vec<ShareGrant> = self
            .shares
            .grants_for_calendar(&cal.id)
            .into_iter()
            .cloned()
            .collect();
        let Some(grant) = grants.get(form.selected_grant).cloned() else {
            if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                form.notice = "No grant selected to revoke.".into();
            }
            return;
        };
        if !form.confirm_revoke {
            if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                form.confirm_revoke = true;
                form.notice = format!(
                    "Revoke {} access for {}? Click Revoke again to confirm.",
                    grant.permission.label(),
                    grant.grantee
                );
            }
            return;
        }
        self.shares.revoke(&cal.id, &grant.grantee);
        self.status = format!("Share with {} revoked", grant.grantee);
        if let Some(Dialog::Sharing(form)) = &mut self.dialog {
            form.confirm_revoke = false;
            form.selected_grant = 0;
            form.notice = self.status.clone();
        }
        self.persist();
    }

    /// Export a VFREEBUSY .ics for the next 7 days to
    /// Downloads (busy spans only, no titles). Honest
    /// status with the path; nothing is sent anywhere.
    fn sharing_export_freebusy(&mut self) {
        let start = DateTime::midnight(self.focus);
        let end = start.add_days(7);
        let owner = self
            .meta
            .caldav
            .as_ref()
            .map(|c| c.username.clone())
            .unwrap_or_default();
        let doc = write_freebusy(&self.store, &owner, start, end, now_utc());
        let dir = std::env::var_os("HOME")
            .map(|home| std::path::PathBuf::from(home).join("Downloads"))
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let path = dir.join("crabby-freebusy.ics");
        match std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, &doc)) {
            Ok(()) => {
                self.status = format!(
                    "Free/busy for the next 7 days written to {} (busy spans only, no titles; nothing sent)",
                    path.display()
                );
            }
            Err(e) => {
                self.status = format!("Could not write free/busy file: {e}");
            }
        }
        if let Some(Dialog::Sharing(form)) = &mut self.dialog {
            form.notice = self.status.clone();
        }
    }

    /// Leap-25 recurrence depth: "this and following"
    /// series split from the detail dialog. First click
    /// arms with a plain-language warning; second click
    /// splits (original truncated, new series from this
    /// occurrence, later exceptions re-homed) and opens
    /// the new series in the editor.
    fn split_series_action(&mut self, event_id: &str, occurrence_start: DateTime) {
        if self.split_armed.as_ref() != Some(&(event_id.to_string(), occurrence_start)) {
            self.split_armed = Some((event_id.to_string(), occurrence_start));
            self.status = format!(
                "Split series at {}? Earlier occurrences keep the old rule; this and following become a new series. Click again to confirm.",
                occurrence_start.date.pretty()
            );
            return;
        }
        self.split_armed = None;
        self.next_id += 1;
        let new_id = format!("crabby-{}@crabby-calendar", self.next_id);
        match split_series(
            &mut self.store,
            event_id,
            occurrence_start,
            &new_id,
            OccurrenceEdit::default(),
        ) {
            Ok(split) => {
                self.status = format!(
                    "Series split: {} occurrence(s) kept on the original, new series from {}",
                    split.plan.occurrences_before,
                    occurrence_start.date.pretty()
                );
                self.persist();
                self.open_edit_event(&split.plan.new_series_id.clone());
            }
            Err(e) => {
                self.status = format!("Could not split series: {e}");
            }
        }
    }

    fn open_new_calendar(&mut self) {
        let color = CALENDAR_COLORS[self.store.calendars.len() % CALENDAR_COLORS.len()];
        self.dialog = Some(Dialog::Calendar(Box::new(CalendarForm {
            name: String::new(),
            color_hex: color.into(),
            default_reminder_minutes: Some(15),
            visible: true,
            editing_idx: None,
            confirm_delete: false,
        })));
    }

    fn open_edit_calendar(&mut self, idx: usize) {
        let Some(cal) = self.store.calendars.get(idx).cloned() else {
            return;
        };
        self.dialog = Some(Dialog::Calendar(Box::new(CalendarForm {
            name: cal.name,
            color_hex: cal.color_hex,
            default_reminder_minutes: cal.default_reminder_minutes,
            visible: cal.visible,
            editing_idx: Some(idx),
            confirm_delete: false,
        })));
    }

    fn save_calendar_form(&mut self) {
        let Some(Dialog::Calendar(form)) = &self.dialog else {
            return;
        };
        let name = form.name.trim().to_string();
        if name.is_empty() {
            self.status = self.locale.calendar_needs_name.into();
            return;
        }
        let (color, reminder, visible, editing) = (
            form.color_hex.clone(),
            form.default_reminder_minutes,
            form.visible,
            form.editing_idx,
        );
        match editing {
            Some(idx) => {
                if let Some(cal) = self.store.calendars.get_mut(idx) {
                    cal.name = name.clone();
                    cal.color_hex = color;
                    cal.default_reminder_minutes = reminder;
                    cal.visible = visible;
                }
                self.status = self
                    .locale
                    .fill(self.locale.saved_calendar_template, &[&name]);
            }
            None => {
                let base: String = name
                    .to_lowercase()
                    .chars()
                    .map(|c| if c.is_alphanumeric() { c } else { '-' })
                    .collect();
                let base = base.trim_matches('-');
                let base = if base.is_empty() { "calendar" } else { base };
                let mut id = base.to_string();
                let mut n = 2;
                while self.store.calendar(&id).is_some() {
                    id = format!("{base}-{n}");
                    n += 1;
                }
                let mut cal = Calendar::new(id, name.clone(), color);
                cal.default_reminder_minutes = reminder;
                cal.visible = visible;
                self.store.add_calendar(cal);
                self.status = self
                    .locale
                    .fill(self.locale.added_calendar_template, &[&name]);
            }
        }
        self.dialog = None;
        self.persist();
    }

    fn delete_calendar_form(&mut self) {
        let Some(Dialog::Calendar(form)) = &mut self.dialog else {
            return;
        };
        let Some(idx) = form.editing_idx else {
            return;
        };
        if self.store.calendars.len() <= 1 {
            self.status = self.locale.keep_one_calendar.into();
            return;
        }
        if !form.confirm_delete {
            form.confirm_delete = true;
            return;
        }
        let cal = self.store.calendars.remove(idx);
        let before = self.store.events.len();
        self.store.events.retain(|e| e.calendar_id != cal.id);
        let removed = before - self.store.events.len();
        if let Some(c) = &mut self.meta.caldav {
            if c.local_calendar_id == cal.id {
                c.local_calendar_id = self.store.calendars[0].id.clone();
            }
        }
        self.status = self.locale.fill(
            self.locale.deleted_calendar_template,
            &[&cal.name, &removed.to_string()],
        );
        self.dialog = None;
        self.persist();
    }

    fn open_caldav(&mut self) {
        let (server_url, username, auth_mode, local_calendar_idx) = match &self.meta.caldav {
            Some(c) => (
                c.server_url.clone(),
                c.username.clone(),
                DavAuthMode::parse(&c.auth_mode),
                self.store
                    .calendars
                    .iter()
                    .position(|cal| cal.id == c.local_calendar_id)
                    .unwrap_or(0),
            ),
            None => (String::new(), String::new(), DavAuthMode::Auto, 0),
        };
        self.dialog = Some(Dialog::CalDav(CalDavForm {
            server_url,
            username,
            password: self.caldav_password.clone(),
            auth_mode,
            field: 0,
            local_calendar_idx,
        }));
    }

    fn save_caldav_form(&mut self) -> bool {
        let Some(Dialog::CalDav(form)) = &self.dialog else {
            return false;
        };
        let server_url = form.server_url.trim().to_string();
        let username = form.username.trim().to_string();
        if server_url.is_empty() || username.is_empty() {
            self.status = self.locale.caldav_needs_server.into();
            return false;
        }
        if let Err(e) = ServerUrl::parse(&server_url) {
            self.status = self
                .locale
                .fill(self.locale.caldav_server_url_template, &[&e.to_string()]);
            return false;
        }
        let local_calendar_id = self
            .store
            .calendars
            .get(form.local_calendar_idx % self.store.calendars.len().max(1))
            .map(|c| c.id.clone())
            .unwrap_or_default();
        self.caldav_password = form.password.clone();
        let previous = self.meta.caldav.clone().unwrap_or_default();
        // Changing server/account invalidates the discovered
        // collection and sync state; keeping them would sync
        // against the wrong calendar.
        let same_account = previous.server_url == server_url && previous.username == username;
        self.meta.caldav = Some(CalDavMeta {
            server_url,
            username,
            calendar_url: if same_account {
                previous.calendar_url
            } else {
                String::new()
            },
            calendar_name: if same_account {
                previous.calendar_name
            } else {
                String::new()
            },
            local_calendar_id,
            last_sync_unix: if same_account {
                previous.last_sync_unix
            } else {
                None
            },
            last_error: String::new(),
            sync_session: if same_account {
                previous.sync_session
            } else {
                String::new()
            },
            auth_mode: form.auth_mode.as_str().to_string(),
            // Graph delta cursor + pending writes survive a
            // config re-save for the same account; changing
            // account drops both (they name the old account's
            // calendar and events).
            graph_account: if same_account {
                previous.graph_account
            } else {
                String::new()
            },
            graph_calendar_id: if same_account {
                previous.graph_calendar_id
            } else {
                String::new()
            },
            graph_local_calendar_id: if same_account {
                previous.graph_local_calendar_id
            } else {
                String::new()
            },
            graph_delta_link: if same_account {
                previous.graph_delta_link
            } else {
                String::new()
            },
            graph_window_start_unix: if same_account {
                previous.graph_window_start_unix
            } else {
                0
            },
            graph_window_end_unix: if same_account {
                previous.graph_window_end_unix
            } else {
                0
            },
            graph_pending_writes: if same_account {
                previous.graph_pending_writes
            } else {
                String::new()
            },
            component_sync_state: if same_account {
                previous.component_sync_state
            } else {
                String::new()
            },
        });
        if !same_account {
            self.caldav_session = SyncSession::new();
        }
        self.status = self.locale.caldav_saved_status.into();
        self.persist();
        true
    }

    /// True when the configured account syncs over
    /// Microsoft Graph (Bearer + Microsoft surface), never
    /// CalDAV. Shared by the sync round and GUI writes.
    fn is_graph_account(&self) -> bool {
        self.meta.caldav.as_ref().is_some_and(|c| {
            DavAuthMode::parse(&c.auth_mode).secret_is_token()
                && (c.server_url.contains("graph.microsoft.com")
                    || calendar_oauth_provider_for_account(&c.username, &c.server_url)
                        .is_some_and(|p| p.surface() == CalendarSurface::MicrosoftGraph))
        })
    }

    fn graph_mapped_calendar_id(&self) -> Option<String> {
        if !self.is_graph_account() {
            return None;
        }
        self.meta
            .caldav
            .as_ref()
            .map(|c| c.local_calendar_id.clone())
            .filter(|id| !id.is_empty())
            .or_else(|| self.store.calendars.first().map(|c| c.id.clone()))
    }

    fn graph_pending_count(&self) -> usize {
        self.meta
            .caldav
            .as_ref()
            .map(|c| {
                GraphWriteQueue::deserialize(&c.graph_pending_writes)
                    .0
                    .len()
            })
            .unwrap_or(0)
    }

    /// Enqueue one GUI write for Microsoft and persist the
    /// queue. Returns the honest status suffix: queued
    /// (with count) or queue-full local-only. The write is
    /// never reported sent here; only a sync round that
    /// Graph accepts can say that.
    fn enqueue_graph_write(&mut self, write: GraphPendingWrite) -> String {
        let Some(caldav) = &mut self.meta.caldav else {
            return String::new();
        };
        let (mut queue, _skipped) = GraphWriteQueue::deserialize(&caldav.graph_pending_writes);
        let outcome = queue.enqueue(write);
        caldav.graph_pending_writes = queue.serialize();
        match outcome {
            GraphEnqueueOutcome::QueueFull => {
                format!(" {}", self.locale.graph_queue_full)
            }
            GraphEnqueueOutcome::CancelledCreate => String::new(),
            _ => format!(
                " {}",
                self.locale.fill(
                    self.locale.graph_queued_template,
                    &[&queue.len().to_string()]
                )
            ),
        }
    }

    /// After a local save, mirror the edit into the
    /// Microsoft pending-write queue when the event lives
    /// in (or just left) the Graph-mapped calendar, then
    /// attempt a sync round immediately when a token is
    /// already in hand. Without credentials the edit stays
    /// honestly queued for the next sync.
    fn after_event_saved_graph(&mut self, event_id: &str, was_mapped: bool) {
        let Some(mapped) = self.graph_mapped_calendar_id() else {
            return;
        };
        let Some(event) = self.store.event(event_id).cloned() else {
            return;
        };
        let graph_calendar_id = self
            .meta
            .caldav
            .as_ref()
            .map(|c| c.graph_calendar_id.clone())
            .unwrap_or_default();
        let body = local_event_to_graph_json(&event);
        let suffix = if let Some(graph_id) = event.id.strip_prefix("graph:") {
            if event.calendar_id == mapped {
                self.enqueue_graph_write(GraphPendingWrite::Update {
                    local_event_id: event.id.clone(),
                    graph_event_id: graph_id.to_string(),
                    title: event.title.clone(),
                    body_json: body,
                })
            } else if was_mapped {
                // Moved out of the Microsoft calendar: delete
                // it there, keep the local copy under a fresh
                // local id so delta pruning cannot touch it.
                let suffix = self.enqueue_graph_write(GraphPendingWrite::Delete {
                    local_event_id: event.id.clone(),
                    graph_event_id: graph_id.to_string(),
                    title: event.title.clone(),
                });
                self.next_id += 1;
                let new_id = format!("crabby-{}@crabby-calendar", self.next_id);
                if let Some(stored) = self.store.events.iter_mut().find(|e| e.id == event.id) {
                    stored.id = new_id;
                }
                suffix
            } else {
                String::new()
            }
        } else if event.calendar_id == mapped {
            let pending_create = self.meta.caldav.as_ref().is_some_and(|c| {
                GraphWriteQueue::deserialize(&c.graph_pending_writes)
                    .0
                    .writes
                    .iter()
                    .any(|w| {
                        matches!(w, GraphPendingWrite::Create { local_event_id, .. } if local_event_id == &event.id)
                    })
            });
            if pending_create {
                self.enqueue_graph_write(GraphPendingWrite::Update {
                    local_event_id: event.id.clone(),
                    graph_event_id: String::new(),
                    title: event.title.clone(),
                    body_json: body,
                })
            } else {
                self.enqueue_graph_write(GraphPendingWrite::Create {
                    local_event_id: event.id.clone(),
                    graph_calendar_id,
                    title: event.title.clone(),
                    body_json: body,
                })
            }
        } else {
            String::new()
        };
        if !suffix.is_empty() {
            self.status.push_str(&suffix);
            self.persist();
            if !self.caldav_password.is_empty() || self.caldav_oauth_vault.is_some() {
                self.start_caldav_sync();
            }
        }
    }

    fn start_caldav_sync(&mut self) {
        if self.is_syncing() {
            self.status = self.locale.caldav_sync_running.into();
            return;
        }
        if self.meta.caldav.is_none() {
            self.open_caldav();
            self.status = self.locale.configure_caldav_first.into();
            return;
        }
        // Bearer with no pasted token: mint from the shared
        // OAuth vault (Leap-20). The vault is built lazily
        // from the environment / shared addressing; when
        // minting is not configured the dialog explains the
        // two honest options instead of failing mid-sync.
        let bearer = self
            .meta
            .caldav
            .as_ref()
            .map(|c| DavAuthMode::parse(&c.auth_mode).secret_is_token())
            .unwrap_or(false);
        if bearer && self.caldav_password.is_empty() && self.caldav_oauth_vault.is_none() {
            let (username, server_url) = self
                .meta
                .caldav
                .as_ref()
                .map(|c| (c.username.clone(), c.server_url.clone()))
                .unwrap_or_default();
            match CalendarOAuthVault::from_shared_for(
                &CalendarSystemSecretStore::new(),
                &username,
                &server_url,
            ) {
                Ok(Some(vault)) => self.caldav_oauth_vault = Some(vault),
                Ok(None) => {
                    self.open_caldav();
                    self.status = "Paste an OAuth access token, or sign in in Crabby Mail \
                                   (mail + calendar, Remember in keychain) so Calendar can \
                                   mint from the shared OS-keychain sign-in. Env fallback: \
                                   CRABBY_OAUTH_CLIENT_ID_<PROVIDER> + \
                                   CRABBY_CALENDAR_OAUTH_REFRESH_TOKEN."
                        .into();
                    return;
                }
                Err(e) => {
                    self.open_caldav();
                    self.status = e;
                    return;
                }
            }
        }
        if self.caldav_password.is_empty() && self.caldav_oauth_vault.is_none() {
            self.open_caldav();
            self.status = self.locale.enter_caldav_password.into();
            return;
        }
        let mut store = self.store.clone();
        let mut meta = self.meta.clone();
        let mut session = self.caldav_session.clone();
        // Leap-27: tasks/journal travel with the round so
        // VTODO/VJOURNAL sync in the same collection.
        let mut component_lists = ComponentLists {
            tasks: self.tasks.clone(),
            journal: self.journal.clone(),
        };
        let password = self.caldav_password.clone();
        let mut vault = self.caldav_oauth_vault.take();
        // Microsoft accounts sync over Graph, never CalDAV
        // (Microsoft 365 has no CalDAV endpoint).
        let is_graph = bearer
            && meta.caldav.as_ref().is_some_and(|c| {
                c.server_url.contains("graph.microsoft.com")
                    || calendar_oauth_provider_for_account(&c.username, &c.server_url)
                        .is_some_and(|p| p.surface() == CalendarSurface::MicrosoftGraph)
            });
        let locale = self.locale;
        let (tx, rx) = std::sync::mpsc::channel();
        self.sync_rx = Some(rx);
        self.status = self.locale.caldav_syncing.into();
        std::thread::spawn(move || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            // Mint before sync when Bearer has no pasted
            // token; a pasted token still wins (explicit).
            let mut mint_warning: Option<String> = None;
            let secret = if password.is_empty() {
                match vault.as_mut() {
                    Some(vault) => match vault.mint_persisting(
                        &CalendarHttpsTokenEndpoint,
                        &CalendarSystemSecretStore::new(),
                        now,
                    ) {
                        Ok((token, warning)) => {
                            mint_warning = warning;
                            Ok(token)
                        }
                        Err(e) => Err(e),
                    },
                    None => Ok(password.clone()),
                }
            } else {
                Ok(password.clone())
            };
            let result = if is_graph {
                match secret {
                    Err(e) => Err(e),
                    Ok(token) => {
                        graph_sync_once(&mut store, &mut meta, &token, now).map(|mut summary| {
                            if let Some(warning) = &mint_warning {
                                summary.push_str(&format!("; {warning}"));
                            }
                            summary
                        })
                    }
                }
            } else {
                match secret {
                    Err(e) => Err(e),
                    Ok(secret) => match meta.caldav.as_mut() {
                        Some(caldav_meta) => {
                            let mut comp_state = if caldav_meta
                                .component_sync_state
                                .trim()
                                .is_empty()
                            {
                                ComponentSyncState::default()
                            } else {
                                match ComponentSyncState::parse(&caldav_meta.component_sync_state) {
                                    Ok(state) => state,
                                    Err(e) => {
                                        return {
                                            let _ = tx.send((
                                                store,
                                                meta,
                                                session,
                                                vault,
                                                component_lists,
                                                Err(format!("stored component sync state: {e}")),
                                            ));
                                        }
                                    }
                                }
                            };
                            let result = caldav_sync_once_with_components(
                                &HttpsTransport,
                                &mut store,
                                caldav_meta,
                                &mut session,
                                &mut component_lists,
                                &mut comp_state,
                                &secret,
                                now,
                            );
                            caldav_meta.component_sync_state = comp_state.serialize();
                            result.map(|report| {
                                let mut summary = report.summary();
                                if !report.supported_components.is_empty() {
                                    summary.push_str(&format!(
                                        "; server components: {}",
                                        report.supported_components.join(", ")
                                    ));
                                }
                                if !report.warnings.is_empty() {
                                    summary.push_str(&format!("; {}", report.warnings.join("; ")));
                                }
                                summary
                            })
                        }
                        None => Err(locale.caldav_not_configured.into()),
                    },
                }
            };
            let _ = tx.send((store, meta, session, vault, component_lists, result));
        });
    }

    fn poll_caldav_sync(&mut self) -> bool {
        let Some(rx) = &self.sync_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((store, meta, session, vault, component_lists, result)) => {
                self.sync_rx = None;
                self.store = store;
                self.meta = meta;
                self.caldav_session = session;
                self.caldav_oauth_vault = vault;
                self.tasks = component_lists.tasks;
                self.journal = component_lists.journal;
                let mut keychain_note = String::new();
                if let Some(vault) = self.caldav_oauth_vault.as_mut() {
                    let keychain = CalendarSystemSecretStore::new();
                    if vault.grant_revoked() {
                        if let Ok(true) = vault.forget_in_keychain(&keychain) {
                            keychain_note = " Shared sign-in removed from the OS keychain.".into();
                        }
                    } else if let Err(e) = vault.persist_rotation(&keychain) {
                        keychain_note = format!(" {e}");
                    }
                }
                self.status = match result {
                    Ok(summary) => format!("{summary}{keychain_note}"),
                    Err(e) => format!(
                        "{}{keychain_note}",
                        self.locale
                            .fill(self.locale.caldav_sync_failed_template, &[&e])
                    ),
                };
                self.persist();
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.sync_rx = None;
                self.status = self.locale.caldav_worker_stopped.into();
                true
            }
        }
    }

    fn resolve_first_conflict(&mut self, choice: ConflictChoice) {
        let Some(conflict) = self.caldav_session.conflicts.first().cloned() else {
            return;
        };
        let uid = conflict.uid.clone();
        let new_uid = format!("crabby-{}@crabby-calendar", {
            self.next_id += 1;
            self.next_id
        });
        if choice == ConflictChoice::KeepBoth {
            if let Some(event) = self.store.event(&uid).cloned() {
                let mut copy = event;
                copy.id = new_uid.clone();
                copy.uid = new_uid.clone();
                copy.recurrence_id = None;
                copy.title = self
                    .locale
                    .fill(self.locale.local_copy_template, &[&copy.title.clone()]);
                self.store.add_event(copy);
            }
        }
        let _ = self
            .caldav_session
            .resolve_conflict(&uid, choice, Some(&new_uid));
        // Make the next round do what the choice says: the
        // hash-based dirty detector must not re-flag a
        // keep-remote event, and keep-local must upload
        // conditional on the newest remote ETag.
        if let Some(calendar) = self
            .meta
            .caldav
            .as_ref()
            .and_then(|c| self.store.calendar(&c.local_calendar_id).cloned())
        {
            if let Some(event) = self.store.event(&uid).cloned() {
                self.caldav_session
                    .hashes
                    .insert(uid.clone(), event_content_hash(&calendar, &event));
            }
        }
        if choice == ConflictChoice::KeepLocal {
            if let Some(state) = self.caldav_session.local.get_mut(&uid) {
                if conflict.remote_etag.is_some() {
                    state.etag = conflict.remote_etag.clone();
                }
                state.dirty = true;
            }
            // Hash must differ or the edit looks clean.
            self.caldav_session
                .hashes
                .insert(uid.clone(), "keep-local".into());
        }
        self.status = match choice {
            ConflictChoice::KeepLocal => self.locale.conflict_keep_local_status.into(),
            ConflictChoice::KeepRemote => self.locale.conflict_keep_remote_status.into(),
            ConflictChoice::KeepBoth => self.locale.conflict_keep_both_status.into(),
        };
        self.persist();
    }

    /// Poll reminder delivery; newly due reminders join the
    /// banner queue and the engine state persists.
    fn poll_reminders(&mut self) -> bool {
        if self.is_syncing() {
            return false;
        }
        let now = now_utc();
        let due = crabby_calendar::reminders::display_only(
            &crabby_calendar::reminders::poll_store(&mut self.reminder_engine, &self.store, now),
        );
        if due.is_empty() {
            return false;
        }
        for item in due {
            if !self
                .due_reminders
                .iter()
                .any(|d| d.event_id == item.event_id && d.occurrence_start == item.occurrence_start)
            {
                self.due_reminders.push(item);
            }
        }
        self.persist();
        true
    }

    fn act_on_due_reminder(&mut self, snooze: bool) {
        if self.due_reminders.is_empty() {
            return;
        }
        let due = self.due_reminders.remove(0);
        let key = ReminderKey::of(&due);
        if snooze {
            let until = self.reminder_engine.snooze(
                &key,
                crabby_calendar::reminders::SnoozePreset::TenMinutes,
                now_utc(),
            );
            self.status = match until {
                Some(until) => self
                    .locale
                    .fill(self.locale.reminder_snoozed_template, &[&until.time.hhmm()]),
                None => self.locale.reminder_already_dismissed.into(),
            };
        } else {
            self.reminder_engine.dismiss(&key);
            self.status = self
                .locale
                .fill(self.locale.reminder_dismissed_template, &[&due.title]);
        }
        self.persist();
    }

    /// Autosave after a mutation when running on a `--store` file.
    /// A failed save is surfaced in the status line, never silent:
    /// the in-memory change stands but the user knows it is not on
    /// disk yet.
    fn persist(&mut self) {
        self.meta.shares = if self.shares.grants().is_empty() {
            String::new()
        } else {
            self.shares.to_text()
        };
        self.meta.reminder_state = self.reminder_engine.serialize();
        self.meta.presence = serialize_presence(&self.presence);
        self.meta.presence_publish = self.presence_publish.serialize();
        self.meta.webcal_subscriptions =
            WebCalSubscription::serialize_all(&self.webcal_subscriptions);
        self.meta.polls_json = serialize_polls(&self.polls);
        self.meta.templates_json = serialize_templates(&self.templates);
        self.meta.categories_json = self.category_book.serialize();
        self.meta.working_hours_json = self.working_hours.serialize();
        self.meta.resources_json = self.resources.export_json();
        self.meta.sharing_json = self.sharing_book.export_json();
        self.meta.leap33_json = self.leap33_state.export_json();
        self.meta.tasks_ics = if self.tasks.is_empty() {
            String::new()
        } else {
            write_tasks_ics(&self.tasks)
        };
        self.meta.journal_ics = if self.journal.is_empty() {
            String::new()
        } else {
            write_journal_ics(&self.journal, now_utc())
        };
        if let Some(caldav) = &mut self.meta.caldav {
            caldav.sync_session = self.caldav_session.serialize();
        }
        if let Some(path) = &self.store_path {
            if let Err(e) = save_store_with_meta(&self.store, &self.meta, path) {
                self.status = self.locale.fill(
                    self.locale.could_not_save_template,
                    &[&path.display().to_string(), &e.to_string()],
                );
            }
        }
    }

    fn save_new_event(&mut self) {
        let Some(Dialog::New(form)) = &self.dialog else {
            return;
        };
        if self.store.calendars.is_empty() {
            self.status = self.locale.no_calendar_to_save.into();
            return;
        }
        let cal = &self.store.calendars[form.calendar_idx % self.store.calendars.len()];
        let title = if form.title.trim().is_empty() {
            self.locale.untitled_event.to_string()
        } else {
            form.title.trim().to_string()
        };
        let start = if form.all_day {
            DateTime::midnight(form.date)
        } else {
            DateTime::at(form.date, form.start_hour, form.start_minute)
        };
        let date = form.date;
        let editing_id = form.editing_id.clone();
        // Leap-22: remember whether the edited event lived
        // in the Microsoft-mapped calendar before this save
        // (moving it out queues a Graph delete).
        let was_graph_mapped = editing_id.as_ref().is_some_and(|id| {
            self.graph_mapped_calendar_id().is_some_and(|mapped| {
                self.store
                    .event(id)
                    .is_some_and(|e| e.calendar_id == mapped)
            })
        });
        // Validate the repeat schedule before touching the
        // store; an invalid one keeps the dialog open with the
        // reason in its hint line instead of saving a guess.
        let reminder = match form_reminder(
            form.reminder_minutes,
            &form.repeat_count,
            &form.repeat_interval_amount,
            form.repeat_interval_unit,
        ) {
            Ok(reminder) => reminder.map(|mut r| {
                r.action = form.rel_action;
                r
            }),
            Err(e) => {
                self.status = e;
                return;
            }
        };
        let absolute_reminder = match form_absolute_reminder(
            &form.abs_at,
            &form.abs_timezone,
            &form.abs_repeat_count,
            &form.abs_repeat_interval_amount,
            form.abs_repeat_interval_unit,
        ) {
            Ok(reminder) => reminder.map(|mut r| {
                r.action = form.abs_action;
                r
            }),
            Err(e) => {
                self.status = e;
                return;
            }
        };
        let duration = if form.all_day {
            (form.duration_minutes / 1440).max(1) * 1440
        } else {
            form.duration_minutes
        };
        let calendar_id = cal.id.clone();
        let location = form.location.trim().to_string();
        let description = form.description.trim().to_string();
        let attendees: Vec<String> = form
            .attendees
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let recurrence = form_recurrence(form);
        let form_status = form.status;
        let form_busy = form.busy;
        let form_all_day = form.all_day;
        let form_timezone = form.event_timezone.clone();

        let problems = if let Some(id) = &editing_id {
            let Some(mut event) = self.store.event(id).cloned() else {
                self.status = self.locale.that_event_gone.into();
                self.dialog = None;
                return;
            };
            // Shift exceptions with the series so cancelled /
            // detached occurrences stay aligned.
            let delta = start.epoch_seconds_as_utc() - event.start.epoch_seconds_as_utc();
            if delta != 0 {
                for ex in &mut event.exdates {
                    *ex = ex.add_seconds(delta);
                }
                for rd in &mut event.rdates {
                    *rd = rd.add_seconds(delta);
                }
            }
            event.title = title.clone();
            event.location = location;
            event.description = description;
            event.attendees = attendees;
            event.all_day = form_all_day;
            event.timezone = form_timezone;
            // An override component never gains its own RRULE.
            if !event.is_override() {
                event.recurrence = recurrence;
            }
            event.status = form_status;
            event.busy = form_busy;
            event.sequence = event.sequence.saturating_add(1);
            event.calendar_id = calendar_id.clone();
            event.start = start;
            event.end = start.add_minutes(duration);
            // Replace the first relative and first absolute
            // reminder from the form (blanking a repeat count
            // clears its schedule; blanking the absolute
            // instant clears that alarm). The absolute instant
            // is a named point in time: it does not shift when
            // the event start moves. Further reminders of
            // either kind are preserved untouched.
            event.reminders = merge_form_reminders(&event.reminders, reminder, absolute_reminder);
            let series_uid = event.uid().to_string();
            let is_master = !event.is_override();
            let problems = self.store.add_event(event);
            if is_master {
                // Keep overrides linked to the edited series:
                // their RECURRENCE-ID shifts with the series
                // start (matching the shifted EXDATE, so restore
                // still finds them) and they move calendars with
                // the master instead of being left behind. The
                // override's own start/end are its edited times
                // and stay put.
                for other in self.store.events.iter_mut() {
                    if other.is_override() && other.uid() == series_uid {
                        if delta != 0 {
                            if let Some(rid) = other.recurrence_id {
                                other.recurrence_id = Some(rid.add_seconds(delta));
                            }
                        }
                        other.calendar_id = calendar_id.clone();
                    }
                }
            }
            problems
        } else {
            self.next_id += 1;
            let mut event = Event::new(
                format!("crabby-{}@crabby-calendar", self.next_id),
                calendar_id,
                title.clone(),
                start,
                start.add_minutes(duration),
            );
            event.location = location;
            event.description = description;
            event.attendees = attendees;
            event.all_day = form_all_day;
            event.timezone = form_timezone;
            event.recurrence = recurrence;
            event.status = form_status;
            event.busy = form_busy;
            event.reminders = merge_form_reminders(&[], reminder, absolute_reminder);
            self.store.add_event(event)
        };
        self.focus = date;
        self.dialog = None;
        self.status = if problems.is_empty() {
            if editing_id.is_some() {
                self.locale.fill(self.locale.saved_template, &[&title])
            } else {
                self.locale
                    .fill(self.locale.added_on_template, &[&title, &date.pretty()])
            }
        } else {
            self.locale
                .fill(self.locale.saved_warnings_template, &[&problems.join(", ")])
        };
        self.persist();
        let saved_id = editing_id
            .clone()
            .unwrap_or_else(|| format!("crabby-{}@crabby-calendar", self.next_id));
        self.after_event_saved_graph(&saved_id, was_graph_mapped);
    }

    fn cancel_occurrence_action(&mut self, event_id: &str, occurrence_start: DateTime) {
        match cancel_occurrence(&mut self.store, event_id, occurrence_start) {
            Ok(()) => {
                self.status = self.locale.fill(
                    self.locale.cancelled_occurrence_template,
                    &[&occurrence_start.date.pretty()],
                );
                self.dialog = None;
                self.persist();
            }
            Err(e) => {
                self.status = self.locale.fill(
                    self.locale.could_not_cancel_occurrence_template,
                    &[&e.to_string()],
                )
            }
        }
    }

    fn detach_occurrence_action(&mut self, event_id: &str, occurrence_start: DateTime) {
        self.next_id += 1;
        let new_id = format!("crabby-{}@crabby-calendar", self.next_id);
        match detach_occurrence(
            &mut self.store,
            event_id,
            occurrence_start,
            &new_id,
            OccurrenceEdit::default(),
        ) {
            Ok(detached) => {
                self.status = self.locale.detached_status.into();
                self.persist();
                self.open_edit_event(&detached.event_id);
            }
            Err(e) => {
                self.status = self
                    .locale
                    .fill(self.locale.could_not_detach_template, &[&e.to_string()])
            }
        }
    }

    fn restore_excluded_action(&mut self, event_id: &str) {
        let excluded = excluded_occurrences(&self.store, event_id).unwrap_or_default();
        let Some(last) = excluded.last().copied() else {
            self.status = self.locale.no_excluded_restore.into();
            return;
        };
        match restore_occurrence(&mut self.store, event_id, last) {
            Ok(()) => {
                self.status = self.locale.fill(
                    self.locale.restored_occurrence_template,
                    &[&last.date.pretty()],
                );
                self.dialog = None;
                self.persist();
            }
            Err(e) => {
                self.status = self
                    .locale
                    .fill(self.locale.could_not_restore_template, &[&e.to_string()])
            }
        }
    }

    // ---------- accessibility wiring (issue #9) ----------
    fn set_theme_kind(&mut self, kind: ThemeKind) {
        self.theme = self.a11y.theme(kind);
        self.status = match kind {
            ThemeKind::Light => self.locale.light_theme,
            ThemeKind::Dark => self.locale.dark_theme,
            ThemeKind::Glass => self.locale.glass_theme,
        }
        .into();
    }

    fn day_focus_id(&self) -> String {
        match self.view {
            ViewKind::Month => format!("month-day:{}", self.focus.iso()),
            ViewKind::Week | ViewKind::Day => {
                format!("timeline-day:{}", self.focus.iso())
            }
            ViewKind::Agenda => "view:agenda".into(),
            ViewKind::Year => format!("year-day:{}", self.focus.iso()),
        }
    }

    /// Editing focus follows keyboard/AT focus onto a text
    /// field, so typing lands where the ring is. Moving onto
    /// a non-field stops text editing.
    fn sync_edit_focus(&mut self, id: &str) {
        self.editing = match id {
            "search" => true,
            "form:title" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 0;
                }
                true
            }
            "form:repeat-count" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 1;
                    form.page = 1;
                }
                true
            }
            "form:repeat-interval" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 2;
                }
                true
            }
            "form:absolute" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 3;
                }
                true
            }
            "form:abs-repeat-count" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 4;
                }
                true
            }
            "form:abs-repeat-interval" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = 5;
                }
                true
            }
            "form:location" | "form:description" | "form:attendees" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.field = match id {
                        "form:location" => 6,
                        "form:description" => 7,
                        _ => 8,
                    };
                    form.page = 0;
                }
                true
            }
            "calform:name" => matches!(self.dialog, Some(Dialog::Calendar(_))),
            "import:path" => matches!(self.dialog, Some(Dialog::ImportPreview(_))),
            "subscriptions:name" | "subscriptions:url" => {
                if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
                    form.field = if id == "subscriptions:name" { 0 } else { 1 };
                    true
                } else {
                    false
                }
            }
            "sharing:grantee" => matches!(self.dialog, Some(Dialog::Sharing(_))),
            "presence:ooo-start"
            | "presence:ooo-end"
            | "presence:ooo-message"
            | "presence:ooo-delegate"
            | "presence:focus-label"
            | "presence:focus-start"
            | "presence:focus-end"
            | "presence:publish-audience" => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.field = match id {
                        "presence:ooo-start" => 0,
                        "presence:ooo-end" => 1,
                        "presence:ooo-message" => 2,
                        "presence:ooo-delegate" => 3,
                        "presence:focus-label" => 4,
                        "presence:focus-start" => 5,
                        "presence:publish-audience" => 7,
                        _ => 6,
                    };
                    true
                } else {
                    false
                }
            }
            "tasks:title" | "tasks:due" => {
                if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                    form.field = if id == "tasks:title" { 0 } else { 1 };
                    true
                } else {
                    false
                }
            }
            "journal:search" | "journal:title" | "journal:body" => {
                if let Some(Dialog::Journal(form)) = &mut self.dialog {
                    form.field = match id {
                        "journal:search" => 0,
                        "journal:title" => 1,
                        _ => 2,
                    };
                    true
                } else {
                    false
                }
            }
            "caldav:server" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.field = 0;
                }
                true
            }
            "caldav:username" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.field = 1;
                }
                true
            }
            "caldav:password" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.field = 3;
                }
                true
            }
            _ => false,
        };
    }

    fn focus_control(&mut self, id: &str) -> bool {
        if self.a11y.focus(id) {
            self.sync_edit_focus(id);
            true
        } else {
            false
        }
    }

    /// Selection follows focus in the radio/day roving
    /// groups, matching the platform pattern; other groups
    /// (calendars, events, fields) only move focus, so
    /// arrowing never toggles or opens anything by surprise.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.sync_edit_focus(&id);
            if id.starts_with("theme:")
                || id.starts_with("view:")
                || id.starts_with("mini-day:")
                || id.starts_with("month-day:")
                || id.starts_with("year-day:")
                || id.starts_with("timeline-day:")
            {
                self.activate(&id);
            }
        }
    }

    fn focused_group(&self) -> Option<String> {
        let focused = self.a11y.focused_id()?;
        self.hits
            .entries()
            .find(|(_, id, _)| *id == focused)
            .and_then(|(_, _, meta)| meta.group.clone())
    }

    /// Keyboard traversal/activation routing. Returns true
    /// when consumed. Plain arrows outside a roving group
    /// keep their legacy meaning (move the selected day),
    /// PageUp/PageDown change period, and Enter/Space in a
    /// text field keep their editing meanings.
    fn handle_nav_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        if self.planner_keyboard(key, modifiers.shift) {
            return true;
        }
        if modifiers.alt {
            if let Key::Char(c) = key {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                return moved;
            }
            return false;
        }
        if modifiers.primary() {
            return false;
        }
        match key {
            Key::Tab => {
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                // Tabbing onto a roving group lands on its
                // selected member without re-activating it.
                if let A11yKeyOutcome::Focused(id) = outcome {
                    self.sync_edit_focus(&id);
                }
                true
            }
            Key::Down
                if self.dialog.is_none()
                    && self.editing
                    && !self.query.is_empty()
                    && self.a11y.focused_id() == Some("search") =>
            {
                // From search into its results list.
                self.focus_control("search-result:0")
            }
            Key::Left | Key::Right | Key::Up | Key::Down
                if self
                    .a11y
                    .focused_id()
                    .map(|id| {
                        id.starts_with("mini-day:")
                            || id.starts_with("month-day:")
                            || id.starts_with("year-day:")
                            || id.starts_with("timeline-day:")
                    })
                    .unwrap_or(false) =>
            {
                // Day grids are spatial: Left/Right a day,
                // Up/Down a week (the roving-group arrow
                // policy alone would step sequentially).
                let prefix = self
                    .a11y
                    .focused_id()
                    .unwrap()
                    .split(':')
                    .next()
                    .unwrap()
                    .to_string();
                let delta = match key {
                    Key::Left => -1,
                    Key::Right => 1,
                    Key::Up => -7,
                    _ => 7,
                };
                self.focus = self.focus.add_days(delta);
                let target = format!("{prefix}:{}", self.focus.iso());
                if !self.focus_control(&target) {
                    self.pending_focus = Some(target);
                }
                true
            }
            Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End
                if self.focused_group().is_some() =>
            {
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    _ => A11yKey::End,
                };
                let outcome = self.a11y.handle_key(nav);
                self.after_focus_move(outcome);
                true
            }
            Key::Enter | Key::Space if !self.editing => {
                let outcome = self.a11y.handle_key(if key == Key::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                });
                match outcome {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection) through the same activation
    /// paths as keyboard input. Returns true when anything
    /// was queued.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    self.a11y.pointer_focus(&action_id);
                    self.sync_edit_focus(&action_id);
                    self.activate(&action_id);
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.focus_control(&action_id)
                        && (action_id.starts_with("theme:")
                            || action_id.starts_with("view:")
                            || action_id.starts_with("mini-day:")
                            || action_id.starts_with("month-day:")
                            || action_id.starts_with("year-day:")
                            || action_id.starts_with("timeline-day:"))
                    {
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => {
                    self.set_text_field(&action_id, text);
                }
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    let tree = self.a11y.semantic_tree(
                        "Crabby Calendar",
                        Rect::new(0.0, 0.0, self.win_w, self.win_h),
                    );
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
                        self.sync_edit_focus(&id);
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Calendar: honestly unhandled.
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    fn set_text_field(&mut self, action_id: &str, text: String) {
        match action_id {
            "search" if self.dialog.is_none() => {
                self.query = text.chars().filter(|c| !c.is_control()).collect();
                self.editing = true;
            }
            "form:title" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.title = text.chars().filter(|c| !c.is_control()).collect();
                    form.field = 0;
                    self.editing = true;
                }
            }
            "form:repeat-count" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.repeat_count = text
                        .chars()
                        .filter(|c| c.is_ascii_digit())
                        .take(4)
                        .collect();
                    form.field = 1;
                    self.editing = true;
                }
            }
            "form:repeat-interval" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.repeat_interval_amount = text
                        .chars()
                        .filter(|c| c.is_ascii_digit())
                        .take(7)
                        .collect();
                    form.field = 2;
                    self.editing = true;
                }
            }
            "form:absolute" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.abs_at = text
                        .chars()
                        .filter(|c| c.is_ascii_digit() || matches!(c, '-' | ' ' | ':'))
                        .take(19)
                        .collect();
                    form.field = 3;
                    form.convert_note.clear();
                    self.editing = true;
                }
            }
            "form:abs-repeat-count" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.abs_repeat_count = text
                        .chars()
                        .filter(|c| c.is_ascii_digit())
                        .take(4)
                        .collect();
                    form.field = 4;
                    self.editing = true;
                }
            }
            "form:abs-repeat-interval" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.abs_repeat_interval_amount = text
                        .chars()
                        .filter(|c| c.is_ascii_digit())
                        .take(7)
                        .collect();
                    form.field = 5;
                    self.editing = true;
                }
            }
            "form:location" | "form:description" | "form:attendees" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
                    match action_id {
                        "form:location" => {
                            form.location = clean;
                            form.field = 6;
                        }
                        "form:description" => {
                            form.description = clean;
                            form.field = 7;
                        }
                        _ => {
                            form.attendees = clean;
                            form.field = 8;
                        }
                    }
                    form.page = 0;
                    self.editing = true;
                }
            }
            "calform:name" => {
                if let Some(Dialog::Calendar(form)) = &mut self.dialog {
                    form.name = text.chars().filter(|c| !c.is_control()).collect();
                    self.editing = true;
                }
            }
            "sharing:grantee" => {
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    form.grantee = text.chars().filter(|c| !c.is_control()).collect();
                    self.editing = true;
                }
            }
            "import:path" => {
                if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                    form.path = text
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(2048)
                        .collect();
                    self.editing = true;
                }
            }
            "subscriptions:name" | "subscriptions:url" => {
                if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
                    let clean: String = text
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(2048)
                        .collect();
                    if action_id == "subscriptions:name" {
                        form.name = clean;
                        form.field = 0;
                    } else {
                        form.url = clean;
                        form.field = 1;
                    }
                    self.editing = true;
                }
            }
            "presence:ooo-start"
            | "presence:ooo-end"
            | "presence:ooo-message"
            | "presence:ooo-delegate"
            | "presence:focus-label"
            | "presence:focus-start"
            | "presence:focus-end"
            | "presence:publish-audience" => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    let clean: String =
                        text.chars().filter(|c| !c.is_control()).take(500).collect();
                    match action_id {
                        "presence:ooo-start" => {
                            form.ooo_start = clean;
                            form.field = 0;
                        }
                        "presence:ooo-end" => {
                            form.ooo_end = clean;
                            form.field = 1;
                        }
                        "presence:ooo-message" => {
                            form.ooo_message = clean;
                            form.field = 2;
                        }
                        "presence:ooo-delegate" => {
                            form.ooo_delegate = clean;
                            form.field = 3;
                        }
                        "presence:focus-label" => {
                            form.focus_label = clean;
                            form.field = 4;
                        }
                        "presence:focus-start" => {
                            form.focus_start = clean;
                            form.field = 5;
                        }
                        _ => {
                            form.focus_end = clean;
                            form.field = 6;
                        }
                    }
                    self.editing = true;
                }
            }
            "tasks:title" | "tasks:due" => {
                if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                    let clean: String =
                        text.chars().filter(|c| !c.is_control()).take(500).collect();
                    if action_id == "tasks:title" {
                        form.title = clean;
                        form.field = 0;
                    } else {
                        form.due = clean;
                        form.field = 1;
                    }
                    self.editing = true;
                }
            }
            "journal:search" | "journal:title" | "journal:body" => {
                if let Some(Dialog::Journal(form)) = &mut self.dialog {
                    let clean: String = text
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(2000)
                        .collect();
                    match action_id {
                        "journal:search" => {
                            form.search = clean;
                            form.field = 0;
                            form.page = 0;
                            form.selected = 0;
                        }
                        "journal:title" => {
                            form.title = clean;
                            form.field = 1;
                        }
                        _ => {
                            form.body = clean;
                            form.field = 2;
                        }
                    }
                    self.editing = true;
                }
            }
            "caldav:server" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.server_url = text.chars().filter(|c| !c.is_control()).collect();
                    form.field = 0;
                    self.editing = true;
                }
            }
            "caldav:username" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.username = text.chars().filter(|c| !c.is_control()).collect();
                    form.field = 1;
                    self.editing = true;
                }
            }
            "caldav:password" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.password = text.chars().filter(|c| !c.is_control()).collect();
                    form.field = 3;
                    self.editing = true;
                }
            }
            _ => {}
        }
    }

    /// Open the scheduling assistant from the event form:
    /// organizer busy time comes from the local store plus
    /// tentative holds; named attendees carry no imported
    /// free/busy here, so they read as free inside working
    /// hours — the dialog says so, never invents their time.
    fn open_scheduling(&mut self) {
        let Some(Dialog::New(form)) = std::mem::replace(&mut self.dialog, None) else {
            return;
        };
        let window_days = 7;
        let model = self.build_scheduling_model(
            form.date,
            form.duration_minutes,
            &form.attendees,
            window_days,
            false,
        );
        self.dialog = Some(Dialog::Scheduling(Box::new(SchedulingForm {
            model,
            return_form: form,
            window_days,
        })));
        self.editing = false;
        self.pending_focus = Some("scheduling:apply".into());
    }

    fn build_scheduling_model(
        &self,
        date: Date,
        duration_minutes: i64,
        attendees_text: &str,
        window_days: i64,
        include_conflicting: bool,
    ) -> SchedulingAssistantModel {
        let start = DateTime::midnight(date);
        let end = DateTime::midnight(date.add_days(window_days));
        let mut organizer = availability_from_store_assuming_utc(
            &self.store,
            "you (local calendars)",
            TimeZone::utc(),
            WorkingHours::default(),
            true,
            start,
            end,
        );
        for hold in self.meta.holds.active_between(start, end) {
            if let Some(period) = BusyPeriod::new(hold.start, hold.end, FbType::BusyTentative) {
                organizer.busy.push(period);
            }
        }
        let mut attendees = vec![organizer];
        for name in attendees_text
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .take(MAX_ATTENDEES - 1)
        {
            attendees.push(AttendeeAvailability::new(name, TimeZone::utc()));
        }
        let duration = duration_minutes.clamp(15, 24 * 60) as u32;
        let mut request = SchedulingRequest::new(start, end, duration);
        request.include_conflicting = include_conflicting;
        request.max_results = 24;
        let mut model = SchedulingAssistantModel::new(attendees, request);
        model.refresh();
        model
    }

    fn refresh_scheduling(&mut self) {
        // Rebuild from the return form so window/conflicting
        // changes and any hold edits are honoured.
        let Some(Dialog::Scheduling(sf)) = &self.dialog else {
            return;
        };
        let include = sf.model.request.include_conflicting;
        let days = sf.window_days;
        let (date, dur, att) = (
            sf.return_form.date,
            sf.return_form.duration_minutes,
            sf.return_form.attendees.clone(),
        );
        let model = self.build_scheduling_model(date, dur, &att, days, include);
        if let Some(Dialog::Scheduling(sf)) = &mut self.dialog {
            sf.model = model;
        }
    }

    fn close_dialog(&mut self) {
        self.graph_delete_armed = None;
        self.dialog = None;
        self.editing = true;
        self.pending_focus = Some(self.day_focus_id());
    }

    /// Activate a control by semantic id: the one path shared
    /// by pointer clicks, Enter/Space, roving-group arrows
    /// and AT commands.
    /// Leap-24: press on a timed block starts a drag
    /// candidate. Returns true when the press landed on a
    /// block (the click is deferred to release, so a plain
    /// click still opens the event). Bottom-edge presses
    /// resize; elsewhere moves.
    fn drag_begin(&mut self, pt: Point) -> bool {
        if self.dialog.is_some() || self.is_syncing() {
            return false;
        }
        if !matches!(self.view, ViewKind::Week | ViewKind::Day) {
            return false;
        }
        let Some(geom) = self.timeline_geom.clone() else {
            return false;
        };
        let days: Vec<DayColumn> = match self.view {
            ViewKind::Week => {
                week_view(&self.store, self.focus, self.week_start(), self.today).days
            }
            _ => vec![day_view(&self.store, self.focus, self.today)],
        };
        for (i, day) in days.iter().enumerate() {
            let x0 = geom.area.x() + geom.gutter + geom.col_w * i as f32;
            for block in &day.blocks {
                if block.end_minute <= DAY_START_HOUR * 60
                    || block.start_minute >= DAY_END_HOUR * 60
                {
                    continue;
                }
                let bw = (geom.col_w - 8.0) / block.columns as f32;
                let bx = x0 + 4.0 + bw * block.column as f32;
                let by = geom.y_for(block.start_minute.max(DAY_START_HOUR * 60));
                let bh = (geom.y_for(block.end_minute.min(DAY_END_HOUR * 60)) - by).max(18.0);
                let r = Rect::new(bx, by + 1.0, bw - 3.0, bh - 2.0);
                if !r.contains(pt) {
                    continue;
                }
                let occ = &block.occurrence;
                let refusal = if occ.is_recurring {
                    Some(self.locale.drag_recurring_refused.to_string())
                } else if occ.all_day {
                    Some(self.locale.drag_all_day_refused.to_string())
                } else {
                    None
                };
                let mode = if pt.y >= r.bottom() - 8.0 && bh >= 28.0 {
                    DragMode::ResizeEnd
                } else {
                    DragMode::Move
                };
                self.drag = Some(EventDrag {
                    event_id: occ.event_id.clone(),
                    title: occ.title.clone(),
                    calendar_id: occ.calendar_id.clone(),
                    orig_start: occ.start,
                    orig_end: occ.end,
                    mode,
                    grab_offset_minutes: geom.minute_at(pt.y)
                        - occ.start.time.minutes_since_midnight(),
                    start_pt: pt,
                    current_pt: pt,
                    target_date: occ.start.date,
                    target_minute: match mode {
                        DragMode::Move => occ.start.time.minutes_since_midnight(),
                        DragMode::ResizeEnd => occ.end.time.minutes_since_midnight(),
                    },
                    moved: false,
                    refusal,
                });
                return true;
            }
        }
        false
    }

    /// Leap-24: pointer moved during a drag candidate.
    fn drag_update(&mut self, pt: Point) {
        let Some(geom) = self.timeline_geom.clone() else {
            return;
        };
        let Some(drag) = &mut self.drag else {
            return;
        };
        drag.current_pt = pt;
        let dx = pt.x - drag.start_pt.x;
        let dy = pt.y - drag.start_pt.y;
        if !drag.moved && (dx * dx + dy * dy) > 16.0 {
            drag.moved = true;
            if let Some(refusal) = &drag.refusal {
                self.status = refusal.clone();
            }
        }
        if !drag.moved {
            return;
        }
        match drag.mode {
            DragMode::Move => {
                if let Some(date) = geom.date_at(pt.x) {
                    drag.target_date = date;
                }
                drag.target_minute = geom.minute_at(pt.y) - drag.grab_offset_minutes;
            }
            DragMode::ResizeEnd => {
                drag.target_minute = geom.minute_at(pt.y);
            }
        }
    }

    /// Leap-24: release. A candidate that never moved is a
    /// click (opens the event); a moved drag drops through
    /// the editor's save path (persist + Microsoft queue
    /// mirror), or refuses by name for recurring/all-day.
    /// Returns the click point when it was a plain click.
    fn drag_finish(&mut self) -> Option<Point> {
        let drag = self.drag.take()?;
        if !drag.moved {
            return Some(drag.start_pt);
        }
        if let Some(refusal) = &drag.refusal {
            self.status = refusal.clone();
            return None;
        }
        let plan = drag.plan();
        if plan.start == drag.orig_start && plan.end == drag.orig_end {
            return None;
        }
        let was_mapped =
            self.graph_mapped_calendar_id().as_deref() == Some(drag.calendar_id.as_str());
        let Some(event) = self.store.events.iter_mut().find(|e| e.id == drag.event_id) else {
            self.status = self.locale.that_event_gone.into();
            return None;
        };
        event.start = plan.start;
        event.end = plan.end;
        self.focus = plan.start.date;
        self.status = match drag.mode {
            DragMode::Move => self.locale.fill(
                self.locale.drag_moved_template,
                &[
                    &drag.title,
                    &plan.start.date.pretty(),
                    &plan.start.time.pretty12(),
                ],
            ),
            DragMode::ResizeEnd => self.locale.fill(
                self.locale.drag_resized_template,
                &[&drag.title, &plan.end.time.pretty12()],
            ),
        };
        self.persist();
        self.after_event_saved_graph(&drag.event_id, was_mapped);
        None
    }

    fn activate(&mut self, id: &str) {
        if id.starts_with("leap34:")
            || matches!(
                id,
                "load-open" | "focusblocks-open" | "rsvp-open" | "series-open"
            )
        {
            self.leap34_activate(id);
            return;
        }
        if id.starts_with("leap33:")
            || matches!(
                id,
                "picker-open" | "attach-open" | "planner-open" | "escalate-open"
            )
        {
            self.leap33_activate(id);
            return;
        }
        if id.starts_with("leap32:")
            || matches!(id, "resources-open" | "sharing32-open" | "year32-open")
        {
            self.leap32_activate(id);
            return;
        }
        if id.starts_with("leap31:")
            || matches!(id, "categories-open" | "workhours-open" | "agenda-open")
        {
            self.leap31_activate(id);
            return;
        }
        if id.starts_with("leap30:") || matches!(id, "polls-open" | "templates-open" | "scope-open")
        {
            self.leap30_activate(id);
            return;
        }
        if let Some(rest) = id.strip_prefix("import:row:") {
            if let Ok(index) = rest.parse::<usize>() {
                if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                    form.selected = index;
                    if let Some(preview) = &mut form.preview {
                        if let Some(item) = preview.items.get_mut(index) {
                            item.choice = item.choice.next();
                        }
                    }
                }
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("form:conflict:") {
            if let Ok(index) = rest.parse::<usize>() {
                self.apply_conflict_suggestion(index);
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("presence:weekday:") {
            if let Ok(index) = rest.parse::<usize>() {
                self.presence_cycle_weekday(index);
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("presence:remove-ooo:") {
            if let Ok(index) = rest.parse::<usize>() {
                self.presence_remove_ooo(index);
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("presence:remove-focus:") {
            if let Ok(index) = rest.parse::<usize>() {
                self.presence_remove_focus(index);
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("tasks:row:") {
            if let Ok(index) = rest.parse::<usize>() {
                if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                    form.selected = index;
                    form.confirm_delete = false;
                }
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("journal:row:") {
            if let Ok(index) = rest.parse::<usize>() {
                if let Some(Dialog::Journal(form)) = &mut self.dialog {
                    form.selected = index;
                    form.confirm_delete = false;
                }
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("subscriptions:row:") {
            if let Ok(index) = rest.parse::<usize>() {
                if let Some(Dialog::Subscriptions(form)) = &mut self.dialog {
                    form.selected = index;
                    form.confirm_remove = false;
                }
            }
            self.editing = false;
            return;
        }
        if let Some(rest) = id.strip_prefix("sharing:grant-row:") {
            if let Ok(index) = rest.parse::<usize>() {
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    form.selected_grant = index;
                    form.confirm_revoke = false;
                }
            }
            return;
        }
        if let Some(name) = id.strip_prefix("theme:") {
            let kind = match name {
                "light" => ThemeKind::Light,
                "dark" => ThemeKind::Dark,
                "glass" => ThemeKind::Glass,
                _ => return,
            };
            self.set_theme_kind(kind);
            return;
        }
        if self.is_syncing() {
            // Store swap on completion must not lose edits;
            // only the theme switcher stays live (as before).
            self.status = self.locale.caldav_syncing.into();
            return;
        }
        if let Some(name) = id.strip_prefix("view:") {
            if self.dialog.is_none() {
                self.view = match name {
                    "month" => ViewKind::Month,
                    "week" => ViewKind::Week,
                    "day" => ViewKind::Day,
                    "agenda" => ViewKind::Agenda,
                    "year" => ViewKind::Year,
                    _ => return,
                };
            }
            return;
        }
        for prefix in ["mini-day:", "month-day:", "timeline-day:", "year-day:"] {
            if let Some(iso) = id.strip_prefix(prefix) {
                if self.dialog.is_none() {
                    if let Some(date) = parse_date(iso) {
                        self.focus = date;
                    }
                }
                return;
            }
        }
        if let Some(n) = id.strip_prefix("calendar-edit:") {
            if self.dialog.is_none() {
                if let Ok(i) = n.parse::<usize>() {
                    self.open_edit_calendar(i);
                    self.editing = true;
                    self.pending_focus = Some("calform:name".into());
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("calendar:") {
            if self.dialog.is_none() {
                if let Ok(i) = n.parse::<usize>() {
                    if let Some(cal) = self.store.calendars.get_mut(i) {
                        cal.visible = !cal.visible;
                        self.status = format!(
                            "{} {}",
                            cal.name,
                            if cal.visible {
                                self.locale.shown_label.to_lowercase()
                            } else {
                                self.locale.hidden_label.to_lowercase()
                            }
                        );
                        self.persist();
                    }
                }
            }
            return;
        }
        if let Some(n) = id.strip_prefix("search-result:") {
            if self.dialog.is_none() {
                if let Ok(i) = n.parse::<usize>() {
                    if let Some((_, _, next)) = self.search_hits().get(i) {
                        if let Some(start) = next {
                            self.focus = start.date;
                            self.view = ViewKind::Day;
                            self.status = self
                                .locale
                                .fill(self.locale.jumped_to_template, &[&start.date.pretty()]);
                        }
                        self.query.clear();
                        self.editing = true;
                        self.pending_focus = Some("search".into());
                    }
                }
            }
            return;
        }
        for prefix in ["event:", "schedule-event:", "agenda-event:"] {
            if let Some(rest) = id.strip_prefix(prefix) {
                if self.dialog.is_none() {
                    let rest = match rest.rsplit_once(':') {
                        Some((head, tail)) if parse_date(tail).is_some() => head,
                        _ => rest,
                    };
                    if let Some((event_id, epoch)) = rest.rsplit_once(':') {
                        if let Ok(epoch) = epoch.parse::<i64>() {
                            let start = DateTime::from_epoch_seconds_utc(epoch);
                            self.focus = start.date;
                            self.dialog = Some(Dialog::Detail {
                                event_id: event_id.to_string(),
                                occurrence_start: start,
                            });
                            self.editing = false;
                            self.pending_focus = Some("detail:close".into());
                        }
                    }
                }
                return;
            }
        }
        if let Some(n) = id.strip_prefix("scheduling:slot:") {
            if let Ok(i) = n.parse::<usize>() {
                if let Some(Dialog::Scheduling(sf)) = &mut self.dialog {
                    if i < sf.model.candidates.len() {
                        sf.model.selected = Some(i);
                    }
                }
            }
            return;
        }
        match id {
            "search" => self.editing = true,
            "today" if self.dialog.is_none() => self.focus = self.today,
            "prev-period" if self.dialog.is_none() => self.step_period(-1),
            "next-period" if self.dialog.is_none() => self.step_period(1),
            "new-event" if self.dialog.is_none() => {
                self.open_new_event();
                self.editing = true;
                self.pending_focus = Some("form:title".into());
            }
            "week-start" if self.dialog.is_none() => {
                self.meta.week_start = if self.meta.week_start == Weekday::Mon {
                    Weekday::Sun
                } else {
                    Weekday::Mon
                };
                self.status = self.locale.fill(
                    self.locale.week_starts_template,
                    &[self.locale.weekday_long(self.meta.week_start)],
                );
                self.persist();
            }
            "sync-configure" if self.dialog.is_none() => {
                self.open_caldav();
                self.editing = true;
                self.pending_focus = Some("caldav:server".into());
            }
            "reminder-snooze" if self.dialog.is_none() => self.act_on_due_reminder(true),
            "reminder-dismiss" if self.dialog.is_none() => self.act_on_due_reminder(false),
            "dialog:bg" => self.close_dialog(),
            // ---- event form ----
            "form:title"
            | "form:location"
            | "form:description"
            | "form:attendees"
            | "form:repeat-count"
            | "form:repeat-interval"
            | "form:absolute"
            | "form:abs-repeat-count"
            | "form:abs-repeat-interval" => self.sync_edit_focus(id),
            "form:date-prev" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.date = form.date.add_days(-1);
                }
            }
            "form:date-next" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.date = form.date.add_days(1);
                }
            }
            "form:start" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    let total = (form.start_hour * 60 + form.start_minute + 15) % (24 * 60);
                    form.start_hour = total / 60;
                    form.start_minute = total % 60;
                }
            }
            "form:duration" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.duration_minutes = if form.all_day {
                        match form.duration_minutes {
                            1440 => 2880,
                            2880 => 4320,
                            4320 => 10080,
                            _ => 1440,
                        }
                    } else {
                        match form.duration_minutes {
                            30 => 60,
                            60 => 120,
                            120 => 240,
                            _ => 30,
                        }
                    };
                }
            }
            "form:find-time" => {
                if matches!(self.dialog, Some(Dialog::New(_))) {
                    self.open_scheduling();
                }
            }
            "scheduling:back" => {
                if let Some(Dialog::Scheduling(sf)) = std::mem::replace(&mut self.dialog, None) {
                    self.dialog = Some(Dialog::New(sf.return_form));
                    self.editing = true;
                    self.pending_focus = Some("form:find-time".into());
                }
            }
            "scheduling:apply" => {
                let chosen = match &self.dialog {
                    Some(Dialog::Scheduling(sf)) => {
                        sf.model.selected_candidate().map(|c| (c.start, c.end))
                    }
                    _ => None,
                };
                if let Some((start, end)) = chosen {
                    if let Some(Dialog::Scheduling(mut sf)) =
                        std::mem::replace(&mut self.dialog, None)
                    {
                        sf.return_form.date = start.date;
                        sf.return_form.start_hour = start.time.hour;
                        sf.return_form.start_minute = start.time.minute;
                        sf.return_form.duration_minutes = (start.seconds_until(end) / 60).max(15);
                        sf.return_form.all_day = false;
                        self.status = format!(
                            "Start set to {} {} UTC from the scheduling assistant.",
                            start.date.pretty(),
                            start.time.hhmm()
                        );
                        self.dialog = Some(Dialog::New(sf.return_form));
                        self.editing = true;
                        self.pending_focus = Some("form:save".into());
                    }
                } else {
                    self.status = "No slot selected: pick a candidate first.".into();
                }
            }
            "scheduling:window" => {
                if let Some(Dialog::Scheduling(sf)) = &mut self.dialog {
                    sf.window_days = match sf.window_days {
                        1 => 3,
                        3 => 7,
                        7 => 14,
                        _ => 1,
                    };
                }
                self.refresh_scheduling();
            }
            "scheduling:conflicting" => {
                if let Some(Dialog::Scheduling(sf)) = &mut self.dialog {
                    sf.model.request.include_conflicting = !sf.model.request.include_conflicting;
                }
                self.refresh_scheduling();
            }
            "scheduling:refresh" => self.refresh_scheduling(),
            "form:page-event" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.page = 0;
                }
                self.editing = false;
            }
            "form:page-reminders" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.page = 1;
                }
                self.editing = false;
            }
            "form:all-day" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.all_day = !form.all_day;
                    if form.all_day && form.duration_minutes < 1440 {
                        form.duration_minutes = 1440;
                    }
                    if !form.all_day && form.duration_minutes >= 1440 {
                        form.duration_minutes = 60;
                    }
                }
                self.editing = false;
            }
            "form:timezone" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    let zones = timezone_cycle(&form.event_timezone);
                    let idx = zones
                        .iter()
                        .position(|z| {
                            z.id == form.event_timezone.id && z.kind == form.event_timezone.kind
                        })
                        .unwrap_or(0);
                    form.event_timezone = zones[(idx + 1) % zones.len()].clone();
                }
                self.editing = false;
            }
            "form:recurrence" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.recurrence_choice = match form.recurrence_choice {
                        RecurrenceChoice::Custom => RecurrenceChoice::None,
                        RecurrenceChoice::None => RecurrenceChoice::Daily,
                        RecurrenceChoice::Daily => RecurrenceChoice::Weekly,
                        RecurrenceChoice::Weekly => RecurrenceChoice::Monthly,
                        RecurrenceChoice::Monthly => RecurrenceChoice::Yearly,
                        RecurrenceChoice::Yearly => {
                            if form.custom_recurrence.is_some() {
                                RecurrenceChoice::Custom
                            } else {
                                RecurrenceChoice::None
                            }
                        }
                    };
                }
                self.editing = false;
            }
            "form:recurrence-interval" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.recurrence_interval = form.recurrence_interval % 12 + 1;
                }
                self.editing = false;
            }
            "form:recurrence-end" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.recurrence_count = match form.recurrence_count {
                        None => Some(5),
                        Some(5) => Some(10),
                        Some(10) => Some(20),
                        Some(20) => Some(52),
                        _ => None,
                    };
                }
                self.editing = false;
            }
            "form:status" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    match (form.status, form.busy) {
                        (EventStatus::Confirmed, true) => form.status = EventStatus::Tentative,
                        (EventStatus::Tentative, _) => {
                            form.status = EventStatus::Confirmed;
                            form.busy = false;
                        }
                        (EventStatus::Confirmed, false) => {
                            form.status = EventStatus::Cancelled;
                            form.busy = true;
                        }
                        _ => {
                            form.status = EventStatus::Confirmed;
                            form.busy = true;
                        }
                    }
                }
                self.editing = false;
            }
            "form:calendar" => {
                let n = self.store.calendars.len().max(1);
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.calendar_idx = (form.calendar_idx + 1) % n;
                }
            }
            "form:reminder" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.reminder_minutes = match form.reminder_minutes {
                        None => Some(10),
                        Some(10) => Some(15),
                        Some(15) => Some(30),
                        Some(30) => Some(60),
                        Some(60) => Some(1440),
                        _ => None,
                    };
                }
            }
            "form:repeat-dec" | "form:repeat-inc" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    let current: Option<u32> = form.repeat_count.trim().parse().ok();
                    form.repeat_count = if id.ends_with("inc") {
                        current
                            .unwrap_or(0)
                            .saturating_add(1)
                            .min(MAX_REMINDER_REPEATS)
                            .to_string()
                    } else {
                        match current {
                            None | Some(0) => String::new(),
                            Some(n) => (n - 1).to_string(),
                        }
                    };
                    form.field = 1;
                }
                self.editing = true;
            }
            "form:repeat-unit" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.repeat_interval_unit = form.repeat_interval_unit.next();
                    form.field = 2;
                }
                self.editing = true;
            }
            "form:abs-repeat-dec" | "form:abs-repeat-inc" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    let current: Option<u32> = form.abs_repeat_count.trim().parse().ok();
                    form.abs_repeat_count = if id.ends_with("inc") {
                        current
                            .unwrap_or(0)
                            .saturating_add(1)
                            .min(MAX_REMINDER_REPEATS)
                            .to_string()
                    } else {
                        match current {
                            None | Some(0) => String::new(),
                            Some(n) => (n - 1).to_string(),
                        }
                    };
                    form.field = 4;
                }
                self.editing = true;
            }
            "form:abs-repeat-unit" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.abs_repeat_interval_unit = form.abs_repeat_interval_unit.next();
                    form.field = 5;
                }
                self.editing = true;
            }
            "form:convert" => {
                if let Some(Dialog::New(form)) = &mut self.dialog {
                    form.convert_note = match convert_form_reminder(form) {
                        Ok(note) | Err(note) => note,
                    };
                }
            }
            "form:cancel" => {
                if matches!(self.dialog, Some(Dialog::New(_))) {
                    self.close_dialog();
                    self.pending_focus = Some("new-event".into());
                }
            }
            "form:save" => {
                if matches!(self.dialog, Some(Dialog::New(_))) {
                    self.save_new_event();
                    if self.dialog.is_none() {
                        self.editing = true;
                        self.pending_focus = Some(self.day_focus_id());
                    }
                }
            }
            // ---- event detail ----
            "detail:close" => {
                if matches!(self.dialog, Some(Dialog::Detail { .. })) {
                    self.close_dialog();
                }
            }
            "detail:edit" => {
                if let Some(Dialog::Detail { event_id, .. }) = &self.dialog {
                    let event_id = event_id.clone();
                    self.open_edit_event(&event_id);
                    self.editing = true;
                    self.pending_focus = Some("form:title".into());
                }
            }
            "detail:delete" => {
                if let Some(Dialog::Detail { event_id, .. }) = &self.dialog {
                    let event_id = event_id.clone();
                    let event = self.store.event(&event_id).cloned();
                    let graph_id = event
                        .as_ref()
                        .and_then(|e| e.id.strip_prefix("graph:").map(str::to_string));
                    let graph_mapped = self.graph_mapped_calendar_id().is_some_and(|mapped| {
                        event.as_ref().is_some_and(|e| e.calendar_id == mapped)
                    });
                    // Destructive Microsoft delete needs an
                    // explicit second click; the first only
                    // arms it and says what will happen.
                    if graph_id.is_some()
                        && graph_mapped
                        && self.graph_delete_armed.as_deref() != Some(event_id.as_str())
                    {
                        self.graph_delete_armed = Some(event_id.clone());
                        self.status = self.locale.fill(
                            self.locale.graph_delete_confirm_template,
                            &[event.as_ref().map(|e| e.title.as_str()).unwrap_or("")],
                        );
                        return;
                    }
                    self.graph_delete_armed = None;
                    let removed = match &event {
                        Some(event) if !event.is_override() => {
                            self.store.remove_series(event.uid())
                        }
                        _ => usize::from(self.store.remove_event(&event_id)),
                    };
                    if removed > 0 {
                        self.reminder_engine.dismiss_event(&event_id);
                        self.status = self.locale.event_series_deleted.into();
                        // Mirror into the Microsoft queue: a
                        // Graph event queues a server delete;
                        // a local event with a pending create
                        // just cancels that create.
                        if graph_mapped {
                            if let (Some(event), Some(graph_id)) = (&event, &graph_id) {
                                let suffix = self.enqueue_graph_write(GraphPendingWrite::Delete {
                                    local_event_id: event.id.clone(),
                                    graph_event_id: graph_id.clone(),
                                    title: event.title.clone(),
                                });
                                self.status.push_str(&suffix);
                            } else if let Some(event) = &event {
                                let suffix = self.enqueue_graph_write(GraphPendingWrite::Delete {
                                    local_event_id: event.id.clone(),
                                    graph_event_id: String::new(),
                                    title: event.title.clone(),
                                });
                                self.status.push_str(&suffix);
                            }
                        }
                        self.persist();
                        if graph_mapped
                            && (!self.caldav_password.is_empty()
                                || self.caldav_oauth_vault.is_some())
                        {
                            self.start_caldav_sync();
                        }
                    }
                    self.close_dialog();
                }
            }
            "detail:cancel-occ" => {
                if let Some(Dialog::Detail {
                    event_id,
                    occurrence_start,
                }) = &self.dialog
                {
                    let (event_id, start) = (event_id.clone(), *occurrence_start);
                    self.cancel_occurrence_action(&event_id, start);
                    if self.dialog.is_none() {
                        self.editing = true;
                        self.pending_focus = Some(self.day_focus_id());
                    }
                }
            }
            "detail:detach" => {
                if let Some(Dialog::Detail {
                    event_id,
                    occurrence_start,
                }) = &self.dialog
                {
                    let (event_id, start) = (event_id.clone(), *occurrence_start);
                    self.detach_occurrence_action(&event_id, start);
                    if matches!(self.dialog, Some(Dialog::New(_))) {
                        self.editing = true;
                        self.pending_focus = Some("form:title".into());
                    }
                }
            }
            "detail:mail-invite" => {
                if let Some(Dialog::Detail { event_id, .. }) = &self.dialog {
                    let event_id = event_id.clone();
                    self.invite_via_mail_action(&event_id);
                }
            }
            "detail:restore" => {
                if let Some(Dialog::Detail { event_id, .. }) = &self.dialog {
                    let event_id = event_id.clone();
                    self.restore_excluded_action(&event_id);
                    if self.dialog.is_none() {
                        self.editing = true;
                        self.pending_focus = Some(self.day_focus_id());
                    }
                }
            }
            "detail:split-following" => {
                if let Some(Dialog::Detail {
                    event_id,
                    occurrence_start,
                }) = &self.dialog
                {
                    let (event_id, start) = (event_id.clone(), *occurrence_start);
                    self.split_series_action(&event_id, start);
                    if matches!(self.dialog, Some(Dialog::New(_))) {
                        self.editing = true;
                        self.pending_focus = Some("form:title".into());
                    }
                }
            }
            "sharing-open" if self.dialog.is_none() => {
                self.open_sharing();
                self.editing = true;
                self.pending_focus = Some("sharing:grantee".into());
            }
            "sharing:grantee" => self.sync_edit_focus(id),
            "sharing:calendar" => {
                let n = self.store.calendars.len().max(1);
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    form.calendar_idx = (form.calendar_idx + 1) % n;
                    form.selected_grant = 0;
                    form.page = 0;
                    form.confirm_revoke = false;
                }
                self.editing = false;
            }
            "sharing:permission" => {
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    form.permission = form.permission.next_grantable();
                }
                self.editing = false;
            }
            "sharing:expiry" => {
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    form.expiry_idx = (form.expiry_idx + 1) % 4;
                }
                self.editing = false;
            }
            "sharing:page-prev" | "sharing:page-next" => {
                let calendar_id = if let Some(Dialog::Sharing(form)) = &self.dialog {
                    self.store
                        .calendars
                        .get(form.calendar_idx % self.store.calendars.len().max(1))
                        .map(|c| c.id.clone())
                } else {
                    None
                };
                let count = calendar_id
                    .as_deref()
                    .map(|id| self.shares.grants_for_calendar(id).len())
                    .unwrap_or(0);
                let pages = count.div_ceil(4).max(1);
                if let Some(Dialog::Sharing(form)) = &mut self.dialog {
                    let delta = if id == "sharing:page-prev" { -1 } else { 1 };
                    form.page = (form.page as i32 + delta).clamp(0, pages as i32 - 1) as usize;
                    form.confirm_revoke = false;
                }
                self.editing = false;
            }
            "sharing:grant" => self.sharing_grant(),
            "sharing:revoke" => self.sharing_revoke(),
            "sharing:export-freebusy" => self.sharing_export_freebusy(),
            "sharing:close" => {
                if matches!(self.dialog, Some(Dialog::Sharing(_))) {
                    self.close_dialog();
                }
            }
            "presence-open" if self.dialog.is_none() => {
                self.open_presence();
                self.editing = true;
                self.pending_focus = Some("presence:ooo-start".into());
            }
            "tasks-open" if self.dialog.is_none() => {
                self.open_tasks();
                self.editing = true;
                self.pending_focus = Some("tasks:title".into());
            }
            "journal-open" if self.dialog.is_none() => {
                self.open_journal();
                self.editing = true;
                self.pending_focus = Some("journal:search".into());
            }
            "subscriptions-open" if self.dialog.is_none() => {
                self.open_subscriptions();
                self.editing = true;
                self.pending_focus = Some("subscriptions:url".into());
            }
            "import-open" if self.dialog.is_none() => {
                self.open_import_preview();
            }
            "import:path" => self.sync_edit_focus(id),
            "import:preview" => self.import_preview_load(),
            "import:bulk-keep" | "import:bulk-replace" | "import:bulk-both" => {
                let choice = match id {
                    "import:bulk-keep" => ImportChoice::KeepExisting,
                    "import:bulk-replace" => ImportChoice::Replace,
                    _ => ImportChoice::KeepBoth,
                };
                if let Some(Dialog::ImportPreview(form)) = &mut self.dialog {
                    if let Some(preview) = &mut form.preview {
                        preview.set_bulk_choice(None, choice);
                        form.notice = preview.summary();
                    }
                }
                self.editing = false;
            }
            "import:apply" => self.import_preview_apply(),
            "import:close" => {
                if matches!(self.dialog, Some(Dialog::ImportPreview(_))) {
                    self.close_dialog();
                }
            }
            "subscriptions:name" | "subscriptions:url" => self.sync_edit_focus(id),
            "subscriptions:add" => self.subscriptions_add(),
            "subscriptions:refresh" => self.subscriptions_refresh_selected(),
            "subscriptions:remove" => self.subscriptions_remove(),
            "subscriptions:close" => {
                if matches!(self.dialog, Some(Dialog::Subscriptions(_))) {
                    self.close_dialog();
                }
            }
            "presence:today" => {
                self.presence_cycle_today();
                self.editing = false;
            }
            "presence:ooo-policy" => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.ooo_policy = (form.ooo_policy + 1) % 3;
                }
                self.editing = false;
            }
            "presence:focus-days" => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.focus_days = (form.focus_days + 1) % 3;
                }
                self.editing = false;
            }
            "presence:add-ooo" => self.presence_add_ooo(),
            "presence:add-focus" => self.presence_add_focus(),
            "presence:publish-page" => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.publish_page = !form.publish_page;
                    form.confirm_export = false;
                    if form.publish_page {
                        form.field = 7;
                    }
                }
                self.editing = true;
            }
            "presence:publish-enabled" => self.presence_publish_toggle("enabled"),
            "presence:publish-location" => self.presence_publish_toggle("location"),
            "presence:publish-focus" => self.presence_publish_toggle("focus"),
            "presence:publish-ooo" => self.presence_publish_toggle("ooo"),
            "presence:publish-freebusy" => self.presence_publish_toggle("freebusy"),
            "presence:publish-preview" => self.presence_publish_preview(),
            "presence:publish-export" => self.presence_publish_export(),
            "presence:close" => {
                if matches!(self.dialog, Some(Dialog::Presence(_))) {
                    self.close_dialog();
                }
            }
            "tasks:priority" => {
                if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                    form.priority = (form.priority + 1) % 4;
                }
                self.editing = false;
            }
            "tasks:page-prev" | "tasks:page-next" => {
                let pages = self.tasks.len().div_ceil(7).max(1);
                if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                    let delta = if id == "tasks:page-prev" { -1 } else { 1 };
                    form.page = (form.page as i32 + delta).clamp(0, pages as i32 - 1) as usize;
                    form.confirm_delete = false;
                }
                self.editing = false;
            }
            "tasks:add" => self.tasks_add(),
            "tasks:toggle" => self.tasks_toggle(),
            "tasks:delete" => self.tasks_delete(),
            "tasks:close" => {
                if matches!(self.dialog, Some(Dialog::Tasks(_))) {
                    self.close_dialog();
                }
            }
            "tasks:open" => {
                self.open_tasks();
                self.editing = true;
                self.pending_focus = Some("tasks:title".into());
            }
            "journal:page-prev" | "journal:page-next" => {
                let pages = self.visible_journal_uids().len().div_ceil(6).max(1);
                if let Some(Dialog::Journal(form)) = &mut self.dialog {
                    let delta = if id == "journal:page-prev" { -1 } else { 1 };
                    form.page = (form.page as i32 + delta).clamp(0, pages as i32 - 1) as usize;
                    form.confirm_delete = false;
                }
                self.editing = false;
            }
            "journal:add" => self.journal_add(),
            "journal:publish" => self.journal_publish(),
            "journal:delete" => self.journal_delete(),
            "journal:close" => {
                if matches!(self.dialog, Some(Dialog::Journal(_))) {
                    self.close_dialog();
                }
            }
            "journal:open" => {
                self.open_journal();
                self.editing = true;
                self.pending_focus = Some("journal:search".into());
            }
            "presence:ooo-start"
            | "presence:ooo-end"
            | "presence:ooo-message"
            | "presence:ooo-delegate"
            | "presence:focus-label"
            | "presence:focus-start"
            | "presence:focus-end"
            | "tasks:title"
            | "tasks:due"
            | "journal:search"
            | "journal:title"
            | "journal:body" => self.sync_edit_focus(id),
            // ---- calendar management ----
            "calendar-new" if self.dialog.is_none() => {
                self.open_new_calendar();
                self.editing = true;
                self.pending_focus = Some("calform:name".into());
            }
            "calform:name" => self.sync_edit_focus(id),
            "calform:color" => {
                if let Some(Dialog::Calendar(form)) = &mut self.dialog {
                    let idx = CALENDAR_COLORS
                        .iter()
                        .position(|c| *c == form.color_hex)
                        .unwrap_or(0);
                    form.color_hex = CALENDAR_COLORS[(idx + 1) % CALENDAR_COLORS.len()].to_string();
                }
                self.editing = false;
            }
            "calform:reminder" => {
                if let Some(Dialog::Calendar(form)) = &mut self.dialog {
                    form.default_reminder_minutes = match form.default_reminder_minutes {
                        None => Some(5),
                        Some(5) => Some(10),
                        Some(10) => Some(15),
                        Some(15) => Some(30),
                        Some(30) => Some(60),
                        Some(60) => Some(1440),
                        _ => None,
                    };
                }
                self.editing = false;
            }
            "calform:visible" => {
                if let Some(Dialog::Calendar(form)) = &mut self.dialog {
                    form.visible = !form.visible;
                }
                self.editing = false;
            }
            "calform:delete" => {
                self.delete_calendar_form();
                if self.dialog.is_none() {
                    self.editing = true;
                    self.pending_focus = Some(self.day_focus_id());
                }
            }
            "calform:cancel" => {
                if matches!(self.dialog, Some(Dialog::Calendar(_))) {
                    self.close_dialog();
                }
            }
            "calform:save" => {
                if matches!(self.dialog, Some(Dialog::Calendar(_))) {
                    self.save_calendar_form();
                    if self.dialog.is_none() {
                        self.editing = true;
                        self.pending_focus = Some(self.day_focus_id());
                    }
                }
            }
            // ---- CalDAV ----
            "caldav:server" | "caldav:username" | "caldav:password" => self.sync_edit_focus(id),
            "caldav:auth-mode" => {
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.auth_mode = form.auth_mode.next();
                }
                self.editing = false;
            }
            "caldav:local-calendar" => {
                let n = self.store.calendars.len().max(1);
                if let Some(Dialog::CalDav(form)) = &mut self.dialog {
                    form.local_calendar_idx = (form.local_calendar_idx + 1) % n;
                }
                self.editing = false;
            }
            "caldav:conflict-keep-local" => self.resolve_first_conflict(ConflictChoice::KeepLocal),
            "caldav:conflict-keep-remote" => {
                self.resolve_first_conflict(ConflictChoice::KeepRemote)
            }
            "caldav:conflict-keep-both" => self.resolve_first_conflict(ConflictChoice::KeepBoth),
            "caldav:cancel" => {
                if matches!(self.dialog, Some(Dialog::CalDav(_))) {
                    self.close_dialog();
                    self.pending_focus = Some("sync-configure".into());
                }
            }
            "caldav:save" => {
                if matches!(self.dialog, Some(Dialog::CalDav(_))) && self.save_caldav_form() {
                    self.close_dialog();
                    self.pending_focus = Some("sync-configure".into());
                }
            }
            "caldav:sync" => {
                if matches!(self.dialog, Some(Dialog::CalDav(_))) && self.save_caldav_form() {
                    self.dialog = None;
                    self.editing = true;
                    self.pending_focus = Some("sync-configure".into());
                    self.start_caldav_sync();
                }
            }
            _ => {}
        }
    }
}

// ---------- layout ----------
struct Layout {
    search: Rect,
    theme_btns: [Rect; 3],
    today_btn: Rect,
    prev_btn: Rect,
    next_btn: Rect,
    view_btns: [Rect; 5],
    import_btn: Rect,
    new_btn: Rect,
    sidebar: Rect,
    main: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let pad = 20.0;
    let theme_w = 64.0 * 3.0;
    let search = Rect::new(w - pad - theme_w - 12.0 - 272.0, 20.0, 272.0, 36.0);
    let tx = w - pad - theme_w;
    let theme_btns = [
        Rect::new(tx, 20.0, 64.0, 36.0),
        Rect::new(tx + 64.0, 20.0, 64.0, 36.0),
        Rect::new(tx + 128.0, 20.0, 64.0, 36.0),
    ];
    let bar_y = 72.0;
    let today_btn = Rect::new(pad, bar_y, 76.0, 36.0);
    let prev_btn = Rect::new(pad + 84.0, bar_y, 36.0, 36.0);
    let next_btn = Rect::new(pad + 124.0, bar_y, 36.0, 36.0);
    let new_btn = Rect::new(w - pad - 132.0, bar_y, 132.0, 36.0);
    let view_w = 68.0 * 5.0;
    let vx = new_btn.x() - 12.0 - view_w;
    let import_btn = Rect::new(vx - 92.0, bar_y, 80.0, 36.0);
    let view_btns = [
        Rect::new(vx, bar_y, 68.0, 36.0),
        Rect::new(vx + 68.0, bar_y, 68.0, 36.0),
        Rect::new(vx + 136.0, bar_y, 68.0, 36.0),
        Rect::new(vx + 204.0, bar_y, 68.0, 36.0),
        Rect::new(vx + 272.0, bar_y, 68.0, 36.0),
    ];
    let body_y = bar_y + 48.0;
    let sidebar = Rect::new(pad, body_y, 248.0, h - body_y - pad);
    let main = Rect::new(
        pad + 248.0 + 16.0,
        body_y,
        w - pad - (pad + 248.0 + 16.0),
        h - body_y - pad,
    );
    Layout {
        search,
        theme_btns,
        today_btn,
        prev_btn,
        next_btn,
        view_btns,
        import_btn,
        new_btn,
        sidebar,
        main,
    }
}

/// Sidebar sub-geometry shared by draw + click.
struct SidebarGeom {
    mini_title_y: f32,
    mini_grid: Rect,  // 7x6 cells
    calendars_y: f32, // first calendar row top
    reminders_y: f32,
}
fn sidebar_geom(sidebar: Rect, calendar_count: usize) -> SidebarGeom {
    let mini_title_y = sidebar.y() + 32.0;
    let mini_grid = Rect::new(
        sidebar.x() + 14.0,
        mini_title_y + 28.0,
        sidebar.width() - 28.0,
        6.0 * 25.0,
    );
    let calendars_y = mini_grid.bottom() + 38.0;
    let reminders_y = calendars_y + calendar_count as f32 * 30.0 + 34.0;
    SidebarGeom {
        mini_title_y,
        mini_grid,
        calendars_y,
        reminders_y,
    }
}

fn cal_row_rect(sidebar: Rect, geom: &SidebarGeom, i: usize) -> Rect {
    Rect::new(
        sidebar.x() + 10.0,
        geom.calendars_y + i as f32 * 30.0,
        sidebar.width() - 20.0,
        28.0,
    )
}

fn month_grid_rect(main: Rect) -> Rect {
    // Below the weekday header inside the main panel.
    Rect::new(
        main.x() + 10.0,
        main.y() + 40.0,
        main.width() - 20.0,
        main.height() - 52.0,
    )
}

fn search_results_rect(l: &Layout, count: usize) -> Rect {
    Rect::new(
        l.search.x(),
        l.search.bottom() + 6.0,
        l.search.width(),
        12.0 + count.max(1) as f32 * 34.0,
    )
}

fn dialog_rect(w: f32, h: f32, app: &App) -> Rect {
    let (dw, dh) = match app.dialog {
        Some(Dialog::New(_)) => (560.0, 784.0),
        Some(Dialog::ImportPreview(_)) => (720.0, 640.0),
        Some(Dialog::CalDav(_)) => (560.0, 584.0),
        Some(Dialog::Scheduling(_)) => (640.0, 660.0),
        Some(Dialog::Calendar(_)) => (480.0, 440.0),
        Some(Dialog::Sharing(_)) => (640.0, 680.0),
        Some(Dialog::Presence(_)) => (700.0, 720.0),
        Some(Dialog::Tasks(_)) | Some(Dialog::Journal(_)) => (680.0, 680.0),
        Some(Dialog::Subscriptions(_)) => (680.0, 680.0),
        _ => (520.0, 500.0),
    };
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

fn sync_card_rect(sb: Rect) -> Rect {
    Rect::new(sb.x() + 12.0, sb.bottom() - 176.0, sb.width() - 24.0, 64.0)
}

fn week_toggle_rect(sb: Rect) -> Rect {
    let card = sync_card_rect(sb);
    Rect::new(card.right() - 108.0, card.y() + 7.0, 94.0, 22.0)
}

/// Reminder banner: (card, snooze, dismiss).
fn reminder_banner_rects(w: f32) -> (Rect, Rect, Rect) {
    let card = Rect::new(w / 2.0 - 300.0, 124.0, 600.0, 58.0);
    let dismiss = Rect::new(card.right() - 16.0 - 96.0, card.y() + 12.0, 96.0, 34.0);
    let snooze = Rect::new(dismiss.x() - 10.0 - 116.0, card.y() + 12.0, 116.0, 34.0);
    (card, snooze, dismiss)
}

/// Detail-dialog action buttons, shared by draw + click.
/// Actions: delete, edit, close, cancel-occ, detach, restore.
fn detail_button_rects(
    r: Rect,
    recurring: bool,
    has_excluded: bool,
    has_attendees: bool,
    locale: LocaleNames,
) -> Vec<(Rect, &'static str, String)> {
    let y = r.bottom() - 58.0;
    let mut out = vec![
        (
            Rect::new(r.x() + 24.0, y, 116.0, 38.0),
            "delete",
            if recurring || has_excluded {
                locale.delete_series.to_string()
            } else {
                locale.delete_event.to_string()
            },
        ),
        (
            Rect::new(r.right() - 24.0 - 116.0 - 10.0 - 104.0, y, 104.0, 38.0),
            "edit",
            locale.edit.to_string(),
        ),
        (
            Rect::new(r.right() - 24.0 - 116.0, y, 116.0, 38.0),
            "close",
            locale.close.to_string(),
        ),
    ];
    if has_attendees {
        // Leap-18: invite attendees through Crabby Mail.
        out.push((
            Rect::new(r.x() + 24.0, y - 48.0, 230.0, 38.0),
            "mail-invite",
            "Invite via Crabby Mail".to_string(),
        ));
    }
    if recurring || has_excluded {
        let y2 = y - if has_attendees { 96.0 } else { 48.0 };
        let mut x = r.x() + 24.0;
        if recurring {
            out.push((
                Rect::new(x, y2, 150.0, 38.0),
                "cancel-occ",
                locale.cancel_occurrence.to_string(),
            ));
            x += 160.0;
            out.push((
                Rect::new(x, y2, 140.0, 38.0),
                "detach",
                locale.detach_edit.to_string(),
            ));
            x += 150.0;
            out.push((
                Rect::new(x, y2 - 48.0, 190.0, 38.0),
                "split-following",
                locale.split_following.to_string(),
            ));
        }
        if has_excluded {
            out.push((
                Rect::new(x, y2, 130.0, 38.0),
                "restore",
                locale.restore_excluded.to_string(),
            ));
        }
    }
    out
}

/// CalDAV dialog geometry: fields (server, username, auth
/// mode, password/token, local calendar) + buttons (cancel,
/// save, sync) + conflict buttons (keep mine, keep server,
/// keep both).
fn caldav_rects(r: Rect) -> ([Rect; 5], [Rect; 3], [Rect; 3]) {
    let x = r.x() + 28.0;
    let w = r.width() - 56.0;
    let fields = [
        Rect::new(x, r.y() + 92.0, w, 40.0),
        Rect::new(x, r.y() + 148.0, w, 40.0),
        Rect::new(x, r.y() + 204.0, w, 40.0),
        Rect::new(x, r.y() + 260.0, w, 40.0),
        Rect::new(x, r.y() + 316.0, w, 40.0),
    ];
    let y = r.bottom() - 58.0;
    let buttons = [
        Rect::new(x, y, 104.0, 38.0),
        Rect::new(r.right() - 28.0 - 150.0 - 12.0 - 104.0, y, 104.0, 38.0),
        Rect::new(r.right() - 28.0 - 150.0, y, 150.0, 38.0),
    ];
    let cy = r.y() + 428.0;
    let bw = (w - 20.0) / 3.0;
    let conflicts = [
        Rect::new(x, cy, bw, 36.0),
        Rect::new(x + bw + 10.0, cy, bw, 36.0),
        Rect::new(x + 2.0 * (bw + 10.0), cy, bw, 36.0),
    ];
    (fields, buttons, conflicts)
}

// ---------- drawing helpers ----------
fn panel(app: &App, p: &mut Painter, r: Rect, radius: f32) {
    let t = app.theme;
    if t.is_glass() {
        p.shadow(
            r,
            radius,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(r, radius, t.content, 6.0);
    } else {
        p.rounded_rect(r, radius, t.content);
    }
    p.border(r, radius, 1.0, t.border);
}

fn button(app: &App, text: &Text, p: &mut Painter, r: Rect, label: &str, primary: bool) {
    let t = app.theme;
    let hovered = r.contains(app.hover);
    let pal = app.a11y.palette(t.kind);
    let style = if primary {
        suite::Btn::Accent
    } else {
        suite::Btn::Normal
    };
    suite::button_surface(
        p,
        r,
        style,
        &pal,
        suite::BtnState {
            hover: hovered,
            ..Default::default()
        },
    );
    let col = if primary { Color::WHITE } else { t.text };
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, col);
}

fn segmented(
    app: &App,
    text: &Text,
    p: &mut Painter,
    btns: &[Rect],
    labels: &[&str],
    selected: usize,
) {
    let t = app.theme;
    let track = Rect::new(
        btns[0].x(),
        btns[0].y(),
        btns.iter().map(|b| b.width()).sum(),
        btns[0].height(),
    );
    p.rounded_rect(track, 10.0, t.control);
    p.border(track, 10.0, 1.0, t.border);
    for (i, r) in btns.iter().enumerate() {
        if i == selected {
            suite::button_surface(
                p,
                Rect::new(r.x() + 3.0, r.y() + 3.0, r.width() - 6.0, r.height() - 6.0),
                suite::Btn::Accent,
                &app.a11y.palette(t.kind),
                suite::BtnState::default(),
            );
        }
        let col = if i == selected {
            Color::WHITE
        } else if t.is_glass() {
            Color::WHITE.with_alpha(200)
        } else {
            t.text_muted
        };
        text.draw_center(p, labels[i], r.center().x, r.center().y + 5.0, 13.0, col);
    }
}

fn chevron(p: &mut Painter, cx: f32, cy: f32, dir: f32, color: Color) {
    p.line(
        Point::new(cx - dir * 3.0, cy - 6.0),
        Point::new(cx + dir * 3.0, cy),
        2.0,
        color,
    );
    p.line(
        Point::new(cx + dir * 3.0, cy),
        Point::new(cx - dir * 3.0, cy + 6.0),
        2.0,
        color,
    );
}

fn bell_icon(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx - 6.0, cy + 5.0),
            Point::new(cx - 4.5, cy - 2.0),
            Point::new(cx - 2.0, cy - 6.0),
            Point::new(cx + 2.0, cy - 6.0),
            Point::new(cx + 4.5, cy - 2.0),
            Point::new(cx + 6.0, cy + 5.0),
        ],
        color,
    );
    p.circle(Point::new(cx, cy + 8.0), 2.0, color);
}

fn chip(app: &App, text: &Text, p: &mut Painter, r: Rect, occ: &Occurrence, show_time: bool) {
    let color = app.calendar_color(&occ.calendar_id);
    let fill = if app.theme.is_glass() {
        color.with_alpha(215)
    } else {
        color
    };
    p.rounded_rect(r, 4.5, fill);
    let label = if occ.all_day || !show_time {
        occ.title.clone()
    } else {
        format!("{} {}", occ.start.time.hhmm(), occ.title)
    };
    let fitted = text.fit(&label, 11.0, r.width() - 10.0);
    text.draw(
        p,
        &fitted,
        r.x() + 5.0,
        r.center().y + 4.0,
        11.0,
        Color::WHITE,
    );
}

// ---------- accessible names ----------
fn date_label(
    date: Date,
    today: Date,
    selected: bool,
    events: usize,
    locale: LocaleNames,
) -> String {
    let mut label = format!(
        "{} {} {} {}",
        locale.weekday_long(date.weekday()),
        date.day,
        locale.month_name(date.month),
        date.year
    );
    if date == today {
        label.push_str(&format!(", {}", locale.today.to_lowercase()));
    }
    if selected {
        label.push_str(&format!(", {}", locale.selected_word));
    }
    match events {
        0 => {}
        1 => label.push_str(&format!(", {}", locale.event_count_one)),
        n => label.push_str(&format!(
            ", {}",
            locale.fill(locale.events_count_template, &[&n.to_string()])
        )),
    }
    label
}

fn occurrence_label(occ: &Occurrence, calendar_name: &str, locale: LocaleNames) -> String {
    let when = if occ.all_day {
        format!(
            "{}, {}",
            occ.start.date.pretty(),
            locale.all_day.to_lowercase()
        )
    } else {
        format!(
            "{}, {}",
            occ.start.date.pretty(),
            locale.fill(
                locale.time_range_template,
                &[&occ.start.time.pretty12(), &occ.end.time.pretty12()],
            )
        )
    };
    let mut label = format!("{}, {when}", occ.title);
    if !calendar_name.is_empty() {
        label = locale.fill(locale.calendar_suffix_template, &[&label, calendar_name]);
    }
    if !occ.location.is_empty() {
        label.push_str(&format!(", {}", occ.location));
    }
    if occ.is_recurring {
        label.push_str(&format!(", {}", locale.recurring_word));
    }
    label
}

fn event_hit_id(prefix: &str, occ: &Occurrence, context: Date) -> String {
    // Context date keeps multi-day occurrences unique per
    // visible day cell/column.
    format!(
        "{prefix}:{}:{}:{}",
        occ.event_id,
        occ.start.epoch_seconds_as_utc(),
        context.iso()
    )
}

// ---------- main draw ----------
fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = app.theme;
    let l = layout(w, h);
    app.win_w = w;
    app.win_h = h;
    app.hits.clear();
    // A dialog is modal in the registry: background controls
    // are painted but not registered, so Tab/AT cannot reach
    // controls underneath it.
    let modal = app.dialog.is_some()
        || app.leap30.is_some()
        || app.leap31.is_some()
        || app.leap32.is_some()
        || app.leap33.is_some()
        || app.leap34.is_some();
    let blocked = app.is_syncing();
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    suite::draw_background(&mut p, w, h, t.kind, &app.a11y.palette(t.kind));

    let sub = format!(
        "{}  ·  {}  ·  {}{}  ·  {}",
        app.period_title(),
        app.locale.fill(
            app.locale.calendars_count_template,
            &[&app.store.calendars.len().to_string()],
        ),
        app.locale.fill(
            app.locale.events_count_template,
            &[&app.store.events.len().to_string()],
        ),
        if app.demo {
            format!("  ·  {}", app.locale.sample_events_note)
        } else {
            String::new()
        },
        app.sync_label()
    );
    // Navy OS header band (shared suite chrome); the search field
    // sits on the band, so title fitting stops at its left edge.
    suite::draw_os_header_ex(
        &mut p,
        w,
        "Crabby Calendar",
        &sub,
        t.kind,
        &app.a11y.palette(t.kind),
        l.theme_btns,
        l.search.x() - 12.0,
        None,
        &|p, s, x, y, size, c| text.draw(p, s, x, y, size, c),
        &|s, size| text.width(s, size),
    );
    if app.demo {
        let badge = Rect::new(
            76.0 + text.width("Crabby Calendar", 20.0) + 12.0,
            16.0,
            text.width(DEMO_BADGE, 11.5) + 18.0,
            22.0,
        );
        p.rounded_rect(badge, 11.0, BRAND);
        text.draw_center(
            &mut p,
            DEMO_BADGE,
            badge.center().x,
            badge.center().y + 4.0,
            11.5,
            Color::WHITE,
        );
    }

    if !modal {
        for (i, (id, label, kind)) in [
            ("theme:light", app.locale.light_theme, ThemeKind::Light),
            ("theme:dark", app.locale.dark_theme, ThemeKind::Dark),
            ("theme:glass", app.locale.glass_theme, ThemeKind::Glass),
        ]
        .iter()
        .enumerate()
        {
            app.hits.push_semantic(
                l.theme_btns[i],
                *id,
                HitMeta::button(*label)
                    .role(ui::Role::RadioButton)
                    .group(app.locale.theme_group)
                    .checked(t.kind == *kind)
                    .selected(t.kind == *kind),
            );
        }
        app.hits.push_semantic(
            l.search,
            "search",
            HitMeta::button(if app.query.is_empty() {
                app.locale.search.to_string()
            } else {
                app.locale.fill(app.locale.search_template, &[&app.query])
            })
            .role(ui::Role::TextField)
            .access_key('s')
            .disabled(blocked),
        );
    }

    // Search box.
    let s = l.search;
    suite::field_surface(
        &mut p,
        s,
        &app.a11y.palette(t.kind),
        app.a11y.is_focused("search"),
    );
    p.circle_border(
        Point::new(s.x() + 20.0, s.center().y - 2.0),
        6.0,
        1.8,
        t.text_faint,
    );
    p.line(
        Point::new(s.x() + 24.5, s.center().y + 2.5),
        Point::new(s.x() + 29.0, s.center().y + 7.0),
        1.8,
        t.text_faint,
    );
    if app.query.is_empty() {
        text.draw(
            &mut p,
            &format!("{}…", app.locale.search),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text_faint,
        );
    } else {
        text.draw(
            &mut p,
            &text.fit(&app.query, 14.0, s.width() - 52.0),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            t.text,
        );
    }

    // Toolbar: Today / prev / next / period / views / New event.
    button(app, text, &mut p, l.today_btn, app.locale.today, false);
    for (btn, dir) in [(l.prev_btn, -1.0), (l.next_btn, 1.0)] {
        p.rounded_rect(
            btn,
            9.0,
            if btn.contains(app.hover) {
                t.control_hover
            } else {
                t.control
            },
        );
        p.border(btn, 9.0, 1.0, t.border);
        chevron(&mut p, btn.center().x, btn.center().y, dir, t.text_muted);
    }
    let period_x = l.next_btn.right() + 16.0;
    let period = app.period_title();
    // Leap-31 doors sit between next-btn and Import; the period
    // label only draws when it fits clear of them (the header
    // subtitle always carries the period).
    let period_room = leap31_door_rects(&l)[0].x() - period_x - 10.0;
    if period_room > 120.0 {
        text.draw(
            &mut p,
            &text.fit(&period, 19.0, period_room),
            period_x,
            l.today_btn.center().y + 7.0,
            19.0,
            t.text,
        );
    }
    let view_idx = ViewKind::ALL
        .iter()
        .position(|v| *v == app.view)
        .unwrap_or(0);
    button(
        app,
        text,
        &mut p,
        l.import_btn,
        app.locale.import_btn,
        false,
    );
    segmented(
        app,
        text,
        &mut p,
        &l.view_btns,
        &[
            app.locale.view_label(ViewKind::Month),
            app.locale.view_label(ViewKind::Week),
            app.locale.view_label(ViewKind::Day),
            app.locale.view_label(ViewKind::Agenda),
            app.locale.view_label(ViewKind::Year),
        ],
        view_idx,
    );
    // New event (brand) with a drawn plus.
    let nb = l.new_btn;
    p.rounded_rect(
        nb,
        9.0,
        if nb.contains(app.hover) {
            BRAND.lerp(Color::WHITE, 0.12)
        } else {
            BRAND
        },
    );
    p.line(
        Point::new(nb.x() + 22.0, nb.center().y - 6.0),
        Point::new(nb.x() + 22.0, nb.center().y + 6.0),
        2.2,
        Color::WHITE,
    );
    p.line(
        Point::new(nb.x() + 16.0, nb.center().y),
        Point::new(nb.x() + 28.0, nb.center().y),
        2.2,
        Color::WHITE,
    );
    text.draw(
        &mut p,
        app.locale.new_event,
        nb.x() + 38.0,
        nb.center().y + 5.0,
        13.5,
        Color::WHITE,
    );

    if !modal {
        let period = app.locale.view_label(match app.view {
            ViewKind::Month => ViewKind::Month,
            ViewKind::Week | ViewKind::Agenda => ViewKind::Week,
            ViewKind::Day => ViewKind::Day,
            ViewKind::Year => ViewKind::Year,
        });
        app.hits.push_semantic(
            l.today_btn,
            "today",
            HitMeta::button(app.locale.today)
                .access_key('t')
                .shortcut("Home")
                .disabled(blocked),
        );
        app.hits.push_semantic(
            l.prev_btn,
            "prev-period",
            HitMeta::button(
                app.locale
                    .fill(app.locale.previous_period_template, &[period]),
            )
            .shortcut("PageUp")
            .disabled(blocked),
        );
        app.hits.push_semantic(
            l.next_btn,
            "next-period",
            HitMeta::button(app.locale.fill(app.locale.next_period_template, &[period]))
                .shortcut("PageDown")
                .disabled(blocked),
        );
        for (i, (id, view, key)) in [
            ("view:month", ViewKind::Month, 'm'),
            ("view:week", ViewKind::Week, 'w'),
            ("view:day", ViewKind::Day, 'd'),
            ("view:agenda", ViewKind::Agenda, 'a'),
            ("view:year", ViewKind::Year, 'y'),
        ]
        .iter()
        .enumerate()
        {
            app.hits.push_semantic(
                l.view_btns[i],
                *id,
                HitMeta::button(
                    app.locale
                        .fill(app.locale.view_template, &[app.locale.view_label(*view)]),
                )
                .role(ui::Role::RadioButton)
                .group(app.locale.view_group)
                .access_key(*key)
                .checked(i == view_idx)
                .selected(i == view_idx)
                .disabled(blocked),
            );
        }
        app.hits.push_semantic(
            l.import_btn,
            "import-open",
            HitMeta::button(app.locale.import_title)
                .access_key('i')
                .disabled(blocked),
        );
        app.hits.push_semantic(
            l.new_btn,
            "new-event",
            HitMeta::button(app.locale.new_event)
                .access_key('n')
                .shortcut("Ctrl+N")
                .disabled(blocked),
        );
    }

    draw_leap31_doors(app, text, &mut p, &l, modal);
    draw_leap30_doors(app, text, &mut p, &l, modal);
    draw_sidebar(app, text, &mut p, &l);
    draw_leap34_doors(app, text, &mut p, &l, modal);
    draw_leap33_doors(app, text, &mut p, &l, modal);
    draw_leap32_doors(app, text, &mut p, &l, modal);
    panel(app, &mut p, l.main, t.radius_lg);
    match app.view {
        ViewKind::Month => draw_month(app, text, &mut p, &l),
        ViewKind::Week => draw_week(app, text, &mut p, &l),
        ViewKind::Day => draw_day(app, text, &mut p, &l),
        ViewKind::Agenda => draw_agenda(app, text, &mut p, &l),
        ViewKind::Year => draw_year(app, text, &mut p, &l),
    }

    // Search results: opaque card over everything below the search box.
    if !app.query.is_empty()
        && app.dialog.is_none()
        && app.leap30.is_none()
        && app.leap31.is_none()
        && app.leap32.is_none()
        && app.leap33.is_none()
        && app.leap34.is_none()
    {
        draw_search_results(app, text, &mut p, &l);
    }
    if !app.due_reminders.is_empty()
        && app.dialog.is_none()
        && app.leap30.is_none()
        && app.leap31.is_none()
        && app.leap32.is_none()
        && app.leap33.is_none()
        && app.leap34.is_none()
    {
        draw_reminder_banner(app, text, &mut p, w);
    }
    if app.dialog.is_some() {
        draw_dialog(app, text, &mut p, w, h);
    }
    if app.leap30.is_some() {
        draw_leap30_dialog(app, text, &mut p, w, h);
    }
    if app.leap31.is_some() {
        draw_leap31_dialog(app, text, &mut p, w, h);
    }
    if app.leap32.is_some() {
        draw_leap32_dialog(app, text, &mut p, w, h);
    }
    if app.leap33.is_some() {
        draw_leap33_dialog(app, text, &mut p, w, h);
    }
    if app.leap34.is_some() {
        draw_leap34_dialog(app, text, &mut p, w, h);
    }
    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, apply any pending dialog focus move,
    // paint the focus ring, publish the audited snapshot.
    app.a11y.sync_hits(&app.hits);
    if let Some(id) = app.pending_focus.take() {
        app.focus_control(&id);
    }
    let pal = app.a11y.palette(t.kind);
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Calendar", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

fn draw_reminder_banner(app: &mut App, text: &Text, p: &mut Painter, w: f32) {
    let Some(due) = app.due_reminders.first() else {
        return;
    };
    let (card, snooze, dismiss) = reminder_banner_rects(w);
    p.shadow(
        card,
        14.0,
        Point::new(0.0, 8.0),
        22.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 14.0, NAVY);
    p.border(card, 14.0, 1.0, Color::WHITE.with_alpha(48));
    bell_icon(p, card.x() + 28.0, card.center().y, BRAND);
    text.draw(
        p,
        &text.fit(&due.title, 15.0, snooze.x() - card.x() - 70.0),
        card.x() + 50.0,
        card.center().y - 2.0,
        15.0,
        Color::WHITE,
    );
    let when = format!(
        "{}{}{}",
        app.locale.fill(
            app.locale.starts_template,
            &[
                app.locale
                    .weekday_short(due.occurrence_start.date.weekday()),
                &due.occurrence_start.time.hhmm(),
            ],
        ),
        // A repeating alarm's banner says which firing this is,
        // so a repeat is not mistaken for a duplicate alert.
        if due.repeat_count > 0 {
            format!(
                "  ·  {}",
                app.locale.fill(
                    app.locale.firing_of_template,
                    &[
                        &(due.repeat_index + 1).to_string(),
                        &(due.repeat_count + 1).to_string(),
                    ],
                )
            )
        } else {
            String::new()
        },
        if app.due_reminders.len() > 1 {
            format!(
                "  ·  {}",
                app.locale.fill(
                    app.locale.more_template,
                    &[&(app.due_reminders.len() - 1).to_string()]
                )
            )
        } else {
            String::new()
        }
    );
    text.draw(
        p,
        &when,
        card.x() + 50.0,
        card.center().y + 17.0,
        12.0,
        Color::rgb(0xa8, 0xbd, 0xd6),
    );
    app.hits.push_semantic(
        card,
        "reminder:bg",
        HitMeta::button(
            app.locale
                .fill(app.locale.reminder_banner_template, &[&due.title, &when]),
        )
        .role(ui::Role::Dialog)
        .disabled(true),
    );
    app.hits.push_semantic(
        snooze,
        "reminder-snooze",
        HitMeta::button(
            app.locale
                .fill(app.locale.snooze_reminder_template, &[&due.title]),
        )
        .disabled(app.is_syncing()),
    );
    app.hits.push_semantic(
        dismiss,
        "reminder-dismiss",
        HitMeta::button(
            app.locale
                .fill(app.locale.dismiss_reminder_template, &[&due.title]),
        )
        .disabled(app.is_syncing()),
    );
    button(app, text, p, snooze, app.locale.snooze_10, false);
    button(app, text, p, dismiss, app.locale.dismiss, true);
}

fn sidebar_colors(app: &App) -> (Color, Color, Color) {
    // (text, muted, faint) on the sidebar surface.
    if app.theme.kind == ThemeKind::Light {
        (
            Color::WHITE,
            Color::rgb(0xb9, 0xc8, 0xdd),
            Color::rgb(0x8f, 0xa5, 0xbf),
        )
    } else {
        (app.theme.text, app.theme.text_muted, app.theme.text_faint)
    }
}

fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = app.theme;
    let sb = l.sidebar;
    if t.is_glass() {
        p.shadow(
            sb,
            t.radius_lg,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(90),
        );
        p.glass_panel(sb, t.radius_lg, NAVY_2.with_alpha(170), 6.0);
    } else if t.kind == ThemeKind::Light {
        p.rounded_rect(sb, t.radius_lg, NAVY);
    } else {
        p.rounded_rect(sb, t.radius_lg, t.surface);
    }
    p.border(sb, t.radius_lg, 1.0, t.border);
    let (fg, muted, faint) = sidebar_colors(app);
    let geom = sidebar_geom(sb, app.store.calendars.len());
    let modal = app.dialog.is_some();
    let blocked = app.is_syncing();

    // Mini month.
    let mini_title = format!(
        "{} {}",
        app.locale.month_name(app.focus.month),
        app.focus.year
    );
    text.draw(p, &mini_title, sb.x() + 16.0, geom.mini_title_y, 15.0, fg);
    let cell_w = geom.mini_grid.width() / 7.0;
    let cell_h = geom.mini_grid.height() / 6.0;
    for i in 0..7 {
        let wd = Weekday::from_index(app.week_start().index() + i);
        text.draw_center(
            p,
            &app.locale.weekday_short(wd)[..1],
            geom.mini_grid.x() + cell_w * (i as f32 + 0.5),
            geom.mini_grid.y() - 6.0,
            11.0,
            faint,
        );
    }
    let mv = month_view(
        &app.store,
        app.focus.year,
        app.focus.month,
        app.week_start(),
        app.today,
        app.focus,
    );
    for (row_i, row) in mv.weeks.iter().enumerate() {
        for (col_i, cell) in row.iter().enumerate() {
            let cx = geom.mini_grid.x() + cell_w * (col_i as f32 + 0.5);
            let cy = geom.mini_grid.y() + cell_h * (row_i as f32 + 0.5);
            if cell.is_today {
                p.circle(Point::new(cx, cy), 11.0, BRAND);
            } else if cell.is_selected {
                p.circle_border(Point::new(cx, cy), 11.0, 1.6, fg);
            }
            let col = if cell.is_today {
                Color::WHITE
            } else if cell.in_month {
                fg
            } else {
                faint
            };
            text.draw_center(p, &cell.date.day.to_string(), cx, cy + 4.5, 12.5, col);
            if !cell.occurrences.is_empty() && !cell.is_today {
                p.circle(Point::new(cx, cy + 9.0), 1.8, BRAND);
            }
            if !modal {
                app.hits.push_semantic(
                    Rect::new(
                        geom.mini_grid.x() + cell_w * col_i as f32,
                        geom.mini_grid.y() + cell_h * row_i as f32,
                        cell_w,
                        cell_h,
                    ),
                    format!("mini-day:{}", cell.date.iso()),
                    HitMeta::button(date_label(
                        cell.date,
                        app.today,
                        cell.is_selected,
                        cell.occurrences.len(),
                        app.locale,
                    ))
                    .role(ui::Role::ListItem)
                    .group(app.locale.mini_calendar_days)
                    .selected(cell.is_selected)
                    .disabled(blocked),
                );
            }
        }
    }

    // Calendars with visibility toggles.
    text.draw(
        p,
        &app.locale.calendars.to_uppercase(),
        sb.x() + 16.0,
        geom.calendars_y - 12.0,
        11.5,
        faint,
    );
    // Leap-25 Share button left of add-calendar.
    {
        let share_r = Rect::new(sb.right() - 118.0, geom.calendars_y - 28.0, 70.0, 24.0);
        p.rounded_rect(share_r, 7.0, Color::WHITE.with_alpha(20));
        p.border(share_r, 7.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            app.locale.share_btn,
            share_r.center().x,
            share_r.center().y + 4.5,
            12.0,
            fg,
        );
        if !modal {
            app.hits.push_semantic(
                share_r,
                "sharing-open",
                HitMeta::button(app.locale.sharing_title).disabled(blocked),
            );
        }
    }
    // Add-calendar button at the heading's right edge.
    {
        let add_r = Rect::new(sb.right() - 40.0, geom.calendars_y - 28.0, 24.0, 24.0);
        p.rounded_rect(add_r, 7.0, Color::WHITE.with_alpha(20));
        p.border(add_r, 7.0, 1.0, Color::WHITE.with_alpha(36));
        p.line(
            Point::new(add_r.center().x, add_r.center().y - 5.0),
            Point::new(add_r.center().x, add_r.center().y + 5.0),
            2.0,
            fg,
        );
        p.line(
            Point::new(add_r.center().x - 5.0, add_r.center().y),
            Point::new(add_r.center().x + 5.0, add_r.center().y),
            2.0,
            fg,
        );
        if !modal {
            app.hits.push_semantic(
                add_r,
                "calendar-new",
                HitMeta::button(app.locale.add_calendar).disabled(blocked),
            );
        }
    }
    for (i, cal) in app.store.calendars.iter().enumerate() {
        let r = cal_row_rect(sb, &geom, i);
        if r.contains(app.hover) {
            p.rounded_rect(r, 7.0, Color::WHITE.with_alpha(18));
        }
        let color = app.calendar_color(&cal.id);
        let box_r = Rect::new(r.x() + 6.0, r.center().y - 8.0, 16.0, 16.0);
        if cal.visible {
            p.rounded_rect(box_r, 4.5, color);
            // Check mark.
            p.line(
                Point::new(box_r.x() + 3.5, box_r.center().y),
                Point::new(box_r.x() + 6.5, box_r.center().y + 3.5),
                2.0,
                Color::WHITE,
            );
            p.line(
                Point::new(box_r.x() + 6.5, box_r.center().y + 3.5),
                Point::new(box_r.x() + 12.5, box_r.center().y - 4.0),
                2.0,
                Color::WHITE,
            );
        } else {
            p.border(box_r, 4.5, 1.6, color);
        }
        let count = app
            .store
            .events
            .iter()
            .filter(|e| e.calendar_id == cal.id)
            .count();
        text.draw(
            p,
            &text.fit(&cal.name, 13.5, r.width() - 70.0),
            box_r.right() + 10.0,
            r.center().y + 5.0,
            13.5,
            if cal.visible { fg } else { faint },
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - 36.0,
            r.center().y + 5.0,
            12.0,
            faint,
        );
        // Edit affordance: three dots at the row's right edge.
        for d in 0..3 {
            p.circle(
                Point::new(r.right() - 16.0, r.center().y - 6.0 + d as f32 * 6.0),
                1.8,
                faint,
            );
        }
        if !modal {
            app.hits.push_semantic(
                r,
                format!("calendar:{i}"),
                HitMeta::button(
                    app.locale.fill(
                        app.locale.calendar_row_template,
                        &[
                            &cal.name,
                            &count.to_string(),
                            &if cal.visible {
                                app.locale.shown_label
                            } else {
                                app.locale.hidden_label
                            }
                            .to_lowercase(),
                        ],
                    ),
                )
                .role(ui::Role::CheckBox)
                .group(app.locale.calendars)
                .checked(cal.visible)
                .disabled(blocked),
            );
            app.hits.push_semantic(
                Rect::new(r.right() - 28.0, r.y(), 28.0, r.height()),
                format!("calendar-edit:{i}"),
                HitMeta::button(
                    app.locale
                        .fill(app.locale.edit_calendar_template, &[&cal.name]),
                )
                .group(app.locale.calendar_edit_group)
                .disabled(blocked),
            );
        }
    }

    // Upcoming reminders (next 7 days from the focus day).
    let ry = geom.reminders_y;
    bell_icon(p, sb.x() + 22.0, ry - 16.0, BRAND);
    text.draw(
        p,
        &app.locale.upcoming_reminders.to_uppercase(),
        sb.x() + 36.0,
        ry - 12.0,
        11.5,
        faint,
    );
    let from = DateTime::midnight(app.focus);
    let due = app.store.reminders_between(from, from.add_days(7));
    if due.is_empty() {
        text.draw(
            p,
            app.locale.none_next_7,
            sb.x() + 16.0,
            ry + 14.0,
            12.5,
            muted,
        );
        if !modal {
            app.hits.push_semantic(
                Rect::new(sb.x() + 12.0, ry, sb.width() - 24.0, 24.0),
                "upcoming-reminders:none",
                HitMeta::button(app.locale.upcoming_none_a11y)
                    .role(ui::Role::Label)
                    .disabled(true),
            );
        }
    } else {
        for (i, r) in due.iter().take(4).enumerate() {
            let y = ry + 14.0 + i as f32 * 36.0;
            if y + 30.0 > sb.bottom() - 292.0 {
                break;
            }
            // A relative repeating firing carries its place in
            // the schedule on the title line ("Design review
            // (1/3)"): the when-line below has no room for it
            // next to the offset without truncating.
            let title = if !r.absolute && r.repeat_count > 0 {
                format!(
                    "{} ({}/{})",
                    r.title,
                    r.repeat_index + 1,
                    r.repeat_count + 1
                )
            } else {
                r.title.clone()
            };
            text.draw(
                p,
                &text.fit(&title, 13.0, sb.width() - 32.0),
                sb.x() + 16.0,
                y,
                13.0,
                fg,
            );
            // Compact lead for the narrow sidebar (the full
            // ReminderDue::label would truncate): the line
            // already shows the trigger weekday/day/time, so an
            // absolute firing only needs "once" — or its place
            // in a REPEAT/DURATION schedule, "firing 1/3" — and
            // never implies it repeats with the series.
            let lead = if r.absolute {
                if r.repeat_count == 0 {
                    app.locale.once_word.to_string()
                } else {
                    app.locale.fill(
                        app.locale.firing_template,
                        &[
                            &(r.repeat_index + 1).to_string(),
                            &(r.repeat_count + 1).to_string(),
                        ],
                    )
                }
            } else if r.repeat_count == 0 {
                r.label().to_lowercase()
            } else {
                let full = r.label().to_lowercase();
                full.rsplit_once(" (firing ")
                    .map(|(base, _)| base.to_string())
                    .unwrap_or(full)
            };
            let when = format!(
                "{} {} · {} · {}",
                app.locale.weekday_short(r.trigger.date.weekday()),
                r.trigger.date.day,
                r.trigger.time.pretty12(),
                lead
            );
            text.draw(
                p,
                &text.fit(&when, 11.5, sb.width() - 32.0),
                sb.x() + 16.0,
                y + 16.0,
                11.5,
                muted,
            );
            if !modal {
                app.hits.push_semantic(
                    Rect::new(sb.x() + 12.0, y - 14.0, sb.width() - 24.0, 34.0),
                    format!("upcoming-reminder:{i}"),
                    HitMeta::button(app.locale.fill(
                        app.locale.upcoming_reminder_template,
                        &[
                            &r.title,
                            app.locale.weekday_long(r.trigger.date.weekday()),
                            &r.trigger.date.day.to_string(),
                            &r.trigger.time.pretty12(),
                            &r.label(),
                        ],
                    ))
                    .role(ui::Role::ListItem)
                    .group(app.locale.upcoming_reminders)
                    .disabled(true),
                );
            }
        }
    }

    // Leap-26 entry points above the sync card.
    {
        let row = Rect::new(sb.x() + 12.0, sb.bottom() - 220.0, sb.width() - 24.0, 36.0);
        let bw = (row.width() - 24.0) / 4.0;
        for (i, (id, label, count)) in [
            (
                "presence-open",
                app.locale.presence_btn,
                app.presence.focus.len() + app.presence.out_of_office.len(),
            ),
            ("tasks-open", app.locale.tasks_btn, app.tasks.len()),
            ("journal-open", app.locale.journal_title, app.journal.len()),
            (
                "subscriptions-open",
                app.locale.subscriptions_btn,
                app.webcal_subscriptions.len(),
            ),
        ]
        .iter()
        .enumerate()
        {
            let rect = Rect::new(row.x() + i as f32 * (bw + 8.0), row.y(), bw, 36.0);
            p.rounded_rect(rect, 9.0, Color::WHITE.with_alpha(20));
            p.border(rect, 9.0, 1.0, Color::WHITE.with_alpha(36));
            text.draw_center(
                p,
                &text.fit(label, 12.0, bw - 10.0),
                rect.center().x,
                rect.y() + 15.0,
                12.0,
                fg,
            );
            text.draw_center(
                p,
                &count.to_string(),
                rect.center().x,
                rect.y() + 29.0,
                11.0,
                faint,
            );
            if !modal {
                app.hits.push_semantic(
                    rect,
                    *id,
                    HitMeta::button(format!("{label} ({count})")).disabled(blocked),
                );
            }
        }
    }

    // Sync card: honest CalDAV state + week-start toggle.
    {
        let card = sync_card_rect(sb);
        p.rounded_rect(
            card,
            10.0,
            if card.contains(app.hover) {
                Color::WHITE.with_alpha(24)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(card, 10.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw(
            p,
            &app.locale.sync_heading.to_uppercase(),
            card.x() + 14.0,
            card.y() + 22.0,
            11.0,
            faint,
        );
        text.draw(
            p,
            &text.fit(&app.sync_label(), 12.0, card.width() - 28.0),
            card.x() + 14.0,
            card.y() + 40.0,
            12.0,
            fg,
        );
        let pending_line;
        text.draw(
            p,
            if app.graph_pending_count() > 0 {
                pending_line = app.locale.fill(
                    app.locale.graph_pending_template,
                    &[&app.graph_pending_count().to_string()],
                );
                &pending_line
            } else if app.incremental_sync() {
                app.locale.incremental_configure
            } else {
                app.locale.click_configure_caldav
            },
            card.x() + 14.0,
            card.y() + 56.0,
            11.0,
            muted,
        );
        let toggle = week_toggle_rect(sb);
        p.rounded_rect(toggle, 8.0, Color::WHITE.with_alpha(20));
        p.border(toggle, 8.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &app.locale.fill(
                app.locale.week_template,
                &[app.locale.weekday_short(app.week_start())],
            ),
            toggle.center().x,
            toggle.center().y + 4.5,
            11.5,
            fg,
        );
        if !modal {
            // Sync card first, week toggle on top of it.
            app.hits.push_semantic(
                card,
                "sync-configure",
                HitMeta::button(
                    app.locale
                        .fill(app.locale.configure_caldav_template, &[&app.sync_label()]),
                )
                .disabled(blocked),
            );
            app.hits.push_semantic(
                toggle,
                "week-start",
                HitMeta::button(app.locale.fill(
                    app.locale.week_starts_activate_template,
                    &[app.locale.weekday_long(app.week_start())],
                ))
                .disabled(blocked),
            );
        }
    }

    // Recurrence summary card: series + exception counts from the
    // exceptions model (detach/cancel/restore single occurrences).
    {
        let summary = recurrence_summary(&app.store);
        let card = Rect::new(sb.x() + 12.0, sb.bottom() - 104.0, sb.width() - 24.0, 66.0);
        p.rounded_rect(card, 10.0, Color::WHITE.with_alpha(16));
        p.border(card, 10.0, 1.0, Color::WHITE.with_alpha(36));
        p.fill_rect(
            Rect::new(card.x(), card.y() + 10.0, 3.0, card.height() - 20.0),
            BRAND,
        );
        text.draw(
            p,
            &app.locale.recurrence_heading.to_uppercase(),
            card.x() + 14.0,
            card.y() + 22.0,
            11.0,
            faint,
        );
        let line = app.locale.fill(
            app.locale.recurring_line_template,
            &[
                &summary.recurring_series.to_string(),
                &summary.excluded_occurrences.to_string(),
                if summary.excluded_occurrences == 1 {
                    app.locale.exception_word
                } else {
                    app.locale.exceptions_word
                },
            ],
        );
        text.draw(
            p,
            &text.fit(&line, 12.5, card.width() - 28.0),
            card.x() + 14.0,
            card.y() + 42.0,
            12.5,
            fg,
        );
        text.draw(
            p,
            &text.fit(app.locale.detach_cancel_hint, 11.0, card.width() - 28.0),
            card.x() + 14.0,
            card.y() + 58.0,
            11.0,
            muted,
        );
    }

    if !modal {
        let summary = recurrence_summary(&app.store);
        app.hits.push_semantic(
            Rect::new(sb.x() + 12.0, sb.bottom() - 104.0, sb.width() - 24.0, 66.0),
            "recurrence-summary",
            HitMeta::button(app.locale.fill(
                app.locale.recurrence_summary_template,
                &[
                    &summary.recurring_series.to_string(),
                    &summary.excluded_occurrences.to_string(),
                ],
            ))
            .role(ui::Role::Label)
            .disabled(true),
        );
        if !app.status.is_empty() {
            app.hits.push_semantic(
                Rect::new(sb.x() + 12.0, sb.bottom() - 30.0, sb.width() - 24.0, 24.0),
                "status",
                HitMeta::button(app.status.clone())
                    .role(ui::Role::StatusBar)
                    .disabled(true),
            );
        }
    }

    // Status line pinned to the sidebar bottom.
    if !app.status.is_empty() {
        text.draw(
            p,
            &text.fit(&app.status, 11.5, sb.width() - 32.0),
            sb.x() + 16.0,
            sb.bottom() - 14.0,
            11.5,
            muted,
        );
    }
}

fn draw_month(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = app.theme;
    let modal = app.dialog.is_some();
    let blocked = app.is_syncing();
    let main = l.main;
    let grid = month_grid_rect(main);
    let cell_w = grid.width() / 7.0;
    let cell_h = grid.height() / 6.0;
    for i in 0..7 {
        let wd = Weekday::from_index(app.week_start().index() + i);
        text.draw(
            p,
            app.locale.weekday_short(wd),
            grid.x() + cell_w * i as f32 + 8.0,
            main.y() + 28.0,
            12.5,
            t.text_muted,
        );
    }
    let mv = month_view(
        &app.store,
        app.focus.year,
        app.focus.month,
        app.week_start(),
        app.today,
        app.focus,
    );
    for (row_i, row) in mv.weeks.iter().enumerate() {
        for (col_i, cell) in row.iter().enumerate() {
            let r = Rect::new(
                grid.x() + cell_w * col_i as f32,
                grid.y() + cell_h * row_i as f32,
                cell_w,
                cell_h,
            );
            let weekend = matches!(cell.date.weekday(), Weekday::Sat | Weekday::Sun);
            if !cell.in_month {
                p.fill_rect(
                    r,
                    t.surface_hover
                        .with_alpha(if t.is_glass() { 40 } else { 90 }),
                );
            } else if weekend {
                p.fill_rect(
                    r,
                    t.surface_hover
                        .with_alpha(if t.is_glass() { 26 } else { 55 }),
                );
            }
            if r.contains(app.hover) && app.dialog.is_none() {
                p.fill_rect(r, t.surface_hover.with_alpha(70));
            }
            p.border(
                r,
                0.0,
                1.0,
                t.border.with_alpha(if t.is_glass() { 70 } else { 160 }),
            );
            // Day number; today gets a brand disc.
            let num_c = Point::new(r.x() + 16.0, r.y() + 16.0);
            if cell.is_today {
                p.circle(num_c, 11.5, BRAND);
                text.draw_center(
                    p,
                    &cell.date.day.to_string(),
                    num_c.x,
                    num_c.y + 4.5,
                    13.0,
                    Color::WHITE,
                );
            } else {
                text.draw_center(
                    p,
                    &cell.date.day.to_string(),
                    num_c.x,
                    num_c.y + 4.5,
                    13.0,
                    if cell.in_month { t.text } else { t.text_faint },
                );
            }
            if cell.is_selected && !cell.is_today {
                p.border(
                    Rect::new(r.x() + 1.5, r.y() + 1.5, r.width() - 3.0, r.height() - 3.0),
                    6.0,
                    2.0,
                    BRAND,
                );
            } else if cell.is_selected && cell.is_today {
                p.border(
                    Rect::new(r.x() + 1.5, r.y() + 1.5, r.width() - 3.0, r.height() - 3.0),
                    6.0,
                    2.0,
                    BRAND.with_alpha(160),
                );
            }
            if !modal {
                app.hits.push_semantic(
                    r,
                    format!("month-day:{}", cell.date.iso()),
                    HitMeta::button(date_label(
                        cell.date,
                        app.today,
                        cell.is_selected,
                        cell.occurrences.len(),
                        app.locale,
                    ))
                    .role(ui::Role::ListItem)
                    .group(app.locale.month_days)
                    .selected(cell.is_selected)
                    .disabled(blocked),
                );
            }
            // Event chips.
            let max_chips = (((cell_h - 34.0) / 21.0).floor() as usize).clamp(1, 4);
            let (shown, more) = cell.visible_chips(max_chips);
            for (i, occ) in shown.iter().enumerate() {
                let cr = Rect::new(
                    r.x() + 5.0,
                    r.y() + 30.0 + i as f32 * 21.0,
                    r.width() - 10.0,
                    18.0,
                );
                chip(app, text, p, cr, occ, true);
                if !modal {
                    let cal_name = app
                        .store
                        .calendar(&occ.calendar_id)
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    app.hits.push_semantic(
                        cr,
                        event_hit_id("event", occ, cell.date),
                        HitMeta::button(occurrence_label(occ, &cal_name, app.locale))
                            .role(ui::Role::ListItem)
                            .group(app.locale.events_group)
                            .disabled(blocked),
                    );
                }
            }
            if more > 0 {
                text.draw(
                    p,
                    &app.locale
                        .fill(app.locale.more_template, &[&more.to_string()]),
                    r.x() + 8.0,
                    r.y() + 30.0 + shown.len() as f32 * 21.0 + 13.0,
                    11.0,
                    t.text_muted,
                );
                if !modal {
                    app.hits.push_semantic(
                        Rect::new(
                            r.x() + 5.0,
                            r.y() + 30.0 + shown.len() as f32 * 21.0,
                            r.width() - 10.0,
                            18.0,
                        ),
                        format!("more-events:{}", cell.date.iso()),
                        HitMeta::button(app.locale.fill(
                            app.locale.more_events_on_template,
                            &[&more.to_string(), &cell.date.pretty()],
                        ))
                        .role(ui::Role::Label)
                        .disabled(true),
                    );
                }
            }
        }
    }
}

/// Year view: 12 mini months (4x3), day density dots, click a
/// day to select it (double-click path: Enter opens Day via the
/// view switch; selection follows focus like other day grids).
fn draw_year(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = app.theme;
    let modal = app.dialog.is_some();
    let blocked = app.is_syncing();
    let main = l.main;
    let view = year_view(
        &app.store,
        app.focus.year,
        app.week_start(),
        app.today,
        app.focus,
    );
    let cols = 4.0;
    let rows = 3.0;
    let pad = 14.0;
    let cell_w = (main.width() - pad * (cols + 1.0)) / cols;
    let cell_h = (main.height() - pad * (rows + 1.0)) / rows;
    for (i, month) in view.months.iter().enumerate() {
        let mx = main.x() + pad + (i % 4) as f32 * (cell_w + pad);
        let my = main.y() + pad + (i / 4) as f32 * (cell_h + pad);
        let mr = Rect::new(mx, my, cell_w, cell_h);
        p.rounded_rect(mr, 10.0, t.dialog_card());
        p.border(mr, 10.0, 1.0, t.border);
        text.draw(
            p,
            app.locale.month_name(month.month),
            mx + 10.0,
            my + 20.0,
            13.5,
            if month.month == app.focus.month {
                BRAND
            } else {
                t.text
            },
        );
        let grid = Rect::new(mx + 6.0, my + 28.0, cell_w - 12.0, cell_h - 36.0);
        let dw = grid.width() / 7.0;
        let dh = grid.height() / 6.0;
        for (j, cell) in month.cells.iter().enumerate() {
            let cx = grid.x() + dw * ((j % 7) as f32 + 0.5);
            let cy = grid.y() + dh * ((j / 7) as f32 + 0.5);
            if cell.is_today {
                p.circle(Point::new(cx, cy), 9.0, BRAND);
            } else if cell.is_selected {
                p.circle_border(Point::new(cx, cy), 9.0, 1.6, BRAND);
            }
            let col = if cell.is_today {
                Color::WHITE
            } else if cell.in_month {
                t.text
            } else {
                t.text_faint
            };
            text.draw_center(p, &cell.date.day.to_string(), cx, cy + 3.5, 10.5, col);
            if cell.event_count > 0 && !cell.is_today {
                // Density: 1 dot, 2 dots, 3 dots for 3+.
                let dots = cell.event_count.min(3);
                for d in 0..dots {
                    p.circle(
                        Point::new(cx + (d as f32 - (dots - 1) as f32 / 2.0) * 5.0, cy + 8.0),
                        1.6,
                        BRAND,
                    );
                }
            }
            if !modal && cell.in_month {
                app.hits.push_semantic(
                    Rect::new(
                        grid.x() + dw * (j % 7) as f32,
                        grid.y() + dh * (j / 7) as f32,
                        dw,
                        dh,
                    ),
                    format!("year-day:{}", cell.date.iso()),
                    HitMeta::button(date_label(
                        cell.date,
                        app.today,
                        cell.is_selected,
                        cell.event_count,
                        app.locale,
                    ))
                    .role(ui::Role::ListItem)
                    .group(app.locale.year_days)
                    .selected(cell.is_selected)
                    .disabled(blocked),
                );
            }
        }
    }
}

/// Shared week/day timeline. `columns` is 7 for week, 1 for day.
fn draw_timeline(app: &mut App, text: &Text, p: &mut Painter, l: &Layout, days: &[DayColumn]) {
    let t = app.theme;
    let modal = app.dialog.is_some();
    let blocked = app.is_syncing();
    let main = l.main;
    let gutter = 58.0;
    let area = Rect::new(
        main.x() + 10.0,
        main.y() + 10.0,
        main.width() - 20.0,
        main.height() - 20.0,
    );
    let col_w = (area.width() - gutter) / days.len() as f32;
    let header_h = 46.0;
    let allday_h = 30.0;
    let grid_y = area.y() + header_h + allday_h;
    let grid_h = area.bottom() - grid_y;
    let hours = (DAY_END_HOUR - DAY_START_HOUR) as f32;
    let hour_h = grid_h / hours;
    let y_for = |minute: i64| grid_y + ((minute - DAY_START_HOUR * 60) as f32 / 60.0) * hour_h;
    // Leap-24: cache the exact geometry for drag input.
    app.timeline_geom = Some(TimelineGeom {
        area,
        gutter,
        col_w,
        grid_y,
        hour_h,
        dates: days.iter().map(|d| d.date).collect(),
    });

    // Day headers + all-day chips.
    for (i, day) in days.iter().enumerate() {
        let x = area.x() + gutter + col_w * i as f32;
        text.draw_center(
            p,
            app.locale.weekday_short(day.date.weekday()),
            x + col_w / 2.0,
            area.y() + 18.0,
            12.0,
            t.text_muted,
        );
        let num_c = Point::new(x + col_w / 2.0, area.y() + 34.0);
        if day.is_today {
            p.circle(num_c, 11.5, BRAND);
            text.draw_center(
                p,
                &day.date.day.to_string(),
                num_c.x,
                num_c.y + 4.5,
                13.0,
                Color::WHITE,
            );
        } else {
            text.draw_center(
                p,
                &day.date.day.to_string(),
                num_c.x,
                num_c.y + 4.5,
                14.0,
                t.text,
            );
        }
        if day.date == app.focus && days.len() > 1 {
            p.border(
                Rect::new(
                    x + 1.0,
                    area.y() + 2.0,
                    col_w - 2.0,
                    header_h + allday_h - 2.0,
                ),
                7.0,
                1.6,
                BRAND.with_alpha(170),
            );
        }
        if !modal {
            app.hits.push_semantic(
                Rect::new(x, area.y(), col_w, header_h),
                format!("timeline-day:{}", day.date.iso()),
                HitMeta::button(date_label(
                    day.date,
                    app.today,
                    day.date == app.focus,
                    day.all_day.len() + day.blocks.len(),
                    app.locale,
                ))
                .role(ui::Role::ListItem)
                .group(if days.len() > 1 {
                    app.locale.week_days
                } else {
                    app.locale.view_label(ViewKind::Day)
                })
                .selected(day.date == app.focus)
                .disabled(blocked),
            );
        }
        for (j, occ) in day.all_day.iter().take(1).enumerate() {
            let cr = Rect::new(
                x + 4.0,
                area.y() + header_h + 4.0 + j as f32 * 21.0,
                col_w - 8.0,
                19.0,
            );
            chip(app, text, p, cr, occ, false);
            if !modal {
                let cal_name = app
                    .store
                    .calendar(&occ.calendar_id)
                    .map(|c| c.name.clone())
                    .unwrap_or_default();
                app.hits.push_semantic(
                    cr,
                    event_hit_id("event", occ, day.date),
                    HitMeta::button(occurrence_label(occ, &cal_name, app.locale))
                        .role(ui::Role::ListItem)
                        .group(app.locale.events_group)
                        .disabled(blocked),
                );
            }
        }
        if day.all_day.len() > 1 {
            text.draw_right(
                p,
                &format!("+{}", day.all_day.len() - 1),
                x + col_w - 6.0,
                area.y() + header_h + 18.0,
                11.0,
                t.text_muted,
            );
        }
    }
    text.draw_right(
        p,
        app.locale.all_day,
        area.x() + gutter - 8.0,
        area.y() + header_h + 18.0,
        11.0,
        t.text_faint,
    );

    // Hour grid.
    for h in DAY_START_HOUR..=DAY_END_HOUR {
        let y = y_for(h * 60);
        p.line(
            Point::new(area.x() + gutter, y),
            Point::new(area.right(), y),
            1.0,
            t.border.with_alpha(if t.is_glass() { 60 } else { 140 }),
        );
        if h < DAY_END_HOUR {
            let label = TimeOfDay::hm(h as u32, 0).pretty12();
            text.draw_right(
                p,
                &label,
                area.x() + gutter - 8.0,
                y + 13.0,
                11.0,
                t.text_faint,
            );
        }
    }
    for i in 0..=days.len() {
        let x = area.x() + gutter + col_w * i as f32;
        p.line(
            Point::new(x, grid_y),
            Point::new(x, area.bottom()),
            1.0,
            t.border.with_alpha(if t.is_glass() { 60 } else { 140 }),
        );
    }

    // Timed blocks.
    for (i, day) in days.iter().enumerate() {
        let x0 = area.x() + gutter + col_w * i as f32;
        for block in &day.blocks {
            if block.end_minute <= DAY_START_HOUR * 60 || block.start_minute >= DAY_END_HOUR * 60 {
                continue;
            }
            let bw = (col_w - 8.0) / block.columns as f32;
            let bx = x0 + 4.0 + bw * block.column as f32;
            let by = y_for(block.start_minute.max(DAY_START_HOUR * 60));
            let bh = (y_for(block.end_minute.min(DAY_END_HOUR * 60)) - by).max(18.0);
            let r = Rect::new(bx, by + 1.0, bw - 3.0, bh - 2.0);
            let color = app.calendar_color(&block.occurrence.calendar_id);
            p.rounded_rect(
                r,
                6.0,
                color.with_alpha(if t.is_glass() { 220 } else { 255 }),
            );
            if !modal {
                let cal_name = app
                    .store
                    .calendar(&block.occurrence.calendar_id)
                    .map(|c| c.name.clone())
                    .unwrap_or_default();
                app.hits.push_semantic(
                    r,
                    event_hit_id("event", &block.occurrence, day.date),
                    HitMeta::button(occurrence_label(&block.occurrence, &cal_name, app.locale))
                        .role(ui::Role::ListItem)
                        .group(app.locale.events_group)
                        .disabled(blocked),
                );
            }
            if bh < 26.0 {
                // Short block (e.g. 15-minute standup): one centred line.
                let title = text.fit(&block.occurrence.title, 11.0, r.width() - 10.0);
                text.draw(
                    p,
                    &title,
                    r.x() + 5.0,
                    r.center().y + 4.0,
                    11.0,
                    Color::WHITE,
                );
                continue;
            }
            let title = text.fit(&block.occurrence.title, 12.0, r.width() - 12.0);
            text.draw(p, &title, r.x() + 6.0, r.y() + 16.0, 12.0, Color::WHITE);
            if bh >= 38.0 {
                let when = if r.width() < 140.0 {
                    block.occurrence.start.time.pretty12()
                } else {
                    format!(
                        "{} – {}",
                        block.occurrence.start.time.pretty12(),
                        block.occurrence.end.time.pretty12()
                    )
                };
                text.draw(
                    p,
                    &text.fit(&when, 11.0, r.width() - 12.0),
                    r.x() + 6.0,
                    r.y() + 32.0,
                    11.0,
                    Color::WHITE.with_alpha(215),
                );
            }
            if bh >= 56.0 && !block.occurrence.location.is_empty() {
                text.draw(
                    p,
                    &text.fit(&block.occurrence.location, 11.0, r.width() - 12.0),
                    r.x() + 6.0,
                    r.y() + 48.0,
                    11.0,
                    Color::WHITE.with_alpha(190),
                );
            }
        }
    }

    // Leap-24 drag ghost: where the drop would land,
    // snapped, with the new time. Refused drags (recurring
    // / all-day) draw in muted outline and the status line
    // already names the refusal.
    if let Some(drag) = &app.drag {
        if drag.moved {
            if let Some(geom) = &app.timeline_geom {
                let plan = drag.plan();
                if let Some(x0) = geom.column_x(plan.start.date) {
                    let start_minute = plan.start.time.minutes_since_midnight();
                    let end_minute = if plan.end.date == plan.start.date {
                        plan.end.time.minutes_since_midnight()
                    } else {
                        DAY_END_HOUR * 60
                    };
                    let gy = geom.y_for(start_minute.max(DAY_START_HOUR * 60));
                    let gh = (geom.y_for(end_minute.min(DAY_END_HOUR * 60)) - gy).max(18.0);
                    let r = Rect::new(x0 + 4.0, gy + 1.0, col_w - 11.0, gh - 2.0);
                    let color = app.calendar_color(&drag.calendar_id);
                    if drag.refusal.is_some() {
                        p.rounded_rect(r, 6.0, t.control.with_alpha(200));
                        p.border(r, 6.0, 1.6, t.text_muted);
                    } else {
                        p.rounded_rect(r, 6.0, color.with_alpha(150));
                        p.border(r, 6.0, 2.0, BRAND);
                    }
                    let ink = if drag.refusal.is_some() {
                        t.text
                    } else {
                        Color::WHITE
                    };
                    text.draw(
                        p,
                        &text.fit(&drag.title, 12.0, r.width() - 12.0),
                        r.x() + 6.0,
                        r.y() + 16.0,
                        12.0,
                        ink,
                    );
                    if gh < 38.0 {
                        // Short ghost: drop time under the block
                        // so it is always readable.
                        let label = format!(
                            "{} – {}",
                            plan.start.time.pretty12(),
                            plan.end.time.pretty12()
                        );
                        let lw = text.width(&label, 11.0) + 12.0;
                        let chip = Rect::new(r.x(), r.bottom() + 3.0, lw, 18.0);
                        p.rounded_rect(chip, 5.0, BRAND);
                        text.draw(
                            p,
                            &label,
                            chip.x() + 6.0,
                            chip.y() + 13.0,
                            11.0,
                            Color::WHITE,
                        );
                    }
                    if gh >= 38.0 {
                        text.draw(
                            p,
                            &text.fit(
                                &format!(
                                    "{} – {}",
                                    plan.start.time.pretty12(),
                                    plan.end.time.pretty12()
                                ),
                                11.0,
                                r.width() - 12.0,
                            ),
                            r.x() + 6.0,
                            r.y() + 32.0,
                            11.0,
                            ink.with_alpha(220),
                        );
                    }
                }
            }
        }
    }
}

fn draw_week(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let wv = week_view(&app.store, app.focus, app.week_start(), app.today);
    draw_timeline(app, text, p, l, &wv.days);
}

fn draw_day(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let dv = day_view(&app.store, app.focus, app.today);
    // Day view: timeline on the left 62%, agenda-style list right.
    let mut l2 = layout(l.main.right() + 20.0, l.main.bottom() + 20.0);
    l2.main = Rect::new(
        l.main.x(),
        l.main.y(),
        l.main.width() * 0.62,
        l.main.height(),
    );
    draw_timeline(app, text, p, &l2, std::slice::from_ref(&dv));

    let t = app.theme;
    let side = Rect::new(
        l.main.x() + l.main.width() * 0.62 + 14.0,
        l.main.y() + 16.0,
        l.main.width() * 0.38 - 30.0,
        l.main.height() - 32.0,
    );
    text.draw(
        p,
        &app.locale.schedule_heading.to_uppercase(),
        side.x(),
        side.y() + 14.0,
        11.5,
        t.text_faint,
    );
    let mut y = side.y() + 30.0;
    let mut rows: Vec<&Occurrence> = dv.all_day.iter().collect();
    rows.extend(dv.blocks.iter().map(|b| &b.occurrence));
    if rows.is_empty() {
        if app.dialog.is_none() {
            app.hits.push_semantic(
                Rect::new(side.x(), y, side.width(), 52.0),
                "schedule:none",
                HitMeta::button(
                    app.locale
                        .fill(app.locale.schedule_none_template, &[&app.focus.pretty()]),
                )
                .role(ui::Role::Label)
                .disabled(true),
            );
        }
        text.draw(
            p,
            app.locale.nothing_scheduled,
            side.x(),
            y + 16.0,
            13.5,
            t.text_muted,
        );
        text.draw(
            p,
            &app.locale
                .fill(app.locale.use_new_event_template, &[app.locale.new_event]),
            side.x(),
            y + 38.0,
            12.5,
            t.text_faint,
        );
    }
    for occ in rows {
        if y + 52.0 > side.bottom() {
            break;
        }
        let color = app.calendar_color(&occ.calendar_id);
        p.rounded_rect(Rect::new(side.x(), y, 5.0, 44.0), 2.5, color);
        text.draw(
            p,
            &text.fit(&occ.title, 14.0, side.width() - 18.0),
            side.x() + 14.0,
            y + 16.0,
            14.0,
            t.text,
        );
        let when = if occ.all_day {
            app.locale.all_day.to_string()
        } else {
            format!(
                "{} – {}",
                occ.start.time.pretty12(),
                occ.end.time.pretty12()
            )
        };
        let detail = if occ.location.is_empty() {
            when
        } else {
            format!("{when}  ·  {}", occ.location)
        };
        text.draw(
            p,
            &text.fit(&detail, 12.0, side.width() - 18.0),
            side.x() + 14.0,
            y + 36.0,
            12.0,
            t.text_muted,
        );
        if app.dialog.is_none() {
            let cal_name = app
                .store
                .calendar(&occ.calendar_id)
                .map(|c| c.name.clone())
                .unwrap_or_default();
            app.hits.push_semantic(
                Rect::new(side.x(), y, side.width(), 52.0),
                event_hit_id("schedule-event", occ, occ.start.date),
                HitMeta::button(occurrence_label(occ, &cal_name, app.locale))
                    .role(ui::Role::ListItem)
                    .group(app.locale.schedule_events)
                    .disabled(app.is_syncing()),
            );
        }
        y += 56.0;
    }
}

fn draw_agenda(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = app.theme;
    let modal = app.dialog.is_some();
    let blocked = app.is_syncing();
    let main = l.main;
    let agenda = agenda_view(&app.store, app.focus, 30, app.today);
    let mut y = main.y() + 18.0;
    if agenda.is_empty() {
        if !modal {
            app.hits.push_semantic(
                Rect::new(main.x() + 24.0, y, main.width() - 48.0, 40.0),
                "agenda:none",
                HitMeta::button(app.locale.agenda_none_a11y)
                    .role(ui::Role::Label)
                    .disabled(true),
            );
        }
        text.draw(
            p,
            app.locale.nothing_next_30,
            main.x() + 24.0,
            y + 20.0,
            15.0,
            t.text_muted,
        );
        return;
    }
    for day in &agenda {
        if y + 40.0 > main.bottom() - 10.0 {
            break;
        }
        let label = if day.is_today {
            format!("{} · {}", app.locale.today, day.date.pretty())
        } else {
            format!(
                "{} · {} {} {}",
                app.locale.weekday_long(day.date.weekday()),
                day.date.day,
                app.locale.months_short[(day.date.month - 1) as usize],
                day.date.year
            )
        };
        if day.is_today {
            p.circle(Point::new(main.x() + 30.0, y + 8.0), 5.0, BRAND);
        }
        text.draw(
            p,
            &label,
            main.x() + 44.0,
            y + 14.0,
            14.5,
            if day.is_today { BRAND } else { t.text },
        );
        if !modal {
            app.hits.push_semantic(
                Rect::new(main.x() + 24.0, y, main.width() - 48.0, 24.0),
                format!("agenda-day:{}", day.date.iso()),
                HitMeta::button(date_label(
                    day.date,
                    app.today,
                    day.date == app.focus,
                    day.occurrences.len(),
                    app.locale,
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
        }
        y += 26.0;
        for occ in &day.occurrences {
            if y + 40.0 > main.bottom() - 8.0 {
                break;
            }
            let row = Rect::new(main.x() + 44.0, y, main.width() - 68.0, 38.0);
            suite::list_row(
                p,
                row,
                &app.a11y.palette(t.kind),
                row.contains(app.hover) && app.dialog.is_none(),
                false,
            );
            let color = app.calendar_color(&occ.calendar_id);
            p.rounded_rect(Rect::new(row.x(), row.y() + 5.0, 5.0, 28.0), 2.5, color);
            let when = if occ.all_day {
                app.locale.all_day.to_string()
            } else {
                format!(
                    "{} – {}",
                    occ.start.time.pretty12(),
                    occ.end.time.pretty12()
                )
            };
            text.draw(
                p,
                &when,
                row.x() + 16.0,
                row.center().y + 5.0,
                12.5,
                t.text_muted,
            );
            text.draw(
                p,
                &text.fit(&occ.title, 14.0, row.width() * 0.48),
                row.x() + 168.0,
                row.center().y + 5.0,
                14.0,
                t.text,
            );
            if !occ.location.is_empty() {
                text.draw_right(
                    p,
                    &text.fit(&occ.location, 12.5, row.width() * 0.3),
                    row.right() - 12.0,
                    row.center().y + 5.0,
                    12.5,
                    t.text_faint,
                );
            }
            if !modal {
                let cal_name = app
                    .store
                    .calendar(&occ.calendar_id)
                    .map(|c| c.name.clone())
                    .unwrap_or_default();
                app.hits.push_semantic(
                    row,
                    event_hit_id("agenda-event", occ, day.date),
                    HitMeta::button(occurrence_label(occ, &cal_name, app.locale))
                        .role(ui::Role::ListItem)
                        .group(app.locale.agenda_events)
                        .disabled(blocked),
                );
            }
            y += 42.0;
        }
        y += 12.0;
    }
}

fn draw_search_results(app: &mut App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = app.theme;
    let hits = app.search_hits();
    let r = search_results_rect(l, hits.len());
    // Opaque overlay card (never glass) for readability.
    p.shadow(
        r,
        12.0,
        Point::new(0.0, 8.0),
        20.0,
        Color::BLACK.with_alpha(110),
    );
    p.rounded_rect(r, 12.0, t.dialog_surface());
    p.border(r, 12.0, 1.0, t.border);
    app.hits.push_semantic(
        r,
        "search-results:bg",
        HitMeta::button(
            app.locale
                .fill(app.locale.search_results_for_template, &[&app.query]),
        )
        .role(ui::Role::List)
        .disabled(true),
    );
    if hits.is_empty() {
        text.draw(
            p,
            app.locale.no_matching_events,
            r.x() + 16.0,
            r.y() + 28.0,
            13.0,
            t.text_muted,
        );
        return;
    }
    for (i, (_, label, _)) in hits.iter().enumerate() {
        let row = Rect::new(
            r.x() + 6.0,
            r.y() + 6.0 + i as f32 * 34.0,
            r.width() - 12.0,
            32.0,
        );
        suite::list_row(
            p,
            row,
            &app.a11y.palette(t.kind),
            row.contains(app.hover),
            false,
        );
        text.draw(
            p,
            &text.fit(label, 13.0, row.width() - 20.0),
            row.x() + 10.0,
            row.center().y + 5.0,
            13.0,
            t.text,
        );
        app.hits.push_semantic(
            row,
            format!("search-result:{i}"),
            HitMeta::button(label.clone())
                .role(ui::Role::ListItem)
                .group(app.locale.search_results_group)
                .selected(i == 0)
                .disabled(app.is_syncing()),
        );
    }
}

// ---------- dialogs (opaque overlays, including in Glass) ----------
fn dialog_field_rects(r: Rect) -> Vec<Rect> {
    // 14 rows on the Event page (Reminders uses the first 7),
    // pitch fitted between the subtitle and the hint line.
    let top = r.y() + 78.0;
    let pitch = ((r.bottom() - 150.0) - top) / 14.0;
    (0..14)
        .map(|i| {
            Rect::new(
                r.x() + 24.0,
                top + i as f32 * pitch,
                r.width() - 48.0,
                pitch - 6.0,
            )
        })
        .collect()
}
fn dialog_button_rects(r: Rect) -> (Rect, Rect) {
    // (cancel/close, primary)
    let y = r.bottom() - 58.0;
    (
        Rect::new(r.right() - 24.0 - 116.0 - 10.0 - 104.0, y, 104.0, 38.0),
        Rect::new(r.right() - 24.0 - 116.0, y, 116.0, 38.0),
    )
}

// ---------- Leap-26 presence / tasks / journal ----------

/// Presence dialog form: OOO + focus entry fields; the
/// profile itself lives on the App and persists in meta.
struct PresenceForm {
    field: usize,
    ooo_start: String,
    ooo_end: String,
    ooo_message: String,
    ooo_delegate: String,
    /// 0 decline-new, 1 decline-all, 2 notify-only.
    ooo_policy: usize,
    focus_label: String,
    focus_start: String,
    focus_end: String,
    /// 0 Mon-Fri, 1 every day, 2 weekend.
    focus_days: usize,
    notice: String,
    /// Leap-27 publish-gates page instead of OOO/focus entry.
    publish_page: bool,
    audience: String,
    confirm_export: bool,
}

/// Tasks dialog form (VTODO list + add fields).
struct TasksForm {
    field: usize,
    title: String,
    due: String,
    /// 0 none, 1 high, 2 normal, 3 low.
    priority: usize,
    selected: usize,
    page: usize,
    confirm_delete: bool,
    notice: String,
}

/// Journal dialog form (VJOURNAL list + add fields).
struct JournalForm {
    field: usize,
    title: String,
    body: String,
    search: String,
    selected: usize,
    page: usize,
    confirm_delete: bool,
    notice: String,
}

fn parse_date_field(value: &str) -> Option<Date> {
    let parts: Vec<&str> = value.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    Date::new(
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    )
}

fn parse_time_field(value: &str) -> Option<u32> {
    let (h, m) = value.trim().split_once(':')?;
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

impl App {
    fn open_presence(&mut self) {
        self.dialog = Some(Dialog::Presence(Box::new(PresenceForm {
            field: 0,
            ooo_start: self.focus.iso(),
            ooo_end: self.focus.add_days(7).iso(),
            ooo_message: String::new(),
            ooo_delegate: String::new(),
            ooo_policy: 0,
            focus_label: "Focus".into(),
            focus_start: "09:00".into(),
            focus_end: "11:00".into(),
            focus_days: 0,
            notice: String::new(),
            publish_page: false,
            audience: self.presence_publish.audience.clone(),
            confirm_export: false,
        })));
    }

    fn presence_cycle_today(&mut self) {
        let current = self.presence.locations.location_on(self.focus);
        let next = match current {
            WorkingLocation::Office => WorkingLocation::Home,
            WorkingLocation::Home => WorkingLocation::Custom("Client site".into()),
            WorkingLocation::Custom(_) => WorkingLocation::Off,
            WorkingLocation::Off => WorkingLocation::Office,
        };
        if self
            .presence
            .locations
            .set_override(self.focus, next.clone())
        {
            self.status = format!("{}: {}", self.focus.pretty(), next.label());
            self.persist();
        }
    }

    fn presence_cycle_weekday(&mut self, index: usize) {
        if index >= 7 {
            return;
        }
        let next = match &self.presence.locations.weekly[index] {
            WorkingLocation::Office => WorkingLocation::Home,
            WorkingLocation::Home => WorkingLocation::Off,
            _ => WorkingLocation::Office,
        };
        self.presence.locations.weekly[index] = next;
        self.persist();
    }

    fn presence_add_ooo(&mut self) {
        let Some(Dialog::Presence(form)) = &self.dialog else {
            return;
        };
        let (start_s, end_s, message, delegate, policy_idx) = (
            form.ooo_start.clone(),
            form.ooo_end.clone(),
            form.ooo_message.clone(),
            form.ooo_delegate.clone(),
            form.ooo_policy,
        );
        let (Some(start), Some(end)) = (parse_date_field(&start_s), parse_date_field(&end_s))
        else {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = "Out-of-office dates must be YYYY-MM-DD.".into();
            }
            return;
        };
        let block = OutOfOffice {
            start: DateTime::midnight(start),
            end: DateTime::midnight(end.add_days(1)),
            message,
            delegate: if delegate.trim().is_empty() {
                None
            } else {
                Some(delegate.trim().to_string())
            },
            policy: match policy_idx {
                1 => OooDeclinePolicy::DeclineAll,
                2 => OooDeclinePolicy::NotifyOnly,
                _ => OooDeclinePolicy::DeclineNew,
            },
        };
        if let Err(e) = block.validate() {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = e;
            }
            return;
        }
        if self.presence.out_of_office.len() >= 128 {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = "Out-of-office list is full.".into();
            }
            return;
        }
        let conflicts = ooo_conflicts(&self.store, std::slice::from_ref(&block));
        self.presence.out_of_office.push(block);
        self.presence.out_of_office.sort_by_key(|b| b.start);
        self.persist();
        if let Some(Dialog::Presence(form)) = &mut self.dialog {
            form.notice = format!(
                "Out of office saved. {} existing meeting(s) overlap - nothing was declined or sent; review them yourself.",
                conflicts.len()
            );
        }
    }

    fn presence_remove_ooo(&mut self, index: usize) {
        if index < self.presence.out_of_office.len() {
            self.presence.out_of_office.remove(index);
            self.persist();
        }
    }

    fn presence_add_focus(&mut self) {
        let Some(Dialog::Presence(form)) = &self.dialog else {
            return;
        };
        let (label, start_s, end_s, days_idx) = (
            form.focus_label.clone(),
            form.focus_start.clone(),
            form.focus_end.clone(),
            form.focus_days,
        );
        let (Some(start), Some(end)) = (parse_time_field(&start_s), parse_time_field(&end_s))
        else {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = "Focus times must be HH:MM.".into();
            }
            return;
        };
        let window = FocusWindow {
            weekdays: match days_idx {
                1 => [true; 7],
                2 => [false, false, false, false, false, true, true],
                _ => [true, true, true, true, true, false, false],
            },
            start_minute: start,
            end_minute: end,
            label: if label.trim().is_empty() {
                "Focus".into()
            } else {
                label.trim().to_string()
            },
        };
        if let Err(e) = window.validate() {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = e;
            }
            return;
        }
        if self.presence.focus.len() >= 64 {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = "Focus window list is full.".into();
            }
            return;
        }
        self.presence.focus.push(window);
        self.persist();
        if let Some(Dialog::Presence(form)) = &mut self.dialog {
            form.notice = "Focus window saved.".into();
        }
    }

    fn presence_remove_focus(&mut self, index: usize) {
        if index < self.presence.focus.len() {
            self.presence.focus.remove(index);
            self.persist();
        }
    }

    fn presence_publish_sync_audience(&mut self) {
        if let Some(Dialog::Presence(form)) = &self.dialog {
            self.presence_publish.audience = form.audience.trim().to_string();
        }
    }

    fn presence_publish_toggle(&mut self, what: &str) {
        self.presence_publish_sync_audience();
        let policy = &mut self.presence_publish;
        match what {
            "enabled" => policy.enabled = !policy.enabled,
            "location" => policy.include_location = !policy.include_location,
            "focus" => policy.include_focus = !policy.include_focus,
            "ooo" => policy.include_ooo = !policy.include_ooo,
            _ => policy.include_freebusy = !policy.include_freebusy,
        }
        if let Some(Dialog::Presence(form)) = &mut self.dialog {
            form.confirm_export = false;
        }
        self.persist();
        self.editing = false;
    }

    fn presence_publish_plan(&mut self) -> PresencePublishPlan {
        self.presence_publish_sync_audience();
        let owner = self
            .meta
            .caldav
            .as_ref()
            .map(|c| c.username.clone())
            .unwrap_or_default();
        plan_presence_publish(
            &self.presence,
            &self.store,
            &self.presence_publish,
            self.focus,
            now_utc().epoch_seconds_as_utc(),
            &owner,
        )
    }

    fn presence_publish_preview(&mut self) {
        let plan = self.presence_publish_plan();
        let mut notice = plan.summary();
        for line in plan.preview_lines.iter().take(3) {
            notice.push_str(&format!(" | {line}"));
        }
        if let Some(Dialog::Presence(form)) = &mut self.dialog {
            form.notice = notice;
            form.confirm_export = false;
        }
        self.persist();
    }

    /// Export the gated presence payload to Downloads.
    /// First click previews + arms; second confirms. The
    /// file is the publish artifact - nothing is sent.
    fn presence_publish_export(&mut self) {
        let armed = matches!(
            &self.dialog,
            Some(Dialog::Presence(form)) if form.confirm_export
        );
        let plan = self.presence_publish_plan();
        if !armed {
            if let Some(Dialog::Presence(form)) = &mut self.dialog {
                form.notice = if plan.publishable() {
                    format!(
                        "{} Click Export again to write crabby-presence.ics to Downloads.",
                        plan.summary()
                    )
                } else {
                    plan.summary()
                };
                form.confirm_export = plan.publishable();
            }
            self.persist();
            return;
        }
        match export_presence_payload(&plan, true) {
            Ok(payload) => {
                let dir = std::env::var_os("HOME")
                    .map(|home| std::path::PathBuf::from(home).join("Downloads"))
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                let path = dir.join("crabby-presence.ics");
                let notice = match std::fs::create_dir_all(&dir)
                    .and_then(|_| std::fs::write(&path, &payload))
                {
                    Ok(()) => format!(
                        "Presence for {} written to {} (nothing sent; share the file yourself)",
                        plan.audience,
                        path.display()
                    ),
                    Err(e) => format!("Could not write presence file: {e}"),
                };
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.notice = notice;
                    form.confirm_export = false;
                }
            }
            Err(e) => {
                if let Some(Dialog::Presence(form)) = &mut self.dialog {
                    form.notice = e;
                    form.confirm_export = false;
                }
            }
        }
        self.persist();
    }

    fn open_tasks(&mut self) {
        self.dialog = Some(Dialog::Tasks(Box::new(TasksForm {
            field: 0,
            title: String::new(),
            due: self.focus.iso(),
            priority: 0,
            selected: 0,
            page: 0,
            confirm_delete: false,
            notice: String::new(),
        })));
    }

    fn sorted_task_uids(&self) -> Vec<String> {
        sorted_tasks(&self.tasks, now_utc())
            .iter()
            .map(|t| t.uid.clone())
            .collect()
    }

    fn tasks_add(&mut self) {
        let Some(Dialog::Tasks(form)) = &self.dialog else {
            return;
        };
        let (title, due_s, priority_idx) = (
            form.title.trim().to_string(),
            form.due.clone(),
            form.priority,
        );
        if title.is_empty() {
            if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                form.notice = "Give the task a title.".into();
            }
            return;
        }
        let due = if due_s.trim().is_empty() {
            None
        } else {
            match parse_date_field(&due_s) {
                Some(date) => Some(DateTime::midnight(date)),
                None => {
                    if let Some(Dialog::Tasks(form)) = &mut self.dialog {
                        form.notice = "Due date must be YYYY-MM-DD (or blank).".into();
                    }
                    return;
                }
            }
        };
        self.next_id += 1;
        let calendar_id = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let mut task = Task::new(
            format!("task-{}@crabby-calendar", self.next_id),
            calendar_id,
            title.clone(),
        );
        task.due = due;
        task.due_all_day = due.is_some();
        task.priority = match priority_idx {
            1 => 1,
            2 => 5,
            3 => 9,
            _ => 0,
        };
        self.tasks.push(task);
        self.persist();
        self.status = format!("Task \"{title}\" added");
        if let Some(Dialog::Tasks(form)) = &mut self.dialog {
            form.title.clear();
            form.notice = self.status.clone();
            form.confirm_delete = false;
        }
    }

    fn tasks_toggle(&mut self) {
        let Some(Dialog::Tasks(form)) = &self.dialog else {
            return;
        };
        let uids = self.sorted_task_uids();
        let Some(uid) = uids.get(form.selected).cloned() else {
            return;
        };
        if let Some(task) = self.tasks.iter_mut().find(|t| t.uid == uid) {
            if task.status == TaskStatus::Completed {
                task.reopen();
                self.status = format!("Task \"{}\" reopened", task.summary);
            } else if task.recurrence.is_some() {
                // Completing a recurring instance advances it.
                if let Some(next) = task.complete_recurring(now_utc()) {
                    *task = next;
                    self.status =
                        format!("Task \"{}\" advanced to its next occurrence", task.summary);
                } else {
                    task.complete(now_utc());
                    self.status = format!("Task \"{}\" completed", task.summary);
                }
            } else {
                task.complete(now_utc());
                self.status = format!("Task \"{}\" completed", task.summary);
            }
        }
        self.persist();
        if let Some(Dialog::Tasks(form)) = &mut self.dialog {
            form.notice = self.status.clone();
            form.confirm_delete = false;
        }
    }

    fn tasks_delete(&mut self) {
        let Some(Dialog::Tasks(form)) = &mut self.dialog else {
            return;
        };
        if !form.confirm_delete {
            form.confirm_delete = true;
            form.notice = "Delete the selected task? Click Delete again to confirm.".into();
            return;
        }
        let selected = form.selected;
        let uids = self.sorted_task_uids();
        let Some(uid) = uids.get(selected).cloned() else {
            return;
        };
        self.tasks.retain(|t| t.uid != uid);
        self.persist();
        self.status = "Task deleted".into();
        if let Some(Dialog::Tasks(form)) = &mut self.dialog {
            form.confirm_delete = false;
            form.selected = 0;
            form.page = 0;
            form.notice = self.status.clone();
        }
    }

    fn open_journal(&mut self) {
        self.dialog = Some(Dialog::Journal(Box::new(JournalForm {
            field: 0,
            title: String::new(),
            body: String::new(),
            search: String::new(),
            selected: 0,
            page: 0,
            confirm_delete: false,
            notice: String::new(),
        })));
    }

    fn visible_journal_uids(&self) -> Vec<String> {
        let query = if let Some(Dialog::Journal(form)) = &self.dialog {
            form.search.clone()
        } else {
            String::new()
        };
        if query.trim().is_empty() {
            sorted_journal(&self.journal, false)
                .iter()
                .map(|e| e.uid.clone())
                .collect()
        } else {
            search_journal(&self.journal, &query)
                .iter()
                .map(|e| e.uid.clone())
                .collect()
        }
    }

    fn journal_add(&mut self) {
        let Some(Dialog::Journal(form)) = &self.dialog else {
            return;
        };
        let (title, body) = (form.title.trim().to_string(), form.body.clone());
        if title.is_empty() {
            if let Some(Dialog::Journal(form)) = &mut self.dialog {
                form.notice = "Give the journal entry a title.".into();
            }
            return;
        }
        self.next_id += 1;
        let calendar_id = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_default();
        let mut entry = JournalEntry::new(
            format!("journal-{}@crabby-calendar", self.next_id),
            calendar_id,
            title.clone(),
            now_utc(),
        );
        entry.created = Some(now_utc());
        if !body.trim().is_empty() {
            entry.add_description(&body);
        }
        self.journal.push(entry);
        self.persist();
        self.status = format!("Journal entry \"{title}\" added as a draft");
        if let Some(Dialog::Journal(form)) = &mut self.dialog {
            form.title.clear();
            form.body.clear();
            form.notice = self.status.clone();
            form.confirm_delete = false;
        }
    }

    fn journal_publish(&mut self) {
        let Some(Dialog::Journal(form)) = &self.dialog else {
            return;
        };
        let uids = self.visible_journal_uids();
        let Some(uid) = uids.get(form.selected).cloned() else {
            return;
        };
        if let Some(entry) = self.journal.iter_mut().find(|e| e.uid == uid) {
            entry.publish(now_utc());
            self.status = format!("Journal entry \"{}\" published (final)", entry.summary);
        }
        self.persist();
        if let Some(Dialog::Journal(form)) = &mut self.dialog {
            form.notice = self.status.clone();
        }
    }

    fn journal_delete(&mut self) {
        let Some(Dialog::Journal(form)) = &mut self.dialog else {
            return;
        };
        if !form.confirm_delete {
            form.confirm_delete = true;
            form.notice =
                "Delete the selected journal entry? Click Delete again to confirm.".into();
            return;
        }
        let selected = form.selected;
        let uids = self.visible_journal_uids();
        let Some(uid) = uids.get(selected).cloned() else {
            return;
        };
        self.journal.retain(|e| e.uid != uid);
        self.persist();
        self.status = "Journal entry deleted".into();
        if let Some(Dialog::Journal(form)) = &mut self.dialog {
            form.confirm_delete = false;
            form.selected = 0;
            form.page = 0;
            form.notice = self.status.clone();
        }
    }

    /// Screenshot seeds (Leap-26): presence profile, tasks
    /// and journal entries in memory only.
    fn seed_demo_presence(&mut self) {
        self.presence.locations.weekly = [
            WorkingLocation::Office,
            WorkingLocation::Home,
            WorkingLocation::Office,
            WorkingLocation::Home,
            WorkingLocation::Office,
            WorkingLocation::Off,
            WorkingLocation::Off,
        ];
        self.presence.focus.push(FocusWindow {
            weekdays: [true, true, true, true, true, false, false],
            start_minute: 9 * 60,
            end_minute: 11 * 60,
            label: "Deep work".into(),
        });
        self.presence.out_of_office.push(OutOfOffice {
            start: DateTime::midnight(self.focus.add_days(14)),
            end: DateTime::midnight(self.focus.add_days(21)),
            message: "On leave; back the following Monday.".into(),
            delegate: Some("maya@example.com".into()),
            policy: OooDeclinePolicy::DeclineNew,
        });
        self.open_presence();
        self.status = "Screenshot demo: presence, nothing sent anywhere".into();
    }

    fn seed_demo_tasks(&mut self) {
        let calendar_id = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_default();
        for (uid, title, due_offset, priority, done) in [
            ("demo-task-1", "Review suite screenshots", 0, 1, false),
            ("demo-task-2", "Book dentist", 2, 5, false),
            ("demo-task-3", "Water the plants", -1, 9, false),
            ("demo-task-4", "Ship calendar build", -2, 5, true),
            ("demo-task-5", "Prepare release notes", 4, 5, false),
            ("demo-task-6", "Call the venue", 6, 9, false),
            ("demo-task-7", "Archive old exports", 9, 0, false),
        ] {
            let mut task = Task::new(uid, &calendar_id, title);
            task.due = Some(DateTime::midnight(self.focus.add_days(due_offset)));
            task.due_all_day = true;
            task.priority = priority;
            if done {
                task.complete(now_utc());
            }
            self.tasks.push(task);
        }
        let mut entry = JournalEntry::new(
            "demo-journal-1",
            &calendar_id,
            "Design review notes",
            now_utc(),
        );
        entry.add_description("Agreed the three-pane layout; glass stays on chrome only.");
        entry.publish(now_utc());
        self.journal.push(entry);
        self.open_tasks();
        self.status = "Screenshot demo: tasks and journal, nothing sent anywhere".into();
    }
}

fn draw_dialog(app: &mut App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = app.theme;
    // Scrim + opaque card. Glass applies to chrome only; dialog
    // content never lets the calendar bleed through.
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(120));
    let r = dialog_rect(w, h, app);
    p.shadow(
        r,
        16.0,
        Point::new(0.0, 14.0),
        30.0,
        Color::BLACK.with_alpha(140),
    );
    p.rounded_rect(r, 16.0, t.dialog_surface());
    p.border(r, 16.0, 1.0, t.border);
    let (cancel, primary) = dialog_button_rects(r);
    let blocked = app.is_syncing();
    // Modal backdrop: blocks pointer fall-through and names
    // the dialog in the tree; disabled, so never a Tab stop.
    app.hits.push_semantic(
        Rect::new(0.0, 0.0, w, h),
        "dialog:bg",
        HitMeta::button(match &app.dialog {
            Some(Dialog::New(form)) if form.editing_id.is_some() => app.locale.edit_event_dialog,
            Some(Dialog::New(_)) => app.locale.new_event_dialog,
            Some(Dialog::Detail { .. }) => app.locale.event_details_dialog,
            Some(Dialog::CalDav(_)) => app.locale.caldav_sync_dialog,
            Some(Dialog::Scheduling(_)) => "Scheduling assistant dialog",
            Some(Dialog::Calendar(_)) => app.locale.calendar_dialog,
            Some(Dialog::Sharing(_)) => app.locale.sharing_dialog,
            Some(Dialog::Presence(_)) => app.locale.presence_title,
            Some(Dialog::Tasks(_)) => app.locale.tasks_title,
            Some(Dialog::Journal(_)) => app.locale.journal_title,
            Some(Dialog::Subscriptions(_)) => app.locale.subscriptions_title,
            Some(Dialog::ImportPreview(_)) => app.locale.import_title,
            None => app.locale.dialog_word,
        })
        .role(ui::Role::Dialog)
        .disabled(true),
    );

    let conflict_assessment = match &app.dialog {
        Some(Dialog::New(form)) if form.page == 0 => Some(app.form_conflicts(form)),
        _ => None,
    };
    match &app.dialog {
        Some(Dialog::New(form)) => {
            text.draw(
                p,
                if form.editing_id.is_some() {
                    app.locale.edit_event
                } else {
                    app.locale.new_event
                },
                r.x() + 24.0,
                r.y() + 40.0,
                20.0,
                t.text,
            );
            // Page tabs: Event | Reminders.
            let tab_y = r.y() + 18.0;
            for (i, (id, label)) in [
                ("form:page-event", app.locale.event_tab),
                ("form:page-reminders", app.locale.reminders),
            ]
            .iter()
            .enumerate()
            {
                let tr = Rect::new(
                    r.right() - 24.0 - 208.0 + i as f32 * 104.0,
                    tab_y,
                    100.0,
                    32.0,
                );
                let selected = form.page == i;
                p.rounded_rect(tr, 8.0, if selected { BRAND } else { t.dialog_card() });
                p.border(tr, 8.0, 1.0, if selected { BRAND } else { t.border });
                text.draw_center(
                    p,
                    label,
                    tr.center().x,
                    tr.center().y + 5.0,
                    13.0,
                    if selected { Color::WHITE } else { t.text_muted },
                );
                app.hits.push_semantic(
                    tr,
                    *id,
                    HitMeta::button(app.locale.fill(app.locale.page_template, &[label]))
                        .role(ui::Role::RadioButton)
                        .group(app.locale.event_dialog_pages)
                        .checked(selected)
                        .selected(selected)
                        .disabled(blocked),
                );
            }
            text.draw(
                p,
                if form.page == 1 {
                    app.locale.reminders_page_hint
                } else if form.editing_id.is_some() {
                    app.locale.editing_series_hint
                } else {
                    app.locale.click_row_hint
                },
                r.x() + 24.0,
                r.y() + 62.0,
                12.5,
                t.text_muted,
            );
            let fields = dialog_field_rects(r);
            let cal_name = app
                .store
                .calendars
                .get(form.calendar_idx % app.store.calendars.len().max(1))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| app.locale.none_paren.into());
            // (label, value, hit id, is_text)
            let rows: Vec<(String, String, &'static str, bool)> = if form.page == 0 {
                vec![
                    (
                        app.locale.title_label.into(),
                        if form.title.is_empty() {
                            app.locale.untitled_event.into()
                        } else {
                            form.title.clone()
                        },
                        "form:title",
                        true,
                    ),
                    (
                        app.locale.location_label.into(),
                        if form.location.is_empty() {
                            app.locale.add_location.into()
                        } else {
                            form.location.clone()
                        },
                        "form:location",
                        true,
                    ),
                    (
                        app.locale.notes_label.into(),
                        if form.description.is_empty() {
                            app.locale.add_notes.into()
                        } else {
                            form.description.clone()
                        },
                        "form:description",
                        true,
                    ),
                    (
                        app.locale.attendees_label.into(),
                        if form.attendees.is_empty() {
                            app.locale.add_attendees_hint.into()
                        } else {
                            form.attendees.clone()
                        },
                        "form:attendees",
                        true,
                    ),
                    (
                        app.locale.date_label.into(),
                        form.date.pretty(),
                        "form:date-next",
                        false,
                    ),
                    (
                        app.locale.starts_label.into(),
                        if form.all_day {
                            app.locale.all_day.into()
                        } else {
                            TimeOfDay::hm(form.start_hour, form.start_minute).pretty12()
                        },
                        "form:start",
                        false,
                    ),
                    (
                        app.locale.duration_label.into(),
                        if form.all_day {
                            let days = (form.duration_minutes / 1440).max(1);
                            format!(
                                "{days} {}",
                                if days == 1 {
                                    app.locale.unit_day
                                } else {
                                    app.locale.unit_days
                                }
                            )
                        } else {
                            match form.duration_minutes {
                                30 => format!("30 {}", app.locale.unit_minutes),
                                60 => format!("1 {}", app.locale.unit_hour),
                                120 => format!("2 {}", app.locale.unit_hours),
                                240 => format!("4 {}", app.locale.unit_hours),
                                m => format!("{m} {}", app.locale.unit_minutes),
                            }
                        },
                        "form:duration",
                        false,
                    ),
                    (
                        app.locale.all_day.into(),
                        if form.all_day {
                            app.locale.on_word.into()
                        } else {
                            app.locale.off_word.into()
                        },
                        "form:all-day",
                        false,
                    ),
                    (
                        app.locale.calendar_label.into(),
                        cal_name,
                        "form:calendar",
                        false,
                    ),
                    (
                        app.locale.timezone_label.into(),
                        zone_label_at(
                            &form.event_timezone.id,
                            DateTime::at(form.date, form.start_hour, form.start_minute),
                        ),
                        "form:timezone",
                        false,
                    ),
                    (
                        app.locale.repeats_label.into(),
                        recurrence_choice_label(form, app.locale),
                        "form:recurrence",
                        false,
                    ),
                    (
                        app.locale.every_label.into(),
                        match form.recurrence_choice {
                            RecurrenceChoice::None | RecurrenceChoice::Custom => "—".into(),
                            _ => format!(
                                "{} {}",
                                form.recurrence_interval,
                                match (form.recurrence_choice, form.recurrence_interval == 1) {
                                    (RecurrenceChoice::Daily, true) => app.locale.unit_day,
                                    (RecurrenceChoice::Daily, false) => app.locale.unit_days,
                                    (RecurrenceChoice::Weekly, true) => app.locale.unit_week,
                                    (RecurrenceChoice::Weekly, false) => app.locale.unit_weeks,
                                    (RecurrenceChoice::Monthly, true) => app.locale.unit_month,
                                    (RecurrenceChoice::Monthly, false) => app.locale.unit_months,
                                    (_, true) => app.locale.unit_year,
                                    (_, false) => app.locale.unit_years,
                                }
                            ),
                        },
                        "form:recurrence-interval",
                        false,
                    ),
                    (
                        app.locale.ends_label.into(),
                        match form.recurrence_choice {
                            RecurrenceChoice::None | RecurrenceChoice::Custom => "—".into(),
                            _ => match form.recurrence_count {
                                None => app.locale.never_word.into(),
                                Some(n) => app
                                    .locale
                                    .fill(app.locale.after_times_template, &[&n.to_string()]),
                            },
                        },
                        "form:recurrence-end",
                        false,
                    ),
                    (
                        app.locale.status_label.into(),
                        match (form.status, form.busy) {
                            (EventStatus::Tentative, _) => app.locale.tentative.into(),
                            (EventStatus::Cancelled, _) => app.locale.cancelled_word.into(),
                            (_, false) => app.locale.free_word.into(),
                            _ => app.locale.busy_word.into(),
                        },
                        "form:status",
                        false,
                    ),
                ]
            } else {
                vec![
                    (
                        app.locale.reminder.into(),
                        form.reminder_minutes
                            .map(|m| Reminder::display(m).label())
                            .unwrap_or_else(|| app.locale.none_word.into()),
                        "form:reminder",
                        false,
                    ),
                    (
                        app.locale.repeat_label.into(),
                        if form.repeat_count.trim().is_empty() {
                            app.locale.off_word.into()
                        } else {
                            match form.repeat_count.trim().parse::<u32>() {
                                Ok(1) => app.locale.more_time_one.into(),
                                Ok(n) => app
                                    .locale
                                    .fill(app.locale.more_times_template, &[&n.to_string()]),
                                Err(_) => form.repeat_count.clone(),
                            }
                        },
                        "form:repeat-count",
                        true,
                    ),
                    (
                        app.locale.repeat_every_label.into(),
                        {
                            let amount = form.repeat_interval_amount.trim();
                            if amount.is_empty() {
                                format!("— {}", form.repeat_interval_unit.label(app.locale, 2))
                            } else {
                                let n: i64 = amount.parse().unwrap_or(2);
                                format!(
                                    "{amount} {}",
                                    form.repeat_interval_unit.label(app.locale, n)
                                )
                            }
                        },
                        "form:repeat-interval",
                        true,
                    ),
                    (
                        app.locale.at_absolute_label.into(),
                        if form.abs_at.trim().is_empty() {
                            app.locale.none_type_hint.into()
                        } else {
                            format!(
                                "{} {}",
                                form.abs_at.trim(),
                                absolute_zone_suffix(&form.abs_timezone)
                            )
                        },
                        "form:absolute",
                        true,
                    ),
                    (
                        app.locale.at_repeat_label.into(),
                        if form.abs_repeat_count.trim().is_empty() {
                            app.locale.off_word.into()
                        } else {
                            match form.abs_repeat_count.trim().parse::<u32>() {
                                Ok(1) => app.locale.more_time_one.into(),
                                Ok(n) => app
                                    .locale
                                    .fill(app.locale.more_times_template, &[&n.to_string()]),
                                Err(_) => form.abs_repeat_count.clone(),
                            }
                        },
                        "form:abs-repeat-count",
                        true,
                    ),
                    (
                        app.locale.at_repeat_every_label.into(),
                        {
                            let amount = form.abs_repeat_interval_amount.trim();
                            if amount.is_empty() {
                                format!("— {}", form.abs_repeat_interval_unit.label(app.locale, 2))
                            } else {
                                let n: i64 = amount.parse().unwrap_or(2);
                                format!(
                                    "{amount} {}",
                                    form.abs_repeat_interval_unit.label(app.locale, n)
                                )
                            }
                        },
                        "form:abs-repeat-interval",
                        true,
                    ),
                    (
                        app.locale.convert_label.into(),
                        match (
                            form.reminder_minutes.is_some(),
                            !form.abs_at.trim().is_empty(),
                        ) {
                            (true, true) => app.locale.clear_one_reminder_first.into(),
                            (true, false) => app.locale.relative_to_absolute.into(),
                            (false, true) => app.locale.absolute_to_relative.into(),
                            (false, false) => app.locale.set_reminder_first.into(),
                        },
                        "form:convert",
                        false,
                    ),
                ]
            };
            // Focused text row on the visible page.
            let focused_id = match form.field {
                0 => "form:title",
                1 => "form:repeat-count",
                2 => "form:repeat-interval",
                3 => "form:absolute",
                4 => "form:abs-repeat-count",
                5 => "form:abs-repeat-interval",
                6 => "form:location",
                7 => "form:description",
                _ => "form:attendees",
            };
            for (i, (label, value, id, is_text)) in rows.iter().enumerate() {
                let fr = fields[i];
                let focused = *id == focused_id;
                p.rounded_rect(fr, 9.0, t.dialog_card());
                p.border(
                    fr,
                    9.0,
                    if focused { 1.6 } else { 1.0 },
                    if focused { BRAND } else { t.border },
                );
                text.draw(
                    p,
                    label,
                    fr.x() + 14.0,
                    fr.center().y + 5.0,
                    12.5,
                    t.text_muted,
                );
                let vx = fr.x() + 118.0;
                let placeholder = (form.page == 0
                    && ((i == 0 && form.title.is_empty())
                        || (i == 1 && form.location.is_empty())
                        || (i == 2 && form.description.is_empty())
                        || (i == 3 && form.attendees.is_empty())))
                    || (form.page == 1
                        && ((i == 1 && form.repeat_count.trim().is_empty())
                            || (i == 3 && form.abs_at.trim().is_empty())
                            || (i == 4 && form.abs_repeat_count.trim().is_empty())));
                text.draw(
                    p,
                    &text.fit(value, 14.0, fr.right() - vx - 34.0),
                    vx,
                    fr.center().y + 5.0,
                    14.0,
                    if placeholder { t.text_faint } else { t.text },
                );
                if !is_text {
                    chevron(p, fr.right() - 18.0, fr.center().y, 1.0, t.text_faint);
                }
                let row_label = format!("{label}: {value}");
                let meta = if *is_text {
                    HitMeta::button(row_label)
                        .role(ui::Role::TextField)
                        .group(app.locale.event_fields)
                        .disabled(blocked)
                } else {
                    HitMeta::button(
                        app.locale
                            .fill(app.locale.activate_to_change_template, &[&row_label]),
                    )
                    .group(app.locale.event_fields)
                    .disabled(blocked)
                };
                app.hits.push_semantic(fr, *id, meta);
                // Stepper sub-hits: date prev, repeat count -/+,
                // repeat interval unit.
                if *id == "form:date-next" {
                    app.hits.push_semantic(
                        Rect::new(fr.right() - 54.0, fr.y(), 24.0, fr.height()),
                        "form:date-prev",
                        HitMeta::button(
                            app.locale
                                .fill(app.locale.previous_day_template, &[label, value]),
                        )
                        .group(app.locale.event_fields)
                        .disabled(blocked),
                    );
                }
                if *id == "form:repeat-count" || *id == "form:abs-repeat-count" {
                    let (dec, inc) = if *id == "form:repeat-count" {
                        ("form:repeat-dec", "form:repeat-inc")
                    } else {
                        ("form:abs-repeat-dec", "form:abs-repeat-inc")
                    };
                    app.hits.push_semantic(
                        Rect::new(fr.right() - 54.0, fr.y(), 24.0, fr.height()),
                        dec,
                        HitMeta::button(
                            app.locale
                                .fill(app.locale.decrease_template, &[label, value]),
                        )
                        .group(app.locale.event_fields)
                        .disabled(blocked),
                    );
                    app.hits.push_semantic(
                        Rect::new(fr.right() - 30.0, fr.y(), 30.0, fr.height()),
                        inc,
                        HitMeta::button(
                            app.locale
                                .fill(app.locale.increase_template, &[label, value]),
                        )
                        .group(app.locale.event_fields)
                        .disabled(blocked),
                    );
                    chevron(p, fr.right() - 42.0, fr.center().y, -1.0, t.text_faint);
                    chevron(p, fr.right() - 18.0, fr.center().y, 1.0, t.text_faint);
                }
                if *id == "form:repeat-interval" || *id == "form:abs-repeat-interval" {
                    let unit = if *id == "form:repeat-interval" {
                        "form:repeat-unit"
                    } else {
                        "form:abs-repeat-unit"
                    };
                    app.hits.push_semantic(
                        Rect::new(fr.right() - 30.0, fr.y(), 30.0, fr.height()),
                        unit,
                        HitMeta::button(
                            app.locale
                                .fill(app.locale.change_unit_template, &[label, value]),
                        )
                        .group(app.locale.event_fields)
                        .disabled(blocked),
                    );
                    chevron(p, fr.right() - 18.0, fr.center().y, 1.0, t.text_faint);
                }
            }
            app.hits.push_semantic(
                cancel,
                "form:cancel",
                HitMeta::button(app.locale.cancel)
                    .group(app.locale.event_actions)
                    .access_key('c')
                    .disabled(blocked),
            );
            app.hits.push_semantic(
                primary,
                "form:save",
                HitMeta::button(if form.editing_id.is_some() {
                    app.locale.save_changes
                } else {
                    app.locale.save_event
                })
                .group(app.locale.event_actions)
                .access_key('s')
                .shortcut("Enter")
                .disabled(blocked),
            );
            let (hint, hint_is_error) = if form.page == 1 {
                repeat_hint(form)
            } else {
                (
                    match form.recurrence_choice {
                        RecurrenceChoice::Custom => app.locale.custom_recurrence_hint.into(),
                        RecurrenceChoice::None => app.locale.one_time_hint.into(),
                        _ => app.locale.fill(
                            app.locale.repeats_hint_template,
                            &[&form_recurrence(form)
                                .map(|r| r.describe())
                                .unwrap_or_default()],
                        ),
                    },
                    false,
                )
            };
            if let Some(assessment) = &conflict_assessment {
                draw_conflict_panel(
                    &mut app.hits,
                    app.theme,
                    app.locale,
                    app.hover,
                    text,
                    p,
                    r,
                    assessment,
                    blocked,
                );
            }
            // Hint only on page 1: on page 0 the conflict
            // panel occupies the strip above the buttons.
            if form.page == 1 {
                text.draw(
                    p,
                    &text.fit(&hint, 12.5, r.width() - 48.0),
                    r.x() + 24.0,
                    r.bottom() - 76.0,
                    12.5,
                    if hint_is_error {
                        t.danger
                    } else {
                        t.text_muted
                    },
                );
            }
            if form.page == 0 {
                let find = Rect::new(r.x() + 24.0, cancel.y(), 150.0, 38.0);
                app.hits.push_semantic(
                    find,
                    "form:find-time",
                    HitMeta::button(
                        "Find a time: scheduling assistant over local calendars and holds",
                    )
                    .group(app.locale.event_actions)
                    .disabled(blocked),
                );
                button(app, text, p, find, "Find a time", false);
            }
            button(app, text, p, cancel, app.locale.cancel, false);
            button(
                app,
                text,
                p,
                primary,
                if form.editing_id.is_some() {
                    app.locale.save_changes
                } else {
                    app.locale.save_event
                },
                true,
            );
        }
        Some(Dialog::Detail {
            event_id,
            occurrence_start,
        }) => {
            let Some(event) = app.store.event(event_id) else {
                text.draw(
                    p,
                    app.locale.event_no_longer_exists,
                    r.x() + 24.0,
                    r.y() + 48.0,
                    16.0,
                    t.text,
                );
                app.hits.push_semantic(
                    primary,
                    "detail:close",
                    HitMeta::button(app.locale.close)
                        .group(app.locale.event_actions)
                        .access_key('c')
                        .disabled(blocked),
                );
                button(app, text, p, primary, app.locale.close, true);
                return;
            };
            let color = app.calendar_color(&event.calendar_id);
            p.rounded_rect(Rect::new(r.x() + 24.0, r.y() + 26.0, 6.0, 34.0), 3.0, color);
            text.draw(
                p,
                &text.fit(&event.title, 20.0, r.width() - 72.0),
                r.x() + 44.0,
                r.y() + 50.0,
                20.0,
                t.text,
            );
            let cal_name = app
                .store
                .calendar(&event.calendar_id)
                .map(|c| c.name.clone())
                .unwrap_or_default();
            let end = occurrence_start.add_seconds(event.duration_seconds());
            let when = if event.all_day {
                format!(
                    "{} · {}",
                    occurrence_start.date.pretty(),
                    app.locale.all_day
                )
            } else {
                format!(
                    "{} · {} – {}",
                    occurrence_start.date.pretty(),
                    occurrence_start.time.pretty12(),
                    end.time.pretty12()
                )
            };
            let mut rows: Vec<(String, String)> = vec![
                (app.locale.when_label.into(), when),
                (app.locale.calendar_label.into(), cal_name),
                (app.locale.timezone_label.into(), event.timezone.label()),
            ];
            if !event.location.is_empty() {
                rows.push((app.locale.location_label.into(), event.location.clone()));
            }
            if let Some(rule) = &event.recurrence {
                rows.push((app.locale.repeats_label.into(), rule.describe()));
            }
            if !event.reminders.is_empty() {
                rows.push((
                    app.locale.reminders.into(),
                    event
                        .reminders
                        .iter()
                        .map(|r| r.label())
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
            if !event.attendees.is_empty() {
                rows.push((
                    app.locale.attendees_label.into(),
                    event.attendees.join(", "),
                ));
            }
            if !event.organizer.is_empty() {
                rows.push((app.locale.organizer_label.into(), event.organizer.clone()));
            }
            if !event.categories.is_empty() {
                rows.push((
                    app.locale.categories_label.into(),
                    event.categories.join(", "),
                ));
            }
            if !event.url.is_empty() {
                rows.push(("URL".into(), event.url.clone()));
            }
            rows.push((
                app.locale.status_label.into(),
                match (event.status, event.busy) {
                    (EventStatus::Tentative, _) => app.locale.tentative.into(),
                    (EventStatus::Cancelled, _) => app.locale.cancelled_word.into(),
                    (_, false) => app.locale.free_word.into(),
                    _ => app.locale.busy_word.into(),
                },
            ));
            if let Some(rid) = event.recurrence_id {
                rows.push((
                    app.locale.override_of_label.into(),
                    app.locale
                        .fill(app.locale.occurrence_template, &[&rid.date.pretty()]),
                ));
            }
            if !event.description.is_empty() {
                rows.push((app.locale.notes_label.into(), event.description.clone()));
            }
            let mut y = r.y() + 92.0;
            for (label, value) in &rows {
                if y + 22.0 > cancel.y() - 56.0 {
                    break;
                }
                text.draw(p, label, r.x() + 24.0, y, 12.5, t.text_muted);
                text.draw(
                    p,
                    &text.fit(value, 13.5, r.width() - 140.0),
                    r.x() + 116.0,
                    y,
                    13.5,
                    t.text,
                );
                y += 30.0;
            }
            let _ = (cancel, primary);
            app.hits.push_semantic(
                Rect::new(r.x() + 24.0, r.y() + 20.0, r.width() - 48.0, 150.0),
                "detail:summary",
                HitMeta::button(format!(
                    "{}. {}",
                    event.title,
                    rows.iter()
                        .map(|(label, value)| format!("{label}: {value}"))
                        .collect::<Vec<_>>()
                        .join(". ")
                ))
                .role(ui::Role::Label)
                .disabled(true),
            );
            for (rect, action, label) in detail_button_rects(
                r,
                event.recurrence.is_some(),
                !event.exdates.is_empty(),
                !event.attendees.is_empty(),
                app.locale,
            ) {
                let mut meta = HitMeta::button(label.clone())
                    .group(app.locale.event_actions)
                    .disabled(blocked);
                if action == "edit" {
                    meta = meta.access_key('e');
                } else if action == "close" {
                    meta = meta.access_key('c').shortcut("Escape");
                }
                app.hits
                    .push_semantic(rect, format!("detail:{action}"), meta);
                button(
                    app,
                    text,
                    p,
                    rect,
                    &label,
                    action == "close" || action == "edit",
                );
            }
        }
        Some(Dialog::Calendar(form)) => {
            text.draw(
                p,
                if form.editing_idx.is_some() {
                    app.locale.edit_calendar
                } else {
                    app.locale.new_calendar
                },
                r.x() + 24.0,
                r.y() + 40.0,
                20.0,
                t.text,
            );
            text.draw(
                p,
                app.locale.calendar_dialog_hint,
                r.x() + 24.0,
                r.y() + 62.0,
                12.5,
                t.text_muted,
            );
            let rows: Vec<(String, String, &'static str, bool)> = vec![
                (
                    app.locale.name_label.into(),
                    if form.name.is_empty() {
                        app.locale.calendar_name_placeholder.into()
                    } else {
                        form.name.clone()
                    },
                    "calform:name",
                    true,
                ),
                (
                    app.locale.colour_label.into(),
                    form.color_hex.clone(),
                    "calform:color",
                    false,
                ),
                (
                    app.locale.default_reminder_label.into(),
                    form.default_reminder_minutes
                        .map(|m| Reminder::display(m).label())
                        .unwrap_or_else(|| app.locale.none_word.into()),
                    "calform:reminder",
                    false,
                ),
                (
                    app.locale.shown_label.into(),
                    if form.visible {
                        app.locale.yes_word.into()
                    } else {
                        app.locale.no_word.into()
                    },
                    "calform:visible",
                    false,
                ),
            ];
            for (i, (label, value, id, is_text)) in rows.iter().enumerate() {
                let fr = Rect::new(
                    r.x() + 24.0,
                    r.y() + 84.0 + i as f32 * 52.0,
                    r.width() - 48.0,
                    42.0,
                );
                p.rounded_rect(fr, 9.0, t.dialog_card());
                p.border(fr, 9.0, 1.0, t.border);
                text.draw(
                    p,
                    label,
                    fr.x() + 14.0,
                    fr.center().y + 5.0,
                    12.5,
                    t.text_muted,
                );
                let vx = fr.x() + 150.0;
                if *id == "calform:color" {
                    if let Some(color) = Color::from_hex(&form.color_hex) {
                        p.rounded_rect(Rect::new(vx, fr.center().y - 9.0, 36.0, 18.0), 5.0, color);
                    }
                }
                text.draw(
                    p,
                    &text.fit(
                        value,
                        14.0,
                        fr.right() - vx - if *id == "calform:color" { 80.0 } else { 34.0 },
                    ),
                    vx + if *id == "calform:color" { 46.0 } else { 0.0 },
                    fr.center().y + 5.0,
                    14.0,
                    if *id == "calform:name" && form.name.is_empty() {
                        t.text_faint
                    } else {
                        t.text
                    },
                );
                if !is_text {
                    chevron(p, fr.right() - 18.0, fr.center().y, 1.0, t.text_faint);
                }
                let row_label = format!("{label}: {value}");
                let meta = if *is_text {
                    HitMeta::button(row_label)
                        .role(ui::Role::TextField)
                        .group(app.locale.calendar_fields)
                        .disabled(blocked)
                } else {
                    HitMeta::button(
                        app.locale
                            .fill(app.locale.activate_to_change_template, &[&row_label]),
                    )
                    .group(app.locale.calendar_fields)
                    .disabled(blocked)
                };
                app.hits.push_semantic(fr, *id, meta);
            }
            if form.editing_idx.is_some() {
                let delete_r = Rect::new(r.x() + 24.0, r.bottom() - 58.0, 150.0, 38.0);
                let label = if form.confirm_delete {
                    app.locale.delete_calendar_q
                } else {
                    app.locale.delete_calendar
                };
                app.hits.push_semantic(
                    delete_r,
                    "calform:delete",
                    HitMeta::button(if form.confirm_delete {
                        app.locale.confirm_delete_calendar
                    } else {
                        app.locale.delete_calendar
                    })
                    .group(app.locale.calendar_actions)
                    .disabled(blocked || app.store.calendars.len() <= 1),
                );
                button(app, text, p, delete_r, label, false);
                if form.confirm_delete {
                    text.draw(
                        p,
                        app.locale.delete_calendar_hint,
                        r.x() + 24.0,
                        r.bottom() - 76.0,
                        12.0,
                        t.danger,
                    );
                }
            }
            app.hits.push_semantic(
                cancel,
                "calform:cancel",
                HitMeta::button(app.locale.cancel)
                    .group(app.locale.calendar_actions)
                    .access_key('c')
                    .disabled(blocked),
            );
            app.hits.push_semantic(
                primary,
                "calform:save",
                HitMeta::button(app.locale.save_calendar)
                    .group(app.locale.calendar_actions)
                    .access_key('s')
                    .shortcut("Enter")
                    .disabled(blocked),
            );
            button(app, text, p, cancel, app.locale.cancel, false);
            button(app, text, p, primary, app.locale.save, true);
        }
        Some(Dialog::Scheduling(sf)) => {
            // Scheduling assistant (Chunk 3): paints the tested
            // SchedulingAssistantModel. Organizer busy time is
            // local calendars + tentative holds; attendees have
            // no imported free/busy in this dialog and the
            // subtitle says so instead of inventing their time.
            text.draw(p, "Find a time", r.x() + 28.0, r.y() + 44.0, 20.0, t.text);
            text.draw(
                p,
                &text.fit(
                    "Ranked slots from your local calendars and tentative holds (UTC, working hours 09:00-17:00 Mon-Fri). Attendees have no imported free/busy here, so they only constrain working hours.",
                    12.5,
                    r.width() - 56.0,
                ),
                r.x() + 28.0,
                r.y() + 68.0,
                12.5,
                t.text_muted,
            );
            let controls_y = r.y() + 84.0;
            let controls: [(&str, String, f32); 3] = [
                (
                    "scheduling:window",
                    format!("Window: {} day(s)", sf.window_days),
                    150.0,
                ),
                (
                    "scheduling:conflicting",
                    if sf.model.request.include_conflicting {
                        "Conflicting: shown".into()
                    } else {
                        "Conflicting: hidden".into()
                    },
                    170.0,
                ),
                ("scheduling:refresh", "Refresh".into(), 104.0),
            ];
            let mut cx = r.x() + 28.0;
            for (id, label, wdt) in &controls {
                let rect = Rect::new(cx, controls_y, *wdt, 36.0);
                app.hits.push_semantic(
                    rect,
                    *id,
                    HitMeta::button(label.clone())
                        .group("Scheduling assistant controls")
                        .disabled(blocked),
                );
                button(app, text, p, rect, label, false);
                cx += wdt + 10.0;
            }
            let rows = sf.model.rows(app.locale);
            let list_top = controls_y + 52.0;
            let row_h = 52.0;
            let visible = (((r.bottom() - 76.0) - list_top) / row_h).floor().max(1.0) as usize;
            let selected = sf.model.selected.unwrap_or(0);
            let start_idx = selected.saturating_sub(visible.saturating_sub(1));
            for (offset, row) in rows.iter().skip(start_idx).take(visible).enumerate() {
                let i = start_idx + offset;
                let rect = Rect::new(
                    r.x() + 28.0,
                    list_top + offset as f32 * row_h,
                    r.width() - 56.0,
                    row_h - 8.0,
                );
                let is_selected = sf.model.selected == Some(i);
                p.rounded_rect(
                    rect,
                    10.0,
                    if is_selected {
                        t.control
                    } else {
                        t.dialog_card()
                    },
                );
                p.border(
                    rect,
                    10.0,
                    if is_selected { 1.6 } else { 1.0 },
                    if is_selected { BRAND } else { t.border },
                );
                text.draw(
                    p,
                    &text.fit(&row.label, 14.0, rect.width() - 150.0),
                    rect.x() + 14.0,
                    rect.y() + 20.0,
                    14.0,
                    t.text,
                );
                if !row.score_label.is_empty() {
                    text.draw_right(
                        p,
                        &row.score_label,
                        rect.right() - 14.0,
                        rect.y() + 20.0,
                        12.5,
                        if row.everyone_free {
                            BRAND
                        } else {
                            t.text_muted
                        },
                    );
                }
                if !row.detail.is_empty() {
                    text.draw(
                        p,
                        &text.fit(&row.detail, 12.0, rect.width() - 28.0),
                        rect.x() + 14.0,
                        rect.y() + 38.0,
                        12.0,
                        t.text_muted,
                    );
                }
                if !sf.model.candidates.is_empty() {
                    app.hits.push_semantic(
                        rect,
                        format!("scheduling:slot:{i}"),
                        HitMeta::button(row.a11y_label.clone())
                            .role(ui::Role::RadioButton)
                            .group("Candidate slots")
                            .checked(is_selected)
                            .selected(is_selected)
                            .disabled(blocked),
                    );
                }
            }
            if rows.len() > visible {
                text.draw(
                    p,
                    &format!(
                        "Showing {}-{} of {} slots; select a slot, then Apply.",
                        start_idx + 1,
                        (start_idx + visible).min(rows.len()),
                        rows.len()
                    ),
                    r.x() + 28.0,
                    r.bottom() - 76.0,
                    12.0,
                    t.text_muted,
                );
            }
            let back = Rect::new(r.x() + 28.0, r.bottom() - 58.0, 130.0, 38.0);
            let apply = Rect::new(r.right() - 28.0 - 150.0, r.bottom() - 58.0, 150.0, 38.0);
            app.hits.push_semantic(
                back,
                "scheduling:back",
                HitMeta::button("Back to event form")
                    .group("Scheduling assistant actions")
                    .disabled(blocked),
            );
            app.hits.push_semantic(
                apply,
                "scheduling:apply",
                HitMeta::button("Use selected slot as the event start")
                    .group("Scheduling assistant actions")
                    .shortcut("Enter")
                    .disabled(blocked || sf.model.selected_candidate().is_none()),
            );
            button(app, text, p, back, "Back", false);
            button(app, text, p, apply, "Use this time", true);
        }
        Some(Dialog::CalDav(form)) => {
            text.draw(
                p,
                app.locale.caldav_sync_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            text.draw(
                p,
                if form.auth_mode.secret_is_token() {
                    "HTTPS only. Blank token mints from shared sign-in (CalDAV / Graph)."
                } else {
                    app.locale.caldav_https_hint
                },
                r.x() + 28.0,
                r.y() + 66.0,
                12.5,
                t.text_muted,
            );
            let (fields, buttons, conflict_btns) = caldav_rects(r);
            let cal_name = app
                .store
                .calendars
                .get(form.local_calendar_idx % app.store.calendars.len().max(1))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| app.locale.none_paren.into());
            let secret_label = if form.auth_mode.secret_is_token() {
                "OAuth access token (optional)"
            } else {
                app.locale.password_label
            };
            let secret_hint = if form.auth_mode.secret_is_token() {
                "blank = mint via shared keychain sign-in"
            } else {
                app.locale.app_password_hint
            };
            let rows: Vec<(&str, String, &str)> = vec![
                (
                    app.locale.server_label,
                    form.server_url.clone(),
                    "https://dav.example.com/",
                ),
                (
                    app.locale.username_label,
                    form.username.clone(),
                    "you@example.com",
                ),
                ("Authentication", form.auth_mode.label().to_string(), ""),
                (
                    secret_label,
                    "\u{2022}".repeat(form.password.chars().count()),
                    secret_hint,
                ),
                (app.locale.local_calendar_label, cal_name, ""),
            ];
            for (i, ((label, value, placeholder), fr)) in rows.iter().zip(&fields).enumerate() {
                text.draw(p, label, fr.x(), fr.y() - 8.0, 12.0, t.text_muted);
                p.rounded_rect(*fr, 9.0, t.dialog_card());
                p.border(
                    *fr,
                    9.0,
                    if form.field == i { 1.6 } else { 1.0 },
                    if form.field == i { BRAND } else { t.border },
                );
                if value.is_empty() {
                    text.draw(
                        p,
                        placeholder,
                        fr.x() + 14.0,
                        fr.center().y + 5.0,
                        13.5,
                        t.text_faint,
                    );
                } else {
                    text.draw(
                        p,
                        &text.fit(value, 13.5, fr.width() - 44.0),
                        fr.x() + 14.0,
                        fr.center().y + 5.0,
                        13.5,
                        t.text,
                    );
                }
                if i == 2 || i == 4 {
                    chevron(p, fr.right() - 18.0, fr.center().y, 1.0, t.text_faint);
                }
            }
            let state_line = if app.is_syncing() {
                app.locale.syncing_ellipsis.to_string()
            } else if app.incremental_sync() {
                app.locale.fill(
                    app.locale.incremental_sync_on_template,
                    &[&app.sync_label()],
                )
            } else {
                app.sync_label()
            };
            text.draw(
                p,
                &text.fit(&state_line, 12.5, r.width() - 56.0),
                r.x() + 28.0,
                r.y() + 376.0,
                12.5,
                t.text_muted,
            );
            if let Some(conflict) = app.caldav_session.conflicts.first() {
                text.draw(
                    p,
                    &text.fit(
                        &app.locale
                            .fill(app.locale.conflict_template, &[&conflict.uid]),
                        12.5,
                        r.width() - 56.0,
                    ),
                    r.x() + 28.0,
                    r.y() + 404.0,
                    12.5,
                    t.danger,
                );
                for (rect, label) in conflict_btns.iter().zip([
                    app.locale.keep_mine,
                    app.locale.keep_server,
                    app.locale.keep_both,
                ]) {
                    button(app, text, p, *rect, label, false);
                }
            } else {
                text.draw(
                    p,
                    app.locale.discovery_hint,
                    r.x() + 28.0,
                    r.y() + 404.0,
                    12.0,
                    t.text_muted,
                );
                text.draw(
                    p,
                    &text.fit(app.locale.components_hint, 12.0, r.width() - 56.0),
                    r.x() + 28.0,
                    r.y() + 424.0,
                    12.0,
                    t.text_muted,
                );
            }
            if !app.status.is_empty() {
                text.draw(
                    p,
                    &text.fit(&app.status, 12.0, r.width() - 56.0),
                    r.x() + 28.0,
                    r.bottom() - 76.0,
                    12.0,
                    t.text_muted,
                );
            }
            {
                let field_meta = |label: String| {
                    HitMeta::button(label)
                        .role(ui::Role::TextField)
                        .group(app.locale.caldav_fields)
                        .disabled(blocked)
                };
                app.hits.push_semantic(
                    fields[0],
                    "caldav:server",
                    field_meta(format!("{}: {}", app.locale.server_label, form.server_url)),
                );
                app.hits.push_semantic(
                    fields[1],
                    "caldav:username",
                    field_meta(format!("{}: {}", app.locale.username_label, form.username)),
                );
                app.hits.push_semantic(
                    fields[2],
                    "caldav:auth-mode",
                    HitMeta::button(app.locale.fill(
                        app.locale.activate_to_change_template,
                        &[&format!("Authentication: {}", form.auth_mode.label())],
                    ))
                    .group(app.locale.caldav_fields)
                    .disabled(blocked),
                );
                // Never put the password itself in the tree.
                app.hits.push_semantic(
                    fields[3],
                    "caldav:password",
                    field_meta(app.locale.fill(
                        app.locale.password_entered_template,
                        &[&form.password.chars().count().to_string()],
                    )),
                );
                app.hits.push_semantic(
                    fields[4],
                    "caldav:local-calendar",
                    HitMeta::button(app.locale.fill(
                        app.locale.activate_to_change_template,
                        &[&format!(
                            "{}: {}",
                            app.locale.local_calendar_label, rows[4].1
                        )],
                    ))
                    .group(app.locale.caldav_fields)
                    .disabled(blocked),
                );
                if app.caldav_session.conflicts.first().is_some() {
                    for (rect, id, label) in [
                        (
                            conflict_btns[0],
                            "caldav:conflict-keep-local",
                            app.locale.keep_mine,
                        ),
                        (
                            conflict_btns[1],
                            "caldav:conflict-keep-remote",
                            app.locale.keep_server,
                        ),
                        (
                            conflict_btns[2],
                            "caldav:conflict-keep-both",
                            app.locale.keep_both,
                        ),
                    ] {
                        app.hits.push_semantic(
                            rect,
                            id,
                            HitMeta::button(label)
                                .group(app.locale.conflict_resolution)
                                .disabled(blocked),
                        );
                    }
                }
                app.hits.push_semantic(
                    buttons[0],
                    "caldav:cancel",
                    HitMeta::button(app.locale.cancel)
                        .group(app.locale.caldav_actions)
                        .access_key('c')
                        .disabled(blocked),
                );
                app.hits.push_semantic(
                    buttons[1],
                    "caldav:save",
                    HitMeta::button(app.locale.save_caldav_settings)
                        .group(app.locale.caldav_actions)
                        .access_key('s')
                        .disabled(blocked),
                );
                app.hits.push_semantic(
                    buttons[2],
                    "caldav:sync",
                    HitMeta::button(if app.is_syncing() {
                        app.locale.syncing_word
                    } else {
                        app.locale.sync_now
                    })
                    .group(app.locale.caldav_actions)
                    .access_key('y')
                    .shortcut("Enter")
                    .disabled(blocked),
                );
            }
            button(app, text, p, buttons[0], "Cancel", false);
            button(app, text, p, buttons[1], app.locale.save, false);
            button(
                app,
                text,
                p,
                buttons[2],
                if app.is_syncing() {
                    app.locale.syncing_ellipsis
                } else {
                    app.locale.sync_now
                },
                true,
            );
        }

        Some(Dialog::Sharing(form)) => {
            text.draw(
                p,
                app.locale.sharing_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            let mut hy = r.y() + 66.0;
            for line in text
                .wrap(app.locale.sharing_hint, 12.5, r.width() - 56.0)
                .iter()
                .take(2)
            {
                text.draw(p, line, r.x() + 28.0, hy, 12.5, t.text_muted);
                hy += 18.0;
            }
            let x = r.x() + 28.0;
            let width = r.width() - 56.0;
            let cal = app
                .store
                .calendars
                .get(form.calendar_idx % app.store.calendars.len().max(1))
                .cloned();
            let cal_name = cal.as_ref().map(|c| c.name.clone()).unwrap_or_default();
            // Calendar cycle + grantee field + permission /
            // expiry cycles + grant button.
            let cal_r = Rect::new(x, r.y() + 96.0, width, 38.0);
            let grantee_r = Rect::new(x, r.y() + 152.0, width, 38.0);
            let half = (width - 12.0) / 2.0;
            let perm_r = Rect::new(x, r.y() + 208.0, half, 38.0);
            let expiry_r = Rect::new(x + half + 12.0, r.y() + 208.0, half, 38.0);
            let grant_r = Rect::new(x, r.y() + 254.0, 180.0, 36.0);
            let expiry_label = match form.expiry_idx {
                1 => "30 days",
                2 => "90 days",
                3 => "1 year",
                _ => "until revoked",
            };
            for (rect, id, label, value, is_text) in [
                (
                    cal_r,
                    "sharing:calendar",
                    app.locale.calendars,
                    cal_name.clone(),
                    false,
                ),
                (
                    grantee_r,
                    "sharing:grantee",
                    app.locale.grantee_label,
                    if form.grantee.is_empty() {
                        "person@example.com".to_string()
                    } else {
                        form.grantee.clone()
                    },
                    true,
                ),
                (
                    perm_r,
                    "sharing:permission",
                    app.locale.permission_label,
                    form.permission.label().to_string(),
                    false,
                ),
                (
                    expiry_r,
                    "sharing:expiry",
                    app.locale.expiry_label,
                    expiry_label.to_string(),
                    false,
                ),
            ] {
                text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                p.rounded_rect(rect, 9.0, t.dialog_card());
                p.border(rect, 9.0, 1.0, t.border);
                text.draw(
                    p,
                    &text.fit(&value, 13.5, rect.width() - 36.0),
                    rect.x() + 14.0,
                    rect.center().y + 5.0,
                    13.5,
                    if is_text && form.grantee.is_empty() {
                        t.text_faint
                    } else {
                        t.text
                    },
                );
                if !is_text {
                    chevron(p, rect.right() - 18.0, rect.center().y, 1.0, t.text_faint);
                }
                let meta = if is_text {
                    HitMeta::button(format!("{label}: {value}"))
                        .role(ui::Role::TextField)
                        .group(app.locale.sharing_title)
                        .disabled(blocked)
                } else {
                    HitMeta::button(format!("{label}: {value}"))
                        .group(app.locale.sharing_title)
                        .disabled(blocked)
                };
                app.hits.push_semantic(rect, id, meta);
            }
            app.hits.push_semantic(
                grant_r,
                "sharing:grant",
                HitMeta::button(app.locale.grant_btn)
                    .group(app.locale.sharing_title)
                    .disabled(blocked),
            );
            button(app, text, p, grant_r, app.locale.grant_btn, true);
            text.draw(
                p,
                &text.fit(
                    "Editor is the delegate level. Owner cannot be granted locally.",
                    12.0,
                    width - 196.0,
                ),
                grant_r.right() + 16.0,
                grant_r.center().y + 4.5,
                12.0,
                t.text_muted,
            );
            // Existing grants for this calendar.
            let grants: Vec<ShareGrant> = cal
                .as_ref()
                .map(|c| {
                    app.shares
                        .grants_for_calendar(&c.id)
                        .into_iter()
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let now = now_utc().epoch_seconds_as_utc();
            let mut gy = r.y() + 300.0;
            let pages = grants.len().div_ceil(4).max(1);
            let page = form.page.min(pages - 1);
            text.draw(
                p,
                &format!(
                    "GRANTS ON {} ({}) - PAGE {}/{pages}",
                    cal_name.to_uppercase(),
                    grants.len(),
                    page + 1
                ),
                x,
                gy,
                11.0,
                BRAND,
            );
            gy += 10.0;
            if grants.is_empty() {
                text.draw(
                    p,
                    "Not shared with anyone yet.",
                    x,
                    gy + 16.0,
                    12.5,
                    t.text_muted,
                );
                gy += 34.0;
            }
            for (slot, grant) in grants.iter().skip(page * 4).take(4).enumerate() {
                let i = page * 4 + slot;
                let row = Rect::new(x, gy, width, 30.0);
                let selected = i == form.selected_grant;
                p.rounded_rect(row, 9.0, if selected { t.control } else { t.dialog_card() });
                p.border(
                    row,
                    9.0,
                    if selected { 1.6 } else { 1.0 },
                    if selected { BRAND } else { t.border },
                );
                let state = if grant.is_active(now) {
                    match grant.expires_at_unix {
                        Some(e) => format!(
                            "until {}",
                            DateTime::from_epoch_seconds_utc(e).date.pretty()
                        ),
                        None => "until revoked".to_string(),
                    }
                } else {
                    "expired".to_string()
                };
                text.draw(
                    p,
                    &text.fit(
                        &format!(
                            "{} - {} - {}",
                            grant.grantee,
                            grant.permission.label(),
                            state
                        ),
                        13.0,
                        width - 28.0,
                    ),
                    row.x() + 14.0,
                    row.center().y + 4.5,
                    13.0,
                    t.text,
                );
                app.hits.push_semantic(
                    row,
                    format!("sharing:grant-row:{i}"),
                    HitMeta::button(format!(
                        "{} {} {}",
                        grant.grantee,
                        grant.permission.label(),
                        state
                    ))
                    .group(app.locale.sharing_title)
                    .disabled(blocked),
                );
                gy += 34.0;
            }
            // Fixed action row so 0-4 grants never push the
            // free/busy section into the footer.
            let revoke_r = Rect::new(x, r.y() + 456.0, 190.0, 36.0);
            let page_prev_r = Rect::new(x + 202.0, r.y() + 456.0, 110.0, 36.0);
            let page_next_r = Rect::new(x + 324.0, r.y() + 456.0, 110.0, 36.0);
            for (rect, id, label) in [
                (page_prev_r, "sharing:page-prev", "Previous"),
                (page_next_r, "sharing:page-next", "Next page"),
            ] {
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label)
                        .group(app.locale.sharing_title)
                        .disabled(blocked || pages <= 1),
                );
                button(app, text, p, rect, label, false);
            }
            app.hits.push_semantic(
                revoke_r,
                "sharing:revoke",
                HitMeta::button(if form.confirm_revoke {
                    app.locale.confirm_revoke
                } else {
                    app.locale.revoke_btn
                })
                .group(app.locale.sharing_title)
                .disabled(blocked || grants.is_empty()),
            );
            button(
                app,
                text,
                p,
                revoke_r,
                if form.confirm_revoke {
                    app.locale.confirm_revoke
                } else {
                    app.locale.revoke_btn
                },
                false,
            );
            // Free/busy preview + export.
            let fb_y = r.y() + 516.0;
            text.draw(
                p,
                &app.locale.freebusy_heading.to_uppercase(),
                x,
                fb_y,
                11.0,
                BRAND,
            );
            let start = DateTime::midnight(app.focus);
            let spans = app.store.free_busy(start, start.add_days(7));
            let busy_minutes: i64 = spans.iter().map(|(a, b)| a.seconds_until(*b) / 60).sum();
            text.draw(
                p,
                &format!(
                    "{} busy span(s), {} busy minutes in the next 7 days. Titles are never included.",
                    spans.len(),
                    busy_minutes
                ),
                x,
                fb_y + 20.0,
                12.5,
                t.text_muted,
            );
            let export_r = Rect::new(x, fb_y + 30.0, 250.0, 36.0);
            app.hits.push_semantic(
                export_r,
                "sharing:export-freebusy",
                HitMeta::button(app.locale.export_freebusy_btn)
                    .group(app.locale.sharing_title)
                    .disabled(blocked),
            );
            button(
                app,
                text,
                p,
                export_r,
                app.locale.export_freebusy_btn,
                false,
            );
            if !form.notice.is_empty() {
                text.draw(
                    p,
                    &text.fit(&form.notice, 12.5, width),
                    x,
                    export_r.bottom() + 20.0,
                    12.5,
                    t.text_muted,
                );
            }
            app.hits.push_semantic(
                primary,
                "sharing:close",
                HitMeta::button(app.locale.close)
                    .group(app.locale.sharing_title)
                    .access_key('c')
                    .disabled(blocked),
            );
            button(app, text, p, primary, app.locale.close, true);
            let _ = cancel;
        }
        Some(Dialog::ImportPreview(form)) => {
            draw_import_dialog(
                &mut app.hits,
                app.theme,
                app.locale,
                app.hover,
                text,
                p,
                r,
                form,
                cancel,
                primary,
                blocked,
            );
        }
        Some(Dialog::Subscriptions(form)) => {
            text.draw(
                p,
                app.locale.subscriptions_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            let mut hy = r.y() + 66.0;
            for line in text
                .wrap(app.locale.subscriptions_hint, 12.5, r.width() - 56.0)
                .iter()
                .take(2)
            {
                text.draw(p, line, r.x() + 28.0, hy, 12.5, t.text_muted);
                hy += 18.0;
            }
            let x = r.x() + 28.0;
            let width = r.width() - 56.0;
            // Name + URL fields + Subscribe.
            let name_r = Rect::new(x, r.y() + 112.0, width, 38.0);
            let url_r = Rect::new(x, r.y() + 168.0, width, 38.0);
            for (rect, id, label, value, placeholder) in [
                (
                    name_r,
                    "subscriptions:name",
                    app.locale.feed_name_label,
                    form.name.clone(),
                    "Holidays",
                ),
                (
                    url_r,
                    "subscriptions:url",
                    app.locale.feed_url_label,
                    form.url.clone(),
                    "webcal://example.com/calendar.ics",
                ),
            ] {
                text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                p.rounded_rect(rect, 9.0, t.dialog_card());
                p.border(rect, 9.0, 1.0, t.border);
                let shown = if value.is_empty() {
                    placeholder
                } else {
                    &value
                };
                text.draw(
                    p,
                    &text.fit(shown, 13.5, rect.width() - 28.0),
                    rect.x() + 14.0,
                    rect.center().y + 5.0,
                    13.5,
                    if value.is_empty() {
                        t.text_faint
                    } else {
                        t.text
                    },
                );
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(format!("{label}: {shown}"))
                        .role(ui::Role::TextField)
                        .group(app.locale.subscriptions_title)
                        .disabled(blocked),
                );
            }
            let add_r = Rect::new(x, r.y() + 218.0, 180.0, 36.0);
            app.hits.push_semantic(
                add_r,
                "subscriptions:add",
                HitMeta::button(app.locale.subscribe_btn)
                    .group(app.locale.subscriptions_title)
                    .disabled(blocked),
            );
            button(app, text, p, add_r, app.locale.subscribe_btn, true);
            text.draw(
                p,
                &text.fit(
                    "HTTPS only; redirects stay on the same host. No password is stored.",
                    12.0,
                    width - 196.0,
                ),
                add_r.right() + 16.0,
                add_r.center().y + 4.5,
                12.0,
                t.text_muted,
            );
            // Existing subscriptions.
            let now = now_utc().epoch_seconds_as_utc();
            let mut gy = r.y() + 282.0;
            text.draw(
                p,
                &format!("SUBSCRIPTIONS ({})", app.webcal_subscriptions.len()),
                x,
                gy,
                11.0,
                BRAND,
            );
            gy += 12.0;
            if app.webcal_subscriptions.is_empty() {
                text.draw(
                    p,
                    "No subscribed calendars yet.",
                    x,
                    gy + 16.0,
                    12.5,
                    t.text_muted,
                );
                gy += 36.0;
            }
            for (i, sub) in app.webcal_subscriptions.iter().take(4).enumerate() {
                let row = Rect::new(x, gy, width, 52.0);
                let selected = i == form.selected;
                p.rounded_rect(row, 9.0, if selected { t.control } else { t.dialog_card() });
                p.border(
                    row,
                    9.0,
                    if selected { 1.6 } else { 1.0 },
                    if selected { BRAND } else { t.border },
                );
                let title = if sub.name.is_empty() {
                    sub.url.clone()
                } else {
                    sub.name.clone()
                };
                text.draw(
                    p,
                    &text.fit(&title, 13.5, width - 28.0),
                    row.x() + 14.0,
                    row.y() + 20.0,
                    13.5,
                    t.text,
                );
                let state = if !sub.last_error.is_empty() {
                    format!("last refresh failed: {}", sub.last_error)
                } else if sub.due(now) {
                    format!("{} event(s) - refresh due", sub.event_count)
                } else {
                    format!(
                        "{} event(s) - refreshes every {} min",
                        sub.event_count,
                        sub.refresh_secs / 60
                    )
                };
                text.draw(
                    p,
                    &text.fit(&format!("{} - {state}", sub.url), 11.5, width - 28.0),
                    row.x() + 14.0,
                    row.y() + 40.0,
                    11.5,
                    t.text_muted,
                );
                app.hits.push_semantic(
                    row,
                    format!("subscriptions:row:{i}"),
                    HitMeta::button(format!("{title}: {state}"))
                        .role(ui::Role::ListItem)
                        .group(app.locale.subscriptions_title)
                        .selected(selected)
                        .disabled(blocked),
                );
                gy += 60.0;
            }
            // Refresh / Remove for the selection.
            let refresh_r = Rect::new(x, gy + 8.0, 180.0, 36.0);
            let remove_r = Rect::new(x + 192.0, gy + 8.0, 180.0, 36.0);
            app.hits.push_semantic(
                refresh_r,
                "subscriptions:refresh",
                HitMeta::button(app.locale.refresh_btn)
                    .group(app.locale.subscriptions_title)
                    .disabled(blocked),
            );
            button(app, text, p, refresh_r, app.locale.refresh_btn, false);
            app.hits.push_semantic(
                remove_r,
                "subscriptions:remove",
                HitMeta::button(app.locale.remove_btn)
                    .group(app.locale.subscriptions_title)
                    .disabled(blocked),
            );
            button(
                app,
                text,
                p,
                remove_r,
                if form.confirm_remove {
                    app.locale.confirm_revoke
                } else {
                    app.locale.remove_btn
                },
                false,
            );
            if !form.notice.is_empty() {
                let mut ny = refresh_r.bottom() + 22.0;
                for line in text.wrap(&form.notice, 12.5, width).iter().take(2) {
                    text.draw(p, line, x, ny, 12.5, t.text_muted);
                    ny += 18.0;
                }
            }
            app.hits.push_semantic(
                primary,
                "subscriptions:close",
                HitMeta::button(app.locale.close)
                    .group(app.locale.subscriptions_title)
                    .access_key('c')
                    .disabled(blocked),
            );
            button(app, text, p, primary, app.locale.close, true);
            let _ = cancel;
        }
        Some(Dialog::Presence(form)) => {
            text.draw(
                p,
                app.locale.presence_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            let mut hy = r.y() + 66.0;
            for line in text
                .wrap(app.locale.presence_hint, 12.5, r.width() - 56.0)
                .iter()
                .take(2)
            {
                text.draw(p, line, r.x() + 28.0, hy, 12.5, t.text_muted);
                hy += 18.0;
            }
            let x = r.x() + 28.0;
            let width = r.width() - 56.0;
            let brief = day_brief(&app.store, &app.presence, app.focus);
            text.draw(
                p,
                &text.fit(&format!("Day brief: {}", brief.summary), 12.5, width),
                x,
                r.y() + 108.0,
                12.5,
                t.text,
            );
            // Today location cycle + weekly pattern.
            let today_r = Rect::new(x, r.y() + 120.0, 300.0, 38.0);
            app.hits.push_semantic(
                today_r,
                "presence:today",
                HitMeta::button(format!(
                    "Working location on {}: {}",
                    app.focus.pretty(),
                    app.presence.locations.location_on(app.focus).label()
                ))
                .group(app.locale.presence_title)
                .disabled(blocked),
            );
            button(
                app,
                text,
                p,
                today_r,
                &format!(
                    "{}: {}",
                    app.focus.pretty(),
                    app.presence.locations.location_on(app.focus).label()
                ),
                false,
            );
            let counts = app.presence.locations.counts(app.focus, 7);
            text.draw(
                p,
                &text.fit(
                    &format!("Next 7 days: {}", counts.summary()),
                    12.5,
                    (x + width - 176.0 - today_r.right() - 28.0).max(40.0),
                ),
                today_r.right() + 16.0,
                today_r.center().y + 4.5,
                12.5,
                t.text_muted,
            );
            let publish_r = Rect::new(x + width - 176.0, r.y() + 120.0, 176.0, 38.0);
            app.hits.push_semantic(
                publish_r,
                "presence:publish-page",
                HitMeta::button(app.locale.publish_gates_btn)
                    .group(app.locale.presence_title)
                    .disabled(blocked),
            );
            button(
                app,
                text,
                p,
                publish_r,
                if form.publish_page {
                    app.locale.presence_title
                } else {
                    app.locale.publish_gates_btn
                },
                form.publish_page,
            );
            let day_labels = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            let bw = (width - 6.0 * 8.0) / 7.0;
            for i in 0..7 {
                let rect = Rect::new(x + i as f32 * (bw + 8.0), r.y() + 172.0, bw, 40.0);
                let loc = app.presence.locations.weekly[i].label();
                app.hits.push_semantic(
                    rect,
                    format!("presence:weekday:{i}"),
                    HitMeta::button(format!("{} working location: {}", day_labels[i], loc))
                        .group(app.locale.presence_title)
                        .disabled(blocked),
                );
                p.rounded_rect(rect, 9.0, t.dialog_card());
                p.border(rect, 9.0, 1.0, t.border);
                text.draw_center(
                    p,
                    day_labels[i],
                    rect.center().x,
                    rect.y() + 16.0,
                    11.5,
                    t.text_muted,
                );
                text.draw_center(
                    p,
                    &text.fit(&loc, 12.0, bw - 8.0),
                    rect.center().x,
                    rect.y() + 32.0,
                    12.0,
                    t.text,
                );
            }

            if form.publish_page {
                // Leap-27 publish gates: opt-ins, audience,
                // exact preview, confirm-to-export. Nothing
                // is sent; the ICS file is the artifact.
                text.draw(p, "PUBLISH GATES", x, r.y() + 240.0, 11.0, BRAND);
                let audience_r = Rect::new(x, r.y() + 262.0, width, 38.0);
                text.draw(
                    p,
                    "Audience (required)",
                    audience_r.x() + 2.0,
                    audience_r.y() - 6.0,
                    11.5,
                    t.text_muted,
                );
                p.rounded_rect(audience_r, 9.0, t.dialog_card());
                p.border(
                    audience_r,
                    9.0,
                    if form.field == 7 { 1.6 } else { 1.0 },
                    if form.field == 7 { BRAND } else { t.border },
                );
                text.draw(
                    p,
                    &text.fit(
                        if form.audience.is_empty() {
                            "team"
                        } else {
                            &form.audience
                        },
                        13.5,
                        audience_r.width() - 28.0,
                    ),
                    audience_r.x() + 14.0,
                    audience_r.center().y + 5.0,
                    13.5,
                    if form.audience.is_empty() {
                        t.text_faint
                    } else {
                        t.text
                    },
                );
                app.hits.push_semantic(
                    audience_r,
                    "presence:publish-audience",
                    HitMeta::button(format!("Audience: {}", form.audience))
                        .role(ui::Role::TextField)
                        .group(app.locale.publish_gates_btn)
                        .disabled(blocked),
                );
                let policy = &app.presence_publish;
                let toggles: [(&str, String); 5] = [
                    (
                        "presence:publish-enabled",
                        format!("Publishing: {}", if policy.enabled { "On" } else { "Off" }),
                    ),
                    (
                        "presence:publish-location",
                        format!(
                            "Location: {}",
                            if policy.include_location {
                                "Included"
                            } else {
                                "Off"
                            }
                        ),
                    ),
                    (
                        "presence:publish-focus",
                        format!(
                            "Focus times: {}",
                            if policy.include_focus {
                                "Included"
                            } else {
                                "Off"
                            }
                        ),
                    ),
                    (
                        "presence:publish-ooo",
                        format!(
                            "Out of office: {}",
                            if policy.include_ooo {
                                "Included"
                            } else {
                                "Off"
                            }
                        ),
                    ),
                    (
                        "presence:publish-freebusy",
                        format!(
                            "Free/busy: {}",
                            if policy.include_freebusy {
                                "Included"
                            } else {
                                "Off"
                            }
                        ),
                    ),
                ];
                let half = (width - 12.0) / 2.0;
                for (i, (id, label)) in toggles.iter().enumerate() {
                    let rect = Rect::new(
                        x + (i % 2) as f32 * (half + 12.0),
                        r.y() + 322.0 + (i / 2) as f32 * 50.0,
                        half,
                        38.0,
                    );
                    app.hits.push_semantic(
                        rect,
                        *id,
                        HitMeta::button(label.clone())
                            .group(app.locale.publish_gates_btn)
                            .disabled(blocked),
                    );
                    button(app, text, p, rect, label, false);
                }
                let mut plan_policy = app.presence_publish.clone();
                plan_policy.audience = form.audience.trim().to_string();
                let plan = plan_presence_publish(
                    &app.presence,
                    &app.store,
                    &plan_policy,
                    app.focus,
                    now_utc().epoch_seconds_as_utc(),
                    "",
                );
                let mut py = r.y() + 492.0;
                text.draw(
                    p,
                    &text.fit(&plan.summary(), 12.5, width),
                    x,
                    py,
                    12.5,
                    if plan.publishable() { t.text } else { t.danger },
                );
                py += 20.0;
                for line in plan.preview_lines.iter().take(4) {
                    text.draw(p, &text.fit(line, 12.0, width), x, py, 12.0, t.text_muted);
                    py += 18.0;
                }
                let preview_r = Rect::new(x, r.y() + 592.0, 190.0, 36.0);
                app.hits.push_semantic(
                    preview_r,
                    "presence:publish-preview",
                    HitMeta::button(app.locale.publish_preview_btn)
                        .group(app.locale.publish_gates_btn)
                        .disabled(blocked),
                );
                button(
                    app,
                    text,
                    p,
                    preview_r,
                    app.locale.publish_preview_btn,
                    false,
                );
                let export_r = Rect::new(x + 202.0, r.y() + 592.0, 240.0, 36.0);
                app.hits.push_semantic(
                    export_r,
                    "presence:publish-export",
                    HitMeta::button(app.locale.publish_export_btn)
                        .group(app.locale.publish_gates_btn)
                        .disabled(blocked),
                );
                button(
                    app,
                    text,
                    p,
                    export_r,
                    if form.confirm_export {
                        "Click again to export"
                    } else {
                        app.locale.publish_export_btn
                    },
                    form.confirm_export,
                );
            } else {
                // Out of office entry.
                text.draw(p, "OUT OF OFFICE", x, r.y() + 240.0, 11.0, BRAND);
                let half = (width - 12.0) / 2.0;
                for (rect, id, label, value) in [
                    (
                        Rect::new(x, r.y() + 262.0, half, 38.0),
                        "presence:ooo-start",
                        "From (YYYY-MM-DD)",
                        form.ooo_start.clone(),
                    ),
                    (
                        Rect::new(x + half + 12.0, r.y() + 262.0, half, 38.0),
                        "presence:ooo-end",
                        "Until (YYYY-MM-DD)",
                        form.ooo_end.clone(),
                    ),
                    (
                        Rect::new(x, r.y() + 318.0, width, 38.0),
                        "presence:ooo-message",
                        "Message",
                        form.ooo_message.clone(),
                    ),
                    (
                        Rect::new(x, r.y() + 374.0, half, 38.0),
                        "presence:ooo-delegate",
                        "Delegate (optional)",
                        form.ooo_delegate.clone(),
                    ),
                ] {
                    text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                    p.rounded_rect(rect, 9.0, t.dialog_card());
                    p.border(rect, 9.0, 1.0, t.border);
                    text.draw(
                        p,
                        &text.fit(&value, 13.5, rect.width() - 28.0),
                        rect.x() + 14.0,
                        rect.center().y + 5.0,
                        13.5,
                        t.text,
                    );
                    app.hits.push_semantic(
                        rect,
                        id,
                        HitMeta::button(format!("{label}: {value}"))
                            .role(ui::Role::TextField)
                            .group(app.locale.presence_title)
                            .disabled(blocked),
                    );
                }
                let policy_r = Rect::new(x + half + 12.0, r.y() + 374.0, half, 38.0);
                let policy_label = match form.ooo_policy {
                    1 => "Decline new and existing (plan only)",
                    2 => "Notify only, never decline",
                    _ => "Decline new invitations (plan only)",
                };
                app.hits.push_semantic(
                    policy_r,
                    "presence:ooo-policy",
                    HitMeta::button(format!("Out-of-office policy: {policy_label}"))
                        .group(app.locale.presence_title)
                        .disabled(blocked),
                );
                button(
                    app,
                    text,
                    p,
                    policy_r,
                    &text.fit(policy_label, 12.5, policy_r.width() - 16.0),
                    false,
                );
                let add_ooo_r = Rect::new(x, r.y() + 424.0, 190.0, 36.0);
                app.hits.push_semantic(
                    add_ooo_r,
                    "presence:add-ooo",
                    HitMeta::button("Add out of office")
                        .group(app.locale.presence_title)
                        .disabled(blocked),
                );
                button(app, text, p, add_ooo_r, app.locale.add_btn, true);
                let mut ly = r.y() + 482.0;
                for (i, block) in app.presence.out_of_office.iter().take(2).enumerate() {
                    let row = Rect::new(x, ly - 14.0, width - 110.0, 26.0);
                    text.draw(
                        p,
                        &text.fit(
                            &format!(
                                "Away {} to {}{}",
                                block.start.date.pretty(),
                                block.end.add_days(-1).date.pretty(),
                                block
                                    .delegate
                                    .as_ref()
                                    .map(|d| format!(" - delegate {d}"))
                                    .unwrap_or_default()
                            ),
                            12.5,
                            row.width() - 8.0,
                        ),
                        x,
                        ly + 4.0,
                        12.5,
                        t.text,
                    );
                    let remove_r = Rect::new(x + width - 100.0, ly - 14.0, 100.0, 26.0);
                    app.hits.push_semantic(
                        remove_r,
                        format!("presence:remove-ooo:{i}"),
                        HitMeta::button("Remove out-of-office block")
                            .group(app.locale.presence_title)
                            .disabled(blocked),
                    );
                    button(app, text, p, remove_r, "Remove", false);
                    ly += 30.0;
                }
                // Focus entry.
                let fy = r.y() + 548.0;
                text.draw(p, "FOCUS TIME", x, fy, 11.0, BRAND);
                for (rect, id, label, value) in [
                    (
                        Rect::new(x, fy + 22.0, 220.0, 38.0),
                        "presence:focus-label",
                        "Label",
                        form.focus_label.clone(),
                    ),
                    (
                        Rect::new(x + 232.0, fy + 22.0, 110.0, 38.0),
                        "presence:focus-start",
                        "From HH:MM",
                        form.focus_start.clone(),
                    ),
                    (
                        Rect::new(x + 354.0, fy + 22.0, 110.0, 38.0),
                        "presence:focus-end",
                        "Until HH:MM",
                        form.focus_end.clone(),
                    ),
                ] {
                    text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                    p.rounded_rect(rect, 9.0, t.dialog_card());
                    p.border(rect, 9.0, 1.0, t.border);
                    text.draw(
                        p,
                        &text.fit(&value, 13.5, rect.width() - 28.0),
                        rect.x() + 14.0,
                        rect.center().y + 5.0,
                        13.5,
                        t.text,
                    );
                    app.hits.push_semantic(
                        rect,
                        id,
                        HitMeta::button(format!("{label}: {value}"))
                            .role(ui::Role::TextField)
                            .group(app.locale.presence_title)
                            .disabled(blocked),
                    );
                }
                let days_r = Rect::new(x + 476.0, fy + 22.0, width - 476.0, 38.0);
                let days_label = match form.focus_days {
                    1 => "Every day",
                    2 => "Weekend",
                    _ => "Mon-Fri",
                };
                app.hits.push_semantic(
                    days_r,
                    "presence:focus-days",
                    HitMeta::button(format!("Focus days: {days_label}"))
                        .group(app.locale.presence_title)
                        .disabled(blocked),
                );
                button(app, text, p, days_r, days_label, false);
                let add_focus_r = Rect::new(x, fy + 72.0, 190.0, 36.0);
                app.hits.push_semantic(
                    add_focus_r,
                    "presence:add-focus",
                    HitMeta::button("Add focus window")
                        .group(app.locale.presence_title)
                        .disabled(blocked),
                );
                button(app, text, p, add_focus_r, app.locale.add_btn, true);
                let audit = audit_focus(
                    &app.store,
                    &app.presence.focus,
                    app.focus,
                    app.focus.add_days(7),
                );
                text.draw(
                    p,
                    &text.fit(
                        &format!(
                            "{} focus window(s); next 7 days {} planned minute(s), {} intruded",
                            app.presence.focus.len(),
                            audit.planned_minutes,
                            audit.intruded_minutes
                        ),
                        12.5,
                        width - 206.0,
                    ),
                    add_focus_r.right() + 16.0,
                    add_focus_r.center().y + 4.5,
                    12.5,
                    t.text_muted,
                );
            }
            if !form.notice.is_empty() {
                text.draw(
                    p,
                    &text.fit(&form.notice, 12.5, width),
                    x,
                    r.bottom() - 76.0,
                    12.5,
                    t.text_muted,
                );
            }
            app.hits.push_semantic(
                primary,
                "presence:close",
                HitMeta::button(app.locale.close)
                    .group(app.locale.presence_title)
                    .access_key('c')
                    .disabled(blocked),
            );
            button(app, text, p, primary, app.locale.close, true);
            let _ = cancel;
        }
        Some(Dialog::Tasks(form)) => {
            text.draw(
                p,
                app.locale.tasks_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            let mut hy = r.y() + 66.0;
            for line in text
                .wrap(app.locale.tasks_hint, 12.5, r.width() - 56.0)
                .iter()
                .take(2)
            {
                text.draw(p, line, r.x() + 28.0, hy, 12.5, t.text_muted);
                hy += 18.0;
            }
            let x = r.x() + 28.0;
            let width = r.width() - 56.0;
            let uids = app.sorted_task_uids();
            let pages = uids.len().div_ceil(7).max(1);
            let page = form.page.min(pages - 1);
            if uids.is_empty() {
                text.draw(p, app.locale.no_tasks, x, r.y() + 124.0, 13.0, t.text_muted);
            }
            for (slot, uid) in uids.iter().skip(page * 7).take(7).enumerate() {
                let i = page * 7 + slot;
                let Some(task) = app.tasks.iter().find(|t| &t.uid == uid) else {
                    continue;
                };
                let row = Rect::new(x, r.y() + 104.0 + slot as f32 * 44.0, width, 38.0);
                let selected = i == form.selected;
                p.rounded_rect(row, 9.0, if selected { t.control } else { t.dialog_card() });
                p.border(
                    row,
                    9.0,
                    if selected { 1.6 } else { 1.0 },
                    if selected { BRAND } else { t.border },
                );
                let done = task.status == TaskStatus::Completed;
                text.draw(
                    p,
                    &text.fit(&task.summary, 13.5, width - 240.0),
                    row.x() + 14.0,
                    row.y() + 17.0,
                    13.5,
                    if done { t.text_faint } else { t.text },
                );
                let due_label = task
                    .due
                    .map(|d| format!("due {}", d.date.pretty()))
                    .unwrap_or_else(|| "no due date".into());
                let prio = match task.priority {
                    1..=4 => "high",
                    5 => "normal",
                    6..=9 => "low",
                    _ => "none",
                };
                text.draw(
                    p,
                    &format!(
                        "{} - {} priority{}",
                        due_label,
                        prio,
                        if task.recurrence.is_some() {
                            " - recurring"
                        } else {
                            ""
                        }
                    ),
                    row.x() + 14.0,
                    row.y() + 32.0,
                    11.5,
                    t.text_muted,
                );
                text.draw_right(
                    p,
                    if done {
                        app.locale.task_completed
                    } else {
                        task.status.ics_name()
                    },
                    row.right() - 14.0,
                    row.y() + 17.0,
                    12.0,
                    if done { BRAND } else { t.text_faint },
                );
                app.hits.push_semantic(
                    row,
                    format!("tasks:row:{i}"),
                    HitMeta::button(format!("Task {} {}", task.summary, due_label))
                        .role(ui::Role::ListItem)
                        .group(app.locale.tasks_title)
                        .selected(selected)
                        .disabled(blocked),
                );
            }
            let page_y = r.y() + 420.0;
            for (rect, id, label) in [
                (
                    Rect::new(x, page_y, 150.0, 34.0),
                    "tasks:page-prev",
                    format!("Previous ({}/{pages})", page + 1),
                ),
                (
                    Rect::new(x + 162.0, page_y, 120.0, 34.0),
                    "tasks:page-next",
                    "Next page".to_string(),
                ),
            ] {
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label.clone())
                        .group(app.locale.tasks_title)
                        .disabled(blocked || pages <= 1),
                );
                button(app, text, p, rect, &label, false);
            }
            let overdue = overdue_tasks(&app.tasks, now_utc()).len();
            text.draw(
                p,
                &format!("{} task(s), {} overdue", app.tasks.len(), overdue),
                x + 298.0,
                page_y + 22.0,
                12.5,
                t.text_muted,
            );
            // Add fields.
            let fy = r.y() + 472.0;
            for (rect, id, label, value) in [
                (
                    Rect::new(x, fy, width - 292.0, 38.0),
                    "tasks:title",
                    "New task",
                    form.title.clone(),
                ),
                (
                    Rect::new(x + width - 280.0, fy, 140.0, 38.0),
                    "tasks:due",
                    "Due YYYY-MM-DD",
                    form.due.clone(),
                ),
            ] {
                text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                p.rounded_rect(rect, 9.0, t.dialog_card());
                p.border(rect, 9.0, 1.0, t.border);
                text.draw(
                    p,
                    &text.fit(&value, 13.5, rect.width() - 28.0),
                    rect.x() + 14.0,
                    rect.center().y + 5.0,
                    13.5,
                    t.text,
                );
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(format!("{label}: {value}"))
                        .role(ui::Role::TextField)
                        .group(app.locale.tasks_title)
                        .disabled(blocked),
                );
            }
            let prio_r = Rect::new(x + width - 128.0, fy, 128.0, 38.0);
            let prio_label = match form.priority {
                1 => "High",
                2 => "Normal",
                3 => "Low",
                _ => "No priority",
            };
            app.hits.push_semantic(
                prio_r,
                "tasks:priority",
                HitMeta::button(format!("Priority: {prio_label}"))
                    .group(app.locale.tasks_title)
                    .disabled(blocked),
            );
            button(app, text, p, prio_r, prio_label, false);
            let by = fy + 52.0;
            for (rect, id, label, primary_btn) in [
                (
                    Rect::new(x, by, 140.0, 38.0),
                    "tasks:add",
                    app.locale.add_btn.to_string(),
                    true,
                ),
                (
                    Rect::new(x + 152.0, by, 170.0, 38.0),
                    "tasks:toggle",
                    app.locale.complete_btn.to_string(),
                    false,
                ),
                (
                    Rect::new(x + 334.0, by, 190.0, 38.0),
                    "tasks:delete",
                    if form.confirm_delete {
                        "Confirm delete?".to_string()
                    } else {
                        "Delete task".to_string()
                    },
                    false,
                ),
                (
                    Rect::new(x + 536.0, by, 120.0, 38.0),
                    "journal:open",
                    app.locale.journal_title.to_string(),
                    false,
                ),
            ] {
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label.clone())
                        .group(app.locale.tasks_title)
                        .disabled(blocked),
                );
                button(app, text, p, rect, &label, primary_btn);
            }
            if !form.notice.is_empty() {
                text.draw(
                    p,
                    &text.fit(&form.notice, 12.5, width),
                    x,
                    r.bottom() - 76.0,
                    12.5,
                    t.text_muted,
                );
            }
            app.hits.push_semantic(
                primary,
                "tasks:close",
                HitMeta::button(app.locale.close)
                    .group(app.locale.tasks_title)
                    .access_key('c')
                    .disabled(blocked),
            );
            button(app, text, p, primary, app.locale.close, true);
            let _ = cancel;
        }
        Some(Dialog::Journal(form)) => {
            text.draw(
                p,
                app.locale.journal_title,
                r.x() + 28.0,
                r.y() + 44.0,
                20.0,
                t.text,
            );
            let mut hy = r.y() + 66.0;
            for line in text
                .wrap(app.locale.tasks_hint, 12.5, r.width() - 56.0)
                .iter()
                .take(2)
            {
                text.draw(p, line, r.x() + 28.0, hy, 12.5, t.text_muted);
                hy += 18.0;
            }
            let x = r.x() + 28.0;
            let width = r.width() - 56.0;
            let search_r = Rect::new(x, r.y() + 96.0, width, 38.0);
            text.draw(
                p,
                "Search journal",
                search_r.x() + 2.0,
                search_r.y() - 6.0,
                11.5,
                t.text_muted,
            );
            p.rounded_rect(search_r, 9.0, t.dialog_card());
            p.border(search_r, 9.0, 1.0, t.border);
            text.draw(
                p,
                &text.fit(&form.search, 13.5, width - 28.0),
                search_r.x() + 14.0,
                search_r.center().y + 5.0,
                13.5,
                t.text,
            );
            app.hits.push_semantic(
                search_r,
                "journal:search",
                HitMeta::button(format!("Search journal: {}", form.search))
                    .role(ui::Role::TextField)
                    .group(app.locale.journal_title)
                    .disabled(blocked),
            );
            let uids = app.visible_journal_uids();
            let pages = uids.len().div_ceil(6).max(1);
            let page = form.page.min(pages - 1);
            if uids.is_empty() {
                text.draw(
                    p,
                    "No journal entries yet.",
                    x,
                    r.y() + 164.0,
                    13.0,
                    t.text_muted,
                );
            }
            for (slot, uid) in uids.iter().skip(page * 6).take(6).enumerate() {
                let i = page * 6 + slot;
                let Some(entry) = app.journal.iter().find(|e| &e.uid == uid) else {
                    continue;
                };
                let row = Rect::new(x, r.y() + 148.0 + slot as f32 * 44.0, width, 38.0);
                let selected = i == form.selected;
                p.rounded_rect(row, 9.0, if selected { t.control } else { t.dialog_card() });
                p.border(
                    row,
                    9.0,
                    if selected { 1.6 } else { 1.0 },
                    if selected { BRAND } else { t.border },
                );
                text.draw(
                    p,
                    &text.fit(&entry.summary, 13.5, width - 200.0),
                    row.x() + 14.0,
                    row.y() + 17.0,
                    13.5,
                    t.text,
                );
                text.draw(
                    p,
                    &text.fit(&entry.excerpt(80), 11.5, width - 28.0),
                    row.x() + 14.0,
                    row.y() + 32.0,
                    11.5,
                    t.text_muted,
                );
                text.draw_right(
                    p,
                    entry.status.ics_name(),
                    row.right() - 14.0,
                    row.y() + 17.0,
                    12.0,
                    t.text_faint,
                );
                app.hits.push_semantic(
                    row,
                    format!("journal:row:{i}"),
                    HitMeta::button(format!("Journal entry {}", entry.summary))
                        .role(ui::Role::ListItem)
                        .group(app.locale.journal_title)
                        .selected(selected)
                        .disabled(blocked),
                );
            }
            let page_y = r.y() + 424.0;
            for (rect, id, label) in [
                (
                    Rect::new(x, page_y, 150.0, 34.0),
                    "journal:page-prev",
                    format!("Previous ({}/{pages})", page + 1),
                ),
                (
                    Rect::new(x + 162.0, page_y, 120.0, 34.0),
                    "journal:page-next",
                    "Next page".to_string(),
                ),
            ] {
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label.clone())
                        .group(app.locale.journal_title)
                        .disabled(blocked || pages <= 1),
                );
                button(app, text, p, rect, &label, false);
            }
            text.draw(
                p,
                &format!(
                    "{} entr(ies), {} day streak",
                    app.journal.len(),
                    journal_streak_days(&app.journal, app.today)
                ),
                x + 298.0,
                page_y + 22.0,
                12.5,
                t.text_muted,
            );
            let fy = r.y() + 476.0;
            for (rect, id, label, value) in [
                (
                    Rect::new(x, fy, width, 38.0),
                    "journal:title",
                    "New entry title",
                    form.title.clone(),
                ),
                (
                    Rect::new(x, fy + 54.0, width, 38.0),
                    "journal:body",
                    "Entry text",
                    form.body.clone(),
                ),
            ] {
                text.draw(p, label, rect.x() + 2.0, rect.y() - 6.0, 11.5, t.text_muted);
                p.rounded_rect(rect, 9.0, t.dialog_card());
                p.border(rect, 9.0, 1.0, t.border);
                text.draw(
                    p,
                    &text.fit(&value, 13.5, rect.width() - 28.0),
                    rect.x() + 14.0,
                    rect.center().y + 5.0,
                    13.5,
                    t.text,
                );
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(format!("{label}: {value}"))
                        .role(ui::Role::TextField)
                        .group(app.locale.journal_title)
                        .disabled(blocked),
                );
            }
            let by = fy + 106.0;
            for (rect, id, label, primary_btn) in [
                (
                    Rect::new(x, by, 140.0, 38.0),
                    "journal:add",
                    app.locale.add_btn.to_string(),
                    true,
                ),
                (
                    Rect::new(x + 152.0, by, 150.0, 38.0),
                    "journal:publish",
                    app.locale.publish_btn.to_string(),
                    false,
                ),
                (
                    Rect::new(x + 314.0, by, 190.0, 38.0),
                    "journal:delete",
                    if form.confirm_delete {
                        "Confirm delete?".to_string()
                    } else {
                        "Delete entry".to_string()
                    },
                    false,
                ),
                (
                    Rect::new(x + 516.0, by, 140.0, 38.0),
                    "tasks:open",
                    app.locale.tasks_btn.to_string(),
                    false,
                ),
            ] {
                app.hits.push_semantic(
                    rect,
                    id,
                    HitMeta::button(label.clone())
                        .group(app.locale.journal_title)
                        .disabled(blocked),
                );
                button(app, text, p, rect, &label, primary_btn);
            }
            if !form.notice.is_empty() {
                text.draw(
                    p,
                    &text.fit(&form.notice, 12.5, width),
                    x,
                    r.bottom() - 76.0,
                    12.5,
                    t.text_muted,
                );
            }
            app.hits.push_semantic(
                primary,
                "journal:close",
                HitMeta::button(app.locale.close)
                    .group(app.locale.journal_title)
                    .access_key('c')
                    .disabled(blocked),
            );
            button(app, text, p, primary, app.locale.close, true);
            let _ = cancel;
        }
        None => {}
    }
}

// ---------- interaction ----------
/// Pointer clicks resolve through the same semantic registry
/// as keyboard and AT, so the three paths cannot drift.
fn click(app: &mut App, x: f32, y: f32, _w: f32, _h: f32) {
    let pt = Point::new(x, y);
    let entries: Vec<_> = app.hits.entries().collect();
    let Some((id, disabled)) = entries
        .iter()
        .rev()
        .find(|(rect, _, _)| rect.contains(pt))
        .map(|(_, id, meta)| (id.to_string(), meta.disabled))
    else {
        return;
    };
    if disabled {
        if id.as_str() == "dialog:bg" {
            app.activate(&id);
        } else if app.is_syncing() && !id.starts_with("theme:") {
            app.status = app.locale.caldav_syncing.into();
        }
        return;
    }
    app.a11y.pointer_focus(&id);
    app.sync_edit_focus(&id);
    app.activate(&id);
}

// ---------- Calendar -> Mail handoff inbox (Leap-18) ----------

/// Shared handoff inbox: `CRABBY_ITIP_HANDOFF_DIR` when
/// set, else a `crabby-handoff` sibling of this app's data
/// dir (Crabby Mail computes the same sibling from its own
/// data dir). One deterministically named file per
/// reply/invitation, so a second handoff never overwrites
/// a pending first one.
fn itip_handoff_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("CRABBY_ITIP_HANDOFF_DIR") {
        if !dir.is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }
    let data = crabby_calendar::persist::app_data_dir();
    match data.parent() {
        Some(parent) => parent.join("crabby-handoff"),
        None => data.join("crabby-handoff"),
    }
}

/// Write one handoff file into the inbox atomically.
/// Writing sends nothing; Mail reviews and queues it.
fn write_handoff_file(file_name: &str, document: &str) -> Result<std::path::PathBuf, String> {
    let dir = itip_handoff_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(file_name);
    let tmp = dir.join(format!("{file_name}.tmp"));
    std::fs::write(&tmp, document).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

impl App {
    /// Leap-18 in-app Calendar -> Mail: hand one invitation
    /// per attendee to Mail's Scheduling replies inbox from
    /// the event detail dialog. Nothing is sent here.
    fn invite_via_mail_action(&mut self, event_id: &str) {
        let Some(event) = self.store.event(event_id).cloned() else {
            self.status = self.locale.event_no_longer_exists.into();
            return;
        };
        let calendar = self
            .store
            .calendar(&event.calendar_id)
            .cloned()
            .unwrap_or_else(|| Calendar::new(&event.calendar_id, "Calendar", "#F06423"));
        let organizer = if event.organizer.contains('@') {
            event.organizer.clone()
        } else {
            std::env::var("CRABBY_CAL_EMAIL").unwrap_or_default()
        };
        let (handoffs, notes) = build_invite_handoffs(&calendar, &event, &organizer, now_utc());
        if handoffs.is_empty() {
            self.status = notes.join(" ");
            return;
        }
        if self.demo {
            self.status = format!(
                "Demo data: {} invitation(s) would be handed to Crabby Mail's Scheduling replies for review. Nothing was written or sent.",
                handoffs.len()
            );
            return;
        }
        let mut written = 0usize;
        let mut errors = Vec::new();
        for (name, document) in &handoffs {
            match write_handoff_file(name, document) {
                Ok(_) => written += 1,
                Err(e) => errors.push(e),
            }
        }
        self.status = if errors.is_empty() {
            format!(
                "{written} invitation(s) handed to Crabby Mail - open Mail, Scheduling replies, to review and queue. Nothing has been sent.{}",
                if notes.is_empty() {
                    String::new()
                } else {
                    format!(" {}", notes.join(" "))
                }
            )
        } else {
            format!(
                "{written} invitation(s) handed to Crabby Mail; {} failed: {}",
                errors.len(),
                errors.join("; ")
            )
        };
    }
}

/// One Microsoft Graph sync round (Leap-21/22): replay
/// queued GUI writes first (so the read that follows sees
/// them), then delta-sync the default (or first editable)
/// calendar into the configured local calendar, persisting
/// the new delta cursor bound to account/calendar/window.
/// A replay failure stops the round honestly with the
/// queue intact; a full resync merges with pruning.
fn graph_sync_once(
    store: &mut CalendarStore,
    meta: &mut StoreMeta,
    access_token: &str,
    now_unix: i64,
) -> Result<String, String> {
    graph_sync_with_transport(&HttpsGraphTransport, store, meta, access_token, now_unix)
}

fn graph_sync_with_transport(
    transport: &dyn GraphTransport,
    store: &mut CalendarStore,
    meta: &mut StoreMeta,
    access_token: &str,
    now_unix: i64,
) -> Result<String, String> {
    let local_calendar_id = meta
        .caldav
        .as_ref()
        .map(|c| c.local_calendar_id.clone())
        .filter(|id| !id.is_empty())
        .or_else(|| store.calendars.first().map(|c| c.id.clone()))
        .ok_or_else(|| "no local calendar to sync Graph events into".to_string())?;
    let account = meta
        .caldav
        .as_ref()
        .map(|c| c.username.clone())
        .unwrap_or_default();
    let calendars = graph_list_calendars(transport, access_token)?;
    // Prefer the calendar the delta cursor / queued writes
    // already name; otherwise default, then first editable.
    let bound_calendar_id = meta
        .caldav
        .as_ref()
        .map(|c| c.graph_calendar_id.clone())
        .unwrap_or_default();
    let calendar = calendars
        .iter()
        .find(|c| !bound_calendar_id.is_empty() && c.id == bound_calendar_id)
        .or_else(|| calendars.iter().find(|c| c.is_default))
        .or_else(|| calendars.iter().find(|c| c.can_edit))
        .or_else(|| calendars.first())
        .ok_or_else(|| "Microsoft Graph returned no calendars for this account".to_string())?
        .clone();

    // 1. Replay queued GUI writes in order.
    let mut notes: Vec<String> = Vec::new();
    let (mut queue, skipped) = meta
        .caldav
        .as_ref()
        .map(|c| GraphWriteQueue::deserialize(&c.graph_pending_writes))
        .unwrap_or_default();
    if skipped > 0 {
        notes.push(format!(
            "{skipped} unreadable queued Microsoft change(s) dropped"
        ));
    }
    if !queue.is_empty() {
        // Creates queued before the first sync do not know
        // the Graph calendar id yet; bind them now.
        for write in &mut queue.writes {
            if let GraphPendingWrite::Create {
                graph_calendar_id, ..
            } = write
            {
                if graph_calendar_id.is_empty() {
                    *graph_calendar_id = calendar.id.clone();
                }
            }
        }
        let replay = replay_graph_writes(transport, access_token, store, &mut queue);
        notes.push(replay.summary());
        notes.extend(replay.warnings.iter().cloned());
        if let Some(caldav) = &mut meta.caldav {
            caldav.graph_pending_writes = queue.serialize();
            caldav.graph_calendar_id = calendar.id.clone();
        }
        if let Some(error) = replay.error {
            // Queue (minus sent writes) is persisted by the
            // caller through meta; local edits stay queued,
            // never reported as sent.
            return Err(format!("{}; {}", error, notes.join("; ")));
        }
    }

    // 2. Delta-aware read.
    let start = DateTime::from_epoch_seconds_utc(now_unix - 30 * 86_400);
    let end = DateTime::from_epoch_seconds_utc(now_unix + 90 * 86_400);
    let saved = meta.caldav.as_ref().and_then(|c| {
        if c.graph_delta_link.is_empty() {
            None
        } else {
            Some(GraphDeltaState {
                account: c.graph_account.clone(),
                graph_calendar_id: c.graph_calendar_id.clone(),
                local_calendar_id: c.graph_local_calendar_id.clone(),
                delta_link: c.graph_delta_link.clone(),
                window_start_unix: c.graph_window_start_unix,
                window_end_unix: c.graph_window_end_unix,
            })
        }
    });
    let round = graph_fetch_calendar_delta(
        transport,
        access_token,
        &calendar.id,
        &local_calendar_id,
        start,
        end,
        saved.as_ref(),
        &account,
        now_unix,
    )?;
    if let Some(reason) = &round.resync_reason {
        notes.push(reason.clone());
    }
    let new_delta_link = round.fetch.delta_link.clone();
    let report = if round.full_resync {
        // Prune against the window the initial delta query
        // actually read.
        merge_graph_fetch_full(store, round.fetch, &local_calendar_id, start, end)
    } else {
        merge_graph_fetch(store, round.fetch)
    };
    if let Some(caldav) = &mut meta.caldav {
        caldav.graph_account = account;
        caldav.graph_calendar_id = calendar.id.clone();
        caldav.graph_local_calendar_id = local_calendar_id.clone();
        caldav.calendar_name = calendar.name.clone();
        caldav.last_sync_unix = Some(now_unix);
        caldav.last_error = String::new();
        match new_delta_link {
            Some(link) => {
                caldav.graph_delta_link = link;
                if round.full_resync {
                    caldav.graph_window_start_unix = now_unix - 30 * 86_400;
                    caldav.graph_window_end_unix = now_unix + 90 * 86_400;
                }
            }
            None => {
                // No cursor returned: next round is an
                // honest full read, not a stale-token spend.
                caldav.graph_delta_link = String::new();
                notes.push(
                    "Microsoft returned no delta token; next sync re-reads the window".into(),
                );
            }
        }
    }
    let mode = if round.used_delta { "delta" } else { "full" };
    let mut summary = format!("{} ({}, {mode})", report.summary(), calendar.name);
    let mut warnings = report.warnings.clone();
    warnings.extend(notes);
    if !warnings.is_empty() {
        summary.push_str(&format!("; {}", warnings.join("; ")));
    }
    Ok(summary)
}

// ---------- CLI ----------
const HELP: &str = "\
Crabby Calendar — month/week/day/agenda/year calendar on the Crabby UI engine

USAGE:
  crabby-calendar [--theme light|dark|glass] [--view month|week|day|agenda|year]
                  [--date YYYY-MM-DD] [--ics file.ics] [--store store.crabby]
                  [--demo] [--week-start mon|sun] [--locale en|es|fr|de]
  crabby-calendar --render out.png     headless screenshot, then exit
  crabby-calendar --once               print the next 14 days, then exit
  crabby-calendar --export-ics out.ics export calendars to ICS, then exit
  crabby-calendar --jscalendar in.json import JSCalendar (RFC 8984);
                  with --store it merges and persists, alone in memory
  crabby-calendar --export-jscalendar out.json
                  export calendars as JSCalendar Groups, then exit
  crabby-calendar --version            print version and exit (-V too)
  --locale <tag>  UI language en|es|fr|de (a tag like es-ES
                  works; unsupported tags are an error).
                  Overrides CRABBY_LOCALE, then LANG.

By default the app opens your persistent local store
(CRABBY_CAL_DATA_DIR or the per-OS app data dir) and autosaves
every change; a first run creates it with one Personal
calendar. --demo opens clearly-labelled sample data instead
(--render also uses demo data unless --store/--ics is given,
so screenshots never show your events). With --ics alone it
imports that calendar in memory; with --ics and --store (or
the default store via --store) the import merges into the
store, de-duplicated by UID, and persists. CalDAV sync is
configured in the window (Sync card; auth Auto/Basic/Digest/
Bearer); the password/token is held for the session only, or
read from CRABBY_CALDAV_PASSWORD.
Multiple calendars export as out-<calendar-id>.ics files.
Env: CRABBY_CAL_THEME, CRABBY_CAL_RENDER, CRABBY_CAL_VIEW,
CRABBY_LOCALE (UI language, --locale overrides it).
CRABBY_CAL_RENDER_STATE=a11y-focus renders keyboard focus;
caldav-auth renders the CalDAV auth-mode dialog;
graph-queue renders a Microsoft account with queued writes;
drag renders a week timeline mid-drag;
--dialog import renders the ICS import preview;
--dialog conflict renders the editor conflict panel;
--dialog poll|templates|scope renders the Leap-30 dialogs;
--dialog categories|workhours|agenda renders the Leap-31 dialogs;
--dialog resources|sharing32|year32 renders the Leap-32 dialogs;
--dialog picker|attach|planner|escalate renders the Leap-33 dialogs;
--dialog load|focusblocks|rsvp|series renders the Leap-34 dialogs.
detail-invite renders an event with attendees (Invite via
Crabby Mail) for screenshots. Scheduling replies and
invitations are handed to Crabby Mail (Scheduling replies
dialog) for review; Calendar itself sends nothing.
Keys: Tab/Shift+Tab move focus through every control,
arrows move within roving groups (theme/view, day grids,
calendars, events, dialog fields) and otherwise move the
selected day, Enter/Space activates the focused control,
Alt+S/T/M/W/D/A/Y/N jump to search/today/views/New event,
PgUp/PgDn change period, Home = today, type to search,
Ctrl+N = new event, Esc closes.
";

struct Args {
    theme: Option<ThemeChoice>,
    view: Option<ViewKind>,
    date: Option<Date>,
    ics: Option<String>,
    store: Option<String>,
    demo: bool,
    week_start: Option<Weekday>,
    render: Option<String>,
    export_ics: Option<String>,
    jscalendar: Option<String>,
    export_jscalendar: Option<String>,
    once: bool,
    help: bool,
    version: bool,
    locale: Option<LocaleNames>,
    dialog: Option<String>,
    search: Option<String>,
}

fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}
fn parse_view(s: &str) -> Option<ViewKind> {
    match s.to_ascii_lowercase().as_str() {
        "month" => Some(ViewKind::Month),
        "week" => Some(ViewKind::Week),
        "day" => Some(ViewKind::Day),
        "agenda" => Some(ViewKind::Agenda),
        "year" => Some(ViewKind::Year),
        _ => None,
    }
}
fn parse_date(s: &str) -> Option<Date> {
    let mut it = s.split('-');
    Date::new(
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    )
}

fn parse_args<I: Iterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut out = Args {
        theme: None,
        view: None,
        date: None,
        ics: None,
        store: None,
        demo: false,
        week_start: None,
        render: None,
        export_ics: None,
        jscalendar: None,
        export_jscalendar: None,
        once: false,
        help: false,
        version: false,
        locale: None,
        dialog: None,
        search: None,
    };
    let mut it = args.peekable();
    while let Some(arg) = it.next() {
        let mut value = |name: &str, inline: Option<String>| -> Result<String, String> {
            match inline {
                Some(v) => Ok(v),
                None => it.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        match flag.as_str() {
            "--help" | "-h" => out.help = true,
            "--version" | "-V" => out.version = true,
            "--locale" => {
                let v = value("--locale", inline)?;
                out.locale = Some(
                    LocaleNames::try_from_tag(&v)
                        .ok_or_else(|| format!("unsupported --locale {v:?} (en|es|fr|de)"))?,
                );
            }
            "--once" => out.once = true,
            "--theme" => {
                let v = value("--theme", inline)?;
                out.theme = Some(parse_theme(&v).ok_or_else(|| format!("unknown theme {v:?}"))?);
            }
            "--view" => {
                let v = value("--view", inline)?;
                out.view = Some(parse_view(&v).ok_or_else(|| format!("unknown view {v:?}"))?);
            }
            "--date" => {
                let v = value("--date", inline)?;
                out.date = Some(
                    parse_date(&v).ok_or_else(|| format!("bad date {v:?} (want YYYY-MM-DD)"))?,
                );
            }
            "--ics" => out.ics = Some(value("--ics", inline)?),
            "--store" => out.store = Some(value("--store", inline)?),
            "--demo" => out.demo = true,
            "--week-start" => {
                let v = value("--week-start", inline)?;
                out.week_start = Some(match v.to_ascii_lowercase().as_str() {
                    "mon" | "monday" => Weekday::Mon,
                    "sun" | "sunday" => Weekday::Sun,
                    _ => return Err(format!("unknown week start {v:?} (want mon|sun)")),
                });
            }
            // Screenshot-QA helpers: open a dialog / prefill search.
            "--dialog" => out.dialog = Some(value("--dialog", inline)?),
            "--search" => out.search = Some(value("--search", inline)?),
            "--render" => out.render = Some(value("--render", inline)?),
            "--export-ics" => out.export_ics = Some(value("--export-ics", inline)?),
            "--jscalendar" => out.jscalendar = Some(value("--jscalendar", inline)?),
            "--export-jscalendar" => {
                out.export_jscalendar = Some(value("--export-jscalendar", inline)?)
            }
            other => return Err(format!("unknown argument {other:?} (see --help)")),
        }
    }
    Ok(out)
}

fn build_app(args: &Args) -> Result<App, String> {
    let locale = args.locale.unwrap_or_else(LocaleNames::from_env);
    let today = args.date.unwrap_or_else(today_utc);
    // --render is deterministic demo data unless the caller
    // explicitly names a store/import, so screenshots never
    // show the user's real events.
    let render_demo = args.render.is_some()
        && args.store.is_none()
        && args.ics.is_none()
        && args.jscalendar.is_none();
    let use_demo = args.demo || render_demo;
    if use_demo && (args.store.is_some() || args.ics.is_some() || args.jscalendar.is_some()) {
        return Err("--demo cannot combine with --store/--ics/--jscalendar".into());
    }
    let store_path: Option<std::path::PathBuf> = if use_demo {
        None
    } else if let Some(path) = &args.store {
        Some(std::path::PathBuf::from(path))
    } else if args.ics.is_some() || args.jscalendar.is_some() {
        None // Import-only session stays in memory, labelled below.
    } else {
        Some(default_store_path())
    };

    let (mut store, mut meta, demo, mut status) = if use_demo {
        (demo_store(today), StoreMeta::default(), true, String::new())
    } else if let Some(path) = &store_path {
        if path.exists() {
            let (store, meta) = load_store_with_meta(path)
                .map_err(|e| format!("cannot load store {}: {e}", path.display()))?;
            let n = store.events.len();
            (
                store,
                meta,
                false,
                locale.fill(
                    locale.loaded_events_template,
                    &[&n.to_string(), &path.display().to_string()],
                ),
            )
        } else {
            let mut store = CalendarStore::new();
            store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
            save_store_with_meta(&store, &StoreMeta::default(), path)
                .map_err(|e| format!("cannot create store {}: {e}", path.display()))?;
            (
                store,
                StoreMeta::default(),
                false,
                locale.fill(
                    locale.new_store_template,
                    &[&path.display().to_string(), locale.new_event],
                ),
            )
        }
    } else {
        (
            CalendarStore::new(),
            StoreMeta::default(),
            false,
            String::new(),
        )
    };

    if let Some(path) = &args.ics {
        // Bounded import read: refuse an oversized file before
        // reading it into memory (parse_ics enforces the same cap).
        let size = std::fs::metadata(path)
            .map_err(|e| format!("cannot read {path}: {e}"))?
            .len();
        if size > crabby_calendar::ics::MAX_ICS_BYTES as u64 {
            return Err(format!(
                "{path}: ICS file is {size} bytes, over the {}-byte import limit",
                crabby_calendar::ics::MAX_ICS_BYTES
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        // Leap-15: scheduling messages (METHOD:...) go through
        // the iTIP inbox — SEQUENCE ordering, organizer checks,
        // RSVP recording — instead of plain import.
        if crabby_calendar::extract_method(&text).is_some() {
            if store.calendar("imported").is_none() {
                store.add_calendar(Calendar::new("imported", "Imported", "#2563EB"));
            }
            let my_address = std::env::var("CRABBY_CAL_EMAIL").unwrap_or_default();
            let outcomes =
                crabby_calendar::apply_itip(&mut store, &text, "imported", &my_address, now_utc())
                    .map_err(|e| format!("{path}: {e}"))?;
            // Leap-16: a built reply document is not a sent
            // reply. Calendar has no mail transport, so the
            // status carries the transport gate explicitly
            // instead of silently dropping reply_ics.
            status = outcomes
                .iter()
                .map(|o| {
                    let plan =
                        crabby_calendar::plan_reply_transport(o, &my_address, false, false, 0);
                    crabby_calendar::outcome_status_line(o, &plan)
                })
                .collect::<Vec<_>>()
                .join("; ");
            // Leap-17/18: write the reply handoff for Crabby
            // Mail to consume into its Outbox (review +
            // confirm there). Leap-18 writes one
            // deterministically named file per reply into
            // the shared handoff inbox, so a second reply
            // never overwrites a pending first one;
            // CRABBY_ITIP_HANDOFF still pins a single file.
            // Writing the handoff sends nothing.
            for outcome in &outcomes {
                if let Some(handoff) = crabby_calendar::build_reply_handoff(outcome, &my_address, 0)
                {
                    let written = if let Ok(path) = std::env::var("CRABBY_ITIP_HANDOFF") {
                        let path = std::path::PathBuf::from(path);
                        std::fs::write(&path, &handoff)
                            .map(|()| path)
                            .map_err(|e| e.to_string())
                    } else {
                        // Name from the payload identity, the
                        // same FNV Mail dedupes on.
                        let method = crabby_calendar::extract_method(
                            outcome.reply_ics.as_deref().unwrap_or(""),
                        )
                        .map(|m| m.ics_name())
                        .unwrap_or("REPLY");
                        let name = crabby_calendar::handoff_file_name(
                            method,
                            &outcome.uid,
                            outcome.reply_to.as_deref().unwrap_or(""),
                            outcome.reply_ics.as_deref().unwrap_or(""),
                        );
                        write_handoff_file(&name, &handoff)
                    };
                    match written {
                        Ok(path) => {
                            status = format!(
                                "{status}; reply handoff written to {} - open Crabby Mail, Scheduling replies, to review and queue (nothing sent)",
                                path.display()
                            );
                        }
                        Err(e) => {
                            status = format!("{status}; could not write reply handoff: {e}");
                        }
                    }
                }
            }
            if let Some(path) = &store_path {
                save_store_with_meta(&store, &meta, path)
                    .map_err(|e| format!("cannot save store {}: {e}", path.display()))?;
            }
        } else {
            let mut imp = parse_ics(&text, "imported", "Imported", "#2563EB")
                .map_err(|e| format!("{path}: {e}"))?;
            // VAVAILABILITY documents persist in store meta
            // (dedupe by UID, imported copy wins).
            if !imp.availability.is_empty() {
                let mut docs = parse_vavailability(&meta.availability_ics);
                for doc in imp.availability.drain(..) {
                    if let Some(existing) = docs.iter_mut().find(|d| d.uid == doc.uid) {
                        *existing = doc;
                    } else {
                        docs.push(doc);
                    }
                }
                meta.availability_ics = write_vavailability_ics(&docs, DateTime::midnight(today));
            }
            if store_path.is_some() {
                let report = merge_import(&mut store, imp);
                for warning in &report.warnings {
                    eprintln!("crabby-calendar: {warning}");
                }
                status = locale.fill(
                    locale.imported_store_template,
                    &[
                        &report.added.to_string(),
                        &report.updated.to_string(),
                        &if report.warnings.is_empty() {
                            String::new()
                        } else {
                            format!("; {}", report.warnings.join("; "))
                        },
                    ],
                );
                if let Some(path) = &store_path {
                    save_store_with_meta(&store, &meta, path)
                        .map_err(|e| format!("cannot save store {}: {e}", path.display()))?;
                }
            } else {
                for warning in &imp.warnings {
                    eprintln!("crabby-calendar: {warning}");
                }
                let name = imp.calendar.name.clone();
                let n = imp.events.len();
                store.add_calendar(imp.calendar);
                for event in imp.events {
                    store.add_event(event);
                }
                status = locale.fill(locale.imported_memory_template, &[&n.to_string(), &name]);
            }
        }
    }

    if let Some(path) = &args.jscalendar {
        // Leap-22 JSCalendar (RFC 8984) import surface:
        // bounded read, dedupe by event id, conversion
        // losses reported instead of silently dropped.
        let size = std::fs::metadata(path)
            .map_err(|e| format!("cannot read {path}: {e}"))?
            .len();
        if size > MAX_JSCAL_BYTES as u64 {
            return Err(format!(
                "{path}: JSCalendar file is {size} bytes, over the {MAX_JSCAL_BYTES}-byte import limit"
            ));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        if store.calendar("imported").is_none() {
            store.add_calendar(Calendar::new("imported", "Imported", "#2563EB"));
        }
        let report = import_jscalendar(&text, "imported").map_err(|e| format!("{path}: {e}"))?;
        for loss in &report.losses {
            eprintln!("crabby-calendar: JSCalendar loss: {loss}");
        }
        let mut added = 0usize;
        let mut skipped = 0usize;
        for event in report.events {
            if event.id.is_empty() || store.event(&event.id).is_some() {
                skipped += 1;
                continue;
            }
            store.add_event(event);
            added += 1;
        }
        status = format!(
            "Imported {added} JSCalendar event(s) ({skipped} duplicate(s) skipped{})",
            if report.losses.is_empty() {
                String::new()
            } else {
                format!("; losses: {}", report.losses.join("; "))
            }
        );
        if let Some(path) = &store_path {
            save_store_with_meta(&store, &meta, path)
                .map_err(|e| format!("cannot save store {}: {e}", path.display()))?;
        }
    }

    if let Some(week_start) = args.week_start {
        meta.week_start = week_start;
    }
    let reminder_engine = if meta.reminder_state.is_empty() {
        ReminderEngine::new()
    } else {
        ReminderEngine::deserialize(&meta.reminder_state).unwrap_or_default()
    };
    let initial_presence = if meta.presence.is_empty() {
        PresenceProfile::default()
    } else {
        parse_presence(&meta.presence).unwrap_or_default()
    };
    let default_calendar_id = store
        .calendars
        .first()
        .map(|c| c.id.clone())
        .unwrap_or_default();
    let initial_tasks = if meta.tasks_ics.is_empty() {
        Vec::new()
    } else {
        parse_tasks(&meta.tasks_ics, &default_calendar_id)
    };
    let initial_journal = if meta.journal_ics.is_empty() {
        Vec::new()
    } else {
        parse_journal(&meta.journal_ics, &default_calendar_id)
    };
    let initial_presence_publish = if meta.presence_publish.is_empty() {
        PresencePublishPolicy::default()
    } else {
        PresencePublishPolicy::parse(&meta.presence_publish).unwrap_or_default()
    };
    let initial_webcal = WebCalSubscription::parse_all(&meta.webcal_subscriptions);
    // Leap-30 polls/templates re-validated on load.
    let initial_polls = parse_polls(&meta.polls_json);
    let initial_templates = parse_templates(&meta.templates_json);
    // Leap-31 category book / working hours re-validated.
    let initial_categories = CategoryBook::deserialize(&meta.categories_json).0;
    let initial_working_hours = WorkingHoursBook::deserialize(&meta.working_hours_json).0;
    let initial_resources = ResourceBook::deserialize(&meta.resources_json).0;
    let initial_sharing_book = SharingBook::deserialize(&meta.sharing_json).0;
    let initial_leap33 = crabby_calendar::Leap33State::deserialize(&meta.leap33_json).0;
    let initial_shares = if meta.shares.is_empty() {
        ShareList::new()
    } else {
        ShareList::from_text(&meta.shares).unwrap_or_default()
    };
    let caldav_session = meta
        .caldav
        .as_ref()
        .filter(|c| !c.sync_session.is_empty())
        .and_then(|c| SyncSession::deserialize(&c.sync_session).ok())
        .unwrap_or_default();
    let caldav_password = std::env::var("CRABBY_CALDAV_PASSWORD").unwrap_or_default();

    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_CAL_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .unwrap_or(ThemeChoice::Light);
    let view = args
        .view
        .or_else(|| {
            std::env::var("CRABBY_CAL_VIEW")
                .ok()
                .and_then(|v| parse_view(&v))
        })
        .unwrap_or(ViewKind::Month);
    let next_id = store
        .events
        .iter()
        .filter_map(|e| {
            e.id.strip_prefix("crabby-")?
                .split('@')
                .next()?
                .parse::<u32>()
                .ok()
        })
        .max()
        .unwrap_or(1000)
        .max(1000);
    let a11y = SuiteA11y::load();
    let mut app = App {
        theme: a11y.theme(choice.kind()),
        store,
        view,
        focus: today,
        today,
        query: String::new(),
        hover: Point::new(-100.0, -100.0),
        dialog: None,
        status,
        demo,
        next_id,
        store_path,
        meta,
        reminder_engine,
        due_reminders: Vec::new(),
        caldav_session,
        caldav_password,
        caldav_oauth_vault: None,
        sync_rx: None,
        graph_delete_armed: None,
        hits: suite::Hits::default(),
        a11y,
        a11y_shared: ui::A11yShared::new(),
        editing: true,
        pending_focus: None,
        win_w: 1280.0,
        win_h: 800.0,
        locale,
        drag: None,
        timeline_geom: None,
        shares: initial_shares,
        split_armed: None,
        presence: initial_presence,
        tasks: initial_tasks,
        journal: initial_journal,
        presence_publish: initial_presence_publish,
        webcal_subscriptions: initial_webcal,
        polls: initial_polls,
        templates: initial_templates,
        leap30: None,
        category_book: initial_categories,
        working_hours: initial_working_hours,
        leap31: None,
        leap32: None,
        resources: initial_resources,
        sharing_book: initial_sharing_book,
        leap33: None,
        leap33_state: initial_leap33,
        leap34: None,
        webcal_rx: None,
    };
    if let Some(q) = &args.search {
        app.query = q.clone();
    }
    match args.dialog.as_deref() {
        Some("new") => app.open_new_event(),
        Some("calendar") => app.open_edit_calendar(0),
        Some("sharing") => {
            // Screenshot QA: sharing dialog with demo grants
            // (render/demo only; nothing is shared anywhere).
            if let Some(cal) = app.store.calendars.first().cloned() {
                let now = now_utc().epoch_seconds_as_utc();
                app.shares.grant(&cal.id, "maya@example.com", SharePermission::Editor, now, None);
                app.shares.grant(
                    &cal.id,
                    "sam@example.com",
                    SharePermission::FreeBusyOnly,
                    now,
                    Some(now + 90 * 86_400),
                );
            }
            app.open_sharing();
            if let Some(Dialog::Sharing(form)) = &mut app.dialog {
                form.grantee = "alex@example.com".into();
                form.permission = SharePermission::Viewer;
            }
            app.status = "Screenshot demo: sharing, nothing shared anywhere".into();
        }
        Some("presence") => app.seed_demo_presence(),
        Some("tasks") => app.seed_demo_tasks(),
        Some("journal") => {
            app.seed_demo_tasks();
            app.open_journal();
        }
        Some("caldav") => app.open_caldav(),
        Some("subscriptions") => app.seed_demo_subscriptions(),
        Some("import") => app.seed_demo_import_preview(),
        Some("poll") => app.seed_demo_poll(),
        Some("templates") => app.seed_demo_templates(),
        Some("scope") => app.seed_demo_scope(),
        Some("categories") => app.seed_demo_categories(),
        Some("workhours") => app.seed_demo_workhours(),
        Some("agenda") => app.seed_demo_agenda(),
        Some("resources") => app.seed_demo_resources(),
        Some("sharing32") => app.seed_demo_sharing32(),
        Some("year32") => app.seed_demo_year32(),
        Some("picker") => app.seed_demo_picker(),
        Some("attach") => app.seed_demo_attach_search(),
        Some("planner") => app.seed_demo_planner(),
        Some("escalate") => app.seed_demo_escalate(),
        Some("load") => app.seed_demo_load(),
        Some("focusblocks") => app.seed_demo_focusblocks(),
        Some("rsvp") => app.seed_demo_rsvp(),
        Some("series") => app.seed_demo_series(),
        Some("conflict") => {
            // Screenshot QA: new-event form on a slot that
            // overlaps the first timed demo event of the focus
            // day, so the conflict banner + suggestions render.
            let from = DateTime::midnight(app.focus);
            let occ = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day);
            app.open_new_event();
            if let (Some(occ), Some(Dialog::New(form))) = (occ, &mut app.dialog) {
                form.title = "Planning session".into();
                form.date = occ.start.date;
                form.start_hour = occ.start.time.hour;
                form.start_minute = occ.start.time.minute;
                form.duration_minutes = 60;
                form.all_day = false;
                form.busy = true;
                form.event_timezone = TimeZone::named("America/New_York");
            }
            app.status = "Conflict panel (screenshot demo)".into();
        }
        Some("reminder") => {
            // Screenshot QA: surface the next upcoming reminder.
            let from = DateTime::midnight(app.focus);
            if let Some(due) = app
                .store
                .reminders_between(from, from.add_days(7))
                .into_iter()
                .next()
            {
                app.due_reminders = vec![due];
            }
        }
        Some("repeat") => {
            // Screenshot QA: edit form with a populated VALARM
            // REPEAT/DURATION schedule (2 more times, 5 minutes
            // apart) on the first timed event of the focus day.
            let from = DateTime::midnight(app.focus);
            if let Some(occ) = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day)
            {
                app.open_edit_event(&occ.event_id);
                if let Some(Dialog::New(form)) = &mut app.dialog {
                    if form.repeat_count.trim().is_empty() {
                        form.reminder_minutes = Some(15);
                        form.repeat_count = "2".into();
                        form.repeat_interval_amount = "5".into();
                        form.repeat_interval_unit = RepeatUnit::Minutes;
                    }
                    form.field = 1;
                    form.page = 1;
                }
            }
        }
        Some("absolute") => {
            // Screenshot QA: edit form for an event carrying an
            // absolute (single-instant) reminder with a repeat
            // schedule, in UTC form. The first timed demo event
            // of the focus day (in a UTC-05:00 fixed zone) gains
            // an alarm 30 minutes before its start in UTC,
            // repeating twice more
            // every 5 minutes; Upcoming Reminders shows the
            // firings behind the dialog.
            let from = DateTime::midnight(app.focus);
            if let Some(occ) = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day)
            {
                if let Some(event) = app.store.events.iter_mut().find(|e| e.id == occ.event_id) {
                    let at = occ.start.add_minutes(5 * 60 - 30);
                    event
                        .reminders
                        .push(Reminder::display_at(at, TimeZone::utc()).with_repeat(2, 300));
                }
                app.open_edit_event(&occ.event_id);
                if let Some(Dialog::New(form)) = &mut app.dialog {
                    form.field = 3;
                    form.page = 1;
                }
            }
        }
        Some("weekno") => {
            // Screenshot QA: detail dialog for a BYWEEKNO yearly
            // rule (every Monday in week 20, the RFC 5545
            // example). The first timed demo event of the focus
            // day becomes that series, so rendering on the week-20
            // Monday (e.g. --date 2027-05-17) shows the occurrence
            // in the month grid and "Every year on Mon in week 20
            // of the year" in the dialog's Repeats row.
            let from = DateTime::midnight(app.focus);
            if let Some(occ) = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day)
            {
                if let Some(event) = app.store.events.iter_mut().find(|e| e.id == occ.event_id) {
                    event.title = "Week 20 planning".into();
                    event.location = "Boardroom".into();
                    event.description =
                        "Annual planning, anchored to week 20 rather than a calendar date."
                            .into();
                    let mut rule = RecurrenceRule::new(Frequency::Yearly);
                    rule.by_week_no = vec![20];
                    rule.by_weekday = vec![WeekdayRule::every(Weekday::Mon)];
                    event.recurrence = Some(rule);
                    event.exdates.clear();
                    event.rdates.clear();
                }
                app.dialog = Some(Dialog::Detail {
                    event_id: occ.event_id,
                    occurrence_start: occ.start,
                });
            }
        }
        Some("byhour") => {
            // Screenshot QA: detail dialog for a BYHOUR/BYMINUTE
            // daily rule (twice-daily checks at 09:00 and 17:30).
            // The first timed demo event of the focus day becomes
            // that series, so the dialog's Repeats row shows the
            // expanded times of day.
            let from = DateTime::midnight(app.focus);
            if let Some(occ) = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day)
            {
                if let Some(event) = app.store.events.iter_mut().find(|e| e.id == occ.event_id) {
                    event.title = "Twice-daily checks".into();
                    event.location = "Operations".into();
                    event.description =
                        "Morning and evening checks, one series at two times of day.".into();
                    let mut rule = RecurrenceRule::new(Frequency::Daily);
                    rule.by_hour = vec![9, 17];
                    rule.by_minute = vec![0, 30];
                    rule.by_set_pos = vec![1, -1];
                    event.recurrence = Some(rule);
                    event.exdates.clear();
                    event.rdates.clear();
                }
                app.dialog = Some(Dialog::Detail {
                    event_id: occ.event_id,
                    occurrence_start: occ.start,
                });
            }
        }
        Some("detail") | Some("edit") => {
            let from = DateTime::midnight(app.focus);
            if let Some(occ) = app
                .store
                .occurrences_between(from, from.add_days(1))
                .into_iter()
                .find(|o| !o.all_day)
            {
                if args.dialog.as_deref() == Some("edit") {
                    app.open_edit_event(&occ.event_id);
                } else {
                    app.dialog = Some(Dialog::Detail {
                        event_id: occ.event_id,
                        occurrence_start: occ.start,
                    });
                }
            }
        }
        Some(other) => {
            return Err(format!(
                "unknown --dialog {other:?} (want new|detail|edit|repeat|absolute|weekno|byhour|caldav|reminder|calendar|sharing|presence|tasks|journal|subscriptions|import|conflict)"
            ))
        }
        None => {}
    }
    Ok(app)
}

fn print_once(app: &App) {
    println!(
        "Crabby Calendar — {}{}",
        app.period_title(),
        if app.demo {
            format!(" {}", app.locale.demo_data_note)
        } else {
            String::new()
        }
    );
    for day in agenda_view(&app.store, app.focus, 14, app.today) {
        println!(
            "\n{} {} {} {}",
            app.locale.weekday_long(day.date.weekday()),
            day.date.day,
            app.locale.months_short[(day.date.month - 1) as usize],
            day.date.year
        );
        for occ in &day.occurrences {
            let when = if occ.all_day {
                app.locale.all_day.to_string()
            } else {
                format!("{} – {}", occ.start.time.hhmm(), occ.end.time.hhmm())
            };
            let loc = if occ.location.is_empty() {
                String::new()
            } else {
                format!("  @ {}", occ.location)
            };
            println!("  {when:<15} {}{loc}", occ.title);
        }
    }
    let from = DateTime::midnight(app.focus);
    let due = app.store.reminders_between(from, from.add_days(7));
    if !due.is_empty() {
        println!("\n{}", app.locale.reminders_next_7_heading);
        for r in &due {
            println!(
                "  {} {}  {} ({})",
                r.trigger.date.iso(),
                r.trigger.time.hhmm(),
                r.title,
                r.label()
            );
        }
    }
}

/// Write `contents` to `path` atomically: a unique temp file in
/// the same directory, fsynced, then renamed over the target, so
/// a crash or full disk mid-export never truncates the previous
/// export. The temp file is removed on failure.
fn write_file_atomic(path: &str, contents: &str) -> Result<(), String> {
    use std::io::Write as _;
    let target = std::path::Path::new(path);
    let dir = target
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".into());
    let tmp = dir.join(format!(".{name}.crabby-tmp-{}", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, target)
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {path}: {e}"));
    }
    Ok(())
}

fn export_ics(app: &App, path: &str) -> Result<(), String> {
    let stamp = now_utc();
    if app.store.calendars.len() == 1 {
        let cal = &app.store.calendars[0];
        write_file_atomic(path, &write_ics(cal, &app.store.events, stamp))?;
        println!("exported {} to {path}", cal.name);
        return Ok(());
    }
    let (stem, ext) = match path.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{e}")),
        None => (path.to_string(), ".ics".to_string()),
    };
    for cal in &app.store.calendars {
        let file = format!("{stem}-{}{ext}", cal.id);
        write_file_atomic(&file, &write_ics(cal, &app.store.events, stamp))?;
        println!("exported {} to {file}", cal.name);
    }
    Ok(())
}

/// Leap-22: export each calendar as a JSCalendar Group
/// document (RFC 8984), mirroring `--export-ics` file
/// naming when more than one calendar exists.
fn export_jscalendar(app: &App, path: &str) -> Result<(), String> {
    if app.store.calendars.len() == 1 {
        let cal = &app.store.calendars[0];
        let events: Vec<Event> = app
            .store
            .events
            .iter()
            .filter(|e| e.calendar_id == cal.id)
            .cloned()
            .collect();
        write_file_atomic(path, &export_jscalendar_group(&events, &cal.name))?;
        println!("exported {} ({} events) to {path}", cal.name, events.len());
        return Ok(());
    }
    let (stem, ext) = match path.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{e}")),
        None => (path.to_string(), ".json".to_string()),
    };
    for cal in &app.store.calendars {
        let events: Vec<Event> = app
            .store
            .events
            .iter()
            .filter(|e| e.calendar_id == cal.id)
            .cloned()
            .collect();
        let file = format!("{stem}-{}{ext}", cal.id);
        write_file_atomic(&file, &export_jscalendar_group(&events, &cal.name))?;
        println!("exported {} ({} events) to {file}", cal.name, events.len());
    }
    Ok(())
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    let (w, h) = (1280u32, 800u32);
    let mut fb = Framebuffer::new(w, h);
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("detail-invite") {
        // Open the demo event with attendees so the Invite
        // via Crabby Mail action renders. Demo data only.
        if let Some(event) = app
            .store
            .events
            .iter()
            .find(|e| !e.attendees.is_empty())
            .cloned()
        {
            app.dialog = Some(Dialog::Detail {
                event_id: event.id.clone(),
                occurrence_start: event.start,
            });
            app.status =
                "Invite attendees via Crabby Mail (screenshot demo, nothing is sent).".into();
        }
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("caldav-auth") {
        // CalDAV dialog in Bearer mode: blank token mints
        // from the shared OAuth vault (Leap-20).
        // Demo values only; nothing is contacted.
        app.dialog = Some(Dialog::CalDav(CalDavForm {
            server_url: "https://apidata.googleusercontent.com/caldav/v2/".into(),
            username: "ada@gmail.com".into(),
            password: String::new(),
            auth_mode: DavAuthMode::Bearer,
            field: 0,
            local_calendar_idx: 0,
        }));
        app.status = "Bearer: blank token mints from shared keychain sign-in (demo)".into();
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("presence-publish") {
        app.seed_demo_presence();
        app.presence_publish = PresencePublishPolicy {
            enabled: true,
            audience: "team".into(),
            include_location: true,
            include_focus: true,
            include_ooo: true,
            include_freebusy: true,
            horizon_days: 14,
            ..Default::default()
        };
        if let Some(Dialog::Presence(form)) = &mut app.dialog {
            form.publish_page = true;
            form.audience = "team".into();
            form.notice = "Publish gates preview (screenshot demo, nothing is sent).".into();
        }
        app.status = "Presence publish gates (screenshot demo)".into();
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("subscriptions") {
        app.seed_demo_subscriptions();
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("caldav-components") {
        // CalDAV dialog with tasks/journal component sync
        // note (Leap-27). Demo values only.
        app.seed_demo_tasks();
        app.dialog = Some(Dialog::CalDav(CalDavForm {
            server_url: "https://dav.example.com/cal/personal/".into(),
            username: "ada@example.com".into(),
            password: String::new(),
            auth_mode: DavAuthMode::Auto,
            field: 0,
            local_calendar_idx: 0,
        }));
        app.status = "Tasks and journal sync with events when supported (screenshot demo).".into();
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("graph-queue") {
        // Microsoft account with queued GUI writes waiting
        // for the next sync round. Demo values only;
        // nothing is contacted and no token exists here.
        let mut queue = GraphWriteQueue::default();
        queue.enqueue(GraphPendingWrite::Create {
            local_event_id: "demo-local".into(),
            graph_calendar_id: "demo-calendar".into(),
            title: "Planning sync".into(),
            body_json: "{}".into(),
        });
        queue.enqueue(GraphPendingWrite::Delete {
            local_event_id: "graph:demo".into(),
            graph_event_id: "demo".into(),
            title: "Old review".into(),
        });
        app.meta.caldav = Some(CalDavMeta {
            server_url: "https://graph.microsoft.com/v1.0".into(),
            username: "ada@outlook.com".into(),
            calendar_name: "Calendar".into(),
            local_calendar_id: app
                .store
                .calendars
                .first()
                .map(|c| c.id.clone())
                .unwrap_or_default(),
            auth_mode: "bearer".into(),
            graph_account: "ada@outlook.com".into(),
            graph_pending_writes: queue.serialize(),
            ..CalDavMeta::default()
        });
        app.status = app.locale.fill(
            app.locale.graph_queued_template,
            &[&app.graph_pending_count().to_string()],
        );
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("drag") {
        // Leap-24: week timeline mid-drag. Warm draw caches
        // geometry, then seed a moved drag ghost on a demo
        // timed event. Demo data only; nothing is saved.
        app.view = ViewKind::Week;
        draw(app, text, &mut fb, w as f32, h as f32, 1.0);
        let wv = week_view(&app.store, app.focus, app.week_start(), app.today);
        'seed: for day in &wv.days {
            for block in &day.blocks {
                let occ = &block.occurrence;
                if occ.is_recurring || occ.all_day {
                    continue;
                }
                let target_date = day.date.add_days(1);
                app.drag = Some(EventDrag {
                    event_id: occ.event_id.clone(),
                    title: occ.title.clone(),
                    calendar_id: occ.calendar_id.clone(),
                    orig_start: occ.start,
                    orig_end: occ.end,
                    mode: DragMode::Move,
                    grab_offset_minutes: 0,
                    start_pt: Point::new(0.0, 0.0),
                    current_pt: Point::new(0.0, 0.0),
                    target_date,
                    target_minute: occ.start.time.minutes_since_midnight() + 120,
                    moved: true,
                    refusal: None,
                });
                app.status = "Dragging to reschedule (screenshot demo, nothing is saved)".into();
                break 'seed;
            }
        }
    }
    if std::env::var("CRABBY_CAL_RENDER_STATE").as_deref() == Ok("a11y-focus") {
        app.status = "Focus: New event (Tab moves)".into();
        // Warm draw registers the controls; Tab through to
        // New event so the ring is visible.
        draw(app, text, &mut fb, w as f32, h as f32, 1.0);
        for _ in 0..24 {
            if app.a11y.focused_id() == Some("new-event") {
                break;
            }
            app.handle_nav_key(Key::Tab, Modifiers::NONE);
        }
    }
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    std::fs::write(path, png).expect("write screenshot png");
    println!("rendered {path} ({w}x{h})");
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-calendar: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.version {
        println!("crabby-calendar {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let mut app = match build_app(&args) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("crabby-calendar: {e}");
            std::process::exit(1);
        }
    };
    if args.once {
        print_once(&app);
        return;
    }
    if let Some(path) = &args.export_ics {
        if let Err(e) = export_ics(&app, path) {
            eprintln!("crabby-calendar: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(path) = &args.export_jscalendar {
        if let Err(e) = export_jscalendar(&app, path) {
            eprintln!("crabby-calendar: {e}");
            std::process::exit(1);
        }
        return;
    }
    let text = Text::load();
    if let Some(path) = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_CAL_RENDER").ok())
    {
        render_png(&mut app, &text, &path);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Calendar".into(),
        width: 1280,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-calendar: {e}");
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
            ui::atspi_server::AtspiConfig::from_env("Crabby Calendar"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    let mut first_frame = true;
    loop {
        let mut dirty = first_frame
            || app.poll_a11y_commands()
            || app.poll_caldav_sync()
            || app.poll_webcal()
            || app.poll_reminders()
            || app.is_syncing();
        first_frame = false;
        let event = window.next_event(Duration::from_millis(250));
        if event.is_some() {
            dirty = true;
        }
        match event {
            Some(WindowEvent::Close) => break,
            Some(WindowEvent::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(WindowEvent::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                app.drag_update(app.hover);
            }
            Some(WindowEvent::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                if !app.drag_begin(Point::new(x as f32, y as f32)) {
                    click(&mut app, x as f32, y as f32, w as f32, h as f32);
                }
            }
            Some(WindowEvent::MouseUp {
                button: MouseButton::Left,
                ..
            }) => {
                if let Some(pt) = app.drag_finish() {
                    click(&mut app, pt.x, pt.y, w as f32, h as f32);
                }
            }
            Some(WindowEvent::Wheel { delta_y, .. }) => {
                if app.dialog.is_none() {
                    app.step_period(if delta_y > 0.0 { 1 } else { -1 });
                }
            }
            Some(WindowEvent::Text(s)) if app.editing && app.leap33.is_some() => {
                if let Some(dialog) = &mut app.leap33 {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    dialog.state_mut().text.push_str(&filtered);
                }
            }
            Some(WindowEvent::Text(s)) if app.editing => match &mut app.dialog {
                Some(Dialog::New(form)) => match form.field {
                    // Repeat count / interval amount: digits
                    // only, length-capped; range validation is
                    // live in the dialog hint and enforced on
                    // save against the core caps.
                    1 => {
                        for c in s.chars().filter(|c| c.is_ascii_digit()) {
                            if form.repeat_count.len() < 4 {
                                form.repeat_count.push(c);
                            }
                        }
                    }
                    2 => {
                        for c in s.chars().filter(|c| c.is_ascii_digit()) {
                            if form.repeat_interval_amount.len() < 7 {
                                form.repeat_interval_amount.push(c);
                            }
                        }
                    }
                    3 => {
                        // Absolute instant: digits and the
                        // date/time separators only.
                        for c in s
                            .chars()
                            .filter(|c| c.is_ascii_digit() || matches!(c, '-' | ' ' | ':'))
                        {
                            if form.abs_at.len() < 19 {
                                form.abs_at.push(c);
                            }
                        }
                        form.convert_note.clear();
                    }
                    4 => {
                        for c in s.chars().filter(|c| c.is_ascii_digit()) {
                            if form.abs_repeat_count.len() < 4 {
                                form.abs_repeat_count.push(c);
                            }
                        }
                    }
                    5 => {
                        for c in s.chars().filter(|c| c.is_ascii_digit()) {
                            if form.abs_repeat_interval_amount.len() < 7 {
                                form.abs_repeat_interval_amount.push(c);
                            }
                        }
                    }
                    6 => form.location.push_str(&s),
                    7 => form.description.push_str(&s),
                    8 => form.attendees.push_str(&s),
                    _ => form.title.push_str(&s),
                },
                Some(Dialog::Detail { .. }) => {}
                Some(Dialog::Sharing(form)) => {
                    form.grantee
                        .push_str(&s.chars().filter(|c| !c.is_control()).collect::<String>());
                }
                Some(Dialog::ImportPreview(form)) => {
                    form.path
                        .push_str(&s.chars().filter(|c| !c.is_control()).collect::<String>());
                }
                Some(Dialog::Subscriptions(form)) => {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    if form.field == 0 {
                        form.name.push_str(&filtered);
                    } else {
                        form.url.push_str(&filtered);
                    }
                }
                Some(Dialog::Presence(form)) => {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    match form.field {
                        0 => form.ooo_start.push_str(&filtered),
                        1 => form.ooo_end.push_str(&filtered),
                        2 => form.ooo_message.push_str(&filtered),
                        3 => form.ooo_delegate.push_str(&filtered),
                        4 => form.focus_label.push_str(&filtered),
                        5 => form.focus_start.push_str(&filtered),
                        7 => form.audience.push_str(&filtered),
                        _ => form.focus_end.push_str(&filtered),
                    }
                }
                Some(Dialog::Tasks(form)) => {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    if form.field == 0 {
                        form.title.push_str(&filtered);
                    } else {
                        form.due.push_str(&filtered);
                    }
                }
                Some(Dialog::Journal(form)) => {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    match form.field {
                        0 => {
                            form.search.push_str(&filtered);
                            form.page = 0;
                            form.selected = 0;
                        }
                        1 => form.title.push_str(&filtered),
                        _ => form.body.push_str(&filtered),
                    }
                }
                Some(Dialog::Calendar(form)) => {
                    form.name
                        .push_str(&s.chars().filter(|c| !c.is_control()).collect::<String>());
                }
                Some(Dialog::CalDav(form)) => {
                    let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
                    match form.field {
                        0 => form.server_url.push_str(&filtered),
                        1 => form.username.push_str(&filtered),
                        _ => form.password.push_str(&filtered),
                    }
                }
                // Scheduling dialog has no text fields.
                Some(Dialog::Scheduling(_)) => {}
                None => app.query.push_str(&s),
            },
            Some(WindowEvent::Key {
                key,
                pressed: true,
                modifiers,
            }) if app.handle_nav_key(key, modifiers) => {}
            Some(WindowEvent::Key {
                key,
                pressed: true,
                modifiers,
            }) => match key {
                Key::Escape => {
                    if app.drag.take().is_some() {
                        // Cancelled drag: nothing moved.
                    } else if app.leap34.is_some() {
                        app.leap34 = None;
                    } else if app.leap33.is_some() {
                        app.leap33 = None;
                    } else if app.leap32.is_some() {
                        app.leap32 = None;
                    } else if app.leap31.is_some() {
                        app.leap31 = None;
                    } else if app.leap30.is_some() {
                        app.leap30 = None;
                    } else if app.dialog.is_some() {
                        app.close_dialog();
                    } else if !app.query.is_empty() {
                        app.query.clear();
                        app.editing = true;
                    } else if !app.editing {
                        app.editing = true;
                        app.focus_control("search");
                    }
                }
                Key::Backspace if app.editing && app.leap33.is_some() => {
                    if let Some(dialog) = &mut app.leap33 {
                        dialog.state_mut().text.pop();
                    }
                }
                Key::Backspace if app.editing => match &mut app.dialog {
                    Some(Dialog::New(form)) => match form.field {
                        1 => {
                            form.repeat_count.pop();
                        }
                        2 => {
                            form.repeat_interval_amount.pop();
                        }
                        3 => {
                            form.abs_at.pop();
                            form.convert_note.clear();
                        }
                        4 => {
                            form.abs_repeat_count.pop();
                        }
                        5 => {
                            form.abs_repeat_interval_amount.pop();
                        }
                        6 => {
                            form.location.pop();
                        }
                        7 => {
                            form.description.pop();
                        }
                        8 => {
                            form.attendees.pop();
                        }
                        _ => {
                            form.title.pop();
                        }
                    },
                    Some(Dialog::Detail { .. }) => {}
                    Some(Dialog::Sharing(form)) => {
                        form.grantee.pop();
                    }
                    Some(Dialog::ImportPreview(form)) => {
                        form.path.pop();
                    }
                    Some(Dialog::Subscriptions(form)) => {
                        if form.field == 0 {
                            form.name.pop();
                        } else {
                            form.url.pop();
                        }
                    }
                    Some(Dialog::Presence(form)) => match form.field {
                        0 => {
                            form.ooo_start.pop();
                        }
                        1 => {
                            form.ooo_end.pop();
                        }
                        2 => {
                            form.ooo_message.pop();
                        }
                        3 => {
                            form.ooo_delegate.pop();
                        }
                        4 => {
                            form.focus_label.pop();
                        }
                        5 => {
                            form.focus_start.pop();
                        }
                        7 => {
                            form.audience.pop();
                        }
                        _ => {
                            form.focus_end.pop();
                        }
                    },
                    Some(Dialog::Tasks(form)) => {
                        if form.field == 0 {
                            form.title.pop();
                        } else {
                            form.due.pop();
                        }
                    }
                    Some(Dialog::Journal(form)) => match form.field {
                        0 => {
                            form.search.pop();
                            form.page = 0;
                            form.selected = 0;
                        }
                        1 => {
                            form.title.pop();
                        }
                        _ => {
                            form.body.pop();
                        }
                    },
                    Some(Dialog::Calendar(form)) => {
                        form.name.pop();
                    }
                    Some(Dialog::CalDav(form)) => match form.field {
                        0 => {
                            form.server_url.pop();
                        }
                        1 => {
                            form.username.pop();
                        }
                        _ => {
                            form.password.pop();
                        }
                    },
                    Some(Dialog::Scheduling(_)) => {}
                    None => {
                        app.query.pop();
                    }
                },
                Key::Tab => match &mut app.dialog {
                    Some(Dialog::New(form)) => {
                        form.field = (form.field + 1) % 9;
                    }
                    Some(Dialog::Presence(form)) => {
                        form.field = (form.field + 1) % 7;
                    }
                    Some(Dialog::Tasks(form)) => {
                        form.field = (form.field + 1) % 2;
                    }
                    Some(Dialog::Journal(form)) => {
                        form.field = (form.field + 1) % 3;
                    }
                    Some(Dialog::Subscriptions(form)) => {
                        form.field = (form.field + 1) % 2;
                    }
                    Some(Dialog::CalDav(form)) => {
                        // Text fields only: server -> username
                        // -> password/token (auth mode and
                        // local calendar are click/AT cyclers).
                        form.field = match form.field {
                            0 => 1,
                            1 => 3,
                            _ => 0,
                        };
                    }
                    _ => dirty = false,
                },
                Key::Enter => {
                    if matches!(app.dialog, Some(Dialog::New(_))) {
                        app.save_new_event();
                        if app.dialog.is_none() {
                            app.editing = true;
                            app.pending_focus = Some(app.day_focus_id());
                        }
                    } else if matches!(app.dialog, Some(Dialog::Calendar(_))) {
                        app.save_calendar_form();
                        if app.dialog.is_none() {
                            app.editing = true;
                            app.pending_focus = Some(app.day_focus_id());
                        }
                    } else if matches!(app.dialog, Some(Dialog::CalDav(_))) {
                        if app.save_caldav_form() {
                            app.dialog = None;
                            app.editing = true;
                            app.pending_focus = Some("sync-configure".into());
                            app.start_caldav_sync();
                        }
                    } else if matches!(app.dialog, Some(Dialog::Tasks(_))) {
                        app.tasks_add();
                    } else if matches!(app.dialog, Some(Dialog::Journal(_))) {
                        app.journal_add();
                    } else if matches!(app.dialog, Some(Dialog::Presence(_))) {
                        app.presence_add_ooo();
                    } else if matches!(app.dialog, Some(Dialog::ImportPreview(_))) {
                        app.import_preview_load();
                    } else if matches!(app.dialog, Some(Dialog::Subscriptions(_))) {
                        app.subscriptions_add();
                    } else if app.dialog.is_some() {
                        app.close_dialog();
                    } else if let Some((_, _, Some(start))) = app.search_hits().into_iter().next() {
                        app.focus = start.date;
                        app.view = ViewKind::Day;
                        app.query.clear();
                        app.editing = true;
                    }
                }
                Key::Left if app.dialog.is_none() => app.focus = app.focus.add_days(-1),
                Key::Right if app.dialog.is_none() => app.focus = app.focus.add_days(1),
                Key::Up if app.dialog.is_none() => app.focus = app.focus.add_days(-7),
                Key::Down if app.dialog.is_none() => app.focus = app.focus.add_days(7),
                Key::PageUp if app.dialog.is_none() => app.step_period(-1),
                Key::PageDown if app.dialog.is_none() => app.step_period(1),
                Key::Home if app.dialog.is_none() => app.focus = app.today,
                Key::Char('n') if modifiers.primary() && app.dialog.is_none() => {
                    app.open_new_event();
                    app.editing = true;
                    app.pending_focus = Some("form:title".into());
                }
                _ => dirty = false,
            },
            _ => dirty = false,
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
        }
    }
}

#[cfg(test)]
mod repeat_form_tests {
    use super::*;

    #[test]
    fn blank_count_is_single_reminder_and_clears_schedule() {
        let r = form_reminder(Some(15), "", "5", RepeatUnit::Minutes)
            .unwrap()
            .unwrap();
        assert_eq!(r.repeat, None);
        assert_eq!(r.minutes_before(), Some(15));
        // No reminder + blank count stays no reminder.
        assert_eq!(
            form_reminder(None, "  ", "5", RepeatUnit::Minutes).unwrap(),
            None
        );
    }

    #[test]
    fn creates_repeat_schedule_in_each_unit() {
        for (amount, unit, secs) in [
            ("90", RepeatUnit::Seconds, 90),
            ("5", RepeatUnit::Minutes, 300),
            ("2", RepeatUnit::Hours, 7_200),
            ("1", RepeatUnit::Days, 86_400),
            ("2", RepeatUnit::Weeks, 1_209_600),
        ] {
            let r = form_reminder(Some(15), "2", amount, unit).unwrap().unwrap();
            assert_eq!(
                r.repeat,
                Some(ReminderRepeat {
                    count: 2,
                    interval_seconds: secs
                })
            );
            assert_eq!(r.repeat_count(), 2);
        }
        // REPEAT:0 stays representable (ICS round-trip).
        let r = form_reminder(Some(15), "0", "5", RepeatUnit::Minutes)
            .unwrap()
            .unwrap();
        assert_eq!(r.repeat.map(|x| x.count), Some(0));
    }

    #[test]
    fn validation_matches_core_caps() {
        // Count cap: 1000 ok, 1001 refused.
        assert!(form_reminder(Some(15), "1000", "5", RepeatUnit::Minutes).is_ok());
        assert!(form_reminder(Some(15), "1001", "5", RepeatUnit::Minutes).is_err());
        // Interval cap: exactly 10 leap-years ok, beyond refused
        // (including via a unit multiplier, without overflow).
        let cap = MAX_REMINDER_REPEAT_INTERVAL_SECONDS.to_string();
        assert!(form_reminder(Some(15), "1", &cap, RepeatUnit::Seconds).is_ok());
        let over = (MAX_REMINDER_REPEAT_INTERVAL_SECONDS + 1).to_string();
        assert!(form_reminder(Some(15), "1", &over, RepeatUnit::Seconds).is_err());
        assert!(form_reminder(Some(15), "1", "9999999", RepeatUnit::Weeks).is_err());
        // Zero / blank / non-numeric interval and count refused.
        assert!(form_reminder(Some(15), "1", "0", RepeatUnit::Minutes).is_err());
        assert!(form_reminder(Some(15), "1", "", RepeatUnit::Minutes).is_err());
        assert!(form_reminder(Some(15), "x", "5", RepeatUnit::Minutes).is_err());
        // A repeat schedule needs a reminder to repeat.
        assert!(form_reminder(None, "2", "5", RepeatUnit::Minutes).is_err());
    }

    #[test]
    fn imported_schedule_decomposes_without_changing_it() {
        for (count, secs) in [
            (2, 300),
            (1, 90),
            (3, 7_200),
            (1, 172_800),
            (1, 1_209_600),
            (0, 300),
            (5, 5_400), // 90 minutes: no larger unit divides it
        ] {
            let (count_text, amount, unit) = repeat_form_fields(ReminderRepeat::new(count, secs));
            let back = form_reminder(Some(15), &count_text, &amount, unit)
                .unwrap()
                .unwrap();
            assert_eq!(
                back.repeat,
                Some(ReminderRepeat {
                    count,
                    interval_seconds: secs
                }),
                "{count} every {secs}s via {amount} {unit:?}",
                unit = unit.label(LocaleNames::for_tag("en"), 2)
            );
        }
        // No schedule: blank count, ready-to-create defaults.
        let (count_text, amount, unit) = repeat_form_fields(None);
        assert_eq!(count_text, "");
        assert_eq!((amount.as_str(), unit), ("5", RepeatUnit::Minutes));
    }

    #[test]
    fn gui_created_schedule_round_trips_persistence_and_ics() {
        let reminder = form_reminder(Some(15), "2", "5", RepeatUnit::Minutes)
            .unwrap()
            .unwrap();
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let start = DateTime::at(Date::new(2026, 12, 16).unwrap(), 10, 0);
        let mut event = Event::new(
            "gui-repeat@test",
            "work",
            "Design review",
            start,
            start.add_minutes(60),
        );
        event.timezone = TimeZone::fixed(-300);
        event.reminders = vec![reminder];
        store.add_event(event);

        // Persistence round-trip.
        let restored = deserialize_store(&serialize_store(&store)).unwrap();
        assert_eq!(
            restored.event("gui-repeat@test").unwrap().reminders[0].repeat,
            Some(ReminderRepeat {
                count: 2,
                interval_seconds: 300
            })
        );

        // ICS export carries REPEAT/DURATION and re-imports equal.
        let ics = write_ics(&store.calendars[0], &store.events, start);
        assert!(ics.contains("REPEAT:2"), "{ics}");
        assert!(ics.contains("DURATION:PT5M"), "{ics}");
        let imported = parse_ics(&ics, "work", "Work", "#2563EB").unwrap();
        assert_eq!(
            imported.events[0].reminders[0].repeat,
            Some(ReminderRepeat {
                count: 2,
                interval_seconds: 300
            })
        );
    }

    fn test_form() -> NewEventForm {
        NewEventForm {
            title: "Design review".into(),
            location: String::new(),
            description: String::new(),
            attendees: String::new(),
            all_day: false,
            recurrence_choice: RecurrenceChoice::None,
            recurrence_interval: 1,
            recurrence_count: None,
            custom_recurrence: None,
            status: EventStatus::Confirmed,
            busy: true,
            page: 0,
            date: Date::new(2026, 12, 16).unwrap(),
            start_hour: 10,
            start_minute: 0,
            duration_minutes: 60,
            calendar_idx: 0,
            reminder_minutes: None,
            repeat_count: String::new(),
            repeat_interval_amount: "5".into(),
            repeat_interval_unit: RepeatUnit::Minutes,
            abs_at: String::new(),
            abs_timezone: TimeZone::utc(),
            rel_action: ReminderAction::Display,
            abs_action: ReminderAction::Display,
            abs_repeat_count: String::new(),
            abs_repeat_interval_amount: "5".into(),
            abs_repeat_interval_unit: RepeatUnit::Minutes,
            event_timezone: TimeZone::fixed(-300),
            convert_note: String::new(),
            field: 0,
            editing_id: Some("evt@test".into()),
        }
    }

    #[test]
    fn absolute_edit_clear_and_zone_forms_preserved() {
        // UTC form with a repeat schedule.
        let r = form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "2",
            "5",
            RepeatUnit::Minutes,
        )
        .unwrap()
        .unwrap();
        assert!(r.is_absolute());
        assert_eq!(
            r.label(),
            "At Wed 16 Dec 2026 2:30 PM UTC, repeats 2 more times every 5 minutes"
        );
        assert_eq!(r.repeat_count(), 2);
        // TZID form: zone carried verbatim, never re-zoned.
        let named = TimeZone::named("America/New_York");
        let r = form_absolute_reminder("2026-12-16 09:30", &named, "", "5", RepeatUnit::Minutes)
            .unwrap()
            .unwrap();
        match &r.trigger {
            ReminderTrigger::Absolute { at, timezone } => {
                assert_eq!(at.iso(), "2026-12-16 09:30");
                assert_eq!(timezone.id, "America/New_York");
            }
            other => panic!("{other:?}"),
        }
        // Floating form.
        let r = form_absolute_reminder(
            "2026-12-16 09:30",
            &TimeZone::floating(),
            "",
            "5",
            RepeatUnit::Minutes,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r.label(), "At Wed 16 Dec 2026 9:30 AM local time");
        // Blank clears; blank + repeat schedule is refused.
        assert_eq!(
            form_absolute_reminder("  ", &TimeZone::utc(), "", "5", RepeatUnit::Minutes).unwrap(),
            None
        );
        assert!(
            form_absolute_reminder("", &TimeZone::utc(), "2", "5", RepeatUnit::Minutes).is_err()
        );
        // Seconds survive the buffer round-trip untruncated.
        let at = parse_absolute_at("2026-12-16 14:30:45").unwrap().unwrap();
        assert_eq!(format_absolute_at(at), "2026-12-16 14:30:45");
        assert_eq!(
            parse_absolute_at(&format_absolute_at(at)).unwrap(),
            Some(at)
        );
    }

    #[test]
    fn absolute_invalid_and_caps_match_relative() {
        for bad in [
            "2026-02-30 09:00", // nonexistent day
            "2026-13-01 09:00",
            "2026-12-16 24:00",
            "2026-12-16 09:60",
            "2026-12-16", // no time of day
            "16 Dec 2026 09:00",
            "2026-12-16 09:00:99",
        ] {
            assert!(
                form_absolute_reminder(bad, &TimeZone::utc(), "", "5", RepeatUnit::Minutes)
                    .is_err(),
                "{bad}"
            );
        }
        // Same REPEAT/DURATION caps as the relative rows.
        assert!(form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "1000",
            "5",
            RepeatUnit::Minutes
        )
        .is_ok());
        assert!(form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "1001",
            "5",
            RepeatUnit::Minutes
        )
        .is_err());
        let over = (MAX_REMINDER_REPEAT_INTERVAL_SECONDS + 1).to_string();
        assert!(form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "1",
            &over,
            RepeatUnit::Seconds
        )
        .is_err());
        assert!(form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "1",
            "0",
            RepeatUnit::Minutes
        )
        .is_err());
        // REPEAT:0 kept for ICS round-trip.
        let r = form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "0",
            "5",
            RepeatUnit::Minutes,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r.repeat.map(|x| x.count), Some(0));
    }

    #[test]
    fn convert_relative_absolute_both_ways_and_refusals() {
        // Relative (15 min before 10:00 UTC-05:00, repeats) ->
        // absolute once at 09:45 in the event zone, schedule
        // and action carried over.
        let mut form = test_form();
        form.reminder_minutes = Some(15);
        form.repeat_count = "2".into();
        form.rel_action = ReminderAction::Email;
        let note = convert_form_reminder(&mut form).unwrap();
        assert!(note.contains("fires once"), "{note}");
        assert_eq!(form.reminder_minutes, None);
        assert_eq!(form.abs_at, "2026-12-16 09:45");
        assert_eq!(form.abs_timezone, TimeZone::fixed(-300));
        assert_eq!(form.abs_repeat_count, "2");
        assert_eq!(form.abs_action, ReminderAction::Email);
        // And back: whole minutes from the start.
        let note = convert_form_reminder(&mut form).unwrap();
        assert!(note.contains("every occurrence"), "{note}");
        assert_eq!(form.reminder_minutes, Some(15));
        assert_eq!(form.abs_at, "");
        assert_eq!(form.repeat_count, "2");
        assert_eq!(form.rel_action, ReminderAction::Email);

        // Absolute in another zone converts through UTC:
        // 14:30 UTC = 09:30 at UTC-05:00 = 30 min before.
        let mut form = test_form();
        form.abs_at = "2026-12-16 14:30".into();
        form.abs_timezone = TimeZone::utc();
        convert_form_reminder(&mut form).unwrap();
        assert_eq!(form.reminder_minutes, Some(30));

        // Both set: refused, nothing changes.
        let mut form = test_form();
        form.reminder_minutes = Some(15);
        form.abs_at = "2026-12-16 14:30".into();
        assert!(convert_form_reminder(&mut form).is_err());
        assert_eq!(form.reminder_minutes, Some(15));
        assert_eq!(form.abs_at, "2026-12-16 14:30");
        // Neither set: refused.
        assert!(convert_form_reminder(&mut test_form()).is_err());
        // Unrelatable: UTC instant against a floating event.
        let mut form = test_form();
        form.event_timezone = TimeZone::floating();
        form.abs_at = "2026-12-16 14:30".into();
        form.abs_timezone = TimeZone::utc();
        let err = convert_form_reminder(&mut form).unwrap_err();
        assert!(err.contains("cannot be related"), "{err}");
        // Not a whole number of minutes: refused, not rounded.
        let mut form = test_form();
        form.abs_at = "2026-12-16 09:45:30".into();
        form.abs_timezone = TimeZone::fixed(-300);
        let err = convert_form_reminder(&mut form).unwrap_err();
        assert!(err.contains("whole number of minutes"), "{err}");
    }

    #[test]
    fn merge_replaces_first_of_each_kind_and_preserves_extras() {
        let start = DateTime::at(Date::new(2026, 12, 16).unwrap(), 10, 0);
        let extra_abs =
            Reminder::display_at(start.add_days(1), TimeZone::utc()).with_repeat(1, 600);
        let existing = vec![
            Reminder::display(15),
            Reminder::display_at(start.add_minutes(-30), TimeZone::utc()),
            Reminder::display(60),
            extra_abs.clone(),
        ];
        // Edit both firsts.
        let edited_abs = form_absolute_reminder(
            "2026-12-16 14:45",
            &TimeZone::utc(),
            "2",
            "5",
            RepeatUnit::Minutes,
        )
        .unwrap();
        let merged = merge_form_reminders(&existing, Some(Reminder::display(10)), edited_abs);
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].minutes_before(), Some(10));
        assert_eq!(
            merged[1].label(),
            "At Wed 16 Dec 2026 2:45 PM UTC, repeats 2 more times every 5 minutes"
        );
        assert_eq!(merged[2].minutes_before(), Some(60), "extra relative kept");
        assert_eq!(merged[3], extra_abs, "extra absolute kept untouched");
        // Clear both firsts: extras remain.
        let merged = merge_form_reminders(&existing, None, None);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].minutes_before(), Some(60));
        assert_eq!(merged[1], extra_abs);
        // New event: both appended.
        let merged = merge_form_reminders(
            &[],
            Some(Reminder::display(15)),
            form_absolute_reminder(
                "2026-12-16 14:30",
                &TimeZone::utc(),
                "",
                "5",
                RepeatUnit::Minutes,
            )
            .unwrap(),
        );
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn absolute_edit_round_trips_persistence_ics_and_upcoming() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let start = DateTime::at(Date::new(2026, 12, 16).unwrap(), 10, 0);
        let mut event = Event::new(
            "gui-absolute@test",
            "work",
            "Design review",
            start,
            start.add_minutes(60),
        );
        event.timezone = TimeZone::fixed(-300);
        // GUI-edited absolute: 14:30 UTC (09:30 wall), repeats.
        let edited = form_absolute_reminder(
            "2026-12-16 14:30",
            &TimeZone::utc(),
            "2",
            "5",
            RepeatUnit::Minutes,
        )
        .unwrap();
        event.reminders = merge_form_reminders(&event.reminders, None, edited);
        store.add_event(event);

        // Upcoming Reminders reflects the edit: 3 firings from
        // 09:30 wall, all absolute.
        let from = DateTime::midnight(start.date);
        let due = store.reminders_between(from, from.add_days(7));
        assert_eq!(due.len(), 3, "{due:?}");
        assert!(due.iter().all(|r| r.absolute));
        assert_eq!(due[0].trigger.iso(), "2026-12-16 09:30");
        assert_eq!(due[2].trigger.iso(), "2026-12-16 09:40");

        // Persistence round-trip keeps trigger + repeat exact.
        let restored = deserialize_store(&serialize_store(&store)).unwrap();
        assert_eq!(
            restored.event("gui-absolute@test").unwrap().reminders,
            store.event("gui-absolute@test").unwrap().reminders
        );

        // ICS export keeps the absolute form + pair; re-import
        // is the same single-instant alarm.
        let ics = write_ics(&store.calendars[0], &store.events, start);
        assert!(
            ics.contains("TRIGGER;VALUE=DATE-TIME:20261216T143000Z"),
            "{ics}"
        );
        assert!(ics.contains("REPEAT:2"), "{ics}");
        assert!(ics.contains("DURATION:PT5M"), "{ics}");
        let imported = parse_ics(&ics, "work", "Work", "#2563EB").unwrap();
        assert_eq!(
            imported.events[0].reminders,
            store.event("gui-absolute@test").unwrap().reminders
        );

        // TZID form exports as TZID and round-trips.
        let mut store2 = CalendarStore::new();
        store2.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event2 = Event::new(
            "gui-absolute-tzid@test",
            "work",
            "Design review",
            start,
            start.add_minutes(60),
        );
        event2.timezone = TimeZone::named("America/New_York");
        event2.reminders = vec![form_absolute_reminder(
            "2026-12-16 09:30",
            &TimeZone::named("America/New_York"),
            "1",
            "10",
            RepeatUnit::Minutes,
        )
        .unwrap()
        .unwrap()];
        let expected = event2.reminders.clone();
        store2.add_event(event2);
        let ics = write_ics(&store2.calendars[0], &store2.events, start);
        assert!(
            ics.contains("TRIGGER;VALUE=DATE-TIME;TZID=America/New_York:20261216T093000"),
            "{ics}"
        );
        let imported = parse_ics(&ics, "work", "Work", "#2563EB").unwrap();
        assert_eq!(imported.events[0].reminders, expected);
        let restored = deserialize_store(&serialize_store(&store2)).unwrap();
        assert_eq!(
            restored.event("gui-absolute-tzid@test").unwrap().reminders,
            expected
        );
    }
}

#[cfg(test)]
mod a11y_tests {
    use super::*;

    fn drawn_app(view: ViewKind) -> App {
        let args = Args {
            theme: Some(ThemeChoice::Light),
            view: Some(view),
            date: parse_date("2026-12-17"),
            ics: None,
            store: None,
            demo: true,
            week_start: None,
            render: None,
            export_ics: None,
            jscalendar: None,
            export_jscalendar: None,
            once: false,
            help: false,
            version: false,
            locale: None,
            dialog: None,
            search: None,
        };
        let mut app = build_app(&args).expect("demo app");
        redraw(&mut app);
        app
    }

    fn redraw(app: &mut App) {
        thread_local! {
            static TEXT: std::cell::RefCell<Option<Text>> =
                const { std::cell::RefCell::new(None) };
        }
        TEXT.with(|cell| {
            let mut slot = cell.borrow_mut();
            let text = slot.get_or_insert_with(Text::load);
            let mut fb = Framebuffer::new(1280, 800);
            draw(app, text, &mut fb, 1280.0, 800.0, 1.0);
        });
    }

    fn assert_clean_named(app: &App, context: &str) {
        let mut ids = std::collections::HashSet::new();
        for (_rect, id, meta) in app.hits.entries() {
            assert!(ids.insert(id.to_string()), "{context}: duplicate id {id}");
            assert_ne!(meta.label, id, "{context}: unnamed control {id}");
            assert!(!meta.label.trim().is_empty(), "{context}: {id}");
        }
        let (_node, issues) = app
            .a11y
            .publish("Crabby Calendar", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{context}: {issues:?}"
        );
    }

    #[test]
    fn keyboard_tab_traversal_modal_and_return_focus() {
        let mut app = drawn_app(ViewKind::Month);
        let mut seen = Vec::new();
        for _ in 0..40 {
            assert!(app.handle_nav_key(Key::Tab, Modifiers::NONE));
            redraw(&mut app);
            if let Some(id) = app.a11y.focused_id() {
                seen.push(id.to_string());
            }
            if app.a11y.focused_id() == Some("new-event") {
                break;
            }
        }
        assert_eq!(app.a11y.focused_id(), Some("new-event"), "{seen:?}");
        for expected in ["theme:light", "search", "today", "view:month"] {
            assert!(seen.iter().any(|id| id == expected), "{seen:?}");
        }
        // Enter opens the dialog; the registry becomes modal.
        app.editing = false;
        assert!(app.handle_nav_key(Key::Enter, Modifiers::NONE));
        assert!(matches!(app.dialog, Some(Dialog::New(_))));
        redraw(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("form:title"));
        assert!(app.editing);
        for (_rect, id, _meta) in app.hits.entries() {
            assert!(
                id.starts_with("form:") || id == "dialog:bg",
                "background control leaked into modal registry: {id}"
            );
        }
        // Fields and actions are roving groups: Tab moves
        // between groups, arrows within them.
        assert!(app.handle_nav_key(Key::Tab, Modifiers::NONE));
        redraw(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("form:cancel"));
        assert!(app.handle_nav_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("form:save"));
        assert!(app.handle_nav_key(Key::Left, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("form:cancel"));
        // Cancel returns focus to New event.
        app.editing = false;
        assert!(app.handle_nav_key(Key::Enter, Modifiers::NONE));
        assert!(app.dialog.is_none());
        redraw(&mut app);
        assert_eq!(app.a11y.focused_id(), Some("new-event"));
    }

    #[test]
    fn roving_arrows_select_views_and_days_but_not_calendars() {
        let mut app = drawn_app(ViewKind::Month);
        assert!(app.focus_control("view:month"));
        assert!(app.handle_nav_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("view:week"));
        assert_eq!(app.view, ViewKind::Week);
        redraw(&mut app);

        let mut app = drawn_app(ViewKind::Month);
        let start = app.focus;
        assert!(app.focus_control(&format!("month-day:{}", start.iso())));
        assert!(app.handle_nav_key(Key::Right, Modifiers::NONE));
        assert_eq!(app.focus, start.add_days(1));
        assert_eq!(
            app.a11y.focused_id(),
            Some(format!("month-day:{}", start.add_days(1).iso()).as_str())
        );
        redraw(&mut app);
        assert!(app.handle_nav_key(Key::Down, Modifiers::NONE));
        assert_eq!(app.focus, start.add_days(8));

        // Calendar checkboxes: arrows move focus only.
        let mut app = drawn_app(ViewKind::Month);
        let visible_before: Vec<bool> = app.store.calendars.iter().map(|c| c.visible).collect();
        assert!(app.focus_control("calendar:0"));
        assert!(app.handle_nav_key(Key::Down, Modifiers::NONE));
        assert_eq!(
            app.store
                .calendars
                .iter()
                .map(|c| c.visible)
                .collect::<Vec<_>>(),
            visible_before
        );
        // Space toggles the focused calendar.
        app.editing = false;
        let focused = app.a11y.focused_id().unwrap().to_string();
        let idx: usize = focused.strip_prefix("calendar:").unwrap().parse().unwrap();
        assert!(app.handle_nav_key(Key::Space, Modifiers::NONE));
        assert_ne!(app.store.calendars[idx].visible, visible_before[idx]);

        // Alt mnemonics focus without activating; plain arrows
        // with no group focused fall through to legacy day
        // movement in the main loop.
        let mut app = drawn_app(ViewKind::Month);
        assert!(app.handle_nav_key(
            Key::Char('n'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            }
        ));
        assert_eq!(app.a11y.focused_id(), Some("new-event"));
        assert!(app.dialog.is_none());
        let mut fresh = drawn_app(ViewKind::Month);
        assert!(!fresh.handle_nav_key(Key::Left, Modifiers::NONE));
    }

    #[test]
    fn search_results_keyboard_path() {
        let mut app = drawn_app(ViewKind::Month);
        let title = app.store.events.first().unwrap().title.clone();
        app.query = title.split_whitespace().next().unwrap().to_string();
        redraw(&mut app);
        assert!(!app.search_hits().is_empty());
        assert!(app.focus_control("search"));
        assert!(app.handle_nav_key(Key::Down, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("search-result:0"));
        app.editing = false;
        assert!(app.handle_nav_key(Key::Enter, Modifiers::NONE));
        assert_eq!(app.view, ViewKind::Day);
        assert!(app.query.is_empty());
    }

    #[test]
    fn atspi_tree_roles_names_states_and_audit() {
        let app = drawn_app(ViewKind::Month);
        assert_clean_named(&app, "month");
        let (node, _issues) = app
            .a11y
            .publish("Crabby Calendar", Rect::new(0.0, 0.0, 1280.0, 800.0));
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
        assert_eq!(role_name("theme:light").0, "radio button");
        assert!(role_name("theme:light").3);
        assert_eq!(role_name("search").0, "entry");
        assert_eq!(role_name("view:month").0, "radio button");
        assert!(role_name("view:month").2);
        assert_eq!(role_name("calendar:0").0, "check box");
        let day = role_name(&format!("month-day:{}", app.focus.iso()));
        assert_eq!(day.0, "list item");
        assert!(day.1.contains("17 December 2026"), "{}", day.1);
        assert!(day.2, "selected day");
        // A visible event chip is a named list item.
        let event_id = app
            .hits
            .entries()
            .find(|(_, id, _)| id.starts_with("event:"))
            .map(|(_, id, _)| id.to_string())
            .expect("demo month has an event chip");
        let event = role_name(&event_id);
        assert_eq!(event.0, "list item");
        assert!(event.1.contains("2026"), "{}", event.1);
        // Bridge snapshot is the same tree.
        let (snapshot, _gen) = app.a11y_shared.snapshot();
        assert!(snapshot
            .expect("bridge snapshot")
            .find_by_action_id("new-event")
            .is_some());
    }

    #[test]
    fn every_view_and_dialog_publishes_named_controls() {
        for view in ViewKind::ALL {
            let app = drawn_app(view);
            assert_clean_named(&app, &format!("{view:?}"));
        }
        // Search results + reminder banner overlays.
        let mut app = drawn_app(ViewKind::Month);
        app.query = "e".into();
        let from = DateTime::midnight(app.focus);
        if let Some(due) = app
            .store
            .reminders_between(from, from.add_days(7))
            .into_iter()
            .next()
        {
            app.due_reminders = vec![due];
        }
        redraw(&mut app);
        assert_clean_named(&app, "search+reminder");

        let mut app = drawn_app(ViewKind::Month);
        app.activate("new-event");
        redraw(&mut app);
        assert_clean_named(&app, "new-event dialog");

        let mut app = drawn_app(ViewKind::Month);
        let from = DateTime::midnight(app.focus);
        let occ = app
            .store
            .occurrences_between(from, from.add_days(7))
            .into_iter()
            .next()
            .expect("demo occurrence");
        app.activate(&event_hit_id("event", &occ, occ.start.date));
        redraw(&mut app);
        assert!(matches!(app.dialog, Some(Dialog::Detail { .. })));
        assert_clean_named(&app, "detail dialog");

        let mut app = drawn_app(ViewKind::Month);
        app.caldav_password = "secret-password-value".into();
        app.activate("sync-configure");
        redraw(&mut app);
        assert_clean_named(&app, "caldav dialog");
        for (_rect, _id, meta) in app.hits.entries() {
            assert!(
                !meta.label.contains("secret-password-value"),
                "password leaked into accessible name: {}",
                meta.label
            );
        }
        let (node, _issues) = app
            .a11y
            .publish("Crabby Calendar", Rect::new(0.0, 0.0, 1280.0, 800.0));
        let password = node
            .unwrap()
            .find_by_action_id("caldav:password")
            .expect("password node")
            .name
            .clone();
        assert!(password.contains("characters entered"), "{password}");
        assert!(!password.contains("secret"), "{password}");
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app(ViewKind::Month);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "new-event".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(matches!(app.dialog, Some(Dialog::New(_))));
        redraw(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "form:title".into(),
            text: "AT created event".into(),
        });
        assert!(app.poll_a11y_commands());
        let before = app.store.events.len();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "form:save".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.dialog.is_none());
        assert_eq!(app.store.events.len(), before + 1);
        assert!(app
            .store
            .events
            .iter()
            .any(|e| e.title == "AT created event"));

        redraw(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "search".into(),
            text: "AT created".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.query, "AT created");
        app.query.clear();
        redraw(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:View".into(),
            index: 2,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.view, ViewKind::Day);
        app.a11y_shared.push_command(ui::A11yCommand::Focus {
            action_id: "theme:dark".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.theme.kind, ThemeKind::Dark);
        assert!(!app.poll_a11y_commands(), "queue drained");
    }
    #[test]
    fn editor_creates_recurring_all_day_event_with_details() {
        let mut app = drawn_app(ViewKind::Month);
        app.activate("new-event");
        redraw(&mut app);
        app.set_text_field("form:title", "Retreat".into());
        app.set_text_field("form:location", "Cabin".into());
        app.set_text_field("form:description", "Bring boots".into());
        app.set_text_field("form:attendees", "sam@example.com, lee@example.com".into());
        app.activate("form:all-day");
        // None -> Daily -> Weekly, every 2, ends after 5.
        app.activate("form:recurrence");
        app.activate("form:recurrence");
        app.activate("form:recurrence-interval");
        app.activate("form:recurrence-end");
        app.activate("form:status");
        app.activate("form:status"); // Tentative -> Free
        redraw(&mut app);
        assert_clean_named(&app, "event editor");
        app.activate("form:save");
        assert!(app.dialog.is_none(), "{}", app.status);
        let e = app
            .store
            .events
            .iter()
            .find(|e| e.title == "Retreat")
            .unwrap();
        assert!(e.all_day);
        assert_eq!(e.location, "Cabin");
        assert_eq!(e.description, "Bring boots");
        assert_eq!(e.attendees.len(), 2);
        assert!(!e.busy);
        let rule = e.recurrence.as_ref().unwrap();
        assert_eq!(rule.freq, Frequency::Weekly);
        assert_eq!(rule.interval, 2);
        assert_eq!(rule.count, Some(5));
    }

    #[test]
    fn calendar_management_add_edit_delete() {
        let mut app = drawn_app(ViewKind::Month);
        let before = app.store.calendars.len();
        app.activate("calendar-new");
        redraw(&mut app);
        assert_clean_named(&app, "new calendar dialog");
        app.set_text_field("calform:name", "Side Projects".into());
        app.activate("calform:color");
        app.activate("calform:save");
        assert_eq!(app.store.calendars.len(), before + 1);
        let idx = app
            .store
            .calendars
            .iter()
            .position(|c| c.name == "Side Projects")
            .unwrap();
        app.activate(&format!("calendar-edit:{idx}"));
        redraw(&mut app);
        app.set_text_field("calform:name", "Projects".into());
        app.activate("calform:save");
        assert!(app.store.calendars.iter().any(|c| c.name == "Projects"));
        let idx = app
            .store
            .calendars
            .iter()
            .position(|c| c.name == "Projects")
            .unwrap();
        app.activate(&format!("calendar-edit:{idx}"));
        app.activate("calform:delete"); // arm confirm
        assert!(matches!(app.dialog, Some(Dialog::Calendar(_))));
        app.activate("calform:delete"); // confirm
        assert_eq!(app.store.calendars.len(), before);
    }

    #[test]
    fn year_view_publishes_named_days() {
        let app = drawn_app(ViewKind::Year);
        assert_clean_named(&app, "year view");
        assert!(app
            .hits
            .entries()
            .any(|(_, id, _)| id == "year-day:2026-12-17"));
    }
    #[test]
    fn scheduling_dialog_opens_applies_and_back_preserves_form() {
        let mut app = drawn_app(ViewKind::Month);
        app.open_new_event();
        if let Some(Dialog::New(form)) = &mut app.dialog {
            form.title = "Planning".into();
            form.attendees = "ada@example.com, grace@example.com".into();
            form.duration_minutes = 60;
        }
        app.activate("form:find-time");
        let Some(Dialog::Scheduling(sf)) = &app.dialog else {
            panic!("scheduling dialog should open");
        };
        assert_eq!(sf.model.attendees.len(), 3, "organizer + 2 attendees");
        assert!(!sf.model.candidates.is_empty(), "weekday slots exist");
        assert!(sf.model.selected_candidate().is_some());
        // Window cycler rebuilds the model.
        app.activate("scheduling:window");
        let Some(Dialog::Scheduling(sf)) = &app.dialog else {
            panic!()
        };
        assert_eq!(sf.window_days, 14);
        // Back returns the untouched form.
        app.activate("scheduling:back");
        let Some(Dialog::New(form)) = &app.dialog else {
            panic!()
        };
        assert_eq!(form.title, "Planning");
        // Reopen, pick the second slot, apply writes it back.
        app.activate("form:find-time");
        app.activate("scheduling:slot:1");
        let chosen = match &app.dialog {
            Some(Dialog::Scheduling(sf)) => sf.model.selected_candidate().map(|c| c.start),
            _ => None,
        }
        .expect("second slot selected");
        app.activate("scheduling:apply");
        let Some(Dialog::New(form)) = &app.dialog else {
            panic!()
        };
        assert_eq!(form.date, chosen.date);
        assert_eq!(form.start_hour, chosen.time.hour);
        assert_eq!(form.start_minute, chosen.time.minute);
        assert_eq!(form.duration_minutes, 60);
        assert!(!form.all_day);
    }

    fn graph_demo_app() -> App {
        let mut app = drawn_app(ViewKind::Month);
        let local_id = app.store.calendars[0].id.clone();
        app.meta.caldav = Some(CalDavMeta {
            server_url: "https://graph.microsoft.com/v1.0".into(),
            username: "ada@outlook.com".into(),
            local_calendar_id: local_id,
            auth_mode: "bearer".into(),
            graph_calendar_id: "c1".into(),
            ..CalDavMeta::default()
        });
        app
    }

    #[test]
    fn graph_gui_save_queues_create_and_delete_needs_confirm() {
        let mut app = graph_demo_app();
        let local_id = app.store.calendars[0].id.clone();
        // New event in the Microsoft-mapped calendar queues
        // a create; status says queued, never sent.
        app.open_new_event();
        if let Some(Dialog::New(form)) = &mut app.dialog {
            form.title = "Queued planning".into();
            form.calendar_idx = 0;
        }
        app.save_new_event();
        assert_eq!(app.graph_pending_count(), 1, "status: {}", app.status);
        assert!(app.status.contains("queued"), "{}", app.status);
        let (queue, _) =
            GraphWriteQueue::deserialize(&app.meta.caldav.as_ref().unwrap().graph_pending_writes);
        assert!(matches!(
            &queue.writes[0],
            GraphPendingWrite::Create { title, graph_calendar_id, .. }
                if title == "Queued planning" && graph_calendar_id == "c1"
        ));

        // Deleting a Graph event: first click only arms.
        let start = DateTime::at(Date::new(2026, 12, 20).unwrap(), 9, 0);
        app.store.add_event(Event::new(
            "graph:srv-9",
            &local_id,
            "Server event",
            start,
            start.add_minutes(60),
        ));
        app.dialog = Some(Dialog::Detail {
            event_id: "graph:srv-9".into(),
            occurrence_start: start,
        });
        app.activate("detail:delete");
        assert!(app.store.event("graph:srv-9").is_some(), "armed only");
        assert!(app.status.contains("Microsoft too"), "{}", app.status);
        assert_eq!(app.graph_pending_count(), 1);
        app.activate("detail:delete");
        assert!(app.store.event("graph:srv-9").is_none());
        assert_eq!(app.graph_pending_count(), 2);
        let (queue, _) =
            GraphWriteQueue::deserialize(&app.meta.caldav.as_ref().unwrap().graph_pending_writes);
        assert!(matches!(
            &queue.writes[1],
            GraphPendingWrite::Delete { graph_event_id, .. } if graph_event_id == "srv-9"
        ));
    }

    struct ScriptedGraph {
        responses: std::sync::Mutex<Vec<GraphResponse>>,
        requests: std::sync::Mutex<Vec<(String, String)>>,
    }
    impl GraphTransport for ScriptedGraph {
        fn request(
            &self,
            method: &str,
            url: &str,
            _token: &str,
            _body: Option<&str>,
        ) -> Result<GraphResponse, String> {
            self.requests
                .lock()
                .unwrap()
                .push((method.into(), url.into()));
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err("no scripted response".into());
            }
            Ok(responses.remove(0))
        }
    }

    #[test]
    fn graph_sync_round_replays_then_delta_and_persists_cursor() {
        let now = 1_800_000_000i64;
        let mut app = graph_demo_app();
        let local_id = app.store.calendars[0].id.clone();
        let start = DateTime::from_epoch_seconds_utc(now + 86_400);
        app.store.add_event(Event::new(
            "local-new",
            &local_id,
            "Offline edit",
            start,
            start.add_minutes(30),
        ));
        let mut queue = GraphWriteQueue::default();
        queue.enqueue(GraphPendingWrite::Create {
            local_event_id: "local-new".into(),
            graph_calendar_id: String::new(),
            title: "Offline edit".into(),
            body_json: "{}".into(),
        });
        app.meta.caldav.as_mut().unwrap().graph_pending_writes = queue.serialize();
        let ok = |body: &str| GraphResponse {
            status: 200,
            body: body.into(),
            retry_after_secs: None,
        };
        let transport = ScriptedGraph {
            responses: std::sync::Mutex::new(vec![
                ok(
                    r#"{"value":[{"id":"c1","name":"Calendar","isDefaultCalendar":true,"canEdit":true}]}"#,
                ),
                ok(r#"{"id":"srv-new"}"#),
                ok(
                    r#"{"value":[{"id":"srv-new","subject":"Offline edit","start":{"dateTime":"2027-01-16T08:00:00","timeZone":"UTC"},"end":{"dateTime":"2027-01-16T08:30:00","timeZone":"UTC"}}],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView/delta?$deltatoken=t1"}"#,
                ),
            ]),
            requests: std::sync::Mutex::new(Vec::new()),
        };
        let summary =
            graph_sync_with_transport(&transport, &mut app.store, &mut app.meta, "tok", now)
                .unwrap();
        assert!(summary.contains("1 Microsoft change(s) sent"), "{summary}");
        assert!(summary.contains("full"), "{summary}");
        assert!(app.store.event("graph:srv-new").is_some());
        let caldav = app.meta.caldav.as_ref().unwrap();
        assert!(caldav.graph_delta_link.contains("t1"));
        assert_eq!(caldav.graph_account, "ada@outlook.com");
        assert!(caldav.graph_pending_writes.is_empty());
        assert_eq!(caldav.last_sync_unix, Some(now));
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests[1].0, "POST");
        assert!(requests[2].1.contains("/calendarView/delta?"));
    }

    #[test]
    fn leap25_sharing_dialog_grant_revoke_and_modal_registry() {
        let mut app = drawn_app(ViewKind::Month);
        app.open_sharing();
        if let Some(Dialog::Sharing(form)) = &mut app.dialog {
            form.grantee = "maya@example.com".into();
            form.permission = SharePermission::Editor;
        }
        app.sharing_grant();
        assert_eq!(app.shares.grants().len(), 1);
        redraw(&mut app);
        assert_clean_named(&app, "sharing dialog");
        for (_rect, id, _meta) in app.hits.entries() {
            assert!(
                id.starts_with("sharing:") || id == "dialog:bg",
                "background control leaked into sharing modal: {id}"
            );
        }
        // Revoke is a confirming second click.
        app.sharing_revoke();
        assert_eq!(app.shares.grants().len(), 1);
        app.sharing_revoke();
        assert!(app.shares.grants().is_empty());
    }
}
