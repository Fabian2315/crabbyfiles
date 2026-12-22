//! Calendar Leap-31: categories + colours + calendar sets,
//! per-calendar working hours / out-of-office / travel time,
//! and agenda print/export + contact birthdays.
//!
//! What already existed and is reused, not duplicated:
//! event `categories` tags and search, presence working
//! location + OOO blocks with decline policy (`presence`),
//! working windows for availability (`availability`,
//! `tasks::WorkingHours`), transition/travel planning
//! (`transition_planner`), and conflict assessment
//! (`conflict_planner`, Leap-29).
//!
//! What this module adds: a category book with contrast-
//! checked colours (standard + colour-blind-safe palettes),
//! per-event assignment + filter chips, named calendar sets
//! with one-click visibility switching; per-calendar working
//! hours assessed against real events, OOO decline-new-
//! meetings plans with a message template, typed event
//! locations, and travel-time buffers that widen events for
//! conflict detection plus departure reminders; a printable
//! agenda model (grouped by day, all-day first, zone-labelled)
//! with plain-text and escaped HTML export; and birthday /
//! anniversary generation from host-supplied contact dates
//! (the mail address book carries no BDAY field yet, so the
//! host supplies name + month/day[/year] records), deduped
//! against existing events. Nothing is sent, declined, or
//! printed automatically; plans are shown for confirmation.

use crate::calendar_meta::normalize_color;
use crate::datetime::{Date, DateTime, Weekday};
use crate::jscalendar::{parse_json, JVal};
use crate::model::{CalendarStore, Event, Frequency, RecurrenceRule, Reminder};
use crate::presence::OutOfOffice;
use crate::tasks::WorkingHours;

pub const MAX_CATEGORIES: usize = 64;
pub const MAX_CALENDAR_SETS: usize = 32;
pub const MAX_CONTACT_DATES: usize = 1024;
pub const MAX_LEAP31_JSON_BYTES: usize = 512 * 1024;
pub const MAX_TRAVEL_MINUTES: i64 = 12 * 60;

fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

// ------------------------------------------------------------ colours

pub const STANDARD_PALETTE: [&str; 10] = [
    "#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed", "#db2777", "#0891b2", "#65a30d",
    "#4f46e5", "#b45309",
];

/// Okabe-Ito colour-blind-safe palette.
pub const COLORBLIND_PALETTE: [&str; 8] = [
    "#0072b2", "#e69f00", "#009e73", "#f0e442", "#56b4e9", "#d55e00", "#cc79a7", "#000000",
];

fn rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let norm = normalize_color(hex)?;
    let h = norm.strip_prefix('#')?;
    if h.len() != 6 {
        return None;
    }
    Some((
        u8::from_str_radix(&h[0..2], 16).ok()?,
        u8::from_str_radix(&h[2..4], 16).ok()?,
        u8::from_str_radix(&h[4..6], 16).ok()?,
    ))
}

fn luminance(hex: &str) -> Option<f64> {
    let (r, g, b) = rgb(hex)?;
    let f = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    Some(0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b))
}

/// WCAG contrast ratio between two hex colours (1.0..=21.0).
pub fn contrast_ratio(a: &str, b: &str) -> Option<f64> {
    let (la, lb) = (luminance(a)?, luminance(b)?);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    Some((hi + 0.05) / (lo + 0.05))
}

/// Label text colour that passes contrast on `bg`: black or
/// white, whichever contrasts more. Returns (hex, ratio).
pub fn label_text_for(bg: &str) -> (String, f64) {
    let black = contrast_ratio(bg, "#000000").unwrap_or(1.0);
    let white = contrast_ratio(bg, "#ffffff").unwrap_or(1.0);
    if black >= white {
        ("#000000".into(), black)
    } else {
        ("#ffffff".into(), white)
    }
}

// ------------------------------------------------------------ categories + sets

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Category {
    pub id: String,
    pub name: String,
    pub color_hex: String,
}

impl Category {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() || self.id.len() > 64 {
            problems.push("category id is empty or too long".into());
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 64 {
            problems.push("category name is empty or too long".into());
        }
        if normalize_color(&self.color_hex).is_none() {
            problems.push(format!(
                "category colour {:?} is not a hex colour",
                self.color_hex
            ));
        }
        problems
    }
    pub fn summary(&self) -> String {
        let (label, ratio) = label_text_for(&self.color_hex);
        format!(
            "{} {} (label {} contrast {:.1}:1)",
            self.name, self.color_hex, label, ratio
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarSet {
    pub id: String,
    pub name: String,
    pub calendar_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CategoryBook {
    pub categories: Vec<Category>,
    pub sets: Vec<CalendarSet>,
    pub active_set_id: Option<String>,
    pub colorblind_palette: bool,
    /// Category names currently filtering the views (chips).
    pub filter: Vec<String>,
}

impl CategoryBook {
    pub fn builtins() -> CategoryBook {
        let names = ["Work", "Personal", "Family", "Health", "Travel", "Finance"];
        CategoryBook {
            categories: names
                .iter()
                .enumerate()
                .map(|(i, name)| Category {
                    id: name.to_ascii_lowercase(),
                    name: (*name).to_string(),
                    color_hex: STANDARD_PALETTE[i].to_string(),
                })
                .collect(),
            sets: Vec::new(),
            active_set_id: None,
            colorblind_palette: false,
            filter: Vec::new(),
        }
    }

    pub fn palette(&self) -> &'static [&'static str] {
        if self.colorblind_palette {
            &COLORBLIND_PALETTE
        } else {
            &STANDARD_PALETTE
        }
    }

    /// Next unused palette colour (cycles when exhausted).
    pub fn next_color(&self) -> String {
        let palette = self.palette();
        for color in palette {
            if !self
                .categories
                .iter()
                .any(|c| c.color_hex.eq_ignore_ascii_case(color))
            {
                return (*color).to_string();
            }
        }
        palette[self.categories.len() % palette.len()].to_string()
    }

    pub fn upsert_category(&mut self, mut category: Category) -> Result<(), String> {
        category.name = clean(&category.name, 64);
        category.id = clean(&category.id, 64).to_ascii_lowercase();
        if let Some(norm) = normalize_color(&category.color_hex) {
            category.color_hex = norm;
        }
        let problems = category.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if self
            .categories
            .iter()
            .any(|c| c.id != category.id && c.name.eq_ignore_ascii_case(&category.name))
        {
            return Err(format!(
                "a category named {:?} already exists",
                category.name
            ));
        }
        if let Some(existing) = self.categories.iter_mut().find(|c| c.id == category.id) {
            *existing = category;
        } else {
            if self.categories.len() >= MAX_CATEGORIES {
                return Err("category book is full".into());
            }
            self.categories.push(category);
        }
        Ok(())
    }

    pub fn remove_category(&mut self, id: &str) -> bool {
        let before = self.categories.len();
        self.categories.retain(|c| c.id != id);
        self.filter.retain(|f| !f.eq_ignore_ascii_case(id));
        self.categories.len() != before
    }

    pub fn category(&self, name_or_id: &str) -> Option<&Category> {
        self.categories.iter().find(|c| {
            c.id.eq_ignore_ascii_case(name_or_id) || c.name.eq_ignore_ascii_case(name_or_id)
        })
    }

    /// Assign (or clear with `None`) a category on an event.
    /// Event categories stay plain names for ICS CATEGORIES.
    pub fn assign(&self, event: &mut Event, category_name: Option<&str>) -> Result<(), String> {
        match category_name {
            None => {
                event.categories.clear();
                Ok(())
            }
            Some(name) => {
                let category = self
                    .category(name)
                    .ok_or_else(|| format!("no category named {name:?}"))?;
                event.categories = vec![category.name.clone()];
                Ok(())
            }
        }
    }

    pub fn toggle_filter(&mut self, name: &str) {
        if let Some(pos) = self
            .filter
            .iter()
            .position(|f| f.eq_ignore_ascii_case(name))
        {
            self.filter.remove(pos);
        } else if self.category(name).is_some() {
            self.filter.push(name.to_string());
        }
    }

    /// Filter-chip test: empty filter shows everything.
    pub fn event_visible(&self, event: &Event) -> bool {
        self.filter.is_empty()
            || event
                .categories
                .iter()
                .any(|c| self.filter.iter().any(|f| f.eq_ignore_ascii_case(c)))
    }

    pub fn upsert_set(&mut self, mut set: CalendarSet) -> Result<(), String> {
        set.id = clean(&set.id, 64).to_ascii_lowercase();
        set.name = clean(&set.name, 64);
        if set.id.is_empty() || set.name.is_empty() {
            return Err("calendar set needs an id and a name".into());
        }
        set.calendar_ids.retain(|id| !id.trim().is_empty());
        set.calendar_ids.dedup();
        if set.calendar_ids.len() > 64 {
            return Err("calendar set has too many calendars".into());
        }
        if let Some(existing) = self.sets.iter_mut().find(|s| s.id == set.id) {
            *existing = set;
        } else {
            if self.sets.len() >= MAX_CALENDAR_SETS {
                return Err("too many calendar sets".into());
            }
            self.sets.push(set);
        }
        Ok(())
    }

    pub fn remove_set(&mut self, id: &str) -> bool {
        let before = self.sets.len();
        self.sets.retain(|s| s.id != id);
        if self.active_set_id.as_deref() == Some(id) {
            self.active_set_id = None;
        }
        self.sets.len() != before
    }

    /// One-click switch: apply a set's visibility to the
    /// store. Returns how many calendars changed visibility.
    pub fn apply_set(&mut self, store: &mut CalendarStore, set_id: &str) -> Result<usize, String> {
        let set = self
            .sets
            .iter()
            .find(|s| s.id == set_id)
            .cloned()
            .ok_or_else(|| format!("no calendar set {set_id:?}"))?;
        let mut changed = 0;
        for cal in &mut store.calendars {
            let want = set.calendar_ids.iter().any(|id| id == &cal.id);
            if cal.visible != want {
                cal.visible = want;
                changed += 1;
            }
        }
        self.active_set_id = Some(set.id);
        Ok(changed)
    }

    pub fn summary(&self) -> String {
        format!(
            "{} categor{}, {} calendar set(s){}, palette {}",
            self.categories.len(),
            if self.categories.len() == 1 {
                "y"
            } else {
                "ies"
            },
            self.sets.len(),
            match &self.active_set_id {
                Some(id) => format!(", active set {id}"),
                None => String::new(),
            },
            if self.colorblind_palette {
                "colour-blind-safe (Okabe-Ito)"
            } else {
                "standard"
            }
        )
    }

    pub fn serialize(&self) -> String {
        format!(
            "{{\"format\":\"crabby-calendar-categories\",\"version\":1,\"colorblind\":{},\"active_set_id\":{},\"filter\":[{}],\"categories\":[{}],\"sets\":[{}]}}",
            self.colorblind_palette,
            self.active_set_id.as_deref().map(q).unwrap_or_else(|| "null".into()),
            self.filter.iter().map(|f| q(f)).collect::<Vec<_>>().join(","),
            self.categories
                .iter()
                .map(|c| format!(
                    "{{\"id\":{},\"name\":{},\"color_hex\":{}}}",
                    q(&c.id),
                    q(&c.name),
                    q(&c.color_hex)
                ))
                .collect::<Vec<_>>()
                .join(","),
            self.sets
                .iter()
                .map(|s| format!(
                    "{{\"id\":{},\"name\":{},\"calendar_ids\":[{}]}}",
                    q(&s.id),
                    q(&s.name),
                    s.calendar_ids.iter().map(|id| q(id)).collect::<Vec<_>>().join(",")
                ))
                .collect::<Vec<_>>()
                .join(","),
        )
    }

    /// Re-validated on load; invalid rows dropped + counted.
    pub fn deserialize(text: &str) -> (CategoryBook, usize) {
        if text.trim().is_empty() {
            return (CategoryBook::builtins(), 0);
        }
        if text.len() > MAX_LEAP31_JSON_BYTES {
            return (CategoryBook::builtins(), 1);
        }
        let Ok(v) = parse_json(text) else {
            return (CategoryBook::builtins(), 1);
        };
        if v.get("format").and_then(JVal::as_str) != Some("crabby-calendar-categories") {
            return (CategoryBook::builtins(), 1);
        }
        let mut book = CategoryBook::default();
        let mut dropped = 0usize;
        book.colorblind_palette = v.get("colorblind").and_then(JVal::as_bool).unwrap_or(false);
        for row in v
            .get("categories")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(MAX_CATEGORIES)
        {
            let get = |k: &str| row.get(k).and_then(JVal::as_str).unwrap_or("").to_string();
            let category = Category {
                id: get("id"),
                name: get("name"),
                color_hex: get("color_hex"),
            };
            if book.upsert_category(category).is_err() {
                dropped += 1;
            }
        }
        for row in v
            .get("sets")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(MAX_CALENDAR_SETS)
        {
            let get = |k: &str| row.get(k).and_then(JVal::as_str).unwrap_or("").to_string();
            let set = CalendarSet {
                id: get("id"),
                name: get("name"),
                calendar_ids: row
                    .get("calendar_ids")
                    .and_then(JVal::as_arr)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(JVal::as_str)
                    .map(|s| clean(s, 128))
                    .collect(),
            };
            if book.upsert_set(set).is_err() {
                dropped += 1;
            }
        }
        book.active_set_id = v
            .get("active_set_id")
            .and_then(JVal::as_str)
            .filter(|id| book.sets.iter().any(|s| s.id == *id))
            .map(str::to_string);
        book.filter = v
            .get("filter")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .filter_map(JVal::as_str)
            .filter(|name| book.category(name).is_some())
            .map(str::to_string)
            .collect();
        if book.categories.is_empty() {
            return (CategoryBook::builtins(), dropped.max(1));
        }
        (book, dropped)
    }
}

// ------------------------------------------------------------ working hours / OOO / travel

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarWorkingHours {
    pub calendar_id: String,
    pub hours: WorkingHours,
    /// Zone label the wall times are read in.
    pub zone_id: String,
}

impl CalendarWorkingHours {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.calendar_id.trim().is_empty() {
            problems.push("working hours need a calendar id".into());
        }
        if self.hours.start_minute >= self.hours.end_minute {
            problems.push("working hours start must be before end".into());
        }
        if self.hours.end_minute > 24 * 60 {
            problems.push("working hours end past midnight".into());
        }
        if !self.hours.weekdays.iter().any(|d| *d) {
            problems.push("working hours have no weekdays".into());
        }
        problems
    }
    fn weekday_index(date: Date) -> usize {
        match date.weekday() {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        }
    }
    /// Is a wall-clock span inside working hours? All-day
    /// events are exempt (they are not meetings).
    pub fn contains(&self, start: DateTime, end: DateTime, all_day: bool) -> bool {
        if all_day {
            return true;
        }
        if !self.hours.weekdays[Self::weekday_index(start.date)] {
            return false;
        }
        let start_min = start.time.minutes_since_midnight() as u32;
        let end_min = if end.date == start.date {
            end.time.minutes_since_midnight() as u32
        } else {
            24 * 60
        };
        start_min >= self.hours.start_minute && end_min <= self.hours.end_minute
    }
    pub fn label(&self) -> String {
        let days: Vec<&str> = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            .iter()
            .enumerate()
            .filter(|(i, _)| self.hours.weekdays[*i])
            .map(|(_, d)| *d)
            .collect();
        format!(
            "{} {:02}:{:02}-{:02}:{:02} {} ({})",
            days.join("/"),
            self.hours.start_minute / 60,
            self.hours.start_minute % 60,
            self.hours.end_minute / 60,
            self.hours.end_minute % 60,
            self.zone_id,
            self.calendar_id
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkingHoursBook {
    pub entries: Vec<CalendarWorkingHours>,
}

impl WorkingHoursBook {
    pub fn upsert(&mut self, entry: CalendarWorkingHours) -> Result<(), String> {
        let problems = entry.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.calendar_id == entry.calendar_id)
        {
            *existing = entry;
        } else {
            if self.entries.len() >= 64 {
                return Err("too many working-hours entries".into());
            }
            self.entries.push(entry);
        }
        Ok(())
    }
    pub fn for_calendar(&self, calendar_id: &str) -> Option<&CalendarWorkingHours> {
        self.entries.iter().find(|e| e.calendar_id == calendar_id)
    }
    /// Events (occurrences in range) outside their calendar's
    /// working hours. Calendars without an entry are exempt.
    pub fn outside_hours(
        &self,
        store: &CalendarStore,
        from: DateTime,
        to: DateTime,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for occ in store.occurrences_between(from, to) {
            if let Some(entry) = self.for_calendar(&occ.calendar_id) {
                if !entry.contains(occ.start, occ.end, occ.all_day) {
                    out.push(format!(
                        "{} {}-{} outside {}",
                        occ.title,
                        occ.start.iso(),
                        occ.end.time.hhmm(),
                        entry.label()
                    ));
                }
            }
        }
        out
    }
    pub fn serialize(&self) -> String {
        format!(
            "{{\"format\":\"crabby-calendar-working-hours\",\"version\":1,\"entries\":[{}]}}",
            self.entries
                .iter()
                .map(|e| format!(
                    "{{\"calendar_id\":{},\"start_minute\":{},\"end_minute\":{},\"weekdays\":[{}],\"zone_id\":{}}}",
                    q(&e.calendar_id),
                    e.hours.start_minute,
                    e.hours.end_minute,
                    e.hours
                        .weekdays
                        .iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    q(&e.zone_id)
                ))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
    pub fn deserialize(text: &str) -> (WorkingHoursBook, usize) {
        let mut book = WorkingHoursBook::default();
        if text.trim().is_empty() {
            return (book, 0);
        }
        if text.len() > MAX_LEAP31_JSON_BYTES {
            return (book, 1);
        }
        let Ok(v) = parse_json(text) else {
            return (book, 1);
        };
        if v.get("format").and_then(JVal::as_str) != Some("crabby-calendar-working-hours") {
            return (book, 1);
        }
        let mut dropped = 0;
        for row in v
            .get("entries")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(64)
        {
            let days = row.get("weekdays").and_then(JVal::as_arr).unwrap_or(&[]);
            let mut weekdays = [false; 7];
            for (i, day) in days.iter().take(7).enumerate() {
                weekdays[i] = day.as_bool().unwrap_or(false);
            }
            let entry = CalendarWorkingHours {
                calendar_id: clean(
                    row.get("calendar_id").and_then(JVal::as_str).unwrap_or(""),
                    128,
                ),
                hours: WorkingHours {
                    start_minute: row
                        .get("start_minute")
                        .and_then(JVal::as_i64)
                        .unwrap_or(540)
                        .clamp(0, 1440) as u32,
                    end_minute: row
                        .get("end_minute")
                        .and_then(JVal::as_i64)
                        .unwrap_or(1020)
                        .clamp(0, 1440) as u32,
                    weekdays,
                },
                zone_id: clean(
                    row.get("zone_id").and_then(JVal::as_str).unwrap_or("UTC"),
                    64,
                ),
            };
            if book.upsert(entry).is_err() {
                dropped += 1;
            }
        }
        (book, dropped)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventLocationKind {
    Room,
    Link,
    Address,
    None,
}

impl EventLocationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventLocationKind::Room => "room",
            EventLocationKind::Link => "link",
            EventLocationKind::Address => "address",
            EventLocationKind::None => "none",
        }
    }
}

/// Classify an event location string. Links are never
/// fetched; rooms/addresses are display + travel inputs.
pub fn classify_event_location(location: &str, url: &str) -> (EventLocationKind, String) {
    let loc = location.trim();
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return (EventLocationKind::Link, loc.to_string());
    }
    if !url.trim().is_empty() && loc.is_empty() {
        return (EventLocationKind::Link, url.trim().to_string());
    }
    if loc.is_empty() {
        return (EventLocationKind::None, String::new());
    }
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("room ")
        || lower.contains(" meeting room")
        || lower.starts_with("office")
        || lower == "home"
        || lower == "online"
    {
        return (EventLocationKind::Room, loc.to_string());
    }
    (EventLocationKind::Address, loc.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelBuffer {
    pub event_id: String,
    pub before_minutes: i64,
    pub after_minutes: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelConflict {
    pub first_title: String,
    pub second_title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TravelAssessment {
    pub conflicts: Vec<TravelConflict>,
    pub departure_reminders: Vec<String>,
}

impl TravelAssessment {
    pub fn summary(&self) -> String {
        format!(
            "{} travel conflict(s), {} departure reminder(s); buffers widen events for conflict checks, nothing is moved",
            self.conflicts.len(),
            self.departure_reminders.len()
        )
    }
}

/// Travel buffers widen each occurrence to
/// [start-before, end+after); overlapping widened spans on
/// the same day conflict even when the events themselves do
/// not overlap. Departure reminder = start - before.
pub fn assess_travel(
    store: &CalendarStore,
    buffers: &[TravelBuffer],
    from: DateTime,
    to: DateTime,
) -> TravelAssessment {
    let buffer_for = |event_id: &str| -> (i64, i64) {
        buffers
            .iter()
            .find(|b| b.event_id == event_id)
            .map(|b| {
                (
                    b.before_minutes.clamp(0, MAX_TRAVEL_MINUTES),
                    b.after_minutes.clamp(0, MAX_TRAVEL_MINUTES),
                )
            })
            .unwrap_or((0, 0))
    };
    let mut spans: Vec<(String, DateTime, DateTime, DateTime, DateTime)> = Vec::new();
    let mut reminders = Vec::new();
    for occ in store.occurrences_between(from, to) {
        if occ.all_day {
            continue;
        }
        let (before, after) = buffer_for(&occ.event_id);
        if before > 0 {
            reminders.push(format!(
                "Leave by {} for {} ({} min travel)",
                occ.start.add_minutes(-before).iso(),
                occ.title,
                before
            ));
        }
        spans.push((
            occ.title.clone(),
            occ.start.add_minutes(-before),
            occ.end.add_minutes(after),
            occ.start,
            occ.end,
        ));
    }
    spans.sort_by_key(|s| s.1.epoch_seconds_as_utc());
    let mut conflicts = Vec::new();
    for pair in spans.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if b.1 < a.2 {
            let events_overlap = b.3 < a.4;
            conflicts.push(TravelConflict {
                first_title: a.0.clone(),
                second_title: b.0.clone(),
                detail: if events_overlap {
                    format!("{} and {} overlap directly", a.0, b.0)
                } else {
                    format!(
                        "travel buffer makes {} (until {}) collide with {} (from {})",
                        a.0,
                        a.2.iso(),
                        b.0,
                        b.1.iso()
                    )
                },
            });
        }
    }
    TravelAssessment {
        conflicts,
        departure_reminders: reminders,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OooPlan {
    pub block_label: String,
    pub decline_new_meetings: bool,
    pub message: String,
    pub conflicting_events: Vec<String>,
    pub note: String,
}

impl OooPlan {
    pub fn summary(&self) -> String {
        format!(
            "Out of office {}: decline new meetings {}, {} existing conflict(s); plan only, nothing is declined or sent automatically",
            self.block_label,
            if self.decline_new_meetings { "on" } else { "off" },
            self.conflicting_events.len()
        )
    }
}

/// OOO decline-new-meetings plan from a presence block.
/// `template` may contain {start}/{end}/{delegate}.
pub fn plan_out_of_office(store: &CalendarStore, block: &OutOfOffice, template: &str) -> OooPlan {
    let delegate = block.delegate.as_deref().unwrap_or("my team");
    let message = if template.trim().is_empty() {
        if block.message.trim().is_empty() {
            format!(
                "I am out of office from {} to {}. For urgent matters, please contact {delegate}.",
                block.start.date.iso(),
                block.end.date.iso()
            )
        } else {
            block.message.clone()
        }
    } else {
        template
            .replace("{start}", &block.start.date.iso())
            .replace("{end}", &block.end.date.iso())
            .replace("{delegate}", delegate)
    };
    let conflicts: Vec<String> = crate::presence::ooo_conflicts(store, std::slice::from_ref(block))
        .iter()
        .map(|(occ, _)| format!("{} {}", occ.title, occ.start.iso()))
        .collect();
    OooPlan {
        block_label: format!("{} to {}", block.start.iso(), block.end.iso()),
        decline_new_meetings: matches!(
            block.policy,
            crate::presence::OooDeclinePolicy::DeclineNew
                | crate::presence::OooDeclinePolicy::DeclineAll
        ),
        message,
        conflicting_events: conflicts,
        note: "Declines and auto-replies are handed to Crabby Mail for review; Calendar sends nothing.".into(),
    }
}

// ------------------------------------------------------------ agenda print/export

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgendaItem {
    pub title: String,
    pub time_label: String,
    pub location: String,
    pub location_kind: EventLocationKind,
    pub categories: Vec<String>,
    pub color_hex: String,
    pub calendar_name: String,
    pub all_day: bool,
    pub start: DateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgendaDay {
    pub date: Date,
    pub items: Vec<AgendaItem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agenda {
    pub title: String,
    pub zone_label: String,
    pub days: Vec<AgendaDay>,
    pub total_items: usize,
}

impl Agenda {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} item(s) over {} day(s), times in {}",
            self.title,
            self.total_items,
            self.days.len(),
            self.zone_label
        )
    }
}

/// Printable agenda model: occurrences grouped by day in
/// `[from, to)`, all-day first then by start. Times are the
/// stored wall times; `zone_label` names the frame honestly
/// (conversion is the caller's, via embedded zone rules).
pub fn build_agenda(
    store: &CalendarStore,
    book: &CategoryBook,
    title: &str,
    zone_label: &str,
    from: DateTime,
    to: DateTime,
) -> Agenda {
    let mut days: Vec<AgendaDay> = Vec::new();
    let mut occs = store.occurrences_between(from, to);
    occs.sort_by(|a, b| {
        a.start
            .date
            .to_days()
            .cmp(&b.start.date.to_days())
            .then(b.all_day.cmp(&a.all_day))
            .then(
                a.start
                    .epoch_seconds_as_utc()
                    .cmp(&b.start.epoch_seconds_as_utc()),
            )
            .then(a.title.cmp(&b.title))
    });
    let mut total = 0;
    for occ in occs {
        let event = store.event(&occ.event_id);
        let categories = event.map(|e| e.categories.clone()).unwrap_or_default();
        if let Some(ev) = event {
            if !book.event_visible(ev) {
                continue;
            }
        }
        let color_hex = categories
            .first()
            .and_then(|name| book.category(name))
            .map(|c| c.color_hex.clone())
            .or_else(|| {
                store
                    .calendar(&occ.calendar_id)
                    .map(|c| c.color_hex.clone())
            })
            .unwrap_or_else(|| "#2563eb".into());
        let (kind, location) =
            classify_event_location(&occ.location, event.map(|e| e.url.as_str()).unwrap_or(""));
        let item = AgendaItem {
            title: occ.title.clone(),
            time_label: if occ.all_day {
                "All day".into()
            } else {
                format!("{}-{}", occ.start.time.hhmm(), occ.end.time.hhmm())
            },
            location,
            location_kind: kind,
            categories,
            color_hex,
            calendar_name: store
                .calendar(&occ.calendar_id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| occ.calendar_id.clone()),
            all_day: occ.all_day,
            start: occ.start,
        };
        total += 1;
        match days.iter_mut().find(|d| d.date == occ.start.date) {
            Some(day) => day.items.push(item),
            None => days.push(AgendaDay {
                date: occ.start.date,
                items: vec![item],
            }),
        }
    }
    days.sort_by_key(|d| d.date.to_days());
    Agenda {
        title: clean(title, 120),
        zone_label: clean(zone_label, 64),
        days,
        total_items: total,
    }
}

pub fn agenda_to_text(agenda: &Agenda) -> String {
    let mut out = format!("{}\nTimes in {}\n", agenda.title, agenda.zone_label);
    if agenda.days.is_empty() {
        out.push_str("\nNo events in this range.\n");
    }
    for day in &agenda.days {
        out.push_str(&format!(
            "\n{} {}\n",
            day.date.weekday().long(),
            day.date.pretty()
        ));
        for item in &day.items {
            out.push_str(&format!("  {}  {}", item.time_label, item.title));
            if !item.categories.is_empty() {
                out.push_str(&format!(" [{}]", item.categories.join(", ")));
            }
            if !item.location.is_empty() {
                out.push_str(&format!(" @ {}", item.location));
            }
            out.push_str(&format!(" ({})\n", item.calendar_name));
        }
    }
    out
}

/// Standalone HTML export; every user string is escaped and
/// colours are validated hex before they reach a style.
pub fn agenda_to_html(agenda: &Agenda) -> String {
    let mut out = String::from("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str(&format!(
        "<title>{}</title><style>body{{font-family:sans-serif;margin:2em;color:#111}}h1{{font-size:1.4em}}h2{{font-size:1.1em;margin-top:1.4em}}.item{{margin:.35em 0}}.sw{{display:inline-block;width:.8em;height:.8em;border-radius:.2em;margin-right:.5em}}.meta{{color:#555}}</style></head><body>\n",
        html_escape(&agenda.title)
    ));
    out.push_str(&format!(
        "<h1>{}</h1><p class=\"meta\">Times in {}</p>\n",
        html_escape(&agenda.title),
        html_escape(&agenda.zone_label)
    ));
    if agenda.days.is_empty() {
        out.push_str("<p>No events in this range.</p>\n");
    }
    for day in &agenda.days {
        out.push_str(&format!(
            "<h2>{} {}</h2>\n",
            html_escape(day.date.weekday().long()),
            html_escape(&day.date.pretty())
        ));
        for item in &day.items {
            let color = normalize_color(&item.color_hex).unwrap_or_else(|| "#2563eb".into());
            out.push_str(&format!(
                "<div class=\"item\"><span class=\"sw\" style=\"background:{color}\"></span><strong>{}</strong> {}",
                html_escape(&item.time_label),
                html_escape(&item.title)
            ));
            if !item.categories.is_empty() {
                out.push_str(&format!(
                    " <span class=\"meta\">[{}]</span>",
                    html_escape(&item.categories.join(", "))
                ));
            }
            if !item.location.is_empty() {
                out.push_str(&format!(
                    " <span class=\"meta\">@ {}</span>",
                    html_escape(&item.location)
                ));
            }
            out.push_str(&format!(
                " <span class=\"meta\">({})</span></div>\n",
                html_escape(&item.calendar_name)
            ));
        }
    }
    out.push_str("</body></html>\n");
    out
}

// ------------------------------------------------------------ birthdays / anniversaries

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactDateKind {
    Birthday,
    Anniversary,
}

impl ContactDateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ContactDateKind::Birthday => "birthday",
            ContactDateKind::Anniversary => "anniversary",
        }
    }
    pub fn parse(s: &str) -> Option<ContactDateKind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "birthday" => Some(ContactDateKind::Birthday),
            "anniversary" => Some(ContactDateKind::Anniversary),
            _ => None,
        }
    }
}

/// Host-supplied contact date (mail contacts carry no BDAY
/// field yet; the host bridges name + date records here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactDate {
    pub name: String,
    pub kind: ContactDateKind,
    pub month: u32,
    pub day: u32,
    /// Birth/wedding year when known (age/years label).
    pub year: Option<i32>,
}

impl ContactDate {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name.trim().is_empty() || self.name.chars().count() > 120 {
            problems.push("contact name is empty or too long".into());
        }
        // Feb 29 is allowed (observed Feb 28 in common years).
        let max_day = match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => 29,
            _ => 0,
        };
        if max_day == 0 || self.day == 0 || self.day > max_day {
            problems.push(format!("invalid month/day {}/{}", self.month, self.day));
        }
        if let Some(year) = self.year {
            if !(1850..=2200).contains(&year) {
                problems.push("contact year out of range".into());
            }
        }
        problems
    }

    fn observed_date(&self, year: i32) -> Option<Date> {
        if self.month == 2 && self.day == 29 && !crate::datetime::is_leap_year(year) {
            return Date::new(year, 2, 28);
        }
        Date::new(year, self.month, self.day)
    }

    pub fn title_for(&self, occurrence_year: i32) -> String {
        let base = match self.kind {
            ContactDateKind::Birthday => format!("{}'s birthday", self.name.trim()),
            ContactDateKind::Anniversary => format!("{} anniversary", self.name.trim()),
        };
        match self.year {
            Some(year) if occurrence_year > year => {
                let n = occurrence_year - year;
                match self.kind {
                    ContactDateKind::Birthday => format!("{base} (turns {n})"),
                    ContactDateKind::Anniversary => format!("{base} ({n} years)"),
                }
            }
            _ => base,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BirthdayPlan {
    pub created: Vec<String>,
    pub skipped_duplicates: Vec<String>,
    pub errors: Vec<String>,
}

impl BirthdayPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} birthday/anniversary event(s) created, {} duplicate(s) skipped, {} error(s)",
            self.created.len(),
            self.skipped_duplicates.len(),
            self.errors.len()
        )
    }
}

/// Generate annual all-day events from contact dates into
/// `calendar_id`, starting at the next occurrence on/after
/// `from`. Dedupe: an existing event in that calendar whose
/// title starts with the same base title, or the generated
/// id already present. Reminder defaults to 1 day before
/// (birthdays) / 7 days before (anniversaries).
pub fn generate_contact_date_events(
    store: &mut CalendarStore,
    contacts: &[ContactDate],
    calendar_id: &str,
    from: Date,
) -> BirthdayPlan {
    let mut plan = BirthdayPlan::default();
    if store.calendar(calendar_id).is_none() {
        plan.errors
            .push(format!("no calendar {calendar_id:?} for birthdays"));
        return plan;
    }
    for contact in contacts.iter().take(MAX_CONTACT_DATES) {
        let problems = contact.validate();
        if !problems.is_empty() {
            plan.errors
                .push(format!("{}: {}", contact.name, problems.join("; ")));
            continue;
        }
        let slug: String = contact
            .name
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let id = format!("contact-{}-{slug}", contact.kind.as_str());
        let base_title = contact.title_for(from.year);
        let base_prefix = base_title
            .split(" (")
            .next()
            .unwrap_or(&base_title)
            .to_string();
        let duplicate = store.events.iter().any(|e| {
            e.id == id
                || (e.calendar_id == calendar_id
                    && e.title
                        .to_ascii_lowercase()
                        .starts_with(&base_prefix.to_ascii_lowercase()))
        });
        if duplicate {
            plan.skipped_duplicates.push(base_prefix);
            continue;
        }
        let mut year = from.year;
        let mut date = contact.observed_date(year);
        if date.is_some_and(|d| d.to_days() < from.to_days()) {
            year += 1;
            date = contact.observed_date(year);
        }
        let Some(date) = date else {
            plan.errors.push(format!("{}: no valid date", contact.name));
            continue;
        };
        let mut event = Event::all_day(&id, calendar_id, contact.title_for(year), date, 1);
        event.recurrence = Some(RecurrenceRule::new(Frequency::Yearly));
        event.categories = vec![match contact.kind {
            ContactDateKind::Birthday => "Birthdays".into(),
            ContactDateKind::Anniversary => "Anniversaries".into(),
        }];
        event.reminders = vec![Reminder::display(match contact.kind {
            ContactDateKind::Birthday => 1440,
            ContactDateKind::Anniversary => 7 * 1440,
        })];
        event.description = format!(
            "Generated from contact {} date{}.",
            contact.kind.as_str(),
            contact
                .year
                .map(|y| format!(" (since {y})"))
                .unwrap_or_default()
        );
        let problems = store.add_event(event);
        if problems.is_empty() {
            plan.created.push(contact.title_for(year));
        } else {
            plan.errors.push(problems.join("; "));
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Calendar;
    use crate::presence::OooDeclinePolicy;

    fn date(y: i32, m: u32, d: u32) -> Date {
        Date::new(y, m, d).unwrap()
    }
    fn store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563eb"));
        store.add_calendar(Calendar::new("home", "Home", "#059669"));
        store.add_calendar(Calendar::new("birthdays", "Birthdays", "#8b5cf6"));
        store
    }
    fn event(id: &str, cal: &str, title: &str, day: Date, h1: u32, h2: u32) -> Event {
        Event::new(
            id,
            cal,
            title,
            DateTime::at(day, h1, 0),
            DateTime::at(day, h2, 0),
        )
    }

    #[test]
    fn contrast_and_label_text_are_checked() {
        assert!(contrast_ratio("#000000", "#ffffff").unwrap() > 20.0);
        let (label, ratio) = label_text_for("#f0e442"); // pale yellow
        assert_eq!(label, "#000000");
        assert!(ratio >= 4.5, "{ratio}");
        let (label2, ratio2) = label_text_for("#0072b2");
        assert!(ratio2 >= 3.0, "{label2} {ratio2}");
        assert!(contrast_ratio("not-a-color", "#ffffff").is_none());
        for color in COLORBLIND_PALETTE {
            let (_, ratio) = label_text_for(color);
            assert!(ratio >= 3.0, "{color} ratio {ratio}");
        }
    }

    #[test]
    fn category_crud_assign_filter_and_sets() {
        let mut book = CategoryBook::builtins();
        assert_eq!(book.categories.len(), 6);
        book.upsert_category(Category {
            id: "deep-work".into(),
            name: "Deep work".into(),
            color_hex: "#123".into(),
        })
        .unwrap();
        assert_eq!(book.category("deep work").unwrap().color_hex, "#112233");
        assert!(book
            .upsert_category(Category {
                id: "other".into(),
                name: "Deep work".into(),
                color_hex: "#000000".into(),
            })
            .is_err());
        let mut ev = event("e1", "work", "Focus", date(2026, 12, 21), 9, 11);
        book.assign(&mut ev, Some("Deep work")).unwrap();
        assert_eq!(ev.categories, vec!["Deep work"]);
        assert!(book.event_visible(&ev));
        book.toggle_filter("Work");
        assert!(!book.event_visible(&ev));
        book.toggle_filter("Deep work");
        assert!(book.event_visible(&ev));
        book.assign(&mut ev, None).unwrap();
        assert!(ev.categories.is_empty());
        // Calendar sets switch visibility in one click.
        let mut store = store();
        book.upsert_set(CalendarSet {
            id: "office".into(),
            name: "Office".into(),
            calendar_ids: vec!["work".into()],
        })
        .unwrap();
        let changed = book.apply_set(&mut store, "office").unwrap();
        assert_eq!(changed, 2);
        assert!(store.calendar("work").unwrap().visible);
        assert!(!store.calendar("home").unwrap().visible);
        assert_eq!(book.active_set_id.as_deref(), Some("office"));
        assert!(book.remove_category("deep-work"));
        assert!(book.remove_set("office"));
        assert!(book.active_set_id.is_none());
    }

    #[test]
    fn category_book_persistence_revalidates() {
        let mut book = CategoryBook::builtins();
        book.colorblind_palette = true;
        book.upsert_set(CalendarSet {
            id: "all".into(),
            name: "All".into(),
            calendar_ids: vec!["work".into(), "home".into()],
        })
        .unwrap();
        let (back, dropped) = CategoryBook::deserialize(&book.serialize());
        assert_eq!(dropped, 0);
        assert_eq!(back.categories.len(), 6);
        assert!(back.colorblind_palette);
        assert_eq!(back.sets.len(), 1);
        let (back2, dropped2) = CategoryBook::deserialize(
            "{\"format\":\"crabby-calendar-categories\",\"categories\":[{\"id\":\"x\",\"name\":\"X\",\"color_hex\":\"bogus\"},{\"id\":\"y\",\"name\":\"Y\",\"color_hex\":\"#0072b2\"}],\"sets\":[]}",
        );
        assert_eq!(back2.categories.len(), 1);
        assert_eq!(dropped2, 1);
        let (back3, _) = CategoryBook::deserialize("");
        assert_eq!(back3.categories.len(), 6);
    }

    #[test]
    fn working_hours_assessment_and_persistence() {
        let mut store = store();
        // 2026-12-21 is a Monday.
        store.add_event(event("e1", "work", "Standup", date(2026, 12, 21), 9, 10));
        store.add_event(event(
            "e2",
            "work",
            "Late deploy",
            date(2026, 12, 21),
            18,
            19,
        ));
        store.add_event(event("e3", "home", "Dinner", date(2026, 12, 21), 19, 20));
        let mut book = WorkingHoursBook::default();
        book.upsert(CalendarWorkingHours {
            calendar_id: "work".into(),
            hours: WorkingHours::default(),
            zone_id: "America/New_York".into(),
        })
        .unwrap();
        let outside = book.outside_hours(
            &store,
            DateTime::midnight(date(2026, 12, 21)),
            DateTime::midnight(date(2026, 12, 22)),
        );
        assert_eq!(outside.len(), 1, "{outside:?}");
        assert!(outside[0].contains("Late deploy"));
        let (back, dropped) = WorkingHoursBook::deserialize(&book.serialize());
        assert_eq!(dropped, 0);
        assert_eq!(back.entries.len(), 1);
        assert!(book
            .upsert(CalendarWorkingHours {
                calendar_id: "work".into(),
                hours: WorkingHours {
                    start_minute: 1020,
                    end_minute: 540,
                    weekdays: [true; 7],
                },
                zone_id: "UTC".into(),
            })
            .is_err());
    }

    #[test]
    fn location_classification_and_travel_conflicts() {
        assert_eq!(
            classify_event_location("https://meet.example.com/x", "").0,
            EventLocationKind::Link
        );
        assert_eq!(
            classify_event_location("Room 4B", "").0,
            EventLocationKind::Room
        );
        assert_eq!(
            classify_event_location("12 Main St, Bethlehem", "").0,
            EventLocationKind::Address
        );
        assert_eq!(classify_event_location("", "").0, EventLocationKind::None);
        let mut store = store();
        store.add_event(event(
            "e1",
            "work",
            "Client visit",
            date(2026, 12, 21),
            9,
            10,
        ));
        store.add_event(event("e2", "work", "Team sync", date(2026, 12, 21), 10, 11));
        // Events touch but do not overlap; 45m travel after e1
        // and 30m before e2 collide.
        let buffers = vec![
            TravelBuffer {
                event_id: "e1".into(),
                before_minutes: 30,
                after_minutes: 45,
            },
            TravelBuffer {
                event_id: "e2".into(),
                before_minutes: 30,
                after_minutes: 0,
            },
        ];
        let a = assess_travel(
            &store,
            &buffers,
            DateTime::midnight(date(2026, 12, 21)),
            DateTime::midnight(date(2026, 12, 22)),
        );
        assert_eq!(a.conflicts.len(), 1, "{}", a.summary());
        assert!(a.conflicts[0].detail.contains("travel buffer"));
        assert_eq!(a.departure_reminders.len(), 2);
        assert!(a.departure_reminders[0].contains("Leave by"));
        let none = assess_travel(
            &store,
            &[],
            DateTime::midnight(date(2026, 12, 21)),
            DateTime::midnight(date(2026, 12, 22)),
        );
        assert!(none.conflicts.is_empty());
    }

    #[test]
    fn ooo_plan_declines_new_with_template() {
        let mut store = store();
        store.add_event(event("e1", "work", "Review", date(2026, 12, 23), 10, 11));
        let block = OutOfOffice {
            start: DateTime::midnight(date(2026, 12, 22)),
            end: DateTime::midnight(date(2026, 12, 27)),
            message: String::new(),
            delegate: Some("maya@example.com".into()),
            policy: OooDeclinePolicy::DeclineNew,
        };
        let plan = plan_out_of_office(&store, &block, "Away {start} to {end}; contact {delegate}.");
        assert!(plan.decline_new_meetings);
        assert!(plan.message.contains("2026-12-22"));
        assert!(plan.message.contains("maya@example.com"));
        assert_eq!(plan.conflicting_events.len(), 1);
        assert!(plan.summary().contains("nothing is declined"));
    }

    #[test]
    fn agenda_groups_all_day_first_and_exports_escaped() {
        let mut store = store();
        let mut all_day = Event::all_day("e0", "home", "Holiday <script>", date(2026, 12, 21), 1);
        all_day.categories = vec!["Family".into()];
        store.add_event(all_day);
        let mut meet = event("e1", "work", "Planning & review", date(2026, 12, 21), 9, 10);
        meet.location = "Room 2".into();
        meet.categories = vec!["Work".into()];
        store.add_event(meet);
        store.add_event(event("e2", "work", "Next day", date(2026, 12, 22), 9, 10));
        let book = CategoryBook::builtins();
        let agenda = build_agenda(
            &store,
            &book,
            "Week agenda",
            "America/New_York",
            DateTime::midnight(date(2026, 12, 21)),
            DateTime::midnight(date(2026, 12, 23)),
        );
        assert_eq!(agenda.total_items, 3);
        assert_eq!(agenda.days.len(), 2);
        assert!(agenda.days[0].items[0].all_day);
        assert_eq!(
            agenda.days[0].items[1].location_kind,
            EventLocationKind::Room
        );
        let text = agenda_to_text(&agenda);
        assert!(text.contains("All day"));
        assert!(text.contains("[Work]"));
        let html = agenda_to_html(&agenda);
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script>"));
        assert!(html.contains("Planning &amp; review"));
        // Filter chips narrow the agenda.
        let mut filtered = CategoryBook::builtins();
        filtered.toggle_filter("Work");
        let agenda2 = build_agenda(
            &store,
            &filtered,
            "Filtered",
            "UTC",
            DateTime::midnight(date(2026, 12, 21)),
            DateTime::midnight(date(2026, 12, 23)),
        );
        assert_eq!(agenda2.total_items, 1);
    }

    #[test]
    fn birthdays_generate_dedupe_and_label_age() {
        let mut store = store();
        let contacts = vec![
            ContactDate {
                name: "Maya Chen".into(),
                kind: ContactDateKind::Birthday,
                month: 12,
                day: 25,
                year: Some(1990),
            },
            ContactDate {
                name: "Sam and Jo".into(),
                kind: ContactDateKind::Anniversary,
                month: 6,
                day: 14,
                year: Some(2015),
            },
            ContactDate {
                name: "Bad Date".into(),
                kind: ContactDateKind::Birthday,
                month: 13,
                day: 40,
                year: None,
            },
        ];
        let plan =
            generate_contact_date_events(&mut store, &contacts, "birthdays", date(2026, 12, 19));
        assert_eq!(plan.created.len(), 2, "{}", plan.summary());
        assert_eq!(plan.errors.len(), 1);
        assert!(plan.created[0].contains("turns 36"), "{:?}", plan.created);
        assert!(plan.created[1].contains("12 years"), "{:?}", plan.created);
        let ev = store.event("contact-birthday-maya-chen").unwrap();
        assert!(ev.all_day);
        assert!(ev.recurrence.is_some());
        assert_eq!(ev.reminders.len(), 1);
        // Second run dedupes everything valid.
        let plan2 =
            generate_contact_date_events(&mut store, &contacts, "birthdays", date(2026, 12, 19));
        assert_eq!(plan2.created.len(), 0);
        assert_eq!(plan2.skipped_duplicates.len(), 2);
        // Feb 29 observed Feb 28 in a common year.
        let leap = ContactDate {
            name: "Leap".into(),
            kind: ContactDateKind::Birthday,
            month: 2,
            day: 29,
            year: None,
        };
        assert_eq!(leap.observed_date(2027), Some(date(2027, 2, 28)));
        assert_eq!(leap.observed_date(2028), Some(date(2028, 2, 29)));
    }
}
