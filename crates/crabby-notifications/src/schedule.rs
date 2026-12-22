//! Weekday-aware focus schedules: the DND/Focus scheduling
//! engine behind [`crate::model::Center`].
//!
//! The legacy single quiet-hours window (`QuietHours`) could
//! only say "every night 22:00-07:00". Real OS focus modes
//! need several named windows on different days: work-hours
//! Focus Mon-Fri, a later weekend DND, and so on. A
//! [`FocusSchedule`] is one such window; a [`ScheduleSet`]
//! resolves which mode (if any) is active at a given
//! weekday/minute and when that next changes, so the shell
//! can show "Focus until 17:00" and wake at the transition
//! instead of polling blindly.
//!
//! Conventions:
//! - Weekdays are `0 = Monday .. 6 = Sunday`; a schedule's
//!   `days` is a bitmask with bit `weekday` set for each day
//!   the window *starts* on.
//! - A window with `start_min > end_min` wraps midnight and
//!   spills into the next day: a Fri 22:00-07:00 window is
//!   active Sat 03:00 but not Sun 03:00, and not Fri 03:00
//!   unless Thursday is also selected.
//! - Windows are start-inclusive, end-exclusive, matching
//!   `QuietHours::is_active`.
//! - When several windows overlap, Do Not Disturb (stricter:
//!   critical only) wins over Focus (critical + allow-list).
//! - Everything is pure and caller-clocked: no system time,
//!   no timezone database. Callers convert Unix time with
//!   [`weekday_minute_from_unix`] and their local UTC offset;
//!   DST rules remain the caller's/suite's job (honest limit).

use crate::model::FocusMode;

pub const MAX_SCHEDULES: usize = 16;
pub const MAX_SCHEDULE_NAME_CHARS: usize = 60;
pub const MINUTES_PER_DAY: u16 = 1440;

pub const DAYS_EVERY_DAY: u8 = 0x7F;
pub const DAYS_WEEKDAYS: u8 = 0x1F; // Mon..Fri
pub const DAYS_WEEKEND: u8 = 0x60; // Sat, Sun

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// One named, weekday-aware focus window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusSchedule {
    pub name: String,
    /// `DoNotDisturb` or `Focus`; `Off` is rejected (a window
    /// that does nothing is a configuration error, not a mode).
    pub mode: FocusMode,
    /// Bitmask of start days, bit 0 = Monday .. bit 6 = Sunday.
    pub days: u8,
    pub start_min: u16,
    pub end_min: u16,
    pub enabled: bool,
}

impl FocusSchedule {
    pub fn new(
        name: impl Into<String>,
        mode: FocusMode,
        days: u8,
        start_min: u16,
        end_min: u16,
    ) -> Result<Self, String> {
        let raw: String = name.into();
        if raw.len() > 512 {
            return Err(format!(
                "schedule name is longer than {MAX_SCHEDULE_NAME_CHARS} characters"
            ));
        }
        let schedule = Self {
            name: raw,
            mode,
            days,
            start_min,
            end_min,
            enabled: true,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("schedule needs a name".into());
        }
        // Padded names are look-alike duplicates of the trimmed
        // name in every by-name operation; new() refuses
        // padding too, so a padded name was hand-built.
        if self.name.trim() != self.name {
            return Err("schedule name has leading/trailing whitespace".into());
        }
        if self.name.chars().any(|c| {
            c.is_control() || (c as u32 & 0xffff) >= 0xfffe
                || matches!(
                    c,
                    '\u{00ad}'
                        | '\u{034f}'
                        | '\u{061c}'
                        | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}'
                        | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{2800}'
                        | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}'
                        | '\u{feff}'
                        | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffb}'
                        | '\u{fffc}'
                        | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}'
                        | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        }) {
            return Err("schedule name contains control/format characters".into());
        }
        if self.name.chars().take(MAX_SCHEDULE_NAME_CHARS + 1).count() > MAX_SCHEDULE_NAME_CHARS {
            return Err(format!(
                "schedule name is longer than {MAX_SCHEDULE_NAME_CHARS} characters"
            ));
        }
        if self.mode == FocusMode::Off {
            return Err("schedule mode must be Do Not Disturb or Focus".into());
        }
        if self.days == 0 || self.days & !DAYS_EVERY_DAY != 0 {
            return Err("schedule must select at least one weekday (Mon..Sun)".into());
        }
        if self.start_min >= MINUTES_PER_DAY || self.end_min >= MINUTES_PER_DAY {
            return Err("schedule times must be minutes of day (0..1440)".into());
        }
        if self.start_min == self.end_min {
            return Err("schedule start and end are the same minute (empty window)".into());
        }
        Ok(())
    }

    /// Preset: Focus during weekday work hours.
    pub fn work_focus() -> Self {
        Self::new("Work", FocusMode::Focus, DAYS_WEEKDAYS, 9 * 60, 17 * 60)
            .expect("preset is valid")
    }

    /// Preset: Do Not Disturb every night.
    pub fn night_dnd() -> Self {
        Self::new(
            "Night",
            FocusMode::DoNotDisturb,
            DAYS_EVERY_DAY,
            22 * 60,
            7 * 60,
        )
        .expect("preset is valid")
    }

    /// Preset: Do Not Disturb on weeknights only, so Friday
    /// and Saturday nights stay open. Starts Sun..Thu nights
    /// (the nights before a workday); the Thu-night window
    /// spills into Friday morning.
    pub fn weeknight_dnd() -> Self {
        // Sun(6) + Mon..Thu(0..=3).
        let days = (1 << 6) | 0x0F;
        Self::new("Weeknights", FocusMode::DoNotDisturb, days, 22 * 60, 7 * 60)
            .expect("preset is valid")
    }

    pub fn wraps_midnight(&self) -> bool {
        self.start_min > self.end_min
    }

    /// Is this window active at `weekday` (0=Mon) / `minute`?
    /// Overnight windows are attributed to their start day.
    pub fn is_active(&self, weekday: u8, minute: u16) -> bool {
        // Out-of-range inputs/hand-built fields fail closed:
        // weekday 7 is not Monday and minute 2040 is not
        // 10:00, so modulo coercion would silently activate
        // a window nobody configured.
        if !self.enabled
            || self.mode == FocusMode::Off
            || self.days == 0
            || self.days & !DAYS_EVERY_DAY != 0
            || weekday >= 7
            || minute >= MINUTES_PER_DAY
            || self.start_min >= MINUTES_PER_DAY
            || self.end_min >= MINUTES_PER_DAY
            || self.start_min == self.end_min
        {
            return false;
        }
        let (start_min, end_min) = (self.start_min, self.end_min);
        let starts_today = self.days & (1 << weekday) != 0;
        if start_min < end_min {
            starts_today && minute >= start_min && minute < end_min
        } else {
            let started_yesterday = self.days & (1 << ((weekday + 6) % 7)) != 0;
            (starts_today && minute >= start_min) || (started_yesterday && minute < end_min)
        }
    }

    /// "Work - Focus, Weekdays 09:00-17:00" style label.
    pub fn label(&self) -> String {
        // Hand-built schedules (public fields) may carry
        // oversized/control names or out-of-range minutes;
        // labels head for UI/audit, so bound them here.
        let name = crate::model::sanitize_text(&self.name, MAX_SCHEDULE_NAME_CHARS, false);
        if self.start_min >= MINUTES_PER_DAY
            || self.end_min >= MINUTES_PER_DAY
            || self.start_min == self.end_min
        {
            return format!(
                "{name} - {}, {} invalid{}",
                self.mode.label(),
                days_label(self.days),
                if self.enabled { "" } else { " (off)" }
            );
        }
        let start = self.start_min;
        let end = self.end_min;
        format!(
            "{} - {}, {} {:02}:{:02}-{:02}:{:02}{}",
            name,
            self.mode.label(),
            days_label(self.days),
            start / 60,
            start % 60,
            end / 60,
            end % 60,
            if self.enabled { "" } else { " (off)" }
        )
    }
}

/// "Every day", "Weekdays", "Weekends", or "Mon, Wed, Fri".
pub fn days_label(days: u8) -> String {
    match days & DAYS_EVERY_DAY {
        DAYS_EVERY_DAY => "Every day".into(),
        DAYS_WEEKDAYS => "Weekdays".into(),
        DAYS_WEEKEND => "Weekends".into(),
        0 => "No days".into(),
        mask => (0..7)
            .filter(|d| mask & (1 << d) != 0)
            .map(|d| DAY_NAMES[d as usize])
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Canonical machine form for persistence: "mon,tue,wed".
pub fn days_tag(days: u8) -> String {
    (0..7)
        .filter(|d| days & (1 << d) != 0)
        .map(|d| DAY_NAMES[d as usize].to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

/// Parse a day spec: "daily"/"every day", "weekdays",
/// "weekend", a range "mon-fri" (may wrap, "fri-mon"), a
/// comma list "mon,wed,fri", single days, or a raw numeric
/// mask (0..=127) for hand-edited stores. Case-insensitive;
/// full day names accepted. `None` on anything unrecognised
/// or an empty selection.
pub fn parse_days(spec: &str) -> Option<u8> {
    if spec.len() > 256 {
        return None; // bounded scan; longest legit spec is tiny
    }
    // Exact spacing: padded specs and spaces around separators
    // are foreign spellings, not repaired into a window. The
    // one documented space is inside "every day" below.
    let s = spec.to_ascii_lowercase();
    match s.as_str() {
        "" => return None,
        "daily" | "every day" | "everyday" | "all" => return Some(DAYS_EVERY_DAY),
        "weekdays" | "weekday" => return Some(DAYS_WEEKDAYS),
        "weekend" | "weekends" => return Some(DAYS_WEEKEND),
        _ => {}
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        // Canonical mask only: `+31` / `031` are foreign
        // spellings of a hand-edited store, not the writer's.
        if s.len() > 1 && s.starts_with('0') {
            return None;
        }
        let mask: u8 = s.parse().ok()?;
        return (mask != 0 && mask & !DAYS_EVERY_DAY == 0).then_some(mask);
    }
    let day_index = |token: &str| -> Option<u8> {
        match token {
            "mon" | "monday" => Some(0),
            "tue" | "tues" | "tuesday" => Some(1),
            "wed" | "wednesday" => Some(2),
            "thu" | "thur" | "thurs" | "thursday" => Some(3),
            "fri" | "friday" => Some(4),
            "sat" | "saturday" => Some(5),
            "sun" | "sunday" => Some(6),
            _ => None,
        }
    };
    let mut mask = 0u8;
    for part in s.split(',') {
        // A day named twice (directly or via a range) is a
        // contradictory spec, not a union to guess at.
        let mut part_mask = 0u8;
        if let Some((from, to)) = part.split_once('-') {
            let (mut d, end) = (day_index(from)?, day_index(to)?);
            loop {
                part_mask |= 1 << d;
                if d == end {
                    break;
                }
                d = (d + 1) % 7;
            }
        } else {
            part_mask |= 1 << day_index(part)?;
        }
        if mask & part_mask != 0 {
            return None;
        }
        mask |= part_mask;
    }
    (mask != 0).then_some(mask)
}

/// Convert Unix seconds plus a local UTC offset (minutes) to
/// (weekday 0=Mon, minute of day). Pure arithmetic; the
/// caller supplies the offset, so DST is the caller's job.
pub fn weekday_minute_from_unix(unix_secs: i64, offset_min: i32) -> (u8, u16) {
    let offset_min = offset_min.clamp(-14 * 60, 14 * 60);
    let local = unix_secs.saturating_add(i64::from(offset_min) * 60);
    let days = local.div_euclid(86_400);
    let minute = (local.rem_euclid(86_400) / 60) as u16;
    // 1970-01-01 was a Thursday (weekday 3 with Mon = 0).
    let weekday = days.saturating_add(3).rem_euclid(7) as u8;
    (weekday, minute)
}

/// Parse `+HHMM` / `-HHMM` (the `date +%z` shape).
pub fn parse_offset_hhmm(s: &str) -> Option<i32> {
    // Exact `date +%z` output: the value plus its single
    // trailing LF. Space/tab/CRLF padding is foreign output.
    let s = s.strip_suffix('\n').unwrap_or(s);
    // Sign is required (`date +%z` always emits one); an
    // unsigned value is a foreign/truncated spelling, and
    // guessing + could shift quiet hours by hours.
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, s.strip_prefix('+')?),
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i32 = rest[..2].parse().ok()?;
    let mm: i32 = rest[2..].parse().ok()?;
    // Real offsets run -12:00..=+14:00 as a total: -12:01 is
    // not a zone, and -0000 means "unknown", not UTC.
    let total = sign * (hh * 60 + mm);
    if mm > 59 || (sign < 0 && total == 0) || !(-12 * 60..=14 * 60).contains(&total) {
        return None;
    }
    Some(total)
}

/// Parse `CRABBY_TZ_OFFSET_SECS`: canonical signed decimal
/// (no `+`, leading zeros, `-0` or surrounding space), whole
/// minutes, real range -12:00..=+14:00. Truncating 3599s to
/// 59 minutes would invent an offset nobody configured.
pub fn parse_env_offset_secs(v: &str) -> Option<i32> {
    let mag = v.strip_prefix('-').unwrap_or(v);
    if mag.is_empty()
        || !mag.bytes().all(|b| b.is_ascii_digit())
        || (mag.len() > 1 && mag.starts_with('0'))
        || v == "-0"
    {
        return None;
    }
    let secs: i64 = v.parse().ok()?;
    if secs % 60 != 0 || !(-12 * 3600..=14 * 3600).contains(&secs) {
        return None;
    }
    Some((secs / 60) as i32)
}

/// Discover the local fixed UTC offset in minutes (suite
/// pattern): `CRABBY_TZ_OFFSET_SECS` env (range-checked),
/// else `/bin/date +%z` on Unix, else UTC. No timezone
/// database, so DST transitions are not applied; callers
/// may override with `--offset-min`.
pub fn discover_offset_min() -> i32 {
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Some(min) = parse_env_offset_secs(&v) {
            return min;
        }
    }
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("/bin/date").arg("+%z").output() {
            if let Ok(text) = String::from_utf8(out.stdout) {
                if let Some(min) = parse_offset_hhmm(&text) {
                    return min;
                }
            }
        }
    }
    0
}

/// A validated collection of focus schedules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduleSet {
    schedules: Vec<FocusSchedule>,
}

impl ScheduleSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn schedules(&self) -> &[FocusSchedule] {
        &self.schedules
    }

    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.schedules.len()
    }

    /// Add a schedule. Names are unique case-insensitively so
    /// toggle/remove by name is unambiguous; use
    /// [`ScheduleSet::upsert`] to replace deliberately.
    pub fn add(&mut self, schedule: FocusSchedule) -> Result<(), String> {
        schedule.validate()?;
        if self
            .schedules
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&schedule.name))
        {
            return Err(format!(
                "a schedule named {:?} already exists",
                schedule.name
            ));
        }
        if self.schedules.len() >= MAX_SCHEDULES {
            return Err(format!("at most {MAX_SCHEDULES} focus schedules"));
        }
        self.schedules.push(schedule);
        Ok(())
    }

    /// Add, replacing any schedule with the same name.
    pub fn upsert(&mut self, schedule: FocusSchedule) -> Result<(), String> {
        schedule.validate()?;
        if let Some(existing) = self
            .schedules
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(&schedule.name))
        {
            *existing = schedule;
            return Ok(());
        }
        self.add(schedule)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        if name.len() > 256 {
            return false;
        }
        let before = self.schedules.len();
        self.schedules
            .retain(|s| !s.name.eq_ignore_ascii_case(name));
        self.schedules.len() != before
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> bool {
        if name.len() > 256 {
            return false;
        }
        match self
            .schedules
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
        {
            Some(s) => {
                s.enabled = enabled;
                true
            }
            None => false,
        }
    }

    /// Mode in force at this weekday/minute, if any window is
    /// active. Do Not Disturb wins over Focus on overlap.
    pub fn active_mode(&self, weekday: u8, minute: u16) -> Option<FocusMode> {
        let mut focus = false;
        for s in &self.schedules {
            if s.is_active(weekday, minute) {
                match s.mode {
                    FocusMode::DoNotDisturb => return Some(FocusMode::DoNotDisturb),
                    FocusMode::Focus => focus = true,
                    FocusMode::Off => {}
                }
            }
        }
        focus.then_some(FocusMode::Focus)
    }

    /// Names of windows active right now, in insertion order.
    pub fn active_names(&self, weekday: u8, minute: u16) -> Vec<&str> {
        self.schedules
            .iter()
            .filter(|s| s.is_active(weekday, minute))
            .map(|s| s.name.as_str())
            .collect()
    }

    /// Minutes until `active_mode` next changes, and the mode
    /// it changes to (`Off` = no window). Scans at most one
    /// week minute-by-minute (10,080 steps of cheap checks),
    /// which stays correct for overnight spill and overlaps
    /// without boundary algebra. `None` when the mode never
    /// changes within a week (no enabled windows, or windows
    /// covering every minute at the same strictness).
    pub fn next_transition(&self, weekday: u8, minute: u16) -> Option<(u32, FocusMode)> {
        if weekday >= 7 || minute >= MINUTES_PER_DAY {
            return None;
        }
        let current = self.active_mode(weekday, minute);
        let start = u32::from(weekday) * 1440 + u32::from(minute);
        for delta in 1..=7 * 1440u32 {
            let t = start + delta;
            let wd = ((t / 1440) % 7) as u8;
            let min = (t % 1440) as u16;
            let mode = self.active_mode(wd, min);
            if mode != current {
                return Some((delta, mode.unwrap_or(FocusMode::Off)));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(name: &str, mode: FocusMode, days: u8, start: u16, end: u16) -> FocusSchedule {
        FocusSchedule::new(name, mode, days, start, end).unwrap()
    }

    #[test]
    fn validation_rejects_bad_windows() {
        assert!(FocusSchedule::new(" ", FocusMode::Focus, DAYS_WEEKDAYS, 540, 1020).is_err());
        assert!(FocusSchedule::new("X", FocusMode::Off, DAYS_WEEKDAYS, 540, 1020).is_err());
        assert!(FocusSchedule::new("X", FocusMode::Focus, 0, 540, 1020).is_err());
        assert!(FocusSchedule::new("X", FocusMode::Focus, 0x80, 540, 1020).is_err());
        assert!(FocusSchedule::new("X", FocusMode::Focus, DAYS_WEEKDAYS, 540, 540).is_err());
        assert!(FocusSchedule::new("X", FocusMode::Focus, DAYS_WEEKDAYS, 1440, 60).is_err());
        assert!(FocusSchedule::new("x".repeat(61), FocusMode::Focus, 1, 540, 1020).is_err());
    }

    #[test]
    fn same_day_window_boundaries() {
        let work = FocusSchedule::work_focus();
        assert!(work.is_active(0, 9 * 60)); // Mon 09:00 inclusive
        assert!(work.is_active(4, 17 * 60 - 1)); // Fri 16:59
        assert!(!work.is_active(4, 17 * 60)); // end exclusive
        assert!(!work.is_active(5, 12 * 60)); // Saturday
        assert!(!work.is_active(0, 8 * 60 + 59));
    }

    #[test]
    fn overnight_spill_attributed_to_start_day() {
        // Friday night only: Fri 22:00 -> Sat 07:00.
        let fri = sched(
            "Fri night",
            FocusMode::DoNotDisturb,
            1 << 4,
            22 * 60,
            7 * 60,
        );
        assert!(fri.is_active(4, 23 * 60)); // Fri evening
        assert!(fri.is_active(5, 3 * 60)); // Sat early = spill
        assert!(!fri.is_active(5, 7 * 60)); // Sat 07:00 end
        assert!(!fri.is_active(6, 3 * 60)); // Sun early: no Sat start
        assert!(!fri.is_active(4, 3 * 60)); // Fri early: no Thu start
        assert!(!fri.is_active(5, 23 * 60)); // Sat evening not selected
    }

    #[test]
    fn weeknight_preset_keeps_weekend_nights_open() {
        let w = FocusSchedule::weeknight_dnd();
        assert!(w.is_active(0, 23 * 60)); // Mon night
        assert!(w.is_active(4, 3 * 60)); // Fri morning spill from Thu
        assert!(!w.is_active(4, 23 * 60)); // Fri night open
        assert!(!w.is_active(5, 23 * 60)); // Sat night open
        assert!(w.is_active(6, 23 * 60)); // Sun night before Monday
        assert!(w.is_active(0, 3 * 60)); // Mon morning spill from Sun
    }

    #[test]
    fn disabled_schedule_never_active() {
        let mut s = FocusSchedule::night_dnd();
        s.enabled = false;
        assert!(!s.is_active(2, 23 * 60));
        assert!(s.label().ends_with("(off)"));
    }

    #[test]
    fn dnd_wins_over_focus_on_overlap() {
        let mut set = ScheduleSet::new();
        set.add(FocusSchedule::work_focus()).unwrap();
        set.add(sched(
            "Lunch DND",
            FocusMode::DoNotDisturb,
            DAYS_WEEKDAYS,
            12 * 60,
            13 * 60,
        ))
        .unwrap();
        assert_eq!(set.active_mode(1, 10 * 60), Some(FocusMode::Focus));
        assert_eq!(
            set.active_mode(1, 12 * 60 + 30),
            Some(FocusMode::DoNotDisturb)
        );
        assert_eq!(set.active_mode(1, 18 * 60), None);
        assert_eq!(set.active_names(1, 12 * 60 + 30), vec!["Work", "Lunch DND"]);
    }

    #[test]
    fn add_upsert_remove_toggle_and_cap() {
        let mut set = ScheduleSet::new();
        set.add(FocusSchedule::work_focus()).unwrap();
        // Duplicate name (any case) is an error, not a replace.
        let dup = sched("work", FocusMode::Focus, DAYS_WEEKDAYS, 600, 900);
        assert!(set.add(dup.clone()).is_err());
        set.upsert(dup).unwrap();
        assert_eq!(set.schedules()[0].start_min, 600);
        assert!(set.set_enabled("WORK", false));
        assert_eq!(set.active_mode(0, 700), None);
        assert!(!set.set_enabled("missing", true));
        assert!(set.remove("Work"));
        assert!(set.is_empty());
        for i in 0..MAX_SCHEDULES {
            set.add(sched(&format!("S{i}"), FocusMode::Focus, 1, 60, 120))
                .unwrap();
        }
        assert!(set
            .add(sched("one too many", FocusMode::Focus, 1, 60, 120))
            .is_err());
    }

    #[test]
    fn next_transition_across_days_and_week_wrap() {
        let mut set = ScheduleSet::new();
        set.add(FocusSchedule::work_focus()).unwrap();
        // Mon 08:00 -> Focus in 60m.
        assert_eq!(set.next_transition(0, 8 * 60), Some((60, FocusMode::Focus)));
        // Mon 16:00 -> Off in 60m.
        assert_eq!(set.next_transition(0, 16 * 60), Some((60, FocusMode::Off)));
        // Fri 17:00 -> next Mon 09:00 = 2d16h = 3840m.
        assert_eq!(
            set.next_transition(4, 17 * 60),
            Some((2 * 1440 + 16 * 60, FocusMode::Focus))
        );
        // Empty set never transitions.
        assert_eq!(ScheduleSet::new().next_transition(0, 0), None);
    }

    #[test]
    fn next_transition_with_overnight_and_overlap() {
        let mut set = ScheduleSet::new();
        set.add(FocusSchedule::night_dnd()).unwrap();
        set.add(FocusSchedule::work_focus()).unwrap();
        // Wed 21:30 -> DND at 22:00.
        assert_eq!(
            set.next_transition(2, 21 * 60 + 30),
            Some((30, FocusMode::DoNotDisturb))
        );
        // Wed 06:00 (DND) -> DND ends 07:00, Focus starts 09:00,
        // so first change is to Off in 60m.
        assert_eq!(set.next_transition(2, 6 * 60), Some((60, FocusMode::Off)));
    }

    #[test]
    fn depth_schedule_names_reject_controls() {
        assert!(
            FocusSchedule::new("Work\u{1b}[31m", FocusMode::Focus, DAYS_WEEKDAYS, 540, 1020)
                .is_err()
        );
        assert!(
            FocusSchedule::new("Work\u{202e}", FocusMode::Focus, DAYS_WEEKDAYS, 540, 1020).is_err()
        );
    }

    #[test]
    fn parse_days_forms() {
        assert_eq!(parse_days("daily"), Some(DAYS_EVERY_DAY));
        assert_eq!(parse_days("Weekdays"), Some(DAYS_WEEKDAYS));
        assert_eq!(parse_days("weekend"), Some(DAYS_WEEKEND));
        assert_eq!(parse_days("mon-fri"), Some(DAYS_WEEKDAYS));
        assert_eq!(
            parse_days("fri-mon"),
            Some((1 << 4) | (1 << 5) | (1 << 6) | 1)
        );
        assert_eq!(parse_days("mon,wed,friday"), Some(1 | 4 | 16));
        assert_eq!(parse_days("31"), Some(DAYS_WEEKDAYS));
        assert_eq!(parse_days(""), None);
        assert_eq!(parse_days("0"), None);
        assert_eq!(parse_days("128"), None);
        assert_eq!(parse_days("funday"), None);
        assert_eq!(parse_days("mon-funday"), None);
        // Round-trip through the canonical tag.
        for mask in [DAYS_EVERY_DAY, DAYS_WEEKDAYS, DAYS_WEEKEND, 0x55, 1] {
            assert_eq!(parse_days(&days_tag(mask)), Some(mask));
        }
        assert_eq!(days_label(DAYS_WEEKDAYS), "Weekdays");
        assert_eq!(days_label(1 | 4 | 16), "Mon, Wed, Fri");
    }

    #[test]
    fn weekday_minute_from_unix_known_dates() {
        // 1970-01-01 00:00 UTC was a Thursday.
        assert_eq!(weekday_minute_from_unix(0, 0), (3, 0));
        // 2026-12-15 22:05 UTC is a Tuesday (verified with
        // `date -u -d @1797372330` when this test was written).
        assert_eq!(weekday_minute_from_unix(1_797_372_330, 0), (1, 22 * 60 + 5));
        // UTC-5 (EST) is the same Tuesday at 17:05.
        assert_eq!(
            weekday_minute_from_unix(1_797_372_330, -300),
            (1, 17 * 60 + 5)
        );
        // Pre-epoch timestamps stay in range.
        let (wd, min) = weekday_minute_from_unix(-1, 0);
        assert_eq!((wd, min), (2, 23 * 60 + 59)); // Wed 1969-12-31 23:59
                                                  // Extreme inputs saturate, never overflow-panic.
        let (wd, min) = weekday_minute_from_unix(i64::MAX, i32::MAX);
        assert!(wd < 7 && min < 1440);
        let (wd, min) = weekday_minute_from_unix(i64::MIN, i32::MIN);
        assert!(wd < 7 && min < 1440);
        assert_eq!(parse_days(&"mon,".repeat(10_000)), None);
    }

    #[test]
    fn offset_discovery_helpers_and_clamps() {
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("+1430"), None);
        assert_eq!(parse_offset_hhmm("-1300"), None);
        assert_eq!(parse_offset_hhmm("garbage"), None);
        // Extreme offsets clamp to the real-world range.
        assert_eq!(
            weekday_minute_from_unix(0, i32::MAX),
            weekday_minute_from_unix(0, 840)
        );
        assert_eq!(weekday_minute_from_unix(i64::MAX, i32::MIN).0 <= 6, true);
    }

    #[test]
    fn proof25_schedule_name_invisible_and_padded_rejected() {
        for name in [
            "Work\u{200b}",
            "Work\u{2066}",
            "Work\u{00ad}",
            "Work\u{e0062}",
        ] {
            assert!(
                FocusSchedule::new(name, FocusMode::Focus, DAYS_WEEKDAYS, 540, 1020).is_err(),
                "{name:?}"
            );
        }
        // Hand-built (public fields) padded names must not enter
        // a set as a look-alike duplicate of the trimmed name.
        let mut padded = FocusSchedule::work_focus();
        padded.name = " Work".into();
        assert!(padded.validate().is_err());
        let mut set = ScheduleSet::new();
        set.add(FocusSchedule::work_focus()).unwrap();
        assert!(set.add(padded).is_err());
    }

    #[test]
    fn proof35_offset_requires_sign_and_schedule_name_fillers() {
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("-0500\n"), Some(-300));
        assert_eq!(parse_offset_hhmm("0530"), None);
        assert_eq!(parse_offset_hhmm("++0530"), None);
        for c in ['\u{034f}', '\u{115f}', '\u{3164}', '\u{ffa0}', '\u{2800}'] {
            assert!(
                FocusSchedule::new(format!("Ni{c}ght"), FocusMode::Focus, 1, 60, 120).is_err(),
                "{c:?}"
            );
        }
    }

    #[test]
    fn proof53_parse_days_canonical_mask() {
        assert_eq!(parse_days("31"), Some(31));
        assert_eq!(parse_days("+31"), None);
        assert_eq!(parse_days("031"), None);
        assert_eq!(parse_days("mon,mon"), None);
        assert_eq!(parse_days("mon-fri,wed"), None);
    }
    #[test]
    fn proof63_out_of_range_never_active() {
        let work = FocusSchedule::work_focus(); // Mon-Fri 09:00-17:00
        assert!(work.is_active(0, 600));
        assert!(!work.is_active(7, 600), "weekday 7 is not Monday");
        assert!(!work.is_active(0, 1440 + 600), "minute wraps");
        let mut bad = work.clone();
        bad.start_min = 1440 + 540;
        assert!(!bad.is_active(0, 600), "hand-built start wraps");
        bad = work.clone();
        bad.days = 0x80 | 0x01;
        assert!(!bad.is_active(0, 600), "invalid day bits");
        bad = work.clone();
        bad.mode = FocusMode::Off;
        assert!(!bad.is_active(0, 600), "off mode window");
        let mut set = ScheduleSet::new();
        set.add(work).unwrap();
        assert_eq!(set.next_transition(7, 600), None);
        assert_eq!(set.next_transition(0, 1440), None);
        assert!(set.next_transition(0, 600).is_some());
    }
    #[test]
    fn proof93_offset_and_env_canonical() {
        assert_eq!(parse_offset_hhmm("-1201"), None);
        assert_eq!(parse_offset_hhmm("-1259"), None);
        assert_eq!(parse_offset_hhmm("-0000"), None);
        assert_eq!(parse_offset_hhmm("\u{a0}-0500\u{a0}"), None);
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_env_offset_secs("3600"), Some(60));
        assert_eq!(parse_env_offset_secs("-18000"), Some(-300));
        for bad in [
            "+3600", "03600", "-0", " 3600", "3600 ", "3599", "90", "-46800", "54000", "",
        ] {
            assert_eq!(parse_env_offset_secs(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(
                FocusSchedule::new(format!("a{c}b"), FocusMode::Focus, DAYS_EVERY_DAY, 60, 120)
                    .is_err(),
                "{c:?} accepted"
            );
        }
    }
}

#[cfg(test)]
mod proof141_tests {
    use super::*;
    #[test]
    fn proof141_day_spec_and_offset_exact_grammar() {
        for bad in [
            "\u{a0}mon",
            "mon\u{a0}",
            " mon",
            "mon ",
            "mon, wed",
            "mon ,wed",
            "mon -fri",
            "mon- fri",
            "every  day",
            "every\tday",
            "mon,,wed",
            "mon,",
            ",mon",
            "mon--fri",
            "mon-fri-sat",
        ] {
            assert_eq!(parse_days(bad), None, "{bad:?}");
        }
        assert_eq!(parse_days("mon,wed,fri"), Some(0b001_0101));
        assert_eq!(parse_days("mon-fri"), Some(DAYS_WEEKDAYS));
        assert_eq!(parse_days("every day"), Some(DAYS_EVERY_DAY));
        assert_eq!(parse_days("Mon"), Some(1));
        for bad in [
            " +0530",
            "+0530 ",
            "\t+0530",
            "+0530\t",
            "+0530\r\n",
            "+0530\n\n",
            "\n+0530",
        ] {
            assert_eq!(parse_offset_hhmm(bad), None, "{bad:?}");
        }
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("+0530\n"), Some(330));
        // Padded schedule names are refused, not trim-repaired into
        // a look-alike of an existing schedule.
        for bad in [" Work", "Work ", "\u{a0}Work", "Work\t"] {
            assert!(
                FocusSchedule::new(bad, FocusMode::Focus, DAYS_WEEKDAYS, 540, 1020).is_err(),
                "{bad:?}"
            );
        }
    }
}
