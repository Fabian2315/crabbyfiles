//! Leap-4 planning depth: calendar recurrence and business
//! days, natural-language "when" parsing, sleep-cycle
//! planning, daylight/DST year analytics, alarm clock-change
//! impact, a multi-timer finish timeline and stopwatch pace
//! plans.
//!
//! Everything here is pure and deterministic: callers pass
//! `now`/dates in, hostile inputs (invalid dates, huge spans,
//! overflow-sized counts, control characters) are refused or
//! capped instead of panicking, and every list result is
//! bounded. Honest limits: recurrence is a small rule set, not
//! RFC 5545; the "when" parser covers the documented phrases
//! only and works at a fixed UTC offset (it does not resolve
//! DST gaps/folds — see `dst::resolve_local` and
//! [`alarm_dst_impacts`] for that); sleep cycles are the
//! conventional ~90-minute planning heuristic, not medical
//! advice; daylight figures inherit the NOAA approximation in
//! `solar`; DST figures inherit the rule-engine limits in
//! `dst`.

use crate::dst::{
    analytics_coverage_start, effective_offset, rule_for_city, transitions_between,
    valid_std_offset, LocalResolution,
};
use crate::model::{Alarm, CountdownTimer, Stopwatch, TimerState, WorldCity};
use crate::solar::{sun_times, SunTimes};
use crate::time::{
    checked_days_from_civil, civil_from_days, civil_from_unix, days_in_month, is_valid_date,
    weekday_from_days, MAX_OFFSET_MIN, MIN_OFFSET_MIN,
};

/// Most occurrences one recurrence query returns.
pub const MAX_RECURRENCE_OCCURRENCES: usize = 366;
/// Most holidays a business-day query considers.
pub const MAX_HOLIDAYS: usize = 4096;
/// Most finishes one timer timeline returns.
pub const MAX_TIMER_TIMELINE_ENTRIES: usize = 256;
/// Most timers one timeline considers (matches the agent cap).
pub const MAX_TIMELINE_TIMERS: usize = 200;
/// Most laps one pace plan covers.
pub const MAX_PACE_LAPS: usize = 1000;

// ---------- civil dates ----------

/// A calendar date (proleptic Gregorian, astronomical year
/// numbering like `time::Civil`). Years are limited to
/// -9999..=9999 so day arithmetic can never overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    pub year: i64,
    pub month: u32,
    pub day: u32,
}

impl CivilDate {
    /// `None` for an invalid date (2023-02-29, month 13) or a
    /// year outside -9999..=9999.
    pub fn new(year: i64, month: u32, day: u32) -> Option<Self> {
        if !(-9999..=9999).contains(&year) || !is_valid_date(year, month, day) {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// Whether the (public) fields form a supported date.
    /// Entry points that take a `CivilDate` refuse hostile
    /// hand-built values instead of treating them as the
    /// epoch or overflowing year arithmetic.
    pub fn is_valid(self) -> bool {
        Self::new(self.year, self.month, self.day).is_some()
    }

    /// Days since 1970-01-01. A forged date reads as the
    /// epoch; [`Self::to_days_checked`] refuses it.
    pub fn to_days(self) -> i64 {
        checked_days_from_civil(self.year, self.month, self.day).unwrap_or(0)
    }

    /// [`Self::to_days`] refusing a forged date instead
    /// of merging it into the epoch (proof 17).
    pub fn to_days_checked(self) -> Option<i64> {
        if self.is_valid() {
            Some(self.to_days())
        } else {
            None
        }
    }

    /// Date for a day count, `None` if it lands outside the
    /// supported year range.
    pub fn from_days(days: i64) -> Option<Self> {
        let (year, month, day) = civil_from_days(days);
        Self::new(year, month, day)
    }

    /// 0 = Sunday .. 6 = Saturday.
    pub fn weekday(self) -> u32 {
        weekday_from_days(self.to_days())
    }

    /// [`Self::weekday`] refusing a forged date.
    pub fn weekday_checked(self) -> Option<u32> {
        self.to_days_checked().map(weekday_from_days)
    }

    /// Shift by whole days; `None` outside the year range.
    pub fn add_days(self, days: i64) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        Self::from_days(self.to_days().checked_add(days)?)
    }

    /// Signed days from `self` to `other` (positive when
    /// `other` is later).
    pub fn days_until(self, other: CivilDate) -> i64 {
        other.to_days() - self.to_days()
    }

    /// [`Self::days_until`] refusing a forged endpoint.
    pub fn days_until_checked(self, other: CivilDate) -> Option<i64> {
        Some(other.to_days_checked()? - self.to_days_checked()?)
    }

    /// Shift by whole months. When the day does not exist in
    /// the target month (Jan 31 + 1 month), `Clamp` lands on
    /// the month's last day and `Skip` returns `None`.
    pub fn add_months(self, months: i64, policy: MonthEndPolicy) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        let total = self
            .year
            .checked_mul(12)?
            .checked_add(self.month as i64 - 1)?;
        let target = total.checked_add(months)?;
        let year = target.div_euclid(12);
        let month = (target.rem_euclid(12) + 1) as u32;
        let last = days_in_month(year, month);
        if self.day > last {
            match policy {
                MonthEndPolicy::Clamp => Self::new(year, month, last),
                MonthEndPolicy::Skip => None,
            }
        } else {
            Self::new(year, month, self.day)
        }
    }

    /// Shift by whole years (Feb 29 follows `policy` in
    /// non-leap target years).
    pub fn add_years(self, years: i64, policy: MonthEndPolicy) -> Option<Self> {
        self.add_months(years.checked_mul(12)?, policy)
    }

    /// `2026-12-18` (years 0..=9999 zero-padded to four).
    /// An invalid hand-built date reads `Invalid date`
    /// instead of a plausible-looking `2026-13-40`.
    pub fn iso(self) -> String {
        if !self.is_valid() {
            return "Invalid date".to_string();
        }
        if (0..=9999).contains(&self.year) {
            format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
        } else {
            format!("{}-{:02}-{:02}", self.year, self.month, self.day)
        }
    }
}

/// What a monthly/yearly rule does when its day does not
/// exist in a month (the 31st in February, Feb 29 yearly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonthEndPolicy {
    /// Land on the month's last day instead.
    Clamp,
    /// Produce no occurrence that month/year.
    Skip,
}

/// Day-of-month of the n-th `weekday` (0=Sunday) of a month:
/// `nth` 1..=5, or -1 for the last one. `None` when the month
/// has no such day (a fifth Monday that does not exist) or
/// the inputs are invalid.
pub fn nth_weekday_of_month(year: i64, month: u32, weekday: u32, nth: i8) -> Option<CivilDate> {
    if weekday > 6 || !(1..=12).contains(&month) {
        return None;
    }
    let last = days_in_month(year, month);
    if nth == -1 {
        let last_date = CivilDate::new(year, month, last)?;
        let back = (last_date.weekday() as i64 - weekday as i64).rem_euclid(7) as u32;
        return CivilDate::new(year, month, last - back);
    }
    if !(1..=5).contains(&nth) {
        return None;
    }
    let first = CivilDate::new(year, month, 1)?;
    let offset = (weekday as i64 - first.weekday() as i64).rem_euclid(7) as u32;
    let day = 1 + offset + (nth as u32 - 1) * 7;
    if day > last {
        None
    } else {
        CivilDate::new(year, month, day)
    }
}

// ---------- recurrence ----------

/// A repeating calendar rule anchored at a start date. This
/// is deliberately smaller than RFC 5545: no BYSETPOS, no
/// exclusion dates, no time-of-day (pair a date with a clock
/// time at the call site).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recurrence {
    /// Every `interval` days from the start date.
    Daily { interval: u32 },
    /// On the marked weekdays (0=Sunday) of every `interval`-th
    /// week, weeks anchored on the Sunday of the start week.
    Weekly { interval: u32, weekdays: [bool; 7] },
    /// On `day` of every `interval`-th month from the start
    /// month, with `policy` for short months.
    MonthlyDay {
        interval: u32,
        day: u32,
        policy: MonthEndPolicy,
    },
    /// On the n-th `weekday` of every `interval`-th month
    /// (`nth` 1..=5 or -1 for last; months without a fifth
    /// such weekday are skipped).
    MonthlyWeekday {
        interval: u32,
        nth: i8,
        weekday: u32,
    },
    /// On `month`/`day` every `interval` years from the start
    /// year, with `policy` for Feb 29.
    Yearly {
        interval: u32,
        month: u32,
        day: u32,
        policy: MonthEndPolicy,
    },
}

impl Recurrence {
    fn validate(&self) -> Result<(), String> {
        let interval_ok = |interval: u32, max: u32| (1..=max).contains(&interval);
        match *self {
            Recurrence::Daily { interval } if interval_ok(interval, 366) => Ok(()),
            Recurrence::Weekly { interval, weekdays }
                if interval_ok(interval, 52) && weekdays.iter().any(|d| *d) =>
            {
                Ok(())
            }
            Recurrence::MonthlyDay { interval, day, .. }
                if interval_ok(interval, 120) && (1..=31).contains(&day) =>
            {
                Ok(())
            }
            Recurrence::MonthlyWeekday {
                interval,
                nth,
                weekday,
            } if interval_ok(interval, 120)
                && weekday <= 6
                && (nth == -1 || (1..=5).contains(&nth)) =>
            {
                Ok(())
            }
            Recurrence::Yearly {
                interval,
                month,
                day,
                ..
            } if interval_ok(interval, 100)
                && (1..=12).contains(&month)
                && day >= 1
                && day <= days_in_month(2024, month) =>
            {
                // 2024 is a leap year, so Feb 29 validates here
                // and `policy` decides non-leap years.
                Ok(())
            }
            _ => Err("invalid recurrence rule".into()),
        }
    }

    /// The next `count` occurrence dates on/after both `start`
    /// (the anchor; earlier candidates never occur) and
    /// `from`. `count` above
    /// [`MAX_RECURRENCE_OCCURRENCES`] is an error; an invalid rule is an
    /// error rather than an empty list, so a caller bug is not
    /// mistaken for "never happens".
    pub fn occurrences(
        &self,
        start: CivilDate,
        from: CivilDate,
        count: usize,
    ) -> Result<Vec<CivilDate>, String> {
        self.validate()?;
        if !start.is_valid() || !from.is_valid() {
            return Err("invalid recurrence date".into());
        }
        if count > MAX_RECURRENCE_OCCURRENCES {
            // Silently returning the cap read as the full
            // requested list (proof 17).
            return Err(format!(
                "at most {MAX_RECURRENCE_OCCURRENCES} occurrences per call"
            ));
        }
        let mut out = Vec::new();
        if count == 0 {
            return Ok(out);
        }
        let earliest = start.max(from);
        // Every loop below is iteration-capped as well as
        // count-capped, so a rule that rarely fires (Feb 29
        // with Skip, a fifth weekday) still terminates.
        match *self {
            Recurrence::Daily { interval } => {
                let diff = start.days_until(earliest);
                let steps = if diff <= 0 {
                    0
                } else {
                    (diff + interval as i64 - 1) / interval as i64
                };
                let mut date = start.add_days(steps * interval as i64);
                while out.len() < count {
                    let Some(d) = date else { break };
                    out.push(d);
                    date = d.add_days(interval as i64);
                }
            }
            Recurrence::Weekly { interval, weekdays } => {
                // Anchor on day counts, not a CivilDate: the
                // Sunday of the start week can precede the
                // supported year range (start -9999-01-01 is a
                // Monday) while occurrences are inside it.
                let anchor_days = start.to_days() - start.weekday() as i64;
                let from_sunday_days = earliest.to_days() - earliest.weekday() as i64;
                let weeks_between = (from_sunday_days - anchor_days) / 7;
                let mut week = if weeks_between <= 0 {
                    0
                } else {
                    weeks_between / interval as i64 * interval as i64
                };
                let mut guard = 0;
                while out.len() < count && guard < 20_000 {
                    guard += 1;
                    for wd in 0..7u32 {
                        if !weekdays[wd as usize] {
                            continue;
                        }
                        if let Some(d) = CivilDate::from_days(anchor_days + week * 7 + wd as i64) {
                            if d >= earliest && out.len() < count {
                                out.push(d);
                            }
                        }
                    }
                    week += interval as i64;
                }
            }
            Recurrence::MonthlyDay {
                interval,
                day,
                policy,
            } => {
                let start_month = start.year * 12 + start.month as i64 - 1;
                let from_month = earliest.year * 12 + earliest.month as i64 - 1;
                let diff = from_month - start_month;
                let mut step = if diff <= 0 {
                    0
                } else {
                    diff / interval as i64 * interval as i64
                };
                let mut guard = 0;
                while out.len() < count && guard < 20_000 {
                    guard += 1;
                    let total = start_month + step;
                    let year = total.div_euclid(12);
                    let month = (total.rem_euclid(12) + 1) as u32;
                    let last = days_in_month(year, month);
                    let candidate = if day > last {
                        match policy {
                            MonthEndPolicy::Clamp => CivilDate::new(year, month, last),
                            MonthEndPolicy::Skip => None,
                        }
                    } else {
                        CivilDate::new(year, month, day)
                    };
                    if let Some(d) = candidate {
                        if d >= earliest {
                            out.push(d);
                        }
                    }
                    step += interval as i64;
                }
            }
            Recurrence::MonthlyWeekday {
                interval,
                nth,
                weekday,
            } => {
                let start_month = start.year * 12 + start.month as i64 - 1;
                let from_month = earliest.year * 12 + earliest.month as i64 - 1;
                let diff = from_month - start_month;
                let mut step = if diff <= 0 {
                    0
                } else {
                    diff / interval as i64 * interval as i64
                };
                let mut guard = 0;
                while out.len() < count && guard < 20_000 {
                    guard += 1;
                    let total = start_month + step;
                    let year = total.div_euclid(12);
                    let month = (total.rem_euclid(12) + 1) as u32;
                    if let Some(d) = nth_weekday_of_month(year, month, weekday, nth) {
                        if d >= earliest {
                            out.push(d);
                        }
                    }
                    step += interval as i64;
                }
            }
            Recurrence::Yearly {
                interval,
                month,
                day,
                policy,
            } => {
                let diff = earliest.year - start.year;
                let mut step = if diff <= 0 {
                    0
                } else {
                    diff / interval as i64 * interval as i64
                };
                let mut guard = 0;
                while out.len() < count && guard < 20_000 {
                    guard += 1;
                    let year = start.year + step;
                    let last = days_in_month(year, month);
                    let candidate = if day > last {
                        match policy {
                            MonthEndPolicy::Clamp => CivilDate::new(year, month, last),
                            MonthEndPolicy::Skip => None,
                        }
                    } else {
                        CivilDate::new(year, month, day)
                    };
                    if let Some(d) = candidate {
                        if d >= earliest {
                            out.push(d);
                        }
                    }
                    step += interval as i64;
                }
            }
        }
        Ok(out)
    }

    /// Occurrences in `[from, to]` (both inclusive). A
    /// range holding more than [`MAX_RECURRENCE_OCCURRENCES`]
    /// occurrences is an error, never a silently truncated
    /// list presented as the whole range; exactly the cap
    /// is a complete answer. An inverted window is an
    /// empty list, not an error.
    pub fn occurrences_between(
        &self,
        start: CivilDate,
        from: CivilDate,
        to: CivilDate,
    ) -> Result<Vec<CivilDate>, String> {
        if !start.is_valid() || !from.is_valid() || !to.is_valid() {
            return Err("invalid recurrence date".into());
        }
        if to < from {
            self.validate()?;
            return Ok(Vec::new());
        }
        let occ = self.occurrences(start, from, MAX_RECURRENCE_OCCURRENCES)?;
        let out: Vec<CivilDate> = occ.into_iter().filter(|d| *d <= to).collect();
        // A range holding more than the cap must refuse,
        // not present the first cap-many as the whole range
        // (proof round 15).
        if out.len() == MAX_RECURRENCE_OCCURRENCES {
            if let Some(after) = out.last().and_then(|last| last.add_days(1)) {
                if let Some(next) = self.occurrences(start, after, 1)?.first() {
                    if *next <= to {
                        return Err(format!(
                            "more than {MAX_RECURRENCE_OCCURRENCES} occurrences in range"
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    /// First occurrence strictly after `after`, if any within
    /// the supported year range.
    pub fn next_after(
        &self,
        start: CivilDate,
        after: CivilDate,
    ) -> Result<Option<CivilDate>, String> {
        if !start.is_valid() || !after.is_valid() {
            return Err("invalid recurrence date".into());
        }
        let Some(from) = after.add_days(1) else {
            self.validate()?;
            return Ok(None);
        };
        Ok(self.occurrences(start, from, 1)?.into_iter().next())
    }
}

// ---------- business days ----------

fn holidays_ok(holidays: &[CivilDate]) -> bool {
    // An invalid hand-built holiday is refused, not
    // silently dropped: dropping it would leave the day
    // it meant to block counting as a business day.
    holidays.len() <= MAX_HOLIDAYS && holidays.iter().all(|d| d.is_valid())
}

/// Sorted holiday day-numbers for binary-search membership:
/// the stepping loops below would otherwise be quadratic in
/// days x holidays on a hostile holiday list.
fn holiday_days(holidays: &[CivilDate]) -> Vec<i64> {
    let mut days: Vec<i64> = holidays
        .iter()
        .filter(|d| d.is_valid())
        .map(|d| d.to_days())
        .collect();
    days.sort_unstable();
    days.dedup();
    days
}

fn is_business_day_in(date: CivilDate, holiday_days: &[i64]) -> bool {
    date.is_valid()
        && (1..=5).contains(&date.weekday())
        && holiday_days.binary_search(&date.to_days()).is_err()
}

/// Monday..Friday and not in `holidays`. (Which days are
/// holidays is the caller's locale knowledge; Clock does not
/// ship a holiday calendar.)
pub fn is_business_day(date: CivilDate, holidays: &[CivilDate]) -> bool {
    // Over-cap lists are refused (false) rather than scanned
    // without bound, matching the stepping entry points.
    holidays_ok(holidays) && is_business_day_in(date, &holiday_days(holidays))
}

/// The next business day after `date` (or `date` itself when
/// `inclusive` and it is one). `None` when more than
/// [`MAX_HOLIDAYS`] holidays are passed or no business day
/// exists within a year of stepping (a holiday list that
/// blocks everything).
pub fn next_business_day(
    date: CivilDate,
    holidays: &[CivilDate],
    inclusive: bool,
) -> Option<CivilDate> {
    if !holidays_ok(holidays) || !date.is_valid() {
        return None;
    }
    let holiday_days = holiday_days(holidays);
    let mut cursor = if inclusive { date } else { date.add_days(1)? };
    for _ in 0..400 {
        if is_business_day_in(cursor, &holiday_days) {
            return Some(cursor);
        }
        cursor = cursor.add_days(1)?;
    }
    None
}

/// Shift by `n` business days (negative moves backwards).
/// `n == 0` returns `date` unchanged, even on a weekend —
/// "0 business days from Saturday" is Saturday, not Monday.
/// `None` for |n| > 3660, too many holidays, or a holiday
/// list that blocks stepping for over ~55 years of days.
pub fn add_business_days(date: CivilDate, n: i64, holidays: &[CivilDate]) -> Option<CivilDate> {
    if !holidays_ok(holidays) || !date.is_valid() || !(-3660..=3660).contains(&n) {
        return None;
    }
    if n == 0 {
        return Some(date);
    }
    let holiday_days = holiday_days(holidays);
    let step: i64 = if n > 0 { 1 } else { -1 };
    let mut remaining = n.unsigned_abs() as i64;
    let mut cursor = date;
    let mut guard = 0;
    while remaining > 0 {
        guard += 1;
        if guard > 20_000 {
            return None;
        }
        cursor = cursor.add_days(step)?;
        if is_business_day_in(cursor, &holiday_days) {
            remaining -= 1;
        }
    }
    Some(cursor)
}

/// Business days in `(from, to]` when `to` is after `from`;
/// the negative count of `(to, from]` when it is before, so
/// `business_days_between(a, add_business_days(a, n)) == n`
/// for business-day `a`. `None` for spans over 100 years or
/// too many holidays.
pub fn business_days_between(
    from: CivilDate,
    to: CivilDate,
    holidays: &[CivilDate],
) -> Option<i64> {
    if !holidays_ok(holidays) || !from.is_valid() || !to.is_valid() {
        return None;
    }
    let span = from.days_until(to);
    if span.unsigned_abs() > 36_600 {
        return None;
    }
    if span == 0 {
        return Some(0);
    }
    let (lo, hi, sign) = if span > 0 {
        (from, to, 1i64)
    } else {
        (to, from, -1i64)
    };
    let holiday_days = holiday_days(holidays);
    let mut count = 0i64;
    let mut cursor = lo;
    while cursor < hi {
        cursor = cursor.add_days(1)?;
        if is_business_day_in(cursor, &holiday_days) {
            count += 1;
        }
    }
    Some(sign * count)
}

// ---------- clock-time and "when" parsing ----------

/// Parse a clock time to `(hour, minute, second)` 24-hour.
/// Accepts `7`, `7:30`, `7:30:15`, `19:30`, `1930`, `730`,
/// `7pm`, `7:30 pm`, `12am` (00:00), `12pm` (12:00), `noon`
/// and `midnight`. Rejects `24:00`, leap seconds (`:60`),
/// `13pm`, `0am`, signs, decimals and anything overlong —
/// a rejected time is better than a silently wrong alarm.
pub fn parse_clock_time(text: &str) -> Option<(u32, u32, u32)> {
    if text.chars().count() > 24 || text.chars().any(|c| c.is_control()) {
        return None;
    }
    // Strict shape: surrounding whitespace and one space
    // before a meridiem are fine; internal whitespace
    // (`7 :30`, `n o o n`, `7p m`) is not a clock time.
    let trimmed = text.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "noon" => return Some((12, 0, 0)),
        "midnight" => return Some((0, 0, 0)),
        _ => {}
    }
    let (body, meridiem) = if let Some(b) = trimmed.strip_suffix("a.m.") {
        (b.trim_end(), Some(false))
    } else if let Some(b) = trimmed.strip_suffix("p.m.") {
        (b.trim_end(), Some(true))
    } else if let Some(b) = trimmed.strip_suffix("am") {
        (b.trim_end(), Some(false))
    } else if let Some(b) = trimmed.strip_suffix("pm") {
        (b.trim_end(), Some(true))
    } else {
        (trimmed.as_str(), None)
    };
    if body.is_empty() || body.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let (hour, minute, second) = if body.contains(':') {
        let parts: Vec<&str> = body.split(':').collect();
        if parts.len() > 3 {
            return None;
        }
        // Hour 1-2 digits; minute/second exactly two, so
        // `7:5` is refused rather than read as 07:05.
        if parts[0].is_empty()
            || parts[0].len() > 2
            || !parts[0].bytes().all(|b| b.is_ascii_digit())
            || parts[1..]
                .iter()
                .any(|part| part.len() != 2 || !part.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        let mut nums = [0u32; 3];
        for (i, part) in parts.iter().enumerate() {
            nums[i] = part.parse().ok()?;
        }
        (nums[0], nums[1], nums[2])
    } else {
        if !body.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match body.len() {
            1 | 2 => (body.parse().ok()?, 0, 0),
            // `730` is 07:30; `070`/`007` are ambiguous
            // zero-padded fragments, refused.
            3 if !body.starts_with('0') => (body[..1].parse().ok()?, body[1..].parse().ok()?, 0),
            4 => (body[..2].parse().ok()?, body[2..].parse().ok()?, 0),
            _ => return None,
        }
    };
    if minute > 59 || second > 59 {
        return None;
    }
    let hour = match meridiem {
        Some(pm) => {
            if !(1..=12).contains(&hour) {
                return None;
            }
            match (hour, pm) {
                (12, false) => 0,
                (12, true) => 12,
                (h, true) => h + 12,
                (h, false) => h,
            }
        }
        None => {
            if hour > 23 {
                return None;
            }
            hour
        }
    };
    Some((hour, minute, second))
}

/// How a [`ParsedWhen`] was expressed, so a UI can label
/// "tomorrow 07:30" differently from an explicit date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedWhenKind {
    /// `in 2 hours` — relative to now.
    Relative,
    /// A bare clock time (or `today ...`) landing today.
    Today,
    /// `tomorrow ...`, or a bare clock time that already
    /// passed today and rolled forward.
    Tomorrow,
    /// A weekday name (`friday`, `next friday`).
    Weekday,
    /// An explicit calendar date (may be in the past; the
    /// parser reports the instant, scheduling policy is the
    /// caller's).
    ExplicitDate,
}

/// A parsed "when" expression: the instant plus how it was
/// expressed and a short human label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedWhen {
    pub unix: i64,
    pub kind: ParsedWhenKind,
    pub label: String,
}

fn weekday_from_name(name: &str) -> Option<u32> {
    Some(match name {
        "sunday" | "sun" => 0,
        "monday" | "mon" => 1,
        "tuesday" | "tue" | "tues" => 2,
        "wednesday" | "wed" => 3,
        "thursday" | "thu" | "thur" | "thurs" => 4,
        "friday" | "fri" => 5,
        "saturday" | "sat" => 6,
        _ => return None,
    })
}

fn month_from_name(name: &str) -> Option<u32> {
    Some(match name {
        "january" | "jan" => 1,
        "february" | "feb" => 2,
        "march" | "mar" => 3,
        "april" | "apr" => 4,
        "may" => 5,
        "june" | "jun" => 6,
        "july" | "jul" => 7,
        "august" | "aug" => 8,
        "september" | "sep" | "sept" => 9,
        "october" | "oct" => 10,
        "november" | "nov" => 11,
        "december" | "dec" => 12,
        _ => return None,
    })
}

/// Seconds for `in ...` durations: `<number><unit>` groups
/// (`2h`, `1.5 hours`, `3 days`, `2 weeks`), a colon form
/// (`1:30` = 90 seconds, `1:30:00` = 90 minutes — the timer
/// duration parser's m:ss / h:mm:ss reading), or a
/// bare number meaning minutes. Capped at 366 days.
fn parse_relative_secs(text: &str) -> Result<i64, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("say how long, like 'in 2 hours'".into());
    }
    if t.contains(':') {
        // Same canonical colon shape as the timer parser
        // (m:ss / h:mm:ss, two-digit minute/second fields),
        // but the cap is this parser's 366 days, not the
        // timer parser's 7: "in 200:00:00" is a valid
        // relative instant just as "in 200 hours" is.
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() > 3 {
            return Err("use h:mm:ss at most".into());
        }
        let mut secs: i64 = 0;
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (i > 0 && part.len() != 2)
                || (i == 0 && part.len() > 6)
            {
                return Err(format!("{part:?} is not a number"));
            }
            let v: i64 = part
                .parse()
                .map_err(|_| format!("{part:?} is not a number"))?;
            if i > 0 && v >= 60 {
                return Err("minutes/seconds must be under 60".into());
            }
            secs = secs
                .checked_mul(60)
                .and_then(|s| s.checked_add(v))
                .ok_or_else(|| "that is over a year away".to_string())?;
            if secs > 366 * 86_400 {
                return Err("that is over a year away".into());
            }
        }
        if secs <= 0 {
            return Err("that is not in the future".into());
        }
        return Ok(secs);
    }
    let mut rest = t;
    let mut total_secs: f64 = 0.0;
    let mut any = false;
    let mut seen_units: Vec<&'static str> = Vec::new();
    while !rest.trim().is_empty() {
        rest = rest.trim_start();
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_len == 0 {
            return Err(format!("expected a number in {text:?}"));
        }
        let value: f64 = rest[..num_len]
            .parse()
            .map_err(|_| format!("{:?} is not a number", &rest[..num_len]))?;
        rest = rest[num_len..].trim_start();
        let unit_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let unit = &rest[..unit_len];
        let (unit_class, factor): (&'static str, f64) = match unit {
            // A bare number after "in" reads as minutes
            // ("in 5" at a clock app), unlike timer durations
            // where it reads as seconds.
            "" | "m" | "min" | "mins" | "minute" | "minutes" => ("m", 60.0),
            "s" | "sec" | "secs" | "second" | "seconds" => ("s", 1.0),
            "h" | "hr" | "hrs" | "hour" | "hours" => ("h", 3600.0),
            "d" | "day" | "days" => ("d", 86_400.0),
            "w" | "week" | "weeks" => ("w", 604_800.0),
            other => {
                return Err(format!(
                    "unknown unit {other:?}; use minutes, hours or days"
                ))
            }
        };
        if seen_units.contains(&unit_class) {
            return Err(format!("duplicate unit {unit:?} in duration"));
        }
        seen_units.push(unit_class);
        if !value.is_finite() || value < 0.0 {
            return Err("duration cannot be negative".into());
        }
        total_secs += value * factor;
        if !total_secs.is_finite() || total_secs > 366.0 * 86_400.0 {
            return Err("that is over a year away".into());
        }
        any = true;
        rest = &rest[unit_len..];
    }
    if !any || total_secs < 1.0 {
        return Err("that is not in the future".into());
    }
    // Fractional seconds are not rounded into a different
    // instant than the one asked for.
    if (total_secs - total_secs.round()).abs() > 1e-9 {
        return Err("that is finer than one second".into());
    }
    Ok(total_secs.round() as i64)
}

/// Split a trailing clock time off `tokens` when it is
/// unambiguous (contains `:` or am/pm, or is noon/midnight).
/// A bare trailing number is left alone so `25 dec 2026`
/// does not lose its year to a 20:26 reading.
fn split_trailing_time<'a>(tokens: &[&'a str]) -> (Vec<&'a str>, Option<(u32, u32, u32)>) {
    let looks_like_time = |tok: &str| {
        tok.contains(':')
            || tok.ends_with("am")
            || tok.ends_with("pm")
            || tok == "noon"
            || tok == "midnight"
    };
    if let Some(last) = tokens.last() {
        if looks_like_time(last) {
            if let Some(t) = parse_clock_time(last) {
                return (tokens[..tokens.len() - 1].to_vec(), Some(t));
            }
        }
        if tokens.len() >= 2 && (*last == "am" || *last == "pm") {
            let joined = format!("{}{}", tokens[tokens.len() - 2], last);
            if let Some(t) = parse_clock_time(&joined) {
                return (tokens[..tokens.len() - 2].to_vec(), Some(t));
            }
        }
    }
    (tokens.to_vec(), None)
}

fn when_unix(date: CivilDate, time: (u32, u32, u32), offset_min: i32) -> Option<i64> {
    let local = date.to_days() as i128 * 86_400
        + time.0 as i128 * 3600
        + time.1 as i128 * 60
        + time.2 as i128;
    // Supported instant range (year 0..=9999), as in
    // analytics: a parsed year-10000 instant is not an
    // answer (proof 16).
    i64::try_from(local - offset_min as i128 * 60)
        .ok()
        .filter(|unix| (-62_167_219_200..=253_402_300_799).contains(unix))
}

fn time_label(time: (u32, u32, u32)) -> String {
    if time.2 == 0 {
        format!("{:02}:{:02}", time.0, time.1)
    } else {
        format!("{:02}:{:02}:{:02}", time.0, time.1, time.2)
    }
}

/// Parse a natural "when" expression at a fixed UTC offset:
///
/// - `in 2 hours`, `in 1h30m`, `in 3 days`, `in 5` (minutes)
/// - `7:30`, `7:30pm`, `noon` — next occurrence (today if
///   still ahead, else tomorrow)
/// - `today 7:30` (an error if already past), `tomorrow`,
///   `tomorrow 7am` (bare day words default to 09:00)
/// - `friday`, `friday 18:00` — the coming Friday (today if
///   the time is still ahead); `next friday` skips the coming
///   one, landing a week later
/// - `2026-12-25`, `2026-12-25 9am`, `25 dec 2026`,
///   `dec 25`, `25 december` — explicit dates (no year means
///   the next occurrence of that month/day); a past explicit
///   date still parses, scheduling policy is the caller's
///
/// Fixed-offset only: a wall time inside a DST gap/fold at a
/// world city needs `dst::resolve_local`, not this parser.
pub fn parse_time_expression(
    text: &str,
    now_unix: i64,
    offset_min: i32,
) -> Result<ParsedWhen, String> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) {
        return Err("UTC offset out of range".into());
    }
    if text.chars().count() > 200 || text.chars().any(|c| c.is_control()) {
        return Err("expression too long or contains control characters".into());
    }
    let normalized = text
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if normalized.is_empty() {
        return Err("enter a time like 'tomorrow 7:30' or 'in 2 hours'".into());
    }
    let local_now = civil_from_unix(now_unix, offset_min);
    let today = CivilDate::new(local_now.year, local_now.month, local_now.day)
        .ok_or_else(|| "current date out of range".to_string())?;

    if let Some(rest) = normalized.strip_prefix("in ") {
        let secs = parse_relative_secs(rest)?;
        let unix = now_unix
            .checked_add(secs)
            .filter(|unix| (-62_167_219_200..=253_402_300_799).contains(unix))
            .ok_or_else(|| "that instant is out of range".to_string())?;
        return Ok(ParsedWhen {
            unix,
            kind: ParsedWhenKind::Relative,
            label: format!("in {}", crate::time::format_remaining(secs)),
        });
    }

    let tokens: Vec<&str> = normalized.split(' ').collect();

    // Bare clock time: next occurrence.
    if tokens.len() == 1 {
        if let Some(time) = parse_clock_time(tokens[0]) {
            let mut date = today;
            let mut kind = ParsedWhenKind::Today;
            let mut unix = when_unix(date, time, offset_min)
                .ok_or_else(|| "that instant is out of range".to_string())?;
            if unix <= now_unix {
                date = today
                    .add_days(1)
                    .ok_or_else(|| "that instant is out of range".to_string())?;
                kind = ParsedWhenKind::Tomorrow;
                unix = when_unix(date, time, offset_min)
                    .ok_or_else(|| "that instant is out of range".to_string())?;
            }
            return Ok(ParsedWhen {
                unix,
                kind,
                label: format!(
                    "{} {}",
                    if kind == ParsedWhenKind::Today {
                        "today"
                    } else {
                        "tomorrow"
                    },
                    time_label(time)
                ),
            });
        }
    }

    // today / tomorrow / weekday, with an optional time.
    let (head, skip_week) = if tokens[0] == "next" && tokens.len() >= 2 {
        (tokens[1], true)
    } else {
        (tokens[0], false)
    };
    if skip_week && matches!(head, "today" | "tomorrow") {
        return Err(format!("could not read a date/time in {text:?}"));
    }
    let day_word = matches!(head, "today" | "tomorrow") || weekday_from_name(head).is_some();
    if day_word && !skip_week || (skip_week && weekday_from_name(head).is_some()) {
        let rest = &tokens[if skip_week { 2 } else { 1 }..];
        let time = if rest.is_empty() {
            (9, 0, 0)
        } else {
            let joined = rest.join(" ");
            parse_clock_time(&joined).ok_or_else(|| format!("could not read a time in {text:?}"))?
        };
        let (date, kind) = if head == "today" {
            (today, ParsedWhenKind::Today)
        } else if head == "tomorrow" {
            (
                today
                    .add_days(1)
                    .ok_or_else(|| "that instant is out of range".to_string())?,
                ParsedWhenKind::Tomorrow,
            )
        } else {
            let target = weekday_from_name(head).unwrap_or(0);
            let mut ahead = (target as i64 - today.weekday() as i64).rem_euclid(7);
            if skip_week {
                // "next <weekday>" is the weekday of next
                // week whether or not today's time has
                // passed; applying the passed-time roll as
                // well pushed it two weeks out.
                ahead += 7;
            } else if ahead == 0 {
                // Today only counts if the time is still ahead.
                if let Some(unix) = when_unix(today, time, offset_min) {
                    if unix <= now_unix {
                        ahead = 7;
                    }
                }
            }
            (
                today
                    .add_days(ahead)
                    .ok_or_else(|| "that instant is out of range".to_string())?,
                ParsedWhenKind::Weekday,
            )
        };
        let unix = when_unix(date, time, offset_min)
            .ok_or_else(|| "that instant is out of range".to_string())?;
        if head == "today" && unix <= now_unix {
            return Err("that time has already passed today".into());
        }
        let day_name = if kind == ParsedWhenKind::Weekday {
            crate::time::WEEKDAYS[date.weekday() as usize].to_ascii_lowercase()
        } else {
            head.to_string()
        };
        return Ok(ParsedWhen {
            unix,
            kind,
            label: format!("{day_name} {}", time_label(time)),
        });
    }

    // Explicit dates, with an optional trailing time.
    let (date_tokens, trailing_time) = split_trailing_time(&tokens);
    let time = trailing_time.unwrap_or((9, 0, 0));
    let date = parse_explicit_date(&date_tokens, today, time, now_unix, offset_min)
        .ok_or_else(|| format!("could not read a date/time in {text:?}"))?;
    let unix = when_unix(date, time, offset_min)
        .ok_or_else(|| "that instant is out of range".to_string())?;
    Ok(ParsedWhen {
        unix,
        kind: ParsedWhenKind::ExplicitDate,
        label: format!("{} {}", date.iso(), time_label(time)),
    })
}

fn parse_explicit_date(
    tokens: &[&str],
    today: CivilDate,
    time: (u32, u32, u32),
    now_unix: i64,
    offset_min: i32,
) -> Option<CivilDate> {
    // ISO: 2026-12-25
    if tokens.len() == 1 && tokens[0].contains('-') {
        let parts: Vec<&str> = tokens[0].split('-').collect();
        if parts.len() == 3 {
            // Strict YYYY-MM-DD: signed or single-digit fields
            // (`2026-+2-05`, `2026-2-5`) are refused.
            if parts[0].len() != 4
                || parts[1].len() != 2
                || parts[2].len() != 2
                || !parts
                    .iter()
                    .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
            let year: i64 = parts[0].parse().ok()?;
            let month: u32 = parts[1].parse().ok()?;
            let day: u32 = parts[2].parse().ok()?;
            return CivilDate::new(year, month, day);
        }
        return None;
    }
    // 25 dec 2026 / dec 25 2026 / 25 dec / dec 25. Numeric
    // tokens are unsigned decimal (day 1-2 digits, year
    // exactly four): `+25 dec 2026` and `25 dec 02026` are
    // refused rather than silently normalised.
    let digits = |tok: &str, min: usize, max: usize| {
        (min..=max).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_digit())
    };
    let numeric_ok = match tokens.len() {
        2 => {
            (digits(tokens[0], 1, 2) && month_from_name(tokens[1]).is_some())
                || (month_from_name(tokens[0]).is_some() && digits(tokens[1], 1, 2))
        }
        3 => {
            digits(tokens[2], 4, 4)
                && ((digits(tokens[0], 1, 2) && month_from_name(tokens[1]).is_some())
                    || (month_from_name(tokens[0]).is_some() && digits(tokens[1], 1, 2)))
        }
        _ => false,
    };
    if !numeric_ok {
        return None;
    }
    let (day, month, year) = match tokens.len() {
        2 => {
            if let (Ok(day), Some(month)) = (tokens[0].parse::<u32>(), month_from_name(tokens[1])) {
                (day, month, None)
            } else if let (Some(month), Ok(day)) =
                (month_from_name(tokens[0]), tokens[1].parse::<u32>())
            {
                (day, month, None)
            } else {
                return None;
            }
        }
        3 => {
            if let (Ok(day), Some(month), Ok(year)) = (
                tokens[0].parse::<u32>(),
                month_from_name(tokens[1]),
                tokens[2].parse::<i64>(),
            ) {
                (day, month, Some(year))
            } else if let (Some(month), Ok(day), Ok(year)) = (
                month_from_name(tokens[0]),
                tokens[1].parse::<u32>(),
                tokens[2].parse::<i64>(),
            ) {
                (day, month, Some(year))
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if let Some(year) = year {
        return CivilDate::new(year, month, day);
    }
    // No year: next occurrence of that month/day at `time`
    // (Feb 29 waits for a leap year).
    // 12 years covers Feb 29 across a non-leap century
    // (2096 -> 2104 is an 8-year wait).
    for ahead in 0..=12 {
        if let Some(date) = CivilDate::new(today.year + ahead, month, day) {
            if let Some(unix) = when_unix(date, time, offset_min) {
                if unix > now_unix {
                    return Some(date);
                }
            }
        }
    }
    None
}

// ---------- sleep planning ----------

/// One sleep-cycle option: go to bed at `bedtime_unix`
/// (allowing `fall_asleep_minutes` to drift off) to wake at
/// `wake_unix` after `cycles` whole cycles. The ~90-minute
/// cycle is a planning heuristic, not medical advice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepOption {
    pub bedtime_unix: i64,
    pub wake_unix: i64,
    pub cycles: u32,
    pub sleep_minutes: i64,
    pub fall_asleep_minutes: i64,
    /// 5-6 cycles (7.5-9h at 90 minutes) — the range most
    /// sleep guidance points at; still only a heuristic.
    pub recommended: bool,
}

fn validate_sleep_inputs(cycle_min: i64, fall_asleep_min: i64, count: u32) -> Result<(), String> {
    if !(60..=120).contains(&cycle_min) {
        return Err("sleep cycle must be 60..=120 minutes".into());
    }
    if !(0..=120).contains(&fall_asleep_min) {
        return Err("fall-asleep allowance must be 0..=120 minutes".into());
    }
    if count == 0 || count > 12 {
        return Err("cycle count must be 1..=12".into());
    }
    Ok(())
}

/// Bedtimes for waking at `wake_unix`: 1..=`count` whole
/// cycles, fewest cycles (latest bedtime) first.
pub fn bedtimes_for_wake(
    wake_unix: i64,
    cycle_min: i64,
    fall_asleep_min: i64,
    count: u32,
) -> Result<Vec<SleepOption>, String> {
    validate_sleep_inputs(cycle_min, fall_asleep_min, count)?;
    if !(-62_167_219_200..=253_402_300_799).contains(&wake_unix) {
        return Err("that instant is out of range".into());
    }
    let mut out = Vec::new();
    for cycles in 1..=count {
        let sleep_minutes = cycle_min * cycles as i64;
        let bedtime_unix = wake_unix
            .checked_sub((sleep_minutes + fall_asleep_min) * 60)
            .filter(|t| (-62_167_219_200..=253_402_300_799).contains(t))
            .ok_or_else(|| "that instant is out of range".to_string())?;
        out.push(SleepOption {
            bedtime_unix,
            wake_unix,
            cycles,
            sleep_minutes,
            fall_asleep_minutes: fall_asleep_min,
            recommended: (5..=6).contains(&cycles),
        });
    }
    Ok(out)
}

/// Wake times for going to bed at `bedtime_unix`: the inverse
/// of [`bedtimes_for_wake`], fewest cycles first.
pub fn wake_times_for_bedtime(
    bedtime_unix: i64,
    cycle_min: i64,
    fall_asleep_min: i64,
    count: u32,
) -> Result<Vec<SleepOption>, String> {
    validate_sleep_inputs(cycle_min, fall_asleep_min, count)?;
    if !(-62_167_219_200..=253_402_300_799).contains(&bedtime_unix) {
        return Err("that instant is out of range".into());
    }
    let mut out = Vec::new();
    for cycles in 1..=count {
        let sleep_minutes = cycle_min * cycles as i64;
        let wake_unix = bedtime_unix
            .checked_add((sleep_minutes + fall_asleep_min) * 60)
            .filter(|t| (-62_167_219_200..=253_402_300_799).contains(t))
            .ok_or_else(|| "that instant is out of range".to_string())?;
        out.push(SleepOption {
            bedtime_unix,
            wake_unix,
            cycles,
            sleep_minutes,
            fall_asleep_minutes: fall_asleep_min,
            recommended: (5..=6).contains(&cycles),
        });
    }
    Ok(out)
}

/// Bedtime that lands `cycles` whole sleep cycles before an
/// alarm's next trigger. `None` when the alarm is disabled /
/// has no next trigger, or the cycle inputs are invalid.
pub fn bedtime_for_alarm(
    alarm: &Alarm,
    now_unix: i64,
    offset_min: i32,
    cycle_min: i64,
    fall_asleep_min: i64,
    cycles: u32,
) -> Option<SleepOption> {
    validate_sleep_inputs(cycle_min, fall_asleep_min, cycles).ok()?;
    let wake_unix = alarm.next_trigger(now_unix, offset_min)?;
    let sleep_minutes = cycle_min * cycles as i64;
    Some(SleepOption {
        bedtime_unix: wake_unix
            .checked_sub((sleep_minutes + fall_asleep_min) * 60)
            .filter(|t| (-62_167_219_200..=253_402_300_799).contains(t))?,
        wake_unix,
        cycles,
        sleep_minutes,
        fall_asleep_minutes: fall_asleep_min,
        recommended: (5..=6).contains(&cycles),
    })
}

/// Summary of recorded nights against a nightly target.
/// `debt_minutes` sums only shortfalls (a long night does not
/// cancel a short one in the debt figure; `surplus_minutes`
/// reports the other side separately). Descriptive
/// arithmetic only, not a health assessment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SleepSummary {
    pub nights: usize,
    pub target_minutes: i64,
    pub total_minutes: i64,
    pub average_minutes: f64,
    pub shortest_minutes: i64,
    pub longest_minutes: i64,
    pub debt_minutes: i64,
    pub surplus_minutes: i64,
    pub nights_below_target: usize,
    /// Population standard deviation of nightly minutes.
    pub stddev_minutes: f64,
    /// 100 for identical nights, falling to 0 at a standard
    /// deviation of two hours: `100 * (1 - min(stddev/120, 1))`.
    pub consistency_score: f64,
    /// Duration-only label: "at target", "slightly short",
    /// "short" or "well short" by average vs target.
    pub label: &'static str,
}

/// Summarise 1..=366 nights (each 0..=1440 minutes) against a
/// 60..=960 minute target.
pub fn summarize_sleep(nights_min: &[i64], target_min: i64) -> Result<SleepSummary, String> {
    if nights_min.is_empty() || nights_min.len() > 366 {
        return Err("pass 1..=366 nights".into());
    }
    if !(60..=960).contains(&target_min) {
        return Err("sleep target must be 60..=960 minutes".into());
    }
    if nights_min.iter().any(|n| !(0..=1440).contains(n)) {
        return Err("each night must be 0..=1440 minutes".into());
    }
    let nights = nights_min.len();
    let total: i64 = nights_min.iter().sum();
    let average = total as f64 / nights as f64;
    let variance = nights_min
        .iter()
        .map(|n| (*n as f64 - average).powi(2))
        .sum::<f64>()
        / nights as f64;
    let stddev = variance.sqrt();
    let label = if average >= target_min as f64 {
        "at target"
    } else if average >= target_min as f64 - 60.0 {
        "slightly short"
    } else if average >= target_min as f64 - 120.0 {
        "short"
    } else {
        "well short"
    };
    Ok(SleepSummary {
        nights,
        target_minutes: target_min,
        total_minutes: total,
        average_minutes: average,
        shortest_minutes: *nights_min.iter().min().unwrap_or(&0),
        longest_minutes: *nights_min.iter().max().unwrap_or(&0),
        debt_minutes: nights_min.iter().map(|n| (target_min - n).max(0)).sum(),
        surplus_minutes: nights_min.iter().map(|n| (n - target_min).max(0)).sum(),
        nights_below_target: nights_min.iter().filter(|n| **n < target_min).count(),
        stddev_minutes: stddev,
        consistency_score: 100.0 * (1.0 - (stddev / 120.0).min(1.0)),
        label,
    })
}

// ---------- daylight year analytics ----------

/// A whole year of daylight for one city, from the NOAA
/// approximation in `solar` with the effective (DST-aware)
/// offset in force at each local noon. Sunrise/sunset are
/// minutes after local midnight wrapped into 0..1440, so for
/// the few cities whose daylight interval crosses local
/// midnight (extreme longitude/offset pairings) the
/// earliest/latest figures describe the wrapped clock time,
/// not an unwrapped solar instant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DaylightYear {
    pub year: i64,
    pub longest_date: CivilDate,
    pub longest_min: f64,
    pub shortest_date: CivilDate,
    pub shortest_min: f64,
    pub earliest_sunrise: Option<(CivilDate, f64)>,
    pub latest_sunrise: Option<(CivilDate, f64)>,
    pub earliest_sunset: Option<(CivilDate, f64)>,
    pub latest_sunset: Option<(CivilDate, f64)>,
    pub polar_day_count: u32,
    pub polar_night_count: u32,
    pub total_daylight_min: f64,
    /// Day whose length is closest to twelve hours (an
    /// equinox neighbourhood marker, not the equinox itself).
    pub closest_to_twelve_hours: (CivilDate, f64),
}

fn offset_at_local_noon(city: &WorldCity, date: CivilDate) -> i32 {
    // UTC noon of the civil date is within a day of local
    // noon everywhere; the offset in force then is the one
    // the local date mostly lives under, including on
    // transition days (transitions happen in the small hours).
    let noon_utc = date.to_days() * 86_400 + 43_200;
    effective_offset(city, noon_utc).0
}

/// Daylight analytics for `year` (1900..=2200); `None`
/// outside that range.
fn city_is_valid(city: &WorldCity) -> bool {
    // A DST-rule city's standard offset may not exceed
    // +13:00, or its daylight offset passes UTC+14:00.
    // A catalogue name must carry its catalogue offset
    // (proof 18).
    valid_std_offset(rule_for_city(city), city.offset_min)
        && !crate::dst::catalogue_offset_mismatch(city)
        && city.lat_deg.is_finite()
        && (-90.0..=90.0).contains(&city.lat_deg)
        && city.lon_deg.is_finite()
        && (-180.0..=180.0).contains(&city.lon_deg)
}

pub fn daylight_year(city: &WorldCity, year: i64) -> Option<DaylightYear> {
    if !city_is_valid(city) || !(1900..=2200).contains(&year) {
        return None;
    }
    if let Some(coverage) = analytics_coverage_start(city) {
        if CivilDate::new(year, 1, 1)?.to_days() * 86_400 < coverage {
            return None;
        }
    }
    let jan1 = CivilDate::new(year, 1, 1)?;
    let days = if crate::time::is_leap_year(year) {
        366
    } else {
        365
    };
    let mut out = DaylightYear {
        year,
        longest_date: jan1,
        longest_min: f64::MIN,
        shortest_date: jan1,
        shortest_min: f64::MAX,
        earliest_sunrise: None,
        latest_sunrise: None,
        earliest_sunset: None,
        latest_sunset: None,
        polar_day_count: 0,
        polar_night_count: 0,
        total_daylight_min: 0.0,
        closest_to_twelve_hours: (jan1, f64::MAX),
    };
    for i in 0..days {
        let date = jan1.add_days(i)?;
        let offset = offset_at_local_noon(city, date);
        let times = sun_times(city, date.year, date.month, date.day, offset);
        let length = times.day_length_min().unwrap_or(0.0);
        out.total_daylight_min += length;
        if length > out.longest_min {
            out.longest_min = length;
            out.longest_date = date;
        }
        if length < out.shortest_min {
            out.shortest_min = length;
            out.shortest_date = date;
        }
        if (length - 720.0).abs() < (out.closest_to_twelve_hours.1 - 720.0).abs() {
            out.closest_to_twelve_hours = (date, length);
        }
        match times {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                if out
                    .earliest_sunrise
                    .map(|(_, m)| sunrise_min < m)
                    .unwrap_or(true)
                {
                    out.earliest_sunrise = Some((date, sunrise_min));
                }
                if out
                    .latest_sunrise
                    .map(|(_, m)| sunrise_min > m)
                    .unwrap_or(true)
                {
                    out.latest_sunrise = Some((date, sunrise_min));
                }
                if out
                    .earliest_sunset
                    .map(|(_, m)| sunset_min < m)
                    .unwrap_or(true)
                {
                    out.earliest_sunset = Some((date, sunset_min));
                }
                if out
                    .latest_sunset
                    .map(|(_, m)| sunset_min > m)
                    .unwrap_or(true)
                {
                    out.latest_sunset = Some((date, sunset_min));
                }
            }
            SunTimes::PolarDay => out.polar_day_count += 1,
            SunTimes::PolarNight => out.polar_night_count += 1,
        }
    }
    Some(out)
}

/// Day length today vs yesterday/tomorrow for one city.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DaylightChange {
    pub date: CivilDate,
    pub today_min: f64,
    pub yesterday_min: f64,
    pub tomorrow_min: f64,
    /// `today - yesterday` in minutes (positive: gaining).
    pub change_from_yesterday_min: f64,
    pub gaining: bool,
}

/// `None` for dates outside 1900..=2200 (the neighbours are
/// read across year boundaries, so Dec 31 / Jan 1 work).
pub fn daylight_change(city: &WorldCity, date: CivilDate) -> Option<DaylightChange> {
    if !city_is_valid(city) || !(1900..=2200).contains(&date.year) || !date.is_valid() {
        return None;
    }
    if let Some(coverage) = analytics_coverage_start(city) {
        // Yesterday is read too: it must be inside coverage,
        // not just the requested date.
        if (date.to_days() - 1) * 86_400 < coverage {
            return None;
        }
    }
    let length = |d: CivilDate| {
        sun_times(city, d.year, d.month, d.day, offset_at_local_noon(city, d))
            .day_length_min()
            .unwrap_or(0.0)
    };
    let yesterday = length(date.add_days(-1)?);
    let today = length(date);
    let tomorrow = length(date.add_days(1)?);
    Some(DaylightChange {
        date,
        today_min: today,
        yesterday_min: yesterday,
        tomorrow_min: tomorrow,
        change_from_yesterday_min: today - yesterday,
        gaining: today > yesterday,
    })
}

// ---------- DST / offset timeline ----------

/// One stretch of constant UTC offset for a city:
/// `[from_unix, to_unix)` at `offset_min`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffsetSegment {
    pub from_unix: i64,
    pub to_unix: i64,
    pub offset_min: i32,
    pub is_dst: bool,
}

/// The offset timeline for a city over `[from_unix, to_unix)`:
/// contiguous segments split at DST transitions. Empty for
/// an inverted/empty window, a span over five years, or
/// instants whose UTC year is outside 1900..=2200 (the rule
/// engine's honest range).
pub fn offset_timeline(city: &WorldCity, from_unix: i64, to_unix: i64) -> Vec<OffsetSegment> {
    offset_timeline_checked(city, from_unix, to_unix).unwrap_or_default()
}

/// [`offset_timeline`] with refusal honesty: `None` for an
/// invalid city, an inverted/empty or over-long window, or
/// a window outside the rule engine's modelled coverage,
/// instead of an empty list that reads as a checked
/// timeline with no segments (proof round 15).
pub fn offset_timeline_checked(
    city: &WorldCity,
    from_unix: i64,
    to_unix: i64,
) -> Option<Vec<OffsetSegment>> {
    if !city_is_valid(city)
        || to_unix <= from_unix
        || to_unix as i128 - from_unix as i128 > 5 * 366 * 86_400
    {
        return None;
    }
    let from_year = civil_from_unix(from_unix, 0).year;
    // `to_unix` is exclusive: a window ending exactly at
    // 2201-01-01 covers only instants in 2200.
    let to_year = civil_from_unix(to_unix - 1, 0).year;
    if !(1900..=2200).contains(&from_year) || !(1900..=2200).contains(&to_year) {
        return None;
    }
    if let Some(coverage) = analytics_coverage_start(city) {
        if from_unix < coverage {
            return None;
        }
    }
    let mut points: Vec<i64> = transitions_between(city, from_unix, to_unix)
        .into_iter()
        .map(|(instant, _)| instant)
        .filter(|instant| *instant > from_unix && *instant < to_unix)
        .collect();
    points.sort_unstable();
    points.dedup();
    let mut bounds = vec![from_unix];
    bounds.extend(points);
    bounds.push(to_unix);
    Some(
        bounds
            .windows(2)
            .map(|w| {
                let (offset_min, is_dst) = effective_offset(city, w[0]);
                OffsetSegment {
                    from_unix: w[0],
                    to_unix: w[1],
                    offset_min,
                    is_dst,
                }
            })
            .collect(),
    )
}

/// One UTC calendar year of DST for a city. The window is the
/// UTC year (Jan 1 00:00 UTC to the next), so a southern
/// city's season straddles both ends; `dst_seconds` counts
/// only the part inside the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DstYearSummary {
    pub year: i64,
    /// `(instant, dst_after)` transitions inside the year.
    pub transitions: Vec<(i64, bool)>,
    pub dst_seconds: i64,
    pub standard_seconds: i64,
    pub min_offset_min: i32,
    pub max_offset_min: i32,
    /// First spring-forward instant, if any: the first
    /// transition where the offset increases (clocks jump
    /// ahead), whether into DST or, as in Paraguay's 2024
    /// permanent-offset adoption, into a new standard
    /// offset. Direction, not the DST flag, decides.
    pub spring_forward: Option<i64>,
    /// First fall-back instant, if any: the first
    /// transition where the offset decreases, likewise by
    /// direction rather than the DST flag.
    pub fall_back: Option<i64>,
}

/// `None` for years outside 1900..=2200.
pub fn dst_year_summary(city: &WorldCity, year: i64) -> Option<DstYearSummary> {
    if !(1900..=2200).contains(&year) {
        return None;
    }
    let from = CivilDate::new(year, 1, 1)?.to_days() * 86_400;
    let to = CivilDate::new(year + 1, 1, 1)?.to_days() * 86_400;
    let segments = offset_timeline(city, from, to);
    if segments.is_empty() {
        return None;
    }
    let transitions: Vec<(i64, bool)> = transitions_between(city, from, to)
        .into_iter()
        .filter(|(instant, _)| *instant > from && *instant < to)
        .collect();
    let mut dst_seconds = 0i64;
    let mut standard_seconds = 0i64;
    for seg in &segments {
        if seg.is_dst {
            dst_seconds += seg.to_unix - seg.from_unix;
        } else {
            standard_seconds += seg.to_unix - seg.from_unix;
        }
    }
    // Spring/fall are clock directions, not DST-flag
    // edges: Paraguay's permanent-offset adoption springs
    // forward into a standard offset (dst_after is false),
    // and reporting no spring-forward that year hid the
    // gap (proof round 15).
    let direction =
        |instant: i64| effective_offset(city, instant).0 - effective_offset(city, instant - 1).0;
    Some(DstYearSummary {
        year,
        spring_forward: transitions
            .iter()
            .find(|(instant, _)| direction(*instant) > 0)
            .map(|(instant, _)| *instant),
        fall_back: transitions
            .iter()
            .find(|(instant, _)| direction(*instant) < 0)
            .map(|(instant, _)| *instant),
        transitions,
        dst_seconds,
        standard_seconds,
        min_offset_min: segments.iter().map(|s| s.offset_min).min().unwrap_or(0),
        max_offset_min: segments.iter().map(|s| s.offset_min).max().unwrap_or(0),
    })
}

/// How a daily wall-clock alarm time lands on one local date
/// in a city.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlarmDstKind {
    /// Rings once, at the usual instant.
    Unique,
    /// Spring-forward gap: the wall time never occurs. Clock
    /// alarms at a fixed offset would ring an hour late/early
    /// in wall terms; a city-aware scheduler must decide.
    Gap,
    /// Fall-back fold: the wall time occurs twice.
    Fold,
}

/// One date's resolution of a daily alarm time in a city.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlarmDstDay {
    pub date: CivilDate,
    pub hour: u32,
    pub minute: u32,
    pub kind: AlarmDstKind,
    /// Unique: the ring instant. Gap: the transition instant
    /// (first valid moment after the gap). Fold: the earlier
    /// (daylight) occurrence.
    pub unix: i64,
    /// Fold only: the later (standard) occurrence.
    pub second_unix: Option<i64>,
}

fn alarm_dst_day(city: &WorldCity, hour: u32, minute: u32, date: CivilDate) -> Option<AlarmDstDay> {
    // Checked resolver: a wall time in the fold/gap at a
    // coverage boundary (Apia 2021-04-04) resolved Unique
    // under the fixed-offset model (proof 16).
    let resolution =
        crate::dst::resolve_local_checked(city, date.year, date.month, date.day, hour, minute, 0)?;
    Some(match resolution {
        LocalResolution::Unique(unix) => AlarmDstDay {
            date,
            hour,
            minute,
            kind: AlarmDstKind::Unique,
            unix,
            second_unix: None,
        },
        LocalResolution::Ambiguous(first, second) => AlarmDstDay {
            date,
            hour,
            minute,
            kind: AlarmDstKind::Fold,
            unix: first,
            second_unix: Some(second),
        },
        LocalResolution::Nonexistent(transition) => AlarmDstDay {
            date,
            hour,
            minute,
            kind: AlarmDstKind::Gap,
            unix: transition,
            second_unix: None,
        },
    })
}

/// Resolution of a daily `hour:minute` alarm for `days` local
/// dates from `from` (at most 62), so a planner can show
/// the clock-change week honestly. Empty for an invalid time
/// or `days` over the cap.
pub fn alarm_dst_days(
    city: &WorldCity,
    hour: u32,
    minute: u32,
    from: CivilDate,
    days: usize,
) -> Vec<AlarmDstDay> {
    if hour > 23 || minute > 59 || !city_is_valid(city) || !from.is_valid() {
        return Vec::new();
    }
    if let Some(coverage) = analytics_coverage_start(city) {
        if from.to_days() * 86_400 < coverage {
            return Vec::new();
        }
    }
    if days > 62 {
        // Clamping to 62 read as checking every requested
        // date (proof 17); empty is the refusal.
        return Vec::new();
    }
    let wanted = days;
    let out: Vec<AlarmDstDay> = (0..wanted as i64)
        .filter_map(|i| from.add_days(i))
        .filter_map(|date| alarm_dst_day(city, hour, minute, date))
        .collect();
    // All-or-nothing: a silently shortened list would claim
    // the missing dates were checked and found ordinary.
    if out.len() != wanted {
        return Vec::new();
    }
    out
}

/// Only the gap/fold dates for a daily `hour:minute` alarm in
/// `year` (1900..=2200) — the dates a city-aware alarm needs
/// a policy for. Empty for most alarm times (03:30 is usually
/// safe; 02:30 in US/EU cities is not).
pub fn alarm_dst_impacts(city: &WorldCity, hour: u32, minute: u32, year: i64) -> Vec<AlarmDstDay> {
    alarm_dst_impacts_checked(city, hour, minute, year).unwrap_or_default()
}

/// [`alarm_dst_impacts`] with refusal honesty: `None` for
/// an invalid time, a year outside 1900..=2200, or a year
/// only partially inside the rule engine's modelled
/// coverage, instead of an empty list that reads as
/// "checked, no alarm date affected" (proof round 15).
/// A fully covered year with no gap/fold dates answers
/// `Some([])`.
pub fn alarm_dst_impacts_checked(
    city: &WorldCity,
    hour: u32,
    minute: u32,
    year: i64,
) -> Option<Vec<AlarmDstDay>> {
    if hour > 23 || minute > 59 || !city_is_valid(city) || !(1900..=2200).contains(&year) {
        return None;
    }
    if let Some(coverage) = analytics_coverage_start(city) {
        let jan1 = CivilDate::new(year, 1, 1).map(|d| d.to_days() * 86_400);
        if jan1.map(|start| start < coverage).unwrap_or(true) {
            return None;
        }
    }
    let jan1 = CivilDate::new(year, 1, 1)?;
    let days = if crate::time::is_leap_year(year) {
        366
    } else {
        365
    };
    // All-or-nothing like alarm_dst_days: a date that fails
    // to resolve must not silently shorten the year.
    let mut out = Vec::new();
    for i in 0..days {
        let date = jan1.add_days(i)?;
        let day = alarm_dst_day(city, hour, minute, date)?;
        if day.kind != AlarmDstKind::Unique {
            out.push(day);
        }
    }
    Some(out)
}

// ---------- timer finish timeline ----------

/// One projected timer-cycle finish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerFinish {
    pub timer_id: u64,
    /// Label truncated to 200 chars, so a hostile host label
    /// cannot make timeline entries arbitrarily large.
    pub label: String,
    /// 1-based number of the cycle that finishes.
    pub cycle: u32,
    pub finish_ms: i64,
    /// True when the timer is not currently running, so this
    /// is a resume/start-now projection, not a promise.
    pub projected: bool,
}

/// Every timer-cycle finish in `[now_ms, now_ms + horizon_ms]`
/// across all timers, soonest first (ties by timer id, then
/// cycle) — the "what rings next, and after that" view the
/// single next-timer read cannot give. `horizon_ms` must be
/// 0..=30 days (empty otherwise), every timer is considered and at most
/// [`MAX_TIMER_TIMELINE_ENTRIES`] finishes returned. Finished
/// timers contribute nothing; a zero-duration timer finishes
/// once at `now_ms`.
pub fn timer_finish_timeline(
    timers: &[CountdownTimer],
    now_ms: i64,
    horizon_ms: i64,
) -> Vec<TimerFinish> {
    if !(0..=30 * 86_400_000).contains(&horizon_ms) {
        // Clamping a negative/over-long horizon answered
        // a different question than asked (proof 17).
        return Vec::new();
    }
    let horizon_end = now_ms as i128 + horizon_ms as i128;
    // Bounded top-N heap of (finish, id, cycle, timer
    // index): materialising up to 256 finishes (with a
    // cloned label) per timer before truncating was
    // unbounded intermediate allocation on a hostile
    // slice (proof 18). Labels resolve only for retained
    // entries.
    let mut heap: std::collections::BinaryHeap<(i64, u64, u32, usize)> =
        std::collections::BinaryHeap::new();
    let offer = |heap: &mut std::collections::BinaryHeap<(i64, u64, u32, usize)>,
                 finish: i128,
                 id: u64,
                 cycle: u32,
                 idx: usize|
     -> bool {
        // Returns false when this timer's later (larger)
        // finishes cannot enter the top set either.
        if finish > horizon_end || finish > i64::MAX as i128 {
            return false;
        }
        if finish < now_ms as i128 {
            return true;
        }
        let key = (finish as i64, id, cycle);
        if heap.len() >= MAX_TIMER_TIMELINE_ENTRIES {
            let worst = heap.peek().map(|w| (w.0, w.1, w.2)).unwrap();
            if key >= worst {
                return finish < worst.0 as i128;
            }
            heap.pop();
        }
        heap.push((key.0, key.1, key.2, idx));
        true
    };
    // Scan every timer: taking the first MAX_TIMELINE_TIMERS
    // dropped a sooner finish from a later timer, breaking
    // soonest-first (proof 16). Output stays capped.
    for (idx, timer) in timers.iter().enumerate() {
        if timer.state == TimerState::Finished
            || timer.cycles_done >= timer.cycles_total.max(1)
            // Forged Running with no end has no known finish.
            || (timer.state == TimerState::Running && timer.ends_at_ms().is_none())
            // Negative duration is invalid, never finishing
            // (zero keeps its documented immediate finish).
            || timer.duration_ms < 0
            // Idle with cycles already done is inconsistent:
            // start() resets the count, so projecting only
            // the remaining cycles invents history (proof 18).
            || (timer.state == TimerState::Idle && timer.cycles_done > 0)
        {
            continue;
        }
        if timer.duration_ms == 0 {
            offer(
                &mut heap,
                now_ms as i128,
                timer.id,
                timer.cycles_done.saturating_add(1),
                idx,
            );
            continue;
        }
        // First future finish and its cycle. A running timer
        // overdue by whole cycles has already burned them
        // (poll semantics): projecting from `now` shifted
        // every later finish late (proof 18).
        let (mut finish, mut cycle) = if timer.state == TimerState::Running {
            let end = timer.ends_at_ms().unwrap_or(now_ms) as i128;
            let duration = timer.duration_ms as i128;
            if end > now_ms as i128 {
                (end, timer.cycles_done.saturating_add(1))
            } else {
                let burned = (now_ms as i128 - end) / duration + 1;
                let done = timer.cycles_done as i128 + burned;
                if done >= timer.cycles_total.max(1) as i128 {
                    continue;
                }
                (end + burned * duration, done as u32 + 1)
            }
        } else {
            (
                now_ms as i128 + timer.remaining_ms(now_ms).max(0) as i128,
                timer.cycles_done.saturating_add(1),
            )
        };
        while cycle <= timer.cycles_total.max(1) {
            if !offer(&mut heap, finish, timer.id, cycle, idx) {
                break;
            }
            finish += timer.duration_ms as i128;
            cycle = cycle.saturating_add(1);
        }
    }
    let mut out: Vec<TimerFinish> = heap
        .into_iter()
        .map(|(finish_ms, timer_id, cycle, idx)| {
            let timer = &timers[idx];
            TimerFinish {
                timer_id,
                label: timer.label.chars().take(200).collect(),
                cycle,
                finish_ms,
                projected: timer.state != TimerState::Running,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.finish_ms
            .cmp(&b.finish_ms)
            .then(a.timer_id.cmp(&b.timer_id))
            .then(a.cycle.cmp(&b.cycle))
    });
    out
}

// ---------- stopwatch pace plan ----------

/// How target splits are distributed over the laps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaceStrategy {
    /// Every lap the same target time.
    Even,
    /// First lap ~2% slower than average, last lap ~2%
    /// faster, linear in between (the classic negative
    /// split), normalised so splits still sum to the target.
    NegativeSplit,
    /// The mirror image: start ~2% fast, fade ~2%.
    PositiveSplit,
}

/// One lap of a pace plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaceSplit {
    /// 1-based lap number.
    pub lap: usize,
    pub target_cumulative_ms: i64,
    pub actual_cumulative_ms: Option<i64>,
    /// `actual - target` (negative = ahead of pace).
    pub delta_ms: Option<i64>,
}

/// A target-pace plan against a stopwatch's recorded laps.
#[derive(Clone, Debug, PartialEq)]
pub struct PacePlan {
    pub target_total_ms: i64,
    pub total_laps: usize,
    pub strategy: PaceStrategy,
    /// Average target lap time.
    pub per_lap_ms: f64,
    pub splits: Vec<PaceSplit>,
    pub completed_laps: usize,
    /// Per-lap time needed over the remaining laps to hit the
    /// target; `None` when no laps remain or the target is
    /// already out of reach (elapsed already past it).
    pub required_remaining_per_lap_ms: Option<f64>,
    /// Finish time if the recorded average lap pace holds;
    /// `None` before the first lap.
    pub projected_total_ms: Option<i64>,
    /// Latest recorded split at or ahead of target (true
    /// before the first lap: nothing is behind yet).
    pub on_pace: bool,
}

/// Pace plan for `total_laps` (1..=[`MAX_PACE_LAPS`]) laps
/// totalling `target_total_ms`. `None` for a non-positive
/// target or an out-of-range lap count. Recorded laps beyond
/// `total_laps` are ignored for splits (the plan is for the
/// race as configured).
pub fn pace_plan_with_strategy(
    stopwatch: &Stopwatch,
    target_total_ms: i64,
    total_laps: usize,
    strategy: PaceStrategy,
) -> Option<PacePlan> {
    if target_total_ms <= 0 || total_laps == 0 || total_laps > MAX_PACE_LAPS {
        return None;
    }
    // Forged laps must not produce an on-pace plan: within
    // the configured race, lap_ms must be the exact total
    // progression and indices sequential. Laps beyond the
    // race are documented as ignored, so they are neither
    // validated nor scanned (an unbounded forged tail must
    // not make this linear in hostile input).
    let mut prev_total = 0i64;
    for (i, lap) in stopwatch.laps.iter().take(total_laps).enumerate() {
        if lap.index != i + 1
            || lap.lap_ms <= 0
            || lap.total_ms <= prev_total
            || lap.total_ms - prev_total != lap.lap_ms
        {
            return None;
        }
        prev_total = lap.total_ms;
    }
    let weights: Vec<f64> = (0..total_laps)
        .map(|i| {
            if total_laps == 1 || strategy == PaceStrategy::Even {
                1.0
            } else {
                let frac = i as f64 / (total_laps - 1) as f64; // 0 first .. 1 last
                match strategy {
                    PaceStrategy::NegativeSplit => 1.0 + 0.04 * (0.5 - frac),
                    PaceStrategy::PositiveSplit => 1.0 + 0.04 * (frac - 0.5),
                    PaceStrategy::Even => 1.0,
                }
            }
        })
        .collect();
    let weight_sum: f64 = weights.iter().sum();
    let completed = stopwatch.laps.len().min(total_laps);
    let mut cumulative_weight = 0.0;
    let mut splits = Vec::with_capacity(total_laps);
    for i in 0..total_laps {
        cumulative_weight += weights[i];
        // Round the final split to the exact target so float
        // drift never makes the plan miss its own finish.
        let target_cumulative_ms = if i + 1 == total_laps {
            target_total_ms
        } else {
            (target_total_ms as f64 * cumulative_weight / weight_sum).round() as i64
        };
        let actual = if i < completed {
            Some(stopwatch.laps[i].total_ms)
        } else {
            None
        };
        splits.push(PaceSplit {
            lap: i + 1,
            target_cumulative_ms,
            actual_cumulative_ms: actual,
            delta_ms: actual.map(|a| a.saturating_sub(target_cumulative_ms)),
        });
    }
    let actual_elapsed = if completed > 0 {
        Some(stopwatch.laps[completed - 1].total_ms)
    } else {
        None
    };
    let required_remaining_per_lap_ms = match actual_elapsed {
        Some(elapsed) if completed < total_laps && elapsed < target_total_ms => {
            Some((target_total_ms - elapsed) as f64 / (total_laps - completed) as f64)
        }
        _ => None,
    };
    let projected_total_ms = actual_elapsed.and_then(|elapsed| {
        if completed == 0 || elapsed <= 0 {
            None
        } else {
            let projected = elapsed as f64 / completed as f64 * total_laps as f64;
            if projected.is_finite() && projected <= i64::MAX as f64 {
                Some(projected.round() as i64)
            } else {
                None
            }
        }
    });
    let on_pace = splits
        .iter()
        .filter_map(|s| s.delta_ms)
        .last()
        .map(|delta| delta <= 0)
        .unwrap_or(true);
    Some(PacePlan {
        target_total_ms,
        total_laps,
        strategy,
        per_lap_ms: target_total_ms as f64 / total_laps as f64,
        splits,
        completed_laps: completed,
        required_remaining_per_lap_ms,
        projected_total_ms,
        on_pace,
    })
}

/// Even-split pace plan; see [`pace_plan_with_strategy`].
pub fn pace_plan(
    stopwatch: &Stopwatch,
    target_total_ms: i64,
    total_laps: usize,
) -> Option<PacePlan> {
    pace_plan_with_strategy(stopwatch, target_total_ms, total_laps, PaceStrategy::Even)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WORLD_CITIES;
    use crate::time::{unix_from_civil, Civil};

    fn d(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).expect("valid test date")
    }

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).expect("city")
    }

    fn unix(year: i64, month: u32, day: u32, hour: u32, minute: u32) -> i64 {
        unix_from_civil(
            &Civil {
                year,
                month,
                day,
                hour,
                minute,
                second: 0,
                weekday: 0,
            },
            0,
        )
    }

    #[test]
    fn civil_date_validation_and_arithmetic() {
        assert!(CivilDate::new(2023, 2, 29).is_none());
        assert!(CivilDate::new(2024, 2, 29).is_some());
        assert!(CivilDate::new(2026, 13, 1).is_none());
        assert!(CivilDate::new(10_000, 1, 1).is_none());
        assert_eq!(d(2026, 12, 18).weekday(), 5); // Friday
        assert_eq!(d(2026, 12, 18).iso(), "2026-12-18");
        assert_eq!(d(2026, 1, 31).add_days(1), Some(d(2026, 2, 1)));
        assert_eq!(d(2026, 12, 18).days_until(d(2027, 1, 18)), 31);
        assert_eq!(
            d(2026, 1, 31).add_months(1, MonthEndPolicy::Clamp),
            Some(d(2026, 2, 28))
        );
        assert_eq!(d(2026, 1, 31).add_months(1, MonthEndPolicy::Skip), None);
        assert_eq!(
            d(2024, 2, 29).add_years(1, MonthEndPolicy::Clamp),
            Some(d(2025, 2, 28))
        );
        assert_eq!(
            d(2024, 2, 29).add_years(4, MonthEndPolicy::Skip),
            Some(d(2028, 2, 29))
        );
        assert_eq!(
            CivilDate::from_days(d(1970, 1, 1).to_days()),
            Some(d(1970, 1, 1))
        );
        assert!(d(9999, 12, 31).add_days(1).is_none());
    }

    #[test]
    fn nth_weekday_of_month_cases() {
        assert_eq!(nth_weekday_of_month(2026, 12, 5, 3), Some(d(2026, 12, 18)));
        assert_eq!(nth_weekday_of_month(2026, 12, 1, -1), Some(d(2026, 12, 28)));
        assert_eq!(nth_weekday_of_month(2026, 2, 1, 5), None);
        assert_eq!(nth_weekday_of_month(2026, 2, 7, 1), None);
        assert_eq!(nth_weekday_of_month(2026, 2, 1, 0), None);
        assert_eq!(nth_weekday_of_month(2026, 13, 1, 1), None);
    }

    #[test]
    fn recurrence_daily_and_weekly() {
        let daily = Recurrence::Daily { interval: 3 };
        assert_eq!(
            daily.occurrences(d(2026, 1, 1), d(2026, 1, 5), 3).unwrap(),
            vec![d(2026, 1, 7), d(2026, 1, 10), d(2026, 1, 13)]
        );
        // `from` before the anchor never invents earlier dates.
        assert_eq!(
            daily.occurrences(d(2026, 1, 10), d(2025, 1, 1), 2).unwrap(),
            vec![d(2026, 1, 10), d(2026, 1, 13)]
        );
        let mwf = Recurrence::Weekly {
            interval: 1,
            weekdays: [false, true, false, true, false, true, false],
        };
        // 2026-12-18 is a Friday.
        assert_eq!(
            mwf.occurrences(d(2026, 12, 18), d(2026, 12, 18), 4)
                .unwrap(),
            vec![
                d(2026, 12, 18),
                d(2026, 12, 21),
                d(2026, 12, 23),
                d(2026, 12, 25)
            ]
        );
        let fortnightly_monday = Recurrence::Weekly {
            interval: 2,
            weekdays: [false, true, false, false, false, false, false],
        };
        assert_eq!(
            fortnightly_monday
                .occurrences(d(2026, 12, 21), d(2026, 12, 21), 3)
                .unwrap(),
            vec![d(2026, 12, 21), d(2027, 1, 4), d(2027, 1, 18)]
        );
    }

    #[test]
    fn recurrence_monthly_and_yearly_policies() {
        let clamp31 = Recurrence::MonthlyDay {
            interval: 1,
            day: 31,
            policy: MonthEndPolicy::Clamp,
        };
        assert_eq!(
            clamp31
                .occurrences(d(2026, 1, 31), d(2026, 1, 31), 4)
                .unwrap(),
            vec![
                d(2026, 1, 31),
                d(2026, 2, 28),
                d(2026, 3, 31),
                d(2026, 4, 30)
            ]
        );
        let skip31 = Recurrence::MonthlyDay {
            interval: 1,
            day: 31,
            policy: MonthEndPolicy::Skip,
        };
        assert_eq!(
            skip31
                .occurrences(d(2026, 1, 31), d(2026, 1, 31), 3)
                .unwrap(),
            vec![d(2026, 1, 31), d(2026, 3, 31), d(2026, 5, 31)]
        );
        let first_monday = Recurrence::MonthlyWeekday {
            interval: 1,
            nth: 1,
            weekday: 1,
        };
        assert_eq!(
            first_monday
                .occurrences(d(2026, 12, 1), d(2026, 12, 1), 3)
                .unwrap(),
            vec![d(2026, 12, 7), d(2027, 1, 4), d(2027, 2, 1)]
        );
        let leap_skip = Recurrence::Yearly {
            interval: 1,
            month: 2,
            day: 29,
            policy: MonthEndPolicy::Skip,
        };
        assert_eq!(
            leap_skip
                .occurrences(d(2024, 2, 29), d(2024, 3, 1), 2)
                .unwrap(),
            vec![d(2028, 2, 29), d(2032, 2, 29)]
        );
        let leap_clamp = Recurrence::Yearly {
            interval: 1,
            month: 2,
            day: 29,
            policy: MonthEndPolicy::Clamp,
        };
        assert_eq!(
            leap_clamp
                .occurrences(d(2024, 2, 29), d(2025, 1, 1), 2)
                .unwrap(),
            vec![d(2025, 2, 28), d(2026, 2, 28)]
        );
    }

    #[test]
    fn recurrence_validation_caps_and_windows() {
        assert!(Recurrence::Daily { interval: 0 }
            .occurrences(d(2026, 1, 1), d(2026, 1, 1), 1)
            .is_err());
        assert!(Recurrence::Weekly {
            interval: 1,
            weekdays: [false; 7]
        }
        .occurrences(d(2026, 1, 1), d(2026, 1, 1), 1)
        .is_err());
        assert!(Recurrence::MonthlyDay {
            interval: 1,
            day: 32,
            policy: MonthEndPolicy::Clamp
        }
        .occurrences(d(2026, 1, 1), d(2026, 1, 1), 1)
        .is_err());
        let daily = Recurrence::Daily { interval: 1 };
        // Proof 17: over-cap count refuses instead of
        // silently returning the cap.
        assert!(daily
            .occurrences(d(2026, 1, 1), d(2026, 1, 1), usize::MAX)
            .is_err());
        assert_eq!(
            daily
                .occurrences(d(2026, 1, 1), d(2026, 1, 1), MAX_RECURRENCE_OCCURRENCES)
                .unwrap()
                .len(),
            MAX_RECURRENCE_OCCURRENCES
        );
        assert!(daily
            .occurrences_between(d(2026, 1, 1), d(2026, 2, 1), d(2026, 1, 1))
            .unwrap()
            .is_empty());
        assert_eq!(
            daily
                .occurrences_between(d(2026, 1, 1), d(2026, 1, 30), d(2026, 2, 2))
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            daily.next_after(d(2026, 1, 1), d(2026, 1, 1)).unwrap(),
            Some(d(2026, 1, 2))
        );
    }

    #[test]
    fn business_day_arithmetic() {
        let fri = d(2026, 12, 18);
        assert!(is_business_day(fri, &[]));
        assert!(!is_business_day(d(2026, 12, 19), &[]));
        assert!(!is_business_day(fri, &[fri]));
        assert_eq!(add_business_days(fri, 1, &[]), Some(d(2026, 12, 21)));
        assert_eq!(add_business_days(fri, 5, &[]), Some(d(2026, 12, 25)));
        assert_eq!(
            add_business_days(fri, 5, &[d(2026, 12, 25)]),
            Some(d(2026, 12, 28))
        );
        assert_eq!(add_business_days(fri, -1, &[]), Some(d(2026, 12, 17)));
        assert_eq!(
            add_business_days(d(2026, 12, 19), 0, &[]),
            Some(d(2026, 12, 19))
        );
        assert_eq!(add_business_days(fri, 3661, &[]), None);
        assert_eq!(business_days_between(fri, d(2026, 12, 25), &[]), Some(5));
        assert_eq!(business_days_between(d(2026, 12, 25), fri, &[]), Some(-5));
        assert_eq!(business_days_between(fri, fri, &[]), Some(0));
        assert_eq!(
            next_business_day(d(2026, 12, 19), &[], false),
            Some(d(2026, 12, 21))
        );
        assert_eq!(next_business_day(fri, &[], true), Some(fri));
        let many_holidays = vec![fri; MAX_HOLIDAYS + 1];
        assert_eq!(add_business_days(fri, 1, &many_holidays), None);
    }

    #[test]
    fn parse_clock_time_forms() {
        assert_eq!(parse_clock_time("7"), Some((7, 0, 0)));
        assert_eq!(parse_clock_time("7:30"), Some((7, 30, 0)));
        assert_eq!(parse_clock_time("7:30:15"), Some((7, 30, 15)));
        assert_eq!(parse_clock_time("19:30"), Some((19, 30, 0)));
        assert_eq!(parse_clock_time("1930"), Some((19, 30, 0)));
        assert_eq!(parse_clock_time("730"), Some((7, 30, 0)));
        assert_eq!(parse_clock_time("7pm"), Some((19, 0, 0)));
        assert_eq!(parse_clock_time("7:30 pm"), Some((19, 30, 0)));
        assert_eq!(parse_clock_time("12am"), Some((0, 0, 0)));
        assert_eq!(parse_clock_time("12pm"), Some((12, 0, 0)));
        assert_eq!(parse_clock_time("noon"), Some((12, 0, 0)));
        assert_eq!(parse_clock_time("midnight"), Some((0, 0, 0)));
        for bad in [
            "24:00", "7:60", "7:30:60", "13pm", "0am", "-7", "7.5", "", "7:5x", "25:00", "7:30xm",
        ] {
            assert_eq!(parse_clock_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_when_relative_and_bare_times() {
        let now = unix(2026, 12, 18, 12, 0); // Friday noon UTC
        let rel = parse_time_expression("in 2 hours", now, 0).unwrap();
        assert_eq!(rel.unix, now + 7200);
        assert_eq!(rel.kind, ParsedWhenKind::Relative);
        assert_eq!(
            parse_time_expression("in 5", now, 0).unwrap().unix,
            now + 300
        );
        // Colon form follows the timer parser: m:ss.
        assert_eq!(
            parse_time_expression("in 1:30", now, 0).unwrap().unix,
            now + 90
        );
        assert_eq!(
            parse_time_expression("in 1:30:00", now, 0).unwrap().unix,
            now + 5400
        );
        assert_eq!(
            parse_time_expression("in 1h30m", now, 0).unwrap().unix,
            now + 5400
        );
        assert_eq!(
            parse_time_expression("in 3 days", now, 0).unwrap().unix,
            now + 3 * 86_400
        );
        let later = parse_time_expression("13:30", now, 0).unwrap();
        assert_eq!(later.unix, unix(2026, 12, 18, 13, 30));
        assert_eq!(later.kind, ParsedWhenKind::Today);
        let rolled = parse_time_expression("7:30", now, 0).unwrap();
        assert_eq!(rolled.unix, unix(2026, 12, 19, 7, 30));
        assert_eq!(rolled.kind, ParsedWhenKind::Tomorrow);
        assert!(parse_time_expression("in 0 minutes", now, 0).is_err());
        assert!(parse_time_expression("in 400 days", now, 0).is_err());
        assert!(parse_time_expression("in -5 minutes", now, 0).is_err());
    }

    #[test]
    fn parse_when_day_words_and_weekdays() {
        let now = unix(2026, 12, 18, 12, 0); // Friday
        assert_eq!(
            parse_time_expression("tomorrow 7am", now, 0).unwrap().unix,
            unix(2026, 12, 19, 7, 0)
        );
        assert_eq!(
            parse_time_expression("tomorrow", now, 0).unwrap().unix,
            unix(2026, 12, 19, 9, 0)
        );
        assert!(parse_time_expression("today 7am", now, 0).is_err());
        assert_eq!(
            parse_time_expression("friday 18:00", now, 0).unwrap().unix,
            unix(2026, 12, 18, 18, 0)
        );
        assert_eq!(
            parse_time_expression("friday 9am", now, 0).unwrap().unix,
            unix(2026, 12, 25, 9, 0)
        );
        assert_eq!(
            parse_time_expression("next friday 18:00", now, 0)
                .unwrap()
                .unix,
            unix(2026, 12, 25, 18, 0)
        );
        let monday = parse_time_expression("monday", now, 0).unwrap();
        assert_eq!(monday.unix, unix(2026, 12, 21, 9, 0));
        assert_eq!(monday.kind, ParsedWhenKind::Weekday);
        // Offset shifts the local day: Friday noon UTC is
        // Friday 21:00 in Tokyo (+9), so tomorrow 07:00 JST
        // is Friday 22:00 UTC.
        assert_eq!(
            parse_time_expression("tomorrow 7am", now, 540)
                .unwrap()
                .unix,
            unix(2026, 12, 18, 22, 0)
        );
    }

    #[test]
    fn parse_when_explicit_dates_and_hostile_input() {
        let now = unix(2026, 12, 18, 12, 0);
        assert_eq!(
            parse_time_expression("2026-12-25 9am", now, 0)
                .unwrap()
                .unix,
            unix(2026, 12, 25, 9, 0)
        );
        assert_eq!(
            parse_time_expression("25 dec 2026", now, 0).unwrap().unix,
            unix(2026, 12, 25, 9, 0)
        );
        assert_eq!(
            parse_time_expression("dec 25 2026 18:30", now, 0)
                .unwrap()
                .unix,
            unix(2026, 12, 25, 18, 30)
        );
        // No year: next occurrence (today's already passed).
        assert_eq!(
            parse_time_expression("18 dec", now, 0).unwrap().unix,
            unix(2027, 12, 18, 9, 0)
        );
        assert_eq!(
            parse_time_expression("29 feb", now, 0).unwrap().unix,
            unix(2028, 2, 29, 9, 0)
        );
        // A past explicit date still parses.
        assert_eq!(
            parse_time_expression("2020-01-01", now, 0).unwrap().kind,
            ParsedWhenKind::ExplicitDate
        );
        for bad in ["2026-02-29", "blah", "", "32 dec 2026", "tomorrow 25:00"] {
            assert!(parse_time_expression(bad, now, 0).is_err(), "{bad}");
        }
        assert!(parse_time_expression("tomorrow\u{7} 7am", now, 0).is_err());
        assert!(parse_time_expression(&"x".repeat(201), now, 0).is_err());
        assert!(parse_time_expression("tomorrow", now, 9999).is_err());
    }

    #[test]
    fn sleep_cycle_options() {
        let wake = unix(2026, 12, 19, 7, 0);
        let options = bedtimes_for_wake(wake, 90, 15, 6).unwrap();
        assert_eq!(options.len(), 6);
        assert_eq!(options[0].cycles, 1);
        assert_eq!(options[5].bedtime_unix, wake - (540 + 15) * 60);
        assert!(options[4].recommended && options[5].recommended);
        assert!(!options[0].recommended);
        let wakes = wake_times_for_bedtime(options[5].bedtime_unix, 90, 15, 6).unwrap();
        assert_eq!(wakes[5].wake_unix, wake);
        assert!(bedtimes_for_wake(wake, 30, 15, 6).is_err());
        assert!(bedtimes_for_wake(wake, 90, 15, 0).is_err());
        assert!(bedtimes_for_wake(wake, 90, 999, 6).is_err());
        assert!(bedtimes_for_wake(i64::MIN, 90, 15, 6).is_err());
    }

    #[test]
    fn bedtime_for_alarm_and_sleep_summary() {
        let now = unix(2026, 12, 18, 12, 0);
        let alarm = Alarm::new(1, "wake", 7, 0);
        let option = bedtime_for_alarm(&alarm, now, 0, 90, 15, 5).unwrap();
        assert_eq!(option.wake_unix, unix(2026, 12, 19, 7, 0));
        assert_eq!(option.sleep_minutes, 450);
        let mut disabled = alarm.clone();
        disabled.enabled = false;
        assert!(bedtime_for_alarm(&disabled, now, 0, 90, 15, 5).is_none());

        let summary = summarize_sleep(&[420, 480, 450], 480).unwrap();
        assert_eq!(summary.nights, 3);
        assert_eq!(summary.debt_minutes, 90);
        assert_eq!(summary.surplus_minutes, 0);
        assert_eq!(summary.nights_below_target, 2);
        assert_eq!(summary.label, "slightly short");
        assert!((summary.average_minutes - 450.0).abs() < 0.001);
        let steady = summarize_sleep(&[480, 480, 480], 480).unwrap();
        assert_eq!(steady.consistency_score, 100.0);
        assert_eq!(steady.label, "at target");
        assert!(summarize_sleep(&[], 480).is_err());
        assert!(summarize_sleep(&[1441], 480).is_err());
        assert!(summarize_sleep(&[480], 30).is_err());
        assert!(summarize_sleep(&vec![480; 367], 480).is_err());
    }

    #[test]
    fn daylight_year_london_and_sydney() {
        let london = daylight_year(city("London"), 2026).unwrap();
        assert!(london.longest_min > 960.0, "{}", london.longest_min);
        assert_eq!(london.longest_date.month, 6);
        assert!(london.shortest_min < 500.0, "{}", london.shortest_min);
        assert_eq!(london.shortest_date.month, 12);
        assert_eq!(london.polar_day_count, 0);
        assert_eq!(london.polar_night_count, 0);
        assert!(london.total_daylight_min > 0.0);
        let (earliest_date, _) = london.earliest_sunrise.unwrap();
        assert!(matches!(earliest_date.month, 5 | 6));
        let sydney = daylight_year(city("Sydney"), 2026).unwrap();
        assert_eq!(sydney.longest_date.month, 12);
        assert_eq!(sydney.shortest_date.month, 6);
        assert!(daylight_year(city("London"), 1800).is_none());
        assert!(daylight_year(city("London"), 2201).is_none());
    }

    #[test]
    fn daylight_change_direction() {
        let jan = daylight_change(city("London"), d(2026, 1, 15)).unwrap();
        assert!(jan.gaining);
        assert!(jan.change_from_yesterday_min > 0.0);
        let jul = daylight_change(city("London"), d(2026, 7, 15)).unwrap();
        assert!(!jul.gaining);
        // Year boundary neighbours resolve.
        assert!(daylight_change(city("London"), d(2026, 12, 31)).is_some());
        assert!(daylight_change(city("London"), d(1800, 6, 1)).is_none());
    }

    #[test]
    fn offset_timeline_and_dst_year() {
        let from = unix(2026, 1, 1, 0, 0);
        let to = unix(2027, 1, 1, 0, 0);
        let ny = offset_timeline(city("New York"), from, to);
        assert_eq!(ny.len(), 3);
        assert_eq!(
            ny.iter().map(|s| s.offset_min).collect::<Vec<_>>(),
            vec![-300, -240, -300]
        );
        for pair in ny.windows(2) {
            assert_eq!(pair[0].to_unix, pair[1].from_unix);
        }
        let tokyo = offset_timeline(city("Tokyo"), from, to);
        assert_eq!(tokyo.len(), 1);
        assert_eq!(tokyo[0].offset_min, 540);
        assert!(offset_timeline(city("Tokyo"), to, from).is_empty());
        assert!(offset_timeline(city("Tokyo"), from, from + 6 * 366 * 86_400).is_empty());

        let summary = dst_year_summary(city("New York"), 2026).unwrap();
        assert_eq!(summary.transitions.len(), 2);
        assert_eq!(summary.min_offset_min, -300);
        assert_eq!(summary.max_offset_min, -240);
        assert_eq!(summary.dst_seconds + summary.standard_seconds, 365 * 86_400);
        // Spring forward 2026-03-08, fall back 2026-11-01 (UTC
        // dates of the transition instants).
        let spring = civil_from_unix(summary.spring_forward.unwrap(), 0);
        assert_eq!((spring.month, spring.day), (3, 8));
        let fall = civil_from_unix(summary.fall_back.unwrap(), 0);
        assert_eq!((fall.month, fall.day), (11, 1));
        let tokyo_year = dst_year_summary(city("Tokyo"), 2026).unwrap();
        assert!(tokyo_year.transitions.is_empty());
        assert_eq!(tokyo_year.dst_seconds, 0);
        assert!(dst_year_summary(city("Tokyo"), 1800).is_none());
    }

    #[test]
    fn alarm_dst_gap_and_fold_impacts() {
        // US spring-forward skips 02:xx; fall-back repeats
        // 01:xx — so 02:30 only gaps and 01:30 only folds.
        let impacts = alarm_dst_impacts(city("New York"), 2, 30, 2026);
        assert_eq!(impacts.len(), 1);
        assert_eq!(impacts[0].kind, AlarmDstKind::Gap);
        assert_eq!(impacts[0].date, d(2026, 3, 8));
        let folds = alarm_dst_impacts(city("New York"), 1, 30, 2026);
        assert_eq!(folds.len(), 1);
        assert_eq!(folds[0].kind, AlarmDstKind::Fold);
        assert_eq!(folds[0].date, d(2026, 11, 1));
        assert_eq!(folds[0].second_unix.unwrap() - folds[0].unix, 3600);
        // 03:30 never falls in a US gap/fold.
        assert!(alarm_dst_impacts(city("New York"), 3, 30, 2026).is_empty());
        // London changes at 01:00/02:00, so 01:30 is the risky
        // alarm time there.
        let london = alarm_dst_impacts(city("London"), 1, 30, 2026);
        assert_eq!(london.len(), 2);
        assert_eq!(london[0].date, d(2026, 3, 29));
        assert_eq!(london[1].date, d(2026, 10, 25));
        let days = alarm_dst_days(city("New York"), 2, 30, d(2026, 3, 7), 3);
        assert_eq!(
            days.iter().map(|x| x.kind).collect::<Vec<_>>(),
            vec![
                AlarmDstKind::Unique,
                AlarmDstKind::Gap,
                AlarmDstKind::Unique
            ]
        );
        assert!(alarm_dst_impacts(city("New York"), 24, 0, 2026).is_empty());
        assert!(alarm_dst_days(city("New York"), 2, 60, d(2026, 3, 7), 3).is_empty());
    }

    #[test]
    fn timer_finish_timeline_order_and_projection() {
        let now_ms = 1_000_000;
        let mut repeating = CountdownTimer::new(2, "rounds", 10 * 60_000);
        repeating.set_cycles_total(3);
        repeating.start(now_ms);
        let mut single = CountdownTimer::new(1, "tea", 5 * 60_000);
        single.start(now_ms);
        let mut finished = CountdownTimer::new(3, "done", 60_000);
        finished.state = TimerState::Finished;
        let paused = CountdownTimer::new(4, "later", 60_000);
        let timeline =
            timer_finish_timeline(&[repeating, single, finished, paused], now_ms, 25 * 60_000);
        let shape: Vec<(u64, u32, i64, bool)> = timeline
            .iter()
            .map(|f| {
                (
                    f.timer_id,
                    f.cycle,
                    (f.finish_ms - now_ms) / 60_000,
                    f.projected,
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (4, 1, 1, true),
                (1, 1, 5, false),
                (2, 1, 10, false),
                (2, 2, 20, false),
            ]
        );
    }

    #[test]
    fn timer_finish_timeline_caps_and_zero_duration() {
        let now_ms = 0;
        let mut fast = CountdownTimer::new(1, "fast", 1000);
        fast.set_cycles_total(999);
        fast.start(now_ms);
        // Proof 17: over-long horizon refuses (empty)
        // instead of clamping to 30 days.
        assert!(timer_finish_timeline(&[fast.clone()], now_ms, i64::MAX).is_empty());
        let timeline = timer_finish_timeline(&[fast], now_ms, 30 * 86_400_000);
        assert_eq!(timeline.len(), MAX_TIMER_TIMELINE_ENTRIES);
        let zero = CountdownTimer::new(9, "zero", 0);
        let timeline = timer_finish_timeline(&[zero], now_ms, 0);
        assert_eq!(timeline.len(), 1);
        assert_eq!(timeline[0].finish_ms, now_ms);
        assert!(timer_finish_timeline(&[], now_ms, 60_000).is_empty());
    }

    #[test]
    fn pace_plan_even_split() {
        let mut sw = Stopwatch::new();
        sw.start(0);
        sw.lap(60_000);
        sw.lap(125_000);
        let plan = pace_plan(&sw, 600_000, 10).unwrap();
        assert_eq!(plan.per_lap_ms, 60_000.0);
        assert_eq!(plan.splits[0].delta_ms, Some(0));
        assert_eq!(plan.splits[1].target_cumulative_ms, 120_000);
        assert_eq!(plan.splits[1].delta_ms, Some(5_000));
        assert_eq!(plan.splits[9].target_cumulative_ms, 600_000);
        assert_eq!(plan.splits[9].actual_cumulative_ms, None);
        assert!(!plan.on_pace);
        assert_eq!(plan.required_remaining_per_lap_ms, Some(59_375.0));
        assert_eq!(plan.projected_total_ms, Some(625_000));
    }

    #[test]
    fn pace_plan_strategies_and_validation() {
        let sw = Stopwatch::new();
        let negative =
            pace_plan_with_strategy(&sw, 600_000, 10, PaceStrategy::NegativeSplit).unwrap();
        // First lap slower than even, plan still ends on target
        // and cumulative targets only increase.
        assert!(negative.splits[0].target_cumulative_ms > 60_000);
        assert_eq!(negative.splits[9].target_cumulative_ms, 600_000);
        assert!(negative
            .splits
            .windows(2)
            .all(|w| w[1].target_cumulative_ms > w[0].target_cumulative_ms));
        assert!(negative.on_pace);
        assert_eq!(negative.projected_total_ms, None);
        let positive =
            pace_plan_with_strategy(&sw, 600_000, 10, PaceStrategy::PositiveSplit).unwrap();
        assert!(positive.splits[0].target_cumulative_ms < 60_000);
        assert!(pace_plan(&sw, 0, 10).is_none());
        assert!(pace_plan(&sw, 600_000, 0).is_none());
        assert!(pace_plan(&sw, 600_000, MAX_PACE_LAPS + 1).is_none());
        let single = pace_plan(&sw, 60_000, 1).unwrap();
        assert_eq!(single.splits[0].target_cumulative_ms, 60_000);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::model::WORLD_CITIES;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }
    const NOW: i64 = 1_797_372_330;

    #[test]
    fn proof_clock_time_strictness() {
        for bad in [
            "7:5",
            "7:5:05",
            "007",
            "070",
            "7 :30",
            "7: 30",
            "n o o n",
            "7p m",
            "7 : 30 pm",
            "+7:30",
            "7:30:5",
        ] {
            assert_eq!(parse_clock_time(bad), None, "{bad:?}");
        }
        for (good, want) in [
            ("7:05", (7, 5, 0)),
            ("730", (7, 30, 0)),
            ("0730", (7, 30, 0)),
            ("19:30", (19, 30, 0)),
            ("7 pm", (19, 0, 0)),
            ("7pm", (19, 0, 0)),
            ("12am", (0, 0, 0)),
            ("noon", (12, 0, 0)),
            (" 7:30 ", (7, 30, 0)),
        ] {
            assert_eq!(parse_clock_time(good), Some(want), "{good:?}");
        }
    }

    #[test]
    fn proof_explicit_date_strictness() {
        for bad in [
            "+25 dec 2026",
            "25 dec +2026",
            "dec +25 2026",
            "2026-2-05",
            "2026-02-5",
            "2026-+2-05",
            "25 dec 02026",
            "2026-02-30",
            "31 apr 2026",
            "25 dec 99999",
            "0 dec 2026",
        ] {
            assert!(parse_time_expression(bad, NOW, -300).is_err(), "{bad:?}");
        }
        assert!(parse_time_expression("25 dec 2026", NOW, -300).is_ok());
        assert!(parse_time_expression("2026-12-25", NOW, -300).is_ok());
        // Extreme now / offset never panic.
        for now in [i64::MIN, i64::MAX] {
            for text in [
                "tomorrow",
                "friday 7:30",
                "25 dec 2026",
                "in 2 hours",
                "7:30",
            ] {
                let _ = parse_time_expression(text, now, 0);
            }
        }
        assert!(parse_time_expression("tomorrow", NOW, i32::MAX).is_err());
        assert!(parse_time_expression("tomorrow", NOW, i32::MIN).is_err());
    }

    #[test]
    fn proof_hostile_civil_date_refused() {
        let hostile = CivilDate {
            year: i64::MAX,
            month: 1,
            day: 1,
        };
        let valid = CivilDate::new(2026, 1, 15).unwrap();
        for rule in [
            Recurrence::Daily { interval: 1 },
            Recurrence::Weekly {
                interval: 1,
                weekdays: [true; 7],
            },
            Recurrence::MonthlyDay {
                interval: 1,
                day: 15,
                policy: MonthEndPolicy::Clamp,
            },
            Recurrence::MonthlyWeekday {
                interval: 1,
                nth: 1,
                weekday: 1,
            },
            Recurrence::Yearly {
                interval: 1,
                month: 1,
                day: 15,
                policy: MonthEndPolicy::Clamp,
            },
        ] {
            assert!(rule.occurrences(hostile, valid, 3).is_err(), "{rule:?}");
            assert!(rule.occurrences(valid, hostile, 3).is_err(), "{rule:?}");
            assert!(
                rule.occurrences_between(valid, hostile, valid).is_err(),
                "{rule:?}"
            );
        }
        let bad_month = CivilDate {
            year: 2026,
            month: 13,
            day: 1,
        };
        assert_eq!(bad_month.add_days(1), None);
        assert_eq!(bad_month.add_months(1, MonthEndPolicy::Clamp), None);
        assert_eq!(hostile.add_months(1, MonthEndPolicy::Clamp), None);
        assert_eq!(next_business_day(bad_month, &[], true), None);
        assert_eq!(add_business_days(bad_month, 1, &[]), None);
        assert_eq!(business_days_between(bad_month, valid, &[]), None);
        assert_eq!(business_days_between(valid, hostile, &[]), None);
        assert_eq!(nth_weekday_of_month(i64::MAX, 1, 0, 1), None);
        assert_eq!(alarm_dst_days(city("Kyiv"), 3, 30, bad_month, 7).len(), 0);
    }

    #[test]
    fn proof_pre_era_analytics_refuse() {
        // Kyiv 1990 is outside the DST engine's era: analytics
        // must refuse, not report a standard-time year.
        assert!(daylight_year(city("Kyiv"), 1990).is_none());
        assert!(dst_year_summary(city("Kyiv"), 1990).is_none());
        assert!(alarm_dst_impacts(city("Kyiv"), 3, 30, 1990).is_empty());
        let from_1990 = CivilDate::new(1990, 1, 1).unwrap().to_days() * 86_400;
        assert!(offset_timeline(city("Kyiv"), from_1990, from_1990 + 86_400).is_empty());
        // Partial-coverage years refuse whole-year summaries.
        assert!(dst_year_summary(city("Nuuk"), 2023).is_none());
        assert!(dst_year_summary(city("Asuncion"), 2016).is_none());
        // Fully covered years still answer, including the
        // Paraguay permanent-adoption year.
        let summary = dst_year_summary(city("Asuncion"), 2024).unwrap();
        assert_eq!(summary.max_offset_min, -180);
        assert!(summary.transitions.iter().any(|(_, after)| !after));
        assert!(dst_year_summary(city("Kyiv"), 2026).is_some());
        assert!(daylight_year(city("Kyiv"), 2026).is_some());
        // Nuuk timeline across the 2024 spring-forward splits.
        let from = CivilDate::new(2024, 3, 1).unwrap().to_days() * 86_400;
        let timeline = offset_timeline(city("Nuuk"), from, from + 60 * 86_400);
        assert_eq!(timeline.len(), 2, "{timeline:?}");
        assert_eq!(
            (timeline[0].offset_min, timeline[1].offset_min),
            (-120, -60)
        );
    }

    #[test]
    fn proof_seeded_recurrence_invariants() {
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed >> 33
        };
        for _ in 0..60 {
            let start = CivilDate::new(
                2020 + (next() % 10) as i64,
                1 + (next() % 12) as u32,
                1 + (next() % 28) as u32,
            )
            .unwrap();
            let rules = [
                Recurrence::Daily {
                    interval: 1 + (next() % 30) as u32,
                },
                Recurrence::Weekly {
                    interval: 1 + (next() % 4) as u32,
                    weekdays: [true, false, true, false, true, false, false],
                },
                Recurrence::MonthlyDay {
                    interval: 1 + (next() % 6) as u32,
                    day: 1 + (next() % 31) as u32,
                    policy: MonthEndPolicy::Skip,
                },
                Recurrence::MonthlyWeekday {
                    interval: 1,
                    nth: -1,
                    weekday: (next() % 7) as u32,
                },
                Recurrence::Yearly {
                    interval: 1,
                    month: 2,
                    day: 29,
                    policy: MonthEndPolicy::Skip,
                },
            ];
            for rule in rules {
                let occ = rule
                    .occurrences(start, start, MAX_RECURRENCE_OCCURRENCES)
                    .unwrap();
                assert!(occ.len() <= MAX_RECURRENCE_OCCURRENCES);
                assert!(occ.windows(2).all(|w| w[0] < w[1]), "{rule:?} {occ:?}");
                assert!(occ.iter().all(|d| *d >= start));
                if let Recurrence::Weekly { weekdays, .. } = rule {
                    assert!(occ.iter().all(|d| weekdays[d.weekday() as usize]));
                }
                if let Recurrence::Yearly { .. } = rule {
                    assert!(occ.iter().all(|d| d.month == 2 && d.day == 29));
                }
            }
        }
    }
}
