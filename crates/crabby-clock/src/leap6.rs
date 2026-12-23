//! Leap-6 depth: calendar computus and fiscal calendars,
//! an RFC 5545 RRULE subset with exclusions, interval
//! algebra, clock drift/skew estimation, twilight bands and
//! solar position / depression-angle times, spoken-time
//! phrasing with an accessibility announcement queue, and
//! countdown / anniversary milestones.
//!
//! Everything is pure and deterministic: callers pass
//! instants/dates in, hostile inputs (oversized text, invalid
//! dates, non-finite floats, overflow-sized counts) are
//! refused or capped instead of panicking, and every list
//! result is bounded. Honest limits: Easter computus is the
//! standard ecclesiastical algorithm (not an astronomical
//! full-moon computation); the 4-4-5 calendar follows the
//! common retail convention documented on
//! [`retail_445_year_start`]; RRULE support is the documented
//! subset only (no BYHOUR/BYMINUTE/BYSECOND/BYWEEKNO/BYYEARDAY,
//! ordinal BYDAY in YEARLY rules is read within each month
//! (RFC 5545 reads it within the year without BYMONTH),
//! no time-zone database — expansion is at a fixed UTC offset,
//! so a wall time in a DST gap/fold still needs
//! `dst::resolve_local`); solar figures inherit the NOAA
//! approximation in `solar` (a few minutes) and the
//! depression-angle helper is a generic solar-angle tool, not
//! a religious ruling; drift estimation assumes roughly
//! linear skew over the sampled window.

use crate::model::WorldCity;
use crate::planner::{nth_weekday_of_month, CivilDate, MonthEndPolicy};
use crate::solar::{solar_terms, zenith_crossing, ZenithCrossing};
use crate::time::{civil_from_unix, days_in_month, is_leap_year, MAX_OFFSET_MIN, MIN_OFFSET_MIN};

/// Longest RRULE text accepted.
pub const MAX_RRULE_CHARS: usize = 512;
/// Most occurrences one RRULE expansion returns.
pub const MAX_RRULE_OCCURRENCES: usize = 512;
/// Most EXDATE exclusions one expansion considers.
pub const MAX_RRULE_EXDATES: usize = 512;
/// Most intervals one algebra operation considers.
pub const MAX_INTERVALS: usize = 4_096;
/// Most drift samples one estimate considers.
pub const MAX_DRIFT_SAMPLES: usize = 4_096;
/// Most queued announcements.
pub const MAX_ANNOUNCEMENTS: usize = 64;
/// Longest announcement text kept, in chars.
pub const MAX_ANNOUNCEMENT_CHARS: usize = 240;
/// Most milestones one query returns.
pub const MAX_MILESTONES: usize = 256;

// ---------- Easter computus and derived feasts ----------

/// Western (Gregorian) Easter Sunday for `year`, by the
/// Anonymous Gregorian computus. `None` outside 1583..=9999
/// (the Gregorian calendar's first full Easter cycle onward);
/// earlier years would need a Julian/Gregorian cutover policy
/// this crate deliberately does not invent.
pub fn western_easter(year: i64) -> Option<CivilDate> {
    if !(1583..=9999).contains(&year) {
        return None;
    }
    let a = year.rem_euclid(19);
    let b = year.div_euclid(100);
    let c = year.rem_euclid(100);
    let d = b.div_euclid(4);
    let e = b.rem_euclid(4);
    let f = (b + 8).div_euclid(25);
    let g = (b - f + 1).div_euclid(3);
    let h = (19 * a + b - d - g + 15).rem_euclid(30);
    let i = c.div_euclid(4);
    let k = c.rem_euclid(4);
    let l = (32 + 2 * e + 2 * i - h - k).rem_euclid(7);
    let m = (a + 11 * h + 22 * l).div_euclid(451);
    let month = (h + l - 7 * m + 114).div_euclid(31) as u32; // 3 or 4
    let day = ((h + l - 7 * m + 114).rem_euclid(31) + 1) as u32;
    CivilDate::new(year, month, day)
}

/// Orthodox Easter Sunday for `year`, as a Gregorian civil
/// date: the Julian computus gives a Julian-calendar date,
/// converted through its Julian Day Number. `None` outside
/// 1583..=9999, matching [`western_easter`].
pub fn orthodox_easter(year: i64) -> Option<CivilDate> {
    if !(1583..=9999).contains(&year) {
        return None;
    }
    let a = year.rem_euclid(4);
    let b = year.rem_euclid(7);
    let c = year.rem_euclid(19);
    let d = (19 * c + 15).rem_euclid(30);
    let e = (2 * a + 4 * b - d + 34).rem_euclid(7);
    let month = (d + e + 114).div_euclid(31); // Julian March/April
    let day = (d + e + 114).rem_euclid(31) + 1;
    // Julian-calendar date -> JDN (Fliegel-Van Flandern form),
    // then JDN -> Gregorian date via the day-count epoch.
    // NB: this formula is stated with truncating division
    // (the (month - 9) / 7 term is negative); Euclidean
    // division would shift the result by a day.
    let jdn = 367 * year - (7 * (year + 5001 + (month - 9) / 7)) / 4
        + (275 * month) / 9
        + day
        + 1_729_777;
    CivilDate::from_days(jdn.checked_sub(2_440_588)?)
}

/// A movable feast relative to (Western) Easter Sunday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MovableFeast {
    AshWednesday,
    PalmSunday,
    MaundyThursday,
    GoodFriday,
    EasterSunday,
    EasterMonday,
    AscensionDay,
    Pentecost,
    CorpusChristi,
}

impl MovableFeast {
    pub fn label(self) -> &'static str {
        match self {
            MovableFeast::AshWednesday => "Ash Wednesday",
            MovableFeast::PalmSunday => "Palm Sunday",
            MovableFeast::MaundyThursday => "Maundy Thursday",
            MovableFeast::GoodFriday => "Good Friday",
            MovableFeast::EasterSunday => "Easter Sunday",
            MovableFeast::EasterMonday => "Easter Monday",
            MovableFeast::AscensionDay => "Ascension Day",
            MovableFeast::Pentecost => "Pentecost",
            MovableFeast::CorpusChristi => "Corpus Christi",
        }
    }

    /// Signed days from Easter Sunday.
    pub fn offset_days(self) -> i64 {
        match self {
            MovableFeast::AshWednesday => -46,
            MovableFeast::PalmSunday => -7,
            MovableFeast::MaundyThursday => -3,
            MovableFeast::GoodFriday => -2,
            MovableFeast::EasterSunday => 0,
            MovableFeast::EasterMonday => 1,
            MovableFeast::AscensionDay => 39,
            MovableFeast::Pentecost => 49,
            MovableFeast::CorpusChristi => 60,
        }
    }

    pub fn all() -> [MovableFeast; 9] {
        [
            MovableFeast::AshWednesday,
            MovableFeast::PalmSunday,
            MovableFeast::MaundyThursday,
            MovableFeast::GoodFriday,
            MovableFeast::EasterSunday,
            MovableFeast::EasterMonday,
            MovableFeast::AscensionDay,
            MovableFeast::Pentecost,
            MovableFeast::CorpusChristi,
        ]
    }
}

/// Date of one movable feast in `year` (Western computus).
pub fn movable_feast(year: i64, feast: MovableFeast) -> Option<CivilDate> {
    western_easter(year)?.add_days(feast.offset_days())
}

/// Every movable feast of `year`, chronological.
pub fn movable_feasts(year: i64) -> Option<Vec<(MovableFeast, CivilDate)>> {
    let easter = western_easter(year)?;
    let mut out = Vec::with_capacity(9);
    for feast in MovableFeast::all() {
        out.push((feast, easter.add_days(feast.offset_days())?));
    }
    Some(out)
}

/// Next Western Easter strictly after `date` (searches at
/// most two years forward, which always suffices).
pub fn next_western_easter(date: CivilDate) -> Option<CivilDate> {
    if !date.is_valid() {
        return None;
    }
    for year in date.year..=date.year.saturating_add(1) {
        if let Some(easter) = western_easter(year) {
            if easter > date {
                return Some(easter);
            }
        }
    }
    None
}

// ---------- fiscal calendars ----------

/// How a fiscal year is labelled: by the calendar year it
/// starts in (UK-style "2026-27" starts 2026) or ends in
/// (US federal FY2027 starts Oct 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiscalYearLabel {
    StartingYear,
    EndingYear,
}

/// A fiscal calendar starting on `start_month`/`start_day`
/// each year (e.g. Oct 1 US federal, Apr 1 UK/Japan, Jul 1
/// Australia). `start_day` is clamped to the month length in
/// short years (a Feb 29 start lands Feb 28 in common years).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiscalCalendar {
    pub start_month: u32,
    pub start_day: u32,
    pub label: FiscalYearLabel,
}

/// Where a date sits inside its fiscal year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiscalPosition {
    /// Labelled fiscal year (per the calendar's convention).
    pub fiscal_year: i64,
    /// 1..=4.
    pub quarter: u32,
    /// Fiscal month/period, 1..=12.
    pub period: u32,
    /// 1-based day within the fiscal year.
    pub day_of_year: u32,
    /// 1-based week within the fiscal year (7-day blocks from
    /// the fiscal new year; 1..=53).
    pub week_of_year: u32,
    /// 1-based day within the quarter.
    pub day_of_quarter: u32,
    /// Days in this fiscal year (365 or 366).
    pub year_length_days: u32,
    /// Days remaining after this date in the fiscal year.
    pub days_remaining: u32,
}

impl FiscalCalendar {
    pub fn new(start_month: u32, start_day: u32, label: FiscalYearLabel) -> Option<Self> {
        if !(1..=12).contains(&start_month) || start_day == 0 || start_day > 31 {
            return None;
        }
        // The start must exist in at least leap years.
        if start_day > days_in_month(2024, start_month) {
            return None;
        }
        Some(Self {
            start_month,
            start_day,
            label,
        })
    }

    /// US federal fiscal year (Oct 1, labelled by ending year).
    pub fn us_federal() -> Self {
        Self {
            start_month: 10,
            start_day: 1,
            label: FiscalYearLabel::EndingYear,
        }
    }

    /// UK / Japan fiscal year (Apr 1, labelled by starting year).
    pub fn april_start() -> Self {
        Self {
            start_month: 4,
            start_day: 1,
            label: FiscalYearLabel::StartingYear,
        }
    }

    fn is_valid(&self) -> bool {
        (1..=12).contains(&self.start_month)
            && self.start_day >= 1
            && self.start_day <= days_in_month(2024, self.start_month)
    }

    /// First day of the fiscal year that starts in calendar
    /// `start_year`.
    pub fn year_start(&self, start_year: i64) -> Option<CivilDate> {
        if !self.is_valid() {
            return None;
        }
        let day = self
            .start_day
            .min(days_in_month(start_year, self.start_month));
        CivilDate::new(start_year, self.start_month, day)
    }

    fn label_for_start_year(&self, start_year: i64) -> i64 {
        match self.label {
            FiscalYearLabel::StartingYear => start_year,
            FiscalYearLabel::EndingYear => {
                // A Jan 1 start ends in the same calendar year.
                if self.start_month == 1 && self.start_day == 1 {
                    start_year
                } else {
                    start_year.saturating_add(1)
                }
            }
        }
    }

    /// Inclusive `[start, end]` bounds of labelled fiscal
    /// year `fiscal_year`.
    pub fn year_bounds(&self, fiscal_year: i64) -> Option<(CivilDate, CivilDate)> {
        let start_year = match self.label {
            FiscalYearLabel::StartingYear => fiscal_year,
            FiscalYearLabel::EndingYear => {
                if self.start_month == 1 && self.start_day == 1 {
                    fiscal_year
                } else {
                    fiscal_year.checked_sub(1)?
                }
            }
        };
        let start = self.year_start(start_year)?;
        let next = self.year_start(start_year.checked_add(1)?)?;
        Some((start, next.add_days(-1)?))
    }

    /// Fiscal position of `date`.
    pub fn position(&self, date: CivilDate) -> Option<FiscalPosition> {
        if !date.is_valid() {
            return None;
        }
        let this_start = self.year_start(date.year)?;
        let start_year = if date >= this_start {
            date.year
        } else {
            date.year.checked_sub(1)?
        };
        let start = self.year_start(start_year)?;
        let next = self.year_start(start_year.checked_add(1)?)?;
        let day_of_year = (date.days_until_from(start) + 1) as u32;
        let year_length_days = next.days_until_from(start) as u32;
        // Fiscal period: whole calendar months from the start
        // month, adjusted when the day precedes the start day.
        let mut period = ((date.year - start_year) * 12 + date.month as i64
            - self.start_month as i64)
            .rem_euclid(12) as u32
            + 1;
        if date.day < self.start_day.min(days_in_month(date.year, date.month))
            && !(date.month == self.start_month && date.year == start_year)
        {
            period = if period == 1 { 12 } else { period - 1 };
        }
        let quarter = (period - 1) / 3 + 1;
        // Quarter start: start + (quarter-1)*3 months (clamped).
        let q_start = start
            .add_months(((quarter - 1) * 3) as i64, MonthEndPolicy::Clamp)
            .unwrap_or(start);
        Some(FiscalPosition {
            fiscal_year: self.label_for_start_year(start_year),
            quarter,
            period,
            day_of_year,
            week_of_year: (day_of_year - 1) / 7 + 1,
            day_of_quarter: (date.days_until_from(q_start) + 1).max(1) as u32,
            year_length_days,
            days_remaining: year_length_days.saturating_sub(day_of_year),
        })
    }

    /// Date of fiscal `period` (1..=12) / `day` (1-based day
    /// within that fiscal period's calendar month) of labelled
    /// fiscal year `fiscal_year`; `None` if that day does not
    /// exist in the month.
    pub fn date_from_period(&self, fiscal_year: i64, period: u32, day: u32) -> Option<CivilDate> {
        if !(1..=12).contains(&period) || day == 0 {
            return None;
        }
        let (start, end) = self.year_bounds(fiscal_year)?;
        let month_anchor = start.add_months((period - 1) as i64, MonthEndPolicy::Clamp)?;
        let result = CivilDate::new(month_anchor.year, month_anchor.month, day)?;
        // The named day must lie inside this fiscal year; a
        // mid-month start makes early period-1 days belong
        // to the previous year. It must also sit in the
        // named period: with an Oct 15 start, "period 2,
        // day 1" (Nov 1) is period 1 by `position`, so
        // returning it made this a false inverse (proof 13).
        (result >= start
            && result <= end
            && self.position(result).map(|p| p.period) == Some(period))
        .then_some(result)
    }
}

trait DaysUntilFrom {
    fn days_until_from(self, earlier: CivilDate) -> i64;
}
impl DaysUntilFrom for CivilDate {
    fn days_until_from(self, earlier: CivilDate) -> i64 {
        earlier.days_until(self)
    }
}

// ---------- 4-4-5 retail calendar ----------

/// Start (a Sunday) of retail 4-4-5 fiscal year labelled
/// `fiscal_year`, under the common convention that the year
/// ends on the Saturday nearest Jan 31 of `fiscal_year`
/// (equivalently starts on the Sunday nearest Feb 1 of
/// `fiscal_year - 1`). Quarters are 13 weeks split 4-4-5
/// weeks; a 53rd week, when present, extends Q4's last period
/// to 6 weeks. Retailers vary; this is one documented
/// convention, not a universal standard.
pub fn retail_445_year_start(fiscal_year: i64) -> Option<CivilDate> {
    // Sunday nearest Feb 1 of fiscal_year-1.
    let feb1 = CivilDate::new(fiscal_year.checked_sub(1)?, 2, 1)?;
    let wd = feb1.weekday() as i64; // 0=Sunday
    let back = wd; // days since Sunday
    let fwd = (7 - wd) % 7; // days to next Sunday
    if back <= fwd {
        feb1.add_days(-back)
    } else {
        feb1.add_days(fwd)
    }
}

/// Weeks in retail fiscal year `fiscal_year` (52 or 53).
pub fn retail_445_weeks(fiscal_year: i64) -> Option<u32> {
    let start = retail_445_year_start(fiscal_year)?;
    let next = retail_445_year_start(fiscal_year.checked_add(1)?)?;
    let days = start.days_until(next);
    if days % 7 != 0 {
        return None;
    }
    u32::try_from(days / 7)
        .ok()
        .filter(|w| (52..=53).contains(w))
}

/// Where a date sits in the 4-4-5 calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retail445Position {
    pub fiscal_year: i64,
    pub quarter: u32,
    /// Period 1..=12.
    pub period: u32,
    /// Week within the fiscal year, 1..=53.
    pub week_of_year: u32,
    /// Week within the period, 1..=6.
    pub week_of_period: u32,
    /// 0=Sunday..6=Saturday.
    pub weekday: u32,
    pub weeks_in_year: u32,
}

/// 4-4-5 position of `date`.
pub fn retail_445_position(date: CivilDate) -> Option<Retail445Position> {
    if !date.is_valid() {
        return None;
    }
    // The fiscal year containing `date` is labelled by the
    // Jan-31 year at its end; try the two candidates.
    for fiscal_year in [date.year, date.year.checked_add(1)?] {
        let start = retail_445_year_start(fiscal_year)?;
        let next = retail_445_year_start(fiscal_year.checked_add(1)?)?;
        if date >= start && date < next {
            let week_of_year = (start.days_until(date) / 7 + 1) as u32;
            let weeks_in_year = retail_445_weeks(fiscal_year)?;
            // Period boundaries: Q = 4,4,5 weeks (Q4 last
            // period 5 or 6 weeks in a 53-week year).
            let mut bounds: Vec<u32> = Vec::with_capacity(12);
            for q in 0..4 {
                for (i, len) in [4u32, 4, 5].iter().enumerate() {
                    let extra = if q == 3 && i == 2 {
                        weeks_in_year - 52
                    } else {
                        0
                    };
                    bounds.push(len + extra);
                }
            }
            let mut acc = 0u32;
            for (idx, len) in bounds.iter().enumerate() {
                if week_of_year <= acc + len {
                    return Some(Retail445Position {
                        fiscal_year,
                        quarter: (idx / 3 + 1) as u32,
                        period: (idx + 1) as u32,
                        week_of_year,
                        week_of_period: week_of_year - acc,
                        weekday: date.weekday(),
                        weeks_in_year,
                    });
                }
                acc += len;
            }
            return None;
        }
    }
    None
}

/// First day (Sunday) of 4-4-5 period `period` (1..=12) of
/// fiscal year `fiscal_year`, and its length in weeks.
pub fn retail_445_period(fiscal_year: i64, period: u32) -> Option<(CivilDate, u32)> {
    if !(1..=12).contains(&period) {
        return None;
    }
    let start = retail_445_year_start(fiscal_year)?;
    let weeks_in_year = retail_445_weeks(fiscal_year)?;
    let mut offset_weeks = 0u32;
    for p in 1..=12u32 {
        let base = [4u32, 4, 5][((p - 1) % 3) as usize];
        let len = base + if p == 12 { weeks_in_year - 52 } else { 0 };
        if p == period {
            return Some((start.add_days(offset_weeks as i64 * 7)?, len));
        }
        offset_weeks += len;
    }
    None
}

// ---------- interval algebra (half-open [start, end)) ----------

/// A half-open Unix-seconds interval `[start, end)`.
/// Construction refuses empty/inverted intervals, so every
/// value is a real span; touching intervals (`a.end ==
/// b.start`) do not overlap but do merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeInterval {
    pub start: i64,
    pub end: i64,
}

impl TimeInterval {
    pub fn new(start: i64, end: i64) -> Option<Self> {
        (start < end).then_some(Self { start, end })
    }

    /// Interval of `len_secs` from `start` (positive length).
    pub fn from_len(start: i64, len_secs: i64) -> Option<Self> {
        if len_secs <= 0 {
            return None;
        }
        Self::new(start, start.checked_add(len_secs)?)
    }

    pub fn len_secs(self) -> i64 {
        self.end.saturating_sub(self.start).max(0)
    }

    fn is_valid(self) -> bool {
        self.start < self.end
    }

    pub fn contains(self, unix: i64) -> bool {
        unix >= self.start && unix < self.end
    }

    pub fn overlaps(self, other: TimeInterval) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Touching or overlapping: the union is one interval.
    pub fn touches_or_overlaps(self, other: TimeInterval) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    pub fn intersection(self, other: TimeInterval) -> Option<TimeInterval> {
        TimeInterval::new(self.start.max(other.start), self.end.min(other.end))
    }

    /// Union when touching/overlapping, else `None`.
    pub fn union(self, other: TimeInterval) -> Option<TimeInterval> {
        (self.is_valid() && other.is_valid() && self.touches_or_overlaps(other)).then_some(
            TimeInterval {
                start: self.start.min(other.start),
                end: self.end.max(other.end),
            },
        )
    }

    /// `self` minus `other`: 0, 1 or 2 intervals, in order.
    pub fn subtract(self, other: TimeInterval) -> Vec<TimeInterval> {
        if !self.is_valid() {
            return Vec::new();
        }
        if !other.is_valid() {
            return vec![self];
        }
        let mut out = Vec::with_capacity(2);
        if let Some(left) = TimeInterval::new(self.start, self.end.min(other.start)) {
            if other.start > self.start {
                out.push(left);
            }
        }
        if other.end < self.end {
            if let Some(right) = TimeInterval::new(self.start.max(other.end), self.end) {
                out.push(right);
            }
        }
        if !self.overlaps(other) {
            return vec![self];
        }
        out
    }

    pub fn shift(self, delta_secs: i64) -> Option<TimeInterval> {
        TimeInterval::new(
            self.start.checked_add(delta_secs)?,
            self.end.checked_add(delta_secs)?,
        )
    }

    /// Grow (or, with negative padding, shrink) both ends.
    /// `None` if shrinking would empty/invert it or overflow.
    pub fn expand(self, pad_secs: i64) -> Option<TimeInterval> {
        TimeInterval::new(
            self.start.checked_sub(pad_secs)?,
            self.end.checked_add(pad_secs)?,
        )
    }

    /// Split at `unix` when strictly inside.
    pub fn split_at(self, unix: i64) -> Option<(TimeInterval, TimeInterval)> {
        if unix <= self.start || unix >= self.end {
            return None;
        }
        Some((
            TimeInterval {
                start: self.start,
                end: unix,
            },
            TimeInterval {
                start: unix,
                end: self.end,
            },
        ))
    }

    /// Fraction of this interval elapsed at `unix`, 0..=1.
    pub fn progress(self, unix: i64) -> f64 {
        if self.start >= self.end || unix <= self.start {
            return 0.0;
        }
        if unix >= self.end {
            return 1.0;
        }
        // i128: a MIN..MAX span overflows i64 subtraction.
        (unix as i128 - self.start as i128) as f64 / (self.end as i128 - self.start as i128) as f64
    }
}

/// Merge a set of intervals into sorted, disjoint,
/// non-touching intervals. Input over [`MAX_INTERVALS`] is
/// truncated to the first that many (documented cap, never a
/// panic or unbounded allocation beyond the input itself).
pub fn merge_intervals(intervals: &[TimeInterval]) -> Vec<TimeInterval> {
    let mut sorted: Vec<TimeInterval> = intervals
        .iter()
        .take(MAX_INTERVALS)
        .copied()
        .filter(|iv| iv.is_valid())
        .collect();
    sorted.sort();
    let mut out: Vec<TimeInterval> = Vec::with_capacity(sorted.len());
    for iv in sorted {
        match out.last_mut() {
            Some(last) if last.touches_or_overlaps(iv) => {
                last.end = last.end.max(iv.end);
            }
            _ => out.push(iv),
        }
    }
    out
}

/// Total covered seconds of a set (overlaps counted once),
/// saturating.
pub fn covered_secs(intervals: &[TimeInterval]) -> i64 {
    merge_intervals(intervals)
        .iter()
        .fold(0i64, |acc, iv| acc.saturating_add(iv.len_secs()))
}

/// Uncovered gaps inside `window`, in order.
pub fn interval_gaps(window: TimeInterval, intervals: &[TimeInterval]) -> Vec<TimeInterval> {
    let mut out = Vec::new();
    let mut cursor = window.start;
    for iv in merge_intervals(intervals) {
        if let Some(clipped) = iv.intersection(window) {
            if clipped.start > cursor {
                if let Some(gap) = TimeInterval::new(cursor, clipped.start) {
                    out.push(gap);
                }
            }
            cursor = cursor.max(clipped.end);
        }
    }
    if cursor < window.end {
        if let Some(gap) = TimeInterval::new(cursor, window.end) {
            out.push(gap);
        }
    }
    out
}

/// `base` with every interval in `cutters` removed.
pub fn subtract_intervals(base: &[TimeInterval], cutters: &[TimeInterval]) -> Vec<TimeInterval> {
    // Two-pointer sweep over the merged (sorted, disjoint)
    // base and cutter lists: O(n + m), no per-pair
    // allocation, and no piece is dropped at the cap (the
    // result can exceed MAX_INTERVALS by at most the number
    // of cutters, both already capped on input).
    let bases = merge_intervals(base);
    let cuts = merge_intervals(cutters);
    let mut out: Vec<TimeInterval> = Vec::new();
    let mut ci = 0usize;
    for iv in bases {
        let mut cursor = iv.start;
        while ci < cuts.len() && cuts[ci].end <= cursor {
            ci += 1;
        }
        let mut j = ci;
        while j < cuts.len() && cuts[j].start < iv.end {
            if cuts[j].start > cursor {
                if let Some(piece) = TimeInterval::new(cursor, cuts[j].start.min(iv.end)) {
                    out.push(piece);
                }
            }
            cursor = cursor.max(cuts[j].end);
            if cursor >= iv.end {
                break;
            }
            j += 1;
        }
        if cursor < iv.end {
            if let Some(piece) = TimeInterval::new(cursor, iv.end) {
                out.push(piece);
            }
        }
    }
    out
}

/// Longest free gap inside `window` (earliest on ties).
pub fn longest_gap(window: TimeInterval, intervals: &[TimeInterval]) -> Option<TimeInterval> {
    interval_gaps(window, intervals)
        .into_iter()
        .max_by_key(|g| (g.len_secs(), std::cmp::Reverse(g.start)))
}

/// Earliest start `>= not_before` at which a block of
/// `len_secs` fits inside `window` without overlapping
/// `busy`. The classic "find me a slot" query.
pub fn earliest_slot(
    window: TimeInterval,
    busy: &[TimeInterval],
    len_secs: i64,
    not_before: i64,
) -> Option<TimeInterval> {
    if len_secs <= 0 {
        return None;
    }
    for gap in interval_gaps(window, busy) {
        let start = gap.start.max(not_before);
        if let Some(slot) = TimeInterval::from_len(start, len_secs) {
            if slot.end <= gap.end {
                return Some(slot);
            }
        }
    }
    None
}

// ---------- RFC 5545 RRULE subset ----------

/// Recurrence frequency of the supported RRULE subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RruleFreq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

/// One BYDAY entry: weekday 0=Sunday..6=Saturday, with an
/// optional ordinal (`2TU` = second Tuesday, `-1FR` = last
/// Friday; ordinal only meaningful for MONTHLY/YEARLY).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByDay {
    pub weekday: u32,
    pub ordinal: Option<i8>,
}

/// A parsed RRULE (subset). See [`parse_rrule`] for exactly
/// what is accepted; anything else is refused, never guessed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrule {
    pub freq: RruleFreq,
    pub interval: u32,
    pub count: Option<u32>,
    /// Inclusive UNTIL bound as Unix seconds (UTC). A bare
    /// date UNTIL means that whole UTC day is included.
    pub until_unix: Option<i64>,
    pub by_day: Vec<ByDay>,
    /// BYMONTHDAY values, -31..=-1 and 1..=31 (negative counts
    /// back from the month end).
    pub by_month_day: Vec<i8>,
    /// BYMONTH values 1..=12.
    pub by_month: Vec<u32>,
    /// BYSETPOS values (1-based, negative from the end)
    /// applied within each frequency period.
    pub by_set_pos: Vec<i16>,
    /// Week start, 0=Sunday..6=Saturday (WKST, default Monday
    /// per RFC 5545).
    pub week_start: u32,
}

fn weekday_code(code: &str) -> Option<u32> {
    match code {
        "SU" => Some(0),
        "MO" => Some(1),
        "TU" => Some(2),
        "WE" => Some(3),
        "TH" => Some(4),
        "FR" => Some(5),
        "SA" => Some(6),
        _ => None,
    }
}

fn parse_bounded_i64(text: &str, lo: i64, hi: i64) -> Option<i64> {
    // Unsigned decimal with an optional minus only: a leading
    // `+` (`INTERVAL=+2`) is not RFC 5545 integer syntax.
    if text.is_empty() || text.len() > 12 || text.starts_with('+') {
        return None;
    }
    let v: i64 = text.parse().ok()?;
    (lo..=hi).contains(&v).then_some(v)
}

/// Parse `YYYYMMDD` or `YYYYMMDDTHHMMSS[Z]` (UTC) for UNTIL.
/// A bare date yields the last second of that UTC day.
fn parse_until(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let digits = |s: &[u8]| -> Option<i64> {
        if s.iter().all(|c| c.is_ascii_digit()) {
            std::str::from_utf8(s).ok()?.parse().ok()
        } else {
            None
        }
    };
    if b.len() == 8 {
        let (y, m, d) = (
            digits(&b[0..4])?,
            digits(&b[4..6])? as u32,
            digits(&b[6..8])? as u32,
        );
        let date = CivilDate::new(y, m, d)?;
        return date.to_days().checked_mul(86_400)?.checked_add(86_399);
    }
    let core = text.strip_suffix('Z').unwrap_or(text);
    let b = core.as_bytes();
    if b.len() != 15 || b[8] != b'T' {
        return None;
    }
    let (y, mo, d) = (
        digits(&b[0..4])?,
        digits(&b[4..6])? as u32,
        digits(&b[6..8])? as u32,
    );
    let (h, mi, s) = (digits(&b[9..11])?, digits(&b[11..13])?, digits(&b[13..15])?);
    if h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let date = CivilDate::new(y, mo, d)?;
    date.to_days()
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + s)
}

/// Parse an RRULE value such as
/// `FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10` (an optional
/// leading `RRULE:` is stripped). Supported parts: FREQ
/// (DAILY/WEEKLY/MONTHLY/YEARLY, required), INTERVAL 1..=366,
/// COUNT 1..=100000, UNTIL, BYDAY (with ordinals),
/// BYMONTHDAY, BYMONTH, BYSETPOS, WKST. Unknown or duplicate
/// parts, oversized text, control characters and out-of-range
/// values are refused with a reason. COUNT and UNTIL together
/// are refused (RFC 5545 forbids the combination).
pub fn parse_rrule(text: &str) -> Result<Rrule, String> {
    if text.chars().count() > MAX_RRULE_CHARS || text.chars().any(|c| c.is_control()) {
        return Err("RRULE too long or contains control characters".into());
    }
    let body = text.trim();
    if body.chars().any(|c| c.is_whitespace()) {
        return Err("RRULE must not contain whitespace".into());
    }
    let body = body
        .strip_prefix("RRULE:")
        .or_else(|| body.strip_prefix("rrule:"))
        .unwrap_or(body);
    if body.is_empty() {
        return Err("empty RRULE".into());
    }
    let mut freq: Option<RruleFreq> = None;
    let mut interval: Option<u32> = None;
    let mut count: Option<u32> = None;
    let mut until_unix: Option<i64> = None;
    let mut by_day: Vec<ByDay> = Vec::new();
    let mut by_month_day: Vec<i8> = Vec::new();
    let mut by_month: Vec<u32> = Vec::new();
    let mut by_set_pos: Vec<i16> = Vec::new();
    let mut week_start: Option<u32> = None;
    let mut seen: Vec<String> = Vec::new();
    for part in body.split(';') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("RRULE part {part:?} is not KEY=VALUE"))?;
        let key = key.trim().to_ascii_uppercase();
        let value = value.trim().to_ascii_uppercase();
        if value.is_empty() {
            return Err(format!("RRULE part {key} has no value"));
        }
        // BYWEEKDAY is the RFC alias of BYDAY; both together
        // are a duplicate part, not two lists to merge.
        let canonical = if key == "BYWEEKDAY" { "BYDAY" } else { &key };
        if seen.iter().any(|k| k == canonical) {
            return Err(format!("duplicate RRULE part {key}"));
        }
        seen.push(canonical.to_string());
        match key.as_str() {
            "FREQ" => {
                freq = Some(match value.as_str() {
                    "DAILY" => RruleFreq::Daily,
                    "WEEKLY" => RruleFreq::Weekly,
                    "MONTHLY" => RruleFreq::Monthly,
                    "YEARLY" => RruleFreq::Yearly,
                    other => return Err(format!("unsupported FREQ {other:?}")),
                });
            }
            "INTERVAL" => {
                interval = Some(
                    parse_bounded_i64(&value, 1, 366).ok_or("INTERVAL must be 1..=366")? as u32,
                );
            }
            "COUNT" => {
                count = Some(
                    parse_bounded_i64(&value, 1, 100_000).ok_or("COUNT must be 1..=100000")? as u32,
                );
            }
            "UNTIL" => {
                until_unix = Some(parse_until(&value).ok_or("UNTIL is not a valid date/time")?);
            }
            "BYDAY" | "BYWEEKDAY" => {
                for item in value.split(',') {
                    if by_day.len() >= 64 {
                        return Err("too many BYDAY entries".into());
                    }
                    let item = item.trim();
                    if item.len() < 2 {
                        return Err(format!("bad BYDAY entry {item:?}"));
                    }
                    if !item.is_char_boundary(item.len() - 2) {
                        return Err(format!("bad BYDAY entry {item:?}"));
                    }
                    let (num, code) = item.split_at(item.len() - 2);
                    let weekday =
                        weekday_code(code).ok_or_else(|| format!("bad BYDAY entry {item:?}"))?;
                    let ordinal = if num.is_empty() {
                        None
                    } else {
                        Some(
                            parse_bounded_i64(num, -53, 53)
                                .filter(|v| *v != 0)
                                .ok_or_else(|| format!("bad BYDAY ordinal in {item:?}"))?
                                as i8,
                        )
                    };
                    let entry = ByDay { weekday, ordinal };
                    if by_day.contains(&entry) {
                        return Err("duplicate BYDAY entry".into());
                    }
                    by_day.push(entry);
                }
            }
            "BYMONTHDAY" => {
                for item in value.split(',') {
                    if by_month_day.len() >= 64 {
                        return Err("too many BYMONTHDAY entries".into());
                    }
                    let v = parse_bounded_i64(item.trim(), -31, 31)
                        .filter(|v| *v != 0)
                        .ok_or_else(|| format!("bad BYMONTHDAY entry {item:?}"))?;
                    if by_month_day.contains(&(v as i8)) {
                        return Err("duplicate BYMONTHDAY entry".into());
                    }
                    by_month_day.push(v as i8);
                }
            }
            "BYMONTH" => {
                for item in value.split(',') {
                    if by_month.len() >= 12 {
                        return Err("too many BYMONTH entries".into());
                    }
                    let v = parse_bounded_i64(item.trim(), 1, 12)
                        .ok_or_else(|| format!("bad BYMONTH entry {item:?}"))?;
                    if by_month.contains(&(v as u32)) {
                        return Err("duplicate BYMONTH entry".into());
                    }
                    by_month.push(v as u32);
                }
            }
            "BYSETPOS" => {
                for item in value.split(',') {
                    if by_set_pos.len() >= 64 {
                        return Err("too many BYSETPOS entries".into());
                    }
                    let v = parse_bounded_i64(item.trim(), -366, 366)
                        .filter(|v| *v != 0)
                        .ok_or_else(|| format!("bad BYSETPOS entry {item:?}"))?;
                    if by_set_pos.contains(&(v as i16)) {
                        return Err("duplicate BYSETPOS entry".into());
                    }
                    by_set_pos.push(v as i16);
                }
            }
            "WKST" => {
                week_start = Some(weekday_code(&value).ok_or("bad WKST weekday")?);
            }
            other => return Err(format!("unsupported RRULE part {other}")),
        }
    }
    let freq = freq.ok_or("RRULE needs FREQ")?;
    if count.is_some() && until_unix.is_some() {
        return Err("COUNT and UNTIL must not both appear".into());
    }
    if !by_set_pos.is_empty() && by_day.is_empty() && by_month_day.is_empty() && by_month.is_empty()
    {
        return Err("BYSETPOS needs another BYxxx part".into());
    }
    // Ordinal BYDAY is only meaningful within a month:
    // DAILY/WEEKLY ordinals and magnitudes beyond the fifth
    // weekday of a month (year-scope ordinals like 20MO) are
    // refused instead of being silently ignored/misread.
    for entry in &by_day {
        if let Some(ordinal) = entry.ordinal {
            if matches!(freq, RruleFreq::Daily | RruleFreq::Weekly) || ordinal.abs() > 5 {
                return Err("ordinal BYDAY is only supported within a month".into());
            }
        }
    }
    Ok(Rrule {
        freq,
        interval: interval.unwrap_or(1),
        count,
        until_unix,
        by_day,
        by_month_day,
        by_month,
        by_set_pos,
        week_start: week_start.unwrap_or(1),
    })
}

/// Whether a (possibly hand-built) rule is inside the
/// supported subset. `expand_rrule` refuses hostile structs
/// (COUNT=0, INTERVAL=0/u32::MAX, weekday 99, ordinal
/// i8::MIN, COUNT+UNTIL, duplicate BYxxx entries) instead of
/// panicking or guessing. Duplicate entries are refused
/// here for the same reason [`parse_rrule`] refuses them in
/// text: a hand-built rule must not be "more valid" than the
/// text form it would format to. COUNT+UNTIL is likewise
/// refused here because RFC 5545 and [`parse_rrule`] forbid
/// the combination.
fn rrule_is_valid(rule: &Rrule) -> bool {
    fn has_duplicates<T: PartialEq>(items: &[T]) -> bool {
        items
            .iter()
            .enumerate()
            .any(|(i, item)| items[..i].contains(item))
    }
    // Length caps first: the duplicate scan below is O(n^2),
    // so a hostile hand-built rule with a huge distinct list
    // must be refused by size before it is scanned. With the
    // caps ahead, the scan only ever sees <=64 entries.
    if !(1..=366).contains(&rule.interval)
        || rule
            .count
            .map(|c| !(1..=100_000).contains(&c))
            .unwrap_or(false)
        || (rule.count.is_some() && rule.until_unix.is_some())
        || rule.week_start > 6
        || rule.by_day.len() > 64
        || rule.by_month_day.len() > 64
        || rule.by_month.len() > 12
        || rule.by_set_pos.len() > 64
    {
        return false;
    }
    if has_duplicates(&rule.by_day)
        || has_duplicates(&rule.by_month_day)
        || has_duplicates(&rule.by_month)
        || has_duplicates(&rule.by_set_pos)
    {
        return false;
    }
    if rule.by_month.iter().any(|m| !(1..=12).contains(m))
        || rule
            .by_month_day
            .iter()
            .any(|d| *d == 0 || !(-31..=31).contains(d))
        || rule
            .by_set_pos
            .iter()
            .any(|d| *d == 0 || !(-366..=366).contains(d))
    {
        return false;
    }
    if !rule.by_set_pos.is_empty()
        && rule.by_day.is_empty()
        && rule.by_month_day.is_empty()
        && rule.by_month.is_empty()
    {
        return false;
    }
    rule.by_day.iter().all(|entry| {
        entry.weekday <= 6
            && entry
                .ordinal
                .map(|o| {
                    o != 0
                        && (-5..=5).contains(&o)
                        && matches!(rule.freq, RruleFreq::Monthly | RruleFreq::Yearly)
                })
                .unwrap_or(true)
    })
}

/// Render a parsed rule back to canonical RRULE text
/// (round-trips through [`parse_rrule`]).
///
/// Hand-built rules are sanitised so the output always
/// parses back: out-of-range entries are dropped, scalar
/// fields clamped into the supported ranges, and every
/// BYxxx list is de-duplicated (first occurrence wins, order
/// otherwise preserved; BYDAY entries de-duplicate on the
/// exact weekday+ordinal pair, so `TU` and `2TU` both stay).
/// That matters because [`parse_rrule`] refuses duplicate
/// entries: emitting `BYDAY=MO,MO` would not parse back.
///
/// COUNT+UNTIL: the combination is invalid (RFC 5545;
/// [`parse_rrule`] refuses it and `rrule_is_valid` refuses
/// such a struct, so `expand_rrule` returns `None`). For
/// formatting such an invalid hand-built rule, a valid COUNT
/// wins and UNTIL is dropped, rather than emitting text the
/// parser would refuse; a rule with only an out-of-range
/// COUNT falls through to UNTIL. Valid rules (at most one of
/// COUNT/UNTIL) round-trip exactly.
pub fn format_rrule(rule: &Rrule) -> String {
    const CODES: [&str; 7] = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"];
    fn dedup_preserve<T: Copy + PartialEq>(items: impl Iterator<Item = T>, limit: usize) -> Vec<T> {
        // Stop at the output limit: scanning a hostile
        // million-entry list against every distinct value
        // seen so far is quadratic amplification for output
        // that would be truncated away anyway.
        let mut out: Vec<T> = Vec::new();
        for item in items {
            if out.len() >= limit {
                break;
            }
            if !out.contains(&item) {
                out.push(item);
            }
        }
        out
    }
    // Sanitise hand-built hostile fields so the output always
    // parses back: out-of-range entries are dropped, lists
    // de-duplicated and capped at the parser's limits, scalar
    // fields clamped into the supported ranges.
    let by_month: Vec<u32> = dedup_preserve(
        rule.by_month
            .iter()
            .copied()
            .filter(|m| (1..=12).contains(m)),
        12,
    );
    let mut by_day: Vec<ByDay> = dedup_preserve(
        rule.by_day.iter().copied().filter(|d| {
            d.weekday <= 6
                && d.ordinal
                    .map(|o| {
                        o != 0
                            && (-5..=5).contains(&o)
                            && matches!(rule.freq, RruleFreq::Monthly | RruleFreq::Yearly)
                    })
                    .unwrap_or(true)
        }),
        64,
    );
    by_day.truncate(64);
    let mut by_month_day: Vec<i8> = dedup_preserve(
        rule.by_month_day
            .iter()
            .copied()
            .filter(|d| *d != 0 && (-31..=31).contains(d)),
        64,
    );
    by_month_day.truncate(64);
    let mut by_set_pos: Vec<i16> = dedup_preserve(
        rule.by_set_pos
            .iter()
            .copied()
            .filter(|d| *d != 0 && (-366..=366).contains(d)),
        64,
    );
    by_set_pos.truncate(64);
    if by_day.is_empty() && by_month_day.is_empty() && by_month.is_empty() {
        by_set_pos.clear();
    }
    let mut parts = vec![format!(
        "FREQ={}",
        match rule.freq {
            RruleFreq::Daily => "DAILY",
            RruleFreq::Weekly => "WEEKLY",
            RruleFreq::Monthly => "MONTHLY",
            RruleFreq::Yearly => "YEARLY",
        }
    )];
    let interval = rule.interval.clamp(1, 366);
    if interval != 1 {
        parts.push(format!("INTERVAL={interval}"));
    }
    // COUNT+UNTIL is invalid (see doc comment): COUNT wins.
    if let Some(count) = rule.count.filter(|c| (1..=100_000).contains(c)) {
        parts.push(format!("COUNT={count}"));
    } else if let Some(until) = rule.until_unix {
        let c = civil_from_unix(until, 0);
        if (0..=9999).contains(&c.year) {
            parts.push(format!(
                "UNTIL={:04}{:02}{:02}T{:02}{:02}{:02}Z",
                c.year, c.month, c.day, c.hour, c.minute, c.second
            ));
        }
    }
    if !by_month.is_empty() {
        let v: Vec<String> = by_month.iter().map(|m| m.to_string()).collect();
        parts.push(format!("BYMONTH={}", v.join(",")));
    }
    if !by_day.is_empty() {
        let v: Vec<String> = by_day
            .iter()
            .map(|d| match d.ordinal {
                Some(o) => format!("{o}{}", CODES[d.weekday as usize]),
                None => CODES[d.weekday as usize].to_string(),
            })
            .collect();
        parts.push(format!("BYDAY={}", v.join(",")));
    }
    if !by_month_day.is_empty() {
        let v: Vec<String> = by_month_day.iter().map(|d| d.to_string()).collect();
        parts.push(format!("BYMONTHDAY={}", v.join(",")));
    }
    if !by_set_pos.is_empty() {
        let v: Vec<String> = by_set_pos.iter().map(|d| d.to_string()).collect();
        parts.push(format!("BYSETPOS={}", v.join(",")));
    }
    if rule.week_start <= 6 && rule.week_start != 1 {
        parts.push(format!("WKST={}", CODES[rule.week_start as usize]));
    }
    parts.join(";")
}

fn month_day_matches(date: CivilDate, by_month_day: &[i8]) -> bool {
    if by_month_day.is_empty() {
        return true;
    }
    let last = days_in_month(date.year, date.month) as i64;
    by_month_day.iter().any(|&v| {
        let day = if v > 0 { v as i64 } else { last + v as i64 + 1 };
        day == date.day as i64
    })
}

/// Candidate dates of one month under BYDAY/BYMONTHDAY.
/// When both are present BYDAY limits BYMONTHDAY (RFC 5545
/// "Friday the 13th": FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13),
/// it does not union every Friday with every 13th
/// (proof round 13).
fn month_candidates(
    year: i64,
    month: u32,
    rule: &Rrule,
    fallback_day: Option<u32>,
) -> Vec<CivilDate> {
    let mut out: Vec<CivilDate> = Vec::new();
    let last = days_in_month(year, month);
    if rule.by_day.is_empty() && rule.by_month_day.is_empty() {
        if let Some(day) = fallback_day {
            if day <= last {
                if let Some(d) = CivilDate::new(year, month, day) {
                    out.push(d);
                }
            }
        }
        return out;
    }
    for day in 1..=last {
        let Some(date) = CivilDate::new(year, month, day) else {
            continue;
        };
        let by_md = !rule.by_month_day.is_empty() && month_day_matches(date, &rule.by_month_day);
        let by_wd = rule.by_day.iter().any(|bd| {
            if date.weekday() != bd.weekday {
                return false;
            }
            match bd.ordinal {
                None => true,
                Some(o) if o > 0 => (day - 1) / 7 + 1 == o as u32,
                Some(o) => (last - day) / 7 + 1 == (-(o as i32)) as u32,
            }
        });
        let md_ok = rule.by_month_day.is_empty() || by_md;
        let wd_ok = rule.by_day.is_empty() || by_wd;
        if md_ok && wd_ok {
            out.push(date);
        }
    }
    out
}

fn apply_set_pos(mut dates: Vec<CivilDate>, by_set_pos: &[i16]) -> Vec<CivilDate> {
    if by_set_pos.is_empty() {
        return dates;
    }
    dates.sort();
    dates.dedup();
    let n = dates.len() as i64;
    let mut picked: Vec<CivilDate> = Vec::new();
    for &pos in by_set_pos {
        let idx = if pos > 0 {
            pos as i64 - 1
        } else {
            n + pos as i64
        };
        if (0..n).contains(&idx) {
            picked.push(dates[idx as usize]);
        }
    }
    picked.sort();
    picked.dedup();
    picked
}

/// Expand `rule` from DTSTART `dtstart_unix` at a fixed UTC
/// offset, returning occurrence Unix seconds (same local
/// time-of-day as DTSTART) in order. DTSTART itself is the
/// first occurrence when it matches the rule (RFC 5545: the
/// recurrence set is generated considering DTSTART; here a
/// non-matching DTSTART is still included first, matching
/// common calendar behaviour, and counts toward COUNT).
/// `exdates` (Unix seconds) are removed after COUNT/UNTIL
/// accounting, as RFC EXDATE does. At most
/// [`MAX_RRULE_OCCURRENCES`] are returned; expansion scans at
/// most ~40 years of periods so a rule that never matches
/// terminates. `None` only for an out-of-range offset.
pub fn expand_rrule(
    rule: &Rrule,
    dtstart_unix: i64,
    offset_min: i32,
    exdates: &[i64],
) -> Option<Vec<i64>> {
    expand_rrule_window(
        rule,
        dtstart_unix,
        offset_min,
        exdates,
        i64::MIN,
        i64::MAX,
        MAX_RRULE_OCCURRENCES,
    )
}

/// Windowed expansion: occurrences before `from_unix` still
/// count toward COUNT/UNTIL but are not retained, so a
/// window far past DTSTART is not starved by the retained
/// cap (proof round 12: a daily COUNT=10000 event queried
/// 600 days out returned nothing). At most `max` in-window
/// occurrences are retained.
pub(crate) fn expand_rrule_window(
    rule: &Rrule,
    dtstart_unix: i64,
    offset_min: i32,
    exdates: &[i64],
    from_unix: i64,
    to_unix_window: i64,
    max: usize,
) -> Option<Vec<i64>> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) || !rrule_is_valid(rule) {
        return None;
    }
    let local = civil_from_unix(dtstart_unix, offset_min);
    let start_date = CivilDate::new(local.year, local.month, local.day)?;
    let secs_of_day = local.hour as i64 * 3600 + local.minute as i64 * 60 + local.second as i64;
    let to_unix = |date: CivilDate| -> Option<i64> {
        date.to_days()
            .checked_mul(86_400)?
            .checked_add(secs_of_day)?
            .checked_sub(offset_min as i64 * 60)
    };
    let count_limit = rule.count.map(|c| c as usize).unwrap_or(usize::MAX);
    let retain_limit = max.min(MAX_RRULE_OCCURRENCES);
    let mut raw: Vec<i64> = Vec::new();
    let mut seen_count = 0usize;
    let mut last_seen: Option<i64> = None;
    let mut push = |date: CivilDate, raw: &mut Vec<i64>| -> bool {
        // Returns false when expansion should stop entirely.
        if date < start_date {
            return true;
        }
        let Some(unix) = to_unix(date) else {
            return false;
        };
        if let Some(until) = rule.until_unix {
            if unix > until {
                return false;
            }
        }
        if unix >= to_unix_window {
            return false;
        }
        if last_seen == Some(unix) {
            return true;
        }
        last_seen = Some(unix);
        seen_count += 1;
        if unix >= from_unix
            && !exdates.iter().take(MAX_RRULE_EXDATES).any(|e| *e == unix)
            && raw.last() != Some(&unix)
        {
            raw.push(unix);
        }
        seen_count < count_limit && raw.len() < retain_limit
    };
    // DTSTART first (see doc comment). When that push
    // already exhausts COUNT (COUNT=1) or the retain cap,
    // expansion is done: continuing minted a second
    // occurrence for COUNT=1 (proof round 13).
    if push(start_date, &mut raw) {
        let interval = rule.interval.max(1) as i64;
        match rule.freq {
            RruleFreq::Daily => {
                let mut day = start_date;
                for _ in 0..(366 * 40) {
                    let matches = (rule.by_month.is_empty() || rule.by_month.contains(&day.month))
                        && month_day_matches(day, &rule.by_month_day)
                        && (rule.by_day.is_empty()
                            || rule.by_day.iter().any(|bd| bd.weekday == day.weekday()));
                    if matches && day != start_date && !push(day, &mut raw) {
                        break;
                    }
                    if raw.len() >= retain_limit {
                        break;
                    }
                    match day.add_days(interval) {
                        Some(next) => day = next,
                        None => break,
                    }
                }
            }
            RruleFreq::Weekly => {
                let weekdays: Vec<u32> = if rule.by_day.is_empty() {
                    vec![start_date.weekday()]
                } else {
                    let mut v: Vec<u32> = rule.by_day.iter().map(|d| d.weekday).collect();
                    v.sort();
                    v.dedup();
                    v
                };
                // Anchor: start of DTSTART's week per WKST.
                let back = (start_date.weekday() as i64 - rule.week_start as i64).rem_euclid(7);
                let Some(mut week) = start_date.add_days(-back) else {
                    return Some(finish_rrule(raw, exdates));
                };
                'weeks: for _ in 0..(53 * 40) {
                    let mut dates: Vec<CivilDate> = Vec::new();
                    for &wd in &weekdays {
                        let delta = (wd as i64 - rule.week_start as i64).rem_euclid(7);
                        if let Some(date) = week.add_days(delta) {
                            if (rule.by_month.is_empty() || rule.by_month.contains(&date.month))
                                && month_day_matches(date, &rule.by_month_day)
                            {
                                dates.push(date);
                            }
                        }
                    }
                    dates.sort();
                    for date in apply_set_pos(dates, &rule.by_set_pos) {
                        if date != start_date && !push(date, &mut raw) {
                            break 'weeks;
                        }
                    }
                    if raw.len() >= retain_limit {
                        break;
                    }
                    match week.add_days(7 * interval) {
                        Some(next) => week = next,
                        None => break,
                    }
                }
            }
            RruleFreq::Monthly => {
                let mut anchor = CivilDate::new(start_date.year, start_date.month, 1);
                'months: for _ in 0..(12 * 40) {
                    let Some(first) = anchor else { break };
                    if rule.by_month.is_empty() || rule.by_month.contains(&first.month) {
                        let dates =
                            month_candidates(first.year, first.month, rule, Some(start_date.day));
                        for date in apply_set_pos(dates, &rule.by_set_pos) {
                            if date != start_date && !push(date, &mut raw) {
                                break 'months;
                            }
                        }
                    }
                    if raw.len() >= retain_limit {
                        break;
                    }
                    anchor = first.add_months(interval, MonthEndPolicy::Clamp);
                }
            }
            RruleFreq::Yearly => {
                'years: for step in 0..40i64 {
                    let year = start_date.year + step * interval;
                    let months: Vec<u32> = if rule.by_month.is_empty() {
                        if rule.by_day.is_empty() && rule.by_month_day.is_empty() {
                            vec![start_date.month]
                        } else {
                            (1..=12).collect()
                        }
                    } else {
                        let mut v = rule.by_month.clone();
                        v.sort();
                        v.dedup();
                        v
                    };
                    let mut dates: Vec<CivilDate> = Vec::new();
                    for month in months {
                        dates.extend(month_candidates(year, month, rule, Some(start_date.day)));
                    }
                    dates.sort();
                    dates.dedup();
                    for date in apply_set_pos(dates, &rule.by_set_pos) {
                        if date != start_date && !push(date, &mut raw) {
                            break 'years;
                        }
                    }
                    if raw.len() >= retain_limit {
                        break;
                    }
                }
            }
        }
    }
    Some(finish_rrule(raw, exdates))
}

fn finish_rrule(mut raw: Vec<i64>, exdates: &[i64]) -> Vec<i64> {
    raw.sort();
    raw.dedup();
    if exdates.is_empty() {
        return raw;
    }
    let excluded: Vec<i64> = exdates.iter().take(MAX_RRULE_EXDATES).copied().collect();
    raw.retain(|u| !excluded.contains(u));
    raw
}

/// Next occurrence strictly after `after_unix`, expanding
/// from DTSTART (bounded by the same caps; a rule whose
/// occurrences all lie before `after_unix` within the caps
/// yields `None` rather than scanning forever).
pub fn next_rrule_occurrence(
    rule: &Rrule,
    dtstart_unix: i64,
    offset_min: i32,
    after_unix: i64,
    exdates: &[i64],
) -> Option<i64> {
    expand_rrule(rule, dtstart_unix, offset_min, exdates)?
        .into_iter()
        .find(|u| *u > after_unix)
}

// ---------- clock drift / skew estimation ----------

/// One synchronisation sample: at true/reference time
/// `reference_unix_ms` the local clock read
/// `local_unix_ms`. Offset = local - reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriftSample {
    pub reference_unix_ms: i64,
    pub local_unix_ms: i64,
}

/// Linear clock model `offset(t) = offset_ms + drift * (t -
/// epoch_unix_ms)`, fitted from samples.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DriftEstimate {
    /// Reference instant the offset is quoted at (first
    /// sample's reference time).
    pub epoch_unix_ms: i64,
    /// Estimated local-minus-reference offset at the epoch.
    pub offset_ms: f64,
    /// Skew in parts per million (positive = local runs fast).
    pub drift_ppm: f64,
    /// Root-mean-square residual of the samples used, ms.
    pub rms_residual_ms: f64,
    /// Largest absolute residual of the samples used, ms.
    pub max_residual_ms: f64,
    pub samples_used: usize,
    /// Samples rejected as outliers (> 4x RMS, one pass).
    pub samples_rejected: usize,
}

impl DriftEstimate {
    /// Predicted offset (local - reference) at a reference
    /// instant.
    pub fn offset_at(&self, reference_unix_ms: i64) -> f64 {
        // Subtract in i128 before converting to f64: at a
        // large epoch (e.g. 2^62) the f64 spacing is over a
        // second, so converting each instant first would
        // round a small elapsed time to that spacing. The
        // i128 difference also cannot overflow for i64
        // instants at opposite extremes.
        let elapsed_ms = reference_unix_ms as i128 - self.epoch_unix_ms as i128;
        self.offset_ms + self.drift_ppm * 1e-6 * elapsed_ms as f64
    }

    /// Correct a local reading to estimated reference time.
    pub fn correct_local(&self, local_unix_ms: i64) -> f64 {
        // Solve local = t + offset(t) for t approximately:
        // one Newton step is plenty at ppm skews.
        let approx_ref = local_unix_ms as f64 - self.offset_at(local_unix_ms);
        approx_ref
    }

    /// When the predicted absolute offset first reaches
    /// `threshold_ms` at/after `from_reference_unix_ms`;
    /// `None` if it never does (no drift, or already past and
    /// shrinking). Already beyond threshold returns `from`.
    pub fn time_until_offset(&self, threshold_ms: f64, from_reference_unix_ms: i64) -> Option<i64> {
        if !threshold_ms.is_finite() || threshold_ms < 0.0 {
            return None;
        }
        let now_offset = self.offset_at(from_reference_unix_ms);
        if now_offset.abs() >= threshold_ms {
            return Some(from_reference_unix_ms);
        }
        let slope = self.drift_ppm * 1e-6; // ms per ms
        if slope == 0.0 || !slope.is_finite() {
            return None;
        }
        // Solve offset + slope*dt = +/-threshold, take the
        // smallest positive dt.
        let mut best: Option<f64> = None;
        for target in [threshold_ms, -threshold_ms] {
            let dt = (target - now_offset) / slope;
            if dt > 0.0 && dt.is_finite() {
                best = Some(best.map_or(dt, |b: f64| b.min(dt)));
            }
        }
        let dt = best?;
        let when = from_reference_unix_ms as f64 + dt;
        if when > i64::MAX as f64 || when < i64::MIN as f64 {
            return None;
        }
        Some(when.round() as i64)
    }
}

fn fit_drift(points: &[(f64, f64)], epoch: i64) -> Option<(f64, f64, f64, f64)> {
    // points: (dt_ms from epoch, offset_ms). Least squares.
    let n = points.len() as f64;
    if points.len() < 2 {
        return None;
    }
    let mean_x = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.1).sum::<f64>() / n;
    let mut sxx = 0.0f64;
    let mut sxy = 0.0f64;
    for &(x, y) in points {
        sxx += (x - mean_x) * (x - mean_x);
        sxy += (x - mean_x) * (y - mean_y);
    }
    if sxx <= 0.0 || !sxx.is_finite() {
        return None;
    }
    let slope = sxy / sxx;
    let intercept = mean_y - slope * mean_x; // offset at epoch
    let _ = epoch;
    let mut sq = 0.0f64;
    let mut max_res = 0.0f64;
    for &(x, y) in points {
        let res = y - (intercept + slope * x);
        sq += res * res;
        max_res = max_res.max(res.abs());
    }
    let rms = (sq / n).sqrt();
    if !intercept.is_finite() || !slope.is_finite() || !rms.is_finite() {
        return None;
    }
    Some((intercept, slope * 1e6, rms, max_res))
}

/// Estimate offset + drift from samples (any order; sorted
/// internally). Needs at least two samples at distinct
/// reference times. One outlier-rejection pass drops samples
/// whose residual exceeds max(4x RMS, 1 ms) when at least
/// four samples remain, then refits. Inputs over
/// [`MAX_DRIFT_SAMPLES`] are refused before any copy or
/// sort, so a hostile slice cannot force unbounded work.
pub fn estimate_drift(samples: &[DriftSample]) -> Option<DriftEstimate> {
    if samples.len() < 2 || samples.len() > MAX_DRIFT_SAMPLES {
        return None;
    }
    let mut sorted: Vec<DriftSample> = samples.to_vec();
    sorted.sort_by_key(|s| s.reference_unix_ms);
    let epoch = sorted.first()?.reference_unix_ms;
    // Subtract in i128 before converting: i64 -> f64
    // first erases sub-ulp offsets at large magnitudes
    // (a 1000 ms offset at 2^62 read as 1024).
    let points: Vec<(f64, f64)> = sorted
        .iter()
        .map(|s| {
            (
                (s.reference_unix_ms as i128 - epoch as i128) as f64,
                (s.local_unix_ms as i128 - s.reference_unix_ms as i128) as f64,
            )
        })
        .collect();
    let (offset_ms, drift_ppm, rms, max_res) = fit_drift(&points, epoch)?;
    // Outlier pass.
    let threshold = (4.0 * rms).max(1.0);
    let kept: Vec<(f64, f64)> = points
        .iter()
        .copied()
        .filter(|&(x, y)| (y - (offset_ms + drift_ppm * 1e-6 * x)).abs() <= threshold)
        .collect();
    if kept.len() >= 4 && kept.len() < points.len() {
        if let Some((o2, d2, r2, m2)) = fit_drift(&kept, epoch) {
            return Some(DriftEstimate {
                epoch_unix_ms: epoch,
                offset_ms: o2,
                drift_ppm: d2,
                rms_residual_ms: r2,
                max_residual_ms: m2,
                samples_used: kept.len(),
                samples_rejected: points.len() - kept.len(),
            });
        }
    }
    Some(DriftEstimate {
        epoch_unix_ms: epoch,
        offset_ms,
        drift_ppm,
        rms_residual_ms: rms,
        max_residual_ms: max_res,
        samples_used: points.len(),
        samples_rejected: 0,
    })
}

/// Median offset only (no drift), robust for a handful of
/// samples; `None` for none.
pub fn median_offset_ms(samples: &[DriftSample]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut offsets: Vec<f64> = samples
        .iter()
        .take(MAX_DRIFT_SAMPLES)
        .map(|s| (s.local_unix_ms as i128 - s.reference_unix_ms as i128) as f64)
        .collect();
    offsets.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = offsets.len();
    Some(if n % 2 == 1 {
        offsets[n / 2]
    } else {
        (offsets[n / 2 - 1] + offsets[n / 2]) / 2.0
    })
}

// ---------- twilight bands, solar position, angle times ----------

/// Twilight depth by solar depression angle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Twilight {
    /// Sun 6 degrees below the horizon.
    Civil,
    /// 12 degrees.
    Nautical,
    /// 18 degrees.
    Astronomical,
}

impl Twilight {
    pub fn depression_deg(self) -> f64 {
        match self {
            Twilight::Civil => 6.0,
            Twilight::Nautical => 12.0,
            Twilight::Astronomical => 18.0,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Twilight::Civil => "civil",
            Twilight::Nautical => "nautical",
            Twilight::Astronomical => "astronomical",
        }
    }
}

/// Dawn/dusk for every twilight band plus sunrise/sunset and
/// solar noon, minutes after local midnight wrapped to
/// 0..1440. `None` where the sun never crosses that angle
/// that day (white nights, polar day/night).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TwilightBands {
    pub astronomical_dawn_min: Option<f64>,
    pub nautical_dawn_min: Option<f64>,
    pub civil_dawn_min: Option<f64>,
    pub sunrise_min: Option<f64>,
    pub solar_noon_min: f64,
    pub sunset_min: Option<f64>,
    pub civil_dusk_min: Option<f64>,
    pub nautical_dusk_min: Option<f64>,
    pub astronomical_dusk_min: Option<f64>,
}

fn valid_solar_inputs(lat_deg: f64, lon_deg: f64, date: CivilDate, offset_min: i32) -> bool {
    lat_deg.is_finite()
        && lon_deg.is_finite()
        && lat_deg.abs() <= 90.0
        && lon_deg.abs() <= 180.0
        && (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
        && date.is_valid()
        && (0..=9999).contains(&date.year)
}

/// Morning/evening minutes at which the sun crosses
/// `depression_deg` below the horizon (negative depression =
/// above the horizon, e.g. -6 for the end of golden hour).
/// This is the generic solar-angle primitive behind twilight
/// and prayer-time-style calculations (Fajr/Isha angles are
/// caller-chosen, commonly 15-18 degrees); it makes no
/// religious ruling. `None` for invalid inputs or when the
/// sun never crosses that angle that day.
pub fn sun_depression_times_at(
    lat_deg: f64,
    lon_deg: f64,
    date: CivilDate,
    offset_min: i32,
    depression_deg: f64,
) -> Option<(f64, f64)> {
    if !valid_solar_inputs(lat_deg, lon_deg, date, offset_min)
        || !depression_deg.is_finite()
        || !(-90.0..=90.0).contains(&depression_deg)
    {
        return None;
    }
    let (noon_min, decl) = solar_terms(lon_deg, date.year, date.month, date.day, offset_min);
    match zenith_crossing(lat_deg, decl, 90.0 + depression_deg) {
        ZenithCrossing::Twice(half) => Some((
            (noon_min - half).rem_euclid(1440.0),
            (noon_min + half).rem_euclid(1440.0),
        )),
        _ => None,
    }
}

/// [`sun_depression_times_at`] for a world city.
pub fn sun_depression_times(
    city: &WorldCity,
    date: CivilDate,
    offset_min: i32,
    depression_deg: f64,
) -> Option<(f64, f64)> {
    sun_depression_times_at(city.lat_deg, city.lon_deg, date, offset_min, depression_deg)
}

/// All twilight bands for coordinates on a date.
pub fn twilight_bands_at(
    lat_deg: f64,
    lon_deg: f64,
    date: CivilDate,
    offset_min: i32,
) -> Option<TwilightBands> {
    if !valid_solar_inputs(lat_deg, lon_deg, date, offset_min) {
        return None;
    }
    let (noon_min, _) = solar_terms(lon_deg, date.year, date.month, date.day, offset_min);
    let pair = |dep: f64| sun_depression_times_at(lat_deg, lon_deg, date, offset_min, dep);
    let astro = pair(18.0);
    let naut = pair(12.0);
    let civil = pair(6.0);
    // Sunrise/sunset use the conventional 0.833-degree
    // depression (refraction + solar disc), as in `solar`.
    let rise_set = pair(0.833);
    Some(TwilightBands {
        astronomical_dawn_min: astro.map(|p| p.0),
        nautical_dawn_min: naut.map(|p| p.0),
        civil_dawn_min: civil.map(|p| p.0),
        sunrise_min: rise_set.map(|p| p.0),
        solar_noon_min: noon_min.rem_euclid(1440.0),
        sunset_min: rise_set.map(|p| p.1),
        civil_dusk_min: civil.map(|p| p.1),
        nautical_dusk_min: naut.map(|p| p.1),
        astronomical_dusk_min: astro.map(|p| p.1),
    })
}

/// [`twilight_bands_at`] for a world city.
pub fn twilight_bands(city: &WorldCity, date: CivilDate, offset_min: i32) -> Option<TwilightBands> {
    twilight_bands_at(city.lat_deg, city.lon_deg, date, offset_min)
}

/// Which twilight band a solar elevation falls in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LightBand {
    Day,
    CivilTwilight,
    NauticalTwilight,
    AstronomicalTwilight,
    Night,
}

impl LightBand {
    pub fn label(self) -> &'static str {
        match self {
            LightBand::Day => "day",
            LightBand::CivilTwilight => "civil twilight",
            LightBand::NauticalTwilight => "nautical twilight",
            LightBand::AstronomicalTwilight => "astronomical twilight",
            LightBand::Night => "night",
        }
    }
}

pub fn light_band(elevation_deg: f64) -> Option<LightBand> {
    if !elevation_deg.is_finite() {
        return None;
    }
    Some(if elevation_deg >= -0.833 {
        LightBand::Day
    } else if elevation_deg >= -6.0 {
        LightBand::CivilTwilight
    } else if elevation_deg >= -12.0 {
        LightBand::NauticalTwilight
    } else if elevation_deg >= -18.0 {
        LightBand::AstronomicalTwilight
    } else {
        LightBand::Night
    })
}

/// Approximate solar position at an instant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SolarPosition {
    /// Degrees above the horizon (negative below).
    pub elevation_deg: f64,
    /// Compass azimuth, degrees clockwise from north.
    pub azimuth_deg: f64,
    pub band: LightBand,
}

/// Solar elevation/azimuth at coordinates for a local date
/// and minute-of-day, from the same NOAA declination/noon
/// approximation as `solar`. Accuracy is of order a degree —
/// good for a day/night dial, not for navigation.
pub fn solar_position_at(
    lat_deg: f64,
    lon_deg: f64,
    date: CivilDate,
    offset_min: i32,
    minute_of_day: f64,
) -> Option<SolarPosition> {
    if !valid_solar_inputs(lat_deg, lon_deg, date, offset_min) || !minute_of_day.is_finite() {
        return None;
    }
    let (noon_min, decl) = solar_terms(lon_deg, date.year, date.month, date.day, offset_min);
    // Hour angle: 15 degrees per hour from solar noon,
    // negative in the morning. Use unwrapped difference so
    // dateline cities (noon wrapped) still work: fold the
    // difference into -720..720 minutes.
    let mut diff_min = minute_of_day.rem_euclid(1440.0) - noon_min.rem_euclid(1440.0);
    if diff_min > 720.0 {
        diff_min -= 1440.0;
    } else if diff_min < -720.0 {
        diff_min += 1440.0;
    }
    let hour_angle = (diff_min / 4.0).to_radians(); // 4 min per degree
    let lat = lat_deg.to_radians();
    let sin_elev = lat.sin() * decl.sin() + lat.cos() * decl.cos() * hour_angle.cos();
    let elevation = sin_elev.clamp(-1.0, 1.0).asin().to_degrees();
    // Azimuth (clockwise from north), NOAA form.
    let y = hour_angle.sin();
    let x = hour_angle.cos() * lat.sin() - decl.tan() * lat.cos();
    let mut azimuth = y.atan2(x).to_degrees() + 180.0;
    azimuth = azimuth.rem_euclid(360.0);
    Some(SolarPosition {
        elevation_deg: elevation,
        azimuth_deg: azimuth,
        band: light_band(elevation)?,
    })
}

/// Afternoon shadow-factor time (the Asr-style computation):
/// minutes after local midnight when an object's shadow
/// reaches `factor` times its height plus its noon shadow.
/// `factor` is typically 1 or 2. Generic solar geometry;
/// `None` when the sun never reaches that elevation that
/// afternoon or inputs are invalid.
pub fn shadow_factor_time_at(
    lat_deg: f64,
    lon_deg: f64,
    date: CivilDate,
    offset_min: i32,
    factor: f64,
) -> Option<f64> {
    if !valid_solar_inputs(lat_deg, lon_deg, date, offset_min)
        || !factor.is_finite()
        || !(0.0..=10.0).contains(&factor)
    {
        return None;
    }
    let (noon_min, decl) = solar_terms(lon_deg, date.year, date.month, date.day, offset_min);
    let lat = lat_deg.to_radians();
    // Elevation whose cotangent is factor + tan(|lat - decl|).
    let noon_shadow = (lat - decl).abs().tan();
    let target_elev = (1.0 / (factor + noon_shadow)).atan();
    // Depression is negative elevation.
    let depression = -target_elev.to_degrees();
    let (_, evening) = sun_depression_times_at(lat_deg, lon_deg, date, offset_min, depression)?;
    let _ = noon_min;
    Some(evening)
}

// ---------- spoken time + announcement queue (a11y) ----------

const ONES: [&str; 20] = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
];
const TENS: [&str; 10] = [
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
];

/// English number words for 0..=9999 ("one thousand two
/// hundred thirty-four"); `None` outside.
pub fn number_words(n: u32) -> Option<String> {
    if n > 9999 {
        return None;
    }
    if n < 20 {
        return Some(ONES[n as usize].to_string());
    }
    if n < 100 {
        let (t, o) = (n / 10, n % 10);
        return Some(if o == 0 {
            TENS[t as usize].to_string()
        } else {
            format!("{}-{}", TENS[t as usize], ONES[o as usize])
        });
    }
    if n < 1000 {
        let (h, rest) = (n / 100, n % 100);
        return Some(if rest == 0 {
            format!("{} hundred", ONES[h as usize])
        } else {
            format!("{} hundred {}", ONES[h as usize], number_words(rest)?)
        });
    }
    let (th, rest) = (n / 1000, n % 1000);
    Some(if rest == 0 {
        format!("{} thousand", ONES[th as usize])
    } else {
        format!("{} thousand {}", ONES[th as usize], number_words(rest)?)
    })
}

/// Spoken clock time: "seven thirty in the morning",
/// "twelve oh five at night", "noon", "midnight".
/// `None` for hour > 23 or minute > 59.
pub fn spoken_time(hour: u32, minute: u32) -> Option<String> {
    if hour > 23 || minute > 59 {
        return None;
    }
    if hour == 12 && minute == 0 {
        return Some("noon".into());
    }
    if hour == 0 && minute == 0 {
        return Some("midnight".into());
    }
    let hour12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    let hour_word = number_words(hour12)?;
    let minute_part = if minute == 0 {
        "o'clock".to_string()
    } else if minute < 10 {
        format!("oh {}", number_words(minute)?)
    } else {
        number_words(minute)?
    };
    let day_part = match hour {
        0..=4 => "at night",
        5..=11 => "in the morning",
        12..=16 => "in the afternoon",
        17..=20 => "in the evening",
        _ => "at night",
    };
    Some(format!("{hour_word} {minute_part} {day_part}"))
}

/// Spoken duration: "two hours and five minutes", "forty-five
/// seconds", "one day". Negative durations get an "ago" /
/// "overdue by" free-standing form via the sign word
/// "minus" only when `signed` — here negatives read as
/// "… ago" is the caller's choice, so this returns the
/// magnitude phrase and callers add direction. Saturates
/// components for huge inputs instead of overflowing.
pub fn spoken_duration_secs(secs: i64) -> String {
    let total = secs.saturating_abs();
    if total == 0 {
        return "zero seconds".into();
    }
    let days = total / 86_400;
    let hours = (total % 86_400) / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    let mut parts: Vec<String> = Vec::new();
    let mut push = |value: i64, unit: &str| {
        if value > 0 {
            let words = u32::try_from(value)
                .ok()
                .and_then(number_words)
                .unwrap_or_else(|| value.to_string());
            parts.push(format!(
                "{words} {unit}{}",
                if value == 1 { "" } else { "s" }
            ));
        }
    };
    push(days, "day");
    push(hours, "hour");
    push(minutes, "minute");
    // Seconds only when under an hour, to keep long durations
    // speakable ("two hours and five minutes", not "...and
    // thirty-seven seconds").
    if days == 0 && hours == 0 {
        push(seconds, "second");
    }
    match parts.len() {
        0 => "zero seconds".into(),
        1 => parts.remove(0),
        _ => {
            let last = parts.pop().unwrap_or_default();
            format!("{} and {}", parts.join(", "), last)
        }
    }
}

/// "in two hours and five minutes" / "five minutes ago" /
/// "now" for a signed delta in seconds.
pub fn spoken_relative_secs(delta_secs: i64) -> String {
    if delta_secs == 0 {
        return "now".into();
    }
    if delta_secs > 0 {
        format!("in {}", spoken_duration_secs(delta_secs))
    } else {
        format!("{} ago", spoken_duration_secs(delta_secs))
    }
}

/// Sanitise announcement text for a screen reader / speech
/// synthesiser: strip control, bidi-override and zero-width
/// characters, collapse whitespace, cap at
/// [`MAX_ANNOUNCEMENT_CHARS`] chars on a char boundary.
/// Returns `None` when nothing speakable remains.
pub fn sanitize_announcement(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_space = true; // trims leading whitespace
    for c in text.chars() {
        if c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{feff}'
            )
        {
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if out.chars().count() >= MAX_ANNOUNCEMENT_CHARS {
            break;
        }
        out.push(c);
        last_space = false;
    }
    let out = out.trim_end().to_string();
    (!out.is_empty()).then_some(out)
}

/// Announcement urgency (ARIA live-region politeness).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnnouncementPriority {
    Polite,
    Assertive,
}

/// One queued announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub text: String,
    pub priority: AnnouncementPriority,
    /// Earliest Unix second it should be spoken.
    pub not_before_unix: i64,
    /// Unix second after which it is stale and dropped.
    pub expires_unix: i64,
    /// Coalescing key: a newer announcement with the same key
    /// replaces a queued one (e.g. repeated "5 minutes left").
    pub key: Option<String>,
}

/// Bounded announcement queue with coalescing, expiry and
/// priority ordering. Pure model: the host polls
/// [`AnnouncementQueue::take_due`] and speaks the result.
#[derive(Clone, Debug, Default)]
pub struct AnnouncementQueue {
    queue: Vec<Announcement>,
    pub dropped: u64,
}

impl AnnouncementQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Queue an announcement. Text is sanitised; unspeakable
    /// text and already-expired announcements are refused
    /// (`false`). Same-key queued entries are replaced. When
    /// full, the oldest polite entry is evicted for an
    /// assertive one; otherwise the new entry is dropped and
    /// counted in `dropped`.
    pub fn push(&mut self, mut announcement: Announcement, now_unix: i64) -> bool {
        let Some(text) = sanitize_announcement(&announcement.text) else {
            return false;
        };
        if announcement.expires_unix < now_unix
            || announcement.not_before_unix > announcement.expires_unix
            || announcement
                .key
                .as_ref()
                .is_some_and(|k| k.chars().count() > MAX_ANNOUNCEMENT_CHARS)
        {
            return false;
        }
        announcement.text = text;
        if let Some(key) = &announcement.key {
            self.queue.retain(|a| a.key.as_ref() != Some(key));
        }
        if self.queue.len() >= MAX_ANNOUNCEMENTS {
            if announcement.priority == AnnouncementPriority::Assertive {
                if let Some(pos) = self
                    .queue
                    .iter()
                    .position(|a| a.priority == AnnouncementPriority::Polite)
                {
                    self.queue.remove(pos);
                    self.dropped = self.dropped.saturating_add(1);
                } else {
                    self.dropped = self.dropped.saturating_add(1);
                    return false;
                }
            } else {
                self.dropped = self.dropped.saturating_add(1);
                return false;
            }
        }
        self.queue.push(announcement);
        true
    }

    /// Remove and return everything due at `now_unix`:
    /// assertive first, then earliest `not_before`. Expired
    /// entries are dropped silently (and counted).
    pub fn take_due(&mut self, now_unix: i64) -> Vec<Announcement> {
        let before = self.queue.len();
        self.queue.retain(|a| a.expires_unix >= now_unix);
        self.dropped = self
            .dropped
            .saturating_add((before - self.queue.len()) as u64);
        let mut due: Vec<Announcement> = Vec::new();
        let mut pending: Vec<Announcement> = Vec::new();
        for a in self.queue.drain(..) {
            if a.not_before_unix <= now_unix {
                due.push(a);
            } else {
                pending.push(a);
            }
        }
        self.queue = pending;
        due.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then(a.not_before_unix.cmp(&b.not_before_unix))
        });
        due
    }

    /// Next instant at which something becomes due.
    pub fn next_due_unix(&self) -> Option<i64> {
        self.queue.iter().map(|a| a.not_before_unix).min()
    }

    pub fn clear(&mut self) {
        self.queue.clear();
    }
}

/// Countdown announcement schedule: instants at which a
/// screen reader should speak the remaining time before
/// `target_unix`, given `now_unix`. Thresholds: 1 hour,
/// 30/10/5/1 minutes, 30/10 seconds, and the target itself.
/// Only future thresholds are returned, soonest first, each
/// as `(speak_at_unix, text)`.
pub fn countdown_announcements(label: &str, now_unix: i64, target_unix: i64) -> Vec<(i64, String)> {
    let name = sanitize_announcement(label).unwrap_or_else(|| "Timer".into());
    let mut out = Vec::new();
    for threshold in [3600i64, 1800, 600, 300, 60, 30, 10] {
        let at = target_unix.saturating_sub(threshold);
        if at > now_unix {
            out.push((
                at,
                format!("{name}: {} remaining", spoken_duration_secs(threshold)),
            ));
        }
    }
    if target_unix > now_unix {
        out.push((target_unix, format!("{name} finished")));
    }
    out
}

// ---------- countdown / anniversary milestones ----------

/// Next yearly anniversary of `date` strictly after `after`
/// (Feb 29 anniversaries follow `policy` in common years).
/// Returns the date and which anniversary it is (1 = first).
pub fn next_anniversary(
    date: CivilDate,
    after: CivilDate,
    policy: MonthEndPolicy,
) -> Option<(CivilDate, u32)> {
    if !date.is_valid() || !after.is_valid() {
        return None;
    }
    for years in 1..=200i64 {
        if let Some(candidate) = date.add_years(years, policy) {
            if candidate > after {
                return Some((candidate, years as u32));
            }
        }
    }
    None
}

/// A round-number milestone between two instants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Milestone {
    pub at_unix: i64,
    pub label: String,
    /// Seconds from the start instant to this milestone.
    pub elapsed_secs: i64,
}

/// Round-number elapsed-time milestones strictly between
/// `start_unix` and `end_unix`: 100/500/1000/5000/10000…
/// hours and 100/365/1000/5000/10000… days since the start,
/// soonest first, capped at [`MAX_MILESTONES`]. Works for a
/// past start (age milestones) or a future end (countdown
/// landmarks are the caller's `start`/`end` choice).
pub fn elapsed_milestones(start_unix: i64, end_unix: i64) -> Vec<Milestone> {
    if end_unix <= start_unix {
        return Vec::new();
    }
    let span = end_unix.saturating_sub(start_unix);
    let mut out: Vec<Milestone> = Vec::new();
    for (unit_secs, unit) in [(3600i64, "hours"), (86_400i64, "days")] {
        let mut magnitude = 100i64;
        for _ in 0..12 {
            for mult in [1i64, 365, 5] {
                let count = match magnitude.checked_mul(mult) {
                    Some(c) => c,
                    None => continue,
                };
                // The 365 multiplier only makes sense for days
                // (year-ish landmarks); skip it for hours.
                if mult == 365 && unit == "hours" {
                    continue;
                }
                if let Some(elapsed) = count.checked_mul(unit_secs) {
                    if elapsed > 0 && elapsed < span {
                        if let Some(at) = start_unix.checked_add(elapsed) {
                            out.push(Milestone {
                                at_unix: at,
                                label: format!("{count} {unit}"),
                                elapsed_secs: elapsed,
                            });
                        }
                    }
                }
            }
            match magnitude.checked_mul(10) {
                Some(next) => magnitude = next,
                None => break,
            }
        }
    }
    out.sort_by_key(|m| m.at_unix);
    out.dedup_by(|a, b| a.at_unix == b.at_unix);
    out.truncate(MAX_MILESTONES);
    out
}

/// Progress through a countdown/interval as a percentage
/// 0..=100 with one decimal, plus whole percent thresholds
/// crossed between two instants (for progress announcements
/// at 25/50/75/90%). Returns `(percent_now, crossed)`.
pub fn countdown_progress(
    start_unix: i64,
    end_unix: i64,
    previous_unix: i64,
    now_unix: i64,
) -> Option<(f64, Vec<u32>)> {
    let interval = TimeInterval::new(start_unix, end_unix)?;
    let percent = interval.progress(now_unix) * 100.0;
    let before = interval.progress(previous_unix) * 100.0;
    let crossed = [25u32, 50, 75, 90, 100]
        .into_iter()
        .filter(|&t| before < t as f64 && percent >= t as f64)
        .collect();
    Some(((percent * 10.0).round() / 10.0, crossed))
}

/// Whether `date` is a leap day, and the next leap day
/// strictly after it.
pub fn next_leap_day(after: CivilDate) -> Option<CivilDate> {
    if !after.is_valid() {
        return None;
    }
    for year in after.year..=after.year.saturating_add(8) {
        if is_leap_year(year) {
            if let Some(feb29) = CivilDate::new(year, 2, 29) {
                if feb29 > after {
                    return Some(feb29);
                }
            }
        }
    }
    None
}

/// Days until the next occurrence of a month/day (birthday
/// countdown), Feb 29 following `policy`; 0 when it is
/// today. Also returns that date.
pub fn days_until_month_day(
    after: CivilDate,
    month: u32,
    day: u32,
    policy: MonthEndPolicy,
) -> Option<(CivilDate, i64)> {
    if !after.is_valid() {
        return None;
    }
    // Anchor via a leap year so Feb 29 is representable.
    let anchor = CivilDate::new(2024, month, day)?;
    for years in 0..=2i64 {
        let year = after.year.checked_add(years)?;
        let candidate = match CivilDate::new(year, month, day) {
            Some(d) => Some(d),
            None => match policy {
                MonthEndPolicy::Clamp => {
                    let last = days_in_month(year, month);
                    CivilDate::new(year, month, day.min(last))
                }
                MonthEndPolicy::Skip => None,
            },
        };
        if let Some(candidate) = candidate {
            if candidate >= after {
                let _ = anchor;
                return Some((candidate, after.days_until(candidate)));
            }
        }
    }
    None
}

/// Weekday-of-month summary for a year: e.g. every "first
/// Monday" (public-holiday style rules) as dates. `nth`
/// 1..=5 or -1 for last; months without a fifth such weekday
/// are skipped.
pub fn nth_weekday_of_year(year: i64, weekday: u32, nth: i8) -> Vec<CivilDate> {
    (1..=12u32)
        .filter_map(|month| nth_weekday_of_month(year, month, weekday, nth))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WORLD_CITIES;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    // ----- computus -----

    #[test]
    fn western_easter_known_years() {
        // Well-known Easter Sundays.
        for (year, month, day) in [
            (2000, 4, 23),
            (2016, 3, 27),
            (2024, 3, 31),
            (2025, 4, 20),
            (2026, 4, 5),
            (2027, 3, 28),
            (2038, 4, 25), // latest possible date
            (2285, 3, 22), // earliest possible date
        ] {
            let easter = western_easter(year).unwrap();
            assert_eq!(easter, date(year, month, day), "year {year}");
            assert_eq!(easter.weekday(), 0, "Easter {year} is a Sunday");
        }
        assert_eq!(western_easter(1582), None);
        assert_eq!(western_easter(10_000), None);
        assert_eq!(western_easter(i64::MIN), None);
    }

    #[test]
    fn orthodox_easter_known_years() {
        // Orthodox Easter (Gregorian dates): coincides with
        // Western in 2025, a week+ later in 2024/2026.
        assert_eq!(orthodox_easter(2024), Some(date(2024, 5, 5)));
        assert_eq!(orthodox_easter(2025), Some(date(2025, 4, 20)));
        assert_eq!(orthodox_easter(2026), Some(date(2026, 4, 12)));
        for year in 2000..2100 {
            let easter = orthodox_easter(year).unwrap();
            assert_eq!(easter.weekday(), 0, "Orthodox Easter {year}");
            // Never before Western Easter, never >5 weeks after.
            let western = western_easter(year).unwrap();
            let gap = western.days_until(easter);
            assert!((0..=35).contains(&gap), "{year} gap {gap}");
        }
        assert_eq!(orthodox_easter(1500), None);
    }

    #[test]
    fn movable_feasts_2026() {
        assert_eq!(
            movable_feast(2026, MovableFeast::AshWednesday),
            Some(date(2026, 2, 18))
        );
        assert_eq!(
            movable_feast(2026, MovableFeast::GoodFriday),
            Some(date(2026, 4, 3))
        );
        assert_eq!(
            movable_feast(2026, MovableFeast::EasterMonday),
            Some(date(2026, 4, 6))
        );
        assert_eq!(
            movable_feast(2026, MovableFeast::Pentecost),
            Some(date(2026, 5, 24))
        );
        let all = movable_feasts(2026).unwrap();
        assert_eq!(all.len(), 9);
        assert!(all.windows(2).all(|w| w[0].1 < w[1].1));
        assert_eq!(
            next_western_easter(date(2026, 4, 5)),
            Some(date(2027, 3, 28))
        );
        assert_eq!(
            next_western_easter(date(2026, 1, 1)),
            Some(date(2026, 4, 5))
        );
    }

    // ----- fiscal -----

    #[test]
    fn us_federal_fiscal_year() {
        let cal = FiscalCalendar::us_federal();
        // 2026-12-18 is FY2027 Q1, period 3.
        let pos = cal.position(date(2026, 12, 18)).unwrap();
        assert_eq!(pos.fiscal_year, 2027);
        assert_eq!(pos.quarter, 1);
        assert_eq!(pos.period, 3);
        assert_eq!(pos.day_of_year, 79); // Oct31+Nov30+18
        assert_eq!(
            cal.year_bounds(2027),
            Some((date(2026, 10, 1), date(2027, 9, 30)))
        );
        // Sep 30 2026 is the last day of FY2026.
        let pos = cal.position(date(2026, 9, 30)).unwrap();
        assert_eq!((pos.fiscal_year, pos.quarter, pos.period), (2026, 4, 12));
        assert_eq!(pos.days_remaining, 0);
        assert_eq!(cal.date_from_period(2027, 1, 1), Some(date(2026, 10, 1)));
        assert_eq!(cal.date_from_period(2027, 5, 29), None); // Feb 2027
    }

    #[test]
    fn april_and_january_fiscal_years() {
        let cal = FiscalCalendar::april_start();
        let pos = cal.position(date(2026, 12, 18)).unwrap();
        assert_eq!((pos.fiscal_year, pos.quarter, pos.period), (2026, 3, 9));
        assert_eq!(
            cal.year_bounds(2026),
            Some((date(2026, 4, 1), date(2027, 3, 31)))
        );
        // Leap fiscal year Apr 2023..Mar 2024 contains Feb 29.
        assert_eq!(
            cal.position(date(2024, 2, 29)).unwrap().year_length_days,
            366
        );
        let jan = FiscalCalendar::new(1, 1, FiscalYearLabel::EndingYear).unwrap();
        let pos = jan.position(date(2026, 6, 15)).unwrap();
        assert_eq!((pos.fiscal_year, pos.quarter, pos.period), (2026, 2, 6));
        assert!(FiscalCalendar::new(13, 1, FiscalYearLabel::StartingYear).is_none());
        assert!(FiscalCalendar::new(2, 30, FiscalYearLabel::StartingYear).is_none());
        assert!(FiscalCalendar::new(2, 29, FiscalYearLabel::StartingYear).is_some());
    }

    #[test]
    fn retail_445_calendar() {
        // FY2026 (ending near Jan 31 2026): starts Sunday
        // nearest Feb 1 2025 = Feb 2 2025 (Feb 1 was Saturday).
        assert_eq!(retail_445_year_start(2026), Some(date(2025, 2, 2)));
        assert_eq!(retail_445_year_start(2026).unwrap().weekday(), 0);
        let weeks = retail_445_weeks(2026).unwrap();
        assert!((52..=53).contains(&weeks));
        // First day is period 1 week 1; last day is period 12.
        let first = retail_445_position(date(2025, 2, 2)).unwrap();
        assert_eq!(
            (first.fiscal_year, first.period, first.week_of_year),
            (2026, 1, 1)
        );
        let (p12_start, p12_len) = retail_445_period(2026, 12).unwrap();
        assert!((5..=6).contains(&p12_len));
        let last_day = p12_start.add_days(p12_len as i64 * 7 - 1).unwrap();
        let last = retail_445_position(last_day).unwrap();
        assert_eq!((last.fiscal_year, last.period), (2026, 12));
        // Period lengths sum to the year; quarters are 13/14w.
        let total: u32 = (1..=12)
            .map(|p| retail_445_period(2026, p).unwrap().1)
            .sum();
        assert_eq!(total, weeks);
        // Every day of a year maps inside it, weeks monotonic.
        let start = retail_445_year_start(2027).unwrap();
        let mut prev_week = 0;
        for offset in 0..(retail_445_weeks(2027).unwrap() as i64 * 7) {
            let pos = retail_445_position(start.add_days(offset).unwrap()).unwrap();
            assert_eq!(pos.fiscal_year, 2027);
            assert!(pos.week_of_year >= prev_week);
            prev_week = pos.week_of_year;
        }
        assert!(retail_445_period(2026, 13).is_none());
    }

    // ----- intervals -----

    #[test]
    fn interval_basics_and_algebra() {
        let a = TimeInterval::new(100, 200).unwrap();
        let b = TimeInterval::new(150, 300).unwrap();
        let touching = TimeInterval::new(200, 250).unwrap();
        assert!(TimeInterval::new(200, 200).is_none());
        assert!(TimeInterval::new(300, 200).is_none());
        assert_eq!(a.len_secs(), 100);
        assert!(a.contains(100) && a.contains(199) && !a.contains(200));
        assert!(a.overlaps(b) && !a.overlaps(touching));
        assert_eq!(a.intersection(b), TimeInterval::new(150, 200));
        assert_eq!(a.union(touching), TimeInterval::new(100, 250));
        assert_eq!(a.union(TimeInterval::new(500, 600).unwrap()), None);
        assert_eq!(a.subtract(b), vec![TimeInterval::new(100, 150).unwrap()]);
        assert_eq!(b.subtract(a), vec![TimeInterval::new(200, 300).unwrap()]);
        let middle = TimeInterval::new(120, 180).unwrap();
        assert_eq!(
            a.subtract(middle),
            vec![
                TimeInterval::new(100, 120).unwrap(),
                TimeInterval::new(180, 200).unwrap()
            ]
        );
        assert_eq!(a.subtract(TimeInterval::new(0, 1000).unwrap()), vec![]);
        assert_eq!(a.shift(50), TimeInterval::new(150, 250));
        assert_eq!(a.expand(10), TimeInterval::new(90, 210));
        assert_eq!(a.expand(-60), None);
        assert_eq!(
            a.split_at(150),
            Some((
                TimeInterval::new(100, 150).unwrap(),
                TimeInterval::new(150, 200).unwrap()
            ))
        );
        assert_eq!(a.split_at(100), None);
        assert!((a.progress(150) - 0.5).abs() < 1e-9);
        assert_eq!(a.progress(-999), 0.0);
        assert_eq!(a.progress(999), 1.0);
        assert_eq!(TimeInterval::from_len(i64::MAX - 5, 100), None);
    }

    #[test]
    fn merge_gaps_covered_and_slots() {
        let busy = vec![
            TimeInterval::new(300, 400).unwrap(),
            TimeInterval::new(100, 200).unwrap(),
            TimeInterval::new(150, 250).unwrap(),
            TimeInterval::new(400, 500).unwrap(), // touches 300-400
        ];
        assert_eq!(
            merge_intervals(&busy),
            vec![
                TimeInterval::new(100, 250).unwrap(),
                TimeInterval::new(300, 500).unwrap()
            ]
        );
        assert_eq!(covered_secs(&busy), 350);
        let window = TimeInterval::new(0, 1000).unwrap();
        assert_eq!(
            interval_gaps(window, &busy),
            vec![
                TimeInterval::new(0, 100).unwrap(),
                TimeInterval::new(250, 300).unwrap(),
                TimeInterval::new(500, 1000).unwrap()
            ]
        );
        assert_eq!(longest_gap(window, &busy), TimeInterval::new(500, 1000));
        assert_eq!(
            earliest_slot(window, &busy, 60, 0),
            TimeInterval::new(0, 60)
        );
        assert_eq!(
            earliest_slot(window, &busy, 60, 90),
            TimeInterval::new(500, 560)
        );
        assert_eq!(earliest_slot(window, &busy, 600, 0), None);
        assert_eq!(earliest_slot(window, &busy, 0, 0), None);
        assert_eq!(
            subtract_intervals(&[window], &busy),
            interval_gaps(window, &busy)
        );
        assert_eq!(merge_intervals(&[]), vec![]);
        assert_eq!(covered_secs(&[]), 0);
    }

    // ----- RRULE -----

    fn unix(y: i64, m: u32, d: u32, h: i64) -> i64 {
        date(y, m, d).to_days() * 86_400 + h * 3600
    }

    #[test]
    fn rrule_parse_and_format_roundtrip() {
        let rule = parse_rrule("RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;COUNT=10").unwrap();
        assert_eq!(rule.freq, RruleFreq::Weekly);
        assert_eq!(rule.interval, 2);
        assert_eq!(rule.count, Some(10));
        assert_eq!(rule.by_day.len(), 2);
        let text = format_rrule(&rule);
        assert_eq!(parse_rrule(&text).unwrap(), rule);
        let monthly = parse_rrule("freq=monthly;byday=2TU,-1FR;until=20261231").unwrap();
        assert_eq!(monthly.by_day[0].ordinal, Some(2));
        assert_eq!(monthly.by_day[1].ordinal, Some(-1));
        assert_eq!(parse_rrule(&format_rrule(&monthly)).unwrap(), monthly);
    }

    #[test]
    fn rrule_parse_refuses_hostile() {
        for bad in [
            "",
            "FREQ=HOURLY",
            "INTERVAL=2",                        // no FREQ
            "FREQ=DAILY;COUNT=5;UNTIL=20261231", // both
            "FREQ=DAILY;FREQ=WEEKLY",            // duplicate
            "FREQ=DAILY;BYHOUR=9",               // unsupported part
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;INTERVAL=999999999999999999",
            "FREQ=MONTHLY;BYDAY=0TU",
            "FREQ=MONTHLY;BYDAY=XX",
            "FREQ=MONTHLY;BYMONTHDAY=32",
            "FREQ=MONTHLY;BYMONTH=13",
            "FREQ=DAILY;UNTIL=20260230",
            "FREQ=DAILY;UNTIL=20260101T250000Z",
            "FREQ=DAILY;BYSETPOS=1", // no other BYxxx
            "not a rule",
            "FREQ",
        ] {
            assert!(parse_rrule(bad).is_err(), "{bad:?}");
        }
        assert!(parse_rrule(&"FREQ=DAILY;".repeat(100)).is_err());
        assert!(parse_rrule("FREQ=DAILY\u{7}").is_err());
        assert!(parse_rrule(&format!("FREQ=DAILY;BYDAY={}", "MO,".repeat(100))).is_err());
    }

    #[test]
    fn rrule_daily_and_weekly_expansion() {
        // Daily every 3 days, 4 occurrences from 2026-01-01 09:00Z.
        let rule = parse_rrule("FREQ=DAILY;INTERVAL=3;COUNT=4").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 1, 9), 0, &[]).unwrap();
        assert_eq!(
            occ,
            vec![
                unix(2026, 1, 1, 9),
                unix(2026, 1, 4, 9),
                unix(2026, 1, 7, 9),
                unix(2026, 1, 10, 9)
            ]
        );
        // Weekly Mon/Wed from Monday 2026-01-05, EXDATE removes one.
        let rule = parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=5").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 5, 9), 0, &[unix(2026, 1, 7, 9)]).unwrap();
        assert_eq!(
            occ,
            vec![
                unix(2026, 1, 5, 9),
                unix(2026, 1, 12, 9),
                unix(2026, 1, 14, 9),
                unix(2026, 1, 19, 9)
            ]
        );
        // Fixed offset: 09:00 at UTC+2 is 07:00Z, preserved.
        let rule = parse_rrule("FREQ=DAILY;COUNT=2").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 1, 7), 120, &[]).unwrap();
        assert_eq!(occ, vec![unix(2026, 1, 1, 7), unix(2026, 1, 2, 7)]);
        assert_eq!(expand_rrule(&rule, 0, 9999, &[]), None);
    }

    #[test]
    fn rrule_monthly_yearly_and_until() {
        // Second Tuesday monthly (US election-style rule shape).
        let rule = parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 13, 12), 0, &[]).unwrap();
        assert_eq!(
            occ,
            vec![
                unix(2026, 1, 13, 12),
                unix(2026, 2, 10, 12),
                unix(2026, 3, 10, 12)
            ]
        );
        // Last day of month.
        let rule = parse_rrule("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 31, 12), 0, &[]).unwrap();
        assert_eq!(
            occ,
            vec![
                unix(2026, 1, 31, 12),
                unix(2026, 2, 28, 12),
                unix(2026, 3, 31, 12)
            ]
        );
        // Yearly on Dec 25.
        let rule = parse_rrule("FREQ=YEARLY;BYMONTH=12;BYMONTHDAY=25;COUNT=3").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 12, 25, 8), 0, &[]).unwrap();
        assert_eq!(
            occ,
            vec![
                unix(2026, 12, 25, 8),
                unix(2027, 12, 25, 8),
                unix(2028, 12, 25, 8)
            ]
        );
        // UNTIL date includes that whole day.
        let rule = parse_rrule("FREQ=DAILY;UNTIL=20260103").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 1, 23), 0, &[]).unwrap();
        assert_eq!(occ.len(), 3);
        // BYSETPOS: last weekday of the month.
        let rule = parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 1, 30, 9), 0, &[]).unwrap();
        assert_eq!(occ, vec![unix(2026, 1, 30, 9), unix(2026, 2, 27, 9)]);
        // Next-occurrence helper.
        let rule = parse_rrule("FREQ=WEEKLY;COUNT=10").unwrap();
        assert_eq!(
            next_rrule_occurrence(&rule, unix(2026, 1, 5, 9), 0, unix(2026, 1, 5, 9), &[]),
            Some(unix(2026, 1, 12, 9))
        );
        // Unbounded rule is capped, never infinite.
        let rule = parse_rrule("FREQ=DAILY").unwrap();
        assert_eq!(
            expand_rrule(&rule, unix(2026, 1, 1, 9), 0, &[])
                .unwrap()
                .len(),
            MAX_RRULE_OCCURRENCES
        );
    }

    // ----- drift -----

    #[test]
    fn drift_estimation_recovers_skew() {
        // Local clock +250 ms offset, running 20 ppm fast,
        // sampled hourly for a day.
        let base = 1_700_000_000_000i64;
        let samples: Vec<DriftSample> = (0..25)
            .map(|h| {
                let reference = base + h * 3_600_000;
                let offset = 250.0 + 20e-6 * (h as f64 * 3_600_000.0);
                DriftSample {
                    reference_unix_ms: reference,
                    local_unix_ms: reference + offset.round() as i64,
                }
            })
            .collect();
        let est = estimate_drift(&samples).unwrap();
        assert!((est.offset_ms - 250.0).abs() < 2.0, "{est:?}");
        assert!((est.drift_ppm - 20.0).abs() < 1.0, "{est:?}");
        assert_eq!(est.samples_used, 25);
        // Correction brings a reading back near reference.
        let last = samples.last().unwrap();
        let corrected = est.correct_local(last.local_unix_ms);
        assert!((corrected - last.reference_unix_ms as f64).abs() < 2.0);
        // Offset reaches 300 ms about (50ms / 20ppm) after epoch.
        let when = est.time_until_offset(300.0, base).unwrap();
        let expected = base + (50.0 / 20e-6) as i64;
        assert!((when - expected).abs() < 120_000, "{when} vs {expected}");
        assert_eq!(est.time_until_offset(100.0, base), Some(base)); // already past
        assert_eq!(
            median_offset_ms(&samples).map(|v| v.round()),
            Some(250.0 + 864.0)
        );
    }

    #[test]
    fn drift_outliers_and_hostile() {
        let base = 1_700_000_000_000i64;
        let mut samples: Vec<DriftSample> = (0..20)
            .map(|h| DriftSample {
                reference_unix_ms: base + h * 3_600_000,
                local_unix_ms: base + h * 3_600_000 + 100,
            })
            .collect();
        samples[10].local_unix_ms += 60_000; // one wild sample
        let est = estimate_drift(&samples).unwrap();
        assert_eq!(est.samples_rejected, 1, "{est:?}");
        assert!((est.offset_ms - 100.0).abs() < 1.0);
        assert!(est.drift_ppm.abs() < 1.0);
        assert_eq!(estimate_drift(&[]), None);
        assert_eq!(estimate_drift(&samples[..1]), None);
        // All samples at one instant: no slope identifiable.
        let same = vec![
            DriftSample {
                reference_unix_ms: base,
                local_unix_ms: base,
            },
            DriftSample {
                reference_unix_ms: base,
                local_unix_ms: base + 5,
            },
        ];
        assert_eq!(estimate_drift(&same), None);
        assert_eq!(median_offset_ms(&[]), None);
    }

    // ----- solar angles -----

    #[test]
    fn twilight_bands_ordering_london() {
        let bands = twilight_bands(city("London"), date(2026, 12, 21), 0).unwrap();
        let dawns = [
            bands.astronomical_dawn_min.unwrap(),
            bands.nautical_dawn_min.unwrap(),
            bands.civil_dawn_min.unwrap(),
            bands.sunrise_min.unwrap(),
            bands.solar_noon_min,
            bands.sunset_min.unwrap(),
            bands.civil_dusk_min.unwrap(),
            bands.nautical_dusk_min.unwrap(),
            bands.astronomical_dusk_min.unwrap(),
        ];
        assert!(dawns.windows(2).all(|w| w[0] < w[1]), "{bands:?}");
        // Depression-angle primitive agrees with civil band.
        let (dawn, dusk) =
            sun_depression_times(city("London"), date(2026, 12, 21), 0, 6.0).unwrap();
        assert!((dawn - bands.civil_dawn_min.unwrap()).abs() < 0.01);
        assert!((dusk - bands.civil_dusk_min.unwrap()).abs() < 0.01);
        // A deeper angle (18 deg, Fajr/Isha-style) is earlier/
        // later than civil; golden-hour end (-6) is inside day.
        let (deep_dawn, _) =
            sun_depression_times(city("London"), date(2026, 12, 21), 0, 18.0).unwrap();
        assert!(deep_dawn < dawn);
        let (golden_am, golden_pm) =
            sun_depression_times(city("London"), date(2026, 6, 21), 60, -6.0).unwrap();
        assert!(golden_am > 4.0 * 60.0 && golden_pm < 22.0 * 60.0);
        // Hostile inputs refused.
        assert_eq!(
            sun_depression_times_at(f64::NAN, 0.0, date(2026, 1, 1), 0, 6.0),
            None
        );
        assert_eq!(
            sun_depression_times_at(0.0, 0.0, date(2026, 1, 1), 0, 91.0),
            None
        );
        assert_eq!(twilight_bands_at(91.0, 0.0, date(2026, 1, 1), 0), None);
    }

    #[test]
    fn solar_position_and_shadow_time() {
        // London midsummer noon (BST): sun high, roughly south.
        let noon = solar_position_at(51.5, -0.12, date(2026, 6, 21), 60, 13.0 * 60.0).unwrap();
        assert!(noon.elevation_deg > 55.0, "{noon:?}");
        assert!((noon.azimuth_deg - 180.0).abs() < 25.0, "{noon:?}");
        assert_eq!(noon.band, LightBand::Day);
        // Midnight: below horizon, roughly north azimuth.
        let midnight = solar_position_at(51.5, -0.12, date(2026, 12, 21), 0, 0.0).unwrap();
        assert!(midnight.elevation_deg < -18.0, "{midnight:?}");
        assert_eq!(midnight.band, LightBand::Night);
        // Morning azimuth is easterly, evening westerly.
        let morning = solar_position_at(51.5, -0.12, date(2026, 3, 20), 0, 7.0 * 60.0).unwrap();
        let evening = solar_position_at(51.5, -0.12, date(2026, 3, 20), 0, 17.0 * 60.0).unwrap();
        assert!(morning.azimuth_deg < 180.0 && evening.azimuth_deg > 180.0);
        assert_eq!(light_band(-3.0), Some(LightBand::CivilTwilight));
        assert_eq!(light_band(-9.0), Some(LightBand::NauticalTwilight));
        assert_eq!(light_band(f64::NAN), None);
        // Shadow-factor times: factor 2 is later than factor 1,
        // both in the afternoon before sunset.
        let f1 = shadow_factor_time_at(51.5, -0.12, date(2026, 3, 20), 0, 1.0).unwrap();
        let f2 = shadow_factor_time_at(51.5, -0.12, date(2026, 3, 20), 0, 2.0).unwrap();
        assert!(f1 > 12.0 * 60.0 && f2 > f1 && f2 < 19.0 * 60.0, "{f1} {f2}");
        assert_eq!(
            shadow_factor_time_at(51.5, -0.12, date(2026, 3, 20), 0, -1.0),
            None
        );
    }

    // ----- spoken / announcements -----

    #[test]
    fn spoken_time_and_duration() {
        assert_eq!(spoken_time(0, 0).unwrap(), "midnight");
        assert_eq!(spoken_time(12, 0).unwrap(), "noon");
        assert_eq!(spoken_time(7, 30).unwrap(), "seven thirty in the morning");
        assert_eq!(spoken_time(0, 5).unwrap(), "twelve oh five at night");
        assert_eq!(spoken_time(13, 0).unwrap(), "one o'clock in the afternoon");
        assert_eq!(
            spoken_time(18, 45).unwrap(),
            "six forty-five in the evening"
        );
        assert_eq!(spoken_time(24, 0), None);
        assert_eq!(spoken_time(7, 60), None);
        assert_eq!(number_words(0).unwrap(), "zero");
        assert_eq!(number_words(21).unwrap(), "twenty-one");
        assert_eq!(number_words(115).unwrap(), "one hundred fifteen");
        assert_eq!(number_words(2026).unwrap(), "two thousand twenty-six");
        assert_eq!(number_words(10_000), None);
        assert_eq!(spoken_duration_secs(0), "zero seconds");
        assert_eq!(spoken_duration_secs(45), "forty-five seconds");
        assert_eq!(spoken_duration_secs(125), "two minutes and five seconds");
        assert_eq!(spoken_duration_secs(7500), "two hours and five minutes");
        assert_eq!(spoken_duration_secs(90_000), "one day and one hour");
        assert_eq!(spoken_relative_secs(300), "in five minutes");
        assert_eq!(spoken_relative_secs(-300), "five minutes ago");
        assert_eq!(spoken_relative_secs(0), "now");
        // Huge input does not panic.
        assert!(!spoken_duration_secs(i64::MIN).is_empty());
    }

    #[test]
    fn announcement_sanitize_and_queue() {
        assert_eq!(
            sanitize_announcement("  Tea\u{7}  ready\u{202e} now ").unwrap(),
            "Tea ready now"
        );
        assert_eq!(sanitize_announcement("\u{200b}\u{7}"), None);
        let long = "é".repeat(1000);
        let capped = sanitize_announcement(&long).unwrap();
        assert_eq!(capped.chars().count(), MAX_ANNOUNCEMENT_CHARS);

        let mut queue = AnnouncementQueue::new();
        let mk = |text: &str, prio, not_before, expires, key: Option<&str>| Announcement {
            text: text.into(),
            priority: prio,
            not_before_unix: not_before,
            expires_unix: expires,
            key: key.map(str::to_string),
        };
        assert!(queue.push(
            mk(
                "five minutes left",
                AnnouncementPriority::Polite,
                100,
                1000,
                Some("tea")
            ),
            0
        ));
        // Same key replaces.
        assert!(queue.push(
            mk(
                "one minute left",
                AnnouncementPriority::Polite,
                100,
                1000,
                Some("tea")
            ),
            0
        ));
        assert_eq!(queue.len(), 1);
        assert!(queue.push(
            mk(
                "alarm ringing",
                AnnouncementPriority::Assertive,
                100,
                1000,
                None
            ),
            0
        ));
        assert!(queue.push(
            mk("later", AnnouncementPriority::Polite, 500, 1000, None),
            0
        ));
        assert_eq!(queue.next_due_unix(), Some(100));
        let due = queue.take_due(100);
        assert_eq!(due.len(), 2);
        assert_eq!(due[0].text, "alarm ringing"); // assertive first
        assert_eq!(due[1].text, "one minute left");
        // Expired entries drop.
        assert!(queue.push(mk("stale", AnnouncementPriority::Polite, 600, 650, None), 0));
        assert!(queue.take_due(700).iter().all(|a| a.text != "stale"));
        assert!(queue.dropped >= 1);
        // Already-expired and unspeakable refused.
        assert!(!queue.push(mk("old", AnnouncementPriority::Polite, 0, 10, None), 100));
        assert!(!queue.push(mk("\u{7}", AnnouncementPriority::Polite, 0, 1000, None), 0));
    }

    #[test]
    fn countdown_announcement_schedule() {
        let schedule = countdown_announcements("Tea", 0, 3600);
        // 30m/10m/5m/1m/30s/10s + finish (1h threshold is at 0,
        // not > now, so excluded).
        assert_eq!(schedule.len(), 7);
        assert_eq!(schedule[0].0, 1800);
        assert!(schedule[0].1.contains("thirty minutes remaining"));
        assert_eq!(schedule.last().unwrap().1, "Tea finished");
        assert!(countdown_announcements("Tea", 3600, 3600).is_empty());
        // Hostile label sanitised.
        let schedule = countdown_announcements("T\u{202e}ea", 0, 120);
        assert!(schedule.iter().all(|(_, t)| !t.contains('\u{202e}')));
    }

    // ----- milestones -----

    #[test]
    fn anniversaries_and_countdowns() {
        assert_eq!(
            next_anniversary(date(2020, 6, 15), date(2026, 6, 15), MonthEndPolicy::Clamp),
            Some((date(2027, 6, 15), 7))
        );
        assert_eq!(
            next_anniversary(date(2020, 2, 29), date(2026, 1, 1), MonthEndPolicy::Clamp),
            Some((date(2026, 2, 28), 6))
        );
        assert_eq!(
            next_anniversary(date(2020, 2, 29), date(2026, 1, 1), MonthEndPolicy::Skip),
            Some((date(2028, 2, 29), 8))
        );
        assert_eq!(next_leap_day(date(2026, 12, 18)), Some(date(2028, 2, 29)));
        assert_eq!(
            days_until_month_day(date(2026, 12, 18), 12, 25, MonthEndPolicy::Clamp),
            Some((date(2026, 12, 25), 7))
        );
        assert_eq!(
            days_until_month_day(date(2026, 12, 25), 12, 25, MonthEndPolicy::Clamp),
            Some((date(2026, 12, 25), 0))
        );
        assert_eq!(
            days_until_month_day(date(2026, 12, 26), 12, 25, MonthEndPolicy::Clamp),
            Some((date(2027, 12, 25), 364))
        );
        assert_eq!(
            days_until_month_day(date(2026, 1, 1), 2, 30, MonthEndPolicy::Clamp),
            None
        );
        // First Mondays of 2026: 12 dates, all Mondays, day<=7.
        let first_mondays = nth_weekday_of_year(2026, 1, 1);
        assert_eq!(first_mondays.len(), 12);
        assert!(first_mondays.iter().all(|d| d.weekday() == 1 && d.day <= 7));
    }

    #[test]
    fn elapsed_milestones_and_progress() {
        let start = unix(2020, 1, 1, 0);
        let end = unix(2023, 1, 1, 0);
        let milestones = elapsed_milestones(start, end);
        assert!(milestones.windows(2).all(|w| w[0].at_unix < w[1].at_unix));
        assert!(milestones.iter().any(|m| m.label == "1000 days"));
        assert!(milestones.iter().any(|m| m.label == "10000 hours"));
        assert!(milestones
            .iter()
            .all(|m| m.at_unix > start && m.at_unix < end));
        assert!(elapsed_milestones(end, start).is_empty());
        assert!(elapsed_milestones(start, start).is_empty());

        let (percent, crossed) = countdown_progress(0, 1000, 400, 760).unwrap();
        assert_eq!(percent, 76.0);
        assert_eq!(crossed, vec![50, 75]);
        let (percent, crossed) = countdown_progress(0, 1000, 990, 1000).unwrap();
        assert_eq!(percent, 100.0);
        assert_eq!(crossed, vec![100]);
        assert_eq!(countdown_progress(1000, 0, 0, 0), None);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn unix(y: i64, m: u32, d: u32, h: i64) -> i64 {
        CivilDate::new(y, m, d).unwrap().to_days() * 86_400 + h * 3600
    }

    #[test]
    fn proof_bysetpos_not_truncated() {
        // RFC 5545 BYSETPOS runs -366..=366; values beyond i8
        // must round-trip exactly, not wrap.
        for text in [
            "FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYSETPOS=366",
            "FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYSETPOS=-366",
            "FREQ=YEARLY;BYMONTHDAY=1;BYSETPOS=200,-200",
        ] {
            let rule = parse_rrule(text).unwrap();
            assert_eq!(parse_rrule(&format_rrule(&rule)).unwrap(), rule, "{text}");
        }
        let rule = parse_rrule("FREQ=YEARLY;BYDAY=SU;BYSETPOS=366").unwrap();
        assert_eq!(rule.by_set_pos, vec![366]);
    }

    #[test]
    fn proof_rrule_ordinal_and_duplicate_refusals() {
        for bad in [
            "FREQ=DAILY;BYDAY=2TU",   // ordinal meaningless daily
            "FREQ=WEEKLY;BYDAY=-1FR", // ordinal meaningless weekly
            "FREQ=MONTHLY;BYDAY=6TU", // no sixth Tuesday in a month
            "FREQ=MONTHLY;BYDAY=-6TU",
            "FREQ=YEARLY;BYDAY=20MO", // year-scope ordinal unsupported
            "FREQ=YEARLY;BYMONTH=1;BYDAY=20MO",
            "FREQ=WEEKLY;BYDAY=MO,MO", // duplicate entries
            "FREQ=YEARLY;BYMONTH=1,1",
            "FREQ=MONTHLY;BYMONTHDAY=1,1",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1,1",
            "FREQ=WEEKLY;BYDAY=MO;BYWEEKDAY=TU", // alias duplicate part
            "FREQ=DAILY;INTERVAL=+2",
            "FREQ=DAILY;COUNT=+5",
            "FREQ=MONTHLY;BYMONTHDAY=+5",
            "FREQ=DAILY;BYSETPOS=367;BYDAY=MO",
            "FREQ=DAILY;BYSETPOS=-367;BYDAY=MO",
        ] {
            assert!(parse_rrule(bad).is_err(), "{bad}");
        }
        // Supported ordinal shapes still parse and expand.
        let rule = parse_rrule("FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=2").unwrap();
        let occ = expand_rrule(&rule, unix(2026, 11, 26, 9), 0, &[]).unwrap();
        assert_eq!(occ, vec![unix(2026, 11, 26, 9), unix(2027, 11, 25, 9)]);
    }

    #[test]
    fn proof_hostile_rrule_struct_refused() {
        let base = parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap();
        let start = unix(2026, 1, 13, 12);
        let mut hostile = base.clone();
        hostile.count = Some(0);
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.interval = 0;
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.interval = u32::MAX;
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.by_day = vec![ByDay {
            weekday: 2,
            ordinal: Some(i8::MIN),
        }];
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.by_day = vec![ByDay {
            weekday: 99,
            ordinal: None,
        }];
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.by_month = vec![99];
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.by_month_day = vec![0];
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.week_start = 99;
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        let mut hostile = base.clone();
        hostile.count = Some(3);
        hostile.until_unix = Some(start);
        assert_eq!(expand_rrule(&hostile, start, 0, &[]), None);
        // format_rrule sanitises hostile fields into a rule
        // that parses back, instead of emitting INTERVAL=0 or
        // a five-digit UNTIL year.
        let hostile = Rrule {
            freq: RruleFreq::Daily,
            interval: 0,
            count: Some(0),
            until_unix: Some(i64::MIN),
            by_day: vec![ByDay {
                weekday: 99,
                ordinal: Some(0),
            }],
            by_month_day: vec![0, 15],
            by_month: vec![99, 1],
            by_set_pos: vec![0],
            week_start: 99,
        };
        let text = format_rrule(&hostile);
        assert!(parse_rrule(&text).is_ok(), "{text}");
        // Extreme DTSTART / exdates never panic.
        for t in [i64::MIN, i64::MAX, -1, 0] {
            let _ = expand_rrule(&base, t, 0, &[i64::MIN, i64::MAX]);
            let _ = next_rrule_occurrence(&base, t, 0, i64::MAX, &[]);
        }
    }

    #[test]
    fn proof_rrule_duplicate_lists_deduped_and_refused() {
        // Regression: parse_rrule refuses duplicate BYxxx
        // entries, so format_rrule must de-duplicate every
        // list (first occurrence wins) or its output would
        // not parse back; rrule_is_valid must refuse the
        // same duplicates in a hand-built struct.
        let mo = ByDay {
            weekday: 1,
            ordinal: None,
        };
        let we = ByDay {
            weekday: 3,
            ordinal: None,
        };
        let dup = Rrule {
            freq: RruleFreq::Monthly,
            interval: 1,
            count: Some(6),
            until_unix: None,
            // Exact-entry dedup: 2TU repeats, bare TU and
            // -1TU are distinct entries and stay.
            by_day: vec![
                ByDay {
                    weekday: 2,
                    ordinal: Some(2),
                },
                mo,
                ByDay {
                    weekday: 2,
                    ordinal: Some(2),
                },
                ByDay {
                    weekday: 2,
                    ordinal: None,
                },
                ByDay {
                    weekday: 2,
                    ordinal: Some(-1),
                },
                mo,
                we,
            ],
            by_month_day: vec![15, 1, 15, -1, 1],
            by_month: vec![12, 1, 12],
            by_set_pos: vec![1, -1, 1, -1],
            week_start: 1,
        };
        let text = format_rrule(&dup);
        assert_eq!(
            text,
            "FREQ=MONTHLY;COUNT=6;BYMONTH=12,1;BYDAY=2TU,MO,TU,-1TU,WE;BYMONTHDAY=15,1,-1;BYSETPOS=1,-1"
        );
        let expected = Rrule {
            by_day: vec![
                ByDay {
                    weekday: 2,
                    ordinal: Some(2),
                },
                mo,
                ByDay {
                    weekday: 2,
                    ordinal: None,
                },
                ByDay {
                    weekday: 2,
                    ordinal: Some(-1),
                },
                we,
            ],
            by_month_day: vec![15, 1, -1],
            by_month: vec![12, 1],
            by_set_pos: vec![1, -1],
            ..dup.clone()
        };
        assert_eq!(parse_rrule(&text).unwrap(), expected);
        // The plain Glint case: BYDAY=MO,MO must not be emitted.
        let weekly_dup = Rrule {
            freq: RruleFreq::Weekly,
            by_day: vec![mo, mo],
            by_month_day: Vec::new(),
            by_month: Vec::new(),
            by_set_pos: Vec::new(),
            ..dup.clone()
        };
        assert_eq!(format_rrule(&weekly_dup), "FREQ=WEEKLY;COUNT=6;BYDAY=MO");
        assert!(parse_rrule(&format_rrule(&weekly_dup)).is_ok());

        // rrule_is_valid / expand refuse duplicates in each list.
        let base = parse_rrule("FREQ=MONTHLY;BYDAY=2TU;BYMONTHDAY=15;COUNT=3").unwrap();
        assert!(rrule_is_valid(&base));
        let start = unix(2026, 1, 13, 12);
        let mut dup_by_day = base.clone();
        dup_by_day.by_day = vec![mo, mo];
        let mut dup_by_month_day = base.clone();
        dup_by_month_day.by_month_day = vec![15, 15];
        let mut dup_by_month = base.clone();
        dup_by_month.by_month = vec![1, 1];
        let mut dup_by_set_pos = base.clone();
        dup_by_set_pos.by_set_pos = vec![1, 1];
        for rule in [dup_by_day, dup_by_month_day, dup_by_month, dup_by_set_pos] {
            assert!(!rrule_is_valid(&rule), "{rule:?}");
            assert_eq!(expand_rrule(&rule, start, 0, &[]), None, "{rule:?}");
        }
        // Distinct ordinal entries for one weekday stay valid.
        let mut rule = base.clone();
        rule.by_day = vec![
            ByDay {
                weekday: 2,
                ordinal: Some(2),
            },
            ByDay {
                weekday: 2,
                ordinal: None,
            },
        ];
        assert!(rrule_is_valid(&rule));
    }

    #[test]
    fn proof_rrule_oversized_distinct_lists_refused_by_cap() {
        // Regression (Glint re-review): the O(n^2) duplicate
        // scan ran before the length caps, so a hostile
        // hand-built rule with a huge *distinct* list forced
        // quadratic work before being refused. Caps now run
        // first; oversized distinct lists in every BYxxx
        // field are refused (and expand to None) by size.
        let base = parse_rrule("FREQ=MONTHLY;BYDAY=2TU;BYMONTHDAY=15;COUNT=3").unwrap();
        let start = unix(2026, 1, 13, 12);
        let mut big_by_set_pos = base.clone();
        big_by_set_pos.by_set_pos = (1..=10_000).collect();
        let mut big_by_month_day = base.clone();
        big_by_month_day.by_month_day = (1..=100_000i32).map(|i| i as i8).collect();
        let mut big_by_month = base.clone();
        big_by_month.by_month = (1..=100_000).collect();
        let mut big_by_day = base.clone();
        big_by_day.by_day = (0..100_000)
            .map(|i| ByDay {
                weekday: (i % 7) as u32,
                ordinal: Some((i / 7) as i8),
            })
            .collect();
        for rule in [big_by_set_pos, big_by_month_day, big_by_month, big_by_day] {
            assert!(!rrule_is_valid(&rule));
            assert_eq!(expand_rrule(&rule, start, 0, &[]), None);
        }
        // At-cap distinct lists still validate: the cap is a
        // size refusal, not a stricter validity rule.
        let mut at_cap = base.clone();
        at_cap.by_set_pos = (1..=64).collect();
        assert!(rrule_is_valid(&at_cap));
    }

    #[test]
    fn proof_rrule_count_and_until_pinned() {
        // COUNT+UNTIL: RFC 5545 forbids it, so parse refuses
        // the text and rrule_is_valid/expand refuse the
        // struct. format_rrule of such an invalid hand-built
        // rule emits COUNT only (UNTIL dropped) so the output
        // still parses back; it never emits both.
        assert!(parse_rrule("FREQ=DAILY;COUNT=5;UNTIL=20261231").is_err());
        let mut rule = parse_rrule("FREQ=DAILY;COUNT=5").unwrap();
        rule.until_unix = Some(unix(2026, 12, 31, 0));
        assert!(!rrule_is_valid(&rule));
        assert_eq!(expand_rrule(&rule, unix(2026, 1, 1, 9), 0, &[]), None);
        let text = format_rrule(&rule);
        assert_eq!(text, "FREQ=DAILY;COUNT=5");
        assert!(!text.contains("UNTIL"), "{text}");
        let reparsed = parse_rrule(&text).unwrap();
        assert_eq!(reparsed.count, Some(5));
        assert_eq!(reparsed.until_unix, None);
        // UNTIL alone still round-trips exactly.
        let until_only = parse_rrule("FREQ=DAILY;UNTIL=20261231T000000Z").unwrap();
        assert!(rrule_is_valid(&until_only));
        assert_eq!(parse_rrule(&format_rrule(&until_only)).unwrap(), until_only);
    }

    #[test]
    fn proof_seeded_rrule_invariants() {
        let mut seed = 0xFEED_FACE_1234_5678u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(97);
            seed >> 33
        };
        let texts = [
            "FREQ=DAILY;INTERVAL=3;COUNT=40",
            "FREQ=WEEKLY;BYDAY=MO,WE,FR;COUNT=40",
            "FREQ=MONTHLY;BYDAY=-1FR;COUNT=24",
            "FREQ=MONTHLY;BYMONTHDAY=1,15,-1;COUNT=36",
            "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;COUNT=8",
            "FREQ=DAILY;UNTIL=20271231",
            "FREQ=WEEKLY;INTERVAL=2;BYDAY=SU;WKST=SU;COUNT=20",
        ];
        for text in texts {
            let rule = parse_rrule(text).unwrap();
            let start = unix(2026, 1, 5, 9) + (next() % 20) as i64 * 86_400;
            let occ = expand_rrule(&rule, start, -300, &[]).unwrap();
            assert!(occ.len() <= MAX_RRULE_OCCURRENCES, "{text}");
            assert!(occ.windows(2).all(|w| w[0] < w[1]), "{text} {occ:?}");
            if let Some(count) = rule.count {
                assert!(occ.len() <= count as usize, "{text}");
            }
            if let Some(until) = rule.until_unix {
                assert!(occ.iter().all(|t| *t <= until), "{text}");
            }
            // Excluding the first occurrence removes exactly it.
            if let Some(first) = occ.first() {
                let filtered = expand_rrule(&rule, start, -300, &[*first]).unwrap();
                assert!(!filtered.contains(first), "{text}");
                // Excluded occurrences do not eat the
                // retained cap (proof round 12), so a capped
                // expansion refills from later occurrences.
                assert!(
                    filtered.len() + 1 == occ.len()
                        || (occ.len() == MAX_RRULE_OCCURRENCES && filtered.len() == occ.len()),
                    "{text}"
                );
            }
            // Round-trip through text is identity for parsed rules.
            assert_eq!(parse_rrule(&format_rrule(&rule)).unwrap(), rule, "{text}");
        }
    }
}
