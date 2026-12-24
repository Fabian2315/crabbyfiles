//! Leap-12 depth: full RFC 5545 recurrence depth (sub-daily
//! frequencies, BYHOUR/BYMINUTE/BYSECOND, BYYEARDAY,
//! BYWEEKNO, recurrence-set algebra with RDATE/EXDATE/
//! EXRULE, plain-English rule descriptions), scheduling
//! optimisation depth (Hungarian assignment, time-budget
//! knapsack, bin packing, interval colouring, deadline
//! job sequencing), astronomical calendar depth (Keplerian
//! planetary positions with elongation/zodiac/retrograde,
//! eclipse-season and eclipse-possibility estimation),
//! multi-zone DST planning (merged transition calendars,
//! recurring-meeting local-time drift, date-line spread,
//! itinerary feasibility), and focus/habit time-series
//! analytics (Holt forecasting, change points,
//! autocorrelation, seasonal indices, Markov transitions,
//! streak survival, inequality measures).
//!
//! Everything is pure and deterministic: callers pass rules,
//! instants, costs, and series in; hostile inputs (oversized
//! slices or strings, invalid dates, non-finite floats,
//! overflow-sized counts, instants near the `i64` extremes)
//! are refused or capped instead of panicking, all
//! arithmetic on caller-controlled values is checked or
//! saturating, and every list result is bounded by the caps
//! below. Honest limits: recurrence expansion is at a fixed
//! UTC offset (a named-zone rule whose offset changes across
//! a DST transition is the caller's to re-anchor, exactly as
//! in Leap-6); planetary positions use the JPL approximate
//! Keplerian elements, good to arcminutes for 1800-2050 and
//! degrading outside that span, with no light-time or
//! perturbation terms; eclipse output is a *possibility*
//! classification from mean syzygy/node geometry, not an
//! eclipse prediction (no gamma, magnitude, or visibility);
//! forecasts and change points are stated statistical
//! heuristics over the supplied series, not measurements.

use crate::dst::{
    analytics_coverage_start, effective_offset, resolve_local, rule_for_city, transitions_between,
    valid_std_offset, LocalResolution,
};
use crate::leap6::ByDay;
use crate::model::WorldCity;
use crate::planner::CivilDate;
use crate::time::{
    checked_civil_from_unix, days_in_month, is_leap_year, iso_week_date, weeks_in_iso_year, Civil,
    MAX_OFFSET_MIN, MIN_OFFSET_MIN,
};

/// Longest RRULE text accepted by [`parse_rrule2`].
pub const MAX_RRULE2_CHARS: usize = 1_024;
/// Most occurrences one expansion returns.
pub const MAX_RRULE2_OCCURRENCES: usize = 1_024;
/// Most values in any single BYxxx list.
pub const MAX_BY_LIST: usize = 366;
/// Most rules/dates in one recurrence set component.
pub const MAX_SET_COMPONENTS: usize = 64;
/// Largest assignment matrix dimension (either side).
pub const MAX_ASSIGNMENT_DIM: usize = 64;
/// Most items in one knapsack / bin-packing / sequencing run.
pub const MAX_OPT_ITEMS: usize = 512;
/// Largest knapsack capacity in minutes (about 69 days).
pub const MAX_KNAPSACK_CAPACITY_MIN: u32 = 100_000;
/// Most intervals in one colouring run.
pub const MAX_COLOUR_INTERVALS: usize = 4_096;
/// Most cities in one multi-zone planning run.
pub const MAX_PLAN_CITIES: usize = 64;
/// Most legs in one itinerary.
pub const MAX_ITINERARY_LEGS: usize = 64;
/// Most cities in an itinerary catalogue (the built-in
/// catalogue has 88; a hand-built one is capped so leg
/// lookups stay bounded).
pub const MAX_ITINERARY_CATALOGUE: usize = 512;
/// Aggregate candidate-instant budget for one recurrence
/// expansion (or one whole recurrence set): periods times
/// candidates per period, not either factor alone. Matches
/// the 2M period-step cap the sub-daily search already had;
/// exceeding it refuses (`None`) instead of returning a
/// partial expansion dressed as complete.
const MAX_RRULE2_CANDIDATE_WORK: usize = 2_000_000;
/// Most points in one time series.
pub const MAX_SERIES_POINTS: usize = 4_096;
/// Most forecast steps returned.
pub const MAX_FORECAST_STEPS: usize = 366;

fn valid_offset(offset_min: i32) -> bool {
    (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
}

fn finite(v: f64) -> bool {
    v.is_finite()
}

// ---------- full RRULE depth ----------

/// Recurrence frequency, including the sub-daily frequencies
/// Leap-6's subset refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rrule2Freq {
    Secondly,
    Minutely,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl Rrule2Freq {
    /// RFC 5545 name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Secondly => "SECONDLY",
            Self::Minutely => "MINUTELY",
            Self::Hourly => "HOURLY",
            Self::Daily => "DAILY",
            Self::Weekly => "WEEKLY",
            Self::Monthly => "MONTHLY",
            Self::Yearly => "YEARLY",
        }
    }
    fn is_sub_daily(self) -> bool {
        matches!(self, Self::Secondly | Self::Minutely | Self::Hourly)
    }
    fn step_secs(self) -> i64 {
        match self {
            Self::Secondly => 1,
            Self::Minutely => 60,
            Self::Hourly => 3_600,
            _ => 0,
        }
    }
}

/// A parsed full-depth RRULE. Empty BY lists mean "not
/// specified" (the RFC defaulting rules then apply at
/// expansion time). `until_unix` is inclusive; a bare-date
/// UNTIL includes that whole UTC day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rrule2 {
    pub freq: Rrule2Freq,
    pub interval: u32,
    pub count: Option<u32>,
    pub until_unix: Option<i64>,
    pub by_month: Vec<u32>,
    /// ISO week numbers, -53..=-1 and 1..=53 (YEARLY only).
    pub by_week_no: Vec<i8>,
    /// Day of year, -366..=-1 and 1..=366.
    pub by_year_day: Vec<i16>,
    pub by_month_day: Vec<i8>,
    pub by_day: Vec<ByDay>,
    pub by_hour: Vec<u32>,
    pub by_minute: Vec<u32>,
    pub by_second: Vec<u32>,
    pub by_set_pos: Vec<i16>,
    /// Week start, 0=Sunday..6=Saturday (WKST, default Monday).
    pub week_start: u32,
}

impl Rrule2 {
    fn blank(freq: Rrule2Freq) -> Self {
        Self {
            freq,
            interval: 1,
            count: None,
            until_unix: None,
            by_month: Vec::new(),
            by_week_no: Vec::new(),
            by_year_day: Vec::new(),
            by_month_day: Vec::new(),
            by_day: Vec::new(),
            by_hour: Vec::new(),
            by_minute: Vec::new(),
            by_second: Vec::new(),
            by_set_pos: Vec::new(),
            week_start: 1,
        }
    }

    /// Structural validity of a hand-built rule (the parser
    /// already enforces all of this). Proof round 2: this
    /// now also refuses duplicate BYxxx entries (the Leap-6
    /// rule got this in proof round 1; the full-depth rule
    /// did not), COUNT above the parser cap, COUNT+UNTIL
    /// together, ordinal BYDAY outside MONTHLY/YEARLY (it
    /// was silently ignored by WEEKLY/DAILY/sub-daily
    /// expansion, so `FREQ=WEEKLY;BYDAY=1MO` expanded to
    /// just DTSTART), ordinal BYDAY with BYWEEKNO, and
    /// BYSETPOS with no other BYxxx to select from.
    pub fn is_valid(&self) -> bool {
        if self.interval == 0 || self.interval > 10_000 || self.week_start > 6 {
            return false;
        }
        if self.count.is_some_and(|c| c == 0 || c > 1_000_000) {
            return false;
        }
        if self.count.is_some() && self.until_unix.is_some() {
            return false;
        }
        // UNTIL must lie in the range the parser can
        // produce (0000-01-01T00:00:00Z..=
        // 9999-12-31T23:59:59Z); a forged i64-extreme UNTIL
        // expanded as if real while format_rrule2 silently
        // dropped it (proof 23).
        if self
            .until_unix
            .is_some_and(|u| !(-62_167_219_200..=253_402_300_799).contains(&u))
        {
            return false;
        }
        // Length caps before any scan of the lists: the
        // duplicate check below is quadratic, so an oversized
        // hand-built list must be refused by length alone,
        // never scanned first (proof round 8).
        if self.by_month.len() > MAX_BY_LIST
            || self.by_week_no.len() > MAX_BY_LIST
            || self.by_year_day.len() > MAX_BY_LIST
            || self.by_month_day.len() > MAX_BY_LIST
            || self.by_day.len() > MAX_BY_LIST
            || self.by_hour.len() > MAX_BY_LIST
            || self.by_minute.len() > MAX_BY_LIST
            || self.by_second.len() > MAX_BY_LIST
            || self.by_set_pos.len() > MAX_BY_LIST
        {
            return false;
        }
        fn no_dups<T: PartialEq>(list: &[T]) -> bool {
            list.iter().enumerate().all(|(i, v)| !list[..i].contains(v))
        }
        if !no_dups(&self.by_month)
            || !no_dups(&self.by_week_no)
            || !no_dups(&self.by_year_day)
            || !no_dups(&self.by_month_day)
            || !no_dups(&self.by_day)
            || !no_dups(&self.by_hour)
            || !no_dups(&self.by_minute)
            || !no_dups(&self.by_second)
            || !no_dups(&self.by_set_pos)
        {
            return false;
        }
        let has_ordinal_byday = self.by_day.iter().any(|bd| bd.ordinal.is_some());
        if has_ordinal_byday
            && (!matches!(self.freq, Rrule2Freq::Monthly | Rrule2Freq::Yearly)
                || !self.by_week_no.is_empty())
        {
            return false;
        }
        if !self.by_set_pos.is_empty()
            && self.by_month.is_empty()
            && self.by_week_no.is_empty()
            && self.by_year_day.is_empty()
            && self.by_month_day.is_empty()
            && self.by_day.is_empty()
            && self.by_hour.is_empty()
            && self.by_minute.is_empty()
            && self.by_second.is_empty()
        {
            return false;
        }
        self.by_month.iter().all(|&m| (1..=12).contains(&m))
            && self
                .by_week_no
                .iter()
                .all(|&w| (-53..=-1).contains(&w) || (1..=53).contains(&w))
            && self
                .by_year_day
                .iter()
                .all(|&d| (-366..=-1).contains(&d) || (1..=366).contains(&d))
            && self
                .by_month_day
                .iter()
                .all(|&d| (-31..=-1).contains(&d) || (1..=31).contains(&d))
            && self.by_day.iter().all(|bd| {
                bd.weekday <= 6
                    && bd
                        .ordinal
                        .is_none_or(|o| (-53..=-1).contains(&o) || (1..=53).contains(&o))
            })
            && self.by_hour.iter().all(|&h| h <= 23)
            && self.by_minute.iter().all(|&m| m <= 59)
            && self.by_second.iter().all(|&s| s <= 59)
            && self
                .by_set_pos
                .iter()
                .all(|&p| (-366..=-1).contains(&p) || (1..=366).contains(&p))
            // BYWEEKNO is only defined for YEARLY; BYSETPOS
            // needs a period, so it is refused sub-daily.
            && (self.by_week_no.is_empty() || self.freq == Rrule2Freq::Yearly)
            && (self.by_set_pos.is_empty() || !self.freq.is_sub_daily())
    }
}

fn weekday_code2(code: &str) -> Option<u32> {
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

fn weekday_name2(wd: u32) -> &'static str {
    ["SU", "MO", "TU", "WE", "TH", "FR", "SA"][(wd % 7) as usize]
}

fn parse_int_list<T: PartialEq>(
    text: &str,
    lo: i64,
    hi: i64,
    conv: impl Fn(i64) -> Option<T>,
) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    for part in text.split(',') {
        if part.is_empty() || part.len() > 6 || part.starts_with('+') {
            return Err(format!("bad list value {part:?}"));
        }
        let v: i64 = part
            .parse()
            .map_err(|_| format!("bad list value {part:?}"))?;
        if !(lo..=hi).contains(&v) || v == 0 && lo < 0 {
            return Err(format!("list value {v} out of range"));
        }
        let value = conv(v).ok_or_else(|| format!("list value {v} out of range"))?;
        if out.contains(&value) {
            return Err(format!("duplicate list value {v}"));
        }
        out.push(value);
        if out.len() > MAX_BY_LIST {
            return Err("BY list too long".into());
        }
    }
    Ok(out)
}

fn parse_until2(text: &str) -> Result<i64, String> {
    // YYYYMMDD or YYYYMMDDTHHMMSSZ (UTC), as in Leap-6.
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if text.len() == 8 && digits(text) {
        let (y, m, d) = (
            text[0..4].parse::<i64>().map_err(|_| "bad UNTIL")?,
            text[4..6].parse::<u32>().map_err(|_| "bad UNTIL")?,
            text[6..8].parse::<u32>().map_err(|_| "bad UNTIL")?,
        );
        let date = CivilDate::new(y, m, d).ok_or("bad UNTIL date")?;
        return date
            .to_days()
            .checked_mul(86_400)
            .and_then(|s| s.checked_add(86_399))
            .ok_or_else(|| "UNTIL overflow".to_string());
    }
    if text.len() == 16 && text.as_bytes()[8] == b'T' && text.ends_with('Z') {
        let date_part = &text[0..8];
        let time_part = &text[9..15];
        if !digits(date_part) || !digits(time_part) {
            return Err("bad UNTIL".into());
        }
        let (y, m, d) = (
            date_part[0..4].parse::<i64>().map_err(|_| "bad UNTIL")?,
            date_part[4..6].parse::<u32>().map_err(|_| "bad UNTIL")?,
            date_part[6..8].parse::<u32>().map_err(|_| "bad UNTIL")?,
        );
        let (hh, mm, ss) = (
            time_part[0..2].parse::<i64>().map_err(|_| "bad UNTIL")?,
            time_part[2..4].parse::<i64>().map_err(|_| "bad UNTIL")?,
            time_part[4..6].parse::<i64>().map_err(|_| "bad UNTIL")?,
        );
        if hh > 23 || mm > 59 || ss > 59 {
            return Err("bad UNTIL time".into());
        }
        let date = CivilDate::new(y, m, d).ok_or("bad UNTIL date")?;
        return date
            .to_days()
            .checked_mul(86_400)
            .and_then(|s| s.checked_add(hh * 3_600 + mm * 60 + ss))
            .ok_or_else(|| "UNTIL overflow".to_string());
    }
    Err(format!("unsupported UNTIL {text:?}"))
}

/// Parse a full-depth RRULE value (the part after `RRULE:`).
/// Accepts FREQ=SECONDLY..YEARLY, INTERVAL, COUNT, UNTIL,
/// BYMONTH, BYWEEKNO, BYYEARDAY, BYMONTHDAY, BYDAY (with
/// ordinals), BYHOUR, BYMINUTE, BYSECOND, BYSETPOS, WKST.
/// Unknown or duplicated parts are refused, never guessed.
/// COUNT and UNTIL together are refused (RFC 5545 forbids
/// the combination in one rule).
pub fn parse_rrule2(text: &str) -> Result<Rrule2, String> {
    if text.is_empty() || text.len() > MAX_RRULE2_CHARS || !text.is_ascii() {
        return Err("RRULE empty, oversized, or non-ASCII".into());
    }
    let mut freq: Option<Rrule2Freq> = None;
    let mut seen: Vec<&str> = Vec::new();
    // Two passes would complicate ordering; collect parts
    // first so FREQ need not come first.
    let mut parts: Vec<(&str, &str)> = Vec::new();
    for part in text.split(';') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("bad RRULE part {part:?}"))?;
        if key.is_empty() || value.is_empty() || seen.contains(&key) {
            return Err(format!("bad or duplicated RRULE part {part:?}"));
        }
        seen.push(key);
        parts.push((key, value));
    }
    for (key, value) in &parts {
        if *key == "FREQ" {
            freq = Some(match *value {
                "SECONDLY" => Rrule2Freq::Secondly,
                "MINUTELY" => Rrule2Freq::Minutely,
                "HOURLY" => Rrule2Freq::Hourly,
                "DAILY" => Rrule2Freq::Daily,
                "WEEKLY" => Rrule2Freq::Weekly,
                "MONTHLY" => Rrule2Freq::Monthly,
                "YEARLY" => Rrule2Freq::Yearly,
                other => return Err(format!("unsupported FREQ {other:?}")),
            });
        }
    }
    let mut r = Rrule2::blank(freq.ok_or("RRULE without FREQ")?);
    for (key, value) in &parts {
        match *key {
            "FREQ" => {}
            "INTERVAL" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("bad INTERVAL".into());
                }
                let v: u32 = value.parse().map_err(|_| "bad INTERVAL")?;
                if v == 0 || v > 10_000 {
                    return Err("INTERVAL out of range".into());
                }
                r.interval = v;
            }
            "COUNT" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("bad COUNT".into());
                }
                let v: u32 = value.parse().map_err(|_| "bad COUNT")?;
                if v == 0 || v > 1_000_000 {
                    return Err("COUNT out of range".into());
                }
                r.count = Some(v);
            }
            "UNTIL" => r.until_unix = Some(parse_until2(value)?),
            "BYMONTH" => {
                r.by_month = parse_int_list(value, 1, 12, |v| u32::try_from(v).ok())?;
            }
            "BYWEEKNO" => {
                r.by_week_no = parse_int_list(value, -53, 53, |v| i8::try_from(v).ok())?;
            }
            "BYYEARDAY" => {
                r.by_year_day = parse_int_list(value, -366, 366, |v| i16::try_from(v).ok())?;
            }
            "BYMONTHDAY" => {
                r.by_month_day = parse_int_list(value, -31, 31, |v| i8::try_from(v).ok())?;
            }
            "BYHOUR" => {
                r.by_hour = parse_int_list(value, 0, 23, |v| u32::try_from(v).ok())?;
            }
            "BYMINUTE" => {
                r.by_minute = parse_int_list(value, 0, 59, |v| u32::try_from(v).ok())?;
            }
            "BYSECOND" => {
                r.by_second = parse_int_list(value, 0, 59, |v| u32::try_from(v).ok())?;
            }
            "BYSETPOS" => {
                r.by_set_pos = parse_int_list(value, -366, 366, |v| i16::try_from(v).ok())?;
            }
            "BYDAY" => {
                for item in value.split(',') {
                    if item.len() < 2 || item.len() > 5 {
                        return Err(format!("bad BYDAY {item:?}"));
                    }
                    let (num, code) = item.split_at(item.len() - 2);
                    let weekday =
                        weekday_code2(code).ok_or_else(|| format!("bad BYDAY {item:?}"))?;
                    let ordinal = if num.is_empty() {
                        None
                    } else {
                        if num.starts_with('+') {
                            return Err(format!("bad BYDAY {item:?}"));
                        }
                        let o: i8 = num.parse().map_err(|_| format!("bad BYDAY {item:?}"))?;
                        if o == 0 || !(-53..=53).contains(&o) {
                            return Err(format!("bad BYDAY ordinal {item:?}"));
                        }
                        Some(o)
                    };
                    let entry = ByDay { weekday, ordinal };
                    if r.by_day.contains(&entry) {
                        return Err(format!("duplicate BYDAY {item:?}"));
                    }
                    r.by_day.push(entry);
                    if r.by_day.len() > MAX_BY_LIST {
                        return Err("BYDAY too long".into());
                    }
                }
            }
            "WKST" => {
                r.week_start = weekday_code2(value).ok_or_else(|| format!("bad WKST {value:?}"))?;
            }
            other => return Err(format!("unsupported RRULE part {other:?}")),
        }
    }
    if r.count.is_some() && r.until_unix.is_some() {
        return Err("COUNT and UNTIL must not both appear".into());
    }
    let rule = r;
    if !rule.is_valid() {
        return Err("RRULE fails structural validation".into());
    }
    Ok(rule)
}

/// Canonical text form of a rule (round-trips through
/// [`parse_rrule2`] for parser-produced rules; UNTIL is
/// rendered in UTC date-time form). A hand-built hostile
/// rule is sanitised so the output still parses back:
/// out-of-range and duplicate list entries are dropped,
/// lists are capped, INTERVAL is clamped, COUNT wins over
/// UNTIL when both are set (the combination is invalid),
/// an UNTIL outside the four-digit year range is dropped
/// rather than rendered unparseably, and a weekday above 6
/// is dropped instead of wrapping modulo 7 to a different
/// day. Mirrors Leap-6 `format_rrule` (proof rounds 1-2).
pub fn format_rrule2(rule: &Rrule2) -> String {
    fn clean<T: Copy + PartialEq>(vals: &[T], keep: impl Fn(&T) -> bool) -> Vec<T> {
        let mut out: Vec<T> = Vec::new();
        // Bounded scan: a hostile list of invalid/duplicate
        // entries must not make the sanitiser walk (and
        // linearly probe `out` for) an unbounded slice.
        for v in vals
            .iter()
            .take(MAX_BY_LIST * 4)
            .copied()
            .filter(|v| keep(v))
        {
            if !out.contains(&v) {
                out.push(v);
            }
            if out.len() >= MAX_BY_LIST {
                break;
            }
        }
        out
    }
    fn join<T: std::fmt::Display>(vals: &[T]) -> String {
        vals.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
    let by_month = clean(&rule.by_month, |m| (1..=12).contains(m));
    let by_week_no = if rule.freq == Rrule2Freq::Yearly {
        clean(&rule.by_week_no, |w| {
            (-53..=-1).contains(w) || (1..=53).contains(w)
        })
    } else {
        Vec::new()
    };
    let by_year_day = clean(&rule.by_year_day, |d| {
        (-366..=-1).contains(d) || (1..=366).contains(d)
    });
    let by_month_day = clean(&rule.by_month_day, |d| {
        (-31..=-1).contains(d) || (1..=31).contains(d)
    });
    let ordinal_ok =
        matches!(rule.freq, Rrule2Freq::Monthly | Rrule2Freq::Yearly) && by_week_no.is_empty();
    let by_day = clean(&rule.by_day, |bd| {
        bd.weekday <= 6
            && bd
                .ordinal
                .is_none_or(|o| ordinal_ok && ((-53..=-1).contains(&o) || (1..=53).contains(&o)))
    });
    let by_hour = clean(&rule.by_hour, |h| *h <= 23);
    let by_minute = clean(&rule.by_minute, |m| *m <= 59);
    let by_second = clean(&rule.by_second, |s| *s <= 59);
    let mut by_set_pos = if rule.freq.is_sub_daily() {
        Vec::new()
    } else {
        clean(&rule.by_set_pos, |p| {
            (-366..=-1).contains(p) || (1..=366).contains(p)
        })
    };
    if by_month.is_empty()
        && by_week_no.is_empty()
        && by_year_day.is_empty()
        && by_month_day.is_empty()
        && by_day.is_empty()
        && by_hour.is_empty()
        && by_minute.is_empty()
        && by_second.is_empty()
    {
        by_set_pos.clear();
    }
    let mut out = format!("FREQ={}", rule.freq.name());
    let interval = rule.interval.clamp(1, 10_000);
    if interval != 1 {
        out += &format!(";INTERVAL={interval}");
    }
    if let Some(c) = rule.count.filter(|c| (1..=1_000_000).contains(c)) {
        out += &format!(";COUNT={c}");
    } else if let Some(until) = rule.until_unix {
        if let Some(c) = checked_civil_from_unix(until, 0) {
            if (0..=9999).contains(&c.year) {
                out += &format!(
                    ";UNTIL={:04}{:02}{:02}T{:02}{:02}{:02}Z",
                    c.year, c.month, c.day, c.hour, c.minute, c.second
                );
            }
        }
    }
    if !by_month.is_empty() {
        out += &format!(";BYMONTH={}", join(&by_month));
    }
    if !by_week_no.is_empty() {
        out += &format!(";BYWEEKNO={}", join(&by_week_no));
    }
    if !by_year_day.is_empty() {
        out += &format!(";BYYEARDAY={}", join(&by_year_day));
    }
    if !by_month_day.is_empty() {
        out += &format!(";BYMONTHDAY={}", join(&by_month_day));
    }
    if !by_day.is_empty() {
        let days: Vec<String> = by_day
            .iter()
            .map(|bd| match bd.ordinal {
                Some(o) => format!("{o}{}", weekday_name2(bd.weekday)),
                None => weekday_name2(bd.weekday).to_string(),
            })
            .collect();
        out += &format!(";BYDAY={}", days.join(","));
    }
    if !by_hour.is_empty() {
        out += &format!(";BYHOUR={}", join(&by_hour));
    }
    if !by_minute.is_empty() {
        out += &format!(";BYMINUTE={}", join(&by_minute));
    }
    if !by_second.is_empty() {
        out += &format!(";BYSECOND={}", join(&by_second));
    }
    if !by_set_pos.is_empty() {
        out += &format!(";BYSETPOS={}", join(&by_set_pos));
    }
    if rule.week_start <= 6 && rule.week_start != 1 {
        out += &format!(";WKST={}", weekday_name2(rule.week_start));
    }
    out
}

fn day_of_year_of(date: CivilDate) -> i64 {
    let jan1 = CivilDate::new(date.year, 1, 1).map_or(0, |d| d.to_days());
    date.to_days() - jan1 + 1
}

fn year_day_matches(date: CivilDate, list: &[i16]) -> bool {
    if list.is_empty() {
        return true;
    }
    let doy = day_of_year_of(date);
    let total: i64 = if is_leap_year(date.year) { 366 } else { 365 };
    list.iter().any(|&v| {
        let v = v as i64;
        if v > 0 {
            v == doy
        } else {
            total + v + 1 == doy
        }
    })
}

fn month_day_matches2(date: CivilDate, list: &[i8]) -> bool {
    if list.is_empty() {
        return true;
    }
    let dim = days_in_month(date.year, date.month) as i64;
    list.iter().any(|&v| {
        let v = v as i64;
        if v > 0 {
            v == date.day as i64
        } else {
            dim + v + 1 == date.day as i64
        }
    })
}

fn week_no_matches(date: CivilDate, list: &[i8]) -> bool {
    if list.is_empty() {
        return true;
    }
    let Some((iso_year, week, _)) = iso_week_date(date.year, date.month, date.day) else {
        return false;
    };
    // No iso_year == date.year requirement: ISO week 1 of
    // a year can start in late December of the previous
    // calendar year (2026-W01 Monday is 2025-12-29), and a
    // YEARLY BYWEEKNO=1 rule must claim it (proof 13).
    let total = weeks_in_iso_year(iso_year) as i64;
    list.iter().any(|&v| {
        let v = v as i64;
        if v > 0 {
            v == week as i64
        } else {
            total + v + 1 == week as i64
        }
    })
}

/// Dates in one month selected by BYMONTHDAY / BYDAY (or the
/// DTSTART day when neither is given), before BYYEARDAY /
/// BYWEEKNO filtering.
fn month_dates(rule: &Rrule2, year: i64, month: u32, default_day: u32) -> Vec<CivilDate> {
    let dim = days_in_month(year, month);
    let mut days: Vec<u32> = Vec::new();
    if rule.by_month_day.is_empty() && rule.by_day.is_empty() {
        if default_day <= dim {
            days.push(default_day);
        }
    }
    for &v in &rule.by_month_day {
        let d = if v > 0 {
            v as u32
        } else {
            (dim as i64 + v as i64 + 1) as u32
        };
        if (1..=dim).contains(&d) {
            days.push(d);
        }
    }
    for bd in &rule.by_day {
        let matches: Vec<u32> = (1..=dim)
            .filter(|&d| {
                CivilDate::new(year, month, d).is_some_and(|date| date.weekday() == bd.weekday)
            })
            .collect();
        match bd.ordinal {
            None => days.extend(matches),
            Some(o) if o > 0 => {
                if let Some(&d) = matches.get((o - 1) as usize) {
                    days.push(d);
                }
            }
            Some(o) => {
                let idx = matches.len() as i64 + o as i64;
                if idx >= 0 {
                    if let Some(&d) = matches.get(idx as usize) {
                        days.push(d);
                    }
                }
            }
        }
    }
    days.sort_unstable();
    days.dedup();
    // BYDAY limits BYMONTHDAY when both are present (RFC
    // 5545 Friday-the-13th), as in leap6; the union above
    // is only the candidate pool (proof round 13). The
    // YEARLY path already intersected via its retain
    // filter; MONTHLY did not.
    let both = !rule.by_month_day.is_empty() && !rule.by_day.is_empty();
    days.into_iter()
        .filter_map(|d| CivilDate::new(year, month, d))
        .filter(|date| {
            !both
                || (month_day_matches2(*date, &rule.by_month_day)
                    && rule.by_day.iter().any(|bd| {
                        if date.weekday() != bd.weekday {
                            return false;
                        }
                        match bd.ordinal {
                            None => true,
                            Some(o) if o > 0 => (date.day - 1) / 7 + 1 == o as u32,
                            Some(o) => (dim - date.day) / 7 + 1 == (-(o as i32)) as u32,
                        }
                    }))
        })
        .collect()
}

/// Candidate dates for one YEARLY period.
fn year_dates(rule: &Rrule2, year: i64, start: CivilDate) -> Vec<CivilDate> {
    let mut dates: Vec<CivilDate> = Vec::new();
    if !rule.by_week_no.is_empty() {
        // Mondays of the named ISO weeks, expanded to the
        // BYDAY weekdays (or the whole week).
        let total = weeks_in_iso_year(year) as i64;
        let Some(jan4) = CivilDate::new(year, 1, 4) else {
            return dates;
        };
        // Monday of ISO week 1 (Jan 4 is always in week 1).
        let jan4_wd = (jan4.weekday() + 6) % 7; // Mon=0
        let week1_monday = jan4.to_days() - jan4_wd as i64;
        for &v in &rule.by_week_no {
            let week = if v > 0 {
                v as i64
            } else {
                total + v as i64 + 1
            };
            if !(1..=total).contains(&week) {
                continue;
            }
            let monday = week1_monday + (week - 1) * 7;
            for offset in 0..7i64 {
                let Some(date) = CivilDate::from_days(monday + offset) else {
                    continue;
                };
                if !rule.by_day.is_empty()
                    && !rule
                        .by_day
                        .iter()
                        .any(|bd| bd.ordinal.is_none() && bd.weekday == date.weekday())
                {
                    continue;
                }
                dates.push(date);
            }
        }
    } else if !rule.by_year_day.is_empty()
        && rule.by_month.is_empty()
        && rule.by_month_day.is_empty()
        && rule.by_day.is_empty()
    {
        let total: i64 = if is_leap_year(year) { 366 } else { 365 };
        let Some(jan1) = CivilDate::new(year, 1, 1) else {
            return dates;
        };
        for &v in &rule.by_year_day {
            let doy = if v > 0 {
                v as i64
            } else {
                total + v as i64 + 1
            };
            if (1..=total).contains(&doy) {
                if let Some(date) = jan1.add_days(doy - 1) {
                    dates.push(date);
                }
            }
        }
    } else {
        let months: Vec<u32> = if !rule.by_month.is_empty() {
            rule.by_month.clone()
        } else if rule.by_month_day.is_empty() && rule.by_day.is_empty() {
            vec![start.month]
        } else {
            (1..=12).collect()
        };
        for month in months {
            // Ordinal BYDAY in YEARLY without BYMONTH counts
            // within the year (e.g. 20MO = 20th Monday); with
            // BYMONTH it counts within the month. Handle the
            // year-scoped form separately below.
            if rule.by_month.is_empty()
                && rule.by_day.iter().any(|bd| bd.ordinal.is_some())
                && rule.by_month_day.is_empty()
            {
                continue;
            }
            dates.extend(month_dates(rule, year, month, start.day));
        }
        if rule.by_month.is_empty()
            && rule.by_month_day.is_empty()
            && rule.by_day.iter().any(|bd| bd.ordinal.is_some())
        {
            let Some(jan1) = CivilDate::new(year, 1, 1) else {
                return dates;
            };
            let total: i64 = if is_leap_year(year) { 366 } else { 365 };
            for bd in &rule.by_day {
                let mut matches: Vec<CivilDate> = Vec::new();
                for offset in 0..total {
                    if let Some(date) = jan1.add_days(offset) {
                        if date.weekday() == bd.weekday {
                            matches.push(date);
                        }
                    }
                }
                match bd.ordinal {
                    None => dates.extend(matches),
                    Some(o) if o > 0 => {
                        if let Some(&d) = matches.get((o - 1) as usize) {
                            dates.push(d);
                        }
                    }
                    Some(o) => {
                        let idx = matches.len() as i64 + o as i64;
                        if idx >= 0 {
                            if let Some(&d) = matches.get(idx as usize) {
                                dates.push(d);
                            }
                        }
                    }
                }
            }
        }
    }
    dates.retain(|&d| {
        (rule.by_month.is_empty() || rule.by_month.contains(&d.month))
            && month_day_matches2(d, &rule.by_month_day)
            && year_day_matches(d, &rule.by_year_day)
            && week_no_matches(d, &rule.by_week_no)
    });
    dates.sort_unstable();
    dates.dedup();
    dates
}

fn apply_set_pos(mut instants: Vec<i64>, positions: &[i16]) -> Vec<i64> {
    if positions.is_empty() {
        return instants;
    }
    instants.sort_unstable();
    instants.dedup();
    let n = instants.len() as i64;
    let mut picked: Vec<i64> = positions
        .iter()
        .filter_map(|&p| {
            let idx = if p > 0 { p as i64 - 1 } else { n + p as i64 };
            if (0..n).contains(&idx) {
                instants.get(idx as usize).copied()
            } else {
                None
            }
        })
        .collect();
    picked.sort_unstable();
    picked.dedup();
    picked
}

fn sub_daily_matches(rule: &Rrule2, local: &Civil, date: CivilDate) -> bool {
    (rule.by_month.is_empty() || rule.by_month.contains(&local.month))
        && month_day_matches2(date, &rule.by_month_day)
        && year_day_matches(date, &rule.by_year_day)
        && (rule.by_day.is_empty()
            || rule
                .by_day
                .iter()
                .any(|bd| bd.ordinal.is_none() && bd.weekday == local.weekday))
        && (rule.by_hour.is_empty() || rule.by_hour.contains(&local.hour))
        && (rule.by_minute.is_empty() || rule.by_minute.contains(&local.minute))
        && (rule.by_second.is_empty() || rule.by_second.contains(&local.second))
}

/// Expand a full-depth rule from `dtstart_unix` at a fixed
/// offset. DTSTART is always the first occurrence (RFC 5545
/// recurrence-set semantics, matching Leap-6) and counts
/// toward COUNT. Returns at most
/// [`MAX_RRULE2_OCCURRENCES`] instants, sorted; `None` for
/// an invalid rule/offset or an unrepresentable DTSTART.
/// Expansion search is period/step capped, so a rule that
/// can never fire again terminates with what it has —
/// unless the aggregate candidate work (periods times
/// candidates per period) exceeds the work budget first,
/// in which case it refuses (`None`) rather than burning
/// unbounded time or returning a partial expansion.
pub fn expand_rrule2(rule: &Rrule2, dtstart_unix: i64, offset_min: i32) -> Option<Vec<i64>> {
    let mut work_budget = MAX_RRULE2_CANDIDATE_WORK;
    expand_rrule2_capped(
        rule,
        dtstart_unix,
        offset_min,
        MAX_RRULE2_OCCURRENCES,
        &mut work_budget,
    )
}

fn expand_rrule2_capped(
    rule: &Rrule2,
    dtstart_unix: i64,
    offset_min: i32,
    cap: usize,
    work_budget: &mut usize,
) -> Option<Vec<i64>> {
    if !rule.is_valid() || !valid_offset(offset_min) {
        return None;
    }
    let local = checked_civil_from_unix(dtstart_unix, offset_min)?;
    let start_date = CivilDate::new(local.year, local.month, local.day)?;
    let limit = rule.count.map(|c| (c as usize).min(cap)).unwrap_or(cap);
    let mut out: Vec<i64> = Vec::new();
    // DTSTART first, subject to UNTIL.
    if rule.until_unix.is_none_or(|u| dtstart_unix <= u) {
        out.push(dtstart_unix);
    } else {
        return Some(out);
    }
    if out.len() >= limit {
        return Some(out);
    }
    let interval = rule.interval.max(1) as i64;
    let push = |instant: i64, out: &mut Vec<i64>| -> bool {
        // false = stop entirely (past UNTIL / full).
        if let Some(until) = rule.until_unix {
            if instant > until {
                return false;
            }
        }
        if instant > dtstart_unix && out.last() != Some(&instant) {
            out.push(instant);
        }
        out.len() < limit
    };
    if rule.freq.is_sub_daily() {
        // Period bases step by INTERVAL units from DTSTART
        // truncated to the frequency unit; finer BY lists
        // expand within the period (HOURLY + BYMINUTE gives
        // several instants per hour), coarser ones filter.
        let unit = rule.freq.step_secs();
        let step = unit.checked_mul(interval)?;
        let local_secs = local.hour as i64 * 3_600 + local.minute as i64 * 60 + local.second as i64;
        let base_local = dtstart_unix
            .checked_add(offset_min as i64 * 60)?
            .checked_sub(local_secs.rem_euclid(unit))?;
        let minutes: Vec<i64> = match rule.freq {
            Rrule2Freq::Hourly if !rule.by_minute.is_empty() => {
                rule.by_minute.iter().map(|&m| m as i64).collect()
            }
            _ => vec![local.minute as i64],
        };
        let seconds: Vec<i64> = match rule.freq {
            Rrule2Freq::Secondly => vec![local.second as i64],
            _ if !rule.by_second.is_empty() => rule.by_second.iter().map(|&s| s as i64).collect(),
            _ => vec![local.second as i64],
        };
        // At most ~2M period steps (every second for 23
        // days, every hour for 228 years) — and at most the
        // aggregate candidate budget across all periods, so
        // HOURLY with 60x60 BYMINUTE/BYSECOND candidates
        // cannot multiply the period cap by 3600.
        let candidates_per_period = minutes.len() * seconds.len();
        for period in 0..2_000_000i64 {
            let Some(base) = period
                .checked_mul(step)
                .and_then(|d| base_local.checked_add(d))
            else {
                break;
            };
            let budget_exceeded = candidates_per_period > *work_budget;
            *work_budget = work_budget.saturating_sub(candidates_per_period);
            // base is local-as-UTC; convert candidates back.
            let mut instants: Vec<i64> = Vec::new();
            for &minute in &minutes {
                for &second in &seconds {
                    let within = match rule.freq {
                        Rrule2Freq::Hourly => minute * 60 + second,
                        Rrule2Freq::Minutely => second,
                        _ => 0,
                    };
                    if let Some(instant) = base
                        .checked_add(within)
                        .and_then(|t| t.checked_sub(offset_min as i64 * 60))
                    {
                        instants.push(instant);
                    }
                }
            }
            instants.sort_unstable();
            instants.dedup();
            let mut stop = false;
            for instant in instants {
                if instant <= dtstart_unix {
                    continue;
                }
                if rule.until_unix.is_some_and(|u| instant > u) {
                    stop = true;
                    break;
                }
                let Some(c) = checked_civil_from_unix(instant, offset_min) else {
                    stop = true;
                    break;
                };
                let Some(date) = CivilDate::new(c.year, c.month, c.day) else {
                    stop = true;
                    break;
                };
                if sub_daily_matches(rule, &c, date) && !push(instant, &mut out) {
                    stop = true;
                    break;
                }
            }
            if stop || out.len() >= limit {
                break;
            }
            if rule
                .until_unix
                .is_some_and(|u| base - offset_min as i64 * 60 > u)
            {
                break;
            }
            if budget_exceeded {
                // Search incomplete and out of work budget:
                // refuse rather than return what it has as
                // if the rule had been fully expanded.
                return None;
            }
        }
        out.sort_unstable();
        out.dedup();
        out.truncate(limit);
        return Some(out);
    }
    // Daily-and-coarser: period by period, dates x times.
    let hours: Vec<u32> = if rule.by_hour.is_empty() {
        vec![local.hour]
    } else {
        let mut h = rule.by_hour.clone();
        h.sort_unstable();
        h.dedup();
        h
    };
    let minutes: Vec<u32> = if rule.by_minute.is_empty() {
        vec![local.minute]
    } else {
        let mut m = rule.by_minute.clone();
        m.sort_unstable();
        m.dedup();
        m
    };
    let seconds: Vec<u32> = if rule.by_second.is_empty() {
        vec![local.second]
    } else {
        let mut s = rule.by_second.clone();
        s.sort_unstable();
        s.dedup();
        s
    };
    // Guard the dates x times cross product per period.
    if hours.len() * minutes.len() * seconds.len() > 86_400 {
        return None;
    }
    let to_unix = |date: CivilDate, h: u32, m: u32, s: u32| -> Option<i64> {
        date.to_days()
            .checked_mul(86_400)?
            .checked_add(h as i64 * 3_600 + m as i64 * 60 + s as i64)?
            .checked_sub(offset_min as i64 * 60)
    };
    let mut period_dates: Vec<CivilDate> = Vec::new();
    for period in 0..20_000i64 {
        period_dates.clear();
        let step = match period.checked_mul(interval) {
            Some(s) => s,
            None => break,
        };
        match rule.freq {
            Rrule2Freq::Daily => {
                let Some(date) = start_date.add_days(step) else {
                    break;
                };
                if (rule.by_month.is_empty() || rule.by_month.contains(&date.month))
                    && month_day_matches2(date, &rule.by_month_day)
                    && year_day_matches(date, &rule.by_year_day)
                    && (rule.by_day.is_empty()
                        || rule
                            .by_day
                            .iter()
                            .any(|bd| bd.ordinal.is_none() && bd.weekday == date.weekday()))
                {
                    period_dates.push(date);
                }
            }
            Rrule2Freq::Weekly => {
                // Week (starting week_start) containing DTSTART.
                let back = (start_date.weekday() + 7 - rule.week_start) % 7;
                let Some(week_start_date) = start_date
                    .add_days(-(back as i64))
                    .and_then(|d| d.add_days(step.checked_mul(7)?))
                else {
                    break;
                };
                let weekdays: Vec<u32> = if rule.by_day.is_empty() {
                    vec![start_date.weekday()]
                } else {
                    rule.by_day
                        .iter()
                        .filter(|bd| bd.ordinal.is_none())
                        .map(|bd| bd.weekday)
                        .collect()
                };
                for wd in weekdays {
                    let delta = (wd + 7 - rule.week_start) % 7;
                    if let Some(date) = week_start_date.add_days(delta as i64) {
                        if (rule.by_month.is_empty() || rule.by_month.contains(&date.month))
                            && month_day_matches2(date, &rule.by_month_day)
                            && year_day_matches(date, &rule.by_year_day)
                        {
                            period_dates.push(date);
                        }
                    }
                }
            }
            Rrule2Freq::Monthly => {
                let total_months =
                    (start_date.year as i128) * 12 + (start_date.month as i128 - 1) + step as i128;
                let year = total_months.div_euclid(12);
                let month = (total_months.rem_euclid(12) + 1) as u32;
                let Ok(year) = i64::try_from(year) else { break };
                if !(-9999..=9999).contains(&year) {
                    break;
                }
                if rule.by_month.is_empty() || rule.by_month.contains(&month) {
                    period_dates = month_dates(rule, year, month, start_date.day);
                    period_dates.retain(|&d| year_day_matches(d, &rule.by_year_day));
                }
            }
            Rrule2Freq::Yearly => {
                let Some(year) = start_date.year.checked_add(step) else {
                    break;
                };
                if !(-9999..=9999).contains(&year) {
                    break;
                }
                period_dates = year_dates(rule, year, start_date);
            }
            _ => break,
        }
        // Chronological within the period regardless of
        // BYDAY/BYMONTHDAY listing order, so COUNT/UNTIL
        // consume occurrences in time order.
        period_dates.sort_unstable();
        period_dates.dedup();
        // BYSETPOS selects from the whole period set; if
        // that set exceeds the materialisation cap, picking
        // from a truncated prefix would fabricate the
        // selection (BYSETPOS=-1 landing months early).
        if !rule.by_set_pos.is_empty()
            && period_dates.len() * hours.len() * minutes.len() * seconds.len() > 200_000
        {
            return None;
        }
        // Dates x times for this period, then BYSETPOS.
        let mut instants: Vec<i64> = Vec::new();
        for &date in &period_dates {
            for &h in &hours {
                for &m in &minutes {
                    for &s in &seconds {
                        if let Some(instant) = to_unix(date, h, m, s) {
                            instants.push(instant);
                        }
                    }
                }
            }
            if instants.len() > 200_000 {
                break;
            }
        }
        // Aggregate work budget, as in the sub-daily path:
        // materialised candidates accumulate across periods,
        // so a per-period cap alone cannot be multiplied by
        // the 20k period cap.
        let period_work = instants.len().saturating_add(period_dates.len());
        let budget_exceeded = period_work > *work_budget;
        *work_budget = work_budget.saturating_sub(period_work);
        instants = apply_set_pos(instants, &rule.by_set_pos);
        let mut stop = false;
        for instant in instants {
            if instant <= dtstart_unix {
                continue;
            }
            if !push(instant, &mut out) {
                stop = true;
                break;
            }
        }
        if stop || out.len() >= limit {
            break;
        }
        // Termination for UNTIL rules whose periods have
        // moved entirely past UNTIL.
        if let Some(until) = rule.until_unix {
            if let Some(&first) = period_dates.first() {
                if let Some(period_start) = to_unix(first, 0, 0, 0) {
                    if period_start > until && period > 0 {
                        break;
                    }
                }
            }
        }
        if budget_exceeded {
            return None;
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(limit);
    Some(out)
}

/// First occurrence strictly after `after_unix`, searching
/// from DTSTART. Bounded by the same expansion caps; a rule
/// whose next occurrence lies beyond the cap returns `None`
/// rather than searching forever.
pub fn next_rrule2_occurrence(
    rule: &Rrule2,
    dtstart_unix: i64,
    offset_min: i32,
    after_unix: i64,
) -> Option<i64> {
    expand_rrule2(rule, dtstart_unix, offset_min)?
        .into_iter()
        .find(|&t| t > after_unix)
}

/// Occurrences in `[from_unix, to_unix)`.
pub fn rrule2_occurrences_between(
    rule: &Rrule2,
    dtstart_unix: i64,
    offset_min: i32,
    from_unix: i64,
    to_unix: i64,
) -> Option<Vec<i64>> {
    if to_unix <= from_unix {
        return Some(Vec::new());
    }
    Some(
        expand_rrule2(rule, dtstart_unix, offset_min)?
            .into_iter()
            .filter(|&t| t >= from_unix && t < to_unix)
            .collect(),
    )
}

// ---------- recurrence sets (RRULE + RDATE - EXDATE - EXRULE) ----------

/// An RFC 5545 recurrence set: the union of RRULE expansions
/// and RDATE instants, minus EXDATE instants and EXRULE
/// expansions. Each rule carries its own DTSTART.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecurrenceSet {
    pub rules: Vec<(Rrule2, i64)>,
    pub rdates: Vec<i64>,
    pub exdates: Vec<i64>,
    pub exrules: Vec<(Rrule2, i64)>,
}

impl RecurrenceSet {
    fn is_valid(&self) -> bool {
        self.rules.len() <= MAX_SET_COMPONENTS
            && self.exrules.len() <= MAX_SET_COMPONENTS
            && self.rdates.len() <= MAX_RRULE2_OCCURRENCES
            && self.exdates.len() <= MAX_RRULE2_OCCURRENCES
            && self.rules.iter().all(|(r, _)| r.is_valid())
            && self.exrules.iter().all(|(r, _)| r.is_valid())
            // Rdates/exdates are emitted verbatim: an
            // unrepresentable instant (i64::MAX) expanded
            // as a real occurrence (proof 22). Bounds are
            // the civil range, years 0000..=9999.
            && self
                .rdates
                .iter()
                .chain(self.exdates.iter())
                .all(|t| (-62_167_219_200..=253_402_300_799).contains(t))
    }
}

/// Expand a recurrence set at a fixed offset: sorted,
/// deduplicated, exclusions removed, capped at `limit`
/// (itself capped at [`MAX_RRULE2_OCCURRENCES`]). One
/// aggregate candidate-work budget covers every rule,
/// exrule, and re-expansion below, so the component caps
/// cannot multiply the per-rule budget.
pub fn expand_recurrence_set(
    set: &RecurrenceSet,
    offset_min: i32,
    limit: usize,
) -> Option<Vec<i64>> {
    if !set.is_valid() || !valid_offset(offset_min) {
        return None;
    }
    let limit = limit.min(MAX_RRULE2_OCCURRENCES);
    if limit == 0 {
        return Some(Vec::new());
    }
    let mut work_budget = MAX_RRULE2_CANDIDATE_WORK;
    // Exclusions must not consume the limit: expand rules
    // deeper than `limit` when excluded instants eat into
    // the prefix, doubling the cap until the requested
    // prefix is established or the search bound is hit
    // (then refuse rather than return a short prefix
    // dressed as complete).
    let mut cap = limit.saturating_add(set.exdates.len()).max(limit).max(1);
    loop {
        let mut included: Vec<i64> = Vec::new();
        let mut included_saturated = false;
        for (rule, dtstart) in &set.rules {
            let expanded = expand_rrule2_capped(rule, *dtstart, offset_min, cap, &mut work_budget)?;
            if expanded.len() >= cap && rule.count.is_none_or(|c| c as usize > cap) {
                included_saturated = true;
            }
            included.extend(expanded);
        }
        included.extend(set.rdates.iter().copied());
        let mut excluded: Vec<i64> = set.exdates.clone();
        let mut exrule_last: Option<i64> = None;
        let mut exrule_saturated = false;
        for (rule, dtstart) in &set.exrules {
            let expanded = expand_rrule2_capped(rule, *dtstart, offset_min, cap, &mut work_budget)?;
            if expanded.len() >= cap && rule.count.is_none_or(|c| c as usize > cap) {
                exrule_saturated = true;
                if let Some(&last) = expanded.last() {
                    exrule_last = Some(exrule_last.map_or(last, |l: i64| l.min(last)));
                }
            }
            excluded.extend(expanded);
        }
        excluded.sort_unstable();
        excluded.dedup();
        included.sort_unstable();
        included.dedup();
        included.retain(|t| excluded.binary_search(t).is_err());
        if included.len() >= limit {
            // Safe only if no unexpanded exclusion could
            // still remove a retained prefix instant: the
            // next exrule instant is after its last expanded
            // one.
            let prefix_last = included[limit - 1];
            if !exrule_saturated || exrule_last.is_some_and(|last| last >= prefix_last) {
                included.truncate(limit);
                return Some(included);
            }
        } else if !included_saturated {
            return Some(included);
        }
        if cap >= 16_384 {
            return None;
        }
        cap = (cap * 2).min(16_384);
    }
}

/// Next set occurrence strictly after `after_unix`.
pub fn next_in_recurrence_set(
    set: &RecurrenceSet,
    offset_min: i32,
    after_unix: i64,
) -> Option<i64> {
    expand_recurrence_set(set, offset_min, MAX_RRULE2_OCCURRENCES)?
        .into_iter()
        .find(|&t| t > after_unix)
}

/// Instants common to two recurrence sets (double-booked
/// starts), within the expansion caps.
pub fn recurrence_set_overlap(
    a: &RecurrenceSet,
    b: &RecurrenceSet,
    offset_min: i32,
) -> Option<Vec<i64>> {
    let left = expand_recurrence_set(a, offset_min, MAX_RRULE2_OCCURRENCES)?;
    let right = expand_recurrence_set(b, offset_min, MAX_RRULE2_OCCURRENCES)?;
    Some(
        left.into_iter()
            .filter(|t| right.binary_search(t).is_ok())
            .collect(),
    )
}

/// Plain-English description of a rule, for confirmation UI
/// and screen readers. Deterministic; unknown structure is
/// described, never hidden.
pub fn describe_rrule2(rule: &Rrule2) -> String {
    if !rule.is_valid() {
        // Never describe a hostile rule as a plausible
        // schedule (weekday 99 wrapping to a real day,
        // INTERVAL=0 reading as "every day", `-d` on
        // i8::MIN overflowing).
        return "invalid recurrence rule".to_string();
    }
    let unit = match rule.freq {
        Rrule2Freq::Secondly => "second",
        Rrule2Freq::Minutely => "minute",
        Rrule2Freq::Hourly => "hour",
        Rrule2Freq::Daily => "day",
        Rrule2Freq::Weekly => "week",
        Rrule2Freq::Monthly => "month",
        Rrule2Freq::Yearly => "year",
    };
    let mut out = if rule.interval <= 1 {
        format!("every {unit}")
    } else {
        format!("every {} {unit}s", rule.interval)
    };
    let weekday_long = |wd: u32| {
        [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ][(wd % 7) as usize]
    };
    if !rule.by_day.is_empty() {
        let parts: Vec<String> = rule
            .by_day
            .iter()
            .map(|bd| match bd.ordinal {
                None => weekday_long(bd.weekday).to_string(),
                Some(1) => format!("the first {}", weekday_long(bd.weekday)),
                Some(2) => format!("the second {}", weekday_long(bd.weekday)),
                Some(3) => format!("the third {}", weekday_long(bd.weekday)),
                Some(4) => format!("the fourth {}", weekday_long(bd.weekday)),
                Some(5) => format!("the fifth {}", weekday_long(bd.weekday)),
                Some(-1) => format!("the last {}", weekday_long(bd.weekday)),
                Some(o) if o > 0 => format!("{} number {o}", weekday_long(bd.weekday)),
                Some(o) => format!("{} number {o} from the end", weekday_long(bd.weekday)),
            })
            .collect();
        out += &format!(" on {}", parts.join(", "));
    }
    if !rule.by_month_day.is_empty() {
        let parts: Vec<String> = rule
            .by_month_day
            .iter()
            .map(|&d| {
                if d > 0 {
                    format!("day {d}")
                } else if d == -1 {
                    "the last day".to_string()
                } else {
                    format!("day {} from the end", -(d as i16))
                }
            })
            .collect();
        out += &format!(" on {} of the month", parts.join(", "));
    }
    if !rule.by_month.is_empty() {
        let names = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        let parts: Vec<&str> = rule
            .by_month
            .iter()
            .filter(|&&m| (1..=12).contains(&m))
            .map(|&m| names[(m - 1) as usize])
            .collect();
        if !parts.is_empty() {
            out += &format!(" in {}", parts.join(", "));
        }
    }
    if !rule.by_week_no.is_empty() {
        out += &format!(
            " in ISO week{} {}",
            if rule.by_week_no.len() == 1 { "" } else { "s" },
            rule.by_week_no
                .iter()
                .map(|w| w.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !rule.by_year_day.is_empty() {
        out += &format!(
            " on day{} {} of the year",
            if rule.by_year_day.len() == 1 { "" } else { "s" },
            rule.by_year_day
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !rule.by_hour.is_empty() || !rule.by_minute.is_empty() || !rule.by_second.is_empty() {
        let fmt_list = |vals: &[u32]| {
            vals.iter()
                .map(|v| format!("{v:02}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut bits: Vec<String> = Vec::new();
        if !rule.by_hour.is_empty() {
            bits.push(format!("hour {}", fmt_list(&rule.by_hour)));
        }
        if !rule.by_minute.is_empty() {
            bits.push(format!("minute {}", fmt_list(&rule.by_minute)));
        }
        if !rule.by_second.is_empty() {
            bits.push(format!("second {}", fmt_list(&rule.by_second)));
        }
        out += &format!(" at {}", bits.join(", "));
    }
    if !rule.by_set_pos.is_empty() {
        out += &format!(
            ", taking position{} {} of each period",
            if rule.by_set_pos.len() == 1 { "" } else { "s" },
            rule.by_set_pos
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if let Some(count) = rule.count {
        out += &format!(", {count} time{}", if count == 1 { "" } else { "s" });
    }
    if let Some(until) = rule.until_unix {
        if let Some(c) = checked_civil_from_unix(until, 0) {
            out += &format!(
                ", until {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                c.year, c.month, c.day, c.hour, c.minute, c.second
            );
        }
    }
    out
}

// ---------- scheduling optimisation depth ----------

/// Result of [`hungarian_assignment`]: for each row, the
/// assigned column (`None` when there are more rows than
/// columns and the row is left unassigned), and the total
/// cost of the assigned pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub row_to_col: Vec<Option<usize>>,
    pub total_cost: i64,
}

/// Minimum-cost bipartite assignment (Hungarian algorithm,
/// O(n^3) potentials form). Rectangular matrices are padded
/// with zero-cost dummies; rows assigned to a dummy column
/// come back `None`. Costs must satisfy |cost| <= 10^9 and
/// dimensions are capped at [`MAX_ASSIGNMENT_DIM`]; ragged
/// or empty input is refused. Ties resolve deterministically
/// toward lower indices.
pub fn hungarian_assignment(cost: &[Vec<i64>]) -> Option<Assignment> {
    let rows = cost.len();
    if rows == 0 || rows > MAX_ASSIGNMENT_DIM {
        return None;
    }
    let cols = cost[0].len();
    if cols == 0 || cols > MAX_ASSIGNMENT_DIM {
        return None;
    }
    if cost
        .iter()
        .any(|r| r.len() != cols || r.iter().any(|&c| c.unsigned_abs() > 1_000_000_000))
    {
        return None;
    }
    let n = rows.max(cols);
    // 1-indexed square cost matrix; dummy entries cost 0 but
    // real entries are shifted by +10^9 so the potentials
    // algorithm (which wants non-negative costs) still
    // prefers real assignments only when they truly win:
    // shifting every real cell by a constant changes the
    // total by constant * min(rows, cols) for any maximal
    // matching, so the optimum is unchanged. Dummy cells
    // get the same shift to keep that argument exact.
    let shift: i64 = 1_000_000_000;
    let a = |i: usize, j: usize| -> i64 {
        // i, j are 1-indexed.
        if i <= rows && j <= cols {
            cost[i - 1][j - 1] + shift
        } else {
            shift
        }
    };
    let mut u = vec![0i64; n + 1];
    let mut v = vec![0i64; n + 1];
    let mut p = vec![0usize; n + 1]; // p[j] = row matched to column j
    let mut way = vec![0usize; n + 1];
    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![i64::MAX; n + 1];
        let mut used = vec![false; n + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = i64::MAX;
            let mut j1 = 0usize;
            for j in 1..=n {
                if used[j] {
                    continue;
                }
                let cur = a(i0, j) - u[i0] - v[j];
                if cur < minv[j] {
                    minv[j] = cur;
                    way[j] = j0;
                }
                if minv[j] < delta {
                    delta = minv[j];
                    j1 = j;
                }
            }
            for j in 0..=n {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }
    let mut row_to_col: Vec<Option<usize>> = vec![None; rows];
    let mut total: i128 = 0;
    for j in 1..=n {
        let i = p[j];
        if i >= 1 && i <= rows && j <= cols {
            row_to_col[i - 1] = Some(j - 1);
            total += cost[i - 1][j - 1] as i128;
        }
    }
    Some(Assignment {
        row_to_col,
        total_cost: i64::try_from(total).ok()?,
    })
}

/// One candidate task for the time-budget knapsack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnapsackItem {
    pub minutes: u32,
    pub value: i64,
}

/// Result of [`knapsack_time`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnapsackPlan {
    /// Chosen item indices, ascending.
    pub chosen: Vec<usize>,
    pub total_value: i64,
    pub total_minutes: u32,
}

/// Exact 0/1 knapsack over a minute budget (dynamic
/// programming): pick the highest-value subset of tasks
/// that fits. Zero-minute positive-value items are always
/// taken; non-positive-value items never are. Capacity is
/// capped at [`MAX_KNAPSACK_CAPACITY_MIN`] so the DP table
/// stays bounded; oversized input is refused.
pub fn knapsack_time(items: &[KnapsackItem], capacity_min: u32) -> Option<KnapsackPlan> {
    if items.len() > MAX_OPT_ITEMS || capacity_min > MAX_KNAPSACK_CAPACITY_MIN {
        return None;
    }
    if items
        .iter()
        .any(|it| it.value.unsigned_abs() > 1_000_000_000_000)
    {
        return None;
    }
    let cap = capacity_min as usize;
    // Full value table (bounded: items x capacity cells,
    // refused above 20M cells to bound memory).
    let cells = (items.len() as u64 + 1) * (cap as u64 + 1);
    if cells > 20_000_000 {
        return None;
    }
    let mut table: Vec<Vec<i64>> = vec![vec![0i64; cap + 1]; items.len() + 1];
    for (i, item) in items.iter().enumerate() {
        let w = item.minutes as usize;
        for c in 0..=cap {
            let skip = table[i][c];
            let best = if item.value > 0 && w <= c {
                skip.max(table[i][c - w].saturating_add(item.value))
            } else {
                skip
            };
            table[i + 1][c] = best;
        }
    }
    let mut chosen: Vec<usize> = Vec::new();
    let mut c = cap;
    for i in (0..items.len()).rev() {
        if table[i + 1][c] != table[i][c] {
            chosen.push(i);
            c -= items[i].minutes as usize;
        }
    }
    chosen.reverse();
    let total_minutes: u64 = chosen.iter().map(|&i| items[i].minutes as u64).sum();
    Some(KnapsackPlan {
        total_value: table[items.len()][cap],
        total_minutes: u32::try_from(total_minutes).ok()?,
        chosen,
    })
}

/// Which greedy rule [`bin_packing`] applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinPackStrategy {
    /// Largest first, into the first bin with room.
    FirstFitDecreasing,
    /// Largest first, into the bin leaving least room.
    BestFitDecreasing,
}

/// Result of [`bin_packing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinPacking {
    /// Item indices per bin, in placement order.
    pub bins: Vec<Vec<usize>>,
    /// Minutes used per bin.
    pub used_min: Vec<u32>,
    /// Proven lower bound on the bin count (volume bound and
    /// the count of items over half capacity, whichever is
    /// larger). `bins.len() == lower_bound` proves optimal.
    pub lower_bound: usize,
}

/// Pack tasks into fixed-length focus bins (e.g. 90-minute
/// blocks). Items larger than a bin are refused (`None`)
/// rather than silently split.
pub fn bin_packing(
    durations_min: &[u32],
    bin_capacity_min: u32,
    strategy: BinPackStrategy,
) -> Option<BinPacking> {
    if durations_min.len() > MAX_OPT_ITEMS || bin_capacity_min == 0 {
        return None;
    }
    if durations_min
        .iter()
        .any(|&d| d == 0 || d > bin_capacity_min)
    {
        return None;
    }
    let total: u64 = durations_min.iter().map(|&d| d as u64).sum();
    let volume_bound = total.div_ceil(bin_capacity_min as u64) as usize;
    let big_bound = durations_min
        .iter()
        .filter(|&&d| d as u64 * 2 > bin_capacity_min as u64)
        .count();
    let lower_bound = volume_bound.max(big_bound);
    let mut order: Vec<usize> = (0..durations_min.len()).collect();
    order.sort_by(|&a, &b| durations_min[b].cmp(&durations_min[a]).then(a.cmp(&b)));
    let mut bins: Vec<Vec<usize>> = Vec::new();
    let mut used: Vec<u32> = Vec::new();
    for idx in order {
        let d = durations_min[idx];
        let target = match strategy {
            BinPackStrategy::FirstFitDecreasing => used
                .iter()
                .position(|&u| u as u64 + d as u64 <= bin_capacity_min as u64),
            BinPackStrategy::BestFitDecreasing => used
                .iter()
                .enumerate()
                .filter(|(_, &u)| u as u64 + d as u64 <= bin_capacity_min as u64)
                .min_by_key(|(_, &u)| bin_capacity_min - u - d)
                .map(|(i, _)| i),
        };
        match target {
            Some(b) => {
                bins[b].push(idx);
                used[b] += d;
            }
            None => {
                bins.push(vec![idx]);
                used.push(d);
            }
        }
    }
    Some(BinPacking {
        bins,
        used_min: used,
        lower_bound,
    })
}

/// Result of [`interval_colouring`]: minimum parallel
/// resources (rooms / lanes) and a witnessing assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntervalColouring {
    /// Resource index per input interval.
    pub resource_of: Vec<usize>,
    pub resources: usize,
    /// Maximum simultaneous overlap (equals `resources` for
    /// interval graphs, which are perfect).
    pub max_depth: usize,
}

/// Minimum number of rooms/lanes so no two overlapping
/// `[start, end)` intervals share one (interval-graph
/// colouring by start-time greedy with a free-resource
/// pool). Empty or inverted intervals are refused.
pub fn interval_colouring(intervals: &[(i64, i64)]) -> Option<IntervalColouring> {
    if intervals.len() > MAX_COLOUR_INTERVALS {
        return None;
    }
    if intervals.iter().any(|&(s, e)| e <= s) {
        return None;
    }
    // Max depth by sweep line (ends before starts at a tie).
    let mut events: Vec<(i64, i64)> = Vec::with_capacity(intervals.len() * 2);
    for &(s, e) in intervals {
        events.push((s, 1));
        events.push((e, -1));
    }
    events.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let (mut depth, mut max_depth) = (0i64, 0i64);
    for (_, delta) in &events {
        depth += delta;
        max_depth = max_depth.max(depth);
    }
    let mut order: Vec<usize> = (0..intervals.len()).collect();
    order.sort_by(|&a, &b| {
        intervals[a]
            .0
            .cmp(&intervals[b].0)
            .then(intervals[a].1.cmp(&intervals[b].1))
            .then(a.cmp(&b))
    });
    let mut resource_of = vec![0usize; intervals.len()];
    let mut free_at: Vec<i64> = Vec::new(); // end time per resource
    for idx in order {
        let (start, end) = intervals[idx];
        // Earliest-freeing resource that is free by `start`.
        let mut best: Option<usize> = None;
        for (r, &free) in free_at.iter().enumerate() {
            if free <= start && best.is_none_or(|b| free < free_at[b]) {
                best = Some(r);
            }
        }
        match best {
            Some(r) => {
                resource_of[idx] = r;
                free_at[r] = end;
            }
            None => {
                resource_of[idx] = free_at.len();
                free_at.push(end);
            }
        }
    }
    Some(IntervalColouring {
        resources: free_at.len(),
        resource_of,
        max_depth: max_depth.max(0) as usize,
    })
}

/// One unit-length job with a deadline slot and profit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineJob {
    /// Latest slot (1-based) the job may occupy.
    pub deadline: u32,
    pub profit: i64,
}

/// Result of [`sequence_deadline_jobs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSequence {
    /// (slot, job index) pairs, slot ascending.
    pub scheduled: Vec<(u32, usize)>,
    pub total_profit: i64,
}

/// Maximum-profit subset of unit-length jobs before their
/// deadlines (classic greedy by profit with a disjoint-set
/// "latest free slot" structure). Non-positive-profit jobs
/// are never scheduled; deadline 0 jobs cannot run.
pub fn sequence_deadline_jobs(jobs: &[DeadlineJob]) -> Option<JobSequence> {
    if jobs.len() > MAX_OPT_ITEMS {
        return None;
    }
    if jobs
        .iter()
        .any(|j| j.profit.unsigned_abs() > 1_000_000_000_000)
    {
        return None;
    }
    let max_deadline = jobs.iter().map(|j| j.deadline).max().unwrap_or(0);
    let slots = (max_deadline as usize).min(jobs.len());
    // parent[s] = latest free slot <= s (0 = none).
    let mut parent: Vec<usize> = (0..=slots).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        let mut root = x;
        while parent[root] != root {
            root = parent[root];
        }
        while parent[x] != root {
            let next = parent[x];
            parent[x] = root;
            x = next;
        }
        root
    }
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|&a, &b| jobs[b].profit.cmp(&jobs[a].profit).then(a.cmp(&b)));
    let mut scheduled: Vec<(u32, usize)> = Vec::new();
    let mut total: i128 = 0;
    for idx in order {
        let job = jobs[idx];
        if job.profit <= 0 || job.deadline == 0 {
            continue;
        }
        let latest = (job.deadline as usize).min(slots);
        let slot = find(&mut parent, latest);
        if slot == 0 {
            continue;
        }
        parent[slot] = find(&mut parent, slot - 1);
        scheduled.push((slot as u32, idx));
        total += job.profit as i128;
    }
    scheduled.sort_unstable();
    Some(JobSequence {
        scheduled,
        total_profit: i64::try_from(total).ok()?,
    })
}

// ---------- astronomical calendar depth ----------

/// Planets with JPL approximate Keplerian elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Planet {
    Mercury,
    Venus,
    Earth,
    Mars,
    Jupiter,
    Saturn,
    Uranus,
    Neptune,
}

impl Planet {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mercury => "Mercury",
            Self::Venus => "Venus",
            Self::Earth => "Earth",
            Self::Mars => "Mars",
            Self::Jupiter => "Jupiter",
            Self::Saturn => "Saturn",
            Self::Uranus => "Uranus",
            Self::Neptune => "Neptune",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::Mercury,
            Self::Venus,
            Self::Earth,
            Self::Mars,
            Self::Jupiter,
            Self::Saturn,
            Self::Uranus,
            Self::Neptune,
        ]
        .into_iter()
        .find(|p| p.name().eq_ignore_ascii_case(name))
    }
    /// (a AU, e, I deg, L deg, longitude of perihelion deg,
    /// longitude of ascending node deg) at J2000, and rates
    /// per Julian century. JPL approximate-elements table 1
    /// (Earth is the Earth-Moon barycentre row).
    fn elements(self) -> ([f64; 6], [f64; 6]) {
        match self {
            Self::Mercury => (
                [
                    0.38709927,
                    0.20563593,
                    7.00497902,
                    252.25032350,
                    77.45779628,
                    48.33076593,
                ],
                [
                    0.00000037,
                    0.00001906,
                    -0.00594749,
                    149472.67411175,
                    0.16047689,
                    -0.12534081,
                ],
            ),
            Self::Venus => (
                [
                    0.72333566,
                    0.00677672,
                    3.39467605,
                    181.97909950,
                    131.60246718,
                    76.67984255,
                ],
                [
                    0.00000390,
                    -0.00004107,
                    -0.00078890,
                    58517.81538729,
                    0.00268329,
                    -0.27769418,
                ],
            ),
            Self::Earth => (
                [
                    1.00000261,
                    0.01671123,
                    -0.00001531,
                    100.46457166,
                    102.93768193,
                    0.0,
                ],
                [
                    0.00000562,
                    -0.00004392,
                    -0.01294668,
                    35999.37244981,
                    0.32327364,
                    0.0,
                ],
            ),
            Self::Mars => (
                [
                    1.52371034,
                    0.09339410,
                    1.84969142,
                    -4.55343205,
                    -23.94362959,
                    49.55953891,
                ],
                [
                    0.00001847,
                    0.00007882,
                    -0.00813131,
                    19140.30268499,
                    0.44441088,
                    -0.29257343,
                ],
            ),
            Self::Jupiter => (
                [
                    5.20288700,
                    0.04838624,
                    1.30439695,
                    34.39644051,
                    14.72847983,
                    100.47390909,
                ],
                [
                    -0.00011607,
                    -0.00013253,
                    -0.00183714,
                    3034.74612775,
                    0.21252668,
                    0.20469106,
                ],
            ),
            Self::Saturn => (
                [
                    9.53667594,
                    0.05386179,
                    2.48599187,
                    49.95424423,
                    92.59887831,
                    113.66242448,
                ],
                [
                    -0.00125060,
                    -0.00050991,
                    0.00193609,
                    1222.49362201,
                    -0.41897216,
                    -0.28867794,
                ],
            ),
            Self::Uranus => (
                [
                    19.18916464,
                    0.04725744,
                    0.77263783,
                    313.23810451,
                    170.95427630,
                    74.01692503,
                ],
                [
                    -0.00196176,
                    -0.00004397,
                    -0.00242939,
                    428.48202785,
                    0.40805281,
                    0.04240589,
                ],
            ),
            Self::Neptune => (
                [
                    30.06992276,
                    0.00859048,
                    1.77004347,
                    -55.12002969,
                    44.96476227,
                    131.78422574,
                ],
                [
                    0.00026291,
                    0.00005105,
                    0.00035372,
                    218.45945325,
                    -0.32241464,
                    -0.00508664,
                ],
            ),
        }
    }
    /// Sidereal orbital period in Earth years (Kepler's
    /// third law on the J2000 semi-major axis).
    pub fn orbital_period_years(self) -> f64 {
        let a = self.elements().0[0];
        a * a.sqrt()
    }
}

/// Heliocentric ecliptic rectangular coordinates (AU, J2000
/// ecliptic) plus derived longitudes for one planet.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlanetPosition {
    pub planet: Planet,
    /// Heliocentric ecliptic longitude, degrees 0..360.
    pub heliocentric_lon_deg: f64,
    /// Heliocentric ecliptic latitude, degrees.
    pub heliocentric_lat_deg: f64,
    /// Heliocentric distance, AU.
    pub distance_au: f64,
    /// Geocentric ecliptic longitude, degrees 0..360
    /// (for Earth itself this is the Sun's apparent
    /// longitude as seen from Earth, i.e. +180 degrees).
    pub geocentric_lon_deg: f64,
    /// Geocentric distance, AU (0 for Earth).
    pub geocentric_distance_au: f64,
    /// Solar elongation as seen from Earth, degrees 0..180.
    pub elongation_deg: f64,
    /// True when the geocentric longitude is decreasing
    /// (apparent retrograde motion), by one-day difference.
    pub retrograde: bool,
    /// Tropical zodiac sign of the geocentric longitude.
    pub zodiac: &'static str,
}

fn norm360(deg: f64) -> f64 {
    deg.rem_euclid(360.0)
}

/// Tropical zodiac sign for an ecliptic longitude.
pub fn zodiac_sign(lon_deg: f64) -> Option<&'static str> {
    if !finite(lon_deg) {
        return None;
    }
    const SIGNS: [&str; 12] = [
        "Aries",
        "Taurus",
        "Gemini",
        "Cancer",
        "Leo",
        "Virgo",
        "Libra",
        "Scorpio",
        "Sagittarius",
        "Capricorn",
        "Aquarius",
        "Pisces",
    ];
    Some(SIGNS[(norm360(lon_deg) / 30.0) as usize % 12])
}

fn kepler_eccentric_anomaly(mean_anomaly_rad: f64, e: f64) -> f64 {
    // Newton iteration; e < 0.21 for every planet here, so
    // this converges in a few steps. Capped regardless.
    let mut ea = mean_anomaly_rad + e * mean_anomaly_rad.sin();
    for _ in 0..32 {
        let delta = (mean_anomaly_rad - (ea - e * ea.sin())) / (1.0 - e * ea.cos());
        ea += delta;
        if delta.abs() < 1e-12 {
            break;
        }
    }
    ea
}

/// Heliocentric ecliptic XYZ (AU) from Keplerian elements.
fn heliocentric_xyz(planet: Planet, unix_secs: i64) -> Option<(f64, f64, f64)> {
    // Julian centuries past J2000 (2000-01-01 12:00 TT;
    // TT-UTC ~1 minute is far below this model's accuracy).
    const J2000_UNIX: i64 = 946_728_000;
    let days = (unix_secs as f64 - J2000_UNIX as f64) / 86_400.0;
    if !finite(days) || days.abs() > 3_652_500.0 {
        return None; // beyond +-10,000 years the elements are meaningless
    }
    let t = days / 36_525.0;
    let (base, rates) = planet.elements();
    let mut el = [0.0f64; 6];
    for i in 0..6 {
        el[i] = base[i] + rates[i] * t;
    }
    let (a, e) = (el[0], el[1]);
    if !(a > 0.0) || !(0.0..1.0).contains(&e) {
        return None;
    }
    let (incl, mean_lon, peri_lon, node_lon) = (el[2], el[3], el[4], el[5]);
    let arg_peri = peri_lon - node_lon;
    let mean_anomaly = norm360(mean_lon - peri_lon).to_radians();
    let ea = kepler_eccentric_anomaly(mean_anomaly, e);
    // Coordinates in the orbital plane.
    let xp = a * (ea.cos() - e);
    let yp = a * (1.0 - e * e).sqrt() * ea.sin();
    let (cw, sw) = (arg_peri.to_radians().cos(), arg_peri.to_radians().sin());
    let (co, so) = (node_lon.to_radians().cos(), node_lon.to_radians().sin());
    let (ci, si) = (incl.to_radians().cos(), incl.to_radians().sin());
    let x = (cw * co - sw * so * ci) * xp + (-sw * co - cw * so * ci) * yp;
    let y = (cw * so + sw * co * ci) * xp + (-sw * so + cw * co * ci) * yp;
    let z = (sw * si) * xp + (cw * si) * yp;
    if finite(x) && finite(y) && finite(z) {
        Some((x, y, z))
    } else {
        None
    }
}

/// Approximate planetary position at an instant. Accuracy is
/// arcminutes-class for 1800-2050 (JPL approximate elements);
/// outside roughly +-10,000 years of J2000 returns `None`.
pub fn planet_position(planet: Planet, unix_secs: i64) -> Option<PlanetPosition> {
    let (x, y, z) = heliocentric_xyz(planet, unix_secs)?;
    let (ex, ey, ez) = heliocentric_xyz(Planet::Earth, unix_secs)?;
    let distance = (x * x + y * y + z * z).sqrt();
    let helio_lon = norm360(y.atan2(x).to_degrees());
    let helio_lat = (z / distance).asin().to_degrees();
    let (gx, gy, gz) = (x - ex, y - ey, z - ez);
    let geo_distance = (gx * gx + gy * gy + gz * gz).sqrt();
    let geo_lon = if planet == Planet::Earth {
        norm360(helio_lon + 180.0)
    } else {
        norm360(gy.atan2(gx).to_degrees())
    };
    // Elongation: angle at Earth between Sun (-E) and planet.
    let elongation = if planet == Planet::Earth || geo_distance == 0.0 {
        0.0
    } else {
        let earth_dist = (ex * ex + ey * ey + ez * ez).sqrt();
        let cos_elong =
            (-(ex * gx + ey * gy + ez * gz) / (earth_dist * geo_distance)).clamp(-1.0, 1.0);
        cos_elong.acos().to_degrees()
    };
    let retrograde = if planet == Planet::Earth {
        false
    } else {
        match (
            heliocentric_xyz(planet, unix_secs.saturating_add(86_400)),
            heliocentric_xyz(Planet::Earth, unix_secs.saturating_add(86_400)),
        ) {
            (Some((x2, y2, _)), Some((ex2, ey2, _))) => {
                let lon2 = norm360((y2 - ey2).atan2(x2 - ex2).to_degrees());
                let mut delta = lon2 - geo_lon;
                if delta > 180.0 {
                    delta -= 360.0;
                } else if delta < -180.0 {
                    delta += 360.0;
                }
                delta < 0.0
            }
            _ => false,
        }
    };
    Some(PlanetPosition {
        planet,
        heliocentric_lon_deg: helio_lon,
        heliocentric_lat_deg: helio_lat,
        distance_au: distance,
        geocentric_lon_deg: geo_lon,
        geocentric_distance_au: geo_distance,
        elongation_deg: elongation,
        retrograde,
        zodiac: zodiac_sign(geo_lon)?,
    })
}

/// All eight planets' positions at an instant.
pub fn planet_positions(unix_secs: i64) -> Option<Vec<PlanetPosition>> {
    [
        Planet::Mercury,
        Planet::Venus,
        Planet::Earth,
        Planet::Mars,
        Planet::Jupiter,
        Planet::Saturn,
        Planet::Uranus,
        Planet::Neptune,
    ]
    .into_iter()
    .map(|p| planet_position(p, unix_secs))
    .collect()
}

/// Rough visibility class from elongation alone (no
/// magnitude, horizon, or twilight model).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanetVisibility {
    /// Too close to the Sun to observe.
    LostInGlare,
    /// Elongated east of the Sun: evening object.
    Evening,
    /// Elongated west of the Sun: morning object.
    Morning,
    /// Near opposition: visible most of the night.
    Opposition,
}

/// Visibility class with the Sun's longitude resolved at the
/// same instant (morning vs evening done properly).
pub fn planet_visibility_at(planet: Planet, unix_secs: i64) -> Option<PlanetVisibility> {
    let position = planet_position(planet, unix_secs)?;
    if position.elongation_deg < 12.0 {
        return Some(PlanetVisibility::LostInGlare);
    }
    if position.elongation_deg > 150.0 {
        return Some(PlanetVisibility::Opposition);
    }
    let sun_lon = planet_position(Planet::Earth, unix_secs)?.geocentric_lon_deg;
    let mut delta = position.geocentric_lon_deg - sun_lon;
    if delta > 180.0 {
        delta -= 360.0;
    } else if delta < -180.0 {
        delta += 360.0;
    }
    Some(if delta > 0.0 {
        PlanetVisibility::Evening
    } else {
        PlanetVisibility::Morning
    })
}

// Eclipse seasons / possibility from mean motion. The Moon's
// nodes regress with the draconic month; eclipses can only
// occur near a node at syzygy, which happens in seasons
// spaced by half an eclipse year (173.31 days).

/// Synodic month (new moon to new moon), days.
pub const SYNODIC_MONTH_DAYS2: f64 = 29.530_588_853;
/// Draconic month (node to same node), days.
pub const DRACONIC_MONTH_DAYS: f64 = 27.212_220_817;
/// Eclipse year (Sun returns to same node), days.
pub const ECLIPSE_YEAR_DAYS: f64 = 346.620_075;
/// Saros cycle, days (223 synodic months).
pub const SAROS_DAYS: f64 = 6_585.321_1;

/// A known new moon near a node: the total solar eclipse of
/// 2024-04-08 18:21 UTC.
const ECLIPSE_EPOCH_UNIX: i64 = 1_712_600_460;
/// Supported instant magnitude for the mean-motion eclipse
/// geometry; beyond it the helpers refuse instead of
/// extrapolating (or returning an empty success).
const MAX_ECLIPSE_UNIX: i64 = 4_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EclipseKind {
    Solar,
    Lunar,
}

/// Eclipse-possibility outlook for the syzygy nearest an
/// instant. This is mean-motion geometry: it says whether
/// an eclipse is *possible* and roughly how central, never
/// that one will be visible anywhere in particular.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EclipseOutlook {
    pub kind: EclipseKind,
    /// Instant of the nearest syzygy (new/full moon), mean.
    pub syzygy_unix: i64,
    /// Moon's angular distance from the nearest node at
    /// syzygy, degrees (0 = exactly on the node).
    pub node_distance_deg: f64,
    /// Whether the geometry permits an eclipse at all
    /// (solar: node distance under ~18.5 degrees; lunar:
    /// under ~12.2 degrees, the standard mean limits).
    pub possible: bool,
    /// Whether a central/total eclipse is geometrically
    /// possible (tighter node-distance limits).
    pub central_possible: bool,
}

fn eclipse_outlook_for_syzygy(syzygy_index: i64) -> Option<EclipseOutlook> {
    // Syzygies alternate new/full every half synodic month
    // from the epoch new moon.
    let half_month_secs = SYNODIC_MONTH_DAYS2 * 43_200.0;
    let syzygy = ECLIPSE_EPOCH_UNIX as f64 + syzygy_index as f64 * half_month_secs;
    if !finite(syzygy) || syzygy.abs() > MAX_ECLIPSE_UNIX as f64 {
        return None;
    }
    // Moon's argument of latitude at syzygy: at the epoch it
    // was ~0 (on the ascending node). It advances one turn
    // per draconic month.
    let days_since_epoch = (syzygy - ECLIPSE_EPOCH_UNIX as f64) / 86_400.0;
    let arg_lat_deg = norm360(days_since_epoch / DRACONIC_MONTH_DAYS * 360.0);
    let node_distance = arg_lat_deg
        .min((arg_lat_deg - 180.0).abs())
        .min(360.0 - arg_lat_deg);
    let kind = if syzygy_index.rem_euclid(2) == 0 {
        EclipseKind::Solar
    } else {
        EclipseKind::Lunar
    };
    let (possible_limit, central_limit) = match kind {
        EclipseKind::Solar => (18.5, 11.8),
        EclipseKind::Lunar => (12.2, 6.0),
    };
    Some(EclipseOutlook {
        kind,
        syzygy_unix: syzygy.round() as i64,
        node_distance_deg: node_distance,
        possible: node_distance <= possible_limit,
        central_possible: node_distance <= central_limit,
    })
}

/// Outlook for the syzygy nearest `unix_secs`.
pub fn eclipse_outlook(unix_secs: i64) -> Option<EclipseOutlook> {
    let half_month_secs = SYNODIC_MONTH_DAYS2 * 43_200.0;
    let index = ((unix_secs as f64 - ECLIPSE_EPOCH_UNIX as f64) / half_month_secs).round();
    if !finite(index) || index.abs() > 1.0e9 {
        return None;
    }
    eclipse_outlook_for_syzygy(index as i64)
}

/// Upcoming eclipse-possible syzygies after an instant
/// (mean-motion possibilities, capped count). `None` when
/// `after_unix` is outside the supported range or the
/// requested count cannot be established within it — an
/// empty or short list is never dressed as success.
pub fn upcoming_eclipse_possibilities(
    after_unix: i64,
    count: usize,
) -> Option<Vec<EclipseOutlook>> {
    if !(-MAX_ECLIPSE_UNIX..=MAX_ECLIPSE_UNIX).contains(&after_unix) {
        return None;
    }
    let count = count.min(64);
    let half_month_secs = SYNODIC_MONTH_DAYS2 * 43_200.0;
    let start = ((after_unix as f64 - ECLIPSE_EPOCH_UNIX as f64) / half_month_secs).ceil();
    if !finite(start) || start.abs() > 1.0e9 {
        return None;
    }
    let mut out = Vec::new();
    let mut index = start as i64;
    // At most ~40 syzygies scanned per requested result.
    for _ in 0..(count.saturating_mul(40).max(40)) {
        if out.len() >= count {
            break;
        }
        // A syzygy outside the supported range ends the
        // scan as a refusal, not as "no eclipses coming".
        let outlook = eclipse_outlook_for_syzygy(index)?;
        if outlook.possible && outlook.syzygy_unix > after_unix {
            out.push(outlook);
        }
        index = index.checked_add(1)?;
    }
    if out.len() < count {
        return None;
    }
    Some(out)
}

/// Centre of the eclipse season nearest an instant, and the
/// season's approximate half-width in days. Seasons recur
/// every half eclipse year from the epoch season.
pub fn eclipse_season(unix_secs: i64) -> Option<(i64, f64)> {
    if !(-MAX_ECLIPSE_UNIX..=MAX_ECLIPSE_UNIX).contains(&unix_secs) {
        return None;
    }
    let half_year_secs = ECLIPSE_YEAR_DAYS * 43_200.0;
    let index = ((unix_secs as f64 - ECLIPSE_EPOCH_UNIX as f64) / half_year_secs).round();
    if !finite(index) || index.abs() > 1.0e9 {
        return None;
    }
    let centre = ECLIPSE_EPOCH_UNIX as f64 + index * half_year_secs;
    if !finite(centre) || centre.abs() > MAX_ECLIPSE_UNIX as f64 + half_year_secs {
        return None;
    }
    // A season spans about 34 days (the window in which a
    // syzygy can fall within the solar node-distance limit).
    Some((centre.round() as i64, 17.0))
}

/// General precession in longitude accumulated over a span
/// of years, degrees (about 50.29 arcsec/year, i.e. a full
/// turn in ~25,772 years). Sign follows the span.
pub fn precession_deg(years: f64) -> Option<f64> {
    if !finite(years) || years.abs() > 1_000_000.0 {
        return None;
    }
    Some(years * 50.290_966 / 3_600.0)
}

// ---------- multi-zone DST planning ----------

/// One city's offset change in a merged calendar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedTransition {
    pub unix: i64,
    pub city: &'static str,
    pub offset_before_min: i32,
    pub offset_after_min: i32,
    pub dst_after: bool,
}

/// A hand-built city is only planned with when it could be
/// a real catalogue entry: a bounded name, coordinates on
/// the globe, and a standard offset that exists for its
/// DST rule (a DST city at std +14:00 would report
/// UTC+15:00 in summer). Mirrors the participant/planner
/// validation elsewhere in the crate.
fn planning_city_valid(city: &WorldCity) -> bool {
    // A catalogue name with a forged standard offset
    // (London at UTC+13) planned as fact here while the
    // dst/planner paths refused it (proof 22); names and
    // countries must be clean display text too.
    !city.name.is_empty()
        && city.name.trim() == city.name
        && !city.name.chars().any(|c| c.is_control())
        && !city.country.is_empty()
        && city.country.trim() == city.country
        && !city.country.chars().any(|c| c.is_control())
        && !crate::dst::catalogue_offset_mismatch(city)
        && city.name.len() <= 128
        && city.country.len() <= 128
        && city.aliases.len() <= 512
        && city.lat_deg.is_finite()
        && (-90.0..=90.0).contains(&city.lat_deg)
        && city.lon_deg.is_finite()
        && (-180.0..=180.0).contains(&city.lon_deg)
        && valid_std_offset(rule_for_city(city), city.offset_min)
}

/// Effective offset for planning, with coverage honesty:
/// `None` for a forged city or an instant before the
/// city's modelled era (DST-rule and late-abolition cities;
/// plain fixed-offset cities are not era-dependent in the
/// catalogue, matching `analytics_coverage_start`).
fn planning_offset(city: &WorldCity, unix_secs: i64) -> Option<(i32, bool)> {
    if !planning_city_valid(city) {
        return None;
    }
    if analytics_coverage_start(city).is_some_and(|coverage| unix_secs < coverage) {
        return None;
    }
    let (offset, dst) = effective_offset(city, unix_secs);
    // Bound the instant to the representable civil range.
    checked_civil_from_unix(unix_secs, offset)?;
    Some((offset, dst))
}

/// Every DST transition of several cities in a window,
/// merged and sorted by instant (ties by city name) — the
/// "what changes this month, worldwide" view. Window is
/// capped at about five years; cities at
/// [`MAX_PLAN_CITIES`]. A forged city, or a window starting
/// before a city's modelled era, is refused rather than
/// reported as a window with no transitions.
pub fn merged_transition_calendar(
    cities: &[&WorldCity],
    from_unix: i64,
    to_unix: i64,
) -> Option<Vec<MergedTransition>> {
    if cities.len() > MAX_PLAN_CITIES || to_unix <= from_unix {
        return None;
    }
    if to_unix.checked_sub(from_unix)? > 5 * 366 * 86_400 {
        return None;
    }
    for city in cities {
        planning_offset(city, from_unix)?;
    }
    let mut out: Vec<MergedTransition> = Vec::new();
    for city in cities {
        for (instant, dst_after) in transitions_between(city, from_unix, to_unix) {
            let (before, _) = planning_offset(city, instant.saturating_sub(1))?;
            let (after, _) = planning_offset(city, instant)?;
            out.push(MergedTransition {
                unix: instant,
                city: city.name,
                offset_before_min: before,
                offset_after_min: after,
                dst_after,
            });
            if out.len() > 4_096 {
                return None;
            }
        }
    }
    out.sort_by(|a, b| a.unix.cmp(&b.unix).then(a.city.cmp(b.city)));
    Some(out)
}

/// Groups of transitions (across cities) falling within
/// `window_secs` of each other — the weekends when several
/// zones change at once and recurring meetings drift twice.
pub fn transition_clusters(
    cities: &[&WorldCity],
    from_unix: i64,
    to_unix: i64,
    window_secs: i64,
) -> Option<Vec<Vec<MergedTransition>>> {
    if !(0..=31 * 86_400).contains(&window_secs) {
        return None;
    }
    let merged = merged_transition_calendar(cities, from_unix, to_unix)?;
    let mut clusters: Vec<Vec<MergedTransition>> = Vec::new();
    for transition in merged {
        match clusters.last_mut() {
            Some(cluster)
                if cluster
                    .last()
                    .is_some_and(|last| transition.unix - last.unix <= window_secs) =>
            {
                cluster.push(transition);
            }
            _ => clusters.push(vec![transition]),
        }
    }
    Some(clusters)
}

/// One occurrence of a recurring meeting in a drift report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftOccurrence {
    pub unix: i64,
    /// Anchor city's local time, minutes after midnight.
    pub anchor_local_min: u32,
    /// Other city's local time, minutes after midnight.
    pub other_local_min: u32,
    /// Other city's local date offset relative to the
    /// anchor's local date (-1, 0, or +1 typically).
    pub other_date_delta: i64,
    /// True when the other city's local time differs from
    /// the previous occurrence (a DST change moved it).
    pub shifted: bool,
}

/// A weekly meeting anchored at a fixed local time in one
/// city, reported in another city's local time over
/// `weeks` occurrences: exactly the "our 9am became their
/// 10pm after the clocks changed" analysis. The anchor
/// instant is resolved with the anchor's effective offset
/// each week (gap/fold weeks use the post-transition
/// offset; the report shows the resulting local times so
/// nothing is hidden). A forged city, a forged anchor date,
/// or occurrences before either city's modelled era are
/// refused: modern DST rules are never extrapolated
/// backwards into a plausible-looking report.
pub fn meeting_drift(
    anchor: &WorldCity,
    other: &WorldCity,
    first_anchor_date: CivilDate,
    anchor_minute_of_day: u32,
    weeks: usize,
) -> Option<Vec<DriftOccurrence>> {
    if anchor_minute_of_day >= 1_440
        || weeks == 0
        || weeks > 260
        || !first_anchor_date.is_valid()
        || !planning_city_valid(anchor)
        || !planning_city_valid(other)
    {
        return None;
    }
    let mut out: Vec<DriftOccurrence> = Vec::with_capacity(weeks);
    let mut previous_other_min: Option<u32> = None;
    for week in 0..weeks {
        let date = first_anchor_date.add_days((week as i64).checked_mul(7)?)?;
        // Resolve anchor local -> UTC with the offset in
        // force near that local time (iterate twice so a
        // transition week settles on a consistent offset).
        let naive = date
            .to_days()
            .checked_mul(86_400)?
            .checked_add(anchor_minute_of_day as i64 * 60)?;
        let mut unix = naive.checked_sub(anchor.offset_min as i64 * 60)?;
        for _ in 0..2 {
            let (offset, _) = planning_offset(anchor, unix)?;
            unix = naive.checked_sub(offset as i64 * 60)?;
        }
        let (anchor_offset, _) = planning_offset(anchor, unix)?;
        let anchor_local = checked_civil_from_unix(unix, anchor_offset)?;
        let (other_offset, _) = planning_offset(other, unix)?;
        let other_local = checked_civil_from_unix(unix, other_offset)?;
        let anchor_date = CivilDate::new(anchor_local.year, anchor_local.month, anchor_local.day)?;
        let other_date = CivilDate::new(other_local.year, other_local.month, other_local.day)?;
        let other_min = other_local.hour * 60 + other_local.minute;
        out.push(DriftOccurrence {
            unix,
            anchor_local_min: anchor_local.hour * 60 + anchor_local.minute,
            other_local_min: other_min,
            other_date_delta: anchor_date.days_until(other_date),
            shifted: previous_other_min.is_some_and(|p| p != other_min),
        });
        previous_other_min = Some(other_min);
    }
    Some(out)
}

/// How many distinct local dates a set of cities spans at
/// one instant, with the earliest and latest local dates —
/// the date-line spread ("it is already tomorrow in
/// Auckland while still yesterday in Honolulu").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DateSpread {
    pub earliest: CivilDate,
    pub latest: CivilDate,
    /// latest - earliest in days.
    pub spread_days: i64,
    /// Cities on the earliest date.
    pub earliest_cities: Vec<&'static str>,
    /// Cities on the latest date.
    pub latest_cities: Vec<&'static str>,
}

/// `None` for an empty/oversized set, a forged city, or an
/// instant before a city's modelled era.
pub fn date_spread(cities: &[&WorldCity], unix_secs: i64) -> Option<DateSpread> {
    if cities.is_empty() || cities.len() > MAX_PLAN_CITIES {
        return None;
    }
    let mut dated: Vec<(CivilDate, &'static str)> = Vec::with_capacity(cities.len());
    for city in cities {
        let (offset, _) = planning_offset(city, unix_secs)?;
        let local = checked_civil_from_unix(unix_secs, offset)?;
        dated.push((
            CivilDate::new(local.year, local.month, local.day)?,
            city.name,
        ));
    }
    let earliest = dated.iter().map(|(d, _)| *d).min()?;
    let latest = dated.iter().map(|(d, _)| *d).max()?;
    Some(DateSpread {
        spread_days: earliest.days_until(latest),
        earliest_cities: dated
            .iter()
            .filter(|(d, _)| *d == earliest)
            .map(|(_, n)| *n)
            .collect(),
        latest_cities: dated
            .iter()
            .filter(|(d, _)| *d == latest)
            .map(|(_, n)| *n)
            .collect(),
        earliest,
        latest,
    })
}

/// Cities grouped by effective UTC offset at an instant,
/// west to east — who shares a clock reading right now.
/// `None` for an oversized set, a forged city, or an
/// instant before a city's modelled era.
pub fn offset_clusters(
    cities: &[&WorldCity],
    unix_secs: i64,
) -> Option<Vec<(i32, Vec<&'static str>)>> {
    if cities.len() > MAX_PLAN_CITIES {
        return None;
    }
    let mut groups: Vec<(i32, Vec<&'static str>)> = Vec::new();
    for city in cities {
        let (offset, _) = planning_offset(city, unix_secs)?;
        match groups.iter_mut().find(|(o, _)| *o == offset) {
            Some((_, names)) => names.push(city.name),
            None => groups.push((offset, vec![city.name])),
        }
    }
    groups.sort_by_key(|(offset, _)| *offset);
    Some(groups)
}

/// One flight/train leg stated in local times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItineraryLeg {
    pub from_city: &'static str,
    pub to_city: &'static str,
    /// Departure as local civil time in the origin city.
    pub depart_local: Civil,
    /// Arrival as local civil time in the destination city.
    pub arrive_local: Civil,
}

/// A resolved itinerary leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLeg {
    pub from_city: &'static str,
    pub to_city: &'static str,
    pub depart_unix: i64,
    pub arrive_unix: i64,
    /// True elapsed time, seconds (negative = impossible).
    pub elapsed_secs: i64,
    /// Arrival local date minus departure local date.
    pub date_delta: i64,
}

/// Whole-itinerary feasibility report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItineraryReport {
    pub legs: Vec<ResolvedLeg>,
    /// Layover before each leg after the first, seconds
    /// (negative = the connection departs before arrival).
    pub layovers_secs: Vec<i64>,
    /// Indices of legs/connections violating the minimum
    /// connection time or with non-positive elapsed time.
    pub problems: Vec<usize>,
    /// Door-to-door seconds, first departure to last arrival.
    pub total_secs: i64,
    /// Net offset change across the trip, minutes (positive
    /// = travelled east, clocks jump forward overall).
    pub net_offset_change_min: i32,
}

fn resolve_city_local(city: &WorldCity, local: &Civil) -> Option<i64> {
    if !planning_city_valid(city) {
        return None;
    }
    // Only a wall time that occurs exactly once resolves.
    // A spring-forward gap time never occurs and a
    // fall-back fold time occurs twice; silently moving or
    // picking one would fabricate the leg's elapsed time.
    let unix = match resolve_local(
        city,
        local.year,
        local.month,
        local.day,
        local.hour,
        local.minute,
        local.second,
    )? {
        LocalResolution::Unique(unix) => unix,
        LocalResolution::Ambiguous(..) | LocalResolution::Nonexistent(_) => return None,
    };
    // Coverage honesty, as in the other planning helpers.
    planning_offset(city, unix)?;
    Some(unix)
}

/// Resolve an itinerary stated in local times (cities looked
/// up by exact catalogue name) and check connection
/// feasibility against `min_connection_secs`. The catalogue
/// is capped at [`MAX_ITINERARY_CATALOGUE`] entries, every
/// entry must be a plausible city, and duplicate names are
/// refused (a shadow entry must not win the lookup). A leg
/// stated at a nonexistent (spring-forward gap) or
/// ambiguous (fall-back fold) local time, or before a
/// city's modelled era, refuses the whole itinerary.
pub fn analyse_itinerary(
    legs: &[ItineraryLeg],
    catalogue: &[WorldCity],
    min_connection_secs: i64,
) -> Option<ItineraryReport> {
    if legs.is_empty()
        || legs.len() > MAX_ITINERARY_LEGS
        || catalogue.len() > MAX_ITINERARY_CATALOGUE
    {
        return None;
    }
    if !(0..=7 * 86_400).contains(&min_connection_secs) {
        return None;
    }
    if catalogue.iter().any(|city| !planning_city_valid(city)) {
        return None;
    }
    let mut names: Vec<&str> = catalogue.iter().map(|city| city.name).collect();
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let find = |name: &str| catalogue.iter().find(|c| c.name == name);
    let mut resolved: Vec<ResolvedLeg> = Vec::with_capacity(legs.len());
    let mut problems: Vec<usize> = Vec::new();
    for (i, leg) in legs.iter().enumerate() {
        let from = find(leg.from_city)?;
        let to = find(leg.to_city)?;
        let depart_unix = resolve_city_local(from, &leg.depart_local)?;
        let arrive_unix = resolve_city_local(to, &leg.arrive_local)?;
        let elapsed = arrive_unix.checked_sub(depart_unix)?;
        if elapsed <= 0 {
            problems.push(i);
        }
        let depart_date = CivilDate::new(
            leg.depart_local.year,
            leg.depart_local.month,
            leg.depart_local.day,
        )?;
        let arrive_date = CivilDate::new(
            leg.arrive_local.year,
            leg.arrive_local.month,
            leg.arrive_local.day,
        )?;
        resolved.push(ResolvedLeg {
            from_city: leg.from_city,
            to_city: leg.to_city,
            depart_unix,
            arrive_unix,
            elapsed_secs: elapsed,
            date_delta: depart_date.days_until(arrive_date),
        });
    }
    let mut layovers: Vec<i64> = Vec::new();
    for i in 1..resolved.len() {
        let layover = resolved[i]
            .depart_unix
            .checked_sub(resolved[i - 1].arrive_unix)?;
        layovers.push(layover);
        if layover < min_connection_secs && !problems.contains(&i) {
            problems.push(i);
        }
    }
    problems.sort_unstable();
    let first_city = find(legs[0].from_city)?;
    let last_city = find(legs[legs.len() - 1].to_city)?;
    let (first_offset, _) = planning_offset(first_city, resolved[0].depart_unix)?;
    let (last_offset, _) = planning_offset(last_city, resolved[resolved.len() - 1].arrive_unix)?;
    Some(ItineraryReport {
        total_secs: resolved[resolved.len() - 1]
            .arrive_unix
            .checked_sub(resolved[0].depart_unix)?,
        net_offset_change_min: last_offset - first_offset,
        legs: resolved,
        layovers_secs: layovers,
        problems,
    })
}

// ---------- focus / habit time-series analytics ----------

fn clean_series(series: &[f64]) -> Option<Vec<f64>> {
    if series.is_empty() || series.len() > MAX_SERIES_POINTS {
        return None;
    }
    if series.iter().any(|v| !finite(*v) || v.abs() > 1.0e12) {
        return None;
    }
    Some(series.to_vec())
}

fn mean_of(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

/// Holt linear-trend forecast.
#[derive(Clone, Debug, PartialEq)]
pub struct HoltForecast {
    /// Point forecasts for the next steps.
    pub points: Vec<f64>,
    /// Approximate 95% interval half-width per step
    /// (residual sigma scaled by sqrt(step)).
    pub interval_half_width: Vec<f64>,
    pub level: f64,
    /// Trend per step.
    pub trend: f64,
    pub alpha: f64,
    pub beta: f64,
    /// One-step residual standard deviation.
    pub residual_sigma: f64,
}

/// Holt's linear trend method with (alpha, beta) chosen by
/// grid search minimising one-step squared error — the
/// "where is my daily focus heading" forecast. Needs at
/// least 4 points; horizon capped at [`MAX_FORECAST_STEPS`].
pub fn holt_forecast(series: &[f64], horizon: usize) -> Option<HoltForecast> {
    let y = clean_series(series)?;
    if y.len() < 4 || horizon == 0 || horizon > MAX_FORECAST_STEPS {
        return None;
    }
    let fit = |alpha: f64, beta: f64| -> (f64, f64, f64) {
        // Returns (sse, level, trend).
        let mut level = y[0];
        let mut trend = y[1] - y[0];
        let mut sse = 0.0f64;
        for &value in &y[1..] {
            let forecast = level + trend;
            let error = value - forecast;
            sse += error * error;
            let new_level = alpha * value + (1.0 - alpha) * forecast;
            trend = beta * (new_level - level) + (1.0 - beta) * trend;
            level = new_level;
        }
        (sse, level, trend)
    };
    let mut best: Option<(f64, f64, f64, f64, f64)> = None;
    for ai in 1..=19 {
        for bi in 0..=19 {
            let alpha = ai as f64 * 0.05;
            let beta = bi as f64 * 0.05;
            let (sse, level, trend) = fit(alpha, beta);
            if best.is_none_or(|(b, ..)| sse < b) {
                best = Some((sse, level, trend, alpha, beta));
            }
        }
    }
    let (sse, level, trend, alpha, beta) = best?;
    let sigma = (sse / (y.len() - 1) as f64).sqrt();
    let points: Vec<f64> = (1..=horizon).map(|h| level + trend * h as f64).collect();
    let interval_half_width: Vec<f64> = (1..=horizon)
        .map(|h| 1.96 * sigma * (h as f64).sqrt())
        .collect();
    if points.iter().any(|v| !finite(*v)) {
        return None;
    }
    Some(HoltForecast {
        points,
        interval_half_width,
        level,
        trend,
        alpha,
        beta,
        residual_sigma: sigma,
    })
}

/// A detected mean shift.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChangePoint {
    /// Index where the new regime starts.
    pub index: usize,
    pub mean_before: f64,
    pub mean_after: f64,
}

/// Mean-shift change points by binary segmentation with a
/// BIC-style penalty (`penalty` multiplies log(n) * sigma^2;
/// larger = fewer points). At most `max_points` returned,
/// index ascending. This is how a habit log shows "the
/// routine actually changed in March".
///
/// The series is centred on its first value and scaled by
/// its largest centred magnitude before any squares are
/// taken, so detection is translation- and scale-invariant:
/// a constant series at 1e12 has no change points, and a
/// +10 shift on a 1e12 offset is found with the shift
/// intact. (Uncentred prefix squares invented regimes in
/// the first case and hid them in the second.) Any finite
/// series within the length cap is accepted; a series whose
/// range itself overflows `f64` is refused.
pub fn change_points(series: &[f64], penalty: f64, max_points: usize) -> Option<Vec<ChangePoint>> {
    if series.len() < 8
        || series.len() > MAX_SERIES_POINTS
        || series.iter().any(|v| !finite(*v))
        || !finite(penalty)
        || penalty <= 0.0
        || max_points > 64
    {
        return None;
    }
    let origin = series[0];
    let centred: Vec<f64> = series.iter().map(|v| v - origin).collect();
    if centred.iter().any(|v| !finite(*v)) {
        return None;
    }
    let scale = centred.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return Some(Vec::new());
    }
    let y: Vec<f64> = centred.iter().map(|v| v / scale).collect();
    // Prefix sums for O(1) segment SSE.
    let n = y.len();
    let mut prefix = vec![0.0f64; n + 1];
    let mut prefix_sq = vec![0.0f64; n + 1];
    for i in 0..n {
        prefix[i + 1] = prefix[i] + y[i];
        prefix_sq[i + 1] = prefix_sq[i] + y[i] * y[i];
    }
    let segment_sse = |lo: usize, hi: usize| -> f64 {
        // [lo, hi)
        let count = (hi - lo) as f64;
        let sum = prefix[hi] - prefix[lo];
        (prefix_sq[hi] - prefix_sq[lo] - sum * sum / count).max(0.0)
    };
    let overall_var = segment_sse(0, n) / n as f64;
    if overall_var <= 0.0 {
        return Some(Vec::new());
    }
    let threshold = penalty * (n as f64).ln() * overall_var;
    let mut found: Vec<usize> = Vec::new();
    // Explicit stack of segments; depth and count bounded.
    let mut stack: Vec<(usize, usize)> = vec![(0, n)];
    while let Some((lo, hi)) = stack.pop() {
        if found.len() >= max_points || hi - lo < 8 {
            continue;
        }
        let base = segment_sse(lo, hi);
        let mut best_gain = 0.0f64;
        let mut best_split: Option<usize> = None;
        for split in (lo + 4)..=(hi - 4) {
            let gain = base - segment_sse(lo, split) - segment_sse(split, hi);
            if gain > best_gain {
                best_gain = gain;
                best_split = Some(split);
            }
        }
        if let Some(split) = best_split {
            if best_gain > threshold {
                found.push(split);
                stack.push((lo, split));
                stack.push((split, hi));
            }
        }
    }
    found.sort_unstable();
    found.truncate(max_points);
    // Means are reported against neighbouring regimes.
    let mut bounds: Vec<usize> = vec![0];
    bounds.extend(found.iter().copied());
    bounds.push(n);
    let mut out = Vec::new();
    for (i, &index) in found.iter().enumerate() {
        // Regime means from the centred/scaled series, so a
        // large offset cannot round the shift away.
        let before = &y[bounds[i]..index];
        let after = &y[index..bounds[i + 2]];
        let mean_before = origin + scale * mean_of(before);
        let mean_after = origin + scale * mean_of(after);
        if !finite(mean_before) || !finite(mean_after) {
            return None;
        }
        out.push(ChangePoint {
            index,
            mean_before,
            mean_after,
        });
    }
    Some(out)
}

/// Autocorrelation at lags 1..=max_lag (biased estimator,
/// the standard time-series convention). A spike at lag 7
/// in daily data is the weekly rhythm.
pub fn autocorrelation(series: &[f64], max_lag: usize) -> Option<Vec<f64>> {
    let y = clean_series(series)?;
    if y.len() < 8 || max_lag == 0 || max_lag > 366 || max_lag >= y.len() {
        return None;
    }
    // Centre on the first value, then scale deviations by
    // their largest magnitude before squaring: the ratio
    // is translation- and scale-invariant, but the raw
    // squares are not — a subnormal-scale series squared
    // underflows to a zero denominator (and read as "no
    // correlation"), and a large common offset would round
    // the variation away in the mean.
    let origin = y[0];
    let centred: Vec<f64> = y.iter().map(|v| v - origin).collect();
    let mean = mean_of(&centred);
    let deviations: Vec<f64> = centred.iter().map(|v| v - mean).collect();
    let scale = deviations.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return Some(vec![0.0; max_lag]);
    }
    let scaled: Vec<f64> = deviations.iter().map(|v| v / scale).collect();
    let denom: f64 = scaled.iter().map(|v| v * v).sum();
    if denom <= 0.0 {
        return Some(vec![0.0; max_lag]);
    }
    let mut out = Vec::with_capacity(max_lag);
    for lag in 1..=max_lag {
        let numer: f64 = (lag..scaled.len())
            .map(|i| scaled[i] * scaled[i - lag])
            .sum();
        out.push(numer / denom);
    }
    Some(out)
}

/// Lag (2..=max_lag) with the strongest autocorrelation, if
/// it clears `min_strength` — the dominant period of the
/// series (7 for a weekly habit rhythm).
pub fn dominant_period(
    series: &[f64],
    max_lag: usize,
    min_strength: f64,
) -> Option<Option<(usize, f64)>> {
    if !finite(min_strength) || !(0.0..=1.0).contains(&min_strength) {
        return None;
    }
    let acf = autocorrelation(series, max_lag)?;
    let mut best: Option<(usize, f64)> = None;
    for (i, &value) in acf.iter().enumerate() {
        let lag = i + 1;
        if lag < 2 {
            continue;
        }
        if best.is_none_or(|(_, b)| value > b) {
            best = Some((lag, value));
        }
    }
    Some(match best {
        Some((lag, value)) if value >= min_strength => Some((lag, value)),
        _ => None,
    })
}

/// Multiplicative seasonal indices for a period (7 = day of
/// week): index 1.2 means that phase runs 20% above the
/// overall mean. `None` when the mean is not positive or
/// the series covers less than two full periods.
pub fn seasonal_indices(series: &[f64], period: usize) -> Option<Vec<f64>> {
    let y = clean_series(series)?;
    if period < 2 || period > 366 || y.len() < period * 2 {
        return None;
    }
    let overall = mean_of(&y);
    if overall <= 0.0 {
        return None;
    }
    let mut sums = vec![0.0f64; period];
    let mut counts = vec![0usize; period];
    for (i, &value) in y.iter().enumerate() {
        sums[i % period] += value;
        counts[i % period] += 1;
    }
    Some(
        (0..period)
            .map(|p| (sums[p] / counts[p] as f64) / overall)
            .collect(),
    )
}

/// Markov transition analysis over a small state alphabet
/// (e.g. 0=missed, 1=partial, 2=full focus day).
#[derive(Clone, Debug, PartialEq)]
pub struct MarkovReport {
    pub states: usize,
    /// Row-stochastic transition matrix; rows never observed
    /// as a source are uniform (stated, not hidden).
    pub transition: Vec<Vec<f64>>,
    /// Stationary distribution by power iteration.
    pub stationary: Vec<f64>,
    /// Observed occupancy fraction per state.
    pub occupancy: Vec<f64>,
}

pub fn markov_transitions(states: &[u8], alphabet: usize) -> Option<MarkovReport> {
    if states.is_empty() || states.len() > MAX_SERIES_POINTS {
        return None;
    }
    if !(2..=16).contains(&alphabet) || states.iter().any(|&s| s as usize >= alphabet) {
        return None;
    }
    let mut counts = vec![vec![0u64; alphabet]; alphabet];
    let mut occupancy_counts = vec![0u64; alphabet];
    for &s in states {
        occupancy_counts[s as usize] += 1;
    }
    for pair in states.windows(2) {
        counts[pair[0] as usize][pair[1] as usize] += 1;
    }
    let transition: Vec<Vec<f64>> = counts
        .iter()
        .map(|row| {
            let total: u64 = row.iter().sum();
            if total == 0 {
                vec![1.0 / alphabet as f64; alphabet]
            } else {
                row.iter().map(|&c| c as f64 / total as f64).collect()
            }
        })
        .collect();
    // Lazy-chain power iteration ((I+P)/2 has the same
    // stationary distributions as P): plain iteration
    // oscillates forever on periodic chains and used to
    // return whichever phase it stopped in, labelled
    // stationary. Verify the residual before reporting.
    let mut dist = vec![1.0 / alphabet as f64; alphabet];
    let mut converged = false;
    for _ in 0..50_000 {
        let mut next = vec![0.0f64; alphabet];
        for (i, &p) in dist.iter().enumerate() {
            for (j, &t) in transition[i].iter().enumerate() {
                next[j] += p * t;
            }
        }
        let delta: f64 = next.iter().zip(&dist).map(|(a, b)| (a - b).abs()).sum();
        if delta < 1e-13 {
            converged = true;
            break;
        }
        for (d, n) in dist.iter_mut().zip(&next) {
            *d = 0.5 * (*d + n);
        }
    }
    if !converged {
        // One last residual check: slow-mixing chains that
        // are close enough are reported, the rest refused
        // rather than mislabelled stationary.
        let mut next = vec![0.0f64; alphabet];
        for (i, &p) in dist.iter().enumerate() {
            for (j, &t) in transition[i].iter().enumerate() {
                next[j] += p * t;
            }
        }
        let delta: f64 = next.iter().zip(&dist).map(|(a, b)| (a - b).abs()).sum();
        if delta >= 1e-10 {
            return None;
        }
    }
    let total = states.len() as f64;
    Some(MarkovReport {
        states: alphabet,
        transition,
        stationary: dist,
        occupancy: occupancy_counts.iter().map(|&c| c as f64 / total).collect(),
    })
}

/// Streak survival analysis over a hit/miss day log.
#[derive(Clone, Debug, PartialEq)]
pub struct StreakSurvival {
    /// `survival[k]` = fraction of started streaks reaching
    /// length at least k+1.
    pub survival: Vec<f64>,
    /// Mean completed streak length.
    pub mean_streak: f64,
    /// Longest streak in the log.
    pub longest: usize,
    /// Number of streaks started.
    pub streaks_started: usize,
    /// Daily hit rate.
    pub hit_rate: f64,
}

pub fn streak_survival(log: &[bool]) -> Option<StreakSurvival> {
    if log.is_empty() || log.len() > MAX_SERIES_POINTS {
        return None;
    }
    let mut lengths: Vec<usize> = Vec::new();
    let mut current = 0usize;
    for &hit in log {
        if hit {
            current += 1;
        } else if current > 0 {
            lengths.push(current);
            current = 0;
        }
    }
    if current > 0 {
        lengths.push(current);
    }
    let hits = log.iter().filter(|&&h| h).count();
    let longest = lengths.iter().copied().max().unwrap_or(0);
    let survival: Vec<f64> = if lengths.is_empty() {
        Vec::new()
    } else {
        (1..=longest)
            .map(|k| lengths.iter().filter(|&&l| l >= k).count() as f64 / lengths.len() as f64)
            .collect()
    };
    Some(StreakSurvival {
        mean_streak: if lengths.is_empty() {
            0.0
        } else {
            lengths.iter().sum::<usize>() as f64 / lengths.len() as f64
        },
        survival,
        longest,
        streaks_started: lengths.len(),
        hit_rate: hits as f64 / log.len() as f64,
    })
}

/// Inequality / consistency measures over non-negative daily
/// amounts (focus minutes, say).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConsistencyReport {
    pub mean: f64,
    pub std_dev: f64,
    /// Coefficient of variation (std/mean); 0 = metronomic.
    pub coefficient_of_variation: f64,
    /// Gini coefficient 0..1; 0 = perfectly even spread.
    pub gini: f64,
    /// Share of the total contributed by the best 20% of days.
    pub top_quintile_share: f64,
    /// Fraction of zero days.
    pub zero_fraction: f64,
}

pub fn consistency_report(values: &[f64]) -> Option<ConsistencyReport> {
    let y = clean_series(values)?;
    if y.iter().any(|&v| v < 0.0) {
        return None;
    }
    let n = y.len() as f64;
    let mean = mean_of(&y);
    let variance = y.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / n;
    let std_dev = variance.sqrt();
    let mut sorted = y.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let total: f64 = sorted.iter().sum();
    let gini = if total <= 0.0 {
        0.0
    } else {
        let weighted: f64 = sorted
            .iter()
            .enumerate()
            .map(|(i, &v)| (i as f64 + 1.0) * v)
            .sum();
        (2.0 * weighted / (n * total) - (n + 1.0) / n).clamp(0.0, 1.0)
    };
    let top_count = ((y.len() as f64 * 0.2).ceil() as usize).max(1);
    let top_share = if total <= 0.0 {
        0.0
    } else {
        sorted[y.len() - top_count..].iter().sum::<f64>() / total
    };
    Some(ConsistencyReport {
        mean,
        std_dev,
        coefficient_of_variation: if mean > 0.0 { std_dev / mean } else { 0.0 },
        gini,
        top_quintile_share: top_share,
        zero_fraction: y.iter().filter(|&&v| v == 0.0).count() as f64 / n,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WORLD_CITIES;

    fn utc(year: i64, month: u32, day: u32, h: i64, m: i64, s: i64) -> i64 {
        CivilDate::new(year, month, day).unwrap().to_days() * 86_400 + h * 3_600 + m * 60 + s
    }

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn rrule2_parses_full_depth_and_round_trips() {
        let rule =
            parse_rrule2("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;BYHOUR=9;BYMINUTE=30;COUNT=3").unwrap();
        assert_eq!(rule.freq, Rrule2Freq::Yearly);
        assert_eq!(rule.by_week_no, vec![20]);
        let text = format_rrule2(&rule);
        assert_eq!(parse_rrule2(&text).unwrap(), rule);
        let hourly = parse_rrule2("FREQ=HOURLY;INTERVAL=2;BYMINUTE=0,30;BYSECOND=15").unwrap();
        assert_eq!(hourly.by_minute, vec![0, 30]);
        assert_eq!(parse_rrule2(&format_rrule2(&hourly)).unwrap(), hourly);
    }

    #[test]
    fn rrule2_parser_refuses_hostile_input() {
        for bad in [
            "",
            "FREQ=DAILY;BYHOUR=24",
            "FREQ=DAILY;BYMINUTE=60",
            "FREQ=DAILY;BYSECOND=60",
            "FREQ=DAILY;BYYEARDAY=0",
            "FREQ=DAILY;BYYEARDAY=367",
            "FREQ=MONTHLY;BYWEEKNO=3",
            "FREQ=HOURLY;BYSETPOS=1",
            "FREQ=DAILY;COUNT=2;UNTIL=20260101",
            "FREQ=DAILY;FREQ=WEEKLY",
            "FREQ=DAILY;BYEASTER=1",
            "BYHOUR=9",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;BYDAY=9XX",
        ] {
            assert!(parse_rrule2(bad).is_err(), "{bad}");
        }
        assert!(parse_rrule2(&"FREQ=DAILY;".repeat(200)).is_err());
    }

    #[test]
    fn daily_byhour_byminute_expands_within_day() {
        // RFC 5545 style: twice a day at 09:30 and 17:30.
        let rule = parse_rrule2("FREQ=DAILY;BYHOUR=9,17;BYMINUTE=30;COUNT=5").unwrap();
        let start = utc(2026, 1, 1, 9, 30, 0);
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(
            got,
            vec![
                utc(2026, 1, 1, 9, 30, 0),
                utc(2026, 1, 1, 17, 30, 0),
                utc(2026, 1, 2, 9, 30, 0),
                utc(2026, 1, 2, 17, 30, 0),
                utc(2026, 1, 3, 9, 30, 0),
            ]
        );
    }

    #[test]
    fn hourly_byminute_expands_within_hour() {
        let rule = parse_rrule2("FREQ=HOURLY;BYMINUTE=0,30;COUNT=5").unwrap();
        let start = utc(2026, 1, 1, 9, 0, 0);
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(
            got,
            vec![
                utc(2026, 1, 1, 9, 0, 0),
                utc(2026, 1, 1, 9, 30, 0),
                utc(2026, 1, 1, 10, 0, 0),
                utc(2026, 1, 1, 10, 30, 0),
                utc(2026, 1, 1, 11, 0, 0),
            ]
        );
    }

    #[test]
    fn minutely_and_secondly_step() {
        let rule = parse_rrule2("FREQ=MINUTELY;INTERVAL=20;COUNT=4").unwrap();
        let start = utc(2026, 1, 1, 9, 0, 0);
        assert_eq!(
            expand_rrule2(&rule, start, 0).unwrap(),
            vec![start, start + 1_200, start + 2_400, start + 3_600]
        );
        let rule = parse_rrule2("FREQ=SECONDLY;INTERVAL=90;BYMINUTE=0,1,2;COUNT=3").unwrap();
        // start+180 is minute 3, filtered out; matches recur
        // when the 90-second step lands in minute 0 again.
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(got, vec![start, start + 90, start + 3_600]);
    }

    #[test]
    fn yearly_byyearday_and_byweekno() {
        // Day 100 of each year.
        let rule = parse_rrule2("FREQ=YEARLY;BYYEARDAY=100;COUNT=3").unwrap();
        let start = utc(2025, 4, 10, 12, 0, 0); // day 100 of 2025
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(
            got,
            vec![
                utc(2025, 4, 10, 12, 0, 0),
                utc(2026, 4, 10, 12, 0, 0),
                utc(2027, 4, 10, 12, 0, 0),
            ]
        );
        // Last day of the year.
        let rule = parse_rrule2("FREQ=YEARLY;BYYEARDAY=-1;COUNT=2").unwrap();
        let start = utc(2024, 12, 31, 23, 0, 0);
        assert_eq!(
            expand_rrule2(&rule, start, 0).unwrap(),
            vec![utc(2024, 12, 31, 23, 0, 0), utc(2025, 12, 31, 23, 0, 0)]
        );
        // Monday of ISO week 20 (RFC example shape).
        let rule = parse_rrule2("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=3").unwrap();
        let start = utc(2026, 5, 11, 9, 0, 0);
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(got.len(), 3);
        for instant in &got {
            let c = checked_civil_from_unix(*instant, 0).unwrap();
            assert_eq!(c.weekday, 1, "Monday");
            let (_, week, _) = iso_week_date(c.year, c.month, c.day).unwrap();
            assert_eq!(week, 20);
        }
        assert!(got[1] > got[0] && got[2] > got[1]);
    }

    #[test]
    fn yearly_ordinal_byday_counts_within_year() {
        // 20th Monday of the year.
        let rule = parse_rrule2("FREQ=YEARLY;BYDAY=20MO;COUNT=2").unwrap();
        let start = utc(2026, 5, 18, 9, 0, 0);
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(got.len(), 2);
        let c = checked_civil_from_unix(got[1], 0).unwrap();
        assert_eq!(c.weekday, 1);
        assert_eq!(c.year, 2027);
    }

    #[test]
    fn monthly_bysetpos_picks_last_weekday() {
        // Last weekday of the month via BYDAY + BYSETPOS=-1.
        let rule = parse_rrule2("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3").unwrap();
        let start = utc(2026, 1, 30, 17, 0, 0); // Fri Jan 30 2026
        let got = expand_rrule2(&rule, start, 0).unwrap();
        assert_eq!(
            got,
            vec![
                utc(2026, 1, 30, 17, 0, 0),
                utc(2026, 2, 27, 17, 0, 0), // Fri Feb 27
                utc(2026, 3, 31, 17, 0, 0), // Tue Mar 31
            ]
        );
    }

    #[test]
    fn recurrence_set_algebra() {
        let daily = parse_rrule2("FREQ=DAILY;COUNT=5").unwrap();
        let start = utc(2026, 3, 1, 9, 0, 0);
        let weekend = parse_rrule2("FREQ=WEEKLY;BYDAY=SA,SU;COUNT=4").unwrap();
        let set = RecurrenceSet {
            rules: vec![(daily, start)],
            rdates: vec![utc(2026, 3, 10, 9, 0, 0)],
            exdates: vec![utc(2026, 3, 3, 9, 0, 0)],
            exrules: vec![(weekend, utc(2026, 3, 1, 9, 0, 0))],
        };
        let got = expand_recurrence_set(&set, 0, 100).unwrap();
        // Mar 1 2026 is a Sunday: excluded by EXRULE.
        assert!(!got.contains(&utc(2026, 3, 1, 9, 0, 0)));
        assert!(!got.contains(&utc(2026, 3, 3, 9, 0, 0)));
        assert!(got.contains(&utc(2026, 3, 2, 9, 0, 0)));
        assert!(got.contains(&utc(2026, 3, 10, 9, 0, 0)));
        assert_eq!(
            next_in_recurrence_set(&set, 0, utc(2026, 3, 2, 9, 0, 0)),
            Some(utc(2026, 3, 4, 9, 0, 0))
        );
        // Overlap with itself is itself; with a disjoint set, empty.
        let other = RecurrenceSet {
            rules: vec![(
                parse_rrule2("FREQ=DAILY;COUNT=2").unwrap(),
                utc(2027, 1, 1, 9, 0, 0),
            )],
            ..Default::default()
        };
        assert_eq!(
            recurrence_set_overlap(&set, &other, 0).unwrap(),
            Vec::<i64>::new()
        );
        assert_eq!(
            recurrence_set_overlap(&set, &set, 0).unwrap(),
            expand_recurrence_set(&set, 0, MAX_RRULE2_OCCURRENCES).unwrap()
        );
    }

    #[test]
    fn describe_rrule2_is_plain_english() {
        let rule = parse_rrule2("FREQ=MONTHLY;BYDAY=-1FR;COUNT=6").unwrap();
        assert_eq!(
            describe_rrule2(&rule),
            "every month on the last Friday, 6 times"
        );
        let rule = parse_rrule2("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;BYHOUR=9;BYMINUTE=30").unwrap();
        assert_eq!(
            describe_rrule2(&rule),
            "every 2 weeks on Monday, Wednesday at hour 09, minute 30"
        );
    }

    #[test]
    fn rrule2_expansion_is_capped_and_hostile_safe() {
        let rule = parse_rrule2("FREQ=SECONDLY").unwrap();
        let got = expand_rrule2(&rule, utc(2026, 1, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(got.len(), MAX_RRULE2_OCCURRENCES);
        assert_eq!(expand_rrule2(&rule, i64::MAX, 0), None);
        assert_eq!(expand_rrule2(&rule, 0, 9999), None);
        // A rule that can never fire terminates.
        let rule = parse_rrule2("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30;COUNT=3").unwrap();
        let got = expand_rrule2(&rule, utc(2026, 1, 1, 9, 0, 0), 0).unwrap();
        assert_eq!(got, vec![utc(2026, 1, 1, 9, 0, 0)]);
    }

    #[test]
    fn hungarian_finds_optimum() {
        // Classic 3x3 example; optimum 5 (1+2+2 diagonal-ish).
        let cost = vec![vec![4, 1, 3], vec![2, 0, 5], vec![3, 2, 2]];
        let got = hungarian_assignment(&cost).unwrap();
        assert_eq!(got.total_cost, 5);
        let mut cols: Vec<usize> = got.row_to_col.iter().flatten().copied().collect();
        cols.sort_unstable();
        assert_eq!(cols, vec![0, 1, 2]);
        // Rectangular: 3 rows, 2 cols -> one row unassigned.
        let cost = vec![vec![1, 100], vec![100, 1], vec![50, 50]];
        let got = hungarian_assignment(&cost).unwrap();
        assert_eq!(got.total_cost, 2);
        assert_eq!(got.row_to_col.iter().filter(|c| c.is_none()).count(), 1);
        // Negative costs (profits) work.
        let cost = vec![vec![-5, 0], vec![0, -3]];
        assert_eq!(hungarian_assignment(&cost).unwrap().total_cost, -8);
        assert_eq!(hungarian_assignment(&[]), None);
        assert_eq!(hungarian_assignment(&[vec![1], vec![1, 2]]), None);
        assert_eq!(hungarian_assignment(&[vec![i64::MAX]]), None);
    }

    #[test]
    fn hungarian_matches_brute_force_on_small_matrices() {
        // Deterministic pseudo-random 5x5 matrices.
        let mut seed = 0x1234_5678u64;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((seed >> 33) % 50) as i64
        };
        for _ in 0..20 {
            let cost: Vec<Vec<i64>> = (0..5).map(|_| (0..5).map(|_| next()).collect()).collect();
            let got = hungarian_assignment(&cost).unwrap();
            // Brute force over permutations.
            fn permute(items: &mut Vec<usize>, k: usize, out: &mut Vec<Vec<usize>>) {
                if k == items.len() {
                    out.push(items.clone());
                    return;
                }
                for i in k..items.len() {
                    items.swap(k, i);
                    permute(items, k + 1, out);
                    items.swap(k, i);
                }
            }
            let mut perms = Vec::new();
            permute(&mut (0..5).collect(), 0, &mut perms);
            let brute = perms
                .iter()
                .map(|p| (0..5).map(|r| cost[r][p[r]]).sum::<i64>())
                .min()
                .unwrap();
            assert_eq!(got.total_cost, brute);
        }
    }

    #[test]
    fn knapsack_picks_best_subset() {
        let items = vec![
            KnapsackItem {
                minutes: 30,
                value: 10,
            },
            KnapsackItem {
                minutes: 45,
                value: 14,
            },
            KnapsackItem {
                minutes: 60,
                value: 20,
            },
            KnapsackItem {
                minutes: 15,
                value: 4,
            },
        ];
        let plan = knapsack_time(&items, 90).unwrap();
        assert_eq!(plan.total_value, 30); // 30+60 minutes
        assert_eq!(plan.chosen, vec![0, 2]);
        assert_eq!(plan.total_minutes, 90);
        // Zero-minute positive items always taken.
        let items = vec![
            KnapsackItem {
                minutes: 0,
                value: 5,
            },
            KnapsackItem {
                minutes: 10,
                value: -1,
            },
        ];
        let plan = knapsack_time(&items, 0).unwrap();
        assert_eq!(plan.chosen, vec![0]);
        assert_eq!(knapsack_time(&items, MAX_KNAPSACK_CAPACITY_MIN + 1), None);
    }

    #[test]
    fn bin_packing_respects_capacity_and_bound() {
        let durations = [60, 50, 40, 40, 30, 30, 20, 20];
        let packed = bin_packing(&durations, 90, BinPackStrategy::FirstFitDecreasing).unwrap();
        assert!(packed.used_min.iter().all(|&u| u <= 90));
        assert_eq!(packed.bins.iter().map(|b| b.len()).sum::<usize>(), 8);
        // Total 290 -> volume bound ceil(290/90)=4.
        assert_eq!(packed.lower_bound, 4);
        assert_eq!(packed.bins.len(), 4, "optimal here: {packed:?}");
        let best = bin_packing(&durations, 90, BinPackStrategy::BestFitDecreasing).unwrap();
        assert!(best.used_min.iter().all(|&u| u <= 90));
        assert_eq!(
            bin_packing(&[100], 90, BinPackStrategy::FirstFitDecreasing),
            None
        );
        assert_eq!(
            bin_packing(&[0], 90, BinPackStrategy::FirstFitDecreasing),
            None
        );
    }

    #[test]
    fn interval_colouring_finds_minimum_rooms() {
        let intervals = [(0, 10), (5, 15), (10, 20), (12, 13), (20, 30)];
        let got = interval_colouring(&intervals).unwrap();
        assert_eq!(got.max_depth, 3);
        assert_eq!(got.resources, 3);
        // No two overlapping intervals share a resource.
        for i in 0..intervals.len() {
            for j in (i + 1)..intervals.len() {
                let overlap = intervals[i].0 < intervals[j].1 && intervals[j].0 < intervals[i].1;
                if overlap {
                    assert_ne!(got.resource_of[i], got.resource_of[j]);
                }
            }
        }
        assert_eq!(interval_colouring(&[(5, 5)]), None);
        assert_eq!(interval_colouring(&[]).unwrap().resources, 0);
    }

    #[test]
    fn deadline_job_sequencing_maximises_profit() {
        let jobs = vec![
            DeadlineJob {
                deadline: 2,
                profit: 100,
            },
            DeadlineJob {
                deadline: 1,
                profit: 19,
            },
            DeadlineJob {
                deadline: 2,
                profit: 27,
            },
            DeadlineJob {
                deadline: 1,
                profit: 25,
            },
            DeadlineJob {
                deadline: 3,
                profit: 15,
            },
        ];
        let got = sequence_deadline_jobs(&jobs).unwrap();
        // Slots: 1->25 (job3) or 27 in slot2... optimum
        // 100 + 27 + 15 = 142.
        assert_eq!(got.total_profit, 142);
        let slots: Vec<u32> = got.scheduled.iter().map(|(s, _)| *s).collect();
        let mut dedup = slots.clone();
        dedup.dedup();
        assert_eq!(slots.len(), dedup.len());
    }

    #[test]
    fn optimisation_bounds_refuse_i64_min() {
        // Regression: bound checks used `value.abs() > LIMIT`,
        // and `i64::MIN.abs()` panics in debug / wraps in
        // release, slipping past the bound. `unsigned_abs`
        // refuses it at every site.
        assert_eq!(hungarian_assignment(&[vec![i64::MIN]]), None);
        assert_eq!(hungarian_assignment(&[vec![1, i64::MIN], vec![1, 1]]), None);
        assert_eq!(
            knapsack_time(
                &[KnapsackItem {
                    minutes: 1,
                    value: i64::MIN,
                }],
                10,
            ),
            None
        );
        assert_eq!(
            sequence_deadline_jobs(&[DeadlineJob {
                deadline: 1,
                profit: i64::MIN,
            }]),
            None
        );
    }

    #[test]
    fn planet_positions_are_sane() {
        let now = utc(2026, 12, 18, 12, 0, 0);
        let positions = planet_positions(now).unwrap();
        assert_eq!(positions.len(), 8);
        for pos in &positions {
            assert!((0.0..360.0).contains(&pos.heliocentric_lon_deg));
            assert!(pos.distance_au > 0.3 && pos.distance_au < 31.0);
            assert!((0.0..=180.0).contains(&pos.elongation_deg));
        }
        // Mercury/Venus never stray far from the Sun.
        let mercury = planet_position(Planet::Mercury, now).unwrap();
        assert!(mercury.elongation_deg < 29.0, "{mercury:?}");
        let venus = planet_position(Planet::Venus, now).unwrap();
        assert!(venus.elongation_deg < 48.0, "{venus:?}");
        // Earth distance ~1 AU, period ~1 year; Neptune ~165.
        let earth = planet_position(Planet::Earth, now).unwrap();
        assert!((earth.distance_au - 1.0).abs() < 0.02);
        assert!((Planet::Earth.orbital_period_years() - 1.0).abs() < 0.01);
        assert!((Planet::Neptune.orbital_period_years() - 164.8).abs() < 1.0);
        assert_eq!(planet_position(Planet::Mars, i64::MAX), None);
        assert_eq!(zodiac_sign(0.0), Some("Aries"));
        assert_eq!(zodiac_sign(359.9), Some("Pisces"));
        assert_eq!(zodiac_sign(f64::NAN), None);
    }

    #[test]
    fn planet_longitude_advances_with_orbit() {
        // Mars heliocentric longitude advances ~0.524 deg/day.
        let t0 = utc(2026, 1, 1, 0, 0, 0);
        let a = planet_position(Planet::Mars, t0).unwrap();
        let b = planet_position(Planet::Mars, t0 + 30 * 86_400).unwrap();
        let mut delta = b.heliocentric_lon_deg - a.heliocentric_lon_deg;
        if delta < 0.0 {
            delta += 360.0;
        }
        assert!((10.0..22.0).contains(&delta), "delta {delta}");
        // Visibility classification is one of the four.
        let vis = planet_visibility_at(Planet::Jupiter, t0).unwrap();
        assert!(matches!(
            vis,
            PlanetVisibility::LostInGlare
                | PlanetVisibility::Evening
                | PlanetVisibility::Morning
                | PlanetVisibility::Opposition
        ));
    }

    #[test]
    fn eclipse_outlook_matches_known_eclipses() {
        // 2024-04-08 total solar eclipse (the epoch itself).
        let outlook = eclipse_outlook(utc(2024, 4, 8, 18, 0, 0)).unwrap();
        assert_eq!(outlook.kind, EclipseKind::Solar);
        assert!(outlook.possible && outlook.central_possible);
        assert!(outlook.node_distance_deg < 2.0);
        // A syzygy far from a node: mid-2024 full moon season
        // gap, e.g. 2024-06-22 full moon had no eclipse.
        let outlook = eclipse_outlook(utc(2024, 6, 22, 1, 0, 0)).unwrap();
        assert_eq!(outlook.kind, EclipseKind::Lunar);
        assert!(!outlook.possible, "{outlook:?}");
        // Upcoming possibilities include the 2026-08-12 total
        // solar eclipse (within mean-motion tolerance).
        let upcoming = upcoming_eclipse_possibilities(utc(2026, 1, 1, 0, 0, 0), 8).unwrap();
        assert!(upcoming.iter().all(|o| o.possible));
        assert!(
            upcoming.iter().any(|o| o.kind == EclipseKind::Solar
                && (o.syzygy_unix - utc(2026, 8, 12, 17, 0, 0)).abs() < 2 * 86_400),
            "{upcoming:?}"
        );
        let (centre, half_width) = eclipse_season(utc(2024, 4, 8, 0, 0, 0)).unwrap();
        assert!((centre - utc(2024, 4, 8, 18, 21, 0)).abs() < 86_400);
        assert!(half_width > 0.0);
        assert!((precession_deg(25_772.0).unwrap() - 360.0).abs() < 1.0);
        assert_eq!(precession_deg(f64::INFINITY), None);
    }

    #[test]
    fn merged_transition_calendar_and_clusters() {
        let cities = [city("London"), city("New York"), city("Sydney")];
        let merged = merged_transition_calendar(
            &cities,
            utc(2026, 3, 1, 0, 0, 0),
            utc(2026, 4, 30, 0, 0, 0),
        )
        .unwrap();
        assert!(!merged.is_empty());
        assert!(merged.windows(2).all(|w| w[0].unix <= w[1].unix));
        for t in &merged {
            assert_eq!((t.offset_after_min - t.offset_before_min).abs(), 60);
        }
        // US (Mar 8) and Europe (Mar 29) changes are weeks
        // apart, so a 3-day window keeps them separate.
        let clusters = transition_clusters(
            &cities,
            utc(2026, 3, 1, 0, 0, 0),
            utc(2026, 4, 30, 0, 0, 0),
            3 * 86_400,
        )
        .unwrap();
        assert!(clusters.len() >= 2);
        assert_eq!(
            merged_transition_calendar(&cities, 0, 10 * 366 * 86_400),
            None
        );
    }

    #[test]
    fn meeting_drift_shows_dst_shift() {
        // Weekly Mon 09:00 London, seen from New York, across
        // the March 2026 transitions (US Mar 8, UK Mar 29):
        // New York local time shifts twice.
        let report = meeting_drift(
            city("London"),
            city("New York"),
            CivilDate::new(2026, 3, 2).unwrap(),
            9 * 60,
            8,
        )
        .unwrap();
        assert_eq!(report.len(), 8);
        assert!(report.iter().all(|o| o.anchor_local_min == 9 * 60));
        let shifts = report.iter().filter(|o| o.shifted).count();
        assert_eq!(shifts, 2, "{report:?}");
        // Before any change: 09:00 London = 04:00 New York.
        assert_eq!(report[0].other_local_min, 4 * 60);
        // After both: 09:00 BST = 04:00 EDT again.
        assert_eq!(report[7].other_local_min, 4 * 60);
    }

    #[test]
    fn date_spread_and_offset_clusters() {
        let cities = [city("Auckland"), city("Honolulu"), city("London")];
        // 2026-01-15 11:00 UTC: Auckland Jan 16, Honolulu
        // Jan 15 01:00, London Jan 15.
        let spread = date_spread(&cities, utc(2026, 1, 15, 11, 0, 0)).unwrap();
        assert_eq!(spread.spread_days, 1);
        assert_eq!(spread.latest_cities, vec!["Auckland"]);
        let clusters = offset_clusters(&cities, utc(2026, 1, 15, 11, 0, 0)).unwrap();
        assert_eq!(clusters.len(), 3);
        assert!(clusters.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(date_spread(&[], 0), None);
    }

    #[test]
    fn itinerary_analysis_checks_connections() {
        let civil = |y, mo, d, h, mi| Civil {
            year: y,
            month: mo,
            day: d,
            hour: h,
            minute: mi,
            second: 0,
            weekday: 0,
        };
        let legs = vec![
            ItineraryLeg {
                from_city: "London",
                to_city: "New York",
                depart_local: civil(2026, 6, 1, 10, 0),
                arrive_local: civil(2026, 6, 1, 13, 0),
            },
            ItineraryLeg {
                from_city: "New York",
                to_city: "Los Angeles",
                depart_local: civil(2026, 6, 1, 13, 30),
                arrive_local: civil(2026, 6, 1, 16, 45),
            },
        ];
        let report = analyse_itinerary(&legs, WORLD_CITIES, 45 * 60).unwrap();
        // 10:00 BST -> 13:00 EDT is 8h elapsed.
        assert_eq!(report.legs[0].elapsed_secs, 8 * 3_600);
        assert_eq!(report.layovers_secs, vec![30 * 60]);
        // 30-minute layover violates the 45-minute minimum.
        assert_eq!(report.problems, vec![1]);
        assert!(report.net_offset_change_min < 0, "travelled west");
        // Impossible leg (arrives before it leaves).
        let bad = vec![ItineraryLeg {
            from_city: "London",
            to_city: "Paris",
            depart_local: civil(2026, 6, 1, 10, 0),
            arrive_local: civil(2026, 6, 1, 10, 30),
        }];
        let report = analyse_itinerary(&bad, WORLD_CITIES, 0).unwrap();
        assert_eq!(report.problems, vec![0]);
        assert_eq!(analyse_itinerary(&[], WORLD_CITIES, 0), None);
    }

    #[test]
    fn holt_forecast_follows_trend() {
        let series: Vec<f64> = (0..30).map(|i| 60.0 + 2.0 * i as f64).collect();
        let forecast = holt_forecast(&series, 7).unwrap();
        assert_eq!(forecast.points.len(), 7);
        // Next value should be near 120, rising by ~2/step.
        assert!((forecast.points[0] - 120.0).abs() < 3.0, "{forecast:?}");
        assert!(forecast.points[6] > forecast.points[0] + 8.0);
        assert!(forecast.residual_sigma < 1.0);
        assert_eq!(holt_forecast(&[1.0, 2.0], 3), None);
        assert_eq!(holt_forecast(&series, 0), None);
        assert_eq!(holt_forecast(&[f64::NAN; 10], 3), None);
    }

    #[test]
    fn change_points_find_regime_shift() {
        let mut series = vec![50.0; 30];
        series.extend(vec![90.0; 30]);
        // Small deterministic wiggle so variance is non-zero.
        for (i, v) in series.iter_mut().enumerate() {
            *v += (i % 3) as f64 - 1.0;
        }
        let points = change_points(&series, 1.0, 4).unwrap();
        assert_eq!(points.len(), 1, "{points:?}");
        assert!((28..=32).contains(&points[0].index));
        assert!(points[0].mean_after > points[0].mean_before + 30.0);
        // Flat series: no change points.
        assert_eq!(change_points(&vec![10.0; 40], 1.0, 4).unwrap().len(), 0);
    }

    #[test]
    fn autocorrelation_and_seasonality_find_weekly_rhythm() {
        // Weekday-high, weekend-low pattern over 12 weeks.
        let series: Vec<f64> = (0..84)
            .map(|i| if i % 7 < 5 { 100.0 } else { 20.0 })
            .collect();
        let acf = autocorrelation(&series, 14).unwrap();
        assert!(acf[6] > 0.9, "lag-7 acf {}", acf[6]);
        let period = dominant_period(&series, 14, 0.5).unwrap();
        assert_eq!(period.map(|(lag, _)| lag), Some(7));
        let indices = seasonal_indices(&series, 7).unwrap();
        assert!(indices[0] > 1.2 && indices[5] < 0.5, "{indices:?}");
        let mean_index: f64 = indices.iter().sum::<f64>() / 7.0;
        assert!((mean_index - 1.0).abs() < 0.01);
    }

    #[test]
    fn markov_and_streak_and_consistency() {
        // Mostly-full days with occasional misses that tend
        // to be followed by recovery.
        let states: Vec<u8> = vec![2, 2, 2, 0, 2, 2, 1, 2, 2, 2, 0, 2, 2, 2, 2, 1, 2, 2];
        let report = markov_transitions(&states, 3).unwrap();
        for row in &report.transition {
            assert!((row.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        }
        assert!((report.stationary.iter().sum::<f64>() - 1.0).abs() < 1e-6);
        assert!(report.stationary[2] > 0.6);
        assert_eq!(markov_transitions(&[0, 5], 3), None);

        let log = [true, true, true, false, true, false, true, true];
        let survival = streak_survival(&log).unwrap();
        assert_eq!(survival.longest, 3);
        assert_eq!(survival.streaks_started, 3);
        assert_eq!(survival.survival[0], 1.0);
        assert!((survival.survival[2] - 1.0 / 3.0).abs() < 1e-9);
        assert!((survival.hit_rate - 0.75).abs() < 1e-9);

        let even = consistency_report(&[60.0; 10]).unwrap();
        assert_eq!(even.gini, 0.0);
        assert_eq!(even.coefficient_of_variation, 0.0);
        let spiky = consistency_report(&[0.0, 0.0, 0.0, 0.0, 300.0]).unwrap();
        assert!(spiky.gini > 0.7);
        assert_eq!(spiky.top_quintile_share, 1.0);
        assert_eq!(spiky.zero_fraction, 0.8);
        assert_eq!(consistency_report(&[-1.0, 2.0]), None);
    }

    #[test]
    fn series_analytics_refuse_hostile_input() {
        assert_eq!(autocorrelation(&vec![1.0; 10_000], 7), None);
        assert_eq!(seasonal_indices(&[1.0, 2.0, 3.0], 7), None);
        assert_eq!(streak_survival(&[]), None);
        assert_eq!(change_points(&[1.0; 40], -1.0, 4), None);
        assert_eq!(holt_forecast(&vec![1.0; 40], MAX_FORECAST_STEPS + 1), None);
    }
}
