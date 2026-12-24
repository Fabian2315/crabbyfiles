//! Leap-13 cron expressions: parse, describe, and project
//! five-field cron schedules (minute hour day-of-month
//! month day-of-week) plus the usual `@daily`-style
//! aliases, month/weekday names, ranges, steps, lists, and
//! the Quartz-flavoured `L`, `W`, `xL` and `x#n` day
//! specials. All projection is in UTC; the caller owns any
//! timezone conversion, which keeps DST surprises out of
//! this module entirely.
//!
//! Day matching follows Vixie cron: when both day-of-month
//! and day-of-week are restricted, a day matches if either
//! matches; otherwise both must match.
//!
//! Privacy: entry wrappers refuse sensitive entries, and
//! parse errors never echo the offending expression, so a
//! secret pasted where a schedule was expected cannot ride
//! an error message into a log.
//!
//! Hostile-input stance: expression length, list size, fire
//! counts, projection windows and collision scans are all
//! capped; the next-fire search jumps by month/day/hour
//! instead of stepping minutes and gives up after a bounded
//! horizon, so impossible schedules (February 30th) return
//! `None` quickly instead of spinning.

use std::collections::BTreeMap;

use crate::model::Entry;

pub const MAX_CRON_EXPR_BYTES: usize = 256;
pub const MAX_CRON_NEXT: usize = 100;
pub const MAX_CRON_WINDOW_DAYS: i64 = 366;
pub const MAX_CRON_COLLISION_EXPRS: usize = 32;
pub const MAX_CRON_FIRES: usize = 10_000;
/// Search horizon for the next fire: over eight years so
/// February-29 schedules always resolve, including across
/// a non-leap century year (2096 -> 2104).
const SEARCH_HORIZON_SECS: i64 = 9 * 366 * 86_400;

const MONTH_NAMES: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const MONTH_LABELS: [&str; 12] = [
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
const DOW_NAMES: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const DOW_LABELS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

#[derive(Clone, Debug, PartialEq)]
pub struct CronExpr {
    minutes: [bool; 60],
    hours: [bool; 24],
    months: [bool; 13],
    dom_days: [bool; 32],
    dom_last: bool,
    dom_last_weekday: bool,
    dom_nearest_weekday: Vec<u8>,
    dow_days: [bool; 7],
    dow_last: [bool; 7],
    dow_nth: Vec<(u8, u8)>, // (weekday, nth 1..=5)
    dom_restricted: bool,
    dow_restricted: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CronReport {
    pub description: String,
    pub warnings: Vec<String>,
    /// Next fire instants (Unix seconds, UTC), ascending.
    pub next_fires: Vec<i64>,
    pub fires_per_week_x100: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CronGapStats {
    pub fires: usize,
    pub min_gap_secs: i64,
    pub max_gap_secs: i64,
    pub mean_gap_secs: i64,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CronCollision {
    pub at_unix: i64,
    /// Indices into the input expression slice.
    pub expr_indices: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CronCollisionReport {
    pub window_start_unix: i64,
    pub window_days: i64,
    pub total_fires: usize,
    pub collisions: Vec<CronCollision>,
    pub truncated: bool,
}

// ---------------------------------------------------------- civil dates

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Weekday for an epoch day, Sunday = 0. 1970-01-01 was a
/// Thursday (4).
fn weekday_of_day(epoch_day: i64) -> u8 {
    (epoch_day + 4).rem_euclid(7) as u8
}

struct Broken {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    epoch_day: i64,
}

fn break_down(unix: i64) -> Broken {
    let epoch_day = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(epoch_day);
    Broken {
        year,
        month,
        day,
        hour: (secs / 3600) as u32,
        minute: ((secs % 3600) / 60) as u32,
        epoch_day,
    }
}

// ---------------------------------------------------------------- parse

fn parse_value(
    token: &str,
    min: u32,
    max: u32,
    names: Option<&[&str]>,
    name_base: u32,
) -> Result<u32, String> {
    let lower = token.to_ascii_lowercase();
    if let Some(names) = names {
        if let Some(pos) = names.iter().position(|n| *n == lower) {
            return Ok(name_base + pos as u32);
        }
    }
    let value: u32 = token
        .parse()
        .map_err(|_| "invalid cron field value".to_string())?;
    if value < min || value > max {
        return Err("cron field value out of range".into());
    }
    Ok(value)
}

/// Parse one plain field (no L/W/# specials) into a set.
/// Returns (set as sorted values, restricted).
fn parse_field(
    field: &str,
    min: u32,
    max: u32,
    names: Option<&[&str]>,
    name_base: u32,
    allow_question: bool,
) -> Result<(Vec<u32>, bool), String> {
    if field.is_empty() || field.len() > 128 {
        return Err("invalid cron field".into());
    }
    // Quartz `?` ("no specific value") is a day-field
    // spelling only, and only as the whole field; in
    // minute/hour/month it silently meant `*`.
    if field.contains('?') && !(allow_question && field == "?") {
        return Err("'?' is only allowed as a whole day field".into());
    }
    let restricted = field != "*" && field != "?";
    let mut values: Vec<u32> = Vec::new();
    for item in field.split(',') {
        if item.is_empty() || values.len() > 128 {
            return Err("invalid cron field list".into());
        }
        let (base, step) = match item.split_once('/') {
            Some((base, step)) => {
                let step: u32 = step.parse().map_err(|_| "invalid cron step".to_string())?;
                if step == 0 || step > max {
                    return Err("cron step out of range".into());
                }
                (base, step)
            }
            None => (item, 1),
        };
        let (lo, hi) = if base == "*" || base == "?" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            (
                parse_value(a, min, max, names, name_base)?,
                parse_value(b, min, max, names, name_base)?,
            )
        } else {
            let v = parse_value(base, min, max, names, name_base)?;
            // "2/5" means 2..max step 5; bare "2" is just 2.
            if item.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };
        if lo > hi {
            return Err("cron range is reversed".into());
        }
        let mut v = lo;
        while v <= hi {
            values.push(v);
            v += step;
        }
    }
    values.sort_unstable();
    values.dedup();
    if values.is_empty() {
        return Err("cron field selects nothing".into());
    }
    Ok((values, restricted))
}

impl CronExpr {
    pub fn parse(expr: &str) -> Result<CronExpr, String> {
        let trimmed = expr.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CRON_EXPR_BYTES {
            return Err("cron expression empty or too long".into());
        }
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return Err("cron expression must be one line".into());
        }
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            "@reboot" => return Err("@reboot has no schedule to project".into()),
            _ => trimmed,
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err("cron expression needs five fields".into());
        }
        let (minutes, _) = parse_field(fields[0], 0, 59, None, 0, false)?;
        let (hours, _) = parse_field(fields[1], 0, 23, None, 0, false)?;
        let (months, _) = parse_field(fields[3], 1, 12, Some(&MONTH_NAMES), 1, false)?;

        // Day-of-month with L / LW / nW specials.
        let dom_field = fields[2];
        if dom_field.contains('?') && dom_field != "?" {
            return Err("'?' is only allowed as a whole day field".into());
        }
        let dom_restricted = dom_field != "*" && dom_field != "?";
        let mut dom_days = [false; 32];
        let mut dom_last = false;
        let mut dom_last_weekday = false;
        let mut dom_nearest_weekday: Vec<u8> = Vec::new();
        let mut plain_dom: Vec<&str> = Vec::new();
        for item in dom_field.split(',') {
            let upper = item.to_ascii_uppercase();
            if upper == "L" {
                dom_last = true;
            } else if upper == "LW" || upper == "WL" {
                dom_last_weekday = true;
            } else if let Some(day) = upper.strip_suffix('W') {
                let day: u32 = day
                    .parse()
                    .map_err(|_| "invalid nearest-weekday day".to_string())?;
                if !(1..=31).contains(&day) {
                    return Err("nearest-weekday day out of range".into());
                }
                dom_nearest_weekday.push(day as u8);
            } else {
                plain_dom.push(item);
            }
        }
        if !plain_dom.is_empty() {
            let (days, _) = parse_field(&plain_dom.join(","), 1, 31, None, 0, true)?;
            for day in days {
                dom_days[day as usize] = true;
            }
        } else if !dom_last && !dom_last_weekday && dom_nearest_weekday.is_empty() {
            return Err("day-of-month selects nothing".into());
        }

        // Day-of-week with xL / x#n specials; 7 means Sunday.
        let dow_field = fields[4];
        if dow_field.contains('?') && dow_field != "?" {
            return Err("'?' is only allowed as a whole day field".into());
        }
        let dow_restricted = dow_field != "*" && dow_field != "?";
        let mut dow_days = [false; 7];
        let mut dow_last = [false; 7];
        let mut dow_nth: Vec<(u8, u8)> = Vec::new();
        let mut plain_dow: Vec<&str> = Vec::new();
        for item in dow_field.split(',') {
            let upper = item.to_ascii_uppercase();
            if upper == "L" {
                // Bare L in day-of-week is Saturday (Quartz).
                dow_days[6] = true;
            } else if let Some((day, nth)) = upper.split_once('#') {
                let weekday = parse_value(&day.to_ascii_lowercase(), 0, 7, Some(&DOW_NAMES), 0)?;
                let nth: u32 = nth.parse().map_err(|_| "invalid nth-weekday".to_string())?;
                if !(1..=5).contains(&nth) {
                    return Err("nth-weekday out of range".into());
                }
                dow_nth.push(((weekday % 7) as u8, nth as u8));
            } else if let Some(day) = upper.strip_suffix('L') {
                if day.is_empty() {
                    dow_days[6] = true;
                } else {
                    let weekday =
                        parse_value(&day.to_ascii_lowercase(), 0, 7, Some(&DOW_NAMES), 0)?;
                    dow_last[(weekday % 7) as usize] = true;
                }
            } else {
                plain_dow.push(item);
            }
        }
        if !plain_dow.is_empty() {
            let (days, _) = parse_field(&plain_dow.join(","), 0, 7, Some(&DOW_NAMES), 0, true)?;
            for day in days {
                dow_days[(day % 7) as usize] = true;
            }
        } else if !dow_days.iter().any(|&d| d) && !dow_last.iter().any(|&d| d) && dow_nth.is_empty()
        {
            return Err("day-of-week selects nothing".into());
        }
        if dom_nearest_weekday.len() > 8 || dow_nth.len() > 8 {
            return Err("too many cron day specials".into());
        }
        // Restricted means the set actually restricts:
        // `*/1`, `1-31` and `0-6` select every day and
        // must not flip the both-restricted OR rule. A
        // redundant special (`*,L`, `*,5L`) does not
        // change that: the plain set already covers
        // every day, so the field restricts nothing.
        let dom_restricted = dom_restricted && !dom_days[1..=31].iter().all(|&d| d);
        let dow_restricted = dow_restricted && !dow_days.iter().all(|&d| d);

        let mut minute_set = [false; 60];
        for m in minutes {
            minute_set[m as usize] = true;
        }
        let mut hour_set = [false; 24];
        for h in hours {
            hour_set[h as usize] = true;
        }
        let mut month_set = [false; 13];
        for m in months {
            month_set[m as usize] = true;
        }
        Ok(CronExpr {
            minutes: minute_set,
            hours: hour_set,
            months: month_set,
            dom_days,
            dom_last,
            dom_last_weekday,
            dom_nearest_weekday,
            dow_days,
            dow_last,
            dow_nth,
            dom_restricted,
            dow_restricted,
        })
    }

    fn dom_matches(&self, year: i64, month: u32, day: u32, epoch_day: i64) -> bool {
        if !self.dom_restricted {
            return true;
        }
        if self.dom_days[day as usize] {
            return true;
        }
        let dim = days_in_month(year, month);
        if self.dom_last && day == dim {
            return true;
        }
        if self.dom_last_weekday {
            let mut last = dim;
            while matches!(weekday_of_day(epoch_day + i64::from(last - day)), 0 | 6) {
                last -= 1;
            }
            if day == last {
                return true;
            }
        }
        for &target in &self.dom_nearest_weekday {
            let target = u32::from(target).min(dim);
            let weekday = weekday_of_day(epoch_day + i64::from(target) - i64::from(day));
            let adjusted = match weekday {
                6 => {
                    // Saturday: Friday before, unless that
                    // crosses into the previous month.
                    if target == 1 {
                        target + 2
                    } else {
                        target - 1
                    }
                }
                0 => {
                    // Sunday: Monday after, unless that
                    // crosses into the next month.
                    if target == dim {
                        target - 2
                    } else {
                        target + 1
                    }
                }
                _ => target,
            };
            if day == adjusted {
                return true;
            }
        }
        false
    }

    fn dow_matches(&self, year: i64, month: u32, day: u32, epoch_day: i64) -> bool {
        if !self.dow_restricted {
            return true;
        }
        let weekday = weekday_of_day(epoch_day);
        if self.dow_days[weekday as usize] {
            return true;
        }
        if self.dow_last[weekday as usize] && day + 7 > days_in_month(year, month) {
            return true;
        }
        let nth = ((day - 1) / 7 + 1) as u8;
        self.dow_nth
            .iter()
            .any(|&(wd, n)| wd == weekday && n == nth)
    }

    fn day_matches(&self, year: i64, month: u32, day: u32, epoch_day: i64) -> bool {
        let dom = self.dom_matches(year, month, day, epoch_day);
        let dow = self.dow_matches(year, month, day, epoch_day);
        if self.dom_restricted && self.dow_restricted {
            dom || dow
        } else {
            dom && dow
        }
    }

    /// Does this schedule fire at the given instant? Seconds
    /// are ignored (cron granularity is one minute).
    pub fn matches(&self, unix: i64) -> bool {
        let b = break_down(unix);
        self.minutes[b.minute as usize]
            && self.hours[b.hour as usize]
            && self.months[b.month as usize]
            && self.day_matches(b.year, b.month, b.day, b.epoch_day)
    }

    /// Next fire strictly after `after_unix`, or `None` if
    /// the schedule cannot fire within the search horizon
    /// (for example February 30th).
    pub fn next_after(&self, after_unix: i64) -> Option<i64> {
        // Deadline first: near i64::MAX there is no room for
        // a horizon, and computing the start minute first
        // would overflow (panic in debug, wrap to a past
        // fire in release). Every jump below is checked for
        // the same reason.
        let deadline = after_unix.checked_add(SEARCH_HORIZON_SECS)?;
        // Start at the next whole minute. Adding the
        // 1..=60s delta (rather than flooring then adding
        // 60) also works at i64::MIN, where the floored
        // minute itself is unrepresentable.
        let mut t = after_unix.checked_add(60 - after_unix.rem_euclid(60))?;
        while t <= deadline {
            let b = break_down(t);
            if !self.months[b.month as usize] {
                // Jump to the first of next month.
                let (y, m) = if b.month == 12 {
                    (b.year.checked_add(1)?, 1)
                } else {
                    (b.year, b.month + 1)
                };
                t = days_from_civil(y, m, 1).checked_mul(86_400)?;
                continue;
            }
            if !self.day_matches(b.year, b.month, b.day, b.epoch_day) {
                t = b.epoch_day.checked_add(1)?.checked_mul(86_400)?;
                continue;
            }
            if !self.hours[b.hour as usize] {
                t = t.checked_add(i64::from(60 - b.minute) * 60)?;
                continue;
            }
            if !self.minutes[b.minute as usize] {
                t = t.checked_add(60)?;
                continue;
            }
            return Some(t);
        }
        None
    }

    pub fn next_n(&self, after_unix: i64, count: usize) -> Result<Vec<i64>, String> {
        if count == 0 {
            return Err("cron fire count must be at least 1".into());
        }
        if count > MAX_CRON_NEXT {
            return Err("too many cron fires requested".into());
        }
        let mut out = Vec::with_capacity(count);
        let mut cursor = after_unix;
        for _ in 0..count {
            match self.next_after(cursor) {
                Some(fire) => {
                    out.push(fire);
                    cursor = fire;
                }
                None => break,
            }
        }
        Ok(out)
    }

    /// All fires in `(start, start + days]`, capped.
    pub fn fires_in_window(
        &self,
        start_unix: i64,
        days: i64,
        cap: usize,
    ) -> Result<(Vec<i64>, bool), String> {
        if !(1..=MAX_CRON_WINDOW_DAYS).contains(&days) {
            return Err("cron window out of range".into());
        }
        if cap == 0 || cap > MAX_CRON_FIRES {
            return Err("cron fire cap out of range".into());
        }
        let end = start_unix
            .checked_add(days * 86_400)
            .ok_or("cron window overflow")?;
        let mut out = Vec::new();
        let mut cursor = start_unix;
        let mut truncated = false;
        while let Some(fire) = self.next_after(cursor) {
            if fire > end {
                break;
            }
            if out.len() >= cap {
                truncated = true;
                break;
            }
            out.push(fire);
            cursor = fire;
        }
        Ok((out, truncated))
    }

    pub fn gap_stats(&self, start_unix: i64, days: i64) -> Result<CronGapStats, String> {
        let (fires, truncated) = self.fires_in_window(start_unix, days, MAX_CRON_FIRES)?;
        if fires.len() < 2 {
            return Ok(CronGapStats {
                fires: fires.len(),
                min_gap_secs: 0,
                max_gap_secs: 0,
                mean_gap_secs: 0,
                truncated,
            });
        }
        let mut min = i64::MAX;
        let mut max = 0i64;
        let mut total = 0i64;
        for pair in fires.windows(2) {
            let gap = pair[1] - pair[0];
            min = min.min(gap);
            max = max.max(gap);
            total += gap;
        }
        Ok(CronGapStats {
            fires: fires.len(),
            min_gap_secs: min,
            max_gap_secs: max,
            mean_gap_secs: total / (fires.len() as i64 - 1),
            truncated,
        })
    }

    /// Static warnings about schedules that surprise people.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        // Probe from a fixed epoch: if nothing fires in the
        // horizon from 2024, nothing ever fires.
        if self.next_after(1_704_067_200).is_none() {
            out.push("schedule never fires (impossible date combination)".into());
        }
        if self.dom_restricted && self.dow_restricted {
            out.push(
                "both day-of-month and day-of-week are restricted: a day matches if either matches"
                    .into(),
            );
        }
        if self.minutes.iter().all(|&m| m) && self.hours.iter().all(|&h| h) {
            out.push("fires every minute".into());
        }
        if self.dom_restricted && self.dom_days[29] && self.months[2] && !self.months[1] {
            out.push("includes February 29: fires only in leap years".into());
        }
        if self.dom_restricted
            && (self.dom_days[30] || self.dom_days[31])
            && [2usize, 4, 6, 9, 11].iter().any(|&m| self.months[m])
        {
            out.push("day 30/31 does not exist in every selected month".into());
        }
        out
    }

    fn describe_set(values: &[u32], label: impl Fn(u32) -> String, every: &str) -> String {
        match values.len() {
            0 => "never".into(),
            1 => label(values[0]),
            _ => {
                let parts: Vec<String> = values.iter().map(|&v| label(v)).collect();
                if parts.len() > 6 {
                    format!("{every} ({})", parts.join(", "))
                } else {
                    parts.join(", ")
                }
            }
        }
    }

    /// Plain-English description of the schedule.
    pub fn describe(&self) -> String {
        let minutes: Vec<u32> = (0..60).filter(|&m| self.minutes[m as usize]).collect();
        let hours: Vec<u32> = (0..24).filter(|&h| self.hours[h as usize]).collect();
        let time = if minutes.len() == 60 && hours.len() == 24 {
            "every minute".to_string()
        } else if minutes.len() == 1 && hours.len() == 1 {
            format!("at {:02}:{:02}", hours[0], minutes[0])
        } else if minutes.len() == 1 && hours.len() == 24 {
            format!("at minute {} of every hour", minutes[0])
        } else if hours.len() == 1 {
            format!(
                "at minute(s) {} of hour {:02}",
                Self::describe_set(&minutes, |m| m.to_string(), "minutes"),
                hours[0]
            )
        } else {
            format!(
                "at minute(s) {} of hour(s) {}",
                Self::describe_set(&minutes, |m| m.to_string(), "minutes"),
                Self::describe_set(&hours, |h| format!("{h:02}"), "hours")
            )
        };
        let mut day_parts: Vec<String> = Vec::new();
        if self.dom_restricted {
            let days: Vec<u32> = (1..=31).filter(|&d| self.dom_days[d as usize]).collect();
            if !days.is_empty() {
                day_parts.push(format!(
                    "on day(s) {} of the month",
                    Self::describe_set(&days, |d| d.to_string(), "days")
                ));
            }
            if self.dom_last {
                day_parts.push("on the last day of the month".into());
            }
            if self.dom_last_weekday {
                day_parts.push("on the last weekday of the month".into());
            }
            for &day in &self.dom_nearest_weekday {
                day_parts.push(format!("on the weekday nearest day {day}"));
            }
        }
        if self.dow_restricted {
            let days: Vec<u32> = (0..7).filter(|&d| self.dow_days[d as usize]).collect();
            if !days.is_empty() {
                day_parts.push(format!(
                    "on {}",
                    Self::describe_set(&days, |d| DOW_LABELS[d as usize].to_string(), "weekdays")
                ));
            }
            for weekday in 0..7 {
                if self.dow_last[weekday] {
                    day_parts.push(format!("on the last {}", DOW_LABELS[weekday]));
                }
            }
            for &(weekday, nth) in &self.dow_nth {
                let ordinal =
                    ["first", "second", "third", "fourth", "fifth"][(nth as usize - 1).min(4)];
                day_parts.push(format!(
                    "on the {ordinal} {} of the month",
                    DOW_LABELS[weekday as usize]
                ));
            }
        }
        let months: Vec<u32> = (1..=12).filter(|&m| self.months[m as usize]).collect();
        let month_part = if months.len() == 12 {
            String::new()
        } else {
            format!(
                " in {}",
                Self::describe_set(
                    &months,
                    |m| MONTH_LABELS[(m - 1) as usize].to_string(),
                    "months"
                )
            )
        };
        if day_parts.is_empty() {
            format!("{time}, every day{month_part} (UTC)")
        } else {
            let joiner = if self.dom_restricted && self.dow_restricted {
                " or "
            } else {
                ", "
            };
            format!("{time}, {}{month_part} (UTC)", day_parts.join(joiner))
        }
    }

    pub fn report(&self, now_unix: i64, count: usize) -> Result<CronReport, String> {
        let next_fires = self.next_n(now_unix, count)?;
        // Fires per week from a 28-day window (four exact
        // weeks) so weekday schedules average cleanly.
        let (window, truncated) = self.fires_in_window(now_unix, 28, MAX_CRON_FIRES)?;
        // A truncated window (e.g. every-minute schedules hit
        // the fire cap long before 28 days) must not report
        // the capped count as the weekly rate; derive the
        // rate from the observed span instead.
        let fires_per_week_x100 = if truncated && window.len() >= 2 {
            let span = window[window.len() - 1] - window[0];
            if span > 0 {
                (((window.len() as u64 - 1) * 7 * 86_400 * 100) / span as u64)
                    .min(u64::from(u32::MAX)) as u32
            } else {
                (window.len() as u32 * 100) / 4
            }
        } else {
            (window.len() as u32 * 100) / 4
        };
        Ok(CronReport {
            description: self.describe(),
            warnings: self.warnings(),
            next_fires,
            fires_per_week_x100,
        })
    }
}

/// Find minutes where two or more of the given schedules
/// fire together inside the window.
pub fn cron_collisions(
    exprs: &[CronExpr],
    start_unix: i64,
    days: i64,
) -> Result<CronCollisionReport, String> {
    if exprs.is_empty() || exprs.len() > MAX_CRON_COLLISION_EXPRS {
        return Err("cron collision scan needs 1..=32 expressions".into());
    }
    if !(1..=MAX_CRON_WINDOW_DAYS).contains(&days) {
        return Err("cron window out of range".into());
    }
    let mut by_minute: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    let mut total_fires = 0usize;
    let mut truncated = false;
    for (index, expr) in exprs.iter().enumerate() {
        let (fires, hit_cap) = expr.fires_in_window(start_unix, days, MAX_CRON_FIRES)?;
        truncated |= hit_cap;
        total_fires += fires.len();
        for fire in fires {
            by_minute.entry(fire).or_default().push(index);
        }
    }
    let mut collisions: Vec<CronCollision> = by_minute
        .into_iter()
        .filter(|(_, indices)| indices.len() > 1)
        .map(|(at_unix, expr_indices)| CronCollision {
            at_unix,
            expr_indices,
        })
        .collect();
    if collisions.len() > 100 {
        collisions.truncate(100);
        truncated = true;
    }
    Ok(CronCollisionReport {
        window_start_unix: start_unix,
        window_days: days,
        total_fires,
        collisions,
        truncated,
    })
}

/// Parse the entry's text as a cron expression and report
/// on it. Sensitive entries are refused; the expression is
/// never echoed into errors.
pub fn cron_report_for_entry(
    entry: &Entry,
    now_unix: i64,
    count: usize,
) -> Result<CronReport, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never interpreted".into());
    }
    let expr = CronExpr::parse(entry.text.trim())?;
    expr.report(now_unix, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    // 2024-01-01T00:00:00Z was a Monday.
    const JAN1_2024: i64 = 1_704_067_200;

    fn ts(year: i64, month: u32, day: u32, hour: u32, minute: u32) -> i64 {
        days_from_civil(year, month, day) * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60
    }

    #[test]
    fn civil_roundtrip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (2024, 2, 29),
            (2000, 3, 1),
            (1900, 3, 1),
            (2100, 12, 31),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(weekday_of_day(days_from_civil(2024, 1, 1)), 1); // Monday
        assert_eq!(weekday_of_day(0), 4); // Thursday
    }

    #[test]
    fn daily_schedule_next() {
        let expr = CronExpr::parse("30 9 * * *").unwrap();
        assert_eq!(expr.next_after(JAN1_2024), Some(ts(2024, 1, 1, 9, 30)));
        assert_eq!(
            expr.next_after(ts(2024, 1, 1, 9, 30)),
            Some(ts(2024, 1, 2, 9, 30))
        );
        assert!(expr.matches(ts(2024, 6, 15, 9, 30)));
        assert!(!expr.matches(ts(2024, 6, 15, 9, 31)));
    }

    #[test]
    fn weekday_names_and_ranges() {
        let expr = CronExpr::parse("0 9 * * mon-fri").unwrap();
        // Friday 2024-01-05 10:00 -> Monday 2024-01-08 09:00.
        assert_eq!(
            expr.next_after(ts(2024, 1, 5, 10, 0)),
            Some(ts(2024, 1, 8, 9, 0))
        );
        let sunday = CronExpr::parse("0 0 * * 7").unwrap();
        assert_eq!(sunday.next_after(JAN1_2024), Some(ts(2024, 1, 7, 0, 0)));
    }

    #[test]
    fn steps_and_lists() {
        let expr = CronExpr::parse("*/15 9-17/2 * * *").unwrap();
        assert_eq!(
            expr.next_after(ts(2024, 1, 1, 9, 7)),
            Some(ts(2024, 1, 1, 9, 15))
        );
        assert_eq!(
            expr.next_after(ts(2024, 1, 1, 17, 45)),
            Some(ts(2024, 1, 2, 9, 0))
        );
        let listed = CronExpr::parse("5,25,45 * * * *").unwrap();
        assert_eq!(
            listed.next_after(ts(2024, 1, 1, 0, 26)),
            Some(ts(2024, 1, 1, 0, 45))
        );
    }

    #[test]
    fn dom_dow_or_semantics() {
        // 1st of month OR Monday.
        let expr = CronExpr::parse("0 0 1 * mon").unwrap();
        // Tuesday 2024-01-02 -> Monday 2024-01-08 (not Feb 1).
        assert_eq!(
            expr.next_after(ts(2024, 1, 2, 0, 0)),
            Some(ts(2024, 1, 8, 0, 0))
        );
        assert!(expr.warnings().iter().any(|w| w.contains("either matches")));
    }

    #[test]
    fn leap_day_and_impossible_dates() {
        let leap = CronExpr::parse("0 12 29 feb *").unwrap();
        assert_eq!(
            leap.next_after(ts(2025, 3, 1, 0, 0)),
            Some(ts(2028, 2, 29, 12, 0))
        );
        let impossible = CronExpr::parse("0 0 30 2 *").unwrap();
        assert_eq!(impossible.next_after(JAN1_2024), None);
        assert!(impossible
            .warnings()
            .iter()
            .any(|w| w.contains("never fires")));
    }

    #[test]
    fn last_and_nth_weekday_specials() {
        let last_friday = CronExpr::parse("0 17 * * 5L").unwrap();
        // Last Friday of Jan 2024 is the 26th.
        assert_eq!(
            last_friday.next_after(JAN1_2024),
            Some(ts(2024, 1, 26, 17, 0))
        );
        let second_tuesday = CronExpr::parse("0 9 * * tue#2").unwrap();
        assert_eq!(
            second_tuesday.next_after(JAN1_2024),
            Some(ts(2024, 1, 9, 9, 0))
        );
        let last_day = CronExpr::parse("0 0 L * *").unwrap();
        assert_eq!(last_day.next_after(JAN1_2024), Some(ts(2024, 1, 31, 0, 0)));
        assert_eq!(
            last_day.next_after(ts(2024, 2, 1, 0, 0)),
            Some(ts(2024, 2, 29, 0, 0))
        );
    }

    #[test]
    fn nearest_weekday_special() {
        // 15W: June 2024, the 15th is a Saturday -> Friday 14th.
        let expr = CronExpr::parse("0 9 15W 6 *").unwrap();
        assert_eq!(expr.next_after(JAN1_2024), Some(ts(2024, 6, 14, 9, 0)));
        // 1W: Sep 2024, the 1st is a Sunday -> Monday 2nd.
        let expr = CronExpr::parse("0 9 1W 9 *").unwrap();
        assert_eq!(expr.next_after(JAN1_2024), Some(ts(2024, 9, 2, 9, 0)));
    }

    #[test]
    fn aliases() {
        assert_eq!(
            CronExpr::parse("@daily").unwrap().next_after(JAN1_2024),
            Some(ts(2024, 1, 2, 0, 0))
        );
        assert_eq!(
            CronExpr::parse("@hourly").unwrap().next_after(JAN1_2024),
            Some(ts(2024, 1, 1, 1, 0))
        );
        assert!(CronExpr::parse("@reboot").is_err());
        assert!(CronExpr::parse("@sometimes").is_err());
    }

    #[test]
    fn invalid_expressions_refused_without_echo() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "61 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-2 * * * *",
            "x * * * *",
            "* * * * mon#6",
            "* * 32W * *",
            "0 0 * * *\n0 0 * * *",
        ] {
            let err = CronExpr::parse(bad).unwrap_err();
            assert!(!err.contains(bad) || bad.is_empty(), "{bad}: {err}");
        }
        assert!(CronExpr::parse(&"* ".repeat(200)).is_err());
    }

    #[test]
    fn describe_and_report() {
        let expr = CronExpr::parse("30 9 * * mon-fri").unwrap();
        let description = expr.describe();
        assert!(description.contains("09:30"), "{description}");
        assert!(description.contains("Monday"), "{description}");
        let report = expr.report(JAN1_2024, 3).unwrap();
        assert_eq!(report.next_fires.len(), 3);
        assert_eq!(report.fires_per_week_x100, 500);
        assert!(expr.report(JAN1_2024, MAX_CRON_NEXT + 1).is_err());
    }

    #[test]
    fn gap_stats_and_windows() {
        let hourly = CronExpr::parse("0 * * * *").unwrap();
        let stats = hourly.gap_stats(JAN1_2024, 2).unwrap();
        assert_eq!(stats.fires, 48);
        assert_eq!(stats.min_gap_secs, 3600);
        assert_eq!(stats.max_gap_secs, 3600);
        assert!(hourly.gap_stats(JAN1_2024, 0).is_err());
        assert!(hourly.gap_stats(JAN1_2024, 400).is_err());
        let every_minute = CronExpr::parse("* * * * *").unwrap();
        let (fires, truncated) = every_minute.fires_in_window(JAN1_2024, 30, 100).unwrap();
        assert_eq!(fires.len(), 100);
        assert!(truncated);
    }

    #[test]
    fn collisions_found() {
        let a = CronExpr::parse("0 9 * * mon").unwrap();
        let b = CronExpr::parse("0 9 * * *").unwrap();
        let c = CronExpr::parse("30 9 * * *").unwrap();
        let report = cron_collisions(&[a, b, c], JAN1_2024, 14).unwrap();
        assert_eq!(report.collisions.len(), 2); // two Mondays
        assert_eq!(report.collisions[0].expr_indices, vec![0, 1]);
        assert!(cron_collisions(&[], JAN1_2024, 7).is_err());
    }

    #[test]
    fn next_after_i64_extremes_do_not_overflow() {
        let every_minute = CronExpr::parse("* * * * *").unwrap();
        assert_eq!(every_minute.next_after(i64::MAX), None);
        assert_eq!(every_minute.next_after(i64::MAX - 1000), None);
        let daily = CronExpr::parse("30 9 * * *").unwrap();
        assert_eq!(daily.next_after(i64::MAX), None);
        assert!(daily.next_n(i64::MAX, 3).unwrap().is_empty());
        assert!(daily.fires_in_window(i64::MAX, 1, 10).is_err());
        assert!(daily.report(i64::MAX, 1).is_err());
        // The low extreme still resolves without wrapping.
        let first = every_minute.next_after(i64::MIN).unwrap();
        assert!(first > i64::MIN);
        assert!(every_minute.matches(first));
        assert_eq!(daily.next_after(i64::MIN).map(|t| t > i64::MIN), Some(true));
    }

    #[test]
    fn feb29_across_non_leap_century() {
        // 2100 is not a leap year: after 2096 the next
        // February 29 is 2104, beyond a five-year horizon.
        let leap = CronExpr::parse("0 0 29 feb *").unwrap();
        assert_eq!(
            leap.next_after(ts(2097, 3, 1, 0, 0)),
            Some(ts(2104, 2, 29, 0, 0))
        );
    }

    #[test]
    fn report_rate_not_capped_by_truncated_window() {
        let every_minute = CronExpr::parse("* * * * *").unwrap();
        let report = every_minute.report(JAN1_2024, 1).unwrap();
        assert_eq!(report.fires_per_week_x100, 10_080 * 100);
    }

    #[test]
    fn entry_wrapper_refuses_sensitive() {
        let entry = |text: &str, sensitive: bool| Entry {
            id: 3,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        };
        let report = cron_report_for_entry(&entry("0 9 * * mon-fri", false), JAN1_2024, 2).unwrap();
        assert_eq!(report.next_fires.len(), 2);
        assert!(cron_report_for_entry(&entry("0 9 * * mon-fri", true), JAN1_2024, 2).is_err());
        assert!(
            cron_report_for_entry(&entry("api_key = abc123secret", false), JAN1_2024, 2).is_err()
        );
    }
}
