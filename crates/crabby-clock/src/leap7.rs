//! Leap-7 depth: sidereal time and the equation of time
//! (with analemma points), timestamp interchange
//! (RFC 3339 / RFC 2822 / ISO 8601 durations, ordinal and
//! week-date formatting), a five-field cron expression
//! parser with next-fire search, jet-lag / circadian
//! planning helpers and shift-roster expansion, alternative
//! time scales (TAI leap-second table, GPS week/seconds,
//! NTP eras, Swatch beats, French decimal time, binary and
//! hexadecimal clock faces), and harmonic tide prediction
//! from user-supplied constituents.
//!
//! Everything is pure and deterministic: callers pass
//! instants in, hostile inputs (oversized text, invalid
//! dates, non-finite floats, overflow-sized counts) are
//! refused or capped instead of panicking, and every list
//! result is bounded. Honest limits: sidereal/equation-of
//! -time figures are the standard low-precision astronomical
//! approximations (arcminutes, not arcseconds); the TAI
//! table is the IERS leap-second history through the last
//! announced leap second (2016-12-31) — a future leap second
//! needs a table update; jet-lag/circadian outputs are
//! planning heuristics, not medical advice; tide prediction
//! is only as good as the constituents supplied (no station
//! database is bundled); cron uses fixed UTC offsets (no
//! time-zone database — a wall time in a DST gap/fold still
//! needs `dst::resolve_local`).

use crate::planner::CivilDate;
use crate::time::{
    checked_unix_from_civil, civil_from_unix, day_of_year, iso_week_date, Civil, MAX_OFFSET_MIN,
    MIN_OFFSET_MIN, MONTHS, WEEKDAYS_SHORT,
};

/// Longest timestamp / cron text accepted.
pub const MAX_TIMESTAMP_CHARS: usize = 128;
/// Most occurrences one cron query returns.
pub const MAX_CRON_OCCURRENCES: usize = 256;
/// Cron next-fire search bound: just over five years of
/// minutes, so a Feb-29 schedule always resolves.
pub const MAX_CRON_SEARCH_MINUTES: i64 = 5 * 366 * 24 * 60;
/// Most days in a jet-lag adjustment plan.
pub const MAX_JETLAG_DAYS: usize = 30;
/// Most days one roster expansion returns.
pub const MAX_ROSTER_DAYS: usize = 732;
/// Most harmonic constituents in a tide model.
pub const MAX_TIDE_CONSTITUENTS: usize = 64;
/// Most extrema one tide query returns.
pub const MAX_TIDE_EXTREMA: usize = 512;

fn valid_offset(offset_min: i32) -> bool {
    (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
}

// ---------- Sidereal time, equation of time, analemma ----------

/// Length of a sidereal day in mean solar seconds.
pub const SIDEREAL_DAY_SECS: f64 = 86_164.0905;

/// Julian date for a Unix instant (fractional).
pub fn julian_date(unix_secs: f64) -> Option<f64> {
    unix_secs
        .is_finite()
        .then_some(unix_secs / 86_400.0 + 2_440_587.5)
}

/// Greenwich mean sidereal time in degrees, `[0, 360)`.
/// Low-precision IAU-style polynomial (arcminute class over
/// 1900–2100); `None` for non-finite / absurd instants.
pub fn gmst_deg(unix_secs: i64) -> Option<f64> {
    if !(-4_102_444_800..=4_102_444_800).contains(&unix_secs) {
        return None; // roughly 1840..=2100
    }
    let jd = julian_date(unix_secs as f64)?;
    let t = (jd - 2_451_545.0) / 36_525.0;
    let gmst = 280.460_618_37 + 360.985_647_366_29 * (jd - 2_451_545.0) + 0.000_387_933 * t * t
        - t * t * t / 38_710_000.0;
    Some(gmst.rem_euclid(360.0))
}

/// Local mean sidereal time in degrees for a longitude
/// (degrees east, `[-180, 180]`).
pub fn lmst_deg(unix_secs: i64, longitude_deg: f64) -> Option<f64> {
    if !longitude_deg.is_finite() || !(-180.0..=180.0).contains(&longitude_deg) {
        return None;
    }
    Some((gmst_deg(unix_secs)? + longitude_deg).rem_euclid(360.0))
}

/// GMST as a clock reading `(hours, minutes, seconds)`.
pub fn gmst_hms(unix_secs: i64) -> Option<(u32, u32, f64)> {
    let total_secs = gmst_deg(unix_secs)? / 15.0 * 3600.0;
    let h = (total_secs / 3600.0) as u32 % 24;
    let m = ((total_secs % 3600.0) / 60.0) as u32;
    let s = total_secs % 60.0;
    Some((h, m, s))
}

/// Solar declination in degrees for a day of year
/// (Cooper's approximation, ±0.5° class).
pub fn solar_declination_deg(day_of_year: u32) -> Option<f64> {
    if !(1..=366).contains(&day_of_year) {
        return None;
    }
    let angle = 360.0 / 365.0 * (day_of_year as f64 + 10.0);
    Some(-23.44 * angle.to_radians().cos())
}

/// Equation of time in minutes for a day of year: apparent
/// solar time minus mean solar time (so apparent = mean +
/// EoT). NOAA fractional-year approximation, ~±30 s class.
pub fn equation_of_time_min(day_of_year: u32) -> Option<f64> {
    if !(1..=366).contains(&day_of_year) {
        return None;
    }
    let gamma = 2.0 * std::f64::consts::PI / 365.0 * (day_of_year as f64 - 1.0);
    Some(
        229.18
            * (0.000_075 + 0.001_868 * gamma.cos()
                - 0.032_077 * gamma.sin()
                - 0.014_615 * (2.0 * gamma).cos()
                - 0.040_849 * (2.0 * gamma).sin()),
    )
}

/// Equation of time at an instant (UTC day of year).
pub fn equation_of_time_at(unix_secs: i64) -> Option<f64> {
    let civil = civil_from_unix(unix_secs, 0);
    equation_of_time_min(day_of_year(civil.year, civil.month, civil.day)?)
}

/// One analemma point: `(equation_of_time_min,
/// declination_deg)` for a day of year — the figure-eight
/// traced by the Sun at a fixed mean time.
pub fn analemma_point(day_of_year: u32) -> Option<(f64, f64)> {
    Some((
        equation_of_time_min(day_of_year)?,
        solar_declination_deg(day_of_year)?,
    ))
}

/// Local apparent solar time in minutes after local mean
/// midnight, given mean minutes and the day of year.
/// Result may fall outside `[0, 1440)` by the EoT amount;
/// callers wrap as needed.
pub fn apparent_solar_minutes(mean_minutes: f64, day_of_year: u32) -> Option<f64> {
    if !mean_minutes.is_finite() {
        return None;
    }
    Some(mean_minutes + equation_of_time_min(day_of_year)?)
}

/// Days in the tropical year / sidereal year (mean values).
pub const TROPICAL_YEAR_DAYS: f64 = 365.242_19;
pub const SIDEREAL_YEAR_DAYS: f64 = 365.256_36;

// ---------- Timestamp interchange ----------

/// Parsed RFC 3339 timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rfc3339 {
    pub unix_secs: i64,
    pub nanos: u32,
    pub offset_min: i32,
}

/// Format an instant as RFC 3339 at a fixed offset,
/// e.g. `2026-12-18T15:14:11-05:00` (`Z` for UTC when
/// `z_for_utc` is set). Years outside 0000..=9999 are
/// refused (RFC 3339 has no signed-year form here).
pub fn format_rfc3339(unix_secs: i64, offset_min: i32, z_for_utc: bool) -> Option<String> {
    if !valid_offset(offset_min) {
        return None;
    }
    let c = civil_from_unix(unix_secs, offset_min);
    if !(0..=9999).contains(&c.year) {
        return None;
    }
    let zone = if offset_min == 0 && z_for_utc {
        "Z".to_string()
    } else {
        let sign = if offset_min < 0 { '-' } else { '+' };
        let abs = offset_min.unsigned_abs() as i32;
        format!("{sign}{:02}:{:02}", abs / 60, abs % 60)
    };
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{zone}",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    ))
}

/// Parse an RFC 3339 timestamp: `YYYY-MM-DD[Tt ]HH:MM:SS`
/// with optional fractional seconds and a mandatory zone
/// (`Z`/`z` or `±HH:MM`). Leap second `:60` is rejected,
/// matching the rest of the crate. `-00:00` is rejected too:
/// RFC 3339 defines it as "local offset unknown", so reading
/// it as UTC would fabricate an instant.
pub fn parse_rfc3339(text: &str) -> Option<Rfc3339> {
    let text = text.trim();
    if text.len() > MAX_TIMESTAMP_CHARS || text.len() < 20 {
        return None;
    }
    let bytes = text.as_bytes();
    let digit = |i: usize| -> Option<u32> {
        bytes
            .get(i)
            .and_then(|b| b.is_ascii_digit().then_some((b - b'0') as u32))
    };
    let num2 = |i: usize| -> Option<u32> { Some(digit(i)? * 10 + digit(i + 1)?) };
    let year = (digit(0)? * 1000 + digit(1)? * 100 + digit(2)? * 10 + digit(3)?) as i64;
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let month = num2(5)?;
    let day = num2(8)?;
    if !matches!(bytes.get(10), Some(b'T') | Some(b't') | Some(b' ')) {
        return None;
    }
    let hour = num2(11)?;
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
        return None;
    }
    let minute = num2(14)?;
    let second = num2(17)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut idx = 19;
    let mut nanos: u32 = 0;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        let mut scale: u32 = 100_000_000;
        while let Some(d) = digit(idx) {
            if scale > 0 {
                nanos += d * scale;
                scale /= 10;
            }
            idx += 1;
            if idx - start > 18 {
                return None;
            }
        }
        if idx == start {
            return None;
        }
    }
    let offset_min = match bytes.get(idx) {
        Some(b'Z') | Some(b'z') => {
            idx += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let oh = num2(idx + 1)?;
            if bytes.get(idx + 3) != Some(&b':') {
                return None;
            }
            let om = num2(idx + 4)?;
            if oh > 23 || om > 59 {
                return None;
            }
            idx += 6;
            let total = (oh * 60 + om) as i32;
            if *sign == b'-' && total == 0 {
                return None; // -00:00 = unknown offset, not UTC
            }
            if *sign == b'-' {
                -total
            } else {
                total
            }
        }
        _ => return None,
    };
    if idx != text.len() || !valid_offset(offset_min) {
        return None;
    }
    let civil = Civil {
        year,
        month,
        day,
        hour,
        minute,
        second,
        weekday: 0,
    };
    let unix_secs = checked_unix_from_civil(&civil, offset_min)?;
    Some(Rfc3339 {
        unix_secs,
        nanos,
        offset_min,
    })
}

/// Format an instant as an RFC 2822 date-time (email
/// `Date:` header form) at a fixed offset.
pub fn format_rfc2822(unix_secs: i64, offset_min: i32) -> Option<String> {
    if !valid_offset(offset_min) {
        return None;
    }
    let c = civil_from_unix(unix_secs, offset_min);
    if !(0..=9999).contains(&c.year) {
        return None;
    }
    let sign = if offset_min < 0 { '-' } else { '+' };
    let abs = offset_min.unsigned_abs() as i32;
    Some(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        WEEKDAYS_SHORT[c.weekday as usize],
        c.day,
        &MONTHS[(c.month - 1) as usize][..3],
        c.year,
        c.hour,
        c.minute,
        c.second,
        abs / 60,
        abs % 60
    ))
}

/// Parse an RFC 2822 date-time. Accepts an optional weekday
/// prefix (not cross-checked, per RFC 2822 receiver
/// guidance), 2-digit years (00-49 -> 2000s, 50-99 -> 1900s),
/// optional seconds, numeric zones and the named zones
/// UT/GMT/Z and the US zone abbreviations. Month, weekday
/// and zone names are case-insensitive (RFC 5322). Field
/// shapes are strict: signed or over-long numbers
/// (`-001` as a year, `+15` as a day, `00015`) are refused
/// instead of being read as plausible dates, and `-0000`
/// (RFC 5322: local offset unknown) is refused rather than
/// read as UTC. Comments and folding whitespace are not
/// supported.
pub fn parse_rfc2822(text: &str) -> Option<Rfc3339> {
    let text = text.trim();
    if text.len() > MAX_TIMESTAMP_CHARS {
        return None;
    }
    // Unsigned decimal field of 1..=max_len digits, no sign.
    let digits = |field: &str, max_len: usize| -> Option<u32> {
        if field.is_empty() || field.len() > max_len || !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        field.parse().ok()
    };
    let body = match text.split_once(',') {
        Some((weekday, rest)) => {
            let weekday = weekday.trim();
            if !WEEKDAYS_SHORT
                .iter()
                .any(|w| w.eq_ignore_ascii_case(weekday))
            {
                return None;
            }
            rest.trim()
        }
        None => text,
    };
    let parts: Vec<&str> = body.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    let day = digits(parts[0], 2)?;
    let month = MONTHS
        .iter()
        .position(|m| m[..3].eq_ignore_ascii_case(parts[1]))? as u32
        + 1;
    let year = match parts[2].len() {
        2 => {
            let y = digits(parts[2], 2)? as i64;
            if y <= 49 {
                2000 + y
            } else {
                1900 + y
            }
        }
        4 => digits(parts[2], 4)? as i64,
        _ => return None,
    };
    let time: Vec<&str> = parts[3].split(':').collect();
    if time.len() != 2 && time.len() != 3 {
        return None;
    }
    let hour = digits(time[0], 2)?;
    let minute = digits(time[1], 2)?;
    let second = if time.len() == 3 {
        digits(time[2], 2)?
    } else {
        0
    };
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let zone = parts[4];
    let offset_min = if zone.len() == 5
        && (zone.starts_with('+') || zone.starts_with('-'))
        && zone[1..].bytes().all(|b| b.is_ascii_digit())
    {
        if zone == "-0000" {
            return None; // unknown local offset, not UTC
        }
        let oh: i32 = zone[1..3].parse().ok()?;
        let om: i32 = zone[3..5].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        let total = oh * 60 + om;
        if zone.starts_with('-') {
            -total
        } else {
            total
        }
    } else {
        match zone.to_ascii_uppercase().as_str() {
            "UT" | "GMT" | "Z" => 0,
            "EST" => -5 * 60,
            "EDT" => -4 * 60,
            "CST" => -6 * 60,
            "CDT" => -5 * 60,
            "MST" => -7 * 60,
            "MDT" => -6 * 60,
            "PST" => -8 * 60,
            "PDT" => -7 * 60,
            _ => return None,
        }
    };
    if !valid_offset(offset_min) {
        return None;
    }
    let civil = Civil {
        year,
        month,
        day,
        hour,
        minute,
        second,
        weekday: 0,
    };
    let unix_secs = checked_unix_from_civil(&civil, offset_min)?;
    Some(Rfc3339 {
        unix_secs,
        nanos: 0,
        offset_min,
    })
}

/// ISO 8601 ordinal date `YYYY-DDD`.
pub fn format_ordinal_date(date: CivilDate) -> Option<String> {
    if !(0..=9999).contains(&date.year) {
        return None;
    }
    Some(format!(
        "{:04}-{:03}",
        date.year,
        day_of_year(date.year, date.month, date.day)?
    ))
}

/// ISO 8601 week date `YYYY-Www-D`.
pub fn format_week_date(date: CivilDate) -> Option<String> {
    let (iso_year, week, weekday) = iso_week_date(date.year, date.month, date.day)?;
    if !(0..=9999).contains(&iso_year) {
        return None;
    }
    Some(format!("{iso_year:04}-W{week:02}-{weekday}"))
}

/// ISO 8601 duration: a sign plus weeks/days/time parts.
/// Calendar years/months are deliberately excluded (their
/// length depends on the anchor date); `P1Y` is refused
/// rather than silently approximated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IsoDuration {
    pub negative: bool,
    pub weeks: u64,
    pub days: u64,
    pub hours: u64,
    pub minutes: u64,
    pub seconds: u64,
}

impl IsoDuration {
    /// Total signed seconds, checked.
    pub fn total_seconds(self) -> Option<i64> {
        let secs = self
            .weeks
            .checked_mul(7 * 86_400)?
            .checked_add(self.days.checked_mul(86_400)?)?
            .checked_add(self.hours.checked_mul(3600)?)?
            .checked_add(self.minutes.checked_mul(60)?)?
            .checked_add(self.seconds)?;
        if self.negative {
            // Magnitude 2^63 is representable only as i64::MIN;
            // format_iso_duration(i64::MIN) must parse back.
            if secs == (i64::MAX as u64) + 1 {
                return Some(i64::MIN);
            }
            i64::try_from(secs).ok().map(|v| -v)
        } else {
            i64::try_from(secs).ok()
        }
    }

    /// Canonical form: weeks are folded into days (ISO 8601
    /// forbids mixing weeks with other components), zero is
    /// `PT0S`.
    pub fn format(self) -> Option<String> {
        let total = self.total_seconds()?;
        Some(format_iso_duration(total))
    }
}

pub fn format_iso_duration(total_seconds: i64) -> String {
    if total_seconds == 0 {
        return "PT0S".to_string();
    }
    let sign = if total_seconds < 0 { "-" } else { "" };
    let abs = total_seconds.unsigned_abs();
    let days = abs / 86_400;
    let hours = (abs % 86_400) / 3600;
    let minutes = (abs % 3600) / 60;
    let seconds = abs % 60;
    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || minutes > 0 || seconds > 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes > 0 {
            out.push_str(&format!("{minutes}M"));
        }
        if seconds > 0 {
            out.push_str(&format!("{seconds}S"));
        }
    }
    out
}

/// Parse an ISO 8601 duration (`P1W`, `P3DT4H5M6S`, `-PT15M`,
/// …). Components must be in order, each at most once;
/// fractional values and year/month components are refused.
pub fn parse_iso_duration(text: &str) -> Option<IsoDuration> {
    let text = text.trim();
    if text.len() > MAX_TIMESTAMP_CHARS || text.is_empty() {
        return None;
    }
    let (negative, rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let body = rest.strip_prefix('P')?;
    if body.is_empty() {
        return None;
    }
    let (date_part, time_part) = match body.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return None;
            }
            (d, Some(t))
        }
        None => (body, None),
    };
    let mut dur = IsoDuration {
        negative,
        ..Default::default()
    };
    let mut seen_any = false;
    let mut seen_weeks = false;
    let mut seen_days = false;
    // Date part: W then D, in order.
    let mut last_rank = 0u8;
    let mut chars = date_part.char_indices().peekable();
    let mut number_start: Option<usize> = None;
    for (i, ch) in &mut chars {
        if ch.is_ascii_digit() {
            if number_start.is_none() {
                number_start = Some(i);
            }
            continue;
        }
        let start = number_start.take()?;
        let value: u64 = date_part[start..i].parse().ok()?;
        let rank = match ch {
            'W' => 1,
            'D' => 2,
            _ => return None,
        };
        if rank <= last_rank {
            return None;
        }
        last_rank = rank;
        match ch {
            'W' => {
                dur.weeks = value;
                seen_weeks = true;
            }
            _ => {
                dur.days = value;
                seen_days = true;
            }
        }
        seen_any = true;
    }
    if number_start.is_some() {
        return None;
    }
    if let Some(time_part) = time_part {
        let mut last_rank = 0u8;
        let mut number_start: Option<usize> = None;
        for (i, ch) in time_part.char_indices() {
            if ch.is_ascii_digit() {
                if number_start.is_none() {
                    number_start = Some(i);
                }
                continue;
            }
            let start = number_start.take()?;
            let value: u64 = time_part[start..i].parse().ok()?;
            let rank = match ch {
                'H' => 1,
                'M' => 2,
                'S' => 3,
                _ => return None,
            };
            if rank <= last_rank {
                return None;
            }
            last_rank = rank;
            match ch {
                'H' => dur.hours = value,
                'M' => dur.minutes = value,
                _ => dur.seconds = value,
            }
            seen_any = true;
        }
        if number_start.is_some() {
            return None;
        }
    }
    // Weeks must stand alone (ISO 8601), even when either
    // component is zero: `P0W1D`, `P1W0D` and `P0WT1H`
    // all mix forms. Presence, not value, decides.
    if seen_weeks && (seen_days || time_part.is_some()) {
        return None;
    }
    if dur.total_seconds() == Some(0) {
        dur.negative = false; // no negative zero
    }
    seen_any.then_some(dur)
}

// ---------- Cron expressions ----------

/// Parsed five-field cron expression (minute hour
/// day-of-month month day-of-week). Each field is a bitmask;
/// day-of-week bit 0 is Sunday. `dom_restricted` /
/// `dow_restricted` drive the Vixie OR rule: when both are
/// restricted, a day matches if either field matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronExpr {
    pub minutes: u64,
    pub hours: u32,
    pub days_of_month: u32,
    pub months: u16,
    pub days_of_week: u8,
    pub dom_restricted: bool,
    pub dow_restricted: bool,
}

const MONTH_NAMES: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const DOW_NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

fn cron_value(text: &str, names: Option<&[&str]>, name_base: u32) -> Option<u32> {
    // Digits only: `+5` is not a cron value.
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = text.parse::<u32>() {
            return Some(v);
        }
        return None;
    }
    let upper = text.to_ascii_uppercase();
    names?
        .iter()
        .position(|n| *n == upper)
        .map(|i| i as u32 + name_base)
}

/// Parse one cron field into a bitmask (bit v set = value v
/// selected). Supports `*`, `a`, `a-b`, `*/n`, `a-b/n`,
/// `a/n` (Vixie: a-max/n) and comma lists.
fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    names: Option<&[&str]>,
    name_base: u32,
) -> Option<u64> {
    if field.is_empty() || field.len() > 64 {
        return None;
    }
    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return None;
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (r, s.parse::<u32>().ok()?)
            }
            None => (part, 1),
        };
        if step == 0 || step > 1000 {
            return None;
        }
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                cron_value(a, names, name_base)?,
                cron_value(b, names, name_base)?,
            )
        } else {
            let v = cron_value(range, names, name_base)?;
            if part.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };
        if lo < min || hi > max || lo > hi {
            return None;
        }
        let mut v = lo;
        while v <= hi {
            mask |= 1u64 << v;
            v += step;
        }
    }
    Some(mask)
}

fn cron_field_is_star(field: &str) -> bool {
    if field == "*" {
        return true;
    }
    match field.strip_prefix("*/") {
        Some(step) => {
            !step.is_empty()
                && step.bytes().all(|b| b.is_ascii_digit())
                && step.parse::<u32>().map_or(false, |v| v == 1)
        }
        None => false,
    }
}

/// Parse a five-field cron expression. Day-of-week accepts
/// 0–7 (0 and 7 are Sunday) and SUN–SAT; month accepts
/// 1–12 and JAN–DEC. `@daily`-style nicknames are expanded.
pub fn parse_cron(text: &str) -> Option<CronExpr> {
    let text = text.trim();
    if text.len() > MAX_TIMESTAMP_CHARS {
        return None;
    }
    let expanded = match text {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        other => other,
    };
    let fields: Vec<&str> = expanded.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let minutes = parse_cron_field(fields[0], 0, 59, None, 0)?;
    let hours = parse_cron_field(fields[1], 0, 23, None, 0)? as u32;
    let days_of_month = parse_cron_field(fields[2], 1, 31, None, 0)? as u32;
    let months = parse_cron_field(fields[3], 1, 12, Some(&MONTH_NAMES), 1)? as u16;
    let mut dow_mask = parse_cron_field(fields[4], 0, 7, Some(&DOW_NAMES), 0)?;
    if dow_mask & (1 << 7) != 0 {
        dow_mask |= 1; // 7 folds to Sunday
        dow_mask &= !(1 << 7);
    }
    Some(CronExpr {
        minutes,
        hours,
        days_of_month,
        months,
        days_of_week: dow_mask as u8,
        // `*/1` selects every value and, like Vixie cron's
        // star flag, does not restrict the field; treating
        // it as restricted would flip the DOM/DOW OR rule
        // (`0 0 */1 * MON` must fire Mondays, not daily).
        dom_restricted: !cron_field_is_star(fields[2]),
        dow_restricted: !cron_field_is_star(fields[4]),
    })
}

impl CronExpr {
    /// Does this expression fire at the given local civil
    /// minute? Seconds are ignored (cron fires at :00).
    pub fn matches(&self, civil: &Civil) -> bool {
        // A hand-built civil with out-of-range fields (or a
        // weekday that disagrees with the date) never
        // matches; shifting a mask by minute 64 / hour 32 /
        // weekday 8 would panic in debug and wrap in release.
        if civil.minute > 59
            || civil.hour > 23
            || !crate::time::is_valid_date(civil.year, civil.month, civil.day)
            || civil.weekday
                != crate::time::weekday_from_days(crate::time::days_from_civil(
                    civil.year,
                    civil.month,
                    civil.day,
                ))
        {
            return false;
        }
        if self.minutes & (1u64 << civil.minute) == 0
            || self.hours & (1u32 << civil.hour) == 0
            || self.months & (1u16 << civil.month) == 0
        {
            return false;
        }
        let dom_ok = self.days_of_month & (1u32 << civil.day) != 0;
        let dow_ok = self.days_of_week & (1u8 << civil.weekday) != 0;
        match (self.dom_restricted, self.dow_restricted) {
            (true, true) => dom_ok || dow_ok,
            (true, false) => dom_ok,
            (false, true) => dow_ok,
            (false, false) => true,
        }
    }

    /// Next fire time strictly after `after_unix`, evaluated
    /// at a fixed UTC offset. Minute-stepping search bounded
    /// by [`MAX_CRON_SEARCH_MINUTES`]; `None` when nothing
    /// fires in that window (e.g. `0 0 31 2 *`).
    pub fn next_after(&self, after_unix: i64, offset_min: i32) -> Option<i64> {
        if !valid_offset(offset_min) {
            return None;
        }
        // First whole minute strictly after `after_unix`.
        let mut candidate = after_unix
            .checked_div_euclid(60)?
            .checked_add(1)?
            .checked_mul(60)?;
        let deadline = candidate.checked_add(MAX_CRON_SEARCH_MINUTES * 60)?;
        while candidate <= deadline {
            let civil = civil_from_unix(candidate, offset_min);
            if self.matches(&civil) {
                return Some(candidate);
            }
            // Skip ahead when the month/day cannot match:
            // jump to the next local midnight. This keeps a
            // five-year search fast without changing results.
            let month_ok = self.months & (1u16 << civil.month) != 0;
            let dom_ok = self.days_of_month & (1u32 << civil.day) != 0;
            let dow_ok = self.days_of_week & (1u8 << civil.weekday) != 0;
            let day_ok = match (self.dom_restricted, self.dow_restricted) {
                (true, true) => dom_ok || dow_ok,
                (true, false) => dom_ok,
                (false, true) => dow_ok,
                (false, false) => true,
            };
            let advance = if !month_ok || !day_ok {
                let secs_into_day =
                    civil.hour as i64 * 3600 + civil.minute as i64 * 60 + civil.second as i64;
                86_400 - secs_into_day
            } else {
                60
            };
            match candidate.checked_add(advance) {
                Some(next) => candidate = next,
                None => return None,
            }
        }
        None
    }

    /// Up to `count` successive fire times after
    /// `after_unix` (capped at [`MAX_CRON_OCCURRENCES`]).
    pub fn next_occurrences(&self, after_unix: i64, offset_min: i32, count: usize) -> Vec<i64> {
        let mut out = Vec::new();
        let mut cursor = after_unix;
        for _ in 0..count.min(MAX_CRON_OCCURRENCES) {
            match self.next_after(cursor, offset_min) {
                Some(next) => {
                    out.push(next);
                    cursor = next;
                }
                None => break,
            }
        }
        out
    }
}

/// Convenience: parse and find the next fire time.
pub fn cron_next_after(text: &str, after_unix: i64, offset_min: i32) -> Option<i64> {
    parse_cron(text)?.next_after(after_unix, offset_min)
}

// ---------- Jet-lag and circadian planning ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TravelDirection {
    Eastward,
    Westward,
    None,
}

/// One day of a jet-lag adjustment plan.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct JetlagDay {
    /// 1-based day after arrival (0 = pre-travel shift day
    /// when the plan starts before departure; this planner
    /// only emits post-arrival days).
    pub day: u32,
    /// Cumulative circadian shift achieved by end of day,
    /// minutes toward the destination (positive = later
    /// body clock for westward, earlier for eastward — see
    /// `direction`).
    pub cumulative_shift_min: i32,
    /// Remaining misalignment at end of day, minutes.
    pub remaining_min: i32,
    /// Suggested bright-light window in destination local
    /// minutes after midnight `(start, end)`, a planning
    /// heuristic: morning light after eastward travel,
    /// evening light after westward travel.
    pub light_window_min: (u32, u32),
    /// Suggested light-avoidance window, same units.
    pub avoid_light_min: (u32, u32),
}

#[derive(Clone, Debug, PartialEq)]
pub struct JetlagPlan {
    pub direction: TravelDirection,
    /// Signed offset change travelled, minutes (destination
    /// minus origin, folded to (-12h, +12h]).
    pub shift_min: i32,
    /// Estimated full-adjustment days at the heuristic rate
    /// (eastward ~1 h/day, westward ~1.5 h/day).
    pub adjustment_days: u32,
    pub days: Vec<JetlagDay>,
}

/// Fold an offset difference to `(-720, 720]` minutes —
/// crossing the date line the short way.
pub fn folded_offset_shift_min(from_offset_min: i32, to_offset_min: i32) -> Option<i32> {
    if !valid_offset(from_offset_min) || !valid_offset(to_offset_min) {
        return None;
    }
    let raw = to_offset_min - from_offset_min;
    Some(((raw + 719).rem_euclid(1440)) - 719)
}

/// Jet-lag adjustment plan for travelling between fixed
/// offsets. Heuristic rates and light windows are planning
/// aids, not medical advice. Shifts under an hour need no
/// plan (`adjustment_days == 0`, empty `days`).
pub fn jetlag_plan(from_offset_min: i32, to_offset_min: i32) -> Option<JetlagPlan> {
    let shift = folded_offset_shift_min(from_offset_min, to_offset_min)?;
    // Positive shift = destination clock ahead = eastward.
    let direction = if shift > 0 {
        TravelDirection::Eastward
    } else if shift < 0 {
        TravelDirection::Westward
    } else {
        TravelDirection::None
    };
    let magnitude = shift.unsigned_abs() as i32;
    if magnitude < 60 {
        return Some(JetlagPlan {
            direction,
            shift_min: shift,
            adjustment_days: 0,
            days: Vec::new(),
        });
    }
    let rate: i32 = match direction {
        TravelDirection::Eastward => 60,
        _ => 90,
    };
    let adjustment_days = ((magnitude + rate - 1) / rate) as u32;
    let mut days = Vec::new();
    for day in 1..=adjustment_days.min(MAX_JETLAG_DAYS as u32) {
        let cumulative = (day as i32 * rate).min(magnitude);
        let remaining = magnitude - cumulative;
        // Heuristic light windows, sliding earlier as the
        // body clock catches up eastward.
        let (light, avoid) = match direction {
            TravelDirection::Eastward => {
                let start = (10 * 60 - remaining / 2).clamp(6 * 60, 12 * 60) as u32;
                ((start, start + 180), (start.saturating_sub(240), start))
            }
            _ => {
                let end = (18 * 60 + remaining / 2).clamp(16 * 60, 22 * 60) as u32;
                ((end - 180, end), (end, (end + 180).min(24 * 60)))
            }
        };
        days.push(JetlagDay {
            day,
            cumulative_shift_min: cumulative,
            remaining_min: remaining,
            light_window_min: light,
            avoid_light_min: avoid,
        });
    }
    Some(JetlagPlan {
        direction,
        shift_min: shift,
        adjustment_days,
        days,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chronotype {
    Early,
    Intermediate,
    Late,
}

/// Chronotype from mid-sleep on free days (minutes after
/// midnight, may exceed 1440 for after-midnight midpoints —
/// pass e.g. 1500 for 01:00). Bands follow the Munich
/// Chronotype Questionnaire's rough population split.
/// Heuristic label only.
pub fn chronotype_from_mid_sleep(mid_sleep_min: i32) -> Option<Chronotype> {
    if !(0..2880).contains(&mid_sleep_min) {
        return None;
    }
    // Only the after-midnight representation (>= 1440)
    // wraps: a daytime mid-sleep (721 = 12:01) is Late,
    // not Early via a signed-distance wrap (proof 13).
    let signed = if mid_sleep_min >= 1440 {
        mid_sleep_min - 1440
    } else {
        mid_sleep_min
    };
    Some(if signed < 180 {
        Chronotype::Early // mid-sleep before 03:00
    } else if signed <= 300 {
        Chronotype::Intermediate // 03:00..=05:00
    } else {
        Chronotype::Late
    })
}

/// Mid-sleep minute for a sleep onset/wake pair (minutes
/// after midnight; wake may be next-day, e.g. onset 1380,
/// wake 1860 for 23:00–07:00). Result may exceed 1440.
pub fn mid_sleep_min(onset_min: i32, wake_min: i32) -> Option<i32> {
    if !(0..2880).contains(&onset_min) || !(0..2880).contains(&wake_min) {
        return None;
    }
    let duration = wake_min - onset_min;
    if !(60..=16 * 60).contains(&duration) {
        return None;
    }
    Some(onset_min + duration / 2)
}

/// Social jetlag: absolute difference between mid-sleep on
/// work days and free days, minutes. Circular: the same
/// clock time in different day representations (180 vs
/// 1620, both 03:00) is zero, not a full day (proof 13).
pub fn social_jetlag_min(work_mid_sleep: i32, free_mid_sleep: i32) -> Option<i32> {
    if !(0..2880).contains(&work_mid_sleep) || !(0..2880).contains(&free_mid_sleep) {
        return None;
    }
    let diff = (work_mid_sleep % 1440 - free_mid_sleep % 1440).unsigned_abs() as i32;
    Some(diff.min(1440 - diff))
}

/// Sleep debt over a week: `need` per night minus actual
/// nightly minutes, summed (positive = debt). Capped input.
pub fn sleep_debt_min(need_min: u32, actual_nights_min: &[u32]) -> Option<i32> {
    if need_min > 16 * 60
        || actual_nights_min.len() > 31
        || actual_nights_min.iter().any(|&v| v > 24 * 60)
    {
        return None;
    }
    Some(
        actual_nights_min
            .iter()
            .map(|&actual| need_min as i32 - actual as i32)
            .sum(),
    )
}

// ---------- Shift-roster expansion ----------

/// One rostered day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterDay {
    pub date: CivilDate,
    /// Pattern symbol for the day (`D`, `N`, `-`, …).
    pub symbol: char,
    /// Shift start/end in local minutes after midnight of
    /// `date`; end may exceed 1440 for night shifts.
    /// `None` on rest days.
    pub shift_min: Option<(u32, u32)>,
}

/// Expand a repeating roster pattern (e.g. `"DDNN--"` for
/// two days, two nights, two off) over `days` days from
/// `start`. `shifts` maps pattern symbols to
/// `(start_min, end_min)`; symbols absent from the map are
/// rest days. Pattern length capped at 64, expansion at
/// [`MAX_ROSTER_DAYS`].
pub fn expand_roster(
    pattern: &str,
    shifts: &[(char, u32, u32)],
    start: CivilDate,
    days: usize,
) -> Option<Vec<RosterDay>> {
    let symbols: Vec<char> = pattern.chars().collect();
    if symbols.is_empty() || symbols.len() > 64 || days > MAX_ROSTER_DAYS || !start.is_valid() {
        return None;
    }
    if shifts.len() > 32
        || shifts
            .iter()
            .any(|&(_, s, e)| s >= 1440 || e <= s || e > s + 24 * 60)
    {
        return None;
    }
    let start_days = start.to_days();
    let mut out = Vec::with_capacity(days);
    for i in 0..days {
        let date = CivilDate::from_days(start_days + i as i64)?;
        let symbol = symbols[i % symbols.len()];
        let shift_min = shifts
            .iter()
            .find(|&&(sym, _, _)| sym == symbol)
            .map(|&(_, s, e)| (s, e));
        out.push(RosterDay {
            date,
            symbol,
            shift_min,
        });
    }
    Some(out)
}

/// Rest minutes between consecutive rostered shifts (end of
/// one to start of the next, across days). Returns the
/// minimum, for quick-turnaround checks (e.g. the common
/// 11-hour rule). `None` with fewer than two shifts.
pub fn min_rest_between_shifts(roster: &[RosterDay]) -> Option<i64> {
    if roster.len() > MAX_ROSTER_DAYS {
        return None;
    }
    let mut last_end: Option<i64> = None;
    let mut min_rest: Option<i64> = None;
    for day in roster {
        if let Some((start, end)) = day.shift_min {
            let abs_start = day.date.to_days() * 1440 + start as i64;
            if let Some(prev_end) = last_end {
                let rest = abs_start - prev_end;
                min_rest = Some(min_rest.map_or(rest, |m: i64| m.min(rest)));
            }
            last_end = Some(day.date.to_days() * 1440 + end as i64);
        }
    }
    min_rest
}

/// Total rostered work minutes. Forged inverted shifts
/// contribute nothing rather than underflowing.
pub fn roster_work_minutes(roster: &[RosterDay]) -> u64 {
    roster
        .iter()
        .filter_map(|d| d.shift_min)
        .map(|(s, e)| u64::from(e.saturating_sub(s)))
        .sum()
}

// ---------- Alternative time scales ----------

/// Leap-second history: `(unix_secs_from, tai_minus_utc)`
/// effective from that UTC instant (the start of the day
/// after each leap second). Through the last announced
/// leap second, 2016-12-31; TAI−UTC = 37 s since
/// 2017-01-01.
const LEAP_TABLE: &[(i64, i64)] = &[
    (63_072_000, 10),    // 1972-01-01
    (78_796_800, 11),    // 1972-07-01
    (94_694_400, 12),    // 1973-01-01
    (126_230_400, 13),   // 1974-01-01
    (157_766_400, 14),   // 1975-01-01
    (189_302_400, 15),   // 1976-01-01
    (220_924_800, 16),   // 1977-01-01
    (252_460_800, 17),   // 1978-01-01
    (283_996_800, 18),   // 1979-01-01
    (315_532_800, 19),   // 1980-01-01
    (362_793_600, 20),   // 1981-07-01
    (394_329_600, 21),   // 1982-07-01
    (425_865_600, 22),   // 1983-07-01
    (489_024_000, 23),   // 1985-07-01
    (567_993_600, 24),   // 1988-01-01
    (631_152_000, 25),   // 1990-01-01
    (662_688_000, 26),   // 1991-01-01
    (709_948_800, 27),   // 1992-07-01
    (741_484_800, 28),   // 1993-07-01
    (773_020_800, 29),   // 1994-07-01
    (820_454_400, 30),   // 1996-01-01
    (867_715_200, 31),   // 1997-07-01
    (915_148_800, 32),   // 1999-01-01
    (1_136_073_600, 33), // 2006-01-01
    (1_230_768_000, 34), // 2009-01-01
    (1_341_100_800, 35), // 2012-07-01
    (1_435_708_800, 36), // 2015-07-01
    (1_483_228_800, 37), // 2017-01-01
];

/// TAI − UTC in seconds at a UTC instant. `None` before
/// 1972 (the pre-1972 rubber-second era is not modelled).
pub fn tai_minus_utc_secs(unix_secs: i64) -> Option<i64> {
    LEAP_TABLE
        .iter()
        .rev()
        .find(|&&(from, _)| unix_secs >= from)
        .map(|&(_, offset)| offset)
}

/// Convert a UTC Unix instant to TAI seconds (same epoch
/// origin, continuous count). During a leap second itself
/// Unix time cannot name the instant; the mapping follows
/// the table boundary.
pub fn unix_to_tai(unix_secs: i64) -> Option<i64> {
    Some(unix_secs.checked_add(tai_minus_utc_secs(unix_secs)?)?)
}

/// Inverse of [`unix_to_tai`]. TAI instants inside a leap
/// second map to the following UTC second boundary.
pub fn tai_to_unix(tai_secs: i64) -> Option<i64> {
    // Guess with the final offset, then correct against the
    // table (offsets differ by at most 27 s).
    let mut guess = tai_secs.checked_sub(37)?;
    for _ in 0..3 {
        let offset = tai_minus_utc_secs(guess)?;
        let corrected = tai_secs.checked_sub(offset)?;
        if corrected == guess {
            return Some(guess);
        }
        guess = corrected;
    }
    // Inside a leap second the iteration oscillates between
    // the two boundaries; return the later one.
    Some(guess.max(tai_secs - tai_minus_utc_secs(guess)?))
}

/// GPS epoch: 1980-01-06T00:00:00 UTC. GPS time runs ahead
/// of UTC by (TAI−UTC − 19) seconds and never leaps.
pub const GPS_EPOCH_UNIX: i64 = 315_964_800;
/// TAI − GPS, constant by definition.
pub const TAI_MINUS_GPS_SECS: i64 = 19;

/// GPS time as `(week, seconds_of_week)` — week counts
/// from the GPS epoch without the 1024-week broadcast
/// rollover (see [`gps_week_broadcast`]).
pub fn unix_to_gps(unix_secs: i64) -> Option<(i64, i64)> {
    if unix_secs < GPS_EPOCH_UNIX {
        return None;
    }
    let tai = unix_to_tai(unix_secs)?;
    // GPS epoch in TAI terms: GPS_EPOCH had TAI-UTC = 19,
    // so GPS seconds since epoch = TAI - (epoch + 19) + 19
    // - 19... directly: gps = tai - tai_at_epoch where
    // tai_at_epoch = GPS_EPOCH_UNIX + 19, then GPS runs
    // 19 s behind TAI so add nothing further: GPS elapsed
    // equals TAI elapsed since the epoch instant.
    let elapsed = tai.checked_sub(GPS_EPOCH_UNIX + TAI_MINUS_GPS_SECS)?;
    if elapsed < 0 {
        return None;
    }
    Some((elapsed / 604_800, elapsed % 604_800))
}

/// Inverse of [`unix_to_gps`].
pub fn gps_to_unix(week: i64, seconds_of_week: i64) -> Option<i64> {
    if week < 0 || !(0..604_800).contains(&seconds_of_week) {
        return None;
    }
    let elapsed = week.checked_mul(604_800)?.checked_add(seconds_of_week)?;
    let tai = elapsed.checked_add(GPS_EPOCH_UNIX + TAI_MINUS_GPS_SECS)?;
    tai_to_unix(tai)
}

/// The 10-bit broadcast GPS week (rolls over every 1024
/// weeks: 1999-08-22, 2019-04-07, 2038-11-21, …).
pub fn gps_week_broadcast(week: i64) -> Option<i64> {
    (week >= 0).then_some(week.rem_euclid(1024))
}

/// GPS − UTC offset in seconds at an instant (18 s since
/// 2017-01-01).
pub fn gps_minus_utc_secs(unix_secs: i64) -> Option<i64> {
    Some(tai_minus_utc_secs(unix_secs)? - TAI_MINUS_GPS_SECS)
}

/// NTP timestamp: seconds since 1900-01-01 with era
/// rollover every 2^32 s (era 0 ends 2036-02-07). Returns
/// `(era, seconds_in_era)`; NTP time is UTC-based (leap
/// seconds are smeared/stepped by servers, not modelled).
pub fn unix_to_ntp(unix_secs: i64) -> Option<(i64, u32)> {
    const NTP_OFFSET: i64 = 2_208_988_800;
    let ntp = unix_secs.checked_add(NTP_OFFSET)?;
    if ntp < 0 {
        return None;
    }
    Some((ntp >> 32, (ntp & 0xFFFF_FFFF) as u32))
}

pub fn ntp_to_unix(era: i64, seconds_in_era: u32) -> Option<i64> {
    const NTP_OFFSET: i64 = 2_208_988_800;
    if !(0..=1000).contains(&era) {
        return None;
    }
    era.checked_mul(1i64 << 32)?
        .checked_add(seconds_in_era as i64)?
        .checked_sub(NTP_OFFSET)
}

/// Swatch Internet Time: the day divided into 1000 beats
/// anchored to Biel Mean Time (UTC+1, no DST). Returns
/// beats in `[0, 1000)` with fractional part.
pub fn swatch_beats(unix_secs: i64) -> f64 {
    let biel = unix_secs.saturating_add(3600);
    let secs_into_day = biel.rem_euclid(86_400) as f64;
    secs_into_day / 86.4
}

/// Inverse: Unix seconds of the start of beat `beat`
/// (0–999) on the Biel day containing `reference_unix`.
pub fn swatch_beat_start_unix(beat: u32, reference_unix: i64) -> Option<i64> {
    if beat > 999 {
        return None;
    }
    let biel = reference_unix.checked_add(3600)?;
    let day_start_biel = biel.div_euclid(86_400) * 86_400;
    // Beat length is 86.4 s; floor to whole seconds.
    let offset = (beat as f64 * 86.4) as i64;
    Some(day_start_biel.checked_add(offset)?.checked_sub(3600)?)
}

/// French Revolutionary decimal time for a local civil
/// time: 10 hours × 100 minutes × 100 seconds per day.
/// Returns `(hour, minute, second)` decimal.
pub fn decimal_time(hour: u32, minute: u32, second: u32) -> Option<(u32, u32, u32)> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let secs = hour * 3600 + minute * 60 + second;
    // Decimal second = 0.864 standard seconds.
    let decimal_secs = (secs as f64 / 0.864) as u32;
    Some((
        decimal_secs / 10_000,
        (decimal_secs % 10_000) / 100,
        decimal_secs % 100,
    ))
}

/// Inverse of [`decimal_time`], to the nearest standard
/// second.
pub fn decimal_to_standard(hour: u32, minute: u32, second: u32) -> Option<(u32, u32, u32)> {
    if hour > 9 || minute > 99 || second > 99 {
        return None;
    }
    let decimal_secs = hour * 10_000 + minute * 100 + second;
    let secs = (decimal_secs as f64 * 0.864).round() as u32;
    if secs >= 86_400 {
        return None;
    }
    Some((secs / 3600, (secs % 3600) / 60, secs % 60))
}

/// Binary clock face: column bitmasks for the six digits
/// of HH:MM:SS (bit 0 = least significant / bottom lamp).
pub fn binary_clock_columns(hour: u32, minute: u32, second: u32) -> Option<[u8; 6]> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some([
        (hour / 10) as u8,
        (hour % 10) as u8,
        (minute / 10) as u8,
        (minute % 10) as u8,
        (second / 10) as u8,
        (second % 10) as u8,
    ])
}

/// True binary time: fraction of day as a 16-bit value
/// (0x0000 = midnight, 0x8000 = noon), as some binary
/// watches display.
pub fn binary_day_fraction(hour: u32, minute: u32, second: u32) -> Option<u16> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let secs = hour * 3600 + minute * 60 + second;
    Some(((secs as u64 * 65_536) / 86_400) as u16)
}

/// Hexadecimal time (Intuitor): 16 hex-hours × 256
/// hex-minutes × 16 hex-seconds per day, formatted
/// `H:MM:S` in hex digits, e.g. noon is `8:00:0`.
pub fn hexadecimal_time(hour: u32, minute: u32, second: u32) -> Option<String> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let secs = hour as f64 * 3600.0 + minute as f64 * 60.0 + second as f64;
    let hex_secs = (secs / 86_400.0 * 65_536.0) as u32;
    Some(format!(
        "{:X}:{:02X}:{:X}",
        hex_secs >> 12,
        (hex_secs >> 4) & 0xFF,
        hex_secs & 0xF
    ))
}

/// Fuzzy clock phrasing in five-minute steps: "five past
/// three", "quarter to four", "half past twelve", "three
/// o'clock". Minutes round to the nearest five.
pub fn fuzzy_time(hour: u32, minute: u32) -> Option<String> {
    if hour > 23 || minute > 59 {
        return None;
    }
    const HOUR_WORDS: [&str; 12] = [
        "twelve", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven",
    ];
    let rounded_total = (minute + 2) / 5 * 5;
    let rounded = rounded_total % 60;
    // Rounding 58..=59 up to :00 belongs to the next hour
    // (11:58 is "twelve o'clock", not eleven; proof 13).
    let hour12 = ((hour + rounded_total / 60) % 12) as usize;
    let next_hour = (hour12 + 1) % 12;
    Some(match rounded {
        0 => format!("{} o'clock", HOUR_WORDS[hour12]),
        5 => format!("five past {}", HOUR_WORDS[hour12]),
        10 => format!("ten past {}", HOUR_WORDS[hour12]),
        15 => format!("quarter past {}", HOUR_WORDS[hour12]),
        20 => format!("twenty past {}", HOUR_WORDS[hour12]),
        25 => format!("twenty-five past {}", HOUR_WORDS[hour12]),
        30 => format!("half past {}", HOUR_WORDS[hour12]),
        35 => format!("twenty-five to {}", HOUR_WORDS[next_hour]),
        40 => format!("twenty to {}", HOUR_WORDS[next_hour]),
        45 => format!("quarter to {}", HOUR_WORDS[next_hour]),
        50 => format!("ten to {}", HOUR_WORDS[next_hour]),
        _ => format!("five to {}", HOUR_WORDS[next_hour]),
    })
}

// ---------- Harmonic tide prediction ----------

/// One harmonic tidal constituent: height contribution
/// `amplitude · cos(2π t / period − phase)`, `t` in hours
/// from the model's epoch.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TideConstituent {
    pub period_hours: f64,
    pub amplitude: f64,
    pub phase_deg: f64,
}

/// Standard constituent periods in hours (astronomical
/// arguments): M2 principal lunar semidiurnal, S2 solar
/// semidiurnal, N2, K1, O1, P1, Q1, Mf, Mm.
pub const TIDE_CONSTITUENT_PERIODS: &[(&str, f64)] = &[
    ("M2", 12.420_601_2),
    ("S2", 12.0),
    ("N2", 12.658_347_51),
    ("K2", 11.967_236),
    ("K1", 23.934_472_13),
    ("O1", 25.819_338_71),
    ("P1", 24.065_887_66),
    ("Q1", 26.868_35),
    ("Mf", 327.858),
    ("Mm", 661.309),
];

pub fn tide_constituent_period(name: &str) -> Option<f64> {
    TIDE_CONSTITUENT_PERIODS
        .iter()
        .find(|&&(n, _)| n == name)
        .map(|&(_, p)| p)
}

fn valid_constituents(constituents: &[TideConstituent]) -> bool {
    !constituents.is_empty()
        && constituents.len() <= MAX_TIDE_CONSTITUENTS
        && constituents.iter().all(|c| {
            c.period_hours.is_finite()
                && c.period_hours > 0.0
                && c.period_hours <= 100_000.0
                && c.amplitude.is_finite()
                && c.amplitude.abs() <= 100.0
                && c.phase_deg.is_finite()
        })
}

/// Predicted height at `t_hours` from the model epoch,
/// plus a mean sea level offset. Units follow the
/// amplitudes (typically metres).
pub fn tide_height(constituents: &[TideConstituent], mean_level: f64, t_hours: f64) -> Option<f64> {
    if !valid_constituents(constituents) || !mean_level.is_finite() || !t_hours.is_finite() {
        return None;
    }
    let mut height = mean_level;
    for c in constituents {
        let angle =
            2.0 * std::f64::consts::PI * t_hours / c.period_hours - c.phase_deg.to_radians();
        height += c.amplitude * angle.cos();
    }
    height.is_finite().then_some(height)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TideKind {
    High,
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TideExtreme {
    /// Hours from the model epoch.
    pub t_hours: f64,
    pub height: f64,
    pub kind: TideKind,
}

/// High/low water extrema in `[start_hours, end_hours]`:
/// coarse scan at 1/40 of the shortest period, then
/// golden-section refinement of each bracket. Window
/// capped at 40 days; results capped at
/// [`MAX_TIDE_EXTREMA`].
pub fn tide_extrema(
    constituents: &[TideConstituent],
    mean_level: f64,
    start_hours: f64,
    end_hours: f64,
) -> Option<Vec<TideExtreme>> {
    if !valid_constituents(constituents)
        || !mean_level.is_finite()
        || !start_hours.is_finite()
        || !end_hours.is_finite()
        || end_hours <= start_hours
        || end_hours - start_hours > 40.0 * 24.0
    {
        return None;
    }
    let shortest = constituents
        .iter()
        .map(|c| c.period_hours)
        .fold(f64::INFINITY, f64::min);
    let step = (shortest / 40.0).min(0.25);
    // A step that underflows to zero, cannot advance t at
    // the window's magnitude, or needs an unbounded scan
    // is refused: the loop below used to spin forever.
    if !(step > 0.0)
        || start_hours + step == start_hours
        || (end_hours - start_hours) / step > 1_000_000.0
    {
        return None;
    }
    let height = |t: f64| tide_height(constituents, mean_level, t).unwrap_or(0.0);
    let mut out = Vec::new();
    let mut t = start_hours;
    let mut prev_t = t;
    let mut prev_h = height(t);
    t += step;
    let mut cur_h = height(t);
    while t < end_hours {
        let next_t = (t + step).min(end_hours);
        let next_h = height(next_t);
        let is_high = cur_h >= prev_h && cur_h > next_h;
        let is_low = cur_h <= prev_h && cur_h < next_h;
        if is_high || is_low {
            // Golden-section refinement on [prev_t, next_t].
            let (mut lo, mut hi) = (prev_t, next_t);
            let gr = (5.0f64.sqrt() - 1.0) / 2.0;
            let mut x1 = hi - gr * (hi - lo);
            let mut x2 = lo + gr * (hi - lo);
            for _ in 0..60 {
                let better = if is_high {
                    height(x1) < height(x2)
                } else {
                    height(x1) > height(x2)
                };
                if better {
                    lo = x1;
                    x1 = x2;
                    x2 = lo + gr * (hi - lo);
                } else {
                    hi = x2;
                    x2 = x1;
                    x1 = hi - gr * (hi - lo);
                }
            }
            let t_extreme = (lo + hi) / 2.0;
            out.push(TideExtreme {
                t_hours: t_extreme,
                height: height(t_extreme),
                kind: if is_high {
                    TideKind::High
                } else {
                    TideKind::Low
                },
            });
            if out.len() >= MAX_TIDE_EXTREMA {
                return Some(out);
            }
        }
        prev_t = t;
        prev_h = cur_h;
        t = next_t;
        cur_h = next_h;
    }
    Some(out)
}

/// Tidal range (max − min height) over a window, from the
/// extrema plus the window endpoints.
pub fn tide_range(
    constituents: &[TideConstituent],
    mean_level: f64,
    start_hours: f64,
    end_hours: f64,
) -> Option<f64> {
    let extrema = tide_extrema(constituents, mean_level, start_hours, end_hours)?;
    let mut lo = tide_height(constituents, mean_level, start_hours)?;
    let mut hi = lo;
    let end_h = tide_height(constituents, mean_level, end_hours)?;
    lo = lo.min(end_h);
    hi = hi.max(end_h);
    for e in extrema {
        lo = lo.min(e.height);
        hi = hi.max(e.height);
    }
    Some(hi - lo)
}

/// Spring–neap beat period in days for the M2/S2 pair
/// (the fortnightly cycle, ≈14.77 days).
pub fn spring_neap_period_days() -> f64 {
    let m2 = tide_constituent_period("M2").unwrap_or(12.420_601_2);
    let s2 = tide_constituent_period("S2").unwrap_or(12.0);
    // Beat frequency = |1/S2 - 1/M2| cycles per hour.
    1.0 / (1.0 / s2 - 1.0 / m2).abs() / 24.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() < tol, "{a} != {b} (tol {tol})");
    }

    // 2026-12-18T15:14:11Z
    const SAMPLE: i64 = 1_797_606_851;

    #[test]
    fn gmst_known_values() {
        // J2000.0 = 2000-01-01T12:00:00Z, GMST ≈ 280.4606°.
        let j2000 = 946_728_000;
        close(gmst_deg(j2000).unwrap(), 280.4606, 0.01);
        // One sidereal day later GMST repeats.
        let later = j2000 + SIDEREAL_DAY_SECS.round() as i64;
        let diff = (gmst_deg(later).unwrap() - gmst_deg(j2000).unwrap()).abs();
        assert!(diff < 0.01 || (360.0 - diff) < 0.01, "{diff}");
        // LMST shifts by longitude.
        close(
            (lmst_deg(j2000, 15.0).unwrap() - gmst_deg(j2000).unwrap()).rem_euclid(360.0),
            15.0,
            1e-9,
        );
        assert!(lmst_deg(j2000, 181.0).is_none());
        let (h, m, s) = gmst_hms(j2000).unwrap();
        assert_eq!((h, m), (18, 41));
        assert!((0.0..60.0).contains(&s));
        close(julian_date(0.0).unwrap(), 2_440_587.5, 1e-9);
    }

    #[test]
    fn equation_of_time_and_declination() {
        // EoT extremes: about -14 min mid-February,
        // +16 min early November.
        let feb = equation_of_time_min(42).unwrap();
        assert!((-15.0..-13.0).contains(&feb), "{feb}");
        let nov = equation_of_time_min(307).unwrap();
        assert!((15.0..17.5).contains(&nov), "{nov}");
        // Near zero mid-April / mid-June / Sep / Dec.
        assert!(equation_of_time_min(105).unwrap().abs() < 1.5);
        // Declination at solstices.
        close(solar_declination_deg(172).unwrap(), 23.44, 0.6);
        close(solar_declination_deg(355).unwrap(), -23.44, 0.6);
        assert!(solar_declination_deg(80).unwrap().abs() < 1.5);
        let (eot, decl) = analemma_point(307).unwrap();
        close(eot, nov, 1e-9);
        assert!(decl < -15.0);
        assert!(equation_of_time_min(0).is_none());
        assert!(equation_of_time_min(367).is_none());
    }

    #[test]
    fn rfc3339_roundtrip() {
        let text = format_rfc3339(SAMPLE, -5 * 60, false).unwrap();
        assert_eq!(text, "2026-12-18T10:14:11-05:00");
        let parsed = parse_rfc3339(&text).unwrap();
        assert_eq!(parsed.unix_secs, SAMPLE);
        assert_eq!(parsed.offset_min, -300);
        assert_eq!(
            format_rfc3339(SAMPLE, 0, true).unwrap(),
            "2026-12-18T15:14:11Z"
        );
        let frac = parse_rfc3339("2026-12-18T15:14:11.250Z").unwrap();
        assert_eq!(frac.unix_secs, SAMPLE);
        assert_eq!(frac.nanos, 250_000_000);
        // Space separator and lowercase t/z accepted.
        assert_eq!(
            parse_rfc3339("2026-12-18 15:14:11z").unwrap().unix_secs,
            SAMPLE
        );
        assert_eq!(
            parse_rfc3339("2026-12-18T20:44:11+05:30")
                .unwrap()
                .unix_secs,
            SAMPLE
        );
    }

    #[test]
    fn rfc3339_rejects_garbage() {
        for bad in [
            "2026-13-18T15:14:11Z",
            "2026-02-30T15:14:11Z",
            "2026-12-18T24:14:11Z",
            "2026-12-18T15:14:60Z", // leap second rejected
            "2026-12-18T15:14:11",  // zone mandatory
            "2026-12-18T15:14:11+15:00",
            "not a date at all......",
            "2026-12-18T15:14:11.Z",
            "2026-12-18T15:14:11Zjunk",
        ] {
            assert!(parse_rfc3339(bad).is_none(), "{bad}");
        }
        assert!(format_rfc3339(SAMPLE, 15 * 60, false).is_none());
    }

    #[test]
    fn rfc2822_roundtrip() {
        let text = format_rfc2822(SAMPLE, -5 * 60).unwrap();
        assert_eq!(text, "Fri, 18 Dec 2026 10:14:11 -0500");
        let parsed = parse_rfc2822(&text).unwrap();
        assert_eq!(parsed.unix_secs, SAMPLE);
        assert_eq!(parsed.offset_min, -300);
        // Named zone, no weekday, 2-digit year, no seconds.
        assert_eq!(
            parse_rfc2822("18 Dec 26 10:14 EST").unwrap().unix_secs,
            SAMPLE - 11
        );
        assert_eq!(
            parse_rfc2822("Fri, 18 Dec 2026 15:14:11 GMT")
                .unwrap()
                .unix_secs,
            SAMPLE
        );
        // 2-digit year pivot: 99 -> 1999.
        let old = parse_rfc2822("01 Jan 99 00:00:00 +0000").unwrap();
        assert_eq!(civil_from_unix(old.unix_secs, 0).year, 1999);
        for bad in [
            "Fri, 32 Dec 2026 10:14:11 -0500",
            "Xyz, 18 Dec 2026 10:14:11 -0500",
            "18 Foo 2026 10:14:11 -0500",
            "18 Dec 2026 25:14:11 -0500",
            "18 Dec 2026 10:14:11 XYZ",
        ] {
            assert!(parse_rfc2822(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ordinal_and_week_date_formats() {
        let d = CivilDate::new(2026, 12, 18).unwrap();
        assert_eq!(format_ordinal_date(d).unwrap(), "2026-352");
        assert_eq!(format_week_date(d).unwrap(), "2026-W51-5");
        let jan1 = CivilDate::new(2021, 1, 1).unwrap();
        assert_eq!(format_week_date(jan1).unwrap(), "2020-W53-5");
        assert_eq!(format_ordinal_date(jan1).unwrap(), "2021-001");
    }

    #[test]
    fn iso_duration_parse_and_format() {
        let d = parse_iso_duration("P3DT4H5M6S").unwrap();
        assert_eq!(d.total_seconds(), Some(3 * 86_400 + 4 * 3600 + 5 * 60 + 6));
        assert_eq!(d.format().unwrap(), "P3DT4H5M6S");
        assert_eq!(
            parse_iso_duration("P1W").unwrap().total_seconds(),
            Some(604_800)
        );
        assert_eq!(
            parse_iso_duration("-PT15M").unwrap().total_seconds(),
            Some(-900)
        );
        assert_eq!(
            parse_iso_duration("PT0S").unwrap().format().unwrap(),
            "PT0S"
        );
        assert_eq!(format_iso_duration(90_061), "P1DT1H1M1S");
        assert_eq!(format_iso_duration(-3600), "-PT1H");
        assert_eq!(format_iso_duration(0), "PT0S");
        for bad in [
            "P", "PT", "P1Y", "P1M", "P1DT2H3D", "P1W2D", "PT5M4H", "1D", "PT1.5H", "",
        ] {
            assert!(parse_iso_duration(bad).is_none(), "{bad}");
        }
        // Roundtrip sweep.
        for secs in [1, 59, 60, 3599, 86_400, 604_800, 31_536_000, -123_456] {
            let text = format_iso_duration(secs);
            assert_eq!(
                parse_iso_duration(&text).unwrap().total_seconds(),
                Some(secs)
            );
        }
    }

    #[test]
    fn cron_basics() {
        // Weekdays 09:30. 2026-12-18 is a Friday; from
        // Friday 15:14 UTC the next is Monday 2026-12-21.
        let next = cron_next_after("30 9 * * MON-FRI", SAMPLE, 0).unwrap();
        let civil = civil_from_unix(next, 0);
        assert_eq!(
            (civil.year, civil.month, civil.day, civil.hour, civil.minute),
            (2026, 12, 21, 9, 30)
        );
        // Every 15 minutes.
        let next = cron_next_after("*/15 * * * *", SAMPLE, 0).unwrap();
        assert_eq!(civil_from_unix(next, 0).minute, 15);
        // Nicknames.
        let next = cron_next_after("@daily", SAMPLE, 0).unwrap();
        let civil = civil_from_unix(next, 0);
        assert_eq!((civil.day, civil.hour, civil.minute), (19, 0, 0));
        // Offset handling: 09:30 at UTC-5 is 14:30 UTC.
        let next = cron_next_after("30 9 * * *", SAMPLE, -300).unwrap();
        assert_eq!(civil_from_unix(next, 0).hour, 14);
        assert_eq!(civil_from_unix(next, -300).hour, 9);
    }

    #[test]
    fn cron_dom_dow_or_rule() {
        // Both restricted: fires on the 13th AND on Fridays
        // (Vixie OR). From Fri 2026-12-18 15:14, next Friday
        // 2026-12-25 beats Jan 13.
        let next = cron_next_after("0 0 13 * FRI", SAMPLE, 0).unwrap();
        let civil = civil_from_unix(next, 0);
        assert_eq!((civil.month, civil.day), (12, 25));
        // DOM only: Jan 13.
        let next = cron_next_after("0 0 13 * *", SAMPLE, 0).unwrap();
        let civil = civil_from_unix(next, 0);
        assert_eq!((civil.year, civil.month, civil.day), (2027, 1, 13));
    }

    #[test]
    fn cron_leap_day_and_impossible() {
        // Feb 29 from Dec 2026 -> 2028-02-29.
        let next = cron_next_after("0 12 29 2 *", SAMPLE, 0).unwrap();
        let civil = civil_from_unix(next, 0);
        assert_eq!((civil.year, civil.month, civil.day), (2028, 2, 29));
        // Feb 31 never fires.
        assert!(cron_next_after("0 0 31 2 *", SAMPLE, 0).is_none());
        // Lists and steps.
        let occ = parse_cron("0 9,17 * * *")
            .unwrap()
            .next_occurrences(SAMPLE, 0, 3);
        assert_eq!(occ.len(), 3);
        assert_eq!(civil_from_unix(occ[0], 0).hour, 17);
        assert_eq!(civil_from_unix(occ[1], 0).hour, 9);
        // Sunday as 7.
        let sun = parse_cron("0 0 * * 7").unwrap();
        assert_eq!(sun.days_of_week, 1);
    }

    #[test]
    fn cron_rejects_garbage() {
        for bad in [
            "61 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-2 * * * *",
            "* * * *",
            "* * * * * *",
            "a b c d e",
            "@reboot",
            "",
        ] {
            assert!(parse_cron(bad).is_none(), "{bad}");
        }
        assert!(parse_cron("0 0 * JAN-MAR MON").is_some());
        assert!(parse_cron("0 0 * * mon-fri").is_some());
    }

    #[test]
    fn jetlag_plans() {
        // New York (-5) to London (0): eastward 5 h.
        let plan = jetlag_plan(-300, 0).unwrap();
        assert_eq!(plan.direction, TravelDirection::Eastward);
        assert_eq!(plan.shift_min, 300);
        assert_eq!(plan.adjustment_days, 5);
        assert_eq!(plan.days.last().unwrap().remaining_min, 0);
        // London to New York: westward, faster rate.
        let plan = jetlag_plan(0, -300).unwrap();
        assert_eq!(plan.direction, TravelDirection::Westward);
        assert_eq!(plan.adjustment_days, 4); // ceil(300/90)
                                             // Date-line folding: +14 to -12 is -26 h raw,
                                             // which folds to -2 h (westward) the short way.
        assert_eq!(folded_offset_shift_min(840, -720), Some(-120));
        assert_eq!(folded_offset_shift_min(-720, 840), Some(120));
        // Small shift: no plan needed.
        let plan = jetlag_plan(0, 30).unwrap();
        assert_eq!(plan.adjustment_days, 0);
        assert!(plan.days.is_empty());
        assert!(jetlag_plan(0, 2000).is_none());
        // Light windows are sane.
        let plan = jetlag_plan(-480, 540).unwrap(); // SF -> Tokyo
        for day in &plan.days {
            assert!(day.light_window_min.0 < day.light_window_min.1);
            assert!(day.light_window_min.1 <= 1440);
        }
    }

    #[test]
    fn circadian_helpers() {
        // Sleep 23:00-07:00: mid-sleep 03:00 = 1620 in
        // next-day minutes, 180 folded.
        assert_eq!(mid_sleep_min(1380, 1860), Some(1620));
        assert_eq!(
            chronotype_from_mid_sleep(1620),
            Some(Chronotype::Intermediate)
        );
        assert_eq!(chronotype_from_mid_sleep(120), Some(Chronotype::Early));
        assert_eq!(chronotype_from_mid_sleep(360), Some(Chronotype::Late));
        assert_eq!(social_jetlag_min(1500, 1620), Some(120));
        assert_eq!(sleep_debt_min(480, &[420, 480, 360]), Some(180));
        assert!(mid_sleep_min(1380, 1400).is_none()); // 20 min
        assert!(chronotype_from_mid_sleep(-1).is_none());
    }

    #[test]
    fn roster_expansion_and_rest() {
        let start = CivilDate::new(2026, 12, 18).unwrap();
        let shifts = [('D', 7 * 60, 19 * 60), ('N', 19 * 60, 31 * 60)];
        let roster = expand_roster("DDNN--", &shifts, start, 12).unwrap();
        assert_eq!(roster.len(), 12);
        assert_eq!(roster[0].symbol, 'D');
        assert_eq!(roster[4].symbol, '-');
        assert!(roster[4].shift_min.is_none());
        assert_eq!(roster_work_minutes(&roster), 8 * 12 * 60);
        // D ends 19:00, next D starts 07:00: 12 h rest.
        // N ends 07:00 next day, next N 19:00: 12 h.
        // After NN, two rest days then D: longer.
        assert_eq!(min_rest_between_shifts(&roster), Some(12 * 60));
        // Quick turnaround: evening then morning.
        let roster = expand_roster(
            "EM",
            &[('E', 14 * 60, 22 * 60), ('M', 6 * 60, 14 * 60)],
            start,
            2,
        )
        .unwrap();
        assert_eq!(min_rest_between_shifts(&roster), Some(8 * 60));
        assert!(expand_roster("", &shifts, start, 5).is_none());
        assert!(expand_roster("D", &shifts, start, MAX_ROSTER_DAYS + 1).is_none());
    }

    #[test]
    fn tai_leap_seconds() {
        assert_eq!(tai_minus_utc_secs(SAMPLE), Some(37));
        assert_eq!(tai_minus_utc_secs(0), None); // pre-1972
        assert_eq!(tai_minus_utc_secs(63_072_000), Some(10));
        // Just before 2017 leap: 36.
        assert_eq!(tai_minus_utc_secs(1_483_228_799), Some(36));
        assert_eq!(unix_to_tai(SAMPLE), Some(SAMPLE + 37));
        assert_eq!(tai_to_unix(SAMPLE + 37), Some(SAMPLE));
        // Roundtrip across eras.
        for unix in [
            100_000_000,
            500_000_000,
            1_000_000_000,
            1_400_000_000,
            SAMPLE,
        ] {
            assert_eq!(tai_to_unix(unix_to_tai(unix).unwrap()), Some(unix));
        }
    }

    #[test]
    fn gps_time() {
        assert_eq!(unix_to_gps(GPS_EPOCH_UNIX), Some((0, 0)));
        assert_eq!(gps_minus_utc_secs(SAMPLE), Some(18));
        let (week, sow) = unix_to_gps(SAMPLE).unwrap();
        assert_eq!(gps_to_unix(week, sow), Some(SAMPLE));
        // GPS elapsed runs 18 s ahead of UTC elapsed.
        let elapsed_gps = week * 604_800 + sow;
        assert_eq!(elapsed_gps - (SAMPLE - GPS_EPOCH_UNIX), 18);
        assert_eq!(gps_week_broadcast(1024), Some(0));
        assert_eq!(gps_week_broadcast(2049), Some(1));
        assert!(unix_to_gps(0).is_none());
        assert!(gps_to_unix(0, 604_800).is_none());
    }

    #[test]
    fn ntp_eras() {
        let (era, secs) = unix_to_ntp(0).unwrap();
        assert_eq!((era, secs), (0, 2_208_988_800));
        assert_eq!(ntp_to_unix(era, secs), Some(0));
        // Era rollover 2036-02-07T06:28:16Z = unix 2085978496.
        let (era, secs) = unix_to_ntp(2_085_978_496).unwrap();
        assert_eq!((era, secs), (1, 0));
        assert_eq!(ntp_to_unix(1, 0), Some(2_085_978_496));
        assert!(unix_to_ntp(-3_000_000_000).is_none());
    }

    #[test]
    fn beats_decimal_binary_hex() {
        // Midnight UTC = 01:00 Biel = beat ~41.67.
        close(swatch_beats(0), 3600.0 / 86.4, 1e-9);
        // 23:00 UTC = midnight Biel = beat 0.
        close(swatch_beats(23 * 3600), 0.0, 1e-9);
        let start = swatch_beat_start_unix(0, SAMPLE).unwrap();
        assert!(swatch_beats(start) < 1.0);
        assert!(swatch_beat_start_unix(1000, SAMPLE).is_none());
        // Decimal noon = 5:00:00.
        assert_eq!(decimal_time(12, 0, 0), Some((5, 0, 0)));
        assert_eq!(decimal_time(0, 0, 0), Some((0, 0, 0)));
        assert_eq!(decimal_to_standard(5, 0, 0), Some((12, 0, 0)));
        // 18:00 standard = 7:50:00 decimal (0.75 day).
        assert_eq!(decimal_time(18, 0, 0), Some((7, 50, 0)));
        assert_eq!(binary_clock_columns(23, 59, 58), Some([2, 3, 5, 9, 5, 8]));
        assert_eq!(binary_day_fraction(12, 0, 0), Some(0x8000));
        assert_eq!(binary_day_fraction(0, 0, 0), Some(0));
        assert_eq!(hexadecimal_time(12, 0, 0).as_deref(), Some("8:00:0"));
        assert_eq!(hexadecimal_time(0, 0, 0).as_deref(), Some("0:00:0"));
        assert_eq!(hexadecimal_time(18, 0, 0).as_deref(), Some("C:00:0"));
    }

    #[test]
    fn fuzzy_clock_phrasing() {
        assert_eq!(fuzzy_time(15, 0).as_deref(), Some("three o'clock"));
        assert_eq!(fuzzy_time(15, 15).as_deref(), Some("quarter past three"));
        assert_eq!(fuzzy_time(15, 30).as_deref(), Some("half past three"));
        assert_eq!(fuzzy_time(15, 45).as_deref(), Some("quarter to four"));
        assert_eq!(fuzzy_time(0, 5).as_deref(), Some("five past twelve"));
        assert_eq!(fuzzy_time(23, 55).as_deref(), Some("five to twelve"));
        // Rounding to nearest five.
        assert_eq!(fuzzy_time(15, 13).as_deref(), Some("quarter past three"));
        assert!(fuzzy_time(24, 0).is_none());
    }

    #[test]
    fn tide_single_constituent() {
        let m2 = [TideConstituent {
            period_hours: tide_constituent_period("M2").unwrap(),
            amplitude: 2.0,
            phase_deg: 0.0,
        }];
        close(tide_height(&m2, 0.0, 0.0).unwrap(), 2.0, 1e-9);
        close(
            tide_height(&m2, 1.0, 12.420_601_2 / 2.0).unwrap(),
            -1.0,
            1e-9,
        );
        let extrema = tide_extrema(&m2, 0.0, 0.0, 25.0).unwrap();
        // Low ~6.21, high ~12.42, low ~18.63, high ~24.84
        // (the t=0 high is on the window boundary).
        assert_eq!(extrema.len(), 4);
        assert_eq!(extrema[3].kind, TideKind::High);
        assert_eq!(extrema[0].kind, TideKind::Low);
        assert_eq!(extrema[1].kind, TideKind::High);
        close(extrema[0].t_hours, 6.2103, 0.01);
        close(extrema[0].height, -2.0, 0.001);
        close(extrema[1].height, 2.0, 0.001);
        close(tide_range(&m2, 0.0, 0.0, 25.0).unwrap(), 4.0, 0.001);
    }

    #[test]
    fn tide_mixed_constituents_and_beat() {
        let model = [
            TideConstituent {
                period_hours: tide_constituent_period("M2").unwrap(),
                amplitude: 1.5,
                phase_deg: 30.0,
            },
            TideConstituent {
                period_hours: tide_constituent_period("S2").unwrap(),
                amplitude: 0.5,
                phase_deg: 80.0,
            },
            TideConstituent {
                period_hours: tide_constituent_period("K1").unwrap(),
                amplitude: 0.3,
                phase_deg: 10.0,
            },
        ];
        let extrema = tide_extrema(&model, 2.0, 0.0, 72.0).unwrap();
        // Roughly two highs + two lows per day.
        assert!((10..=14).contains(&extrema.len()), "{}", extrema.len());
        for pair in extrema.windows(2) {
            assert_ne!(pair[0].kind, pair[1].kind);
            assert!(pair[1].t_hours > pair[0].t_hours);
        }
        close(spring_neap_period_days(), 14.77, 0.05);
        assert!(tide_height(&[], 0.0, 0.0).is_none());
        assert!(tide_extrema(&model, 0.0, 10.0, 5.0).is_none());
        assert!(tide_extrema(&model, 0.0, 0.0, 41.0 * 24.0).is_none());
        let bad = [TideConstituent {
            period_hours: -1.0,
            amplitude: 1.0,
            phase_deg: 0.0,
        }];
        assert!(tide_height(&bad, 0.0, 0.0).is_none());
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        assert!(parse_rfc3339(&"x".repeat(500)).is_none());
        assert!(parse_cron(&"* ".repeat(100)).is_none());
        assert!(gmst_deg(i64::MAX).is_none());
        assert!(unix_to_gps(i64::MAX).is_none() || unix_to_gps(i64::MAX).is_some());
        assert!(ntp_to_unix(i64::MAX, 0).is_none());
        assert!(parse_iso_duration("P999999999999999999999D").is_none());
        let expr = parse_cron("0 0 29 2 *").unwrap();
        assert!(expr.next_after(i64::MAX - 1000, 0).is_none());
    }
}
