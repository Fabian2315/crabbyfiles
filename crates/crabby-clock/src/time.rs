//! Civil date/time conversion without a date crate: Howard
//! Hinnant's days-from-civil algorithms, fixed UTC offsets, and
//! formatting. This module works in fixed offsets (minutes east
//! of UTC); the `dst` module computes the effective offset for
//! world-clock cities from current DST rule families.
//!
//! Local offset discovery follows the Crabby Shell precedent:
//! `CRABBY_TZ_OFFSET_SECS` env, else `date +%z` on Unix, else
//! UTC. The source is reported so the UI can label it honestly.
//!
//! The calendar is proleptic Gregorian with astronomical year
//! numbering (year 0 is 1 BC, year -43 is 44 BC). Leap seconds
//! are not modelled: Unix time here is 86,400 seconds per day
//! and a `:60` second is rejected by the parsers. The legacy
//! infallible conversions saturate instead of overflowing at
//! `i64` extremes; the `checked_*` variants validate their
//! inputs and return `None` rather than normalising an invalid
//! date (2023-02-29) or wrapping.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Sunday .. 6 = Saturday.
    pub weekday: u32,
}

pub const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
pub const WEEKDAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
pub const MONTHS: [&str; 12] = [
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

/// Smallest real UTC offset, in minutes (UTC-12:00).
pub const MIN_OFFSET_MIN: i32 = -12 * 60;
/// Largest real UTC offset, in minutes (UTC+14:00).
pub const MAX_OFFSET_MIN: i32 = 14 * 60;

fn clamp_i64(v: i128) -> i64 {
    v.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Hinnant's algorithm in `i128`, so no intermediate can
/// overflow for any `i64` year or `u32` month/day. Out-of-range
/// months/days normalise arithmetically (month 13 rolls into
/// the next year); use [`checked_days_from_civil`] to reject
/// them instead.
fn days_from_civil_wide(y: i64, m: u32, d: u32) -> i128 {
    let y = if m <= 2 { y as i128 - 1 } else { y as i128 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m as i128 - 3 } else { m as i128 + 9 };
    let doy = (153 * mp + 2) / 5 + d as i128 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Days since 1970-01-01 for a civil date (Hinnant).
/// Saturates at the `i64` extremes instead of overflowing.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    clamp_i64(days_from_civil_wide(y, m, d))
}

/// Civil date for days since 1970-01-01 (Hinnant inverse).
/// Exact for every `i64` day count: the resulting year always
/// fits in an `i64`.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z as i128 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((if m <= 2 { y + 1 } else { y }) as i64, m, d)
}

pub fn weekday_from_days(days: i64) -> u32 {
    // 1970-01-01 was a Thursday (4). Reduce first so the +4
    // cannot overflow at i64::MAX.
    ((days.rem_euclid(7) + 4) % 7) as u32
}

/// True weekday (0 = Sunday) of a civil date, computed on
/// the wide day count so it stays exact for years whose day
/// count saturates `i64` (proof round 3: formatters compared
/// against the saturated count and a lying weekday at
/// year `i64::MIN` passed).
pub(crate) fn weekday_of_civil(year: i64, month: u32, day: u32) -> u32 {
    ((days_from_civil_wide(year, month, day).rem_euclid(7) + 4) % 7) as u32
}

/// Civil time at a fixed offset (minutes east of UTC).
/// Saturates the local-time shift at the `i64` extremes.
pub fn civil_from_unix(unix_secs: i64, offset_min: i32) -> Civil {
    let local = unix_secs.saturating_add(offset_min as i64 * 60);
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month,
        day,
        hour: (secs / 3600) as u32,
        minute: ((secs % 3600) / 60) as u32,
        second: (secs % 60) as u32,
        weekday: weekday_from_days(days),
    }
}

/// Like [`civil_from_unix`], but `None` when the offset shift
/// would overflow instead of saturating, or when the offset
/// is outside the real `MIN_OFFSET_MIN..=MAX_OFFSET_MIN`
/// range every other checked entry point enforces (proof
/// round 3: this pair happily adopted UTC+35791394).
pub fn checked_civil_from_unix(unix_secs: i64, offset_min: i32) -> Option<Civil> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) {
        return None;
    }
    unix_secs.checked_add(offset_min as i64 * 60)?;
    Some(civil_from_unix(unix_secs, offset_min))
}

/// Inverse of [`civil_from_unix`]. Invalid fields normalise
/// arithmetically and the result saturates; use
/// [`checked_unix_from_civil`] to reject them. The `weekday`
/// field is ignored (callers may leave it as a dummy).
pub fn unix_from_civil(c: &Civil, offset_min: i32) -> i64 {
    clamp_i64(
        days_from_civil_wide(c.year, c.month, c.day) * 86_400
            + c.hour as i128 * 3600
            + c.minute as i128 * 60
            + c.second as i128
            - offset_min as i128 * 60,
    )
}

/// Like [`unix_from_civil`], but `None` for an invalid date
/// (2023-02-29, month 13), an out-of-range time of day
/// (24:00, leap second `:60`), or a result outside `i64`.
/// The `weekday` field is ignored, as in [`unix_from_civil`].
pub fn checked_unix_from_civil(c: &Civil, offset_min: i32) -> Option<i64> {
    if !is_valid_date(c.year, c.month, c.day)
        || c.hour >= 24
        || c.minute >= 60
        || c.second >= 60
        || !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
    {
        return None;
    }
    i64::try_from(
        days_from_civil_wide(c.year, c.month, c.day) * 86_400
            + c.hour as i128 * 3600
            + c.minute as i128 * 60
            + c.second as i128
            - offset_min as i128 * 60,
    )
    .ok()
}

pub fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// 366 in a leap year, else 365.
pub fn days_in_year(y: i64) -> u32 {
    if is_leap_year(y) {
        366
    } else {
        365
    }
}

/// Whether `(y, m, d)` is a real proleptic Gregorian date:
/// month 1..=12 and day within that month (so 2000-02-29 is
/// valid, 1900-02-29 and 2023-02-29 are not).
pub fn is_valid_date(y: i64, m: u32, d: u32) -> bool {
    (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
}

/// Like [`days_from_civil`], but `None` for an invalid date
/// or a day count outside `i64`.
pub fn checked_days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !is_valid_date(y, m, d) {
        return None;
    }
    i64::try_from(days_from_civil_wide(y, m, d)).ok()
}

/// Day of year, 1-based (2026-12-15 is 349; 2024-12-31 is
/// 366). `None` for an invalid date.
pub fn day_of_year(y: i64, m: u32, d: u32) -> Option<u32> {
    if !is_valid_date(y, m, d) {
        return None;
    }
    let before: u32 = (1..m).map(|mm| days_in_month(y, mm)).sum();
    Some(before + d)
}

/// ISO 8601 week date: `(iso_year, week 1..=53, weekday
/// 1=Monday..7=Sunday)`. The ISO year can differ from the
/// calendar year near January/December (2021-01-01 is
/// 2020-W53-5). `None` for an invalid date or a day count
/// outside `i64`.
pub fn iso_week_date(y: i64, m: u32, d: u32) -> Option<(i64, u32, u32)> {
    let days = checked_days_from_civil(y, m, d)?;
    // Sunday=0..Saturday=6 -> Monday=1..Sunday=7.
    let iso_weekday = (weekday_from_days(days) + 6) % 7 + 1;
    // The Thursday of this week decides the ISO year.
    let thursday = days.checked_add(4 - iso_weekday as i64)?;
    let (iso_year, _, _) = civil_from_days(thursday);
    let jan1 = checked_days_from_civil(iso_year, 1, 1)?;
    let week = ((thursday - jan1) / 7 + 1) as u32;
    Some((iso_year, week, iso_weekday))
}

/// 53 if the ISO year starts on a Thursday, or on a
/// Wednesday in a leap year; else 52. Computed from the
/// Jan 1 weekday in wide arithmetic, so it is exact even
/// for years whose day count would overflow `i64`.
pub fn weeks_in_iso_year(y: i64) -> u32 {
    let jan1_weekday = (days_from_civil_wide(y, 1, 1).rem_euclid(7) + 4) % 7;
    if jan1_weekday == 4 || (jan1_weekday == 3 && is_leap_year(y)) {
        53
    } else {
        52
    }
}

/// `17:05`, `17:05:30`, `5:05 PM` or `5:05:30 PM`.
/// A hand-built `Civil` with an out-of-range time of day
/// formats as `--:--` (or `--:--:--`) instead of a
/// plausible-looking wrong time.
pub fn format_time(c: &Civil, hour12: bool, seconds: bool) -> String {
    if c.hour >= 24 || c.minute >= 60 || c.second >= 60 {
        return if seconds { "--:--:--" } else { "--:--" }.into();
    }
    if hour12 {
        let (h, suffix) = match c.hour {
            0 => (12, "AM"),
            1..=11 => (c.hour, "AM"),
            12 => (12, "PM"),
            _ => (c.hour - 12, "PM"),
        };
        if seconds {
            format!("{h}:{:02}:{:02} {suffix}", c.minute, c.second)
        } else {
            format!("{h}:{:02} {suffix}", c.minute)
        }
    } else if seconds {
        format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)
    } else {
        format!("{:02}:{:02}", c.hour, c.minute)
    }
}

/// Astronomical year as a label: `2026`, `1 BC` for year 0,
/// `44 BC` for year -43.
pub(crate) fn format_year(y: i64) -> String {
    if y > 0 {
        format!("{y}")
    } else {
        // i128 so i64::MIN cannot overflow the negation.
        format!("{} BC", 1 - y as i128)
    }
}

/// `Tuesday, 15 December 2026`. A hand-built `Civil` with an
/// invalid date, or a weekday that does not match the date,
/// formats as `Invalid date` instead of a plausible-looking
/// wrong weekday (proof round 2: the old code printed the
/// caller-supplied weekday unchecked, so 2026-12-15 with
/// `weekday: 0` read "Sunday, 15 December 2026").
pub fn format_date_long(c: &Civil) -> String {
    if !is_valid_date(c.year, c.month, c.day)
        || c.weekday != weekday_of_civil(c.year, c.month, c.day)
    {
        return "Invalid date".into();
    }
    format!(
        "{}, {} {} {}",
        WEEKDAYS.get(c.weekday as usize).copied().unwrap_or("?"),
        c.day,
        c.month
            .checked_sub(1)
            .and_then(|m| MONTHS.get(m as usize))
            .copied()
            .unwrap_or("?"),
        format_year(c.year)
    )
}

/// `Tue 15 Dec 2026` (see [`format_date_long`] for invalid
/// input handling).
pub fn format_date_short(c: &Civil) -> String {
    if !is_valid_date(c.year, c.month, c.day)
        || c.weekday != weekday_of_civil(c.year, c.month, c.day)
    {
        return "Invalid date".into();
    }
    format!(
        "{} {} {} {}",
        WEEKDAYS_SHORT
            .get(c.weekday as usize)
            .copied()
            .unwrap_or("?"),
        c.day,
        &MONTHS[(c.month - 1) as usize][..3],
        format_year(c.year)
    )
}

/// `UTC-05:00`, `UTC+05:30`, `UTC` for zero. Exact for every
/// `i32`, including `i32::MIN` (whose `abs()` would overflow).
pub fn format_offset(offset_min: i32) -> String {
    if offset_min == 0 {
        return "UTC".into();
    }
    let sign = if offset_min < 0 { '-' } else { '+' };
    let a = offset_min.unsigned_abs() as i64;
    format!("UTC{sign}{:02}:{:02}", a / 60, a % 60)
}

/// Parse a UTC offset to minutes east of UTC: `Z`, `+HHMM` /
/// `-HHMM` (the `date +%z` shape), or `+HH:MM` / `-HH:MM`.
/// The sign is required (a bare `0530` is ambiguous), minutes
/// must be under 60, and the total must be a real offset
/// (UTC-12:00..=UTC+14:00, so `+1401` and `-1230` are
/// rejected rather than adopted).
pub fn parse_offset_hhmm(s: &str) -> Option<i32> {
    let s = s.trim();
    if !s.is_ascii() {
        return None;
    }
    if s == "Z" || s == "z" {
        return Some(0);
    }
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1i32, r),
        None => (1i32, s.strip_prefix('+')?),
    };
    let (hh, mm) = match rest.split_once(':') {
        Some((h, m)) => (h, m),
        None if rest.len() == 4 => (&rest[..2], &rest[2..]),
        None => return None,
    };
    if hh.len() != 2
        || mm.len() != 2
        || !hh.bytes().all(|b| b.is_ascii_digit())
        || !mm.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let total = sign * (hh.parse::<i32>().ok()? * 60 + mm.parse::<i32>().ok()?);
    // RFC 3339 `-00:00` means "offset unknown", not UTC
    // (the leap parser already refuses it; proof 19).
    if sign < 0 && total == 0 {
        return None;
    }
    if mm.parse::<i32>().ok()? > 59 || !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&total) {
        return None;
    }
    Some(total)
}

/// Two ASCII digits as a number (`"07"` -> 7); anything else
/// (signs, spaces, one or three digits) is `None`.
fn parse_two_digits(s: &str) -> Option<u32> {
    if s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

/// Parse `HH:MM` (24-hour) for alarm entry. The hour may be
/// one or two digits (`7:30`); the minute must be exactly
/// two (`7:5`, `+7:30` and `007:30` are rejected).
pub fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.trim().split_once(':')?;
    if h.is_empty()
        || h.len() > 2
        || m.len() != 2
        || !h.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let h: u32 = h.parse().ok()?;
    let m = parse_two_digits(m)?;
    (h < 24 && m < 60).then_some((h, m))
}

/// Parse a time of day to `(hour, minute, second)`:
/// `17:05`, `17:05:30`, `5:05 PM`, `5:05:30 pm`, `12:00 AM`
/// (the meridiem may also be attached: `5:05PM`).
/// A meridiem makes the hour 1..=12; without one it is
/// 0..=23. Leap second `:60` is rejected (not modelled).
pub fn parse_time_of_day(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    let (body, meridiem) = if lower.ends_with("am") || lower.ends_with("pm") {
        let body = s[..s.len() - 2].trim_end();
        // Require a digit before the meridiem so a bare
        // "am"/"pm" or a word ending in those letters fails.
        if !body.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
            return None;
        }
        (body, Some(lower.ends_with("pm")))
    } else {
        (s, None)
    };
    let mut parts = body.split(':');
    let h_raw = parts.next()?;
    if h_raw.is_empty() || h_raw.len() > 2 || !h_raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: u32 = h_raw.parse().ok()?;
    let m = parse_two_digits(parts.next()?)?;
    let sec = match parts.next() {
        Some(sec) => parse_two_digits(sec)?,
        None => 0,
    };
    if parts.next().is_some() || m >= 60 || sec >= 60 {
        return None;
    }
    let hour = match meridiem {
        None if h < 24 => h,
        Some(false) if (1..=12).contains(&h) => h % 12,
        Some(true) if (1..=12).contains(&h) => h % 12 + 12,
        _ => return None,
    };
    Some((hour, m, sec))
}

/// `2026-12-15`. `None` for an invalid date or a year outside
/// 0..=9999 (the four-digit ISO range used here).
pub fn format_iso_date(c: &Civil) -> Option<String> {
    if !is_valid_date(c.year, c.month, c.day) || !(0..=9999).contains(&c.year) {
        return None;
    }
    Some(format!("{:04}-{:02}-{:02}", c.year, c.month, c.day))
}

/// `2026-12-15T17:05:30-05:00` (`Z` for a zero offset).
/// `None` for an invalid date/time, a year outside 0..=9999,
/// or an offset outside the real UTC range.
pub fn format_iso_datetime(c: &Civil, offset_min: i32) -> Option<String> {
    if c.hour >= 24
        || c.minute >= 60
        || c.second >= 60
        || !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
    {
        return None;
    }
    let date = format_iso_date(c)?;
    let offset = if offset_min == 0 {
        "Z".to_string()
    } else {
        let sign = if offset_min < 0 { '-' } else { '+' };
        let a = offset_min.unsigned_abs() as i32;
        format!("{sign}{:02}:{:02}", a / 60, a % 60)
    };
    Some(format!(
        "{date}T{:02}:{:02}:{:02}{offset}",
        c.hour, c.minute, c.second
    ))
}

/// Parse a strict ISO date `YYYY-MM-DD` (year 0000..=9999,
/// astronomical numbering). Invalid dates such as
/// `2023-02-29` are rejected, not rolled into March.
pub fn parse_iso_date(s: &str) -> Option<(i64, u32, u32)> {
    let s = s.trim();
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s[..4].parse().ok()?;
    if !s[..4].bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let month = parse_two_digits(&s[5..7])?;
    let day = parse_two_digits(&s[8..10])?;
    is_valid_date(year, month, day).then_some((year, month, day))
}

/// Parse an ISO datetime `YYYY-MM-DDTHH:MM[:SS]` followed by
/// `Z` or a `±HH:MM` / `±HHMM` offset, returning the civil
/// time (weekday computed) and offset minutes. A space may
/// replace the `T`. Fractional seconds and leap seconds are
/// rejected rather than silently dropped.
pub fn parse_iso_datetime(s: &str) -> Option<(Civil, i32)> {
    let s = s.trim();
    if !s.is_ascii() || s.len() < 17 {
        return None;
    }
    let (year, month, day) = parse_iso_date(&s[..10])?;
    if !matches!(s.as_bytes()[10], b'T' | b't' | b' ') {
        return None;
    }
    let rest = &s[11..];
    // Time is HH:MM or HH:MM:SS; the offset follows it.
    let (time, offset) = if rest.len() >= 8 && rest.as_bytes().get(5) == Some(&b':') {
        (&rest[..8], &rest[8..])
    } else if rest.len() >= 5 {
        (&rest[..5], &rest[5..])
    } else {
        return None;
    };
    let (hour, minute, second) = parse_time_of_day(time)?;
    if time.len() == 5 && second != 0 {
        return None;
    }
    // Internal whitespace before the offset is not ISO;
    // parse_offset_hhmm trims, so refuse it here first.
    if offset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let offset_min = parse_offset_hhmm(offset)?;
    let days = checked_days_from_civil(year, month, day)?;
    Some((
        Civil {
            year,
            month,
            day,
            hour,
            minute,
            second,
            weekday: weekday_from_days(days),
        },
        offset_min,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetSource {
    /// `--offset-min` argument or explicit user choice.
    Explicit,
    /// `CRABBY_TZ_OFFSET_SECS` environment variable.
    Env,
    /// `date +%z` subprocess (Unix).
    SystemDate,
    /// Nothing found; UTC assumed and labelled.
    UtcFallback,
}

impl OffsetSource {
    pub fn label(self) -> &'static str {
        match self {
            OffsetSource::Explicit => "set explicitly",
            OffsetSource::Env => "from CRABBY_TZ_OFFSET_SECS",
            OffsetSource::SystemDate => "from system date",
            OffsetSource::UtcFallback => "UTC fallback (no local offset found)",
        }
    }
}

/// Offset minutes from a `CRABBY_TZ_OFFSET_SECS` value, or
/// `None` when it is not a real, whole-minute offset. A
/// sub-minute value (some historical LMT offsets) is refused
/// rather than truncated toward zero, and an out-of-range
/// value is refused rather than wrapping through an `i32`
/// cast; discovery then falls through to the next source.
pub fn offset_min_from_env_secs(secs: i64) -> Option<i32> {
    if secs % 60 != 0 {
        return None;
    }
    let min = i32::try_from(secs / 60).ok()?;
    (MIN_OFFSET_MIN..=MAX_OFFSET_MIN)
        .contains(&min)
        .then_some(min)
}

/// Discover the local fixed offset. See module docs for the
/// chain; the returned source lets the UI label it honestly.
/// An invalid env value falls through to `date +%z` instead
/// of being adopted.
pub fn discover_offset_min() -> (i32, OffsetSource) {
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Ok(secs) = v.trim().parse::<i64>() {
            if let Some(min) = offset_min_from_env_secs(secs) {
                return (min, OffsetSource::Env);
            }
        }
    }
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("date").arg("+%z").output() {
            if out.status.success() {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    if let Some(min) = parse_offset_hhmm(&s) {
                        return (min, OffsetSource::SystemDate);
                    }
                }
            }
        }
    }
    (0, OffsetSource::UtcFallback)
}

/// Duration as `MM:SS.cc`, `H:MM:SS` or `H:MM:SS.cc`.
pub fn format_duration_ms(ms: i64, centis: bool) -> String {
    let ms = ms.max(0);
    let total_secs = ms / 1000;
    let (h, m, s) = (total_secs / 3600, (total_secs % 3600) / 60, total_secs % 60);
    let base = if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    };
    if centis {
        format!("{base}.{:02}", (ms % 1000) / 10)
    } else {
        base
    }
}

/// Human remaining time: `2 h 5 min`, `45 min`, `30 s`, `now`.
pub fn format_remaining(secs: i64) -> String {
    if secs <= 0 {
        return "now".into();
    }
    let (d, h, m, s) = (
        secs / 86_400,
        (secs % 86_400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else if m > 0 {
        if s > 0 && m < 10 {
            format!("{m} min {s} s")
        } else {
            format!("{m} min")
        }
    } else {
        format!("{s} s")
    }
}

/// Signed relative time for schedule previews: `in 2 h 5 min`
/// for a future instant, `3 d 4 h ago` for a past one, `now`
/// for zero. English unit abbreviations, matching
/// [`format_remaining`]; saturates instead of overflowing on
/// `i64::MIN`/`MAX` deltas.
pub fn format_relative_secs(delta_secs: i64) -> String {
    if delta_secs == 0 {
        return "now".into();
    }
    let magnitude = (delta_secs as i128).unsigned_abs().min(i64::MAX as u128) as i64;
    if delta_secs > 0 {
        format!("in {}", format_remaining(magnitude))
    } else {
        format!("{} ago", format_remaining(magnitude))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_secs_future_past_and_extremes() {
        assert_eq!(format_relative_secs(0), "now");
        assert_eq!(format_relative_secs(30), "in 30 s");
        assert_eq!(format_relative_secs(3600 + 300), "in 1 h 5 min");
        assert_eq!(format_relative_secs(-90), "1 min 30 s ago");
        assert_eq!(
            format_relative_secs(-(2 * 86_400 + 3 * 3600)),
            "2 d 3 h ago"
        );
        // Extremes saturate instead of overflowing on negation.
        assert!(format_relative_secs(i64::MIN).ends_with("ago"));
        assert!(format_relative_secs(i64::MAX).starts_with("in "));
    }

    #[test]
    fn civil_roundtrip_and_known_dates() {
        // Epoch: Thursday 1 Jan 1970 00:00 UTC.
        let c = civil_from_unix(0, 0);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.weekday),
            (1970, 1, 1, 0, 4)
        );
        // 2026-12-15 22:05:30 UTC = 17:05:30 at UTC-5, a Tuesday.
        let c = civil_from_unix(1_797_372_330, -300);
        assert_eq!(
            (c.year, c.month, c.day, c.hour, c.minute, c.second, c.weekday),
            (2026, 12, 15, 17, 5, 30, 2)
        );
        assert_eq!(unix_from_civil(&c, -300), 1_797_372_330);
        // Leap day.
        let c = civil_from_unix(days_from_civil(2024, 2, 29) * 86_400, 0);
        assert_eq!((c.year, c.month, c.day), (2024, 2, 29));
        assert!(is_leap_year(2024) && !is_leap_year(2026) && is_leap_year(2000));
        assert_eq!(days_in_month(2026, 2), 28);
        // Negative offset crossing midnight backwards.
        let c = civil_from_unix(3600, -300);
        assert_eq!((c.year, c.month, c.day, c.hour), (1969, 12, 31, 20));
        // Half-hour offset.
        let c = civil_from_unix(0, 330);
        assert_eq!((c.hour, c.minute), (5, 30));
    }

    #[test]
    fn formatting() {
        let c = civil_from_unix(1_797_372_330, -300);
        assert_eq!(format_time(&c, false, false), "17:05");
        assert_eq!(format_time(&c, false, true), "17:05:30");
        assert_eq!(format_time(&c, true, false), "5:05 PM");
        assert_eq!(format_date_long(&c), "Tuesday, 15 December 2026");
        assert_eq!(format_date_short(&c), "Tue 15 Dec 2026");
        assert_eq!(format_offset(-300), "UTC-05:00");
        assert_eq!(format_offset(330), "UTC+05:30");
        assert_eq!(format_offset(0), "UTC");
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("garbage"), None);
        assert_eq!(parse_hhmm("07:30"), Some((7, 30)));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(format_duration_ms(83_450, true), "01:23.45");
        assert_eq!(format_duration_ms(3_723_000, false), "1:02:03");
        assert_eq!(format_remaining(7_500), "2 h 5 min");
        assert_eq!(format_remaining(45), "45 s");
        assert_eq!(format_remaining(0), "now");
    }

    #[test]
    fn extreme_and_malformed_inputs_do_not_panic_or_wrap() {
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("+1401"), None);
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("-1201"), None);
        assert_eq!(parse_offset_hhmm("0530"), None);
        assert_eq!(parse_hhmm("7:05"), Some((7, 5)));
        assert_eq!(parse_hhmm("+7:05"), None);
        assert_eq!(parse_hhmm("07:5"), None);
        assert_eq!(parse_hhmm("07:60"), None);
        assert!(format_offset(i32::MIN).starts_with("UTC-"));
        let bad = Civil {
            year: 2026,
            month: 0,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 99,
        };
        assert_eq!(format_date_long(&bad), "Invalid date");
        assert_eq!(format_date_short(&bad), "Invalid date");
        let _ = civil_from_unix(i64::MAX, 840);
        let _ = unix_from_civil(&bad, i32::MIN);
    }

    #[test]
    fn leap_centuries_negative_years_and_known_weekdays() {
        assert!(is_leap_year(2000) && !is_leap_year(1900) && !is_leap_year(2100));
        assert!(is_leap_year(0) && is_leap_year(-400) && !is_leap_year(-100));
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_year(2024), 366);
        assert_eq!(days_in_year(2026), 365);
        // Known weekdays: 2000-01-01 Saturday, 1900-01-01 and
        // proleptic 0001-01-01 Mondays, day before epoch Wed.
        assert_eq!(weekday_from_days(days_from_civil(2000, 1, 1)), 6);
        assert_eq!(weekday_from_days(days_from_civil(1900, 1, 1)), 1);
        assert_eq!(days_from_civil(1, 1, 1), -719_162);
        assert_eq!(weekday_from_days(-719_162), 1);
        assert_eq!(weekday_from_days(-1), 3);
        // Roundtrip across eras, including BC years.
        for (y, m, d) in [
            (2026, 12, 15),
            (2024, 2, 29),
            (1970, 1, 1),
            (1900, 3, 1),
            (1, 1, 1),
            (0, 2, 29),
            (-43, 3, 15),
            (-400, 2, 29),
            (9999, 12, 31),
        ] {
            assert_eq!(
                civil_from_days(days_from_civil(y, m, d)),
                (y, m, d),
                "{y}-{m}-{d}"
            );
            assert_eq!(
                checked_days_from_civil(y, m, d),
                Some(days_from_civil(y, m, d))
            );
        }
    }

    #[test]
    fn checked_conversions_reject_invalid_and_overflow() {
        for (y, m, d) in [
            (2023, 2, 29),
            (1900, 2, 29),
            (2026, 13, 1),
            (2026, 0, 1),
            (2026, 4, 31),
            (2026, 1, 0),
        ] {
            assert!(!is_valid_date(y, m, d), "{y}-{m}-{d}");
            assert_eq!(checked_days_from_civil(y, m, d), None);
            assert_eq!(day_of_year(y, m, d), None);
            assert_eq!(iso_week_date(y, m, d), None);
        }
        assert_eq!(checked_days_from_civil(i64::MAX, 1, 1), None);
        let bad_time = Civil {
            year: 2026,
            month: 12,
            day: 15,
            hour: 24,
            minute: 0,
            second: 0,
            weekday: 2,
        };
        assert_eq!(checked_unix_from_civil(&bad_time, 0), None);
        let leap_second = Civil {
            second: 60,
            ..bad_time
        };
        let leap_second = Civil {
            hour: 23,
            minute: 59,
            ..leap_second
        };
        assert_eq!(checked_unix_from_civil(&leap_second, 0), None);
        let ok = Civil {
            hour: 17,
            minute: 5,
            second: 30,
            ..bad_time
        };
        assert_eq!(checked_unix_from_civil(&ok, -300), Some(1_797_372_330));
        // Weekday is ignored by the checked inverse too.
        assert_eq!(
            checked_unix_from_civil(&Civil { weekday: 99, ..ok }, -300),
            Some(1_797_372_330)
        );
    }

    #[test]
    fn extremes_saturate_instead_of_overflowing() {
        assert_eq!(days_from_civil(i64::MAX, 1, 1), i64::MAX);
        assert_eq!(days_from_civil(i64::MIN, 1, 1), i64::MIN);
        assert_eq!(weekday_from_days(i64::MAX), 4);
        assert_eq!(weekday_from_days(i64::MIN), 3);
        for z in [i64::MAX, i64::MIN] {
            let (y, m, d) = civil_from_days(z);
            assert!(is_valid_date(y, m, d));
            assert_eq!(days_from_civil(y, m, d), z);
        }
        let c = civil_from_unix(i64::MAX, MAX_OFFSET_MIN);
        assert!(is_valid_date(c.year, c.month, c.day) && c.hour < 24 && c.weekday < 7);
        assert_eq!(checked_civil_from_unix(i64::MAX, MAX_OFFSET_MIN), None);
        assert!(checked_civil_from_unix(i64::MAX, MIN_OFFSET_MIN).is_some());
        assert_eq!(checked_civil_from_unix(i64::MIN, MIN_OFFSET_MIN), None);
        let far = Civil {
            year: i64::MAX,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 0,
        };
        assert_eq!(unix_from_civil(&far, 0), i64::MAX);
        assert_eq!(checked_unix_from_civil(&far, 0), None);
        assert_eq!(format_offset(i32::MIN), "UTC-35791394:08");
    }

    #[test]
    fn ordinal_and_iso_week_dates() {
        assert_eq!(day_of_year(2026, 12, 15), Some(349));
        assert_eq!(day_of_year(2024, 12, 31), Some(366));
        assert_eq!(day_of_year(2024, 2, 29), Some(60));
        assert_eq!(iso_week_date(2026, 12, 15), Some((2026, 51, 2)));
        assert_eq!(iso_week_date(2021, 1, 1), Some((2020, 53, 5)));
        assert_eq!(iso_week_date(2019, 12, 29), Some((2019, 52, 7)));
        assert_eq!(iso_week_date(2019, 12, 30), Some((2020, 1, 1)));
        assert_eq!(iso_week_date(2023, 1, 1), Some((2022, 52, 7)));
        assert_eq!(weeks_in_iso_year(2020), 53);
        assert_eq!(weeks_in_iso_year(2021), 52);
        assert_eq!(weeks_in_iso_year(2026), 53);
        assert_eq!(weeks_in_iso_year(2014), 52);
    }

    #[test]
    fn invalid_civil_formats_honestly_without_panicking() {
        let base = civil_from_unix(1_797_372_330, -300);
        assert_eq!(
            format_time(&Civil { hour: 25, ..base }, true, false),
            "--:--"
        );
        assert_eq!(
            format_time(&Civil { minute: 60, ..base }, false, true),
            "--:--:--"
        );
        assert_eq!(
            format_date_long(&Civil { month: 13, ..base }),
            "Invalid date"
        );
        assert_eq!(
            format_date_short(&Civil { month: 0, ..base }),
            "Invalid date"
        );
        assert_eq!(
            format_date_long(&Civil { weekday: 7, ..base }),
            "Invalid date"
        );
        assert_eq!(
            format_date_long(&Civil {
                day: 31,
                month: 4,
                ..base
            }),
            "Invalid date"
        );
        // Astronomical years label as BC (year 0 = 1 BC).
        let bc = Civil {
            year: -43,
            month: 3,
            day: 15,
            hour: 12,
            minute: 0,
            second: 0,
            weekday: 5,
        };
        assert_eq!(format_date_long(&bc), "Friday, 15 March 44 BC");
        assert_eq!(
            format_date_short(&Civil {
                year: 0,
                weekday: 3,
                ..bc
            }),
            "Wed 15 Mar 1 BC"
        );
    }

    #[test]
    fn offset_and_time_parsing_is_strict() {
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("+05:30"), Some(330));
        assert_eq!(parse_offset_hhmm("Z"), Some(0));
        for bad in [
            "+1401",
            "-1201",
            "-1400",
            "+1460",
            "0530",
            "+05:60",
            "+5:30",
            "+053",
            "UTC+05:30",
            "",
        ] {
            assert_eq!(parse_offset_hhmm(bad), None, "{bad}");
        }
        assert_eq!(parse_hhmm("7:30"), Some((7, 30)));
        for bad in ["7:5", "+7:30", "007:30", "7:300", "24:00", "7 :30"] {
            assert_eq!(parse_hhmm(bad), None, "{bad}");
        }
        assert_eq!(parse_time_of_day("17:05"), Some((17, 5, 0)));
        assert_eq!(parse_time_of_day("17:05:30"), Some((17, 5, 30)));
        assert_eq!(parse_time_of_day("5:05 PM"), Some((17, 5, 0)));
        assert_eq!(parse_time_of_day("12:00 AM"), Some((0, 0, 0)));
        assert_eq!(parse_time_of_day("12:00 pm"), Some((12, 0, 0)));
        assert_eq!(parse_time_of_day("5:05PM"), Some((17, 5, 0)));
        for bad in [
            "13:00 PM",
            "0:30 AM",
            "24:00",
            "23:59:60",
            "5:5 PM",
            "17:05:30.5",
        ] {
            assert_eq!(parse_time_of_day(bad), None, "{bad}");
        }
        assert_eq!(offset_min_from_env_secs(-18_000), Some(-300));
        assert_eq!(offset_min_from_env_secs(50_400), Some(840));
        assert_eq!(offset_min_from_env_secs(-90), None);
        assert_eq!(offset_min_from_env_secs(50_460), None);
        assert_eq!(offset_min_from_env_secs(i64::MAX), None);
    }

    #[test]
    fn iso_format_and_parse_roundtrip() {
        let c = civil_from_unix(1_797_372_330, -300);
        assert_eq!(format_iso_date(&c).as_deref(), Some("2026-12-15"));
        assert_eq!(
            format_iso_datetime(&c, -300).as_deref(),
            Some("2026-12-15T17:05:30-05:00")
        );
        assert_eq!(
            format_iso_datetime(&civil_from_unix(0, 0), 0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(format_iso_date(&Civil { year: 10_000, ..c }), None);
        assert_eq!(format_iso_datetime(&c, 841), None);
        assert_eq!(parse_iso_date("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_iso_date("0000-02-29"), Some((0, 2, 29)));
        for bad in [
            "2023-02-29",
            "2026-13-01",
            "2026-1-15",
            "15-12-2026",
            "2026/12/15",
        ] {
            assert_eq!(parse_iso_date(bad), None, "{bad}");
        }
        let (parsed, offset) = parse_iso_datetime("2026-12-15T17:05:30-05:00").unwrap();
        assert_eq!(parsed, c);
        assert_eq!(offset, -300);
        assert_eq!(
            checked_unix_from_civil(&parsed, offset),
            Some(1_797_372_330)
        );
        let (parsed, offset) = parse_iso_datetime("1970-01-01 00:00Z").unwrap();
        assert_eq!((parsed.year, parsed.weekday, offset), (1970, 4, 0));
        for bad in [
            "2026-12-15T17:05:30.5-05:00",
            "2026-12-15T23:59:60Z",
            "2026-12-15T17:05:30",
            "2026-12-15T17:05:30+14:01",
            "2023-02-29T00:00Z",
        ] {
            assert_eq!(parse_iso_datetime(bad), None, "{bad}");
        }
    }
}
