//! Civil date/time conversion without a date crate: Howard
//! Hinnant's days-from-civil algorithms, fixed UTC offsets, and
//! formatting (same approach as crabby-clock / crabby-calendar).
//! There is no timezone database here: offsets are fixed minutes
//! east of UTC, so daylight-saving transitions are NOT applied.
//! The UI labels the offset and its source wherever a time is
//! shown.
//!
//! Local offset discovery follows the Crabby Shell precedent:
//! `CRABBY_TZ_OFFSET_SECS` env, else `date +%z` on Unix, else
//! UTC. The source is reported so the UI can label it honestly.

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

/// Days since 1970-01-01 for a civil date (Hinnant).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    // Clamp hostile inputs (auth pattern) so arithmetic
    // cannot overflow.
    let y = y.clamp(-1_000_000, 1_000_000);
    let m = m.clamp(1, 12);
    let d = d.clamp(1, 31);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date for days since 1970-01-01 (Hinnant inverse).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z.clamp(-365_000_000, 365_000_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn weekday_from_days(days: i64) -> u32 {
    // 1970-01-01 was a Thursday (4).
    days.saturating_add(4).rem_euclid(7) as u32
}

/// Civil time at a fixed offset (minutes east of UTC).
pub fn civil_from_unix(unix_secs: i64, offset_min: i32) -> Civil {
    let offset_min = offset_min.clamp(-12 * 60, 14 * 60);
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

/// Inverse of [`civil_from_unix`].
pub fn unix_from_civil(c: &Civil, offset_min: i32) -> i64 {
    let offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    days_from_civil(c.year, c.month, c.day)
        .saturating_mul(86_400)
        .saturating_add(c.hour.min(23) as i64 * 3600)
        .saturating_add(c.minute.min(59) as i64 * 60)
        .saturating_add(c.second.min(60) as i64)
        .saturating_sub(offset_min as i64 * 60)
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

/// Weekday (0 = Sunday) of the first day of a month; the mini
/// calendar grid starts there.
pub fn first_weekday_of_month(y: i64, m: u32) -> u32 {
    weekday_from_days(days_from_civil(y, m, 1))
}

/// `17:05`, `17:05:30`, `5:05 PM` or `5:05:30 PM`.
pub fn format_time(c: &Civil, hour12: bool, seconds: bool) -> String {
    // Public fields: hand-built values must not print
    // impossible times or underflow the 12-hour conversion.
    let c = &Civil {
        hour: c.hour.min(23),
        minute: c.minute.min(59),
        second: c.second.min(60),
        ..*c
    };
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

/// `Tuesday, 15 December 2026`.
pub fn format_date_long(c: &Civil) -> String {
    format!(
        "{}, {} {} {}",
        WEEKDAYS[(c.weekday % 7) as usize],
        c.day.clamp(1, 31),
        MONTHS[(c.month.clamp(1, 12) - 1) as usize],
        c.year
    )
}

/// `Tue 15 Dec 2026`.
pub fn format_date_short(c: &Civil) -> String {
    format!(
        "{} {} {} {}",
        WEEKDAYS_SHORT[(c.weekday % 7) as usize],
        c.day.clamp(1, 31),
        &MONTHS[(c.month.clamp(1, 12) - 1) as usize][..3],
        c.year
    )
}

/// `December 2026`.
pub fn format_month_year(year: i64, month: u32) -> String {
    format!("{} {}", MONTHS[(month.clamp(1, 12) - 1) as usize], year)
}

/// `UTC-05:00`, `UTC+05:30`, `UTC` for zero.
pub fn format_offset(offset_min: i32) -> String {
    if offset_min == 0 {
        return "UTC".into();
    }
    let offset_min = offset_min.clamp(-12 * 60, 14 * 60);
    if offset_min == 0 {
        return "UTC".into();
    }
    let sign = if offset_min < 0 { '-' } else { '+' };
    let a = offset_min.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", a / 60, a % 60)
}

/// Parse `+HHMM` / `-HHMM` (the `date +%z` shape) to offset minutes.
pub fn parse_offset_hhmm(s: &str) -> Option<i32> {
    // `date +%z` output ends with one newline (proof16:
    // refusing it made SystemDate discovery unreachable).
    // Exactly one trailing newline is stripped; other
    // padding stays refused.
    let s = s.strip_suffix('\n').unwrap_or(s);
    // Sign is mandatory (`date +%z` always emits one): an
    // unsigned value must not be guessed positive, and
    // negative zero is not an offset spelling.
    if s == "-0000" {
        return None;
    }
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, s.strip_prefix('+')?),
    };
    if sign < 0 && rest == "0000" {
        return None;
    }
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i32 = rest[..2].parse().ok()?;
    let mm: i32 = rest[2..].parse().ok()?;
    // Real offsets run -12:00..=+14:00 as a total: -12:01
    // is not a zone however the hours/minutes split.
    let total = sign * (hh * 60 + mm);
    if mm > 59 || !(-12 * 60..=14 * 60).contains(&total) {
        return None;
    }
    Some(total)
}

/// Parse `CRABBY_TZ_OFFSET_SECS`: canonical signed decimal
/// (no `+`, leading zeros, `-0` or surrounding space), whole
/// minutes, real range -12:00..=+14:00.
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

/// Human duration: `3 d 4 h`, `2 h 5 min`, `45 min`, `30 s`.
pub fn format_duration_secs(secs: i64) -> String {
    let secs = secs.max(0);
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
        format!("{m} min")
    } else {
        format!("{s} s")
    }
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

/// Discover the local fixed offset. See module docs for the
/// chain; the returned source lets the UI label it honestly.
pub fn discover_offset_min() -> (i32, OffsetSource) {
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Some(min) = parse_env_offset_secs(&v) {
            return (min, OffsetSource::Env);
        }
    }
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("/bin/date").arg("+%z").output() {
            if let Ok(s) = String::from_utf8(out.stdout) {
                if let Some(min) = parse_offset_hhmm(&s) {
                    return (min, OffsetSource::SystemDate);
                }
            }
        }
    }
    (0, OffsetSource::UtcFallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip_and_known_dates() {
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
        let c = civil_from_unix(days_from_civil(2024, 2, 29) * 86_400, 0);
        assert_eq!((c.year, c.month, c.day), (2024, 2, 29));
        assert!(is_leap_year(2024) && !is_leap_year(2026) && is_leap_year(2000));
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2024, 2), 29);
    }

    #[test]
    fn calendar_grid_anchors() {
        // 1 Dec 2026 is a Tuesday (2); Dec 2026 has 31 days.
        assert_eq!(first_weekday_of_month(2026, 12), 2);
        assert_eq!(days_in_month(2026, 12), 31);
        // 1 Jan 2027 is a Friday (5).
        assert_eq!(first_weekday_of_month(2027, 1), 5);
    }

    #[test]
    fn formatting() {
        let c = civil_from_unix(1_797_372_330, -300);
        assert_eq!(format_time(&c, false, false), "17:05");
        assert_eq!(format_time(&c, false, true), "17:05:30");
        assert_eq!(format_time(&c, true, false), "5:05 PM");
        assert_eq!(format_date_long(&c), "Tuesday, 15 December 2026");
        assert_eq!(format_date_short(&c), "Tue 15 Dec 2026");
        assert_eq!(format_month_year(2026, 12), "December 2026");
        assert_eq!(format_offset(-300), "UTC-05:00");
        assert_eq!(format_offset(330), "UTC+05:30");
        assert_eq!(format_offset(0), "UTC");
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(parse_offset_hhmm("garbage"), None);
        assert_eq!(format_duration_secs(90_061), "1 d 1 h");
        assert_eq!(format_duration_secs(7_500), "2 h 5 min");
        assert_eq!(format_duration_secs(45), "45 s");
    }

    #[test]
    fn hostile_inputs_clamp_not_panic() {
        // Extreme unix/offset/year values (auth clamps).
        for (unix, off) in [
            (i64::MAX, i32::MAX),
            (i64::MIN, i32::MIN),
            (i64::MAX, -840),
            (0, i32::MIN),
        ] {
            let c = civil_from_unix(unix, off);
            assert!((1..=12).contains(&c.month));
            assert!(c.weekday <= 6 && c.hour <= 23);
            let _ = format_date_long(&c);
            let _ = unix_from_civil(&c, off);
        }
        assert_eq!(
            days_from_civil(i64::MAX, 99, 99),
            days_from_civil(1_000_000, 12, 31)
        );
        assert_eq!(civil_from_days(i64::MAX), civil_from_days(365_000_000));
        assert!(weekday_from_days(i64::MAX) <= 6);
        // Hand-built impossible Civil formats clamped.
        let bad = Civil {
            year: 2026,
            month: 0,
            day: 0,
            hour: 99,
            minute: 99,
            second: 99,
            weekday: 99,
        };
        assert_eq!(format_time(&bad, true, false), "11:59 PM");
        assert!(format_date_long(&bad).contains("January"));
        assert!(format_date_short(&bad).contains("Jan"));
        assert_eq!(format_month_year(2026, 0), "January 2026");
        assert_eq!(format_month_year(2026, 99), "December 2026");
        assert_eq!(format_offset(i32::MIN), "UTC-12:00");
        assert_eq!(format_offset(i32::MAX), "UTC+14:00");
        assert_eq!(parse_offset_hhmm("+1430"), None);
        assert_eq!(parse_offset_hhmm("-1300"), None);
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_offset_requires_sign() {
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(
            parse_offset_hhmm("0530"),
            None,
            "unsigned offset guessed positive"
        );
        assert_eq!(parse_offset_hhmm(" +0530 "), None);
        assert_eq!(parse_offset_hhmm("-0000"), None);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_offset_hhmm_accepts_date_newline_only() {
        // `date +%z` output ends with a newline; refusing it
        // made SystemDate discovery unreachable and silently
        // fell back to UTC.
        assert_eq!(parse_offset_hhmm("+0530\n"), Some(330));
        assert_eq!(parse_offset_hhmm("-0500\n"), Some(-300));
        assert_eq!(parse_offset_hhmm("+0530\n\n"), None);
        assert_eq!(parse_offset_hhmm("+0530 "), None);
    }
}

#[cfg(test)]
mod env_offset_tests {
    use super::*;

    #[test]
    fn env_offset_secs_canonical_whole_minutes_only() {
        assert_eq!(parse_env_offset_secs("19800"), Some(330));
        assert_eq!(parse_env_offset_secs("-18000"), Some(-300));
        assert_eq!(parse_env_offset_secs("0"), Some(0));
        for bad in ["3599", "+3600", "03600", " 3600", "-0", "999999"] {
            assert_eq!(parse_env_offset_secs(bad), None, "{bad:?} accepted");
        }
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_env_offset_negative_beyond_twelve_hours_refused() {
        assert_eq!(parse_env_offset_secs("-50400"), None);
        assert_eq!(parse_env_offset_secs("-43200"), Some(-720));
        assert_eq!(parse_env_offset_secs("50400"), Some(840));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_offset_below_minus_twelve_hours_refused() {
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("-1201"), None);
        assert_eq!(parse_offset_hhmm("-1230"), None);
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_offset_sign_required() {
        assert_eq!(parse_offset_hhmm("0530"), None);
        assert_eq!(parse_offset_hhmm("-0000"), None);
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
    }
    #[test]
    fn proof93_offset_and_env_canonical() {
        assert_eq!(parse_offset_hhmm("-1201"), None);
        assert_eq!(parse_offset_hhmm("-1259"), None);
        assert_eq!(parse_offset_hhmm("\u{a0}-0500\u{a0}"), None);
        assert_eq!(parse_env_offset_secs("3600"), Some(60));
        for bad in ["+3600", "03600", "-0", " 3600", "3599", "-46800", ""] {
            assert_eq!(parse_env_offset_secs(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof176_tests {
    use super::*;
    #[test]
    fn proof176_offset_clamp_asymmetric() {
        // Real offsets are -12:00..=+14:00 (parse_offset_hhmm /
        // parse_env_offset_secs already refuse -13:00); the
        // clamp/display helpers must not invent UTC-13/-14.
        for off in [-721, -780, -840, i32::MIN] {
            assert_eq!(format_offset(off), "UTC-12:00", "{off}");
            assert_eq!(civil_from_unix(0, off), civil_from_unix(0, -720));
            let c = civil_from_unix(0, -720);
            assert_eq!(unix_from_civil(&c, off), unix_from_civil(&c, -720));
        }
        assert_eq!(format_offset(840), "UTC+14:00");
        assert_eq!(format_offset(-720), "UTC-12:00");
    }
}
