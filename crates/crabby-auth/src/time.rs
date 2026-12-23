//! Civil date/time conversion without a date crate (suite pattern
//! from crabby-clock): Howard Hinnant's days-from-civil
//! algorithms, fixed UTC offsets, and formatting. There is no
//! timezone database here: offsets are fixed minutes east of UTC,
//! so daylight-saving transitions are NOT applied.
//!
//! Local offset discovery follows the Crabby Shell precedent:
//! `CRABBY_TZ_OFFSET_SECS` env, else `date +%z` on Unix, else UTC.
//! The source is reported so the UI can label it honestly.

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
    // Clamp hostile inputs into a range the arithmetic cannot
    // overflow (civil dates in any real UI are far inside it).
    // Wide enough to round-trip every date civil_from_days can
    // print (its clamp is ~1M years), still overflow-safe.
    let y = y.clamp(-10_000_000, 10_000_000);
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
    // Offsets outside the real-world range (-12:00..=+14:00,
    // as parse_offset_hhmm enforces) are clamped rather than
    // overflowing the conversion or honouring a -14:00 zone
    // that does not exist.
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
        // Weekday of the clamped date actually printed, so an
        // extreme timestamp cannot print a mismatched weekday.
        weekday: weekday_from_days(days.clamp(-365_000_000, 365_000_000)),
    }
}

/// `17:05`, `17:05:30`, `5:05 PM` or `5:05:30 PM`.
pub fn format_time(c: &Civil, hour12: bool, seconds: bool) -> String {
    // Civil fields are public; a hand-built value must not print
    // impossible times (or underflow the 12-hour conversion).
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
    // Clamp to the real month length: 31 February is not a date
    // a lock screen may print, however the Civil was built.
    let month = c.month.clamp(1, 12);
    let leap = c.year % 4 == 0 && (c.year % 100 != 0 || c.year % 400 == 0);
    let month_len = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    format!(
        "{}, {} {} {}",
        WEEKDAYS[(c.weekday % 7) as usize],
        c.day.clamp(1, month_len),
        MONTHS[(c.month.clamp(1, 12) - 1) as usize],
        c.year
    )
}

/// Parse `+HHMM` / `-HHMM` (the `date +%z` shape) to offset minutes.
pub fn parse_offset_hhmm(s: &str) -> Option<i32> {
    // `date +%z` emits exactly `+HHMM` plus one LF. Padded,
    // tabbed or CRLF output is not that shape and is refused,
    // not trim-repaired into an offset nobody reported.
    let s = s.strip_suffix('\n').unwrap_or(s);
    // Sign is required: `date +%z` always emits one, and an
    // unsigned `0500` is not that shape.
    let (sign, rest) = match s.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, s.strip_prefix('+')?),
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i32 = rest[..2].parse().ok()?;
    let mm: i32 = rest[2..].parse().ok()?;
    // Real offsets run -12:00..=+14:00; +14:30 and -12:01 are
    // not zones.
    let total = sign * (hh * 60 + mm);
    // -0000 means "unknown zone" (RFC 2822), not UTC.
    if (sign < 0 && total == 0) || mm > 59 || !(-12 * 60..=14 * 60).contains(&total) {
        return None;
    }
    Some(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetSource {
    Explicit,
    Env,
    SystemDate,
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

/// Parse `CRABBY_TZ_OFFSET_SECS`: canonical signed decimal
/// (no `+`, no leading zeros, no surrounding space), a whole
/// number of minutes, inside the real offset range
/// -12:00..=+14:00. Truncating 3599s to 59 minutes would
/// silently invent an offset nobody configured.
pub fn parse_env_offset_secs(v: &str) -> Option<i32> {
    let mag = v.strip_prefix('-').unwrap_or(v);
    if mag.is_empty()
        || !mag.bytes().all(|b| b.is_ascii_digit())
        || (mag.len() > 1 && mag.starts_with('0'))
    {
        return None;
    }
    if v == "-0" {
        return None;
    }
    let secs: i64 = v.parse().ok()?;
    if secs % 60 != 0 || !(-12 * 3600..=14 * 3600).contains(&secs) {
        return None;
    }
    Some((secs / 60) as i32)
}

/// Discover the local fixed offset; the returned source lets the
/// UI label it honestly.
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

/// Human remaining time for lockout countdowns: `2 min 5 s`, `45 s`.
pub fn format_countdown(secs: i64) -> String {
    if secs <= 0 {
        return "0 s".into();
    }
    let (m, s) = (secs / 60, secs % 60);
    if m > 0 {
        if s > 0 {
            format!("{m} min {s} s")
        } else {
            format!("{m} min")
        }
    } else {
        format!("{s} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_known_dates_and_formatting() {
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
        assert_eq!(format_time(&c, true, false), "5:05 PM");
        assert_eq!(format_time(&c, false, true), "17:05:30");
        assert_eq!(format_date_long(&c), "Tuesday, 15 December 2026");
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(parse_offset_hhmm("garbage"), None);
        assert_eq!(format_countdown(45), "45 s");
        assert_eq!(format_countdown(125), "2 min 5 s");
        assert_eq!(format_countdown(0), "0 s");
    }

    #[test]
    fn hostile_inputs_never_panic() {
        for v in [i64::MIN, i64::MAX, -1, 0] {
            let _ = civil_from_unix(v, i32::MAX);
            let _ = civil_from_unix(v, i32::MIN);
            let _ = civil_from_days(v);
            let _ = weekday_from_days(v);
            let _ = days_from_civil(v, u32::MAX, u32::MAX);
            let _ = format_countdown(v);
        }
        let bad = Civil {
            year: 2026,
            month: 0,
            day: 0,
            hour: 99,
            minute: 99,
            second: 99,
            weekday: 99,
        };
        assert_eq!(format_time(&bad, true, true), "11:59:60 PM");
        assert!(format_date_long(&bad).contains("January"));
        let bad2 = Civil { month: 13, ..bad };
        assert!(format_date_long(&bad2).contains("December"));
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("+1401"), None);
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("-1300"), None);
        // -12:59 is past the westernmost real offset (-12:00).
        assert_eq!(parse_offset_hhmm("-1259"), None);
        assert_eq!(parse_offset_hhmm("-1201"), None);
        // Round-trip across a wide range incl. leap rules.
        for days in (-200_000..=200_000).step_by(977) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{y}-{m}-{d}");
        }
        assert_eq!(
            days_from_civil(2000, 2, 29) + 1,
            days_from_civil(2000, 3, 1)
        );
        assert_eq!(
            days_from_civil(1900, 2, 28) + 1,
            days_from_civil(1900, 3, 1)
        );
    }
}

#[cfg(test)]
mod proof37_tests {
    use super::*;
    #[test]
    fn proof37_offset_sign_and_env_canonical() {
        assert_eq!(parse_offset_hhmm("0500"), None, "sign is required");
        assert_eq!(parse_offset_hhmm("+0500"), Some(300));
        assert_eq!(parse_env_offset_secs("3600"), Some(60));
        assert_eq!(parse_env_offset_secs("-18000"), Some(-300));
        for bad in [
            "+3600", "03600", "3599", "-3599", "50460", "-46800", " 3600",
        ] {
            assert_eq!(parse_env_offset_secs(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_offset_and_civil_coherence() {
        assert_eq!(
            parse_offset_hhmm("-0000"),
            None,
            "-0000 is unknown-zone, not UTC"
        );
        assert_eq!(
            parse_offset_hhmm("\u{a0}+0500\u{a0}"),
            None,
            "NBSP padding is not date output"
        );
        assert_eq!(parse_offset_hhmm("+0500\n"), Some(300));
        let feb = Civil {
            year: 2026,
            month: 2,
            day: 31,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 0,
        };
        assert!(
            format_date_long(&feb).contains("28 February 2026"),
            "{}",
            format_date_long(&feb)
        );
        let leap = Civil { year: 2024, ..feb };
        assert!(format_date_long(&leap).contains("29 February 2024"));
        for v in [i64::MAX, i64::MIN] {
            let c = civil_from_unix(v, 0);
            assert_eq!(
                c.weekday,
                weekday_from_days(days_from_civil(c.year, c.month, c.day)),
                "weekday must match printed date at {v}"
            );
        }
    }
    #[test]
    fn proof140_offset_hhmm_is_exact_not_trim_repaired() {
        assert_eq!(parse_offset_hhmm("+0530"), Some(330));
        assert_eq!(parse_offset_hhmm("+0530\n"), Some(330));
        for bad in [
            " +0530",
            "+0530 ",
            "\t+0530",
            "+0530\r\n",
            "+0530\n\n",
            "+0530\t",
        ] {
            assert_eq!(parse_offset_hhmm(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::*;
    #[test]
    fn proof173_civil_offset_clamp_is_real_world_asymmetric() {
        // Real offsets run -12:00..=+14:00 (parse_offset_hhmm
        // already refuses -12:01); the civil conversion must
        // not silently honour -14:00 as a zone.
        assert_eq!(civil_from_unix(0, -840), civil_from_unix(0, -720));
        assert_eq!(civil_from_unix(0, -721), civil_from_unix(0, -720));
        assert_eq!(civil_from_unix(0, 900), civil_from_unix(0, 840));
        assert_ne!(civil_from_unix(0, -720), civil_from_unix(0, 840));
    }
}
