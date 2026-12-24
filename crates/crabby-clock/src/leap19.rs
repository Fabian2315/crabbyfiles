//! Leap-19 depth: OpenStreetMap `opening_hours` parsing and
//! evaluation (weekday/month selectors, overnight ranges,
//! `off` overrides, next-change search — earlier leaps did
//! quiet-hours policies and holiday rules, not this syntax);
//! GTFS static transit schedules (`calendar.txt`,
//! `calendar_dates.txt`, `stop_times.txt`, `frequencies.txt`
//! with after-midnight service-day times — earlier leaps did
//! iCalendar and cron, not transit feeds); GNSS system time
//! scales (GPS, Galileo GST, BeiDou BDT, QZSS, NavIC week /
//! time-of-week with truncated-week rollover resolution, and
//! GLONASS four-year-cycle dating — Leap-7/14 did GPS week
//! and the leap-second table, Leap-16 NMEA sentences, not
//! the other constellations' scales); the tzdata *source*
//! format (Zone/Rule/Link lines compiled to transitions —
//! Leap-9 parsed TZif binaries and POSIX strings, Leap-14
//! wrote TZif, neither read the source files a tz database
//! is built from); dendrochronology and radiocarbon dating
//! (ring-series cross-dating statistics, detrending,
//! conventional BP ages and caller-supplied calibration
//! curves); and wire time formats (ASN.1 UTCTime /
//! GeneralizedTime, protobuf Timestamp/Duration validation,
//! CBOR and MessagePack timestamp encodings, RFC 1982
//! serial-number arithmetic, DNS SOA timer sanity).
//!
//! Everything is pure and deterministic: callers pass text,
//! bytes, dates, instants and series in; hostile inputs
//! (oversized text/bytes/slices, forged date structs
//! re-validated through their constructors, non-finite
//! floats, overflow-sized counts, instants near the `i64`
//! extremes — `unsigned_abs` bound checks so `i64::MIN` is
//! refused, never wrapped) are refused or capped instead of
//! panicking; caps are charged before allocation, arithmetic
//! on caller-controlled values is checked or widened to
//! `i128`, and every list result and search loop is bounded
//! by the caps below. Honest limits: `opening_hours` is the
//! documented subset (no `PH`/`SH` holiday selectors, no
//! sunrise/sunset keywords, no week numbers or comments);
//! GTFS CSV handling is the simple quoted-field dialect
//! feeds actually ship, and service-day times are read at
//! the caller's fixed offset; GNSS scales use the published
//! epoch/offset conventions stated on [`GnssScale19`] (real
//! receivers also apply broadcast fine corrections of
//! nanoseconds, and a future leap second needs the Leap-14
//! table updated); the tzdata compiler implements the
//! documented Zone/Rule/Link subset and the usual
//! initial-state heuristic, not every tzcode corner; ring
//! statistics assume the series handed in are measured
//! widths in one unit; calibration is only as good as the
//! curve supplied (no IntCal data is bundled).

use crate::leap14::{tai_to_unix14, unix_to_tai14};
use crate::planner::CivilDate;
use crate::time::{civil_from_days, days_from_civil, weekday_from_days};
use std::cmp::Ordering;

/// Most characters in an `opening_hours` string.
pub const MAX_OPENING_HOURS_CHARS19: usize = 4_096;
/// Most `;`-separated rules in one `opening_hours` value.
pub const MAX_OPENING_RULES19: usize = 64;
/// Most time ranges in one `opening_hours` rule.
pub const MAX_OPENING_RANGES19: usize = 24;
/// Furthest ahead [`OpeningHours19::next_change19`] scans.
pub const MAX_NEXT_CHANGE_DAYS19: i64 = 366;
/// Most characters in one GTFS text file.
pub const MAX_GTFS_CHARS19: usize = 4_000_000;
/// Most data rows in one GTFS text file.
pub const MAX_GTFS_ROWS19: usize = 100_000;
/// Most fields in one GTFS row.
pub const MAX_GTFS_FIELDS19: usize = 64;
/// Longest GTFS identifier accepted.
pub const MAX_GTFS_ID_CHARS19: usize = 128;
/// Latest service-day time accepted, seconds (72:00:00).
pub const MAX_GTFS_TIME_SECS19: i64 = 72 * 3_600;
/// Most departures one frequency expansion returns.
pub const MAX_FREQUENCY_DEPARTURES19: usize = 10_000;
/// Widest service-day counting span, days (about 5 years).
pub const MAX_SERVICE_SPAN_DAYS19: i64 = 5 * 366;
/// Most characters in a tzdata source text.
pub const MAX_TZ_SOURCE_CHARS19: usize = 1_000_000;
/// Most lines in a tzdata source text.
pub const MAX_TZ_SOURCE_LINES19: usize = 20_000;
/// Most zones / rules / links in one tzdata source text.
pub const MAX_TZ_ENTRIES19: usize = 4_096;
/// Most continuation lines in one tzdata zone.
pub const MAX_TZ_ZONE_LINES19: usize = 256;
/// Widest year span one tzdata compilation covers.
pub const MAX_TZ_COMPILE_YEARS19: i64 = 200;
/// Most transitions one tzdata compilation returns.
pub const MAX_TZ_TRANSITIONS19: usize = 8_192;
/// Earliest / latest year the tzdata compiler accepts.
pub const TZ_MIN_YEAR19: i64 = 1800;
/// Latest year the tzdata compiler accepts.
pub const TZ_MAX_YEAR19: i64 = 2200;
/// Most ring widths in one dendro series.
pub const MAX_RING_SERIES19: usize = 100_000;
/// Cap on series length x lags in one cross-dating scan.
pub const MAX_CROSSDATE_WORK19: usize = 16_777_216;
/// Most points in one radiocarbon calibration curve.
pub const MAX_CALIBRATION_POINTS19: usize = 10_000;
/// Most bytes in one wire-format timestamp encoding.
pub const MAX_WIRE_BYTES19: usize = 64;
/// Instants (unix seconds) beyond this magnitude are refused
/// by the GNSS entry points (about +-31,700 years).
pub const MAX_UNIX_MAGNITUDE19: i64 = 1_000_000_000_000;

fn bounded_unix19(unix: i64) -> bool {
    unix.unsigned_abs() <= MAX_UNIX_MAGNITUDE19 as u64
}

/// Re-validate a possibly forged `CivilDate` (its fields are
/// public) through the constructor, returning its day count.
fn checked_days19(date: CivilDate) -> Option<i64> {
    let valid = CivilDate::new(date.year, date.month, date.day)?;
    Some(days_from_civil(valid.year, valid.month, valid.day))
}

fn date_from_days19(days: i64) -> Option<CivilDate> {
    if days.unsigned_abs() > 4_000_000 {
        return None;
    }
    let (year, month, day) = civil_from_days(days);
    CivilDate::new(year, month, day)
}

fn finite_in19(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

// ---------- OpenStreetMap opening_hours ----------

/// One rule of an `opening_hours` value: a month selector
/// and weekday selector (Monday first) plus either opening
/// ranges in minutes after midnight — an end at or before
/// the start (other than `24:00`) spills past midnight — or
/// an `off` override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningRule19 {
    pub months: [bool; 12],
    pub weekdays: [bool; 7],
    pub ranges: Vec<(u16, u16)>,
    pub off: bool,
}

/// A parsed `opening_hours` value (documented subset: month
/// and weekday selectors with ranges and comma lists, time
/// ranges including overnight, `off`/`closed`, `24/7`;
/// rules apply in order, later rules overriding earlier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningHours19 {
    pub rules: Vec<OpeningRule19>,
}

const WEEKDAY_CODES19: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const MONTH_CODES19: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn parse_selector19<const N: usize>(token: &str, codes: &[&str; N]) -> Option<[bool; N]> {
    let mut out = [false; N];
    if token.is_empty() || token.len() > 64 {
        return None;
    }
    for part in token.split(',') {
        if part.is_empty() {
            return None;
        }
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (
                codes.iter().position(|c| *c == a)?,
                codes.iter().position(|c| *c == b)?,
            ),
            None => {
                let i = codes.iter().position(|c| *c == part)?;
                (i, i)
            }
        };
        // Ranges may wrap (Fr-Mo, Nov-Feb).
        let mut i = lo;
        loop {
            out[i] = true;
            if i == hi {
                break;
            }
            i = (i + 1) % N;
        }
    }
    Some(out)
}

fn parse_hhmm19(text: &str, allow_24: bool) -> Option<u16> {
    let (h, m) = text.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    if !h.bytes().all(|b| b.is_ascii_digit()) || !m.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hour: u16 = h.parse().ok()?;
    let minute: u16 = m.parse().ok()?;
    if minute > 59 || hour > 24 || (hour == 24 && (minute != 0 || !allow_24)) {
        return None;
    }
    Some(hour * 60 + minute)
}

fn parse_time_ranges19(token: &str) -> Option<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for part in token.split(',') {
        if ranges.len() >= MAX_OPENING_RANGES19 {
            return None;
        }
        let (a, b) = part.split_once('-')?;
        let start = parse_hhmm19(a, false)?;
        let end = parse_hhmm19(b, true)?;
        if start == end {
            return None;
        }
        ranges.push((start, end));
    }
    if ranges.is_empty() {
        return None;
    }
    Some(ranges)
}

/// Parse an `opening_hours` value. Errors name the offending
/// rule; holiday selectors (`PH`, `SH`), sunrise/sunset
/// keywords and week selectors are refused, not guessed.
pub fn parse_opening_hours19(text: &str) -> Result<OpeningHours19, String> {
    if text.chars().count() > MAX_OPENING_HOURS_CHARS19 {
        return Err("opening_hours value too long".to_string());
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty opening_hours value".to_string());
    }
    if trimmed == "24/7" {
        return Ok(OpeningHours19 {
            rules: vec![OpeningRule19 {
                months: [true; 12],
                weekdays: [true; 7],
                ranges: vec![(0, 1440)],
                off: false,
            }],
        });
    }
    let mut rules = Vec::new();
    for chunk in trimmed.split(';') {
        if rules.len() >= MAX_OPENING_RULES19 {
            return Err("too many opening_hours rules".to_string());
        }
        let chunk = chunk.trim();
        if chunk.is_empty() {
            return Err("empty opening_hours rule".to_string());
        }
        let mut months: Option<[bool; 12]> = None;
        let mut weekdays: Option<[bool; 7]> = None;
        let mut ranges: Option<Vec<(u16, u16)>> = None;
        let mut off = false;
        for token in chunk.split_whitespace() {
            if token == "off" || token == "closed" {
                if off || ranges.is_some() {
                    return Err(format!("conflicting state in rule {chunk:?}"));
                }
                off = true;
            } else if let Some(sel) = parse_selector19(token, &WEEKDAY_CODES19) {
                if weekdays.is_some() {
                    return Err(format!("duplicate weekday selector in rule {chunk:?}"));
                }
                weekdays = Some(sel);
            } else if let Some(sel) = parse_selector19(token, &MONTH_CODES19) {
                if months.is_some() {
                    return Err(format!("duplicate month selector in rule {chunk:?}"));
                }
                months = Some(sel);
            } else if let Some(parsed) = parse_time_ranges19(token) {
                if ranges.is_some() || off {
                    return Err(format!("duplicate time ranges in rule {chunk:?}"));
                }
                ranges = Some(parsed);
            } else {
                return Err(format!("unrecognised token {token:?} in opening_hours"));
            }
        }
        if !off && ranges.is_none() {
            return Err(format!("rule {chunk:?} has no times and is not off"));
        }
        rules.push(OpeningRule19 {
            months: months.unwrap_or([true; 12]),
            weekdays: weekdays.unwrap_or([true; 7]),
            ranges: ranges.unwrap_or_default(),
            off,
        });
    }
    Ok(OpeningHours19 { rules })
}

impl OpeningHours19 {
    /// A forged value (public fields) must satisfy the
    /// parser's invariants before any reader trusts it:
    /// 1..=cap rules, off rules carry no ranges, open
    /// rules carry 1..=cap ranges inside the day (an end
    /// before the start is the overnight spill, an end of
    /// 1440 is midnight).
    fn valid19(&self) -> bool {
        !self.rules.is_empty()
            && self.rules.len() <= MAX_OPENING_RULES19
            && self.rules.iter().all(|rule| {
                // An all-false selector matches no day, yet
                // describe19 rendered it as an empty selector
                // that re-parses as always-open (proof 23);
                // the parser can never produce one.
                rule.months.iter().any(|on| *on)
                    && rule.weekdays.iter().any(|on| *on)
                    && if rule.off {
                        rule.ranges.is_empty()
                    } else {
                        !rule.ranges.is_empty()
                            && rule.ranges.len() <= MAX_OPENING_RANGES19
                            && rule
                                .ranges
                                .iter()
                                .all(|&(start, end)| start < 1440 && end <= 1440 && start != end)
                    }
            })
    }

    fn rule_matches19(rule: &OpeningRule19, date: CivilDate) -> bool {
        // CivilDate weekday is Sunday-first; selectors are
        // Monday-first.
        let monday_first = (date.weekday() + 6) % 7;
        rule.months
            .get((date.month.saturating_sub(1)) as usize)
            .copied()
            .unwrap_or(false)
            && rule.weekdays[monday_first as usize]
    }

    /// Open minutes of `date` as a 1440-bit map, rules
    /// applied in order (yesterday's overnight spill first,
    /// then today's rules, so an `off` today also cancels
    /// spill into today).
    fn minute_map19(&self, date: CivilDate) -> Option<[bool; 1440]> {
        let days = checked_days19(date)?;
        let valid = date_from_days19(days)?;
        let mut map = [false; 1440];
        if !self.valid19() {
            return None;
        }
        if let Some(yesterday) = date_from_days19(days.checked_sub(1)?) {
            for rule in &self.rules {
                if rule.off || !Self::rule_matches19(rule, yesterday) {
                    continue;
                }
                for &(start, end) in rule.ranges.iter() {
                    if end <= start && end < 1440 {
                        for minute in map.iter_mut().take(end as usize) {
                            *minute = true;
                        }
                    }
                }
            }
        }
        for rule in &self.rules {
            if !Self::rule_matches19(rule, valid) {
                continue;
            }
            if rule.off {
                map = [false; 1440];
            } else {
                for &(start, end) in rule.ranges.iter() {
                    let stop = if end > start { end } else { 1440 };
                    for minute in map.iter_mut().take(stop as usize).skip(start as usize) {
                        *minute = true;
                    }
                }
            }
        }
        Some(map)
    }

    /// Whether the place is open at `minute` (0..1440) of
    /// `date`.
    pub fn is_open19(&self, date: CivilDate, minute: u16) -> Option<bool> {
        if minute >= 1440 {
            return None;
        }
        Some(self.minute_map19(date)?[minute as usize])
    }

    /// Merged open intervals of `date`, minutes after
    /// midnight, ends exclusive and clipped to the day.
    pub fn intervals_on19(&self, date: CivilDate) -> Option<Vec<(u16, u16)>> {
        let map = self.minute_map19(date)?;
        let mut out = Vec::new();
        let mut start: Option<u16> = None;
        for (i, open) in map.iter().enumerate() {
            match (open, start) {
                (true, None) => start = Some(i as u16),
                (false, Some(s)) => {
                    out.push((s, i as u16));
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            out.push((s, 1440));
        }
        Some(out)
    }

    /// Total open minutes in the seven days starting at
    /// `date`.
    pub fn open_minutes_week19(&self, date: CivilDate) -> Option<u32> {
        let days = checked_days19(date)?;
        let mut total = 0u32;
        for offset in 0..7 {
            let day = date_from_days19(days.checked_add(offset)?)?;
            total += self.minute_map19(day)?.iter().filter(|open| **open).count() as u32;
        }
        Some(total)
    }

    /// The next minute at which openness flips, searching at
    /// most `max_days` (1..=366) ahead: `(days_ahead, minute,
    /// opens)` where `opens` is the state after the flip.
    /// `None` when nothing flips in the window (always open
    /// or always closed there).
    pub fn next_change19(
        &self,
        date: CivilDate,
        minute: u16,
        max_days: i64,
    ) -> Option<(i64, u16, bool)> {
        if minute >= 1440 || !(1..=MAX_NEXT_CHANGE_DAYS19).contains(&max_days) {
            return None;
        }
        let days = checked_days19(date)?;
        let current = self.is_open19(date, minute)?;
        for ahead in 0..=max_days {
            let day = date_from_days19(days.checked_add(ahead)?)?;
            let map = self.minute_map19(day)?;
            let from = if ahead == 0 { minute as usize + 1 } else { 0 };
            for (i, open) in map.iter().enumerate().skip(from) {
                if *open != current {
                    return Some((ahead, i as u16, *open));
                }
            }
            // A flip exactly at midnight shows as the first
            // minute of the next day differing, handled above.
        }
        None
    }

    /// One-line human summary, e.g. `Mo-Fr 09:00-17:00; Su off`.
    pub fn describe19(&self) -> String {
        if !self.valid19() {
            return String::new();
        }
        fn selector<const N: usize>(flags: &[bool; N], codes: &[&str; N]) -> Option<String> {
            if flags.iter().all(|f| *f) {
                return None;
            }
            let mut parts = Vec::new();
            let mut i = 0;
            while i < N {
                if !flags[i] {
                    i += 1;
                    continue;
                }
                let start = i;
                while i + 1 < N && flags[i + 1] {
                    i += 1;
                }
                if i - start >= 2 {
                    parts.push(format!("{}-{}", codes[start], codes[i]));
                } else {
                    for j in start..=i {
                        parts.push(codes[j].to_string());
                    }
                }
                i += 1;
            }
            Some(parts.join(","))
        }
        let mut out = Vec::new();
        for rule in &self.rules {
            let mut bits = Vec::new();
            if let Some(m) = selector(&rule.months, &MONTH_CODES19) {
                bits.push(m);
            }
            if let Some(w) = selector(&rule.weekdays, &WEEKDAY_CODES19) {
                bits.push(w);
            }
            if rule.off {
                bits.push("off".to_string());
            } else {
                let ranges: Vec<String> = rule
                    .ranges
                    .iter()
                    .map(|(s, e)| {
                        format!("{:02}:{:02}-{:02}:{:02}", s / 60, s % 60, e / 60, e % 60)
                    })
                    .collect();
                bits.push(ranges.join(","));
            }
            out.push(bits.join(" "));
        }
        out.join("; ")
    }
}

// ---------- GTFS static transit schedules ----------

/// One `calendar.txt` row: weekly pattern (Monday first)
/// over an inclusive date range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GtfsCalendar19 {
    pub service_id: String,
    pub weekdays: [bool; 7],
    pub start: CivilDate,
    pub end: CivilDate,
}

/// One `calendar_dates.txt` row: `exception_type` 1 adds
/// service on the date, 2 removes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GtfsCalendarDate19 {
    pub service_id: String,
    pub date: CivilDate,
    pub exception_type: u8,
}

/// One `stop_times.txt` row. Times are service-day seconds
/// and may exceed 86,400 for after-midnight trips.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GtfsStopTime19 {
    pub trip_id: String,
    pub arrival_secs: i64,
    pub departure_secs: i64,
    pub stop_id: String,
    pub sequence: u32,
}

/// One `frequencies.txt` row: headway-based service between
/// `start_secs` and `end_secs` (service-day seconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GtfsFrequency19 {
    pub trip_id: String,
    pub start_secs: i64,
    pub end_secs: i64,
    pub headway_secs: i64,
    pub exact_times: bool,
}

/// Split one CSV record in the dialect GTFS feeds ship:
/// comma-separated, fields optionally double-quoted with
/// `""` for a literal quote. No embedded newlines.
fn split_csv19(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        if fields.len() >= MAX_GTFS_FIELDS19 {
            return None;
        }
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' => {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            field.push('"');
                        } else {
                            break;
                        }
                    }
                    c => field.push(c),
                }
                if field.chars().count() > MAX_GTFS_ID_CHARS19 * 4 {
                    return None;
                }
            }
            match chars.next() {
                None => {
                    fields.push(field);
                    return Some(fields);
                }
                Some(',') => fields.push(field),
                Some(_) => return None,
            }
        } else {
            loop {
                match chars.next() {
                    None => {
                        fields.push(field.trim().to_string());
                        return Some(fields);
                    }
                    Some(',') => {
                        fields.push(field.trim().to_string());
                        break;
                    }
                    Some(c) => field.push(c),
                }
                if field.chars().count() > MAX_GTFS_ID_CHARS19 * 4 {
                    return None;
                }
            }
        }
    }
}

/// Parse a GTFS text file into header-indexed rows. Caps are
/// charged on the raw text before any row allocation.
fn gtfs_rows19(text: &str) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    if text.chars().count() > MAX_GTFS_CHARS19 {
        return Err("GTFS file too large".to_string());
    }
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines.next().ok_or("GTFS file has no header")?;
    let header = split_csv19(header_line.trim_start_matches('\u{feff}'))
        .ok_or("GTFS header is not valid CSV")?;
    if header.iter().any(|h| h.is_empty()) {
        return Err("GTFS header has an empty field".to_string());
    }
    {
        let mut seen = std::collections::HashSet::new();
        if header.iter().any(|h| !seen.insert(h.as_str())) {
            return Err("GTFS header has a duplicate column".to_string());
        }
    }
    let mut rows = Vec::new();
    for line in lines {
        if rows.len() >= MAX_GTFS_ROWS19 {
            return Err("GTFS file has too many rows".to_string());
        }
        let row = split_csv19(line).ok_or("GTFS row is not valid CSV")?;
        if row.len() != header.len() {
            return Err("GTFS row field count differs from header".to_string());
        }
        rows.push(row);
    }
    Ok((header, rows))
}

fn gtfs_col19(header: &[String], name: &str) -> Result<usize, String> {
    header
        .iter()
        .position(|h| h == name)
        .ok_or_else(|| format!("GTFS file is missing required column {name}"))
}

/// GTFS integers are unsigned decimal; `+1`/`-1` parsed
/// through `from_str` are not feed values.
fn gtfs_uint19<T>(value: &str) -> Option<T>
where
    T: std::str::FromStr,
{
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// A clean GTFS identifier: non-empty, bounded, no
/// padding/control/format characters (proof 23: quoted
/// CSV ids carrying them parsed and were echoed back).
fn gtfs_id_clean19(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_GTFS_ID_CHARS19
        && value.trim() == value
        && value
            .chars()
            .all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
}

fn gtfs_id19(value: &str) -> Result<String, String> {
    if !gtfs_id_clean19(value) {
        return Err("GTFS identifier empty, too long, or unclean".to_string());
    }
    Ok(value.to_string())
}

/// Parse a GTFS `YYYYMMDD` date, years 1600..=2400.
pub fn parse_gtfs_date19(text: &str) -> Option<CivilDate> {
    if text.len() != 8 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(4..6)?.parse().ok()?;
    let day: u32 = text.get(6..8)?.parse().ok()?;
    if !(1600..=2400).contains(&year) {
        return None;
    }
    CivilDate::new(year, month, day)
}

/// Format a date as GTFS `YYYYMMDD`.
pub fn format_gtfs_date19(date: CivilDate) -> Option<String> {
    let valid = CivilDate::new(date.year, date.month, date.day)?;
    if !(1600..=2400).contains(&valid.year) {
        return None;
    }
    Some(format!(
        "{:04}{:02}{:02}",
        valid.year, valid.month, valid.day
    ))
}

/// Parse a GTFS service-day time `H:MM:SS` / `HH:MM:SS`;
/// hours may exceed 23 (after-midnight trips) up to 72.
pub fn parse_gtfs_time19(text: &str) -> Option<i64> {
    let mut parts = text.split(':');
    let h = parts.next()?;
    let m = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some()
        || h.is_empty()
        || h.len() > 2
        || m.len() != 2
        || s.len() != 2
        || ![h, m, s]
            .iter()
            .all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hours: i64 = h.parse().ok()?;
    let minutes: i64 = m.parse().ok()?;
    let seconds: i64 = s.parse().ok()?;
    if minutes > 59 || seconds > 59 {
        return None;
    }
    let total = hours
        .checked_mul(3_600)?
        .checked_add(minutes * 60 + seconds)?;
    if !(0..=MAX_GTFS_TIME_SECS19).contains(&total) {
        return None;
    }
    Some(total)
}

/// Format service-day seconds as GTFS `HH:MM:SS` (hours may
/// exceed 23).
pub fn format_gtfs_time19(secs: i64) -> Option<String> {
    if !(0..=MAX_GTFS_TIME_SECS19).contains(&secs) {
        return None;
    }
    Some(format!(
        "{:02}:{:02}:{:02}",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    ))
}

/// Parse `calendar.txt` contents.
pub fn parse_gtfs_calendar19(text: &str) -> Result<Vec<GtfsCalendar19>, String> {
    let (header, rows) = gtfs_rows19(text)?;
    let id = gtfs_col19(&header, "service_id")?;
    let day_cols: Vec<usize> = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ]
    .iter()
    .map(|name| gtfs_col19(&header, name))
    .collect::<Result<_, _>>()?;
    let start = gtfs_col19(&header, "start_date")?;
    let end = gtfs_col19(&header, "end_date")?;
    let mut out = Vec::with_capacity(rows.len());
    let mut seen_ids = std::collections::HashSet::new();
    for row in &rows {
        if !seen_ids.insert(row[id].as_str()) {
            return Err("GTFS calendar has a duplicate service_id".to_string());
        }
        let mut weekdays = [false; 7];
        for (i, col) in day_cols.iter().enumerate() {
            weekdays[i] = match row[*col].as_str() {
                "0" => false,
                "1" => true,
                _ => return Err("GTFS calendar weekday flag is not 0/1".to_string()),
            };
        }
        let start_date =
            parse_gtfs_date19(&row[start]).ok_or("GTFS calendar start_date invalid")?;
        let end_date = parse_gtfs_date19(&row[end]).ok_or("GTFS calendar end_date invalid")?;
        if checked_days19(end_date) < checked_days19(start_date) {
            return Err("GTFS calendar end_date before start_date".to_string());
        }
        out.push(GtfsCalendar19 {
            service_id: gtfs_id19(&row[id])?,
            weekdays,
            start: start_date,
            end: end_date,
        });
    }
    Ok(out)
}

/// Parse `calendar_dates.txt` contents.
pub fn parse_gtfs_calendar_dates19(text: &str) -> Result<Vec<GtfsCalendarDate19>, String> {
    let (header, rows) = gtfs_rows19(text)?;
    let id = gtfs_col19(&header, "service_id")?;
    let date = gtfs_col19(&header, "date")?;
    let exception = gtfs_col19(&header, "exception_type")?;
    let mut out = Vec::with_capacity(rows.len());
    let mut seen_keys = std::collections::HashSet::new();
    for row in &rows {
        if !seen_keys.insert((row[id].as_str(), row[date].as_str())) {
            return Err("GTFS calendar_dates has a duplicate service/date".to_string());
        }
        let exception_type: u8 =
            gtfs_uint19(&row[exception]).ok_or("GTFS exception_type is not a number")?;
        if exception_type != 1 && exception_type != 2 {
            return Err("GTFS exception_type must be 1 or 2".to_string());
        }
        out.push(GtfsCalendarDate19 {
            service_id: gtfs_id19(&row[id])?,
            date: parse_gtfs_date19(&row[date]).ok_or("GTFS calendar_dates date invalid")?,
            exception_type,
        });
    }
    Ok(out)
}

/// Parse `stop_times.txt` contents (required columns only;
/// extra columns are ignored).
pub fn parse_gtfs_stop_times19(text: &str) -> Result<Vec<GtfsStopTime19>, String> {
    let (header, rows) = gtfs_rows19(text)?;
    let trip = gtfs_col19(&header, "trip_id")?;
    let arrival = gtfs_col19(&header, "arrival_time")?;
    let departure = gtfs_col19(&header, "departure_time")?;
    let stop = gtfs_col19(&header, "stop_id")?;
    let sequence = gtfs_col19(&header, "stop_sequence")?;
    let mut out = Vec::with_capacity(rows.len());
    let mut seen_keys = std::collections::HashSet::new();
    for row in &rows {
        let seq: u32 = gtfs_uint19(&row[sequence]).ok_or("GTFS stop_sequence is not a number")?;
        if !seen_keys.insert((row[trip].as_str(), seq)) {
            return Err("GTFS stop_times has a duplicate trip/sequence".to_string());
        }
        let arrival_secs = parse_gtfs_time19(&row[arrival]).ok_or("GTFS arrival_time invalid")?;
        let departure_secs =
            parse_gtfs_time19(&row[departure]).ok_or("GTFS departure_time invalid")?;
        if departure_secs < arrival_secs {
            return Err("GTFS departure before arrival at a stop".to_string());
        }
        out.push(GtfsStopTime19 {
            trip_id: gtfs_id19(&row[trip])?,
            arrival_secs,
            departure_secs,
            stop_id: gtfs_id19(&row[stop])?,
            sequence: seq,
        });
    }
    Ok(out)
}

/// Parse `frequencies.txt` contents.
pub fn parse_gtfs_frequencies19(text: &str) -> Result<Vec<GtfsFrequency19>, String> {
    let (header, rows) = gtfs_rows19(text)?;
    let trip = gtfs_col19(&header, "trip_id")?;
    let start = gtfs_col19(&header, "start_time")?;
    let end = gtfs_col19(&header, "end_time")?;
    let headway = gtfs_col19(&header, "headway_secs")?;
    let exact = header.iter().position(|h| h == "exact_times");
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let start_secs = parse_gtfs_time19(&row[start]).ok_or("GTFS frequency start invalid")?;
        let end_secs = parse_gtfs_time19(&row[end]).ok_or("GTFS frequency end invalid")?;
        let headway_secs: i64 =
            gtfs_uint19(&row[headway]).ok_or("GTFS headway_secs is not a number")?;
        if end_secs <= start_secs || !(1..=86_400).contains(&headway_secs) {
            return Err("GTFS frequency window/headway invalid".to_string());
        }
        let exact_times = match exact {
            Some(col) => match row[col].as_str() {
                "" | "0" => false,
                "1" => true,
                _ => return Err("GTFS exact_times must be 0 or 1".to_string()),
            },
            None => false,
        };
        out.push(GtfsFrequency19 {
            trip_id: gtfs_id19(&row[trip])?,
            start_secs,
            end_secs,
            headway_secs,
            exact_times,
        });
    }
    // Duplicate (trip, start) rows and overlapping
    // same-trip windows double-count departures on
    // expansion; other GTFS parsers refuse duplicate
    // primary keys, and frequencies do the same
    // (proof 25). Adjacent windows are fine.
    let mut sorted: Vec<&GtfsFrequency19> = out.iter().collect();
    sorted.sort_by(|a, b| {
        a.trip_id
            .cmp(&b.trip_id)
            .then(a.start_secs.cmp(&b.start_secs))
    });
    for pair in sorted.windows(2) {
        if pair[0].trip_id == pair[1].trip_id && pair[1].start_secs < pair[0].end_secs {
            return Err(
                "GTFS frequencies has duplicate/overlapping windows for a trip".to_string(),
            );
        }
    }
    Ok(out)
}

/// Validate every stop-time row, not only rows matching a
/// query: a corrupt feed (dirty ids, inverted or
/// out-of-range times, duplicate trip/sequence primary
/// key) refuses whole rather than boarding the clean
/// subset (proof 24).
fn gtfs_stop_times_valid19(stop_times: &[GtfsStopTime19]) -> bool {
    let mut seen = std::collections::HashSet::new();
    stop_times.iter().all(|row| {
        gtfs_id_clean19(&row.trip_id)
            && gtfs_id_clean19(&row.stop_id)
            && (0..=MAX_GTFS_TIME_SECS19).contains(&row.arrival_secs)
            && (0..=MAX_GTFS_TIME_SECS19).contains(&row.departure_secs)
            && row.departure_secs >= row.arrival_secs
            && seen.insert((row.trip_id.as_str(), row.sequence))
    })
}

/// Whether `service_id` runs on `date`: calendar pattern
/// first, then `calendar_dates` exceptions (a service known
/// only from exceptions can still be added). `None` when the
/// service is unknown to both files or inputs are oversized
/// / the date is forged.
pub fn gtfs_service_active19(
    calendars: &[GtfsCalendar19],
    exceptions: &[GtfsCalendarDate19],
    service_id: &str,
    date: CivilDate,
) -> Option<bool> {
    if calendars.len() > MAX_GTFS_ROWS19
        || exceptions.len() > MAX_GTFS_ROWS19
        || !gtfs_id_clean19(service_id)
    {
        return None;
    }
    let days = checked_days19(date)?;
    date_from_days19(days)?;
    let mut known = false;
    let mut active = false;
    // Validate every row, not only this service's: a
    // corrupt feed refuses whole (proof 24).
    let mut seen_calendars = std::collections::HashSet::new();
    for cal in calendars {
        if !gtfs_id_clean19(&cal.service_id) || !seen_calendars.insert(cal.service_id.as_str()) {
            return None; // dirty id or duplicate primary key
        }
        let start = checked_days19(cal.start)?;
        let end = checked_days19(cal.end)?;
        if end < start {
            return None;
        }
        if cal.service_id == service_id {
            known = true;
            let monday_first = ((weekday_from_days(days) + 6) % 7) as usize;
            if days >= start && days <= end && cal.weekdays[monday_first] {
                active = true;
            }
        }
    }
    let mut seen_exception_days = std::collections::HashSet::new();
    for exception in exceptions {
        if !gtfs_id_clean19(&exception.service_id)
            || (exception.exception_type != 1 && exception.exception_type != 2)
        {
            return None;
        }
        let exception_days = checked_days19(exception.date)?;
        if !seen_exception_days.insert((exception.service_id.as_str(), exception_days)) {
            return None; // duplicate primary key
        }
        if exception.service_id == service_id && exception_days == days {
            known = true;
            active = exception.exception_type == 1;
        }
    }
    if known {
        Some(active)
    } else {
        None
    }
}

/// All service ids running on `date`, sorted, deduplicated.
pub fn gtfs_active_services19(
    calendars: &[GtfsCalendar19],
    exceptions: &[GtfsCalendarDate19],
    date: CivilDate,
) -> Option<Vec<String>> {
    if calendars.len() > MAX_GTFS_ROWS19 || exceptions.len() > MAX_GTFS_ROWS19 {
        return None;
    }
    let days = checked_days19(date)?;
    date_from_days19(days)?;
    let monday_first = ((weekday_from_days(days) + 6) % 7) as usize;
    // One pass over each file (the previous form
    // re-scanned both files for every distinct id, which
    // is quadratic at the row cap).
    let mut state: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
    for cal in calendars {
        if !gtfs_id_clean19(&cal.service_id) {
            return None;
        }
        let start = checked_days19(cal.start)?;
        let end = checked_days19(cal.end)?;
        if end < start {
            return None;
        }
        let active = days >= start && days <= end && cal.weekdays[monday_first];
        if state.insert(cal.service_id.as_str(), active).is_some() {
            return None; // duplicate primary key
        }
    }
    let mut seen_exceptions = std::collections::HashSet::new();
    for exception in exceptions {
        if !gtfs_id_clean19(&exception.service_id)
            || (exception.exception_type != 1 && exception.exception_type != 2)
        {
            return None;
        }
        let exception_days = checked_days19(exception.date)?;
        if !seen_exceptions.insert((exception.service_id.as_str(), exception_days)) {
            return None; // duplicate primary key
        }
        if exception_days == days {
            state.insert(exception.service_id.as_str(), exception.exception_type == 1);
        } else {
            state.entry(exception.service_id.as_str()).or_insert(false);
        }
    }
    let mut out: Vec<String> = state
        .into_iter()
        .filter(|(_, active)| *active)
        .map(|(id, _)| id.to_string())
        .collect();
    out.sort_unstable();
    Some(out)
}

/// Count days in `[from, to]` on which the service runs.
/// Spans over about five years are refused.
pub fn gtfs_service_days_between19(
    calendars: &[GtfsCalendar19],
    exceptions: &[GtfsCalendarDate19],
    service_id: &str,
    from: CivilDate,
    to: CivilDate,
) -> Option<u32> {
    if calendars.len() > MAX_GTFS_ROWS19
        || exceptions.len() > MAX_GTFS_ROWS19
        || !gtfs_id_clean19(service_id)
        || calendars.iter().any(|c| !gtfs_id_clean19(&c.service_id))
        || exceptions.iter().any(|e| !gtfs_id_clean19(&e.service_id))
    {
        return None;
    }
    let start = checked_days19(from)?;
    let end = checked_days19(to)?;
    if end < start || end - start > MAX_SERVICE_SPAN_DAYS19 {
        return None;
    }
    // Validate every row, not only this service's, and
    // refuse an unknown service up front: corrupt
    // non-matching rows (duplicate keys, inverted
    // calendars, bad exception types) previously counted
    // clean here although gtfs_service_active19 refuses
    // the same feed whole (proof 25).
    gtfs_service_active19(calendars, exceptions, service_id, from)?;
    // Filter to this service once; scanning both files
    // for every day of a five-year span is quadratic in
    // the row cap.
    let own_calendars: Vec<GtfsCalendar19> = calendars
        .iter()
        .filter(|c| c.service_id == service_id)
        .cloned()
        .collect();
    let own_exceptions: Vec<GtfsCalendarDate19> = exceptions
        .iter()
        .filter(|e| e.service_id == service_id)
        .cloned()
        .collect();
    let mut count = 0u32;
    let mut day = start;
    while day <= end {
        if gtfs_service_active19(
            &own_calendars,
            &own_exceptions,
            service_id,
            date_from_days19(day)?,
        )? {
            count += 1;
        }
        day += 1;
    }
    Some(count)
}

/// Departures from `stop_id` by trips in `active_trips`,
/// sorted by service-day departure second then trip id:
/// `(departure_secs, trip_id)`.
pub fn gtfs_departures19(
    stop_times: &[GtfsStopTime19],
    active_trips: &[&str],
    stop_id: &str,
) -> Option<Vec<(i64, String)>> {
    if stop_times.len() > MAX_GTFS_ROWS19
        || active_trips.len() > MAX_GTFS_ROWS19
        || !gtfs_id_clean19(stop_id)
        || !gtfs_stop_times_valid19(stop_times)
    {
        return None;
    }
    // Hash the trip set: a linear `contains` per stop
    // time is quadratic at the row cap. Query ids are
    // clean-checked and duplicates refused, not silently
    // deduplicated (proof 24).
    let mut active: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(active_trips.len());
    for trip in active_trips {
        if !gtfs_id_clean19(trip) || !active.insert(trip) {
            return None;
        }
    }
    let mut out: Vec<(i64, String)> = Vec::new();
    for stop_time in stop_times {
        if stop_time.stop_id == stop_id && active.contains(stop_time.trip_id.as_str()) {
            out.push((stop_time.departure_secs, stop_time.trip_id.clone()));
        }
    }
    out.sort();
    Some(out)
}

/// First departure at or after `after_secs` (service-day
/// seconds, so an after-midnight query passes values over
/// 86,400), with the wait in seconds.
pub fn gtfs_next_departure19(
    stop_times: &[GtfsStopTime19],
    active_trips: &[&str],
    stop_id: &str,
    after_secs: i64,
) -> Option<(i64, String, i64)> {
    if !(0..=MAX_GTFS_TIME_SECS19).contains(&after_secs) {
        return None;
    }
    let departures = gtfs_departures19(stop_times, active_trips, stop_id)?;
    let (secs, trip) = departures.into_iter().find(|(s, _)| *s >= after_secs)?;
    Some((secs, trip, secs - after_secs))
}

/// Expand a frequency row into departure seconds: start,
/// start+headway, ... while before end (the GTFS rule).
/// Refuses expansions over the cap instead of truncating.
pub fn gtfs_frequency_departures19(frequency: &GtfsFrequency19) -> Option<Vec<i64>> {
    if !gtfs_id_clean19(&frequency.trip_id)
        || !(0..=MAX_GTFS_TIME_SECS19).contains(&frequency.start_secs)
        || !(0..=MAX_GTFS_TIME_SECS19).contains(&frequency.end_secs)
        || frequency.end_secs <= frequency.start_secs
        || !(1..=86_400).contains(&frequency.headway_secs)
    {
        return None;
    }
    let span = frequency.end_secs - frequency.start_secs;
    let count = (span + frequency.headway_secs - 1) / frequency.headway_secs;
    if count > MAX_FREQUENCY_DEPARTURES19 as i64 {
        return None;
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut t = frequency.start_secs;
    while t < frequency.end_secs {
        out.push(t);
        t = t.checked_add(frequency.headway_secs)?;
    }
    Some(out)
}

/// Trip summary from its stop times: `(first departure,
/// last arrival, duration secs, stop count)`. Times must be
/// non-decreasing in sequence order.
pub fn gtfs_trip_summary19(
    stop_times: &[GtfsStopTime19],
    trip_id: &str,
) -> Option<(i64, i64, i64, usize)> {
    if stop_times.len() > MAX_GTFS_ROWS19
        || !gtfs_id_clean19(trip_id)
        || !gtfs_stop_times_valid19(stop_times)
    {
        return None;
    }
    let mut rows: Vec<&GtfsStopTime19> =
        stop_times.iter().filter(|s| s.trip_id == trip_id).collect();
    if rows.is_empty() {
        return None;
    }
    rows.sort_by_key(|s| s.sequence);
    for pair in rows.windows(2) {
        if pair[1].sequence == pair[0].sequence || pair[1].arrival_secs < pair[0].departure_secs {
            return None;
        }
    }
    let first = rows.first()?;
    let last = rows.last()?;
    Some((
        first.departure_secs,
        last.arrival_secs,
        last.arrival_secs - first.departure_secs,
        rows.len(),
    ))
}

/// Headway statistics over sorted departure seconds:
/// `(mean, median, min, max)` gaps. Needs at least two
/// departures; input need not be sorted.
pub fn gtfs_headway_stats19(departures: &[i64]) -> Option<(f64, f64, i64, i64)> {
    if departures.len() < 2 || departures.len() > MAX_GTFS_ROWS19 {
        return None;
    }
    if departures
        .iter()
        .any(|s| !(0..=MAX_GTFS_TIME_SECS19).contains(s))
    {
        return None;
    }
    let mut sorted = departures.to_vec();
    sorted.sort_unstable();
    let mut gaps: Vec<i64> = sorted.windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort_unstable();
    let n = gaps.len();
    let mean = gaps.iter().map(|g| *g as f64).sum::<f64>() / n as f64;
    let median = if n % 2 == 1 {
        gaps[n / 2] as f64
    } else {
        (gaps[n / 2 - 1] as f64 + gaps[n / 2] as f64) / 2.0
    };
    Some((mean, median, gaps[0], gaps[n - 1]))
}

// ---------- GNSS system time scales ----------

/// A continuous GNSS system time scale. Epochs and TAI
/// offsets follow the published conventions: GPS and QZSS
/// count from 1980-01-06 00:00 UTC and run at TAI-19 s;
/// Galileo GST counts from 1999-08-22 (GST reading zero at
/// 1999-08-21 23:59:47 UTC) at TAI-19 s; BeiDou BDT counts
/// from 2006-01-01 00:00 UTC at TAI-33 s; NavIC counts from
/// 1999-08-22 00:00 UTC at TAI-19 s. GLONASS is not
/// continuous (it follows UTC+3 with leap seconds) and has
/// its own entry points below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GnssScale19 {
    Gps,
    Galileo,
    BeiDou,
    Qzss,
    Navic,
}

impl GnssScale19 {
    /// Unix second at which the scale reading was zero.
    pub fn epoch_unix19(self) -> i64 {
        match self {
            // 1980-01-06, 2006-01-01, 1999-08-22 midnights UTC.
            GnssScale19::Gps | GnssScale19::Qzss => days_from_civil(1980, 1, 6) * 86_400,
            GnssScale19::Galileo => days_from_civil(1999, 8, 22) * 86_400 - 13,
            GnssScale19::BeiDou => days_from_civil(2006, 1, 1) * 86_400,
            GnssScale19::Navic => days_from_civil(1999, 8, 22) * 86_400,
        }
    }

    /// TAI minus this scale, seconds.
    pub fn tai_offset19(self) -> i64 {
        match self {
            GnssScale19::BeiDou => 33,
            _ => 19,
        }
    }

    /// Bits in the broadcast week number (the rollover
    /// modulus is 2^bits weeks).
    pub fn week_bits19(self) -> u32 {
        match self {
            GnssScale19::Galileo => 12,
            GnssScale19::BeiDou => 13,
            _ => 10,
        }
    }

    /// Scale reading minus UTC reading at the scale epoch:
    /// GST and NavIC were already 13 s ahead of UTC at
    /// their 1999 epoch (TAI-UTC was 32, they run at
    /// TAI-19); GPS/QZSS and BDT started aligned with UTC.
    pub fn epoch_utc_offset19(self) -> i64 {
        match self {
            GnssScale19::Galileo | GnssScale19::Navic => 13,
            _ => 0,
        }
    }

    pub fn label19(self) -> &'static str {
        match self {
            GnssScale19::Gps => "GPS",
            GnssScale19::Galileo => "Galileo GST",
            GnssScale19::BeiDou => "BeiDou BDT",
            GnssScale19::Qzss => "QZSS",
            GnssScale19::Navic => "NavIC",
        }
    }
}

/// Continuous seconds since the scale's epoch for a Unix
/// instant (negative before the epoch). Uses the Leap-14
/// leap-second table, so instants before 1972 are refused.
pub fn gnss_scale_seconds19(scale: GnssScale19, unix: i64) -> Option<i64> {
    if !bounded_unix19(unix) {
        return None;
    }
    let tai = unix_to_tai14(unix)?;
    let epoch_tai = unix_to_tai14(scale.epoch_unix19())?;
    tai.checked_sub(epoch_tai)
}

/// Inverse of [`gnss_scale_seconds19`]. A scale reading
/// inside an inserted leap second maps to the second before
/// the insertion (23:59:60), as in Leap-14.
pub fn gnss_unix_from_scale19(scale: GnssScale19, scale_secs: i64) -> Option<i64> {
    if scale_secs.unsigned_abs() > MAX_UNIX_MAGNITUDE19 as u64 {
        return None;
    }
    let epoch_tai = unix_to_tai14(scale.epoch_unix19())?;
    let tai = scale_secs.checked_add(epoch_tai)?;
    Some(tai_to_unix14(tai)?.0)
}

/// Scale reading minus UTC reading at an instant, seconds
/// (GPS-UTC is 18 since 2017; BDT-UTC is 4). This is the
/// correction a receiver broadcasts.
pub fn gnss_minus_utc19(scale: GnssScale19, unix: i64) -> Option<i64> {
    let scale_secs = gnss_scale_seconds19(scale, unix)?;
    let utc_secs = unix.checked_sub(scale.epoch_unix19())?;
    scale_secs
        .checked_sub(utc_secs)?
        .checked_add(scale.epoch_utc_offset19())
}

/// Convert a reading between two continuous scales.
pub fn gnss_convert19(from: GnssScale19, scale_secs: i64, to: GnssScale19) -> Option<i64> {
    let unix = gnss_unix_from_scale19(from, scale_secs)?;
    gnss_scale_seconds19(to, unix)
}

/// Week number and time-of-week (seconds, 0..604800) for an
/// instant at or after the scale epoch.
pub fn gnss_week_tow19(scale: GnssScale19, unix: i64) -> Option<(i64, i64)> {
    let secs = gnss_scale_seconds19(scale, unix)?;
    if secs < 0 {
        return None;
    }
    Some((secs / 604_800, secs % 604_800))
}

/// Unix instant for a full (untruncated) week / time-of-week.
pub fn gnss_unix_from_week_tow19(scale: GnssScale19, week: i64, tow_secs: i64) -> Option<i64> {
    if !(0..=1_000_000).contains(&week) || !(0..604_800).contains(&tow_secs) {
        return None;
    }
    let secs = week.checked_mul(604_800)?.checked_add(tow_secs)?;
    gnss_unix_from_scale19(scale, secs)
}

/// The broadcast (truncated) week number for an instant.
pub fn gnss_truncated_week19(scale: GnssScale19, unix: i64) -> Option<i64> {
    let (week, _) = gnss_week_tow19(scale, unix)?;
    Some(week.rem_euclid(1i64 << scale.week_bits19()))
}

/// Resolve a truncated broadcast week against a reference
/// instant: the full week with that truncation nearest the
/// reference week (ties take the earlier cycle). This is
/// the standard receiver rollover disambiguation; it is
/// only sound when the reference is within half a rollover
/// period (about 9.8 years for GPS) of the truth.
pub fn gnss_resolve_week19(
    scale: GnssScale19,
    truncated_week: i64,
    reference_unix: i64,
) -> Option<i64> {
    let modulus = 1i64 << scale.week_bits19();
    if !(0..modulus).contains(&truncated_week) {
        return None;
    }
    let (reference_week, _) = gnss_week_tow19(scale, reference_unix)?;
    let cycles = (reference_week - truncated_week).div_euclid(modulus);
    let mut best: Option<i64> = None;
    for cycle in [cycles - 1, cycles, cycles + 1] {
        let candidate = cycle.checked_mul(modulus)?.checked_add(truncated_week)?;
        if candidate < 0 {
            continue;
        }
        let better = match best {
            None => true,
            Some(current) => {
                (candidate - reference_week).unsigned_abs()
                    < (current - reference_week).unsigned_abs()
            }
        };
        if better {
            best = Some(candidate);
        }
    }
    best
}

/// GLONASS date/time for a Unix instant: GLONASS time is
/// UTC+3 including leap seconds, dated by four-year cycle
/// number `n4` (cycle 1 starts 1996-01-01) and day `na`
/// within the cycle (1..=1461), plus seconds of day.
/// Returns `(n4, na, secs_of_day, date)`.
pub fn glonass_from_unix19(unix: i64) -> Option<(i64, i64, i64, CivilDate)> {
    if !bounded_unix19(unix) {
        return None;
    }
    // Refuse pre-leap-table instants so the scale is defined.
    unix_to_tai14(unix)?;
    let local = unix.checked_add(3 * 3_600)?;
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let date = date_from_days19(days)?;
    if !(1996..=2200).contains(&date.year) {
        return None;
    }
    let cycle_start_year = 1996 + 4 * ((date.year - 1996) / 4);
    let n4 = (cycle_start_year - 1996) / 4 + 1;
    let na = days - days_from_civil(cycle_start_year, 1, 1) + 1;
    if !(1..=1461).contains(&na) {
        return None;
    }
    Some((n4, na, secs, date))
}

/// Inverse of [`glonass_from_unix19`].
pub fn glonass_to_unix19(n4: i64, na: i64, secs_of_day: i64) -> Option<i64> {
    if !(1..=64).contains(&n4) || !(1..=1461).contains(&na) || !(0..86_400).contains(&secs_of_day) {
        return None;
    }
    let cycle_start_year = 1996 + 4 * (n4 - 1);
    if cycle_start_year > 2200 {
        return None;
    }
    let days = days_from_civil(cycle_start_year, 1, 1).checked_add(na - 1)?;
    let date = date_from_days19(days)?;
    // The day must still lie inside the named cycle (a
    // 1461st day exists only when the cycle opens on a leap
    // year, which 2100 breaks).
    if date.year >= cycle_start_year + 4 {
        return None;
    }
    let unix = days
        .checked_mul(86_400)?
        .checked_add(secs_of_day)?
        .checked_sub(3 * 3_600)?;
    if !bounded_unix19(unix) {
        return None;
    }
    unix_to_tai14(unix)?;
    Some(unix)
}

// ---------- tzdata source format (Zone / Rule / Link) ----------

/// Which clock a tzdata `AT` / `UNTIL` time is read in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TzTimeSuffix19 {
    /// Wall clock in effect before the transition (`w`, the
    /// default).
    Wall,
    /// Standard time (`s`): standard offset, no save.
    Standard,
    /// Universal time (`u`, `z`, `g`).
    Universal,
}

/// A tzdata `ON` day specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TzOn19 {
    Day(u32),
    LastWeekday(u32),
    WeekdayOnOrAfter(u32, u32),
    WeekdayOnOrBefore(u32, u32),
}

/// One tzdata `Rule` line. Weekdays are Sunday-first;
/// `letter` is the `%s` substitution (`""` for `-`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzRule19 {
    pub name: String,
    pub from_year: i64,
    pub to_year: i64,
    pub month: u32,
    pub on: TzOn19,
    pub at_secs: i64,
    pub at_suffix: TzTimeSuffix19,
    pub save_secs: i64,
    pub letter: String,
}

/// What a zone line's `RULES` field names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TzRulesRef19 {
    None,
    FixedSave(i64),
    Named(String),
}

/// A zone line `UNTIL` moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TzUntil19 {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub at_secs: i64,
    pub suffix: TzTimeSuffix19,
}

/// One tzdata zone line (the `Zone` line itself or a
/// continuation line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzZoneLine19 {
    pub std_offset_secs: i64,
    pub rules: TzRulesRef19,
    pub format: String,
    pub until: Option<TzUntil19>,
}

/// A tzdata `Zone` with its continuation lines in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzZone19 {
    pub name: String,
    pub lines: Vec<TzZoneLine19>,
}

/// A tzdata `Link`: `alias` is another name for `target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzLink19 {
    pub target: String,
    pub alias: String,
}

/// A parsed tzdata source text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TzSource19 {
    pub zones: Vec<TzZone19>,
    pub rules: Vec<TzRule19>,
    pub links: Vec<TzLink19>,
}

/// One compiled transition: from `unix` onward the zone has
/// this total offset and abbreviation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzTransition19 {
    pub unix: i64,
    pub offset_secs: i64,
    pub save_secs: i64,
    pub abbrev: String,
    pub is_dst: bool,
}

/// Parse a tzdata offset `h`, `h:mm` or `h:mm:ss` with an
/// optional sign, magnitude at most 24 hours.
pub fn parse_tz_offset19(text: &str) -> Option<i64> {
    let (sign, rest) = match text.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, text.strip_prefix('+').unwrap_or(text)),
    };
    let mut parts = rest.split(':');
    let h = parts.next()?;
    let m = parts.next().unwrap_or("0");
    let s = parts.next().unwrap_or("0");
    if parts.next().is_some()
        || h.is_empty()
        || h.len() > 2
        || m.len() > 2
        || s.len() > 2
        || ![h, m, s]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let total =
        h.parse::<i64>().ok()? * 3_600 + m.parse::<i64>().ok()? * 60 + s.parse::<i64>().ok()?;
    if m.parse::<i64>().ok()? > 59 || s.parse::<i64>().ok()? > 59 || total > 24 * 3_600 {
        return None;
    }
    Some(sign * total)
}

/// Format an offset as `+05:30` / `-04:00` (with `:ss` when
/// the offset has a seconds part, as LMT offsets do).
pub fn format_tz_offset19(offset_secs: i64) -> Option<String> {
    if offset_secs.unsigned_abs() > 24 * 3_600 {
        return None;
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    if abs % 60 == 0 {
        Some(format!(
            "{sign}{:02}:{:02}",
            abs / 3_600,
            (abs % 3_600) / 60
        ))
    } else {
        Some(format!(
            "{sign}{:02}:{:02}:{:02}",
            abs / 3_600,
            (abs % 3_600) / 60,
            abs % 60
        ))
    }
}

fn tz_name_ok19(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 128
        && name.chars().all(|c| c.is_ascii_graphic() && c != '#')
}

fn parse_tz_year19(text: &str) -> Option<i64> {
    match text {
        "minimum" | "min" => Some(1600),
        "maximum" | "max" => Some(TZ_MAX_YEAR19),
        _ => {
            let year: i64 = parse_tz_uint19(text)?;
            if (1600..=TZ_MAX_YEAR19).contains(&year) {
                Some(year)
            } else {
                None
            }
        }
    }
}

fn parse_tz_name19(text: &str, full_names: &[&str]) -> Option<usize> {
    // tzdata allows an unambiguous abbreviation of at
    // least three letters. Anything else -- trailing
    // garbage after a 3-letter prefix, multibyte text --
    // is refused, never sliced (the old &text[..3]
    // panicked on a non-char-boundary).
    if text.len() < 3 || !text.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let mut found = None;
    for (i, name) in full_names.iter().enumerate() {
        if name.len() >= text.len() && name[..text.len()].eq_ignore_ascii_case(text) {
            if found.is_some() {
                return None; // ambiguous abbreviation
            }
            found = Some(i);
        }
    }
    found
}

fn parse_tz_month19(text: &str) -> Option<u32> {
    const NAMES: [&str; 12] = [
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
    parse_tz_name19(text, &NAMES).map(|i| i as u32 + 1)
}

fn parse_tz_weekday19(text: &str) -> Option<u32> {
    const NAMES: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    parse_tz_name19(text, &NAMES).map(|i| i as u32)
}

/// Unsigned decimal only: `+2024`/`+8` parsed through
/// `from_str` are not tzdata numbers.
fn parse_tz_uint19<T>(text: &str) -> Option<T>
where
    T: std::str::FromStr,
{
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_tz_on19(text: &str) -> Option<TzOn19> {
    if let Some(rest) = text.strip_prefix("last") {
        return Some(TzOn19::LastWeekday(parse_tz_weekday19(rest)?));
    }
    if let Some((weekday, day)) = text.split_once(">=") {
        let day: u32 = parse_tz_uint19(day)?;
        if !(1..=31).contains(&day) {
            return None;
        }
        return Some(TzOn19::WeekdayOnOrAfter(parse_tz_weekday19(weekday)?, day));
    }
    if let Some((weekday, day)) = text.split_once("<=") {
        let day: u32 = parse_tz_uint19(day)?;
        if !(1..=31).contains(&day) {
            return None;
        }
        return Some(TzOn19::WeekdayOnOrBefore(parse_tz_weekday19(weekday)?, day));
    }
    let day: u32 = parse_tz_uint19(text)?;
    if (1..=31).contains(&day) {
        Some(TzOn19::Day(day))
    } else {
        None
    }
}

fn parse_tz_at19(text: &str) -> Option<(i64, TzTimeSuffix19)> {
    let (body, suffix) = match text.chars().last()? {
        'w' => (&text[..text.len() - 1], TzTimeSuffix19::Wall),
        's' => (&text[..text.len() - 1], TzTimeSuffix19::Standard),
        'u' | 'z' | 'g' => (&text[..text.len() - 1], TzTimeSuffix19::Universal),
        _ => (text, TzTimeSuffix19::Wall),
    };
    let secs = parse_tz_offset19(body)?;
    if secs.unsigned_abs() > 48 * 3_600 {
        return None;
    }
    Some((secs, suffix))
}

fn parse_tz_zone_line19(fields: &[&str]) -> Result<TzZoneLine19, String> {
    if fields.len() < 3 {
        return Err("tzdata zone line needs offset, rules and format".to_string());
    }
    let std_offset_secs = parse_tz_offset19(fields[0]).ok_or("tzdata zone offset invalid")?;
    let rules = if fields[1] == "-" {
        TzRulesRef19::None
    } else if let Some(save) = parse_tz_offset19(fields[1]) {
        if save.unsigned_abs() > 4 * 3_600 {
            return Err("tzdata fixed save out of range".to_string());
        }
        TzRulesRef19::FixedSave(save)
    } else if tz_name_ok19(fields[1]) {
        TzRulesRef19::Named(fields[1].to_string())
    } else {
        return Err("tzdata rules field invalid".to_string());
    };
    let format = fields[2];
    if format.is_empty() || format.chars().count() > 32 {
        return Err("tzdata format field invalid".to_string());
    }
    let until = if fields.len() > 3 {
        let year = parse_tz_year19(fields[3]).ok_or("tzdata until year invalid")?;
        let month = if fields.len() > 4 {
            parse_tz_month19(fields[4]).ok_or("tzdata until month invalid")?
        } else {
            1
        };
        let day: u32 = if fields.len() > 5 {
            parse_tz_uint19(fields[5]).ok_or("tzdata until day invalid")?
        } else {
            1
        };
        let (at_secs, suffix) = if fields.len() > 6 {
            parse_tz_at19(fields[6]).ok_or("tzdata until time invalid")?
        } else {
            (0, TzTimeSuffix19::Wall)
        };
        if fields.len() > 7 || CivilDate::new(year, month, day).is_none() {
            return Err("tzdata until date invalid".to_string());
        }
        Some(TzUntil19 {
            year,
            month,
            day,
            at_secs,
            suffix,
        })
    } else {
        None
    };
    Ok(TzZoneLine19 {
        std_offset_secs,
        rules,
        format: format.to_string(),
        until,
    })
}

/// Parse tzdata source text (`Zone`/`Rule`/`Link` lines,
/// `#` comments, whitespace continuation lines). `Leap`
/// lines and non-`-` rule types are refused rather than
/// silently misread.
pub fn parse_tz_source19(text: &str) -> Result<TzSource19, String> {
    if text.chars().count() > MAX_TZ_SOURCE_CHARS19 {
        return Err("tzdata source too large".to_string());
    }
    let mut source = TzSource19::default();
    let mut open_zone: Option<usize> = None;
    let mut line_count = 0usize;
    for raw in text.lines() {
        line_count += 1;
        if line_count > MAX_TZ_SOURCE_LINES19 {
            return Err("tzdata source has too many lines".to_string());
        }
        let continuation = raw.starts_with([' ', '\t']);
        let body = match raw.split_once('#') {
            Some((before, _)) => before,
            None => raw,
        };
        let fields: Vec<&str> = body.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if continuation {
            let idx = open_zone.ok_or("tzdata continuation line outside a zone")?;
            if source.zones[idx].lines.len() >= MAX_TZ_ZONE_LINES19 {
                return Err("tzdata zone has too many lines".to_string());
            }
            let line = parse_tz_zone_line19(&fields)?;
            source.zones[idx].lines.push(line);
            continue;
        }
        match fields[0] {
            "Zone" => {
                if source.zones.len() >= MAX_TZ_ENTRIES19 {
                    return Err("tzdata source has too many zones".to_string());
                }
                if fields.len() < 5 || !tz_name_ok19(fields[1]) {
                    return Err("tzdata Zone line invalid".to_string());
                }
                if source.zones.iter().any(|z| z.name == fields[1]) {
                    return Err(format!("duplicate tzdata zone {}", fields[1]));
                }
                if source.links.iter().any(|l| l.alias == fields[1]) {
                    return Err(format!("tzdata zone {} shadows a Link alias", fields[1]));
                }
                let line = parse_tz_zone_line19(&fields[2..])?;
                source.zones.push(TzZone19 {
                    name: fields[1].to_string(),
                    lines: vec![line],
                });
                open_zone = Some(source.zones.len() - 1);
            }
            "Rule" => {
                open_zone = None;
                if source.rules.len() >= MAX_TZ_ENTRIES19 {
                    return Err("tzdata source has too many rules".to_string());
                }
                if fields.len() != 10 || !tz_name_ok19(fields[1]) {
                    return Err("tzdata Rule line invalid".to_string());
                }
                let from_year = parse_tz_year19(fields[2]).ok_or("tzdata rule FROM invalid")?;
                let to_year = if fields[3] == "only" {
                    from_year
                } else {
                    parse_tz_year19(fields[3]).ok_or("tzdata rule TO invalid")?
                };
                if to_year < from_year {
                    return Err("tzdata rule TO before FROM".to_string());
                }
                if fields[4] != "-" {
                    return Err("tzdata rule TYPE other than - is not supported".to_string());
                }
                let month = parse_tz_month19(fields[5]).ok_or("tzdata rule IN invalid")?;
                let on = parse_tz_on19(fields[6]).ok_or("tzdata rule ON invalid")?;
                let (at_secs, at_suffix) =
                    parse_tz_at19(fields[7]).ok_or("tzdata rule AT invalid")?;
                let save_secs = parse_tz_offset19(fields[8]).ok_or("tzdata rule SAVE invalid")?;
                if save_secs.unsigned_abs() > 4 * 3_600 {
                    return Err("tzdata rule SAVE out of range".to_string());
                }
                let letter = if fields[9] == "-" {
                    String::new()
                } else if fields[9].chars().count() <= 8 {
                    fields[9].to_string()
                } else {
                    return Err("tzdata rule LETTER too long".to_string());
                };
                source.rules.push(TzRule19 {
                    name: fields[1].to_string(),
                    from_year,
                    to_year,
                    month,
                    on,
                    at_secs,
                    at_suffix,
                    save_secs,
                    letter,
                });
            }
            "Link" => {
                open_zone = None;
                if source.links.len() >= MAX_TZ_ENTRIES19 {
                    return Err("tzdata source has too many links".to_string());
                }
                if fields.len() != 3 || !tz_name_ok19(fields[1]) || !tz_name_ok19(fields[2]) {
                    return Err("tzdata Link line invalid".to_string());
                }
                if fields[1] == fields[2]
                    || source.links.iter().any(|l| l.alias == fields[2])
                    || source.zones.iter().any(|z| z.name == fields[2])
                {
                    return Err(format!("duplicate or shadowing tzdata Link {}", fields[2]));
                }
                source.links.push(TzLink19 {
                    target: fields[1].to_string(),
                    alias: fields[2].to_string(),
                });
            }
            other => {
                return Err(format!("unsupported tzdata line type {other:?}"));
            }
        }
    }
    for zone in &source.zones {
        if !tz_zone_shape_ok19(zone) {
            return Err(format!(
                "tzdata zone {} ends with an UNTIL or its UNTILs do not move forward",
                zone.name
            ));
        }
    }
    Ok(source)
}

/// A zone's lines must end open-ended (a final UNTIL
/// leaves no state after it, which compilation would
/// otherwise fabricate forever) and its UNTIL moments
/// must move strictly forward.
fn tz_zone_shape_ok19(zone: &TzZone19) -> bool {
    if zone.lines.is_empty() || zone.lines.last().is_some_and(|l| l.until.is_some()) {
        return false;
    }
    let mut previous: Option<(i64, u32, u32, i64)> = None;
    for line in &zone.lines {
        if let Some(until) = line.until {
            let key = (until.year, until.month, until.day, until.at_secs);
            if previous.is_some_and(|prev| key <= prev) {
                return false;
            }
            previous = Some(key);
        }
    }
    true
}

/// Resolve a zone name through `Link` aliases (at most 16
/// hops; cycles and unknown names give `None`).
pub fn tz_resolve_zone19<'a>(source: &'a TzSource19, name: &str) -> Option<&'a TzZone19> {
    if source.zones.len() > MAX_TZ_ENTRIES19 || source.links.len() > MAX_TZ_ENTRIES19 {
        return None;
    }
    let mut current = name;
    for _ in 0..16 {
        if let Some(zone) = source.zones.iter().find(|z| z.name == current) {
            return Some(zone);
        }
        current = &source.links.iter().find(|l| l.alias == current)?.target;
    }
    None
}

/// Expand a zone-line `FORMAT` for a state: `%s` takes the
/// rule letter, `%z` the numeric offset, and `STD/DST`
/// picks by whether a save is in effect.
pub fn tz_format_abbrev19(format: &str, save_secs: i64, letter: &str, offset_secs: i64) -> String {
    // Hostile format/letter/offset refuse as empty rather
    // than fabricating "+00:00", re-splitting a letter
    // containing '/' as STD/DST, passing an unknown %
    // escape through, or allocating without bound.
    if format.is_empty()
        || format.chars().count() > 32
        || letter.chars().count() > 8
        || !letter
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-')
        || offset_secs.unsigned_abs() > 24 * 3_600
        || save_secs.unsigned_abs() > 4 * 3_600
        || format.matches('/').count() > 1
    {
        return String::new();
    }
    {
        let mut chars = format.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' && !matches!(chars.next(), Some('s') | Some('z')) {
                return String::new();
            }
        }
    }
    // Pick STD/DST before substituting, so a substituted
    // letter can never be re-read as the separator.
    let picked = match format.split_once('/') {
        Some((std_part, dst_part)) => {
            if save_secs != 0 {
                dst_part
            } else {
                std_part
            }
        }
        None => format,
    };
    if picked.is_empty() {
        return String::new();
    }
    let mut out = picked.to_string();
    if out.contains("%s") {
        out = out.replace("%s", letter);
    }
    if out.contains("%z") {
        let numeric = match format_tz_offset19(offset_secs) {
            Some(text) => text.replace(':', ""),
            None => return String::new(),
        };
        out = out.replace("%z", &numeric);
    }
    out
}

fn tz_on_day19(year: i64, month: u32, on: TzOn19) -> Option<u32> {
    let first = days_from_civil(year, month, 1);
    let next_month = if month == 12 {
        days_from_civil(year + 1, 1, 1)
    } else {
        days_from_civil(year, month + 1, 1)
    };
    let month_days = (next_month - first) as u32;
    let weekday_of = |day: u32| weekday_from_days(first + i64::from(day) - 1);
    match on {
        TzOn19::Day(day) => {
            if day >= 1 && day <= month_days {
                Some(day)
            } else {
                None
            }
        }
        TzOn19::LastWeekday(weekday) => {
            let mut day = month_days;
            while weekday_of(day) != weekday {
                day -= 1;
            }
            Some(day)
        }
        TzOn19::WeekdayOnOrAfter(weekday, day) => {
            if day < 1 || day > month_days {
                return None;
            }
            let mut d = day;
            while d <= month_days && weekday_of(d) != weekday {
                d += 1;
            }
            if d <= month_days {
                Some(d)
            } else {
                None
            }
        }
        TzOn19::WeekdayOnOrBefore(weekday, day) => {
            if day < 1 || day > month_days {
                return None;
            }
            let mut d = day;
            while d >= 1 && weekday_of(d) != weekday {
                d -= 1;
            }
            if d >= 1 {
                Some(d)
            } else {
                None
            }
        }
    }
}

/// A tzdata abbreviation format the evaluator can expand:
/// bounded, graphic, at most one STD/DST slash with both
/// parts non-empty, and only %s/%z escapes (proof 23: %q
/// produced transitions with an empty abbreviation).
fn tz_format_ok19(format: &str) -> bool {
    if format.is_empty()
        || format.chars().count() > 32
        || !format.chars().all(|c| c.is_ascii_graphic())
        || format.matches('/').count() > 1
    {
        return false;
    }
    if let Some((std_part, dst_part)) = format.split_once('/') {
        if std_part.is_empty() || dst_part.is_empty() {
            return false;
        }
    }
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' && !matches!(chars.next(), Some('s') | Some('z')) {
            return false;
        }
    }
    true
}

fn tz_source_valid19(source: &TzSource19) -> bool {
    if source.zones.len() > MAX_TZ_ENTRIES19
        || source.rules.len() > MAX_TZ_ENTRIES19
        || source.links.len() > MAX_TZ_ENTRIES19
    {
        return false;
    }
    let offset_ok = |v: i64| v.unsigned_abs() <= 24 * 3_600;
    let mut zone_names = std::collections::HashSet::new();
    let mut link_aliases = std::collections::HashSet::new();
    source
        .zones
        .iter()
        .all(|z| zone_names.insert(z.name.as_str()))
        && source.links.iter().all(|l| {
            link_aliases.insert(l.alias.as_str()) && !zone_names.contains(l.alias.as_str())
        })
        && source.rules.iter().all(|r| {
            tz_name_ok19(&r.name)
                && (1600..=TZ_MAX_YEAR19).contains(&r.from_year)
                && (1600..=TZ_MAX_YEAR19).contains(&r.to_year)
                && r.to_year >= r.from_year
                && (1..=12).contains(&r.month)
                && r.at_secs.unsigned_abs() <= 48 * 3_600
                && r.save_secs.unsigned_abs() <= 4 * 3_600
                && r.letter.chars().count() <= 8
                && r.letter
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-')
                && match r.on {
                    // An out-of-range weekday looped the day
                    // counter through zero in tz_on_day19.
                    TzOn19::Day(day) => (1..=31).contains(&day),
                    TzOn19::LastWeekday(weekday) => weekday <= 6,
                    TzOn19::WeekdayOnOrAfter(weekday, day)
                    | TzOn19::WeekdayOnOrBefore(weekday, day) => {
                        weekday <= 6 && (1..=31).contains(&day)
                    }
                }
        })
        && source.zones.iter().all(|z| {
            tz_zone_shape_ok19(z)
                && tz_name_ok19(&z.name)
                && !z.lines.is_empty()
                && z.lines.len() <= MAX_TZ_ZONE_LINES19
                && z.lines.iter().all(|l| {
                    offset_ok(l.std_offset_secs)
                        && tz_format_ok19(&l.format)
                        && match &l.rules {
                            TzRulesRef19::FixedSave(save) => save.unsigned_abs() <= 4 * 3_600,
                            TzRulesRef19::Named(name) => tz_name_ok19(name),
                            TzRulesRef19::None => true,
                        }
                        && l.until.map_or(true, |u| {
                            CivilDate::new(u.year, u.month, u.day).is_some()
                                && (1600..=TZ_MAX_YEAR19).contains(&u.year)
                                && u.at_secs.unsigned_abs() <= 48 * 3_600
                        })
                })
        })
}

/// Compile a zone's transitions for `[from_year, to_year]`
/// (inclusive years, 1800..=2200, span at most 200). The
/// first entry is the state in effect at 00:00 UTC on
/// 1 January of `from_year`; later entries are the changes
/// after it, up to 1 January of `to_year + 1`. Consecutive
/// entries with identical offset and abbreviation are
/// merged. The initial save for a rule set follows the
/// usual heuristic: the last rule transition before the
/// segment starts, else the first standard-time rule.
pub fn tz_transitions19(
    source: &TzSource19,
    zone_name: &str,
    from_year: i64,
    to_year: i64,
) -> Option<Vec<TzTransition19>> {
    if !tz_source_valid19(source)
        || from_year < TZ_MIN_YEAR19
        || to_year > TZ_MAX_YEAR19
        || to_year < from_year
        || to_year - from_year > MAX_TZ_COMPILE_YEARS19
    {
        return None;
    }
    let zone = tz_resolve_zone19(source, zone_name)?;
    let range_start = days_from_civil(from_year, 1, 1) * 86_400;
    let range_end = days_from_civil(to_year + 1, 1, 1) * 86_400;

    // Every state change from the zone's first segment on,
    // capped; filtered to the requested window at the end.
    let mut all: Vec<TzTransition19> = Vec::new();
    let mut work: usize = 0;
    let mut segment_start: Option<i64> = None;

    for line in &zone.lines {
        let rules: Vec<&TzRule19> = match &line.rules {
            TzRulesRef19::Named(name) => source.rules.iter().filter(|r| &r.name == name).collect(),
            _ => Vec::new(),
        };
        if let TzRulesRef19::Named(_) = &line.rules {
            if rules.is_empty() {
                return None;
            }
        }
        // Initial save/letter for this segment.
        let (mut save, mut letter) = match &line.rules {
            TzRulesRef19::None => (0, String::new()),
            TzRulesRef19::FixedSave(fixed) => (*fixed, String::new()),
            TzRulesRef19::Named(_) => {
                let anchor = segment_start.unwrap_or(days_from_civil(1600, 1, 1) * 86_400);
                let anchor_year = civil_from_days(anchor.div_euclid(86_400)).0;
                let mut state: Option<(i64, String)> = None;
                let mut year = rules
                    .iter()
                    .map(|r| r.from_year)
                    .min()
                    .unwrap_or(anchor_year)
                    .max(1600);
                // Replay rule transitions up to the anchor.
                while year <= anchor_year {
                    work += rules.len();
                    if work > 4_000_000 {
                        return None;
                    }
                    let mut events: Vec<(i64, &TzRule19)> = Vec::new();
                    for rule in &rules {
                        if rule.from_year <= year && year <= rule.to_year {
                            let day = tz_on_day19(year, rule.month, rule.on)?;
                            let naive =
                                days_from_civil(year, rule.month, day) * 86_400 + rule.at_secs;
                            events.push((naive, rule));
                        }
                    }
                    events.sort_by_key(|(naive, _)| *naive);
                    for (naive, rule) in events {
                        let current_save = state.as_ref().map_or(0, |(s, _)| *s);
                        let instant = naive
                            - match rule.at_suffix {
                                TzTimeSuffix19::Wall => line.std_offset_secs + current_save,
                                TzTimeSuffix19::Standard => line.std_offset_secs,
                                TzTimeSuffix19::Universal => 0,
                            };
                        if instant <= anchor {
                            state = Some((rule.save_secs, rule.letter.clone()));
                        }
                    }
                    year += 1;
                }
                match state {
                    Some(found) => found,
                    None => {
                        // No transition yet: first standard rule.
                        let mut sorted = rules.clone();
                        sorted.sort_by_key(|r| r.from_year);
                        match sorted.iter().find(|r| r.save_secs == 0) {
                            Some(rule) => (0, rule.letter.clone()),
                            None => (0, String::new()),
                        }
                    }
                }
            }
        };

        let push_state = |all: &mut Vec<TzTransition19>, unix: i64, save: i64, letter: &str| {
            let offset = line.std_offset_secs + save;
            all.push(TzTransition19 {
                unix,
                offset_secs: offset,
                save_secs: save,
                abbrev: tz_format_abbrev19(&line.format, save, letter, offset),
                is_dst: save != 0,
            });
        };
        push_state(
            &mut all,
            segment_start.unwrap_or(days_from_civil(1600, 1, 1) * 86_400),
            save,
            &letter,
        );

        // Rule transitions inside this segment.
        let mut segment_end: Option<i64> = None;
        if !rules.is_empty() {
            let start_year = segment_start
                .map(|s| civil_from_days(s.div_euclid(86_400)).0)
                .unwrap_or_else(|| rules.iter().map(|r| r.from_year).min().unwrap_or(from_year))
                .max(1600);
            let until_naive = line
                .until
                .map(|u| days_from_civil(u.year, u.month, u.day) * 86_400 + u.at_secs);
            let mut year = start_year;
            'years: while year <= to_year {
                work += rules.len();
                if work > 4_000_000 || all.len() > MAX_TZ_TRANSITIONS19 * 4 {
                    return None;
                }
                let mut events: Vec<(i64, &TzRule19)> = Vec::new();
                for rule in &rules {
                    if rule.from_year <= year && year <= rule.to_year {
                        let day = tz_on_day19(year, rule.month, rule.on)?;
                        let naive = days_from_civil(year, rule.month, day) * 86_400 + rule.at_secs;
                        events.push((naive, rule));
                    }
                }
                events.sort_by_key(|(naive, _)| *naive);
                for (naive, rule) in events {
                    if let Some(until) = until_naive {
                        if naive > until + 2 * 86_400 {
                            break 'years;
                        }
                    }
                    let instant = naive
                        - match rule.at_suffix {
                            TzTimeSuffix19::Wall => line.std_offset_secs + save,
                            TzTimeSuffix19::Standard => line.std_offset_secs,
                            TzTimeSuffix19::Universal => 0,
                        };
                    if let Some(start) = segment_start {
                        if instant <= start {
                            continue;
                        }
                    }
                    if let Some(until) = line.until {
                        let provisional_end = until_naive.unwrap_or(0)
                            - match until.suffix {
                                TzTimeSuffix19::Wall => line.std_offset_secs + save,
                                TzTimeSuffix19::Standard => line.std_offset_secs,
                                TzTimeSuffix19::Universal => 0,
                            };
                        if instant >= provisional_end {
                            continue;
                        }
                    }
                    save = rule.save_secs;
                    letter = rule.letter.clone();
                    push_state(&mut all, instant, save, &letter);
                }
                year += 1;
            }
        }
        if let Some(until) = line.until {
            let naive =
                days_from_civil(until.year, until.month, until.day) * 86_400 + until.at_secs;
            segment_end = Some(
                naive
                    - match until.suffix {
                        TzTimeSuffix19::Wall => line.std_offset_secs + save,
                        TzTimeSuffix19::Standard => line.std_offset_secs,
                        TzTimeSuffix19::Universal => 0,
                    },
            );
        }
        segment_start = segment_end;
        if segment_start.is_none() {
            break;
        }
    }

    all.sort_by_key(|t| t.unix);
    // State at range_start: last change at or before it. If
    // the zone's first recorded change is after range_start
    // (a zone whose first segment begins later, which real
    // tzdata avoids), that first state is reported from
    // range_start — documented approximation.
    let initial = all
        .iter()
        .rev()
        .find(|t| t.unix <= range_start)
        .or_else(|| all.first())
        .cloned()?;
    let mut out: Vec<TzTransition19> = vec![TzTransition19 {
        unix: range_start,
        ..initial
    }];
    for transition in all {
        if transition.unix <= range_start || transition.unix >= range_end {
            continue;
        }
        if out.len() >= MAX_TZ_TRANSITIONS19 {
            return None;
        }
        let last = out.last().unwrap();
        if last.offset_secs == transition.offset_secs && last.abbrev == transition.abbrev {
            continue;
        }
        out.push(transition);
    }
    Some(out)
}

/// The compiled state in effect at `unix` (years
/// 1800..=2200): offset, save, abbreviation, DST flag.
pub fn tz_offset_at19(source: &TzSource19, zone_name: &str, unix: i64) -> Option<TzTransition19> {
    if !bounded_unix19(unix) {
        return None;
    }
    let year = civil_from_days(unix.div_euclid(86_400)).0;
    if !(TZ_MIN_YEAR19..=TZ_MAX_YEAR19).contains(&year) {
        return None;
    }
    let from = (year - 1).max(TZ_MIN_YEAR19);
    let transitions = tz_transitions19(source, zone_name, from, year)?;
    transitions.into_iter().rev().find(|t| t.unix <= unix)
}

// ---------- dendrochronology & radiocarbon ----------

fn ring_series_ok19(series: &[f64]) -> bool {
    series.len() >= 3
        && series.len() <= MAX_RING_SERIES19
        && series.iter().all(|v| finite_in19(*v, 1e-9, 1e9))
}

fn mean19(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

/// Mean sensitivity of a ring-width series: the average
/// relative year-to-year change, `mean(2|a-b|/(a+b))`.
/// Values near 0 are complacent series; above about 0.3 is
/// sensitive. Widths must be positive.
pub fn mean_sensitivity19(series: &[f64]) -> Option<f64> {
    if !ring_series_ok19(series) {
        return None;
    }
    let mut total = 0.0;
    for pair in series.windows(2) {
        total += 2.0 * (pair[1] - pair[0]).abs() / (pair[1] + pair[0]);
    }
    Some(total / (series.len() - 1) as f64)
}

/// Lag-1 autocorrelation of a ring-width series.
pub fn ring_lag1_autocorr19(series: &[f64]) -> Option<f64> {
    if !ring_series_ok19(series) {
        return None;
    }
    pearson19(&series[..series.len() - 1], &series[1..])
}

fn pearson19(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.len() != b.len() || a.len() < 3 {
        return None;
    }
    let mean_a = mean19(a);
    let mean_b = mean19(b);
    let mut cov = 0.0;
    let mut var_a = 0.0;
    let mut var_b = 0.0;
    for (x, y) in a.iter().zip(b) {
        cov += (x - mean_a) * (y - mean_b);
        var_a += (x - mean_a) * (x - mean_a);
        var_b += (y - mean_b) * (y - mean_b);
    }
    if var_a <= 0.0 || var_b <= 0.0 {
        return None;
    }
    let r = cov / (var_a.sqrt() * var_b.sqrt());
    if r.is_finite() {
        Some(r.clamp(-1.0, 1.0))
    } else {
        None
    }
}

/// Gleichläufigkeit: percentage of years in which two
/// series move in the same direction (parallel variation).
/// Series are compared over their common prefix length;
/// flat years in either series are excluded.
pub fn gleichlaeufigkeit19(a: &[f64], b: &[f64]) -> Option<f64> {
    if !ring_series_ok19(a) || !ring_series_ok19(b) {
        return None;
    }
    let n = a.len().min(b.len());
    let mut same = 0usize;
    let mut counted = 0usize;
    for i in 1..n {
        let da = a[i] - a[i - 1];
        let db = b[i] - b[i - 1];
        if da == 0.0 || db == 0.0 {
            continue;
        }
        counted += 1;
        if (da > 0.0) == (db > 0.0) {
            same += 1;
        }
    }
    if counted == 0 {
        return None;
    }
    Some(100.0 * same as f64 / counted as f64)
}

/// Best cross-dating alignment of `floating` against
/// `master`: `(lag, correlation, t_value, overlap)` where a
/// positive lag places `floating[0]` at `master[lag]`. The
/// t-value is Baillie–Pilcher `r·sqrt(n-2)/sqrt(1-r²)`;
/// values above about 3.5 are the usual significance
/// threshold. Lags are searched in `[-max_lag, max_lag]`
/// with at least `min_overlap` rings in common; work is
/// capped before the scan.
pub fn crossdate19(
    master: &[f64],
    floating: &[f64],
    max_lag: i64,
    min_overlap: usize,
) -> Option<(i64, f64, f64, usize)> {
    if !ring_series_ok19(master) || !ring_series_ok19(floating) {
        return None;
    }
    if max_lag < 0 || max_lag.unsigned_abs() > MAX_RING_SERIES19 as u64 {
        return None;
    }
    if min_overlap < 10 || min_overlap > master.len().min(floating.len()) {
        return None;
    }
    let lags = (2 * max_lag + 1) as usize;
    if lags
        .checked_mul(floating.len())
        .map_or(true, |work| work > MAX_CROSSDATE_WORK19)
    {
        return None;
    }
    let mut best: Option<(i64, f64, f64, usize)> = None;
    for lag in -max_lag..=max_lag {
        // Overlap: master[i] vs floating[i - lag]. Lags
        // beyond either series have no overlap (the plain
        // subtractions underflowed usize and panicked).
        let start = lag.max(0) as usize;
        let float_start = (-lag).max(0) as usize;
        if start >= master.len() || float_start >= floating.len() {
            continue;
        }
        let overlap = (master.len() - start).min(floating.len() - float_start);
        if overlap < min_overlap {
            continue;
        }
        let Some(r) = pearson19(
            &master[start..start + overlap],
            &floating[float_start..float_start + overlap],
        ) else {
            continue;
        };
        // A perfect correlation has an unbounded
        // Baillie-Pilcher t; clamp r to the largest
        // representable value below 1 for the t
        // computation so the statistic stays finite
        // (proof 24). The lag/r of a perfect match are
        // exact and established tests pin its success, so
        // this clamps rather than refuses.
        let r_eff = r.clamp(-(1.0f64).next_down(), (1.0f64).next_down());
        let t = r_eff * ((overlap - 2) as f64).sqrt() / (1.0 - r_eff * r_eff).sqrt();
        let better = match best {
            None => true,
            Some((_, _, best_t, _)) => t > best_t,
        };
        if better {
            best = Some((lag, r, t, overlap));
        }
    }
    best
}

/// Detrended ring index: each width divided by a centred
/// moving average of odd `window` (edges use the truncated
/// window). Index 1.0 is average growth for the window.
pub fn ring_index19(series: &[f64], window: usize) -> Option<Vec<f64>> {
    if !ring_series_ok19(series) || window < 3 || window % 2 == 0 || window > series.len() {
        return None;
    }
    let half = window / 2;
    let mut out = Vec::with_capacity(series.len());
    // Sliding window sum: each element enters and leaves
    // once, so this is O(n) rather than O(n * window).
    // Neumaier compensation keeps the running sum accurate
    // through the add/subtract churn.
    fn add(sum: &mut f64, comp: &mut f64, delta: f64) {
        let t = *sum + delta;
        if sum.abs() >= delta.abs() {
            *comp += (*sum - t) + delta;
        } else {
            *comp += (delta - t) + *sum;
        }
        *sum = t;
    }
    let (mut sum, mut comp) = (0.0f64, 0.0f64);
    let (mut cur_lo, mut cur_hi) = (0usize, 0usize);
    for i in 0..series.len() {
        let lo = i.saturating_sub(half);
        let hi = (i + half + 1).min(series.len());
        while cur_hi < hi {
            add(&mut sum, &mut comp, series[cur_hi]);
            cur_hi += 1;
        }
        while cur_lo < lo {
            add(&mut sum, &mut comp, -series[cur_lo]);
            cur_lo += 1;
        }
        let average = (sum + comp) / (hi - lo) as f64;
        if average <= 0.0 {
            return None;
        }
        out.push(series[i] / average);
    }
    Some(out)
}

/// Pointer years: indices whose detrended index (window 5)
/// is at most `narrow_ratio` of average or at least
/// `wide_ratio`, as `(index, is_wide)` pairs. Ratios must
/// bracket 1.
pub fn pointer_years19(
    series: &[f64],
    narrow_ratio: f64,
    wide_ratio: f64,
) -> Option<Vec<(usize, bool)>> {
    if !finite_in19(narrow_ratio, 0.01, 0.99) || !finite_in19(wide_ratio, 1.01, 100.0) {
        return None;
    }
    let index = ring_index19(series, 5)?;
    let mut out = Vec::new();
    for (i, value) in index.iter().enumerate() {
        if *value <= narrow_ratio {
            out.push((i, false));
        } else if *value >= wide_ratio {
            out.push((i, true));
        }
    }
    Some(out)
}

/// Which half-life a radiocarbon age uses. Conventional
/// ages still use Libby's 5568-year half-life by definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadiocarbonScale19 {
    Libby,
    Cambridge,
}

impl RadiocarbonScale19 {
    pub fn half_life19(self) -> f64 {
        match self {
            RadiocarbonScale19::Libby => 5_568.0,
            RadiocarbonScale19::Cambridge => 5_730.0,
        }
    }

    /// Mean life (half-life / ln 2): 8033 / 8267 years.
    pub fn mean_life19(self) -> f64 {
        match self {
            RadiocarbonScale19::Libby => 8_033.0,
            RadiocarbonScale19::Cambridge => 8_267.0,
        }
    }
}

/// Conventional radiocarbon age in years BP from fraction
/// modern `f14c` (1.0 is the 1950 reference). Post-bomb
/// samples have `f14c > 1` and negative ages.
pub fn radiocarbon_age_bp19(f14c: f64, scale: RadiocarbonScale19) -> Option<f64> {
    if !finite_in19(f14c, 1e-12, 10.0) {
        return None;
    }
    Some(-scale.mean_life19() * f14c.ln())
}

/// Fraction modern for a radiocarbon age in years BP.
pub fn f14c_from_age_bp19(age_bp: f64, scale: RadiocarbonScale19) -> Option<f64> {
    if !finite_in19(age_bp, -10_000.0, 200_000.0) {
        return None;
    }
    Some((-age_bp / scale.mean_life19()).exp())
}

/// Percent modern carbon (pMC) for a fraction modern.
pub fn pmc_from_f14c19(f14c: f64) -> Option<f64> {
    if finite_in19(f14c, 0.0, 10.0) {
        Some(f14c * 100.0)
    } else {
        None
    }
}

/// Calendar year for a BP age as `(year, is_bce)`: BP counts
/// back from 1950, and there is no year zero, so 1950 BP is
/// 1 BCE and 1949 BP is 1 CE.
pub fn bp_to_calendar19(age_bp: i64) -> Option<(i64, bool)> {
    if age_bp.unsigned_abs() > 1_000_000 {
        return None;
    }
    let astronomical = 1950 - age_bp;
    if astronomical <= 0 {
        Some((1 - astronomical, true))
    } else {
        Some((astronomical, false))
    }
}

/// BP age for a calendar year given as `(year, is_bce)`.
pub fn calendar_to_bp19(year: i64, is_bce: bool) -> Option<i64> {
    if !(1..=1_000_000).contains(&year) {
        return None;
    }
    let astronomical = if is_bce { 1 - year } else { year };
    Some(1950 - astronomical)
}

/// One point of a caller-supplied calibration curve:
/// calendar age (cal BP) against expected radiocarbon age
/// (¹⁴C BP) with its one-sigma curve uncertainty.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibrationPoint19 {
    pub cal_bp: f64,
    pub c14_bp: f64,
    pub sigma: f64,
}

/// Calibrate a radiocarbon age against a curve: the cal BP
/// intervals where the curve (linearly interpolated) lies
/// within `k` combined sigmas of the measured age, merged
/// and ascending. Curve cal BP must be strictly increasing.
/// This is the intercept method, not a Bayesian posterior.
pub fn calibrate_radiocarbon19(
    age_bp: f64,
    sigma: f64,
    k: f64,
    curve: &[CalibrationPoint19],
) -> Option<Vec<(f64, f64)>> {
    if !finite_in19(age_bp, -10_000.0, 200_000.0)
        || !finite_in19(sigma, 0.0, 10_000.0)
        || !finite_in19(k, 0.1, 10.0)
        || curve.len() < 2
        || curve.len() > MAX_CALIBRATION_POINTS19
    {
        return None;
    }
    for point in curve {
        if !finite_in19(point.cal_bp, -10_000.0, 200_000.0)
            || !finite_in19(point.c14_bp, -10_000.0, 200_000.0)
            || !finite_in19(point.sigma, 0.0, 10_000.0)
        {
            return None;
        }
    }
    if curve.windows(2).any(|w| w[1].cal_bp <= w[0].cal_bp) {
        return None;
    }
    // Solve each segment analytically. With u the segment
    // fraction, the expected age and curve sigma are both
    // linear in u, so
    //   (d0 + d1 u)^2 <= k^2 (sigma^2 + (s0 + s1 u)^2)
    // is a quadratic inequality A u^2 + B u + C <= 0.
    // Fixed-step sampling missed intervals narrower than
    // the step (e.g. an exact crossing between samples at
    // zero sigma).
    let mut ranges: Vec<(f64, f64)> = Vec::new();
    let push_range = |ranges: &mut Vec<(f64, f64)>, start: f64, end: f64| {
        if let Some(last) = ranges.last_mut() {
            // Merge intervals that touch at a shared curve
            // point (endpoint cal values are exact below).
            if start <= last.1 + 1e-12 * (1.0 + last.1.abs()) {
                if end > last.1 {
                    last.1 = end;
                }
                return;
            }
        }
        ranges.push((start, end));
    };
    for segment in curve.windows(2) {
        let (a, b) = (segment[0], segment[1]);
        let cal_at = |u: f64| {
            if u <= 0.0 {
                a.cal_bp
            } else if u >= 1.0 {
                b.cal_bp
            } else {
                a.cal_bp + u * (b.cal_bp - a.cal_bp)
            }
        };
        let (d0, d1) = (a.c14_bp - age_bp, b.c14_bp - a.c14_bp);
        let (s0, s1) = (a.sigma, b.sigma - a.sigma);
        let qa = d1 * d1 - k * k * s1 * s1;
        let qb = 2.0 * (d0 * d1 - k * k * s0 * s1);
        let qc = d0 * d0 - k * k * (sigma * sigma + s0 * s0);
        // Sub-intervals of [0, 1] satisfying the inequality.
        let mut spans: Vec<(f64, f64)> = Vec::new();
        if qa == 0.0 {
            if qb == 0.0 {
                if qc <= 0.0 {
                    spans.push((0.0, 1.0));
                }
            } else {
                let root = -qc / qb;
                if qb > 0.0 {
                    spans.push((0.0, root.min(1.0)));
                } else {
                    spans.push((root.max(0.0), 1.0));
                }
            }
        } else {
            let disc = qb * qb - 4.0 * qa * qc;
            // A tangent crossing (disc == 0 mathematically)
            // can round to a tiny negative; clamp that.
            let disc_scale = qb * qb + (4.0 * qa * qc).abs();
            if disc < 0.0 && disc < -1e-12 * disc_scale {
                if qa < 0.0 {
                    spans.push((0.0, 1.0));
                }
            } else {
                let sqrt_disc = disc.max(0.0).sqrt();
                // Stable root pair via the q form.
                let q = -0.5 * (qb + qb.signum() * sqrt_disc);
                let (r1, r2) = if q == 0.0 {
                    let root = -qb / (2.0 * qa);
                    (root, root)
                } else {
                    let (x, y) = (q / qa, qc / q);
                    if x <= y {
                        (x, y)
                    } else {
                        (y, x)
                    }
                };
                if qa > 0.0 {
                    spans.push((r1.max(0.0), r2.min(1.0)));
                } else {
                    spans.push((0.0, r1.min(1.0)));
                    spans.push((r2.max(0.0), 1.0));
                }
            }
        }
        for (lo, hi) in spans {
            if lo <= hi && hi >= 0.0 && lo <= 1.0 {
                push_range(&mut ranges, cal_at(lo), cal_at(hi));
            }
        }
    }
    Some(ranges)
}

/// Remaining fraction after `years` for an isotope with the
/// given half-life (generic decay, e.g. tritium 12.32 y,
/// potassium-40 1.25e9 y).
pub fn decay_remaining19(half_life_years: f64, years: f64) -> Option<f64> {
    if !finite_in19(half_life_years, 1e-9, 1e18) || !finite_in19(years, 0.0, 1e18) {
        return None;
    }
    Some(0.5f64.powf(years / half_life_years))
}

/// Age from a remaining fraction and half-life.
pub fn decay_age19(half_life_years: f64, fraction_remaining: f64) -> Option<f64> {
    if !finite_in19(half_life_years, 1e-9, 1e18) || !finite_in19(fraction_remaining, 1e-300, 1.0) {
        return None;
    }
    Some(-half_life_years * fraction_remaining.log2())
}

// ---------- wire time formats ----------

fn digits19(text: &str, start: usize, len: usize) -> Option<i64> {
    let part = text.get(start..start + len)?;
    if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

fn zone_offset19(text: &str) -> Option<i64> {
    // "Z" or "+HHMM" / "-HHMM" at the end of an ASN.1 time.
    if text == "Z" {
        return Some(0);
    }
    let bytes = text.as_bytes();
    if bytes.len() != 5 || (bytes[0] != b'+' && bytes[0] != b'-') {
        return None;
    }
    let hours = digits19(text, 1, 2)?;
    let minutes = digits19(text, 3, 2)?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let offset = hours * 3_600 + minutes * 60;
    Some(if bytes[0] == b'-' { -offset } else { offset })
}

fn civil_to_unix19(
    year: i64,
    month: u32,
    day: u32,
    hour: i64,
    minute: i64,
    second: i64,
    offset_secs: i64,
) -> Option<i64> {
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    CivilDate::new(year, month, day)?;
    days_from_civil(year, month, day)
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?
        .checked_sub(offset_secs)
}

/// Parse an ASN.1 UTCTime (`YYMMDDHHMM[SS](Z|±HHMM)`, the
/// X.509 form). Two-digit years pivot at 50: 50-99 are
/// 1950-1999, 00-49 are 2000-2049 (RFC 5280).
pub fn parse_asn1_utc_time19(text: &str) -> Option<i64> {
    if text.len() > 32 {
        return None;
    }
    let yy = digits19(text, 0, 2)?;
    let month = digits19(text, 2, 2)? as u32;
    let day = digits19(text, 4, 2)? as u32;
    let hour = digits19(text, 6, 2)?;
    let minute = digits19(text, 8, 2)?;
    let (second, rest) = match digits19(text, 10, 2) {
        Some(second) => (second, text.get(12..)?),
        None => (0, text.get(10..)?),
    };
    let offset = zone_offset19(rest)?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    civil_to_unix19(year, month, day, hour, minute, second, offset)
}

/// Parse an ASN.1 GeneralizedTime
/// (`YYYYMMDDHH[MM[SS]][.fraction](Z|±HHMM)`), returning
/// `(unix_secs, nanos)`. Years are range-validated to
/// 1600..=2400.
pub fn parse_asn1_generalized_time19(text: &str) -> Option<(i64, u32)> {
    if text.len() > 40 {
        return None;
    }
    let year = digits19(text, 0, 4)?;
    if !(1600..=2400).contains(&year) {
        return None;
    }
    let month = digits19(text, 4, 2)? as u32;
    let day = digits19(text, 6, 2)? as u32;
    let hour = digits19(text, 8, 2)?;
    let mut pos = 10;
    let mut minute = 0;
    let mut second = 0;
    // The fraction, when present, is a fraction of the
    // least significant component present (hour, minute
    // or second) -- 12.5 is 12:30, not 12:00:00.5.
    let mut fraction_unit_secs: i64 = 3_600;
    if let Some(value) = digits19(text, pos, 2) {
        minute = value;
        pos += 2;
        fraction_unit_secs = 60;
        if let Some(value) = digits19(text, pos, 2) {
            second = value;
            pos += 2;
            fraction_unit_secs = 1;
        }
    }
    let mut nanos: u32 = 0;
    let mut extra_secs: i64 = 0;
    if text.get(pos..pos + 1) == Some(".") || text.get(pos..pos + 1) == Some(",") {
        let frac_start = pos + 1;
        let mut end = frac_start;
        while text
            .get(end..end + 1)
            .map_or(false, |c| c.bytes().all(|b| b.is_ascii_digit()))
        {
            end += 1;
            if end - frac_start > 9 {
                return None;
            }
        }
        if end == frac_start {
            return None;
        }
        let frac = text.get(frac_start..end)?;
        let scaled: u128 =
            frac.parse::<u128>().ok()? * (fraction_unit_secs as u128) * 1_000_000_000
                / 10u128.pow(frac.len() as u32);
        extra_secs = i64::try_from(scaled / 1_000_000_000).ok()?;
        nanos = u32::try_from(scaled % 1_000_000_000).ok()?;
        pos = end;
    }
    let offset = zone_offset19(text.get(pos..)?)?;
    let unix =
        civil_to_unix19(year, month, day, hour, minute, second, offset)?.checked_add(extra_secs)?;
    Some((unix, nanos))
}

/// Format a Unix instant as ASN.1 UTCTime in UTC
/// (`YYMMDDHHMMSSZ`); only 1950..=2049 is representable.
pub fn format_asn1_utc_time19(unix: i64) -> Option<String> {
    if !bounded_unix19(unix) {
        return None;
    }
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let date = date_from_days19(days)?;
    if !(1950..=2049).contains(&date.year) {
        return None;
    }
    Some(format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        date.year % 100,
        date.month,
        date.day,
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    ))
}

/// Format a Unix instant as ASN.1 GeneralizedTime in UTC.
pub fn format_asn1_generalized_time19(unix: i64, nanos: u32) -> Option<String> {
    if !bounded_unix19(unix) || nanos >= 1_000_000_000 {
        return None;
    }
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let date = date_from_days19(days)?;
    if !(1600..=2400).contains(&date.year) {
        return None;
    }
    let base = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        date.year,
        date.month,
        date.day,
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    );
    if nanos == 0 {
        Some(format!("{base}Z"))
    } else {
        let frac = format!("{nanos:09}");
        Some(format!("{base}.{}Z", frac.trim_end_matches('0')))
    }
}

/// A protobuf `google.protobuf.Timestamp`: seconds since
/// the Unix epoch plus non-negative nanos, valid for
/// 0001-01-01 to 9999-12-31.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtoTimestamp19 {
    pub seconds: i64,
    pub nanos: i32,
}

/// Earliest / latest protobuf Timestamp seconds.
pub const PROTO_TIMESTAMP_MIN19: i64 = -62_135_596_800;
/// Latest protobuf Timestamp seconds.
pub const PROTO_TIMESTAMP_MAX19: i64 = 253_402_300_799;

impl ProtoTimestamp19 {
    pub fn new19(seconds: i64, nanos: i32) -> Option<Self> {
        if !(PROTO_TIMESTAMP_MIN19..=PROTO_TIMESTAMP_MAX19).contains(&seconds)
            || !(0..1_000_000_000).contains(&nanos)
        {
            return None;
        }
        Some(Self { seconds, nanos })
    }

    /// Add a duration, staying inside the valid range.
    pub fn add_duration19(self, duration: ProtoDuration19) -> Option<Self> {
        let checked = Self::new19(self.seconds, self.nanos)?;
        let duration = ProtoDuration19::new19(duration.seconds, duration.nanos)?;
        let mut seconds = checked.seconds.checked_add(duration.seconds)?;
        let mut nanos = i64::from(checked.nanos) + i64::from(duration.nanos);
        if nanos >= 1_000_000_000 {
            nanos -= 1_000_000_000;
            seconds = seconds.checked_add(1)?;
        } else if nanos < 0 {
            nanos += 1_000_000_000;
            seconds = seconds.checked_sub(1)?;
        }
        Self::new19(seconds, nanos as i32)
    }

    /// Difference `self - other` as a duration.
    pub fn since19(self, other: ProtoTimestamp19) -> Option<ProtoDuration19> {
        let a = Self::new19(self.seconds, self.nanos)?;
        let b = Self::new19(other.seconds, other.nanos)?;
        let mut seconds = a.seconds.checked_sub(b.seconds)?;
        let mut nanos = i64::from(a.nanos) - i64::from(b.nanos);
        if seconds > 0 && nanos < 0 {
            seconds -= 1;
            nanos += 1_000_000_000;
        } else if seconds < 0 && nanos > 0 {
            seconds += 1;
            nanos -= 1_000_000_000;
        }
        ProtoDuration19::new19(seconds, nanos as i32)
    }

    /// Whole milliseconds since the epoch (floor for the
    /// sub-millisecond part, which is always non-negative).
    pub fn to_unix_millis19(self) -> Option<i64> {
        let checked = Self::new19(self.seconds, self.nanos)?;
        checked
            .seconds
            .checked_mul(1_000)?
            .checked_add(i64::from(checked.nanos) / 1_000_000)
    }
}

/// A protobuf `google.protobuf.Duration`: signed seconds
/// and nanos of matching sign (or zero), at most
/// 315,576,000,000 seconds (10,000 years).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtoDuration19 {
    pub seconds: i64,
    pub nanos: i32,
}

/// Largest protobuf Duration magnitude in seconds.
pub const PROTO_DURATION_MAX19: i64 = 315_576_000_000;

impl ProtoDuration19 {
    pub fn new19(seconds: i64, nanos: i32) -> Option<Self> {
        if seconds.unsigned_abs() > PROTO_DURATION_MAX19 as u64
            || !(-1_000_000_000..1_000_000_000).contains(&nanos)
            || (seconds > 0 && nanos < 0)
            || (seconds < 0 && nanos > 0)
        {
            return None;
        }
        Some(Self { seconds, nanos })
    }

    /// Normalise an arbitrary `(seconds, nanos)` pair into a
    /// valid duration, carrying whole seconds out of nanos.
    pub fn normalised19(seconds: i64, nanos: i64) -> Option<Self> {
        if seconds.unsigned_abs() > (PROTO_DURATION_MAX19 as u64) * 2
            || nanos.unsigned_abs() > 1_000_000_000_000
        {
            return None;
        }
        let carry = nanos.div_euclid(1_000_000_000);
        let mut secs = seconds.checked_add(carry)?;
        let mut rest = nanos.rem_euclid(1_000_000_000);
        if secs < 0 && rest > 0 {
            secs = secs.checked_add(1)?;
            rest -= 1_000_000_000;
        }
        Self::new19(secs, rest as i32)
    }

    pub fn negated19(self) -> Option<Self> {
        let checked = Self::new19(self.seconds, self.nanos)?;
        Self::new19(checked.seconds.checked_neg()?, checked.nanos.checked_neg()?)
    }

    pub fn total_nanos19(self) -> Option<i128> {
        let checked = Self::new19(self.seconds, self.nanos)?;
        Some(i128::from(checked.seconds) * 1_000_000_000 + i128::from(checked.nanos))
    }
}

/// Encode a Unix instant as CBOR tag 1 (epoch-based date/
/// time, RFC 8949) with an integer or float64 payload:
/// whole seconds use the shortest integer form, otherwise
/// a float64 of seconds. Returns the encoded bytes.
pub fn encode_cbor_epoch19(unix_secs: i64, nanos: u32) -> Option<Vec<u8>> {
    if !bounded_unix19(unix_secs) || nanos >= 1_000_000_000 {
        return None;
    }
    let mut out = vec![0xc1];
    if nanos == 0 {
        if unix_secs >= 0 {
            encode_cbor_uint19(&mut out, 0, unix_secs as u64);
        } else {
            encode_cbor_uint19(&mut out, 1, (-1i128 - i128::from(unix_secs)) as u64);
        }
    } else {
        out.push(0xfb);
        let value = unix_secs as f64 + f64::from(nanos) / 1e9;
        out.extend_from_slice(&value.to_be_bytes());
        // At large magnitudes an f64 cannot represent
        // nanosecond precision; refuse instead of
        // silently encoding a different instant.
        if decode_cbor_epoch19(&out) != Some((unix_secs, nanos)) {
            return None;
        }
    }
    Some(out)
}

fn encode_cbor_uint19(out: &mut Vec<u8>, major: u8, value: u64) {
    let base = major << 5;
    if value < 24 {
        out.push(base | value as u8);
    } else if value <= u64::from(u8::MAX) {
        out.push(base | 24);
        out.push(value as u8);
    } else if value <= u64::from(u16::MAX) {
        out.push(base | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u64::from(u32::MAX) {
        out.push(base | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Decode a CBOR tag 1 epoch value (integer or float64
/// payload; float32/16 are refused). All lengths are
/// validated before any slice is taken, so hostile bytes
/// cannot panic or over-allocate. Returns `(unix_secs,
/// nanos)`; trailing bytes are an error.
pub fn decode_cbor_epoch19(bytes: &[u8]) -> Option<(i64, u32)> {
    if bytes.is_empty() || bytes.len() > MAX_WIRE_BYTES19 || bytes[0] != 0xc1 {
        return None;
    }
    let head = *bytes.get(1)?;
    let major = head >> 5;
    let info = head & 0x1f;
    if major == 7 {
        if info != 27 || bytes.len() != 10 {
            return None;
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes.get(2..10)?);
        let value = f64::from_be_bytes(raw);
        if !finite_in19(
            value,
            -(MAX_UNIX_MAGNITUDE19 as f64),
            MAX_UNIX_MAGNITUDE19 as f64,
        ) {
            return None;
        }
        if value.fract() == 0.0 {
            // Integral epochs use the integer form (this
            // also refuses -0.0).
            return None;
        }
        let secs = value.floor();
        let nanos = ((value - secs) * 1e9).round();
        if !(1.0..1e9).contains(&nanos) {
            // Includes the rounding-carry case: a float
            // that quantises to an integral second is not
            // the instant it encodes (proof 23).
            return None;
        }
        // Exact round-trip, mirroring the encoder: a float
        // that is not exactly secs + nanos/1e9 refuses
        // instead of silently rounding to a different
        // instant.
        if secs + nanos / 1e9 != value {
            return None;
        }
        return Some((secs as i64, nanos as u32));
    }
    if major > 1 {
        return None;
    }
    let (value, used) = match info {
        0..=23 => (u64::from(info), 2),
        24 => (u64::from(*bytes.get(2)?), 3),
        25 => {
            let raw: [u8; 2] = bytes.get(2..4)?.try_into().ok()?;
            (u64::from(u16::from_be_bytes(raw)), 4)
        }
        26 => {
            let raw: [u8; 4] = bytes.get(2..6)?.try_into().ok()?;
            (u64::from(u32::from_be_bytes(raw)), 6)
        }
        27 => {
            let raw: [u8; 8] = bytes.get(2..10)?.try_into().ok()?;
            (u64::from_be_bytes(raw), 10)
        }
        _ => return None,
    };
    if bytes.len() != used || value > MAX_UNIX_MAGNITUDE19 as u64 {
        return None;
    }
    // Shortest-form only: a wider encoding of a value a
    // narrower form holds is not canonical CBOR.
    let shortest = match value {
        0..=23 => 2,
        24..=0xff => 3,
        0x100..=0xffff => 4,
        0x1_0000..=0xffff_ffff => 6,
        _ => 10,
    };
    if used != shortest {
        return None;
    }
    let secs = if major == 0 {
        value as i64
    } else {
        -1 - value as i64
    };
    Some((secs, 0))
}

/// Encode a Unix instant as a MessagePack timestamp
/// extension (type -1), choosing the 4-, 8- or 12-byte form
/// as the spec prescribes.
pub fn encode_msgpack_timestamp19(unix_secs: i64, nanos: u32) -> Option<Vec<u8>> {
    if !bounded_unix19(unix_secs) || nanos >= 1_000_000_000 {
        return None;
    }
    if nanos == 0 && (0..=i64::from(u32::MAX)).contains(&unix_secs) {
        let mut out = vec![0xd6, 0xff];
        out.extend_from_slice(&(unix_secs as u32).to_be_bytes());
        Some(out)
    } else if (0..(1i64 << 34)).contains(&unix_secs) {
        let packed = (u64::from(nanos) << 34) | unix_secs as u64;
        let mut out = vec![0xd7, 0xff];
        out.extend_from_slice(&packed.to_be_bytes());
        Some(out)
    } else {
        let mut out = vec![0xc7, 12, 0xff];
        out.extend_from_slice(&nanos.to_be_bytes());
        out.extend_from_slice(&unix_secs.to_be_bytes());
        Some(out)
    }
}

/// Decode a MessagePack timestamp extension. Lengths and
/// the extension type are validated before slicing;
/// trailing bytes are an error.
pub fn decode_msgpack_timestamp19(bytes: &[u8]) -> Option<(i64, u32)> {
    if bytes.is_empty() || bytes.len() > MAX_WIRE_BYTES19 {
        return None;
    }
    match bytes[0] {
        0xd6 => {
            if bytes.len() != 6 || bytes[1] != 0xff {
                return None;
            }
            let raw: [u8; 4] = bytes.get(2..6)?.try_into().ok()?;
            Some((i64::from(u32::from_be_bytes(raw)), 0))
        }
        0xd7 => {
            if bytes.len() != 10 || bytes[1] != 0xff {
                return None;
            }
            let raw: [u8; 8] = bytes.get(2..10)?.try_into().ok()?;
            let packed = u64::from_be_bytes(raw);
            let nanos = (packed >> 34) as u32;
            let secs = (packed & ((1u64 << 34) - 1)) as i64;
            if nanos >= 1_000_000_000 {
                return None;
            }
            Some((secs, nanos))
        }
        0xc7 => {
            if bytes.len() != 15 || bytes[1] != 12 || bytes[2] != 0xff {
                return None;
            }
            let nanos_raw: [u8; 4] = bytes.get(3..7)?.try_into().ok()?;
            let secs_raw: [u8; 8] = bytes.get(7..15)?.try_into().ok()?;
            let nanos = u32::from_be_bytes(nanos_raw);
            let secs = i64::from_be_bytes(secs_raw);
            if nanos >= 1_000_000_000 || !bounded_unix19(secs) {
                return None;
            }
            Some((secs, nanos))
        }
        _ => None,
    }
}

/// RFC 1982 serial-number comparison for `bits`-wide
/// serials (8, 16 or 32): `a` is less than `b` when it lies
/// in the half of the space behind `b`. Exactly half the
/// space apart is undefined and returns `None`.
pub fn serial_compare19(a: u32, b: u32, bits: u32) -> Option<Ordering> {
    if ![8, 16, 32].contains(&bits) {
        return None;
    }
    let modulus = 1u64 << bits;
    if u64::from(a) >= modulus || u64::from(b) >= modulus {
        return None;
    }
    if a == b {
        return Some(Ordering::Equal);
    }
    let forward = (u64::from(b) + modulus - u64::from(a)) % modulus;
    if forward == modulus / 2 {
        return None;
    }
    if forward < modulus / 2 {
        Some(Ordering::Less)
    } else {
        Some(Ordering::Greater)
    }
}

/// Whether serial `a` is newer than `b` (RFC 1982);
/// `None` when undefined.
pub fn serial_is_newer19(a: u32, b: u32, bits: u32) -> Option<bool> {
    serial_compare19(a, b, bits).map(|ord| ord == Ordering::Greater)
}

/// Add to a serial number, wrapping in its space. The
/// increment must be less than half the space (RFC 1982).
pub fn serial_add19(serial: u32, increment: u32, bits: u32) -> Option<u32> {
    if ![8, 16, 32].contains(&bits) {
        return None;
    }
    let modulus = 1u64 << bits;
    if u64::from(serial) >= modulus || u64::from(increment) >= modulus / 2 {
        return None;
    }
    Some(((u64::from(serial) + u64::from(increment)) % modulus) as u32)
}

/// A DNS SOA timer problem worth flagging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoaTimerIssue19 {
    RefreshNotPositive,
    RetryNotPositive,
    RetryNotLessThanRefresh,
    ExpireTooShort,
    MinimumTooLarge,
}

/// Sanity-check DNS SOA timers (seconds): refresh and retry
/// positive with retry below refresh, expire at least a
/// week and above refresh+retry, negative-caching minimum
/// at most a day. Returns every issue found.
pub fn soa_timer_issues19(
    refresh: i64,
    retry: i64,
    expire: i64,
    minimum: i64,
) -> Vec<SoaTimerIssue19> {
    let mut issues = Vec::new();
    if refresh <= 0 {
        issues.push(SoaTimerIssue19::RefreshNotPositive);
    }
    if retry <= 0 {
        issues.push(SoaTimerIssue19::RetryNotPositive);
    } else if refresh > 0 && retry >= refresh {
        issues.push(SoaTimerIssue19::RetryNotLessThanRefresh);
    }
    let needed = refresh.unsigned_abs().saturating_add(retry.unsigned_abs());
    if expire < 7 * 86_400 || (expire >= 0 && (expire as u64) <= needed) {
        issues.push(SoaTimerIssue19::ExpireTooShort);
    }
    if minimum < 0 || minimum > 86_400 {
        issues.push(SoaTimerIssue19::MinimumTooLarge);
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    // ----- opening_hours -----

    #[test]
    fn opening_hours_weekday_rules() {
        let hours = parse_opening_hours19("Mo-Fr 09:00-17:00; Sa 10:00-14:00; Su off").unwrap();
        // 2024-06-03 is a Monday, 2024-06-08 Saturday, 09 Sunday.
        assert_eq!(hours.is_open19(date(2024, 6, 3), 9 * 60), Some(true));
        assert_eq!(hours.is_open19(date(2024, 6, 3), 17 * 60), Some(false));
        assert_eq!(hours.is_open19(date(2024, 6, 8), 9 * 60), Some(false));
        assert_eq!(hours.is_open19(date(2024, 6, 8), 10 * 60), Some(true));
        assert_eq!(hours.is_open19(date(2024, 6, 9), 11 * 60), Some(false));
        assert_eq!(
            hours.intervals_on19(date(2024, 6, 3)),
            Some(vec![(540, 1020)])
        );
        assert_eq!(
            hours.open_minutes_week19(date(2024, 6, 3)),
            Some(5 * 480 + 240)
        );
    }

    #[test]
    fn opening_hours_overnight_and_off_override() {
        let hours = parse_opening_hours19("Fr 22:00-02:00").unwrap();
        // Friday 2024-06-07 late, spilling into Saturday.
        assert_eq!(hours.is_open19(date(2024, 6, 7), 23 * 60), Some(true));
        assert_eq!(hours.is_open19(date(2024, 6, 8), 60), Some(true));
        assert_eq!(hours.is_open19(date(2024, 6, 8), 2 * 60), Some(false));
        assert_eq!(hours.intervals_on19(date(2024, 6, 8)), Some(vec![(0, 120)]));
        let closed = parse_opening_hours19("Mo-Su 08:00-20:00; Su off").unwrap();
        assert_eq!(closed.is_open19(date(2024, 6, 9), 12 * 60), Some(false));
        assert_eq!(closed.is_open19(date(2024, 6, 10), 12 * 60), Some(true));
    }

    #[test]
    fn opening_hours_24_7_months_and_lists() {
        let always = parse_opening_hours19("24/7").unwrap();
        assert_eq!(always.is_open19(date(2024, 2, 29), 0), Some(true));
        assert_eq!(always.next_change19(date(2024, 2, 29), 0, 30), None);
        let seasonal = parse_opening_hours19("Jun-Aug Mo,We,Fr 10:00-12:00,13:00-15:00").unwrap();
        assert_eq!(seasonal.is_open19(date(2024, 6, 3), 11 * 60), Some(true));
        assert_eq!(
            seasonal.is_open19(date(2024, 6, 3), 12 * 60 + 30),
            Some(false)
        );
        assert_eq!(seasonal.is_open19(date(2024, 9, 2), 11 * 60), Some(false));
        let wrapping = parse_opening_hours19("Nov-Feb Fr-Mo 09:00-10:00").unwrap();
        assert_eq!(
            wrapping.is_open19(date(2024, 1, 6), 9 * 60 + 30),
            Some(true)
        ); // Sat
        assert_eq!(
            wrapping.is_open19(date(2024, 6, 8), 9 * 60 + 30),
            Some(false)
        );
    }

    #[test]
    fn opening_hours_next_change() {
        let hours = parse_opening_hours19("Mo-Fr 09:00-17:00").unwrap();
        assert_eq!(
            hours.next_change19(date(2024, 6, 3), 8 * 60, 7),
            Some((0, 540, true))
        );
        assert_eq!(
            hours.next_change19(date(2024, 6, 7), 17 * 60, 7),
            Some((3, 540, true))
        );
        assert_eq!(hours.next_change19(date(2024, 6, 3), 8 * 60, 0), None);
        assert_eq!(hours.next_change19(date(2024, 6, 3), 1440, 7), None);
    }

    #[test]
    fn opening_hours_rejects_hostile() {
        for bad in [
            "",
            "Mo 25:00-26:00",
            "Mo 09:00-09:00",
            "PH off",
            "Mo sunrise-sunset",
            "Xx 09:00-10:00",
            "Mo",
            "Mo 09:00-17:00;; Tu 09:00-10:00",
            "Mo 09:60-10:00",
        ] {
            assert!(parse_opening_hours19(bad).is_err(), "{bad}");
        }
        assert!(parse_opening_hours19(&"Mo 09:00-10:00;".repeat(1000)).is_err());
        let hours = parse_opening_hours19("Mo 09:00-17:00").unwrap();
        let forged = CivilDate {
            year: 2024,
            month: 13,
            day: 40,
        };
        assert_eq!(hours.is_open19(forged, 600), None);
        assert_eq!(hours.describe19(), "Mo 09:00-17:00".to_string());
    }

    // ----- GTFS -----

    const CALENDAR: &str =
        "service_id,monday,tuesday,wednesday,thursday,friday,saturday,sunday,start_date,end_date\n\
        WK,1,1,1,1,1,0,0,20240101,20241231\n\
        WE,0,0,0,0,0,1,1,20240101,20241231\n";
    const CAL_DATES: &str = "service_id,date,exception_type\n\
        WK,20240603,2\n\
        WE,20240603,1\n";
    const STOP_TIMES: &str = "trip_id,arrival_time,departure_time,stop_id,stop_sequence\n\
        T1,08:00:00,08:00:30,S1,1\n\
        T1,08:20:00,08:20:00,S2,2\n\
        T2,25:10:00,25:10:30,S1,1\n\
        T2,25:40:00,25:40:00,S2,2\n\
        T3,09:00:00,09:00:00,S1,1\n";

    #[test]
    fn gtfs_calendar_and_exceptions() {
        let calendars = parse_gtfs_calendar19(CALENDAR).unwrap();
        let exceptions = parse_gtfs_calendar_dates19(CAL_DATES).unwrap();
        // Monday 2024-06-03: WK removed, WE added by exception.
        assert_eq!(
            gtfs_service_active19(&calendars, &exceptions, "WK", date(2024, 6, 3)),
            Some(false)
        );
        assert_eq!(
            gtfs_service_active19(&calendars, &exceptions, "WE", date(2024, 6, 3)),
            Some(true)
        );
        assert_eq!(
            gtfs_service_active19(&calendars, &exceptions, "WK", date(2024, 6, 4)),
            Some(true)
        );
        assert_eq!(
            gtfs_service_active19(&calendars, &exceptions, "NOPE", date(2024, 6, 4)),
            None
        );
        assert_eq!(
            gtfs_active_services19(&calendars, &exceptions, date(2024, 6, 8)),
            Some(vec!["WE".to_string()])
        );
        // June 2024 weekdays minus the 3rd.
        assert_eq!(
            gtfs_service_days_between19(
                &calendars,
                &exceptions,
                "WK",
                date(2024, 6, 1),
                date(2024, 6, 30)
            ),
            Some(19)
        );
    }

    #[test]
    fn gtfs_stop_times_and_departures() {
        let stop_times = parse_gtfs_stop_times19(STOP_TIMES).unwrap();
        assert_eq!(stop_times.len(), 5);
        assert_eq!(parse_gtfs_time19("25:10:30"), Some(25 * 3600 + 630));
        assert_eq!(format_gtfs_time19(25 * 3600 + 630).unwrap(), "25:10:30");
        assert_eq!(parse_gtfs_time19("8:00:00"), Some(28_800));
        assert_eq!(parse_gtfs_time19("73:00:00"), None);
        assert_eq!(parse_gtfs_time19("08:60:00"), None);
        let departures = gtfs_departures19(&stop_times, &["T1", "T2"], "S1").unwrap();
        assert_eq!(departures.len(), 2);
        assert_eq!(
            gtfs_next_departure19(&stop_times, &["T1", "T2", "T3"], "S1", 8 * 3600 + 60),
            Some((9 * 3600, "T3".to_string(), 3540))
        );
        assert_eq!(
            gtfs_trip_summary19(&stop_times, "T2"),
            Some((25 * 3600 + 630, 25 * 3600 + 2400, 1770, 2))
        );
        assert_eq!(gtfs_trip_summary19(&stop_times, "TX"), None);
    }

    #[test]
    fn gtfs_frequencies_and_headways() {
        let text = "trip_id,start_time,end_time,headway_secs,exact_times\n\
            T9,06:00:00,07:00:00,900,1\n";
        let frequencies = parse_gtfs_frequencies19(text).unwrap();
        assert_eq!(
            gtfs_frequency_departures19(&frequencies[0]),
            Some(vec![21600, 22500, 23400, 24300])
        );
        let (mean, median, min, max) = gtfs_headway_stats19(&[0, 600, 1500, 2100]).unwrap();
        assert_eq!((mean, median, min, max), (700.0, 600.0, 600, 900));
        assert_eq!(gtfs_headway_stats19(&[100]), None);
        assert_eq!(gtfs_headway_stats19(&[0, i64::MIN]), None);
    }

    #[test]
    fn gtfs_rejects_hostile() {
        assert!(parse_gtfs_calendar19("service_id,monday\nWK,2\n").is_err());
        assert!(parse_gtfs_calendar19(&"x".repeat(MAX_GTFS_CHARS19 + 1)).is_err());
        assert!(parse_gtfs_stop_times19(
            "trip_id,arrival_time,departure_time,stop_id,stop_sequence\nT,09:00:00,08:00:00,S,1\n"
        )
        .is_err());
        assert!(
            parse_gtfs_calendar_dates19("service_id,date,exception_type\nWK,20240230,1\n").is_err()
        );
        assert_eq!(parse_gtfs_date19("20240229"), Some(date(2024, 2, 29)));
        assert_eq!(parse_gtfs_date19("20230229"), None);
        assert_eq!(format_gtfs_date19(date(2024, 2, 29)).unwrap(), "20240229");
        // Quoted fields with commas and escaped quotes.
        let quoted = "trip_id,arrival_time,departure_time,stop_id,stop_sequence\n\
            \"T,1\",08:00:00,08:00:00,\"S\"\"1\",1\n";
        let rows = parse_gtfs_stop_times19(quoted).unwrap();
        assert_eq!(rows[0].trip_id, "T,1");
        assert_eq!(rows[0].stop_id, "S\"1");
    }

    // ----- GNSS -----

    #[test]
    fn gnss_gps_week_tow() {
        assert_eq!(GnssScale19::Gps.epoch_unix19(), 315_964_800);
        assert_eq!(gnss_week_tow19(GnssScale19::Gps, 315_964_800), Some((0, 0)));
        // 2024-01-01 00:00 UTC: GPS-UTC = 18.
        assert_eq!(
            gnss_week_tow19(GnssScale19::Gps, 1_704_067_200),
            Some((2295, 86_418))
        );
        assert_eq!(gnss_minus_utc19(GnssScale19::Gps, 1_704_067_200), Some(18));
        assert_eq!(
            gnss_unix_from_week_tow19(GnssScale19::Gps, 2295, 86_418),
            Some(1_704_067_200)
        );
        assert_eq!(gnss_week_tow19(GnssScale19::Gps, 0), None);
        assert_eq!(gnss_scale_seconds19(GnssScale19::Gps, i64::MIN), None);
    }

    #[test]
    fn gnss_other_scales() {
        assert_eq!(
            gnss_minus_utc19(GnssScale19::Galileo, 1_704_067_200),
            Some(18)
        );
        assert_eq!(
            gnss_minus_utc19(GnssScale19::BeiDou, 1_704_067_200),
            Some(4)
        );
        assert_eq!(
            gnss_week_tow19(GnssScale19::BeiDou, 1_704_067_200),
            Some((939, 86_404))
        );
        // GPS and GST readings agree; BDT lags GPS by 14 s.
        let gps = gnss_scale_seconds19(GnssScale19::Gps, 1_704_067_200).unwrap();
        assert_eq!(
            gnss_convert19(GnssScale19::Gps, gps, GnssScale19::Galileo),
            gnss_scale_seconds19(GnssScale19::Galileo, 1_704_067_200)
        );
        let bdt = gnss_convert19(GnssScale19::Gps, gps, GnssScale19::BeiDou).unwrap();
        assert_eq!(gps - bdt, 820_108_814);
        for scale in [
            GnssScale19::Gps,
            GnssScale19::Galileo,
            GnssScale19::BeiDou,
            GnssScale19::Qzss,
            GnssScale19::Navic,
        ] {
            let secs = gnss_scale_seconds19(scale, 1_717_416_000).unwrap();
            assert_eq!(gnss_unix_from_scale19(scale, secs), Some(1_717_416_000));
        }
    }

    #[test]
    fn gnss_week_rollover_resolution() {
        // GPS week 2295 truncates to 2295 - 2*1024 = 247.
        assert_eq!(
            gnss_truncated_week19(GnssScale19::Gps, 1_704_067_200),
            Some(247)
        );
        assert_eq!(
            gnss_resolve_week19(GnssScale19::Gps, 247, 1_704_067_200),
            Some(2295)
        );
        // A reference near the 1999 rollover resolves to 1024.
        let reference_1999 = gnss_unix_from_week_tow19(GnssScale19::Gps, 1020, 0).unwrap();
        assert_eq!(
            gnss_resolve_week19(GnssScale19::Gps, 0, reference_1999),
            Some(1024)
        );
        assert_eq!(
            gnss_resolve_week19(GnssScale19::Gps, 1024, 1_704_067_200),
            None
        );
        assert_eq!(
            gnss_resolve_week19(GnssScale19::Gps, -1, 1_704_067_200),
            None
        );
    }

    #[test]
    fn glonass_cycle_dating() {
        // 2024-06-03 12:00 UTC is 15:00 GLONASS; cycle 8
        // opened 2024-01-01, day 155 of the leap year.
        let (n4, na, secs, local) = glonass_from_unix19(1_717_416_000).unwrap();
        assert_eq!((n4, na, secs), (8, 155, 15 * 3600));
        assert_eq!(local, date(2024, 6, 3));
        assert_eq!(glonass_to_unix19(8, 155, 15 * 3600), Some(1_717_416_000));
        assert_eq!(glonass_to_unix19(1, 1, 0), Some(820_454_400 - 3 * 3600));
        assert_eq!(glonass_to_unix19(0, 1, 0), None);
        assert_eq!(glonass_to_unix19(8, 1462, 0), None);
        assert_eq!(glonass_from_unix19(0), None);
        assert_eq!(glonass_from_unix19(i64::MAX), None);
    }

    // ----- tzdata source -----

    const TZ_EU: &str = "\
# synthetic Europe-like zone
Rule\tEU\t2020\tmax\t-\tMar\tlastSun\t1:00u\t1:00\tS
Rule\tEU\t2020\tmax\t-\tOct\tlastSun\t1:00u\t0\t-
Zone\tTest/City\t1:00\tEU\tCE%sT
Link\tTest/City\tTest/Alias
";

    const TZ_US: &str = "\
Rule\tUS\t2007\tmax\t-\tMar\tSun>=8\t2:00\t1:00\tD
Rule\tUS\t2007\tmax\t-\tNov\tSun>=1\t2:00\t0\tS
Zone\tTest/East\t-5:00\tUS\tE%sT
";

    #[test]
    fn tz_source_eu_transitions() {
        let source = parse_tz_source19(TZ_EU).unwrap();
        let transitions = tz_transitions19(&source, "Test/City", 2024, 2024).unwrap();
        assert_eq!(transitions.len(), 3);
        assert_eq!(transitions[0].abbrev, "CET");
        assert_eq!(transitions[0].offset_secs, 3600);
        // DST starts 2024-03-31 01:00 UTC, ends 2024-10-27.
        assert_eq!(transitions[1].unix, 1_711_846_800);
        assert_eq!(transitions[1].abbrev, "CEST");
        assert_eq!(transitions[1].offset_secs, 7200);
        assert!(transitions[1].is_dst);
        assert_eq!(transitions[2].unix, 1_729_990_800);
        assert_eq!(transitions[2].abbrev, "CET");
        // Alias resolves through the link.
        let summer = tz_offset_at19(&source, "Test/Alias", 1_717_416_000).unwrap();
        assert_eq!(summer.offset_secs, 7200);
        let winter = tz_offset_at19(&source, "Test/City", 1_704_067_200).unwrap();
        assert_eq!(winter.offset_secs, 3600);
    }

    #[test]
    fn tz_source_us_wall_clock_rules() {
        let source = parse_tz_source19(TZ_US).unwrap();
        let transitions = tz_transitions19(&source, "Test/East", 2024, 2024).unwrap();
        assert_eq!(transitions.len(), 3);
        // Spring forward 2024-03-10 02:00 EST = 07:00 UTC.
        assert_eq!(transitions[1].unix, 1_710_054_000);
        assert_eq!(transitions[1].abbrev, "EDT");
        assert_eq!(transitions[1].offset_secs, -4 * 3600);
        // Fall back 2024-11-03 02:00 EDT = 06:00 UTC.
        assert_eq!(transitions[2].unix, 1_730_613_600);
        assert_eq!(transitions[2].abbrev, "EST");
    }

    #[test]
    fn tz_source_segments_and_fixed() {
        let text = "\
Zone\tTest/Old\t0:01:15\t-\tLMT\t1900
\t0:00\t-\tGMT
Zone\tTest/Fixed\t5:30\t-\t%z
Zone\tTest/Half\t1:00\t0:30\tXST/XDT
";
        let source = parse_tz_source19(text).unwrap();
        let old = tz_transitions19(&source, "Test/Old", 1899, 1901).unwrap();
        assert_eq!(old[0].offset_secs, 75);
        assert_eq!(old[0].abbrev, "LMT");
        assert_eq!(old[1].offset_secs, 0);
        assert_eq!(old[1].abbrev, "GMT");
        let fixed = tz_offset_at19(&source, "Test/Fixed", 1_717_416_000).unwrap();
        assert_eq!(fixed.offset_secs, 19_800);
        assert_eq!(fixed.abbrev, "+0530");
        let half = tz_offset_at19(&source, "Test/Half", 1_717_416_000).unwrap();
        assert_eq!(half.offset_secs, 5400);
        assert_eq!(half.abbrev, "XDT");
        assert_eq!(
            parse_tz_offset19("-4:56:02"),
            Some(-(4 * 3600 + 56 * 60 + 2))
        );
        assert_eq!(
            format_tz_offset19(-(4 * 3600 + 56 * 60 + 2)).unwrap(),
            "-04:56:02"
        );
        assert_eq!(format_tz_offset19(19_800).unwrap(), "+05:30");
    }

    #[test]
    fn tz_source_rejects_hostile() {
        assert!(parse_tz_source19("Zone\tA\t1:00\t-\tX\nZone\tA\t2:00\t-\tY\n").is_err());
        assert!(parse_tz_source19("Leap\t2020\tJan\t1\t23:59:60\t+\tS\n").is_err());
        assert!(parse_tz_source19("\t1:00\t-\tX\n").is_err());
        assert!(
            parse_tz_source19("Rule\tR\t2020\t2019\t-\tMar\tlastSun\t1:00\t1:00\tS\n").is_err()
        );
        assert!(parse_tz_source19(&"Zone A 1:00 - X\n".repeat(100_000)).is_err());
        let source = parse_tz_source19(TZ_EU).unwrap();
        assert_eq!(tz_transitions19(&source, "No/Such", 2024, 2024), None);
        assert_eq!(tz_transitions19(&source, "Test/City", 1700, 2024), None);
        assert_eq!(tz_transitions19(&source, "Test/City", 2024, 2023), None);
        assert_eq!(tz_offset_at19(&source, "Test/City", i64::MIN), None);
        // Forged source with an absurd offset is refused.
        let mut forged = source.clone();
        forged.zones[0].lines[0].std_offset_secs = i64::MAX;
        assert_eq!(tz_transitions19(&forged, "Test/City", 2024, 2024), None);
    }

    // ----- dendro / radiocarbon -----

    #[test]
    fn dendro_statistics() {
        let series = [2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0];
        let ms = mean_sensitivity19(&series).unwrap();
        assert!((ms - 2.0 / 3.0).abs() < 1e-9);
        let flat = [1.0, 1.0, 1.0, 1.0];
        assert_eq!(mean_sensitivity19(&flat), Some(0.0));
        assert_eq!(gleichlaeufigkeit19(&series, &series), Some(100.0));
        let inverse = [1.0, 2.0, 1.0, 2.0, 1.0, 2.0, 1.0, 2.0];
        assert_eq!(gleichlaeufigkeit19(&series, &inverse), Some(0.0));
        assert_eq!(mean_sensitivity19(&[1.0, -1.0, 1.0]), None);
        assert_eq!(mean_sensitivity19(&[1.0, f64::NAN, 1.0]), None);
    }

    #[test]
    fn dendro_crossdating() {
        // Deterministic pseudo-random master, floating slice
        // taken at lag 40.
        let mut state = 0x1234_5678u64;
        let mut master = Vec::new();
        for _ in 0..200 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            master.push(0.5 + ((state >> 33) % 1000) as f64 / 500.0);
        }
        let floating: Vec<f64> = master[40..140].to_vec();
        let (lag, r, t, overlap) = crossdate19(&master, &floating, 80, 50).unwrap();
        assert_eq!(lag, 40);
        assert!(r > 0.999);
        assert!(t > 100.0);
        assert_eq!(overlap, 100);
        assert_eq!(crossdate19(&master, &floating, 80, 500), None);
        assert_eq!(crossdate19(&master, &floating, -1, 50), None);
        let index = ring_index19(&master, 5).unwrap();
        assert_eq!(index.len(), 200);
        assert_eq!(ring_index19(&master, 4), None);
    }

    #[test]
    fn radiocarbon_ages() {
        let age = radiocarbon_age_bp19(0.5, RadiocarbonScale19::Libby).unwrap();
        assert!((age - 5568.0).abs() < 1.0);
        let f = f14c_from_age_bp19(5568.0, RadiocarbonScale19::Libby).unwrap();
        assert!((f - 0.5).abs() < 0.001);
        assert_eq!(pmc_from_f14c19(1.05), Some(105.0));
        assert_eq!(bp_to_calendar19(1950), Some((1, true)));
        assert_eq!(bp_to_calendar19(1949), Some((1, false)));
        assert_eq!(bp_to_calendar19(0), Some((1950, false)));
        assert_eq!(calendar_to_bp19(44, true), Some(1993));
        assert_eq!(radiocarbon_age_bp19(0.0, RadiocarbonScale19::Libby), None);
        assert_eq!(decay_remaining19(12.32, 12.32), Some(0.5));
        let tritium_age = decay_age19(12.32, 0.25).unwrap();
        assert!((tritium_age - 24.64).abs() < 1e-9);
    }

    #[test]
    fn radiocarbon_calibration() {
        // Identity curve: cal BP == 14C BP.
        let curve: Vec<CalibrationPoint19> = (0..=20)
            .map(|i| CalibrationPoint19 {
                cal_bp: f64::from(i) * 100.0,
                c14_bp: f64::from(i) * 100.0,
                sigma: 0.0,
            })
            .collect();
        let ranges = calibrate_radiocarbon19(1000.0, 30.0, 1.0, &curve).unwrap();
        assert_eq!(ranges.len(), 1);
        assert!((ranges[0].0 - 970.0).abs() < 6.0);
        assert!((ranges[0].1 - 1030.0).abs() < 6.0);
        // A plateau produces a wide single range.
        let plateau = vec![
            CalibrationPoint19 {
                cal_bp: 0.0,
                c14_bp: 0.0,
                sigma: 0.0,
            },
            CalibrationPoint19 {
                cal_bp: 1000.0,
                c14_bp: 1000.0,
                sigma: 0.0,
            },
            CalibrationPoint19 {
                cal_bp: 1500.0,
                c14_bp: 1000.0,
                sigma: 0.0,
            },
            CalibrationPoint19 {
                cal_bp: 2000.0,
                c14_bp: 1500.0,
                sigma: 0.0,
            },
        ];
        let ranges = calibrate_radiocarbon19(1000.0, 10.0, 1.0, &plateau).unwrap();
        assert_eq!(ranges.len(), 1);
        assert!(ranges[0].1 - ranges[0].0 > 400.0);
        let mut bad = curve.clone();
        bad[3].cal_bp = bad[2].cal_bp;
        assert_eq!(calibrate_radiocarbon19(1000.0, 30.0, 1.0, &bad), None);
    }

    // ----- wire formats -----

    #[test]
    fn asn1_times() {
        assert_eq!(parse_asn1_utc_time19("240603120000Z"), Some(1_717_416_000));
        assert_eq!(parse_asn1_utc_time19("2406031200Z"), Some(1_717_416_000));
        assert_eq!(
            parse_asn1_utc_time19("240603170000+0500"),
            Some(1_717_416_000)
        );
        // Pivot: 49 is 2049, 50 is 1950.
        let y2049 = parse_asn1_utc_time19("490101000000Z").unwrap();
        let y1950 = parse_asn1_utc_time19("500101000000Z").unwrap();
        assert!(y2049 > y1950);
        assert_eq!(
            format_asn1_utc_time19(1_717_416_000).unwrap(),
            "240603120000Z"
        );
        assert_eq!(format_asn1_utc_time19(0).unwrap(), "700101000000Z");
        assert_eq!(
            parse_asn1_generalized_time19("20240603120000.5Z"),
            Some((1_717_416_000, 500_000_000))
        );
        assert_eq!(
            parse_asn1_generalized_time19("2024060312Z"),
            Some((1_717_416_000, 0))
        );
        assert_eq!(
            format_asn1_generalized_time19(1_717_416_000, 250_000_000).unwrap(),
            "20240603120000.25Z"
        );
        assert_eq!(parse_asn1_utc_time19("241303120000Z"), None);
        assert_eq!(parse_asn1_generalized_time19("20240230120000Z"), None);
        assert_eq!(parse_asn1_generalized_time19("09990101000000Z"), None);
    }

    #[test]
    fn proto_timestamp_duration() {
        let ts = ProtoTimestamp19::new19(1_717_416_000, 500_000_000).unwrap();
        let later = ts
            .add_duration19(ProtoDuration19::new19(90, 750_000_000).unwrap())
            .unwrap();
        assert_eq!(later.seconds, 1_717_416_091);
        assert_eq!(later.nanos, 250_000_000);
        assert_eq!(later.since19(ts), ProtoDuration19::new19(90, 750_000_000));
        assert_eq!(ts.to_unix_millis19(), Some(1_717_416_000_500));
        assert_eq!(ProtoTimestamp19::new19(PROTO_TIMESTAMP_MAX19 + 1, 0), None);
        assert_eq!(ProtoTimestamp19::new19(0, -1), None);
        assert_eq!(ProtoDuration19::new19(5, -1), None);
        assert_eq!(
            ProtoDuration19::normalised19(5, -1_500_000_000),
            ProtoDuration19::new19(3, 500_000_000)
        );
        assert_eq!(
            ProtoDuration19::normalised19(-5, 1_500_000_000),
            ProtoDuration19::new19(-3, -500_000_000)
        );
        assert_eq!(
            ProtoDuration19::new19(3, 5).unwrap().negated19(),
            ProtoDuration19::new19(-3, -5)
        );
        assert_eq!(ProtoDuration19::new19(i64::MIN, 0), None);
    }

    #[test]
    fn cbor_epoch_round_trip() {
        assert_eq!(encode_cbor_epoch19(0, 0).unwrap(), vec![0xc1, 0x00]);
        assert_eq!(encode_cbor_epoch19(-1, 0).unwrap(), vec![0xc1, 0x20]);
        assert_eq!(
            encode_cbor_epoch19(1_000_000, 0).unwrap(),
            vec![0xc1, 0x1a, 0x00, 0x0f, 0x42, 0x40]
        );
        for (secs, nanos) in [(0, 0), (-1, 0), (1_717_416_000, 0), (-62_135_596_800, 0)] {
            let encoded = encode_cbor_epoch19(secs, nanos).unwrap();
            assert_eq!(decode_cbor_epoch19(&encoded), Some((secs, nanos)));
        }
        let fractional = encode_cbor_epoch19(1_717_416_000, 500_000_000).unwrap();
        assert_eq!(
            decode_cbor_epoch19(&fractional),
            Some((1_717_416_000, 500_000_000))
        );
        // Hostile bytes: truncated, wrong tag, trailing junk.
        assert_eq!(decode_cbor_epoch19(&[0xc1]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x1a, 0x00]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc0, 0x00]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x00, 0x00]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x5f]), None);
        assert_eq!(decode_cbor_epoch19(&vec![0xc1; 1000]), None);
    }

    #[test]
    fn msgpack_timestamp_round_trip() {
        assert_eq!(
            encode_msgpack_timestamp19(0, 0).unwrap(),
            vec![0xd6, 0xff, 0, 0, 0, 0]
        );
        for (secs, nanos) in [
            (0, 0),
            (1_717_416_000, 0),
            (1_717_416_000, 123_456_789),
            (-1, 500_000_000),
            (-62_135_596_800, 999_999_999),
        ] {
            let encoded = encode_msgpack_timestamp19(secs, nanos).unwrap();
            assert_eq!(decode_msgpack_timestamp19(&encoded), Some((secs, nanos)));
        }
        assert_eq!(decode_msgpack_timestamp19(&[0xd6, 0x00, 0, 0, 0, 0]), None);
        assert_eq!(decode_msgpack_timestamp19(&[0xd7, 0xff, 0, 0]), None);
        assert_eq!(decode_msgpack_timestamp19(&[0xc7, 11, 0xff]), None);
        assert_eq!(decode_msgpack_timestamp19(&[]), None);
    }

    #[test]
    fn serial_arithmetic_and_soa() {
        assert_eq!(serial_compare19(250, 10, 8), Some(Ordering::Less));
        assert_eq!(serial_compare19(10, 250, 8), Some(Ordering::Greater));
        assert_eq!(serial_compare19(7, 7, 8), Some(Ordering::Equal));
        assert_eq!(serial_compare19(0, 128, 8), None);
        assert_eq!(serial_is_newer19(1, 0xFFFF_FFFF, 32), Some(true));
        assert_eq!(serial_add19(250, 10, 8), Some(4));
        assert_eq!(serial_add19(250, 128, 8), None);
        assert_eq!(serial_compare19(0, 1, 7), None);
        assert!(soa_timer_issues19(7200, 3600, 1_209_600, 3600).is_empty());
        let issues = soa_timer_issues19(3600, 7200, 3600, 90_000);
        assert_eq!(issues.len(), 3);
        assert!(soa_timer_issues19(-1, -2, -3, -4).len() >= 3);
    }

    #[test]
    fn hostile_extremes_do_not_panic() {
        let hours = parse_opening_hours19("24/7").unwrap();
        assert_eq!(hours.next_change19(date(9999, 12, 31), 0, 366), None);
        assert_eq!(gnss_unix_from_scale19(GnssScale19::Gps, i64::MIN), None);
        assert_eq!(
            gnss_convert19(GnssScale19::Gps, i64::MAX, GnssScale19::BeiDou),
            None
        );
        assert_eq!(format_asn1_utc_time19(i64::MIN), None);
        assert_eq!(encode_cbor_epoch19(i64::MIN, 0), None);
        assert_eq!(encode_msgpack_timestamp19(i64::MAX, 0), None);
        assert_eq!(bp_to_calendar19(i64::MIN), None);
        let forged = CivilDate {
            year: i64::MIN,
            month: 1,
            day: 1,
        };
        assert_eq!(format_gtfs_date19(forged), None);
    }
}
