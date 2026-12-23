//! ICS (RFC 5545 iCalendar) import/export basics.
//!
//! Supported on import: `VCALENDAR` with `X-WR-CALNAME`, `VEVENT`
//! with UID / SUMMARY / DESCRIPTION / LOCATION / STATUS / ATTENDEE /
//! ORGANIZER / CATEGORIES / URL / TRANSP / SEQUENCE, RECURRENCE-ID
//! override components (linked to their series: the overridden
//! occurrence is EXDATE-excluded on the master so it never shows
//! twice, and the override keeps the shared UID with a distinct
//! internal id),
//! DTSTART / DTEND / DURATION (date, floating, UTC `Z`, and
//! `TZID=` forms), RRULE (FREQ/INTERVAL/COUNT/UNTIL/WKST/BYDAY/
//! BYMONTHDAY/BYMONTH/BYYEARDAY/BYWEEKNO/BYHOUR/BYMINUTE/
//! BYSECOND — yearly week numbers,
//! week 1 is the first WKST-aligned week with at least four days
//! in the year — and BYSETPOS, positions within each period's
//! candidate set, e.g. last weekday of the month), EXDATE /
//! RDATE (multi-value), and `VALARM`
//! with ACTION + relative (`TRIGGER:-PT15M`, `RELATED=END`) or
//! absolute (`TRIGGER;VALUE=DATE-TIME:...Z`) TRIGGER, plus
//! `REPEAT` + `DURATION` repeated firings after the initial
//! trigger (RFC 5545 §3.8.6.2/§3.8.6.3, modelled as
//! [`crate::model::ReminderRepeat`] and written back on export).
//! A relative trigger repeats with every occurrence of a
//! recurring event; an absolute trigger names one instant and
//! fires at that instant (plus any `REPEAT` repeats after it),
//! not per occurrence, so it is modelled as such
//! ([`crate::model::ReminderTrigger::Absolute`]) and export writes
//! it back as `VALUE=DATE-TIME` in its imported form (UTC `Z`,
//! `TZID=`, or floating), seconds included. `REPEAT` without
//! `DURATION` or vice versa is invalid per the RFC: import warns
//! and keeps only the initial firing, never inventing the missing
//! half. Line unfolding and
//! text escaping
//! follow the RFC. Unknown properties/components are skipped, not
//! fatal; malformed known values produce an error naming the line.
//!
//! Timezones: a `VTIMEZONE` component defines its `TZID` from its
//! own `STANDARD`/`DAYLIGHT` observances (RFC 5545 §3.6.5, see
//! [`crate::vtimezone`]) and that definition is authoritative for
//! the document — it resolves custom names (Outlook's
//! `Customized Time Zone`) and historical/redefined rules alike,
//! and travels with each event's zone so recurrence, export, and
//! persistence keep using it. Without a definition, a `TZID`
//! naming a fixed offset (`UTC+05:30`) resolves to a fixed-offset
//! zone and a name in the embedded rule table ([`crate::tz`])
//! resolves with real DST rules; any other name is preserved as
//! [`TzKind::NamedUnresolved`] — we do not invent DST conversions
//! for zones we have no rules for. Export writes the TZID back and
//! re-emits the `VTIMEZONE` for definition-carrying zones, so
//! named zones round-trip either way. (Embedded-rule IANA zones
//! export as bare `TZID=` without a synthesized `VTIMEZONE`:
//! IANA names are widely understood as-is.)
//!
//! [`TzKind::NamedUnresolved`]: crate::datetime::TzKind::NamedUnresolved

use crate::datetime::{Date, DateTime, TimeOfDay, TimeZone, TzKind, Weekday};
use crate::model::{
    absolute_trigger_wall, Calendar, CalendarStore, Event, EventStatus, Frequency, RecurrenceRule,
    Reminder, ReminderAction, ReminderRepeat, ReminderTrigger, WeekdayRule, MAX_REMINDER_REPEATS,
    MAX_REMINDER_REPEAT_INTERVAL_SECONDS,
};
use crate::vtimezone::{
    format_utc_offset, parse_utc_offset, Observance, ObservanceKind, VTimeZone,
};
use std::collections::HashMap;
use std::fmt;

/// Import bounds (Leap-2 hardening). A hostile or corrupt `.ics`
/// must not be able to exhaust memory from a small file: the whole
/// document, its event count, one unfolded line, the properties /
/// alarms on one event, and the warning list are all capped.
/// Caps are generous for real Google/Apple/Outlook exports; over
/// the document/event caps the import errors, over the per-event
/// caps it errors naming the line, and warnings are truncated
/// with an explicit final note rather than growing without bound.
pub const MAX_ICS_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ICS_EVENTS: usize = 100_000;
pub const MAX_ICS_LINE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PROPS_PER_EVENT: usize = 10_000;
pub const MAX_ALARMS_PER_EVENT: usize = 256;
pub const MAX_ICS_WARNINGS: usize = 1_000;
/// RDATE/EXDATE onsets kept per VTIMEZONE observance. Real
/// definitions carry a handful (historical ones a few hundred);
/// beyond this the extra onsets are skipped with a warning so a
/// hostile definition cannot force unbounded onset expansion.
pub const MAX_OBSERVANCE_ONSETS: usize = 4_096;
/// Largest DURATION/TRIGGER magnitude accepted (100 leap years of
/// seconds); beyond it the value is treated as malformed instead
/// of overflowing date arithmetic downstream.
pub const MAX_ICS_DURATION_SECONDS: i64 = 100 * 366 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcsError {
    pub line: usize, // 1-based, 0 = whole document
    pub message: String,
}

impl fmt::Display for IcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "ICS line {}: {}", self.line, self.message)
        } else {
            write!(f, "ICS: {}", self.message)
        }
    }
}
impl std::error::Error for IcsError {}

fn err(line: usize, message: impl Into<String>) -> IcsError {
    IcsError {
        line,
        message: message.into(),
    }
}

/// Result of parsing one `.ics` document: one calendar (named by
/// `X-WR-CALNAME` when present) plus its events, already assigned to
/// that calendar's id.
#[derive(Clone, Debug, PartialEq)]
pub struct IcsImport {
    pub calendar: Calendar,
    pub events: Vec<Event>,
    /// Valid `VTIMEZONE` definitions from the document, in
    /// document order (a repeated `TZID` keeps the last
    /// definition, with a warning). Each event using one also
    /// carries its definition on its zone.
    pub timezones: Vec<VTimeZone>,
    /// Leap-15: `VAVAILABILITY` documents (RFC 7953) from the
    /// document, parsed by [`crate::vavailability`] instead of
    /// skipped as unsupported.
    pub availability: Vec<crate::vavailability::AvailabilityDoc>,
    /// Non-fatal notes (skipped components, unresolved zones, ...).
    pub warnings: Vec<String>,
}

struct Prop {
    line: usize,
    name: String,
    params: Vec<(String, String)>,
    value: String,
}

impl Prop {
    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Unfold continuation lines (CRLF/LF followed by space/tab).
/// A leading UTF-8 BOM (some Windows producers emit one) is
/// stripped; a document using bare CR line endings (pre-OS X Mac
/// producers) is split on CR. A continuation line with nothing to
/// continue, and any unfolded line over [`MAX_ICS_LINE_BYTES`],
/// is an error rather than silently becoming a property.
fn unfold(input: &str) -> Result<Vec<(usize, String)>, IcsError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let raw_lines: Vec<&str> = if input.contains('\n') {
        input.lines().collect()
    } else {
        input.split('\r').collect()
    };
    let mut out: Vec<(usize, String)> = Vec::new();
    for (i, raw) in raw_lines.iter().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with(' ') || line.starts_with('\t') {
            match out.last_mut() {
                Some(last) => {
                    last.1.push_str(&line[1..]);
                    if last.1.len() > MAX_ICS_LINE_BYTES {
                        return Err(err(
                            last.0,
                            format!("unfolded line exceeds {MAX_ICS_LINE_BYTES} bytes"),
                        ));
                    }
                }
                None => return Err(err(i + 1, "continuation line with no preceding property")),
            }
        } else if !line.is_empty() {
            if line.len() > MAX_ICS_LINE_BYTES {
                return Err(err(
                    i + 1,
                    format!("line exceeds {MAX_ICS_LINE_BYTES} bytes"),
                ));
            }
            out.push((i + 1, line.to_string()));
        }
    }
    Ok(out)
}

/// Split `head` on `sep` occurrences outside double quotes, so a
/// quoted parameter value may contain `;` / `:` (RFC 5545 §3.1).
fn split_outside_quotes(head: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (i, c) in head.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            c if c == sep && !in_quotes => {
                parts.push(&head[start..i]);
                start = i + sep.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&head[start..]);
    parts
}

/// RFC 6868 caret decoding for parameter values: `^^` is a caret,
/// `^n` a newline, `^'` a double quote. Unknown caret sequences
/// keep both characters (never silently drop data).
fn caret_decode(value: &str) -> String {
    if !value.contains('^') {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '^' {
            match chars.next() {
                Some('^') => out.push('^'),
                Some('n') | Some('N') => out.push('\n'),
                Some('\'') => out.push('"'),
                Some(other) => {
                    out.push('^');
                    out.push(other);
                }
                None => out.push('^'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// RFC 6868 caret encoding, the inverse of [`caret_decode`], for
/// parameter values we emit (CN, TZID): quotes, newlines and carets
/// can never break out of the parameter.
fn caret_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '^' => out.push_str("^^"),
            '\n' | '\r' => out.push_str("^n"),
            '"' => out.push_str("^'"),
            c if c.is_control() || is_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn parse_prop(line: usize, text: &str) -> Result<Prop, IcsError> {
    // Split name/params from value at the first ':' outside quotes.
    let mut in_quotes = false;
    let mut split = None;
    for (i, c) in text.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                split = Some(i);
                break;
            }
            _ => {}
        }
    }
    let Some(split) = split else {
        return Err(err(line, format!("property without ':' : {text:?}")));
    };
    let (head, value) = (&text[..split], &text[split + 1..]);
    let mut parts = split_outside_quotes(head, ';').into_iter();
    let name = parts.next().unwrap_or("").trim().to_ascii_uppercase();
    // Property names are iana-token / x-name: letters, digits,
    // hyphen. Anything else (spaces, controls, punctuation a
    // smuggled line could carry) is malformed, not a property we
    // silently ignore.
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(err(line, format!("bad property name {name:?}")));
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for part in parts {
        let Some((k, v)) = part.split_once('=') else {
            return Err(err(line, format!("bad property parameter {part:?}")));
        };
        let key = k.trim().to_ascii_uppercase();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(err(line, format!("bad parameter name {key:?}")));
        }
        // A repeated parameter has no RFC semantics here;
        // first-wins would silently let a second TZID/VALUE be
        // ignored while another reader honours it. Refuse.
        if params.iter().any(|(existing, _)| existing == &key) {
            return Err(err(line, format!("duplicate property parameter {key}")));
        }
        let v = v.trim();
        if v.is_empty() {
            return Err(err(line, format!("empty property parameter {key}")));
        }
        let v = match v.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
            Some(inner) if !inner.contains('"') => inner,
            _ if v.contains('"') => {
                return Err(err(line, format!("bad quoted property parameter {key}")));
            }
            _ => v,
        };
        let decoded = caret_decode(v);
        if decoded.chars().any(is_invisible_format) {
            return Err(err(
                line,
                format!("property parameter {key} carries invisible format characters"),
            ));
        }
        params.push((key, decoded));
    }
    Ok(Prop {
        line,
        name,
        params,
        value: value.to_string(),
    })
}

/// Invisible / bidi / tag format characters: no legitimate use in
/// imported display text or identities, and the classic spoofing
/// toolkit (U+202E reversing a filename, tag chars hiding text).
/// Extended set parity with the other Crabby parsers.
fn is_invisible_format(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Strip invisible-format and control characters (except tab and
/// newline) from an imported display field.
fn sanitize_imported_text(value: &str) -> String {
    value
        .chars()
        .filter(|&c| !is_invisible_format(c) && (!c.is_control() || matches!(c, '\t' | '\n')))
        .collect()
}

/// RFC 5545 text unescaping.
pub fn unescape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Split a comma list honouring `\,` escapes (CATEGORIES).
fn split_unescaped_commas(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b',' => {
                parts.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&value[start..]);
    parts
}

/// RFC 5545 text escaping. Control characters other than tab
/// and newline are stripped: they have no TEXT representation and
/// a raw CR/LF pair in a stored field must never become a
/// smuggled extra property line on export.
pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\\n");
            }
            '\t' => out.push('\t'),
            c if c.is_control() || is_invisible_format(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// A URI-valued property (URL, ORGANIZER/ATTENDEE mailto) with
/// whitespace and controls removed, so a stored value can never
/// inject extra ICS lines or a second component on export.
fn sanitize_uri(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect()
}

/// Parse `20261215`, `20261215T093000`, `20261215T093000Z`.
/// Strict: digits only, exact lengths, `Z` only on a date-time
/// (a date with `Z` is not a DATE), no trailing junk such as a
/// fractional-seconds suffix we would silently drop.
fn parse_ics_datetime(value: &str) -> Option<(DateTime, bool, bool)> {
    // returns (datetime, is_date_only, is_utc)
    let v = value.trim();
    let (v, is_utc) = match v.strip_suffix('Z') {
        Some(rest) => (rest, true),
        None => (v, false),
    };
    if v.len() == 8 {
        if is_utc {
            return None;
        }
        return Some((DateTime::midnight(parse_ics_date(v)?), true, false));
    }
    if v.len() != 15 || !v.as_bytes().get(8).is_some_and(|b| *b == b'T') {
        return None;
    }
    let date = parse_ics_date(v.get(..8)?)?;
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        let part = v.get(range)?;
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let time = TimeOfDay::new(digits(9..11)?, digits(11..13)?, digits(13..15)?)?;
    Some((DateTime::new(date, time), false, is_utc))
}

fn parse_ics_date(v: &str) -> Option<Date> {
    if v.len() != 8 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Date::new(
        v.get(..4)?.parse().ok()?,
        v.get(4..6)?.parse().ok()?,
        v.get(6..8)?.parse().ok()?,
    )
}

/// Parse an ICS duration: `P1W`, `P2DT3H4M5S`, `-PT15M`, `PT0S`.
/// Returns signed seconds. Strict: at least one component, each
/// designator at most once and in RFC order, digits only, weeks
/// never combined with other components, and the magnitude capped
/// at [`MAX_ICS_DURATION_SECONDS`] so downstream date arithmetic
/// cannot overflow. `P`, `PT`, `P1D2D`, `PT5S3H` are malformed.
pub fn parse_ics_duration(value: &str) -> Option<i64> {
    let v = value.trim();
    let (sign, v) = match v.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, v),
    };
    let v = v.strip_prefix('P')?;
    if v.is_empty() {
        return None;
    }
    if let Some(weeks) = v.strip_suffix('W') {
        if weeks.is_empty() || !weeks.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let secs = weeks.parse::<i64>().ok()?.checked_mul(7 * 86_400)?;
        return (secs <= MAX_ICS_DURATION_SECONDS).then_some(sign * secs);
    }
    let (date_part, time_part) = match v.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (v, None),
    };
    // (designator, multiplier, order) — order enforces D, then
    // H, M, S exactly once each.
    let mut total: i64 = 0;
    let mut components = 0usize;
    let mut scan = |part: &str, specs: &[(u8, i64)]| -> Option<()> {
        let bytes = part.as_bytes();
        let mut i = 0;
        let mut last_order: Option<usize> = None;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i || i >= bytes.len() {
                return None;
            }
            let order = specs.iter().position(|(d, _)| *d == bytes[i])?;
            if last_order.is_some_and(|last| order <= last) {
                return None;
            }
            last_order = Some(order);
            let n: i64 = part[start..i].parse().ok()?;
            total = total.checked_add(n.checked_mul(specs[order].1)?)?;
            if total > MAX_ICS_DURATION_SECONDS {
                return None;
            }
            components += 1;
            i += 1;
        }
        Some(())
    };
    scan(date_part, &[(b'D', 86_400)])?;
    if let Some(time_part) = time_part {
        if time_part.is_empty() {
            return None;
        }
        scan(time_part, &[(b'H', 3600), (b'M', 60), (b'S', 1)])?;
    }
    if components == 0 {
        return None;
    }
    Some(sign * total)
}

/// Format seconds as an ICS duration (`-PT15M`, `P1D`, `PT1H30M`).
pub fn format_ics_duration(seconds: i64) -> String {
    if seconds == 0 {
        return "PT0S".into();
    }
    let sign = if seconds < 0 { "-" } else { "" };
    let abs = seconds.unsigned_abs();
    let (d, h, m, s) = (
        abs / 86_400,
        (abs % 86_400) / 3600,
        (abs % 3600) / 60,
        abs % 60,
    );
    let mut out = format!("{sign}P");
    if d > 0 {
        out += &format!("{d}D");
    }
    if h > 0 || m > 0 || s > 0 {
        out.push('T');
        if h > 0 {
            out += &format!("{h}H");
        }
        if m > 0 {
            out += &format!("{m}M");
        }
        if s > 0 {
            out += &format!("{s}S");
        }
    }
    out
}

/// Canonical RRULE integer: digits only, optional leading `-`
/// for signed BY lists. A `+` sign is not RFC 5545 grammar and
/// other readers may refuse what we would silently accept.
fn parse_rrule_int<T: std::str::FromStr>(item: &str) -> Option<T> {
    let item = item.trim();
    let digits = item.strip_prefix('-').unwrap_or(item);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    item.parse().ok()
}

pub fn parse_rrule(value: &str, line: usize) -> Result<RecurrenceRule, IcsError> {
    let mut freq = None;
    let mut parts: Vec<(String, String)> = Vec::new();
    for part in value.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            return Err(err(line, format!("bad RRULE part {part:?}")));
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim().to_string();
        if key.is_empty() || val.is_empty() {
            return Err(err(line, format!("bad RRULE part {part:?}")));
        }
        // A repeated part (two FREQ/COUNT/BYDAY...) has no RFC
        // semantics; last-wins would silently change the series.
        if parts.iter().any(|(existing, _)| existing == &key) {
            return Err(err(line, format!("duplicate RRULE part {key}")));
        }
        if parts.len() >= 32 {
            return Err(err(line, "RRULE has too many parts"));
        }
        parts.push((key, val));
    }
    for (k, v) in &parts {
        if k == "FREQ" {
            freq = Frequency::from_ics_name(v);
        }
    }
    let Some(freq) = freq else {
        return Err(err(
            line,
            format!("RRULE without supported FREQ: {value:?}"),
        ));
    };
    let mut r = RecurrenceRule::new(freq);
    for (k, v) in &parts {
        match k.as_str() {
            "FREQ" => {}
            "INTERVAL" => {
                r.interval = parse_rrule_int::<u32>(v)
                    .filter(|&i| (1..=10_000).contains(&i))
                    .ok_or_else(|| err(line, format!("bad RRULE INTERVAL {v:?}")))?;
            }
            "COUNT" => {
                r.count = Some(
                    parse_rrule_int::<u32>(v)
                        .filter(|&c| (1..=1_000_000).contains(&c))
                        .ok_or_else(|| err(line, format!("bad RRULE COUNT {v:?}")))?,
                );
            }
            "UNTIL" => {
                let (dt, date_only, _utc) = parse_ics_datetime(v)
                    .ok_or_else(|| err(line, format!("bad RRULE UNTIL {v:?}")))?;
                // Date-only UNTIL covers the whole day.
                r.until = Some(if date_only {
                    dt.add_seconds(86_399)
                } else {
                    dt
                });
            }
            "BYDAY" | "BYWEEKDAY" => {
                for item in v.split(',') {
                    r.by_weekday.push(
                        WeekdayRule::parse_ics(item)
                            .ok_or_else(|| err(line, format!("bad BYDAY entry {item:?}")))?,
                    );
                }
            }
            "BYMONTHDAY" => {
                for item in v.split(',') {
                    let day = parse_rrule_int::<i8>(item)
                        .filter(|&d| (-31..=-1).contains(&d) || (1..=31).contains(&d))
                        .ok_or_else(|| err(line, format!("bad BYMONTHDAY entry {item:?}")))?;
                    r.by_month_day.push(day);
                }
            }
            "BYMONTH" => {
                for item in v.split(',') {
                    let month = parse_rrule_int::<u8>(item)
                        .filter(|&m| (1..=12).contains(&m))
                        .ok_or_else(|| err(line, format!("bad BYMONTH entry {item:?}")))?;
                    r.by_month.push(month);
                }
            }
            "BYWEEKNO" => {
                for item in v.split(',') {
                    let week = parse_rrule_int::<i8>(item)
                        .filter(|&w| (-53..=-1).contains(&w) || (1..=53).contains(&w))
                        .ok_or_else(|| err(line, format!("bad BYWEEKNO entry {item:?}")))?;
                    r.by_week_no.push(week);
                }
            }
            "BYYEARDAY" => {
                for item in v.split(',') {
                    let day = parse_rrule_int::<i16>(item)
                        .filter(|&d| (-366..=-1).contains(&d) || (1..=366).contains(&d))
                        .ok_or_else(|| err(line, format!("bad BYYEARDAY entry {item:?}")))?;
                    r.by_year_day.push(day);
                }
            }
            "BYSETPOS" => {
                for item in v.split(',') {
                    let pos = parse_rrule_int::<i16>(item)
                        .filter(|&p| (-366..=-1).contains(&p) || (1..=366).contains(&p))
                        .ok_or_else(|| err(line, format!("bad BYSETPOS entry {item:?}")))?;
                    r.by_set_pos.push(pos);
                }
            }
            "BYHOUR" | "BYMINUTE" | "BYSECOND" => {
                let max: u8 = if k == "BYHOUR" { 23 } else { 59 };
                for item in v.split(',') {
                    let n = parse_rrule_int::<u8>(item)
                        .filter(|&n| n <= max)
                        .ok_or_else(|| err(line, format!("bad {k} entry {item:?}")))?;
                    match k.as_str() {
                        "BYHOUR" => r.by_hour.push(n),
                        "BYMINUTE" => r.by_minute.push(n),
                        _ => r.by_second.push(n),
                    }
                }
            }
            "WKST" => {
                r.week_start = Some(
                    Weekday::from_ics_code(&v.trim().to_ascii_uppercase())
                        .ok_or_else(|| err(line, format!("bad WKST entry {v:?}")))?,
                );
            }
            // BYEASTER and friends: not in the supported subset.
            // They are ignored rather than failing the whole import;
            // parse_ics reports them as warnings via this marker.
            other => {
                return Err(err(
                    line,
                    format!("unsupported RRULE part {other} (supported: FREQ, INTERVAL, COUNT, UNTIL, WKST, BYDAY, BYMONTHDAY, BYMONTH, BYYEARDAY, BYWEEKNO, BYHOUR, BYMINUTE, BYSECOND, BYSETPOS)"),
                ));
            }
        }
    }
    // RFC 5545 §3.3.10: BYYEARDAY MUST NOT be specified when
    // FREQ is not YEARLY. Reject rather than guessing an
    // expansion the RFC does not define.
    if !r.by_year_day.is_empty() && r.freq != Frequency::Yearly {
        return Err(err(line, "BYYEARDAY is only valid with FREQ=YEARLY"));
    }
    // RFC 5545 §3.3.10: BYWEEKNO MUST NOT be specified when FREQ
    // is not YEARLY, and BYDAY MUST NOT carry an ordinal value
    // alongside BYWEEKNO. Reject rather than guessing.
    if !r.by_week_no.is_empty() && r.freq != Frequency::Yearly {
        return Err(err(line, "BYWEEKNO is only valid with FREQ=YEARLY"));
    }
    if !r.by_week_no.is_empty() && r.by_weekday.iter().any(|w| w.ordinal.is_some()) {
        return Err(err(line, "BYDAY must not carry an ordinal with BYWEEKNO"));
    }
    // RFC 5545 section 3.3.10: an ordinal BYDAY is only
    // meaningful for MONTHLY/YEARLY rules; under a sub-daily
    // FREQ (SECONDLY/MINUTELY/HOURLY, Leap-5) reject rather
    // than guessing what 2TU limits to.
    if r.freq.is_sub_daily() && r.by_weekday.iter().any(|w| w.ordinal.is_some()) {
        return Err(err(
            line,
            "BYDAY must not carry an ordinal with a sub-daily FREQ",
        ));
    }
    // RFC 5545 §3.3.10: BYSETPOS MUST NOT be specified unless
    // another BYxxx rule part is present for it to select from.
    if !r.by_set_pos.is_empty()
        && r.by_weekday.is_empty()
        && r.by_month_day.is_empty()
        && r.by_month.is_empty()
        && r.by_year_day.is_empty()
        && r.by_week_no.is_empty()
        && r.by_hour.is_empty()
        && r.by_minute.is_empty()
        && r.by_second.is_empty()
    {
        return Err(err(
            line,
            "BYSETPOS without another BYxxx rule part (BYDAY, BYMONTHDAY, BYMONTH, BYYEARDAY, BYWEEKNO, BYHOUR, BYMINUTE, or BYSECOND)",
        ));
    }
    // RFC 5545 §3.3.10: COUNT and UNTIL MUST NOT both occur.
    if r.count.is_some() && r.until.is_some() {
        return Err(err(line, "RRULE must not carry both COUNT and UNTIL"));
    }
    // Bound and dedupe every BY list: a rule naming BYSECOND
    // 0..59 ten thousand times is the same rule once, and the
    // expansion cross product is computed from these lengths.
    fn dedupe<T: PartialEq + Clone>(list: &mut Vec<T>) {
        let mut seen: Vec<T> = Vec::new();
        list.retain(|item| {
            if seen.contains(item) {
                false
            } else {
                seen.push(item.clone());
                true
            }
        });
    }
    let list_lens = [
        r.by_weekday.len(),
        r.by_month_day.len(),
        r.by_month.len(),
        r.by_year_day.len(),
        r.by_week_no.len(),
        r.by_set_pos.len(),
        r.by_hour.len(),
        r.by_minute.len(),
        r.by_second.len(),
    ];
    if list_lens.iter().any(|&n| n > 512) {
        return Err(err(line, "RRULE BY list has too many entries (max 512)"));
    }
    dedupe(&mut r.by_weekday);
    dedupe(&mut r.by_month_day);
    dedupe(&mut r.by_month);
    dedupe(&mut r.by_year_day);
    dedupe(&mut r.by_week_no);
    dedupe(&mut r.by_set_pos);
    dedupe(&mut r.by_hour);
    dedupe(&mut r.by_minute);
    dedupe(&mut r.by_second);
    Ok(r)
}

pub fn format_rrule(rule: &RecurrenceRule) -> String {
    let mut parts = vec![format!("FREQ={}", rule.freq.ics_name())];
    if rule.interval > 1 {
        parts.push(format!("INTERVAL={}", rule.interval));
    }
    if let Some(count) = rule.count {
        parts.push(format!("COUNT={count}"));
    }
    if let Some(until) = rule.until {
        parts.push(format!("UNTIL={}", format_ics_datetime(until, false)));
    }
    // (Frame-aware UNTIL export lives in format_rrule_for_event;
    // this plain form is the internal/persist representation.)
    if let Some(wkst) = rule.week_start {
        parts.push(format!("WKST={}", wkst.ics_code()));
    }
    if !rule.by_month.is_empty() {
        let v: Vec<String> = rule.by_month.iter().map(|m| m.to_string()).collect();
        parts.push(format!("BYMONTH={}", v.join(",")));
    }
    if !rule.by_week_no.is_empty() {
        let v: Vec<String> = rule.by_week_no.iter().map(|w| w.to_string()).collect();
        parts.push(format!("BYWEEKNO={}", v.join(",")));
    }
    if !rule.by_weekday.is_empty() {
        let v: Vec<String> = rule.by_weekday.iter().map(|w| w.ics()).collect();
        parts.push(format!("BYDAY={}", v.join(",")));
    }
    if !rule.by_month_day.is_empty() {
        let v: Vec<String> = rule.by_month_day.iter().map(|d| d.to_string()).collect();
        parts.push(format!("BYMONTHDAY={}", v.join(",")));
    }
    if !rule.by_year_day.is_empty() {
        let v: Vec<String> = rule.by_year_day.iter().map(|d| d.to_string()).collect();
        parts.push(format!("BYYEARDAY={}", v.join(",")));
    }
    if !rule.by_hour.is_empty() {
        let v: Vec<String> = rule.by_hour.iter().map(|h| h.to_string()).collect();
        parts.push(format!("BYHOUR={}", v.join(",")));
    }
    if !rule.by_minute.is_empty() {
        let v: Vec<String> = rule.by_minute.iter().map(|m| m.to_string()).collect();
        parts.push(format!("BYMINUTE={}", v.join(",")));
    }
    if !rule.by_second.is_empty() {
        let v: Vec<String> = rule.by_second.iter().map(|sec| sec.to_string()).collect();
        parts.push(format!("BYSECOND={}", v.join(",")));
    }
    if !rule.by_set_pos.is_empty() {
        let v: Vec<String> = rule.by_set_pos.iter().map(|p| p.to_string()).collect();
        parts.push(format!("BYSETPOS={}", v.join(",")));
    }
    parts.join(";")
}

/// RRULE export for a concrete event: UNTIL is written in the
/// form RFC 5545 requires for the DTSTART frame — a date for
/// all-day series, a UTC instant for UTC/zoned series (a
/// floating UNTIL beside a TZID DTSTART is invalid and other
/// readers compare it in the wrong frame across DST), and a
/// floating date-time only for floating series. The stored
/// `until` is a wall time in the event's frame (date-only
/// UNTIL was imported as end-of-day).
pub fn format_rrule_for_event(rule: &RecurrenceRule, event: &Event) -> String {
    let Some(until) = rule.until else {
        return format_rrule(rule);
    };
    let until_text = if event.all_day {
        format_ics_date(until.date)
    } else if event.timezone.kind == TzKind::Floating {
        format_ics_datetime(until, false)
    } else {
        match event.timezone.wall_to_utc(until) {
            Some(utc) => format_ics_datetime(utc, true),
            // Unresolved zone: no honest UTC form exists; keep
            // the wall form rather than inventing an offset.
            None => format_ics_datetime(until, false),
        }
    };
    let mut framed = rule.clone();
    framed.until = None;
    let base = format_rrule(&framed);
    // UNTIL sits after FREQ/INTERVAL/COUNT in format_rrule;
    // appending keeps the part set identical for parsers.
    format!("{base};UNTIL={until_text}")
}

fn format_ics_date(d: Date) -> String {
    format!("{:04}{:02}{:02}", d.year, d.month, d.day)
}

fn format_ics_datetime(dt: DateTime, utc: bool) -> String {
    format!(
        "{}T{:02}{:02}{:02}{}",
        format_ics_date(dt.date),
        dt.time.hour,
        dt.time.minute,
        dt.time.second,
        if utc { "Z" } else { "" }
    )
}

/// One `DTSTART`-style property decoded: wall time + zone + all-day.
struct DecodedTime {
    wall: DateTime,
    zone: TimeZone,
    date_only: bool,
}

/// `VTIMEZONE` definitions by TZID, from the document pre-scan.
type TzDefinitions = HashMap<String, VTimeZone>;

fn lookup_definition<'a>(definitions: &'a TzDefinitions, tzid: &str) -> Option<&'a VTimeZone> {
    // A leading '/' marks a globally-defined TZID (RFC 5545
    // §3.2.19); the definition itself usually omits it.
    definitions
        .get(tzid)
        .or_else(|| definitions.get(tzid.strip_prefix('/')?))
}

/// Zone for a `TZID=` parameter: the document's `VTIMEZONE`
/// definition when it has one (authoritative for this document),
/// else the embedded table / fixed-offset / unresolved path.
fn zone_for_tzid(
    tzid: &str,
    line: usize,
    definitions: &TzDefinitions,
    warnings: &mut Vec<String>,
) -> TimeZone {
    if let Some(definition) = lookup_definition(definitions, tzid) {
        return TimeZone::vtimezone_defined(definition.clone());
    }
    // A leading '/' is the RFC 5545 section 3.2.19 globally-defined
    // marker: `/America/New_York` names the same zone as the bare
    // IANA name, so resolve the stripped name when it is known.
    // An unknown stripped name keeps the original TZID verbatim
    // (marker included) so export round-trips what was written.
    let zone = match tzid.strip_prefix('/') {
        Some(stripped) => {
            let stripped_zone = TimeZone::named(stripped);
            if stripped_zone.kind == TzKind::NamedUnresolved {
                TimeZone::named(tzid)
            } else {
                stripped_zone
            }
        }
        None => TimeZone::named(tzid),
    };
    if zone.kind == TzKind::NamedUnresolved {
        warnings.push(format!(
            "line {line}: timezone {tzid:?} preserved but offset unresolved (not in embedded tz table and no VTIMEZONE definition); times shown as wall time"
        ));
    }
    zone
}

fn decode_time_prop(
    prop: &Prop,
    definitions: &TzDefinitions,
    warnings: &mut Vec<String>,
) -> Result<DecodedTime, IcsError> {
    let (wall, date_only, is_utc) = parse_ics_datetime(&prop.value).ok_or_else(|| {
        err(
            prop.line,
            format!("bad date-time {:?} in {}", prop.value, prop.name),
        )
    })?;
    // VALUE must agree with the value's shape: VALUE=DATE on a
    // date-time (or the reverse, or an unknown VALUE) is a
    // contradictory property, not a hint to guess from.
    let value_is_date = match prop.param("VALUE") {
        None => date_only,
        Some(v) if v.eq_ignore_ascii_case("DATE") => {
            if !date_only {
                return Err(err(
                    prop.line,
                    format!("{} VALUE=DATE with a date-time value", prop.name),
                ));
            }
            true
        }
        Some(v) if v.eq_ignore_ascii_case("DATE-TIME") => {
            if date_only {
                return Err(err(
                    prop.line,
                    format!("{} VALUE=DATE-TIME with a date value", prop.name),
                ));
            }
            false
        }
        Some(v) => {
            return Err(err(
                prop.line,
                format!("{} with unsupported VALUE={v:?}", prop.name),
            ));
        }
    };
    if is_utc && prop.param("TZID").is_some() {
        return Err(err(
            prop.line,
            format!("{} carries both TZID and a UTC Z value", prop.name),
        ));
    }
    let zone = if is_utc {
        TimeZone::utc()
    } else if let Some(tzid) = prop.param("TZID") {
        if value_is_date {
            // RFC 5545 section 3.2.19: TZID MUST NOT be applied to
            // DATE values; a date is a floating calendar day, and
            // reading its midnight in the named zone would shift
            // the instant (and the day, west of UTC) silently.
            warnings.push(format!(
                "line {}: {} VALUE=DATE carries TZID={tzid:?}; read as a floating calendar date",
                prop.line, prop.name
            ));
            TimeZone::floating()
        } else {
            zone_for_tzid(tzid, prop.line, definitions, warnings)
        }
    } else {
        TimeZone::floating()
    };
    Ok(DecodedTime {
        wall,
        zone,
        date_only: value_is_date,
    })
}

/// Parse one `STANDARD`/`DAYLIGHT` observance. Required properties
/// are `DTSTART` (local wall time, no `Z`/`TZID` — RFC 5545
/// §3.6.5), `TZOFFSETFROM`, and `TZOFFSETTO`; an observance missing
/// or garbling any of them warns and is skipped, never guessed.
/// `RRULE` outside the supported subset likewise warns and the
/// observance keeps its `DTSTART`/`RDATE` onsets only.
fn build_observance(
    kind: ObservanceKind,
    props: &[Prop],
    warnings: &mut Vec<String>,
) -> Option<Observance> {
    let get = |name: &str| props.iter().find(|p| p.name == name);
    let label = kind.ics_name();
    // Singleton properties repeated in one observance are a
    // contradictory definition: keep the first, name the rest,
    // never silently pick (or silently drop a whole observance
    // that lacks its DTSTART).
    for name in ["DTSTART", "TZOFFSETFROM", "TZOFFSETTO"] {
        let mut seen = props.iter().filter(|p| p.name == name);
        if let (Some(_), Some(extra)) = (seen.next(), seen.next()) {
            warnings.push(format!(
                "line {}: {label} observance with repeated {name}; keeping the first",
                extra.line
            ));
        }
    }
    let Some(dtstart_prop) = get("DTSTART") else {
        warnings.push(format!(
            "{label} observance without DTSTART; observance skipped"
        ));
        return None;
    };
    let (dtstart, date_only, is_utc) = match parse_ics_datetime(&dtstart_prop.value) {
        Some(parsed) => parsed,
        None => {
            warnings.push(format!(
                "line {}: {label} observance with bad DTSTART {:?}; observance skipped",
                dtstart_prop.line, dtstart_prop.value
            ));
            return None;
        }
    };
    if is_utc
        || date_only
        || dtstart_prop.param("TZID").is_some()
        || dtstart_prop
            .param("VALUE")
            .is_some_and(|v| !v.eq_ignore_ascii_case("DATE-TIME"))
    {
        warnings.push(format!(
            "line {}: {label} DTSTART {:?} must be local date-time (no Z, no TZID, no date-only); observance skipped",
            dtstart_prop.line, dtstart_prop.value
        ));
        return None;
    }
    let mut offsets = [0i32; 2];
    for (slot, name) in offsets.iter_mut().zip(["TZOFFSETFROM", "TZOFFSETTO"]) {
        match get(name).and_then(|p| parse_utc_offset(&p.value).map(|v| (p, v))) {
            Some((_, value)) => *slot = value,
            None => {
                warnings.push(format!(
                    "line {}: {label} observance without a valid {name}; observance skipped",
                    dtstart_prop.line
                ));
                return None;
            }
        }
    }
    let mut observance = Observance::new(kind, dtstart, offsets[0], offsets[1]);
    for p in props.iter().filter(|p| p.name == "TZNAME") {
        let name = unescape_text(p.value.trim());
        if !name.is_empty() && !observance.names.contains(&name) && observance.names.len() < 16 {
            observance.names.push(name);
        }
    }
    let rrules: Vec<&Prop> = props.iter().filter(|p| p.name == "RRULE").collect();
    if rrules.len() > 1 {
        warnings.push(format!(
            "line {}: {label} observance with {} RRULEs; keeping the first",
            rrules[1].line,
            rrules.len()
        ));
    }
    if let Some(rrule) = rrules.first() {
        match parse_rrule(&rrule.value, rrule.line) {
            Ok(rule) => {
                if rrule.value.to_ascii_uppercase().contains("UNTIL=")
                    && rrule
                        .value
                        .split(';')
                        .any(|part| part.trim().to_ascii_uppercase().ends_with('Z'))
                {
                    warnings.push(format!(
                        "line {}: {label} RRULE UNTIL with Z read as local onset wall time",
                        rrule.line
                    ));
                }
                observance.rrule = Some(rule);
            }
            Err(e) => warnings.push(format!(
                "{e}; {label} observance keeps DTSTART/RDATE onsets only"
            )),
        }
    }
    for (name, target) in [("RDATE", 0), ("EXDATE", 1)] {
        let mut capped = false;
        for p in props.iter().filter(|p| p.name == name) {
            // Onsets are local wall times under TZOFFSETFROM
            // (RFC 5545 section 3.6.5). A TZID= or non-DATE-TIME
            // VALUE= would silently re-interpret them in another
            // zone/shape, so the whole property is refused by
            // name instead.
            if p.param("TZID").is_some()
                || p.param("VALUE")
                    .is_some_and(|v| !v.eq_ignore_ascii_case("DATE-TIME"))
            {
                warnings.push(format!(
                    "line {}: {label} {name} with TZID or non-DATE-TIME VALUE is not a local onset list; skipped",
                    p.line
                ));
                continue;
            }
            for item in split_unescaped_commas(&p.value) {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                match parse_ics_datetime(item) {
                    Some((wall, false, false)) => {
                        let list = if target == 0 {
                            &mut observance.rdates
                        } else {
                            &mut observance.exdates
                        };
                        if list.len() >= MAX_OBSERVANCE_ONSETS {
                            if !capped {
                                capped = true;
                                warnings.push(format!(
                                    "line {}: {label} {name} over {MAX_OBSERVANCE_ONSETS} onsets; extra onsets skipped",
                                    p.line
                                ));
                            }
                        } else {
                            list.push(wall);
                        }
                    }
                    _ => warnings.push(format!(
                        "line {}: {label} {name} value {item:?} is not a local date-time; skipped",
                        p.line
                    )),
                }
            }
        }
    }
    Some(observance)
}

/// Build a [`VTimeZone`] from its component properties and
/// observances. `None` (with warnings) when `TZID` is missing or
/// no observance is valid — the `TZID` then falls back to the
/// embedded table / unresolved path, never a guessed definition.
fn build_vtimezone(
    props: &[Prop],
    observances: Vec<Observance>,
    warnings: &mut Vec<String>,
) -> Option<VTimeZone> {
    for name in ["TZID", "LAST-MODIFIED"] {
        let mut seen = props.iter().filter(|p| p.name == name);
        if let (Some(_), Some(extra)) = (seen.next(), seen.next()) {
            warnings.push(format!(
                "line {}: VTIMEZONE with repeated {name}; keeping the first",
                extra.line
            ));
        }
    }
    let tzid = props
        .iter()
        .find(|p| p.name == "TZID")
        .map(|p| unescape_text(p.value.trim()))
        .filter(|id| !id.is_empty());
    let Some(tzid) = tzid else {
        warnings.push("VTIMEZONE without TZID skipped".into());
        return None;
    };
    if observances.is_empty() {
        warnings.push(format!(
            "VTIMEZONE {tzid:?} has no valid STANDARD/DAYLIGHT observances; definition ignored"
        ));
        return None;
    }
    let mut definition = VTimeZone::new(tzid, observances);
    if let Some(p) = props.iter().find(|p| p.name == "LAST-MODIFIED") {
        // RFC 5545 section 3.8.7.3: LAST-MODIFIED is a UTC
        // date-time. A floating/date-only value read as UTC on
        // re-export would silently shift it, so it is dropped
        // with a warning instead.
        match parse_ics_datetime(&p.value) {
            Some((dt, false, true)) => definition.last_modified = Some(dt),
            _ => warnings.push(format!(
                "line {}: VTIMEZONE LAST-MODIFIED {:?} is not a UTC date-time; dropped",
                p.line, p.value
            )),
        }
    }
    for problem in definition.validate() {
        warnings.push(problem);
    }
    Some(definition)
}

/// Pre-scan the document for `VTIMEZONE` components so events
/// resolve their `TZID`s from the definitions regardless of
/// component order (producers are supposed to emit definitions
/// first; not all do). Returns definitions in document order.
fn scan_vtimezones(
    lines: &[(usize, String)],
    warnings: &mut Vec<String>,
) -> Result<Vec<VTimeZone>, IcsError> {
    let mut definitions: Vec<VTimeZone> = Vec::new();
    // Stack of component names; props collected for the innermost
    // VTIMEZONE / observance only.
    let mut stack: Vec<String> = Vec::new();
    let mut tz_props: Vec<Prop> = Vec::new();
    let mut observances: Vec<Observance> = Vec::new();
    let mut current: Option<(ObservanceKind, Vec<Prop>)> = None;
    // A VTIMEZONE nested inside a VTIMEZONE/observance is not a
    // definition (RFC 5545 section 3.6.5 allows only STANDARD /
    // DAYLIGHT subcomponents); its whole subtree is ignored with
    // a warning instead of resetting the outer definition's
    // collected state.
    let mut ignored_depth = 0usize;
    let mut definitions_capped = false;
    for (line_no, text) in lines {
        let prop = parse_prop(*line_no, text)?;
        let value = prop.value.trim().to_ascii_uppercase();
        if ignored_depth > 0 {
            match prop.name.as_str() {
                "BEGIN" => ignored_depth += 1,
                "END" => ignored_depth -= 1,
                _ => {}
            }
            continue;
        }
        match (prop.name.as_str(), value.as_str()) {
            ("BEGIN", "VTIMEZONE")
                if stack
                    .iter()
                    .any(|s| matches!(s.as_str(), "VTIMEZONE" | "STANDARD" | "DAYLIGHT")) =>
            {
                warnings.push(format!(
                    "line {line_no}: nested VTIMEZONE inside a VTIMEZONE/observance; nested definition ignored"
                ));
                ignored_depth = 1;
            }
            ("BEGIN", "VTIMEZONE") => {
                stack.push("VTIMEZONE".into());
                tz_props = Vec::new();
                observances = Vec::new();
            }
            ("BEGIN", "STANDARD") | ("BEGIN", "DAYLIGHT")
                if stack.last().map(|s| s.as_str()) == Some("VTIMEZONE") =>
            {
                let kind = if value == "STANDARD" {
                    ObservanceKind::Standard
                } else {
                    ObservanceKind::Daylight
                };
                stack.push(value.clone());
                current = Some((kind, Vec::new()));
            }
            ("BEGIN", other) => {
                if stack.len() >= 16 {
                    return Err(err(*line_no, "component nesting too deep"));
                }
                stack.push(other.to_string());
            }
            ("END", "STANDARD") | ("END", "DAYLIGHT") => {
                stack.pop();
                if let Some((kind, props)) = current.take() {
                    if observances.len() >= 512 {
                        warnings.push(
                            "VTIMEZONE with more than 512 observances; extra observances skipped"
                                .into(),
                        );
                    } else if let Some(observance) = build_observance(kind, &props, warnings) {
                        observances.push(observance);
                    }
                }
            }
            ("END", "VTIMEZONE") => {
                stack.pop();
                if let Some(definition) =
                    build_vtimezone(&tz_props, std::mem::take(&mut observances), warnings)
                {
                    if let Some(existing) =
                        definitions.iter_mut().find(|d| d.tzid == definition.tzid)
                    {
                        warnings.push(format!(
                            "duplicate VTIMEZONE for {:?}; keeping the last definition",
                            definition.tzid
                        ));
                        *existing = definition;
                    } else if definitions.len() >= 512 {
                        if !definitions_capped {
                            definitions_capped = true;
                            warnings.push(
                                "document with more than 512 VTIMEZONE definitions; extra definitions ignored"
                                    .into(),
                            );
                        }
                    } else {
                        definitions.push(definition);
                    }
                }
                tz_props = Vec::new();
            }
            ("END", _) => {
                stack.pop();
            }
            _ => match stack.last().map(|s| s.as_str()) {
                Some("STANDARD") | Some("DAYLIGHT") => {
                    if let Some((_, props)) = current.as_mut() {
                        props.push(prop);
                    }
                }
                Some("VTIMEZONE") => tz_props.push(prop),
                _ => {}
            },
        }
    }
    Ok(definitions)
}

/// Parse an `.ics` document. `calendar_id`/`color_hex` identify the
/// calendar the events land in; its name comes from `X-WR-CALNAME`
/// when present, else `fallback_name`.
pub fn parse_ics(
    input: &str,
    calendar_id: &str,
    fallback_name: &str,
    color_hex: &str,
) -> Result<IcsImport, IcsError> {
    if input.len() > MAX_ICS_BYTES {
        return Err(err(
            0,
            format!(
                "ICS document is {} bytes, over the {MAX_ICS_BYTES}-byte import limit",
                input.len()
            ),
        ));
    }
    let lines = unfold(input)?;
    let mut calendar = Calendar::new(calendar_id, fallback_name, color_hex);
    let mut events = Vec::new();
    let mut warnings = Vec::new();
    let timezones = scan_vtimezones(&lines, &mut warnings)?;
    let definitions: TzDefinitions = timezones
        .iter()
        .map(|def| (def.tzid.clone(), def.clone()))
        .collect();

    // Component stack; we collect VEVENT and nested VALARM props.
    // Nesting is validated: a mismatched END, a VEVENT outside
    // VCALENDAR, a VALARM outside VEVENT, content after
    // END:VCALENDAR, or an unclosed component at EOF is an error
    // naming the line, never a silently dropped or invented
    // event (the previous lenient stack could build an event
    // from a bare END:VEVENT and drop an unclosed one).
    let mut stack: Vec<String> = Vec::new();
    let mut current_event: Vec<Prop> = Vec::new();
    let mut current_alarms: Vec<Vec<Prop>> = Vec::new();
    let mut current_alarm: Option<Vec<Prop>> = None;
    let mut saw_calendar = false;
    let mut ended_calendar = false;
    let mut uid_counter = 0u32;

    for (line_no, text) in &lines {
        let prop = parse_prop(*line_no, text)?;
        let component = prop.value.trim().to_ascii_uppercase();
        if ended_calendar {
            return Err(err(
                *line_no,
                "content after END:VCALENDAR; one document per import",
            ));
        }
        match prop.name.as_str() {
            "BEGIN" => {
                if stack.len() >= 16 {
                    return Err(err(*line_no, "component nesting too deep"));
                }
                match component.as_str() {
                    "VCALENDAR" => {
                        if saw_calendar || !stack.is_empty() {
                            return Err(err(*line_no, "nested or repeated BEGIN:VCALENDAR"));
                        }
                        saw_calendar = true;
                    }
                    "VEVENT" | "VTIMEZONE" => {
                        if stack.last().map(|s| s.as_str()) != Some("VCALENDAR") {
                            return Err(err(
                                *line_no,
                                format!("BEGIN:{component} outside VCALENDAR"),
                            ));
                        }
                        if component == "VEVENT" {
                            current_event = Vec::new();
                            current_alarms = Vec::new();
                        }
                    }
                    "VALARM" => {
                        match stack.last().map(|s| s.as_str()) {
                            Some("VEVENT") => {
                                if current_alarms.len() >= MAX_ALARMS_PER_EVENT {
                                    return Err(err(
                                        *line_no,
                                        format!(
                                            "event has more than {MAX_ALARMS_PER_EVENT} VALARM components"
                                        ),
                                    ));
                                }
                                current_alarm = Some(Vec::new());
                            }
                            // VALARM inside a skipped component
                            // (VTODO/VJOURNAL from CalDAV) is
                            // skipped with it, not an error and
                            // never attached to a neighbouring
                            // VEVENT: current_alarm stays None.
                            Some("VCALENDAR") | Some("VTIMEZONE") | Some("VALARM") | None => {
                                return Err(err(*line_no, "BEGIN:VALARM outside VEVENT"))
                            }
                            Some(_) => {}
                        }
                    }
                    other => {
                        if stack.is_empty() {
                            return Err(err(*line_no, format!("BEGIN:{other} outside VCALENDAR")));
                        }
                        // Unsupported components (VTODO, VJOURNAL,
                        // VFREEBUSY, X-...) are skipped with their
                        // nested props, not fatal. STANDARD /
                        // DAYLIGHT inside VTIMEZONE were already
                        // collected by the pre-scan.
                        if !matches!(
                            other,
                            "STANDARD" | "DAYLIGHT" | "VAVAILABILITY" | "AVAILABLE"
                        ) {
                            warnings.push(format!(
                                "line {line_no}: skipped unsupported component {other}"
                            ));
                        }
                    }
                }
                stack.push(component);
            }
            "END" => {
                if stack.last().map(|s| s.as_str()) != Some(component.as_str()) {
                    return Err(err(
                        *line_no,
                        format!(
                            "END:{component} does not match open component {}",
                            stack.last().map(|s| s.as_str()).unwrap_or("(none)")
                        ),
                    ));
                }
                stack.pop();
                match component.as_str() {
                    "VCALENDAR" => ended_calendar = true,
                    "VALARM" => {
                        if let Some(alarm) = current_alarm.take() {
                            current_alarms.push(alarm);
                        }
                    }
                    "VEVENT" => {
                        if events.len() >= MAX_ICS_EVENTS {
                            return Err(err(
                                *line_no,
                                format!("ICS document has more than {MAX_ICS_EVENTS} events"),
                            ));
                        }
                        uid_counter += 1;
                        let event = build_event(
                            &current_event,
                            &current_alarms,
                            calendar_id,
                            uid_counter,
                            &definitions,
                            &mut warnings,
                        )?;
                        events.push(event);
                        current_event = Vec::new();
                        current_alarms = Vec::new();
                    }
                    _ => {}
                }
            }
            _ => match stack.last().map(|s| s.as_str()) {
                Some("VALARM") => {
                    if let Some(alarm) = current_alarm.as_mut() {
                        if alarm.len() >= MAX_PROPS_PER_EVENT {
                            return Err(err(*line_no, "VALARM has too many properties"));
                        }
                        alarm.push(prop);
                    }
                }
                Some("VEVENT") => {
                    if current_event.len() >= MAX_PROPS_PER_EVENT {
                        return Err(err(
                            *line_no,
                            format!("event has more than {MAX_PROPS_PER_EVENT} properties"),
                        ));
                    }
                    current_event.push(prop);
                }
                Some("VCALENDAR") => {
                    if prop.name == "X-WR-CALNAME" {
                        let name = unescape_text(&prop.value);
                        calendar.name = name.chars().take(1_000).collect();
                    }
                }
                Some(_) => {} // inside a skipped/VTIMEZONE component
                None => {
                    return Err(err(
                        *line_no,
                        format!("property {} outside VCALENDAR", prop.name),
                    ))
                }
            },
        }
    }
    if !saw_calendar {
        return Err(err(0, "no BEGIN:VCALENDAR found; not an ICS document"));
    }
    if !stack.is_empty() {
        return Err(err(
            0,
            format!(
                "unclosed component {} at end of document",
                stack.last().map(|s| s.as_str()).unwrap_or("(none)")
            ),
        ));
    }
    // Duplicate override components for one occurrence (same
    // UID + RECURRENCE-ID — a single override and a
    // RANGE=THISANDFUTURE tail naming the same occurrence are
    // duplicates too, despite their distinct internal ids)
    // would double-show: keep the highest SEQUENCE revision
    // and say so.
    {
        let mut seen: std::collections::HashMap<(String, i64), usize> =
            std::collections::HashMap::new();
        let mut keep = vec![true; events.len()];
        for (idx, event) in events.iter().enumerate() {
            if !event.is_override() {
                continue;
            }
            let key = (
                event.uid().to_string(),
                event
                    .recurrence_id
                    .map(|rid| rid.epoch_seconds_as_utc())
                    .unwrap_or(0),
            );
            match seen.get(&key) {
                Some(&prev) => {
                    let (drop, kept) = if revision_supersedes(event, &events[prev]) {
                        (prev, idx)
                    } else {
                        (idx, prev)
                    };
                    keep[drop] = false;
                    seen.insert(key, kept);
                    warnings.push(format!(
                        "duplicate override {:?} for one occurrence; kept the newest SEQUENCE/DTSTAMP revision",
                        event.title
                    ));
                }
                None => {
                    seen.insert(key, idx);
                }
            }
        }
        let mut i = 0;
        events.retain(|_| {
            let k = keep[i];
            i += 1;
            k
        });
    }
    // Link RECURRENCE-ID overrides to their master: exclude the
    // overridden occurrence on the series so it is not shown
    // both as the series occurrence and as the override.
    let overrides: Vec<(String, DateTime, TimeZone, String, bool)> = events
        .iter()
        .filter_map(|e| {
            e.recurrence_id.map(|rid| {
                (
                    e.uid().to_string(),
                    rid,
                    e.recurrence_id_timezone.clone(),
                    e.title.clone(),
                    e.recurrence_id_range_future,
                )
            })
        })
        .collect();
    for (uid, rid, rid_zone, title, range_future) in overrides {
        match events
            .iter_mut()
            .find(|e| e.uid() == uid && e.recurrence_id.is_none())
        {
            Some(master) => {
                match absolute_trigger_wall(rid, &rid_zone, &master.timezone) {
                    Some(wall) => {
                        // A THISANDFUTURE tail suppresses the
                        // master from `wall` onward at store
                        // level; a synthetic single EXDATE would
                        // misstate it (and would survive as a
                        // lone exclusion if the tail is removed).
                        if !range_future && !master.exdates.contains(&wall) {
                            master.exdates.push(wall);
                            master.exdates.sort();
                        }
                    }
                    None => warnings.push(format!(
                        "override {title:?}: RECURRENCE-ID zone cannot be related to the series zone; occurrence may show twice"
                    )),
                }
            }
            None => warnings.push(format!(
                "override {title:?} has no master series in this document; imported standalone"
            )),
        }
    }
    if warnings.len() > MAX_ICS_WARNINGS {
        let dropped = warnings.len() - MAX_ICS_WARNINGS;
        warnings.truncate(MAX_ICS_WARNINGS);
        warnings.push(format!(
            "and {dropped} further import warnings (truncated at {MAX_ICS_WARNINGS})"
        ));
    }
    Ok(IcsImport {
        calendar,
        events,
        timezones,
        availability: crate::vavailability::parse_vavailability(input),
        warnings,
    })
}

/// A mailto address we are willing to store: exactly one `@`
/// with non-empty sides and no whitespace, controls, invisible
/// format, or structural characters. Anything else is not an
/// address another reader would agree on.
fn valid_mailto_address(addr: &str) -> bool {
    let mut parts = addr.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty()
                && !domain.is_empty()
                && addr.chars().all(|c| {
                    !c.is_whitespace()
                        && !c.is_control()
                        && !is_invisible_format(c)
                        && !matches!(c, '<' | '>' | ':' | ';' | ',' | '"' | '(' | ')' | '[' | ']')
                })
        }
        _ => false,
    }
}

fn strip_mailto(value: &str) -> &str {
    let value = value.trim();
    if value.len() >= 7 && value[..7].eq_ignore_ascii_case("mailto:") {
        value[7..].trim()
    } else {
        value
    }
}

fn build_event(
    props: &[Prop],
    alarms: &[Vec<Prop>],
    calendar_id: &str,
    fallback_uid: u32,
    definitions: &TzDefinitions,
    warnings: &mut Vec<String>,
) -> Result<Event, IcsError> {
    let get = |name: &str| props.iter().find(|p| p.name == name);
    // Singleton properties repeated in one VEVENT have no RFC
    // semantics; keep the first and say so instead of silently
    // picking one. (ATTENDEE/CATEGORIES/EXDATE/RDATE repeat
    // legitimately and are not listed.)
    for name in [
        "UID",
        "DTSTART",
        "DTEND",
        "DURATION",
        "SUMMARY",
        "DESCRIPTION",
        "LOCATION",
        "STATUS",
        "SEQUENCE",
        "DTSTAMP",
        "URL",
        "TRANSP",
        "ORGANIZER",
        "RRULE",
        "RECURRENCE-ID",
    ] {
        let mut occurrences = props.iter().filter(|p| p.name == name);
        if let (Some(_), Some(second)) = (occurrences.next(), occurrences.next()) {
            warnings.push(format!(
                "line {}: duplicate {name} in one VEVENT; keeping the first",
                second.line
            ));
        }
    }
    if get("DTEND").is_some() && get("DURATION").is_some() {
        warnings.push(
            "VEVENT carries both DTEND and DURATION (RFC 5545 forbids this); DTEND wins".into(),
        );
    }
    let start_prop = get("DTSTART").ok_or_else(|| err(0, "VEVENT without DTSTART"))?;
    let start = decode_time_prop(start_prop, definitions, warnings)?;

    let end = if let Some(end_prop) = get("DTEND") {
        decode_time_prop(end_prop, definitions, warnings)?.wall
    } else if let Some(dur_prop) = get("DURATION") {
        let secs = parse_ics_duration(&dur_prop.value)
            .ok_or_else(|| err(dur_prop.line, format!("bad DURATION {:?}", dur_prop.value)))?;
        if secs < 0 {
            warnings.push(format!(
                "line {}: negative DURATION {:?}; imported as zero duration",
                dur_prop.line, dur_prop.value
            ));
            start.wall
        } else {
            start.wall.add_seconds(secs)
        }
    } else if start.date_only {
        start.wall.add_days(1) // RFC: date DTSTART defaults to 1 day
    } else {
        start.wall // RFC: date-time DTSTART defaults to zero duration
    };

    if let Some(p) = get("UID") {
        let uid = unescape_text(&p.value);
        if uid
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
        {
            return Err(err(
                p.line,
                "VEVENT UID carries control or invisible format characters",
            ));
        }
    }
    let mut event = Event::new(
        get("UID")
            .map(|p| unescape_text(&p.value))
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("imported-{fallback_uid}@crabby-calendar")),
        calendar_id,
        get("SUMMARY")
            .map(|p| sanitize_imported_text(&unescape_text(&p.value)))
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "(no title)".into()),
        start.wall,
        end,
    );
    if event.id.len() > 4_096 {
        return Err(err(0, "VEVENT UID exceeds 4096 bytes"));
    }
    if end < start.wall {
        warnings.push(format!(
            "event {:?} ends before it starts; imported as written",
            event.title
        ));
    }
    event.all_day = start.date_only;
    event.timezone = start.zone;
    event.uid = event.id.clone();
    if let Some(p) = get("RECURRENCE-ID") {
        // RFC 5545 section 3.2.13: RANGE=THISANDFUTURE replaces
        // the named occurrence and every later one (and the
        // component may carry its own RRULE for the tail).
        // THISANDPRIOR was dropped before RFC 5545 and any other
        // value is undefined; those import as a plain
        // single-occurrence override with a warning, never
        // silently as a future tail.
        if let Some(range) = p.param("RANGE") {
            if range.eq_ignore_ascii_case("THISANDFUTURE") {
                event.recurrence_id_range_future = true;
            } else {
                warnings.push(format!(
                    "line {}: RECURRENCE-ID;RANGE={range} is not supported; imported as a single-occurrence override, later occurrences keep the series fields",
                    p.line
                ));
            }
        }
        let decoded = decode_time_prop(p, definitions, warnings)?;
        event.recurrence_id = Some(decoded.wall);
        event.recurrence_id_timezone = decoded.zone;
        // Distinct internal id; uid stays the shared series UID.
        // A future tail gets its own suffix so it cannot collide
        // with a single override naming the same occurrence.
        event.id = if event.recurrence_id_range_future {
            format!(
                "{}#{}#future",
                event.uid,
                decoded.wall.epoch_seconds_as_utc()
            )
        } else {
            format!("{}#{}", event.uid, decoded.wall.epoch_seconds_as_utc())
        };
    }
    if let Some(p) = get("ORGANIZER") {
        let value = strip_mailto(&p.value);
        event.organizer = if valid_mailto_address(value) {
            value.to_string()
        } else if value.contains('@') {
            warnings.push(format!(
                "line {}: ORGANIZER address {:?} is not a valid mailto address; dropped",
                p.line, value
            ));
            p.param("CN")
                .map(|s| sanitize_imported_text(s))
                .unwrap_or_default()
        } else {
            p.param("CN")
                .map(|s| sanitize_imported_text(s))
                .unwrap_or_else(|| sanitize_imported_text(value))
        };
    }
    for p in props.iter().filter(|p| p.name == "CATEGORIES") {
        for item in split_unescaped_commas(&p.value) {
            let item = sanitize_imported_text(&unescape_text(item.trim()));
            if !item.is_empty() && event.categories.len() < 256 && !event.categories.contains(&item)
            {
                event.categories.push(item);
            }
        }
    }
    if let Some(p) = get("URL") {
        let url = p.value.trim();
        let scheme_ok = ["https://", "http://", "webcal://", "mailto:"]
            .iter()
            .any(|prefix| {
                url.len() >= prefix.len() && url[..prefix.len()].eq_ignore_ascii_case(prefix)
            });
        if scheme_ok
            && !url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format(c))
        {
            event.url = url.to_string();
        } else {
            warnings.push(format!(
                "line {}: URL {:?} is not an http/https/webcal/mailto URL without whitespace or format characters; dropped",
                p.line, url
            ));
        }
    }
    if let Some(p) = get("TRANSP") {
        match p.value.trim().to_ascii_uppercase().as_str() {
            "TRANSPARENT" => event.busy = false,
            "OPAQUE" => event.busy = true,
            other => warnings.push(format!(
                "line {}: unknown TRANSP {other:?}; treated as OPAQUE",
                p.line
            )),
        }
    }
    if let Some(p) = get("SEQUENCE") {
        match parse_rrule_int::<u32>(&p.value) {
            Some(n) => event.sequence = n,
            None => warnings.push(format!(
                "line {}: bad SEQUENCE {:?}; treated as 0",
                p.line, p.value
            )),
        }
    }
    if let Some(p) = get("DTSTAMP") {
        // RFC 5545: DTSTAMP is always a UTC date-time. A
        // floating/TZID/date form has no agreed instant, so it
        // is dropped with a warning rather than guessed at:
        // revision ordering (SEQUENCE, then DTSTAMP) must
        // never rest on an invented instant.
        match parse_ics_datetime(&p.value) {
            Some((dt, false, true)) if p.param("TZID").is_none() => event.dtstamp = Some(dt),
            _ => warnings.push(format!(
                "line {}: DTSTAMP {:?} is not a UTC date-time; ignored for revision ordering",
                p.line, p.value
            )),
        }
    }
    if let Some(p) = get("DESCRIPTION") {
        event.description = sanitize_imported_text(&unescape_text(&p.value));
    }
    if let Some(p) = get("LOCATION") {
        event.location = sanitize_imported_text(&unescape_text(&p.value));
    }
    if let Some(p) = get("STATUS") {
        event.status = match p.value.trim().to_ascii_uppercase().as_str() {
            "TENTATIVE" => EventStatus::Tentative,
            "CANCELLED" => EventStatus::Cancelled,
            "CONFIRMED" => EventStatus::Confirmed,
            other => {
                warnings.push(format!(
                    "line {}: unknown STATUS {other:?}; treated as CONFIRMED",
                    p.line
                ));
                EventStatus::Confirmed
            }
        };
    }
    for p in props.iter().filter(|p| p.name == "ATTENDEE") {
        let addr = strip_mailto(&p.value).to_string();
        // Keep the address when there is a valid one (it is what
        // an invitation needs); fall back to the display name.
        // An invalid @-carrying value is dropped with a warning,
        // never stored as an address another reader would parse
        // differently.
        let who = if valid_mailto_address(&addr) {
            addr
        } else if addr.contains('@') {
            warnings.push(format!(
                "line {}: ATTENDEE address {:?} is not a valid mailto address; dropped",
                p.line, addr
            ));
            p.param("CN")
                .map(|s| sanitize_imported_text(s))
                .unwrap_or_default()
        } else {
            p.param("CN")
                .map(|s| sanitize_imported_text(s))
                .unwrap_or_else(|| sanitize_imported_text(&addr))
        };
        if !who.is_empty() && event.attendees.len() < 5_000 && !event.attendees.contains(&who) {
            event.attendees.push(who.clone());
        }
        // Leap-15: keep the RSVP state instead of discarding
        // PARTSTAT at import (iTIP replies depend on it).
        if !who.is_empty() {
            if let Some(partstat) = p.param("PARTSTAT") {
                let partstat = partstat.trim().to_ascii_uppercase();
                if matches!(
                    partstat.as_str(),
                    "NEEDS-ACTION" | "ACCEPTED" | "DECLINED" | "TENTATIVE" | "DELEGATED"
                ) && partstat != "NEEDS-ACTION"
                    && event.attendee_partstats.len() < 5_000
                    && !event
                        .attendee_partstats
                        .iter()
                        .any(|(a, _)| a.eq_ignore_ascii_case(&who))
                {
                    event.attendee_partstats.push((who, partstat));
                }
            }
        }
    }
    if let Some(p) = get("RRULE") {
        match parse_rrule(&p.value, p.line) {
            Ok(mut rule) => {
                // UNTIL value type must match DTSTART (RFC 5545):
                // a date UNTIL on a date-time series (or the
                // reverse) is read as written, with a warning,
                // rather than silently shifting the last day.
                let until_is_date = p.value.split(';').any(|part| {
                    let part = part.trim().to_ascii_uppercase();
                    part.strip_prefix("UNTIL=").is_some_and(|v| v.len() == 8)
                });
                let has_until = rule.until.is_some();
                if has_until && until_is_date != start.date_only {
                    warnings.push(format!(
                        "line {}: RRULE UNTIL type does not match DTSTART type; read as written",
                        p.line
                    ));
                }
                // A UTC UNTIL (the form RFC 5545 requires with a TZID
                // DTSTART) names an instant: compare it in the
                // series' wall time, not as a wall time itself.
                let until_is_utc = p.value.split(';').any(|part| {
                    let part = part.trim().to_ascii_uppercase();
                    part.strip_prefix("UNTIL=")
                        .is_some_and(|v| v.ends_with('Z'))
                });
                if until_is_utc && !start.date_only {
                    if let Some(wall) = rule.until.and_then(|u| event.timezone.utc_to_wall(u)) {
                        rule.until = Some(wall);
                    }
                }
                event.recurrence = Some(rule);
            }
            Err(e) => warnings.push(format!(
                "{e}; event {:?} imported without recurrence",
                event.title
            )),
        }
    }
    for (name, target) in [("EXDATE", 0), ("RDATE", 1)] {
        for p in props.iter().filter(|p| p.name == name) {
            for item in p.value.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    warnings.push(format!("line {}: empty {name} value; skipped", p.line));
                    continue;
                }
                // RDATE can carry PERIOD values (start/end or
                // start/duration); validate the whole period
                // instead of silently taking the start.
                let item = match item.split_once('/') {
                    Some((period_start, period_rest)) => {
                        let start_ok = parse_ics_datetime(period_start).is_some();
                        let rest_ok = if period_rest.starts_with(['P', '-', '+']) {
                            parse_ics_duration(period_rest).is_some_and(|secs| secs > 0)
                        } else {
                            match (
                                parse_ics_datetime(period_start),
                                parse_ics_datetime(period_rest),
                            ) {
                                (Some((start_dt, _, _)), Some((end_dt, _, _))) => end_dt > start_dt,
                                _ => false,
                            }
                        };
                        if name != "RDATE" || !start_ok || !rest_ok {
                            warnings.push(format!(
                                "line {}: malformed {name} period {item:?}; skipped",
                                p.line
                            ));
                            continue;
                        }
                        period_start
                    }
                    None => item,
                };
                let single = Prop {
                    line: p.line,
                    name: p.name.clone(),
                    params: p
                        .params
                        .iter()
                        .filter(|(k, v)| !(k == "VALUE" && v.eq_ignore_ascii_case("PERIOD")))
                        .cloned()
                        .collect(),
                    value: item.to_string(),
                };
                let mut decoded = decode_time_prop(&single, definitions, warnings)?;
                // A zoned EXDATE/RDATE names an instant;
                // occurrences are wall times in the DTSTART
                // zone, so convert into that frame (UTC form
                // and foreign TZID alike: EXDATE;TZID=Europe/
                // London:14:00 must exclude the 09:00 New York
                // occurrence it names). Floating values are
                // already in the series frame. When the frames
                // cannot be related the value is kept as
                // written and simply will not match.
                if !start.date_only && decoded.zone.kind != TzKind::Floating {
                    if let Some(wall) =
                        absolute_trigger_wall(decoded.wall, &decoded.zone, &event.timezone)
                    {
                        decoded.wall = wall;
                    }
                }
                if target == 0 {
                    event.exdates.push(decoded.wall);
                } else {
                    event.rdates.push(decoded.wall);
                }
            }
        }
    }
    for list in [&mut event.exdates, &mut event.rdates] {
        list.sort();
        list.dedup();
        if list.len() > 10_000 {
            warnings
                .push("event has more than 10000 EXDATE/RDATE values; extra values dropped".into());
            list.truncate(10_000);
        }
    }
    for alarm in alarms {
        let action = match alarm.iter().find(|p| p.name == "ACTION") {
            Some(p)
                if matches!(
                    p.value.trim().to_ascii_uppercase().as_str(),
                    "DISPLAY" | "EMAIL" | "AUDIO"
                ) =>
            {
                ReminderAction::from_ics_name(&p.value)
            }
            Some(p) => {
                warnings.push(format!(
                    "line {}: unknown VALARM ACTION {:?}; reminder skipped",
                    p.line, p.value
                ));
                continue;
            }
            None => ReminderAction::Display,
        };
        if let Some(trigger) = alarm.iter().find(|p| p.name == "TRIGGER") {
            if let Some(trigger) = parse_trigger(trigger, &event, definitions, warnings) {
                // REPEAT/DURATION only mean anything on an alarm
                // that actually fires; parse them after the
                // trigger so a skipped trigger does not also
                // produce a misleading "fires once" warning.
                let repeat = parse_alarm_repeat(alarm, warnings);
                event.reminders.push(Reminder {
                    trigger,
                    action,
                    repeat,
                });
            }
        }
    }
    Ok(event)
}

/// Resolve VALARM `REPEAT` + `DURATION` (RFC 5545
/// §3.8.6.2/§3.8.6.3) to a [`ReminderRepeat`]: `REPEAT` counts
/// the additional firings after the initial trigger, `DURATION`
/// is the (positive) interval between successive firings. The
/// RFC requires the two together, so either one alone — like a
/// duplicate, a negative/non-integer count, or a non-positive or
/// unparseable interval — warns and returns `None` (the alarm
/// fires once at its trigger), never inventing the missing or
/// broken half. A count above [`MAX_REMINDER_REPEATS`] warns and
/// is capped there instead of expanding without bound.
fn parse_alarm_repeat(alarm: &[Prop], warnings: &mut Vec<String>) -> Option<ReminderRepeat> {
    let repeats: Vec<&Prop> = alarm.iter().filter(|p| p.name == "REPEAT").collect();
    let durations: Vec<&Prop> = alarm.iter().filter(|p| p.name == "DURATION").collect();
    if repeats.is_empty() && durations.is_empty() {
        return None;
    }
    if repeats.len() > 1 || durations.len() > 1 {
        let line = repeats
            .get(1)
            .or_else(|| durations.get(1))
            .map(|p| p.line)
            .unwrap_or(0);
        warnings.push(format!(
            "line {line}: duplicate VALARM REPEAT/DURATION; reminder fires once"
        ));
        return None;
    }
    let (Some(repeat_prop), Some(duration_prop)) = (repeats.first(), durations.first()) else {
        if let Some(p) = repeats.first() {
            warnings.push(format!(
                "line {}: VALARM REPEAT without DURATION is invalid (RFC 5545 requires both); reminder fires once",
                p.line
            ));
        } else if let Some(p) = durations.first() {
            warnings.push(format!(
                "line {}: VALARM DURATION without REPEAT is invalid (RFC 5545 requires both); reminder fires once",
                p.line
            ));
        }
        return None;
    };
    // REPEAT is a non-negative integer (additional firings).
    let raw_count = repeat_prop.value.trim();
    let digits = raw_count.strip_prefix('+').unwrap_or(raw_count);
    let count: u32 = if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        match digits.parse::<u64>() {
            Ok(n) if n <= u64::from(MAX_REMINDER_REPEATS) => n as u32,
            _ => {
                warnings.push(format!(
                    "line {}: VALARM REPEAT {raw_count:?} exceeds the cap of {MAX_REMINDER_REPEATS}; repeats capped there",
                    repeat_prop.line
                ));
                MAX_REMINDER_REPEATS
            }
        }
    } else {
        warnings.push(format!(
            "line {}: invalid VALARM REPEAT {raw_count:?} (want a non-negative integer); reminder fires once",
            repeat_prop.line
        ));
        return None;
    };
    let Some(interval_seconds) = parse_ics_duration(&duration_prop.value) else {
        warnings.push(format!(
            "line {}: unparseable VALARM DURATION {:?}; reminder fires once",
            duration_prop.line, duration_prop.value
        ));
        return None;
    };
    if interval_seconds <= 0 {
        warnings.push(format!(
            "line {}: VALARM DURATION {:?} is not a positive interval; reminder fires once",
            duration_prop.line, duration_prop.value
        ));
        return None;
    }
    if interval_seconds > MAX_REMINDER_REPEAT_INTERVAL_SECONDS {
        warnings.push(format!(
            "line {}: VALARM DURATION {:?} exceeds the maximum repeat interval; reminder fires once",
            duration_prop.line, duration_prop.value
        ));
        return None;
    }
    Some(ReminderRepeat {
        count,
        interval_seconds,
    })
}

/// Resolve one VALARM `TRIGGER` to a model [`ReminderTrigger`].
///
/// Relative durations keep their historical conversion to
/// start-relative minutes (`RELATED=END` converts through the
/// event duration). Absolute date-times (`VALUE=DATE-TIME`, or a
/// bare date-time value from producers that omit the parameter)
/// are preserved as the single instant they name — wall time plus
/// its zone (UTC for `Z`, the `TZID=` zone, floating otherwise),
/// seconds included — *not* differenced into a per-occurrence
/// offset, so a recurring event does not repeat the alarm at the
/// first occurrence's offset. An absolute instant that cannot be
/// related to the event's frame (a UTC/resolvable-`TZID` instant
/// against a floating or unresolved-zone DTSTART, or an unresolved
/// trigger zone differing from the event zone) is skipped with a
/// warning rather than guessed; a floating trigger is read as wall
/// time in the event's zone, and an unresolved-`TZID` trigger
/// naming the event's zone shares its frame exactly. Malformed
/// values warn and skip, never abort the import.
fn parse_trigger(
    trigger: &Prop,
    event: &Event,
    definitions: &TzDefinitions,
    warnings: &mut Vec<String>,
) -> Option<ReminderTrigger> {
    let value_kind = trigger.param("VALUE").map(|v| v.to_ascii_uppercase());
    match value_kind.as_deref() {
        None | Some("DURATION") | Some("DATE-TIME") => {}
        Some(other) => {
            warnings.push(format!(
                "line {}: unsupported TRIGGER VALUE={other}; reminder skipped",
                trigger.line
            ));
            return None;
        }
    }
    if value_kind.as_deref() != Some("DATE-TIME") {
        if let Some(secs) = parse_ics_duration(&trigger.value) {
            // TRIGGER:-PT15M = 15 min before start. A trigger
            // relative to END is converted to start-relative
            // using this event's duration.
            let related_end = match trigger.param("RELATED") {
                None => false,
                Some(v) if v.eq_ignore_ascii_case("START") => false,
                Some(v) if v.eq_ignore_ascii_case("END") => true,
                Some(v) => {
                    warnings.push(format!(
                        "line {}: unknown TRIGGER RELATED={v:?}; reminder skipped",
                        trigger.line
                    ));
                    return None;
                }
            };
            let minutes_before = if related_end {
                // Fire time = end + secs = start + duration + secs,
                // so minutes_before = -(duration + secs) / 60.
                // (TRIGGER;RELATED=END:-PT15M on a 1h event fires
                // 45 min after start: minutes_before = -45.)
                -(event.duration_seconds() + secs) / 60
            } else {
                -secs / 60
            };
            if minutes_before.abs() > crate::model::MAX_REMINDER_LEAD_MINUTES {
                warnings.push(format!(
                    "line {}: TRIGGER lead of {minutes_before} minutes exceeds the {}-minute bound; reminder skipped",
                    trigger.line,
                    crate::model::MAX_REMINDER_LEAD_MINUTES
                ));
                return None;
            }
            return Some(ReminderTrigger::Relative { minutes_before });
        }
        if value_kind.as_deref() == Some("DURATION") {
            warnings.push(format!(
                "line {}: unparseable TRIGGER {:?}; reminder skipped",
                trigger.line, trigger.value
            ));
            return None;
        }
    }
    // Absolute date-time trigger: one instant, preserved as-is.
    let Some((wall, date_only, is_utc)) = parse_ics_datetime(&trigger.value) else {
        warnings.push(format!(
            "line {}: unparseable TRIGGER {:?}; reminder skipped",
            trigger.line, trigger.value
        ));
        return None;
    };
    if date_only {
        warnings.push(format!(
            "line {}: absolute TRIGGER {:?} has no time of day; reminder skipped",
            trigger.line, trigger.value
        ));
        return None;
    }
    if trigger.param("RELATED").is_some() {
        warnings.push(format!(
            "line {}: RELATED ignored for absolute TRIGGER",
            trigger.line
        ));
    }
    let timezone = if is_utc {
        TimeZone::utc()
    } else if let Some(tzid) = trigger.param("TZID") {
        // No unresolved warning here: parse_trigger reports its
        // own, more specific skip reason below.
        match lookup_definition(definitions, tzid) {
            Some(definition) => TimeZone::vtimezone_defined(definition.clone()),
            None => TimeZone::named(tzid),
        }
    } else {
        TimeZone::floating()
    };
    if absolute_trigger_wall(wall, &timezone, &event.timezone).is_none() {
        if timezone.kind == TzKind::NamedUnresolved {
            warnings.push(format!(
                "line {}: absolute TRIGGER timezone {:?} is unresolved and differs from the event zone {:?}; reminder skipped",
                trigger.line, timezone.id, event.timezone.id
            ));
        } else {
            warnings.push(format!(
                "line {}: absolute TRIGGER cannot be related to a DTSTART in {} zone {:?}; reminder skipped",
                trigger.line,
                if event.timezone.kind == TzKind::Floating {
                    "floating"
                } else {
                    "unresolved"
                },
                event.timezone.id
            ));
        }
        return None;
    }
    Some(ReminderTrigger::Absolute { at: wall, timezone })
}

/// Fold a content line to <= 75 octets per RFC 5545, never splitting
/// a UTF-8 character. Continuation lines start with one space.
fn fold_line(line: &str, out: &mut String) {
    let mut first = true;
    let mut rest = line;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

fn push_prop(out: &mut String, line: String) {
    fold_line(&line, out);
}

/// `DTSTART` / `DTEND` / `EXDATE` style property for a wall time in
/// the event's zone. UTC zones write the `Z` form; fixed/named zones
/// write `TZID=`; floating writes bare local time; all-day writes
/// `VALUE=DATE`.
fn time_prop(name: &str, wall: DateTime, event: &Event) -> String {
    if event.all_day {
        format!("{name};VALUE=DATE:{}", format_ics_date(wall.date))
    } else {
        match event.timezone.kind {
            TzKind::Utc => format!("{name}:{}", format_ics_datetime(wall, true)),
            TzKind::Floating => format!("{name}:{}", format_ics_datetime(wall, false)),
            TzKind::FixedOffset
            | TzKind::NamedResolved
            | TzKind::VTimeZoneDefined
            | TzKind::NamedUnresolved => {
                format!(
                    "{name};TZID={}:{}",
                    quoted_tzid(&event.timezone.id),
                    format_ics_datetime(wall, false)
                )
            }
        }
    }
}

/// Param values containing ':' (UTC+05:30) must be quoted.
/// The id is caret-encoded first (RFC 6868) so a stored TZID
/// containing a quote, newline or control can never break out
/// of the parameter and inject ICS lines on export.
fn quoted_tzid(id: &str) -> String {
    let encoded = caret_encode(id);
    if encoded.contains([':', ';', ',']) {
        format!("\"{encoded}\"")
    } else {
        encoded
    }
}

/// `CN=` parameter value: caret-encoded and quoted when it
/// carries parameter delimiters, so a display name with `;`,
/// `:` or a newline round-trips as data, not structure.
fn cn_param(name: &str) -> String {
    let encoded = caret_encode(name);
    if encoded.contains([':', ';', ',']) {
        format!("\"{encoded}\"")
    } else {
        encoded
    }
}

/// `TRIGGER` property for one reminder. Relative triggers export
/// as durations; absolute triggers export as `VALUE=DATE-TIME` in
/// their stored form (UTC `Z`, `TZID=`, or floating), so an
/// imported absolute alarm round-trips as the same single instant
/// instead of becoming a per-occurrence offset.
fn trigger_prop(reminder: &Reminder) -> String {
    match &reminder.trigger {
        ReminderTrigger::Relative { minutes_before } => {
            format!("TRIGGER:{}", format_ics_duration(-minutes_before * 60))
        }
        ReminderTrigger::Absolute { at, timezone } => match timezone.kind {
            TzKind::Utc => format!("TRIGGER;VALUE=DATE-TIME:{}", format_ics_datetime(*at, true)),
            TzKind::Floating => format!(
                "TRIGGER;VALUE=DATE-TIME:{}",
                format_ics_datetime(*at, false)
            ),
            TzKind::FixedOffset
            | TzKind::NamedResolved
            | TzKind::VTimeZoneDefined
            | TzKind::NamedUnresolved => {
                format!(
                    "TRIGGER;VALUE=DATE-TIME;TZID={}:{}",
                    quoted_tzid(&timezone.id),
                    format_ics_datetime(*at, false)
                )
            }
        },
    }
}

/// Serialise one `VTIMEZONE` component (CRLF lines, folded).
/// Observances keep their `DTSTART` / `RRULE` / `RDATE` / `EXDATE`
/// onset rules and second-precision offsets, so a definition
/// round-trips through [`parse_ics`] unchanged.
pub fn write_vtimezone(definition: &VTimeZone) -> String {
    let mut out = String::new();
    push_prop(&mut out, "BEGIN:VTIMEZONE".into());
    push_prop(&mut out, format!("TZID:{}", escape_text(&definition.tzid)));
    if let Some(modified) = definition.last_modified {
        push_prop(
            &mut out,
            format!("LAST-MODIFIED:{}", format_ics_datetime(modified, true)),
        );
    }
    for observance in &definition.observances {
        push_prop(&mut out, format!("BEGIN:{}", observance.kind.ics_name()));
        push_prop(
            &mut out,
            format!("DTSTART:{}", format_ics_datetime(observance.dtstart, false)),
        );
        if let Some(rule) = &observance.rrule {
            push_prop(&mut out, format!("RRULE:{}", format_rrule(rule)));
        }
        for rdate in &observance.rdates {
            push_prop(
                &mut out,
                format!("RDATE:{}", format_ics_datetime(*rdate, false)),
            );
        }
        for exdate in &observance.exdates {
            push_prop(
                &mut out,
                format!("EXDATE:{}", format_ics_datetime(*exdate, false)),
            );
        }
        push_prop(
            &mut out,
            format!(
                "TZOFFSETFROM:{}",
                format_utc_offset(observance.offset_from_seconds)
            ),
        );
        push_prop(
            &mut out,
            format!(
                "TZOFFSETTO:{}",
                format_utc_offset(observance.offset_to_seconds)
            ),
        );
        for name in &observance.names {
            push_prop(&mut out, format!("TZNAME:{}", escape_text(name)));
        }
        push_prop(&mut out, format!("END:{}", observance.kind.ics_name()));
    }
    push_prop(&mut out, "END:VTIMEZONE".into());
    out
}

/// Parse a standalone `VTIMEZONE` component (as written by
/// [`write_vtimezone`]); used by the local store, which persists
/// definitions in this exact text form so the two formats cannot
/// drift. Warnings from a malformed definition become the error.
pub fn parse_vtimezone(text: &str) -> Result<VTimeZone, IcsError> {
    let lines = unfold(text)?;
    let mut warnings = Vec::new();
    let mut definitions = scan_vtimezones(&lines, &mut warnings)?;
    if definitions.len() != 1 {
        return Err(err(
            0,
            format!(
                "expected exactly one VTIMEZONE, found {}{}",
                definitions.len(),
                if warnings.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", warnings.join("; "))
                }
            ),
        ));
    }
    Ok(definitions.remove(0))
}

/// RFC 5546 revision ordering: SEQUENCE first, DTSTAMP (when
/// both revisions carry one) second. True when `incoming`
/// supersedes or equals `existing`; an equal-SEQUENCE copy
/// stamped earlier is an older revision, not an update.
pub fn revision_supersedes(incoming: &Event, existing: &Event) -> bool {
    if incoming.sequence != existing.sequence {
        return incoming.sequence > existing.sequence;
    }
    match (incoming.dtstamp, existing.dtstamp) {
        (Some(a), Some(b)) => a >= b,
        _ => true,
    }
}

/// True when `incoming` is strictly older than `existing`
/// under [`revision_supersedes`] ordering.
pub fn revision_is_stale(incoming: &Event, existing: &Event) -> bool {
    !revision_supersedes(incoming, existing)
}

/// Outcome of merging an ICS import into an existing store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub calendar_id: String,
    pub calendar_created: bool,
    pub added: usize,
    /// Same UID already present: the imported copy replaces
    /// the local one (ICS import is an explicit user action).
    pub updated: usize,
    pub warnings: Vec<String>,
}

/// Merge a parsed ICS document into `store`: the imported
/// calendar is created if missing (matched by id, then by
/// case-insensitive name), events are added or replace the
/// same-UID local copy in that calendar. Events whose UID
/// exists in a *different* local calendar are reported as a
/// warning and skipped, never silently moved.
pub fn merge_import(store: &mut CalendarStore, import: IcsImport) -> MergeReport {
    let mut report = MergeReport {
        warnings: import.warnings.clone(),
        ..MergeReport::default()
    };
    // Plan first, apply second: decide the target calendar and
    // every add/update/skip against the store as it stands, so
    // the merge never half-applies and then discovers a problem,
    // and a duplicate id inside the import itself is resolved
    // (highest SEQUENCE wins, as with duplicate overrides in
    // parse_ics) instead of the second copy silently replacing
    // the first and being counted as an update.
    let (target_id, create_calendar) = if store.calendar(&import.calendar.id).is_some() {
        (import.calendar.id.clone(), false)
    } else if let Some(existing) = store
        .calendars
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(&import.calendar.name))
    {
        (existing.id.clone(), false)
    } else {
        (import.calendar.id.clone(), true)
    };
    report.calendar_id = target_id.clone();
    report.calendar_created = create_calendar;

    let mut planned: Vec<Event> = Vec::new();
    let mut planned_index: HashMap<String, usize> = HashMap::new();
    for mut event in import.events {
        for problem in event.validate() {
            report
                .warnings
                .push(format!("imported {:?}: {problem}", event.title));
        }
        if store
            .events
            .iter()
            .any(|e| e.uid() == event.uid() && e.calendar_id != target_id)
        {
            report.warnings.push(format!(
                "skipped {:?}: UID already exists in another calendar",
                event.title
            ));
            continue;
        }
        event.calendar_id = target_id.clone();
        match planned_index.get(&event.id) {
            Some(&idx) => {
                report.warnings.push(format!(
                    "duplicate event {:?} in one import; kept the highest SEQUENCE revision",
                    event.title
                ));
                if revision_supersedes(&event, &planned[idx]) {
                    planned[idx] = event;
                }
            }
            None => {
                planned_index.insert(event.id.clone(), planned.len());
                planned.push(event);
            }
        }
    }

    if create_calendar {
        store.add_calendar(import.calendar.clone());
    }
    for event in planned {
        if store.event(&event.id).is_some() {
            report.updated += 1;
        } else {
            report.added += 1;
        }
        store.add_event(event);
    }
    report
}

/// Serialise one calendar + its events to an ICS document.
/// `dtstamp` is written as each event's DTSTAMP (pass "now" in UTC).
pub fn write_ics(calendar: &Calendar, events: &[Event], dtstamp_utc: DateTime) -> String {
    write_ics_method(calendar, events, dtstamp_utc, None)
}

/// Serialise one event as an iTIP invitation (`METHOD:REQUEST`)
/// with its attendees. This only *builds* the invitation
/// document; nothing is sent — there is no mail transport in
/// this crate, and no ORGANIZER identity is configured, so a
/// sender must add one before actually sending.
pub fn write_invitation_ics(calendar: &Calendar, event: &Event, dtstamp_utc: DateTime) -> String {
    write_ics_method(
        calendar,
        std::slice::from_ref(event),
        dtstamp_utc,
        Some("REQUEST"),
    )
}

fn write_ics_method(
    calendar: &Calendar,
    events: &[Event],
    dtstamp_utc: DateTime,
    method: Option<&str>,
) -> String {
    let mut out = String::new();
    push_prop(&mut out, "BEGIN:VCALENDAR".into());
    push_prop(&mut out, "VERSION:2.0".into());
    push_prop(&mut out, "PRODID:-//Crabby Calendar//EN".into());
    if let Some(method) = method {
        push_prop(&mut out, format!("METHOD:{method}"));
    }
    push_prop(
        &mut out,
        format!("X-WR-CALNAME:{}", escape_text(&calendar.name)),
    );
    // VTIMEZONE for every definition-carrying zone the exported
    // events (or their absolute reminders) reference, once per
    // TZID, before the events that use them.
    let mut emitted: Vec<&str> = Vec::new();
    for event in events.iter().filter(|e| e.calendar_id == calendar.id) {
        let mut zones = vec![&event.timezone];
        for reminder in &event.reminders {
            if let ReminderTrigger::Absolute { timezone, .. } = &reminder.trigger {
                zones.push(timezone);
            }
        }
        for zone in zones {
            if let Some(definition) = &zone.vtimezone {
                if !emitted.contains(&definition.tzid.as_str()) {
                    emitted.push(definition.tzid.as_str());
                    out.push_str(&write_vtimezone(definition));
                }
            } else if zone.kind == TzKind::NamedResolved && zone.id != "UTC" {
                // Leap-29: Crabby-created named-zone events
                // carry a generated VTIMEZONE so strict
                // importers never guess the DST rules.
                if !emitted.contains(&zone.id.as_str()) {
                    if let Some(definition) = crate::tz_generate::generate_vtimezone(&zone.id) {
                        emitted.push(zone.id.as_str());
                        out.push_str(&write_vtimezone(&definition));
                    }
                }
            }
        }
    }
    for event in events.iter().filter(|e| e.calendar_id == calendar.id) {
        push_prop(&mut out, "BEGIN:VEVENT".into());
        push_prop(&mut out, format!("UID:{}", escape_text(event.uid())));
        push_prop(
            &mut out,
            format!("DTSTAMP:{}", format_ics_datetime(dtstamp_utc, true)),
        );
        if let Some(rid) = event.recurrence_id {
            // RECURRENCE-ID in its own preserved zone form,
            // with RANGE=THISANDFUTURE for a future tail.
            let mut probe = event.clone();
            probe.timezone = event.recurrence_id_timezone.clone();
            let name = if event.recurrence_id_range_future {
                "RECURRENCE-ID;RANGE=THISANDFUTURE"
            } else {
                "RECURRENCE-ID"
            };
            push_prop(&mut out, time_prop(name, rid, &probe));
        }
        push_prop(&mut out, time_prop("DTSTART", event.start, event));
        push_prop(&mut out, time_prop("DTEND", event.end, event));
        push_prop(&mut out, format!("SUMMARY:{}", escape_text(&event.title)));
        if !event.description.is_empty() {
            push_prop(
                &mut out,
                format!("DESCRIPTION:{}", escape_text(&event.description)),
            );
        }
        if !event.location.is_empty() {
            push_prop(
                &mut out,
                format!("LOCATION:{}", escape_text(&event.location)),
            );
        }
        match event.status {
            EventStatus::Tentative => push_prop(&mut out, "STATUS:TENTATIVE".into()),
            EventStatus::Cancelled => push_prop(&mut out, "STATUS:CANCELLED".into()),
            EventStatus::Confirmed => {}
        }
        if !event.organizer.is_empty() {
            if event.organizer.contains('@') {
                push_prop(
                    &mut out,
                    format!("ORGANIZER:mailto:{}", sanitize_uri(&event.organizer)),
                );
            } else {
                push_prop(
                    &mut out,
                    format!("ORGANIZER;CN={}:", cn_param(&event.organizer)),
                );
            }
        }
        for attendee in &event.attendees {
            let partstat = event
                .attendee_partstats
                .iter()
                .find(|(a, _)| a.eq_ignore_ascii_case(attendee))
                .map(|(_, p)| p.as_str());
            let partstat_param = match partstat {
                Some(p) if matches!(p, "ACCEPTED" | "DECLINED" | "TENTATIVE" | "DELEGATED") => {
                    format!(";PARTSTAT={p}")
                }
                _ => String::new(),
            };
            if attendee.contains('@') {
                push_prop(
                    &mut out,
                    format!("ATTENDEE{partstat_param}:mailto:{}", sanitize_uri(attendee)),
                );
            } else {
                push_prop(
                    &mut out,
                    format!("ATTENDEE;CN={}{partstat_param}:", cn_param(attendee)),
                );
            }
        }
        if !event.categories.is_empty() {
            push_prop(
                &mut out,
                format!(
                    "CATEGORIES:{}",
                    event
                        .categories
                        .iter()
                        .map(|c| escape_text(c))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            );
        }
        if !event.url.is_empty() {
            push_prop(&mut out, format!("URL:{}", sanitize_uri(&event.url)));
        }
        if !event.busy {
            push_prop(&mut out, "TRANSP:TRANSPARENT".into());
        }
        if event.sequence > 0 {
            push_prop(&mut out, format!("SEQUENCE:{}", event.sequence));
        }
        if let Some(rule) = &event.recurrence {
            push_prop(
                &mut out,
                format!("RRULE:{}", format_rrule_for_event(rule, event)),
            );
        }
        // Sorted, deduplicated EXDATE/RDATE on export regardless
        // of stored order, so re-export is stable.
        let mut exdates = event.exdates.clone();
        exdates.sort();
        exdates.dedup();
        for ex in &exdates {
            // One EXDATE property per value keeps the zone params
            // simple and unambiguous.
            push_prop(&mut out, time_prop("EXDATE", *ex, event));
        }
        let mut rdates = event.rdates.clone();
        rdates.sort();
        rdates.dedup();
        for rd in &rdates {
            push_prop(&mut out, time_prop("RDATE", *rd, event));
        }
        for reminder in &event.reminders {
            push_prop(&mut out, "BEGIN:VALARM".into());
            push_prop(&mut out, format!("ACTION:{}", reminder.action.ics_name()));
            push_prop(&mut out, trigger_prop(reminder));
            // REPEAT + DURATION always together (RFC 5545), and
            // only for a schedule that actually re-fires as
            // modelled: the count is capped to what expansion
            // will do, and an invalid interval — non-positive or
            // past the cap (fires once, validate() reports it) —
            // exports as a plain alarm rather than ICS that
            // re-import would warn about and drop.
            if let Some(repeat) = reminder.repeat {
                if ReminderRepeat::interval_in_range(repeat.interval_seconds) {
                    push_prop(
                        &mut out,
                        format!("REPEAT:{}", repeat.count.min(MAX_REMINDER_REPEATS)),
                    );
                    push_prop(
                        &mut out,
                        format!("DURATION:{}", format_ics_duration(repeat.interval_seconds)),
                    );
                }
            }
            push_prop(
                &mut out,
                format!("DESCRIPTION:{}", escape_text(&event.title)),
            );
            push_prop(&mut out, "END:VALARM".into());
        }
        push_prop(&mut out, "END:VEVENT".into());
    }
    push_prop(&mut out, "END:VCALENDAR".into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Weekday;
    use crate::model::WeekdayRule;

    fn d(y: i32, m: u32, day: u32) -> Date {
        Date::new(y, m, day).unwrap()
    }

    const SAMPLE: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Example//EN\r\n\
X-WR-CALNAME:Work\\, Main\r\n\
BEGIN:VEVENT\r\n\
UID:standup-1@example.com\r\n\
DTSTAMP:20261201T120000Z\r\n\
DTSTART;TZID=America/New_York:20261214T093000\r\n\
DTEND;TZID=America/New_York:20261214T094500\r\n\
SUMMARY:Team standup\\; daily sync\r\n\
DESCRIPTION:Notes\\nBring updates\r\n\
LOCATION:Room 4\\, Building B\r\n\
RRULE:FREQ=WEEKLY;BYDAY=MO,WE,FR;UNTIL=20261225T235959\r\n\
EXDATE;TZID=America/New_York:20261223T093000\r\n\
BEGIN:VALARM\r\n\
ACTION:DISPLAY\r\n\
TRIGGER:-PT10M\r\n\
END:VALARM\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:holiday-1@example.com\r\n\
DTSTART;VALUE=DATE:20261225\r\n\
DTEND;VALUE=DATE:20261226\r\n\
SUMMARY:Christmas Day\r\n\
END:VEVENT\r\n\
BEGIN:VEVENT\r\n\
UID:flight-1@example.com\r\n\
DTSTART:20261218T140000Z\r\n\
DURATION:PT2H30M\r\n\
SUMMARY:Flight to Chicago\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    #[test]
    fn parse_sample() {
        let imp = parse_ics(SAMPLE, "work", "Fallback", "#1E3A5F").unwrap();
        assert_eq!(imp.calendar.name, "Work, Main");
        assert_eq!(imp.events.len(), 3);
        let standup = &imp.events[0];
        assert_eq!(standup.title, "Team standup; daily sync");
        assert_eq!(standup.description, "Notes\nBring updates");
        assert_eq!(standup.location, "Room 4, Building B");
        assert_eq!(standup.timezone.id, "America/New_York");
        // America/New_York is in the embedded table: resolved, no warning.
        assert_eq!(standup.timezone.kind, TzKind::NamedResolved);
        assert!(!imp.warnings.iter().any(|w| w.contains("unresolved")));
        let rule = standup.recurrence.as_ref().unwrap();
        assert_eq!(rule.freq, Frequency::Weekly);
        assert_eq!(rule.by_weekday.len(), 3);
        assert_eq!(standup.exdates.len(), 1);
        assert_eq!(standup.reminders, vec![Reminder::display(10)]);
        // Expansion honours EXDATE (Dec 23 removed).
        let occ = standup.occurrences_between(
            DateTime::midnight(d(2026, 12, 1)),
            DateTime::midnight(d(2027, 1, 10)),
        );
        assert_eq!(occ.len(), 5);

        let holiday = &imp.events[1];
        assert!(holiday.all_day);
        assert_eq!(holiday.end.iso(), "2026-12-26 00:00");

        let flight = &imp.events[2];
        assert_eq!(flight.timezone.kind, TzKind::Utc);
        assert_eq!(flight.end.iso(), "2026-12-18 16:30");
    }

    #[test]
    fn round_trip() {
        let imp = parse_ics(SAMPLE, "work", "Fallback", "#1E3A5F").unwrap();
        let stamp = DateTime::at(d(2026, 12, 15), 12, 0);
        let text = write_ics(&imp.calendar, &imp.events, stamp);
        assert!(text.contains("\r\n"));
        assert!(text.lines().all(|l| l.len() <= 75));
        let imp2 = parse_ics(&text, "work", "Fallback", "#1E3A5F").unwrap();
        assert_eq!(imp2.calendar.name, imp.calendar.name);
        assert_eq!(imp2.events.len(), imp.events.len());
        for (a, b) in imp.events.iter().zip(&imp2.events) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.title, b.title);
            assert_eq!(a.start, b.start);
            assert_eq!(a.end, b.end);
            assert_eq!(a.all_day, b.all_day);
            assert_eq!(a.timezone, b.timezone);
            assert_eq!(a.recurrence, b.recurrence);
            assert_eq!(a.exdates, b.exdates);
            assert_eq!(a.reminders, b.reminders);
            assert_eq!(a.location, b.location);
        }
    }

    #[test]
    fn fixed_offset_and_floating_round_trip() {
        let cal = Calendar::new("c", "Personal", "#F06423");
        let mut e = Event::new(
            "e1",
            "c",
            "Call with family, long title that should fold across lines in the exported file for sure",
            DateTime::at(d(2026, 12, 20), 19, 0),
            DateTime::at(d(2026, 12, 20), 20, 0),
        );
        e.timezone = TimeZone::fixed(330);
        e.reminders = vec![Reminder::display(1440)];
        let mut r = RecurrenceRule::every(Frequency::Monthly, 1);
        r.by_weekday = vec![WeekdayRule::nth(-1, Weekday::Fri)];
        e.recurrence = Some(r);
        let text = write_ics(&cal, &[e], DateTime::at(d(2026, 12, 15), 0, 0));
        assert!(text.contains("TZID=\"UTC+05:30\":"));
        assert!(text.contains("TRIGGER:-P1D"));
        assert!(text.contains("BYDAY=-1FR"));
        assert!(text.lines().all(|l| l.len() <= 75), "{text}");
        let imp = parse_ics(&text, "c", "Personal", "#F06423").unwrap();
        assert_eq!(imp.events[0].timezone, TimeZone::fixed(330));
        assert_eq!(imp.events[0].reminders, vec![Reminder::display(1440)]);
        assert!(imp.events[0].title.starts_with("Call with family"));
    }

    #[test]
    fn durations_and_errors() {
        assert_eq!(parse_ics_duration("-PT15M"), Some(-900));
        assert_eq!(parse_ics_duration("P1DT2H"), Some(93_600));
        assert_eq!(parse_ics_duration("P2W"), Some(1_209_600));
        assert_eq!(parse_ics_duration("PT0S"), Some(0));
        assert_eq!(parse_ics_duration("nonsense"), None);
        // Absurd magnitudes overflow-check to None, never wrap.
        assert_eq!(parse_ics_duration("P999999999999999999D"), None);
        assert_eq!(parse_ics_duration("P999999999999999999W"), None);
        assert_eq!(format_ics_duration(-900), "-PT15M");
        assert_eq!(format_ics_duration(86_400), "P1D");
        assert_eq!(format_ics_duration(5400), "PT1H30M");
        assert!(parse_ics("not a calendar", "c", "X", "#000000").is_err());
        // Unsupported RRULE part: event still imports, with a warning.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:u1\nDTSTART:20261215T090000\nSUMMARY:X\nRRULE:FREQ=YEARLY;BYEASTER=1\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert_eq!(imp.events.len(), 1);
        assert!(imp.events[0].recurrence.is_none());
        assert!(imp.warnings.iter().any(|w| w.contains("BYEASTER")));
    }

    #[test]
    fn by_set_pos_import_expand_and_round_trip() {
        // Last weekday of the month, as Outlook/Google export it.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:payroll\n\
                   DTSTART:20261231T090000\nDTEND:20261231T100000\nSUMMARY:Payroll\n\
                   RRULE:FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let rule = imp.events[0].recurrence.as_ref().unwrap();
        assert_eq!(rule.by_set_pos, vec![-1]);
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 6, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec!["2026-12-31 09:00", "2027-01-29 09:00", "2027-02-26 09:00"]
        );
        // Export writes BYSETPOS back and re-import is identical.
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("BYSETPOS=-1"), "{text}");
        let imp2 = parse_ics(&text, "c", "X", "#000000").unwrap();
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
        // format/parse are inverses for multi-position rules too.
        let r = parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE,FR;BYSETPOS=1,-1", 1).unwrap();
        assert_eq!(format_rrule(&r), "FREQ=WEEKLY;BYDAY=MO,WE,FR;BYSETPOS=1,-1");
        // Malformed positions are errors, never silently dropped:
        // zero, out of the RFC range, and non-numeric.
        for bad in [
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=367",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-367",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=last",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=",
            "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1,,2",
        ] {
            assert!(parse_rrule(bad, 7).is_err(), "{bad}");
        }
        // BYSETPOS with nothing to select from is invalid per
        // RFC 5545: the event imports with a warning and no
        // recurrence, rather than a wrong expansion.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:u9\nDTSTART:20261215T090000\n\
                   SUMMARY:X\nRRULE:FREQ=DAILY;BYSETPOS=1\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.events[0].recurrence.is_none());
        assert!(imp.warnings.iter().any(|w| w.contains("BYSETPOS")));
    }

    #[test]
    fn by_year_day_import_expand_and_round_trip() {
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:yearday\n\
                   DTSTART:20270101T090000\nDTEND:20270101T100000\nSUMMARY:Markers\n\
                   RRULE:FREQ=YEARLY;COUNT=4;BYYEARDAY=1,60,-1\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let rule = imp.events[0].recurrence.as_ref().unwrap();
        assert_eq!(rule.by_year_day, vec![1, 60, -1]);
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2027, 1, 1)),
                DateTime::midnight(d(2029, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec![
                "2027-01-01 09:00",
                "2027-03-01 09:00",
                "2027-12-31 09:00",
                "2028-01-01 09:00"
            ]
        );
        // Export writes BYYEARDAY back and re-import is identical.
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("BYYEARDAY=1,60,-1"), "{text}");
        let imp2 = parse_ics(&text, "c", "X", "#000000").unwrap();
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
        // format/parse are inverses, including with BYSETPOS
        // selecting from the year-day set.
        let r = parse_rrule("FREQ=YEARLY;BYYEARDAY=1,100,200,300;BYSETPOS=2,-1", 1).unwrap();
        assert_eq!(
            format_rrule(&r),
            "FREQ=YEARLY;BYYEARDAY=1,100,200,300;BYSETPOS=2,-1"
        );
        // Malformed year days are errors, never silently dropped.
        for bad in [
            "FREQ=YEARLY;BYYEARDAY=0",
            "FREQ=YEARLY;BYYEARDAY=367",
            "FREQ=YEARLY;BYYEARDAY=-367",
            "FREQ=YEARLY;BYYEARDAY=last",
            "FREQ=YEARLY;BYYEARDAY=",
            "FREQ=YEARLY;BYYEARDAY=1,,2",
        ] {
            assert!(parse_rrule(bad, 7).is_err(), "{bad}");
        }
        // BYYEARDAY with a non-yearly FREQ is invalid per
        // RFC 5545: the event imports with a warning and no
        // recurrence, rather than a guessed expansion.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:u10\nDTSTART:20261215T090000\n\
                   SUMMARY:X\nRRULE:FREQ=MONTHLY;BYYEARDAY=100\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.events[0].recurrence.is_none());
        assert!(
            imp.warnings.iter().any(|w| w.contains("BYYEARDAY")),
            "{:?}",
            imp.warnings
        );
    }

    #[test]
    fn wkst_import_expand_and_round_trip() {
        // Google/Outlook-style weekly rule: WKST=SU used to make
        // the whole recurrence unsupported and drop it on import.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:wkst\n\
                   DTSTART:20261216T090000\nDTEND:20261216T100000\nSUMMARY:Gym\n\
                   RRULE:FREQ=WEEKLY;WKST=SU;BYDAY=WE,FR;COUNT=4\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let rule = imp.events[0].recurrence.as_ref().unwrap();
        assert_eq!(rule.week_start, Some(Weekday::Sun));
        assert!(
            rule.describe().contains("week starts Sunday"),
            "{}",
            rule.describe()
        );
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 2, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec![
                "2026-12-16 09:00",
                "2026-12-18 09:00",
                "2026-12-23 09:00",
                "2026-12-25 09:00"
            ]
        );
        // Export writes WKST back and re-import is identical,
        // including an explicit WKST=MO (the RFC default, kept
        // rather than silently normalized away).
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("WKST=SU"), "{text}");
        let imp2 = parse_ics(&text, "c", "X", "#000000").unwrap();
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
        let r = parse_rrule("FREQ=WEEKLY;INTERVAL=2;WKST=MO;BYDAY=TU,SU", 1).unwrap();
        assert_eq!(
            format_rrule(&r),
            "FREQ=WEEKLY;INTERVAL=2;WKST=MO;BYDAY=TU,SU"
        );
        // A rule without WKST exports without one (default Monday).
        let r = parse_rrule("FREQ=WEEKLY;BYDAY=MO", 1).unwrap();
        assert_eq!(r.week_start, None);
        assert_eq!(format_rrule(&r), "FREQ=WEEKLY;BYDAY=MO");
        // Malformed WKST values are errors, never silently dropped.
        for bad in [
            "FREQ=WEEKLY;WKST=XX",
            "FREQ=WEEKLY;WKST=",
            "FREQ=WEEKLY;WKST=SU,MO",
            "FREQ=WEEKLY;WKST=1SU",
        ] {
            assert!(parse_rrule(bad, 7).is_err(), "{bad}");
        }
    }

    #[test]
    fn by_hour_import_expand_and_round_trip() {
        // Twice-daily checks, as Google/Outlook export them.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:checks\n\
                   DTSTART:20261215T090000\nDTEND:20261215T093000\nSUMMARY:Checks\n\
                   RRULE:FREQ=DAILY;COUNT=4;BYHOUR=9,17;BYMINUTE=0,30;BYSETPOS=1,-1\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let rule = imp.events[0].recurrence.as_ref().unwrap();
        assert_eq!(rule.by_hour, vec![9, 17]);
        assert_eq!(rule.by_minute, vec![0, 30]);
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec![
                "2026-12-15 09:00",
                "2026-12-15 17:30",
                "2026-12-16 09:00",
                "2026-12-16 17:30"
            ]
        );
        // Export writes the parts back and re-import is identical.
        let text = format_rrule(rule);
        assert!(text.contains("BYHOUR=9,17"), "{text}");
        assert!(text.contains("BYMINUTE=0,30"), "{text}");
        assert_eq!(parse_rrule(&text, 1).unwrap(), *rule);
        // Out-of-range components (incl. leap-second BYSECOND=60,
        // which the wall-time model cannot land on) are rejected.
        for bad in [
            "FREQ=DAILY;BYHOUR=24",
            "FREQ=DAILY;BYMINUTE=60",
            "FREQ=DAILY;BYSECOND=60",
            "FREQ=DAILY;BYHOUR=-1",
            "FREQ=DAILY;BYHOUR=",
        ] {
            assert!(parse_rrule(bad, 1).is_err(), "{bad}");
        }
    }

    #[test]
    fn by_week_no_import_expand_and_round_trip() {
        // RFC 5545 example: every Monday in week 20. This used to
        // make the whole recurrence unsupported and drop it.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:week20\n\
                   DTSTART:19970512T090000\nDTEND:19970512T100000\nSUMMARY:Planning\n\
                   RRULE:FREQ=YEARLY;COUNT=4;BYWEEKNO=20;BYDAY=MO\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let rule = imp.events[0].recurrence.as_ref().unwrap();
        assert_eq!(rule.by_week_no, vec![20]);
        assert!(
            rule.describe().contains("week 20 of the year"),
            "{}",
            rule.describe()
        );
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(1997, 1, 1)),
                DateTime::midnight(d(2001, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec![
                "1997-05-12 09:00",
                "1998-05-11 09:00",
                "1999-05-17 09:00",
                "2000-05-15 09:00"
            ]
        );
        // Export writes BYWEEKNO back and re-import is identical.
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("BYWEEKNO=20"), "{text}");
        let imp2 = parse_ics(&text, "c", "X", "#000000").unwrap();
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
        // format/parse are inverses, incl. WKST renumbering and
        // BYSETPOS selecting from the week's days.
        let r = parse_rrule("FREQ=YEARLY;WKST=SU;BYWEEKNO=1,-1;BYDAY=SU", 1).unwrap();
        assert_eq!(
            format_rrule(&r),
            "FREQ=YEARLY;WKST=SU;BYWEEKNO=1,-1;BYDAY=SU"
        );
        let r = parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYSETPOS=1,-1", 1).unwrap();
        assert_eq!(format_rrule(&r), "FREQ=YEARLY;BYWEEKNO=20;BYSETPOS=1,-1");
        // Malformed week numbers are errors, never silently dropped.
        for bad in [
            "FREQ=YEARLY;BYWEEKNO=0",
            "FREQ=YEARLY;BYWEEKNO=54",
            "FREQ=YEARLY;BYWEEKNO=-54",
            "FREQ=YEARLY;BYWEEKNO=last",
            "FREQ=YEARLY;BYWEEKNO=",
            "FREQ=YEARLY;BYWEEKNO=1,,2",
        ] {
            assert!(parse_rrule(bad, 7).is_err(), "{bad}");
        }
        // BYWEEKNO with a non-yearly FREQ, and ordinal BYDAY with
        // BYWEEKNO, are invalid per RFC 5545: the event imports
        // with a warning and no recurrence, not a guessed rule.
        for rrule in [
            "FREQ=MONTHLY;BYWEEKNO=20",
            "FREQ=YEARLY;BYWEEKNO=20;BYDAY=1MO",
        ] {
            let doc = format!(
                "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:u11\nDTSTART:20261215T090000\n\
                 SUMMARY:X\nRRULE:{rrule}\nEND:VEVENT\nEND:VCALENDAR\n"
            );
            let imp = parse_ics(&doc, "c", "X", "#000000").unwrap();
            assert!(imp.events[0].recurrence.is_none(), "{rrule}");
            assert!(
                imp.warnings.iter().any(|w| w.contains("BYWEEKNO")),
                "{rrule}: {:?}",
                imp.warnings
            );
        }
    }

    #[test]
    fn unfolded_and_escaped() {
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:u2\nDTSTART:20261215T090000\nSUMMARY:A very long ti\n tle folded\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert_eq!(imp.events[0].title, "A very long title folded");
        assert_eq!(escape_text("a;b,c\\d\ne"), "a\\;b\\,c\\\\d\\ne");
        assert_eq!(unescape_text("a\\;b\\,c\\\\d\\ne"), "a;b,c\\d\ne");
    }

    fn ics_physical_line_lengths(wire: &str, case: &str) -> Vec<usize> {
        wire.as_bytes()
            .split_inclusive(|&byte| byte == b'\n')
            .enumerate()
            .map(|(index, bytes)| {
                let line_no = index + 1;
                let line = bytes
                    .strip_suffix(b"\r\n")
                    .unwrap_or_else(|| panic!("{case}: physical line {line_no} must end in CRLF"));
                assert!(
                    !line.contains(&b'\r') && std::str::from_utf8(line).is_ok(),
                    "{case}: physical line {line_no} must be valid UTF-8 without embedded CR"
                );
                assert!(
                    line.len() <= 75,
                    "{case}: physical line {line_no} is {} octets including any continuation space",
                    line.len()
                );
                line.len()
            })
            .collect()
    }

    #[test]
    fn ics_folding_octet_boundary_corpus() {
        // RFC 5545 §3.1 counts bytes excluding CRLF and including the fold's space.
        let ascii: [(usize, &[usize]); 5] = [
            (74, &[74]),
            (75, &[75]),
            (76, &[75, 2]),
            (149, &[75, 75]),
            (150, &[75, 75, 2]),
        ];
        let ascii = ascii.into_iter().map(|(octets, lengths)| {
            let prefix = "SUMMARY:";
            let line = format!("{prefix}{}", "a".repeat(octets - prefix.len()));
            (line, lengths)
        });
        let other: [(String, &[usize]); 5] = [
            (format!("SUMMARY:{}🦀!", "a".repeat(66)), &[74, 6]),
            (format!("SUMMARY:{}会!", "a".repeat(65)), &[73, 5]),
            (format!("DESCRIPTION:{}🦀!", "a".repeat(135)), &[75, 73, 6]),
            ("SUMMARY:".into(), &[8]),
            ("DESCRIPTION:".into(), &[12]),
        ];
        for (logical, expected_lengths) in ascii.chain(other) {
            let mut wire = String::new();
            fold_line(&logical, &mut wire);
            assert_eq!(
                ics_physical_line_lengths(&wire, &logical),
                expected_lengths,
                "physical line lengths for {logical:?}"
            );
            assert_eq!(
                unfold(&wire),
                Ok(vec![(1, logical)]),
                "unfolded physical lines {wire:?}"
            );
        }
    }

    #[test]
    fn ics_folded_text_properties_keep_escaped_values() {
        let summary_prefix = "s".repeat(66);
        let description_prefix = "d".repeat(62);
        let title = format!("{summary_prefix}, room; A\n会議");
        let description = format!("{description_prefix}\n🦀, bring notes; please");
        let cal = Calendar::new("c", "Calendar", "#000000");
        let start = DateTime::at(d(2026, 12, 16), 9, 0);
        let end = DateTime::at(d(2026, 12, 16), 10, 0);
        let mut event = Event::new("folded-text", "c", &title, start, end);
        event.description.clone_from(&description);

        let wire = write_ics(&cal, &[event], start);
        ics_physical_line_lengths(&wire, "exported calendar");
        // The backslash is octet 75 in each property. Its escape must survive the fold.
        assert!(
            wire.contains(&format!(
                "SUMMARY:{summary_prefix}\\\r\n , room\\; A\\n会議\r\n"
            )),
            "exported SUMMARY: {wire:?}"
        );
        assert!(
            wire.contains(&format!(
                "DESCRIPTION:{description_prefix}\\\r\n n🦀\\, bring notes\\; please\r\n"
            )),
            "exported DESCRIPTION: {wire:?}"
        );

        let imported = parse_ics(&wire, "c", "Calendar", "#000000").unwrap();
        assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
        assert_eq!(imported.events.len(), 1);
        assert_eq!(imported.events[0].title, title, "SUMMARY round trip");
        assert_eq!(
            imported.events[0].description, description,
            "DESCRIPTION round trip"
        );
    }

    #[test]
    fn ics_unfolds_crlf_space_and_tab_from_other_clients() {
        // The DESCRIPTION is from Python icalendar 7.3.3's Calendar.to_ical().
        // SUMMARY is a separate fixture for HTAB and whitespace after the marker.
        let wire = concat!(
            "SUMMARY:Plan\r\n ning\r\n\t 会議\r\n",
            "DESCRIPTION:Review meeting notes\\, room changes\\; bring the updated schedu\r\n",
            " le.\\n会議の準備 🦀\r\n",
        );
        let summary = "SUMMARY:Planning 会議";
        let description = r"DESCRIPTION:Review meeting notes\, room changes\; bring the updated schedule.\n会議の準備 🦀";
        let unfolded = unfold(wire).expect("CRLF with space or tab must unfold");
        assert_eq!(
            unfolded,
            [(1, summary.to_owned()), (4, description.to_owned())],
            "only the first space or tab on each continuation is removed"
        );

        let mut refolded = String::new();
        for (_, line) in &unfolded {
            fold_line(line, &mut refolded);
        }
        ics_physical_line_lengths(&refolded, "refolded client input");
        assert_eq!(
            unfold(&refolded),
            Ok(vec![(1, summary.to_owned()), (2, description.to_owned())]),
            "refolding preserves both logical properties"
        );
    }

    #[test]
    fn ics_unfold_handles_nonstandard_line_endings_and_orphan_continuations() {
        // LF-only input is a supported import extension. A plain LF still ends a property.
        let wire = "SUMMARY:Plan\n\tning\nDESCRIPTION:Notes\n";
        assert_eq!(
            unfold(wire),
            Ok(vec![
                (1, "SUMMARY:Planning".into()),
                (3, "DESCRIPTION:Notes".into())
            ]),
            "bare LF compatibility"
        );

        for (prefix, expected_line) in [("", 1), ("\r\n", 2), ("\n", 2)] {
            for marker in [' ', '\t'] {
                let wire = format!("{prefix}{marker}会議\r\n");
                // Include a marker with no payload and every subsequent UTF-8 truncation.
                for end in (prefix.len() + 1..=wire.len()).filter(|&i| wire.is_char_boundary(i)) {
                    let truncated = &wire[..end];
                    let error = unfold(truncated).expect_err("orphan continuation must fail");
                    assert_eq!(error.line, expected_line, "input {truncated:?}");
                    assert_eq!(
                        error.message, "continuation line with no preceding property",
                        "input {truncated:?}"
                    );
                }
            }
        }
    }

    /// One event (09:00-10:00 in whatever frame `dtstart` declares,
    /// via the given DTSTART/DTEND lines) with one VALARM.
    fn import_trigger(dtstart: &str, dtend: &str, trigger: &str) -> IcsImport {
        let doc = format!(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:abs-1\n{dtstart}\n{dtend}\n\
             SUMMARY:Absolute reminder\nBEGIN:VALARM\nACTION:DISPLAY\n{trigger}\n\
             END:VALARM\nEND:VEVENT\nEND:VCALENDAR\n"
        );
        parse_ics(&doc, "c", "Cal", "#2563EB").unwrap()
    }

    #[test]
    fn relative_trigger_related_end_converts_from_end() {
        // 09:00-10:00 UTC event; RELATED=END:-PT15M fires 09:45,
        // i.e. 45 minutes after start (minutes_before = -45).
        let imp = import_trigger(
            "DTSTART:20261216T090000Z",
            "DTEND:20261216T100000Z",
            "TRIGGER;RELATED=END:-PT15M",
        );
        assert_eq!(imp.events[0].reminders[0].minutes_before(), Some(-45));
        // RELATED=END:PT30M fires 30 min after the end: -90.
        let imp = import_trigger(
            "DTSTART:20261216T090000Z",
            "DTEND:20261216T100000Z",
            "TRIGGER;RELATED=END:PT30M",
        );
        assert_eq!(imp.events[0].reminders[0].minutes_before(), Some(-90));
    }

    fn utc_at(h: u32, m: u32) -> Reminder {
        Reminder::display_at(DateTime::at(d(2026, 12, 16), h, m), TimeZone::utc())
    }

    #[test]
    fn absolute_trigger_before_at_and_after_start() {
        let start = "DTSTART:20261216T150000Z";
        let end = "DTEND:20261216T160000Z";
        // 30 minutes before: stored as the instant it names, not
        // as a start-relative offset.
        let imp = import_trigger(start, end, "TRIGGER;VALUE=DATE-TIME:20261216T143000Z");
        assert_eq!(imp.events[0].reminders, vec![utc_at(14, 30)]);
        assert!(imp.events[0].reminders[0].is_absolute());
        assert_eq!(imp.events[0].reminders[0].minutes_before(), None);
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        // Exactly at start.
        let imp = import_trigger(start, end, "TRIGGER;VALUE=DATE-TIME:20261216T150000Z");
        assert_eq!(imp.events[0].reminders, vec![utc_at(15, 0)]);
        // After start: still the same single instant; the label
        // names it instead of phrasing a relative offset.
        let imp = import_trigger(start, end, "TRIGGER;VALUE=DATE-TIME:20261216T153000Z");
        let reminder = imp.events[0].reminders[0].clone();
        assert_eq!(reminder, utc_at(15, 30));
        assert_eq!(reminder.label(), "At Wed 16 Dec 2026 3:30 PM UTC");
        assert_eq!(
            reminder
                .trigger_for(imp.events[0].start, &imp.events[0].timezone)
                .unwrap()
                .iso(),
            "2026-12-16 15:30"
        );
        // Bare date-time value (no VALUE parameter) also works.
        let imp = import_trigger(start, end, "TRIGGER:20261216T140000Z");
        assert_eq!(imp.events[0].reminders, vec![utc_at(14, 0)]);
        // Relative triggers are unchanged.
        let imp = import_trigger(start, end, "TRIGGER:-PT15M");
        assert_eq!(imp.events[0].reminders, vec![Reminder::display(15)]);
    }

    #[test]
    fn absolute_trigger_across_zones() {
        // New York in December is EST (UTC-5): 10:00 local = 15:00Z.
        // Every form below names 09:30 New York wall time; the
        // stored form is preserved and the firing wall time in the
        // event frame is 09:30.
        let start = "DTSTART;TZID=America/New_York:20261216T100000";
        let end = "DTEND;TZID=America/New_York:20261216T110000";
        let firing_wall = |imp: &IcsImport| {
            imp.events[0].reminders[0]
                .trigger_for(imp.events[0].start, &imp.events[0].timezone)
                .unwrap()
                .iso()
        };
        // UTC trigger against a zoned start.
        let imp = import_trigger(start, end, "TRIGGER;VALUE=DATE-TIME:20261216T143000Z");
        assert_eq!(imp.events[0].reminders, vec![utc_at(14, 30)]);
        assert_eq!(firing_wall(&imp), "2026-12-16 09:30");
        // TZID trigger in the event's own zone.
        let imp = import_trigger(
            start,
            end,
            "TRIGGER;VALUE=DATE-TIME;TZID=America/New_York:20261216T093000",
        );
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display_at(
                DateTime::at(d(2026, 12, 16), 9, 30),
                TimeZone::named("America/New_York")
            )]
        );
        assert_eq!(firing_wall(&imp), "2026-12-16 09:30");
        // Fixed-offset TZID trigger: 20:00 at UTC+05:30 = 14:30Z.
        let imp = import_trigger(
            "DTSTART:20261216T150000Z",
            "DTEND:20261216T160000Z",
            "TRIGGER;VALUE=DATE-TIME;TZID=\"UTC+05:30\":20261216T200000",
        );
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display_at(
                DateTime::at(d(2026, 12, 16), 20, 0),
                TimeZone::fixed(330)
            )]
        );
        assert_eq!(firing_wall(&imp), "2026-12-16 14:30");
        // Floating trigger is wall time in the event's zone.
        let imp = import_trigger(
            "DTSTART:20261216T090000",
            "DTEND:20261216T100000",
            "TRIGGER;VALUE=DATE-TIME:20261216T084500",
        );
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display_at(
                DateTime::at(d(2026, 12, 16), 8, 45),
                TimeZone::floating()
            )]
        );
        assert_eq!(firing_wall(&imp), "2026-12-16 08:45");
        // Unresolved zone shared by DTSTART and TRIGGER: same
        // frame, exact wall time.
        let imp = import_trigger(
            "DTSTART;TZID=Custom/Zone:20261216T090000",
            "DTEND;TZID=Custom/Zone:20261216T100000",
            "TRIGGER;VALUE=DATE-TIME;TZID=Custom/Zone:20261216T083000",
        );
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display_at(
                DateTime::at(d(2026, 12, 16), 8, 30),
                TimeZone::named("Custom/Zone")
            )]
        );
        assert_eq!(firing_wall(&imp), "2026-12-16 08:30");
    }

    #[test]
    fn absolute_trigger_unrelatable_or_malformed_warns_and_skips() {
        // UTC trigger vs floating start: no honest conversion.
        let imp = import_trigger(
            "DTSTART:20261216T090000",
            "DTEND:20261216T100000",
            "TRIGGER;VALUE=DATE-TIME:20261216T083000Z",
        );
        assert!(imp.events[0].reminders.is_empty());
        assert!(
            imp.warnings.iter().any(|w| w.contains("floating")),
            "{:?}",
            imp.warnings
        );
        // Unresolved trigger zone differing from the event zone.
        let imp = import_trigger(
            "DTSTART:20261216T150000Z",
            "DTEND:20261216T160000Z",
            "TRIGGER;VALUE=DATE-TIME;TZID=Custom/Zone:20261216T093000",
        );
        assert!(imp.events[0].reminders.is_empty());
        assert!(
            imp.warnings.iter().any(|w| w.contains("unresolved")),
            "{:?}",
            imp.warnings
        );
        // Malformed absolute values still warn and skip.
        for trigger in [
            "TRIGGER;VALUE=DATE-TIME:not-a-time",
            "TRIGGER;VALUE=DATE-TIME:20261216",
            "TRIGGER;VALUE=DATE:20261216",
            "TRIGGER:garbage",
        ] {
            let imp = import_trigger(
                "DTSTART:20261216T150000Z",
                "DTEND:20261216T160000Z",
                trigger,
            );
            assert!(imp.events[0].reminders.is_empty(), "{trigger}");
            assert!(
                imp.warnings.iter().any(|w| w.contains("TRIGGER")),
                "{trigger}: {:?}",
                imp.warnings
            );
        }
        // Seconds are preserved exactly now (no minute rounding):
        // 14:29:40Z stays 14:29:40Z, with no warning.
        let imp = import_trigger(
            "DTSTART:20261216T150000Z",
            "DTEND:20261216T160000Z",
            "TRIGGER;VALUE=DATE-TIME:20261216T142940Z",
        );
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display_at(
                DateTime::at(d(2026, 12, 16), 14, 29).add_seconds(40),
                TimeZone::utc()
            )]
        );
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
    }

    #[test]
    fn absolute_trigger_exports_as_value_date_time_round_trip() {
        // Each imported form exports back in the same form and
        // re-imports to the identical reminder.
        for (dtstart, dtend, trigger) in [
            (
                "DTSTART:20261216T150000Z",
                "DTEND:20261216T160000Z",
                "TRIGGER;VALUE=DATE-TIME:20261216T153000Z",
            ),
            (
                "DTSTART;TZID=America/New_York:20261216T100000",
                "DTEND;TZID=America/New_York:20261216T110000",
                "TRIGGER;VALUE=DATE-TIME;TZID=America/New_York:20261216T093000",
            ),
            (
                "DTSTART:20261216T150000Z",
                "DTEND:20261216T160000Z",
                "TRIGGER;VALUE=DATE-TIME;TZID=\"UTC+05:30\":20261216T200000",
            ),
            (
                "DTSTART:20261216T090000",
                "DTEND:20261216T100000",
                "TRIGGER;VALUE=DATE-TIME:20261216T084500",
            ),
            (
                "DTSTART;TZID=Custom/Zone:20261216T090000",
                "DTEND;TZID=Custom/Zone:20261216T100000",
                "TRIGGER;VALUE=DATE-TIME;TZID=Custom/Zone:20261216T083000",
            ),
        ] {
            let imp = import_trigger(dtstart, dtend, trigger);
            let text = write_ics(
                &imp.calendar,
                &imp.events,
                DateTime::at(d(2026, 12, 15), 12, 0),
            );
            assert!(text.contains(trigger), "{trigger} not in:\n{text}");
            let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
            assert_eq!(
                imp2.events[0].reminders, imp.events[0].reminders,
                "{trigger}"
            );
        }
        // Relative triggers still export as durations.
        let imp = import_trigger(
            "DTSTART:20261216T150000Z",
            "DTEND:20261216T160000Z",
            "TRIGGER:-PT15M",
        );
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("TRIGGER:-PT15M"), "{text}");
        assert!(!text.contains("VALUE=DATE-TIME"), "{text}");
    }

    #[test]
    fn absolute_trigger_on_recurring_event_fires_once() {
        // Weekly standup, 4 occurrences, with one absolute alarm
        // (30 min before the first occurrence) and one relative
        // alarm (10 min before every occurrence). The absolute
        // alarm must fire once at its instant, not repeat at the
        // first occurrence's offset on later weeks.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:weekly-1\n\
                   DTSTART:20261214T150000Z\nDTEND:20261214T160000Z\n\
                   SUMMARY:Weekly standup\nRRULE:FREQ=WEEKLY;COUNT=4\n\
                   BEGIN:VALARM\nACTION:DISPLAY\n\
                   TRIGGER;VALUE=DATE-TIME:20261214T143000Z\nEND:VALARM\n\
                   BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT10M\nEND:VALARM\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp.events[0].reminders.len(), 2);
        let mut store = CalendarStore::new();
        store.add_calendar(imp.calendar.clone());
        for event in &imp.events {
            store.add_event(event.clone());
        }
        let due = store.reminders_between(
            DateTime::at(d(2026, 12, 1), 0, 0),
            DateTime::at(d(2027, 2, 1), 0, 0),
        );
        let absolute: Vec<_> = due.iter().filter(|r| r.absolute).collect();
        let relative: Vec<_> = due.iter().filter(|r| !r.absolute).collect();
        assert_eq!(absolute.len(), 1, "{due:?}");
        assert_eq!(absolute[0].trigger.iso(), "2026-12-14 14:30");
        assert_eq!(absolute[0].occurrence_start.iso(), "2026-12-14 15:00");
        assert_eq!(relative.len(), 4, "{due:?}");
        assert_eq!(relative[0].trigger.iso(), "2026-12-14 14:50");
        assert_eq!(relative[3].trigger.iso(), "2027-01-04 14:50");
        // Export keeps RRULE + the absolute form; re-import fires
        // the same single absolute alarm.
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("RRULE:FREQ=WEEKLY;COUNT=4"), "{text}");
        assert!(
            text.contains("TRIGGER;VALUE=DATE-TIME:20261214T143000Z"),
            "{text}"
        );
        assert!(text.contains("TRIGGER:-PT10M"), "{text}");
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
    }

    /// One UTC event 15:00-16:00 on 2026-12-16 with one VALARM
    /// whose property lines are given verbatim.
    fn import_alarm(alarm_lines: &str) -> IcsImport {
        let doc = format!(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:alarm-1\n\
             DTSTART:20261216T150000Z\nDTEND:20261216T160000Z\n\
             SUMMARY:Review\nBEGIN:VALARM\nACTION:DISPLAY\n{alarm_lines}\n\
             END:VALARM\nEND:VEVENT\nEND:VCALENDAR\n"
        );
        parse_ics(&doc, "c", "Cal", "#2563EB").unwrap()
    }

    fn store_of(imp: &IcsImport) -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(imp.calendar.clone());
        for event in &imp.events {
            store.add_event(event.clone());
        }
        store
    }

    #[test]
    fn valarm_repeat_relative_round_trips_and_fires() {
        // REPEAT:2 = two *additional* firings after the initial
        // trigger, DURATION apart: 14:45, 14:50, 14:55.
        let imp = import_alarm("TRIGGER:-PT15M\nREPEAT:2\nDURATION:PT5M");
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        assert_eq!(
            imp.events[0].reminders,
            vec![Reminder::display(15).with_repeat(2, 300)]
        );
        let due = store_of(&imp).reminders_between(
            DateTime::at(d(2026, 12, 16), 0, 0),
            DateTime::at(d(2026, 12, 17), 0, 0),
        );
        assert_eq!(
            due.iter().map(|r| r.trigger.iso()).collect::<Vec<_>>(),
            vec!["2026-12-16 14:45", "2026-12-16 14:50", "2026-12-16 14:55"]
        );
        // Export writes REPEAT + DURATION together; re-import is
        // the identical reminder.
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("TRIGGER:-PT15M"), "{text}");
        assert!(text.contains("REPEAT:2"), "{text}");
        assert!(text.contains("DURATION:PT5M"), "{text}");
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);
        assert!(imp2.warnings.is_empty(), "{:?}", imp2.warnings);
    }

    #[test]
    fn valarm_repeat_absolute_and_recurring_round_trip() {
        // Absolute trigger with repeats: firings after the named
        // instant, exported back in absolute form with the pair.
        let imp =
            import_alarm("TRIGGER;VALUE=DATE-TIME:20261216T143000Z\nREPEAT:3\nDURATION:PT10M");
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        assert_eq!(
            imp.events[0].reminders,
            vec![utc_at(14, 30).with_repeat(3, 600)]
        );
        let due = store_of(&imp).reminders_between(
            DateTime::at(d(2026, 12, 16), 0, 0),
            DateTime::at(d(2026, 12, 17), 0, 0),
        );
        assert_eq!(
            due.iter().map(|r| r.trigger.iso()).collect::<Vec<_>>(),
            vec![
                "2026-12-16 14:30",
                "2026-12-16 14:40",
                "2026-12-16 14:50",
                "2026-12-16 15:00"
            ]
        );
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(
            text.contains("TRIGGER;VALUE=DATE-TIME:20261216T143000Z"),
            "{text}"
        );
        assert!(text.contains("REPEAT:3"), "{text}");
        assert!(text.contains("DURATION:PT10M"), "{text}");
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);

        // Relative repeating alarm on a recurring event: the
        // whole schedule repeats per occurrence.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:weekly-r\n\
                   DTSTART:20261214T150000Z\nDTEND:20261214T160000Z\n\
                   SUMMARY:Weekly\nRRULE:FREQ=WEEKLY;COUNT=2\n\
                   BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT15M\n\
                   REPEAT:1\nDURATION:PT5M\nEND:VALARM\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "Cal", "#2563EB").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let due = store_of(&imp).reminders_between(
            DateTime::at(d(2026, 12, 1), 0, 0),
            DateTime::at(d(2027, 1, 15), 0, 0),
        );
        assert_eq!(
            due.iter().map(|r| r.trigger.iso()).collect::<Vec<_>>(),
            vec![
                "2026-12-14 14:45",
                "2026-12-14 14:50",
                "2026-12-21 14:45",
                "2026-12-21 14:50"
            ]
        );
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);
        assert_eq!(imp2.events[0].recurrence, imp.events[0].recurrence);
    }

    #[test]
    fn valarm_repeat_invalid_combos_warn_and_fire_once() {
        // RFC 5545 requires REPEAT and DURATION together, a
        // non-negative count and a positive interval. Every
        // broken combo keeps the initial firing, drops the
        // repeat, and says so — never silently wrong.
        for alarm in [
            "TRIGGER:-PT15M\nREPEAT:2",
            "TRIGGER:-PT15M\nDURATION:PT5M",
            "TRIGGER:-PT15M\nREPEAT:-1\nDURATION:PT5M",
            "TRIGGER:-PT15M\nREPEAT:two\nDURATION:PT5M",
            "TRIGGER:-PT15M\nREPEAT:2.5\nDURATION:PT5M",
            "TRIGGER:-PT15M\nREPEAT:2\nDURATION:PT0S",
            "TRIGGER:-PT15M\nREPEAT:2\nDURATION:-PT5M",
            "TRIGGER:-PT15M\nREPEAT:2\nDURATION:nonsense",
            "TRIGGER:-PT15M\nREPEAT:2\nREPEAT:3\nDURATION:PT5M",
            "TRIGGER:-PT15M\nREPEAT:2\nDURATION:PT5M\nDURATION:PT10M",
        ] {
            let imp = import_alarm(alarm);
            assert_eq!(imp.events[0].reminders.len(), 1, "{alarm}");
            assert_eq!(
                imp.events[0].reminders[0].repeat, None,
                "{alarm}: repeat must be dropped"
            );
            assert!(
                imp.warnings.iter().any(|w| w.contains("fires once")),
                "{alarm}: {:?}",
                imp.warnings
            );
            let due = store_of(&imp).reminders_between(
                DateTime::at(d(2026, 12, 16), 0, 0),
                DateTime::at(d(2026, 12, 17), 0, 0),
            );
            assert_eq!(due.len(), 1, "{alarm}");
            assert_eq!(due[0].trigger.iso(), "2026-12-16 14:45");
        }
        // REPEAT:0 with a DURATION is valid and round-trips: it
        // simply never re-fires.
        let imp = import_alarm("TRIGGER:-PT15M\nREPEAT:0\nDURATION:PT5M");
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        assert_eq!(
            imp.events[0].reminders[0].repeat,
            Some(ReminderRepeat {
                count: 0,
                interval_seconds: 300
            })
        );
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("REPEAT:0"), "{text}");
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);
    }

    #[test]
    fn valarm_repeat_count_is_capped_with_a_warning() {
        for raw in ["5000", "99999999999999999999999999"] {
            let imp = import_alarm(&format!("TRIGGER:-PT15M\nREPEAT:{raw}\nDURATION:PT1M"));
            assert_eq!(
                imp.events[0].reminders[0].repeat_count(),
                MAX_REMINDER_REPEATS,
                "REPEAT:{raw}"
            );
            assert!(
                imp.warnings.iter().any(|w| w.contains("cap")),
                "REPEAT:{raw}: {:?}",
                imp.warnings
            );
        }
    }

    #[test]
    fn valarm_repeat_related_end_and_duration_forms() {
        // RELATED=END composes with REPEAT: the initial firing is
        // end-relative (15 min before the 16:00 end), repeats
        // follow at DURATION intervals from there.
        let imp = import_alarm("TRIGGER;RELATED=END:-PT15M\nREPEAT:2\nDURATION:PT5M");
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let due = store_of(&imp).reminders_between(
            DateTime::at(d(2026, 12, 16), 0, 0),
            DateTime::at(d(2026, 12, 17), 0, 0),
        );
        assert_eq!(
            due.iter().map(|r| r.trigger.iso()).collect::<Vec<_>>(),
            vec!["2026-12-16 15:45", "2026-12-16 15:50", "2026-12-16 15:55"]
        );
        // Week and combined date+time DURATION forms import as
        // exact second intervals and round-trip.
        for (duration, seconds) in [("P1W", 7 * 86_400), ("P1DT2H30M", 95_400)] {
            let imp = import_alarm(&format!("TRIGGER:-PT15M\nREPEAT:1\nDURATION:{duration}"));
            assert!(imp.warnings.is_empty(), "{duration}: {:?}", imp.warnings);
            assert_eq!(
                imp.events[0].reminders[0].repeat,
                Some(ReminderRepeat {
                    count: 1,
                    interval_seconds: seconds
                }),
                "{duration}"
            );
            let text = write_ics(
                &imp.calendar,
                &imp.events,
                DateTime::at(d(2026, 12, 15), 12, 0),
            );
            let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
            assert_eq!(imp2.events[0].reminders, imp.events[0].reminders);
            assert!(imp2.warnings.is_empty(), "{:?}", imp2.warnings);
        }
    }

    #[test]
    fn valarm_repeat_over_cap_interval_warns_and_exports_plain() {
        // Import: an interval past the cap warns and fires once,
        // like the other invalid combos.
        let imp = import_alarm("TRIGGER:-PT15M\nREPEAT:2\nDURATION:P9999D");
        assert_eq!(imp.events[0].reminders[0].repeat, None);
        assert!(
            imp.warnings
                .iter()
                .any(|w| w.contains("maximum repeat interval")),
            "{:?}",
            imp.warnings
        );
        // Export: a programmatically-built over-cap interval
        // (validate() reports it, expansion fires once) must not
        // write a REPEAT/DURATION pair that re-import would warn
        // about and drop; it exports as a plain alarm.
        let mut imp = import_alarm("TRIGGER:-PT15M\nREPEAT:2\nDURATION:PT5M");
        imp.events[0].reminders[0].repeat = Some(ReminderRepeat {
            count: 2,
            interval_seconds: MAX_REMINDER_REPEAT_INTERVAL_SECONDS + 1,
        });
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(!text.contains("REPEAT:"), "{text}");
        assert!(!text.contains("DURATION:"), "{text}");
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.events[0].reminders[0].repeat, None);
        assert!(imp2.warnings.is_empty(), "{:?}", imp2.warnings);
    }

    #[test]
    fn merge_import_into_store_dedupes_by_uid() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nX-WR-CALNAME:Work\r\nBEGIN:VEVENT\r\nUID:ev-1\r\nDTSTART:20261216T090000Z\r\nDTEND:20261216T100000Z\r\nSUMMARY:Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        let imp = parse_ics(ics, "work", "Work", "#2563EB").unwrap();
        let report = merge_import(&mut store, imp);
        assert!(report.calendar_created);
        assert_eq!(report.added, 1);
        // Re-import replaces, never duplicates.
        let imp = parse_ics(ics, "work", "Work", "#2563EB").unwrap();
        let report = merge_import(&mut store, imp);
        assert!(!report.calendar_created);
        assert_eq!(report.updated, 1);
        assert_eq!(store.events.len(), 1);
        // Same UID in another calendar is skipped with a warning.
        let mut other = CalendarStore::new();
        other.add_calendar(Calendar::new("home", "Home", "#111111"));
        let mut clash = store.events[0].clone();
        clash.calendar_id = "home".into();
        other.add_event(clash);
        let imp = parse_ics(ics, "work", "Work", "#2563EB").unwrap();
        let report = merge_import(&mut other, imp);
        assert_eq!(report.added, 0);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("another calendar")));
    }
    /// Outlook-shaped document: a `Customized Time Zone` defined by
    /// VTIMEZONE (DTSTART in 1601), a weekly series crossing the
    /// 2026 spring-forward, and a gap-time event.
    const CUSTOM_TZ_DOC: &str = "BEGIN:VCALENDAR\n\
VERSION:2.0\n\
BEGIN:VTIMEZONE\n\
TZID:Customized Time Zone\n\
BEGIN:DAYLIGHT\n\
DTSTART:16010311T020000\n\
RRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\n\
TZOFFSETFROM:-0500\n\
TZOFFSETTO:-0400\n\
TZNAME:EDT\n\
END:DAYLIGHT\n\
BEGIN:STANDARD\n\
DTSTART:16011104T020000\n\
RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\n\
TZOFFSETFROM:-0400\n\
TZOFFSETTO:-0500\n\
TZNAME:EST\n\
END:STANDARD\n\
END:VTIMEZONE\n\
BEGIN:VEVENT\n\
UID:weekly-1\n\
DTSTART;TZID=Customized Time Zone:20260302T090000\n\
DTEND;TZID=Customized Time Zone:20260302T100000\n\
RRULE:FREQ=WEEKLY;COUNT=3\n\
SUMMARY:Weekly\n\
END:VEVENT\n\
BEGIN:VEVENT\n\
UID:gap-1\n\
DTSTART;TZID=Customized Time Zone:20260308T023000\n\
DTEND;TZID=Customized Time Zone:20260308T033000\n\
SUMMARY:Gap\n\
END:VEVENT\n\
END:VCALENDAR\n";

    #[test]
    fn vtimezone_definition_resolves_custom_tzid_and_recurrence() {
        let imp = parse_ics(CUSTOM_TZ_DOC, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp.timezones.len(), 1);
        assert_eq!(imp.timezones[0].tzid, "Customized Time Zone");
        assert!(
            !imp.warnings.iter().any(|w| w.contains("unresolved")),
            "{:?}",
            imp.warnings
        );
        let weekly = &imp.events[0];
        assert_eq!(weekly.timezone.kind, TzKind::VTimeZoneDefined);
        assert!(weekly.timezone.offset_is_known());
        assert!(weekly.timezone.label().contains("EDT/EST"));
        assert!(weekly.timezone.label().contains("VTIMEZONE-defined"));
        // Occurrences Mar 2 (EST), Mar 9 + Mar 16 (EDT): the UTC
        // start shifts an hour after the Mar 8 spring-forward even
        // though the wall time is always 09:00.
        let occs = weekly.occurrences_between(
            DateTime::at(d(2026, 3, 1), 0, 0),
            DateTime::at(d(2026, 4, 1), 0, 0),
        );
        assert_eq!(occs.len(), 3);
        let utc_starts: Vec<String> = occs
            .iter()
            .map(|o| weekly.occurrence_start_utc(o).unwrap().iso())
            .collect();
        assert_eq!(
            utc_starts,
            vec!["2026-03-02 14:00", "2026-03-09 13:00", "2026-03-16 13:00"]
        );
        // Gap event: 02:30 does not exist on Mar 8; RFC default
        // reads it under EST, landing 03:30 EDT (07:30Z).
        let gap = &imp.events[1];
        assert_eq!(
            gap.timezone.wall_to_utc(gap.start).unwrap().iso(),
            "2026-03-08 07:30"
        );
        assert_eq!(
            gap.timezone.wall_to_utc_with_policies(
                gap.start,
                crate::datetime::GapPolicy::Reject,
                crate::datetime::OverlapPolicy::Earlier
            ),
            None
        );
    }

    #[test]
    fn vtimezone_export_round_trips_definition() {
        let imp = parse_ics(CUSTOM_TZ_DOC, "c", "Cal", "#2563EB").unwrap();
        let text = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 15), 12, 0),
        );
        assert!(text.contains("BEGIN:VTIMEZONE"), "{text}");
        assert!(text.contains("TZID:Customized Time Zone"), "{text}");
        assert!(text.contains("TZOFFSETFROM:-0500"), "{text}");
        // Definition precedes the events using it, emitted once.
        assert_eq!(text.matches("BEGIN:VTIMEZONE").count(), 1);
        assert!(text.find("BEGIN:VTIMEZONE") < text.find("BEGIN:VEVENT"));
        let imp2 = parse_ics(&text, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp2.timezones, imp.timezones);
        assert_eq!(imp2.events[0].timezone, imp.events[0].timezone);
        assert_eq!(
            imp2.events[0]
                .timezone
                .wall_to_utc(DateTime::at(d(2026, 7, 15), 9, 0))
                .unwrap()
                .iso(),
            "2026-07-15 13:00"
        );
    }

    #[test]
    fn vtimezone_after_event_and_southern_hemisphere() {
        // Definition after the VEVENT (non-conformant order) still
        // resolves, and a southern-hemisphere zone is on daylight
        // time in January.
        let doc = "BEGIN:VCALENDAR\n\
BEGIN:VEVENT\n\
UID:south-1\n\
DTSTART;TZID=Custom/Sydney:20260115T090000\n\
DTEND;TZID=Custom/Sydney:20260115T100000\n\
SUMMARY:Summer\n\
END:VEVENT\n\
BEGIN:VTIMEZONE\n\
TZID:Custom/Sydney\n\
BEGIN:STANDARD\n\
DTSTART:19700405T030000\n\
RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=4\n\
TZOFFSETFROM:+1100\n\
TZOFFSETTO:+1000\n\
TZNAME:AEST\n\
END:STANDARD\n\
BEGIN:DAYLIGHT\n\
DTSTART:19701004T020000\n\
RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=10\n\
TZOFFSETFROM:+1000\n\
TZOFFSETTO:+1100\n\
TZNAME:AEDT\n\
END:DAYLIGHT\n\
END:VTIMEZONE\n\
END:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "Cal", "#2563EB").unwrap();
        let event = &imp.events[0];
        assert_eq!(event.timezone.kind, TzKind::VTimeZoneDefined);
        // 09:00 AEDT (+11) = 22:00Z the previous day.
        assert_eq!(
            event.timezone.wall_to_utc(event.start).unwrap().iso(),
            "2026-01-14 22:00"
        );
    }

    #[test]
    fn vtimezone_invalid_observance_falls_back_with_warning() {
        // Missing TZOFFSETTO: observance skipped, definition
        // ignored, TZID unresolved (not guessed) with warnings.
        let doc = "BEGIN:VCALENDAR\n\
BEGIN:VTIMEZONE\n\
TZID:Custom/Broken\n\
BEGIN:STANDARD\n\
DTSTART:19701101T020000\n\
TZOFFSETFROM:-0400\n\
END:STANDARD\n\
END:VTIMEZONE\n\
BEGIN:VEVENT\n\
UID:broken-1\n\
DTSTART;TZID=Custom/Broken:20261216T090000\n\
SUMMARY:Broken\n\
END:VEVENT\n\
END:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "Cal", "#2563EB").unwrap();
        assert!(imp.timezones.is_empty());
        assert_eq!(imp.events[0].timezone.kind, TzKind::NamedUnresolved);
        assert!(
            imp.warnings.iter().any(|w| w.contains("TZOFFSETTO")),
            "{:?}",
            imp.warnings
        );
        assert!(
            imp.warnings.iter().any(|w| w.contains("unresolved")),
            "{:?}",
            imp.warnings
        );
    }

    #[test]
    fn vtimezone_definition_wins_over_embedded_table() {
        // A document redefining America/New_York as fixed -03:00:
        // the definition is authoritative for this document.
        let doc = "BEGIN:VCALENDAR\n\
BEGIN:VTIMEZONE\n\
TZID:America/New_York\n\
BEGIN:STANDARD\n\
DTSTART:19700101T000000\n\
TZOFFSETFROM:-0300\n\
TZOFFSETTO:-0300\n\
TZNAME:XYZ\n\
END:STANDARD\n\
END:VTIMEZONE\n\
BEGIN:VEVENT\n\
UID:redefined-1\n\
DTSTART;TZID=America/New_York:20260715T090000\n\
SUMMARY:Redefined\n\
END:VEVENT\n\
END:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "Cal", "#2563EB").unwrap();
        assert_eq!(imp.events[0].timezone.kind, TzKind::VTimeZoneDefined);
        assert_eq!(
            imp.events[0]
                .timezone
                .wall_to_utc(imp.events[0].start)
                .unwrap()
                .iso(),
            "2026-07-15 12:00"
        );
    }
    #[test]
    fn recurrence_id_override_links_and_round_trips() {
        let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VEVENT\r\nUID:series-1\r\nDTSTART:20261214T093000Z\r\nDTEND:20261214T100000Z\r\n\
SUMMARY:Standup\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nORGANIZER:mailto:boss@example.com\r\n\
CATEGORIES:Work,Team\r\nURL:https://example.com/standup\r\nSEQUENCE:3\r\n\
ATTENDEE;CN=Sam:mailto:sam@example.com\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:series-1\r\nRECURRENCE-ID:20261221T093000Z\r\n\
DTSTART:20261221T110000Z\r\nDTEND:20261221T113000Z\r\nSUMMARY:Standup (moved)\r\n\
TRANSP:TRANSPARENT\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "work", "Work", "#1E3A5F").unwrap();
        assert_eq!(
            imp.events.len(),
            2,
            "series + override, neither replaces the other"
        );
        let master = imp.events.iter().find(|e| !e.is_override()).unwrap();
        let over = imp.events.iter().find(|e| e.is_override()).unwrap();
        assert_eq!(master.uid(), "series-1");
        assert_eq!(over.uid(), "series-1");
        assert_ne!(master.id, over.id);
        assert_eq!(master.organizer, "boss@example.com");
        assert_eq!(
            master.categories,
            vec!["Work".to_string(), "Team".to_string()]
        );
        assert_eq!(master.url, "https://example.com/standup");
        assert_eq!(master.sequence, 3);
        assert_eq!(master.attendees, vec!["sam@example.com".to_string()]);
        assert!(!over.busy);
        // Overridden occurrence excluded on master: no double show.
        assert_eq!(master.exdates.len(), 1);
        let mut store = CalendarStore::new();
        store.add_calendar(imp.calendar.clone());
        for e in &imp.events {
            store.add_event(e.clone());
        }
        let occs = store.occurrences_between(
            DateTime::at(d(2026, 12, 1), 0, 0),
            DateTime::at(d(2027, 2, 1), 0, 0),
        );
        let titles: Vec<String> = occs
            .iter()
            .map(|o| format!("{} {}", o.title, o.start.iso()))
            .collect();
        assert_eq!(titles.len(), 4, "{titles:?}");
        assert!(
            titles
                .iter()
                .any(|t| t.contains("moved") && t.contains("11:00")),
            "{titles:?}"
        );
        assert!(
            !titles.iter().any(|t| t == "Standup 2026-12-21 09:30"),
            "{titles:?}"
        );
        // Free/busy excludes the TRANSPARENT override.
        let busy = store.free_busy(
            DateTime::at(d(2026, 12, 21), 0, 0),
            DateTime::at(d(2026, 12, 22), 0, 0),
        );
        assert!(busy.is_empty(), "{busy:?}");
        // Export round-trips UID + RECURRENCE-ID + fields.
        let out = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(d(2026, 12, 1), 0, 0),
        );
        assert!(out.contains("RECURRENCE-ID:20261221T093000Z"), "{out}");
        assert_eq!(out.matches("UID:series-1").count(), 2, "{out}");
        assert!(out.contains("ORGANIZER:mailto:boss@example.com"), "{out}");
        assert!(out.contains("CATEGORIES:Work,Team"), "{out}");
        assert!(out.contains("TRANSP:TRANSPARENT"), "{out}");
        assert!(out.contains("SEQUENCE:3"), "{out}");
        let re = parse_ics(&out, "work", "Work", "#1E3A5F").unwrap();
        assert_eq!(re.events.len(), 2);
        assert_eq!(re.events.iter().filter(|e| e.is_override()).count(), 1);
    }

    #[test]
    fn duplicate_override_keeps_highest_sequence() {
        let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VEVENT\r\nUID:s1\r\nDTSTART:20261214T093000Z\r\nDTEND:20261214T100000Z\r\n\
SUMMARY:Standup\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nCATEGORIES:Work\\, Ops,Team\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s1\r\nRECURRENCE-ID;RANGE=THISANDFUTURE:20261221T093000Z\r\n\
DTSTART:20261221T110000Z\r\nDTEND:20261221T113000Z\r\nSUMMARY:Old revision\r\nSEQUENCE:1\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s1\r\nRECURRENCE-ID:20261221T093000Z\r\n\
DTSTART:20261221T120000Z\r\nDTEND:20261221T123000Z\r\nSUMMARY:New revision\r\nSEQUENCE:2\r\nEND:VEVENT\r\n\
END:VCALENDAR\r\n";
        let imp = parse_ics(doc, "work", "Work", "#1E3A5F").unwrap();
        assert_eq!(imp.events.len(), 2, "one master + one override");
        let over = imp.events.iter().find(|e| e.is_override()).unwrap();
        assert_eq!(over.title, "New revision");
        assert!(
            !imp.warnings.iter().any(|w| w.contains("RANGE=")),
            "THISANDFUTURE is supported now: {:?}",
            imp.warnings
        );
        assert!(!over.recurrence_id_range_future);
        assert!(
            imp.warnings
                .iter()
                .any(|w| w.contains("duplicate override")),
            "{:?}",
            imp.warnings
        );
        let master = imp.events.iter().find(|e| !e.is_override()).unwrap();
        assert_eq!(
            master.categories,
            vec!["Work, Ops".to_string(), "Team".to_string()],
            "escaped comma stays inside one category"
        );
    }

    #[test]
    fn nesting_is_validated() {
        // Bare END:VEVENT must not invent an event.
        let bad = "BEGIN:VCALENDAR\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(parse_ics(bad, "c", "C", "#000000").is_err());
        // Unclosed VEVENT is an error, not a silent drop.
        let bad = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20261215T090000Z\r\nEND:VCALENDAR\r\n";
        assert!(parse_ics(bad, "c", "C", "#000000").is_err());
        // Content after END:VCALENDAR.
        let bad = "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\n";
        assert!(parse_ics(bad, "c", "C", "#000000").is_err());
        // VALARM inside a skipped VTODO is skipped with it.
        let ok = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t1\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(ok, "c", "C", "#000000").unwrap();
        assert!(imp.events.is_empty());
    }

    #[test]
    fn strict_datetime_and_duration() {
        assert!(parse_ics_datetime("20261215T093000").is_some());
        assert!(parse_ics_datetime("20261215T093000.5").is_none());
        assert!(parse_ics_datetime("20261215Z").is_none());
        assert!(parse_ics_datetime("2026AB15T093000").is_none());
        assert!(parse_ics_datetime("20261215T246000").is_none());
        assert_eq!(parse_ics_duration("P1W"), Some(7 * 86_400));
        assert_eq!(parse_ics_duration("-PT15M"), Some(-900));
        assert!(parse_ics_duration("P").is_none());
        assert!(parse_ics_duration("PT").is_none());
        assert!(parse_ics_duration("P1D2D").is_none());
        assert!(parse_ics_duration("PT5S3H").is_none());
        assert!(parse_ics_duration("P1WT1H").is_none());
        assert!(parse_ics_duration("P999999999D").is_none());
    }

    #[test]
    fn rrule_duplicates_ranges_and_count_until_rejected() {
        assert!(parse_rrule("FREQ=DAILY;FREQ=WEEKLY", 1).is_err());
        assert!(parse_rrule("FREQ=DAILY;COUNT=0", 1).is_err());
        assert!(parse_rrule("FREQ=DAILY;COUNT=3;UNTIL=20270101T000000Z", 1).is_err());
        assert!(parse_rrule("FREQ=MONTHLY;BYMONTH=13", 1).is_err());
        assert!(parse_rrule("FREQ=MONTHLY;BYMONTHDAY=0", 1).is_err());
        assert!(parse_rrule("FREQ=DAILY;INTERVAL=0", 1).is_err());
        // Duplicated BY entries dedupe to the same rule.
        let rule = parse_rrule("FREQ=WEEKLY;BYDAY=MO,MO,WE", 1).unwrap();
        assert_eq!(rule.by_weekday.len(), 2);
    }

    #[test]
    fn quoted_params_and_caret_encoding_round_trip() {
        // CN containing ';' and ':' inside quotes, caret-encoded
        // quote; export must not let it break structure.
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:q1\r\nDTSTART:20261215T090000Z\r\nSUMMARY:Q\r\nATTENDEE;CN=\"Doe; Jane: ^'JD^'\":mailto:jane@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "c", "C", "#000000").unwrap();
        assert_eq!(imp.events[0].attendees, vec!["jane@example.com"]);
        // A stored display name with delimiters/newline exports
        // as one ATTENDEE line and re-imports as the same name.
        let mut event = imp.events[0].clone();
        event.attendees = vec!["Doe; Jane:\nBoss".into()];
        event.url = "https://example.com/a b\r\nBEGIN:VEVENT".into();
        let out = write_ics(&imp.calendar, std::slice::from_ref(&event), event.start);
        assert_eq!(
            out.lines().filter(|l| *l == "BEGIN:VEVENT").count(),
            1,
            "{out}"
        );
        let back = parse_ics(&out, "c", "C", "#000000").unwrap();
        assert_eq!(back.events.len(), 1);
        assert_eq!(back.events[0].attendees, vec!["Doe; Jane:\nBoss"]);
    }

    #[test]
    fn bom_and_cr_only_documents_parse() {
        let doc = "\u{feff}BEGIN:VCALENDAR\rBEGIN:VEVENT\rUID:b1\rDTSTART:20261215T090000Z\rSUMMARY:B\rEND:VEVENT\rEND:VCALENDAR\r";
        let imp = parse_ics(doc, "c", "C", "#000000").unwrap();
        assert_eq!(imp.events.len(), 1);
        // Orphan continuation line is an error.
        let bad = " SUMMARY:orphan\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n";
        assert!(parse_ics(bad, "c", "C", "#000000").is_err());
    }

    #[test]
    fn merge_import_dedupes_within_import() {
        let doc = "BEGIN:VCALENDAR\r\nX-WR-CALNAME:Work\r\nBEGIN:VEVENT\r\nUID:dup\r\nSEQUENCE:1\r\nDTSTART:20261215T090000Z\r\nSUMMARY:Old\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:dup\r\nSEQUENCE:2\r\nDTSTART:20261215T090000Z\r\nSUMMARY:New\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "work", "Work", "#000000").unwrap();
        let mut store = CalendarStore::new();
        let report = merge_import(&mut store, imp);
        assert_eq!(report.added, 1);
        assert_eq!(report.updated, 0);
        assert_eq!(store.events.len(), 1);
        assert_eq!(store.events[0].title, "New");
    }

    #[test]
    fn sub_daily_rrule_imports_exports_and_rejects_ordinal_byday() {
        // Leap-5: HOURLY/MINUTELY/SECONDLY are modelled, not
        // warned-and-dropped.
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:h1\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T090500Z\r\nSUMMARY:Hourly check\r\nRRULE:FREQ=HOURLY;INTERVAL=3;COUNT=5;BYMINUTE=0,30\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "c", "C", "#000000").unwrap();
        let rule = imp.events[0].recurrence.as_ref().expect("recurrence kept");
        assert_eq!(rule.freq, crate::model::Frequency::Hourly);
        assert_eq!(rule.interval, 3);
        assert_eq!(rule.by_minute, vec![0, 30]);
        let out = write_ics(&imp.calendar, &imp.events, imp.events[0].start);
        assert!(out.contains("RRULE:FREQ=HOURLY"), "{out}");
        let back = parse_ics(&out, "c", "C", "#000000").unwrap();
        assert_eq!(back.events[0].recurrence, imp.events[0].recurrence);
        // Ordinal BYDAY under a sub-daily FREQ is rejected by
        // parse_rrule; import keeps the event without
        // recurrence plus a warning, never a guess.
        assert!(parse_rrule("FREQ=HOURLY;BYDAY=2TU", 0).is_err());
        let bad = doc.replace("BYMINUTE=0,30", "BYDAY=2TU");
        let imp_bad = parse_ics(&bad, "c", "C", "#000000").unwrap();
        assert!(imp_bad.events[0].recurrence.is_none());
        assert!(
            imp_bad
                .warnings
                .iter()
                .any(|w| w.contains("ordinal with a sub-daily")),
            "{:?}",
            imp_bad.warnings
        );
        // Persist round-trips through the same RRULE text.
        assert_eq!(
            parse_rrule("FREQ=MINUTELY;INTERVAL=15;COUNT=8", 0)
                .unwrap()
                .freq,
            crate::model::Frequency::Minutely
        );
        assert_eq!(
            parse_rrule("FREQ=SECONDLY;BYSECOND=0,30", 0).unwrap().freq,
            crate::model::Frequency::Secondly
        );
    }

    #[test]
    fn proof83_hostile_params_status_uri_and_identity() {
        let doc = |extra: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTART:20261215T090000Z\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        // Duplicate / empty / stray-quote parameters are ambiguous, not first-wins.
        assert!(parse_ics(
            &doc("DTEND;TZID=UTC;TZID=Europe/Paris:20261215T100000\r\n"),
            "c",
            "C",
            "#000"
        )
        .is_err());
        assert!(parse_ics(&doc("DTEND;TZID=:20261215T100000\r\n"), "c", "C", "#000").is_err());
        assert!(parse_ics(
            &doc("ATTENDEE;CN=a\"b:mailto:a@example.com\r\n"),
            "c",
            "C",
            "#000"
        )
        .is_err());
        // Unknown STATUS/TRANSP and non-canonical SEQUENCE warn, never silently coerce.
        let imp = parse_ics(
            &doc("STATUS:BOGUS\r\nTRANSP:BOGUS\r\nSEQUENCE:+3\r\n"),
            "c",
            "C",
            "#000",
        )
        .unwrap();
        assert_eq!(imp.events[0].sequence, 0);
        for needle in ["STATUS", "TRANSP", "SEQUENCE"] {
            assert!(
                imp.warnings.iter().any(|w| w.contains(needle)),
                "{needle}: {:?}",
                imp.warnings
            );
        }
        // Hostile URI / organizer / attendee values are not kept raw.
        let imp = parse_ics(
            &doc("URL:javascript:alert(1)\r\nORGANIZER:mailto:a b@example.com\r\nATTENDEE:mailto:x\u{202e}y@example.com\r\n"),
            "c", "C", "#000",
        ).unwrap();
        assert!(imp.events[0].url.is_empty(), "{:?}", imp.events[0].url);
        assert!(
            !imp.events[0].organizer.contains([' ', '\u{202e}']),
            "{:?}",
            imp.events[0].organizer
        );
        assert!(
            imp.events[0]
                .attendees
                .iter()
                .all(|a| !a.contains('\u{202e}')),
            "{:?}",
            imp.events[0].attendees
        );
        assert!(
            imp.warnings.iter().any(|w| w.contains("URL")),
            "{:?}",
            imp.warnings
        );
        // Display-spoof format chars never survive title/UID/export text.
        let imp = parse_ics(
            &doc("SUMMARY:Pay\u{202e}fdp.exe\u{2066}\r\n"),
            "c",
            "C",
            "#000",
        )
        .unwrap();
        assert_eq!(imp.events[0].title, "Payfdp.exe");
        assert_eq!(escape_text("a\u{202e}b\u{fe0f}c\u{e0100}d"), "abcd");
        let bad_uid = doc("").replace("UID:u1", "UID:u\u{202e}1");
        assert!(parse_ics(&bad_uid, "c", "C", "#000").is_err());
        // Negative event DURATION warns and never ends before it starts.
        let imp = parse_ics(&doc("DURATION:-PT15M\r\n"), "c", "C", "#000").unwrap();
        assert_eq!(imp.events[0].end, imp.events[0].start);
        assert!(
            imp.warnings.iter().any(|w| w.contains("DURATION")),
            "{:?}",
            imp.warnings
        );
        // Malformed RDATE period / empty EXDATE item warn instead of guessing.
        let imp = parse_ics(
            &doc("RDATE:20261216T090000Z/20261216T080000Z\r\nEXDATE:20261217T090000Z,\r\n"),
            "c",
            "C",
            "#000",
        )
        .unwrap();
        assert!(
            imp.events[0].rdates.is_empty(),
            "{:?}",
            imp.events[0].rdates
        );
        assert!(
            imp.warnings.iter().any(|w| w.contains("RDATE")),
            "{:?}",
            imp.warnings
        );
        assert!(
            imp.warnings.iter().any(|w| w.contains("EXDATE")),
            "{:?}",
            imp.warnings
        );
        // Non-RFC duration sign / RRULE signed numerics refused.
        assert_eq!(parse_ics_duration("+P1D"), None);
        assert!(parse_rrule("FREQ=DAILY;INTERVAL=+2", 0).is_err());
        assert!(parse_rrule("FREQ=DAILY;BYMONTH=+1", 0).is_err());
        assert!(parse_rrule("FREQ=DAILY;COUNT=+3", 0).is_err());

        // VALUE/TZID coherence: mismatched or contradictory params error, not guess.
        assert!(parse_ics(
            &doc("DTEND;VALUE=DATE:20261215T100000Z\r\n"),
            "c",
            "C",
            "#000"
        )
        .is_err());
        assert!(parse_ics(&doc("DTEND;VALUE=DATE-TIME:20261215\r\n"), "c", "C", "#000").is_err());
        assert!(parse_ics(
            &doc("DTEND;VALUE=BOGUS:20261215T100000Z\r\n"),
            "c",
            "C",
            "#000"
        )
        .is_err());
        assert!(parse_ics(
            &doc("DTEND;TZID=UTC:20261215T100000Z\r\n"),
            "c",
            "C",
            "#000"
        )
        .is_err());
        let imp = parse_ics(
            &doc("BEGIN:VALARM\r\nACTION:BOGUS\r\nTRIGGER;RELATED=BOGUS:-PT15M\r\nEND:VALARM\r\n"),
            "c",
            "C",
            "#000",
        )
        .unwrap();
        assert!(
            imp.events[0].reminders.is_empty(),
            "{:?}",
            imp.events[0].reminders
        );
        assert!(
            imp.warnings
                .iter()
                .any(|w| w.contains("RELATED") || w.contains("ACTION")),
            "{:?}",
            imp.warnings
        );
    }

    #[test]
    fn proof101_ics_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
        ] {
            assert!(is_invisible_format(c), "U+{:04X}", c as u32);
            assert_eq!(sanitize_imported_text(&format!("a{c}b")), "ab");
        }
    }
    // ---- #763: RRULE expansion edge cases vs references ----
    //
    // Every expected list below was produced by python-dateutil (the
    // `rrule_ref.py` script described in the PR for #763), not typed by
    // hand; each case names its dateutil call, and the RFC 5545 section
    // 3.8.5.3 examples also cite the RFC text they match. All DTSTARTs
    // conform to their rule, because crabby (per RFC 5545) always counts
    // DTSTART as the first instance while dateutil only does so when it
    // matches the rule. DST cases resolve UTC with Python
    // `zoneinfo` and fold=0, which is the RFC 5545 section 3.3.5 policy
    // (gap: offset before the transition; overlap: first occurrence).

    struct Case {
        name: &'static str,
        dtstart: &'static str,
        rrule: &'static str,
        extra: &'static str,
        from: (i32, u32, u32),
        to: (i32, u32, u32),
        wall: &'static [&'static str],
        utc: &'static [&'static str],
    }

    fn run_reference_cases(cases: &[Case]) {
        for c in cases {
            let doc = format!(
                "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:{}\n{}\nDURATION:PT1H\nSUMMARY:X\n\
                 RRULE:{}\n{}END:VEVENT\nEND:VCALENDAR\n",
                c.name, c.dtstart, c.rrule, c.extra
            );
            let imp = parse_ics(&doc, "c", "X", "#000000").unwrap();
            assert!(imp.warnings.is_empty(), "{}: {:?}", c.name, imp.warnings);
            let event = &imp.events[0];
            let occ = event.occurrences_between(
                DateTime::midnight(d(c.from.0, c.from.1, c.from.2)),
                DateTime::midnight(d(c.to.0, c.to.1, c.to.2)),
            );
            let wall: Vec<String> = occ.iter().map(|o| o.start.iso()).collect();
            assert_eq!(wall, c.wall, "{}", c.name);
            if !c.utc.is_empty() {
                let utc: Vec<String> = occ
                    .iter()
                    .map(|o| event.occurrence_start_utc(o).unwrap().iso())
                    .collect();
                assert_eq!(utc, c.utc, "{} (UTC)", c.name);
            }
        }
    }

    // generated by rrule_ref.py: python-dateutil 4.0.0, Python 3.14.0
    const REF_BYWEEKNO: &[Case] = &[
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;BYWEEKNO=1;BYDAY=MO", dtstart=datetime(2024, 12, 30, 9, 0))); between(datetime(2024, 1, 1), datetime(2030, 1, 1), inc=True)
        Case {
            name: "byweekno_1_monday_starts_in_previous_year",
            dtstart: "DTSTART:20241230T090000",
            rrule: "FREQ=YEARLY;COUNT=4;BYWEEKNO=1;BYDAY=MO",
            extra: "",
            from: (2024, 1, 1),
            to: (2030, 1, 1),
            wall: &[
                "2024-12-30 09:00",
                "2025-12-29 09:00",
                "2027-01-04 09:00",
                "2028-01-03 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3;BYWEEKNO=53;BYDAY=TH", dtstart=datetime(2015, 12, 31, 9, 0))); between(datetime(2015, 1, 1), datetime(2040, 1, 1), inc=True)
        Case {
            name: "byweekno_53_only_in_long_years",
            dtstart: "DTSTART:20151231T090000",
            rrule: "FREQ=YEARLY;COUNT=3;BYWEEKNO=53;BYDAY=TH",
            extra: "",
            from: (2015, 1, 1),
            to: (2040, 1, 1),
            wall: &["2015-12-31 09:00", "2020-12-31 09:00", "2026-12-31 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;BYWEEKNO=-1;BYDAY=SU", dtstart=datetime(2027, 1, 3, 9, 0))); between(datetime(2026, 1, 1), datetime(2031, 1, 1), inc=True)
        Case {
            name: "byweekno_minus_1_sunday",
            dtstart: "DTSTART:20270103T090000",
            rrule: "FREQ=YEARLY;COUNT=4;BYWEEKNO=-1;BYDAY=SU",
            extra: "",
            from: (2026, 1, 1),
            to: (2031, 1, 1),
            wall: &[
                "2027-01-03 09:00",
                "2028-01-02 09:00",
                "2028-12-31 09:00",
                "2029-12-30 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;WKST=SU;BYWEEKNO=1;BYDAY=SU", dtstart=datetime(2023, 1, 1, 9, 0))); between(datetime(2023, 1, 1), datetime(2028, 1, 1), inc=True)
        Case {
            name: "byweekno_1_wkst_su_sunday",
            dtstart: "DTSTART:20230101T090000",
            rrule: "FREQ=YEARLY;COUNT=4;WKST=SU;BYWEEKNO=1;BYDAY=SU",
            extra: "",
            from: (2023, 1, 1),
            to: (2028, 1, 1),
            wall: &[
                "2023-01-01 09:00",
                "2023-12-31 09:00",
                "2024-12-29 09:00",
                "2026-01-04 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;WKST=MO;BYWEEKNO=1;BYDAY=SU", dtstart=datetime(2023, 1, 8, 9, 0))); between(datetime(2023, 1, 1), datetime(2028, 1, 1), inc=True)
        Case {
            name: "byweekno_1_wkst_mo_sunday",
            dtstart: "DTSTART:20230108T090000",
            rrule: "FREQ=YEARLY;COUNT=4;WKST=MO;BYWEEKNO=1;BYDAY=SU",
            extra: "",
            from: (2023, 1, 1),
            to: (2028, 1, 1),
            wall: &[
                "2023-01-08 09:00",
                "2024-01-07 09:00",
                "2025-01-05 09:00",
                "2026-01-04 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;BYWEEKNO=20;BYSETPOS=1,-1", dtstart=datetime(2026, 5, 11, 9, 0))); between(datetime(2026, 1, 1), datetime(2029, 1, 1), inc=True)
        Case {
            name: "byweekno_20_whole_week_setpos_first_last",
            dtstart: "DTSTART:20260511T090000",
            rrule: "FREQ=YEARLY;COUNT=4;BYWEEKNO=20;BYSETPOS=1,-1",
            extra: "",
            from: (2026, 1, 1),
            to: (2029, 1, 1),
            wall: &[
                "2026-05-11 09:00",
                "2026-05-17 09:00",
                "2027-05-17 09:00",
                "2027-05-23 09:00",
            ],
            utc: &[],
        },
    ];

    const REF_BYYEARDAY: &[Case] = &[
        // RFC 5545 section 3.8.5.3, 'Every third year on the 1st, 100th, and 200th day for 10 occurrences'; checked against dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;INTERVAL=3;COUNT=10;BYYEARDAY=1,100,200", dtstart=datetime(1997, 1, 1, 9, 0))); between(datetime(1997, 1, 1), datetime(2010, 1, 1), inc=True)
        Case {
            name: "byyearday_rfc_every_third_year",
            dtstart: "DTSTART:19970101T090000",
            rrule: "FREQ=YEARLY;INTERVAL=3;COUNT=10;BYYEARDAY=1,100,200",
            extra: "",
            from: (1997, 1, 1),
            to: (2010, 1, 1),
            wall: &[
                "1997-01-01 09:00",
                "1997-04-10 09:00",
                "1997-07-19 09:00",
                "2000-01-01 09:00",
                "2000-04-09 09:00",
                "2000-07-18 09:00",
                "2003-01-01 09:00",
                "2003-04-10 09:00",
                "2003-07-19 09:00",
                "2006-01-01 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3;BYYEARDAY=366", dtstart=datetime(2024, 12, 31, 9, 0))); between(datetime(2024, 1, 1), datetime(2040, 1, 1), inc=True)
        Case {
            name: "byyearday_366_leap_years_only",
            dtstart: "DTSTART:20241231T090000",
            rrule: "FREQ=YEARLY;COUNT=3;BYYEARDAY=366",
            extra: "",
            from: (2024, 1, 1),
            to: (2040, 1, 1),
            wall: &["2024-12-31 09:00", "2028-12-31 09:00", "2032-12-31 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3;BYYEARDAY=-366", dtstart=datetime(2024, 1, 1, 9, 0))); between(datetime(2024, 1, 1), datetime(2040, 1, 1), inc=True)
        Case {
            name: "byyearday_minus_366_leap_years_only",
            dtstart: "DTSTART:20240101T090000",
            rrule: "FREQ=YEARLY;COUNT=3;BYYEARDAY=-366",
            extra: "",
            from: (2024, 1, 1),
            to: (2040, 1, 1),
            wall: &["2024-01-01 09:00", "2028-01-01 09:00", "2032-01-01 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;BYYEARDAY=60", dtstart=datetime(2023, 3, 1, 9, 0))); between(datetime(2023, 1, 1), datetime(2030, 1, 1), inc=True)
        Case {
            name: "byyearday_60_feb29_or_mar1",
            dtstart: "DTSTART:20230301T090000",
            rrule: "FREQ=YEARLY;COUNT=4;BYYEARDAY=60",
            extra: "",
            from: (2023, 1, 1),
            to: (2030, 1, 1),
            wall: &[
                "2023-03-01 09:00",
                "2024-02-29 09:00",
                "2025-03-01 09:00",
                "2026-03-01 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3;BYYEARDAY=1,100,200;BYMONTH=4", dtstart=datetime(2023, 4, 10, 9, 0))); between(datetime(2023, 1, 1), datetime(2030, 1, 1), inc=True)
        Case {
            name: "byyearday_limited_by_bymonth",
            dtstart: "DTSTART:20230410T090000",
            rrule: "FREQ=YEARLY;COUNT=3;BYYEARDAY=1,100,200;BYMONTH=4",
            extra: "",
            from: (2023, 1, 1),
            to: (2030, 1, 1),
            wall: &["2023-04-10 09:00", "2024-04-09 09:00", "2025-04-10 09:00"],
            utc: &[],
        },
    ];

    const REF_BYSETPOS: &[Case] = &[
        // RFC 5545 section 3.8.5.3, 'The third instance into the month of one of Tuesday, Wednesday, or Thursday, for the next 3 months'; checked against dateutil:
        // rruleset(); rrule(rrulestr("FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3", dtstart=datetime(1997, 9, 4, 9, 0))); between(datetime(1997, 1, 1), datetime(1998, 1, 1), inc=True)
        Case {
            name: "bysetpos_rfc_third_tu_we_th",
            dtstart: "DTSTART:19970904T090000",
            rrule: "FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3",
            extra: "",
            from: (1997, 1, 1),
            to: (1998, 1, 1),
            wall: &["1997-09-04 09:00", "1997-10-07 09:00", "1997-11-06 09:00"],
            utc: &[],
        },
        // RFC 5545 section 3.8.5.3, 'The second-to-last weekday of the month' (first 7 shown in the RFC); checked against dateutil:
        // rruleset(); rrule(rrulestr("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2", dtstart=datetime(1997, 9, 29, 9, 0))); between(datetime(1997, 9, 1), datetime(1998, 4, 1), inc=True)
        Case {
            name: "bysetpos_rfc_second_to_last_weekday",
            dtstart: "DTSTART:19970929T090000",
            rrule: "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2",
            extra: "",
            from: (1997, 9, 1),
            to: (1998, 4, 1),
            wall: &[
                "1997-09-29 09:00",
                "1997-10-30 09:00",
                "1997-11-27 09:00",
                "1997-12-30 09:00",
                "1998-01-29 09:00",
                "1998-02-26 09:00",
                "1998-03-30 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=4;BYMONTH=3;BYDAY=SU;BYSETPOS=-1", dtstart=datetime(2026, 3, 29, 9, 0))); between(datetime(2026, 1, 1), datetime(2031, 1, 1), inc=True)
        Case {
            name: "bysetpos_last_sunday_of_march",
            dtstart: "DTSTART:20260329T090000",
            rrule: "FREQ=YEARLY;COUNT=4;BYMONTH=3;BYDAY=SU;BYSETPOS=-1",
            extra: "",
            from: (2026, 1, 1),
            to: (2031, 1, 1),
            wall: &[
                "2026-03-29 09:00",
                "2027-03-28 09:00",
                "2028-03-26 09:00",
                "2029-03-25 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=MONTHLY;COUNT=6;BYMONTHDAY=28,29,30,31;BYSETPOS=-1", dtstart=datetime(2024, 1, 31, 9, 0))); between(datetime(2024, 1, 1), datetime(2025, 1, 1), inc=True)
        Case {
            name: "bysetpos_last_existing_monthday",
            dtstart: "DTSTART:20240131T090000",
            rrule: "FREQ=MONTHLY;COUNT=6;BYMONTHDAY=28,29,30,31;BYSETPOS=-1",
            extra: "",
            from: (2024, 1, 1),
            to: (2025, 1, 1),
            wall: &[
                "2024-01-31 09:00",
                "2024-02-29 09:00",
                "2024-03-31 09:00",
                "2024-04-30 09:00",
                "2024-05-31 09:00",
                "2024-06-30 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;COUNT=4;WKST=MO;BYDAY=MO,SU;BYSETPOS=1", dtstart=datetime(2026, 1, 5, 9, 0))); between(datetime(2026, 1, 1), datetime(2026, 3, 1), inc=True)
        Case {
            name: "bysetpos_weekly_first_of_mo_su_wkst_mo",
            dtstart: "DTSTART:20260105T090000",
            rrule: "FREQ=WEEKLY;COUNT=4;WKST=MO;BYDAY=MO,SU;BYSETPOS=1",
            extra: "",
            from: (2026, 1, 1),
            to: (2026, 3, 1),
            wall: &[
                "2026-01-05 09:00",
                "2026-01-12 09:00",
                "2026-01-19 09:00",
                "2026-01-26 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;COUNT=4;WKST=SU;BYDAY=MO,SU;BYSETPOS=1", dtstart=datetime(2026, 1, 4, 9, 0))); between(datetime(2026, 1, 1), datetime(2026, 3, 1), inc=True)
        Case {
            name: "bysetpos_weekly_first_of_mo_su_wkst_su",
            dtstart: "DTSTART:20260104T090000",
            rrule: "FREQ=WEEKLY;COUNT=4;WKST=SU;BYDAY=MO,SU;BYSETPOS=1",
            extra: "",
            from: (2026, 1, 1),
            to: (2026, 3, 1),
            wall: &[
                "2026-01-04 09:00",
                "2026-01-11 09:00",
                "2026-01-18 09:00",
                "2026-01-25 09:00",
            ],
            utc: &[],
        },
    ];

    const REF_WKST: &[Case] = &[
        // RFC 5545 section 3.8.5.3, 'An example where the days generated makes a difference because of WKST' (WKST=MO); checked against dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO", dtstart=datetime(1997, 8, 5, 9, 0))); between(datetime(1997, 8, 1), datetime(1997, 10, 1), inc=True)
        Case {
            name: "wkst_rfc_mo",
            dtstart: "DTSTART:19970805T090000",
            rrule: "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO",
            extra: "",
            from: (1997, 8, 1),
            to: (1997, 10, 1),
            wall: &[
                "1997-08-05 09:00",
                "1997-08-10 09:00",
                "1997-08-19 09:00",
                "1997-08-24 09:00",
            ],
            utc: &[],
        },
        // RFC 5545 section 3.8.5.3, same example 'changing only WKST from MO to SU'; checked against dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU", dtstart=datetime(1997, 8, 5, 9, 0))); between(datetime(1997, 8, 1), datetime(1997, 10, 1), inc=True)
        Case {
            name: "wkst_rfc_su",
            dtstart: "DTSTART:19970805T090000",
            rrule: "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU",
            extra: "",
            from: (1997, 8, 1),
            to: (1997, 10, 1),
            wall: &[
                "1997-08-05 09:00",
                "1997-08-17 09:00",
                "1997-08-19 09:00",
                "1997-08-31 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;INTERVAL=2;COUNT=6;WKST=SA;BYDAY=FR,SA", dtstart=datetime(2026, 1, 2, 9, 0))); between(datetime(2026, 1, 1), datetime(2026, 4, 1), inc=True)
        Case {
            name: "wkst_sa_biweekly_fr_sa",
            dtstart: "DTSTART:20260102T090000",
            rrule: "FREQ=WEEKLY;INTERVAL=2;COUNT=6;WKST=SA;BYDAY=FR,SA",
            extra: "",
            from: (2026, 1, 1),
            to: (2026, 4, 1),
            wall: &[
                "2026-01-02 09:00",
                "2026-01-10 09:00",
                "2026-01-16 09:00",
                "2026-01-24 09:00",
                "2026-01-30 09:00",
                "2026-02-07 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;INTERVAL=2;COUNT=6;WKST=TH;BYDAY=WE,TH", dtstart=datetime(2026, 1, 7, 9, 0))); between(datetime(2026, 1, 1), datetime(2026, 4, 1), inc=True)
        Case {
            name: "wkst_th_biweekly_we_th",
            dtstart: "DTSTART:20260107T090000",
            rrule: "FREQ=WEEKLY;INTERVAL=2;COUNT=6;WKST=TH;BYDAY=WE,TH",
            extra: "",
            from: (2026, 1, 1),
            to: (2026, 4, 1),
            wall: &[
                "2026-01-07 09:00",
                "2026-01-15 09:00",
                "2026-01-21 09:00",
                "2026-01-29 09:00",
                "2026-02-04 09:00",
                "2026-02-12 09:00",
            ],
            utc: &[],
        },
    ];

    const REF_LEAP_FEB29: &[Case] = &[
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3", dtstart=datetime(2024, 2, 29, 9, 0))); between(datetime(2024, 1, 1), datetime(2040, 1, 1), inc=True)
        Case {
            name: "leap_yearly_feb29_skips_common_years",
            dtstart: "DTSTART:20240229T090000",
            rrule: "FREQ=YEARLY;COUNT=3",
            extra: "",
            from: (2024, 1, 1),
            to: (2040, 1, 1),
            wall: &["2024-02-29 09:00", "2028-02-29 09:00", "2032-02-29 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;INTERVAL=4;COUNT=2", dtstart=datetime(2096, 2, 29, 9, 0))); between(datetime(2096, 1, 1), datetime(2110, 1, 1), inc=True)
        Case {
            name: "leap_yearly_interval4_skips_2100",
            dtstart: "DTSTART:20960229T090000",
            rrule: "FREQ=YEARLY;INTERVAL=4;COUNT=2",
            extra: "",
            from: (2096, 1, 1),
            to: (2110, 1, 1),
            wall: &["2096-02-29 09:00", "2104-02-29 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=5;BYMONTH=2;BYMONTHDAY=-1", dtstart=datetime(2024, 2, 29, 9, 0))); between(datetime(2024, 1, 1), datetime(2030, 1, 1), inc=True)
        Case {
            name: "leap_last_day_of_february",
            dtstart: "DTSTART:20240229T090000",
            rrule: "FREQ=YEARLY;COUNT=5;BYMONTH=2;BYMONTHDAY=-1",
            extra: "",
            from: (2024, 1, 1),
            to: (2030, 1, 1),
            wall: &[
                "2024-02-29 09:00",
                "2025-02-28 09:00",
                "2026-02-28 09:00",
                "2027-02-28 09:00",
                "2028-02-29 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=MONTHLY;BYMONTHDAY=29", dtstart=datetime(2023, 1, 29, 9, 0))); between(datetime(2023, 1, 1), datetime(2024, 4, 1), inc=True)
        Case {
            name: "leap_monthly_29th_skips_short_february",
            dtstart: "DTSTART:20230129T090000",
            rrule: "FREQ=MONTHLY;BYMONTHDAY=29",
            extra: "",
            from: (2023, 1, 1),
            to: (2024, 4, 1),
            wall: &[
                "2023-01-29 09:00",
                "2023-03-29 09:00",
                "2023-04-29 09:00",
                "2023-05-29 09:00",
                "2023-06-29 09:00",
                "2023-07-29 09:00",
                "2023-08-29 09:00",
                "2023-09-29 09:00",
                "2023-10-29 09:00",
                "2023-11-29 09:00",
                "2023-12-29 09:00",
                "2024-01-29 09:00",
                "2024-02-29 09:00",
                "2024-03-29 09:00",
            ],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=DAILY;UNTIL=20240229T090000", dtstart=datetime(2024, 2, 25, 9, 0))); between(datetime(2024, 2, 1), datetime(2024, 4, 1), inc=True)
        Case {
            name: "leap_until_date_on_feb29",
            dtstart: "DTSTART:20240225T090000",
            rrule: "FREQ=DAILY;UNTIL=20240229T090000",
            extra: "",
            from: (2024, 2, 1),
            to: (2024, 4, 1),
            wall: &[
                "2024-02-25 09:00",
                "2024-02-26 09:00",
                "2024-02-27 09:00",
                "2024-02-28 09:00",
                "2024-02-29 09:00",
            ],
            utc: &[],
        },
    ];

    const REF_EXDATE_FIRST: &[Case] = &[
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;COUNT=4", dtstart=datetime(2026, 1, 5, 9, 0))); exdate(datetime(2026, 1, 5, 9, 0)); between(datetime(2026, 1, 1), datetime(2026, 3, 1), inc=True)
        Case {
            name: "exdate_removes_dtstart_count_still_counts_it",
            dtstart: "DTSTART:20260105T090000",
            rrule: "FREQ=WEEKLY;COUNT=4",
            extra: "EXDATE:20260105T090000\n",
            from: (2026, 1, 1),
            to: (2026, 3, 1),
            wall: &["2026-01-12 09:00", "2026-01-19 09:00", "2026-01-26 09:00"],
            utc: &[],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=YEARLY;COUNT=3;BYWEEKNO=20;BYDAY=MO", dtstart=datetime(1997, 5, 12, 9, 0))); exdate(datetime(1997, 5, 12, 9, 0)); between(datetime(1997, 1, 1), datetime(2001, 1, 1), inc=True)
        Case {
            name: "exdate_removes_first_of_byweekno_series",
            dtstart: "DTSTART:19970512T090000",
            rrule: "FREQ=YEARLY;COUNT=3;BYWEEKNO=20;BYDAY=MO",
            extra: "EXDATE:19970512T090000\n",
            from: (1997, 1, 1),
            to: (2001, 1, 1),
            wall: &["1998-05-11 09:00", "1999-05-17 09:00"],
            utc: &[],
        },
    ];

    const REF_DST_ADJACENT: &[Case] = &[
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=DAILY;COUNT=3", dtstart=datetime(2026, 3, 7, 2, 30))); between(datetime(2026, 3, 1), datetime(2026, 3, 15), inc=True); UTC via zoneinfo.ZoneInfo('America/New_York'), fold=0
        Case {
            name: "dst_ny_daily_into_spring_gap",
            dtstart: "DTSTART;TZID=America/New_York:20260307T023000",
            rrule: "FREQ=DAILY;COUNT=3",
            extra: "",
            from: (2026, 3, 1),
            to: (2026, 3, 15),
            wall: &["2026-03-07 02:30", "2026-03-08 02:30", "2026-03-09 02:30"],
            utc: &["2026-03-07 07:30", "2026-03-08 07:30", "2026-03-09 06:30"],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=DAILY;COUNT=3", dtstart=datetime(2026, 10, 31, 1, 30))); between(datetime(2026, 10, 25), datetime(2026, 11, 8), inc=True); UTC via zoneinfo.ZoneInfo('America/New_York'), fold=0
        Case {
            name: "dst_ny_daily_into_fall_overlap",
            dtstart: "DTSTART;TZID=America/New_York:20261031T013000",
            rrule: "FREQ=DAILY;COUNT=3",
            extra: "",
            from: (2026, 10, 25),
            to: (2026, 11, 8),
            wall: &["2026-10-31 01:30", "2026-11-01 01:30", "2026-11-02 01:30"],
            utc: &["2026-10-31 05:30", "2026-11-01 05:30", "2026-11-02 06:30"],
        },
        // dateutil:
        // rruleset(); rrule(rrulestr("FREQ=WEEKLY;COUNT=3", dtstart=datetime(2026, 3, 22, 9, 0))); between(datetime(2026, 3, 1), datetime(2026, 4, 30), inc=True); UTC via zoneinfo.ZoneInfo('Europe/Berlin'), fold=0
        Case {
            name: "dst_berlin_weekly_last_sunday_march",
            dtstart: "DTSTART;TZID=Europe/Berlin:20260322T090000",
            rrule: "FREQ=WEEKLY;COUNT=3",
            extra: "",
            from: (2026, 3, 1),
            to: (2026, 4, 30),
            wall: &["2026-03-22 09:00", "2026-03-29 09:00", "2026-04-05 09:00"],
            utc: &["2026-03-22 08:00", "2026-03-29 07:00", "2026-04-05 07:00"],
        },
    ];

    #[test]
    fn rrule_reference_byweekno() {
        run_reference_cases(REF_BYWEEKNO);
    }

    #[test]
    fn rrule_reference_byyearday() {
        run_reference_cases(REF_BYYEARDAY);
    }

    #[test]
    fn rrule_reference_bysetpos() {
        run_reference_cases(REF_BYSETPOS);
    }

    #[test]
    fn rrule_reference_wkst() {
        run_reference_cases(REF_WKST);
    }

    #[test]
    fn rrule_reference_leap_feb29() {
        run_reference_cases(REF_LEAP_FEB29);
    }

    #[test]
    fn rrule_reference_exdate_first_instance() {
        run_reference_cases(REF_EXDATE_FIRST);
    }

    #[test]
    fn rrule_reference_dst_adjacent() {
        run_reference_cases(REF_DST_ADJACENT);
    }

    #[test]
    fn rrule_reference_count_and_until_together() {
        // RFC 5545 section 3.3.10: COUNT and UNTIL "MUST NOT occur in
        // the same 'recur'". Crabby refuses the rule and keeps the event
        // as a single instance with a warning. dateutil is lenient here:
        // rrulestr("FREQ=DAILY;COUNT=10;UNTIL=20260105T090000",
        // dtstart=datetime(2026, 1, 1, 9)) yields Jan 1..5 with a
        // DeprecationWarning; that is not adopted. Known gap: the series
        // is dropped rather than bounded by the earlier limit.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:both\nDTSTART:20260101T090000\n\
                   DURATION:PT1H\nSUMMARY:X\nRRULE:FREQ=DAILY;COUNT=10;UNTIL=20260105T090000\n\
                   END:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.events[0].recurrence.is_none());
        assert!(
            imp.warnings
                .iter()
                .any(|w| w.contains("COUNT and UNTIL") && w.contains("without recurrence")),
            "{:?}",
            imp.warnings
        );
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 1, 1)),
                DateTime::midnight(d(2026, 2, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(occ, vec!["2026-01-01 09:00"]);
    }

    #[test]
    fn rrule_reference_case_count() {
        let total = [
            REF_BYWEEKNO,
            REF_BYYEARDAY,
            REF_BYSETPOS,
            REF_WKST,
            REF_LEAP_FEB29,
            REF_EXDATE_FIRST,
            REF_DST_ADJACENT,
        ]
        .iter()
        .map(|cases| cases.len())
        .sum::<usize>();
        assert!(total >= 20, "{total}");
    }

    #[test]
    fn rrule_reference_utc_until_on_tzid_series() {
        // RFC 5545 section 3.3.10: with a TZID DTSTART, UNTIL MUST be
        // given in UTC. dateutil, DTSTART = datetime(2026, 12, 7, 9,
        // tzinfo=ZoneInfo("America/New_York")):
        // rrulestr("FREQ=DAILY;UNTIL=20261210T130000Z", dtstart=DTSTART)
        // -> Dec 7, 8, 9 (Dec 10 09:00 EST is 14:00Z, after UNTIL).
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:utc-until\n\
                   DTSTART;TZID=America/New_York:20261207T090000\nDURATION:PT1H\nSUMMARY:X\n\
                   RRULE:FREQ=DAILY;UNTIL=20261210T130000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec!["2026-12-07 09:00", "2026-12-08 09:00", "2026-12-09 09:00"]
        );
    }

    #[test]
    fn rrule_reference_utc_exdate_on_tzid_series() {
        // RFC 5545 section 3.8.5.1: an EXDATE in UTC names an instant.
        // dateutil, DTSTART = datetime(2026, 12, 7, 9,
        // tzinfo=ZoneInfo("America/New_York")):
        // rruleset(); rrule(rrulestr("FREQ=DAILY;COUNT=4", dtstart=DTSTART));
        // exdate(datetime(2026, 12, 7, 14, tzinfo=timezone.utc))
        // -> Dec 8, 9, 10: the UTC EXDATE removes the first instance.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:utc-exdate\n\
                   DTSTART;TZID=America/New_York:20261207T090000\nDURATION:PT1H\nSUMMARY:X\n\
                   RRULE:FREQ=DAILY;COUNT=4\nEXDATE:20261207T140000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec!["2026-12-08 09:00", "2026-12-09 09:00", "2026-12-10 09:00"]
        );
    }

    #[test]
    fn rrule_reference_utc_rdate_on_tzid_series() {
        // RFC 5545 section 3.8.5.2: an RDATE in UTC names an instant.
        // dateutil, DTSTART = datetime(2026, 12, 7, 9,
        // tzinfo=ZoneInfo("America/New_York")):
        // rruleset(); rrule(rrulestr("FREQ=DAILY;COUNT=2", dtstart=DTSTART));
        // rdate(datetime(2026, 12, 20, 14, tzinfo=timezone.utc))
        // -> Dec 7, 8, 20 at 09:00 New York wall time.
        let doc = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:utc-rdate\n\
                   DTSTART;TZID=America/New_York:20261207T090000\nDURATION:PT1H\nSUMMARY:X\n\
                   RRULE:FREQ=DAILY;COUNT=2\nRDATE:20261220T140000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        let occ: Vec<String> = imp.events[0]
            .occurrences_between(
                DateTime::midnight(d(2026, 12, 1)),
                DateTime::midnight(d(2027, 1, 1)),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            occ,
            vec!["2026-12-07 09:00", "2026-12-08 09:00", "2026-12-20 09:00"]
        );
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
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
            assert!(is_invisible_format(c), "{c:?}");
            assert_eq!(sanitize_imported_text(&format!("a{c}b")), "ab");
        }
    }
    #[test]
    fn dtstamp_parsed_only_as_utc_and_orders_revisions() {
        let doc = |dtstamp: &str, seq: u32| {
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\n\
                 DTSTAMP:{dtstamp}\r\nDTSTART:20261221T140000Z\r\nDTEND:20261221T150000Z\r\n\
                 SUMMARY:S\r\nSEQUENCE:{seq}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let import = parse_ics(&doc("20261220T120000Z", 2), "c", "C", "#000000").unwrap();
        assert!(import.events[0].dtstamp.is_some());
        // Floating DTSTAMP: no agreed instant, dropped + warned.
        let import = parse_ics(&doc("20261220T120000", 2), "c", "C", "#000000").unwrap();
        assert!(import.events[0].dtstamp.is_none());
        assert!(
            import.warnings.iter().any(|w| w.contains("DTSTAMP")),
            "{:?}",
            import.warnings
        );
        // Ordering: SEQUENCE first, DTSTAMP second.
        let older = parse_ics(&doc("20261220T120000Z", 2), "c", "C", "#000000").unwrap();
        let newer = parse_ics(&doc("20261220T180000Z", 2), "c", "C", "#000000").unwrap();
        assert!(revision_is_stale(&older.events[0], &newer.events[0]));
        assert!(!revision_is_stale(&newer.events[0], &older.events[0]));
        let higher_seq = parse_ics(&doc("20261219T120000Z", 3), "c", "C", "#000000").unwrap();
        assert!(!revision_is_stale(&higher_seq.events[0], &newer.events[0]));
    }

    #[test]
    fn exdate_in_foreign_zone_excludes_the_named_occurrence() {
        // Weekly 09:00 New York; EXDATE names the Dec 28
        // occurrence as 14:00 London (same instant, EST week).
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u2\r\n\
            DTSTART;TZID=America/New_York:20261221T090000\r\n\
            DTEND;TZID=America/New_York:20261221T100000\r\n\
            RRULE:FREQ=WEEKLY;COUNT=3\r\n\
            EXDATE;TZID=Europe/London:20261228T140000\r\n\
            SUMMARY:S\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let import = parse_ics(text, "c", "C", "#000000").unwrap();
        let e = &import.events[0];
        let starts: Vec<String> = e
            .occurrences_between(
                DateTime::at(Date::new(2026, 12, 1).unwrap(), 0, 0),
                DateTime::at(Date::new(2027, 2, 1).unwrap(), 0, 0),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(starts, vec!["2026-12-21 09:00", "2027-01-04 09:00"]);
    }

    #[test]
    fn until_exported_in_dtstart_frame() {
        // Zoned series: UNTIL must export as a UTC instant,
        // not a floating wall time other readers miscompare.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u3\r\n\
            DTSTART;TZID=America/New_York:20260302T090000\r\n\
            DTEND;TZID=America/New_York:20260302T100000\r\n\
            RRULE:FREQ=WEEKLY;UNTIL=20260316T130000Z\r\n\
            SUMMARY:S\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let import = parse_ics(text, "c", "C", "#000000").unwrap();
        let out = write_ics(
            &import.calendar,
            &import.events,
            DateTime::at(Date::new(2026, 3, 1).unwrap(), 12, 0),
        );
        assert!(out.contains("UNTIL=20260316T130000Z"), "{out}");
        // Round-trip keeps the same last occurrence (Mar 16
        // 09:00 EDT = 13:00Z, inclusive).
        let back = parse_ics(&out, "c", "C", "#000000").unwrap();
        let starts: Vec<String> = back.events[0]
            .occurrences_between(
                DateTime::at(Date::new(2026, 3, 1).unwrap(), 0, 0),
                DateTime::at(Date::new(2026, 5, 1).unwrap(), 0, 0),
            )
            .iter()
            .map(|o| o.start.iso())
            .collect();
        assert_eq!(
            starts,
            vec!["2026-03-02 09:00", "2026-03-09 09:00", "2026-03-16 09:00"]
        );
        // All-day series: UNTIL exports as a date.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u4\r\n\
            DTSTART;VALUE=DATE:20261221\r\nDTEND;VALUE=DATE:20261222\r\n\
            RRULE:FREQ=DAILY;UNTIL=20261225\r\n\
            SUMMARY:S\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let import = parse_ics(text, "c", "C", "#000000").unwrap();
        let out = write_ics(
            &import.calendar,
            &import.events,
            DateTime::at(Date::new(2026, 12, 1).unwrap(), 12, 0),
        );
        assert!(out.contains("UNTIL=20261225"), "{out}");
        assert!(!out.contains("UNTIL=20261225T"), "{out}");
    }
}

#[cfg(test)]
mod range_future_ics_tests {
    use super::*;
    use crate::model::CalendarStore;

    fn store_titles(imp: &IcsImport) -> Vec<String> {
        let mut store = CalendarStore::new();
        store.calendars.push(imp.calendar.clone());
        store.events = imp.events.clone();
        store
            .occurrences_between(
                DateTime::midnight(Date::new(2026, 12, 1).unwrap()),
                DateTime::midnight(Date::new(2027, 2, 1).unwrap()),
            )
            .iter()
            .map(|o| format!("{} {}", o.start.iso(), o.title))
            .collect()
    }

    const FUTURE_DOC: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VEVENT\r\nUID:s1\r\nDTSTART:20261207T090000Z\r\nDTEND:20261207T100000Z\r\n\
SUMMARY:Standup\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s1\r\nRECURRENCE-ID;RANGE=THISANDFUTURE:20261221T090000Z\r\n\
DTSTART:20261221T110000Z\r\nDTEND:20261221T120000Z\r\nSUMMARY:Standup (new time)\r\n\
RRULE:FREQ=WEEKLY;COUNT=2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn thisandfuture_tail_replaces_master_tail_and_round_trips() {
        let imp = parse_ics(FUTURE_DOC, "work", "Work", "#1E3A5F").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let tail = imp.events.iter().find(|e| e.is_override()).unwrap();
        assert!(tail.recurrence_id_range_future);
        assert!(tail.recurrence.is_some(), "tail keeps its own RRULE");
        let master = imp.events.iter().find(|e| !e.is_override()).unwrap();
        assert!(
            master.exdates.is_empty(),
            "no synthetic single EXDATE for a future tail"
        );
        assert_eq!(
            store_titles(&imp),
            vec![
                "2026-12-07 09:00 Standup",
                "2026-12-14 09:00 Standup",
                "2026-12-21 11:00 Standup (new time)",
                "2026-12-28 11:00 Standup (new time)",
            ]
        );
        let out = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(Date::new(2026, 12, 1).unwrap(), 12, 0),
        );
        assert!(
            out.contains("RECURRENCE-ID;RANGE=THISANDFUTURE:20261221T090000Z"),
            "{out}"
        );
        let back = parse_ics(&out, "work", "Work", "#1E3A5F").unwrap();
        assert_eq!(store_titles(&back), store_titles(&imp));
    }

    #[test]
    fn thisandprior_and_unknown_range_warn_as_single_override() {
        for range in ["THISANDPRIOR", "SOMEDAY"] {
            let doc = FUTURE_DOC.replace("THISANDFUTURE", range);
            let imp = parse_ics(&doc, "work", "Work", "#1E3A5F").unwrap();
            assert!(
                imp.warnings
                    .iter()
                    .any(|w| w.contains(&format!("RANGE={range}"))),
                "{range}: {:?}",
                imp.warnings
            );
            let over = imp.events.iter().find(|e| e.is_override()).unwrap();
            assert!(!over.recurrence_id_range_future, "{range}");
        }
    }

    #[test]
    fn all_day_thisandfuture() {
        let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
BEGIN:VEVENT\r\nUID:a1\r\nDTSTART;VALUE=DATE:20261207\r\nDTEND;VALUE=DATE:20261208\r\n\
SUMMARY:Market day\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:a1\r\nRECURRENCE-ID;RANGE=THISANDFUTURE;VALUE=DATE:20261221\r\n\
DTSTART;VALUE=DATE:20261222\r\nDTEND;VALUE=DATE:20261223\r\nSUMMARY:Market day (Tue)\r\n\
RRULE:FREQ=WEEKLY;COUNT=2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "work", "Work", "#1E3A5F").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        assert_eq!(
            store_titles(&imp),
            vec![
                "2026-12-07 00:00 Market day",
                "2026-12-14 00:00 Market day",
                "2026-12-22 00:00 Market day (Tue)",
                "2026-12-29 00:00 Market day (Tue)",
            ]
        );
        let out = write_ics(
            &imp.calendar,
            &imp.events,
            DateTime::at(Date::new(2026, 12, 1).unwrap(), 12, 0),
        );
        assert!(out.contains("RANGE=THISANDFUTURE"), "{out}");
        assert!(out.contains("VALUE=DATE:20261221"), "{out}");
    }

    #[test]
    fn invalid_dates_are_rejected_not_clamped() {
        // Feb 30 does not exist in any year; Feb 29 not in 2026.
        for dtstart in ["20260230T090000", "20260229T090000", "20260431T090000"] {
            let doc = format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:{dtstart}\r\n\
                 DTEND:20260501T100000\r\nSUMMARY:X\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            assert!(
                parse_ics(&doc, "work", "Work", "#1E3A5F").is_err(),
                "{dtstart} must not clamp to a real date"
            );
        }
        let ok = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20240229T090000\r\n\
                  DTEND:20240229T100000\r\nSUMMARY:X\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(parse_ics(ok, "work", "Work", "#1E3A5F").is_ok());
    }
}

#[cfg(test)]
mod hostile_reference_tests {
    //! Reference-checked hostile recurrence/timezone cases.
    //! Expected values generated with python-dateutil 2.8.2
    //! (`rruleset`/`rrulestr`, `between(..., inc=True)`) and
    //! `zoneinfo` fold=0 (the RFC 5545 gap/overlap defaults:
    //! gap read under the pre-transition offset, overlap takes
    //! the earlier instant), 2026-12-21. DTSTART always matches
    //! its rule in these cases; a DTSTART that does not match
    //! is undefined by RFC 5545 section 3.3.10 and Crabby
    //! counts it as the first instance (dateutil drops it).
    use super::*;

    fn expand(dtstart: &str, rrule: &str, extra: &str, to_year: i32) -> (Vec<String>, Vec<String>) {
        let doc = format!(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:h\n{dtstart}\nDURATION:PT1H\nSUMMARY:X\n\
             RRULE:{rrule}\n{extra}END:VEVENT\nEND:VCALENDAR\n"
        );
        let imp = parse_ics(&doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let event = &imp.events[0];
        let occ = event.occurrences_between(
            DateTime::midnight(Date::new(2023, 1, 1).unwrap()),
            DateTime::midnight(Date::new(to_year, 1, 1).unwrap()),
        );
        (
            occ.iter().map(|o| o.start.iso()).collect(),
            occ.iter()
                .filter_map(|o| event.occurrence_start_utc(o))
                .map(|u| u.iso())
                .collect(),
        )
    }

    #[test]
    fn leap_and_invalid_day_rules_skip_never_clamp() {
        // Feb 29 yearly: only leap years occur (never Feb 28/Mar 1).
        assert_eq!(
            expand(
                "DTSTART:20240229T090000",
                "FREQ=YEARLY;COUNT=3;BYMONTH=2;BYMONTHDAY=29",
                "",
                2035
            )
            .0,
            vec!["2024-02-29 09:00", "2028-02-29 09:00", "2032-02-29 09:00"]
        );
        // Monthly on the 31st skips short months.
        assert_eq!(
            expand("DTSTART:20260131T090000", "FREQ=MONTHLY;COUNT=6", "", 2028).0,
            vec![
                "2026-01-31 09:00",
                "2026-03-31 09:00",
                "2026-05-31 09:00",
                "2026-07-31 09:00",
                "2026-08-31 09:00",
                "2026-10-31 09:00",
            ]
        );
        // BYYEARDAY=366 / -366 exist only in leap years.
        assert_eq!(
            expand(
                "DTSTART:20241231T090000",
                "FREQ=YEARLY;COUNT=3;BYYEARDAY=366",
                "",
                2035
            )
            .0,
            vec!["2024-12-31 09:00", "2028-12-31 09:00", "2032-12-31 09:00"]
        );
        assert_eq!(
            expand(
                "DTSTART:20240101T090000",
                "FREQ=YEARLY;COUNT=3;BYYEARDAY=-366",
                "",
                2035
            )
            .0,
            vec!["2024-01-01 09:00", "2028-01-01 09:00", "2032-01-01 09:00"]
        );
        // 5th Monday exists only in some months; 53rd Monday of
        // the year only in some years.
        assert_eq!(
            expand(
                "DTSTART:20260330T090000",
                "FREQ=MONTHLY;COUNT=4;BYDAY=5MO",
                "",
                2028
            )
            .0,
            vec![
                "2026-03-30 09:00",
                "2026-06-29 09:00",
                "2026-08-31 09:00",
                "2026-11-30 09:00",
            ]
        );
        assert_eq!(
            expand(
                "DTSTART:20241230T090000",
                "FREQ=YEARLY;COUNT=3;BYDAY=53MO",
                "",
                2040
            )
            .0,
            vec!["2024-12-30 09:00", "2029-12-31 09:00", "2035-12-31 09:00"]
        );
    }

    #[test]
    fn yearly_byday_bymonthday_expand_over_whole_year() {
        // Without BYMONTH, YEARLY BYDAY/BYMONTHDAY expand over
        // the year (RFC 5545 table), and ordinal BYDAY is the
        // nth weekday of the year — not of DTSTART's month.
        assert_eq!(
            expand(
                "DTSTART:20260105T090000",
                "FREQ=YEARLY;COUNT=6;BYDAY=MO",
                "",
                2028
            )
            .0,
            vec![
                "2026-01-05 09:00",
                "2026-01-12 09:00",
                "2026-01-19 09:00",
                "2026-01-26 09:00",
                "2026-02-02 09:00",
                "2026-02-09 09:00",
            ]
        );
        assert_eq!(
            expand(
                "DTSTART:20260115T090000",
                "FREQ=YEARLY;COUNT=6;BYMONTHDAY=15",
                "",
                2028
            )
            .0,
            vec![
                "2026-01-15 09:00",
                "2026-02-15 09:00",
                "2026-03-15 09:00",
                "2026-04-15 09:00",
                "2026-05-15 09:00",
                "2026-06-15 09:00",
            ]
        );
        assert_eq!(
            expand(
                "DTSTART:20260518T090000",
                "FREQ=YEARLY;COUNT=3;BYDAY=20MO",
                "",
                2030
            )
            .0,
            vec!["2026-05-18 09:00", "2027-05-17 09:00", "2028-05-15 09:00"]
        );
        assert_eq!(
            expand(
                "DTSTART:20261227T090000",
                "FREQ=YEARLY;COUNT=2;BYDAY=-1SU",
                "",
                2030
            )
            .0,
            vec!["2026-12-27 09:00", "2027-12-26 09:00"]
        );
        // BYDAY + BYMONTHDAY intersect over the year
        // (Friday the 13ths).
        assert_eq!(
            expand(
                "DTSTART:20260213T090000",
                "FREQ=YEARLY;COUNT=4;BYDAY=FR;BYMONTHDAY=13",
                "",
                2030
            )
            .0,
            vec![
                "2026-02-13 09:00",
                "2026-03-13 09:00",
                "2026-11-13 09:00",
                "2027-08-13 09:00",
            ]
        );
        // With BYMONTH, ordinal BYDAY is nth-of-month again.
        assert_eq!(
            expand(
                "DTSTART:20260609T090000",
                "FREQ=YEARLY;COUNT=2;BYMONTH=6;BYDAY=2TU",
                "",
                2030
            )
            .0,
            vec!["2026-06-09 09:00", "2027-06-08 09:00"]
        );
    }

    #[test]
    fn bysetpos_past_short_periods_selects_nothing_there() {
        // 23rd weekday: only months with 23 weekdays contribute.
        assert_eq!(
            expand(
                "DTSTART:20260731T090000",
                "FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=23",
                "",
                2028
            )
            .0,
            vec!["2026-07-31 09:00", "2026-12-31 09:00", "2027-03-31 09:00"]
        );
        assert_eq!(
            expand(
                "DTSTART:20260701T090000",
                "FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-23",
                "",
                2028
            )
            .0,
            vec!["2026-07-01 09:00", "2026-12-01 09:00", "2027-03-01 09:00"]
        );
    }

    #[test]
    fn count_exdate_rdate_interplay() {
        // COUNT counts generated instances (EXDATE does not
        // extend the series); RDATE adds without consuming
        // COUNT; an RDATE duplicating a generated start shows
        // once.
        assert_eq!(
            expand(
                "DTSTART:20260101T090000",
                "FREQ=DAILY;COUNT=3",
                "EXDATE:20260102T090000\nRDATE:20260110T090000\nRDATE:20260103T090000\n",
                2027
            )
            .0,
            vec!["2026-01-01 09:00", "2026-01-03 09:00", "2026-01-10 09:00"]
        );
        // UNTIL is inclusive to the second.
        assert_eq!(
            expand(
                "DTSTART:20260101T090000",
                "FREQ=DAILY;UNTIL=20260103T090000",
                "",
                2027
            )
            .0
            .len(),
            3
        );
        assert_eq!(
            expand(
                "DTSTART:20260101T090000",
                "FREQ=DAILY;UNTIL=20260103T085959",
                "",
                2027
            )
            .0
            .len(),
            2
        );
    }

    #[test]
    fn dst_gap_overlap_half_and_quarter_hour_zones() {
        // Lord Howe: 30-minute DST. Gap 02:00-02:30 on Oct 4,
        // overlap 01:00-01:30 on Apr 5 (2026).
        let (wall, utc) = expand(
            "DTSTART;TZID=Australia/Lord_Howe:20261003T021500",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            wall,
            vec!["2026-10-03 02:15", "2026-10-04 02:15", "2026-10-05 02:15"]
        );
        assert_eq!(
            utc,
            vec!["2026-10-02 15:45", "2026-10-03 15:45", "2026-10-04 15:15"]
        );
        let (_, utc) = expand(
            "DTSTART;TZID=Australia/Lord_Howe:20260404T011500",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-04-03 14:15", "2026-04-04 14:15", "2026-04-05 14:45"]
        );
        // Chatham: +12:45/+13:45. Gap Sep 27 02:45-03:45,
        // overlap Apr 5 02:45-03:45.
        let (_, utc) = expand(
            "DTSTART;TZID=Pacific/Chatham:20260926T030000",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-09-25 14:15", "2026-09-26 14:15", "2026-09-27 13:15"]
        );
        let (_, utc) = expand(
            "DTSTART;TZID=Pacific/Chatham:20260404T030000",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-04-03 13:15", "2026-04-04 13:15", "2026-04-05 14:15"]
        );
        // Southern-hemisphere spring-forward (Sydney, Auckland)
        // and a half-hour standard offset (St John's).
        let (_, utc) = expand(
            "DTSTART;TZID=Australia/Sydney:20261003T023000",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-10-02 16:30", "2026-10-03 16:30", "2026-10-04 15:30"]
        );
        let (_, utc) = expand(
            "DTSTART;TZID=Pacific/Auckland:20260926T023000",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-09-25 14:30", "2026-09-26 14:30", "2026-09-27 13:30"]
        );
        let (_, utc) = expand(
            "DTSTART;TZID=America/St_Johns:20260307T023000",
            "FREQ=DAILY;COUNT=3",
            "",
            2027,
        );
        assert_eq!(
            utc,
            vec!["2026-03-07 06:00", "2026-03-08 06:00", "2026-03-09 05:00"]
        );
    }

    #[test]
    fn all_day_until_and_exdate_boundaries() {
        // All-day series: UNTIL as a DATE includes that whole
        // day; EXDATE as a DATE removes that day; the end is
        // exclusive midnight, so occurrences never bleed into
        // the next day.
        let doc = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ad\r\n\
                   DTSTART;VALUE=DATE:20261221\r\nDTEND;VALUE=DATE:20261222\r\n\
                   SUMMARY:Holiday\r\nRRULE:FREQ=DAILY;UNTIL=20261225\r\n\
                   EXDATE;VALUE=DATE:20261223\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let imp = parse_ics(doc, "c", "X", "#000000").unwrap();
        assert!(imp.warnings.is_empty(), "{:?}", imp.warnings);
        let occ = imp.events[0].occurrences_between(
            DateTime::midnight(Date::new(2026, 12, 1).unwrap()),
            DateTime::midnight(Date::new(2027, 1, 15).unwrap()),
        );
        let starts: Vec<String> = occ.iter().map(|o| o.start.iso()).collect();
        assert_eq!(
            starts,
            vec![
                "2026-12-21 00:00",
                "2026-12-22 00:00",
                "2026-12-24 00:00",
                "2026-12-25 00:00",
            ]
        );
        assert!(occ
            .iter()
            .all(|o| o.all_day && o.end == o.start.add_days(1)));
        // A range ending exactly at an occurrence start
        // excludes it; a range starting exactly at its end
        // excludes it too (half-open overlap).
        let e = &imp.events[0];
        assert!(e
            .occurrences_between(
                DateTime::midnight(Date::new(2026, 12, 20).unwrap()),
                DateTime::midnight(Date::new(2026, 12, 21).unwrap()),
            )
            .is_empty());
        assert!(e
            .occurrences_between(
                DateTime::midnight(Date::new(2026, 12, 22).unwrap()),
                DateTime::midnight(Date::new(2026, 12, 23).unwrap()),
            )
            .iter()
            .all(|o| o.start.date.day == 22));
    }
}
