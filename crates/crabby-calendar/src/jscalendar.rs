//! JSCalendar (RFC 8984) import/export for Crabby Calendar.
//!
//! Honest scope: bounded, pure conversion between JSCalendar
//! `Event`/`Task`/`Group` JSON objects and the local [`Event`]
//! model, including recurrence rules, recurrence overrides,
//! participants, locations, alerts, keywords and free/busy status.
//! Fields with no local equivalent are reported in a loss list,
//! never silently dropped or invented. No network, no credentials,
//! no telemetry, no new dependencies (small bounded JSON codec
//! local to this module). JMAP-for-Calendars transport is a host
//! concern and is not claimed here; real-server proof is owed.

use crate::datetime::{Date, DateTime, TimeOfDay, TimeZone, TzKind, Weekday};
use crate::model::{
    Event, EventStatus, Frequency, RecurrenceRule, Reminder, ReminderAction, ReminderTrigger,
    WeekdayRule,
};
use std::collections::BTreeMap;
use std::fmt;

/// Vendor property (RFC 8984 vendor-specific property naming)
/// carrying the event zone's `VTIMEZONE` definition as ICS text.
/// JSCalendar `timeZone` is only a name, so a custom/redefined
/// zone (Outlook's `Customized Time Zone`) would otherwise lose
/// its offsets on export and silently shift on re-import; other
/// implementations ignore the vendor property and see the name.
pub const VTIMEZONE_VENDOR_PROP: &str = "crabbyfiles.com:vtimezone";

/// Vendor property carrying extra occurrence starts (`RDATE`).
/// JSCalendar recurrence overrides can only exclude or modify
/// rule-generated instances, so an `RDATE` added date has no
/// standard representation; it rides here as LocalDateTime strings
/// so our own round-trip is exact. Other implementations ignore
/// the property and lose the extra dates — a documented
/// conversion limit (see the calendar README), never a shift of
/// the dates that do survive.
pub const RDATES_VENDOR_PROP: &str = "crabbyfiles.com:rdates";

pub const MAX_JSCAL_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSCAL_OBJECTS: usize = 4096;
pub const MAX_JSCAL_FIELD: usize = 16384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsCalError {
    TooLarge,
    Malformed(String),
    MissingField(String),
    Unsupported(String),
}
impl fmt::Display for JsCalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "JSCalendar input exceeds {MAX_JSCAL_BYTES} bytes"),
            Self::Malformed(m) => write!(f, "malformed JSCalendar: {m}"),
            Self::MissingField(m) => write!(f, "missing JSCalendar field: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported JSCalendar feature: {m}"),
        }
    }
}
impl std::error::Error for JsCalError {}
pub type JsCalResult<T> = Result<T, JsCalError>;

// ---------- bounded JSON codec (module-local) ----------

#[derive(Debug, Clone, PartialEq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}
impl JVal {
    pub fn get(&self, k: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(p) => p.iter().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// Exact integer value only: a fractional or out-of-range
    /// number is `None`, never truncated/saturated into a
    /// plausible-looking integer.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JVal::Num(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= -9_223_372_036_854_775_808.0
                    && *n < 9_223_372_036_854_775_808.0 =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn keys(&self) -> Vec<String> {
        match self {
            JVal::Obj(p) => p.iter().map(|(k, _)| k.clone()).collect(),
            _ => Vec::new(),
        }
    }
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out.push('\n');
        out
    }
    fn write(&self, out: &mut String) {
        match self {
            JVal::Null => out.push_str("null"),
            JVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JVal::Num(n) => {
                if !n.is_finite() {
                    // JSON has no infinity/NaN literal; emitting
                    // Rust's `inf`/`NaN` would corrupt the document.
                    out.push_str("null");
                } else if n.fract() == 0.0 && n.abs() < 9.0e15 {
                    out.push_str(&format!("{}", *n as i64));
                } else {
                    out.push_str(&format!("{n}"));
                }
            }
            JVal::Str(s) => write_str(out, s),
            JVal::Arr(items) => {
                out.push('[');
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    it.write(out);
                }
                out.push(']');
            }
            JVal::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(out, k);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}
fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn parse_json(input: &str) -> JsCalResult<JVal> {
    if input.len() > MAX_JSCAL_BYTES {
        return Err(JsCalError::TooLarge);
    }
    let b = input.as_bytes();
    let mut pos = 0usize;
    let v = parse_val(b, &mut pos, 0)?;
    skip_ws(b, &mut pos);
    if pos != b.len() {
        return Err(JsCalError::Malformed(format!("trailing data at {pos}")));
    }
    Ok(v)
}
fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}
fn parse_val(b: &[u8], pos: &mut usize, depth: usize) -> JsCalResult<JVal> {
    if depth > 48 {
        return Err(JsCalError::Malformed("nesting too deep".into()));
    }
    skip_ws(b, pos);
    let Some(&c) = b.get(*pos) else {
        return Err(JsCalError::Malformed("unexpected end".into()));
    };
    match c {
        b'{' => {
            *pos += 1;
            let mut pairs = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(JVal::Obj(pairs));
            }
            loop {
                let key = match parse_val(b, pos, depth + 1)? {
                    JVal::Str(s) => s,
                    _ => return Err(JsCalError::Malformed("object key".into())),
                };
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err(JsCalError::Malformed("expected :".into()));
                }
                *pos += 1;
                if pairs.iter().any(|(k, _)| *k == key) {
                    return Err(JsCalError::Malformed(format!(
                        "duplicate object key {key:?}"
                    )));
                }
                let v = parse_val(b, pos, depth + 1)?;
                pairs.push((key, v));
                if pairs.len() > MAX_JSCAL_OBJECTS {
                    return Err(JsCalError::TooLarge);
                }
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(JVal::Obj(pairs));
                    }
                    _ => return Err(JsCalError::Malformed("expected , or }".into())),
                }
            }
        }
        b'[' => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(JVal::Arr(items));
            }
            loop {
                items.push(parse_val(b, pos, depth + 1)?);
                if items.len() > MAX_JSCAL_OBJECTS {
                    return Err(JsCalError::TooLarge);
                }
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(JVal::Arr(items));
                    }
                    _ => return Err(JsCalError::Malformed("expected , or ]".into())),
                }
            }
        }
        b'"' => Ok(JVal::Str(parse_str(b, pos)?)),
        b't' => lit(b, pos, "true", JVal::Bool(true)),
        b'f' => lit(b, pos, "false", JVal::Bool(false)),
        b'n' => lit(b, pos, "null", JVal::Null),
        b'-' | b'0'..=b'9' => {
            // RFC 8259 number grammar exactly: no leading '+',
            // no leading zeros, fraction/exponent need digits.
            let start = *pos;
            if b[*pos] == b'-' {
                *pos += 1;
            }
            match b.get(*pos) {
                Some(b'0') => *pos += 1,
                Some(b'1'..=b'9') => {
                    while matches!(b.get(*pos), Some(b'0'..=b'9')) {
                        *pos += 1;
                    }
                }
                _ => return Err(JsCalError::Malformed("number".into())),
            }
            if b.get(*pos) == Some(&b'.') {
                *pos += 1;
                if !matches!(b.get(*pos), Some(b'0'..=b'9')) {
                    return Err(JsCalError::Malformed("number".into()));
                }
                while matches!(b.get(*pos), Some(b'0'..=b'9')) {
                    *pos += 1;
                }
            }
            if matches!(b.get(*pos), Some(b'e' | b'E')) {
                *pos += 1;
                if matches!(b.get(*pos), Some(b'+' | b'-')) {
                    *pos += 1;
                }
                if !matches!(b.get(*pos), Some(b'0'..=b'9')) {
                    return Err(JsCalError::Malformed("number".into()));
                }
                while matches!(b.get(*pos), Some(b'0'..=b'9')) {
                    *pos += 1;
                }
            }
            let text = std::str::from_utf8(&b[start..*pos])
                .map_err(|_| JsCalError::Malformed("number".into()))?;
            let n: f64 = text
                .parse()
                .map_err(|_| JsCalError::Malformed("number".into()))?;
            if !n.is_finite() {
                return Err(JsCalError::Malformed("number out of range".into()));
            }
            Ok(JVal::Num(n))
        }
        _ => Err(JsCalError::Malformed(format!(
            "unexpected character {:?}",
            c as char
        ))),
    }
}
fn lit(b: &[u8], pos: &mut usize, s: &str, v: JVal) -> JsCalResult<JVal> {
    if b[*pos..].starts_with(s.as_bytes()) {
        *pos += s.len();
        Ok(v)
    } else {
        Err(JsCalError::Malformed("literal".into()))
    }
}
fn parse_str(b: &[u8], pos: &mut usize) -> JsCalResult<String> {
    *pos += 1;
    let mut out = String::new();
    loop {
        let Some(&c) = b.get(*pos) else {
            return Err(JsCalError::Malformed("unterminated string".into()));
        };
        *pos += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                let Some(&e) = b.get(*pos) else {
                    return Err(JsCalError::Malformed("escape".into()));
                };
                *pos += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let read4 = |b: &[u8], pos: &mut usize| -> JsCalResult<u32> {
                            if *pos + 4 > b.len() {
                                return Err(JsCalError::Malformed("unicode escape".into()));
                            }
                            let hex = std::str::from_utf8(&b[*pos..*pos + 4])
                                .map_err(|_| JsCalError::Malformed("unicode escape".into()))?;
                            *pos += 4;
                            u32::from_str_radix(hex, 16)
                                .map_err(|_| JsCalError::Malformed("unicode escape".into()))
                        };
                        let mut cp = read4(b, pos)?;
                        if (0xd800..0xdc00).contains(&cp) {
                            // High surrogate must pair with a low
                            // one; lone/mismatched surrogates are
                            // malformed, not replacement-char repair
                            // (and the following escape is not eaten).
                            if !b[*pos..].starts_with(b"\\u") {
                                return Err(JsCalError::Malformed("lone surrogate".into()));
                            }
                            *pos += 2;
                            let lo = read4(b, pos)?;
                            if !(0xdc00..0xe000).contains(&lo) {
                                return Err(JsCalError::Malformed(
                                    "mismatched surrogate pair".into(),
                                ));
                            }
                            cp = 0x1_0000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                        } else if (0xdc00..0xe000).contains(&cp) {
                            return Err(JsCalError::Malformed("lone surrogate".into()));
                        }
                        out.push(
                            char::from_u32(cp)
                                .ok_or_else(|| JsCalError::Malformed("unicode escape".into()))?,
                        );
                    }
                    _ => return Err(JsCalError::Malformed("escape".into())),
                }
            }
            0x00..=0x1f => {
                return Err(JsCalError::Malformed(
                    "unescaped control character in string".into(),
                ));
            }
            _ => {
                let start = *pos - 1;
                let mut end = *pos;
                while end < b.len() && (b[end] & 0xc0) == 0x80 {
                    end += 1;
                }
                out.push_str(
                    std::str::from_utf8(&b[start..end])
                        .map_err(|_| JsCalError::Malformed("utf8".into()))?,
                );
                *pos = end;
            }
        }
        if out.len() > MAX_JSCAL_FIELD * 4 {
            return Err(JsCalError::TooLarge);
        }
    }
}

// ---------- JSCalendar value types (RFC 8984 section 4) ----------

/// LocalDateTime `2026-12-18T09:30:00` (no zone; zone is separate).
pub fn parse_local_datetime(s: &str) -> JsCalResult<DateTime> {
    let bad = || JsCalError::Malformed(format!("LocalDateTime {s}"));
    let b = s.as_bytes();
    // Fixed-offset slicing below is only safe on ASCII: a
    // multibyte char straddling an offset would panic. The
    // value is exactly `YYYY-MM-DDTHH:MM:SS` plus an optional
    // fractional-second part (RFC 8984 1.4.5) -- a trailing
    // `Z`/offset/junk makes it a different type, not a local
    // time to repair. Fractional seconds truncate to the
    // model's second precision.
    if b.len() < 19
        || !b[..19].is_ascii()
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || !(b.len() == 19
            || (b[19] == b'.' && b.len() > 20 && b[20..].iter().all(|c| c.is_ascii_digit())))
    {
        return Err(bad());
    }
    let num = |a: usize, n: usize| s[a..a + n].parse::<u32>().map_err(|_| bad());
    let date = Date::new(num(0, 4)? as i32, num(5, 2)?, num(8, 2)?).ok_or_else(bad)?;
    let (h, m, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if h > 23 || m > 59 || sec > 60 {
        return Err(bad());
    }
    Ok(DateTime::new(
        date,
        TimeOfDay {
            hour: h,
            minute: m,
            second: sec.min(59),
        },
    ))
}
pub fn format_local_datetime(dt: DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

/// ISO 8601 duration as used by JSCalendar (`P1DT2H30M`, `PT15M`,
/// negative `-PT15M` for alert offsets). Returns seconds; months/
/// years are refused (not a fixed length) rather than approximated.
/// Grammar is the RFC 8984 1.4.6 subset exactly: components in
/// W D / H M S order, each at most once, `T` only with a time
/// component, and a fractional second only when it is zero
/// (sub-second precision is not representable here and is
/// refused, never truncated).
pub fn parse_duration(s: &str) -> JsCalResult<i64> {
    let bad = || JsCalError::Malformed(format!("duration {s}"));
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (1, r)
    } else {
        (1, s)
    };
    let rest = rest.strip_prefix('P').ok_or_else(bad)?;
    let (date_part, time_part) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    if time_part.is_some_and(|t| t.is_empty()) {
        return Err(bad());
    }
    let mut total: i64 = 0;
    let mut seen_any = false;
    // Scan `1*DIGIT unit` components; `order` enforces the
    // grammar sequence and rejects duplicates/reordering.
    let scan = |part: &str, units: &[(u8, i64)], total: &mut i64| -> JsCalResult<bool> {
        let bytes = part.as_bytes();
        let mut i = 0usize;
        let mut last_order: Option<usize> = None;
        let mut seen = false;
        while i < bytes.len() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i {
                return Err(bad());
            }
            let n: i64 = part[start..i].parse().map_err(|_| bad())?;
            // Fractional seconds: `PT1.000S` only.
            let mut fraction_nonzero = false;
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                let frac_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    if bytes[i] != b'0' {
                        fraction_nonzero = true;
                    }
                    i += 1;
                }
                if frac_start == i {
                    return Err(bad());
                }
            }
            let Some(&unit) = bytes.get(i) else {
                return Err(bad());
            };
            i += 1;
            let Some(order) = units.iter().position(|(u, _)| *u == unit) else {
                return Err(bad());
            };
            if fraction_nonzero || (unit != b'S' && part[start..i].contains('.')) {
                return Err(JsCalError::Unsupported(
                    "sub-second duration precision".into(),
                ));
            }
            if last_order.is_some_and(|last| order <= last) {
                return Err(bad());
            }
            last_order = Some(order);
            *total = total
                .checked_add(n.checked_mul(units[order].1).ok_or_else(bad)?)
                .ok_or_else(bad)?;
            seen = true;
        }
        Ok(seen)
    };
    // Date part: W then D only; Y/M refused via unit table absence.
    seen_any |= scan(date_part, &[(b'W', 7 * 86_400), (b'D', 86_400)], &mut total)?;
    if let Some(t) = time_part {
        seen_any |= scan(t, &[(b'H', 3600), (b'M', 60), (b'S', 1)], &mut total)?;
    }
    if !seen_any {
        return Err(bad());
    }
    Ok(sign * total)
}
pub fn format_duration(secs: i64) -> String {
    if secs == 0 {
        return "PT0S".into();
    }
    let sign = if secs < 0 { "-" } else { "" };
    // u64 magnitude: i64::MIN must not panic on abs().
    let mut rem: u64 = secs.unsigned_abs();
    let days = rem / 86_400;
    rem %= 86_400;
    let (h, m, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if h > 0 || m > 0 || sec > 0 {
        out.push('T');
        if h > 0 {
            out.push_str(&format!("{h}H"));
        }
        if m > 0 {
            out.push_str(&format!("{m}M"));
        }
        if sec > 0 {
            out.push_str(&format!("{sec}S"));
        }
    }
    out
}

fn weekday_from(s: &str) -> Option<Weekday> {
    match s {
        "mo" => Some(Weekday::Mon),
        "tu" => Some(Weekday::Tue),
        "we" => Some(Weekday::Wed),
        "th" => Some(Weekday::Thu),
        "fr" => Some(Weekday::Fri),
        "sa" => Some(Weekday::Sat),
        "su" => Some(Weekday::Sun),
        _ => None,
    }
}
fn weekday_to(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "mo",
        Weekday::Tue => "tu",
        Weekday::Wed => "we",
        Weekday::Thu => "th",
        Weekday::Fri => "fr",
        Weekday::Sat => "sa",
        Weekday::Sun => "su",
    }
}
fn freq_from(s: &str) -> Option<Frequency> {
    match s {
        "yearly" => Some(Frequency::Yearly),
        "monthly" => Some(Frequency::Monthly),
        "weekly" => Some(Frequency::Weekly),
        "daily" => Some(Frequency::Daily),
        "hourly" => Some(Frequency::Hourly),
        "minutely" => Some(Frequency::Minutely),
        "secondly" => Some(Frequency::Secondly),
        _ => None,
    }
}
fn freq_to(f: Frequency) -> &'static str {
    match f {
        Frequency::Yearly => "yearly",
        Frequency::Monthly => "monthly",
        Frequency::Weekly => "weekly",
        Frequency::Daily => "daily",
        Frequency::Hourly => "hourly",
        Frequency::Minutely => "minutely",
        Frequency::Secondly => "secondly",
    }
}

fn int_list(v: Option<&JVal>, field: &str, losses: &mut Vec<String>) -> Vec<i64> {
    let Some(v) = v else {
        return Vec::new();
    };
    let Some(arr) = v.as_arr() else {
        losses.push(format!("{field} is not an array; dropped on import"));
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for entry in arr {
        match entry.as_i64() {
            Some(n) => out.push(n),
            None => dropped += 1,
        }
    }
    if dropped > 0 {
        losses.push(format!(
            "{dropped} non-integer {field} value(s) dropped on import"
        ));
    }
    out
}

/// Validate a JSCalendar integer list against its RFC 5545
/// range. Out-of-range entries are dropped with one loss note
/// per field -- never wrapped by a narrowing cast into a
/// different, plausible-looking recurrence (byHour 256 must
/// not become hour 0).
fn ranged_list<T>(
    values: Vec<i64>,
    field: &str,
    valid: impl Fn(i64) -> bool,
    losses: &mut Vec<String>,
) -> Vec<T>
where
    T: TryFrom<i64>,
{
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for n in values {
        match valid(n).then(|| T::try_from(n).ok()).flatten() {
            Some(v) => out.push(v),
            None => dropped += 1,
        }
    }
    if dropped > 0 {
        losses.push(format!(
            "{dropped} out-of-range {field} value(s) dropped on import"
        ));
    }
    out
}

/// RecurrenceRule object (RFC 8984 section 4.3.1) <-> local rule.
/// `rscale`/`skip` (RFC 7529) have no local equivalent: reported.
pub fn parse_recurrence_rule(j: &JVal, losses: &mut Vec<String>) -> JsCalResult<RecurrenceRule> {
    let freq_s = j
        .get("frequency")
        .and_then(JVal::as_str)
        .ok_or_else(|| JsCalError::MissingField("frequency".into()))?;
    let freq =
        freq_from(freq_s).ok_or_else(|| JsCalError::Unsupported(format!("frequency {freq_s}")))?;
    let mut rule = RecurrenceRule::new(freq);
    // RFC 8984 4.3.3: count and until MUST NOT both appear.
    if j.get("count").is_some() && j.get("until").is_some() {
        return Err(JsCalError::Malformed(
            "recurrence count and until both present".into(),
        ));
    }
    if let Some(v) = j.get("interval") {
        let i = v
            .as_i64()
            .ok_or_else(|| JsCalError::Malformed("interval".into()))?;
        // `as u32` would wrap a hostile huge interval back to
        // a small plausible one; refuse instead.
        rule.interval = u32::try_from(i).map_err(|_| JsCalError::Malformed("interval".into()))?;
        if rule.interval < 1 {
            return Err(JsCalError::Malformed("interval".into()));
        }
    }
    if let Some(v) = j.get("count") {
        let c = v
            .as_i64()
            .ok_or_else(|| JsCalError::Malformed("count".into()))?;
        if c < 1 {
            return Err(JsCalError::Malformed("count".into()));
        }
        rule.count = Some(u32::try_from(c).map_err(|_| JsCalError::Malformed("count".into()))?);
    }
    if let Some(v) = j.get("until") {
        let u = v
            .as_str()
            .ok_or_else(|| JsCalError::Malformed("until".into()))?;
        rule.until = Some(parse_local_datetime(u)?);
    }
    if j.get("rscale").is_some() {
        losses.push("recurrence rscale (non-Gregorian) not representable locally".into());
    }
    if j.get("skip").is_some() {
        losses.push("recurrence skip not representable locally".into());
    }
    if let Some(days) = j.get("byDay").and_then(JVal::as_arr) {
        for d in days {
            let day = d.get("day").and_then(JVal::as_str).unwrap_or_default();
            let wd =
                weekday_from(day).ok_or_else(|| JsCalError::Malformed(format!("byDay {day}")))?;
            let ordinal = match d.get("nthOfPeriod") {
                Some(v) => match v.as_i64() {
                    Some(n) if (-53..=53).contains(&n) && n != 0 => Some(n as i8),
                    _ => {
                        losses.push(
                            "out-of-range or non-integer nthOfPeriod dropped on import".into(),
                        );
                        None
                    }
                },
                None => None,
            };
            rule.by_weekday.push(WeekdayRule {
                weekday: wd,
                ordinal,
            });
        }
    }
    rule.by_month_day = ranged_list(
        int_list(j.get("byMonthDay"), "byMonthDay", losses),
        "byMonthDay",
        |n| (-31..=31).contains(&n) && n != 0,
        losses,
    );
    // byMonth is strings in JSCalendar ("1".."12", leap "5L").
    if let Some(months) = j.get("byMonth").and_then(JVal::as_arr) {
        for m in months {
            match m.as_str().and_then(|s| {
                s.parse::<u8>()
                    .ok()
                    .filter(|n| (1..=12).contains(n) && s == n.to_string())
            }) {
                Some(n) => rule.by_month.push(n),
                _ => losses.push("byMonth leap-month value not representable locally".into()),
            }
        }
    }
    rule.by_year_day = ranged_list(
        int_list(j.get("byYearDay"), "byYearDay", losses),
        "byYearDay",
        |n| (-366..=366).contains(&n) && n != 0,
        losses,
    );
    rule.by_week_no = ranged_list(
        int_list(j.get("byWeekNo"), "byWeekNo", losses),
        "byWeekNo",
        |n| (-53..=53).contains(&n) && n != 0,
        losses,
    );
    rule.by_hour = ranged_list(
        int_list(j.get("byHour"), "byHour", losses),
        "byHour",
        |n| (0..=23).contains(&n),
        losses,
    );
    rule.by_minute = ranged_list(
        int_list(j.get("byMinute"), "byMinute", losses),
        "byMinute",
        |n| (0..=59).contains(&n),
        losses,
    );
    rule.by_second = ranged_list(
        int_list(j.get("bySecond"), "bySecond", losses),
        "bySecond",
        |n| (0..=60).contains(&n),
        losses,
    );
    rule.by_set_pos = ranged_list(
        int_list(j.get("bySetPosition"), "bySetPosition", losses),
        "bySetPosition",
        |n| (-366..=366).contains(&n) && n != 0,
        losses,
    );
    if let Some(v) = j.get("firstDayOfWeek") {
        let w = v
            .as_str()
            .ok_or_else(|| JsCalError::Malformed("firstDayOfWeek".into()))?;
        rule.week_start = Some(
            weekday_from(w).ok_or_else(|| JsCalError::Malformed(format!("firstDayOfWeek {w}")))?,
        );
    }
    Ok(rule)
}

pub fn write_recurrence_rule(rule: &RecurrenceRule) -> JVal {
    let mut pairs: Vec<(String, JVal)> = vec![
        ("@type".into(), JVal::Str("RecurrenceRule".into())),
        ("frequency".into(), JVal::Str(freq_to(rule.freq).into())),
    ];
    if rule.interval > 1 {
        pairs.push(("interval".into(), JVal::Num(rule.interval as f64)));
    }
    if let Some(c) = rule.count {
        pairs.push(("count".into(), JVal::Num(c as f64)));
    }
    if let Some(u) = rule.until {
        pairs.push(("until".into(), JVal::Str(format_local_datetime(u))));
    }
    if !rule.by_weekday.is_empty() {
        pairs.push((
            "byDay".into(),
            JVal::Arr(
                rule.by_weekday
                    .iter()
                    .map(|w| {
                        let mut p = vec![
                            ("@type".into(), JVal::Str("NDay".into())),
                            ("day".into(), JVal::Str(weekday_to(w.weekday).into())),
                        ];
                        if let Some(o) = w.ordinal {
                            p.push(("nthOfPeriod".into(), JVal::Num(o as f64)));
                        }
                        JVal::Obj(p)
                    })
                    .collect(),
            ),
        ));
    }
    let nums = |v: &[i64]| JVal::Arr(v.iter().map(|n| JVal::Num(*n as f64)).collect());
    if !rule.by_month_day.is_empty() {
        pairs.push((
            "byMonthDay".into(),
            nums(
                &rule
                    .by_month_day
                    .iter()
                    .map(|n| *n as i64)
                    .collect::<Vec<_>>(),
            ),
        ));
    }
    if !rule.by_month.is_empty() {
        pairs.push((
            "byMonth".into(),
            JVal::Arr(
                rule.by_month
                    .iter()
                    .map(|n| JVal::Str(n.to_string()))
                    .collect(),
            ),
        ));
    }
    if !rule.by_year_day.is_empty() {
        pairs.push((
            "byYearDay".into(),
            nums(
                &rule
                    .by_year_day
                    .iter()
                    .map(|n| *n as i64)
                    .collect::<Vec<_>>(),
            ),
        ));
    }
    if !rule.by_week_no.is_empty() {
        pairs.push((
            "byWeekNo".into(),
            nums(
                &rule
                    .by_week_no
                    .iter()
                    .map(|n| *n as i64)
                    .collect::<Vec<_>>(),
            ),
        ));
    }
    if !rule.by_hour.is_empty() {
        pairs.push((
            "byHour".into(),
            nums(&rule.by_hour.iter().map(|n| *n as i64).collect::<Vec<_>>()),
        ));
    }
    if !rule.by_minute.is_empty() {
        pairs.push((
            "byMinute".into(),
            nums(&rule.by_minute.iter().map(|n| *n as i64).collect::<Vec<_>>()),
        ));
    }
    if !rule.by_second.is_empty() {
        pairs.push((
            "bySecond".into(),
            nums(&rule.by_second.iter().map(|n| *n as i64).collect::<Vec<_>>()),
        ));
    }
    if !rule.by_set_pos.is_empty() {
        pairs.push((
            "bySetPosition".into(),
            nums(
                &rule
                    .by_set_pos
                    .iter()
                    .map(|n| *n as i64)
                    .collect::<Vec<_>>(),
            ),
        ));
    }
    if let Some(w) = rule.week_start {
        pairs.push(("firstDayOfWeek".into(), JVal::Str(weekday_to(w).into())));
    }
    JVal::Obj(pairs)
}

// ---------- Event / Task / Group conversion ----------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ImportReport {
    pub events: Vec<Event>,
    /// Human-readable fields that could not be represented.
    pub losses: Vec<String>,
    pub object_type: String,
}

fn opt_s(j: &JVal, k: &str) -> Option<String> {
    j.get(k).and_then(JVal::as_str).map(str::to_string)
}

fn parse_alerts(j: &JVal, losses: &mut Vec<String>) -> Vec<Reminder> {
    let mut out = Vec::new();
    let Some(JVal::Obj(alerts)) = j.get("alerts") else {
        return out;
    };
    for (_, alert) in alerts {
        if alert.get("acknowledged").is_some() {
            losses.push("alert acknowledged state has no local equivalent".into());
        }
        let action = match alert.get("action").and_then(JVal::as_str) {
            Some("display") | None => ReminderAction::Display,
            Some("email") => ReminderAction::Email,
            Some(other) => {
                losses.push(format!("alert action {other} mapped to display"));
                ReminderAction::Display
            }
        };
        match alert.get("trigger") {
            Some(t) if t.get("@type").and_then(JVal::as_str) == Some("AbsoluteTrigger") => {
                match t.get("when").and_then(JVal::as_str) {
                    // UTCDateTime ends with exactly one Z; a
                    // bare local time is not silently read as UTC.
                    Some(when) => match when
                        .strip_suffix('Z')
                        .filter(|w| !w.ends_with('Z'))
                        .and_then(|w| parse_local_datetime(w).ok())
                    {
                        Some(dt) => out.push(Reminder {
                            trigger: ReminderTrigger::Absolute {
                                at: dt,
                                timezone: TimeZone::utc(),
                            },
                            action,
                            repeat: None,
                        }),
                        None => losses.push(format!(
                            "alert AbsoluteTrigger when {when:?} is not a UTCDateTime; dropped"
                        )),
                    },
                    None => losses.push("alert AbsoluteTrigger without when; dropped".into()),
                }
            }
            Some(t)
                if matches!(
                    t.get("@type").and_then(JVal::as_str),
                    Some("OffsetTrigger") | None
                ) =>
            {
                // OffsetTrigger: offset duration relative to start/end.
                let rel = t
                    .get("relativeTo")
                    .and_then(JVal::as_str)
                    .unwrap_or("start");
                if rel == "end" {
                    losses.push("alert relativeTo=end approximated from start".into());
                } else if rel != "start" {
                    losses.push(format!(
                        "alert relativeTo {rel:?} unknown; approximated from start"
                    ));
                }
                match t.get("offset").and_then(JVal::as_str) {
                    Some(off) => match parse_duration(off) {
                        Ok(secs) => {
                            if secs % 60 != 0 {
                                losses.push(
                                    "alert offset has sub-minute precision; rounded to minutes"
                                        .into(),
                                );
                            }
                            out.push(Reminder {
                                trigger: ReminderTrigger::Relative {
                                    minutes_before: -secs.div_euclid(60),
                                },
                                action,
                                repeat: None,
                            });
                        }
                        Err(e) => {
                            losses.push(format!("alert offset {off:?} unusable ({e}); dropped"))
                        }
                    },
                    None => losses.push("alert OffsetTrigger without offset; dropped".into()),
                }
            }
            Some(t) => losses.push(format!(
                "alert trigger type {:?} not representable locally; dropped",
                t.get("@type").and_then(JVal::as_str).unwrap_or("")
            )),
            None => losses.push("alert without trigger; dropped".into()),
        }
    }
    out
}

fn participants(
    j: &JVal,
    losses: &mut Vec<String>,
) -> (Vec<String>, Vec<(String, String)>, String) {
    let mut attendees = Vec::new();
    let mut partstats = Vec::new();
    let mut organizer = String::new();
    if let Some(JVal::Obj(parts)) = j.get("participants") {
        // Participant subfields with no local equivalent are named
        // once each, never silently dropped (#827 lossiness audit).
        let mut dropped_fields: Vec<&str> = Vec::new();
        for (_, p) in parts {
            for field in [
                "participationComment",
                "expectReply",
                "scheduleAgent",
                "scheduleForceSend",
                "scheduleStatus",
                "locationId",
            ] {
                if p.get(field).is_some() && !dropped_fields.contains(&field) {
                    dropped_fields.push(field);
                }
            }
            if let Some(JVal::Obj(send_to)) = p.get("sendTo") {
                for (method, _) in send_to {
                    if method != "imip" {
                        let label = "sendTo (non-imip method)";
                        if !dropped_fields.contains(&label) {
                            dropped_fields.push(label);
                        }
                    }
                }
            }
            if let Some(JVal::Obj(role_pairs)) = p.get("roles") {
                for (role, on) in role_pairs {
                    if on.as_bool() == Some(true) && !matches!(role.as_str(), "owner" | "attendee")
                    {
                        let label = "roles (beyond owner/attendee)";
                        if !dropped_fields.contains(&label) {
                            dropped_fields.push(label);
                        }
                    }
                }
            }
            let email = p
                .get("sendTo")
                .and_then(|s| s.get("imip"))
                .and_then(JVal::as_str)
                .map(|s| s.trim_start_matches("mailto:").to_string())
                .or_else(|| opt_s(p, "email"))
                .unwrap_or_default();
            // Role map values are booleans: {"owner": false}
            // does not make the participant the organizer.
            let roles: Vec<String> = match p.get("roles") {
                Some(JVal::Obj(pairs)) => pairs
                    .iter()
                    .filter(|(_, v)| v.as_bool() == Some(true))
                    .map(|(k, _)| k.clone())
                    .collect(),
                _ => Vec::new(),
            };
            if roles.iter().any(|r| r == "owner") && organizer.is_empty() {
                organizer = if email.is_empty() {
                    opt_s(p, "name").unwrap_or_default()
                } else {
                    email.clone()
                };
                continue;
            }
            if !email.is_empty() {
                if opt_s(p, "name").is_some_and(|n| !n.is_empty()) {
                    let label = "name (display name beside address)";
                    if !dropped_fields.contains(&label) {
                        dropped_fields.push(label);
                    }
                }
                if let Some(status) = p.get("participationStatus").and_then(JVal::as_str) {
                    let mapped = match status {
                        "accepted" => "ACCEPTED",
                        "declined" => "DECLINED",
                        "tentative" => "TENTATIVE",
                        "delegated" => "DELEGATED",
                        _ => "NEEDS-ACTION",
                    };
                    partstats.push((email.clone(), mapped.into()));
                }
                attendees.push(email);
            }
        }
        for field in dropped_fields {
            losses.push(format!("participant {field} has no local equivalent"));
        }
    }
    (attendees, partstats, organizer)
}

/// Convert one JSCalendar Event/Task object to a local Event.
/// Tasks map onto events with their due/start (task-specific
/// fields are loss-reported; the dedicated tasks module owns
/// VTODO depth).
pub fn event_from_jscalendar(j: &JVal, calendar_id: &str) -> JsCalResult<(Event, Vec<String>)> {
    let ty = opt_s(j, "@type").unwrap_or_else(|| "Event".into());
    if !matches!(ty.as_str(), "Event" | "Task") {
        return Err(JsCalError::Unsupported(format!("@type {ty}")));
    }
    let mut losses = Vec::new();
    let uid = opt_s(j, "uid").ok_or_else(|| JsCalError::MissingField("uid".into()))?;
    if uid.is_empty() {
        return Err(JsCalError::Malformed("uid is empty".into()));
    }
    if uid.len() > MAX_JSCAL_FIELD {
        return Err(JsCalError::TooLarge);
    }
    let title = opt_s(j, "title").unwrap_or_default();
    let start_s = opt_s(j, "start")
        .or_else(|| opt_s(j, "due"))
        .ok_or_else(|| JsCalError::MissingField("start".into()))?;
    let start = parse_local_datetime(&start_s)?;
    let duration_secs = match j.get("duration") {
        Some(v) => {
            let d = v
                .as_str()
                .ok_or_else(|| JsCalError::Malformed("duration".into()))?;
            let secs = parse_duration(d)?;
            if secs < 0 {
                return Err(JsCalError::Malformed("event duration is negative".into()));
            }
            Some(secs)
        }
        None => None,
    };
    let show_without_time = j
        .get("showWithoutTime")
        .and_then(JVal::as_bool)
        .unwrap_or(false);
    // An explicit PT0S is a zero-duration event, not the
    // one-hour default for a missing duration.
    let end = if let Some(secs) = duration_secs {
        start.add_seconds(secs)
    } else if show_without_time {
        start.add_days(1)
    } else {
        start.add_seconds(3600)
    };
    let mut ev = Event::new(uid.clone(), calendar_id, title, start, end);
    ev.all_day = show_without_time;
    if show_without_time && (start.time.hour, start.time.minute, start.time.second) != (0, 0, 0) {
        // RFC 8984 section 4.7.1: a showWithoutTime start is a
        // calendar date at midnight. Kept exactly as written
        // (never truncated to the date), but named, because ICS
        // DATE export can only carry the date part.
        losses.push(
            "showWithoutTime with a non-midnight start kept as written; ICS DATE export carries the date only"
                .into(),
        );
    }
    ev.description = opt_s(j, "description").unwrap_or_default();
    if let Some(content_type) = opt_s(j, "descriptionContentType") {
        if !content_type.eq_ignore_ascii_case("text/plain") {
            losses.push(format!(
                "descriptionContentType {content_type:?} read as plain text"
            ));
        }
    }
    // timeZone (RFC 8984 section 4.7.2): an IANA name, or null
    // for floating local time. A non-string is malformed, an
    // empty/unknown name is reported as a loss with the wall
    // time preserved unresolved — never silently floating or
    // silently offset-guessed (#827).
    let mut named_zone: Option<String> = None;
    match j.get("timeZone") {
        None | Some(JVal::Null) => {}
        Some(JVal::Str(tz)) if tz.trim().is_empty() => {
            losses.push("timeZone is empty; read as floating local time".into());
        }
        Some(JVal::Str(tz)) => {
            named_zone = Some(tz.clone());
            ev.timezone = if tz == "Etc/UTC" || tz == "UTC" {
                TimeZone::utc()
            } else {
                TimeZone::named(tz.clone())
            };
            if ev.timezone.kind == TzKind::NamedUnresolved {
                losses.push(format!(
                    "timeZone {tz:?} is not in the embedded tz table and carries no definition; offset unresolved, wall time preserved"
                ));
            }
        }
        Some(_) => {
            return Err(JsCalError::Malformed(
                "timeZone must be a string or null".into(),
            ));
        }
    }
    // A carried VTIMEZONE definition (our vendor property) makes
    // a custom zone resolve exactly; a definition naming a
    // different zone than timeZone is contradictory and refused.
    if let Some(carried) = j.get(VTIMEZONE_VENDOR_PROP) {
        match carried.as_str() {
            Some(text) if text.len() <= MAX_JSCAL_FIELD * 4 => {
                match crate::ics::parse_vtimezone(text) {
                    Ok(definition)
                        if named_zone
                            .as_deref()
                            .is_none_or(|tz| tz == definition.tzid) =>
                    {
                        ev.timezone = TimeZone::vtimezone_defined(definition);
                        // The definition resolves the zone, so the
                        // unresolved-name loss above no longer
                        // applies.
                        losses.retain(|l| !l.contains("offset unresolved"));
                    }
                    Ok(definition) => losses.push(format!(
                        "{VTIMEZONE_VENDOR_PROP} defines {:?} but timeZone is {:?}; definition ignored",
                        definition.tzid,
                        named_zone.as_deref().unwrap_or("")
                    )),
                    Err(e) => losses.push(format!(
                        "{VTIMEZONE_VENDOR_PROP} is not a valid VTIMEZONE ({e}); definition ignored"
                    )),
                }
            }
            _ => losses.push(format!(
                "{VTIMEZONE_VENDOR_PROP} is not a bounded string; definition ignored"
            )),
        }
    }
    ev.status = match opt_s(j, "status").as_deref() {
        Some("tentative") => EventStatus::Tentative,
        Some("cancelled") => EventStatus::Cancelled,
        Some("confirmed") | None => EventStatus::Confirmed,
        Some(other) => {
            losses.push(format!("status {other:?} unknown; read as confirmed"));
            EventStatus::Confirmed
        }
    };
    ev.busy = match opt_s(j, "freeBusyStatus").as_deref() {
        Some("free") => false,
        Some("busy") | None => true,
        Some(other) => {
            losses.push(format!("freeBusyStatus {other:?} unknown; read as busy"));
            true
        }
    };
    // Saturate, never wrap: a hostile sequence above u32::MAX
    // must not come back as a small number that loses every
    // update comparison.
    ev.sequence = match j.get("sequence") {
        Some(v) => match v.as_i64() {
            Some(n) if n > i64::from(u32::MAX) => {
                losses.push("sequence above u32::MAX saturated on import".into());
                u32::MAX
            }
            Some(n) if n >= 0 => n as u32,
            _ => {
                losses.push("sequence is not a non-negative integer; read as 0".into());
                0
            }
        },
        None => 0,
    };
    if let Some(JVal::Obj(kw)) = j.get("keywords") {
        ev.categories = kw
            .iter()
            .filter(|(_, v)| v.as_bool() == Some(true))
            .map(|(k, _)| k.clone())
            .collect();
    }
    if let Some(JVal::Obj(locs)) = j.get("locations") {
        if let Some((_, first)) = locs.first() {
            ev.location = opt_s(first, "name").unwrap_or_default();
            for field in ["coordinates", "description", "relativeTo", "timeZone"] {
                if first.get(field).is_some() {
                    losses.push(format!("location {field} has no local equivalent"));
                }
            }
            if locs.len() > 1 {
                losses.push(format!(
                    "{} extra locations not representable locally",
                    locs.len() - 1
                ));
            }
        }
    }
    if let Some(JVal::Obj(links)) = j.get("links") {
        let enclosures = links
            .iter()
            .filter(|(_, l)| opt_s(l, "rel").as_deref() == Some("enclosure"))
            .count();
        if enclosures > 0 {
            losses.push(format!(
                "{enclosures} enclosure link(s) not representable locally"
            ));
        }
        let usable: Vec<&JVal> = links
            .iter()
            .map(|(_, l)| l)
            .filter(|l| opt_s(l, "rel").as_deref() != Some("enclosure"))
            .collect();
        if let Some(first) = usable.first() {
            ev.url = opt_s(first, "href").unwrap_or_default();
            if usable.len() > 1 {
                losses.push(format!(
                    "{} extra links not representable locally",
                    usable.len() - 1
                ));
            }
        }
    }
    let (attendees, partstats, organizer) = participants(j, &mut losses);
    ev.attendees = attendees;
    ev.attendee_partstats = partstats;
    ev.organizer = organizer;
    ev.reminders = parse_alerts(j, &mut losses);
    if let Some(rules) = j.get("recurrenceRules").and_then(JVal::as_arr) {
        if let Some(first) = rules.first() {
            ev.recurrence = Some(parse_recurrence_rule(first, &mut losses)?);
            if rules.len() > 1 {
                losses.push(format!(
                    "{} extra recurrenceRules not representable locally",
                    rules.len() - 1
                ));
            }
        }
    }
    // recurrenceOverrides: excluded:true -> EXDATE; other overrides
    // are separate components locally, loss-reported here (the
    // caller can import them as override events via exceptions).
    if let Some(JVal::Obj(overrides)) = j.get("recurrenceOverrides") {
        for (when, ov) in overrides {
            if ov.get("excluded").and_then(JVal::as_bool) == Some(true) {
                match parse_local_datetime(when) {
                    Ok(dt) => ev.exdates.push(dt),
                    Err(_) => losses.push(format!(
                        "recurrence override exclusion at {when:?} is not a LocalDateTime; dropped"
                    )),
                }
            } else {
                losses.push(format!(
                    "recurrence override at {when} needs separate component import"
                ));
            }
        }
    }
    // recurrenceId / recurrenceIdTimeZone (RFC 8984 section
    // 4.7.4) map onto the local override identity.
    if let Some(recurrence_id) = opt_s(j, "recurrenceId") {
        match parse_local_datetime(&recurrence_id) {
            Ok(dt) => {
                ev.recurrence_id = Some(dt);
                ev.recurrence_id_timezone = match opt_s(j, "recurrenceIdTimeZone") {
                    Some(tz) if !tz.trim().is_empty() => TimeZone::named(tz),
                    _ => ev.timezone.clone(),
                };
            }
            Err(_) => losses.push(format!(
                "recurrenceId {recurrence_id:?} is not a LocalDateTime; dropped"
            )),
        }
    } else if j.get("recurrenceIdTimeZone").is_some() {
        losses.push("recurrenceIdTimeZone without recurrenceId has no local equivalent".into());
    }
    // Vendor RDATE carry (see RDATES_VENDOR_PROP).
    if let Some(carried) = j.get(RDATES_VENDOR_PROP) {
        match carried.as_arr() {
            Some(items) if items.len() <= 10_000 => {
                for item in items {
                    match item.as_str().and_then(|v| parse_local_datetime(v).ok()) {
                        Some(dt) => ev.rdates.push(dt),
                        None => losses.push(format!(
                            "{RDATES_VENDOR_PROP} entry is not a LocalDateTime; dropped"
                        )),
                    }
                }
                ev.rdates.sort();
                ev.rdates.dedup();
            }
            _ => losses.push(format!(
                "{RDATES_VENDOR_PROP} is not a bounded array; ignored"
            )),
        }
    }
    if j.get("useDefaultAlerts").and_then(JVal::as_bool) == Some(true) {
        losses.push("useDefaultAlerts has no local equivalent".into());
    }
    for key in [
        "locale",
        "excludedRecurrenceRules",
        "privacy",
        "color",
        "relatedTo",
        "virtualLocations",
        "participants",
        "replyTo",
        "sentBy",
        "prodId",
        "created",
        "updated",
        "method",
        "percentComplete",
        "progress",
        "progressUpdated",
        "estimatedDuration",
        "priority",
    ] {
        if j.get(key).is_some() && !matches!(key, "participants") {
            losses.push(format!("{key} has no local equivalent"));
        }
    }
    Ok((ev, losses))
}

pub fn event_to_jscalendar(ev: &Event) -> JVal {
    let mut pairs: Vec<(String, JVal)> = vec![
        ("@type".into(), JVal::Str("Event".into())),
        ("uid".into(), JVal::Str(ev.uid().into())),
        ("title".into(), JVal::Str(ev.title.clone())),
        ("start".into(), JVal::Str(format_local_datetime(ev.start))),
    ];
    let dur = ev.start.seconds_until(ev.end);
    if dur >= 0 && !ev.all_day {
        pairs.push(("duration".into(), JVal::Str(format_duration(dur))));
    }
    if ev.all_day {
        pairs.push(("showWithoutTime".into(), JVal::Bool(true)));
        // Only the exact one-day default may omit duration; a
        // shorter (or longer) all-day span re-imported without it
        // would silently become one day.
        if dur >= 0 && dur != 86_400 {
            pairs.push(("duration".into(), JVal::Str(format_duration(dur))));
        }
    }
    if ev.timezone.id != "Floating" {
        pairs.push(("timeZone".into(), JVal::Str(ev.timezone.id.clone())));
    }
    if let Some(definition) = &ev.timezone.vtimezone {
        pairs.push((
            VTIMEZONE_VENDOR_PROP.into(),
            JVal::Str(crate::ics::write_vtimezone(definition)),
        ));
    } else if ev.timezone.kind == TzKind::FixedOffset {
        // A fixed offset id (`UTC+05:30`) is not an IANA name, so
        // JSCalendar timeZone alone cannot carry it to another
        // implementation. Synthesize the one-observance
        // VTIMEZONE definition and carry it in the vendor
        // property; foreign readers still see only the name
        // (documented limit), our re-import resolves exactly.
        let offset_seconds = ev.timezone.offset_minutes * 60;
        let definition = crate::vtimezone::VTimeZone::new(
            ev.timezone.id.clone(),
            vec![crate::vtimezone::Observance::new(
                crate::vtimezone::ObservanceKind::Standard,
                DateTime::at(Date::new(1970, 1, 1).expect("valid date"), 0, 0),
                offset_seconds,
                offset_seconds,
            )],
        );
        pairs.push((
            VTIMEZONE_VENDOR_PROP.into(),
            JVal::Str(crate::ics::write_vtimezone(&definition)),
        ));
    }
    if let Some(recurrence_id) = ev.recurrence_id {
        pairs.push((
            "recurrenceId".into(),
            JVal::Str(format_local_datetime(recurrence_id)),
        ));
        if ev.recurrence_id_timezone.id != "Floating"
            && ev.recurrence_id_timezone.id != ev.timezone.id
        {
            pairs.push((
                "recurrenceIdTimeZone".into(),
                JVal::Str(ev.recurrence_id_timezone.id.clone()),
            ));
        }
    }
    if !ev.rdates.is_empty() {
        pairs.push((
            RDATES_VENDOR_PROP.into(),
            JVal::Arr(
                ev.rdates
                    .iter()
                    .map(|d| JVal::Str(format_local_datetime(*d)))
                    .collect(),
            ),
        ));
    }
    if !ev.description.is_empty() {
        pairs.push(("description".into(), JVal::Str(ev.description.clone())));
    }
    if !ev.location.is_empty() {
        pairs.push((
            "locations".into(),
            JVal::Obj(vec![(
                "loc1".into(),
                JVal::Obj(vec![
                    ("@type".into(), JVal::Str("Location".into())),
                    ("name".into(), JVal::Str(ev.location.clone())),
                ]),
            )]),
        ));
    }
    if !ev.url.is_empty() {
        pairs.push((
            "links".into(),
            JVal::Obj(vec![(
                "link1".into(),
                JVal::Obj(vec![
                    ("@type".into(), JVal::Str("Link".into())),
                    ("href".into(), JVal::Str(ev.url.clone())),
                ]),
            )]),
        ));
    }
    pairs.push((
        "status".into(),
        JVal::Str(
            match ev.status {
                EventStatus::Confirmed => "confirmed",
                EventStatus::Tentative => "tentative",
                EventStatus::Cancelled => "cancelled",
            }
            .into(),
        ),
    ));
    pairs.push((
        "freeBusyStatus".into(),
        JVal::Str(if ev.busy { "busy" } else { "free" }.into()),
    ));
    if ev.sequence > 0 {
        pairs.push(("sequence".into(), JVal::Num(ev.sequence as f64)));
    }
    if !ev.categories.is_empty() {
        pairs.push((
            "keywords".into(),
            JVal::Obj(
                ev.categories
                    .iter()
                    .map(|c| (c.clone(), JVal::Bool(true)))
                    .collect(),
            ),
        ));
    }
    if let Some(rule) = &ev.recurrence {
        pairs.push((
            "recurrenceRules".into(),
            JVal::Arr(vec![write_recurrence_rule(rule)]),
        ));
    }
    if !ev.exdates.is_empty() {
        pairs.push((
            "recurrenceOverrides".into(),
            JVal::Obj(
                ev.exdates
                    .iter()
                    .map(|d| {
                        (
                            format_local_datetime(*d),
                            JVal::Obj(vec![("excluded".into(), JVal::Bool(true))]),
                        )
                    })
                    .collect(),
            ),
        ));
    }
    if !ev.attendees.is_empty() || !ev.organizer.is_empty() {
        let mut parts: Vec<(String, JVal)> = Vec::new();
        let mut n = 0;
        if !ev.organizer.is_empty() {
            n += 1;
            parts.push((
                format!("p{n}"),
                JVal::Obj(vec![
                    ("@type".into(), JVal::Str("Participant".into())),
                    (
                        "roles".into(),
                        JVal::Obj(vec![("owner".into(), JVal::Bool(true))]),
                    ),
                    (
                        "sendTo".into(),
                        JVal::Obj(vec![(
                            "imip".into(),
                            JVal::Str(format!(
                                "mailto:{}",
                                ev.organizer.trim_start_matches("mailto:")
                            )),
                        )]),
                    ),
                ]),
            ));
        }
        for attendee in &ev.attendees {
            n += 1;
            let status = ev
                .attendee_partstats
                .iter()
                .find(|(a, _)| a.eq_ignore_ascii_case(attendee))
                .map(|(_, s)| match s.as_str() {
                    "ACCEPTED" => "accepted",
                    "DECLINED" => "declined",
                    "TENTATIVE" => "tentative",
                    "DELEGATED" => "delegated",
                    _ => "needs-action",
                })
                .unwrap_or("needs-action");
            parts.push((
                format!("p{n}"),
                JVal::Obj(vec![
                    ("@type".into(), JVal::Str("Participant".into())),
                    (
                        "roles".into(),
                        JVal::Obj(vec![("attendee".into(), JVal::Bool(true))]),
                    ),
                    (
                        "sendTo".into(),
                        JVal::Obj(vec![(
                            "imip".into(),
                            JVal::Str(format!("mailto:{}", attendee.trim_start_matches("mailto:"))),
                        )]),
                    ),
                    ("participationStatus".into(), JVal::Str(status.into())),
                ]),
            ));
        }
        pairs.push(("participants".into(), JVal::Obj(parts)));
    }
    if !ev.reminders.is_empty() {
        let alerts: Vec<(String, JVal)> = ev
            .reminders
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let trigger = match &r.trigger {
                    ReminderTrigger::Relative { minutes_before } => JVal::Obj(vec![
                        ("@type".into(), JVal::Str("OffsetTrigger".into())),
                        (
                            "offset".into(),
                            JVal::Str(format_duration(-minutes_before * 60)),
                        ),
                    ]),
                    ReminderTrigger::Absolute { at, .. } => JVal::Obj(vec![
                        ("@type".into(), JVal::Str("AbsoluteTrigger".into())),
                        (
                            "when".into(),
                            JVal::Str(format!("{}Z", format_local_datetime(*at))),
                        ),
                    ]),
                };
                (
                    format!("a{}", i + 1),
                    JVal::Obj(vec![
                        ("@type".into(), JVal::Str("Alert".into())),
                        ("trigger".into(), trigger),
                        (
                            "action".into(),
                            JVal::Str(
                                match r.action {
                                    ReminderAction::Display => "display",
                                    ReminderAction::Email => "email",
                                    ReminderAction::Audio => "display",
                                }
                                .into(),
                            ),
                        ),
                    ]),
                )
            })
            .collect();
        pairs.push(("alerts".into(), JVal::Obj(alerts)));
    }
    JVal::Obj(pairs)
}

/// Import a JSCalendar document: a single Event/Task, a Group with
/// `entries`, or a bare array of objects.
pub fn import_jscalendar(json: &str, calendar_id: &str) -> JsCalResult<ImportReport> {
    let j = parse_json(json)?;
    let mut report = ImportReport::default();
    let mut ingest = |obj: &JVal, report: &mut ImportReport| -> JsCalResult<()> {
        let (ev, losses) = event_from_jscalendar(obj, calendar_id)?;
        report.events.push(ev);
        report.losses.extend(losses);
        if report.events.len() > MAX_JSCAL_OBJECTS {
            return Err(JsCalError::TooLarge);
        }
        Ok(())
    };
    match &j {
        JVal::Arr(items) => {
            report.object_type = "array".into();
            for item in items {
                ingest(item, &mut report)?;
            }
        }
        JVal::Obj(_) if opt_s(&j, "@type").as_deref() == Some("Group") => {
            report.object_type = "Group".into();
            for entry in j.get("entries").and_then(JVal::as_arr).unwrap_or(&[]) {
                ingest(entry, &mut report)?;
            }
        }
        JVal::Obj(_) => {
            report.object_type = opt_s(&j, "@type").unwrap_or_else(|| "Event".into());
            ingest(&j, &mut report)?;
        }
        _ => {
            return Err(JsCalError::Malformed(
                "top level must be object or array".into(),
            ))
        }
    }
    Ok(report)
}

/// Export events as a JSCalendar Group document.
pub fn export_jscalendar_group(events: &[Event], name: &str) -> String {
    let group = JVal::Obj(vec![
        ("@type".into(), JVal::Str("Group".into())),
        ("name".into(), JVal::Str(name.into())),
        (
            "entries".into(),
            JVal::Arr(events.iter().map(event_to_jscalendar).collect()),
        ),
    ]);
    group.render()
}

/// Patch planner for a JMAP-for-Calendars style CalendarEvent/set
/// update: only changed top-level properties, `null` removes.
/// Pure planning; transport/authorization belong to the host.
pub fn plan_event_patch(before: &Event, after: &Event) -> BTreeMap<String, JVal> {
    let b = event_to_jscalendar(before);
    let a = event_to_jscalendar(after);
    let mut patch = BTreeMap::new();
    for key in a.keys() {
        if key == "@type" || key == "uid" {
            continue;
        }
        if b.get(&key) != a.get(&key) {
            patch.insert(key.clone(), a.get(&key).cloned().unwrap_or(JVal::Null));
        }
    }
    for key in b.keys() {
        if a.get(&key).is_none() && key != "@type" && key != "uid" {
            patch.insert(key, JVal::Null);
        }
    }
    patch
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> &'static str {
        r#"{
          "@type": "Event",
          "uid": "evt-1@example.com",
          "title": "Team sync",
          "description": "Weekly",
          "start": "2026-12-18T09:30:00",
          "duration": "PT1H",
          "timeZone": "America/New_York",
          "status": "confirmed",
          "freeBusyStatus": "busy",
          "sequence": 3,
          "keywords": {"work": true},
          "locations": {"l1": {"@type": "Location", "name": "Room 4"}},
          "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "weekly",
            "byDay": [{"@type": "NDay", "day": "fr"}]}],
          "recurrenceOverrides": {"2026-12-25T09:30:00": {"excluded": true}},
          "participants": {
            "p1": {"@type": "Participant", "roles": {"owner": true},
                   "sendTo": {"imip": "mailto:boss@example.com"}},
            "p2": {"@type": "Participant", "roles": {"attendee": true},
                   "sendTo": {"imip": "mailto:me@example.com"},
                   "participationStatus": "accepted"}},
          "alerts": {"a1": {"@type": "Alert", "action": "display",
            "trigger": {"@type": "OffsetTrigger", "offset": "-PT15M"}}},
          "privacy": "private"
        }"#
    }

    #[test]
    fn duration_round_trip_and_refusals() {
        assert_eq!(parse_duration("P1DT2H30M").unwrap(), 86_400 + 9_000);
        assert_eq!(parse_duration("-PT15M").unwrap(), -900);
        assert_eq!(parse_duration("P2W").unwrap(), 14 * 86_400);
        assert!(parse_duration("P1M").is_err(), "months refused");
        assert!(parse_duration("P1Y").is_err());
        assert_eq!(format_duration(90_000), "P1DT1H");
        assert_eq!(format_duration(-900), "-PT15M");
        assert_eq!(format_duration(0), "PT0S");
    }

    #[test]
    fn local_datetime_round_trip() {
        let dt = parse_local_datetime("2026-12-18T09:30:05").unwrap();
        assert_eq!(format_local_datetime(dt), "2026-12-18T09:30:05");
        assert!(parse_local_datetime("2026-13-01T09:00:00").is_err());
        assert!(parse_local_datetime("2026-12-18 09:30:00").is_err());
    }

    #[test]
    fn event_import_maps_fields_and_reports_losses() {
        let report = import_jscalendar(sample(), "cal1").unwrap();
        assert_eq!(report.events.len(), 1);
        let ev = &report.events[0];
        assert_eq!(ev.uid(), "evt-1@example.com");
        assert_eq!(ev.title, "Team sync");
        assert_eq!(ev.location, "Room 4");
        assert_eq!(ev.organizer, "boss@example.com");
        assert_eq!(ev.attendees, vec!["me@example.com"]);
        assert_eq!(ev.attendee_partstats[0].1, "ACCEPTED");
        assert_eq!(ev.exdates.len(), 1);
        assert_eq!(ev.reminders.len(), 1);
        assert!(ev.busy);
        assert!(report.losses.iter().any(|l| l.contains("privacy")));
        let rule = ev.recurrence.as_ref().unwrap();
        assert_eq!(rule.freq, Frequency::Weekly);
        assert_eq!(rule.by_weekday[0].weekday, Weekday::Fri);
    }

    #[test]
    fn event_export_import_round_trip() {
        let report = import_jscalendar(sample(), "cal1").unwrap();
        let ev = &report.events[0];
        let json = event_to_jscalendar(ev).render();
        let again = import_jscalendar(&json, "cal1").unwrap();
        let ev2 = &again.events[0];
        assert_eq!(ev2.uid(), ev.uid());
        assert_eq!(ev2.title, ev.title);
        assert_eq!(ev2.start, ev.start);
        assert_eq!(ev2.end, ev.end);
        assert_eq!(ev2.attendees, ev.attendees);
        assert_eq!(ev2.exdates, ev.exdates);
        assert_eq!(ev2.categories, ev.categories);
    }

    #[test]
    fn group_and_array_import_and_export() {
        let group = format!(
            r#"{{"@type":"Group","name":"Work","entries":[{sample}]}}"#,
            sample = sample()
        );
        let report = import_jscalendar(&group, "cal1").unwrap();
        assert_eq!(report.object_type, "Group");
        assert_eq!(report.events.len(), 1);
        let exported = export_jscalendar_group(&report.events, "Work");
        let re = import_jscalendar(&exported, "cal1").unwrap();
        assert_eq!(re.events.len(), 1);
        let arr = format!("[{}]", sample());
        assert_eq!(import_jscalendar(&arr, "cal1").unwrap().events.len(), 1);
    }

    #[test]
    fn all_day_and_task_and_rscale_loss() {
        let all_day = r#"{"@type":"Event","uid":"h1","title":"Holiday","start":"2026-12-25T00:00:00","showWithoutTime":true}"#;
        let r = import_jscalendar(all_day, "c").unwrap();
        assert!(r.events[0].all_day);
        assert_eq!(r.events[0].end.date.day, 26);
        let task = r#"{"@type":"Task","uid":"t1","title":"Ship","due":"2026-12-20T17:00:00","percentComplete":40}"#;
        let r = import_jscalendar(task, "c").unwrap();
        assert_eq!(r.events[0].title, "Ship");
        assert!(r.losses.iter().any(|l| l.contains("percentComplete")));
        let rscale = r#"{"@type":"Event","uid":"x","title":"X","start":"2026-01-01T00:00:00",
          "recurrenceRules":[{"frequency":"yearly","rscale":"chinese"}]}"#;
        let r = import_jscalendar(rscale, "c").unwrap();
        assert!(r.losses.iter().any(|l| l.contains("rscale")));
    }

    #[test]
    fn recurrence_rule_full_round_trip() {
        let j = parse_json(
            r#"{"frequency":"monthly","interval":2,"count":6,
                "byDay":[{"day":"fr","nthOfPeriod":-1}],"byMonth":["1","7"],
                "bySetPosition":[1],"firstDayOfWeek":"su"}"#,
        )
        .unwrap();
        let mut losses = Vec::new();
        let rule = parse_recurrence_rule(&j, &mut losses).unwrap();
        assert_eq!(rule.interval, 2);
        assert_eq!(rule.by_weekday[0].ordinal, Some(-1));
        assert_eq!(rule.by_month, vec![1, 7]);
        let out = write_recurrence_rule(&rule).render();
        let j2 = parse_json(&out).unwrap();
        let rule2 = parse_recurrence_rule(&j2, &mut Vec::new()).unwrap();
        assert_eq!(rule2.by_month, vec![1, 7]);
        assert_eq!(rule2.week_start, Some(Weekday::Sun));
    }

    #[test]
    fn patch_planner_only_changes() {
        let report = import_jscalendar(sample(), "cal1").unwrap();
        let before = report.events[0].clone();
        let mut after = before.clone();
        after.title = "Team sync (moved)".into();
        after.location = String::new();
        let patch = plan_event_patch(&before, &after);
        assert_eq!(
            patch.get("title").and_then(JVal::as_str),
            Some("Team sync (moved)")
        );
        assert_eq!(patch.get("locations"), Some(&JVal::Null));
        assert!(!patch.contains_key("uid"));
        assert!(plan_event_patch(&before, &before).is_empty());
    }

    #[test]
    fn malformed_inputs_refused() {
        assert!(import_jscalendar("not json", "c").is_err());
        assert!(import_jscalendar(r#"{"@type":"Event","title":"no uid"}"#, "c").is_err());
        assert!(import_jscalendar(r#"{"@type":"Poll","uid":"x"}"#, "c").is_err());
        assert!(parse_json(&"[".repeat(200)).is_err());
    }

    // ---- chief-1541 seeded depth: exact JSON/JSCalendar ----
    #[test]
    fn chief1541_json_exact_grammar() {
        for bad in [
            "+1",
            "01",
            "1.",
            ".5",
            "1e999",
            "-1e999",
            "1e",
            "--1",
            "{\"a\":1,\"a\":2}",
            "\"lone \\ud800 surrogate\"",
            "\"high \\ud800\\u0041\"",
            "\"low \\udc00\"",
        ] {
            assert!(parse_json(bad).is_err(), "must refuse: {bad}");
        }
        assert!(parse_json("\"raw\u{1}control\"").is_err());
        assert_eq!(
            parse_json("\"pair \\ud83d\\ude00\"").unwrap(),
            JVal::Str("pair \u{1f600}".into())
        );
        assert!(parse_json("-0").is_ok() && parse_json("1e2").is_ok());
        // Rendered numbers are always valid JSON numbers.
        assert_eq!(JVal::Num(f64::INFINITY).render().trim(), "null");
    }

    #[test]
    fn chief1541_local_datetime_and_duration_exactness() {
        for bad in [
            "2026-12-18T09:30:00Z",
            "2026-12-18T09:30:00+05:00",
            "2026-12-18T09:30:00junk",
            "2026-12-18T09:30:00.",
            "2026-12-18T09:30:61",
        ] {
            assert!(parse_local_datetime(bad).is_err(), "must refuse: {bad}");
        }
        // Fractional seconds are valid LocalDateTime (truncated
        // to the model's second precision).
        let dt = parse_local_datetime("2026-12-18T09:30:05.003").unwrap();
        assert_eq!(format_local_datetime(dt), "2026-12-18T09:30:05");
        for bad in [
            "P1D2D",
            "PT1S1H",
            "PT1H1H",
            "P1DT",
            "PT",
            "P",
            "P1D1W",
            "PT0.5S",
            "P1DT2H3M4.5S",
            "P-1D",
            "PT1,5S",
        ] {
            assert!(parse_duration(bad).is_err(), "must refuse: {bad}");
        }
        assert_eq!(parse_duration("P1W2D").unwrap(), 9 * 86_400);
        assert_eq!(parse_duration("+PT15M").unwrap(), 900);
        assert_eq!(parse_duration("PT1.000S").unwrap(), 1);
        // No panic at the i64 edge.
        assert!(format_duration(i64::MIN).starts_with("-P"));
    }

    #[test]
    fn chief1541_recurrence_exactness() {
        let mut losses = Vec::new();
        let both =
            parse_json(r#"{"frequency":"daily","count":3,"until":"2027-01-01T00:00:00"}"#).unwrap();
        assert!(
            parse_recurrence_rule(&both, &mut losses).is_err(),
            "count+until"
        );
        for bad in [
            r#"{"frequency":"daily","interval":1.5}"#,
            r#"{"frequency":"daily","interval":"2"}"#,
            r#"{"frequency":"daily","count":0}"#,
            r#"{"frequency":"daily","count":2.5}"#,
            r#"{"frequency":"daily","firstDayOfWeek":"xx"}"#,
        ] {
            let j = parse_json(bad).unwrap();
            assert!(parse_recurrence_rule(&j, &mut Vec::new()).is_err(), "{bad}");
        }
        // Non-integer list entries are dropped with a loss, never
        // truncated into a plausible value.
        let j = parse_json(r#"{"frequency":"daily","byHour":[9.5,"10",true,11]}"#).unwrap();
        let mut losses = Vec::new();
        let rule = parse_recurrence_rule(&j, &mut losses).unwrap();
        assert_eq!(rule.by_hour, vec![11]);
        assert!(losses.iter().any(|l| l.contains("byHour")), "{losses:?}");
        let j = parse_json(r#"{"frequency":"yearly","byMonth":["01","+1","1"]}"#).unwrap();
        let mut losses = Vec::new();
        let rule = parse_recurrence_rule(&j, &mut losses).unwrap();
        assert_eq!(rule.by_month, vec![1]);
        assert_eq!(losses.len(), 2, "{losses:?}");
        let j = parse_json(r#"{"frequency":"monthly","byDay":[{"day":"fr","nthOfPeriod":1.5}]}"#)
            .unwrap();
        let mut losses = Vec::new();
        let rule = parse_recurrence_rule(&j, &mut losses).unwrap();
        assert_eq!(rule.by_weekday[0].ordinal, None);
        assert!(!losses.is_empty());
    }

    #[test]
    fn chief1541_event_exactness() {
        // Zero duration stays zero; negative duration is refused.
        let r = import_jscalendar(
            r#"{"@type":"Event","uid":"z","title":"Z","start":"2026-12-18T09:00:00","duration":"PT0S"}"#,
            "c",
        )
        .unwrap();
        assert_eq!(r.events[0].start, r.events[0].end);
        assert!(import_jscalendar(
            r#"{"@type":"Event","uid":"z","title":"Z","start":"2026-12-18T09:00:00","duration":"-PT1H"}"#,
            "c",
        )
        .is_err());
        assert!(import_jscalendar(
            r#"{"@type":"Event","uid":"","title":"Z","start":"2026-12-18T09:00:00"}"#,
            "c",
        )
        .is_err());
        // roles {"owner": false} is not the organizer.
        let r = import_jscalendar(
            r#"{"@type":"Event","uid":"z","title":"Z","start":"2026-12-18T09:00:00",
                "participants":{"p1":{"roles":{"owner":false,"attendee":true},
                "sendTo":{"imip":"mailto:me@example.com"}}}}"#,
            "c",
        )
        .unwrap();
        assert_eq!(r.events[0].organizer, "");
        assert_eq!(r.events[0].attendees, vec!["me@example.com"]);
        // Unknown status / free-busy values are loss-reported.
        let r = import_jscalendar(
            r#"{"@type":"Event","uid":"z","title":"Z","start":"2026-12-18T09:00:00",
                "status":"bogus","freeBusyStatus":"bogus","sequence":1.5}"#,
            "c",
        )
        .unwrap();
        assert!(
            r.losses.iter().any(|l| l.contains("status")),
            "{:?}",
            r.losses
        );
        assert!(
            r.losses.iter().any(|l| l.contains("freeBusyStatus")),
            "{:?}",
            r.losses
        );
        assert_eq!(r.events[0].sequence, 0, "fractional sequence not truncated");
        // AbsoluteTrigger without Z is not silently read as UTC.
        let r = import_jscalendar(
            r#"{"@type":"Event","uid":"z","title":"Z","start":"2026-12-18T09:00:00",
                "alerts":{"a1":{"action":"display","trigger":
                {"@type":"AbsoluteTrigger","when":"2026-12-18T08:00:00"}}}}"#,
            "c",
        )
        .unwrap();
        assert!(r.events[0].reminders.is_empty());
        assert!(
            r.losses.iter().any(|l| l.contains("alert")),
            "{:?}",
            r.losses
        );
    }
}
