//! Windows Event Log (wevtapi) + macOS unified log (`log show`)
//! backends.
//!
//! Windows reads channels through direct FFI declarations against
//! `wevtapi` (`EvtQuery` / `EvtNext` / `EvtRender` with
//! `EvtRenderEventXml`; no crates, no C compiled) and parses the
//! rendered event XML. Note: `EvtRenderEventXml` yields the structured
//! `<Event>` document, not the localized human message (that needs a
//! publisher-metadata render), so the message is assembled from
//! `<RenderingInfo><Message>` when present, else the `<EventData>`
//! fields — the raw XML is always kept in `Event::raw`.
//!
//! macOS runs `log show --style ndjson --last 10m` with an argument
//! vector and parses the JSON lines.
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and parser-tested on Linux, but **not yet
//! run on real Windows/macOS hardware**. The Security channel and
//! parts of the unified log need elevation/privacy approval; those
//! failures surface as errors, never as an empty-but-fine list.

use crate::{Event, Level};

// ---------- time helpers ----------

/// Days since 1970-01-01 for a civil date (Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y.clamp(0, 9999);
    let m = m.clamp(1, 12);
    let d = d.clamp(1, 31);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parse an ISO-8601-ish timestamp ("2026-12-15T21:33:33.1234567Z",
/// "2026-12-15 21:33:33.123456-0800") to epoch seconds (UTC offset
/// applied when present; naive values treated as UTC for sorting).
pub fn parse_iso8601_epoch(s: &str) -> Option<i64> {
    // No trim repair: padded values are not exporter output.
    if s.len() < 19 || s.len() > 64 || !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        let f = s.get(a..z)?;
        if !f.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        f.parse().ok()
    };
    let y = num(0, 4)?;
    let mo = num(5, 7)? as u32;
    let d = num(8, 10)? as u32;
    let h = num(11, 13)?;
    let mi = num(14, 16)?;
    let sec = num(17, 19)?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if d == 0 || d > dim {
        return None;
    }
    let mut epoch = days_from_civil(y, mo, d)
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + sec)?;
    // Tail grammar, exactly: ["." digits] ("Z" | ("+"|"-") HH [":"] MM | "")
    let mut tail = &s[19..];
    if let Some(frac) = tail.strip_prefix('.') {
        let digits = frac.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        tail = &frac[digits..];
    }
    if tail.is_empty() || tail == "Z" {
        return Some(epoch);
    }
    let (sign, off) = tail.split_at(1);
    if sign != "+" && sign != "-" {
        return None;
    }
    let (oh, om) = if off.len() == 5 && off.as_bytes()[2] == b':' {
        (off.get(0..2)?, off.get(3..5)?)
    } else if off.len() == 4 {
        (off.get(0..2)?, off.get(2..4)?)
    } else {
        return None;
    };
    if !oh.bytes().chain(om.bytes()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let oh: i64 = oh.parse().ok()?;
    let om: i64 = om.parse().ok()?;
    // Real UTC offsets run -12:00..=+14:00.
    if om > 59
        || (sign == "+" && (oh > 14 || (oh == 14 && om > 0)))
        || (sign == "-" && (oh > 12 || (oh == 12 && om > 0)))
    {
        return None;
    }
    let delta = oh * 3600 + om * 60;
    epoch = if sign == "+" {
        epoch.checked_sub(delta)?
    } else {
        epoch.checked_add(delta)?
    };
    Some(epoch)
}

// ---------- Windows event XML parser ----------

fn xml_bad_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || c.is_control() && !matches!(c, '\t' | '\n' | '\r')
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}' | '\u{fffe}' | '\u{ffff}')
}

pub fn xml_unescape(s: &str) -> String {
    fn push_sanitized(out: &mut String, text: &str) {
        // Literal format/bidi/control chars are sanitized exactly
        // like entity-decoded ones; only the encoding differs.
        for c in text.chars() {
            out.push(if xml_bad_char(c) { '\u{fffd}' } else { c });
        }
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        push_sanitized(&mut out, &rest[..at]);
        // An entity is short and contains no whitespace/markup;
        // anything else is literal text, not a far-away ';' match.
        let semi = rest[at..].find(';').filter(|&e| {
            e <= 32
                && rest[at + 1..at + e]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '#')
        });
        let Some(end) = semi else {
            out.push('&');
            rest = &rest[at + 1..];
            continue;
        };
        let entity = &rest[at + 1..at + end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                match u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|c| !xml_bad_char(*c))
                {
                    Some(c) => out.push(c),
                    None => out.push('\u{fffd}'),
                }
            }
            _ if entity.starts_with('#') => {
                match entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|c| !xml_bad_char(*c))
                {
                    Some(c) => out.push(c),
                    None => out.push('\u{fffd}'),
                }
            }
            // Unknown entities are malformed XML, not literal text.
            _ => out.push('\u{fffd}'),
        }
        rest = &rest[at + end + 1..];
    }
    push_sanitized(&mut out, rest);
    out
}

/// Count real `<tag` occurrences (tag name ends at ws/'/'/'>', so
/// `<ProviderEvil>` never counts as `<Provider>`).
fn xml_tag_count(xml: &str, tag: &str) -> usize {
    let open = format!("<{tag}");
    let mut count = 0;
    let mut search = xml;
    while let Some(at) = search.find(&open) {
        let after = &search[at + open.len()..];
        if matches!(
            after.chars().next(),
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') | Some('/')
        ) {
            count += 1;
        }
        search = after;
    }
    count
}

/// Index of the '>' ending a tag head, quote-aware: '>' inside a
/// quoted attribute value does not end the tag.
fn xml_tag_end(head: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in head.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '>' => return Some(i),
            None if c == '<' => return None,
            None => {}
        }
    }
    None
}

/// Text content of the singleton `<tag ...>...</tag>`. A duplicate
/// tag poisons the field: first-wins must not mint identity when a
/// second, conflicting element is present.
fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    xml_tag_text_raw(xml, tag).map(|t| t.trim().to_string())
}

fn xml_tag_text_raw(xml: &str, tag: &str) -> Option<String> {
    if xml_tag_count(xml, tag) != 1 {
        return None;
    }
    let open = format!("<{tag}");
    let at = xml.find(&open)?;
    let after = &xml[at + open.len()..];
    let gt = xml_tag_end(after)?;
    if after[..gt].trim_end().ends_with('/') {
        return Some(String::new());
    }
    let body = &after[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    let text = &body[..end];
    // CDATA is text, not markup; still sanitized like any text.
    let text = text
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|t| t.strip_suffix("]]>"))
        .unwrap_or(text);
    Some(xml_unescape(text))
}

/// Attribute value inside a `<tag ... attr='...'>` head. Attributes
/// are tokenized, so XName= never supplies Name=, a duplicate attr
/// poisons the value, and quoted '>' does not truncate the head.
/// With `singleton`, a duplicate tag anywhere poisons it too.
fn xml_attr(xml: &str, tag: &str, attr: &str, singleton: bool) -> Option<String> {
    if singleton && xml_tag_count(xml, tag) != 1 {
        return None;
    }
    let open = format!("<{tag}");
    let mut search = xml;
    let after = loop {
        let at = search.find(&open)?;
        let after = &search[at + open.len()..];
        if matches!(
            after.chars().next(),
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') | Some('/')
        ) {
            break after;
        }
        search = after;
    };
    let gt = xml_tag_end(after)?;
    let mut head = after[..gt].trim_end();
    head = head.strip_suffix('/').unwrap_or(head);
    let mut found: Option<String> = None;
    let mut rest = head;
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n', '\r']);
        if rest.is_empty() {
            break;
        }
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
            .count();
        if name_len == 0 {
            return None;
        }
        let (name, tail) = rest.split_at(name_len);
        let tail = tail.trim_start_matches([' ', '\t', '\n', '\r']);
        let tail = tail.strip_prefix('=')?;
        let tail = tail.trim_start_matches([' ', '\t', '\n', '\r']);
        let quote = tail.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        let value = &tail[quote.len_utf8()..];
        let end = value.find(quote)?;
        if name == attr {
            if found.is_some() {
                return None;
            }
            found = Some(xml_unescape(&value[..end]));
        }
        rest = &value[end + quote.len_utf8()..];
    }
    found
}

/// Windows event Level: 0 LogAlways, 1 Critical, 2 Error, 3 Warning,
/// 4 Information, 5 Verbose.
pub fn windows_level(code: u32) -> Level {
    match code {
        0 | 4 => Level::Info,
        1 => Level::Critical,
        2 => Level::Error,
        3 => Level::Warn,
        5 => Level::Debug,
        // Unknown codes are not evidence of "information".
        _ => Level::Warn,
    }
}

/// Parse one `EvtRenderEventXml` document into an [`Event`].
pub fn parse_windows_event_xml(xml: &str, source_id: &str, id: u64) -> Option<Event> {
    // Exactly one EvtRender document: a real <Event> root (not
    // <EventEvil>/<EventData>) closed at the very end, no padding
    // or surrounding junk repaired into an event.
    let root_ok = xml.strip_prefix("<Event").is_some_and(|rest| {
        matches!(
            rest.chars().next(),
            Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r')
        )
    }) && xml.ends_with("</Event>");
    if !root_ok {
        return None;
    }
    let provider = xml_attr(xml, "Provider", "Name", true)
        .filter(|v| !v.is_empty() && v.trim() == v)
        .unwrap_or_else(|| "Windows".into());
    // EventID/Level are canonical numerals exactly as written:
    // padded, signed, leading-zero or oversized spellings mint no id.
    let event_id = xml_tag_text_raw(xml, "EventID")
        .filter(|v| {
            !v.is_empty()
                && v.bytes().all(|c| c.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
                && v.parse::<u32>().is_ok()
        })
        .unwrap_or_default();
    let level = xml_tag_text_raw(xml, "Level")
        .filter(|v| {
            !v.is_empty()
                && v.bytes().all(|c| c.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        })
        .and_then(|v| v.parse::<u32>().ok())
        .map(windows_level)
        .unwrap_or(Level::Warn);
    let time_raw = xml_attr(xml, "TimeCreated", "SystemTime", true).unwrap_or_default();
    let epoch = parse_iso8601_epoch(&time_raw);
    let pid = xml_attr(xml, "Execution", "ProcessID", true).and_then(|v| crate::canonical_pid(&v));
    let channel = xml_tag_text(xml, "Channel")
        .filter(|v| v.trim() == v)
        .unwrap_or_default();

    // Message: RenderingInfo text if the publisher supplied it, else
    // the EventData/UserData fields joined, else a structural summary.
    let message = xml_tag_text(xml, "Message")
        .filter(|m| !m.is_empty())
        .or_else(|| {
            let mut fields = Vec::new();
            let mut rest = xml;
            while let Some(at) = rest.find("<Data") {
                let after = &rest[at..];
                // <DataEvil> is not a field.
                if !matches!(
                    after[5..].chars().next(),
                    Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') | Some('/')
                ) {
                    rest = &after[5..];
                    continue;
                }
                let Some(gt) = xml_tag_end(&after[5..]).map(|g| g + 5) else {
                    break;
                };
                if after[..gt].trim_end().ends_with('/') {
                    rest = &after[gt + 1..];
                    continue;
                }
                let name = xml_attr(after, "Data", "Name", false)
                    .filter(|n| !n.is_empty() && n.trim() == n);
                let body = &after[gt + 1..];
                let Some(end) = body.find("</Data>") else {
                    break;
                };
                let raw_value = body[..end].trim();
                let raw_value = raw_value
                    .strip_prefix("<![CDATA[")
                    .and_then(|t| t.strip_suffix("]]>"))
                    .map(|t| t.trim())
                    .unwrap_or(raw_value);
                let value = xml_unescape(raw_value);
                if !value.is_empty() {
                    fields.push(match name {
                        Some(n) => format!("{n}={value}"),
                        _ => value,
                    });
                }
                rest = &body[end + 7..];
                if fields.len() >= 12 {
                    break;
                }
            }
            (!fields.is_empty()).then(|| fields.join(" "))
        })
        .unwrap_or_else(|| {
            format!(
                "Event {event_id} from {provider}{}",
                if channel.is_empty() {
                    String::new()
                } else {
                    format!(" ({channel})")
                }
            )
        });
    let message = if event_id.is_empty() {
        message
    } else {
        format!("[{event_id}] {message}")
    };
    Some(Event {
        id,
        time: match epoch {
            Some(e) => crate::format_epoch_utc(e),
            None => time_raw,
        },
        sort_key: epoch.unwrap_or(id as i64),
        level,
        source: source_id.to_string(),
        provider,
        pid,
        message,
        raw: xml.to_string(),
    })
}

// ---------- macOS unified log parser ----------

/// `log show` messageType -> Level. Values seen in ndjson:
/// "Default", "Info", "Debug", "Error", "Fault".
pub fn mac_log_level(message_type: &str) -> Level {
    match message_type {
        "Fault" => Level::Critical,
        "Error" => Level::Error,
        "Debug" => Level::Debug,
        "Default" | "Info" => Level::Info,
        // Unknown/case-variant types are not evidence of "info".
        _ => Level::Warn,
    }
}

/// Parse `log show --style ndjson` output (one JSON object per line).
/// Reuses the crate's minimal JSON field extraction.
pub fn parse_mac_log_ndjson(text: &str, source_id: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Canonical ndjson: one exact JSON object per line. Padded,
        // truncated or junk-suffixed lines mint no event (a doubled
        // CR survives lines() as a trailing '\r' and is refused).
        if line.is_empty() {
            continue;
        }
        if !line.starts_with('{') || !line.ends_with('}') || line.ends_with("\r}") {
            continue;
        }
        let message = crate::json_string(line, "eventMessage").unwrap_or_default();
        let message_type = crate::json_string(line, "messageType").unwrap_or_default();
        let timestamp = crate::json_string(line, "timestamp").unwrap_or_default();
        let epoch = parse_iso8601_epoch(&timestamp);
        let provider = crate::json_string(line, "subsystem")
            .filter(|s| !s.is_empty())
            .or_else(|| crate::json_string(line, "process"))
            .unwrap_or_else(|| "macOS".into());
        let pid = crate::json_string(line, "processID").and_then(|v| crate::canonical_pid(&v));
        let id = out.len() as u64;
        out.push(Event {
            id,
            time: match epoch {
                Some(e) => crate::format_epoch_utc(e),
                None => timestamp,
            },
            sort_key: epoch.unwrap_or(id as i64),
            level: if message_type.is_empty() {
                crate::infer_level(&message)
            } else {
                mac_log_level(&message_type)
            },
            source: source_id.to_string(),
            provider,
            pid,
            message,
            raw: line.to_string(),
        });
    }
    out
}

// ---------- execution ----------

#[cfg(target_os = "macos")]
pub(crate) fn load_mac_unified(limit: usize) -> Result<Vec<Event>, String> {
    // `log show` has no count limit; bound by time window and keep
    // the newest `limit`. 10 minutes of unified log is already a lot.
    let out = crate::run_bounded_cmd(
        "log",
        &["show", "--style", "ndjson", "--last", "10m", "--info"],
        std::time::Duration::from_secs(30),
        16 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run log: {e}"))?;
    if out.timed_out {
        return Err("log show timed out after 30s".into());
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("log show exited with {}", out.status)
        } else {
            format!("log show: {err}")
        });
    }
    let mut events = parse_mac_log_ndjson(&String::from_utf8_lossy(&out.stdout), "mac:unified");
    if events.len() > limit {
        events.drain(..events.len() - limit);
        for (i, e) in events.iter_mut().enumerate() {
            e.id = i as u64;
        }
    }
    Ok(events)
}

#[cfg(windows)]
mod ffi {
    pub type EvtHandle = isize;
    pub const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
    pub const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
    pub const EVT_RENDER_EVENT_XML: u32 = 1;
    pub const ERROR_NO_MORE_ITEMS: u32 = 259;
    pub const ERROR_ACCESS_DENIED: u32 = 5;

    #[link(name = "wevtapi")]
    extern "system" {
        pub fn EvtQuery(
            session: EvtHandle,
            path: *const u16,
            query: *const u16,
            flags: u32,
        ) -> EvtHandle;
        pub fn EvtNext(
            result_set: EvtHandle,
            event_array_size: u32,
            event_array: *mut EvtHandle,
            timeout: u32,
            flags: u32,
            returned: *mut u32,
        ) -> i32;
        pub fn EvtRender(
            context: EvtHandle,
            fragment: EvtHandle,
            flags: u32,
            buffer_size: u32,
            buffer: *mut u8,
            buffer_used: *mut u32,
            property_count: *mut u32,
        ) -> i32;
        pub fn EvtClose(object: EvtHandle) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
struct EvtGuard(ffi::EvtHandle);

#[cfg(windows)]
impl Drop for EvtGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { ffi::EvtClose(self.0) };
        }
    }
}

#[cfg(windows)]
fn render_event_xml(event: ffi::EvtHandle) -> Option<String> {
    let mut used: u32 = 0;
    let mut props: u32 = 0;
    unsafe {
        ffi::EvtRender(
            0,
            event,
            ffi::EVT_RENDER_EVENT_XML,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut props,
        );
    }
    if used == 0 || used > 4_194_304 {
        return None;
    }
    let mut buf = vec![0u8; used as usize];
    let ok = unsafe {
        ffi::EvtRender(
            0,
            event,
            ffi::EVT_RENDER_EVENT_XML,
            used,
            buf.as_mut_ptr(),
            &mut used,
            &mut props,
        )
    };
    if ok == 0 {
        return None;
    }
    let wide: Vec<u16> = buf[..(used as usize).min(buf.len())]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    Some(String::from_utf16_lossy(&wide[..len]))
}

/// Read the newest `limit` events from a channel, oldest first.
#[cfg(windows)]
pub(crate) fn load_windows_channel(channel: &str, limit: usize) -> Result<Vec<Event>, String> {
    let path = wide(channel);
    let query = wide("*");
    let result_set = unsafe {
        ffi::EvtQuery(
            0,
            path.as_ptr(),
            query.as_ptr(),
            ffi::EVT_QUERY_CHANNEL_PATH | ffi::EVT_QUERY_REVERSE_DIRECTION,
        )
    };
    if result_set == 0 {
        let code = unsafe { ffi::GetLastError() };
        return Err(if code == ffi::ERROR_ACCESS_DENIED {
            format!(
                "EvtQuery({channel}): access denied (Win32 error 5). \
                 The {channel} channel usually needs administrator privileges."
            )
        } else {
            format!("EvtQuery({channel}) failed (Win32 error {code})")
        });
    }
    let _guard = EvtGuard(result_set);
    let source_id = format!("win:{channel}");
    let mut newest_first: Vec<Event> = Vec::new();
    while newest_first.len() < limit {
        let want = (limit - newest_first.len()).min(64) as u32;
        let mut handles = vec![0isize; want as usize];
        let mut returned: u32 = 0;
        let ok =
            unsafe { ffi::EvtNext(result_set, want, handles.as_mut_ptr(), 0, 0, &mut returned) };
        if ok == 0 {
            let code = unsafe { ffi::GetLastError() };
            if code == ffi::ERROR_NO_MORE_ITEMS {
                break;
            }
            if newest_first.is_empty() {
                return Err(format!("EvtNext({channel}) failed (Win32 error {code})"));
            }
            break;
        }
        for &handle in &handles[..returned as usize] {
            let _event_guard = EvtGuard(handle);
            if let Some(xml) = render_event_xml(handle) {
                if let Some(ev) = parse_windows_event_xml(&xml, &source_id, 0) {
                    newest_first.push(ev);
                }
            }
        }
        if returned == 0 {
            break;
        }
    }
    newest_first.reverse();
    for (i, e) in newest_first.iter_mut().enumerate() {
        e.id = i as u64;
    }
    Ok(newest_first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof116_pid_canonical_spellings() {
        for bad in ["+123", "0123", "123 "] {
            let xml = format!(
                "<Event><System><Provider Name=\"P\"/><EventID>1</EventID><Level>4</Level><Execution ProcessID=\"{bad}\"/></System></Event>"
            );
            assert_eq!(
                parse_windows_event_xml(&xml, "s", 0).unwrap().pid,
                None,
                "{bad:?}"
            );
            let line = format!(
                "{{\"eventMessage\":\"hi\",\"messageType\":\"Info\",\"processID\":\"{bad}\"}}"
            );
            assert_eq!(parse_mac_log_ndjson(&line, "s")[0].pid, None, "{bad:?}");
        }
        let xml = "<Event><System><Provider Name=\"P\"/><EventID>1</EventID><Level>4</Level><Execution ProcessID=\"123\"/></System></Event>";
        assert_eq!(parse_windows_event_xml(xml, "s", 0).unwrap().pid, Some(123));
        let line = "{\"eventMessage\":\"hi\",\"messageType\":\"Info\",\"processID\":123}";
        assert_eq!(parse_mac_log_ndjson(line, "s")[0].pid, Some(123));
    }

    #[test]
    fn iso8601_parsing() {
        // 2026-12-15T21:33:33Z
        assert_eq!(
            parse_iso8601_epoch("2026-12-15T21:33:33.1234567Z"),
            Some(days_from_civil(2026, 12, 15) * 86_400 + 21 * 3600 + 33 * 60 + 33)
        );
        assert_eq!(parse_iso8601_epoch("1970-01-01T00:00:00Z"), Some(0));
        // -0800 means local is 8h behind UTC.
        assert_eq!(
            parse_iso8601_epoch("1970-01-01 00:00:00.000000-0800"),
            Some(8 * 3600)
        );
        assert_eq!(parse_iso8601_epoch("nope"), None);
    }

    #[test]
    fn windows_event_xml_fixture() {
        let xml = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
<System><Provider Name='Microsoft-Windows-Service Control Manager' Guid='{x}'/>\
<EventID Qualifiers='16384'>7036</EventID><Version>0</Version><Level>4</Level>\
<Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords>\
<TimeCreated SystemTime='2026-12-15T21:33:33.1234567Z'/>\
<EventRecordID>12345</EventRecordID><Correlation/>\
<Execution ProcessID='812' ThreadID='900'/><Channel>System</Channel>\
<Computer>DESKTOP-1</Computer><Security/></System>\
<EventData><Data Name='param1'>Print Spooler</Data>\
<Data Name='param2'>running</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "win:System", 7).unwrap();
        assert_eq!(ev.id, 7);
        assert_eq!(ev.provider, "Microsoft-Windows-Service Control Manager");
        assert_eq!(ev.level, Level::Info);
        assert_eq!(ev.pid, Some(812));
        assert!(ev.message.contains("[7036]"), "{}", ev.message);
        assert!(
            ev.message.contains("param1=Print Spooler"),
            "{}",
            ev.message
        );
        assert_eq!(ev.time, "2026-12-15 21:33:33 UTC");

        // RenderingInfo message wins when present; entities decode.
        let xml2 = "<Event><System><Provider Name='App'/><EventID>1000</EventID>\
<Level>2</Level><TimeCreated SystemTime='2026-12-15T22:00:00Z'/>\
<Channel>Application</Channel></System>\
<RenderingInfo><Message>Faulting &amp; failing &lt;app&gt;</Message></RenderingInfo></Event>";
        let ev2 = parse_windows_event_xml(xml2, "win:Application", 0).unwrap();
        assert_eq!(ev2.level, Level::Error);
        assert!(
            ev2.message.contains("Faulting & failing <app>"),
            "{}",
            ev2.message
        );

        assert!(parse_windows_event_xml("not xml", "win:System", 0).is_none());
        assert_eq!(windows_level(1), Level::Critical);
        assert_eq!(windows_level(3), Level::Warn);
        assert_eq!(windows_level(5), Level::Debug);
    }

    #[test]
    fn mac_ndjson_fixture() {
        let text = "\
{\"timestamp\":\"2026-12-15 21:33:33.123456-0500\",\"messageType\":\"Error\",\"eventMessage\":\"disk write failed\",\"subsystem\":\"com.apple.kernel\",\"process\":\"kernel\",\"processID\":0}
{\"timestamp\":\"2026-12-15 21:34:00.000000-0500\",\"messageType\":\"Info\",\"eventMessage\":\"started \\\"ok\\\"\",\"subsystem\":\"com.example.app\",\"processID\":4242}
not json
";
        let events = parse_mac_log_ndjson(text, "mac:unified");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level, Level::Error);
        assert_eq!(events[0].provider, "com.apple.kernel");
        assert_eq!(events[0].message, "disk write failed");
        assert_eq!(events[1].level, Level::Info);
        assert_eq!(events[1].pid, Some(4242));
        assert!(events[1].sort_key > events[0].sort_key);
        assert_eq!(mac_log_level("Fault"), Level::Critical);
        assert_eq!(mac_log_level("Debug"), Level::Debug);
    }
}

#[cfg(test)]
mod chunk3_iso_tests {
    use super::parse_iso8601_epoch;
    #[test]
    fn iso8601_range_and_overflow_validation() {
        assert!(parse_iso8601_epoch("2026-12-15T21:33:33Z").is_some());
        assert!(parse_iso8601_epoch("2024-02-29T00:00:00Z").is_some());
        for bad in [
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T00:60:00Z",
            "1969-12-31T23:59:59Z",
            "9999-12-31T23:59:59+99:99",
            "2026/12/15T21:33:33Z",
            "2026-12-15T21:33:33+123456789",
        ] {
            assert!(parse_iso8601_epoch(bad).is_none(), "{bad}");
        }
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_iso8601_tail_strict() {
        for bad in [
            "2026-12-15T21:33:33junk",
            "2026-12-15T21:33:33.123junkZ",
            "2026-12-15T21:33:33ZZZ",
            "2026-12-15T21:33:33+0a5:00",
            "2026-12-15T21:33:33+05:0",
            "2026-12-15T21:33:33+14:01",
            "2026-12-15T21:33:60Z",
            "2026-12-15T21:33:33+05:00junk",
            "\u{a0}2026-12-15T21:33:33Z",
        ] {
            assert_eq!(parse_iso8601_epoch(bad), None, "{bad}");
        }
        assert!(parse_iso8601_epoch("2026-12-15T21:33:33.123+05:30").is_some());
        assert!(parse_iso8601_epoch("2026-12-15 21:33:33-0800").is_some());
    }
    #[test]
    fn proof55_xml_spoof_and_entities() {
        // Suffix-attr / tag-name spoofs must not supply provider/level.
        let xml = "<Event><System><ProviderEvil Name='Spoof'/><Provider XName='Spoof2' Name='Real'/><EventID>1</EventID><Level>2</Level></System></Event>";
        let ev = parse_windows_event_xml(xml, "win:System", 0).unwrap();
        assert_eq!(ev.provider, "Real");
        assert_eq!(ev.level, Level::Error);
        // Unknown level code must not downgrade to Info.
        let xml = "<Event><System><Provider Name='A'/><EventID>1</EventID><Level>99</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().level,
            Level::Warn
        );
        // Numeric entities: control/format dropped to replacement, never raw.
        let out = xml_unescape("a&#0;b&#x202e;c&#xZZ;d");
        assert!(!out.contains('\0') && !out.contains('\u{202e}'), "{out:?}");
        assert!(out.contains('\u{fffd}'), "{out:?}");
    }
    #[test]
    fn proof55_mac_level_unknown_not_info() {
        assert_eq!(mac_log_level("fault"), Level::Warn);
        assert_eq!(mac_log_level("Fault "), Level::Warn);
        assert_eq!(mac_log_level("Info"), Level::Info);
        assert_eq!(mac_log_level("Default"), Level::Info);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_xml_numeric_entity_canonical_format_set() {
        for ent in [
            "&#x34f;",
            "&#x180b;",
            "&#x115f;",
            "&#xfffc;",
            "&#xe0001;",
            "&#x2028;",
        ] {
            let out = xml_unescape(&format!("a{ent}b"));
            assert_eq!(out, "a\u{fffd}b", "{ent} -> {out:?}");
        }
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for hex in [
            "13430", "1343f", "fdd0", "fdef", "fff0", "fff8", "fffe", "ffff", "1fffe", "10ffff",
        ] {
            assert_eq!(xml_unescape(&format!("a&#x{hex};b")), "a\u{fffd}b", "{hex}");
        }
    }
}

#[cfg(test)]
mod proof132_tests {
    use super::*;

    #[test]
    fn proof132_root_and_duplicate_singletons() {
        // <EventEvil>/<EventData> alone is not an EvtRender document.
        for bad in [
            "<EventEvil><System><Level>2</Level></System></EventEvil>",
            "<EventData><Data Name='x'>y</Data></EventData>",
            "<Event><System><Level>2</Level></System>",
            "junk<Event><System><Level>2</Level></System></Event>",
            "<Event><System><Level>2</Level></System></Event>junk",
        ] {
            assert!(parse_windows_event_xml(bad, "s", 0).is_none(), "{bad}");
        }
        // Conflicting duplicate singleton fields poison that field:
        // first-wins must not mint provider/level/pid/time identity.
        let xml = "<Event><System><Provider Name='Real'/><Provider Name='Spoof'/>\
<EventID>1</EventID><Level>4</Level><Level>1</Level>\
<TimeCreated SystemTime='2026-12-15T21:33:33Z'/>\
<TimeCreated SystemTime='1970-01-01T00:00:00Z'/>\
<Execution ProcessID='111'/><Execution ProcessID='222'/>\
<Channel>System</Channel><Channel>Security</Channel></System></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert_eq!(ev.provider, "Windows");
        assert_eq!(ev.level, Level::Warn);
        assert_eq!(ev.pid, None);
        assert_eq!(ev.time, "");
        assert!(!ev.message.contains("Security"), "{}", ev.message);
        // Duplicate attribute on one tag poisons it too.
        let xml = "<Event><System><Provider Name='Real' Name='Spoof'/>\
<EventID>1</EventID><Level>4</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().provider,
            "Windows"
        );
    }

    #[test]
    fn proof132_literal_format_unknown_entity_cdata_quoted_gt() {
        // Literal (non-entity) format/bidi chars are sanitized exactly
        // like entity-decoded ones; unknown entities are not verbatim.
        assert_eq!(xml_unescape("a\u{202e}b\u{034f}c"), "a\u{fffd}b\u{fffd}c");
        assert_eq!(xml_unescape("a&nosuchentity;b"), "a\u{fffd}b");
        assert_eq!(xml_unescape("a & b"), "a & b");
        // CDATA message content is text, not markup, still sanitized.
        let xml =
            "<Event><System><Provider Name='A'/><EventID>7</EventID><Level>2</Level></System>\
<RenderingInfo><Message><![CDATA[fault <x> & \u{202e}spoof]]></Message></RenderingInfo></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(
            ev.message.contains("fault <x> & \u{fffd}spoof"),
            "{}",
            ev.message
        );
        // '>' inside a quoted attribute value does not end the tag.
        let xml = "<Event><System><Provider Name='A>B'/><EventID>7</EventID><Level>2</Level></System></Event>";
        assert_eq!(
            parse_windows_event_xml(xml, "s", 0).unwrap().provider,
            "A>B"
        );
        // <DataEvil> mints no field; real <Data> still does.
        let xml =
            "<Event><System><Provider Name='A'/><EventID>7</EventID><Level>4</Level></System>\
<EventData><DataEvil Name='x'>spoof</DataEvil><Data Name='y'>real</Data></EventData></Event>";
        let ev = parse_windows_event_xml(xml, "s", 0).unwrap();
        assert!(ev.message.contains("y=real"), "{}", ev.message);
        assert!(!ev.message.contains("spoof"), "{}", ev.message);
    }

    #[test]
    fn proof132_event_id_canonical_and_padded_timestamp() {
        for bad_id in ["+7", "007", "7 ", " 7", "7\u{202e}", "4294967296", ""] {
            let xml = format!(
                "<Event><System><Provider Name='A'/><EventID>{bad_id}</EventID><Level>4</Level></System></Event>"
            );
            let ev = parse_windows_event_xml(&xml, "s", 0).unwrap();
            assert!(
                !ev.message.contains(&format!("[{bad_id}]")),
                "{bad_id:?} {}",
                ev.message
            );
            assert!(!ev.message.contains('\u{202e}'), "{}", ev.message);
        }
        let xml = "<Event><System><Provider Name='A'/><EventID>0</EventID><Level>4</Level></System></Event>";
        assert!(parse_windows_event_xml(xml, "s", 0)
            .unwrap()
            .message
            .contains("[0]"));
        // Padded timestamps are not canonical exporter output.
        assert_eq!(parse_iso8601_epoch(" 2026-12-15T21:33:33Z"), None);
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33Z "), None);
        assert_eq!(parse_iso8601_epoch("\t2026-12-15T21:33:33Z"), None);
    }

    #[test]
    fn proof132_mac_ndjson_canonical_lines() {
        let good = "{\"timestamp\":\"2026-12-15 21:33:33.123456-0500\",\"messageType\":\"Error\",\"eventMessage\":\"boom\",\"subsystem\":\"com.example\",\"processID\":42}";
        assert_eq!(parse_mac_log_ndjson(good, "s").len(), 1);
        for bad in [
            format!(" {good}"),
            format!("{good} "),
            format!("{good}junk"),
            good.trim_end_matches('}').to_string(),
            format!("{good}\r\r"),
        ] {
            assert!(parse_mac_log_ndjson(&bad, "s").is_empty(), "{bad:?}");
        }
        // A key spelled inside a string value mints nothing: only a
        // real top-level messageType sets the level.
        let spoof =
            "{\"eventMessage\":\"x \\\"messageType\\\":\\\"Fault\\\" y\",\"messageType\":\"Info\"}";
        assert_eq!(parse_mac_log_ndjson(spoof, "s")[0].level, Level::Info);
        let spoof_only = "{\"eventMessage\":\"x \\\"messageType\\\":\\\"Fault\\\" y\"}";
        assert_ne!(
            parse_mac_log_ndjson(spoof_only, "s")[0].level,
            Level::Critical
        );
        // \u-escaped format chars in message/provider are sanitized.
        let fmt = "{\"eventMessage\":\"a\\u202eb\",\"messageType\":\"Info\",\"subsystem\":\"com\\u034f.example\"}";
        let ev = &parse_mac_log_ndjson(fmt, "s")[0];
        assert_eq!(ev.message, "a\u{fffd}b");
        assert_eq!(ev.provider, "com\u{fffd}.example");
    }
}
