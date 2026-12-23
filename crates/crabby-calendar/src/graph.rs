//! Microsoft Graph calendar client (Leap-21): the honest
//! Microsoft surface. Microsoft 365 / Outlook.com expose no
//! CalDAV endpoint, so a Microsoft calendar token minted by
//! the shared OAuth vault (`crate::oauth_vault`, scope
//! `https://graph.microsoft.com/Calendars.ReadWrite`) is
//! spent here against `graph.microsoft.com`, never against a
//! CalDAV URL that does not exist.
//!
//! What is real here: calendar listing, `calendarView`
//! window reads with `@odata.nextLink` paging, event
//! create/update/delete request construction, Graph error
//! parsing (code/message, 401 re-sign-in, 403 scope, 429
//! `Retry-After` throttling), and merging fetched events
//! into the local store keyed by Graph id (add/update,
//! `@removed` deletions, never deleting local-only events).
//! Transport is injectable; production is HTTPS-only over
//! the foundation TLS client with the Bearer token in the
//! `Authorization` header, scrubbed from every error.
//!
//! Delta sync (Leap-22): the first round reads
//! `/me/calendars/{id}/calendarView/delta` for the window
//! and persists the returned `@odata.deltaLink` bound to
//! account + Graph calendar + local calendar + window;
//! later rounds spend that link verbatim (host-pinned) and
//! apply only changes and `@removed` tombstones. An expired
//! token (HTTP 410 / `syncStateNotFound`), a rolled window,
//! or an account/calendar mismatch discards the link and
//! does an honest full resync whose merge prunes Graph
//! events that vanished inside the window. GUI writes are
//! a persisted pending-write queue (create/update/delete,
//! coalesced) replayed in order at the start of a sync
//! round; a write is only reported sent after Graph
//! accepts it, retryable failures (transport, 429, 5xx)
//! keep the queue intact, and 404 on update/delete is
//! reported as already-gone rather than faked.
//!
//! Honest limits: no live Microsoft account has verified
//! this yet (mock/loopback-shaped fixtures only); recurrence
//! patterns are mapped for the common daily/weekly/monthly/
//! yearly shapes and anything unmapped is imported as the
//! single occurrence Graph returned, labelled in the report
//! warnings rather than silently approximated.

use crate::datetime::{Date, DateTime, TimeOfDay, TimeZone};
use crate::model::{CalendarStore, Event, EventStatus, Frequency, RecurrenceRule, Reminder};

pub const GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";
pub const GRAPH_CALENDAR_SCOPE: &str = "https://graph.microsoft.com/Calendars.ReadWrite";
/// Hard caps so a hostile/broken endpoint cannot make the
/// client allocate or page forever.
pub const MAX_GRAPH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_GRAPH_PAGES: usize = 50;
pub const MAX_GRAPH_EVENTS: usize = 5_000;

// ---------------------------------------------------------------- JSON

/// Minimal bounded JSON value (Graph responses only; no new
/// dependency). Depth and input size are capped.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(n) if n.is_finite() => Some(*n as i64),
            _ => None,
        }
    }
}

pub fn parse_json(text: &str) -> Result<Json, String> {
    if text.len() > MAX_GRAPH_RESPONSE_BYTES {
        return Err("Graph response exceeds the size cap".into());
    }
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let value = parse_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing data after Graph JSON".into());
    }
    Ok(value)
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize, depth: usize) -> Result<Json, String> {
    if depth > 64 {
        return Err("Graph JSON nested too deeply".into());
    }
    skip_ws(b, pos);
    match b.get(*pos) {
        Some(b'{') => {
            *pos += 1;
            let mut pairs = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Obj(pairs));
            }
            loop {
                skip_ws(b, pos);
                let key = parse_string(b, pos)?;
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err("expected ':' in Graph JSON object".into());
                }
                *pos += 1;
                let value = parse_value(b, pos, depth + 1)?;
                pairs.push((key, value));
                if pairs.len() > 10_000 {
                    return Err("Graph JSON object too large".into());
                }
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Obj(pairs));
                    }
                    _ => return Err("expected ',' or '}' in Graph JSON object".into()),
                }
            }
        }
        Some(b'[') => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            loop {
                items.push(parse_value(b, pos, depth + 1)?);
                if items.len() > 10_000 {
                    return Err("Graph JSON array too large".into());
                }
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err("expected ',' or ']' in Graph JSON array".into()),
                }
            }
        }
        Some(b'"') => Ok(Json::Str(parse_string(b, pos)?)),
        Some(_) if b[*pos..].starts_with(b"true") => {
            *pos += 4;
            Ok(Json::Bool(true))
        }
        Some(_) if b[*pos..].starts_with(b"false") => {
            *pos += 5;
            Ok(Json::Bool(false))
        }
        Some(_) if b[*pos..].starts_with(b"null") => {
            *pos += 4;
            Ok(Json::Null)
        }
        Some(_) => {
            let start = *pos;
            while *pos < b.len()
                && matches!(b[*pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
            {
                *pos += 1;
            }
            let text = std::str::from_utf8(&b[start..*pos]).unwrap_or("");
            text.parse::<f64>()
                .map(Json::Num)
                .map_err(|_| "bad number in Graph JSON".to_string())
        }
        None => Err("unexpected end of Graph JSON".into()),
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, String> {
    if b.get(*pos) != Some(&b'"') {
        return Err("expected string in Graph JSON".into());
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        let Some(&c) = b.get(*pos) else {
            return Err("unterminated string in Graph JSON".into());
        };
        *pos += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                let Some(&e) = b.get(*pos) else {
                    return Err("unterminated escape in Graph JSON".into());
                };
                *pos += 1;
                match e {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'u' => {
                        let hex = |b: &[u8], pos: &mut usize| -> Result<u32, String> {
                            if *pos + 4 > b.len() {
                                return Err("bad \\u escape in Graph JSON".into());
                            }
                            let s = std::str::from_utf8(&b[*pos..*pos + 4]).unwrap_or("");
                            *pos += 4;
                            u32::from_str_radix(s, 16)
                                .map_err(|_| "bad \\u escape in Graph JSON".to_string())
                        };
                        let mut code = hex(b, pos)?;
                        // Surrogate pair.
                        if (0xD800..0xDC00).contains(&code) && b[*pos..].starts_with(b"\\u") {
                            *pos += 2;
                            let low = hex(b, pos)?;
                            if (0xDC00..0xE000).contains(&low) {
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            }
                        }
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                    }
                    other => out.push(other as char),
                }
            }
            _ => {
                // Copy the full UTF-8 sequence.
                let start = *pos - 1;
                let mut end = *pos;
                while end < b.len() && (b[end] & 0xC0) == 0x80 {
                    end += 1;
                }
                out.push_str(&String::from_utf8_lossy(&b[start..end]));
                *pos = end;
            }
        }
        if out.len() > 1024 * 1024 {
            return Err("Graph JSON string too large".into());
        }
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------- transport

#[derive(Clone, Debug)]
pub struct GraphResponse {
    pub status: u16,
    pub body: String,
    pub retry_after_secs: Option<i64>,
}

pub trait GraphTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
        json_body: Option<&str>,
    ) -> Result<GraphResponse, String>;
}

/// Production transport: HTTPS only, foundation TLS, capped.
pub struct HttpsGraphTransport;

impl GraphTransport for HttpsGraphTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
        json_body: Option<&str>,
    ) -> Result<GraphResponse, String> {
        use std::io::{Read, Write};
        let (host, port, path) = crate::oauth_vault::parse_https_url(url)?;
        if host != "graph.microsoft.com" {
            return Err(format!(
                "refusing to send a Graph token to non-Graph host {host}"
            ));
        }
        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(std::time::Duration::from_secs(30));
        let mut stream = foundation::tls_client::TlsStream::connect(&host, port, &cfg)
            .map_err(|e| format!("connecting to Microsoft Graph: {e}"))?;
        let body = json_body.unwrap_or("");
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n\
             Authorization: Bearer {access_token}\r\n\
             Accept: application/json\r\n\
             Prefer: outlook.timezone=\"UTC\"\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("sending the Graph request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("sending the Graph request: {e}"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > MAX_GRAPH_RESPONSE_BYTES {
                        return Err("Graph response exceeds the size cap".into());
                    }
                }
                Err(e) => return Err(format!("reading the Graph response: {e}")),
            }
        }
        parse_graph_http_response(&raw)
    }
}

pub fn parse_graph_http_response(raw: &[u8]) -> Result<GraphResponse, String> {
    let text = String::from_utf8_lossy(raw);
    let Some(split) = text.find("\r\n\r\n") else {
        return Err("Graph returned a malformed HTTP response".into());
    };
    let (head, _) = text.split_at(split);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "Graph returned a malformed status line".to_string())?;
    let retry_after_secs = head.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        lower
            .strip_prefix("retry-after:")
            .and_then(|v| v.trim().parse::<i64>().ok())
    });
    let body = crate::oauth_vault::parse_http_response(raw)?;
    Ok(GraphResponse {
        status,
        body,
        retry_after_secs,
    })
}

/// Turn a non-2xx Graph response into an honest, token-free
/// error. 401 = sign in again, 403 = scope/consent, 429 =
/// throttled with the server's retry delay.
pub fn graph_error(response: &GraphResponse) -> String {
    let parsed = parse_json(&response.body).ok();
    let (code, message) = parsed
        .as_ref()
        .and_then(|j| j.get("error"))
        .map(|e| {
            (
                e.get("code")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                e.get("message")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .unwrap_or_default();
    let detail = if code.is_empty() && message.is_empty() {
        String::new()
    } else {
        format!(" ({code}: {message})")
    };
    match response.status {
        401 => format!(
            "Microsoft Graph rejected the sign-in token; sign in again in Crabby Mail \
             granting mail + calendar access{detail}"
        ),
        403 => format!(
            "Microsoft Graph refused calendar access; the grant may lack \
             Calendars.ReadWrite consent{detail}"
        ),
        429 => format!(
            "Microsoft Graph is throttling requests; retry after {}s{detail}",
            response.retry_after_secs.unwrap_or(60)
        ),
        404 => format!("Microsoft Graph resource not found{detail}"),
        status => format!("Microsoft Graph request failed with HTTP {status}{detail}"),
    }
}

fn expect_ok(response: GraphResponse) -> Result<Json, String> {
    if (200..300).contains(&response.status) {
        if response.body.trim().is_empty() {
            return Ok(Json::Null);
        }
        parse_json(&response.body)
    } else {
        Err(graph_error(&response))
    }
}

// ---------------------------------------------------------------- model mapping

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphCalendar {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub can_edit: bool,
}

pub fn parse_calendars(json: &Json) -> Vec<GraphCalendar> {
    json.get("value")
        .and_then(Json::as_arr)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(GraphCalendar {
                        id: item.get("id")?.as_str()?.to_string(),
                        name: item
                            .get("name")
                            .and_then(Json::as_str)
                            .unwrap_or("Calendar")
                            .to_string(),
                        is_default: item
                            .get("isDefaultCalendar")
                            .and_then(Json::as_bool)
                            .unwrap_or(false),
                        can_edit: item.get("canEdit").and_then(Json::as_bool).unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Parse a Graph `dateTimeTimeZone` ({dateTime, timeZone}).
/// With `Prefer: outlook.timezone="UTC"` Graph answers in
/// UTC; a non-UTC zone name is kept as the event timezone
/// label when it looks like an IANA name, otherwise the wall
/// time is taken as written (never silently shifted).
fn parse_graph_datetime(value: Option<&Json>) -> Option<(DateTime, TimeZone)> {
    let value = value?;
    let text = value.get("dateTime")?.as_str()?;
    let zone_name = value
        .get("timeZone")
        .and_then(Json::as_str)
        .unwrap_or("UTC");
    // 2026-12-18T15:00:00.0000000
    let (date_part, time_part) = text.split_once('T')?;
    let mut d = date_part.split('-');
    let date = Date::new(
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    )?;
    let time_clean = time_part.trim_end_matches('Z');
    let mut t = time_clean.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let minute: u32 = t.next()?.parse().ok()?;
    let second: u32 = t
        .next()
        .map(|s| s.split('.').next().unwrap_or("0").parse().unwrap_or(0))
        .unwrap_or(0);
    let dt = DateTime::new(
        date,
        TimeOfDay {
            hour,
            minute,
            second,
        },
    );
    let zone = if zone_name.eq_ignore_ascii_case("UTC") {
        TimeZone::utc()
    } else {
        // IANA names and Windows zone names ("Eastern Standard
        // Time", which is what Graph usually sends) both
        // resolve through the embedded table; a name with no
        // known rules keeps wall time, labelled floating
        // rather than pretending a conversion happened.
        let named = TimeZone::named(zone_name);
        if named.offset_is_known() {
            named
        } else {
            TimeZone::floating()
        }
    };
    Some((dt, zone))
}

fn format_graph_datetime(dt: DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

/// Map one Graph event JSON object to a local `Event` in
/// `local_calendar_id`. Returns `None` for `@removed`
/// tombstones (handled by the caller) and unparseable items.
pub fn graph_event_to_local(
    item: &Json,
    local_calendar_id: &str,
    warnings: &mut Vec<String>,
) -> Option<Event> {
    if item.get("@removed").is_some() {
        return None;
    }
    let graph_id = item.get("id")?.as_str()?;
    let (start, zone) = parse_graph_datetime(item.get("start"))?;
    let (end, _) = parse_graph_datetime(item.get("end")).unwrap_or((start, zone.clone()));
    let all_day = item
        .get("isAllDay")
        .and_then(Json::as_bool)
        .unwrap_or(false);
    let mut event = Event::new(
        format!("graph:{graph_id}"),
        local_calendar_id,
        item.get("subject")
            .and_then(Json::as_str)
            .unwrap_or("(no subject)"),
        start,
        end,
    );
    event.uid = item
        .get("iCalUId")
        .and_then(Json::as_str)
        .unwrap_or(graph_id)
        .to_string();
    event.all_day = all_day;
    event.timezone = zone;
    event.description = item
        .get("bodyPreview")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    event.location = item
        .get("location")
        .and_then(|l| l.get("displayName"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    event.busy = item.get("showAs").and_then(Json::as_str) != Some("free");
    event.status = if item
        .get("isCancelled")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        EventStatus::Cancelled
    } else {
        EventStatus::Confirmed
    };
    if let Some(attendees) = item.get("attendees").and_then(Json::as_arr) {
        for attendee in attendees {
            if let Some(address) = attendee
                .get("emailAddress")
                .and_then(|e| e.get("address"))
                .and_then(Json::as_str)
            {
                event.attendees.push(address.to_string());
                let partstat = match attendee
                    .get("status")
                    .and_then(|s| s.get("response"))
                    .and_then(Json::as_str)
                {
                    Some("accepted") => "ACCEPTED",
                    Some("declined") => "DECLINED",
                    Some("tentativelyAccepted") => "TENTATIVE",
                    _ => "NEEDS-ACTION",
                };
                event
                    .attendee_partstats
                    .push((address.to_string(), partstat.to_string()));
            }
        }
    }
    if let Some(organizer) = item
        .get("organizer")
        .and_then(|o| o.get("emailAddress"))
        .and_then(|e| e.get("address"))
        .and_then(Json::as_str)
    {
        event.organizer = organizer.to_string();
    }
    if let Some(categories) = item.get("categories").and_then(Json::as_arr) {
        event.categories = categories
            .iter()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
    }
    if item
        .get("isReminderOn")
        .and_then(Json::as_bool)
        .unwrap_or(false)
    {
        if let Some(minutes) = item
            .get("reminderMinutesBeforeStart")
            .and_then(Json::as_i64)
        {
            event.reminders.push(Reminder::display(minutes));
        }
    }
    if let Some(recurrence) = item.get("recurrence") {
        match map_recurrence(recurrence) {
            Some(rule) => event.recurrence = Some(rule),
            None => warnings.push(format!(
                "Graph event '{}' has a recurrence pattern Crabby does not map yet; \
                 imported as a single occurrence",
                event.title
            )),
        }
    }
    Some(event)
}

fn map_recurrence(recurrence: &Json) -> Option<RecurrenceRule> {
    let pattern = recurrence.get("pattern")?;
    let interval = pattern
        .get("interval")
        .and_then(Json::as_i64)
        .unwrap_or(1)
        .clamp(1, 999) as u32;
    let frequency = match pattern.get("type").and_then(Json::as_str)? {
        "daily" => Frequency::Daily,
        "weekly" => Frequency::Weekly,
        "absoluteMonthly" | "relativeMonthly" => Frequency::Monthly,
        "absoluteYearly" | "relativeYearly" => Frequency::Yearly,
        _ => return None,
    };
    let mut rule = RecurrenceRule::every(frequency, interval);
    if let Some(range) = recurrence.get("range") {
        match range.get("type").and_then(Json::as_str) {
            Some("numbered") => {
                rule.count = range
                    .get("numberOfOccurrences")
                    .and_then(Json::as_i64)
                    .map(|n| n.clamp(1, 10_000) as u32);
            }
            Some("endDate") => {
                if let Some(end) = range.get("endDate").and_then(Json::as_str) {
                    let mut d = end.split('-');
                    if let (Some(y), Some(m), Some(day)) = (
                        d.next().and_then(|v| v.parse().ok()),
                        d.next().and_then(|v| v.parse().ok()),
                        d.next().and_then(|v| v.parse().ok()),
                    ) {
                        if let Some(date) = Date::new(y, m, day) {
                            rule.until = Some(DateTime::midnight(date));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(rule)
}

/// Serialize a local event as a Graph event JSON body
/// (create/update). Recurrence is written only for the
/// mapped shapes; the caller surfaces that limit.
pub fn local_event_to_graph_json(event: &Event) -> String {
    let zone = if event.timezone.id.contains('/') {
        event.timezone.id.clone()
    } else {
        "UTC".to_string()
    };
    let attendees: Vec<String> = event
        .attendees
        .iter()
        .map(|address| {
            format!(
                "{{\"emailAddress\":{{\"address\":\"{}\"}},\"type\":\"required\"}}",
                json_escape(address)
            )
        })
        .collect();
    let categories: Vec<String> = event
        .categories
        .iter()
        .map(|c| format!("\"{}\"", json_escape(c)))
        .collect();
    format!(
        "{{\"subject\":\"{}\",\"body\":{{\"contentType\":\"text\",\"content\":\"{}\"}},\
         \"start\":{{\"dateTime\":\"{}\",\"timeZone\":\"{}\"}},\
         \"end\":{{\"dateTime\":\"{}\",\"timeZone\":\"{}\"}},\
         \"isAllDay\":{},\"location\":{{\"displayName\":\"{}\"}},\
         \"attendees\":[{}],\"categories\":[{}],\"showAs\":\"{}\"}}",
        json_escape(&event.title),
        json_escape(&event.description),
        format_graph_datetime(event.start),
        json_escape(&zone),
        format_graph_datetime(event.end),
        json_escape(&zone),
        event.all_day,
        json_escape(&event.location),
        attendees.join(","),
        categories.join(","),
        if event.busy { "busy" } else { "free" },
    )
}

// ---------------------------------------------------------------- client

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphFetch {
    pub events: Vec<Event>,
    pub removed_graph_ids: Vec<String>,
    pub warnings: Vec<String>,
    pub pages: usize,
    /// `@odata.deltaLink` from the final delta page, when
    /// the endpoint supplied one (host-pinned before use).
    pub delta_link: Option<String>,
}

pub fn list_calendars(
    transport: &dyn GraphTransport,
    access_token: &str,
) -> Result<Vec<GraphCalendar>, String> {
    let url = format!("{GRAPH_BASE}/me/calendars?$select=id,name,isDefaultCalendar,canEdit");
    let json = expect_ok(transport.request("GET", &url, access_token, None)?)?;
    Ok(parse_calendars(&json))
}

/// Internal page-loop failure: an expired delta token is
/// recoverable by full resync, everything else is not.
enum GraphPageError {
    DeltaExpired(String),
    Other(String),
}

impl GraphPageError {
    fn message(self) -> String {
        match self {
            GraphPageError::DeltaExpired(m) | GraphPageError::Other(m) => m,
        }
    }
}

/// True when Graph says the delta token is dead: HTTP 410
/// Gone, or the `syncStateNotFound` / resync error codes.
/// The token itself is never echoed.
pub fn is_delta_expired_response(response: &GraphResponse) -> bool {
    if response.status == 410 {
        return true;
    }
    let lower = response.body.to_ascii_lowercase();
    lower.contains("syncstatenotfound")
        || lower.contains("sync state not found")
        || lower.contains("resyncrequired")
        || lower.contains("delta token") && (lower.contains("expired") || lower.contains("invalid"))
}

fn graph_link_host_pinned(link: &str) -> bool {
    link.starts_with("https://graph.microsoft.com/")
}

/// Follow `@odata.nextLink` pages from `first_url`,
/// collecting events, `@removed` tombstones and the final
/// `@odata.deltaLink`. Every link Graph hands back is
/// host-pinned before the token is sent to it.
fn fetch_graph_pages(
    transport: &dyn GraphTransport,
    access_token: &str,
    first_url: String,
    local_calendar_id: &str,
) -> Result<GraphFetch, GraphPageError> {
    let mut url = first_url;
    let mut fetch = GraphFetch::default();
    loop {
        if fetch.pages >= MAX_GRAPH_PAGES {
            fetch
                .warnings
                .push("Graph paging stopped at the page cap; window may be partial".into());
            break;
        }
        let response = transport
            .request("GET", &url, access_token, None)
            .map_err(GraphPageError::Other)?;
        if is_delta_expired_response(&response) && !(200..300).contains(&response.status) {
            return Err(GraphPageError::DeltaExpired(graph_error(&response)));
        }
        let json = expect_ok(response).map_err(GraphPageError::Other)?;
        fetch.pages += 1;
        if let Some(items) = json.get("value").and_then(Json::as_arr) {
            for item in items {
                if item.get("@removed").is_some() {
                    if let Some(id) = item.get("id").and_then(Json::as_str) {
                        fetch.removed_graph_ids.push(id.to_string());
                    }
                    continue;
                }
                if let Some(event) =
                    graph_event_to_local(item, local_calendar_id, &mut fetch.warnings)
                {
                    fetch.events.push(event);
                }
                if fetch.events.len() >= MAX_GRAPH_EVENTS {
                    fetch
                        .warnings
                        .push("Graph event cap reached; window import is partial".into());
                    return Ok(fetch);
                }
            }
        }
        if let Some(delta) = json.get("@odata.deltaLink").and_then(Json::as_str) {
            if graph_link_host_pinned(delta) {
                fetch.delta_link = Some(delta.to_string());
            } else {
                fetch
                    .warnings
                    .push("Graph delta link pointed off graph.microsoft.com; not stored".into());
            }
        }
        match json.get("@odata.nextLink").and_then(Json::as_str) {
            Some(next) => {
                if !graph_link_host_pinned(next) {
                    return Err(GraphPageError::Other(
                        "Graph paging link pointed off graph.microsoft.com; refusing \
                         to send the token there"
                            .into(),
                    ));
                }
                url = next.to_string();
            }
            None => break,
        }
    }
    Ok(fetch)
}

/// Read one calendar's events in `[start, end)` via
/// `calendarView`, following `@odata.nextLink` (Graph-host
/// only) up to the page/event caps.
pub fn fetch_calendar_view(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_calendar_id: &str,
    local_calendar_id: &str,
    start: DateTime,
    end: DateTime,
) -> Result<GraphFetch, String> {
    let url = format!(
        "{GRAPH_BASE}/me/calendars/{}/calendarView?startDateTime={}&endDateTime={}&$top=250",
        url_encode(graph_calendar_id),
        url_encode(&format!("{}Z", format_graph_datetime(start))),
        url_encode(&format!("{}Z", format_graph_datetime(end))),
    );
    fetch_graph_pages(transport, access_token, url, local_calendar_id)
        .map_err(GraphPageError::message)
}

/// Persisted delta-sync binding. The link is only reusable
/// for the exact account, Graph calendar and local calendar
/// it was minted for, while its window still covers the
/// near past and future; anything else is a full resync.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphDeltaState {
    pub account: String,
    pub graph_calendar_id: String,
    pub local_calendar_id: String,
    pub delta_link: String,
    pub window_start_unix: i64,
    pub window_end_unix: i64,
}

impl GraphDeltaState {
    pub fn is_empty(&self) -> bool {
        self.delta_link.is_empty()
    }

    /// `Ok(())` when the stored link may be spent for this
    /// account/calendar at `now_unix`; otherwise the honest
    /// reason a full resync is required.
    pub fn reusable_for(
        &self,
        account: &str,
        graph_calendar_id: &str,
        local_calendar_id: &str,
        now_unix: i64,
    ) -> Result<(), &'static str> {
        if self.delta_link.is_empty() {
            return Err("no stored delta token");
        }
        if !graph_link_host_pinned(&self.delta_link) {
            return Err("stored delta link is not on graph.microsoft.com");
        }
        if !self.account.is_empty() && self.account != account {
            return Err("delta token belongs to a different account");
        }
        if self.graph_calendar_id != graph_calendar_id {
            return Err("delta token belongs to a different Microsoft calendar");
        }
        if self.local_calendar_id != local_calendar_id {
            return Err("delta token was bound to a different local calendar");
        }
        // The delta window is fixed at mint time. Reuse it
        // while it still reaches at least 14 days back and
        // 45 days ahead; past that the window has rolled and
        // a fresh initial query re-anchors it.
        if self.window_start_unix > now_unix - 14 * 86_400
            || self.window_end_unix < now_unix + 45 * 86_400
        {
            return Err("delta window has rolled");
        }
        Ok(())
    }
}

/// Outcome of one delta-aware sync read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphDeltaFetch {
    pub fetch: GraphFetch,
    /// True when a stored delta link was spent (only
    /// changes/tombstones came back).
    pub used_delta: bool,
    /// True when this round was a full window read (first
    /// sync, expired token, rolled window, or mismatch);
    /// the caller merges with pruning.
    pub full_resync: bool,
    /// Why a full resync happened, when it was not simply
    /// the first sync.
    pub resync_reason: Option<String>,
}

fn initial_delta_url(graph_calendar_id: &str, start: DateTime, end: DateTime) -> String {
    format!(
        "{GRAPH_BASE}/me/calendars/{}/calendarView/delta?startDateTime={}&endDateTime={}&$top=250",
        url_encode(graph_calendar_id),
        url_encode(&format!("{}Z", format_graph_datetime(start))),
        url_encode(&format!("{}Z", format_graph_datetime(end))),
    )
}

/// Delta-aware calendar read: spend the stored delta link
/// when it is still bound and fresh, otherwise (or when
/// Graph reports it expired) run the initial
/// `calendarView/delta` query for `[start, end)`. Other
/// errors (401/403/429/transport) propagate untouched so
/// the caller keeps the stored token and the local store.
pub fn fetch_calendar_delta(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_calendar_id: &str,
    local_calendar_id: &str,
    start: DateTime,
    end: DateTime,
    saved: Option<&GraphDeltaState>,
    account: &str,
    now_unix: i64,
) -> Result<GraphDeltaFetch, String> {
    let mut resync_reason: Option<String> = None;
    if let Some(state) = saved.filter(|s| !s.is_empty()) {
        match state.reusable_for(account, graph_calendar_id, local_calendar_id, now_unix) {
            Ok(()) => {
                match fetch_graph_pages(
                    transport,
                    access_token,
                    state.delta_link.clone(),
                    local_calendar_id,
                ) {
                    Ok(fetch) => {
                        return Ok(GraphDeltaFetch {
                            fetch,
                            used_delta: true,
                            full_resync: false,
                            resync_reason: None,
                        });
                    }
                    Err(GraphPageError::DeltaExpired(_)) => {
                        resync_reason = Some("Microsoft delta token expired; full resync".into());
                    }
                    Err(GraphPageError::Other(e)) => return Err(e),
                }
            }
            Err(reason) => {
                resync_reason = Some(format!("{reason}; full resync"));
            }
        }
    }
    let fetch = fetch_graph_pages(
        transport,
        access_token,
        initial_delta_url(graph_calendar_id, start, end),
        local_calendar_id,
    )
    .map_err(GraphPageError::message)?;
    Ok(GraphDeltaFetch {
        fetch,
        used_delta: false,
        full_resync: true,
        resync_reason,
    })
}

/// A failed Graph write, classified for queue replay:
/// retryable failures keep the pending write, permanent
/// ones are surfaced and dropped only when Graph says the
/// event is already gone (404).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphWriteError {
    pub message: String,
    pub status: Option<u16>,
    pub retryable: bool,
}

impl GraphWriteError {
    fn from_response(response: &GraphResponse) -> Self {
        GraphWriteError {
            message: graph_error(response),
            status: Some(response.status),
            retryable: response.status == 429 || response.status >= 500,
        }
    }
    fn transport(message: String) -> Self {
        GraphWriteError {
            message,
            status: None,
            retryable: true,
        }
    }
    pub fn already_gone(&self) -> bool {
        self.status == Some(404)
    }
}

fn expect_write_ok(response: GraphResponse) -> Result<Json, GraphWriteError> {
    if (200..300).contains(&response.status) {
        if response.body.trim().is_empty() {
            return Ok(Json::Null);
        }
        parse_json(&response.body).map_err(GraphWriteError::transport)
    } else {
        Err(GraphWriteError::from_response(&response))
    }
}

pub fn create_event_body(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_calendar_id: &str,
    body_json: &str,
) -> Result<String, GraphWriteError> {
    let url = format!(
        "{GRAPH_BASE}/me/calendars/{}/events",
        url_encode(graph_calendar_id)
    );
    let response = transport
        .request("POST", &url, access_token, Some(body_json))
        .map_err(GraphWriteError::transport)?;
    let json = expect_write_ok(response)?;
    json.get("id")
        .and_then(Json::as_str)
        .map(str::to_string)
        .ok_or_else(|| GraphWriteError::transport("Graph create returned no event id".into()))
}

pub fn update_event_body(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_event_id: &str,
    body_json: &str,
) -> Result<(), GraphWriteError> {
    let url = format!("{GRAPH_BASE}/me/events/{}", url_encode(graph_event_id));
    let response = transport
        .request("PATCH", &url, access_token, Some(body_json))
        .map_err(GraphWriteError::transport)?;
    expect_write_ok(response)?;
    Ok(())
}

pub fn delete_event_checked(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_event_id: &str,
) -> Result<(), GraphWriteError> {
    let url = format!("{GRAPH_BASE}/me/events/{}", url_encode(graph_event_id));
    let response = transport
        .request("DELETE", &url, access_token, None)
        .map_err(GraphWriteError::transport)?;
    expect_write_ok(response)?;
    Ok(())
}

pub fn create_event(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_calendar_id: &str,
    event: &Event,
) -> Result<String, String> {
    create_event_body(
        transport,
        access_token,
        graph_calendar_id,
        &local_event_to_graph_json(event),
    )
    .map_err(|e| e.message)
}

pub fn update_event(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_event_id: &str,
    event: &Event,
) -> Result<(), String> {
    update_event_body(
        transport,
        access_token,
        graph_event_id,
        &local_event_to_graph_json(event),
    )
    .map_err(|e| e.message)
}

pub fn delete_event(
    transport: &dyn GraphTransport,
    access_token: &str,
    graph_event_id: &str,
) -> Result<(), String> {
    delete_event_checked(transport, access_token, graph_event_id).map_err(|e| e.message)
}

// ------------------------------------------------- pending-write queue

pub const MAX_GRAPH_PENDING_WRITES: usize = 500;

/// One local edit waiting to reach Microsoft. The Graph
/// JSON body is snapshotted at edit time so replay sends
/// exactly what the user saved, even across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphPendingWrite {
    Create {
        local_event_id: String,
        graph_calendar_id: String,
        title: String,
        body_json: String,
    },
    Update {
        local_event_id: String,
        graph_event_id: String,
        title: String,
        body_json: String,
    },
    Delete {
        local_event_id: String,
        graph_event_id: String,
        title: String,
    },
}

impl GraphPendingWrite {
    pub fn title(&self) -> &str {
        match self {
            GraphPendingWrite::Create { title, .. }
            | GraphPendingWrite::Update { title, .. }
            | GraphPendingWrite::Delete { title, .. } => title,
        }
    }
    pub fn local_event_id(&self) -> &str {
        match self {
            GraphPendingWrite::Create { local_event_id, .. }
            | GraphPendingWrite::Update { local_event_id, .. }
            | GraphPendingWrite::Delete { local_event_id, .. } => local_event_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphEnqueueOutcome {
    Queued,
    /// Folded into an earlier pending write for the event.
    Coalesced,
    /// Deleting a not-yet-created event cancelled its
    /// pending create; nothing needs to reach Microsoft.
    CancelledCreate,
    /// The event already has a pending delete.
    IgnoredDeleted,
    /// Queue is at its cap; the edit stays local-only and
    /// the caller must say so.
    QueueFull,
}

/// Ordered, coalescing, persistable queue of GUI writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphWriteQueue {
    pub writes: Vec<GraphPendingWrite>,
}

impl GraphWriteQueue {
    pub fn len(&self) -> usize {
        self.writes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }

    pub fn enqueue(&mut self, write: GraphPendingWrite) -> GraphEnqueueOutcome {
        match &write {
            GraphPendingWrite::Create { local_event_id, .. } => {
                if let Some(existing) = self.writes.iter_mut().find(|w| {
                    matches!(w, GraphPendingWrite::Create { local_event_id: id, .. } if id == local_event_id)
                }) {
                    *existing = write;
                    return GraphEnqueueOutcome::Coalesced;
                }
            }
            GraphPendingWrite::Update {
                local_event_id,
                graph_event_id,
                title,
                body_json,
            } => {
                if self.writes.iter().any(|w| {
                    matches!(w, GraphPendingWrite::Delete { graph_event_id: id, .. } if id == graph_event_id)
                }) {
                    return GraphEnqueueOutcome::IgnoredDeleted;
                }
                // Editing a not-yet-created event just updates
                // the pending create body.
                for existing in &mut self.writes {
                    if let GraphPendingWrite::Create {
                        local_event_id: id,
                        title: t,
                        body_json: b,
                        ..
                    } = existing
                    {
                        if id == local_event_id {
                            *t = title.clone();
                            *b = body_json.clone();
                            return GraphEnqueueOutcome::Coalesced;
                        }
                    }
                }
                if let Some(existing) = self.writes.iter_mut().find(|w| {
                    matches!(w, GraphPendingWrite::Update { graph_event_id: id, .. } if id == graph_event_id)
                }) {
                    *existing = write;
                    return GraphEnqueueOutcome::Coalesced;
                }
            }
            GraphPendingWrite::Delete {
                local_event_id,
                graph_event_id,
                ..
            } => {
                let had_create = self.writes.iter().any(|w| {
                    matches!(w, GraphPendingWrite::Create { local_event_id: id, .. } if id == local_event_id)
                });
                self.writes.retain(|w| {
                    !matches!(w, GraphPendingWrite::Create { local_event_id: id, .. } if id == local_event_id)
                        && !matches!(w, GraphPendingWrite::Update { graph_event_id: id, .. } if id == graph_event_id)
                });
                if had_create {
                    return GraphEnqueueOutcome::CancelledCreate;
                }
                if self.writes.iter().any(|w| {
                    matches!(w, GraphPendingWrite::Delete { graph_event_id: id, .. } if id == graph_event_id)
                }) {
                    return GraphEnqueueOutcome::Coalesced;
                }
            }
        }
        if self.writes.len() >= MAX_GRAPH_PENDING_WRITES {
            return GraphEnqueueOutcome::QueueFull;
        }
        self.writes.push(write);
        GraphEnqueueOutcome::Queued
    }

    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    }

    fn unesc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some(other) => out.push(other),
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Tab-separated lines, escaped; no token ever stored.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for write in &self.writes {
            match write {
                GraphPendingWrite::Create {
                    local_event_id,
                    graph_calendar_id,
                    title,
                    body_json,
                } => out.push_str(&format!(
                    "create\t{}\t{}\t{}\t{}\n",
                    Self::esc(local_event_id),
                    Self::esc(graph_calendar_id),
                    Self::esc(title),
                    Self::esc(body_json)
                )),
                GraphPendingWrite::Update {
                    local_event_id,
                    graph_event_id,
                    title,
                    body_json,
                } => out.push_str(&format!(
                    "update\t{}\t{}\t{}\t{}\n",
                    Self::esc(local_event_id),
                    Self::esc(graph_event_id),
                    Self::esc(title),
                    Self::esc(body_json)
                )),
                GraphPendingWrite::Delete {
                    local_event_id,
                    graph_event_id,
                    title,
                } => out.push_str(&format!(
                    "delete\t{}\t{}\t{}\n",
                    Self::esc(local_event_id),
                    Self::esc(graph_event_id),
                    Self::esc(title)
                )),
            }
        }
        out
    }

    /// Parse a serialized queue. Malformed lines are
    /// skipped with a count, never a panic and never a
    /// silently invented write.
    pub fn deserialize(text: &str) -> (GraphWriteQueue, usize) {
        let mut queue = GraphWriteQueue::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let fields: Vec<String> = line.split('\t').map(Self::unesc).collect();
            let write = match fields.first().map(String::as_str) {
                Some("create") if fields.len() == 5 => Some(GraphPendingWrite::Create {
                    local_event_id: fields[1].clone(),
                    graph_calendar_id: fields[2].clone(),
                    title: fields[3].clone(),
                    body_json: fields[4].clone(),
                }),
                Some("update") if fields.len() == 5 => Some(GraphPendingWrite::Update {
                    local_event_id: fields[1].clone(),
                    graph_event_id: fields[2].clone(),
                    title: fields[3].clone(),
                    body_json: fields[4].clone(),
                }),
                Some("delete") if fields.len() == 4 => Some(GraphPendingWrite::Delete {
                    local_event_id: fields[1].clone(),
                    graph_event_id: fields[2].clone(),
                    title: fields[3].clone(),
                }),
                _ => None,
            };
            match write {
                Some(w) if queue.writes.len() < MAX_GRAPH_PENDING_WRITES => queue.writes.push(w),
                _ => skipped += 1,
            }
        }
        (queue, skipped)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphReplayReport {
    pub sent: usize,
    /// Writes Graph said were already gone (404), dropped
    /// with a warning instead of retried forever.
    pub already_gone: usize,
    /// Writes still queued after this round.
    pub remaining: usize,
    pub warnings: Vec<String>,
    /// First failure that stopped replay, when any. The
    /// failing write and everything after it stay queued
    /// (order preserved) unless it was already-gone.
    pub error: Option<String>,
}

impl GraphReplayReport {
    pub fn summary(&self) -> String {
        let mut out = format!("{} Microsoft change(s) sent", self.sent);
        if self.already_gone > 0 {
            out.push_str(&format!(
                ", {} already gone on Microsoft",
                self.already_gone
            ));
        }
        if self.remaining > 0 {
            out.push_str(&format!(", {} still queued", self.remaining));
        }
        out
    }
}

/// Replay queued writes in order against Graph,
/// reconciling the local store with server answers: a
/// created event is re-keyed to `graph:<id>`, updates and
/// deletes drop from the queue only after Graph accepts
/// (or reports already-gone). Stops at the first retryable
/// or auth failure with the rest of the queue intact.
pub fn replay_graph_writes(
    transport: &dyn GraphTransport,
    access_token: &str,
    store: &mut CalendarStore,
    queue: &mut GraphWriteQueue,
) -> GraphReplayReport {
    let mut report = GraphReplayReport::default();
    while let Some(write) = queue.writes.first().cloned() {
        let result: Result<(), GraphWriteError> = match &write {
            GraphPendingWrite::Create {
                local_event_id,
                graph_calendar_id,
                title,
                body_json,
            } => {
                if store.event(local_event_id).is_none() {
                    report.warnings.push(format!(
                        "queued Microsoft create for '{title}' cancelled: event no longer exists locally"
                    ));
                    queue.writes.remove(0);
                    continue;
                }
                match create_event_body(transport, access_token, graph_calendar_id, body_json) {
                    Ok(graph_id) => {
                        let new_id = format!("graph:{graph_id}");
                        if let Some(event) =
                            store.events.iter_mut().find(|e| e.id == *local_event_id)
                        {
                            event.id = new_id.clone();
                        }
                        // Later queued writes for the same
                        // local event follow the re-key.
                        for later in &mut queue.writes[1..] {
                            match later {
                                GraphPendingWrite::Update {
                                    local_event_id: id,
                                    graph_event_id,
                                    ..
                                } if id == local_event_id => {
                                    *id = new_id.clone();
                                    *graph_event_id = graph_id.clone();
                                }
                                GraphPendingWrite::Delete {
                                    local_event_id: id,
                                    graph_event_id,
                                    ..
                                } if id == local_event_id => {
                                    *id = new_id.clone();
                                    *graph_event_id = graph_id.clone();
                                }
                                _ => {}
                            }
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            GraphPendingWrite::Update {
                graph_event_id,
                body_json,
                ..
            } => update_event_body(transport, access_token, graph_event_id, body_json),
            GraphPendingWrite::Delete { graph_event_id, .. } => {
                delete_event_checked(transport, access_token, graph_event_id)
            }
        };
        match result {
            Ok(()) => {
                queue.writes.remove(0);
                report.sent += 1;
            }
            Err(e) if e.already_gone() => {
                report.warnings.push(format!(
                    "Microsoft change for '{}' was already gone on the server; dropped from the queue",
                    write.title()
                ));
                queue.writes.remove(0);
                report.already_gone += 1;
            }
            Err(e) => {
                report.error = Some(e.message);
                break;
            }
        }
    }
    report.remaining = queue.writes.len();
    report
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphMergeReport {
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub removed: usize,
    pub warnings: Vec<String>,
}

impl GraphMergeReport {
    pub fn summary(&self) -> String {
        format!(
            "Microsoft Graph sync: {} added, {} updated, {} unchanged, {} removed",
            self.added, self.updated, self.unchanged, self.removed
        )
    }
}

/// Merge a Graph fetch into the local store. Graph events
/// are keyed `graph:<id>`; local-only events are never
/// touched, and only explicit `@removed` tombstones delete.
pub fn merge_graph_fetch(store: &mut CalendarStore, fetch: GraphFetch) -> GraphMergeReport {
    let mut report = GraphMergeReport {
        warnings: fetch.warnings,
        ..Default::default()
    };
    for event in fetch.events {
        match store.events.iter_mut().find(|e| e.id == event.id) {
            Some(existing) => {
                if *existing == event {
                    report.unchanged += 1;
                } else {
                    *existing = event;
                    report.updated += 1;
                }
            }
            None => {
                store.add_event(event);
                report.added += 1;
            }
        }
    }
    for graph_id in &fetch.removed_graph_ids {
        let local_id = format!("graph:{graph_id}");
        let before = store.events.len();
        store.events.retain(|e| e.id != local_id);
        if store.events.len() < before {
            report.removed += 1;
        }
    }
    report
}

/// Merge a full-resync fetch: like [`merge_graph_fetch`],
/// plus pruning Graph-keyed events in `local_calendar_id`
/// whose start lies in `[start, end)` but which the full
/// window read no longer returns (deleted on Microsoft
/// while the delta token was dead). Local-only events and
/// Graph events outside the window are never pruned.
pub fn merge_graph_fetch_full(
    store: &mut CalendarStore,
    fetch: GraphFetch,
    local_calendar_id: &str,
    start: DateTime,
    end: DateTime,
) -> GraphMergeReport {
    let present: std::collections::HashSet<String> =
        fetch.events.iter().map(|e| e.id.clone()).collect();
    let mut report = merge_graph_fetch(store, fetch);
    let before = store.events.len();
    store.events.retain(|e| {
        !(e.calendar_id == local_calendar_id
            && e.id.starts_with("graph:")
            && e.start >= start
            && e.start < end
            && !present.contains(&e.id))
    });
    report.removed += before - store.events.len();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct ScriptedTransport {
        responses: Mutex<Vec<GraphResponse>>,
        requests: Mutex<Vec<(String, String, Option<String>)>>,
    }
    impl ScriptedTransport {
        fn new(responses: Vec<GraphResponse>) -> Self {
            Self {
                responses: Mutex::new(responses),
                requests: Mutex::new(Vec::new()),
            }
        }
    }
    impl GraphTransport for ScriptedTransport {
        fn request(
            &self,
            method: &str,
            url: &str,
            _token: &str,
            body: Option<&str>,
        ) -> Result<GraphResponse, String> {
            self.requests.lock().unwrap().push((
                method.into(),
                url.into(),
                body.map(str::to_string),
            ));
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err("no scripted response".into());
            }
            Ok(responses.remove(0))
        }
    }

    fn ok(body: &str) -> GraphResponse {
        GraphResponse {
            status: 200,
            body: body.into(),
            retry_after_secs: None,
        }
    }

    const EVENT_JSON: &str = r#"{"id":"AAMk123","iCalUId":"uid-1","subject":"Planning \"sync\"",
      "bodyPreview":"Agenda","isAllDay":false,"showAs":"busy","isCancelled":false,
      "start":{"dateTime":"2026-12-19T15:00:00.0000000","timeZone":"UTC"},
      "end":{"dateTime":"2026-12-19T16:00:00.0000000","timeZone":"UTC"},
      "location":{"displayName":"Room 1"},
      "organizer":{"emailAddress":{"address":"ada@outlook.com"}},
      "attendees":[{"emailAddress":{"address":"bob@example.com"},"status":{"response":"accepted"}}],
      "categories":["Work"],"isReminderOn":true,"reminderMinutesBeforeStart":15,
      "recurrence":{"pattern":{"type":"weekly","interval":2},"range":{"type":"numbered","numberOfOccurrences":6}}}"#;

    #[test]
    fn json_parser_bounds_and_escapes() {
        let value = parse_json(r#"{"a":[1,true,null,"x\nA"],"b":{"c":-2.5e2}}"#).unwrap();
        assert_eq!(value.get("a").unwrap().as_arr().unwrap().len(), 4);
        assert_eq!(
            value.get("a").unwrap().as_arr().unwrap()[3].as_str(),
            Some("x\nA")
        );
        assert!(parse_json("{").is_err());
        assert!(parse_json("{} extra").is_err());
        assert!(parse_json(&"[".repeat(200)).is_err());
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn event_mapping_and_round_trip_body() {
        let item = parse_json(EVENT_JSON).unwrap();
        let mut warnings = Vec::new();
        let event = graph_event_to_local(&item, "personal", &mut warnings).unwrap();
        assert_eq!(event.id, "graph:AAMk123");
        assert_eq!(event.uid, "uid-1");
        assert_eq!(event.title, "Planning \"sync\"");
        assert_eq!(event.attendees, vec!["bob@example.com".to_string()]);
        assert_eq!(event.attendee_partstats[0].1, "ACCEPTED");
        assert_eq!(event.reminders.len(), 1);
        let rule = event.recurrence.as_ref().unwrap();
        assert_eq!(rule.freq, Frequency::Weekly);
        assert_eq!(rule.interval, 2);
        assert_eq!(rule.count, Some(6));
        assert!(warnings.is_empty());
        let body = local_event_to_graph_json(&event);
        let reparsed = parse_json(&body).unwrap();
        assert_eq!(
            reparsed.get("subject").unwrap().as_str(),
            Some("Planning \"sync\"")
        );
        assert_eq!(
            reparsed
                .get("start")
                .unwrap()
                .get("dateTime")
                .unwrap()
                .as_str(),
            Some("2026-12-19T15:00:00")
        );
    }

    #[test]
    fn fetch_pages_merges_and_tombstones() {
        let page1 = format!(
            r#"{{"value":[{EVENT_JSON}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView?$skiptoken=abc"}}"#
        );
        let page2 = r#"{"value":[{"id":"gone-1","@removed":{"reason":"deleted"}}]}"#;
        let transport = ScriptedTransport::new(vec![ok(&page1), ok(page2)]);
        let start = DateTime::at(Date::new(2026, 12, 18).unwrap(), 0, 0);
        let end = DateTime::at(Date::new(2027, 3, 18).unwrap(), 0, 0);
        let fetch = fetch_calendar_view(&transport, "tok", "c1", "personal", start, end).unwrap();
        assert_eq!(fetch.pages, 2);
        assert_eq!(fetch.events.len(), 1);
        assert_eq!(fetch.removed_graph_ids, vec!["gone-1".to_string()]);
        assert!(transport.requests.lock().unwrap()[0]
            .1
            .contains("calendarView?startDateTime=2026-12-18T00%3A00%3A00Z"));

        let mut store = CalendarStore::default();
        store.add_event(Event::new("graph:gone-1", "personal", "Old", start, end));
        store.add_event(Event::new("local-1", "personal", "Local", start, end));
        let report = merge_graph_fetch(&mut store, fetch);
        assert_eq!(report.added, 1);
        assert_eq!(report.removed, 1);
        assert!(
            store.event("local-1").is_some(),
            "local-only events survive"
        );
        assert!(store.event("graph:gone-1").is_none());
        assert!(report.summary().contains("1 added"));
    }

    #[test]
    fn calendars_and_error_honesty() {
        let transport = ScriptedTransport::new(vec![ok(
            r#"{"value":[{"id":"c1","name":"Calendar","isDefaultCalendar":true,"canEdit":true}]}"#,
        )]);
        let calendars = list_calendars(&transport, "tok").unwrap();
        assert_eq!(calendars[0].name, "Calendar");
        assert!(calendars[0].is_default);

        for (status, needle) in [
            (401, "sign in again"),
            (403, "Calendars.ReadWrite"),
            (429, "retry after 30s"),
            (500, "HTTP 500"),
        ] {
            let response = GraphResponse {
                status,
                body: r#"{"error":{"code":"ErrorX","message":"nope"}}"#.into(),
                retry_after_secs: Some(30),
            };
            let err = graph_error(&response);
            assert!(err.contains(needle), "{status}: {err}");
            assert!(!err.contains("secret-token-value"));
        }
        // Off-host paging links are refused before any request.
        let transport = ScriptedTransport::new(vec![ok(
            r#"{"value":[],"@odata.nextLink":"https://evil.example/steal"}"#,
        )]);
        let start = DateTime::at(Date::new(2026, 12, 18).unwrap(), 0, 0);
        let err =
            fetch_calendar_view(&transport, "tok", "c1", "personal", start, start).unwrap_err();
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn create_update_delete_requests() {
        let transport = ScriptedTransport::new(vec![
            ok(r#"{"id":"new-1"}"#),
            ok("{}"),
            GraphResponse {
                status: 204,
                body: String::new(),
                retry_after_secs: None,
            },
        ]);
        let start = DateTime::at(Date::new(2026, 12, 19).unwrap(), 15, 0);
        let end = DateTime::at(Date::new(2026, 12, 19).unwrap(), 16, 0);
        let event = Event::new("local", "personal", "Meet", start, end);
        assert_eq!(
            create_event(&transport, "tok", "c1", &event).unwrap(),
            "new-1"
        );
        update_event(&transport, "tok", "new-1", &event).unwrap();
        delete_event(&transport, "tok", "new-1").unwrap();
        let requests = transport.requests.lock().unwrap();
        assert_eq!(requests[0].0, "POST");
        assert_eq!(requests[1].0, "PATCH");
        assert_eq!(requests[2].0, "DELETE");
        assert!(requests[0]
            .2
            .as_ref()
            .unwrap()
            .contains("\"subject\":\"Meet\""));
    }
    fn delta_state(link: &str, now: i64) -> GraphDeltaState {
        GraphDeltaState {
            account: "ada@outlook.com".into(),
            graph_calendar_id: "c1".into(),
            local_calendar_id: "personal".into(),
            delta_link: link.into(),
            window_start_unix: now - 30 * 86_400,
            window_end_unix: now + 90 * 86_400,
        }
    }

    #[test]
    fn delta_initial_then_incremental_with_tombstones() {
        let now = 1_800_000_000i64;
        let start = DateTime::from_epoch_seconds_utc(now - 30 * 86_400);
        let end = DateTime::from_epoch_seconds_utc(now + 90 * 86_400);
        let initial = format!(
            r#"{{"value":[{EVENT_JSON}],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView/delta?$deltatoken=tok1"}}"#
        );
        let transport = ScriptedTransport::new(vec![ok(&initial)]);
        let first = fetch_calendar_delta(
            &transport,
            "tok",
            "c1",
            "personal",
            start,
            end,
            None,
            "ada@outlook.com",
            now,
        )
        .unwrap();
        assert!(first.full_resync && !first.used_delta);
        assert_eq!(first.fetch.events.len(), 1);
        let link = first.fetch.delta_link.clone().unwrap();
        assert!(link.contains("$deltatoken=tok1"));
        assert!(transport.requests.lock().unwrap()[0]
            .1
            .contains("/calendarView/delta?startDateTime="));

        // Second round spends the stored link verbatim and
        // applies only the tombstone + new delta link.
        let page = r#"{"value":[{"id":"AAMk123","@removed":{"reason":"deleted"}}],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView/delta?$deltatoken=tok2"}"#;
        let transport = ScriptedTransport::new(vec![ok(page)]);
        let state = delta_state(&link, now);
        let second = fetch_calendar_delta(
            &transport,
            "tok",
            "c1",
            "personal",
            start,
            end,
            Some(&state),
            "ada@outlook.com",
            now,
        )
        .unwrap();
        assert!(second.used_delta && !second.full_resync);
        assert_eq!(second.fetch.removed_graph_ids, vec!["AAMk123".to_string()]);
        assert!(second.fetch.delta_link.unwrap().contains("tok2"));
        assert_eq!(transport.requests.lock().unwrap()[0].1, link);
    }

    #[test]
    fn delta_expired_and_mismatch_full_resync_prunes() {
        let now = 1_800_000_000i64;
        let start = DateTime::from_epoch_seconds_utc(now - 30 * 86_400);
        let end = DateTime::from_epoch_seconds_utc(now + 90 * 86_400);
        let expired = GraphResponse {
            status: 410,
            body: r#"{"error":{"code":"syncStateNotFound","message":"gone"}}"#.into(),
            retry_after_secs: None,
        };
        assert!(is_delta_expired_response(&expired));
        let transport = ScriptedTransport::new(vec![
            expired,
            ok(
                r#"{"value":[],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/x?$deltatoken=new"}"#,
            ),
        ]);
        let state = delta_state(
            "https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView/delta?$deltatoken=old",
            now,
        );
        let round = fetch_calendar_delta(
            &transport,
            "tok",
            "c1",
            "personal",
            start,
            end,
            Some(&state),
            "ada@outlook.com",
            now,
        )
        .unwrap();
        assert!(round.full_resync && !round.used_delta);
        assert!(round.resync_reason.unwrap().contains("expired"));

        // Full merge prunes vanished in-window Graph events,
        // keeps local-only and out-of-window Graph events.
        let mut store = CalendarStore::default();
        let in_window = DateTime::from_epoch_seconds_utc(now);
        store.add_event(Event::new(
            "graph:gone",
            "personal",
            "Gone",
            in_window,
            in_window,
        ));
        store.add_event(Event::new(
            "local-1", "personal", "Local", in_window, in_window,
        ));
        let outside = DateTime::from_epoch_seconds_utc(now + 200 * 86_400);
        store.add_event(Event::new("graph:far", "personal", "Far", outside, outside));
        let report = merge_graph_fetch_full(&mut store, round.fetch, "personal", start, end);
        assert_eq!(report.removed, 1);
        assert!(store.event("graph:gone").is_none());
        assert!(store.event("local-1").is_some());
        assert!(store.event("graph:far").is_some());

        // Binding/window rules.
        let mut rolled = delta_state("https://graph.microsoft.com/v1.0/x", now);
        rolled.window_end_unix = now + 10 * 86_400;
        assert_eq!(
            rolled.reusable_for("ada@outlook.com", "c1", "personal", now),
            Err("delta window has rolled")
        );
        assert!(state
            .reusable_for("other@outlook.com", "c1", "personal", now)
            .is_err());
        assert!(state
            .reusable_for("ada@outlook.com", "c2", "personal", now)
            .is_err());
        // 401 during delta spend propagates; no silent resync.
        let transport = ScriptedTransport::new(vec![GraphResponse {
            status: 401,
            body: r#"{"error":{"code":"InvalidAuthenticationToken","message":"bad"}}"#.into(),
            retry_after_secs: None,
        }]);
        let err = fetch_calendar_delta(
            &transport,
            "secret-token-value",
            "c1",
            "personal",
            start,
            end,
            Some(&state),
            "ada@outlook.com",
            now,
        )
        .unwrap_err();
        assert!(err.contains("sign in again"), "{err}");
        assert!(!err.contains("secret-token-value"));
    }

    #[test]
    fn write_queue_coalesces_serializes_and_replays() {
        let mut queue = GraphWriteQueue::default();
        let create = |body: &str| GraphPendingWrite::Create {
            local_event_id: "local-1".into(),
            graph_calendar_id: "c1".into(),
            title: "Meet\tNow".into(),
            body_json: body.into(),
        };
        assert_eq!(queue.enqueue(create("{}")), GraphEnqueueOutcome::Queued);
        // Edit before create folds into the create body.
        assert_eq!(
            queue.enqueue(GraphPendingWrite::Update {
                local_event_id: "local-1".into(),
                graph_event_id: String::new(),
                title: "Meet Later".into(),
                body_json: "{\"subject\":\"Meet Later\"}".into(),
            }),
            GraphEnqueueOutcome::Coalesced
        );
        assert_eq!(queue.len(), 1);
        let (round, skipped) = GraphWriteQueue::deserialize(&queue.serialize());
        assert_eq!(skipped, 0);
        assert_eq!(round, queue);
        let (bad, skipped) = GraphWriteQueue::deserialize("bogus\tline\n\n");
        assert!(bad.is_empty() && skipped == 1);
        // Delete of a pending create cancels it outright.
        assert_eq!(
            queue.enqueue(GraphPendingWrite::Delete {
                local_event_id: "local-1".into(),
                graph_event_id: String::new(),
                title: "Meet Later".into(),
            }),
            GraphEnqueueOutcome::CancelledCreate
        );
        assert!(queue.is_empty());

        // Replay: create re-keys the local event, then a
        // queued update for the old local id follows it.
        let start = DateTime::at(Date::new(2026, 12, 19).unwrap(), 15, 0);
        let mut store = CalendarStore::default();
        store.add_event(Event::new("local-9", "personal", "Meet", start, start));
        let mut queue = GraphWriteQueue::default();
        queue.enqueue(GraphPendingWrite::Create {
            local_event_id: "local-9".into(),
            graph_calendar_id: "c1".into(),
            title: "Meet".into(),
            body_json: "{}".into(),
        });
        queue.writes.push(GraphPendingWrite::Update {
            local_event_id: "local-9".into(),
            graph_event_id: String::new(),
            title: "Meet v2".into(),
            body_json: "{}".into(),
        });
        let transport = ScriptedTransport::new(vec![ok(r#"{"id":"srv-1"}"#), ok("{}")]);
        let report = replay_graph_writes(&transport, "tok", &mut store, &mut queue);
        assert_eq!(report.sent, 2);
        assert!(queue.is_empty());
        assert!(store.event("graph:srv-1").is_some());
        assert!(transport.requests.lock().unwrap()[1]
            .1
            .contains("/me/events/srv-1"));
    }

    #[test]
    fn write_queue_retryable_and_gone_honesty() {
        let start = DateTime::at(Date::new(2026, 12, 19).unwrap(), 15, 0);
        let mut store = CalendarStore::default();
        store.add_event(Event::new("graph:a", "personal", "A", start, start));
        let mut queue = GraphWriteQueue::default();
        queue.enqueue(GraphPendingWrite::Delete {
            local_event_id: "graph:a".into(),
            graph_event_id: "a".into(),
            title: "A".into(),
        });
        queue.enqueue(GraphPendingWrite::Update {
            local_event_id: "graph:b".into(),
            graph_event_id: "b".into(),
            title: "B".into(),
            body_json: "{}".into(),
        });
        // 429 stops replay, order and queue intact, delay named.
        let transport = ScriptedTransport::new(vec![GraphResponse {
            status: 429,
            body: r#"{"error":{"code":"TooManyRequests","message":"slow down"}}"#.into(),
            retry_after_secs: Some(45),
        }]);
        let report = replay_graph_writes(&transport, "secret-token-value", &mut store, &mut queue);
        assert_eq!(report.sent, 0);
        assert_eq!(report.remaining, 2);
        let err = report.error.unwrap();
        assert!(err.contains("retry after 45s"), "{err}");
        assert!(!err.contains("secret-token-value"));
        // 404 delete = already gone, dropped with warning,
        // replay continues to the update.
        let transport = ScriptedTransport::new(vec![
            GraphResponse {
                status: 404,
                body: r#"{"error":{"code":"ErrorItemNotFound","message":"gone"}}"#.into(),
                retry_after_secs: None,
            },
            ok("{}"),
        ]);
        let report = replay_graph_writes(&transport, "tok", &mut store, &mut queue);
        assert_eq!(report.already_gone, 1);
        assert_eq!(report.sent, 1);
        assert!(queue.is_empty());
        assert!(report.warnings[0].contains("already gone"));
    }
}
