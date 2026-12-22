//! WebCal / ICS feed subscriptions (Leap-28): subscribe to a
//! published `webcal://` or `https://` calendar feed, fetch
//! it conditionally (ETag / Last-Modified), and replace the
//! read-only local calendar with the feed's events.
//!
//! Safety rules:
//! - HTTPS only (plain HTTP refused except loopback test
//!   servers); `webcal:` normalises to `https:`. URLs with
//!   embedded credentials are refused — a feed that needs a
//!   password is not silently downgraded, and no credential
//!   is ever stored in the subscription record.
//! - Host-pinned: redirects are followed only within the
//!   same origin (scheme + host + port), at most three, so a
//!   feed cannot bounce the client at an internal or
//!   unrelated address. The final URL is reported, and the
//!   stored URL only changes when the user re-subscribes.
//! - Bounded: response size cap, event count cap via the ICS
//!   parser, refresh interval clamped to [5 minutes, 7 days]
//!   (the feed's own `REFRESH-INTERVAL` / `X-PUBLISHED-TTL`
//!   is honoured inside that clamp, never below it).
//! - Subscribed calendars are read-only locally: refresh
//!   replaces their events wholesale, and a failed or
//!   unparseable fetch keeps the previous events and records
//!   the error instead of emptying the calendar.

use std::io::{Read, Write};

use crate::caldav::CalDavRequest;
use crate::caldav_sync::{parse_http_response, CalDavResponse, CalDavTransport};
use crate::ics::parse_ics;
use crate::model::{Calendar, CalendarStore};

pub const MAX_WEBCAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_WEBCAL_SUBSCRIPTIONS: usize = 32;
pub const MAX_WEBCAL_REDIRECTS: usize = 3;
pub const MIN_REFRESH_SECS: i64 = 300;
pub const MAX_REFRESH_SECS: i64 = 7 * 24 * 3600;
pub const DEFAULT_REFRESH_SECS: i64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebCalSubscription {
    /// Local calendar id this subscription owns.
    pub calendar_id: String,
    pub name: String,
    /// Normalised https URL (never carries credentials).
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub refresh_secs: i64,
    pub last_sync_unix: Option<i64>,
    pub last_error: String,
    pub event_count: usize,
}

impl WebCalSubscription {
    pub fn new(calendar_id: &str, name: &str, url: &str) -> Result<WebCalSubscription, String> {
        Ok(WebCalSubscription {
            calendar_id: calendar_id.to_string(),
            name: name.trim().to_string(),
            url: normalize_feed_url(url)?,
            etag: None,
            last_modified: None,
            refresh_secs: DEFAULT_REFRESH_SECS,
            last_sync_unix: None,
            last_error: String::new(),
            event_count: 0,
        })
    }

    pub fn due(&self, now_unix: i64) -> bool {
        match self.last_sync_unix {
            None => true,
            Some(last) => last
                .checked_add(self.refresh_secs.clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS))
                .is_some_and(|due| now_unix >= due),
        }
    }

    pub fn next_due_unix(&self) -> Option<i64> {
        self.last_sync_unix.map(|last| {
            last.saturating_add(self.refresh_secs.clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS))
        })
    }

    /// Line format, one subscription per line, tab separated
    /// with %-escaping for tabs/newlines in names/errors.
    pub fn serialize_all(subs: &[WebCalSubscription]) -> String {
        subs.iter()
            .map(|s| {
                [
                    escape_field(&s.calendar_id),
                    escape_field(&s.name),
                    escape_field(&s.url),
                    escape_field(s.etag.as_deref().unwrap_or("")),
                    escape_field(s.last_modified.as_deref().unwrap_or("")),
                    s.refresh_secs.to_string(),
                    s.last_sync_unix.map(|v| v.to_string()).unwrap_or_default(),
                    escape_field(&s.last_error),
                    s.event_count.to_string(),
                ]
                .join("\t")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn parse_all(text: &str) -> Vec<WebCalSubscription> {
        fn canonical(s: &str) -> Option<i64> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return None;
            }
            s.parse().ok()
        }
        fn escapes_ok(s: &str) -> bool {
            let b = s.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' {
                    if !matches!(s.get(i + 1..i + 3), Some("25" | "09" | "0A" | "0D")) {
                        return false;
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
            true
        }
        let mut out: Vec<WebCalSubscription> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() || out.len() >= MAX_WEBCAL_SUBSCRIPTIONS {
                continue;
            }
            let raw: Vec<&str> = line.split('\t').collect();
            if raw.len() != 9 || !raw.iter().all(|f| escapes_ok(f)) {
                continue;
            }
            let fields: Vec<String> = raw.iter().map(|f| unescape_field(f)).collect();
            if fields[0].trim().is_empty()
                || fields[0].chars().any(is_invisible)
                || out
                    .iter()
                    .any(|s: &WebCalSubscription| s.calendar_id == fields[0])
            {
                continue;
            }
            let Ok(url) = normalize_feed_url(&fields[2]) else {
                continue;
            };
            let Some(refresh) = canonical(&fields[5]) else {
                continue;
            };
            let last_sync = if fields[6].is_empty() {
                None
            } else {
                match canonical(&fields[6]) {
                    Some(v) => Some(v),
                    None => continue,
                }
            };
            let Some(event_count) = canonical(&fields[8]) else {
                continue;
            };
            if [&fields[3], &fields[4]]
                .iter()
                .any(|v| v.chars().any(|c| c.is_control() || is_invisible(c)))
            {
                continue;
            }
            out.push(WebCalSubscription {
                calendar_id: fields[0].clone(),
                name: fields[1].clone(),
                url,
                etag: (!fields[3].is_empty()).then(|| fields[3].clone()),
                last_modified: (!fields[4].is_empty()).then(|| fields[4].clone()),
                refresh_secs: refresh.clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS),
                last_sync_unix: last_sync,
                last_error: fields[7].clone(),
                event_count: event_count as usize,
            });
        }
        out
    }
}

fn is_invisible(c: char) -> bool {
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
        || c.is_whitespace() && c != ' '
}

fn escape_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape_field(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// Path plus optional query, exactly as fetched.
    pub path_and_query: String,
}

impl FeedUrl {
    pub fn origin(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.host, p),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }
    pub fn to_string_url(&self) -> String {
        format!("{}{}", self.origin(), self.path_and_query)
    }
}

/// Normalise and validate a feed URL: `webcal:` becomes
/// `https:`, credentials and fragments are refused, plain
/// HTTP only for loopback.
pub fn parse_feed_url(raw: &str) -> Result<FeedUrl, String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_control() || c == ' ' || is_invisible(c))
    {
        return Err("feed URL is empty or contains spaces/controls".into());
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or("feed URL needs a scheme (webcal:// or https://)")?;
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "webcal" | "https" => "https".to_string(),
        "http" => "http".to_string(),
        other => return Err(format!("unsupported feed scheme {other:?}")),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(
            "credentials in the feed URL are refused; use a tokenised public feed URL".into(),
        );
    }
    if authority.is_empty() {
        return Err("feed URL has no host".into());
    }
    if path.contains('#') {
        return Err("feed URL must not carry a fragment".into());
    }
    // Percent escapes in path/query must be well-formed.
    let pb = path.as_bytes();
    let mut i = 0;
    while i < pb.len() {
        if pb[i] == b'%' {
            if path
                .get(i + 1..i + 3)
                .is_none_or(|h| !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err("feed URL has a malformed percent escape".into());
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    fn parse_port(p: &str) -> Result<u16, String> {
        if p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return Err("bad port in feed URL".into());
        }
        let v: u16 = p.parse().map_err(|_| "bad port in feed URL")?;
        if v == 0 {
            return Err("bad port in feed URL".into());
        }
        Ok(v)
    }
    let (host, port) = if let Some(rest6) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest6.split_once(']') else {
            return Err("feed URL has an unclosed IPv6 host".into());
        };
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("feed URL has an invalid IPv6 host".into());
        }
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_port(p)?)
        } else {
            return Err("feed URL authority is malformed".into());
        };
        (format!("[{}]", inside.to_ascii_lowercase()), port)
    } else {
        if authority.contains(['[', ']']) {
            return Err("feed URL authority is malformed".into());
        }
        let (h, port) = match authority.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return Err("feed URL authority is malformed".into());
                }
                (h, Some(parse_port(p)?))
            }
            None => (authority, None),
        };
        let host = h.to_ascii_lowercase();
        if host.len() > 253
            || host.ends_with('.')
            || host.split('.').any(|l| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("feed URL has an invalid host".into());
        }
        // All-numeric dotted hosts must be canonical IPv4, not
        // octal/overflow lookalikes a resolver may reinterpret.
        if host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && host.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err("feed URL has an invalid IPv4 host".into());
        }
        (host, port)
    };
    let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    if scheme == "http" && !loopback {
        return Err("calendar feeds require HTTPS (webcal is fetched over HTTPS)".into());
    }
    Ok(FeedUrl {
        scheme,
        host,
        port,
        path_and_query: path.to_string(),
    })
}

pub fn normalize_feed_url(raw: &str) -> Result<String, String> {
    Ok(parse_feed_url(raw)?.to_string_url())
}

/// Resolve a redirect Location against the current feed URL,
/// refusing anything that leaves the origin.
fn resolve_redirect(current: &FeedUrl, location: &str) -> Result<FeedUrl, String> {
    let location = location.trim();
    if location.is_empty()
        || location.contains('\\')
        || location.contains('#')
        || location
            .chars()
            .any(|c| c.is_control() || c == ' ' || is_invisible(c))
    {
        return Err("feed redirect Location is malformed".into());
    }
    if location.starts_with("//") {
        return Err("feed redirect to another origin (protocol-relative) refused".into());
    }
    if location.starts_with('/') || location.starts_with('?') || !location.contains("://") {
        // Absolute-path, query-only, or relative-path redirect:
        // resolve inside the current origin, normalising dot
        // segments and refusing escape above the root.
        let (loc_path, loc_query) = match location.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (location, None),
        };
        if loc_path.contains(':') && !location.starts_with('/') {
            return Err("feed redirect scheme is not allowed".into());
        }
        let cur_path = current.path_and_query.split('?').next().unwrap_or("/");
        let joined = if loc_path.is_empty() {
            cur_path.to_string()
        } else if let Some(abs) = loc_path.strip_prefix('/') {
            format!("/{abs}")
        } else {
            let dir = cur_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            format!("{dir}/{loc_path}")
        };
        let mut segs: Vec<&str> = Vec::new();
        for seg in joined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if segs.pop().is_none() {
                        return Err("feed redirect escapes the origin root".into());
                    }
                }
                other => segs.push(other),
            }
        }
        let mut next = current.clone();
        next.path_and_query = format!("/{}", segs.join("/"));
        if let Some(q) = loc_query {
            next.path_and_query.push('?');
            next.path_and_query.push_str(q);
        }
        // Re-validate the resolved URL as a whole.
        return parse_feed_url(&next.to_string_url());
    }
    let next = parse_feed_url(location)?;
    if next.origin() != current.origin() {
        return Err(format!(
            "feed redirect to another origin ({}) refused; re-subscribe with the new URL if it is intended",
            next.origin()));
    }
    Ok(next)
}

/// Production feed transport: like the CalDAV HTTPS
/// transport but preserves the exact path + query (feed URLs
/// commonly carry a token query and an `.ics` path that must
/// not gain a trailing slash). No Authorization is ever sent.
pub struct HttpsFeedTransport;

impl CalDavTransport for HttpsFeedTransport {
    fn send(
        &self,
        request: &CalDavRequest,
        _authorization: Option<&str>,
    ) -> Result<CalDavResponse, String> {
        let url = parse_feed_url(&request.url)?;
        let host_header = match url.port {
            Some(p) => format!("{}:{p}", url.host),
            None => url.host.clone(),
        };
        let mut raw = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: text/calendar, text/plain;q=0.5\r\nUser-Agent: CrabbyFiles-Calendar\r\nConnection: close\r\n",
            request.method, url.path_and_query, host_header
        );
        for (k, v) in &request.headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("refusing header with CR/LF".into());
            }
            if k.eq_ignore_ascii_case("authorization") {
                continue; // feeds never get credentials
            }
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        let port = url
            .port
            .unwrap_or(if url.scheme == "https" { 443 } else { 80 });
        let mut bytes = Vec::new();
        if url.scheme == "https" {
            let roots = foundation::tls_client::RootStore::system_cached()
                .map_err(|e| format!("loading system trust roots: {e}"))?;
            let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
            cfg.alpn = Vec::new();
            cfg.timeout = Some(std::time::Duration::from_secs(30));
            let host = url.host.trim_matches(['[', ']']);
            let mut stream = foundation::tls_client::TlsStream::connect(host, port, &cfg)
                .map_err(|e| format!("connecting to {}: {e}", url.host))?;
            stream
                .write_all(raw.as_bytes())
                .map_err(|e| format!("sending feed request: {e}"))?;
            stream.flush().ok();
            read_capped(&mut stream, &mut bytes)?;
        } else {
            let host = url.host.trim_matches(['[', ']']);
            let mut stream = std::net::TcpStream::connect((host, port))
                .map_err(|e| format!("connecting to {}: {e}", url.host))?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .ok();
            stream
                .write_all(raw.as_bytes())
                .map_err(|e| format!("sending feed request: {e}"))?;
            read_capped(&mut stream, &mut bytes)?;
        }
        parse_http_response(&bytes)
    }
}

fn read_capped(stream: &mut impl Read, out: &mut Vec<u8>) -> Result<(), String> {
    let mut chunk = [0u8; 16384];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > MAX_WEBCAL_BYTES + 64 * 1024 {
                    return Err("calendar feed exceeds the size cap".into());
                }
            }
            Err(e) => return Err(format!("reading calendar feed: {e}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedOutcome {
    /// 304: validators still current, events unchanged.
    NotModified,
    /// Fresh body fetched and parsed; `events` replaced the
    /// subscription calendar's events in the store.
    Updated {
        event_count: usize,
        feed_name: Option<String>,
        warnings: Vec<String>,
    },
}

/// The feed's own refresh hint (`REFRESH-INTERVAL` duration
/// or `X-PUBLISHED-TTL`), clamped into the allowed range.
pub fn feed_refresh_hint(ics: &str) -> Option<i64> {
    for line in ics.lines().take(200) {
        let line = line.trim_end_matches('\r');
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("BEGIN:") && upper != "BEGIN:VCALENDAR" {
            break;
        }
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let name = head.split(';').next().unwrap_or("").to_ascii_uppercase();
        if name == "REFRESH-INTERVAL" || name == "X-PUBLISHED-TTL" {
            // First declaration is authoritative, even if invalid:
            // a later duplicate must not override it.
            return crate::ics::parse_ics_duration(value.trim())
                .filter(|secs| *secs > 0)
                .map(|secs| secs.clamp(MIN_REFRESH_SECS, MAX_REFRESH_SECS));
        }
    }
    None
}

/// Fetch one subscription and apply it to the store. On any
/// failure the store and the previous validators are left
/// untouched and `last_error` records why; the caller
/// persists the subscription either way.
pub fn refresh_subscription(
    transport: &dyn CalDavTransport,
    sub: &mut WebCalSubscription,
    store: &mut CalendarStore,
    color_hex: &str,
    now_unix: i64,
) -> Result<FeedOutcome, String> {
    let result = refresh_inner(transport, sub, store, color_hex, now_unix);
    match &result {
        Ok(_) => {
            sub.last_error.clear();
            sub.last_sync_unix = Some(now_unix);
        }
        Err(e) => {
            sub.last_error = e.clone();
        }
    }
    result
}

fn refresh_inner(
    transport: &dyn CalDavTransport,
    sub: &mut WebCalSubscription,
    store: &mut CalendarStore,
    color_hex: &str,
    _now_unix: i64,
) -> Result<FeedOutcome, String> {
    let mut url = parse_feed_url(&sub.url)?;
    let mut redirects = 0usize;
    let response = loop {
        let mut headers = Vec::new();
        if redirects == 0 {
            if let Some(etag) = &sub.etag {
                headers.push(("If-None-Match".into(), etag.clone()));
            }
            if let Some(modified) = &sub.last_modified {
                headers.push(("If-Modified-Since".into(), modified.clone()));
            }
        }
        let request = CalDavRequest {
            method: "GET",
            url: url.to_string_url(),
            headers,
            body: String::new(),
        };
        let response = transport.send(&request, None)?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            redirects += 1;
            if redirects > MAX_WEBCAL_REDIRECTS {
                return Err("calendar feed redirected too many times".into());
            }
            let location = response
                .header("Location")
                .ok_or("feed redirect without a Location header")?;
            url = resolve_redirect(&url, location)?;
            continue;
        }
        break response;
    };
    if response.status == 304 {
        return Ok(FeedOutcome::NotModified);
    }
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "calendar feed fetch failed: HTTP {}",
            response.status
        ));
    }
    if response.body.len() > MAX_WEBCAL_BYTES {
        return Err("calendar feed exceeds the size cap".into());
    }
    let fallback_name = if sub.name.is_empty() {
        "Subscribed calendar"
    } else {
        &sub.name
    };
    let import = parse_ics(&response.body, &sub.calendar_id, fallback_name, color_hex)
        .map_err(|e| format!("calendar feed did not parse: {e}"))?;
    // Apply: ensure the calendar exists (feed name wins when
    // the user left the subscription unnamed), replace events.
    let feed_name = import.calendar.name.clone();
    match store.calendars.iter_mut().find(|c| c.id == sub.calendar_id) {
        Some(calendar) => {
            if sub.name.is_empty() {
                calendar.name = feed_name.clone();
            }
        }
        None => {
            let mut calendar = Calendar::new(
                sub.calendar_id.clone(),
                if sub.name.is_empty() {
                    feed_name.clone()
                } else {
                    sub.name.clone()
                },
                color_hex,
            );
            calendar.visible = true;
            store.calendars.push(calendar);
        }
    }
    store.events.retain(|e| e.calendar_id != sub.calendar_id);
    let event_count = import.events.len();
    store.events.extend(import.events);
    sub.event_count = event_count;
    sub.etag = response.header("ETag").map(|s| s.to_string());
    sub.last_modified = response.header("Last-Modified").map(|s| s.to_string());
    if let Some(hint) = feed_refresh_hint(&response.body) {
        sub.refresh_secs = hint;
    }
    Ok(FeedOutcome::Updated {
        event_count,
        feed_name: Some(feed_name),
        warnings: import.warnings,
    })
}

/// Remove a subscription and its calendar + events. The
/// caller confirms first (destructive).
pub fn remove_subscription(
    subs: &mut Vec<WebCalSubscription>,
    store: &mut CalendarStore,
    calendar_id: &str,
) -> bool {
    let before = subs.len();
    subs.retain(|s| s.calendar_id != calendar_id);
    if subs.len() == before {
        return false;
    }
    store.calendars.retain(|c| c.id != calendar_id);
    store.events.retain(|e| e.calendar_id != calendar_id);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const FEED: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Feed//EN\r\nX-WR-CALNAME:Holidays\r\nREFRESH-INTERVAL;VALUE=DURATION:P1D\r\nBEGIN:VEVENT\r\nUID:h1@example.com\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261225T000000Z\r\nDTEND:20261226T000000Z\r\nSUMMARY:Christmas Day\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:h2@example.com\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20270101T000000Z\r\nDTEND:20270102T000000Z\r\nSUMMARY:New Year\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    struct MockTransport {
        responses: RefCell<Vec<CalDavResponse>>,
        requests: RefCell<Vec<CalDavRequest>>,
    }
    impl CalDavTransport for MockTransport {
        fn send(
            &self,
            request: &CalDavRequest,
            _authorization: Option<&str>,
        ) -> Result<CalDavResponse, String> {
            self.requests.borrow_mut().push(request.clone());
            Ok(self.responses.borrow_mut().remove(0))
        }
    }

    fn response(status: u16, headers: Vec<(String, String)>, body: &str) -> CalDavResponse {
        CalDavResponse {
            status,
            headers,
            body: body.to_string(),
        }
    }

    #[test]
    fn url_rules() {
        assert_eq!(
            normalize_feed_url("webcal://example.com/cal.ics").unwrap(),
            "https://example.com/cal.ics"
        );
        assert!(normalize_feed_url("http://example.com/cal.ics").is_err());
        assert!(normalize_feed_url("https://user:pass@example.com/cal.ics").is_err());
        assert!(normalize_feed_url("ftp://example.com/cal.ics").is_err());
        assert_eq!(
            normalize_feed_url("https://example.com/cal.ics?token=abc").unwrap(),
            "https://example.com/cal.ics?token=abc"
        );
    }

    #[test]
    fn refresh_applies_then_conditional_304() {
        let mock = MockTransport {
            responses: RefCell::new(vec![
                response(200, vec![("ETag".into(), "\"v1\"".into())], FEED),
                response(304, Vec::new(), ""),
            ]),
            requests: RefCell::new(Vec::new()),
        };
        let mut sub =
            WebCalSubscription::new("webcal-1", "", "webcal://example.com/holidays.ics").unwrap();
        let mut store = CalendarStore::default();
        let outcome =
            refresh_subscription(&mock, &mut sub, &mut store, "#3366cc", 1_800_000_000).unwrap();
        match outcome {
            FeedOutcome::Updated { event_count, .. } => assert_eq!(event_count, 2),
            other => panic!("expected Updated, got {other:?}"),
        }
        assert_eq!(store.calendars[0].name, "Holidays");
        assert_eq!(store.events.len(), 2);
        assert_eq!(sub.etag.as_deref(), Some("\"v1\""));
        assert_eq!(sub.refresh_secs, 86_400); // P1D hint honoured
        assert!(!sub.due(1_800_000_000 + 3600));
        assert!(sub.due(1_800_000_000 + 90_000));

        let outcome =
            refresh_subscription(&mock, &mut sub, &mut store, "#3366cc", 1_800_100_000).unwrap();
        assert_eq!(outcome, FeedOutcome::NotModified);
        assert_eq!(store.events.len(), 2);
        // Conditional header was sent.
        let requests = mock.requests.borrow();
        assert!(requests[1]
            .headers
            .iter()
            .any(|(k, v)| k == "If-None-Match" && v == "\"v1\""));
    }

    #[test]
    fn cross_origin_redirect_refused_and_failure_keeps_events() {
        let mock = MockTransport {
            responses: RefCell::new(vec![response(
                302,
                vec![("Location".into(), "https://evil.example.net/x.ics".into())],
                "",
            )]),
            requests: RefCell::new(Vec::new()),
        };
        let mut sub =
            WebCalSubscription::new("webcal-1", "Holidays", "https://example.com/h.ics").unwrap();
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("webcal-1", "Holidays", "#3366cc"));
        let err = refresh_subscription(&mock, &mut sub, &mut store, "#3366cc", 10).unwrap_err();
        assert!(err.contains("another origin"), "{err}");
        assert_eq!(sub.last_error, err);
        assert_eq!(store.calendars.len(), 1);
    }

    #[test]
    fn serialize_round_trip_and_remove() {
        let mut sub =
            WebCalSubscription::new("webcal-1", "Team\tCal", "webcal://example.com/t.ics").unwrap();
        sub.etag = Some("\"v9\"".into());
        sub.last_sync_unix = Some(123);
        let text = WebCalSubscription::serialize_all(std::slice::from_ref(&sub));
        let parsed = WebCalSubscription::parse_all(&text);
        assert_eq!(parsed, vec![sub]);

        let mut subs = parsed;
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("webcal-1", "Team", "#3366cc"));
        assert!(remove_subscription(&mut subs, &mut store, "webcal-1"));
        assert!(subs.is_empty() && store.calendars.is_empty());
        assert!(!remove_subscription(&mut subs, &mut store, "webcal-1"));
    }
    #[test]
    fn proof59_hostile_url_redirect_and_store() {
        for bad in [
            "https://exa_mple..com/cal.ics",
            "https://example.com:0/cal.ics",
            "https://example.com:0443/cal.ics",
            "https://[::1/cal.ics",
            "https://example.com\\@evil.example/cal.ics",
            "https://example.com/\\evil.ics",
            "https://exam\u{202e}ple.com/cal.ics",
            "https://-example.com/cal.ics",
            "https://example-.com/cal.ics",
            "https://example.com./cal.ics",
        ] {
            assert!(normalize_feed_url(bad).is_err(), "{bad}");
        }
        let cur = parse_feed_url("https://example.com/a/b.ics?x=1").unwrap();
        for bad in [
            "//evil.example/x.ics",
            "/\\evil.example/x.ics",
            "/x.ics#frag",
            "/x y.ics",
        ] {
            assert!(resolve_redirect(&cur, bad).is_err(), "{bad}");
        }
        assert_eq!(
            resolve_redirect(&cur, "c.ics").unwrap().path_and_query,
            "/a/c.ics"
        );
        assert_eq!(
            resolve_redirect(&cur, "?y=2").unwrap().path_and_query,
            "/a/b.ics?y=2"
        );
        // Duplicate/empty/non-canonical store rows: first valid wins, rest dropped.
        let row = |id: &str, refresh: &str, last: &str, etag: &str| {
            format!("{id}\tN\thttps://example.com/t.ics\t{etag}\t\t{refresh}\t{last}\t\t0")
        };
        let text = [
            row("a", "3600", "123", ""),
            row("a", "300", "999", ""),
            row("", "3600", "1", ""),
            row("b", "+3600", "1", ""),
            row("c", "03600", "1", ""),
            row("d", "3600", "-1", ""),
            row("e", "3600", "9223372036854775807", ""),
            row("f", "3600", "1", "%0DInjected: x"),
        ]
        .join("\n");
        let parsed = WebCalSubscription::parse_all(&text);
        assert_eq!(
            parsed
                .iter()
                .map(|s| s.calendar_id.as_str())
                .collect::<Vec<_>>(),
            ["a", "e"]
        );
        assert!(!parsed[1].due(i64::MAX)); // saturating, no overflow panic/wrap
        assert_eq!(parsed[1].next_due_unix(), Some(i64::MAX));
        // Refresh hint only in calendar header, first declaration authoritative.
        assert_eq!(
            feed_refresh_hint("BEGIN:VCALENDAR\nBEGIN:VEVENT\nREFRESH-INTERVAL:P1D\nEND:VEVENT\n"),
            None
        );
        assert_eq!(
            feed_refresh_hint("BEGIN:VCALENDAR\nREFRESH-INTERVAL:bogus\nREFRESH-INTERVAL:P1D\n"),
            None
        );
    }

    #[test]
    fn proof101_webcal_canonical_extended_format_set() {
        for c in [
            '\u{034f}',
            '\u{180b}',
            '\u{180f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e0100}',
        ] {
            assert!(is_invisible(c), "U+{:04X}", c as u32);
        }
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
            assert!(is_invisible(c), "{c:?}");
        }
    }
}
