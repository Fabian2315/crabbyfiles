//! CalDAV (RFC 4791) + WebDAV sync (RFC 6578) protocol layer.
//!
//! This is the transport-independent core: request construction
//! (discovery PROPFINDs, calendar-query / sync-collection /
//! calendar-multiget REPORTs, conditional PUT/DELETE), multistatus
//! response parsing, and the local-vs-remote sync planner. It does
//! no network I/O itself — the host supplies an HTTPS transport
//! (suite TLS stack) and credentials from the vault, executes the
//! [`CalDavRequest`]s in order, and feeds responses back. That split
//! keeps credentials out of this crate, makes every byte of the
//! protocol unit-testable offline, and is honest about what is not
//! here yet: no live server has been talked to by this code, and
//! OAuth (Google/iCloud app passwords vs. bearer) is a host concern.
//!
//! Safety rules baked in:
//! - Server URLs must be HTTPS (plain HTTP only for loopback, for
//!   local test servers), and must not embed credentials.
//! - Writes are always conditional: PUT carries `If-Match` (update)
//!   or `If-None-Match: *` (create), DELETE carries `If-Match` when
//!   an ETag is known. A 412 therefore means "someone else changed
//!   it" and surfaces as a conflict, never a silent overwrite.
//! - The planner never deletes on both-sides-changed: that is a
//!   [`SyncAction::Conflict`] for the user to resolve.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalDavError(pub String);
impl fmt::Display for CalDavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CalDAV: {}", self.0)
    }
}
impl std::error::Error for CalDavError {}
type Result<T> = std::result::Result<T, CalDavError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(CalDavError(m.into()))
}

// ------------------------------------------------------------------ URL

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// Path, always starting and ending with `/` for collections.
    pub path: String,
}

impl ServerUrl {
    pub fn parse(raw: &str) -> Result<ServerUrl> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| CalDavError("server URL needs a scheme".into()))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return err(format!("unsupported scheme {scheme:?}"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return err("credentials must not be embedded in the server URL");
        }
        if authority.is_empty() || authority.contains(char::is_whitespace) {
            return err("server URL has no host");
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (
                h.to_string(),
                Some(
                    p.parse::<u16>()
                        .map_err(|_| CalDavError("bad port".into()))?,
                ),
            ),
            _ => (authority.to_string(), None),
        };
        let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        if scheme == "http" && !loopback {
            return err("CalDAV requires HTTPS (plain HTTP only for loopback test servers)");
        }
        let mut path = path.to_string();
        if path.contains(['?', '#']) {
            return err("server URL must not carry a query or fragment");
        }
        if !path.ends_with('/') {
            path.push('/');
        }
        Ok(ServerUrl {
            scheme,
            host,
            port,
            path,
        })
    }

    pub fn origin(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.host, p),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }
    pub fn collection_url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }
    /// Resolve a server-returned href (absolute URL or absolute path)
    /// against this origin. Hrefs pointing at another origin are
    /// rejected: a hostile/compromised server must not redirect our
    /// authenticated requests elsewhere.
    pub fn resolve_href(&self, href: &str) -> Result<String> {
        let href = href.trim();
        if let Some(rest) = href.strip_prefix(&format!("{}://", self.scheme)) {
            let authority = rest.split('/').next().unwrap_or("");
            let mine = match self.port {
                Some(p) => format!("{}:{}", self.host, p),
                None => self.host.clone(),
            };
            if authority != mine {
                return err(format!("href points at another origin: {href}"));
            }
            Ok(href.to_string())
        } else if href.starts_with('/') {
            Ok(format!("{}{}", self.origin(), href))
        } else if href.contains("://") {
            err(format!("href points at another origin: {href}"))
        } else {
            Ok(format!("{}{}", self.collection_url(), href))
        }
    }
}

// -------------------------------------------------------------- requests

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalDavRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_request(
    method: &'static str,
    url: String,
    depth: Option<&str>,
    body: String,
) -> CalDavRequest {
    let mut headers = vec![(
        "Content-Type".into(),
        "application/xml; charset=utf-8".into(),
    )];
    if let Some(d) = depth {
        headers.push(("Depth".into(), d.into()));
    }
    CalDavRequest {
        method,
        url,
        headers,
        body,
    }
}

/// Step 1 of discovery (RFC 4791 §6.2): current-user-principal.
pub fn principal_discovery_request(base: &ServerUrl) -> CalDavRequest {
    xml_request(
        "PROPFIND",
        base.collection_url(),
        Some("0"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\"><d:prop><d:current-user-principal/></d:prop></d:propfind>"
            .into(),
    )
}

/// Step 2: calendar-home-set on the principal, plus display name.
pub fn calendar_home_request(principal_url: String) -> CalDavRequest {
    xml_request(
        "PROPFIND",
        principal_url,
        Some("0"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
         <d:prop><c:calendar-home-set/><d:displayname/></d:prop></d:propfind>"
            .into(),
    )
}

/// Step 3: list calendars under the home set (Depth 1), asking for
/// the properties the UI needs and the sync token for RFC 6578.
pub fn calendar_list_request(home_url: String) -> CalDavRequest {
    xml_request(
        "PROPFIND",
        home_url,
        Some("1"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" \
         xmlns:cs=\"http://calendarserver.org/ns/\">\
         <d:prop><d:resourcetype/><d:displayname/><c:supported-calendar-component-set/>\
         <cs:getctag/><d:sync-token/></d:prop></d:propfind>"
            .into(),
    )
}

/// Full listing of one calendar: href + ETag for every VEVENT,
/// optionally bounded by a UTC time range (`20261216T000000Z` form).
pub fn calendar_query_request(
    calendar_url: String,
    range_utc: Option<(&str, &str)>,
) -> CalDavRequest {
    let range = match range_utc {
        Some((start, end)) => format!(
            "<c:time-range start=\"{}\" end=\"{}\"/>",
            xml_escape(start),
            xml_escape(end)
        ),
        None => String::new(),
    };
    xml_request(
        "REPORT",
        calendar_url,
        Some("1"),
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
             <d:prop><d:getetag/></d:prop>\
             <c:filter><c:comp-filter name=\"VCALENDAR\">\
             <c:comp-filter name=\"VEVENT\">{range}</c:comp-filter>\
             </c:comp-filter></c:filter></c:calendar-query>"
        ),
    )
}

/// Full listing of one component type (`VTODO` / `VJOURNAL`,
/// Leap-27): href + ETag for every member of that type. The
/// VEVENT calendar-query cannot see tasks/journal, so a full
/// round that syncs components asks for each type explicitly.
/// Any other component name is refused by construction (the
/// caller passes a fixed literal; this builder validates).
pub fn calendar_component_query_request(
    calendar_url: String,
    component: &str,
) -> Result<CalDavRequest> {
    if !matches!(component, "VTODO" | "VJOURNAL") {
        return err(format!("unsupported component query {component}"));
    }
    Ok(xml_request(
        "REPORT",
        calendar_url,
        Some("1"),
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
             <d:prop><d:getetag/><d:getcontenttype/></d:prop>\
             <c:filter><c:comp-filter name=\"VCALENDAR\">\
             <c:comp-filter name=\"{component}\"/>\
             </c:comp-filter></c:filter></c:calendar-query>"
        ),
    ))
}

/// Collection properties (Leap-27): sync token, CTag, and the
/// supported-calendar-component-set that gates whether
/// VTODO/VJOURNAL uploads are even attempted.
pub fn calendar_props_request(calendar_url: String) -> CalDavRequest {
    xml_request(
        "PROPFIND",
        calendar_url,
        Some("0"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" \
         xmlns:cs=\"http://calendarserver.org/ns/\"><d:prop><d:resourcetype/>\
         <d:displayname/><cs:getctag/><d:sync-token/>\
         <c:supported-calendar-component-set/></d:prop></d:propfind>"
            .into(),
    )
}

/// Incremental sync (RFC 6578): changes since `sync_token`
/// (empty token = initial sync, i.e. every member). Deleted
/// resources come back as 404 responses inside the multistatus.
/// Unlike calendar-query there is no component filter, so the
/// reply can also carry VTODO/VJOURNAL members and attachments;
/// `getcontenttype` lets the caller skip non-calendar members
/// without downloading them.
pub fn sync_collection_request(calendar_url: String, sync_token: &str) -> CalDavRequest {
    xml_request(
        "REPORT",
        calendar_url,
        Some("1"),
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <d:sync-collection xmlns:d=\"DAV:\">\
             <d:sync-token>{}</d:sync-token><d:sync-level>1</d:sync-level>\
             <d:prop><d:getetag/><d:getcontenttype/></d:prop></d:sync-collection>",
            xml_escape(sync_token)
        ),
    )
}

/// Current RFC 6578 sync token of one calendar collection
/// (PROPFIND Depth 0). Used to obtain a token when a round falls
/// back to a full calendar-query listing: capture the token
/// *before* the listing, so anything that changes in between is
/// replayed by the next incremental round instead of skipped.
pub fn calendar_sync_token_request(calendar_url: String) -> CalDavRequest {
    xml_request(
        "PROPFIND",
        calendar_url,
        Some("0"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\"><d:prop><d:sync-token/></d:prop></d:propfind>"
            .into(),
    )
}

/// Fetch the ICS bodies for specific hrefs in one round trip.
pub fn calendar_multiget_request(calendar_url: String, hrefs: &[String]) -> CalDavRequest {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <c:calendar-multiget xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
         <d:prop><d:getetag/><c:calendar-data/></d:prop>",
    );
    for href in hrefs {
        body.push_str(&format!("<d:href>{}</d:href>", xml_escape(href)));
    }
    body.push_str("</c:calendar-multiget>");
    xml_request("REPORT", calendar_url, Some("1"), body)
}

/// Resource file name for an event UID: `<uid>.ics` with anything
/// outside the unreserved set percent-encoded, so UIDs containing
/// `/`, `@`, spaces etc. cannot escape the collection.
pub fn resource_name_for_uid(uid: &str) -> String {
    let mut out = String::new();
    for b in uid.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    if out.is_empty() {
        out.push_str("event");
    }
    out.push_str(".ics");
    out
}

/// Conditional PUT of one event's ICS. `etag: None` = create-only.
pub fn put_event_request(
    calendar_url: &str,
    uid: &str,
    ics: &str,
    etag: Option<&str>,
) -> CalDavRequest {
    let url = format!(
        "{}{}",
        calendar_url.trim_end_matches('/'),
        format!("/{}", resource_name_for_uid(uid))
    );
    let condition = match etag {
        Some(e) => ("If-Match".into(), e.to_string()),
        None => ("If-None-Match".into(), "*".into()),
    };
    CalDavRequest {
        method: "PUT",
        url,
        headers: vec![
            ("Content-Type".into(), "text/calendar; charset=utf-8".into()),
            condition,
        ],
        body: ics.to_string(),
    }
}

/// Conditional PUT to an existing resource href (updates must
/// go to the href the server gave us, not a reconstructed
/// name). `etag: None` = create-only.
pub fn put_event_request_to(href_url: String, ics: &str, etag: Option<&str>) -> CalDavRequest {
    let condition = match etag {
        Some(e) => ("If-Match".into(), e.to_string()),
        None => ("If-None-Match".into(), "*".into()),
    };
    CalDavRequest {
        method: "PUT",
        url: href_url,
        headers: vec![
            ("Content-Type".into(), "text/calendar; charset=utf-8".into()),
            condition,
        ],
        body: ics.to_string(),
    }
}

pub fn delete_event_request(href_url: String, etag: Option<&str>) -> CalDavRequest {
    let headers = etag
        .map(|e| vec![("If-Match".into(), e.to_string())])
        .unwrap_or_default();
    CalDavRequest {
        method: "DELETE",
        url: href_url,
        headers,
        body: String::new(),
    }
}

/// HTTP Basic authorization value. The host owns the password and
/// should prefer app passwords / bearer where the provider allows;
/// this exists for the many CalDAV servers that only do Basic.
pub fn basic_auth_header(user: &str, password: &str) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let raw = format!("{user}:{password}");
    let bytes = raw.as_bytes();
    let mut out = String::from("Basic ");
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ------------------------------------------------------------- responses

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseClass {
    Ok,
    MultiStatus,
    AuthFailed,
    NotFound,
    /// 412: conditional write lost the race -> conflict, re-sync.
    PreconditionFailed,
    /// 429 / 5xx: retry later with backoff.
    Retryable,
    Other(u16),
}

pub fn classify_status(status: u16) -> ResponseClass {
    match status {
        200..=204 => ResponseClass::Ok,
        207 => ResponseClass::MultiStatus,
        401 | 403 => ResponseClass::AuthFailed,
        404 | 410 => ResponseClass::NotFound,
        412 => ResponseClass::PreconditionFailed,
        429 | 500..=599 => ResponseClass::Retryable,
        other => ResponseClass::Other(other),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteResource {
    pub href: String,
    pub etag: Option<String>,
    /// ICS body when the response carried calendar-data.
    pub calendar_data: Option<String>,
    /// True for sync-collection tombstones (404 in multistatus).
    pub deleted: bool,
    pub display_name: Option<String>,
    pub is_calendar: bool,
    /// `getcontenttype` when the server reported it (sync-collection
    /// members can be attachments, not just calendar objects).
    pub content_type: Option<String>,
    pub sync_token: Option<String>,
    pub ctag: Option<String>,
    /// `supported-calendar-component-set` names (Leap-27),
    /// e.g. `["VEVENT", "VTODO"]`; empty when unreported.
    pub supported_components: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiStatus {
    pub resources: Vec<RemoteResource>,
    /// RFC 6578 truncation: the server limited the result set
    /// (`DAV:number-of-matches-within-limits`, usually with a 507
    /// status for the collection). The resource list is partial
    /// and the sync token must not be trusted as covering it.
    pub truncated: bool,
    /// Top-level sync-token (RFC 6578), when present.
    pub sync_token: Option<String>,
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let entity = &tail[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Some(c) = u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(c);
                }
            }
            _ if entity.starts_with('#') => {
                if let Some(c) = entity[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(c);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Local name of a possibly-prefixed tag (`d:href` -> `href`).
fn local_name(tag: &str) -> &str {
    tag.rsplit(':').next().unwrap_or(tag)
}

/// Extract text of every element with the given local name, in
/// order. Deliberately a small tolerant scanner, not a general XML
/// parser: CalDAV multistatus bodies are machine-generated, and we
/// only need href/getetag/displayname/sync-token/getctag/
/// calendar-data/status text plus resourcetype/calendar presence.
/// CDATA is unwrapped; entities are decoded (calendar-data arrives
/// entity-escaped from most servers).
fn element_texts(xml: &str, want: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    loop {
        let Some(lt) = rest.find('<') else { break };
        let tail = &rest[lt..];
        if tail.starts_with("<!--") {
            match tail.find("-->") {
                Some(end) => rest = &tail[end + 3..],
                None => break,
            }
            continue;
        }
        let Some(gt) = tail.find('>') else { break };
        let tag_inner = tail[1..gt].trim();
        let self_closing = tag_inner.ends_with('/');
        let name = local_name(
            tag_inner
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or(""),
        );
        let after = &tail[gt + 1..];
        if name == want && !tag_inner.starts_with('/') {
            if self_closing {
                out.push(String::new());
                rest = after;
                continue;
            }
            if let Some(cdata) = after.strip_prefix("<![CDATA[") {
                if let Some(end) = cdata.find("]]>") {
                    out.push(cdata[..end].to_string());
                    rest = &cdata[end + 3..];
                    continue;
                }
            }
            // Text up to the matching close tag (nested markup in
            // calendar-data is not legal; href is a nested element
            // inside current-user-principal, handled by callers
            // searching for href directly).
            let close = format!("</");
            if let Some(end) = after.find(&close) {
                let text = &after[..end];
                if !text.contains('<') {
                    out.push(xml_unescape(text.trim()));
                }
                rest = &after[end..];
                continue;
            }
            break;
        }
        rest = after;
    }
    out
}

/// Component names from a `supported-calendar-component-set`
/// (`<c:comp name="VEVENT"/>` elements) inside one response
/// chunk. Bounded and de-duplicated; unknown names are kept
/// verbatim (uppercased) so the UI can show what the server
/// actually offers.
fn parse_supported_components(chunk: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = chunk;
    while let Some(lt) = rest.find('<') {
        let tail = &rest[lt..];
        let Some(gt) = tail.find('>') else { break };
        let inner = tail[1..gt].trim().trim_end_matches('/');
        let name = local_name(inner.split_whitespace().next().unwrap_or(""));
        if name == "comp" {
            if let Some(pos) = inner.find("name=") {
                let after = &inner[pos + 5..];
                let quote = after.chars().next().unwrap_or('"');
                if quote == '"' || quote == '\'' {
                    if let Some(end) = after[1..].find(quote) {
                        let comp = after[1..1 + end].trim().to_ascii_uppercase();
                        if !comp.is_empty()
                            && comp.len() <= 32
                            && comp.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                            && out.len() < 16
                            && !out.contains(&comp)
                        {
                            out.push(comp);
                        }
                    }
                }
            }
        }
        rest = &tail[gt + 1..];
    }
    out
}

/// Split a multistatus body into per-`<response>` chunks. The
/// top-level sync-token lives outside any response.
pub fn parse_multistatus(xml: &str) -> Result<MultiStatus> {
    if !xml.contains("multistatus") {
        return err("response is not a DAV multistatus document");
    }
    let mut out = MultiStatus {
        truncated: xml.contains("number-of-matches-within-limits"),
        ..MultiStatus::default()
    };
    // Response chunks: find each <...:response> ... </...:response>,
    // remembering spans so the collection-level sync-token (the one
    // outside every response) can be told apart from per-resource
    // sync-token properties wherever the server puts it.
    let mut chunks: Vec<&str> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut offset = 0usize;
    loop {
        let rest = &xml[offset..];
        let Some(start) = find_open_tag(rest, "response") else {
            break;
        };
        let after_open = &rest[start..];
        let Some(end_rel) = find_close_tag(after_open, "response") else {
            break;
        };
        chunks.push(&after_open[..end_rel]);
        spans.push((offset + start, offset + start + end_rel));
        offset += start + end_rel;
    }
    for chunk in &chunks {
        let href = element_texts(chunk, "href")
            .into_iter()
            .next()
            .unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        let status = element_texts(chunk, "status")
            .into_iter()
            .next()
            .unwrap_or_default();
        let deleted = status.contains(" 404") || status.contains(" 410");
        out.resources.push(RemoteResource {
            href,
            etag: element_texts(chunk, "getetag")
                .into_iter()
                .next()
                .filter(|s| !s.is_empty()),
            calendar_data: element_texts(chunk, "calendar-data").into_iter().next(),
            deleted,
            display_name: element_texts(chunk, "displayname")
                .into_iter()
                .next()
                .filter(|s| !s.is_empty()),
            is_calendar: chunk.contains(":calendar") && chunk.contains("resourcetype")
                || element_texts(chunk, "calendar").iter().any(|_| true)
                    && chunk.contains("resourcetype"),
            sync_token: element_texts(chunk, "sync-token")
                .into_iter()
                .next()
                .filter(|s| !s.is_empty()),
            ctag: element_texts(chunk, "getctag")
                .into_iter()
                .next()
                .filter(|s| !s.is_empty()),
            content_type: element_texts(chunk, "getcontenttype")
                .into_iter()
                .next()
                .filter(|s| !s.is_empty()),
            supported_components: parse_supported_components(chunk),
        });
    }
    // Top-level sync token: the sync-token outside every response
    // chunk. (A per-resource sync-token property, as calendar-list
    // replies carry, is not a collection token and must not be
    // adopted as one.)
    let mut outside = String::with_capacity(xml.len());
    let mut cursor = 0usize;
    for (span_start, span_end) in &spans {
        outside.push_str(&xml[cursor..*span_start]);
        cursor = *span_end;
    }
    outside.push_str(&xml[cursor..]);
    out.sync_token = element_texts(&outside, "sync-token")
        .into_iter()
        .next()
        .filter(|s| !s.is_empty());
    Ok(out)
}

fn find_open_tag(xml: &str, local: &str) -> Option<usize> {
    let mut rest = xml;
    let mut offset = 0;
    loop {
        let lt = rest.find('<')?;
        let tail = &rest[lt..];
        let gt = tail.find('>')?;
        let inner = tail[1..gt].trim();
        if !inner.starts_with('/') && !inner.starts_with('?') && !inner.starts_with('!') {
            let name = local_name(
                inner
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or(""),
            );
            if name == local {
                return Some(offset + lt);
            }
        }
        offset += lt + gt + 1;
        rest = &rest[lt + gt + 1..];
    }
}

fn find_close_tag(xml: &str, local: &str) -> Option<usize> {
    let mut rest = xml;
    let mut offset = 0;
    loop {
        let lt = rest.find("</")?;
        let tail = &rest[lt..];
        let gt = tail.find('>')?;
        let name = local_name(tail[2..gt].trim());
        if name == local {
            return Some(offset + lt + gt + 1);
        }
        offset += lt + gt + 1;
        rest = &rest[lt + gt + 1..];
    }
}

/// First href in a discovery response (principal / home-set).
pub fn first_href(xml: &str) -> Option<String> {
    element_texts(xml, "href")
        .into_iter()
        .next()
        .filter(|s| !s.is_empty())
}

// --------------------------------------------------------------- planner

/// Local sync state for one event. `etag` is the last server ETag we
/// saw for it (`None` = never uploaded); `dirty` = edited locally
/// since; `deleted` = tombstone awaiting propagation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalState {
    pub uid: String,
    pub href: Option<String>,
    pub etag: Option<String>,
    pub dirty: bool,
    pub deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncAction {
    /// PUT with If-None-Match (new) — uid.
    UploadNew(String),
    /// PUT with If-Match etag — (uid, href, etag).
    UploadUpdate(String, String, String),
    /// Fetch body via multiget — href.
    Download(String),
    /// Remote changed, we have a clean local copy: refetch — href.
    DownloadUpdate(String),
    /// DELETE on server — (uid, href, etag).
    DeleteRemote(String, String, Option<String>),
    /// Gone on server, clean locally: delete local copy — uid.
    DeleteLocal(String),
    /// Both sides changed (or delete vs. edit): user resolves — uid.
    Conflict(String),
    /// Local tombstone whose server copy is already gone (or was
    /// never uploaded): drop the sync state, nothing to send — uid.
    Forget(String),
    Unchanged(String),
}

/// Plan one sync round. `remote` is the full listing (calendar-query)
/// or, with `incremental = true`, only changes since the sync token
/// (absence then means "unchanged", not "deleted", unless the
/// resource is an explicit tombstone).
pub fn plan_sync(
    local: &[LocalState],
    remote: &[RemoteResource],
    incremental: bool,
) -> Vec<SyncAction> {
    let remote_by_href: BTreeMap<&str, &RemoteResource> =
        remote.iter().map(|r| (r.href.as_str(), r)).collect();
    let mut actions = Vec::new();
    let mut seen_remote: Vec<&str> = Vec::new();

    for l in local {
        let r = l
            .href
            .as_deref()
            .and_then(|h| remote_by_href.get(h).copied());
        if let Some(r) = r {
            seen_remote.push(r.href.as_str());
        }
        match (l.deleted, l.dirty, &l.etag, r) {
            // Local tombstone, server copy still there.
            (true, _, _, Some(r)) if !r.deleted => {
                if l.etag.is_some() && r.etag != l.etag {
                    actions.push(SyncAction::Conflict(l.uid.clone())); // delete vs remote edit
                } else {
                    actions.push(SyncAction::DeleteRemote(
                        l.uid.clone(),
                        r.href.clone(),
                        r.etag.clone(),
                    ));
                }
            }
            // Local tombstone, server copy already deleted too.
            (true, _, _, Some(_)) => actions.push(SyncAction::Forget(l.uid.clone())),
            // Local tombstone absent from the reply. Incremental:
            // absence means "unchanged since the token", so the
            // server copy still exists and the delete must still
            // propagate. Full listing: it is simply gone. A
            // tombstone that was never uploaded has nothing to
            // delete either way.
            (true, _, Some(_), None) if incremental => match (&l.href, &l.etag) {
                (Some(h), e) => actions.push(SyncAction::DeleteRemote(
                    l.uid.clone(),
                    h.clone(),
                    e.clone(),
                )),
                _ => actions.push(SyncAction::Forget(l.uid.clone())),
            },
            (true, _, _, None) => actions.push(SyncAction::Forget(l.uid.clone())),
            // Never uploaded. A tombstone at our href means the
            // server copy was deleted; recreate it.
            (false, _, None, None) => actions.push(SyncAction::UploadNew(l.uid.clone())),
            (false, _, None, Some(r)) if r.deleted => {
                actions.push(SyncAction::UploadNew(l.uid.clone()))
            }
            (false, _, None, Some(_)) => actions.push(SyncAction::Conflict(l.uid.clone())),
            // Uploaded before; remote missing.
            (false, true, Some(_), None) if !incremental => {
                actions.push(SyncAction::Conflict(l.uid.clone())) // edit vs remote delete
            }
            (false, false, Some(_), None) if !incremental => {
                actions.push(SyncAction::DeleteLocal(l.uid.clone()))
            }
            (false, true, Some(_), None) => {
                // Incremental: absence = unchanged remotely, push edit.
                match (&l.href, &l.etag) {
                    (Some(h), Some(e)) => actions.push(SyncAction::UploadUpdate(
                        l.uid.clone(),
                        h.clone(),
                        e.clone(),
                    )),
                    _ => actions.push(SyncAction::UploadNew(l.uid.clone())),
                }
            }
            (false, false, Some(_), None) => actions.push(SyncAction::Unchanged(l.uid.clone())),
            // Both present.
            (false, _, Some(local_etag), Some(r)) => {
                if r.deleted {
                    if l.dirty {
                        actions.push(SyncAction::Conflict(l.uid.clone()));
                    } else {
                        actions.push(SyncAction::DeleteLocal(l.uid.clone()));
                    }
                } else if r.etag.as_deref() == Some(local_etag.as_str()) {
                    if l.dirty {
                        actions.push(SyncAction::UploadUpdate(
                            l.uid.clone(),
                            r.href.clone(),
                            local_etag.clone(),
                        ));
                    } else {
                        actions.push(SyncAction::Unchanged(l.uid.clone()));
                    }
                } else if l.dirty {
                    actions.push(SyncAction::Conflict(l.uid.clone()));
                } else {
                    actions.push(SyncAction::DownloadUpdate(r.href.clone()));
                }
            }
        }
    }
    // Remote resources we have never seen. The collection itself
    // (some servers include it in sync-collection replies) and
    // non-calendar members (attachments) are not events.
    for r in remote {
        if seen_remote.contains(&r.href.as_str()) || r.deleted || r.is_calendar {
            continue;
        }
        if let Some(ct) = &r.content_type {
            let media = ct.split(';').next().unwrap_or("").trim();
            if !media.eq_ignore_ascii_case("text/calendar") {
                continue;
            }
        }
        actions.push(SyncAction::Download(r.href.clone()));
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        assert!(ServerUrl::parse("https://dav.example.com/calendars/me").is_ok());
        assert_eq!(
            ServerUrl::parse("https://dav.example.com/cal")
                .unwrap()
                .path,
            "/cal/"
        );
        assert!(ServerUrl::parse("http://dav.example.com/").is_err());
        assert!(ServerUrl::parse("http://localhost:8080/dav").is_ok());
        assert!(ServerUrl::parse("https://user:pass@dav.example.com/").is_err());
        assert!(ServerUrl::parse("ftp://dav.example.com/").is_err());
        let base = ServerUrl::parse("https://dav.example.com/dav/").unwrap();
        assert_eq!(
            base.resolve_href("/dav/cal/a.ics").unwrap(),
            "https://dav.example.com/dav/cal/a.ics"
        );
        assert!(base.resolve_href("https://evil.example/a.ics").is_err());
    }

    #[test]
    fn requests_are_conditional_and_escaped() {
        let put = put_event_request("https://d.example/cal/", "a/b@c d", "BEGIN:VCALENDAR", None);
        assert_eq!(put.url, "https://d.example/cal/a%2Fb%40c%20d.ics");
        assert!(put.headers.contains(&("If-None-Match".into(), "*".into())));
        let put2 = put_event_request("https://d.example/cal", "u1", "x", Some("\"e1\""));
        assert!(put2.headers.contains(&("If-Match".into(), "\"e1\"".into())));
        let q = calendar_query_request(
            "https://d.example/cal/".into(),
            Some(("20261201T000000Z", "20270101T000000Z")),
        );
        assert!(q.body.contains("time-range start=\"20261201T000000Z\""));
        let mg =
            calendar_multiget_request("https://d.example/cal/".into(), &["/cal/a&b.ics".into()]);
        assert!(mg.body.contains("/cal/a&amp;b.ics"));
        assert_eq!(basic_auth_header("user", "pass"), "Basic dXNlcjpwYXNz");
        assert_eq!(classify_status(412), ResponseClass::PreconditionFailed);
        assert_eq!(classify_status(503), ResponseClass::Retryable);
    }

    const MULTISTATUS: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:response><d:href>/dav/cal/</d:href><d:propstat><d:prop>
    <d:displayname>Personal</d:displayname>
    <d:resourcetype><d:collection/><c:calendar/></d:resourcetype>
    <d:sync-token>token-9</d:sync-token>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
  <d:response><d:href>/dav/cal/a.ics</d:href><d:propstat><d:prop>
    <d:getetag>"e-a"</d:getetag>
    <c:calendar-data>BEGIN:VCALENDAR&#13;
BEGIN:VEVENT
UID:a
SUMMARY:Tea &amp; biscuits
END:VEVENT
END:VCALENDAR</c:calendar-data>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
  <d:response><d:href>/dav/cal/gone.ics</d:href>
    <d:status>HTTP/1.1 404 Not Found</d:status></d:response>
  <d:sync-token>token-10</d:sync-token>
</d:multistatus>"#;

    #[test]
    fn multistatus_parse() {
        let ms = parse_multistatus(MULTISTATUS).unwrap();
        assert_eq!(ms.resources.len(), 3);
        assert!(ms.resources[0].is_calendar);
        assert_eq!(ms.resources[0].display_name.as_deref(), Some("Personal"));
        assert_eq!(ms.resources[1].etag.as_deref(), Some("\"e-a\""));
        assert!(ms.resources[1]
            .calendar_data
            .as_deref()
            .unwrap()
            .contains("Tea & biscuits"));
        assert!(ms.resources[2].deleted);
        assert_eq!(ms.sync_token.as_deref(), Some("token-10"));
        assert!(parse_multistatus("<html>nope</html>").is_err());
    }

    #[test]
    fn planner_matrix() {
        let local = vec![
            LocalState {
                uid: "new".into(),
                href: None,
                etag: None,
                dirty: true,
                deleted: false,
            },
            LocalState {
                uid: "clean".into(),
                href: Some("/c/clean.ics".into()),
                etag: Some("e1".into()),
                dirty: false,
                deleted: false,
            },
            LocalState {
                uid: "edited".into(),
                href: Some("/c/edited.ics".into()),
                etag: Some("e2".into()),
                dirty: true,
                deleted: false,
            },
            LocalState {
                uid: "both".into(),
                href: Some("/c/both.ics".into()),
                etag: Some("e3".into()),
                dirty: true,
                deleted: false,
            },
            LocalState {
                uid: "remote-edit".into(),
                href: Some("/c/re.ics".into()),
                etag: Some("e4".into()),
                dirty: false,
                deleted: false,
            },
            LocalState {
                uid: "gone".into(),
                href: Some("/c/gone.ics".into()),
                etag: Some("e5".into()),
                dirty: false,
                deleted: false,
            },
            LocalState {
                uid: "del".into(),
                href: Some("/c/del.ics".into()),
                etag: Some("e6".into()),
                dirty: false,
                deleted: true,
            },
        ];
        let remote = vec![
            RemoteResource {
                href: "/c/clean.ics".into(),
                etag: Some("e1".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/edited.ics".into(),
                etag: Some("e2".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/both.ics".into(),
                etag: Some("e3-remote".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/re.ics".into(),
                etag: Some("e4-remote".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/del.ics".into(),
                etag: Some("e6".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/stranger.ics".into(),
                etag: Some("e9".into()),
                ..Default::default()
            },
        ];
        let plan = plan_sync(&local, &remote, false);
        assert!(plan.contains(&SyncAction::UploadNew("new".into())));
        assert!(plan.contains(&SyncAction::Unchanged("clean".into())));
        assert!(plan.contains(&SyncAction::UploadUpdate(
            "edited".into(),
            "/c/edited.ics".into(),
            "e2".into()
        )));
        assert!(plan.contains(&SyncAction::Conflict("both".into())));
        assert!(plan.contains(&SyncAction::DownloadUpdate("/c/re.ics".into())));
        assert!(plan.contains(&SyncAction::DeleteLocal("gone".into())));
        assert!(plan.contains(&SyncAction::DeleteRemote(
            "del".into(),
            "/c/del.ics".into(),
            Some("e6".into())
        )));
        assert!(plan.contains(&SyncAction::Download("/c/stranger.ics".into())));
        // Incremental: absence is not deletion.
        let plan2 = plan_sync(&local[5..6], &[], true);
        assert_eq!(plan2, vec![SyncAction::Unchanged("gone".into())]);
    }
    #[test]
    fn planner_incremental_tombstones_and_recreate() {
        let tombstone = LocalState {
            uid: "del".into(),
            href: Some("/c/del.ics".into()),
            etag: Some("e6".into()),
            dirty: true,
            deleted: true,
        };
        // Incremental absence = unchanged on the server: the
        // delete still propagates, conditional on the known ETag.
        assert_eq!(
            plan_sync(std::slice::from_ref(&tombstone), &[], true),
            vec![SyncAction::DeleteRemote(
                "del".into(),
                "/c/del.ics".into(),
                Some("e6".into())
            )]
        );
        // Full-listing absence = already gone: forget the state.
        assert_eq!(
            plan_sync(std::slice::from_ref(&tombstone), &[], false),
            vec![SyncAction::Forget("del".into())]
        );
        // Both sides deleted: forget, do not re-delete.
        let remote_tombstone = vec![RemoteResource {
            href: "/c/del.ics".into(),
            deleted: true,
            ..Default::default()
        }];
        assert_eq!(
            plan_sync(std::slice::from_ref(&tombstone), &remote_tombstone, true),
            vec![SyncAction::Forget("del".into())]
        );
        // Never uploaded + server tombstone at our href: recreate.
        let fresh = LocalState {
            uid: "new".into(),
            href: Some("/c/new.ics".into()),
            etag: None,
            dirty: true,
            deleted: false,
        };
        let remote_gone = vec![RemoteResource {
            href: "/c/new.ics".into(),
            deleted: true,
            ..Default::default()
        }];
        assert_eq!(
            plan_sync(&[fresh], &remote_gone, true),
            vec![SyncAction::UploadNew("new".into())]
        );
        // Unseen non-calendar members are not downloads.
        let members = vec![
            RemoteResource {
                href: "/c/photo.png".into(),
                etag: Some("p1".into()),
                content_type: Some("image/png".into()),
                ..Default::default()
            },
            RemoteResource {
                href: "/c/".into(),
                is_calendar: true,
                ..Default::default()
            },
            RemoteResource {
                href: "/c/real.ics".into(),
                etag: Some("r1".into()),
                content_type: Some("text/calendar; charset=utf-8".into()),
                ..Default::default()
            },
        ];
        assert_eq!(
            plan_sync(&[], &members, true),
            vec![SyncAction::Download("/c/real.ics".into())]
        );
    }

    #[test]
    fn multistatus_token_placement_truncation_and_content_type() {
        // Collection token before the responses; a per-resource
        // sync-token property must not be adopted as the
        // collection token.
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:sync-token>tok-top</d:sync-token>
  <d:response><d:href>/cal/a.ics</d:href><d:propstat><d:prop>
    <d:getetag>"e-a"</d:getetag><d:getcontenttype>text/calendar</d:getcontenttype>
    <d:sync-token>tok-resource</d:sync-token>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>"#;
        let ms = parse_multistatus(xml).unwrap();
        assert_eq!(ms.sync_token.as_deref(), Some("tok-top"));
        assert_eq!(ms.resources[0].sync_token.as_deref(), Some("tok-resource"));
        assert_eq!(
            ms.resources[0].content_type.as_deref(),
            Some("text/calendar")
        );
        assert!(!ms.truncated);
        // No collection token at all: None, not the resource's.
        let xml = xml.replace("<d:sync-token>tok-top</d:sync-token>", "");
        assert_eq!(parse_multistatus(&xml).unwrap().sync_token, None);
        // Truncation marker.
        let xml = r#"<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/cal/</d:href>
    <d:status>HTTP/1.1 507 Insufficient Storage</d:status>
    <d:error><d:number-of-matches-within-limits/></d:error>
  </d:response>
  <d:sync-token>tok-partial</d:sync-token>
</d:multistatus>"#;
        assert!(parse_multistatus(xml).unwrap().truncated);
        // Request shapes.
        let req = sync_collection_request("https://d.example/cal/".into(), "t&<1>");
        assert!(req
            .body
            .contains("<d:sync-token>t&amp;&lt;1&gt;</d:sync-token>"));
        assert!(req.body.contains("getcontenttype"));
        let req = calendar_sync_token_request("https://d.example/cal/".into());
        assert_eq!(req.method, "PROPFIND");
        assert!(req.headers.contains(&("Depth".into(), "0".into())));
    }
}
