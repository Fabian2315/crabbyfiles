//! CalDAV scheduling (Leap-28, RFC 6638): the server-side
//! scheduling surface that sits beside plain CalDAV sync —
//! schedule inbox/outbox discovery on the principal,
//! `freebusy-query` REPORTs against the outbox, iTIP
//! delivery by POST to the outbox with per-recipient
//! `schedule-response` parsing, and schedule-inbox listing
//! so invitations other clients sent can be reviewed.
//!
//! Safety rules, same as the rest of CalDAV here:
//! - HTTPS only (loopback HTTP for tests), every
//!   server-returned href resolved against the configured
//!   origin and refused when it points elsewhere, so an
//!   authenticated request can never be redirected off-host.
//! - The Authorization value is supplied per call by the
//!   GUI session and is never stored, logged, or included
//!   in any report this module returns.
//! - Posting an iTIP message to the outbox sends mail-like
//!   invitations to real people, so the runner requires an
//!   explicit `confirmed` flag; planning/parsing never sends.
//! - A free/busy answer is what the server chose to reveal;
//!   "no busy periods" is reported as exactly that, never as
//!   proof a person is free, and request-status failures are
//!   named per recipient instead of collapsed into success.

use crate::caldav::{parse_multistatus, CalDavRequest, ServerUrl};
use crate::caldav_sync::CalDavTransport;
use crate::datetime::DateTime;
use crate::scheduling::{parse_freebusy, BusyPeriod};

pub const MAX_SCHEDULE_RECIPIENTS: usize = 64;
pub const MAX_SCHEDULE_INBOX_ITEMS: usize = 200;
pub const MAX_SCHEDULE_XML_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduleDiscovery {
    pub inbox_url: Option<String>,
    pub outbox_url: Option<String>,
    pub default_calendar_url: Option<String>,
    pub user_addresses: Vec<String>,
    pub user_type: Option<String>,
    /// `calendar-auto-schedule` in the DAV OPTIONS header:
    /// the server delivers iTIP itself when events change.
    pub auto_schedule: bool,
    pub warnings: Vec<String>,
}

impl ScheduleDiscovery {
    pub fn supports_scheduling(&self) -> bool {
        self.inbox_url.is_some() && self.outbox_url.is_some()
    }
    pub fn summary(&self) -> String {
        if self.supports_scheduling() {
            format!(
                "CalDAV scheduling available (inbox + outbox{}; {} user address(es))",
                if self.auto_schedule {
                    ", server auto-schedules"
                } else {
                    ""
                },
                self.user_addresses.len()
            )
        } else {
            "CalDAV scheduling not offered by this server (no schedule inbox/outbox)".into()
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Text of every element with this local name (namespace
/// prefix ignored), entities decoded, CDATA unwrapped.
/// Deliberately the same tolerant scanner style as caldav.rs.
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
        let inner = tail[1..gt].trim();
        let self_closing = inner.ends_with('/');
        let name = inner
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .rsplit(':')
            .next()
            .unwrap_or("");
        if name == want && !inner.starts_with('/') && !self_closing {
            let after = &tail[gt + 1..];
            // Find the matching close tag (same local name).
            let mut depth = 1usize;
            let mut scan = after;
            let mut content_end = None;
            loop {
                let Some(clt) = scan.find('<') else { break };
                let ctail = &scan[clt..];
                let Some(cgt) = ctail.find('>') else { break };
                let cinner = ctail[1..cgt].trim();
                let cname = cinner
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .rsplit(':')
                    .next()
                    .unwrap_or("");
                if cname == want {
                    if cinner.starts_with('/') {
                        depth -= 1;
                        if depth == 0 {
                            content_end = Some(after.len() - scan.len() + clt);
                            break;
                        }
                    } else if !cinner.ends_with('/') {
                        depth += 1;
                    }
                }
                scan = &scan[clt + cgt + 1..];
            }
            if let Some(end) = content_end {
                out.push(decode_xml_text(&after[..end]));
                rest = &after[end..];
                continue;
            }
        }
        rest = &tail[gt + 1..];
    }
    out
}

fn decode_xml_text(raw: &str) -> String {
    let mut text = raw.trim().to_string();
    if let Some(stripped) = text
        .strip_prefix("<![CDATA[")
        .and_then(|t| t.strip_suffix("]]>"))
    {
        text = stripped.to_string();
    }
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#13;", "\r")
        .replace("&#10;", "\n")
        .replace("&amp;", "&")
}

/// PROPFIND on the principal for the RFC 6638 scheduling
/// properties.
pub fn schedule_discovery_request(principal_url: String) -> CalDavRequest {
    CalDavRequest {
        method: "PROPFIND",
        url: principal_url,
        headers: vec![
            ("Depth".into(), "0".into()),
            (
                "Content-Type".into(),
                "application/xml; charset=utf-8".into(),
            ),
        ],
        body: concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            "<D:propfind xmlns:D=\"DAV:\" ",
            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\">",
            "<D:prop>",
            "<C:schedule-inbox-URL/><C:schedule-outbox-URL/>",
            "<C:schedule-default-calendar-URL/>",
            "<C:calendar-user-address-set/>",
            "<C:calendar-user-type/>",
            "</D:prop></D:propfind>"
        )
        .to_string(),
    }
}

/// Parse a scheduling discovery PROPFIND reply. Hrefs are
/// resolved against `base` and cross-origin ones refused
/// with a warning (never followed with credentials).
pub fn parse_schedule_discovery(
    xml: &str,
    base: &ServerUrl,
    dav_options_header: Option<&str>,
) -> ScheduleDiscovery {
    let mut discovery = ScheduleDiscovery {
        auto_schedule: dav_options_header
            .map(|h| {
                h.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("calendar-auto-schedule"))
            })
            .unwrap_or(false),
        ..ScheduleDiscovery::default()
    };
    if xml.len() > MAX_SCHEDULE_XML_BYTES {
        discovery
            .warnings
            .push("discovery reply exceeds the size cap; ignored".into());
        return discovery;
    }
    let resolve = |discovery: &mut ScheduleDiscovery, element: &str| -> Option<String> {
        // The property wraps an <href>; take the first href
        // inside the property element's text when present,
        // else scan the raw reply section.
        for chunk in element_chunks(xml, element) {
            if let Some(href) = element_texts(&chunk, "href").into_iter().next() {
                let href = href.trim().to_string();
                if href.is_empty() {
                    continue;
                }
                return match base.resolve_href(&href) {
                    Ok(url) => Some(url),
                    Err(e) => {
                        discovery.warnings.push(format!("{element} refused: {e}"));
                        None
                    }
                };
            }
        }
        None
    };
    discovery.inbox_url = resolve(&mut discovery, "schedule-inbox-URL");
    discovery.outbox_url = resolve(&mut discovery, "schedule-outbox-URL");
    discovery.default_calendar_url = resolve(&mut discovery, "schedule-default-calendar-URL");
    for chunk in element_chunks(xml, "calendar-user-address-set") {
        for href in element_texts(&chunk, "href") {
            let href = href.trim().to_string();
            if !href.is_empty()
                && discovery.user_addresses.len() < MAX_SCHEDULE_RECIPIENTS
                && !discovery.user_addresses.contains(&href)
            {
                discovery.user_addresses.push(href);
            }
        }
    }
    discovery.user_type = element_texts(xml, "calendar-user-type")
        .into_iter()
        .next()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    discovery
}

/// Raw XML chunks for each element with this local name
/// (including nested markup), for href extraction.
fn element_chunks(xml: &str, want: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    loop {
        let Some(lt) = rest.find('<') else { break };
        let tail = &rest[lt..];
        let Some(gt) = tail.find('>') else { break };
        let inner = tail[1..gt].trim();
        let name = inner
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .rsplit(':')
            .next()
            .unwrap_or("");
        if name == want && !inner.starts_with('/') && !inner.ends_with('/') {
            // Find matching close by depth on the same name.
            let after = &tail[gt + 1..];
            let mut depth = 1usize;
            let mut scan = after;
            let mut end = None;
            loop {
                let Some(clt) = scan.find('<') else { break };
                let ctail = &scan[clt..];
                let Some(cgt) = ctail.find('>') else { break };
                let cinner = ctail[1..cgt].trim();
                let cname = cinner
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .rsplit(':')
                    .next()
                    .unwrap_or("");
                if cname == want {
                    if cinner.starts_with('/') {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(after.len() - scan.len() + clt);
                            break;
                        }
                    } else if !cinner.ends_with('/') {
                        depth += 1;
                    }
                }
                scan = &scan[clt + cgt + 1..];
            }
            if let Some(end) = end {
                out.push(after[..end].to_string());
                rest = &after[end..];
                continue;
            }
        }
        rest = &tail[gt + 1..];
    }
    out
}

fn ics_utc(dt: DateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

/// Build the VFREEBUSY `METHOD:REQUEST` body for a
/// freebusy-query REPORT (RFC 6638 section 6.2).
pub fn freebusy_query_ics(
    organizer: &str,
    attendees: &[String],
    start_utc: DateTime,
    end_utc: DateTime,
    dtstamp_utc: DateTime,
    uid: &str,
) -> Result<String, String> {
    if attendees.is_empty() {
        return Err("free/busy query needs at least one attendee".into());
    }
    if attendees.len() > MAX_SCHEDULE_RECIPIENTS {
        return Err("too many free/busy attendees".into());
    }
    if end_utc <= start_utc {
        return Err("free/busy window ends before it starts".into());
    }
    let clean = |s: &str| {
        s.trim()
            .trim_start_matches("mailto:")
            .chars()
            .filter(|c| !c.is_control() && *c != ';' && *c != ',')
            .collect::<String>()
    };
    let organizer = clean(organizer);
    if !organizer.contains('@') {
        return Err("free/busy organizer must be an email address".into());
    }
    let mut out = String::new();
    out.push_str("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Calendar//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\n");
    out.push_str(&format!("UID:{}\r\n", clean(uid)));
    out.push_str(&format!("DTSTAMP:{}\r\n", ics_utc(dtstamp_utc)));
    out.push_str(&format!("DTSTART:{}\r\n", ics_utc(start_utc)));
    out.push_str(&format!("DTEND:{}\r\n", ics_utc(end_utc)));
    out.push_str(&format!("ORGANIZER:mailto:{organizer}\r\n"));
    for attendee in attendees {
        let attendee = clean(attendee);
        if !attendee.contains('@') {
            return Err(format!("attendee {attendee:?} is not an email address"));
        }
        out.push_str(&format!("ATTENDEE:mailto:{attendee}\r\n"));
    }
    out.push_str("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    Ok(out)
}

/// The RFC 6638 freebusy-query is a POST of the VFREEBUSY
/// object to the outbox with `Originator`/`Recipient`
/// headers; this builds that request.
pub fn freebusy_post_request(
    outbox_url: String,
    organizer: &str,
    attendees: &[String],
    ics: &str,
) -> CalDavRequest {
    let mut headers = vec![
        (
            "Content-Type".into(),
            "text/calendar; charset=utf-8; method=REQUEST".into(),
        ),
        (
            "Originator".into(),
            format!("mailto:{}", organizer.trim().trim_start_matches("mailto:")),
        ),
    ];
    for attendee in attendees.iter().take(MAX_SCHEDULE_RECIPIENTS) {
        headers.push((
            "Recipient".into(),
            format!("mailto:{}", attendee.trim().trim_start_matches("mailto:")),
        ));
    }
    CalDavRequest {
        method: "POST",
        url: outbox_url,
        headers,
        body: ics.to_string(),
    }
}

/// iTIP delivery POST to the schedule outbox (RFC 6638
/// section 6.1). Sending requires confirmation in the runner.
pub fn itip_post_request(
    outbox_url: String,
    organizer: &str,
    recipients: &[String],
    method: &str,
    ics: &str,
) -> Result<CalDavRequest, String> {
    let method = method.trim().to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "REQUEST" | "REPLY" | "CANCEL" | "ADD" | "REFRESH" | "COUNTER" | "DECLINECOUNTER"
    ) {
        return Err(format!(
            "unsupported iTIP method {method:?} for outbox delivery"
        ));
    }
    if recipients.is_empty() || recipients.len() > MAX_SCHEDULE_RECIPIENTS {
        return Err("iTIP delivery needs 1..=64 recipients".into());
    }
    if !ics.contains("BEGIN:VCALENDAR") || ics.len() > MAX_SCHEDULE_XML_BYTES {
        return Err("iTIP payload is not a bounded VCALENDAR object".into());
    }
    let mut headers = vec![
        (
            "Content-Type".into(),
            format!("text/calendar; charset=utf-8; method={method}"),
        ),
        (
            "Originator".into(),
            format!("mailto:{}", organizer.trim().trim_start_matches("mailto:")),
        ),
    ];
    for recipient in recipients {
        headers.push((
            "Recipient".into(),
            format!("mailto:{}", recipient.trim().trim_start_matches("mailto:")),
        ));
    }
    Ok(CalDavRequest {
        method: "POST",
        url: outbox_url,
        headers,
        body: ics.to_string(),
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScheduleRecipientResult {
    pub recipient: String,
    pub request_status: String,
    /// 2.x success, 3.x invalid, 5.x failure (RFC 5546).
    pub success: bool,
    pub busy_periods: Vec<BusyPeriod>,
    pub calendar_data: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScheduleResponse {
    pub recipients: Vec<ScheduleRecipientResult>,
    pub warnings: Vec<String>,
}

impl ScheduleResponse {
    pub fn all_succeeded(&self) -> bool {
        !self.recipients.is_empty() && self.recipients.iter().all(|r| r.success)
    }
    pub fn summary(&self) -> String {
        let ok = self.recipients.iter().filter(|r| r.success).count();
        format!(
            "schedule response: {ok}/{} recipient(s) succeeded",
            self.recipients.len()
        )
    }
}

/// Parse a `C:schedule-response` document (freebusy-query
/// and iTIP POST replies share the shape).
pub fn parse_schedule_response(xml: &str) -> ScheduleResponse {
    let mut out = ScheduleResponse::default();
    if xml.len() > MAX_SCHEDULE_XML_BYTES {
        out.warnings
            .push("schedule response exceeds the size cap; ignored".into());
        return out;
    }
    for chunk in element_chunks(xml, "response") {
        if out.recipients.len() >= MAX_SCHEDULE_RECIPIENTS {
            out.warnings
                .push("recipient count cap reached; extras ignored".into());
            break;
        }
        let recipient = element_texts(&chunk, "recipient")
            .into_iter()
            .next()
            .map(|t| {
                // <C:recipient><D:href>mailto:..</D:href></C:recipient>
                let hrefs = element_texts(&t, "href");
                hrefs.into_iter().next().unwrap_or(t).trim().to_string()
            })
            .unwrap_or_default();
        // recipient text may itself contain markup when the
        // href was nested; recover from the raw chunk.
        let recipient = if recipient.contains('<') {
            element_chunks(&chunk, "recipient")
                .first()
                .and_then(|c| element_texts(c, "href").into_iter().next())
                .unwrap_or(recipient)
        } else {
            recipient
        };
        let request_status = element_texts(&chunk, "request-status")
            .into_iter()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let success = request_status.starts_with("2.");
        let calendar_data = element_chunks(&chunk, "calendar-data")
            .first()
            .map(|c| decode_xml_text(c))
            .filter(|t| !t.is_empty());
        let mut busy_periods = Vec::new();
        let mut detail = String::new();
        if let Some(data) = &calendar_data {
            match parse_freebusy(data) {
                Ok(docs) => {
                    for doc in docs {
                        busy_periods.extend(doc.periods);
                    }
                    if busy_periods.is_empty() {
                        detail =
                            "server reported no busy periods (not proof of availability)".into();
                    }
                }
                Err(e) => {
                    // iTIP replies carry VEVENT data, not
                    // VFREEBUSY; that is fine, keep the raw.
                    if data.contains("VFREEBUSY") {
                        detail = format!("VFREEBUSY reply not parsed: {e}");
                    }
                }
            }
        }
        if !success && detail.is_empty() {
            detail = format!("server request-status {request_status}");
        }
        out.recipients.push(ScheduleRecipientResult {
            recipient: recipient.trim().trim_start_matches("mailto:").to_string(),
            request_status,
            success,
            busy_periods,
            calendar_data,
            detail,
        });
    }
    if out.recipients.is_empty() && !xml.trim().is_empty() {
        out.warnings
            .push("no schedule-response recipients found in the reply".into());
    }
    out
}

/// REPORT calendar-query on the schedule inbox, asking for
/// etag + calendar-data so invitations can be reviewed
/// locally before any action.
pub fn schedule_inbox_query_request(inbox_url: String) -> CalDavRequest {
    CalDavRequest {
        method: "REPORT",
        url: inbox_url,
        headers: vec![
            ("Depth".into(), "1".into()),
            (
                "Content-Type".into(),
                "application/xml; charset=utf-8".into(),
            ),
        ],
        body: concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            "<C:calendar-query xmlns:D=\"DAV:\" ",
            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\">",
            "<D:prop><D:getetag/><C:calendar-data/></D:prop>",
            "<C:filter><C:comp-filter name=\"VCALENDAR\"/></C:filter>",
            "</C:calendar-query>"
        )
        .to_string(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleInboxItem {
    pub href: String,
    pub etag: Option<String>,
    pub method: Option<String>,
    pub uid: Option<String>,
    pub summary: Option<String>,
    pub organizer: Option<String>,
    pub calendar_data: String,
}

pub fn parse_schedule_inbox(xml: &str, base: &ServerUrl) -> (Vec<ScheduleInboxItem>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut items = Vec::new();
    let multistatus = match parse_multistatus(xml) {
        Ok(m) => m,
        Err(e) => {
            warnings.push(format!("schedule inbox reply not readable: {e}"));
            return (items, warnings);
        }
    };
    for resource in multistatus.resources {
        if items.len() >= MAX_SCHEDULE_INBOX_ITEMS {
            warnings.push("schedule inbox item cap reached; extras ignored".into());
            break;
        }
        let Some(data) = resource.calendar_data else {
            continue;
        };
        let href = match base.resolve_href(&resource.href) {
            Ok(h) => h,
            Err(e) => {
                warnings.push(format!("inbox item href refused: {e}"));
                continue;
            }
        };
        let field = |name: &str| -> Option<String> {
            data.lines().find_map(|line| {
                let line = line.trim_end_matches('\r');
                let (head, value) = line.split_once(':')?;
                let prop = head.split(';').next().unwrap_or("");
                if prop.eq_ignore_ascii_case(name) {
                    Some(value.trim().to_string())
                } else {
                    None
                }
            })
        };
        items.push(ScheduleInboxItem {
            href,
            etag: resource.etag,
            method: field("METHOD"),
            uid: field("UID"),
            summary: field("SUMMARY"),
            organizer: field("ORGANIZER").map(|o| o.trim_start_matches("mailto:").to_string()),
            calendar_data: data,
        });
    }
    (items, warnings)
}

// ---- runners over the transport seam ----

fn check_status(status: u16, what: &str) -> Result<(), String> {
    if (200..300).contains(&status) || status == 207 {
        Ok(())
    } else {
        Err(format!("{what} failed: server returned HTTP {status}"))
    }
}

pub fn run_schedule_discovery(
    transport: &dyn CalDavTransport,
    principal_url: &str,
    base: &ServerUrl,
    authorization: Option<&str>,
) -> Result<ScheduleDiscovery, String> {
    let request = schedule_discovery_request(principal_url.to_string());
    let response = transport.send(&request, authorization)?;
    check_status(response.status, "scheduling discovery")?;
    let dav = response.header("DAV").map(|s| s.to_string());
    Ok(parse_schedule_discovery(
        &response.body,
        base,
        dav.as_deref(),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn run_freebusy_query(
    transport: &dyn CalDavTransport,
    discovery: &ScheduleDiscovery,
    organizer: &str,
    attendees: &[String],
    start_utc: DateTime,
    end_utc: DateTime,
    dtstamp_utc: DateTime,
    uid: &str,
    authorization: Option<&str>,
) -> Result<ScheduleResponse, String> {
    let outbox = discovery
        .outbox_url
        .as_deref()
        .ok_or("server offers no schedule outbox; free/busy query unavailable")?;
    let ics = freebusy_query_ics(organizer, attendees, start_utc, end_utc, dtstamp_utc, uid)?;
    let request = freebusy_post_request(outbox.to_string(), organizer, attendees, &ics);
    let response = transport.send(&request, authorization)?;
    check_status(response.status, "free/busy query")?;
    Ok(parse_schedule_response(&response.body))
}

/// Deliver an iTIP object through the outbox. This sends
/// invitations to real recipients: `confirmed` must be true
/// (the GUI/agent confirmation gate), otherwise refused
/// before anything is transmitted.
#[allow(clippy::too_many_arguments)]
pub fn run_itip_delivery(
    transport: &dyn CalDavTransport,
    discovery: &ScheduleDiscovery,
    organizer: &str,
    recipients: &[String],
    method: &str,
    ics: &str,
    confirmed: bool,
    authorization: Option<&str>,
) -> Result<ScheduleResponse, String> {
    if !confirmed {
        return Err(
            "iTIP outbox delivery sends invitations and requires explicit confirmation".into(),
        );
    }
    let outbox = discovery
        .outbox_url
        .as_deref()
        .ok_or("server offers no schedule outbox; iTIP delivery unavailable")?;
    let request = itip_post_request(outbox.to_string(), organizer, recipients, method, ics)?;
    let response = transport.send(&request, authorization)?;
    check_status(response.status, "iTIP outbox delivery")?;
    Ok(parse_schedule_response(&response.body))
}

pub fn run_schedule_inbox(
    transport: &dyn CalDavTransport,
    discovery: &ScheduleDiscovery,
    base: &ServerUrl,
    authorization: Option<&str>,
) -> Result<(Vec<ScheduleInboxItem>, Vec<String>), String> {
    let inbox = discovery
        .inbox_url
        .as_deref()
        .ok_or("server offers no schedule inbox")?;
    let request = schedule_inbox_query_request(inbox.to_string());
    let response = transport.send(&request, authorization)?;
    check_status(response.status, "schedule inbox query")?;
    Ok(parse_schedule_inbox(&response.body, base))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caldav_sync::CalDavResponse;
    use std::cell::RefCell;

    fn base() -> ServerUrl {
        ServerUrl::parse("https://dav.example.com/cal/").unwrap()
    }

    const DISCOVERY_XML: &str = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
 <D:response><D:href>/principals/ada/</D:href><D:propstat><D:prop>
  <C:schedule-inbox-URL><D:href>/cal/inbox/</D:href></C:schedule-inbox-URL>
  <C:schedule-outbox-URL><D:href>https://dav.example.com/cal/outbox/</D:href></C:schedule-outbox-URL>
  <C:schedule-default-calendar-URL><D:href>/cal/personal/</D:href></C:schedule-default-calendar-URL>
  <C:calendar-user-address-set><D:href>mailto:ada@example.com</D:href><D:href>/principals/ada/</D:href></C:calendar-user-address-set>
  <C:calendar-user-type>INDIVIDUAL</C:calendar-user-type>
 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
</D:multistatus>"#;

    #[test]
    fn discovery_parses_and_pins_origin() {
        let d = parse_schedule_discovery(
            DISCOVERY_XML,
            &base(),
            Some("1, 3, calendar-access, calendar-auto-schedule"),
        );
        assert!(d.supports_scheduling(), "{d:?}");
        assert_eq!(
            d.inbox_url.as_deref(),
            Some("https://dav.example.com/cal/inbox/")
        );
        assert!(d.auto_schedule);
        assert_eq!(d.user_addresses.len(), 2);
        assert_eq!(d.user_type.as_deref(), Some("INDIVIDUAL"));

        // Cross-origin inbox href is refused, not followed.
        let evil = DISCOVERY_XML.replace("/cal/inbox/", "https://evil.example.net/inbox/");
        let d = parse_schedule_discovery(&evil, &base(), None);
        assert!(d.inbox_url.is_none());
        assert!(d.warnings.iter().any(|w| w.contains("refused")));
    }

    #[test]
    fn freebusy_query_and_response_round_trip() {
        let start = DateTime::from_epoch_seconds_utc(1_800_000_000);
        let end = DateTime::from_epoch_seconds_utc(1_800_086_400);
        let ics = freebusy_query_ics(
            "ada@example.com",
            &["bob@example.com".into()],
            start,
            end,
            start,
            "fb-1@crabby",
        )
        .unwrap();
        assert!(ics.contains("METHOD:REQUEST"));
        assert!(ics.contains("ATTENDEE:mailto:bob@example.com"));
        assert!(freebusy_query_ics("ada@example.com", &[], start, end, start, "x").is_err());

        let xml = r#"<?xml version="1.0"?>
<C:schedule-response xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
 <C:response>
  <C:recipient><D:href>mailto:bob@example.com</D:href></C:recipient>
  <C:request-status>2.0;Success</C:request-status>
  <C:calendar-data>BEGIN:VCALENDAR&#13;&#10;VERSION:2.0&#13;&#10;METHOD:REPLY&#13;&#10;BEGIN:VFREEBUSY&#13;&#10;DTSTAMP:20261220T120000Z&#13;&#10;ATTENDEE:mailto:bob@example.com&#13;&#10;FREEBUSY;FBTYPE=BUSY:20261221T140000Z/20261221T150000Z&#13;&#10;END:VFREEBUSY&#13;&#10;END:VCALENDAR&#13;&#10;</C:calendar-data>
 </C:response>
 <C:response>
  <C:recipient><D:href>mailto:carol@example.com</D:href></C:recipient>
  <C:request-status>3.7;Invalid calendar user</C:request-status>
 </C:response>
</C:schedule-response>"#;
        let parsed = parse_schedule_response(xml);
        assert_eq!(parsed.recipients.len(), 2, "{parsed:?}");
        assert!(parsed.recipients[0].success);
        assert_eq!(parsed.recipients[0].recipient, "bob@example.com");
        assert_eq!(parsed.recipients[0].busy_periods.len(), 1);
        assert!(!parsed.recipients[1].success);
        assert!(!parsed.all_succeeded());
    }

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

    #[test]
    fn itip_delivery_requires_confirmation() {
        let discovery = parse_schedule_discovery(DISCOVERY_XML, &base(), None);
        let mock = MockTransport {
            responses: RefCell::new(vec![CalDavResponse {
                status: 200,
                headers: Vec::new(),
                body: "<C:schedule-response xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:response><C:recipient><D:href xmlns:D=\"DAV:\">mailto:bob@example.com</D:href></C:recipient><C:request-status>2.0;Success</C:request-status></C:response></C:schedule-response>".into(),
            }]),
            requests: RefCell::new(Vec::new()),
        };
        let ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        // Unconfirmed: refused, nothing transmitted.
        let err = run_itip_delivery(
            &mock,
            &discovery,
            "ada@example.com",
            &["bob@example.com".into()],
            "REQUEST",
            ics,
            false,
            None,
        )
        .unwrap_err();
        assert!(err.contains("confirmation"));
        assert!(mock.requests.borrow().is_empty());
        // Confirmed: POSTs to the pinned outbox.
        let response = run_itip_delivery(
            &mock,
            &discovery,
            "ada@example.com",
            &["bob@example.com".into()],
            "REQUEST",
            ics,
            true,
            None,
        )
        .unwrap();
        assert!(response.all_succeeded());
        let requests = mock.requests.borrow();
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].url, "https://dav.example.com/cal/outbox/");
        assert!(requests[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Recipient" && v == "mailto:bob@example.com"));
    }

    #[test]
    fn inbox_listing_parses_items() {
        let xml = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
 <D:response><D:href>/cal/inbox/inv1.ics</D:href><D:propstat><D:prop>
  <D:getetag>"abc"</D:getetag>
  <C:calendar-data>BEGIN:VCALENDAR&#13;&#10;METHOD:REQUEST&#13;&#10;BEGIN:VEVENT&#13;&#10;UID:inv-1&#13;&#10;SUMMARY:Planning&#13;&#10;ORGANIZER:mailto:bob@example.com&#13;&#10;END:VEVENT&#13;&#10;END:VCALENDAR</C:calendar-data>
 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
</D:multistatus>"#;
        let (items, warnings) = parse_schedule_inbox(xml, &base());
        assert_eq!(items.len(), 1, "{warnings:?}");
        assert_eq!(items[0].method.as_deref(), Some("REQUEST"));
        assert_eq!(items[0].uid.as_deref(), Some("inv-1"));
        assert_eq!(items[0].organizer.as_deref(), Some("bob@example.com"));
    }
}
