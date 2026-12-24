//! CardDAV sync planning for the local address book
//! (RFC 6352 CardDAV, RFC 6578 sync-collection, RFC 4918
//! WebDAV multistatus).
//!
//! The address book (`contacts`) was local-only: contacts could
//! be imported/exported as vCard/CSV files, but there was no way
//! to reconcile them with a CardDAV server collection. This
//! module is the transport-free half of that sync, following the
//! calendar crate's CalDAV pattern:
//!
//! - discovery request builders (current-user-principal ->
//!   addressbook-home-set -> address book collections) and a
//!   bounded, namespace-agnostic multistatus parser for the
//!   replies (display name, `getctag`, sync token,
//!   `max-resource-size`, supported vCard versions);
//! - `sync-collection`, `addressbook-multiget` and
//!   `addressbook-query` REPORT builders, plus conditional
//!   PUT/DELETE request builders (`If-None-Match: *` for creates,
//!   `If-Match` for updates/deletes) — requests are plain data
//!   (`DavRequest`); the host owns sockets, TLS and credentials,
//!   and no credential ever appears in a request built here;
//! - a persisted sync state (collection href, sync token, ctag,
//!   per-contact href/ETag/base-content-hash) with a strict,
//!   bounded, versioned text format;
//! - a three-way sync planner: local contacts vs. the remote
//!   listing vs. the last-synced base state decides upload /
//!   download / delete / conflict / unchanged per contact.
//!   Deletes are only planned when the caller explicitly allows
//!   them, and absence in an incremental (sync-token) listing is
//!   never read as a deletion;
//! - applying downloaded vCards into the address book with
//!   duplicate-e-mail refusal preserved (nothing is merged
//!   silently).
//!
//! Honest limits: no network transport, no authentication, no
//! GUI surface, and no real-server proof yet. The content hash
//! is FNV-1a (change detection only, not a security primitive).
//! Group contacts (vCard `KIND:group`) are treated as ordinary
//! cards; server-side group membership semantics are not
//! modelled. XML parsing rejects `DOCTYPE`/entities outright
//! and is bounded in size, depth and node count.

use crate::contacts::{parse_vcards, write_vcards, AddressBook, Contact};

/// Largest multistatus document accepted (bytes).
pub const MAX_CARDDAV_BYTES: usize = 32 * 1024 * 1024;
/// Most resources in one listing / state / plan.
pub const MAX_CARDDAV_RESOURCES: usize = 20_000;
/// Longest href kept.
pub const MAX_HREF_CHARS: usize = 2_048;
/// Longest ETag kept.
pub const MAX_ETAG_CHARS: usize = 512;
/// Deepest XML nesting accepted.
pub const MAX_XML_DEPTH: usize = 64;
/// Most XML elements in one document.
pub const MAX_XML_NODES: usize = 200_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardDavError {
    TooLarge,
    MalformedXml(String),
    InvalidHref(String),
    InvalidEtag(String),
    InvalidQuery(String),
    InvalidState(String),
    InvalidContact(String),
}

impl std::fmt::Display for CardDavError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CardDavError::TooLarge => {
                write!(f, "CardDAV document over {MAX_CARDDAV_BYTES} bytes")
            }
            CardDavError::MalformedXml(m) => write!(f, "malformed CardDAV XML: {m}"),
            CardDavError::InvalidHref(m) => write!(f, "invalid CardDAV href: {m}"),
            CardDavError::InvalidEtag(m) => write!(f, "invalid CardDAV ETag: {m}"),
            CardDavError::InvalidQuery(m) => write!(f, "invalid CardDAV query: {m}"),
            CardDavError::InvalidState(m) => write!(f, "invalid CardDAV sync state: {m}"),
            CardDavError::InvalidContact(m) => write!(f, "invalid contact for CardDAV: {m}"),
        }
    }
}

impl std::error::Error for CardDavError {}

pub type CardDavResult<T> = Result<T, CardDavError>;

/// One HTTP request for the host transport to send. Headers
/// never carry credentials; the host adds authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavRequest {
    pub method: String,
    pub href: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl DavRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn validate_href(href: &str) -> CardDavResult<String> {
    let href = href.trim();
    if href.is_empty() || href.chars().count() > MAX_HREF_CHARS {
        return Err(CardDavError::InvalidHref("empty or over-long".into()));
    }
    if href
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\\')
    {
        return Err(CardDavError::InvalidHref(
            "control, space or backslash in href".into(),
        ));
    }
    // Credentials in a URL would leak into logs/state; refuse.
    if let Some(rest) = href
        .strip_prefix("https://")
        .or_else(|| href.strip_prefix("http://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(CardDavError::InvalidHref(
                "credentials in URL are refused".into(),
            ));
        }
        if authority.is_empty() {
            return Err(CardDavError::InvalidHref("URL without a host".into()));
        }
    } else if !href.starts_with('/') {
        return Err(CardDavError::InvalidHref(
            "href must be an absolute path or http(s) URL".into(),
        ));
    }
    if href.contains("..") && href.split('/').any(|seg| seg == "..") {
        return Err(CardDavError::InvalidHref("parent segment in href".into()));
    }
    Ok(href.to_string())
}

fn validate_etag(etag: &str) -> CardDavResult<String> {
    let etag = etag.trim();
    if etag.is_empty() || etag.chars().count() > MAX_ETAG_CHARS {
        return Err(CardDavError::InvalidEtag("empty or over-long".into()));
    }
    if etag.chars().any(|c| c.is_control()) {
        return Err(CardDavError::InvalidEtag("control character".into()));
    }
    // Normalise to a quoted (or weak-quoted) entity tag.
    if etag.starts_with("W/\"") && etag.ends_with('"') && etag.len() > 4 {
        Ok(etag.to_string())
    } else if etag.starts_with('"') && etag.ends_with('"') && etag.len() > 2 {
        Ok(etag.to_string())
    } else if etag.contains('"') {
        Err(CardDavError::InvalidEtag("stray quote".into()))
    } else {
        Ok(format!("\"{etag}\""))
    }
}

/// Resource href for a contact UID inside a collection. The UID
/// is percent-encoded so a hostile UID cannot escape the
/// collection or inject path segments.
pub fn href_for_uid(collection_href: &str, uid: &str) -> CardDavResult<String> {
    let collection = validate_href(collection_href)?;
    let uid = uid.trim();
    if uid.is_empty() || uid.chars().any(|c| c.is_control()) {
        return Err(CardDavError::InvalidContact("empty or control UID".into()));
    }
    let mut encoded = String::new();
    for byte in uid.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~');
        // Dots are kept except when the whole stem would be
        // "." or "..", which must never reach the wire.
        if unreserved || (byte == b'.' && uid.trim_matches('.').len() == uid.len()) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    let base = collection.trim_end_matches('/');
    Ok(format!("{base}/{encoded}.vcf"))
}

/// True when `href` names a direct member of `collection_href`
/// (same form, one extra non-empty segment, no query/fragment).
pub fn href_in_collection(collection_href: &str, href: &str) -> bool {
    let Ok(collection) = validate_href(collection_href) else {
        return false;
    };
    let Ok(href) = validate_href(href) else {
        return false;
    };
    if href.contains('?') || href.contains('#') {
        return false;
    }
    let base = format!("{}/", collection.trim_end_matches('/'));
    match href.strip_prefix(&base) {
        Some(rest) => !rest.is_empty() && !rest.contains('/'),
        None => false,
    }
}

/// FNV-1a 64 content hash over the line-ending-normalised vCard
/// text. Change detection only.
pub fn card_content_hash(vcard: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut prev_cr = false;
    for byte in vcard.bytes() {
        if prev_cr && byte == b'\n' {
            prev_cr = false;
            continue;
        }
        prev_cr = byte == b'\r';
        let b = if byte == b'\r' { b'\n' } else { byte };
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("fnv1a64:{hash:016x}")
}

/// Hash of the vCard this contact would upload.
pub fn contact_content_hash(contact: &Contact) -> String {
    card_content_hash(&write_vcards(std::slice::from_ref(contact)))
}

// ---------------------------------------------------------------- XML

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_unescape(s: &str) -> CardDavResult<String> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let tail = &rest[idx..];
        let Some(end) = tail.find(';') else {
            return Err(CardDavError::MalformedXml("unterminated entity".into()));
        };
        if end > 12 {
            return Err(CardDavError::MalformedXml("entity too long".into()));
        }
        let entity = &tail[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code =
                    if let Some(hex) = entity.strip_prefix("#x").or(entity.strip_prefix("#X")) {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        None
                    };
                let ch = code
                    .and_then(char::from_u32)
                    .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                    .ok_or_else(|| CardDavError::MalformedXml(format!("bad entity &{entity};")))?;
                out.push(ch);
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Debug, Default)]
struct XmlNode {
    /// Local name, lower-cased, prefix stripped.
    name: String,
    attrs: Vec<(String, String)>,
    /// Direct text content (entity-decoded, CDATA verbatim).
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == name)
    }
    fn child_text(&self, name: &str) -> Option<String> {
        self.child(name).map(|c| c.text.trim().to_string())
    }
    fn descendants<'a>(&'a self, name: &'a str, out: &mut Vec<&'a XmlNode>) {
        for child in &self.children {
            if child.name == name {
                out.push(child);
            }
            child.descendants(name, out);
        }
    }
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn local_name(raw: &str) -> String {
    raw.rsplit(':').next().unwrap_or(raw).to_ascii_lowercase()
}

/// Bounded, no-panic XML tree parser for WebDAV replies.
/// `DOCTYPE` (and therefore custom entities / XXE) is refused.
fn parse_xml(xml: &str) -> CardDavResult<XmlNode> {
    if xml.len() > MAX_CARDDAV_BYTES {
        return Err(CardDavError::TooLarge);
    }
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(CardDavError::MalformedXml(
            "DOCTYPE/entities are refused".into(),
        ));
    }
    let bytes = xml.as_bytes();
    let mut root = XmlNode {
        name: "#root".into(),
        ..XmlNode::default()
    };
    let mut stack: Vec<XmlNode> = vec![std::mem::take(&mut root)];
    let mut nodes = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let text = xml_unescape(&xml[start..i])?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&text);
            }
            continue;
        }
        if xml[i..].starts_with("<![CDATA[") {
            let start = i + 9;
            let end = xml[start..]
                .find("]]>")
                .map(|e| start + e)
                .ok_or_else(|| CardDavError::MalformedXml("unterminated CDATA".into()))?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&xml[start..end]);
            }
            i = end + 3;
            continue;
        }
        if xml[i..].starts_with("<!--") {
            let end = xml[i + 4..]
                .find("-->")
                .map(|e| i + 4 + e + 3)
                .ok_or_else(|| CardDavError::MalformedXml("unterminated comment".into()))?;
            i = end;
            continue;
        }
        if xml[i..].starts_with("<?") {
            let end = xml[i + 2..]
                .find("?>")
                .map(|e| i + 2 + e + 2)
                .ok_or_else(|| CardDavError::MalformedXml("unterminated PI".into()))?;
            i = end;
            continue;
        }
        // A tag: find its closing '>' outside quotes.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match (quote, bytes[j]) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(bytes[j]),
                (None, b'>') => break,
                (None, b'<') => {
                    return Err(CardDavError::MalformedXml("stray '<' in tag".into()));
                }
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            return Err(CardDavError::MalformedXml("unterminated tag".into()));
        }
        let inner = xml[i + 1..j].trim();
        i = j + 1;
        if let Some(close) = inner.strip_prefix('/') {
            let name = local_name(close.trim());
            if stack.len() <= 1 {
                return Err(CardDavError::MalformedXml(format!(
                    "close without open: {name}"
                )));
            }
            let node = stack.pop().expect("stack checked");
            if node.name != name {
                return Err(CardDavError::MalformedXml(format!(
                    "mismatched close: {} vs {name}",
                    node.name
                )));
            }
            stack.last_mut().expect("root remains").children.push(node);
            continue;
        }
        let self_closing = inner.ends_with('/');
        let inner = inner.trim_end_matches('/').trim_end();
        if inner.is_empty() || inner.starts_with('!') {
            return Err(CardDavError::MalformedXml("empty or bang tag".into()));
        }
        nodes += 1;
        if nodes > MAX_XML_NODES {
            return Err(CardDavError::MalformedXml("too many elements".into()));
        }
        if stack.len() > MAX_XML_DEPTH {
            return Err(CardDavError::MalformedXml("nesting too deep".into()));
        }
        let mut parts = inner.splitn(2, |c: char| c.is_whitespace());
        let name = local_name(parts.next().unwrap_or(""));
        let attr_text = parts.next().unwrap_or("");
        let mut attrs = Vec::new();
        let mut rest = attr_text.trim();
        while !rest.is_empty() {
            let Some(eq) = rest.find('=') else { break };
            let attr_name = local_name(rest[..eq].trim());
            let after = rest[eq + 1..].trim_start();
            let mut chars = after.chars();
            let Some(q @ ('"' | '\'')) = chars.next() else {
                return Err(CardDavError::MalformedXml("unquoted attribute".into()));
            };
            let Some(end) = after[1..].find(q) else {
                return Err(CardDavError::MalformedXml("unterminated attribute".into()));
            };
            let value = xml_unescape(&after[1..1 + end])?;
            if attrs.len() < 32 {
                attrs.push((attr_name, value));
            }
            rest = after[1 + end + 1..].trim_start();
        }
        let node = XmlNode {
            name,
            attrs,
            text: String::new(),
            children: Vec::new(),
        };
        if self_closing {
            stack.last_mut().expect("root remains").children.push(node);
        } else {
            stack.push(node);
        }
    }
    if stack.len() != 1 {
        return Err(CardDavError::MalformedXml("unclosed elements".into()));
    }
    Ok(stack.pop().expect("root"))
}

fn parse_status(text: &str) -> Option<u16> {
    // "HTTP/1.1 404 Not Found"
    text.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
}

// ------------------------------------------------------------ discovery

/// One address book collection as discovery reported it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectionInfo {
    pub href: String,
    pub display_name: String,
    pub is_addressbook: bool,
    pub ctag: String,
    pub sync_token: String,
    pub max_resource_size: Option<u64>,
    /// vCard versions from `supported-address-data`
    /// (e.g. "3.0", "4.0"); empty when unreported.
    pub supported_versions: Vec<String>,
}

/// Result of the discovery chain replies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Discovery {
    pub principal_href: String,
    pub home_href: String,
    pub collections: Vec<CollectionInfo>,
}

fn propfind(href: &str, depth: u8, props: &str) -> CardDavResult<DavRequest> {
    Ok(DavRequest {
        method: "PROPFIND".into(),
        href: validate_href(href)?,
        headers: vec![
            ("Depth".into(), depth.to_string()),
            (
                "Content-Type".into(),
                "application/xml; charset=utf-8".into(),
            ),
        ],
        body: format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\" \
             xmlns:CS=\"http://calendarserver.org/ns/\"><D:prop>{props}</D:prop></D:propfind>"
        ),
    })
}

/// Step 1: find the current-user-principal of `href` (usually
/// the server root or a well-known CardDAV URL the host chose).
pub fn principal_discovery_request(href: &str) -> CardDavResult<DavRequest> {
    propfind(href, 0, "<D:current-user-principal/>")
}

/// Step 2: find the addressbook-home-set of the principal.
pub fn addressbook_home_request(principal_href: &str) -> CardDavResult<DavRequest> {
    propfind(principal_href, 0, "<C:addressbook-home-set/>")
}

/// Step 3: list collections under the home set (Depth: 1).
pub fn collection_list_request(home_href: &str) -> CardDavResult<DavRequest> {
    propfind(
        home_href,
        1,
        "<D:resourcetype/><D:displayname/><CS:getctag/><D:sync-token/>\
         <C:supported-address-data/><C:max-resource-size/>",
    )
}

/// Depth-0 PROPFIND on one collection for its sync token and
/// CTag (Leap-27). Read before a full listing so changes after
/// the capture replay on the next incremental round instead of
/// being skipped past.
pub fn collection_props_request(collection_href: &str) -> CardDavResult<DavRequest> {
    propfind(
        collection_href,
        0,
        "<D:resourcetype/><D:displayname/><CS:getctag/><D:sync-token/>",
    )
}

/// Parse any of the discovery replies (principal, home set,
/// collection list) into one `Discovery`; fields a given reply
/// does not carry stay empty.
pub fn parse_discovery(xml: &str) -> CardDavResult<Discovery> {
    let root = parse_xml(xml)?;
    let mut out = Discovery::default();
    let mut responses = Vec::new();
    root.descendants("response", &mut responses);
    if responses.len() > MAX_CARDDAV_RESOURCES {
        return Err(CardDavError::MalformedXml("too many responses".into()));
    }
    for response in responses {
        let href = response.child_text("href").unwrap_or_default();
        let mut props = Vec::new();
        response.descendants("prop", &mut props);
        for prop in props {
            if let Some(principal) = prop.child("current-user-principal") {
                if let Some(h) = principal.child_text("href") {
                    out.principal_href = h;
                }
            }
            if let Some(home) = prop.child("addressbook-home-set") {
                if let Some(h) = home.child_text("href") {
                    out.home_href = h;
                }
            }
            let is_addressbook = prop
                .child("resourcetype")
                .is_some_and(|rt| rt.child("addressbook").is_some());
            let is_collection = prop
                .child("resourcetype")
                .is_some_and(|rt| rt.child("collection").is_some());
            if (is_addressbook || is_collection) && !href.is_empty() {
                let mut versions = Vec::new();
                if let Some(supported) = prop.child("supported-address-data") {
                    for child in &supported.children {
                        if let Some(v) = child.attr("version") {
                            if versions.len() < 8 && !versions.iter().any(|x| x == v) {
                                versions.push(v.to_string());
                            }
                        }
                    }
                }
                out.collections.push(CollectionInfo {
                    href: href.clone(),
                    display_name: prop.child_text("displayname").unwrap_or_default(),
                    is_addressbook,
                    ctag: prop.child_text("getctag").unwrap_or_default(),
                    sync_token: prop.child_text("sync-token").unwrap_or_default(),
                    max_resource_size: prop
                        .child_text("max-resource-size")
                        .and_then(|v| v.parse::<u64>().ok()),
                    supported_versions: versions,
                });
            }
        }
    }
    Ok(out)
}

// --------------------------------------------------------------- reports

fn report(href: &str, body: String) -> CardDavResult<DavRequest> {
    Ok(DavRequest {
        method: "REPORT".into(),
        href: validate_href(href)?,
        headers: vec![
            ("Depth".into(), "1".into()),
            (
                "Content-Type".into(),
                "application/xml; charset=utf-8".into(),
            ),
        ],
        body,
    })
}

/// RFC 6578 sync-collection REPORT. An empty `sync_token`
/// requests the initial full listing; `limit` 0 means no
/// server-side limit element.
pub fn sync_collection_request(
    collection_href: &str,
    sync_token: &str,
    limit: usize,
) -> CardDavResult<DavRequest> {
    if sync_token.chars().any(|c| c.is_control()) || sync_token.len() > MAX_HREF_CHARS {
        return Err(CardDavError::InvalidQuery("bad sync token".into()));
    }
    let limit_xml = if limit == 0 {
        String::new()
    } else {
        format!(
            "<D:limit><D:nresults>{}</D:nresults></D:limit>",
            limit.min(MAX_CARDDAV_RESOURCES)
        )
    };
    report(
        collection_href,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <D:sync-collection xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
             <D:sync-token>{}</D:sync-token><D:sync-level>1</D:sync-level>{limit_xml}\
             <D:prop><D:getetag/></D:prop></D:sync-collection>",
            xml_escape(sync_token)
        ),
    )
}

/// `addressbook-multiget` for explicit member hrefs (each must
/// belong to the collection — a hostile listing cannot make us
/// fetch outside it).
pub fn multiget_request(
    collection_href: &str,
    member_hrefs: &[String],
) -> CardDavResult<DavRequest> {
    if member_hrefs.is_empty() || member_hrefs.len() > MAX_CARDDAV_RESOURCES {
        return Err(CardDavError::InvalidQuery(
            "multiget needs 1..=20000 hrefs".into(),
        ));
    }
    let mut hrefs = String::new();
    for href in member_hrefs {
        if !href_in_collection(collection_href, href) {
            return Err(CardDavError::InvalidHref(format!(
                "{href} is not a member of the collection"
            )));
        }
        hrefs.push_str(&format!("<D:href>{}</D:href>", xml_escape(href)));
    }
    report(
        collection_href,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <C:addressbook-multiget xmlns:D=\"DAV:\" \
             xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
             <D:prop><D:getetag/><C:address-data/></D:prop>{hrefs}\
             </C:addressbook-multiget>"
        ),
    )
}

/// `addressbook-query` with an optional contains filter on one
/// allow-listed vCard property (`FN`, `EMAIL`, `TEL`, `ORG`,
/// `UID`). The needle is XML-escaped; it is data, never markup.
pub fn query_request(
    collection_href: &str,
    filter: Option<(&str, &str)>,
) -> CardDavResult<DavRequest> {
    let filter_xml = match filter {
        None => "<C:filter/>".to_string(),
        Some((prop, needle)) => {
            let prop = prop.trim().to_ascii_uppercase();
            if !matches!(prop.as_str(), "FN" | "EMAIL" | "TEL" | "ORG" | "UID") {
                return Err(CardDavError::InvalidQuery(format!(
                    "property {prop} is not queryable here"
                )));
            }
            if needle.is_empty() || needle.chars().count() > 256 {
                return Err(CardDavError::InvalidQuery("bad needle".into()));
            }
            format!(
                "<C:filter><C:prop-filter name=\"{prop}\">\
                 <C:text-match collation=\"i;unicode-casemap\" match-type=\"contains\">{}</C:text-match>\
                 </C:prop-filter></C:filter>",
                xml_escape(needle)
            )
        }
    };
    report(
        collection_href,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <C:addressbook-query xmlns:D=\"DAV:\" \
             xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
             <D:prop><D:getetag/><C:address-data/></D:prop>{filter_xml}\
             </C:addressbook-query>"
        ),
    )
}

/// Conditional create: PUT with `If-None-Match: *` so an
/// existing server card is never overwritten by a create.
pub fn put_new_request(collection_href: &str, contact: &Contact) -> CardDavResult<DavRequest> {
    let problems = contact.validate();
    if !problems.is_empty() {
        return Err(CardDavError::InvalidContact(problems.join("; ")));
    }
    Ok(DavRequest {
        method: "PUT".into(),
        href: href_for_uid(collection_href, &contact.id)?,
        headers: vec![
            ("Content-Type".into(), "text/vcard; charset=utf-8".into()),
            ("If-None-Match".into(), "*".into()),
        ],
        body: write_vcards(std::slice::from_ref(contact)),
    })
}

/// Conditional update: PUT with `If-Match` on the ETag the
/// planner saw, so a concurrent server edit fails with 412
/// instead of being clobbered.
pub fn put_update_request(href: &str, etag: &str, contact: &Contact) -> CardDavResult<DavRequest> {
    let problems = contact.validate();
    if !problems.is_empty() {
        return Err(CardDavError::InvalidContact(problems.join("; ")));
    }
    Ok(DavRequest {
        method: "PUT".into(),
        href: validate_href(href)?,
        headers: vec![
            ("Content-Type".into(), "text/vcard; charset=utf-8".into()),
            ("If-Match".into(), validate_etag(etag)?),
        ],
        body: write_vcards(std::slice::from_ref(contact)),
    })
}

/// Conditional delete (`If-Match` when the ETag is known).
pub fn delete_request(href: &str, etag: Option<&str>) -> CardDavResult<DavRequest> {
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        headers.push(("If-Match".into(), validate_etag(etag)?));
    }
    Ok(DavRequest {
        method: "DELETE".into(),
        href: validate_href(href)?,
        headers,
        body: String::new(),
    })
}

// --------------------------------------------------------- remote listing

/// One member of a remote listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteCard {
    pub href: String,
    pub etag: String,
    pub status: Option<u16>,
    /// vCard text when the reply carried `address-data`.
    pub vcard: Option<String>,
    /// True for a 404 member (sync-collection deletion marker).
    pub deleted: bool,
}

impl RemoteCard {
    /// UID from the vCard body when present.
    pub fn uid(&self) -> Option<String> {
        let vcard = self.vcard.as_ref()?;
        for line in vcard.lines() {
            let line = line.trim();
            if let Some(rest) = line
                .strip_prefix("UID:")
                .or_else(|| line.strip_prefix("UID;"))
            {
                let value = rest.rsplit(':').next().unwrap_or(rest).trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
        None
    }
}

/// A parsed multistatus card listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardListing {
    pub cards: Vec<RemoteCard>,
    /// New sync token from a sync-collection reply, if any.
    pub sync_token: String,
    /// True when the server reported truncation
    /// (`507 Insufficient Storage` member or a truncated flag);
    /// the caller must not treat absence as deletion.
    pub truncated: bool,
}

/// Parse a sync-collection / multiget / query multistatus reply.
pub fn parse_card_listing(xml: &str) -> CardDavResult<CardListing> {
    let root = parse_xml(xml)?;
    let mut out = CardListing::default();
    // The sync token is a direct child of multistatus.
    let mut multistatus = Vec::new();
    root.descendants("multistatus", &mut multistatus);
    for ms in &multistatus {
        if let Some(token) = ms.child_text("sync-token") {
            out.sync_token = token;
        }
    }
    let mut responses = Vec::new();
    root.descendants("response", &mut responses);
    if responses.len() > MAX_CARDDAV_RESOURCES {
        return Err(CardDavError::MalformedXml("too many responses".into()));
    }
    for response in responses {
        let href = response.child_text("href").unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        let mut card = RemoteCard {
            href,
            ..RemoteCard::default()
        };
        if let Some(status) = response.child_text("status") {
            card.status = parse_status(&status);
        }
        let mut propstats = Vec::new();
        response.descendants("propstat", &mut propstats);
        for propstat in propstats {
            let status = propstat.child_text("status").and_then(|s| parse_status(&s));
            if let Some(prop) = propstat.child("prop") {
                if status.is_none_or(|s| (200..300).contains(&s)) {
                    if let Some(etag) = prop.child_text("getetag") {
                        card.etag = etag;
                    }
                    if let Some(data) = prop.child("address-data") {
                        let text = data.text.trim().to_string();
                        if !text.is_empty() {
                            card.vcard = Some(text);
                        }
                    }
                }
            }
            if card.status.is_none() {
                card.status = status;
            }
        }
        card.deleted = card.status == Some(404);
        if card.status == Some(507) {
            out.truncated = true;
        }
        out.cards.push(card);
    }
    Ok(out)
}

// ----------------------------------------------------------------- state

/// Last-synced base for one contact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncEntry {
    pub uid: String,
    pub href: String,
    pub etag: String,
    /// Hash of the vCard as last synced (either direction).
    pub base_hash: String,
}

/// Persisted CardDAV sync state for one collection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardDavState {
    pub collection_href: String,
    pub sync_token: String,
    pub ctag: String,
    pub entries: Vec<SyncEntry>,
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> CardDavResult<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CardDavError::InvalidState("bad percent escape".into()));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| CardDavError::InvalidState("bad percent escape".into()))?;
            let byte = u8::from_str_radix(hex, 16)
                .map_err(|_| CardDavError::InvalidState("bad percent escape".into()))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| CardDavError::InvalidState("state is not UTF-8".into()))
}

impl CardDavState {
    pub fn new(collection_href: impl Into<String>) -> CardDavState {
        CardDavState {
            collection_href: collection_href.into(),
            ..CardDavState::default()
        }
    }

    pub fn entry_by_uid(&self, uid: &str) -> Option<&SyncEntry> {
        self.entries.iter().find(|e| e.uid == uid)
    }

    pub fn entry_by_href(&self, href: &str) -> Option<&SyncEntry> {
        self.entries.iter().find(|e| e.href == href)
    }

    /// Record a completed upload/download as the new base.
    pub fn record_synced(&mut self, uid: &str, href: &str, etag: &str, vcard: &str) {
        let entry = SyncEntry {
            uid: uid.to_string(),
            href: href.to_string(),
            etag: etag.to_string(),
            base_hash: card_content_hash(vcard),
        };
        if let Some(existing) = self.entries.iter_mut().find(|e| e.uid == uid) {
            *existing = entry;
        } else if self.entries.len() < MAX_CARDDAV_RESOURCES {
            self.entries.push(entry);
        }
    }

    pub fn forget(&mut self, uid: &str) {
        self.entries.retain(|e| e.uid != uid);
    }

    /// Versioned line format; fields are percent-encoded so no
    /// field can inject a record. No credentials, ever.
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-carddav-state v1\n");
        out.push_str(&format!(
            "collection\t{}\n",
            pct_encode(&self.collection_href)
        ));
        out.push_str(&format!("sync-token\t{}\n", pct_encode(&self.sync_token)));
        out.push_str(&format!("ctag\t{}\n", pct_encode(&self.ctag)));
        for entry in &self.entries {
            out.push_str(&format!(
                "entry\t{}\t{}\t{}\t{}\n",
                pct_encode(&entry.uid),
                pct_encode(&entry.href),
                pct_encode(&entry.etag),
                pct_encode(&entry.base_hash)
            ));
        }
        out
    }

    pub fn parse(text: &str) -> CardDavResult<CardDavState> {
        if text.len() > MAX_CARDDAV_BYTES {
            return Err(CardDavError::TooLarge);
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-carddav-state v1") => {}
            _ => return Err(CardDavError::InvalidState("missing v1 header".into())),
        }
        let mut state = CardDavState::default();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["collection", v] => state.collection_href = pct_decode(v)?,
                ["sync-token", v] => state.sync_token = pct_decode(v)?,
                ["ctag", v] => state.ctag = pct_decode(v)?,
                ["entry", uid, href, etag, hash] => {
                    if state.entries.len() >= MAX_CARDDAV_RESOURCES {
                        return Err(CardDavError::InvalidState("too many entries".into()));
                    }
                    state.entries.push(SyncEntry {
                        uid: pct_decode(uid)?,
                        href: pct_decode(href)?,
                        etag: pct_decode(etag)?,
                        base_hash: pct_decode(hash)?,
                    });
                }
                _ => {
                    return Err(CardDavError::InvalidState(format!(
                        "unknown record: {}",
                        fields.first().copied().unwrap_or("")
                    )))
                }
            }
        }
        if state.collection_href.is_empty() {
            return Err(CardDavError::InvalidState("no collection".into()));
        }
        Ok(state)
    }
}

// --------------------------------------------------------------- planner

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardDavActionKind {
    UploadNew,
    UploadUpdate,
    DownloadNew,
    DownloadUpdate,
    DeleteRemote,
    DeleteLocal,
    /// Both sides changed (or one side deleted while the other
    /// edited). Never auto-resolved.
    Conflict,
    Unchanged,
    /// Invalid/duplicate local contact, or a delete the caller
    /// did not allow. The reason says which.
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardDavAction {
    pub kind: CardDavActionKind,
    pub uid: String,
    pub href: String,
    /// Remote ETag to condition on, when known.
    pub etag: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardDavPlan {
    pub actions: Vec<CardDavAction>,
}

impl CardDavPlan {
    pub fn count(&self, kind: CardDavActionKind) -> usize {
        self.actions.iter().filter(|a| a.kind == kind).count()
    }
    pub fn needs_work(&self) -> bool {
        self.actions.iter().any(|a| {
            !matches!(
                a.kind,
                CardDavActionKind::Unchanged | CardDavActionKind::Skip
            )
        })
    }
    pub fn summary(&self) -> String {
        format!(
            "{} upload, {} download, {} delete, {} conflict, {} unchanged, {} skipped",
            self.count(CardDavActionKind::UploadNew) + self.count(CardDavActionKind::UploadUpdate),
            self.count(CardDavActionKind::DownloadNew)
                + self.count(CardDavActionKind::DownloadUpdate),
            self.count(CardDavActionKind::DeleteRemote)
                + self.count(CardDavActionKind::DeleteLocal),
            self.count(CardDavActionKind::Conflict),
            self.count(CardDavActionKind::Unchanged),
            self.count(CardDavActionKind::Skip),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardDavPlanOptions {
    /// Plan deletions at all. Off by default: a sync that only
    /// ever adds/updates cannot destroy data on a bad listing.
    pub allow_deletes: bool,
    /// The remote listing is the whole collection. When false
    /// (incremental sync-token reply), absence means "not
    /// changed", never "deleted".
    pub full_listing: bool,
}

impl Default for CardDavPlanOptions {
    fn default() -> Self {
        CardDavPlanOptions {
            allow_deletes: false,
            full_listing: true,
        }
    }
}

fn href_stem_uid(href: &str) -> String {
    let stem = href
        .rsplit('/')
        .next()
        .unwrap_or(href)
        .trim_end_matches(".vcf")
        .trim_end_matches(".VCF");
    pct_decode(stem).unwrap_or_else(|_| stem.to_string())
}

/// Three-way plan: local book vs. remote listing vs. base state.
pub fn plan_carddav_sync(
    book: &AddressBook,
    state: &CardDavState,
    remote: &[RemoteCard],
    options: CardDavPlanOptions,
) -> CardDavPlan {
    use std::collections::BTreeMap;
    let mut actions: Vec<CardDavAction> = Vec::new();

    // Local contacts by UID; duplicates/invalid are skipped
    // loudly, never guessed at.
    let mut local: BTreeMap<String, &Contact> = BTreeMap::new();
    for contact in &book.contacts {
        if contact.id.trim().is_empty() || !contact.validate().is_empty() {
            actions.push(CardDavAction {
                kind: CardDavActionKind::Skip,
                uid: contact.id.clone(),
                href: String::new(),
                etag: String::new(),
                reason: "local contact is invalid".into(),
            });
            continue;
        }
        if local.insert(contact.id.clone(), contact).is_some() {
            actions.push(CardDavAction {
                kind: CardDavActionKind::Skip,
                uid: contact.id.clone(),
                href: String::new(),
                etag: String::new(),
                reason: "duplicate local UID".into(),
            });
        }
    }

    // Remote cards by UID (vCard UID, else base-state href,
    // else href stem). Deletion markers are kept separately.
    let mut remote_by_uid: BTreeMap<String, &RemoteCard> = BTreeMap::new();
    let mut deleted_uids: Vec<String> = Vec::new();
    for card in remote.iter().take(MAX_CARDDAV_RESOURCES) {
        let uid = card
            .uid()
            .or_else(|| state.entry_by_href(&card.href).map(|e| e.uid.clone()))
            .unwrap_or_else(|| href_stem_uid(&card.href));
        if card.deleted {
            deleted_uids.push(uid);
        } else {
            remote_by_uid.insert(uid, card);
        }
    }

    let mut uids: Vec<String> = local.keys().cloned().collect();
    for uid in remote_by_uid.keys() {
        if !local.contains_key(uid) {
            uids.push(uid.clone());
        }
    }
    for entry in &state.entries {
        if !local.contains_key(&entry.uid)
            && !remote_by_uid.contains_key(&entry.uid)
            && !uids.contains(&entry.uid)
        {
            uids.push(entry.uid.clone());
        }
    }
    uids.sort();
    uids.dedup();

    for uid in uids {
        let contact = local.get(&uid).copied();
        let card = remote_by_uid.get(&uid).copied();
        let base = state.entry_by_uid(&uid);
        let remote_gone = deleted_uids.contains(&uid)
            || (card.is_none() && base.is_some() && options.full_listing);
        let href = card
            .map(|c| c.href.clone())
            .or_else(|| base.map(|e| e.href.clone()))
            .unwrap_or_default();
        // Incremental listings omit unchanged cards: the base
        // ETag is the one to condition an upload on, so a
        // server edit racing us still fails with 412.
        let etag = card
            .map(|c| c.etag.clone())
            .filter(|e| !e.is_empty())
            .or_else(|| base.map(|b| b.etag.clone()))
            .unwrap_or_default();
        let push = |actions: &mut Vec<CardDavAction>, kind, reason: &str| {
            actions.push(CardDavAction {
                kind,
                uid: uid.clone(),
                href: href.clone(),
                etag: etag.clone(),
                reason: reason.into(),
            });
        };
        match (contact, card, base) {
            (Some(contact), None, None) => {
                let _ = contact;
                push(&mut actions, CardDavActionKind::UploadNew, "local only");
            }
            (Some(contact), None, Some(base)) => {
                if !remote_gone {
                    // Incremental listing: not mentioned = unchanged
                    // on the server; a local edit still uploads.
                    if contact_content_hash(contact) != base.base_hash {
                        push(
                            &mut actions,
                            CardDavActionKind::UploadUpdate,
                            "local edit, server unchanged (incremental)",
                        );
                    } else {
                        push(&mut actions, CardDavActionKind::Unchanged, "in sync");
                    }
                } else if contact_content_hash(contact) != base.base_hash {
                    push(
                        &mut actions,
                        CardDavActionKind::Conflict,
                        "deleted on server, edited locally",
                    );
                } else if options.allow_deletes {
                    push(
                        &mut actions,
                        CardDavActionKind::DeleteLocal,
                        "deleted on server",
                    );
                } else {
                    push(
                        &mut actions,
                        CardDavActionKind::Skip,
                        "deleted on server; deletes not allowed",
                    );
                }
            }
            (None, Some(_), None) => {
                push(&mut actions, CardDavActionKind::DownloadNew, "server only");
            }
            (None, Some(card), Some(base)) => {
                if card.etag != base.etag {
                    push(
                        &mut actions,
                        CardDavActionKind::Conflict,
                        "deleted locally, edited on server",
                    );
                } else if options.allow_deletes {
                    push(
                        &mut actions,
                        CardDavActionKind::DeleteRemote,
                        "deleted locally",
                    );
                } else {
                    push(
                        &mut actions,
                        CardDavActionKind::Skip,
                        "deleted locally; deletes not allowed",
                    );
                }
            }
            (Some(contact), Some(card), base) => {
                let local_hash = contact_content_hash(contact);
                let remote_hash = card.vcard.as_deref().map(card_content_hash);
                match base {
                    None => {
                        if remote_hash.as_deref() == Some(local_hash.as_str()) {
                            push(
                                &mut actions,
                                CardDavActionKind::Unchanged,
                                "identical on both sides; adopt as base",
                            );
                        } else {
                            push(
                                &mut actions,
                                CardDavActionKind::Conflict,
                                "exists on both sides, never synced",
                            );
                        }
                    }
                    Some(base) => {
                        let local_changed = local_hash != base.base_hash;
                        let remote_changed = card.etag != base.etag;
                        match (local_changed, remote_changed) {
                            (false, false) => {
                                push(&mut actions, CardDavActionKind::Unchanged, "in sync")
                            }
                            (true, false) => {
                                push(&mut actions, CardDavActionKind::UploadUpdate, "local edit")
                            }
                            (false, true) => push(
                                &mut actions,
                                CardDavActionKind::DownloadUpdate,
                                "server edit",
                            ),
                            (true, true) => {
                                if remote_hash.as_deref() == Some(local_hash.as_str()) {
                                    push(
                                        &mut actions,
                                        CardDavActionKind::Unchanged,
                                        "both sides made the same edit",
                                    );
                                } else {
                                    push(
                                        &mut actions,
                                        CardDavActionKind::Conflict,
                                        "edited on both sides",
                                    );
                                }
                            }
                        }
                    }
                }
            }
            (None, None, Some(_)) => {
                // Gone from both sides; the caller forgets the
                // base entry. Nothing to move.
                push(
                    &mut actions,
                    CardDavActionKind::Unchanged,
                    "deleted on both sides",
                );
            }
            (None, None, None) => {}
        }
    }
    CardDavPlan { actions }
}

/// Outcome of applying downloaded cards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

/// Apply downloaded vCards into the book. Existing UIDs update,
/// new UIDs add; a card whose e-mail already belongs to a
/// different contact is skipped with a warning (the address
/// book's duplicate rule), never merged silently.
pub fn apply_remote_cards(
    book: &mut AddressBook,
    cards: &[RemoteCard],
    now_unix: i64,
) -> ApplyReport {
    let mut report = ApplyReport::default();
    for card in cards.iter().take(MAX_CARDDAV_RESOURCES) {
        if card.deleted {
            continue;
        }
        let Some(vcard) = &card.vcard else {
            report.skipped += 1;
            report
                .warnings
                .push(format!("{}: no address-data in reply", card.href));
            continue;
        };
        let (contacts, import) = parse_vcards(vcard);
        if contacts.is_empty() {
            report.skipped += 1;
            report.warnings.push(format!(
                "{}: no usable vCard ({})",
                card.href,
                import.warnings.join("; ")
            ));
            continue;
        }
        for contact in contacts {
            let exists = book.contact(&contact.id).is_some();
            let result = if exists {
                book.update(contact, now_unix)
            } else {
                book.add(contact, now_unix).map(|_| ())
            };
            match result {
                Ok(()) => {
                    if exists {
                        report.updated += 1;
                    } else {
                        report.added += 1;
                    }
                }
                Err(e) => {
                    report.skipped += 1;
                    report.warnings.push(format!("{}: {e}", card.href));
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{ContactEmail, EmailKind};

    fn contact(id: &str, name: &str, email: &str) -> Contact {
        let mut c = Contact::new(id, name);
        c.emails.push(ContactEmail {
            address: email.into(),
            kind: EmailKind::Home,
            preferred: true,
        });
        c
    }

    fn book_with(contacts: Vec<Contact>) -> AddressBook {
        let mut book = AddressBook::new();
        for c in contacts {
            book.add(c, 1_700_000_000).unwrap();
        }
        book
    }

    #[test]
    fn href_for_uid_encodes_and_contains() {
        assert_eq!(
            href_for_uid("/dav/books/personal/", "abc-123").unwrap(),
            "/dav/books/personal/abc-123.vcf"
        );
        // Path escape attempts are encoded, never literal.
        let href = href_for_uid("/dav/books/personal", "../../etc/passwd").unwrap();
        assert!(href_in_collection("/dav/books/personal", &href), "{href}");
        assert!(!href.contains(".."));
        assert!(href_for_uid("/dav", "").is_err());
        assert!(href_for_uid("https://user:pass@example.com/dav", "x").is_err());
        assert!(!href_in_collection("/dav/books", "/dav/books/a/b.vcf"));
        assert!(!href_in_collection("/dav/books", "/dav/other/a.vcf"));
        assert!(!href_in_collection("/dav/books", "/dav/books/a.vcf?x=1"));
    }

    #[test]
    fn discovery_requests_and_parse() {
        let req = principal_discovery_request("/").unwrap();
        assert_eq!(req.method, "PROPFIND");
        assert!(req.body.contains("current-user-principal"));
        let xml = r#"<?xml version="1.0"?>
        <D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"
                       xmlns:CS="http://calendarserver.org/ns/">
          <D:response><D:href>/principals/alice/</D:href>
            <D:propstat><D:prop>
              <C:addressbook-home-set><D:href>/dav/books/</D:href></C:addressbook-home-set>
            </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
          </D:response>
          <D:response><D:href>/dav/books/personal/</D:href>
            <D:propstat><D:prop>
              <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>
              <D:displayname>Personal &amp; Family</D:displayname>
              <CS:getctag>ctag-9</CS:getctag>
              <D:sync-token>http://example.com/ns/sync/42</D:sync-token>
              <C:max-resource-size>1048576</C:max-resource-size>
              <C:supported-address-data>
                <C:address-data-type content-type="text/vcard" version="4.0"/>
                <C:address-data-type content-type="text/vcard" version="3.0"/>
              </C:supported-address-data>
            </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
          </D:response>
        </D:multistatus>"#;
        let discovery = parse_discovery(xml).unwrap();
        assert_eq!(discovery.home_href, "/dav/books/");
        assert_eq!(discovery.collections.len(), 1);
        let col = &discovery.collections[0];
        assert!(col.is_addressbook);
        assert_eq!(col.display_name, "Personal & Family");
        assert_eq!(col.ctag, "ctag-9");
        assert_eq!(col.max_resource_size, Some(1_048_576));
        assert_eq!(col.supported_versions, vec!["4.0", "3.0"]);
    }

    #[test]
    fn report_builders_escape_and_validate() {
        let sync = sync_collection_request("/dav/books/personal/", "tok<&>", 100).unwrap();
        assert!(sync.body.contains("tok&lt;&amp;&gt;"));
        assert!(sync.body.contains("<D:nresults>100</D:nresults>"));
        let query = query_request("/dav/books/personal/", Some(("email", "a</C:filter>"))).unwrap();
        assert!(!query.body.contains("a</C:filter>"));
        assert!(query.body.contains("&lt;/C:filter&gt;"));
        assert!(query_request("/dav", Some(("PHOTO", "x"))).is_err());
        assert!(multiget_request("/dav/books", &["/elsewhere/x.vcf".into()]).is_err());
        let multi = multiget_request("/dav/books", &["/dav/books/a.vcf".into()]).unwrap();
        assert!(multi.body.contains("addressbook-multiget"));
    }

    #[test]
    fn conditional_write_requests() {
        let c = contact("u1", "Ada", "ada@example.com");
        let put = put_new_request("/dav/books/personal/", &c).unwrap();
        assert_eq!(put.href, "/dav/books/personal/u1.vcf");
        assert_eq!(put.header("If-None-Match"), Some("*"));
        assert!(put.body.contains("UID:u1"));
        let upd = put_update_request("/dav/books/personal/u1.vcf", "etag-1", &c).unwrap();
        assert_eq!(upd.header("If-Match"), Some("\"etag-1\""));
        assert!(put_update_request("/dav/x.vcf", "bad\"etag", &c).is_err());
        let del = delete_request("/dav/books/personal/u1.vcf", Some("\"e2\"")).unwrap();
        assert_eq!(del.header("If-Match"), Some("\"e2\""));
        // Invalid contacts never reach the wire.
        let bad = Contact::new("", "");
        assert!(put_new_request("/dav/books", &bad).is_err());
    }

    #[test]
    fn parse_listing_with_deletion_and_token() {
        let xml = r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
          <D:response><D:href>/dav/books/personal/u1.vcf</D:href>
            <D:propstat><D:prop><D:getetag>"e1"</D:getetag>
            <C:address-data>BEGIN:VCARD&#13;&#10;VERSION:4.0&#13;&#10;UID:u1&#13;&#10;FN:Ada &amp; Co&#13;&#10;END:VCARD</C:address-data>
            </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
          </D:response>
          <D:response><D:href>/dav/books/personal/u2.vcf</D:href>
            <D:status>HTTP/1.1 404 Not Found</D:status>
          </D:response>
          <D:sync-token>token-2</D:sync-token>
        </D:multistatus>"#;
        let listing = parse_card_listing(xml).unwrap();
        assert_eq!(listing.sync_token, "token-2");
        assert_eq!(listing.cards.len(), 2);
        assert_eq!(listing.cards[0].etag, "\"e1\"");
        assert_eq!(listing.cards[0].uid().as_deref(), Some("u1"));
        assert!(listing.cards[0]
            .vcard
            .as_ref()
            .unwrap()
            .contains("Ada & Co"));
        assert!(listing.cards[1].deleted);
        assert!(!listing.truncated);
    }

    #[test]
    fn xml_hostile_input_refused() {
        assert!(parse_card_listing("<!DOCTYPE x [<!ENTITY e \"boom\">]><D:multistatus/>").is_err());
        assert!(parse_card_listing("<a><b></a></b>").is_err());
        assert!(parse_card_listing("<a>&nosuchentity;</a>").is_err());
        let deep = format!("{}x{}", "<a>".repeat(80), "</a>".repeat(80));
        assert!(parse_card_listing(&deep).is_err());
        // CDATA vCard bodies survive verbatim.
        let xml = "<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\">\
            <D:response><D:href>/b/u1.vcf</D:href><D:propstat><D:prop>\
            <C:address-data><![CDATA[BEGIN:VCARD\nUID:u1\nFN:A <B>\nEND:VCARD]]></C:address-data>\
            </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>";
        let listing = parse_card_listing(xml).unwrap();
        assert!(listing.cards[0].vcard.as_ref().unwrap().contains("A <B>"));
    }

    #[test]
    fn state_round_trip_and_strictness() {
        let mut state = CardDavState::new("/dav/books/personal/");
        state.sync_token = "tok\twith\ttabs%".into();
        state.record_synced(
            "u1",
            "/dav/books/personal/u1.vcf",
            "\"e1\"",
            "BEGIN:VCARD\r\nUID:u1\r\nEND:VCARD\r\n",
        );
        let text = state.serialize();
        let parsed = CardDavState::parse(&text).unwrap();
        assert_eq!(parsed, state);
        assert!(CardDavState::parse("nope\n").is_err());
        assert!(CardDavState::parse("crabby-carddav-state v1\nbogus\tx\n").is_err());
        assert!(CardDavState::parse("crabby-carddav-state v1\n").is_err());
    }

    fn synced_state(book: &AddressBook) -> CardDavState {
        let mut state = CardDavState::new("/dav/books/personal/");
        for c in &book.contacts {
            state.record_synced(
                &c.id,
                &format!("/dav/books/personal/{}.vcf", c.id),
                &format!("\"etag-{}\"", c.id),
                &write_vcards(std::slice::from_ref(c)),
            );
        }
        state
    }

    fn remote_of(book: &AddressBook) -> Vec<RemoteCard> {
        book.contacts
            .iter()
            .map(|c| RemoteCard {
                href: format!("/dav/books/personal/{}.vcf", c.id),
                etag: format!("\"etag-{}\"", c.id),
                status: Some(200),
                vcard: Some(write_vcards(std::slice::from_ref(c))),
                deleted: false,
            })
            .collect()
    }

    #[test]
    fn plan_unchanged_upload_download() {
        let book = book_with(vec![
            contact("u1", "Ada", "ada@example.com"),
            contact("u2", "Bo", "bo@example.com"),
        ]);
        let state = synced_state(&book);
        let plan = plan_carddav_sync(&book, &state, &remote_of(&book), Default::default());
        assert_eq!(plan.count(CardDavActionKind::Unchanged), 2);
        assert!(!plan.needs_work());

        // Local edit uploads; new local uploads; new remote downloads.
        let mut edited = book.clone();
        edited.contacts[0].display_name = "Ada Lovelace".into();
        edited
            .add(contact("u3", "Cy", "cy@example.com"), 1)
            .unwrap();
        let mut remote = remote_of(&book);
        let server_only = contact("u4", "Di", "di@example.com");
        remote.push(RemoteCard {
            href: "/dav/books/personal/u4.vcf".into(),
            etag: "\"etag-u4\"".into(),
            status: Some(200),
            vcard: Some(write_vcards(&[server_only])),
            deleted: false,
        });
        let plan = plan_carddav_sync(&edited, &state, &remote, Default::default());
        assert_eq!(plan.count(CardDavActionKind::UploadUpdate), 1);
        assert_eq!(plan.count(CardDavActionKind::UploadNew), 1);
        assert_eq!(plan.count(CardDavActionKind::DownloadNew), 1);
        assert_eq!(plan.count(CardDavActionKind::Unchanged), 1);
    }

    #[test]
    fn plan_conflicts_never_auto_resolve() {
        let book = book_with(vec![contact("u1", "Ada", "ada@example.com")]);
        let state = synced_state(&book);
        let mut edited = book.clone();
        edited.contacts[0].display_name = "Ada Local".into();
        let mut remote = remote_of(&book);
        remote[0].etag = "\"etag-new\"".into();
        remote[0].vcard = Some(write_vcards(&[contact(
            "u1",
            "Ada Remote",
            "ada@example.com",
        )]));
        let plan = plan_carddav_sync(&edited, &state, &remote, Default::default());
        assert_eq!(plan.count(CardDavActionKind::Conflict), 1);

        // Same edit both sides is not a conflict.
        remote[0].vcard = Some(write_vcards(&[contact(
            "u1",
            "Ada Local",
            "ada@example.com",
        )]));
        let plan = plan_carddav_sync(&edited, &state, &remote, Default::default());
        assert_eq!(plan.count(CardDavActionKind::Unchanged), 1);
    }

    #[test]
    fn plan_deletes_gated_and_incremental_safe() {
        let book = book_with(vec![contact("u1", "Ada", "ada@example.com")]);
        let state = synced_state(&book);
        // Full listing without u1: server deleted it.
        let plan = plan_carddav_sync(&book, &state, &[], Default::default());
        assert_eq!(plan.count(CardDavActionKind::Skip), 1);
        let plan = plan_carddav_sync(
            &book,
            &state,
            &[],
            CardDavPlanOptions {
                allow_deletes: true,
                full_listing: true,
            },
        );
        assert_eq!(plan.count(CardDavActionKind::DeleteLocal), 1);
        // Incremental listing without u1: unchanged, not deleted.
        let plan = plan_carddav_sync(
            &book,
            &state,
            &[],
            CardDavPlanOptions {
                allow_deletes: true,
                full_listing: false,
            },
        );
        assert_eq!(plan.count(CardDavActionKind::Unchanged), 1);
        // Explicit deletion marker in an incremental reply counts.
        let marker = vec![RemoteCard {
            href: "/dav/books/personal/u1.vcf".into(),
            status: Some(404),
            deleted: true,
            ..RemoteCard::default()
        }];
        let plan = plan_carddav_sync(
            &book,
            &state,
            &marker,
            CardDavPlanOptions {
                allow_deletes: true,
                full_listing: false,
            },
        );
        assert_eq!(plan.count(CardDavActionKind::DeleteLocal), 1);
    }

    #[test]
    fn apply_remote_cards_adds_updates_and_refuses_dupes() {
        let mut book = book_with(vec![contact("u1", "Ada", "ada@example.com")]);
        let cards = vec![
            RemoteCard {
                href: "/dav/books/personal/u1.vcf".into(),
                etag: "\"e2\"".into(),
                status: Some(200),
                vcard: Some(write_vcards(&[contact(
                    "u1",
                    "Ada Lovelace",
                    "ada@example.com",
                )])),
                deleted: false,
            },
            RemoteCard {
                href: "/dav/books/personal/u9.vcf".into(),
                etag: "\"e9\"".into(),
                status: Some(200),
                // Same e-mail as u1 under a new UID: refused.
                vcard: Some(write_vcards(&[contact(
                    "u9",
                    "Ada Clone",
                    "ada@example.com",
                )])),
                deleted: false,
            },
            RemoteCard {
                href: "/dav/books/personal/u3.vcf".into(),
                etag: "\"e3\"".into(),
                status: Some(200),
                vcard: Some(write_vcards(&[contact("u3", "Cy", "cy@example.com")])),
                deleted: false,
            },
        ];
        let report = apply_remote_cards(&mut book, &cards, 1_700_000_100);
        assert_eq!(report.updated, 1);
        assert_eq!(report.added, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(book.contact("u1").unwrap().display_name, "Ada Lovelace");
        assert!(book.contact("u3").is_some());
        assert!(book.contact("u9").is_none());
    }

    #[test]
    fn hash_ignores_line_endings() {
        assert_eq!(
            card_content_hash("BEGIN:VCARD\r\nUID:u1\r\nEND:VCARD\r\n"),
            card_content_hash("BEGIN:VCARD\nUID:u1\nEND:VCARD\n")
        );
        assert_ne!(card_content_hash("UID:u1"), card_content_hash("UID:u2"));
    }
}
