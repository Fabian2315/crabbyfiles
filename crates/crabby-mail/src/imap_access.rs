//! IMAP message-access / append extensions (chief lane 3,
//! 2026-12-22): BINARY (RFC 3516), CATENATE (RFC 4469),
//! MULTIAPPEND (RFC 3502), APPENDLIMIT (RFC 7889), UNSELECT
//! (RFC 3691), SAVEDATE (RFC 8514), PREVIEW (RFC 8970),
//! OBJECTID (RFC 8474) and STATUS=SIZE (RFC 8438).
//!
//! This module is the pure model: capability parsing, request
//! validation, and bounded response parsing. The wire methods
//! live on `ImapClient` in `crate::protocol` and are each
//! capability-gated by name -- an unadvertised extension is
//! refused locally, nothing is sent. Response text arrives in
//! the protocol layer's assembled form: literal bytes are in a
//! side vector and the text carries `\u{1}N\u{1}` placeholders.
//!
//! Honest limits: protocol layer only. Sync/GUI still use
//! transfer-encoded `BODY.PEEK` re-fetch and single APPEND;
//! URLAUTH (RFC 4467) authorized-URL minting is not
//! implemented, so CATENATE URL parts must already be plain
//! `imap://` URLs the server can resolve; no real-server
//! proof yet (see `docs/TESTING_BACKLOG.md`).

use crate::protocol::{MailError, MailResult};

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}
fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}

/// Caps so a hostile server / caller cannot force unbounded
/// work through these extensions.
pub const MAX_CATENATE_PARTS: usize = 64;
pub const MAX_MULTIAPPEND_MESSAGES: usize = 256;
pub const MAX_OBJECT_ID_LEN: usize = 255;
pub const MAX_PREVIEW_CHARS: usize = 16_384;
pub const MAX_PREVIEW_REQUEST_LEN: u32 = 10_000;

// ------------------------------------------------------------ APPENDLIMIT

/// RFC 7889 APPENDLIMIT capability state. `advertised` with
/// `limit: None` is the bare `APPENDLIMIT` token: the server
/// enforces a per-mailbox limit it does not publish, so no
/// local pre-flight is possible and a refusal may still come
/// back as `[TOOBIG]`. `APPENDLIMIT=n` publishes the maximum
/// message size in octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppendLimit {
    pub advertised: bool,
    pub limit: Option<u64>,
}

/// Parse APPENDLIMIT out of a capability list (tokens are
/// stored uppercased; comparison is case-insensitive anyway).
/// A malformed `APPENDLIMIT=` value is advertised-but-unknown,
/// never guessed into a number.
pub fn parse_append_limit(capabilities: &[String]) -> AppendLimit {
    let mut out = AppendLimit::default();
    for cap in capabilities {
        let upper = cap.to_ascii_uppercase();
        if upper == "APPENDLIMIT" {
            out.advertised = true;
        } else if let Some(v) = upper.strip_prefix("APPENDLIMIT=") {
            out.advertised = true;
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = v.parse::<u64>() {
                    if n > 0 {
                        out.limit = Some(n);
                    }
                }
            }
        }
    }
    out
}

impl AppendLimit {
    /// Pre-flight one message size. Over the published limit is
    /// refused locally by name instead of uploading bytes the
    /// server has already said it will reject.
    pub fn check(&self, message_len: usize) -> MailResult<()> {
        if let Some(limit) = self.limit {
            if message_len as u64 > limit {
                return invalid(format!(
                    "message of {message_len} octets exceeds the server APPENDLIMIT of {limit} octets"
                ));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------ CATENATE

/// One CATENATE (RFC 4469) part: literal text supplied by the
/// client, or an `imap://` URL referencing a message/part the
/// server already holds (forwarding without re-upload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatenatePart {
    Text(Vec<u8>),
    Url(String),
}

/// Validate a CATENATE URL part. Only `imap://` URLs are
/// accepted (RFC 4469 URL parts are IMAP URLs, RFC 5092);
/// credentials, fragments, controls and whitespace are refused
/// by name -- a URL carrying a password must never be written
/// into a command or a log, and URLAUTH minting is not
/// implemented here.
pub fn validate_catenate_url(url: &str) -> MailResult<()> {
    if url.len() > 2048 {
        return invalid("CATENATE URL exceeds 2048 characters");
    }
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return invalid("CATENATE URL contains whitespace or control characters");
    }
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("imap://") else {
        return invalid(format!(
            "CATENATE URL must be an imap:// URL, got {:?}",
            url.split(':').next().unwrap_or("")
        ));
    };
    if rest.is_empty() {
        return invalid("CATENATE URL has no host/path");
    }
    // Authority ends at the first '/'; userinfo there means
    // embedded credentials.
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return invalid("CATENATE URL must not embed credentials");
    }
    if url.contains('#') {
        return invalid("CATENATE URL must not carry a fragment");
    }
    Ok(())
}

/// Validate a whole CATENATE part list before anything is sent.
pub fn validate_catenate_parts(parts: &[CatenatePart]) -> MailResult<()> {
    if parts.is_empty() {
        return invalid("CATENATE needs at least one part");
    }
    if parts.len() > MAX_CATENATE_PARTS {
        return invalid(format!(
            "CATENATE part count {} exceeds cap {MAX_CATENATE_PARTS}",
            parts.len()
        ));
    }
    let mut total: usize = 0;
    for part in parts {
        match part {
            CatenatePart::Text(bytes) => {
                if bytes.is_empty() {
                    return invalid("CATENATE TEXT part is empty");
                }
                if bytes.contains(&0) {
                    return invalid("CATENATE TEXT part contains NUL bytes");
                }
                total = total.saturating_add(bytes.len());
            }
            CatenatePart::Url(url) => validate_catenate_url(url)?,
        }
    }
    if total > crate::protocol::MAX_LITERAL {
        return invalid("CATENATE TEXT parts exceed the 32 MiB cap");
    }
    Ok(())
}

// ------------------------------------------------------------ OBJECTID / PREVIEW / SAVEDATE

/// RFC 8474 object id: 1..=255 of ALPHA / DIGIT / `-` / `_`.
/// Anything else from a server is refused, never stored as a
/// sync identity.
pub fn valid_object_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_OBJECT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Per-message metadata from SAVEDATE / PREVIEW / OBJECTID
/// FETCH items. Every field is optional: absent or NIL is
/// `None`, never a fabricated value. `preview_fuzzy` records
/// the RFC 8970 FUZZY marker (server-generated approximation,
/// not necessarily the message's own opening text).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageMeta {
    pub uid: Option<u64>,
    pub save_date_unix: Option<i64>,
    pub preview: Option<String>,
    pub preview_fuzzy: bool,
    pub email_id: Option<String>,
    pub thread_id: Option<String>,
}

/// Extended STATUS result: the RFC 3501 items plus SIZE
/// (RFC 8438, total mailbox size in octets) and MAILBOXID
/// (RFC 8474). Kept separate from `FolderStatus` so existing
/// constructors/callers are untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtendedFolderStatus {
    pub messages: Option<u64>,
    pub recent: Option<u64>,
    pub unseen: Option<u64>,
    pub uid_next: Option<u64>,
    pub uid_validity: Option<u64>,
    pub highest_modseq: Option<u64>,
    pub size_bytes: Option<u64>,
    pub mailbox_id: Option<String>,
}

/// Days from civil date (Howard Hinnant's algorithm), the
/// inverse of the crate's `civil_from_days`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an IMAP date-time (`15-Dec-2026 10:00:00 +0000`, day
/// optionally space/zero padded) to unix seconds. Returns
/// `None` for anything malformed -- a save date is metadata,
/// never guessed.
pub fn parse_imap_date_time(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut it = s.split_whitespace();
    let date = it.next()?;
    let time = it.next()?;
    let zone = it.next()?;
    if it.next().is_some() {
        return None;
    }
    let mut dp = date.split('-');
    let day: u32 = dp.next()?.parse().ok()?;
    let mon = dp.next()?;
    let year: i64 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(mon))? as u32 + 1;
    let mut tp = time.split(':');
    let (h, mi, sec): (i64, i64, i64) = (
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
        tp.next()?.parse().ok()?,
    );
    if tp.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&mi)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let zb = zone.as_bytes();
    if zb.len() != 5 || (zb[0] != b'+' && zb[0] != b'-') {
        return None;
    }
    let zh: i64 = zone[1..3].parse().ok()?;
    let zm: i64 = zone[3..5].parse().ok()?;
    if zh > 23 || zm > 59 {
        return None;
    }
    let offset = (zh * 3600 + zm * 60) * if zb[0] == b'-' { -1 } else { 1 };
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + mi * 60 + sec - offset)
}

/// Find `NAME` as a whole word in uppercased fetch text and
/// return the byte index just past it. Whole-word so e.g.
/// `BINARY` does not match inside `BINARY.SIZE`.
fn find_item(upper: &str, name: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = upper[from..].find(name) {
        let start = from + i;
        let end = start + name.len();
        let before_ok = start == 0
            || !matches!(upper.as_bytes()[start - 1], b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-');
        let after_ok = end >= upper.len()
            || !matches!(upper.as_bytes()[end], b'A'..=b'Z' | b'0'..=b'9' | b'-');
        if before_ok && after_ok {
            return Some(end);
        }
        from = start + 1;
    }
    None
}

/// Value after an item: `NIL`, a quoted string, or a literal
/// placeholder `\u{1}N\u{1}` resolved against `literals`.
/// Returns (value, fuzzy) where the parenthesised PREVIEW form
/// `(FUZZY "...")` sets fuzzy. Malformed shapes are a protocol
/// error by name, not a silent None.
fn parse_nstring_value(
    text: &str,
    literals: &[Vec<u8>],
    item: &str,
) -> MailResult<(Option<String>, bool)> {
    let rest = text.trim_start();
    if let Some(r) = rest.strip_prefix('(') {
        // Parenthesised form (PREVIEW): optional FUZZY marker,
        // then the nstring, then ')'.
        let r = r.trim_start();
        let (fuzzy, r) = match r.get(..5) {
            Some(w) if w.eq_ignore_ascii_case("FUZZY") => (true, r[5..].trim_start()),
            _ => (false, r),
        };
        let (value, _) = parse_nstring_value(r, literals, item)?;
        return Ok((value, fuzzy));
    }
    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case("NIL") {
        return Ok((None, false));
    }
    if let Some(r) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = r.chars();
        loop {
            match chars.next() {
                None => return proto(format!("unterminated quoted {item} value")),
                Some('\\') => match chars.next() {
                    Some(c) => out.push(c),
                    None => return proto(format!("unterminated quoted {item} value")),
                },
                Some('"') => break,
                Some(c) => out.push(c),
            }
            if out.chars().count() > MAX_PREVIEW_CHARS {
                return proto(format!(
                    "{item} value exceeds {MAX_PREVIEW_CHARS} characters"
                ));
            }
        }
        return Ok((Some(out), false));
    }
    if let Some(r) = rest.strip_prefix('\u{1}') {
        let Some(end) = r.find('\u{1}') else {
            return proto(format!("malformed literal placeholder in {item} value"));
        };
        let idx: usize = r[..end]
            .parse()
            .map_err(|_| MailError::Protocol(format!("bad literal index in {item} value")))?;
        let bytes = literals
            .get(idx)
            .ok_or_else(|| MailError::Protocol(format!("missing literal for {item} value")))?;
        let s = String::from_utf8_lossy(bytes).into_owned();
        if s.chars().count() > MAX_PREVIEW_CHARS {
            return proto(format!(
                "{item} value exceeds {MAX_PREVIEW_CHARS} characters"
            ));
        }
        return Ok((Some(s), false));
    }
    proto(format!("unrecognised {item} value shape"))
}

/// Parse SAVEDATE / PREVIEW / EMAILID / THREADID out of one
/// assembled FETCH record. Unknown items are ignored; a
/// present-but-malformed known item is a protocol error.
pub fn parse_message_meta(text: &str, literals: &[Vec<u8>]) -> MailResult<MessageMeta> {
    let upper = text.to_ascii_uppercase();
    let mut meta = MessageMeta::default();
    if let Some(end) = find_item(&upper, "UID") {
        meta.uid = text[end..]
            .split_whitespace()
            .next()
            .and_then(|n| n.trim_end_matches(')').parse::<u64>().ok())
            .filter(|n| *n > 0);
    }
    if let Some(end) = find_item(&upper, "SAVEDATE") {
        let (value, _) = parse_nstring_value(&text[end..], literals, "SAVEDATE")?;
        meta.save_date_unix =
            match value {
                None => None,
                Some(v) => Some(parse_imap_date_time(&v).ok_or_else(|| {
                    MailError::Protocol(format!("unparseable SAVEDATE value {v:?}"))
                })?),
            };
    }
    if let Some(end) = find_item(&upper, "PREVIEW") {
        let (value, fuzzy) = parse_nstring_value(&text[end..], literals, "PREVIEW")?;
        meta.preview = value;
        meta.preview_fuzzy = fuzzy;
    }
    for (name, slot) in [
        ("EMAILID", &mut meta.email_id),
        ("THREADID", &mut meta.thread_id),
    ] {
        if let Some(end) = find_item(&upper, name) {
            // RFC 8474: EMAILID (objectid) -- parenthesised.
            let rest = text[end..].trim_start();
            let Some(inner) = rest.strip_prefix('(') else {
                return proto(format!("{name} value is not parenthesised"));
            };
            let Some(close) = inner.find(')') else {
                return proto(format!("unterminated {name} value"));
            };
            let id = inner[..close].trim();
            if !valid_object_id(id) {
                return proto(format!("invalid {name} object id {id:?}"));
            }
            *slot = Some(id.to_string());
        }
    }
    Ok(meta)
}

/// Parse one assembled `* STATUS "name" (...)` line into the
/// extended form, including SIZE (RFC 8438) and MAILBOXID
/// (RFC 8474). A malformed MAILBOXID is dropped to `None`
/// (status is advisory), never stored as identity.
pub fn parse_extended_status_line(text: &str) -> Option<(String, ExtendedFolderStatus)> {
    let upper = text.to_ascii_uppercase();
    let start = upper.find("* STATUS ")? + 9;
    let rest = text[start..].trim_start();
    let (name, rest) = if let Some(r) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = r.char_indices();
        let mut consumed = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => out.push(chars.next()?.1),
                '"' => {
                    consumed = Some(i + 1);
                    break;
                }
                _ => out.push(c),
            }
        }
        (out, &r[consumed?..])
    } else {
        let end = rest.find(char::is_whitespace)?;
        (rest[..end].to_string(), &rest[end..])
    };
    if name.is_empty() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('(')?;
    let close = rest.rfind(')')?;
    let inner = &rest[..close];
    let mut status = ExtendedFolderStatus::default();
    // Tokenise respecting the parenthesised MAILBOXID value.
    let mut words = inner.split_whitespace().peekable();
    while let Some(item) = words.next() {
        let Some(value) = words.next() else { break };
        match item.to_ascii_uppercase().as_str() {
            "MAILBOXID" => {
                // value is "(id)" possibly split as "(" "id)".
                let mut id = value.trim_start_matches('(').to_string();
                if !id.ends_with(')') {
                    if let Some(next) = words.next() {
                        id.push_str(next);
                    }
                }
                let id = id.trim_end_matches(')').trim();
                if valid_object_id(id) {
                    status.mailbox_id = Some(id.to_string());
                }
            }
            name => {
                let Ok(n) = value.parse::<u64>() else {
                    continue;
                };
                match name {
                    "MESSAGES" => status.messages = Some(n),
                    "RECENT" => status.recent = Some(n),
                    "UNSEEN" => status.unseen = Some(n),
                    "UIDNEXT" => status.uid_next = Some(n),
                    "UIDVALIDITY" => status.uid_validity = Some(n),
                    "HIGHESTMODSEQ" => status.highest_modseq = Some(n),
                    "SIZE" => status.size_bytes = Some(n),
                    _ => {}
                }
            }
        }
    }
    Some((name, status))
}

// ------------------------------------------------------------ BINARY fetch parsing

/// One BINARY fetch record: decoded section bytes (or `None`
/// for NIL / absent part) plus BINARY.SIZE when reported.
/// `partial_offset` echoes the `<offset>` the server applied,
/// so a chunk can be verified against the request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BinarySection {
    pub uid: Option<u64>,
    pub data: Option<Vec<u8>>,
    pub binary_size: Option<u64>,
    pub partial_offset: Option<u64>,
}

/// Parse `BINARY[section]` / `BINARY[section]<offset>` and
/// `BINARY.SIZE[section]` out of one assembled FETCH record for
/// the requested section. A record for a different section, or
/// a malformed value, is a protocol error by name.
pub fn parse_binary_section(
    text: &str,
    literals: &[Vec<u8>],
    section: &str,
) -> MailResult<BinarySection> {
    let upper = text.to_ascii_uppercase();
    let mut out = BinarySection::default();
    if let Some(end) = find_item(&upper, "UID") {
        out.uid = text[end..]
            .split_whitespace()
            .next()
            .and_then(|n| n.trim_end_matches(')').parse::<u64>().ok())
            .filter(|n| *n > 0);
    }
    let size_marker = format!("BINARY.SIZE[{section}]");
    if let Some(i) = upper.find(&size_marker) {
        let rest = &text[i + size_marker.len()..];
        out.binary_size = Some(
            rest.split_whitespace()
                .next()
                .and_then(|n| n.trim_end_matches(')').parse::<u64>().ok())
                .ok_or_else(|| MailError::Protocol("malformed BINARY.SIZE value".into()))?,
        );
    }
    let marker = format!("BINARY[{section}]");
    // BINARY.SIZE[...] contains BINARY but not BINARY[section],
    // so a plain search cannot alias the size item.
    let Some(i) = upper.find(&marker) else {
        return Ok(out);
    };
    let mut rest = &text[i + marker.len()..];
    if let Some(r) = rest.strip_prefix('<') {
        let Some(close) = r.find('>') else {
            return proto("unterminated BINARY partial offset");
        };
        out.partial_offset = Some(
            r[..close]
                .parse::<u64>()
                .map_err(|_| MailError::Protocol("malformed BINARY partial offset".into()))?,
        );
        rest = &r[close + 1..];
    }
    let rest = rest.trim_start();
    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case("NIL") {
        out.data = None;
        return Ok(out);
    }
    if let Some(r) = rest.strip_prefix('"') {
        // Small binary parts may arrive as a quoted string.
        let mut bytes = Vec::new();
        let mut chars = r.chars();
        loop {
            match chars.next() {
                None => return proto("unterminated quoted BINARY value"),
                Some('\\') => match chars.next() {
                    Some(c) => {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    None => return proto("unterminated quoted BINARY value"),
                },
                Some('"') => break,
                Some(c) => {
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        out.data = Some(bytes);
        return Ok(out);
    }
    if let Some(r) = rest.strip_prefix('\u{1}') {
        let Some(end) = r.find('\u{1}') else {
            return proto("malformed literal placeholder in BINARY value");
        };
        let idx: usize = r[..end]
            .parse()
            .map_err(|_| MailError::Protocol("bad literal index in BINARY value".into()))?;
        let bytes = literals
            .get(idx)
            .ok_or_else(|| MailError::Protocol("missing literal for BINARY value".into()))?;
        out.data = Some(bytes.clone());
        return Ok(out);
    }
    proto("unrecognised BINARY value shape")
}

// ------------------------------------------------------------ MULTIAPPEND result

/// MULTIAPPEND tagged-OK result: UIDPLUS reports
/// `[APPENDUID validity uid-set]` with one UID per appended
/// message, in order. Expansion is capped at the number of
/// messages sent; a set claiming more is refused, not trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiAppendResult {
    pub uid_validity: Option<u64>,
    pub uids: Vec<u64>,
}

pub fn parse_multi_appenduid(text: &str, sent: usize) -> MailResult<MultiAppendResult> {
    let upper = text.to_ascii_uppercase();
    let Some(i) = upper.find("[APPENDUID ") else {
        return Ok(MultiAppendResult::default());
    };
    let rest = &text[i + 11..];
    let Some(end) = rest.find(']') else {
        return proto("unterminated APPENDUID response code");
    };
    let fields: Vec<&str> = rest[..end].split_whitespace().collect();
    if fields.len() != 2 {
        return proto("malformed APPENDUID response code");
    }
    let validity: u64 = fields[0]
        .parse()
        .map_err(|_| MailError::Protocol("malformed APPENDUID validity".into()))?;
    if validity == 0 {
        return proto("APPENDUID validity is zero");
    }
    let mut uids = Vec::new();
    for part in fields[1].split(',') {
        if let Some((a, b)) = part.split_once(':') {
            let (a, b): (u64, u64) = (
                a.parse()
                    .map_err(|_| MailError::Protocol("malformed APPENDUID set".into()))?,
                b.parse()
                    .map_err(|_| MailError::Protocol("malformed APPENDUID set".into()))?,
            );
            if a == 0 || b == 0 || b < a {
                return proto("malformed APPENDUID range");
            }
            if uids.len() as u64 + (b - a + 1) > sent as u64 {
                return proto("APPENDUID set claims more messages than were appended");
            }
            uids.extend(a..=b);
        } else {
            let n: u64 = part
                .parse()
                .map_err(|_| MailError::Protocol("malformed APPENDUID set".into()))?;
            if n == 0 {
                return proto("APPENDUID uid is zero");
            }
            uids.push(n);
            if uids.len() > sent {
                return proto("APPENDUID set claims more messages than were appended");
            }
        }
    }
    Ok(MultiAppendResult {
        uid_validity: Some(validity),
        uids,
    })
}

/// Validate a PREVIEW fetch parameter (RFC 8970): optional
/// length 1..=MAX and/or FUZZY. Returns the wire parameter
/// text, empty for a plain `PREVIEW` item.
pub fn preview_param(length: Option<u32>, fuzzy: bool) -> MailResult<String> {
    match (length, fuzzy) {
        (None, false) => Ok(String::new()),
        (Some(n), _) if n == 0 || n > MAX_PREVIEW_REQUEST_LEN => invalid(format!(
            "PREVIEW length {n} outside 1..={MAX_PREVIEW_REQUEST_LEN}"
        )),
        (Some(n), true) => Ok(format!(" ({n} FUZZY)")),
        (Some(n), false) => Ok(format!(" ({n})")),
        (None, true) => Ok(" (FUZZY)".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn append_limit_shapes() {
        assert_eq!(
            parse_append_limit(&caps(&["IMAP4REV1"])),
            AppendLimit::default()
        );
        let bare = parse_append_limit(&caps(&["APPENDLIMIT"]));
        assert!(bare.advertised && bare.limit.is_none());
        bare.check(usize::MAX).unwrap();
        let lim = parse_append_limit(&caps(&["appendlimit=1024"]));
        assert_eq!(lim.limit, Some(1024));
        lim.check(1024).unwrap();
        assert!(lim
            .check(1025)
            .unwrap_err()
            .to_string()
            .contains("APPENDLIMIT"));
        // Malformed values never become a guessed number.
        for bad in [
            "APPENDLIMIT=",
            "APPENDLIMIT=0",
            "APPENDLIMIT=-5",
            "APPENDLIMIT=1x",
        ] {
            let p = parse_append_limit(&caps(&[bad]));
            assert!(p.advertised && p.limit.is_none(), "{bad}");
        }
    }

    #[test]
    fn catenate_validation() {
        validate_catenate_parts(&[
            CatenatePart::Text(b"Subject: fwd\r\n\r\n".to_vec()),
            CatenatePart::Url("imap://mail.example.org/INBOX;UID=42/;SECTION=2".into()),
        ])
        .unwrap();
        for bad in [
            "https://example.org/x",
            "imap://user:secret@mail.example.org/INBOX",
            "imap://mail.example.org/INBOX#frag",
            "imap://mail.example.org/IN BOX",
            "imap://",
            "imap:INBOX",
        ] {
            assert!(validate_catenate_url(bad).is_err(), "{bad}");
        }
        assert!(validate_catenate_parts(&[]).is_err());
        assert!(validate_catenate_parts(&[CatenatePart::Text(vec![])]).is_err());
        assert!(validate_catenate_parts(&[CatenatePart::Text(vec![1, 0, 2])]).is_err());
        let many = vec![CatenatePart::Text(b"x".to_vec()); MAX_CATENATE_PARTS + 1];
        assert!(validate_catenate_parts(&many).is_err());
    }

    #[test]
    fn date_time_and_meta_parsing() {
        assert_eq!(
            parse_imap_date_time("15-Dec-2026 10:00:00 +0000"),
            Some(1_797_328_800)
        );
        assert_eq!(parse_imap_date_time("1-Jan-1970 01:00:00 +0100"), Some(0));
        for bad in [
            "",
            "15-Foo-2026 10:00:00 +0000",
            "15-Dec-2026 25:00:00 +0000",
            "x",
        ] {
            assert_eq!(parse_imap_date_time(bad), None, "{bad}");
        }
        let meta = parse_message_meta(
            "* 3 FETCH (UID 42 SAVEDATE \"15-Dec-2026 10:00:00 +0000\" \
             PREVIEW (FUZZY \"Hello there\") EMAILID (M123-abc_X) THREADID (T9))",
            &[],
        )
        .unwrap();
        assert_eq!(meta.uid, Some(42));
        assert_eq!(meta.save_date_unix, Some(1_797_328_800));
        assert_eq!(meta.preview.as_deref(), Some("Hello there"));
        assert!(meta.preview_fuzzy);
        assert_eq!(meta.email_id.as_deref(), Some("M123-abc_X"));
        assert_eq!(meta.thread_id.as_deref(), Some("T9"));
        // NILs are None, literal preview resolves, bad ids refused.
        let meta = parse_message_meta(
            "* 1 FETCH (UID 7 SAVEDATE NIL PREVIEW \u{1}0\u{1})",
            &[b"literal preview".to_vec()],
        )
        .unwrap();
        assert_eq!(meta.save_date_unix, None);
        assert_eq!(meta.preview.as_deref(), Some("literal preview"));
        assert!(parse_message_meta("* 1 FETCH (UID 7 EMAILID (bad id!))", &[]).is_err());
        assert!(parse_message_meta("* 1 FETCH (UID 7 SAVEDATE \"soon\")", &[]).is_err());
        assert!(parse_message_meta("* 1 FETCH (UID 7 PREVIEW \"unterminated)", &[]).is_err());
    }

    #[test]
    fn extended_status_parsing() {
        let (name, st) = parse_extended_status_line(
            "* STATUS \"INBOX\" (MESSAGES 3 UNSEEN 1 SIZE 4096 MAILBOXID (F123-abc))",
        )
        .unwrap();
        assert_eq!(name, "INBOX");
        assert_eq!(st.messages, Some(3));
        assert_eq!(st.size_bytes, Some(4096));
        assert_eq!(st.mailbox_id.as_deref(), Some("F123-abc"));
        // Split-paren MAILBOXID and malformed id dropped, not stored.
        let (_, st) =
            parse_extended_status_line("* STATUS INBOX (SIZE 1 MAILBOXID (bad!id))").unwrap();
        assert_eq!(st.mailbox_id, None);
        assert_eq!(
            parse_extended_status_line("* LIST (\\Sent) \"/\" \"Sent\""),
            None
        );
    }

    #[test]
    fn binary_section_parsing() {
        let rec = parse_binary_section(
            "* 2 FETCH (UID 9 BINARY.SIZE[2] 5 BINARY[2]<0> \u{1}0\u{1})",
            &[vec![0, 1, 2, 255, 10]],
            "2",
        )
        .unwrap();
        assert_eq!(rec.uid, Some(9));
        assert_eq!(rec.binary_size, Some(5));
        assert_eq!(rec.partial_offset, Some(0));
        assert_eq!(rec.data, Some(vec![0, 1, 2, 255, 10]));
        let nil = parse_binary_section("* 2 FETCH (UID 9 BINARY[2] NIL)", &[], "2").unwrap();
        assert_eq!(nil.data, None);
        let quoted = parse_binary_section("* 2 FETCH (UID 9 BINARY[2] \"ab\")", &[], "2").unwrap();
        assert_eq!(quoted.data, Some(b"ab".to_vec()));
        assert!(parse_binary_section("* 2 FETCH (BINARY[2] \u{1}3\u{1})", &[], "2").is_err());
        // Prefix/mutation sweep: never panics.
        let sample =
            "* 2 FETCH (UID 9 BINARY.SIZE[2] 5 BINARY[2]<0> \u{1}0\u{1} PREVIEW (FUZZY \"x\"))";
        for i in 0..sample.len() {
            let _ = parse_binary_section(&sample[..i], &[vec![1]], "2");
            let _ = parse_message_meta(&sample[..i], &[vec![1]]);
            let _ = parse_extended_status_line(&sample[..i]);
        }
    }

    #[test]
    fn multi_appenduid_and_preview_param() {
        let r = parse_multi_appenduid("a001 OK [APPENDUID 777 10:12] done", 3).unwrap();
        assert_eq!(r.uid_validity, Some(777));
        assert_eq!(r.uids, vec![10, 11, 12]);
        assert_eq!(
            parse_multi_appenduid("a001 OK done", 3).unwrap(),
            MultiAppendResult::default()
        );
        assert!(parse_multi_appenduid("a001 OK [APPENDUID 777 10:99] x", 3).is_err());
        assert!(parse_multi_appenduid("a001 OK [APPENDUID 0 10] x", 3).is_err());
        assert_eq!(preview_param(None, false).unwrap(), "");
        assert_eq!(preview_param(Some(100), true).unwrap(), " (100 FUZZY)");
        assert_eq!(preview_param(None, true).unwrap(), " (FUZZY)");
        assert!(preview_param(Some(0), false).is_err());
    }
}
