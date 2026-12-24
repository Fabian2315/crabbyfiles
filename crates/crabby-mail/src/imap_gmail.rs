//! Gmail IMAP extensions (`X-GM-EXT-1`), WITHIN search
//! (RFC 5032), and IMAP ID (RFC 2971).
//!
//! Gmail is the largest IMAP provider this client will meet,
//! and until now none of its documented extensions were
//! spoken: a message appearing under several labels could not
//! be recognised as one message (`X-GM-MSGID`, a stable 64-bit
//! ID across folders), conversations could not use Gmail's
//! own grouping (`X-GM-THRID`), labels could only be changed
//! by folder COPY/MOVE pretence (`X-GM-LABELS` FETCH/STORE/
//! SEARCH), and Gmail search syntax (`X-GM-RAW`) was
//! unreachable. Google's extension document also asks clients
//! to announce themselves with the RFC 2971 `ID` command,
//! which was likewise missing, as was RFC 5032 `WITHIN`
//! (`OLDER`/`YOUNGER` second-resolution age search keys).
//!
//! This module is the model/parser half; the wire commands
//! live on `ImapClient` in [`crate::protocol`]
//! (`fetch_gmail_meta`, `store_gmail_labels`, `identify`),
//! and the search keys ride [`crate::protocol::ImapSearch`]
//! (`gmail_raw`, `gmail_msgid`, `gmail_thrid`, `gmail_label`,
//! `older_secs`, `younger_secs`). Every command is
//! capability-gated by name (`X-GM-EXT-1`, `WITHIN`, `ID`):
//! an unadvertised extension is refused locally and nothing
//! is sent.
//!
//! Labels are `ASTRING`s encoded in modified UTF-7
//! (RFC 3501 section 5.1.3) as Gmail documents; the codec
//! here is strict both ways (hostile shift sequences,
//! non-canonical trailing bits, and decoded control
//! characters are refused by name, never repaired).
//!
//! Honest limits: protocol layer only — sync and the GUI
//! still treat Gmail labels as folders and thread locally
//! (no label surface in the GUI yet); `X-GM-RAW` is passed
//! through as the server's own syntax, never interpreted or
//! approximated locally; no real-Gmail proof yet. Parsers are
//! bounded and total: hostile replies are refused by name,
//! never panicked on and never silently clamped.

use crate::protocol::{imap_quote, MailError, MailResult};

/// Bounds: a hostile server cannot grow memory through Gmail
/// replies (the 64 KiB line cap in `protocol` is the outer
/// bound; these keep the parsed structures honest too).
pub const MAX_GMAIL_LABELS: usize = 256;
pub const MAX_GMAIL_LABEL_BYTES: usize = 256;
pub const MAX_GMAIL_RAW_BYTES: usize = 2_048;
/// RFC 5032 age keys are second counts; cap at the IMAP
/// 32-bit number range rather than sending a key a server
/// must BAD.
pub const MAX_WITHIN_SECS: u64 = 4_294_967_295;
/// RFC 2971: at most 30 field/value pairs are useful, values
/// at most 1024 octets; this client stays well inside.
pub const MAX_ID_FIELDS: usize = 16;
pub const MAX_ID_VALUE_BYTES: usize = 1_024;
pub const MAX_ID_NAME_BYTES: usize = 30;

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}
fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}

// ---------------------------------------------------------- modified UTF-7

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

fn b64_value(byte: u8) -> Option<u32> {
    B64.iter().position(|&b| b == byte).map(|i| i as u32)
}

/// Encode as IMAP modified UTF-7 (RFC 3501 section 5.1.3):
/// printable ASCII except `&` is direct, `&` is `&-`, and
/// every other run is `&<modified-base64 of UTF-16BE>-`.
pub fn encode_modified_utf7(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run: Vec<u16> = Vec::new();
    let flush = |out: &mut String, run: &mut Vec<u16>| {
        if run.is_empty() {
            return;
        }
        let mut bytes = Vec::with_capacity(run.len() * 2);
        for unit in run.drain(..) {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        out.push('&');
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        for byte in bytes {
            acc = (acc << 8) | byte as u32;
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                out.push(B64[((acc >> bits) & 0x3f) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(B64[((acc << (6 - bits)) & 0x3f) as usize] as char);
        }
        out.push('-');
    };
    for ch in text.chars() {
        if ch == '&' {
            flush(&mut out, &mut run);
            out.push_str("&-");
        } else if (' '..='~').contains(&ch) {
            flush(&mut out, &mut run);
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            run.extend_from_slice(ch.encode_utf16(&mut buf));
        }
    }
    flush(&mut out, &mut run);
    out
}

/// Decode modified UTF-7 strictly: unterminated or empty
/// shift sequences, non-alphabet bytes, non-canonical
/// trailing bits, odd UTF-16 byte counts, lone surrogates,
/// direct non-ASCII/control bytes, and decoded control
/// characters are all refused by name.
pub fn decode_modified_utf7(text: &str) -> MailResult<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte != b'&' {
            if !(' '..='~').contains(&(byte as char)) {
                return proto(format!(
                    "modified UTF-7 carries a direct non-printable byte {byte:#04x}"
                ));
            }
            out.push(byte as char);
            i += 1;
            continue;
        }
        // Shift sequence: &- is a literal ampersand.
        if bytes.get(i + 1) == Some(&b'-') {
            out.push('&');
            i += 2;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'-' {
            if b64_value(bytes[end]).is_none() {
                return proto("modified UTF-7 shift sequence has a non-base64 byte");
            }
            end += 1;
        }
        if end >= bytes.len() {
            return proto("modified UTF-7 shift sequence is unterminated");
        }
        if end == start {
            return proto("modified UTF-7 shift sequence is empty");
        }
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        let mut decoded: Vec<u8> = Vec::new();
        for &b in &bytes[start..end] {
            acc = (acc << 6) | b64_value(b).unwrap_or(0);
            bits += 6;
            while bits >= 8 {
                bits -= 8;
                decoded.push((acc >> bits) as u8);
            }
        }
        if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
            return proto("modified UTF-7 shift sequence has non-zero trailing bits");
        }
        if decoded.len() % 2 != 0 {
            return proto("modified UTF-7 shift sequence is not whole UTF-16 units");
        }
        let units: Vec<u16> = decoded
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        let text_run = String::from_utf16(&units)
            .map_err(|_| MailError::Protocol("modified UTF-7 has a lone surrogate".into()))?;
        if text_run.chars().any(|c| c.is_control()) {
            return proto("modified UTF-7 decodes to control characters");
        }
        out.push_str(&text_run);
        i = end + 1;
    }
    Ok(out)
}

// ---------------------------------------------------------- Gmail labels

/// One Gmail label: a system label (`\Inbox`, `\Sent`,
/// `\Drafts`, ...) or a user label name as the user sees it
/// (decoded from modified UTF-7; nested labels keep their
/// `/` separator).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GmailLabel {
    name: String,
}

impl GmailLabel {
    pub fn parse(name: &str) -> MailResult<Self> {
        validate_gmail_label(name)?;
        Ok(Self {
            name: name.to_string(),
        })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn is_system(&self) -> bool {
        self.name.starts_with('\\')
    }
    /// Wire `ASTRING`: system labels are atoms, user labels
    /// are modified-UTF-7 and quoted when not atom-safe.
    pub fn wire(&self) -> MailResult<String> {
        gmail_label_wire(&self.name)
    }
}

/// Validate a label name as the user sees it. Refused:
/// empty/blank, over-long, control characters, leading or
/// trailing space, the reserved `[Gmail]`/`[GoogleMail]`
/// prefixes, and backslash forms that are not system labels.
pub fn validate_gmail_label(name: &str) -> MailResult<()> {
    if name.is_empty() || name.trim() != name {
        return invalid(format!("bad Gmail label {name:?}"));
    }
    if name.len() > MAX_GMAIL_LABEL_BYTES {
        return invalid(format!("Gmail label exceeds {MAX_GMAIL_LABEL_BYTES} bytes"));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return invalid(format!("Gmail label {name:?} contains control characters"));
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("[gmail]") || lower.starts_with("[googlemail]") {
        return invalid(format!(
            "Gmail label {name:?} uses the reserved system prefix"
        ));
    }
    if let Some(system) = name.strip_prefix('\\') {
        let valid = !system.is_empty()
            && system
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && system
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid {
            return invalid(format!("bad Gmail system label {name:?}"));
        }
    } else if name.contains('\\') {
        return invalid(format!(
            "Gmail label {name:?} carries a backslash outside a system label"
        ));
    }
    Ok(())
}

fn atom_safe(wire: &str) -> bool {
    !wire.is_empty()
        && wire.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']' | b' '
                )
        })
}

/// Wire `ASTRING` for one label name (see [`GmailLabel::wire`]).
pub fn gmail_label_wire(name: &str) -> MailResult<String> {
    validate_gmail_label(name)?;
    if name.starts_with('\\') {
        return Ok(name.to_string());
    }
    let encoded = encode_modified_utf7(name);
    if atom_safe(&encoded) {
        Ok(encoded)
    } else {
        imap_quote(&encoded)
    }
}

/// Wire list for `X-GM-LABELS (...)` in STORE: validated,
/// duplicate-free (case-insensitively, as Gmail treats label
/// names), bounded. An empty list is `()` (replace-clears).
pub fn gmail_labels_wire(labels: &[String]) -> MailResult<String> {
    if labels.len() > MAX_GMAIL_LABELS {
        return invalid(format!("more than {MAX_GMAIL_LABELS} Gmail labels"));
    }
    let mut seen: Vec<String> = Vec::with_capacity(labels.len());
    let mut parts: Vec<String> = Vec::with_capacity(labels.len());
    for label in labels {
        let key = label.to_ascii_lowercase();
        if seen.contains(&key) {
            return invalid(format!("duplicate Gmail label {label:?}"));
        }
        seen.push(key);
        parts.push(gmail_label_wire(label)?);
    }
    Ok(format!("({})", parts.join(" ")))
}

/// Validate an `X-GM-RAW` Gmail-syntax query and return its
/// quoted wire form. The query is the server's syntax: it is
/// bounded and injection-checked here, never interpreted.
pub fn validate_gmail_raw(query: &str) -> MailResult<String> {
    if query.trim().is_empty() {
        return invalid("empty X-GM-RAW query");
    }
    if query.len() > MAX_GMAIL_RAW_BYTES {
        return invalid(format!(
            "X-GM-RAW query exceeds {MAX_GMAIL_RAW_BYTES} bytes"
        ));
    }
    imap_quote(query)
}

// ---------------------------------------------------------- Gmail FETCH

/// Gmail metadata for one message from a FETCH reply. Each
/// item is optional because a server reports only what was
/// asked for; an absent item is `None`, never fabricated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GmailFetch {
    pub seq: u64,
    pub uid: Option<u64>,
    /// `X-GM-MSGID`: stable across every label/folder.
    pub msgid: Option<u64>,
    /// `X-GM-THRID`: Gmail's conversation grouping.
    pub thrid: Option<u64>,
    /// `X-GM-LABELS`, decoded; `Some(vec![])` is a message
    /// with no labels, distinct from not-asked.
    pub labels: Option<Vec<GmailLabel>>,
}

fn parse_gmail_id(token: &str, what: &str) -> MailResult<u64> {
    if token.is_empty()
        || token.len() > 20
        || !token.bytes().all(|b| b.is_ascii_digit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return proto(format!("bad {what} value {token:?}"));
    }
    let value: u64 = token
        .parse()
        .map_err(|_| MailError::Protocol(format!("bad {what} value {token:?}")))?;
    if value == 0 {
        return proto(format!("{what} must be non-zero"));
    }
    Ok(value)
}

/// Cursor over one FETCH line for the item scanner below.
struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn skip_spaces(&mut self) {
        while self.text[self.pos..].starts_with(' ') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }
    /// Read an atom-ish token up to space/paren/bracket end.
    fn token(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if matches!(ch, ' ' | '(' | ')' | ']') {
                break;
            }
            self.pos += ch.len_utf8();
        }
        &self.text[start..self.pos]
    }
    fn quoted(&mut self) -> MailResult<String> {
        let (value, rest) = crate::protocol::parse_quoted(self.rest())
            .ok_or_else(|| MailError::Protocol("unterminated quoted string in FETCH".into()))?;
        self.pos = self.text.len() - rest.len();
        Ok(value)
    }
    /// Skip one FETCH item value we do not model: a balanced
    /// list, a quoted string, a `[...]` section, or a token.
    fn skip_value(&mut self) -> MailResult<()> {
        self.skip_spaces();
        match self.peek() {
            Some('(') => {
                let mut depth = 0usize;
                loop {
                    match self.bump() {
                        None => return proto("unterminated list in FETCH reply"),
                        Some('"') => {
                            self.pos -= 1;
                            self.quoted()?;
                        }
                        Some('(') => {
                            depth += 1;
                            if depth > 32 {
                                return proto("FETCH reply list nesting too deep");
                            }
                        }
                        Some(')') => {
                            depth -= 1;
                            if depth == 0 {
                                return Ok(());
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
            Some('"') => {
                self.quoted()?;
                Ok(())
            }
            Some(_) => {
                // Token, possibly with a [section] suffix.
                let token = self.token();
                if token.is_empty() && self.peek() != Some('[') {
                    return proto("missing FETCH item value");
                }
                if self.peek() == Some('[') {
                    let mut depth = 0usize;
                    loop {
                        match self.bump() {
                            None => return proto("unterminated section in FETCH reply"),
                            Some('[') => depth += 1,
                            Some(']') => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            Some(_) => {}
                        }
                    }
                }
                Ok(())
            }
            None => proto("missing FETCH item value"),
        }
    }
}

fn parse_label_list(cursor: &mut Cursor) -> MailResult<Vec<GmailLabel>> {
    cursor.skip_spaces();
    if cursor.bump() != Some('(') {
        return proto("X-GM-LABELS value is not a parenthesised list");
    }
    let mut labels: Vec<GmailLabel> = Vec::new();
    loop {
        cursor.skip_spaces();
        match cursor.peek() {
            Some(')') => {
                cursor.bump();
                return Ok(labels);
            }
            None => return proto("unterminated X-GM-LABELS list"),
            Some(_) => {
                if labels.len() >= MAX_GMAIL_LABELS {
                    return proto(format!("more than {MAX_GMAIL_LABELS} Gmail labels"));
                }
                let raw = if cursor.peek() == Some('"') {
                    cursor.quoted()?
                } else {
                    let token = cursor.token();
                    if token.is_empty() {
                        return proto("bad X-GM-LABELS entry");
                    }
                    token.to_string()
                };
                // System labels are atoms and never UTF-7;
                // user labels decode from modified UTF-7.
                let name = if raw.starts_with('\\') {
                    raw
                } else {
                    decode_modified_utf7(&raw)?
                };
                let label = GmailLabel::parse(&name).map_err(|e| match e {
                    MailError::InvalidInput(msg) => MailError::Protocol(msg),
                    other => other,
                })?;
                if labels
                    .iter()
                    .any(|l: &GmailLabel| l.name.eq_ignore_ascii_case(label.name()))
                {
                    return proto(format!("duplicate Gmail label {:?}", label.name()));
                }
                labels.push(label);
            }
        }
    }
}

/// Parse one untagged FETCH line for its Gmail items.
/// `Ok(None)` when the line is not a FETCH reply or carries
/// no Gmail item; `Err` when a Gmail item is present but
/// malformed or duplicated (two readers could otherwise pick
/// different IDs/labels for the same message).
pub fn parse_gmail_fetch_line(text: &str) -> MailResult<Option<GmailFetch>> {
    let Some(rest) = text.strip_prefix("* ") else {
        return Ok(None);
    };
    let mut cursor = Cursor { text: rest, pos: 0 };
    let seq_token = cursor.token();
    let Ok(seq) = seq_token.parse::<u64>() else {
        return Ok(None);
    };
    cursor.skip_spaces();
    if !cursor.rest().to_ascii_uppercase().starts_with("FETCH") {
        return Ok(None);
    }
    cursor.pos += "FETCH".len();
    if seq == 0 {
        return proto("FETCH sequence number must be non-zero");
    }
    cursor.skip_spaces();
    if cursor.bump() != Some('(') {
        return proto("FETCH reply is not a parenthesised item list");
    }
    let mut fetch = GmailFetch {
        seq,
        uid: None,
        msgid: None,
        thrid: None,
        labels: None,
    };
    loop {
        cursor.skip_spaces();
        match cursor.peek() {
            Some(')') => {
                cursor.bump();
                break;
            }
            None => return proto("unterminated FETCH item list"),
            Some(_) => {
                let mut item = cursor.token().to_ascii_uppercase();
                if item.is_empty() {
                    return proto("bad FETCH item name");
                }
                // Section items (BODY[HEADER.FIELDS (FROM)])
                // carry spaces/parens inside the brackets;
                // consume through the matching close bracket.
                if item.contains('[') && !item.contains(']') {
                    let mut depth = 1usize;
                    loop {
                        match cursor.bump() {
                            None => return proto("unterminated FETCH section item"),
                            Some('[') => depth += 1,
                            Some(']') => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            Some(ch) => item.push(ch),
                        }
                    }
                    item.push(']');
                }
                match item.as_str() {
                    "X-GM-MSGID" | "X-GM-THRID" | "UID" => {
                        cursor.skip_spaces();
                        let value = parse_gmail_id(cursor.token(), &item)?;
                        let slot = match item.as_str() {
                            "X-GM-MSGID" => &mut fetch.msgid,
                            "X-GM-THRID" => &mut fetch.thrid,
                            _ => &mut fetch.uid,
                        };
                        if slot.is_some() {
                            return proto(format!("duplicate {item} in FETCH reply"));
                        }
                        *slot = Some(value);
                    }
                    "X-GM-LABELS" => {
                        if fetch.labels.is_some() {
                            return proto("duplicate X-GM-LABELS in FETCH reply");
                        }
                        fetch.labels = Some(parse_label_list(&mut cursor)?);
                    }
                    _ => cursor.skip_value()?,
                }
            }
        }
    }
    cursor.skip_spaces();
    if !cursor.rest().is_empty() {
        return proto("trailing data after FETCH item list");
    }
    if fetch.msgid.is_none() && fetch.thrid.is_none() && fetch.labels.is_none() {
        return Ok(None);
    }
    Ok(Some(fetch))
}

// ---------------------------------------------------------- WITHIN (RFC 5032)

/// RFC 5032 age search key: messages whose internal date is
/// older/younger than the given age in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithinAge {
    Older(u64),
    Younger(u64),
}

impl WithinAge {
    pub fn seconds(&self) -> u64 {
        match self {
            WithinAge::Older(s) | WithinAge::Younger(s) => *s,
        }
    }
}

/// Wire form (`OLDER 86400`); zero and over-range ages are
/// refused locally rather than sent for a server BAD.
pub fn within_wire(age: WithinAge) -> MailResult<String> {
    let seconds = age.seconds();
    if seconds == 0 || seconds > MAX_WITHIN_SECS {
        return invalid(format!(
            "WITHIN age must be 1..={MAX_WITHIN_SECS} seconds, got {seconds}"
        ));
    }
    Ok(match age {
        WithinAge::Older(_) => format!("OLDER {seconds}"),
        WithinAge::Younger(_) => format!("YOUNGER {seconds}"),
    })
}

// ---------------------------------------------------------- ID (RFC 2971)

fn validate_id_name(name: &str) -> MailResult<()> {
    let valid = !name.is_empty()
        && name.len() <= MAX_ID_NAME_BYTES
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return invalid(format!("bad IMAP ID field name {name:?}"));
    }
    Ok(())
}

/// Wire form of the RFC 2971 `ID` command. An empty field
/// list is `ID NIL` (announce nothing). Names are validated,
/// duplicates refused case-insensitively, values bounded and
/// injection-checked; `None` sends `NIL`. No field is ever
/// filled from account data by this helper — callers pass
/// exactly what they mean to announce.
pub fn imap_id_wire(fields: &[(String, Option<String>)]) -> MailResult<String> {
    if fields.is_empty() {
        return Ok("ID NIL".to_string());
    }
    if fields.len() > MAX_ID_FIELDS {
        return invalid(format!("more than {MAX_ID_FIELDS} IMAP ID fields"));
    }
    let mut seen: Vec<String> = Vec::with_capacity(fields.len());
    let mut parts: Vec<String> = Vec::with_capacity(fields.len() * 2);
    for (name, value) in fields {
        validate_id_name(name)?;
        let key = name.to_ascii_lowercase();
        if seen.contains(&key) {
            return invalid(format!("duplicate IMAP ID field {name:?}"));
        }
        seen.push(key);
        parts.push(imap_quote(name)?);
        match value {
            Some(value) => {
                if value.len() > MAX_ID_VALUE_BYTES {
                    return invalid(format!(
                        "IMAP ID value for {name:?} exceeds {MAX_ID_VALUE_BYTES} bytes"
                    ));
                }
                parts.push(imap_quote(value)?);
            }
            None => parts.push("NIL".to_string()),
        }
    }
    Ok(format!("ID ({})", parts.join(" ")))
}

/// The fields this client announces: product name, version,
/// vendor. Deliberately no contact address, account, or host
/// data — nothing personal rides the ID command.
pub fn crabby_id_fields() -> Vec<(String, Option<String>)> {
    vec![
        ("name".to_string(), Some("CrabbyFiles Mail".to_string())),
        (
            "version".to_string(),
            Some(env!("CARGO_PKG_VERSION").to_string()),
        ),
        ("vendor".to_string(), Some("CrabbyFiles".to_string())),
    ]
}

/// Parse an untagged `* ID ...` reply. `Ok(None)` for other
/// lines, `Ok(Some(vec![]))` for `* ID NIL`; malformed or
/// duplicate fields are refused by name.
pub fn parse_imap_id_line(text: &str) -> MailResult<Option<Vec<(String, Option<String>)>>> {
    let upper = text.to_ascii_uppercase();
    if upper != "* ID" && !upper.starts_with("* ID ") {
        return Ok(None);
    }
    let rest = text[4..].trim_start();
    if rest.eq_ignore_ascii_case("NIL") {
        return Ok(Some(Vec::new()));
    }
    let mut cursor = Cursor { text: rest, pos: 0 };
    if cursor.bump() != Some('(') {
        return proto("ID reply is not NIL or a parenthesised field list");
    }
    let mut fields: Vec<(String, Option<String>)> = Vec::new();
    loop {
        cursor.skip_spaces();
        match cursor.peek() {
            Some(')') => {
                cursor.bump();
                break;
            }
            None => return proto("unterminated ID field list"),
            Some('"') => {
                if fields.len() >= MAX_ID_FIELDS {
                    return proto(format!("more than {MAX_ID_FIELDS} IMAP ID fields"));
                }
                let name = cursor.quoted()?;
                validate_id_name(&name).map_err(|e| match e {
                    MailError::InvalidInput(msg) => MailError::Protocol(msg),
                    other => other,
                })?;
                if fields.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    return proto(format!("duplicate IMAP ID field {name:?}"));
                }
                cursor.skip_spaces();
                let value = match cursor.peek() {
                    Some('"') => {
                        let value = cursor.quoted()?;
                        if value.len() > MAX_ID_VALUE_BYTES {
                            return proto(format!(
                                "IMAP ID value for {name:?} exceeds {MAX_ID_VALUE_BYTES} bytes"
                            ));
                        }
                        if value.chars().any(|c| c.is_control()) {
                            return proto(format!(
                                "IMAP ID value for {name:?} contains control characters"
                            ));
                        }
                        Some(value)
                    }
                    Some(_) => {
                        let token = cursor.token();
                        if token.eq_ignore_ascii_case("NIL") {
                            None
                        } else {
                            return proto(format!("bad IMAP ID value {token:?}"));
                        }
                    }
                    None => return proto("ID field without a value"),
                };
                fields.push((name, value));
            }
            Some(_) => return proto("IMAP ID field name is not a quoted string"),
        }
    }
    if fields.is_empty() {
        return proto("ID reply field list is empty (NIL is the empty form)");
    }
    cursor.skip_spaces();
    if !cursor.rest().is_empty() {
        return proto("trailing data after ID field list");
    }
    Ok(Some(fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_sweep_never_panics() {
        let seeds = [
            "* 1 FETCH (UID 42 X-GM-LABELS (\\Inbox \"Muy Importante\" caf&AOk-) \
             X-GM-MSGID 1278455344230334865 X-GM-THRID 1266894439832287888)",
            "* ID (\"name\" \"GImap\" \"vendor\" \"Google, Inc.\" \"remote-host\" NIL)",
        ];
        for seed in seeds {
            for end in 0..=seed.len() {
                if seed.is_char_boundary(end) {
                    let _ = parse_gmail_fetch_line(&seed[..end]);
                    let _ = parse_imap_id_line(&seed[..end]);
                    let _ = decode_modified_utf7(&seed[..end]);
                }
            }
        }
    }

    #[test]
    fn fetch_with_other_items_skipped() {
        let parsed = parse_gmail_fetch_line(
            "* 2 FETCH (FLAGS (\\Seen \\Flagged) RFC822.SIZE 1234 \
             BODY[HEADER.FIELDS (FROM)] {10} X-GM-MSGID 99)",
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed.msgid, Some(99));
    }
}
