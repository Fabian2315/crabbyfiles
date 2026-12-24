//! Leap-12 contact / calendar card depth: vCard (RFC 6350
//! subset) and iCalendar (RFC 5545 subset) parsing,
//! validation and rendering for copied contact cards and
//! event invites.
//!
//! A clipboard routinely carries a vCard from a contacts
//! app or an `.ics` invite from mail; the crate could
//! classify emails/URLs but could not tell a well-formed
//! card from a truncated one, unfold folded lines, or
//! render a card back out safely. Provided here:
//!
//! * line unfolding (CRLF + WSP) and 75-octet folding on
//! Privacy: sensitive entries/inputs are refused or
//! excluded-and-uncounted in every path here.
//! Hostile-input caps + checked arithmetic; no panics.

use crate::model::{looks_sensitive, Entry};

/// Input cap for a card/invite.
pub const MAX_CARD_INPUT_BYTES: usize = 256 * 1024;
/// Rendered output cap.
pub const MAX_CARD_OUTPUT_BYTES: usize = 512 * 1024;
/// Logical (unfolded) lines per card.
pub const MAX_CARD_LINES: usize = 2_000;
/// Properties retained per component.
pub const MAX_CARD_PROPERTIES: usize = 256;
/// Bytes per single field value.
pub const MAX_CARD_FIELD_BYTES: usize = 8 * 1024;
/// Emails/phones/urls retained per card.
pub const MAX_CARD_CONTACT_POINTS: usize = 32;
/// RFC folding width in octets.
pub const FOLD_OCTETS: usize = 75;

fn guard_input(text: &str) -> Result<(), String> {
    if text.len() > MAX_CARD_INPUT_BYTES {
        return Err(format!(
            "input is {} bytes; the limit is {MAX_CARD_INPUT_BYTES}",
            text.len()
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input refused".into());
    }
    Ok(())
}

fn guard_entry(entry: &Entry) -> Result<(), String> {
    if entry.is_sensitive() {
        return Err("sensitive entry refused".into());
    }
    guard_input(&entry.text)
}

/// Escape a TEXT value (vCard/iCalendar share the rules).
pub fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            // Tab is valid TEXT whitespace and unescape
            // keeps it; stripping it here merged the words
            // either side on round-trip (proof24).
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Unescape a TEXT value; unknown escapes keep the
/// escaped character (lenient reader, strict writer).
pub fn unescape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

/// Fold a logical line to at most 75 octets per physical
/// line (continuations start with one space), never
/// splitting a UTF-8 sequence.
pub fn fold_line(line: &str) -> String {
    if line.len() <= FOLD_OCTETS {
        return line.to_string();
    }
    let mut out = String::new();
    let mut current_len = 0usize;
    for c in line.chars() {
        let width = c.len_utf8();
        // Continuation lines spend 1 octet on the space.
        let budget = if out.is_empty() {
            FOLD_OCTETS
        } else {
            FOLD_OCTETS - 1
        };
        if current_len + width > budget && current_len > 0 {
            out.push_str("\r\n ");
            current_len = 0;
        }
        out.push(c);
        current_len += width;
    }
    out
}

/// Unfold physical lines into logical lines. Accepts CRLF
/// or LF; a continuation is a line starting with space/tab.
pub fn unfold_lines(text: &str) -> Result<Vec<String>, String> {
    // A UTF-8 BOM (Windows contacts/mail exports) is
    // framing, not content (proof25).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().expect("checked non-empty");
            last.push_str(&line[1..]);
            if last.len() > MAX_CARD_FIELD_BYTES * 4 {
                return Err("folded line exceeds the size limit".into());
            }
        } else if !line.is_empty() {
            lines.push(line.to_string());
            if lines.len() > MAX_CARD_LINES {
                return Err("card exceeds the line limit".into());
            }
        }
    }
    Ok(lines)
}

/// One parsed property: uppercased name, parameters
/// (name=value pairs, values unquoted), raw value.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for CardProperty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardProperty")
            .field("name_bytes", &self.name.len())
            .field("params", &self.params.len())
            .field("value_bytes", &self.value.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CardProperty {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl CardProperty {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// Value split on unescaped semicolons (structured
    /// values like N / ADR), each part unescaped.
    pub fn structured(&self) -> Vec<String> {
        split_unescaped(&self.value, ';')
            .into_iter()
            .map(|p| unescape_text(&p))
            .collect()
    }
    pub fn text(&self) -> String {
        unescape_text(&self.value)
    }
}

fn split_unescaped(value: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            current.push(c);
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else if c == sep {
            parts.push(std::mem::take(&mut current));
            if parts.len() > 64 {
                break;
            }
        } else {
            current.push(c);
        }
    }
    parts.push(current);
    parts
}

fn parse_property(line: &str) -> Result<CardProperty, String> {
    // The value separator is the first colon outside a
    // quoted parameter value (`X-TAG="work:primary":…`,
    // proof25); a colon inside quotes is parameter text.
    let mut in_quotes = false;
    let mut colon = None;
    for (at, b) in line.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => {
                colon = Some(at);
                break;
            }
            _ => {}
        }
    }
    let Some(colon) = colon else {
        return Err(format!(
            "malformed card line (no colon): {}",
            truncate(line)
        ));
    };
    let (head, value) = line.split_at(colon);
    let value = &value[1..];
    if value.len() > MAX_CARD_FIELD_BYTES {
        return Err("card field exceeds the size limit".into());
    }
    // Parameter separators likewise ignore semicolons
    // inside quoted parameter values.
    let mut segment_texts: Vec<&str> = Vec::new();
    {
        let mut in_quotes = false;
        let mut start = 0usize;
        for (at, b) in head.bytes().enumerate() {
            match b {
                b'"' => in_quotes = !in_quotes,
                b';' if !in_quotes => {
                    segment_texts.push(&head[start..at]);
                    start = at + 1;
                }
                _ => {}
            }
        }
        segment_texts.push(&head[start..]);
    }
    let mut segments = segment_texts.into_iter();
    let raw_name = segments.next().unwrap_or("").trim();
    // Group prefix (item1.EMAIL) is dropped to the name.
    let name = raw_name
        .rsplit('.')
        .next()
        .unwrap_or(raw_name)
        .to_ascii_uppercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!("malformed property name: {}", truncate(raw_name)));
    }
    let mut params = Vec::new();
    for segment in segments {
        if params.len() >= 16 {
            break;
        }
        if let Some((k, v)) = segment.split_once('=') {
            params.push((
                k.trim().to_ascii_uppercase(),
                v.trim().trim_matches('"').to_string(),
            ));
        } else if !segment.trim().is_empty() {
            // vCard 3 bare type param, e.g. EMAIL;WORK:...
            params.push(("TYPE".into(), segment.trim().to_ascii_uppercase()));
        }
    }
    Ok(CardProperty {
        name,
        params,
        value: value.to_string(),
    })
}

fn truncate(text: &str) -> String {
    let mut out: String = text.chars().take(40).collect();
    if text.chars().count() > 40 {
        out.push('…');
    }
    // Never echo control characters in an error.
    out.chars().filter(|c| !c.is_control()).collect()
}

/// What shape a piece of text is, card-wise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    VCard,
    ICalendar,
    Neither,
}

impl CardKind {
    pub fn token(self) -> &'static str {
        match self {
            CardKind::VCard => "vcard",
            CardKind::ICalendar => "icalendar",
            CardKind::Neither => "neither",
        }
    }
}

/// Detect a vCard / iCalendar payload by its BEGIN line.
/// Sensitive-looking text reports `Neither` rather than
/// probing it further.
pub fn detect_card(text: &str) -> CardKind {
    if text.len() > MAX_CARD_INPUT_BYTES || looks_sensitive(text) {
        return CardKind::Neither;
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines().take(8) {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "BEGIN:VCARD" {
            return CardKind::VCard;
        }
        if upper == "BEGIN:VCALENDAR" {
            return CardKind::ICalendar;
        }
        if !upper.is_empty() {
            break;
        }
    }
    CardKind::Neither
}

/// A parsed vCard (typed subset).
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for VCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VCard")
            .field("version", &self.version)
            .field("full_name_bytes", &self.full_name.len())
            .field("emails", &self.emails.len())
            .field("phones", &self.phones.len())
            .field("urls", &self.urls.len())
            .field("note_bytes", &self.note.len())
            .field("other_properties", &self.other_properties)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct VCard {
    pub version: String,
    pub full_name: String,
    pub family_name: String,
    pub given_name: String,
    pub org: String,
    pub title: String,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub urls: Vec<String>,
    pub note: String,
    /// Properties present but not modelled above.
    pub other_properties: usize,
    /// Non-fatal problems (missing FN, bad email shape...).
    pub warnings: Vec<String>,
}

impl VCard {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} email(s), {} phone(s), {} url(s){}",
            if self.full_name.is_empty() {
                "(unnamed)"
            } else if looks_sensitive(&self.full_name) {
                "(sensitive name withheld)"
            } else {
                &self.full_name
            },
            self.emails.len(),
            self.phones.len(),
            self.urls.len(),
            if self.warnings.is_empty() {
                String::new()
            } else {
                format!(", {} warning(s)", self.warnings.len())
            }
        )
    }
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    // Exactly one `@`, no empty/dot-edged local part, and
    // a domain of non-empty labels ending in an alphabetic
    // TLD (proof21: `ada@@example.com`, `ada@example..com`
    // and `ada@example` are not addresses a card may carry).
    !local.is_empty()
        && local.len() <= 64
        && value.len() <= 254
        && !domain.contains('@')
        && !local.starts_with('.')
        && !local.ends_with('.')
        // No empty dot-atom segment (`ada..x@…`, proof22).
        && !local.contains("..")
        // Local part is dot-atom atext only (proof23):
        // `ada()@...`, `ada<>@...`, `ada:;@...` are not
        // addresses a card may carry.
        && local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                        | b'.'
                )
        })
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && {
            let labels: Vec<&str> = domain.split('.').collect();
            labels.len() >= 2
                && labels.iter().all(|label| {
                    // DNS label cap (proof23).
                    label.len() <= 63
                        && !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                && labels.last().is_some_and(|tld| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                })
        }
}

/// A phone value a card may carry: an optional `tel:`
/// prefix, an optional leading `+`, then digits with
/// space/`-`/`.`/parenthesis separators, 5-15 digits in
/// total. Letters (`call me maybe`) are not a number.
fn looks_like_phone(value: &str) -> bool {
    let value = value.trim();
    // `tel:` is case-insensitive (proof22: `TEL:+44…` is
    // the same number, not a malformed one).
    let value = if value.len() >= 4 && value[..4].eq_ignore_ascii_case("tel:") {
        &value[4..]
    } else {
        value
    };
    // No space after `tel:`/`+`, no `+0` country code,
    // no doubled spaces or space before a separator
    // (proof23).
    if value.starts_with(char::is_whitespace)
        || value.contains("  ")
        || value.contains(" -")
        || value.contains(" .")
        || value.starts_with("+ ")
        || value.starts_with("+0")
    {
        return false;
    }
    let digits = value.bytes().filter(|b| b.is_ascii_digit()).count();
    if !(5..=15).contains(&digits)
        || !value.chars().enumerate().all(|(idx, c)| {
            c.is_ascii_digit() || matches!(c, ' ' | '-' | '.' | '(' | ')') || (c == '+' && idx == 0)
        })
    {
        return false;
    }
    // Balanced, non-nested parentheses and no leading /
    // trailing / doubled separators (proof22): `(12345`,
    // `12345)`, `.....12345` and `((12345))` are not
    // numbers a card may carry.
    let bytes = value.as_bytes();
    if bytes
        .first()
        .is_some_and(|b| matches!(b, b'-' | b'.' | b')'))
        || bytes
            .last()
            .is_some_and(|b| !b.is_ascii_digit() && *b != b')')
        || value.contains("..")
        || value.contains("--")
    {
        return false;
    }
    let mut depth = 0i32;
    for (idx, c) in value.chars().enumerate() {
        match c {
            '(' => {
                depth += 1;
                if depth > 1
                    || !value[idx + 1..]
                        .chars()
                        .next()
                        .is_some_and(|n| n.is_ascii_digit())
                {
                    return false;
                }
            }
            ')' => {
                depth -= 1;
                if depth < 0
                    || !value[..idx]
                        .chars()
                        .last()
                        .is_some_and(|n| n.is_ascii_digit())
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// The authority of a web URL must name a real host:
/// non-empty dot labels (or a bracketed IP literal) and,
/// when present, a port in 1..=65535. `https://`,
/// `https://.example.com` and `https://example.com:99999`
/// are not links a card may carry (proof21).
fn web_url_host_ok(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    if url.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\\' | '<' | '>' | '"' | '^' | '`' | '{' | '|' | '}')
    }) {
        return false;
    }
    // Percent escapes must be well-formed anywhere in
    // the URL (proof23: `/%zz`, `/%2`).
    {
        let bytes = url.as_bytes();
        for (idx, b) in bytes.iter().enumerate() {
            if *b == b'%'
                && !bytes
                    .get(idx + 1..idx + 3)
                    .is_some_and(|hex| hex.iter().all(|h| h.is_ascii_hexdigit()))
            {
                return false;
            }
        }
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Empty userinfo (`https://@example.com`) names no
    // user and is not a host a card may carry (proof23).
    if authority.starts_with('@') {
        return false;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(bracketed) = hostport.strip_prefix('[') {
        let Some((host, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            // Each IPv6 group is at most 4 hex digits
            // (proof23: `[12345::]`).
            || host
                .split(':')
                .any(|group| group.len() > 4 && !group.contains('.'))
        {
            return false;
        }
        return match tail.strip_prefix(':') {
            Some(port) => port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p)),
            None => tail.is_empty(),
        };
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (hostport, None),
    };
    if let Some(port) = port {
        if !port.bytes().all(|b| b.is_ascii_digit())
            || !port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
        {
            return false;
        }
    }
    // An IPv4-looking host (four numeric labels) must be
    // a real IPv4 address (proof22): `256.1.1.1` and
    // leading-zero octets (`01.2.3.4`, octal-ambiguous)
    // are not hosts.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() == 4
        && labels
            .iter()
            .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
        && !labels.iter().all(|label| {
            (label.len() == 1 || !label.starts_with('0'))
                && label.parse::<u32>().is_ok_and(|n| n <= 255)
        })
    {
        return false;
    }
    // All-numeric final label is not a TLD (proof23:
    // `example.123`); a single label (`localhost`)
    // still counts.
    let host_labels: Vec<&str> = host.split('.').collect();
    if host_labels.len() >= 2
        // A valid IPv4 host (checked above) is exempt.
        && !(host_labels.len() == 4
            && host_labels
                .iter()
                .all(|label| label.bytes().all(|b| b.is_ascii_digit())))
        && host_labels
            .last()
            .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    !host.is_empty()
        && host.split('.').all(|label| {
            label.len() <= 63
                && !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Parse a vCard. Requires BEGIN:VCARD / END:VCARD and a
/// VERSION; FN absence is a warning, not an error.
pub fn parse_vcard(text: &str) -> Result<VCard, String> {
    guard_input(text)?;
    let lines = unfold_lines(text)?;
    let mut card = VCard::default();
    let mut seen_begin = false;
    let mut seen_end = false;
    let mut properties = 0usize;
    let mut seen_singletons: Vec<&str> = Vec::new();
    let mut contact_overflow_warned = false;
    let mut outside_warned = false;
    for line in &lines {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "BEGIN:VCARD" {
            if seen_end {
                // A second card in one payload must not
                // vanish silently; only the first is kept.
                card.warnings
                    .push("additional vCard in payload ignored".into());
            }
            seen_begin = true;
            continue;
        }
        if upper == "END:VCARD" {
            if seen_end {
                continue;
            }
            seen_end = true;
            continue;
        }
        if seen_end {
            // Content after END:VCARD (a concatenated or
            // truncated payload) must not vanish silently
            // (proof25); a second BEGIN already warned.
            if !outside_warned && upper != "BEGIN:VCARD" {
                outside_warned = true;
                card.warnings.push("content after END:VCARD ignored".into());
            }
            continue;
        }
        if !seen_begin {
            if !outside_warned {
                outside_warned = true;
                card.warnings
                    .push("content before BEGIN:VCARD ignored".into());
            }
            continue;
        }
        properties += 1;
        if properties > MAX_CARD_PROPERTIES {
            return Err("card exceeds the property limit".into());
        }
        let prop = parse_property(line)?;
        // Singleton properties (VERSION/N only, RFC 6350):
        // a duplicate must not silently overwrite the
        // first value. FN/ORG/TITLE/NOTE may repeat; the
        // match below keeps every value.
        if matches!(prop.name.as_str(), "VERSION" | "N") {
            if seen_singletons.contains(&prop.name.as_str()) {
                card.warnings
                    .push(format!("duplicate {} property", prop.name));
                continue;
            }
            seen_singletons.push(match prop.name.as_str() {
                "VERSION" => "VERSION",
                _ => "N",
            });
        }
        // Repeatable single-string fields: append rather
        // than drop/overwrite, bounded by the field cap.
        fn keep_repeat(field: &mut String, value: String, sep: &str) {
            if field.is_empty() {
                *field = value;
            } else if field.len() + sep.len() + value.len() <= MAX_CARD_FIELD_BYTES {
                field.push_str(sep);
                field.push_str(&value);
            }
        }
        match prop.name.as_str() {
            "VERSION" => card.version = prop.value.trim().to_string(),
            "FN" => keep_repeat(&mut card.full_name, prop.text(), ", "),
            "N" => {
                let parts = prop.structured();
                // Middle/prefix/suffix components are not
                // modelled; rendering drops them, so say
                // so instead of silently losing name parts
                // (proof25).
                if parts.iter().skip(2).any(|p| !p.trim().is_empty()) {
                    card.warnings
                        .push("N additional name components not modelled".into());
                }
                card.family_name = parts.first().cloned().unwrap_or_default();
                card.given_name = parts.get(1).cloned().unwrap_or_default();
            }
            "ORG" => {
                let org = prop
                    .structured()
                    .into_iter()
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ");
                keep_repeat(&mut card.org, org, "; ");
            }
            "TITLE" => keep_repeat(&mut card.title, prop.text(), ", "),
            "EMAIL" => {
                let email = prop.text().trim().to_string();
                if !looks_like_email(&email) {
                    card.warnings.push("email with unexpected shape".into());
                }
                if card.emails.len() < MAX_CARD_CONTACT_POINTS {
                    card.emails.push(email);
                } else if !contact_overflow_warned {
                    contact_overflow_warned = true;
                    card.warnings
                        .push("contact points past the cap dropped".into());
                }
            }
            "TEL" => {
                let phone = prop
                    .text()
                    .trim()
                    .strip_prefix("tel:")
                    .unwrap_or(prop.text().trim())
                    .to_string();
                if phone.is_empty() {
                    // An empty TEL kept as a contact point
                    // made render refuse a card parse had
                    // accepted cleanly (proof25).
                    card.warnings.push("empty TEL property".into());
                    continue;
                }
                if card.phones.len() < MAX_CARD_CONTACT_POINTS {
                    card.phones.push(phone);
                } else if !contact_overflow_warned {
                    contact_overflow_warned = true;
                    card.warnings
                        .push("contact points past the cap dropped".into());
                }
            }
            "URL" => {
                let url = prop.value.trim().to_string();
                if !crate::markdown::is_safe_destination(&url) {
                    card.warnings.push("URL with unsafe shape".into());
                }
                if card.urls.len() < MAX_CARD_CONTACT_POINTS {
                    card.urls.push(url);
                } else if !contact_overflow_warned {
                    contact_overflow_warned = true;
                    card.warnings
                        .push("contact points past the cap dropped".into());
                }
            }
            "NOTE" => keep_repeat(&mut card.note, prop.text(), "\n"),
            // Meaningful properties the model does not
            // carry must not vanish into other_properties
            // without a word (proof25, as DURATION in
            // proof24).
            "BDAY" | "ANNIVERSARY" | "ADR" | "GEO" => {
                card.warnings
                    .push(format!("{} property not modelled", prop.name));
                card.other_properties += 1;
            }
            _ => card.other_properties += 1,
        }
    }
    if !seen_begin || !seen_end {
        return Err("not a complete vCard (BEGIN/END missing)".into());
    }
    if card.version.is_empty() {
        return Err("vCard has no VERSION".into());
    }
    if card.version == "2.1" {
        // 2.1 encoding rules differ and render refuses
        // the version; parsing it without a word was a
        // false-ready round-trip (proof24).
        card.warnings
            .push("vCard version 2.1 not modelled (render refuses it)".into());
    } else if !matches!(card.version.as_str(), "3.0" | "4.0") {
        card.warnings
            .push(format!("unknown vCard version {:?}", card.version));
    }
    if card.full_name.is_empty() {
        if !card.given_name.is_empty() || !card.family_name.is_empty() {
            card.full_name = format!("{} {}", card.given_name, card.family_name)
                .trim()
                .to_string();
        } else {
            card.warnings.push("card has no FN name".into());
        }
    }
    Ok(card)
}

/// Render a vCard (version 4.0 shape), folding long
/// lines. Refuses sensitive-looking field content.
pub fn render_vcard(card: &VCard) -> Result<String, String> {
    // An unrecognised version must not silently render
    // as 4.0 (proof22); 3.0/4.0 and unset render in the
    // modelled subset.
    if !matches!(card.version.trim(), "" | "3.0" | "4.0") {
        return Err("card version not recognised".into());
    }
    for field in [
        &card.full_name,
        &card.org,
        &card.title,
        &card.note,
        &card.family_name,
        &card.given_name,
    ] {
        if field.len() > MAX_CARD_FIELD_BYTES || looks_sensitive(field) {
            return Err("card field refused (size or sensitivity)".into());
        }
        // escape_text strips control characters, so a
        // field carrying one would render as different
        // text than it holds; refuse instead of silently
        // rewriting it (proof24). Newline/CR/tab are
        // escapable TEXT and stay allowed.
        if field
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err("card field refused (control character)".into());
        }
    }
    // FN is mandatory in vCard 4.0 (proof21): derive it
    // from the structured name when only that is present,
    // and refuse a card with no name at all instead of
    // emitting an invalid card.
    let full_name = if card.full_name.trim().is_empty() {
        format!("{} {}", card.given_name.trim(), card.family_name.trim())
            .trim()
            .to_string()
    } else {
        card.full_name.clone()
    };
    if full_name.trim().is_empty() {
        return Err("card has no FN name".into());
    }
    let mut lines = vec!["BEGIN:VCARD".to_string(), "VERSION:4.0".to_string()];
    lines.push(format!("FN:{}", escape_text(&full_name)));
    if !card.family_name.is_empty() || !card.given_name.is_empty() {
        lines.push(format!(
            "N:{};{};;;",
            escape_text(&card.family_name),
            escape_text(&card.given_name)
        ));
    }
    // Whitespace-only fields are omitted, not rendered
    // as blank properties (proof23).
    if !card.org.trim().is_empty() {
        lines.push(format!("ORG:{}", escape_text(card.org.trim())));
    }
    if !card.title.trim().is_empty() {
        lines.push(format!("TITLE:{}", escape_text(card.title.trim())));
    }
    // Contact points get the same size/sensitivity checks
    // as the named fields, before any escaping allocates;
    // over-cap lists refuse instead of silently dropping.
    for contacts in [&card.emails, &card.phones, &card.urls] {
        if contacts.len() > MAX_CARD_CONTACT_POINTS {
            return Err("card has too many contact points".into());
        }
        for contact in contacts {
            if contact.len() > MAX_CARD_FIELD_BYTES || looks_sensitive(contact) {
                return Err("card field refused (size or sensitivity)".into());
            }
        }
    }
    for email in &card.emails {
        // Parse only warns on a bad address; render is
        // the refusal point (proof21), so a parsed bad
        // email cannot round-trip back out as a card.
        if !looks_like_email(email.trim()) {
            return Err("card email refused (bad shape)".into());
        }
        lines.push(format!("EMAIL:{}", escape_text(email.trim())));
    }
    for phone in &card.phones {
        if !looks_like_phone(phone) {
            return Err("card phone refused (bad shape)".into());
        }
        // Strip a `tel:` prefix (any case): it is the
        // scheme, not part of the number, and must not
        // render as `TEL:tel:+44...` (proof23).
        let phone = phone.trim();
        let phone = if phone.len() >= 4 && phone[..4].eq_ignore_ascii_case("tel:") {
            &phone[4..]
        } else {
            phone
        };
        lines.push(format!("TEL:{}", escape_text(phone)));
    }
    for url in &card.urls {
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("card URL refused (whitespace/control)".into());
        }
        // Only web URLs render (proof20): a parsed or
        // hand-built `javascript:`/`data:`/`file:` URL
        // must not round-trip into a card a downstream
        // importer might activate.
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err("card URL refused (non-web scheme)".into());
        }
        if !web_url_host_ok(url) {
            return Err("card URL refused (bad host)".into());
        }
        lines.push(format!("URL:{url}"));
    }
    if !card.note.trim().is_empty() {
        lines.push(format!("NOTE:{}", escape_text(card.note.trim())));
    }
    lines.push("END:VCARD".into());
    let out = lines
        .iter()
        .map(|l| fold_line(l))
        .collect::<Vec<_>>()
        .join("\r\n");
    if out.len() > MAX_CARD_OUTPUT_BYTES {
        return Err("rendered card exceeds the size limit".into());
    }
    Ok(out)
}

/// A parsed iCalendar date or date-time. Times are kept
/// as wall-clock fields plus a UTC flag; converting to
/// an epoch needs a timezone the card may not carry, so
/// no epoch is invented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CardDateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub utc: bool,
    pub date_only: bool,
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse `YYYYMMDD` or `YYYYMMDDTHHMMSS[Z]`, validating
/// the calendar date (including leap years).
pub fn parse_card_datetime(value: &str) -> Result<CardDateTime, String> {
    let v = value.trim();
    // The fixed byte-index slicing below is only sound on
    // ASCII: multibyte input of the right byte length would
    // otherwise panic on a non-char-boundary slice before
    // the digit check runs.
    if !v.is_ascii() {
        return Err("date-time must be YYYYMMDD or YYYYMMDDTHHMMSS[Z]".into());
    }
    let digits = |s: &str| -> Result<i64, String> {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
            return Err("date-time has non-digit fields".into());
        }
        s.parse::<i64>()
            .map_err(|_| "date-time field out of range".to_string())
    };
    if v.len() == 8 {
        let year = digits(&v[0..4])?;
        let month = digits(&v[4..6])? as u32;
        let day = digits(&v[6..8])? as u32;
        validate_date(year, month, day)?;
        return Ok(CardDateTime {
            year,
            month,
            day,
            hour: 0,
            minute: 0,
            second: 0,
            utc: false,
            date_only: true,
        });
    }
    let (body, utc) = match v.strip_suffix('Z') {
        Some(b) => (b, true),
        None => (v, false),
    };
    if body.len() != 15 || &body[8..9] != "T" {
        return Err("date-time must be YYYYMMDD or YYYYMMDDTHHMMSS[Z]".into());
    }
    let year = digits(&body[0..4])?;
    let month = digits(&body[4..6])? as u32;
    let day = digits(&body[6..8])? as u32;
    let hour = digits(&body[9..11])? as u32;
    let minute = digits(&body[11..13])? as u32;
    let second = digits(&body[13..15])? as u32;
    validate_date(year, month, day)?;
    // A leap second (60) is refused, not clamped to 59:
    // silently moving the instant is false-ready.
    if hour > 23 || minute > 59 || second > 59 {
        return Err("time of day out of range".into());
    }
    Ok(CardDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        utc,
        date_only: false,
    })
}

fn validate_date(year: i64, month: u32, day: u32) -> Result<(), String> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err("date out of range".into());
    }
    if day == 0 || day > days_in_month(year, month) {
        return Err("day out of range for month".into());
    }
    Ok(())
}

impl CardDateTime {
    /// Fields are pub, so a hand-built value can be
    /// invalid; render/duration paths validate first.
    pub fn validate(&self) -> Result<(), String> {
        validate_date(self.year, self.month, self.day)?;
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return Err("time of day out of range".into());
        }
        // A date-only value carrying a time or UTC flag
        // would silently drop both on render (proof23).
        if self.date_only && (self.utc || self.hour != 0 || self.minute != 0 || self.second != 0) {
            return Err("date-only value carries a time or UTC flag".into());
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        if self.date_only {
            format!("{:04}{:02}{:02}", self.year, self.month, self.day)
        } else {
            format!(
                "{:04}{:02}{:02}T{:02}{:02}{:02}{}",
                self.year,
                self.month,
                self.day,
                self.hour,
                self.minute,
                self.second,
                if self.utc { "Z" } else { "" }
            )
        }
    }
    /// Days since a civil epoch (Howard Hinnant's
    /// algorithm), checked arithmetic throughout.
    fn days(&self) -> i64 {
        // i128 throughout: pub fields can hold i64::MAX
        // years / u32::MAX months, which overflowed i64.
        let y: i128 = if self.month <= 2 {
            self.year as i128 - 1
        } else {
            self.year as i128
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = ((self.month as i128 + 9) % 12) as i128;
        let doy = (153 * mp + 2) / 5 + self.day as i128 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        (era * 146_097 + doe - 719_468).clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
    /// Signed seconds from `self` to `other` (wall-clock;
    /// meaningful when both share utc/date-only shape).
    pub fn seconds_until(&self, other: &CardDateTime) -> i64 {
        let days = other.days().saturating_sub(self.days());
        let secs = (other.hour as i64 - self.hour as i64) * 3600
            + (other.minute as i64 - self.minute as i64) * 60
            + (other.second as i64 - self.second as i64);
        days.saturating_mul(86_400).saturating_add(secs)
    }
}

/// Recurrence rule shape (RRULE subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recurrence {
    pub freq: String,
    pub interval: u32,
    pub count: Option<u32>,
    pub until: Option<String>,
    pub by_day: Vec<String>,
}

/// `MO`, `1MO`, `-1FR`, `20SU`: optional ordinal
/// (-53..=-1 or 1..=53) plus a weekday code.
fn valid_byday_item(item: &str) -> bool {
    if item.len() < 2 {
        return false;
    }
    // Hostile multibyte items (`€a`) must not panic on
    // the split: a non-boundary is simply malformed.
    let Some((ordinal, weekday)) = item.split_at_checked(item.len() - 2) else {
        return false;
    };
    if !matches!(weekday, "MO" | "TU" | "WE" | "TH" | "FR" | "SA" | "SU") {
        return false;
    }
    ordinal.is_empty()
        || ordinal
            .parse::<i32>()
            .is_ok_and(|n| (-53..=-1).contains(&n) || (1..=53).contains(&n))
}

/// Parse/validate an RRULE value. Unknown parts are
/// counted in `by_day`-style tolerance: recognised keys
/// only, anything else is an error so a mangled rule is
/// not silently half-applied.
pub fn parse_rrule(value: &str) -> Result<Recurrence, String> {
    let mut freq = String::new();
    let mut interval = 1u32;
    let mut count = None;
    let mut until = None;
    let mut by_day = Vec::new();
    let mut seen_keys: Vec<String> = Vec::new();
    for part in value.split(';') {
        let Some((key, val)) = part.split_once('=') else {
            return Err("RRULE part without '='".into());
        };
        let key_upper = key.trim().to_ascii_uppercase();
        if seen_keys.contains(&key_upper) {
            return Err("RRULE part repeated".into());
        }
        seen_keys.push(key_upper.clone());
        match key_upper.as_str() {
            "FREQ" => {
                let f = val.trim().to_ascii_uppercase();
                if !matches!(
                    f.as_str(),
                    "DAILY" | "WEEKLY" | "MONTHLY" | "YEARLY" | "HOURLY" | "MINUTELY"
                ) {
                    return Err("RRULE FREQ not supported".into());
                }
                freq = f;
            }
            "INTERVAL" => {
                interval = val
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or("RRULE INTERVAL out of range")?;
            }
            "COUNT" => {
                count = Some(
                    val.trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (1..=100_000).contains(n))
                        .ok_or("RRULE COUNT out of range")?,
                );
            }
            "UNTIL" => {
                parse_card_datetime(val.trim())?;
                until = Some(val.trim().to_string());
            }
            // BYMONTHDAY/BYMONTH are not modelled; folding
            // them into by_day and re-emitting as BYDAY
            // changed the rule's meaning, so refuse.
            "BYDAY" => {
                for item in val.split(',') {
                    if by_day.len() >= 64 {
                        return Err("RRULE list too long".into());
                    }
                    let item = item.trim().to_ascii_uppercase();
                    if !valid_byday_item(&item) {
                        return Err("RRULE BYDAY item malformed".into());
                    }
                    if by_day.contains(&item) {
                        return Err("RRULE BYDAY item repeated".into());
                    }
                    by_day.push(item);
                }
            }
            _ => return Err(format!("RRULE part not supported: {}", truncate(key))),
        }
    }
    if freq.is_empty() {
        return Err("RRULE has no FREQ".into());
    }
    if count.is_some() && until.is_some() {
        return Err("RRULE must not carry both COUNT and UNTIL".into());
    }
    // Ordinal BYDAY (`1MO`, `-1FR`) is only meaningful
    // for MONTHLY/YEARLY rules (proof23, RFC 5545).
    if !matches!(freq.as_str(), "MONTHLY" | "YEARLY") && by_day.iter().any(|item| item.len() > 2) {
        return Err("RRULE ordinal BYDAY needs MONTHLY or YEARLY".into());
    }
    Ok(Recurrence {
        freq,
        interval,
        count,
        until,
        by_day,
    })
}

/// A parsed VEVENT (typed subset).
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for CalendarEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalendarEvent")
            .field("uid_bytes", &self.uid.len())
            .field("summary_bytes", &self.summary.len())
            .field("location_bytes", &self.location.len())
            .field("description_bytes", &self.description.len())
            .field("status", &self.status)
            .field("other_properties", &self.other_properties)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct CalendarEvent {
    pub uid: String,
    pub summary: String,
    pub location: String,
    pub description: String,
    pub status: String,
    pub start: Option<CardDateTime>,
    pub end: Option<CardDateTime>,
    pub recurrence: Option<Recurrence>,
    pub other_properties: usize,
    pub warnings: Vec<String>,
}

impl CalendarEvent {
    /// Event length in seconds when both ends parse and
    /// share a shape; `None` otherwise.
    pub fn duration_secs(&self) -> Option<i64> {
        match (self.start, self.end) {
            (Some(start), Some(end))
                if start.date_only == end.date_only
                    && start.utc == end.utc
                    && start.validate().is_ok()
                    && end.validate().is_ok()
                    && end >= start =>
            {
                Some(start.seconds_until(&end))
            }
            _ => None,
        }
    }
    pub fn summary_line(&self) -> String {
        // Hand-built pub fields can be invalid; never
        // present a month-13 date as a real start
        // (proof25).
        let when = match self.start {
            Some(s) if s.validate().is_ok() => s.render(),
            Some(_) => "(invalid start)".into(),
            None => "(no start)".into(),
        };
        format!(
            "{} at {}{}",
            if self.summary.is_empty() {
                "(untitled)"
            } else if looks_sensitive(&self.summary) {
                "(sensitive summary withheld)"
            } else {
                &self.summary
            },
            when,
            match self.duration_secs() {
                Some(secs) => format!(", {}s", secs),
                None => String::new(),
            }
        )
    }
}

/// Parse the first VEVENT of an iCalendar payload.
pub fn parse_icalendar(text: &str) -> Result<CalendarEvent, String> {
    guard_input(text)?;
    let lines = unfold_lines(text)?;
    let mut event = CalendarEvent::default();
    let mut in_calendar = false;
    let mut in_event = false;
    let mut seen_event = false;
    let mut closed_event = false;
    let mut closed_calendar = false;
    let mut properties = 0usize;
    let mut seen_dtstamp = false;
    let mut seen_duration = false;
    // Nested components (VALARM) inside the VEVENT:
    // their properties are not event properties and
    // must not claim singletons (DESCRIPTION above all).
    let mut nested_depth = 0usize;
    let mut calendar_version: Option<String> = None;
    let mut seen_singletons: Vec<&'static str> = Vec::new();
    for (line_at, line) in lines.iter().enumerate() {
        let upper = line.trim().to_ascii_uppercase();
        if nested_depth > 0 {
            if upper.starts_with("BEGIN:") {
                nested_depth += 1;
            } else if upper.starts_with("END:") {
                nested_depth -= 1;
            }
            continue;
        }
        if in_event && upper.starts_with("BEGIN:") && upper != "BEGIN:VEVENT" {
            nested_depth = 1;
            event.other_properties += 1;
            continue;
        }
        match upper.as_str() {
            "BEGIN:VCALENDAR" => {
                in_calendar = true;
                continue;
            }
            "END:VCALENDAR" => {
                closed_calendar = true;
                // Content after the envelope (a second
                // calendar, trailing properties) must not
                // vanish silently (proof25).
                if lines[line_at + 1..].iter().any(|l| !l.trim().is_empty()) {
                    event
                        .warnings
                        .push("content after END:VCALENDAR ignored".into());
                }
                break;
            }
            "BEGIN:VEVENT" => {
                if in_calendar && closed_event {
                    // Only the first VEVENT is modelled; a
                    // second must not vanish silently.
                    event
                        .warnings
                        .push("additional VEVENT in payload ignored".into());
                } else if in_calendar && !closed_event {
                    in_event = true;
                    seen_event = true;
                }
                continue;
            }
            "END:VEVENT" => {
                if in_event {
                    closed_event = true;
                }
                in_event = false;
                continue;
            }
            _ => {}
        }
        if !in_event {
            if in_calendar && !closed_calendar {
                if let Some(version) = upper.strip_prefix("VERSION:") {
                    calendar_version = Some(version.trim().to_string());
                }
            }
            continue;
        }
        properties += 1;
        if properties > MAX_CARD_PROPERTIES {
            return Err("event exceeds the property limit".into());
        }
        let prop = parse_property(line)?;
        // Singleton properties: a duplicate must not
        // silently overwrite the first value.
        let singleton: Option<&'static str> = match prop.name.as_str() {
            "UID" => Some("UID"),
            "SUMMARY" => Some("SUMMARY"),
            "LOCATION" => Some("LOCATION"),
            "DESCRIPTION" => Some("DESCRIPTION"),
            "STATUS" => Some("STATUS"),
            "DTSTART" => Some("DTSTART"),
            "DTEND" => Some("DTEND"),
            "DTSTAMP" => Some("DTSTAMP"),
            "RRULE" => Some("RRULE"),
            _ => None,
        };
        if let Some(name) = singleton {
            if seen_singletons.contains(&name) {
                event.warnings.push(format!("duplicate {name} property"));
                continue;
            }
            seen_singletons.push(name);
        }
        match prop.name.as_str() {
            "DTSTAMP" => {
                // Required by RFC 5545; validate the shape
                // but keep no value. It must be a UTC
                // date-time: a floating/date-only stamp is
                // not the instant it claims (proof25).
                let stamp = parse_card_datetime(&prop.value)?;
                if stamp.date_only || !stamp.utc {
                    event.warnings.push("DTSTAMP is not a UTC date-time".into());
                }
                seen_dtstamp = true;
            }
            "UID" => event.uid = prop.text(),
            "SUMMARY" => event.summary = prop.text(),
            "LOCATION" => event.location = prop.text(),
            "DESCRIPTION" => event.description = prop.text(),
            "STATUS" => {
                event.status = prop.value.trim().to_ascii_uppercase();
                if !matches!(
                    event.status.as_str(),
                    "CONFIRMED" | "TENTATIVE" | "CANCELLED"
                ) {
                    event.warnings.push("unknown event STATUS".into());
                }
            }
            "DTSTART" | "DTEND" => {
                // A TZID parameter names a timezone the
                // model does not carry; keeping the wall
                // time as floating and rendering it back
                // silently moves the event, so warn
                // (proof24).
                if prop.param("TZID").is_some() {
                    event.warnings.push(format!(
                        "{} TZID parameter not modelled (time kept as floating)",
                        prop.name
                    ));
                }
                let parsed = parse_card_datetime(&prop.value)?;
                // A VALUE parameter contradicting the
                // value shape (`VALUE=DATE` with a
                // date-time) discards the declared type
                // silently (proof25).
                if let Some(declared) = prop.param("VALUE") {
                    let declared = declared.trim().to_ascii_uppercase();
                    let matches_shape = match declared.as_str() {
                        "DATE" => parsed.date_only,
                        "DATE-TIME" => !parsed.date_only,
                        _ => false,
                    };
                    if !matches_shape {
                        event.warnings.push(format!(
                            "{} VALUE parameter does not match the value shape",
                            prop.name
                        ));
                    }
                }
                if prop.name == "DTSTART" {
                    event.start = Some(parsed);
                } else {
                    event.end = Some(parsed);
                }
            }
            "DURATION" => {
                // Not modelled: it must not vanish into
                // other_properties without a word, or a
                // rendered copy loses the event length
                // (proof24).
                seen_duration = true;
                event.warnings.push("DURATION property not modelled".into());
                event.other_properties += 1;
            }
            "RRULE" => event.recurrence = Some(parse_rrule(&prop.value)?),
            // Meaningful properties the model does not
            // carry (instance exceptions/additions, the
            // recurrence instance identity, busy/free,
            // privacy class, people) must not vanish into
            // other_properties without a word: rendering
            // would silently change the event (proof25,
            // as DURATION in proof24).
            "EXDATE" | "RDATE" | "RECURRENCE-ID" | "TRANSP" | "CLASS" | "ATTENDEE"
            | "ORGANIZER" | "GEO" => {
                event
                    .warnings
                    .push(format!("{} property not modelled", prop.name));
                event.other_properties += 1;
            }
            _ => event.other_properties += 1,
        }
    }
    if !in_calendar || !seen_event || !closed_event || !closed_calendar {
        return Err("not a complete iCalendar payload with a VEVENT".into());
    }
    if event.start.is_none() {
        event.warnings.push("event has no DTSTART".into());
    }
    if let (Some(start), Some(end)) = (event.start, event.end) {
        if start.date_only != end.date_only || start.utc != end.utc {
            // Mixed VALUE shapes (proof22): a date-only or
            // floating DTEND against a UTC date-time
            // DTSTART has no defined duration.
            return Err("DTEND shape does not match DTSTART".into());
        }
        if end < start {
            // Refused, not warned-and-kept: a negative
            // duration event is malformed, and every
            // downstream consumer would have to guess.
            return Err("DTEND is before DTSTART".into());
        }
        if start.date_only && end == start {
            // All-day DTEND is exclusive (proof23): equal
            // to DTSTART is a zero-length event.
            return Err("all-day DTEND must be after DTSTART".into());
        }
    }
    if let (Some(start), Some(until)) = (
        event.start,
        event
            .recurrence
            .as_ref()
            .and_then(|r| r.until.as_deref())
            .and_then(|u| parse_card_datetime(u).ok()),
    ) {
        if until.date_only != start.date_only || until.utc != start.utc || until < start {
            // UNTIL must match DTSTART's shape and not
            // precede it (proof22, RFC 5545).
            return Err("RRULE UNTIL does not match DTSTART".into());
        }
    }
    if seen_duration && event.end.is_some() {
        // RFC 5545 allows DTEND or DURATION, not both.
        event
            .warnings
            .push("DTEND and DURATION both present".into());
    }
    if event.uid.is_empty() {
        event.warnings.push("event has no UID".into());
    }
    if !seen_dtstamp {
        event.warnings.push("event has no DTSTAMP".into());
    }
    match calendar_version.as_deref() {
        None => event.warnings.push("calendar has no VERSION".into()),
        Some("2.0") => {}
        Some(other) => event
            .warnings
            .push(format!("unknown iCalendar version {other:?}")),
    }
    Ok(event)
}

/// Render a VEVENT inside a VCALENDAR envelope.
pub fn render_icalendar(event: &CalendarEvent) -> Result<String, String> {
    for field in [
        &event.summary,
        &event.location,
        &event.description,
        &event.uid,
    ] {
        if field.len() > MAX_CARD_FIELD_BYTES || looks_sensitive(field) {
            return Err("event field refused (size or sensitivity)".into());
        }
        // As in render_vcard: refuse control characters
        // rather than letting escape_text strip them and
        // render different text than the event holds
        // (proof24).
        if field
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err("event field refused (control character)".into());
        }
    }
    // UID and DTSTART are mandatory in a rendered VEVENT
    // (proof22, RFC 5545); parse still warns and keeps,
    // render is the refusal point, as with vCard FN.
    if event.uid.trim().is_empty() {
        return Err("event has no UID".into());
    }
    let Some(start) = event.start else {
        return Err("event has no DTSTART".into());
    };
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".into(),
        "PRODID:-//CrabbyFiles//Clipboard//EN".into(),
        "BEGIN:VEVENT".into(),
    ];
    lines.push(format!("UID:{}", escape_text(event.uid.trim())));
    start.validate()?;
    lines.push(format!("DTSTART:{}", start.render()));
    if let Some(end) = event.end {
        end.validate()?;
        if start.date_only != end.date_only || start.utc != end.utc {
            return Err("DTEND shape does not match DTSTART".into());
        }
        // Parse refuses DTEND before DTSTART; render must
        // not emit what parse would reject (proof21).
        if end < start {
            return Err("DTEND is before DTSTART".into());
        }
        if start.date_only && end == start {
            return Err("all-day DTEND must be after DTSTART".into());
        }
        lines.push(format!("DTEND:{}", end.render()));
    }
    // Whitespace-only fields are omitted (proof23).
    if !event.summary.trim().is_empty() {
        lines.push(format!("SUMMARY:{}", escape_text(event.summary.trim())));
    }
    if !event.location.trim().is_empty() {
        lines.push(format!("LOCATION:{}", escape_text(event.location.trim())));
    }
    if !event.description.trim().is_empty() {
        lines.push(format!(
            "DESCRIPTION:{}",
            escape_text(event.description.trim())
        ));
    }
    if !event.status.trim().is_empty() {
        let status = event.status.trim().to_ascii_uppercase();
        if !matches!(status.as_str(), "CONFIRMED" | "TENTATIVE" | "CANCELLED") {
            return Err("event status not recognised".into());
        }
        lines.push(format!("STATUS:{status}"));
    }
    if let Some(rrule) = &event.recurrence {
        if rrule.interval == 0 {
            return Err("RRULE INTERVAL must be at least 1".into());
        }
        // Normalise case as parse_rrule does, so a
        // hand-built lowercase rule renders canonically.
        let mut value = format!(
            "FREQ={};INTERVAL={}",
            rrule.freq.trim().to_ascii_uppercase(),
            rrule.interval
        );
        if let Some(count) = rrule.count {
            value.push_str(&format!(";COUNT={count}"));
        }
        if let Some(until) = &rrule.until {
            let until_dt = parse_card_datetime(until)?;
            if until_dt.date_only != start.date_only
                || until_dt.utc != start.utc
                || until_dt < start
            {
                return Err("RRULE UNTIL does not match DTSTART".into());
            }
            value.push_str(&format!(";UNTIL={}", until.trim()));
        }
        if !rrule.by_day.is_empty() {
            // Trim items as parse_rrule does: a hand-built
            // ` MO ` rendered verbatim as the invalid
            // `BYDAY= MO ` (proof24).
            let by_day: Vec<String> = rrule
                .by_day
                .iter()
                .map(|d| d.trim().to_ascii_uppercase())
                .collect();
            value.push_str(&format!(";BYDAY={}", by_day.join(",")));
        }
        // Re-validate the assembled rule before emitting.
        parse_rrule(&value)?;
        lines.push(format!("RRULE:{value}"));
    }
    lines.push("END:VEVENT".into());
    lines.push("END:VCALENDAR".into());
    let out = lines
        .iter()
        .map(|l| fold_line(l))
        .collect::<Vec<_>>()
        .join("\r\n");
    if out.len() > MAX_CARD_OUTPUT_BYTES {
        return Err("rendered calendar exceeds the size limit".into());
    }
    Ok(out)
}

/// Parse a vCard from one entry; sensitive refused.
pub fn vcard_for_entry(entry: &Entry) -> Result<VCard, String> {
    guard_entry(entry)?;
    parse_vcard(&entry.text)
}

/// Parse an iCalendar event from one entry; sensitive
/// refused.
pub fn event_for_entry(entry: &Entry) -> Result<CalendarEvent, String> {
    guard_entry(entry)?;
    parse_icalendar(&entry.text)
}

/// Detect + summarise one entry's card shape. Sensitive
/// entries refused; non-cards report `Neither`.
pub fn card_summary_for_entry(entry: &Entry) -> Result<(CardKind, String), String> {
    guard_entry(entry)?;
    Ok(match detect_card(&entry.text) {
        CardKind::VCard => (CardKind::VCard, parse_vcard(&entry.text)?.summary()),
        CardKind::ICalendar => (
            CardKind::ICalendar,
            parse_icalendar(&entry.text)?.summary_line(),
        ),
        CardKind::Neither => (CardKind::Neither, "not a contact/calendar card".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str, sensitive: bool) -> Entry {
        Entry {
            id: 1,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 100,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        }
    }

    const VCARD: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nORG:Analytical Engines\\, Ltd\r\nTITLE:Programmer\r\nEMAIL;TYPE=work:ada@example.com\r\nTEL;TYPE=cell:+44 20 7946 0000\r\nURL:https://example.com/ada\r\nNOTE:First programmer\\nNotes on the engine\r\nX-CUSTOM:whatever\r\nEND:VCARD\r\n";

    #[test]
    fn vcard_parses_typed_fields() {
        let card = parse_vcard(VCARD).unwrap();
        assert_eq!(card.full_name, "Ada Lovelace");
        assert_eq!(card.family_name, "Lovelace");
        assert_eq!(card.given_name, "Ada");
        assert_eq!(card.org, "Analytical Engines, Ltd");
        assert_eq!(card.emails, vec!["ada@example.com"]);
        assert_eq!(card.phones.len(), 1);
        assert!(card.note.contains("First programmer\nNotes"));
        assert_eq!(card.other_properties, 1);
        assert!(card.warnings.is_empty(), "{:?}", card.warnings);
    }

    #[test]
    fn vcard_round_trips_through_render() {
        let card = parse_vcard(VCARD).unwrap();
        let rendered = render_vcard(&card).unwrap();
        let again = parse_vcard(&rendered).unwrap();
        assert_eq!(again.full_name, card.full_name);
        assert_eq!(again.org, card.org);
        assert_eq!(again.emails, card.emails);
        assert_eq!(again.note, card.note);
    }

    #[test]
    fn folding_never_splits_utf8_and_unfolds() {
        let long = format!("NOTE:{}", "é".repeat(100));
        let folded = fold_line(&long);
        for physical in folded.split("\r\n") {
            assert!(physical.len() <= FOLD_OCTETS, "{}", physical.len());
        }
        let unfolded = unfold_lines(&folded).unwrap();
        assert_eq!(unfolded, vec![long]);
    }

    #[test]
    fn folded_input_and_escapes_parse() {
        let text = "BEGIN:VCARD\nVERSION:3.0\nFN:Long Name That Was Folded Acr\n oss Lines\nEMAIL;WORK:long@example.com\nEND:VCARD\n";
        let card = parse_vcard(text).unwrap();
        assert_eq!(card.full_name, "Long Name That Was Folded Across Lines");
        assert_eq!(card.emails, vec!["long@example.com"]);
    }

    #[test]
    fn malformed_cards_error_not_panic() {
        assert!(parse_vcard("hello").is_err());
        assert!(parse_vcard("BEGIN:VCARD\nFN:No End\n").is_err());
        assert!(parse_vcard("BEGIN:VCARD\nEND:VCARD\n").is_err()); // no VERSION
        assert!(parse_vcard("BEGIN:VCARD\nVERSION:4.0\nBADLINE\nEND:VCARD\n").is_err());
        let card =
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nEMAIL:not-an-email\nEND:VCARD\n").unwrap();
        assert_eq!(card.warnings.len(), 2); // bad email + no FN
    }

    const ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:event-1@example.com\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nDTEND:20261220T163000Z\r\nSUMMARY:Team sync\\, weekly\r\nLOCATION:Room 3\r\nSTATUS:CONFIRMED\r\nRRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=10;BYDAY=MO,WE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn icalendar_parses_event_and_duration() {
        let event = parse_icalendar(ICS).unwrap();
        assert_eq!(event.summary, "Team sync, weekly");
        assert_eq!(event.duration_secs(), Some(5400));
        let rrule = event.recurrence.as_ref().unwrap();
        assert_eq!(rrule.freq, "WEEKLY");
        assert_eq!(rrule.interval, 2);
        assert_eq!(rrule.count, Some(10));
        assert_eq!(rrule.by_day, vec!["MO", "WE"]);
        assert!(event.warnings.is_empty(), "{:?}", event.warnings);
        let rendered = render_icalendar(&event).unwrap();
        let again = parse_icalendar(&rendered).unwrap();
        assert_eq!(again.summary, event.summary);
        assert_eq!(again.duration_secs(), Some(5400));
        assert_eq!(again.recurrence, event.recurrence);
    }

    #[test]
    fn datetime_validation_including_leap_years() {
        assert!(parse_card_datetime("20240229").is_ok());
        assert!(parse_card_datetime("20230229").is_err());
        assert!(parse_card_datetime("20261301").is_err());
        assert!(parse_card_datetime("20261220T246000Z").is_err());
        assert!(parse_card_datetime("2026122").is_err());
        assert!(parse_card_datetime("20261220T150000Z").unwrap().utc);
        let a = parse_card_datetime("20261220T150000Z").unwrap();
        let b = parse_card_datetime("20261221T150000Z").unwrap();
        assert_eq!(a.seconds_until(&b), 86_400);
    }

    #[test]
    fn datetime_multibyte_input_errors_not_panics() {
        // 8-byte and 15-byte values whose multibyte chars
        // straddle the fixed slice boundaries: these used
        // to panic on non-char-boundary slicing.
        assert_eq!("aaaéaaa".len(), 8);
        assert!(parse_card_datetime("aaaéaaa").is_err());
        assert_eq!("20261220T150é0".len(), 15);
        assert!(parse_card_datetime("20261220T150é0").is_err());
        assert!(parse_card_datetime("20261220T150é0Z").is_err());
        assert!(parse_card_datetime("éééé").is_err());
        // Reachable paths: DTSTART/DTEND and RRULE UNTIL.
        let bad_start = ICS.replace("DTSTART:20261220T150000Z", "DTSTART:aaaéaaa");
        assert!(parse_icalendar(&bad_start).is_err());
        let bad_end = ICS.replace("DTEND:20261220T163000Z", "DTEND:20261220T150é0Z");
        assert!(parse_icalendar(&bad_end).is_err());
        assert!(parse_rrule("FREQ=DAILY;UNTIL=aaaéaaa").is_err());
        assert!(parse_rrule("FREQ=DAILY;UNTIL=20261220T150é0").is_err());
    }

    #[test]
    fn rrule_validation() {
        assert!(parse_rrule("FREQ=DAILY;COUNT=5;UNTIL=20270101").is_err());
        assert!(parse_rrule("COUNT=5").is_err());
        assert!(parse_rrule("FREQ=FORTNIGHTLY").is_err());
        assert!(parse_rrule("FREQ=DAILY;INTERVAL=0").is_err());
        assert!(parse_rrule("FREQ=DAILY;BOGUS=1").is_err());
        assert_eq!(parse_rrule("FREQ=MONTHLY").unwrap().interval, 1);
    }

    #[test]
    fn detect_and_entry_summaries() {
        assert_eq!(detect_card(VCARD), CardKind::VCard);
        assert_eq!(detect_card(ICS), CardKind::ICalendar);
        assert_eq!(detect_card("just a note"), CardKind::Neither);
        let (kind, summary) = card_summary_for_entry(&entry(VCARD, false)).unwrap();
        assert_eq!(kind, CardKind::VCard);
        assert!(summary.contains("Ada Lovelace"));
    }

    #[test]
    fn sensitive_cards_refused_everywhere() {
        let secret_card =
            "BEGIN:VCARD\nVERSION:4.0\nFN:Someone\nNOTE:password: hunter2secret\nEND:VCARD\n";
        assert!(parse_vcard(secret_card).is_err());
        assert_eq!(detect_card(secret_card), CardKind::Neither);
        let flagged = entry(VCARD, true);
        assert!(vcard_for_entry(&flagged).is_err());
        assert!(event_for_entry(&entry(ICS, true)).is_err());
        assert!(card_summary_for_entry(&flagged).is_err());
        let mut card = parse_vcard(VCARD).unwrap();
        card.note = "password: hunter2secret".into();
        assert!(render_vcard(&card).is_err());
    }

    #[test]
    fn hostile_inputs_bounded() {
        let big = "x".repeat(MAX_CARD_INPUT_BYTES + 1);
        assert!(parse_vcard(&big).is_err());
        // Injection attempt via a field cannot create
        // extra properties: newlines are escaped.
        let mut card = VCard {
            full_name: "Eve\nEMAIL:evil@example.com".into(),
            ..VCard::default()
        };
        card.version = "4.0".into();
        let rendered = render_vcard(&card).unwrap();
        let parsed = parse_vcard(&rendered).unwrap();
        assert!(parsed.emails.is_empty(), "{rendered}");
        assert!(parsed.full_name.contains("Eve"));
    }
}
