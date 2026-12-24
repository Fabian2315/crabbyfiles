//! Interoperability with other mail clients and senders:
//! `.eml` / mbox import+export, `List-Unsubscribe` handling
//! (RFC 2369 / RFC 8058), and calendar invites
//! (`text/calendar`, iTIP RFC 5546) with RSVP reply drafts.
//!
//! Honest limits: exporting serializes the *stored* message
//! (headers Crabby keeps, plain/HTML bodies, attachments with
//! local data) — it is not a byte-exact copy of the wire
//! original, which the local store does not retain. Metadata-
//! only attachments export as a labelled placeholder part, never
//! as invented bytes. Unsubscribe https links are never fetched
//! automatically (no tracking-pixel behaviour); a one-click
//! (RFC 8058) POST is only described here, the GUI asks first
//! and this module performs no network I/O at all. RSVP builds
//! a compose *draft* with a `METHOD:REPLY` calendar part; the
//! user reviews and queues it like any other mail.

use crate::{
    base64_encode, encode_quoted_printable, format_date_full, mime_filename_param,
    parse_mime_message, sanitize_attachment_filename, text_body_needs_quoted_printable, Address,
    Attachment, ComposeDraft, Flags, MailStore, Message,
};

/// Largest mbox/.eml import accepted in one call (hostile-file
/// guard; the GUI reads the file the user named).
pub const MAX_IMPORT_BYTES: usize = 256 * 1024 * 1024;
/// Largest number of messages one import adds.
pub const MAX_IMPORT_MESSAGES: usize = 20_000;

// ---------- RFC 5322 serialization (.eml) ----------

fn header_safe(value: &str) -> String {
    // A stored field must never break out into a new header.
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn encode_header_value(value: &str) -> String {
    let value = header_safe(value);
    // ASCII with no encoded-word lookalike and no unfoldable
    // token goes out raw; anything else is RFC 2047 B-encoded
    // in <=45-byte chunks split on scalar boundaries (a chunk
    // boundary inside a UTF-8 sequence would decode to
    // replacement characters in every reader).
    if value.is_ascii() && !value.contains("=?") && value.split(' ').all(|w| w.len() <= 70) {
        return value;
    }
    let mut words: Vec<String> = Vec::new();
    let mut chunk = String::new();
    for c in value.chars() {
        if chunk.len() + c.len_utf8() > 45 && !chunk.is_empty() {
            words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
            chunk = String::new();
        }
        chunk.push(c);
    }
    if !chunk.is_empty() || words.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
    }
    words.join("\r\n ")
}

/// A stored Message-ID reduced to the one id that may be
/// re-emitted inside `<...>`: first token only, no brackets,
/// whitespace, or controls (`a@x> <spoof@x` exports as `a@x`).
fn export_message_id(value: &str) -> String {
    header_safe(value)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['<', '>'])
        .to_string()
}

fn address_header(addrs: &[Address]) -> String {
    addrs
        .iter()
        .map(|a| {
            // A stored email with list syntax in it must not
            // become extra recipients on re-import.
            let email: String = header_safe(&a.email)
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '<' | '>' | ',' | ';'))
                .collect();
            match &a.name {
                Some(name) if !name.trim().is_empty() => {
                    let name = header_safe(name);
                    // ASCII specials are quoted (`Doe, John`);
                    // non-ASCII / lookalikes encode instead.
                    let display = if name.is_ascii()
                        && !name.contains("=?")
                        && name.split(' ').all(|w| w.len() <= 70)
                        && name.chars().any(|c| "()<>[]:;@\\,.\"".contains(c))
                    {
                        format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
                    } else {
                        encode_header_value(&name)
                    };
                    format!("{display} <{email}>")
                }
                _ => email,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn base64_lines(data: &[u8]) -> String {
    let encoded = base64_encode(data);
    let mut out = String::new();
    let bytes = encoded.as_bytes();
    for chunk in bytes.chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// One text part (headers + blank line + body, no trailing
/// CRLF added): 8bit normally, quoted-printable when a line
/// is over-long or carries trailing WSP/controls that raw
/// export would corrupt.
fn text_part(ctype: &str, body: &str) -> String {
    let body = body.replace("\r\n", "\n").replace('\r', "\n");
    if text_body_needs_quoted_printable(&body) {
        format!(
            "Content-Type: {ctype}; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{}",
            encode_quoted_printable(&body)
        )
    } else {
        format!(
            "Content-Type: {ctype}; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}",
            body.replace('\n', "\r\n")
        )
    }
}

/// Serialize a stored message as an RFC 5322 `.eml` document
/// (CRLF line endings). See module docs for what is and is not
/// preserved.
pub fn message_to_eml(msg: &Message) -> String {
    let mut out = String::new();
    let mut push = |name: &str, value: String| {
        if !value.trim().is_empty() {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
    };
    push("From", address_header(std::slice::from_ref(&msg.from)));
    push("To", address_header(&msg.to));
    push("Cc", address_header(&msg.cc));
    push("Subject", encode_header_value(&msg.subject));
    push("Date", rfc2822_date(msg.date_unix));
    if let Some(id) = &msg.message_id_header {
        push("Message-ID", format!("<{}>", export_message_id(id)));
    }
    if let Some(id) = &msg.in_reply_to {
        push("In-Reply-To", format!("<{}>", export_message_id(id)));
    }
    if !msg.references.is_empty() {
        push(
            "References",
            msg.references
                .iter()
                .map(|r| format!("<{}>", export_message_id(r)))
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    if let Some(list) = &msg.list_id {
        push("List-Id", header_safe(list));
    }
    if let Some(unsub) = &msg.list_unsubscribe {
        push("List-Unsubscribe", header_safe(unsub));
    }
    if msg.list_unsubscribe_post {
        push("List-Unsubscribe-Post", "List-Unsubscribe=One-Click".into());
    }
    // Flags ride in X-Status so an mbox/.eml round trip (ours
    // or another client's) keeps read/flagged/answered state;
    // the importer reads the same letters back.
    let mut x_status = String::new();
    if msg.flags.read {
        x_status.push('R');
    }
    if msg.flags.flagged {
        x_status.push('F');
    }
    if msg.flags.answered {
        x_status.push('A');
    }
    if msg.flags.deleted {
        x_status.push('D');
    }
    if msg.flags.draft {
        x_status.push('T');
    }
    push("X-Status", x_status);
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str("X-Crabby-Mail-Export: stored-message serialization, not wire-original\r\n");

    let has_html = msg
        .body_html
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty());
    let mut boundary = format!(
        "crabby-{}-{}",
        msg.date_unix.unsigned_abs(),
        msg.id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
    );
    // The boundary is predictable, so a hostile body could
    // contain a fake delimiter line and spoof the multipart
    // structure on re-import. Lengthen it until it occurs
    // nowhere in the text parts (base64 payloads cannot
    // contain the hyphenated boundary at all).
    while msg.body_text.contains(&boundary)
        || msg
            .body_html
            .as_deref()
            .is_some_and(|h| h.contains(&boundary))
        || msg
            .attachments
            .iter()
            .any(|a| a.filename.contains(&boundary))
    {
        boundary.push_str("-x");
    }
    if msg.attachments.is_empty() && !has_html {
        out.push_str(&text_part("text/plain", &msg.body_text));
        if !out.ends_with("\r\n") {
            out.push_str("\r\n");
        }
        return out;
    }
    out.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    // Body part (alternative when HTML exists).
    if has_html {
        let alt = format!("{boundary}-alt");
        out.push_str(&format!(
            "--{boundary}\r\nContent-Type: multipart/alternative; boundary=\"{alt}\"\r\n\r\n"
        ));
        out.push_str(&format!("--{alt}\r\n"));
        out.push_str(&text_part("text/plain", &msg.body_text));
        out.push_str("\r\n");
        out.push_str(&format!("--{alt}\r\n"));
        out.push_str(&text_part(
            "text/html",
            msg.body_html.as_deref().unwrap_or(""),
        ));
        out.push_str("\r\n");
        out.push_str(&format!("--{alt}--\r\n"));
    } else {
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str(&text_part("text/plain", &msg.body_text));
        out.push_str("\r\n");
    }
    for att in &msg.attachments {
        let name = sanitize_attachment_filename(&att.filename);
        // A stored content type with parameter syntax in it
        // must not smuggle parameters (or a second type) into
        // the export; anything but token/token is octet-stream.
        let ctype = {
            let raw = header_safe(&att.content_type).to_ascii_lowercase();
            let token = |x: &str| {
                !x.is_empty()
                    && x.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-')
                    })
            };
            match raw.split_once('/') {
                Some((t, sub)) if token(t.trim()) && token(sub.trim()) => {
                    format!("{}/{}", t.trim(), sub.trim())
                }
                _ => "application/octet-stream".to_string(),
            }
        };
        if att.has_data() {
            out.push_str(&format!(
                "--{boundary}\r\nContent-Type: {ctype}; {}\r\nContent-Disposition: attachment; {}\r\n",
                mime_filename_param("name", &name),
                mime_filename_param("filename", &name)
            ));
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            out.push_str(&base64_lines(&att.data));
        } else {
            // Metadata only locally: say so in the part instead
            // of inventing bytes. Exactly one Content-Type:
            // the placeholder is text, not the original type.
            out.push_str(&format!(
                "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; {}\r\n\r\n",
                mime_filename_param("filename", &name)
            ));
            out.push_str(&format!(
                "[Crabby Mail export: attachment {name} ({ctype}, {} bytes) was metadata-only in the local store; its bytes were not exported.]\r\n",
                att.size_bytes
            ));
        }
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    out
}

/// RFC 2822 date in UTC, e.g. `Thu, 17 Dec 2026 13:03:05 +0000`.
pub fn rfc2822_date(unix: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = crate::civil_from_days(days);
    // 1970-01-01 was a Thursday.
    let dow = DAYS[days.rem_euclid(7) as usize];
    format!(
        "{dow}, {d:02} {} {y} {:02}:{:02}:{:02} +0000",
        MONTHS[(m.saturating_sub(1).min(11)) as usize],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ---------- mbox ----------

/// Export messages as an mbox (mboxrd: `>From ` escaping).
pub fn messages_to_mbox(messages: &[&Message]) -> String {
    let mut out = String::new();
    for msg in messages {
        out.push_str(&format!(
            "From {} {}\r\n",
            header_safe(&msg.from.email),
            rfc2822_date(msg.date_unix)
        ));
        let eml = message_to_eml(msg);
        for line in eml.split("\r\n") {
            if line.starts_with("From ") || line.starts_with(">From ") {
                out.push('>');
            }
            out.push_str(line);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
    }
    out
}

/// Split mbox text into raw messages (mboxo/mboxrd `>From `
/// unescaping, `X-Status`/`Status` flag letters honoured).
pub fn parse_mbox(text: &str) -> Vec<(String, Flags)> {
    let mut messages: Vec<(String, Flags)> = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("From ") && is_mbox_separator(line) {
            if let Some(raw) = current.take() {
                messages.push(finish_mbox_message(raw));
            }
            current = Some(String::new());
            continue;
        }
        let Some(cur) = &mut current else {
            // Preamble before the first separator: if it looks
            // like a bare .eml, keep it as one message.
            if line.contains(':') || !line.trim().is_empty() {
                current = Some(format!("{line}\n"));
            }
            continue;
        };
        let unescaped = if let Some(rest) = line.strip_prefix('>') {
            if rest.starts_with("From ") || rest.starts_with(">From ") {
                rest.to_string()
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };
        cur.push_str(&unescaped);
        cur.push('\n');
    }
    if let Some(raw) = current.take() {
        if !raw.trim().is_empty() {
            messages.push(finish_mbox_message(raw));
        }
    }
    messages
}

fn is_mbox_separator(line: &str) -> bool {
    // `From sender@host Thu Dec 17 13:03:05 2026` (asctime) or
    // our own `From sender@host Thu, 17 Dec 2026 ... +0000`.
    // A body line "From the team: ..." has no @ and no date.
    let rest = &line[5..];
    rest.contains('@')
        || rest
            .split_whitespace()
            .any(|w| w.len() == 4 && w.bytes().all(|b| b.is_ascii_digit()))
}

fn finish_mbox_message(raw: String) -> (String, Flags) {
    let (headers, _) = crate::parse_headers(&raw);
    let mut flags = Flags::default();
    for name in ["x-status", "status"] {
        if let Some(value) = crate::get_header(&headers, name) {
            for c in value.chars() {
                match c {
                    'R' | 'O' => flags.read = true,
                    'F' => flags.flagged = true,
                    'A' => flags.answered = true,
                    'D' => flags.deleted = true,
                    'T' => flags.draft = true,
                    _ => {}
                }
            }
        }
    }
    (raw, flags)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped_duplicates: usize,
    pub skipped_unparseable: usize,
}

impl MailStore {
    /// Import raw `.eml` or mbox text into a folder. Messages
    /// whose Message-ID already exists in the account are
    /// skipped as duplicates (re-importing the same file is a
    /// no-op, not a doubling). Returns an honest count report.
    pub fn import_mail_text(
        &mut self,
        account_id: &str,
        folder_id: &str,
        text: &str,
        now_unix: i64,
    ) -> Result<ImportReport, String> {
        if text.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "import file is {} bytes; the limit is {MAX_IMPORT_BYTES}",
                text.len()
            ));
        }
        match self.folder(folder_id) {
            None => return Err("import target folder does not exist".into()),
            // A mismatched pair would file mail under one
            // account in another account's folder (and dedupe
            // against the wrong account).
            Some(folder) if folder.account_id != account_id => {
                return Err("import target folder belongs to a different account".into());
            }
            Some(_) => {}
        }
        let raws = parse_mbox(text);
        if raws.is_empty() {
            return Err("no messages found in the import text".into());
        }
        let mut report = ImportReport::default();
        for (raw, mbox_flags) in raws.into_iter().take(MAX_IMPORT_MESSAGES) {
            let parsed = parse_mime_message(&raw);
            if parsed.from.is_none() && parsed.subject.is_empty() && parsed.body_text.is_empty() {
                report.skipped_unparseable += 1;
                continue;
            }
            if let Some(mid) = &parsed.message_id {
                let duplicate = self.messages.iter().any(|m| {
                    m.account_id == account_id
                        && m.message_id_header.as_deref() == Some(mid.as_str())
                });
                if duplicate {
                    report.skipped_duplicates += 1;
                    continue;
                }
            }
            let mut msg = parsed.into_message(account_id, folder_id, now_unix);
            msg.flags = mbox_flags;
            msg.labels.push("imported".into());
            self.add_message(msg);
            report.imported += 1;
        }
        Ok(report)
    }

    /// Export one folder as mbox text (oldest first, the order
    /// other clients expect).
    pub fn export_folder_mbox(&self, folder_id: &str) -> String {
        let mut messages: Vec<&Message> = self
            .messages
            .iter()
            .filter(|m| m.folder_id == folder_id)
            .collect();
        messages.sort_by(|a, b| a.date_unix.cmp(&b.date_unix).then_with(|| a.id.cmp(&b.id)));
        messages_to_mbox(&messages)
    }
}

// ---------- List-Unsubscribe ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnsubscribeAction {
    /// `mailto:` target: compose a prefilled unsubscribe mail.
    Mailto { address: String, subject: String },
    /// https link. Never fetched automatically; the GUI shows
    /// it and the user decides. `one_click` is the RFC 8058
    /// signal that a POST with `List-Unsubscribe=One-Click`
    /// is the intended mechanism.
    Https { url: String, one_click: bool },
}

/// Parse a stored `List-Unsubscribe` header value into the
/// actions it offers, mailto first (no network, no tracking).
pub fn unsubscribe_actions(msg: &Message) -> Vec<UnsubscribeAction> {
    let Some(raw) = &msg.list_unsubscribe else {
        return Vec::new();
    };
    // RFC 2369 targets are angle-bracketed; a URL or mailto
    // query may itself contain commas, so split on brackets
    // when present instead of naively on ','.
    let mut parts: Vec<String> = Vec::new();
    let mut rest = raw.as_str();
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else {
            break;
        };
        parts.push(rest[open + 1..open + close].trim().to_string());
        rest = &rest[open + close + 1..];
    }
    if parts.is_empty() {
        parts = raw.split(',').map(|p| p.trim().to_string()).collect();
    }
    let mut actions = Vec::new();
    for part in &parts {
        let part = part.trim();
        let lower = part.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("mailto:").map(|_| &part[7..]) {
            let (address, query) = match rest.split_once('?') {
                Some((a, q)) => (a, Some(q)),
                None => (rest, None),
            };
            let mut subject = "unsubscribe".to_string();
            if let Some(query) = query {
                for pair in query.split('&') {
                    if let Some(v) = pair.strip_prefix("subject=") {
                        // A decoded %0D%0A must never reach a
                        // draft subject (header injection at
                        // send time is refused, but the draft
                        // should not carry it at all).
                        subject = percent_decode(v)
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .collect::<String>()
                            .trim()
                            .to_string();
                    }
                }
            }
            if crate::is_valid_email(address) {
                actions.push(UnsubscribeAction::Mailto {
                    address: address.to_string(),
                    subject,
                });
            }
        } else if lower.starts_with("https://")
            && !part.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            actions.push(UnsubscribeAction::Https {
                url: part.to_string(),
                one_click: msg.list_unsubscribe_post,
            });
        }
        // http:// and other schemes are deliberately not
        // offered: no plaintext unsubscribe, no exotic schemes.
    }
    actions.sort_by_key(|a| match a {
        UnsubscribeAction::Mailto { .. } => 0,
        UnsubscribeAction::Https { .. } => 1,
    });
    actions
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- calendar invites (iTIP) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rsvp {
    Accept,
    Tentative,
    Decline,
}

impl Rsvp {
    pub fn partstat(self) -> &'static str {
        match self {
            Rsvp::Accept => "ACCEPTED",
            Rsvp::Tentative => "TENTATIVE",
            Rsvp::Decline => "DECLINED",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Rsvp::Accept => "Accept",
            Rsvp::Tentative => "Tentative",
            Rsvp::Decline => "Decline",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalendarInvite {
    /// iTIP METHOD (REQUEST, CANCEL, REPLY, PUBLISH...).
    pub method: String,
    pub uid: String,
    pub summary: String,
    pub organizer: String,
    pub location: String,
    /// Raw DTSTART value as written (kept verbatim for the
    /// reply; display uses `start_label`).
    pub dtstart: String,
    pub dtend: String,
    pub sequence: u64,
    pub description: String,
}

impl CalendarInvite {
    pub fn is_request(&self) -> bool {
        self.method.eq_ignore_ascii_case("REQUEST")
    }
    pub fn is_cancel(&self) -> bool {
        self.method.eq_ignore_ascii_case("CANCEL")
    }
    /// Human label for DTSTART: parsed UTC/local forms get a
    /// readable date, anything else is shown verbatim (honest,
    /// never a guessed timezone conversion).
    pub fn start_label(&self) -> String {
        match parse_ics_datetime(&self.dtstart) {
            // format_date_full already carries the UTC label.
            Some(unix) => format_date_full(unix),
            None if self.dtstart.is_empty() => "time not specified".into(),
            None => self.dtstart.clone(),
        }
    }
}

/// Parse `20261217T130305Z` / `20261217T130305` / `20261217`
/// as UTC for display. Returns None for anything else.
pub fn parse_ics_datetime(value: &str) -> Option<i64> {
    let v = value.trim().trim_end_matches('Z');
    let (date, time) = match v.split_once('T') {
        Some((d, t)) => (d, t),
        None => (v, "000000"),
    };
    // Byte-length checks alone are not enough: slicing a
    // multi-byte date/time at fixed offsets would panic on a
    // hostile DTSTART, so require plain ASCII digits first.
    if date.len() != 8
        || time.len() < 6
        || !date.bytes().all(|b| b.is_ascii_digit())
        || !time.as_bytes()[..6].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let num = |s: &str| s.parse::<i64>().ok();
    let (y, mo, d) = (num(&date[0..4])?, num(&date[4..6])?, num(&date[6..8])?);
    let (h, mi, s) = (num(&time[0..2])?, num(&time[2..4])?, num(&time[4..6])?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(crate::days_from_civil(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + s)
}

fn ics_unescape(value: &str) -> String {
    value
        .replace("\\n", "\n")
        .replace("\\N", "\n")
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\\\", "\\")
}

fn ics_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace(',', "\\,")
        .replace(';', "\\;")
}

/// Parse the first VEVENT of an iCalendar document. Line
/// unfolding (leading space/tab) and `NAME;PARAM=...:value`
/// forms are handled; unknown properties are ignored.
pub fn parse_calendar_invite(ics: &str) -> Option<CalendarInvite> {
    let mut lines: Vec<String> = Vec::new();
    for raw in ics.lines() {
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            lines.last_mut().unwrap().push_str(raw[1..].trim_end());
        } else {
            lines.push(raw.trim_end().to_string());
        }
    }
    let mut invite = CalendarInvite::default();
    let mut in_event = false;
    let mut saw_event = false;
    for line in &lines {
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        let name = name_params
            .split(';')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let value = value.trim();
        match name.as_str() {
            "METHOD" => invite.method = value.to_ascii_uppercase(),
            "BEGIN" if value.eq_ignore_ascii_case("VEVENT") => {
                in_event = true;
                saw_event = true;
            }
            "END" if value.eq_ignore_ascii_case("VEVENT") => break,
            _ if !in_event => {}
            "UID" => invite.uid = value.to_string(),
            "SUMMARY" => invite.summary = ics_unescape(value),
            "ORGANIZER" => {
                invite.organizer = value
                    .strip_prefix("mailto:")
                    .or_else(|| value.strip_prefix("MAILTO:"))
                    .unwrap_or(value)
                    .to_string()
            }
            "LOCATION" => invite.location = ics_unescape(value),
            "DTSTART" => invite.dtstart = value.to_string(),
            "DTEND" => invite.dtend = value.to_string(),
            "SEQUENCE" => invite.sequence = value.parse().unwrap_or(0),
            "DESCRIPTION" => invite.description = ics_unescape(value),
            _ => {}
        }
    }
    saw_event.then_some(invite)
}

/// The invite carried by a message, if any: a `text/calendar`
/// attachment (or `.ics` file) with local data.
pub fn message_invite(msg: &Message) -> Option<CalendarInvite> {
    for att in &msg.attachments {
        let is_calendar = att.content_type.starts_with("text/calendar")
            || att.filename.to_ascii_lowercase().ends_with(".ics");
        if is_calendar && att.has_data() {
            if let Some(invite) = parse_calendar_invite(&String::from_utf8_lossy(&att.data)) {
                return Some(invite);
            }
        }
    }
    None
}

/// Build an RSVP compose draft: addressed to the organizer,
/// carrying a `METHOD:REPLY` calendar part with this attendee's
/// PARTSTAT. The user reviews and queues it; nothing is sent
/// by building the draft.
pub fn rsvp_draft(
    invite: &CalendarInvite,
    original: &Message,
    attendee: &Address,
    rsvp: Rsvp,
    draft_id: &str,
    now_unix: i64,
) -> ComposeDraft {
    let organizer = if invite.organizer.is_empty() {
        original.from.email.clone()
    } else {
        invite.organizer.clone()
    };
    let summary = if invite.summary.is_empty() {
        original.subject.clone()
    } else {
        invite.summary.clone()
    };
    let stamp = ics_stamp(now_unix);
    let ics = format!(
        "BEGIN:VCALENDAR\r\nPRODID:-//Crabby Mail//EN\r\nVERSION:2.0\r\nMETHOD:REPLY\r\n\
         BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:{stamp}\r\nDTSTART:{dtstart}\r\n\
         {dtend}SUMMARY:{summary}\r\nORGANIZER:mailto:{organizer}\r\n\
         ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}\r\nSEQUENCE:{sequence}\r\n\
         END:VEVENT\r\nEND:VCALENDAR\r\n",
        uid = ics_escape(&invite.uid),
        dtstart = if invite.dtstart.is_empty() {
            stamp.clone()
        } else {
            invite.dtstart.clone()
        },
        dtend = if invite.dtend.is_empty() {
            String::new()
        } else {
            format!("DTEND:{}\r\n", invite.dtend)
        },
        summary = ics_escape(&summary),
        partstat = rsvp.partstat(),
        attendee = attendee.email,
        sequence = invite.sequence,
    );
    let mut draft = ComposeDraft::new(draft_id, &original.account_id, now_unix);
    draft.to = vec![organizer];
    draft.subject = format!("{}: {}", rsvp.label(), summary);
    draft.body = format!(
        "{} {} the invitation \"{}\" ({}).\n",
        attendee.display(),
        match rsvp {
            Rsvp::Accept => "accepted",
            Rsvp::Tentative => "tentatively accepted",
            Rsvp::Decline => "declined",
        },
        summary,
        invite.start_label()
    );
    draft.in_reply_to = original.message_id_header.clone();
    draft.attachments.push(Attachment::with_data(
        "invite-reply.ics",
        "text/calendar; method=REPLY",
        ics.into_bytes(),
    ));
    draft
}

/// UTC iCalendar timestamp (also used to seed the demo invite).
pub fn ics_stamp_for_demo(unix: i64) -> String {
    ics_stamp(unix)
}

fn ics_stamp(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = crate::civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_mailbox, FolderKind};

    #[test]
    fn eml_round_trips_through_the_mime_parser() {
        let store = demo_mailbox(1_800_000_000);
        let msg = store
            .messages
            .iter()
            .find(|m| !m.attachments.is_empty())
            .unwrap();
        let eml = message_to_eml(msg);
        assert!(eml.contains("X-Crabby-Mail-Export:"));
        let parsed = parse_mime_message(&eml);
        assert_eq!(parsed.subject, msg.subject);
        assert_eq!(parsed.from.unwrap().email, msg.from.email);
        // Metadata-only attachment exports as a labelled part,
        // never invented bytes.
        assert!(eml.contains("metadata-only in the local store"));
    }

    #[test]
    fn mbox_export_import_round_trip_and_dedupe() {
        let mut store = demo_mailbox(1_800_000_000);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mbox = store.export_folder_mbox(&inbox);
        assert!(mbox.starts_with("From "));
        // Flags are exported (X-Status), not just imported.
        assert!(mbox.contains("X-Status: R"), "{mbox}");
        // Re-import into the same account: every message with a
        // Message-ID dedupes; the rest import once.
        let before = store.messages.len();
        let report = store
            .import_mail_text(&acc, &inbox, &mbox, 1_800_000_100)
            .unwrap();
        assert!(report.skipped_duplicates >= 1, "{report:?}");
        assert_eq!(store.messages.len(), before + report.imported);
        // Body line starting with "From " survives escaping.
        let tricky = "From a@b.example Thu, 17 Dec 2026 10:00:00 +0000\n\
                      From: a@b.example\nSubject: hi\nMessage-ID: <t1@b.example>\n\n\
                      From the whole team, hello.\n";
        let report = store
            .import_mail_text(&acc, &inbox, tricky, 1_800_000_200)
            .unwrap();
        assert_eq!(report.imported, 1);
        let imported = store
            .messages
            .iter()
            .find(|m| m.message_id_header.as_deref() == Some("t1@b.example"))
            .unwrap();
        assert!(imported.body_text.contains("From the whole team"));
        let again = store
            .import_mail_text(&acc, &inbox, tricky, 1_800_000_300)
            .unwrap();
        assert_eq!(again.skipped_duplicates, 1);
    }

    #[test]
    fn unsubscribe_actions_mailto_first_https_never_http() {
        let mut store = demo_mailbox(1_800_000_000);
        let msg = &mut store.messages[0];
        msg.list_unsubscribe = Some(
            "<https://lists.example.com/u/123>, <mailto:leave@lists.example.com?subject=bye%20now>, <http://insecure.example.com/u>"
                .into(),
        );
        msg.list_unsubscribe_post = true;
        let actions = unsubscribe_actions(msg);
        assert_eq!(actions.len(), 2);
        assert!(
            matches!(&actions[0], UnsubscribeAction::Mailto { address, subject }
            if address == "leave@lists.example.com" && subject == "bye now")
        );
        assert!(matches!(
            &actions[1],
            UnsubscribeAction::Https {
                one_click: true,
                ..
            }
        ));
        // Angle-bracket parsing keeps commas inside a URL,
        // schemes are case-insensitive, and a percent-decoded
        // CRLF in the subject is neutralised.
        msg.list_unsubscribe = Some(
            "<HTTPS://lists.example.com/u?a=1,b=2>, <Mailto:leave@lists.example.com?subject=bye%0D%0ABcc:%20evil@example.com>"
                .into(),
        );
        let actions = unsubscribe_actions(msg);
        assert_eq!(actions.len(), 2, "{actions:?}");
        assert!(
            matches!(&actions[0], UnsubscribeAction::Mailto { subject, .. }
            if !subject.contains('\r') && !subject.contains('\n')),
            "{actions:?}"
        );
        assert!(
            matches!(&actions[1], UnsubscribeAction::Https { url, .. }
            if url == "HTTPS://lists.example.com/u?a=1,b=2"),
            "{actions:?}"
        );
    }

    #[test]
    fn invite_parse_and_rsvp_draft() {
        let ics = "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n\
                   UID:evt-1@example.com\r\nSUMMARY:Design review\\, weekly\r\n\
                   ORGANIZER;CN=Maya:mailto:maya@example.com\r\n\
                   DTSTART:20261218T150000Z\r\nDTEND:20261218T160000Z\r\n\
                   LOCATION:Room 4\r\nSEQUENCE:2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let invite = parse_calendar_invite(ics).unwrap();
        assert!(invite.is_request());
        assert_eq!(invite.summary, "Design review, weekly");
        assert_eq!(invite.organizer, "maya@example.com");
        assert!(invite.start_label().contains("UTC"));

        let store = demo_mailbox(1_800_000_000);
        let original = &store.messages[0];
        let me = Address::new(Some("Demo User"), "demo@crabby.local");
        let draft = rsvp_draft(&invite, original, &me, Rsvp::Accept, "d1", 1_800_000_000);
        assert_eq!(draft.to, vec!["maya@example.com".to_string()]);
        let reply = String::from_utf8_lossy(&draft.attachments[0].data).into_owned();
        assert!(reply.contains("METHOD:REPLY"));
        assert!(reply.contains("PARTSTAT=ACCEPTED"));
        assert!(reply.contains("UID:evt-1@example.com"));
    }

    #[test]
    fn hostile_ics_datetime_and_boundary_and_import_mismatch() {
        // Multi-byte DTSTART must not panic the invite card.
        assert_eq!(parse_ics_datetime("ab\u{20ac}cdeT123456"), None);
        assert_eq!(parse_ics_datetime("20261218T12\u{20ac}456"), None);
        let invite = CalendarInvite {
            dtstart: "ab\u{20ac}cdeT123456".into(),
            ..CalendarInvite::default()
        };
        assert_eq!(invite.start_label(), "ab\u{20ac}cdeT123456");
        assert!(!CalendarInvite {
            dtstart: "20261218T150000Z".into(),
            ..CalendarInvite::default()
        }
        .start_label()
        .contains("UTC UTC"));

        // A body containing the predictable boundary gets a
        // lengthened one, so it cannot spoof a part delimiter.
        let mut store = demo_mailbox(1_800_000_000);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut msg = store.messages[0].clone();
        msg.attachments.clear();
        msg.body_html = Some("<p>x</p>".into());
        let guessed = format!(
            "crabby-{}-{}",
            msg.date_unix.unsigned_abs(),
            msg.id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
        );
        msg.body_text = format!("--{guessed}\r\nContent-Type: text/html\r\n\r\nspoof");
        let eml = message_to_eml(&msg);
        assert!(eml.contains(&format!("boundary=\"{guessed}-x\"")), "{eml}");

        // Import into another account's folder is refused.
        let other = store.add_account("Other", "other@example.com");
        assert!(store
            .import_mail_text(
                &other,
                &inbox,
                "From: a@b.example\nSubject: hi\n\nbody\n",
                1_800_000_100,
            )
            .is_err());
    }

    #[test]
    fn rfc2822_date_known_values() {
        assert_eq!(rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc2822_date(1_797_000_000),
            "Fri, 11 Dec 2026 14:40:00 +0000"
        );
    }
}
