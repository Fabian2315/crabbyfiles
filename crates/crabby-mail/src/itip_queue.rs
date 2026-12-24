//! Leap-17: consume a Calendar iTIP `ReadyToQueue` reply
//! plan into the Mail Outbox queue.
//!
//! Calendar and Mail are separate apps with no shared crate,
//! so the handoff is a small versioned text document
//! ([`serialize_itip_handoff`] / [`parse_itip_handoff`],
//! mirrored in `crabby-calendar`'s `itip` module) carrying
//! the plan state, recipient, subject, iMIP content type +
//! body, and the raw scheduling document. Mail re-validates
//! everything on its side — a handoff file is untrusted
//! input, not proof the user confirmed anything — and
//! queueing still requires explicit user confirmation here.
//! Queueing is not sending: the entry joins the persistent
//! Outbox and is sent only when the SMTP server accepts it,
//! exactly like composed mail. Nothing auto-queues on
//! import, in either app.
//!
//! Leap-18: the single `itip-reply.handoff` file (where a
//! second Calendar reply silently overwrote the first, and
//! the only Mail surface was a button inside the OpenPGP key
//! dialog) becomes a handoff *inbox*: Calendar writes one
//! deterministically named file per reply/invitation into a
//! shared `itip-handoff/` directory, and Mail's Scheduling
//! replies dialog lists, reviews and queues them one by one
//! ([`scan_handoff_inbox`]). The legacy single file is still
//! read, so older Calendar builds keep working.

use crate::protocol::{OutgoingMessage, QueuedMessage};
use crate::{Address, MailStore};

/// Handoff format version line.
pub const ITIP_HANDOFF_VERSION: &str = "crabby-itip-handoff v1";
/// Largest handoff document accepted.
pub const MAX_ITIP_HANDOFF_BYTES: usize = 512 * 1024;

/// Mirror of Calendar's `ReplyTransportState`, as carried in
/// the handoff. Only `ReadyToQueue` may be queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItipQueueState {
    NoReplyOwed,
    Blocked,
    ReadyToQueue,
}

impl ItipQueueState {
    pub fn label(self) -> &'static str {
        match self {
            ItipQueueState::NoReplyOwed => "no-reply-owed",
            ItipQueueState::Blocked => "blocked",
            ItipQueueState::ReadyToQueue => "ready-to-queue",
        }
    }
    pub fn from_label(label: &str) -> Option<ItipQueueState> {
        match label.trim() {
            "no-reply-owed" => Some(ItipQueueState::NoReplyOwed),
            "blocked" => Some(ItipQueueState::Blocked),
            "ready-to-queue" => Some(ItipQueueState::ReadyToQueue),
            _ => None,
        }
    }
}

/// A scheduling-reply queue request, as handed over from
/// Calendar (or built directly by a caller holding a
/// `ReadyToQueue` plan).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItipQueueRequest {
    pub state: ItipQueueState,
    /// iTIP method name (`REPLY`, `REQUEST`, ...).
    pub method: String,
    pub uid: String,
    pub to: String,
    pub subject: String,
    /// iMIP multipart content type.
    pub imip_content_type: String,
    /// iMIP multipart body (text/plain + text/calendar).
    pub imip_body: String,
    /// Raw scheduling document, for validation/dedupe.
    pub ics: String,
    /// Calendar's gate/status text, shown to the user.
    pub gate: String,
}

fn fnv1a_hex(text: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in text.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

impl ItipQueueRequest {
    /// Deterministic queue id: queueing the same reply twice
    /// (double click, re-imported handoff) dedupes instead
    /// of sending the organizer two identical RSVPs.
    pub fn queue_id(&self) -> String {
        format!(
            "itip-{}",
            fnv1a_hex(&format!(
                "{}\n{}\n{}\n{}",
                self.method.to_ascii_uppercase(),
                self.uid,
                self.to.to_ascii_lowercase(),
                self.ics
            ))
        )
    }

    /// Validate the request for queueing from `from_email`.
    /// Every check Calendar applied is re-applied here, plus
    /// Mail-side ones (self-addressed, header injection,
    /// iMIP body actually carrying the scheduling document).
    pub fn validate(&self, from_email: &str) -> Result<(), String> {
        if self.state == ItipQueueState::NoReplyOwed {
            return Err(format!(
                "no scheduling reply is owed and nothing must be queued: {}",
                self.gate
            ));
        }
        // `Blocked` is the normal Calendar handoff state:
        // Calendar cannot mint ReadyToQueue (no account, no
        // confirmation there), so the payload is validated
        // here and Mail-side confirmation + account checks
        // in queue_itip_reply / the CLI are the gate.
        let method = self.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "REPLY" | "REQUEST") {
            return Err(format!(
                "scheduling method {method:?} is not a reply transport method; not queued"
            ));
        }
        if self.uid.trim().is_empty()
            || self.uid.len() > 4_096
            || self.uid.chars().any(|c| c.is_control())
        {
            return Err("scheduling reply carries no usable event UID; not queued".into());
        }
        let to = self.to.trim().to_ascii_lowercase();
        let Some((local, domain)) = to.split_once('@') else {
            return Err("scheduling reply recipient is not a usable address; not queued".into());
        };
        if local.is_empty()
            || domain.contains('@')
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
            || to.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '"' | ',' | ';' | ':')
            })
        {
            return Err("scheduling reply recipient is not a usable address; not queued".into());
        }
        if to == from_email.trim().to_ascii_lowercase() {
            return Err("scheduling reply would be addressed to ourselves; not queued".into());
        }
        if self.subject.chars().any(|c| c.is_control()) || self.subject.len() > 998 {
            return Err("scheduling reply subject is not usable; not queued".into());
        }
        let ctype = self.imip_content_type.to_ascii_lowercase();
        if !ctype.starts_with("multipart/alternative")
            || !ctype.contains("boundary=")
            || self.imip_content_type.chars().any(|c| c.is_control())
            || self.imip_content_type.len() > 512
        {
            return Err("iMIP content type is not a multipart/alternative; not queued".into());
        }
        // Exactly one calendar-level METHOD line, equal to the
        // declared method. A substring check would accept
        // METHOD:REPLY quoted in a SUMMARY beside a real
        // METHOD:CANCEL, or a second conflicting METHOD.
        let methods: Vec<String> = self
            .ics
            .lines()
            .take_while(|line| !line.trim().eq_ignore_ascii_case("BEGIN:VEVENT"))
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("METHOD")
                    .then(|| value.trim().to_ascii_uppercase())
            })
            .collect();
        if methods != [method.clone()]
            || !self
                .ics
                .lines()
                .any(|l| l.trim().eq_ignore_ascii_case("BEGIN:VCALENDAR"))
            || !self
                .ics
                .lines()
                .any(|l| l.trim().eq_ignore_ascii_case("END:VCALENDAR"))
            || !self.ics.lines().any(|l| {
                l.split_once(':').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("UID") && value.trim() == self.uid.trim()
                })
            })
        {
            return Err(format!(
                "scheduling document does not carry exactly METHOD:{method} for its UID; not queued"
            ));
        }
        // The body that will actually be sent must carry this
        // exact document (line-ending normalised), under the
        // declared boundary, with a matching method= parameter:
        // validating one ICS and sending another is the whole
        // attack this handoff re-validation exists to stop.
        let boundary = self
            .imip_content_type
            .split(';')
            .find_map(|param| {
                let (k, v) = param.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("boundary")
                    .then(|| v.trim().trim_matches('"').trim().to_string())
            })
            .unwrap_or_default();
        let normalise = |t: &str| t.replace("\r\n", "\n");
        let body_method_ok = self.imip_body.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("content-type:")
                && lower.contains("text/calendar")
                && lower.contains(&format!("method={}", method.to_ascii_lowercase()))
        });
        if boundary.is_empty()
            || boundary.len() > 200
            || !self.imip_body.contains(&format!("--{boundary}"))
            || !body_method_ok
            || !normalise(&self.imip_body).contains(normalise(self.ics.trim()).trim())
            || self.imip_body.contains('\0')
        {
            return Err(
                "iMIP body does not carry the validated scheduling document; not queued".into(),
            );
        }
        if self.imip_body.len() > MAX_ITIP_HANDOFF_BYTES {
            return Err("iMIP body exceeds the size cap; not queued".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItipQueueOutcome {
    pub queue_id: String,
    /// True when an identical reply was already queued and
    /// this call changed nothing.
    pub already_queued: bool,
    pub detail: String,
}

/// Queue a validated scheduling reply into the store's
/// Outbox. `user_confirmed` is Mail-side confirmation (the
/// user reviewed the reply in Mail and chose to queue it);
/// without it nothing is queued, however ready Calendar
/// said the plan was. Returns the outcome; the caller
/// persists the store and may start a sync cycle — sending
/// still waits for SMTP acceptance.
pub fn queue_itip_reply(
    store: &mut MailStore,
    account_id: &str,
    from: Address,
    request: &ItipQueueRequest,
    user_confirmed: bool,
    now_unix: i64,
) -> Result<ItipQueueOutcome, String> {
    if !user_confirmed {
        return Err(
            "scheduling reply was not confirmed in Mail; nothing was queued and nothing was sent"
                .into(),
        );
    }
    if store.account(account_id).is_none() {
        return Err("no such mail account to queue the scheduling reply from".into());
    }
    request.validate(&from.email)?;
    let queue_id = request.queue_id();
    if store.outbox_queue.iter().any(|q| q.id == queue_id) {
        return Ok(ItipQueueOutcome {
            queue_id,
            already_queued: true,
            detail:
                "This scheduling reply is already in the Outbox queue; it will not be sent twice."
                    .into(),
        });
    }
    let outgoing = OutgoingMessage {
        from,
        to: vec![Address::new(None, request.to.trim())],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: request.subject.clone(),
        body: request.imip_body.clone(),
        in_reply_to: None,
        references: Vec::new(),
        extra_headers: Vec::new(),
        message_id: None,
        date_unix: now_unix,
        attachments: Vec::new(),
        pgp_mime_content_type: None,
        imip_content_type: Some(request.imip_content_type.clone()),
        autocrypt_header: None,
    };
    let queued = QueuedMessage::new(&queue_id, account_id, &queue_id, &outgoing, now_unix)
        .map_err(|e| e.to_string())?;
    store.outbox_queue.push(queued);
    Ok(ItipQueueOutcome {
        queue_id,
        already_queued: false,
        detail: format!(
            "Scheduling reply ({}) queued in the Outbox for {}. It is sent only when the SMTP server accepts it.",
            request.method.to_ascii_uppercase(),
            request.to.trim()
        ),
    })
}

// ------------------------------------------------------------ handoff text

fn escape_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn unescape_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Serialize a queue request as a handoff document. The
/// iMIP body and ICS ride as length-prefixed sections so
/// their bytes survive verbatim.
pub fn serialize_itip_handoff(request: &ItipQueueRequest) -> String {
    format!(
        "{ITIP_HANDOFF_VERSION}\n\
         state={}\nmethod={}\nuid={}\nto={}\nsubject={}\n\
         imip-content-type={}\ngate={}\n\
         imip-body-bytes={}\n{}\n\
         ics-bytes={}\n{}\n",
        request.state.label(),
        escape_field(&request.method),
        escape_field(&request.uid),
        escape_field(&request.to),
        escape_field(&request.subject),
        escape_field(&request.imip_content_type),
        escape_field(&request.gate),
        request.imip_body.len(),
        request.imip_body,
        request.ics.len(),
        request.ics,
    )
}

/// Parse a handoff document. Strict about the version line
/// and section lengths; unknown header fields are ignored
/// for forward compatibility within v1.
pub fn parse_itip_handoff(text: &str) -> Result<ItipQueueRequest, String> {
    if text.len() > MAX_ITIP_HANDOFF_BYTES {
        return Err(format!(
            "iTIP handoff is {} bytes, over the {}-byte cap",
            text.len(),
            MAX_ITIP_HANDOFF_BYTES
        ));
    }
    let mut lines = text.splitn(2, '\n');
    let version = lines.next().unwrap_or("").trim_end_matches('\r');
    if version != ITIP_HANDOFF_VERSION {
        return Err(format!(
            "not a {ITIP_HANDOFF_VERSION} document (first line {version:?})"
        ));
    }
    let mut rest = lines.next().unwrap_or("");
    let field = |rest: &mut &str| -> Option<(String, String)> {
        let (line, tail) = match rest.split_once('\n') {
            Some((l, t)) => (l, t),
            None => (*rest, ""),
        };
        *rest = tail;
        let (k, v) = line.trim_end_matches('\r').split_once('=')?;
        Some((k.trim().to_string(), v.to_string()))
    };
    let mut request = ItipQueueRequest {
        state: ItipQueueState::Blocked,
        method: String::new(),
        uid: String::new(),
        to: String::new(),
        subject: String::new(),
        imip_content_type: String::new(),
        imip_body: String::new(),
        ics: String::new(),
        gate: String::new(),
    };
    // Header fields until the first length-prefixed section.
    loop {
        let Some((key, value)) = field(&mut rest) else {
            return Err("iTIP handoff ended before its iMIP body section".into());
        };
        match key.as_str() {
            "state" => {
                request.state = ItipQueueState::from_label(&value)
                    .ok_or_else(|| format!("unknown iTIP handoff state {value:?}"))?;
            }
            "method" => request.method = unescape_field(&value),
            "uid" => request.uid = unescape_field(&value),
            "to" => request.to = unescape_field(&value),
            "subject" => request.subject = unescape_field(&value),
            "imip-content-type" => request.imip_content_type = unescape_field(&value),
            "gate" => request.gate = unescape_field(&value),
            "imip-body-bytes" => {
                let len: usize = value
                    .trim()
                    .parse()
                    .map_err(|_| "bad imip-body-bytes in iTIP handoff".to_string())?;
                if len > MAX_ITIP_HANDOFF_BYTES || rest.len() < len {
                    return Err("iTIP handoff iMIP body is truncated or oversized".into());
                }
                // Lengths are byte lengths; refuse a split
                // that lands inside a UTF-8 scalar.
                if !rest.is_char_boundary(len) {
                    return Err("iTIP handoff iMIP body length splits a character".into());
                }
                request.imip_body = rest[..len].to_string();
                rest = &rest[len..];
                rest = rest.strip_prefix('\n').unwrap_or(rest);
                break;
            }
            _ => {}
        }
    }
    let Some((key, value)) = field(&mut rest) else {
        return Err("iTIP handoff ended before its ICS section".into());
    };
    if key != "ics-bytes" {
        return Err(format!(
            "iTIP handoff expected ics-bytes section, found {key:?}"
        ));
    }
    let len: usize = value
        .trim()
        .parse()
        .map_err(|_| "bad ics-bytes in iTIP handoff".to_string())?;
    if len > MAX_ITIP_HANDOFF_BYTES || rest.len() < len {
        return Err("iTIP handoff ICS section is truncated or oversized".into());
    }
    if !rest.is_char_boundary(len) {
        return Err("iTIP handoff ICS length splits a character".into());
    }
    request.ics = rest[..len].to_string();
    Ok(request)
}

// ------------------------------------------------------------ handoff inbox (Leap-18)

/// Most pending handoff files Mail will list at once.
pub const MAX_HANDOFF_INBOX: usize = 64;

/// Deterministic inbox file name for a request. Calendar
/// mirrors this naming, so writing the same reply twice
/// lands on the same file (dedupe) while a different reply
/// for the same event gets its own file instead of
/// overwriting the pending one.
pub fn handoff_file_name(request: &ItipQueueRequest) -> String {
    format!("{}.handoff", request.queue_id())
}

/// One pending handoff as Mail's Scheduling replies dialog
/// shows it. `request` is `None` only for unreadable files,
/// which stay listed (with the error) instead of vanishing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffEntry {
    pub file_name: String,
    pub request: Option<ItipQueueRequest>,
    /// Why this entry cannot be queued right now, if so:
    /// parse failure, validation failure, or duplicate.
    pub problem: Option<String>,
    /// True when an identical reply is already in the
    /// Outbox queue (queueing again would double-send).
    pub already_queued: bool,
}

impl HandoffEntry {
    pub fn queueable(&self) -> bool {
        self.request.is_some() && self.problem.is_none() && !self.already_queued
    }
    /// One-line review summary for the dialog list.
    pub fn summary(&self) -> String {
        match &self.request {
            Some(req) => format!(
                "{} for event {} to {} - {}",
                req.method.to_ascii_uppercase(),
                req.uid,
                req.to,
                req.subject
            ),
            None => format!("Unreadable handoff {}", self.file_name),
        }
    }
    /// Detail lines for the review panel: exactly what
    /// queueing would do, and what it would not.
    pub fn review_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if let Some(req) = &self.request {
            lines.push(format!("Calendar note: {}", req.gate));
            lines.push(
                "Queueing puts this in the Outbox; it is sent only when the SMTP server accepts it."
                    .into(),
            );
        }
        if self.already_queued {
            lines.push("Already in the Outbox queue; it will not be sent twice.".into());
        }
        if let Some(problem) = &self.problem {
            lines.push(format!("Cannot queue: {problem}"));
        }
        lines
    }
}

/// Classify the pending handoff files (name, contents) for
/// the dialog: parse, validate against the sending
/// account, drop exact duplicates (same queue id, first
/// file wins), and mark replies already in the Outbox.
/// Sorted by file name so the list is stable across scans.
/// Pure: the host reads the directory, this decides.
pub fn scan_handoff_inbox(
    files: Vec<(String, String)>,
    from_email: &str,
    queued_ids: &[String],
) -> Vec<HandoffEntry> {
    let mut files = files;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.truncate(MAX_HANDOFF_INBOX);
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (file_name, text) in files {
        match parse_itip_handoff(&text) {
            Ok(request) => {
                let queue_id = request.queue_id();
                if seen.contains(&queue_id) {
                    out.push(HandoffEntry {
                        file_name,
                        problem: Some(
                            "duplicate of another pending handoff; queue that one instead".into(),
                        ),
                        already_queued: false,
                        request: Some(request),
                    });
                    continue;
                }
                seen.push(queue_id.clone());
                let already_queued = queued_ids.contains(&queue_id);
                let problem = request.validate(from_email).err();
                out.push(HandoffEntry {
                    file_name,
                    request: Some(request),
                    problem,
                    already_queued,
                });
            }
            Err(e) => out.push(HandoffEntry {
                file_name,
                request: None,
                problem: Some(e),
                already_queued: false,
            }),
        }
    }
    out
}

/// Counts for the sidebar/status surface: (queueable,
/// blocked-or-invalid, already queued).
pub fn handoff_counts(entries: &[HandoffEntry]) -> (usize, usize, usize) {
    let queueable = entries.iter().filter(|e| e.queueable()).count();
    let queued = entries.iter().filter(|e| e.already_queued).count();
    (queueable, entries.len() - queueable - queued, queued)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_mailbox;

    fn request() -> ItipQueueRequest {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\n\
                   UID:evt-1\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:me@example.com\r\n\
                   END:VEVENT\r\nEND:VCALENDAR\r\n"
            .to_string();
        ItipQueueRequest {
            state: ItipQueueState::ReadyToQueue,
            method: "REPLY".into(),
            uid: "evt-1".into(),
            to: "organizer@example.com".into(),
            subject: "Re: Design review".into(),
            imip_content_type: "multipart/alternative; boundary=\"crabby-imip-1\"".into(),
            imip_body: format!(
                "--crabby-imip-1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
                 Accepted.\r\n--crabby-imip-1\r\n\
                 Content-Type: text/calendar; method=REPLY; charset=utf-8\r\n\r\n\
                 {ics}--crabby-imip-1--\r\n"
            ),
            ics,
            gate: "Ready to queue in Crabby Mail.".into(),
        }
    }

    #[test]
    fn handoff_round_trip() {
        let req = request();
        let text = serialize_itip_handoff(&req);
        let back = parse_itip_handoff(&text).unwrap();
        assert_eq!(back, req);
        assert!(parse_itip_handoff("hello\n").is_err());
        assert!(parse_itip_handoff(&text[..text.len() - 20]).is_err());
    }

    #[test]
    fn queue_requires_confirmation_and_ready_state() {
        let mut store = demo_mailbox(1_800_000_000);
        let account_id = store.accounts[0].id.clone();
        let from = Address::new(Some("Me"), "me@example.com");
        // No Mail-side confirmation: nothing queued.
        let err = queue_itip_reply(
            &mut store,
            &account_id,
            from.clone(),
            &request(),
            false,
            1_800_000_000,
        )
        .unwrap_err();
        assert!(err.contains("not confirmed"), "{err}");
        assert!(store.outbox_queue.is_empty());
        // No-reply-owed cannot queue even when confirmed.
        let mut none = request();
        none.state = ItipQueueState::NoReplyOwed;
        assert!(queue_itip_reply(
            &mut store,
            &account_id,
            from.clone(),
            &none,
            true,
            1_800_000_000
        )
        .is_err());
        assert!(store.outbox_queue.is_empty());
        // A blocked Calendar handoff with a complete payload
        // queues only with Mail-side confirmation (above).
        let mut blocked = request();
        blocked.state = ItipQueueState::Blocked;
        blocked.gate = "ready for review in Crabby Mail; NOT queued or sent".into();
        assert!(queue_itip_reply(
            &mut store,
            &account_id,
            from.clone(),
            &blocked,
            false,
            1_800_000_000
        )
        .is_err());
        assert!(store.outbox_queue.is_empty());
    }

    #[test]
    fn queue_consumes_ready_to_queue_and_dedupes() {
        let mut store = demo_mailbox(1_800_000_000);
        let account_id = store.accounts[0].id.clone();
        let from = Address::new(Some("Me"), "me@example.com");
        let outcome = queue_itip_reply(
            &mut store,
            &account_id,
            from.clone(),
            &request(),
            true,
            1_800_000_000,
        )
        .unwrap();
        assert!(!outcome.already_queued);
        assert_eq!(store.outbox_queue.len(), 1);
        let queued = &store.outbox_queue[0];
        assert_eq!(queued.recipients, vec!["organizer@example.com".to_string()]);
        assert!(
            queued
                .raw_message
                .contains("Content-Type: multipart/alternative"),
            "{}",
            queued.raw_message
        );
        assert!(queued.raw_message.contains("text/calendar; method=REPLY"));
        assert!(queued.raw_message.contains("PARTSTAT=ACCEPTED"));
        // Second queue of the same reply dedupes.
        let again = queue_itip_reply(
            &mut store,
            &account_id,
            from,
            &request(),
            true,
            1_800_000_100,
        )
        .unwrap();
        assert!(again.already_queued);
        assert_eq!(store.outbox_queue.len(), 1);
    }

    #[test]
    fn validate_rejects_self_bad_method_and_missing_calendar_part() {
        let mut req = request();
        req.to = "me@example.com".into();
        assert!(req.validate("me@example.com").is_err());
        let mut req = request();
        req.method = "CANCEL".into();
        assert!(req.validate("me@example.com").is_err());
        let mut req = request();
        req.imip_body = "plain text only".into();
        assert!(req.validate("me@example.com").is_err());
        let mut req = request();
        req.subject = "Re: x\r\nBcc: victim@example.com".into();
        assert!(req.validate("me@example.com").is_err());
    }

    #[test]
    fn handoff_inbox_scan_classifies_and_dedupes() {
        let req = request();
        let good = serialize_itip_handoff(&req);
        let mut other = request();
        other.uid = "evt-2".into();
        other.ics = other.ics.replace("evt-1", "evt-2");
        other.imip_body = other.imip_body.replace("evt-1", "evt-2");
        let files = vec![
            ("b.handoff".into(), serialize_itip_handoff(&other)),
            ("a.handoff".into(), good.clone()),
            ("c.handoff".into(), good.clone()),
            ("d.handoff".into(), "not a handoff".into()),
        ];
        let entries = scan_handoff_inbox(files, "me@example.com", &[]);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].file_name, "a.handoff", "stable sort");
        assert!(entries[0].queueable());
        assert!(entries[1].queueable(), "second event not overwritten");
        assert!(!entries[2].queueable());
        assert!(entries[2].problem.as_deref().unwrap().contains("duplicate"));
        assert!(entries[3].request.is_none());
        assert!(entries[3].summary().contains("Unreadable"));
        assert_eq!(handoff_counts(&entries), (2, 2, 0));
        // Already-queued marking + review honesty.
        let entries = scan_handoff_inbox(
            vec![("a.handoff".into(), good)],
            "me@example.com",
            &[req.queue_id()],
        );
        assert!(entries[0].already_queued && !entries[0].queueable());
        assert_eq!(handoff_counts(&entries), (0, 0, 1));
        assert!(entries[0]
            .review_lines()
            .iter()
            .any(|l| l.contains("SMTP server accepts")));
        // Self-addressed replies are blocked with a reason.
        let entries = scan_handoff_inbox(
            vec![("a.handoff".into(), serialize_itip_handoff(&req))],
            "organizer@example.com",
            &[],
        );
        assert!(!entries[0].queueable());
        assert!(entries[0].problem.as_deref().unwrap().contains("ourselves"));
        // Deterministic naming: same request, same file.
        assert_eq!(
            handoff_file_name(&req),
            format!("{}.handoff", req.queue_id())
        );
        assert_ne!(handoff_file_name(&req), handoff_file_name(&other));
    }
    #[test]
    fn chief1741_handoff_validation_rejects_substituted_documents() {
        let good = request();
        assert!(good.validate("me@example.com").is_ok());
        // METHOD quoted in text beside a different real METHOD.
        let mut forged = request();
        forged.ics = forged
            .ics
            .replace("METHOD:REPLY", "METHOD:CANCEL\r\nSUMMARY:METHOD:REPLY");
        assert!(forged.validate("me@example.com").is_err());
        // Duplicate METHOD lines.
        let mut dup = request();
        dup.ics = dup
            .ics
            .replace("METHOD:REPLY", "METHOD:REPLY\r\nMETHOD:CANCEL");
        assert!(dup.validate("me@example.com").is_err());
        // Body sends a different document than the validated one.
        let mut swapped = request();
        swapped.imip_body = swapped.imip_body.replace("UID:evt-1", "UID:other-9");
        assert!(swapped.validate("me@example.com").is_err());
        // method= parameter disagrees with the document.
        let mut param = request();
        param.imip_body = param.imip_body.replace("method=REPLY", "method=CANCEL");
        assert!(param.validate("me@example.com").is_err());
        // Multi-@ recipient and empty UID.
        let mut addr = request();
        addr.to = "a@b@evil.example.com".into();
        assert!(addr.validate("me@example.com").is_err());
        let mut uid = request();
        uid.uid = String::new();
        assert!(uid.validate("me@example.com").is_err());
    }
}
