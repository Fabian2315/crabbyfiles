//! Delivery / disposition notifications: RFC 3464 DSN and
//! RFC 3798 MDN parsing plus a safe follow-up planner.
//!
//! Honest scope: this is a bounded, pure parser/planner over the
//! machine-readable `message/delivery-status` and
//! `message/disposition-notification` bodies (or a whole raw
//! message containing them). It never sends, retries, suppresses,
//! or deletes anything: [`plan_dsn_follow_up`] returns advice the
//! host/GUI must confirm. Permanent failures are never planned as
//! automatic resends, and a `delayed` notice is never treated as a
//! final failure. No network, no credentials, no telemetry.

use std::collections::BTreeSet;
use std::fmt;

pub const MAX_DSN_BYTES: usize = 512 * 1024;
pub const MAX_DSN_RECIPIENTS: usize = 256;
pub const MAX_DSN_FIELD_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsnError {
    TooLarge,
    TooManyRecipients,
    FieldTooLarge,
    ControlCharacter,
    MissingField(&'static str),
    InvalidStatus(String),
    InvalidAction(String),
    InvalidDisposition(String),
    NotADsn,
    NotAnMdn,
}

impl fmt::Display for DsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DsnError::TooLarge => write!(f, "notification exceeds {MAX_DSN_BYTES} bytes"),
            DsnError::TooManyRecipients => {
                write!(f, "notification exceeds {MAX_DSN_RECIPIENTS} recipients")
            }
            DsnError::FieldTooLarge => {
                write!(f, "notification field exceeds {MAX_DSN_FIELD_BYTES} bytes")
            }
            DsnError::ControlCharacter => write!(f, "notification contains control characters"),
            DsnError::MissingField(name) => write!(f, "notification missing {name}"),
            DsnError::InvalidStatus(s) => write!(f, "invalid DSN status code: {s}"),
            DsnError::InvalidAction(s) => write!(f, "invalid DSN action: {s}"),
            DsnError::InvalidDisposition(s) => write!(f, "invalid MDN disposition: {s}"),
            DsnError::NotADsn => write!(f, "no delivery-status block found"),
            DsnError::NotAnMdn => write!(f, "no disposition-notification block found"),
        }
    }
}
impl std::error::Error for DsnError {}
pub type DsnResult<T> = Result<T, DsnError>;

/// RFC 3463 enhanced status code `class.subject.detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EnhancedStatus {
    pub class: u8,
    pub subject: u16,
    pub detail: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusClass {
    Success,
    TransientFailure,
    PermanentFailure,
    Other,
}

impl EnhancedStatus {
    pub fn parse(raw: &str) -> DsnResult<Self> {
        let raw = raw.trim();
        // Some MTAs append free text after the code; take the first token.
        let token = raw.split_ascii_whitespace().next().unwrap_or("");
        let mut parts = token.split('.');
        fn canonical(p: Option<&str>) -> Option<u16> {
            let p = p?;
            if p.is_empty()
                || p.len() > 3
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return None;
            }
            p.parse().ok()
        }
        let class = canonical(parts.next()).and_then(|v| u8::try_from(v).ok());
        let subject = canonical(parts.next());
        let detail = canonical(parts.next());
        match (class, subject, detail, parts.next()) {
            (Some(class), Some(subject), Some(detail), None)
                if matches!(class, 2 | 4 | 5) && subject <= 999 && detail <= 999 =>
            {
                Ok(Self {
                    class,
                    subject,
                    detail,
                })
            }
            _ => Err(DsnError::InvalidStatus(raw.to_string())),
        }
    }

    pub fn class_kind(self) -> StatusClass {
        match self.class {
            2 => StatusClass::Success,
            4 => StatusClass::TransientFailure,
            5 => StatusClass::PermanentFailure,
            _ => StatusClass::Other,
        }
    }

    /// Short human label for common RFC 3463 / 5248 codes. Unknown
    /// codes get a class-level label, never an invented detail.
    pub fn label(self) -> &'static str {
        match (self.class, self.subject, self.detail) {
            (2, 0, 0) => "delivered",
            (2, 1, 5) => "delivered to recipient",
            (4, 2, 0) => "mailbox temporarily unavailable",
            (4, 2, 2) => "mailbox full (temporary)",
            (4, 4, 1) => "no answer from host",
            (4, 4, 2) => "connection dropped",
            (4, 4, 7) => "delivery time expired (temporary)",
            (4, 7, 0) => "temporary security/policy refusal",
            (5, 0, 0) => "permanent failure",
            (5, 1, 1) => "recipient address does not exist",
            (5, 1, 2) => "recipient domain does not exist",
            (5, 1, 3) => "recipient address syntax invalid",
            (5, 2, 1) => "mailbox disabled / not accepting mail",
            (5, 2, 2) => "mailbox full",
            (5, 2, 3) => "message too large for mailbox",
            (5, 3, 4) => "message too large for system",
            (5, 4, 4) => "unable to route",
            (5, 5, 0) => "protocol error",
            (5, 7, 1) => "delivery not authorized / policy refusal",
            (5, 7, 26) => "multiple authentication checks failed",
            (5, 7, 27) => "sender address has no MX record",
            _ => match self.class_kind() {
                StatusClass::Success => "success",
                StatusClass::TransientFailure => "temporary failure",
                StatusClass::PermanentFailure => "permanent failure",
                StatusClass::Other => "other status",
            },
        }
    }

    /// True when retrying the same address unchanged is pointless
    /// (address/domain/syntax class permanent failures).
    pub fn address_is_dead(self) -> bool {
        self.class == 5
            && matches!(
                (self.subject, self.detail),
                (1, 1) | (1, 2) | (1, 3) | (2, 1)
            )
    }
}

impl fmt::Display for EnhancedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class, self.subject, self.detail)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsnAction {
    Failed,
    Delayed,
    Delivered,
    Relayed,
    Expanded,
}

impl DsnAction {
    pub fn parse(raw: &str) -> DsnResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "failed" => Ok(Self::Failed),
            "delayed" => Ok(Self::Delayed),
            "delivered" => Ok(Self::Delivered),
            "relayed" => Ok(Self::Relayed),
            "expanded" => Ok(Self::Expanded),
            other => Err(DsnError::InvalidAction(other.to_string())),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
            Self::Delivered => "delivered",
            Self::Relayed => "relayed",
            Self::Expanded => "expanded",
        }
    }
    pub fn is_final(self) -> bool {
        !matches!(self, Self::Delayed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsnRecipient {
    pub final_recipient: String,
    pub original_recipient: Option<String>,
    pub action: Option<DsnAction>,
    pub status: Option<EnhancedStatus>,
    pub diagnostic_code: Option<String>,
    pub remote_mta: Option<String>,
    pub last_attempt_date: Option<String>,
    pub will_retry_until: Option<String>,
    pub final_log_id: Option<String>,
}

impl DsnRecipient {
    /// Address part of `rfc822; user@example.com` style values.
    pub fn address(&self) -> &str {
        address_part(&self.final_recipient)
    }
    pub fn is_hard_bounce(&self) -> bool {
        self.action == Some(DsnAction::Failed)
            && self
                .status
                .map(|s| s.class_kind() == StatusClass::PermanentFailure)
                .unwrap_or(false)
    }
    pub fn is_soft_bounce(&self) -> bool {
        self.action == Some(DsnAction::Delayed)
            || self
                .status
                .map(|s| s.class_kind() == StatusClass::TransientFailure)
                .unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliveryStatus {
    pub reporting_mta: Option<String>,
    pub dsn_gateway: Option<String>,
    pub received_from_mta: Option<String>,
    pub arrival_date: Option<String>,
    pub original_envelope_id: Option<String>,
    pub recipients: Vec<DsnRecipient>,
}

impl DeliveryStatus {
    pub fn delivered_count(&self) -> usize {
        self.recipients
            .iter()
            .filter(|r| r.action == Some(DsnAction::Delivered))
            .count()
    }
    pub fn failed_count(&self) -> usize {
        self.recipients
            .iter()
            .filter(|r| r.action == Some(DsnAction::Failed))
            .count()
    }
    pub fn delayed_count(&self) -> usize {
        self.recipients
            .iter()
            .filter(|r| r.action == Some(DsnAction::Delayed))
            .count()
    }
    pub fn summary_line(&self) -> String {
        format!(
            "{} delivered, {} failed, {} delayed ({} recipient block(s))",
            self.delivered_count(),
            self.failed_count(),
            self.delayed_count(),
            self.recipients.len()
        )
    }
}

fn address_part(value: &str) -> &str {
    match value.split_once(';') {
        Some((_, rest)) => rest.trim(),
        None => value.trim(),
    }
}

/// Split a header block into (lowercased-name, unfolded-value)
/// pairs. Blank lines end a block; callers split blocks first.
fn parse_fields(block: &str) -> DsnResult<Vec<(String, String)>> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            match fields.last_mut() {
                Some((_, value)) => {
                    value.push(' ');
                    value.push_str(line.trim());
                    if value.len() > MAX_DSN_FIELD_BYTES {
                        return Err(DsnError::FieldTooLarge);
                    }
                }
                None => continue,
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue; // human-readable prose between blocks
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            continue;
        }
        let value = value.trim().to_string();
        if value.len() > MAX_DSN_FIELD_BYTES {
            return Err(DsnError::FieldTooLarge);
        }
        fields.push((name, value));
    }
    Ok(fields)
}

fn check_input(raw: &str) -> DsnResult<()> {
    if raw.len() > MAX_DSN_BYTES {
        return Err(DsnError::TooLarge);
    }
    if raw.chars().any(|c| {
        (c as u32 & 0xffff) >= 0xfffe
            || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
    }) {
        return Err(DsnError::ControlCharacter);
    }
    Ok(())
}

/// Parse an RFC 3464 delivery-status body, or a whole raw message
/// containing one (blocks are located by their field names, so a
/// `multipart/report` wrapper needs no MIME walk here).
pub fn parse_delivery_status(raw: &str) -> DsnResult<DeliveryStatus> {
    check_input(raw)?;
    // Blocks are separated by blank lines in the machine-readable
    // part. Keep only blocks that carry DSN fields so the human
    // readable part and outer headers are ignored.
    let normalized = raw.replace("\r\n", "\n");
    let mut out = DeliveryStatus::default();
    let mut saw_dsn = false;
    for block in normalized.split("\n\n") {
        let fields = parse_fields(block)?;
        let get = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        {
            let mut seen = std::collections::BTreeSet::new();
            for (n, _) in &fields {
                if matches!(
                    n.as_str(),
                    "reporting-mta"
                        | "dsn-gateway"
                        | "received-from-mta"
                        | "arrival-date"
                        | "original-envelope-id"
                        | "final-recipient"
                        | "original-recipient"
                        | "action"
                        | "status"
                        | "diagnostic-code"
                        | "remote-mta"
                        | "last-attempt-date"
                        | "will-retry-until"
                        | "final-log-id"
                ) && !seen.insert(n.clone())
                {
                    return Err(DsnError::InvalidStatus(format!("duplicate DSN field {n}")));
                }
            }
            let per_message = get("reporting-mta").is_some()
                || get("dsn-gateway").is_some()
                || get("original-envelope-id").is_some();
            if per_message && get("final-recipient").is_some() {
                return Err(DsnError::InvalidStatus(
                    "mixed per-message and per-recipient DSN block".into(),
                ));
            }
        }
        if get("reporting-mta").is_some()
            || get("dsn-gateway").is_some()
            || get("original-envelope-id").is_some()
        {
            saw_dsn = true;
            out.reporting_mta = get("reporting-mta").or(out.reporting_mta);
            out.dsn_gateway = get("dsn-gateway").or(out.dsn_gateway);
            out.received_from_mta = get("received-from-mta").or(out.received_from_mta);
            out.arrival_date = get("arrival-date").or(out.arrival_date);
            out.original_envelope_id = get("original-envelope-id").or(out.original_envelope_id);
            continue;
        }
        if let Some(final_recipient) = get("final-recipient") {
            saw_dsn = true;
            if out.recipients.len() >= MAX_DSN_RECIPIENTS {
                return Err(DsnError::TooManyRecipients);
            }
            let action = match get("action") {
                Some(a) => Some(DsnAction::parse(&a)?),
                None => None,
            };
            let status = match get("status") {
                Some(s) => Some(EnhancedStatus::parse(&s)?),
                None => None,
            };
            {
                let addr = address_part(&final_recipient);
                if addr.is_empty()
                    || !addr.contains('@')
                    || addr.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(DsnError::MissingField("valid Final-Recipient address"));
                }
                if out
                    .recipients
                    .iter()
                    .any(|r: &DsnRecipient| r.address().eq_ignore_ascii_case(addr))
                {
                    return Err(DsnError::InvalidStatus("duplicate DSN recipient".into()));
                }
                if let (Some(a), Some(st)) = (action, status) {
                    let coherent = match a {
                        DsnAction::Delivered | DsnAction::Relayed | DsnAction::Expanded => {
                            st.class == 2
                        }
                        DsnAction::Delayed => st.class == 4,
                        DsnAction::Failed => matches!(st.class, 4 | 5),
                    };
                    if !coherent {
                        return Err(DsnError::InvalidStatus(format!(
                            "action {} incoherent with status {st}",
                            a.as_str()
                        )));
                    }
                }
            }
            out.recipients.push(DsnRecipient {
                final_recipient,
                original_recipient: get("original-recipient"),
                action,
                status,
                diagnostic_code: get("diagnostic-code"),
                remote_mta: get("remote-mta"),
                last_attempt_date: get("last-attempt-date"),
                will_retry_until: get("will-retry-until"),
                final_log_id: get("final-log-id"),
            });
        }
    }
    if !saw_dsn || out.recipients.is_empty() {
        return Err(DsnError::NotADsn);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FollowUp {
    /// Delivered/relayed/expanded: nothing to do.
    NoneDelivered,
    /// Delayed/transient: wait; the reporting MTA may still deliver.
    WaitForRetry,
    /// Permanent failure at a dead address: suggest the user fix or
    /// remove the address; never auto-resend.
    FixOrRemoveAddress,
    /// Permanent failure, other cause: user review before any resend.
    ReviewBeforeResend,
    /// Recipient was not in the known sent set: possible forged or
    /// mismatched DSN; do not act on it automatically.
    UnmatchedRecipient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPlan {
    pub address: String,
    pub action: Option<DsnAction>,
    pub status: Option<EnhancedStatus>,
    pub follow_up: FollowUp,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsnPlan {
    pub recipients: Vec<RecipientPlan>,
    pub hard_bounces: usize,
    pub soft_bounces: usize,
    pub delivered: usize,
    pub unmatched: usize,
}

/// Plan follow-ups against the addresses the user actually sent to
/// (case-insensitive). An empty `sent_to` means "unknown": every
/// recipient is planned on its own merits but flagged unmatched is
/// not applied. Nothing here mutates contacts or the outbox.
pub fn plan_dsn_follow_up(dsn: &DeliveryStatus, sent_to: &[&str]) -> DsnPlan {
    let known: BTreeSet<String> = sent_to
        .iter()
        .map(|a| address_part(a).to_ascii_lowercase())
        .collect();
    let mut plan = DsnPlan::default();
    for r in &dsn.recipients {
        let address = r.address().to_string();
        let matched = known.is_empty() || known.contains(&address.to_ascii_lowercase());
        if r.is_hard_bounce() {
            plan.hard_bounces += 1;
        }
        if r.is_soft_bounce() {
            plan.soft_bounces += 1;
        }
        if r.action == Some(DsnAction::Delivered) {
            plan.delivered += 1;
        }
        let (follow_up, reason) = if !matched {
            plan.unmatched += 1;
            (
                FollowUp::UnmatchedRecipient,
                "recipient was not in the sent set; verify before acting".to_string(),
            )
        } else {
            match r.action {
                Some(DsnAction::Delivered | DsnAction::Relayed | DsnAction::Expanded) => (
                    FollowUp::NoneDelivered,
                    format!("{}: no follow-up needed", r.action.unwrap().as_str()),
                ),
                Some(DsnAction::Delayed) => (
                    FollowUp::WaitForRetry,
                    "delivery delayed; reporting server may still deliver".to_string(),
                ),
                Some(DsnAction::Failed) => {
                    if r.status.map(|s| s.address_is_dead()).unwrap_or(false) {
                        (
                            FollowUp::FixOrRemoveAddress,
                            format!(
                                "permanent failure ({}); fix or remove the address, do not resend unchanged",
                                r.status.map(|s| s.label()).unwrap_or("unknown")
                            ),
                        )
                    } else if r
                        .status
                        .map(|s| s.class_kind() == StatusClass::TransientFailure)
                        .unwrap_or(false)
                    {
                        (
                            FollowUp::WaitForRetry,
                            "failed with a transient status; a later manual retry may work"
                                .to_string(),
                        )
                    } else {
                        (
                            FollowUp::ReviewBeforeResend,
                            format!(
                                "permanent failure ({}); review before any resend",
                                r.status.map(|s| s.label()).unwrap_or("unknown")
                            ),
                        )
                    }
                }
                None => (
                    FollowUp::ReviewBeforeResend,
                    "DSN block has no Action field; review manually".to_string(),
                ),
            }
        };
        plan.recipients.push(RecipientPlan {
            address,
            action: r.action,
            status: r.status,
            follow_up,
            reason,
        });
    }
    plan
}

// ---- RFC 3798 message disposition notifications (read receipts) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispositionKind {
    Displayed,
    Dispatched,
    Processed,
    Deleted,
    Denied,
    Failed,
}

impl DispositionKind {
    pub fn parse(raw: &str) -> DsnResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "displayed" => Ok(Self::Displayed),
            "dispatched" => Ok(Self::Dispatched),
            "processed" => Ok(Self::Processed),
            "deleted" => Ok(Self::Deleted),
            "denied" => Ok(Self::Denied),
            "failed" => Ok(Self::Failed),
            other => Err(DsnError::InvalidDisposition(other.to_string())),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Displayed => "displayed",
            Self::Dispatched => "dispatched",
            Self::Processed => "processed",
            Self::Deleted => "deleted",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DispositionNotification {
    pub reporting_ua: Option<String>,
    pub original_recipient: Option<String>,
    pub final_recipient: Option<String>,
    pub original_message_id: Option<String>,
    /// `manual-action` / `automatic-action` when present.
    pub action_mode: Option<String>,
    /// `MDN-sent-manually` / `MDN-sent-automatically` when present.
    pub sending_mode: Option<String>,
    pub kind: Option<DispositionKind>,
    pub modifiers: Vec<String>,
    pub error: Option<String>,
    pub warning: Option<String>,
}

impl DispositionNotification {
    pub fn summary_line(&self) -> String {
        let who = self
            .final_recipient
            .as_deref()
            .map(address_part)
            .unwrap_or("unknown recipient");
        let what = self.kind.map(|k| k.as_str()).unwrap_or("unknown");
        format!("{who}: {what}")
    }
    /// A displayed receipt is evidence of display, not of reading
    /// or agreement; callers must label it that way.
    pub fn proves_reading(&self) -> bool {
        false
    }
}

pub fn parse_disposition_notification(raw: &str) -> DsnResult<DispositionNotification> {
    check_input(raw)?;
    let normalized = raw.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        let fields = parse_fields(block)?;
        let get = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let Some(disposition) = get("disposition") else {
            continue;
        };
        // disposition := action-mode "/" sending-mode ";" type
        //                [ "/" modifier *("," modifier) ]
        let mut mdn = DispositionNotification {
            reporting_ua: get("reporting-ua"),
            original_recipient: get("original-recipient"),
            final_recipient: get("final-recipient"),
            original_message_id: get("original-message-id"),
            error: get("error"),
            warning: get("warning"),
            ..Default::default()
        };
        let (modes, rest) = disposition
            .split_once(';')
            .ok_or_else(|| DsnError::InvalidDisposition(disposition.clone()))?;
        let mode_parts: Vec<String> = modes
            .split('/')
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        if mode_parts.len() != 2
            || !matches!(
                (mode_parts[0].as_str(), mode_parts[1].as_str()),
                ("manual-action", "mdn-sent-manually")
                    | ("automatic-action", "mdn-sent-automatically")
            )
        {
            return Err(DsnError::InvalidDisposition(disposition.clone()));
        }
        mdn.action_mode = Some(mode_parts[0].clone());
        mdn.sending_mode = Some(mode_parts[1].clone());
        let rest = rest.trim();
        let (kind_raw, modifiers_raw) = match rest.split_once('/') {
            Some((k, m)) => (k, Some(m)),
            None => (rest, None),
        };
        mdn.kind = Some(DispositionKind::parse(kind_raw)?);
        if let Some(mods) = modifiers_raw {
            let mods: Vec<String> = mods
                .split(',')
                .map(|m| m.trim().to_ascii_lowercase())
                .collect();
            if mods.len() > 16
                || mods.iter().any(|m| {
                    m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                || mods.iter().collect::<std::collections::BTreeSet<_>>().len() != mods.len()
            {
                return Err(DsnError::InvalidDisposition(disposition.clone()));
            }
            mdn.modifiers = mods;
        }
        return Ok(mdn);
    }
    Err(DsnError::NotAnMdn)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Reporting-MTA: dns; mail.example.com\nArrival-Date: Fri, 18 Dec 2026 10:00:00 -0500\n\nFinal-Recipient: rfc822; gone@example.com\nAction: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\nRemote-MTA: dns; mx.example.com\n\nFinal-Recipient: rfc822; ok@example.org\nAction: delivered\nStatus: 2.0.0\n\nFinal-Recipient: rfc822; slow@example.net\nAction: delayed\nStatus: 4.4.7\nWill-Retry-Until: Sat, 19 Dec 2026 10:00:00 -0500\n";

    #[test]
    fn parses_multi_recipient_dsn() {
        let dsn = parse_delivery_status(SAMPLE).unwrap();
        assert_eq!(dsn.reporting_mta.as_deref(), Some("dns; mail.example.com"));
        assert_eq!(dsn.recipients.len(), 3);
        assert_eq!(dsn.failed_count(), 1);
        assert_eq!(dsn.delivered_count(), 1);
        assert_eq!(dsn.delayed_count(), 1);
        assert!(dsn.recipients[0].is_hard_bounce());
        assert!(dsn.recipients[2].is_soft_bounce());
        assert_eq!(dsn.recipients[0].address(), "gone@example.com");
    }

    #[test]
    fn plan_never_auto_resends_and_flags_unmatched() {
        let dsn = parse_delivery_status(SAMPLE).unwrap();
        let plan = plan_dsn_follow_up(&dsn, &["gone@example.com", "ok@example.org"]);
        assert_eq!(plan.hard_bounces, 1);
        assert_eq!(plan.unmatched, 1);
        assert_eq!(plan.recipients[0].follow_up, FollowUp::FixOrRemoveAddress);
        assert_eq!(plan.recipients[1].follow_up, FollowUp::NoneDelivered);
        assert_eq!(plan.recipients[2].follow_up, FollowUp::UnmatchedRecipient);
    }

    #[test]
    fn delayed_is_wait_not_failure() {
        let dsn = parse_delivery_status(SAMPLE).unwrap();
        let plan = plan_dsn_follow_up(&dsn, &[]);
        assert_eq!(plan.recipients[2].follow_up, FollowUp::WaitForRetry);
        assert_eq!(plan.unmatched, 0);
    }

    #[test]
    fn status_codes_parse_and_label() {
        let s = EnhancedStatus::parse("5.7.26").unwrap();
        assert_eq!(s.class_kind(), StatusClass::PermanentFailure);
        assert!(!s.address_is_dead());
        assert!(EnhancedStatus::parse("5.1.1").unwrap().address_is_dead());
        assert!(EnhancedStatus::parse("9.9.9").is_err());
        assert!(EnhancedStatus::parse("550").is_err());
        // Trailing free text tolerated.
        assert_eq!(
            EnhancedStatus::parse("4.2.2 mailbox full").unwrap().detail,
            2
        );
    }

    #[test]
    fn rejects_non_dsn_and_control_chars() {
        assert_eq!(
            parse_delivery_status("Subject: hello\n\nbody\n"),
            Err(DsnError::NotADsn)
        );
        assert_eq!(
            parse_delivery_status("Final-Recipient: rfc822; a@b.c\u{7}\nAction: failed\n"),
            Err(DsnError::ControlCharacter)
        );
    }

    #[test]
    fn folded_fields_unfold() {
        let raw = "Reporting-MTA: dns;\n mail.example.com\n\nFinal-Recipient: rfc822; a@example.com\nAction: failed\nStatus: 5.2.2\nDiagnostic-Code: smtp; 552 mailbox\n full\n";
        let dsn = parse_delivery_status(raw).unwrap();
        assert_eq!(
            dsn.recipients[0].diagnostic_code.as_deref(),
            Some("smtp; 552 mailbox full")
        );
        let plan = plan_dsn_follow_up(&dsn, &["a@example.com"]);
        assert_eq!(plan.recipients[0].follow_up, FollowUp::ReviewBeforeResend);
    }

    #[test]
    fn parses_mdn_displayed() {
        let raw = "Reporting-UA: mail.example.com; Crabby Mail\nFinal-Recipient: rfc822; reader@example.com\nOriginal-Message-ID: <abc@example.com>\nDisposition: manual-action/MDN-sent-manually; displayed\n";
        let mdn = parse_disposition_notification(raw).unwrap();
        assert_eq!(mdn.kind, Some(DispositionKind::Displayed));
        assert_eq!(mdn.action_mode.as_deref(), Some("manual-action"));
        assert!(!mdn.proves_reading());
        assert!(mdn.summary_line().contains("reader@example.com"));
    }

    #[test]
    fn parses_mdn_modifiers_and_rejects_garbage() {
        let raw =
            "Disposition: automatic-action/MDN-sent-automatically; deleted/expired, superseded\n";
        let mdn = parse_disposition_notification(raw).unwrap();
        assert_eq!(mdn.kind, Some(DispositionKind::Deleted));
        assert_eq!(mdn.modifiers, vec!["expired", "superseded"]);
        assert!(parse_disposition_notification("hello\n").is_err());
        assert!(
            parse_disposition_notification("Disposition: manual-action/x; exploded\n").is_err()
        );
    }
    #[test]
    fn proof59_canonical_coherent_dsn_mdn() {
        for bad in ["+5.1.1", "05.1.1", "5.01.1", "3.0.0", "5.1.1\u{00a0}junk"] {
            assert!(EnhancedStatus::parse(bad).is_err(), "{bad}");
        }
        // Duplicate Action (first delivered, second failed) is ambiguous: refuse.
        let dup="Final-Recipient: rfc822; a@example.com\nAction: delivered\nAction: failed\nStatus: 5.1.1\n";
        assert!(parse_delivery_status(dup).is_err());
        // Incoherent delivered+permanent / failed+success refused, not planned.
        for raw in ["Final-Recipient: rfc822; a@example.com\nAction: delivered\nStatus: 5.1.1\n",
                    "Final-Recipient: rfc822; a@example.com\nAction: failed\nStatus: 2.0.0\n",
                    "Final-Recipient: rfc822;\nAction: failed\nStatus: 5.1.1\n",
                    "Reporting-MTA: dns; mx.example\nFinal-Recipient: rfc822; a@example.com\nAction: failed\nStatus: 5.1.1\n"] {
            assert!(parse_delivery_status(raw).is_err(), "{raw}");
        }
        // Format-char spoof in recipient refused.
        assert!(parse_delivery_status(
            "Final-Recipient: rfc822; a\u{202e}@example.com\nAction: failed\nStatus: 5.1.1\n"
        )
        .is_err());
        // MDN modes must be exact known pair, modifiers canonical/no dup/empty.
        for raw in [
            "Disposition: manual-action/MDN-sent-automatically; displayed\n",
            "Disposition: bogus/MDN-sent-manually; displayed\n",
            "Disposition: manual-action/MDN-sent-manually; displayed/expired,,expired\n",
            "Disposition: manual-action/MDN-sent-manually/extra; displayed\n",
        ] {
            assert!(parse_disposition_notification(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn proof101_dsn_canonical_extended_format_set() {
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{2028}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            let raw = format!(
                "Final-Recipient: rfc822; a{c}@example.com\nAction: failed\nStatus: 5.1.1\n"
            );
            assert!(parse_delivery_status(&raw).is_err(), "U+{:04X}", c as u32);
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
            assert!(check_input(&format!("a{c}b")).is_err(), "{c:?}");
        }
    }
}
