//! Leap-26 delivery center model: DSN/MDN reports and ARC
//! chains as the GUI/agent surfaces present them. Pure
//! assessment over stored message fields (`report_body`,
//! `arc_headers` captured at import); nothing here sends,
//! retries, suppresses, or deletes. A displayed MDN is
//! evidence of display, never proof of reading; a
//! structurally valid ARC chain is never called
//! authenticated (no cryptographic verification, no DNS).

use crate::arc::{arc_summary, parse_arc_headers, plan_arc_trust, validate_arc_chain, ArcTrust};
use crate::dsn::{
    parse_delivery_status, parse_disposition_notification, plan_dsn_follow_up, DsnPlan, FollowUp,
};
use crate::{MailStore, Message};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportKind {
    DeliveryStatus,
    Disposition,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryReport {
    pub message_id: String,
    pub subject: String,
    pub from: String,
    pub date_unix: i64,
    pub kind: ReportKind,
    pub summary: String,
    /// Per-recipient follow-up lines (DSN) or the MDN line.
    pub lines: Vec<String>,
    pub hard_bounces: usize,
    pub unmatched: usize,
    /// Failed recipients the user may write to manually
    /// (draft only; never an automatic resend).
    pub failed_addresses: Vec<String>,
}

fn follow_up_label(follow_up: FollowUp) -> &'static str {
    match follow_up {
        FollowUp::NoneDelivered => "delivered, nothing to do",
        FollowUp::WaitForRetry => "delayed, the reporting server may still deliver",
        FollowUp::FixOrRemoveAddress => "permanent failure, fix or remove the address",
        FollowUp::ReviewBeforeResend => "permanent failure, review before any resend",
        FollowUp::UnmatchedRecipient => {
            "not in your sent mail, possible forged or mismatched report"
        }
    }
}

/// Assess one message's report part against the addresses
/// the account actually sent to. `None` when the message
/// carries no parseable report.
pub fn assess_report(message: &Message, sent_to: &[&str]) -> Option<DeliveryReport> {
    let body = message.report_body.as_deref()?;
    // An MDN also carries Final-Recipient, which the DSN
    // parser would happily claim; the Disposition field is
    // the discriminator, so MDN wins when it is present.
    let is_mdn = body.lines().any(|line| {
        line.trim_start()
            .to_ascii_lowercase()
            .starts_with("disposition:")
    });
    if !is_mdn {
        if let Some(report) = assess_dsn(message, body, sent_to) {
            return Some(report);
        }
    }
    if let Some(report) = assess_mdn(message, body) {
        return Some(report);
    }
    if is_mdn {
        return assess_dsn(message, body, sent_to);
    }
    None
}

fn assess_dsn(message: &Message, body: &str, sent_to: &[&str]) -> Option<DeliveryReport> {
    if let Ok(dsn) = parse_delivery_status(body) {
        let plan: DsnPlan = plan_dsn_follow_up(&dsn, sent_to);
        let lines = plan
            .recipients
            .iter()
            .map(|r| {
                format!(
                    "{}: {} ({})",
                    r.address,
                    follow_up_label(r.follow_up),
                    r.reason
                )
            })
            .collect();
        let failed_addresses = plan
            .recipients
            .iter()
            .filter(|r| {
                matches!(
                    r.follow_up,
                    FollowUp::FixOrRemoveAddress | FollowUp::ReviewBeforeResend
                )
            })
            .map(|r| r.address.clone())
            .collect();
        return Some(DeliveryReport {
            message_id: message.id.clone(),
            subject: message.subject.clone(),
            from: message.from.email.clone(),
            date_unix: message.date_unix,
            kind: ReportKind::DeliveryStatus,
            summary: dsn.summary_line(),
            lines,
            hard_bounces: plan.hard_bounces,
            unmatched: plan.unmatched,
            failed_addresses,
        });
    }
    None
}

fn assess_mdn(message: &Message, body: &str) -> Option<DeliveryReport> {
    if let Ok(mdn) = parse_disposition_notification(body) {
        let mut lines = vec![format!(
            "{} (display evidence only, not proof of reading)",
            mdn.summary_line()
        )];
        if let Some(original) = &mdn.original_message_id {
            lines.push(format!("original message: {original}"));
        }
        if let Some(error) = &mdn.error {
            lines.push(format!("error: {error}"));
        }
        return Some(DeliveryReport {
            message_id: message.id.clone(),
            subject: message.subject.clone(),
            from: message.from.email.clone(),
            date_unix: message.date_unix,
            kind: ReportKind::Disposition,
            summary: mdn.summary_line(),
            lines,
            hard_bounces: 0,
            unmatched: 0,
            failed_addresses: Vec::new(),
        });
    }
    None
}

/// Addresses this account sent to (Sent folder recipients),
/// for DSN matching. Bounded by the mailbox itself.
pub fn sent_addresses(store: &MailStore, account_id: &str) -> Vec<String> {
    let sent_folders: Vec<&str> = store
        .folders
        .iter()
        .filter(|f| f.account_id == account_id && f.kind == crate::FolderKind::Sent)
        .map(|f| f.id.as_str())
        .collect();
    let mut out: Vec<String> = Vec::new();
    for message in &store.messages {
        if message.account_id == account_id && sent_folders.contains(&message.folder_id.as_str()) {
            for addr in message.to.iter().chain(message.cc.iter()) {
                let email = addr.email.to_ascii_lowercase();
                if !out.contains(&email) {
                    out.push(email);
                }
            }
        }
    }
    out
}

/// All delivery/disposition reports on an account, newest
/// first.
pub fn delivery_reports(store: &MailStore, account_id: &str) -> Vec<DeliveryReport> {
    let sent = sent_addresses(store, account_id);
    let sent_refs: Vec<&str> = sent.iter().map(|s| s.as_str()).collect();
    let mut reports: Vec<DeliveryReport> = store
        .messages
        .iter()
        .filter(|m| m.account_id == account_id)
        .filter_map(|m| assess_report(m, &sent_refs))
        .collect();
    reports.sort_by(|a, b| b.date_unix.cmp(&a.date_unix));
    reports
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArcAssessment {
    pub summary: String,
    pub lines: Vec<String>,
    /// True only for structural validity; never trust.
    pub structurally_valid: bool,
}

/// Assess a message's ARC chain structure. `None` when the
/// message carried no ARC headers.
pub fn assess_arc(message: &Message) -> Option<ArcAssessment> {
    if message.arc_headers.is_empty() {
        return None;
    }
    let pairs: Vec<(&str, &str)> = message
        .arc_headers
        .iter()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim(), value.trim()))
        .collect();
    match parse_arc_headers(pairs) {
        Ok(chain) => {
            let validation = validate_arc_chain(&chain);
            let trust = plan_arc_trust(&chain);
            let mut lines = vec![arc_summary(&chain)];
            for issue in &validation.issues {
                lines.push(format!("issue: {}", issue.message));
            }
            lines.push(match &trust {
                ArcTrust::AdvisoryOnly { sealers, .. } => format!(
                    "sealed by {}; signatures are not cryptographically verified here, so this is not authentication",
                    sealers.join(", ")
                ),
                ArcTrust::IgnoreBroken { .. } => {
                    "chain is broken; do not rely on forwarded authentication results".into()
                }
                ArcTrust::NoChain => "no usable ARC chain".into(),
            });
            Some(ArcAssessment {
                summary: arc_summary(&chain),
                lines,
                structurally_valid: {
                    let valid = validation.fatal_issues().next().is_none();
                    valid
                },
            })
        }
        Err(e) => Some(ArcAssessment {
            summary: format!("ARC headers present but unparseable: {e}"),
            lines: vec![format!("ARC headers present but unparseable: {e}")],
            structurally_valid: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Flags};

    fn message(report: Option<&str>, arc: Vec<String>) -> Message {
        Message {
            id: "m1".into(),
            account_id: "a1".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("Mailer"), "mailer-daemon@example.com"),
            to: vec![Address::new(None, "me@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Delivery failure".into(),
            date_unix: 1_700_000_000,
            body_text: String::new(),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: arc,
            report_body: report.map(|s| s.to_string()),
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    const DSN: &str = "Reporting-MTA: dns; mx.example.com\n\nFinal-Recipient: rfc822; gone@example.com\nAction: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 user unknown\n\nFinal-Recipient: rfc822; stranger@example.com\nAction: failed\nStatus: 5.0.0\n";

    #[test]
    fn dsn_plan_matches_sent_set_and_flags_unmatched() {
        let report = assess_report(&message(Some(DSN), Vec::new()), &["gone@example.com"])
            .expect("dsn parses");
        assert_eq!(report.hard_bounces, 2);
        assert_eq!(report.unmatched, 1);
        assert_eq!(report.failed_addresses, ["gone@example.com"]);
        assert!(report.lines.iter().any(|l| l.contains("forged")));
    }

    #[test]
    fn mdn_is_display_evidence_not_reading() {
        let mdn = "Reporting-UA: mail.example.com\nFinal-Recipient: rfc822; peer@example.com\nDisposition: manual-action/MDN-sent-manually; displayed\n";
        let report = assess_report(&message(Some(mdn), Vec::new()), &[]).expect("mdn parses");
        assert_eq!(report.kind, ReportKind::Disposition);
        assert!(report.lines[0].contains("not proof of reading"));
    }

    #[test]
    fn arc_absent_is_none_and_garbage_is_named() {
        assert!(assess_arc(&message(None, Vec::new())).is_none());
        let bad = assess_arc(&message(None, vec!["ARC-Seal: nonsense".into()])).unwrap();
        assert!(!bad.structurally_valid);
    }

    #[test]
    fn mime_capture_round_trips_report_and_arc() {
        let raw = "From: mailer-daemon@example.com\r\nTo: me@example.com\r\nSubject: failure\r\nARC-Seal: i=1; a=rsa-sha256; d=example.com; s=arc; cv=none; b=abc\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"bb\"\r\n\r\n--bb\r\nContent-Type: text/plain\r\n\r\nDelivery failed.\r\n--bb\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.example.com\r\n\r\nFinal-Recipient: rfc822; gone@example.com\r\nAction: failed\r\nStatus: 5.1.1\r\n--bb--\r\n";
        let parsed = crate::parse_mime_message(raw);
        assert_eq!(parsed.arc_headers.len(), 1);
        assert!(parsed.report_body.as_deref().unwrap().contains("5.1.1"));
        let msg = parsed.into_message("a1", "inbox", 0);
        let report = assess_report(&msg, &["gone@example.com"]).unwrap();
        assert_eq!(report.hard_bounces, 1);
    }
}
