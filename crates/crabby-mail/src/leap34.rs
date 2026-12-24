//! Mail Leap-34: focused-inbox triage queue with explainable
//! scoring, waiting-on follow-up tracker,
//! attachment audit, and per-folder growth/quota forecast.
//!
//! Audit substitutions: snooze (`SnoozeQueue`) and watched
//! follow-ups (`FollowUpQueue`) already exist (Leap-3);
//! Leap-34 reuses the snooze queue and adds automatic
//! waiting-on detection over all Sent mail, which the manual
//! watch queue never did.
//!
//! Honesty: scoring is a local, deterministic heuristic over
//! stored fields only — every point is listed as a reason, no
//! model/ML claim. Snooze is a local book (message stays in
//! its folder; the focus queue hides it until due) — no
//! server snooze is claimed. Follow-up detection looks for a
//! stored reply referencing the sent Message-ID; absence of a
//! stored reply is reported as such, never as proof the
//! recipient ignored it. Attachment audit never opens or
//! executes files; risky-extension and duplicate verdicts are
//! name/size based. Forecast extrapolates the last 30 days of
//! stored message sizes; quota is only used when recorded.

use crate::filter_rules::message_size_bytes;
use crate::{FolderKind, MailStore, Message};
use std::collections::BTreeMap;

pub const MAX_FOCUS_ROWS: usize = 500;
pub const MAX_SNOOZES: usize = 10_000;
pub const MAX_FOLLOWUPS: usize = 500;
pub const MAX_ATTACHMENT_ROWS: usize = 500;
pub const LARGE_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
pub const RISKY_EXTENSIONS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "js", "jse", "wsf", "wsh", "ps1", "msi",
    "jar", "hta", "lnk", "reg", "dll", "iso", "img",
];
/// Double extensions that disguise executables as documents.
pub const DISGUISE_INNER: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"];

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn folder_kind(store: &MailStore, msg: &Message) -> Option<FolderKind> {
    store.folder(&msg.folder_id).map(|f| f.kind)
}

// ------------------------------------------------------------ focus queue

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusRow {
    pub message_id: String,
    pub subject: String,
    pub sender: String,
    pub score: i64,
    pub reasons: Vec<String>,
    pub age_days: i64,
    pub unread: bool,
    pub flagged: bool,
}

impl FocusRow {
    pub fn summary(&self) -> String {
        format!(
            "[{}] {} — {} ({})",
            self.score,
            self.subject,
            self.sender,
            self.reasons.join(", ")
        )
    }
}

/// Explainable triage score. Deterministic; every point has a
/// named reason so the queue order can be audited.
pub fn focus_score(store: &MailStore, msg: &Message, now: i64) -> (i64, Vec<String>) {
    let mut score: i64 = 0;
    let mut reasons = Vec::new();
    if !msg.flags.read {
        score += 30;
        reasons.push("unread +30".into());
    }
    if msg.flags.flagged {
        score += 40;
        reasons.push("flagged +40".into());
    }
    let age_days = ((now - msg.date_unix).max(0)) / 86_400;
    if !msg.flags.read && age_days >= 1 {
        let pts = (age_days * 2).min(30);
        score += pts;
        reasons.push(format!("unread {age_days}d +{pts}"));
    }
    if msg.flags.read && !msg.flags.answered && age_days >= 2 {
        score += 15;
        reasons.push(format!("read, unanswered {age_days}d +15"));
    }
    // Direct mail (sole recipient) outranks list/cc mail.
    if msg.to.len() == 1 && msg.cc.is_empty() {
        score += 10;
        reasons.push("addressed to you directly +10".into());
    }
    if msg.list_id.is_some() {
        score -= 25;
        reasons.push("mailing list -25".into());
    }
    if msg.auto_submitted.is_some() {
        score -= 20;
        reasons.push("auto-submitted -20".into());
    }
    if !msg.attachments.is_empty() {
        score += 5;
        reasons.push("has attachment +5".into());
    }
    // A sender you have answered before is a known correspondent.
    let sender = msg.from.email.to_ascii_lowercase();
    let known = store.messages.iter().any(|m| {
        folder_kind(store, m) == Some(FolderKind::Sent)
            && m.to.iter().any(|a| a.email.to_ascii_lowercase() == sender)
    });
    if known {
        score += 15;
        reasons.push("known correspondent +15".into());
    }
    let subject_l = msg.subject.to_ascii_lowercase();
    if subject_l.contains("urgent") || subject_l.contains("action required") {
        score += 10;
        reasons.push("subject asks for action +10".into());
    }
    (score, reasons)
}

/// Ranked inbox queue: snoozed and trash/spam/draft excluded.
pub fn focus_queue(store: &MailStore, now: i64, limit: usize) -> Vec<FocusRow> {
    let mut rows: Vec<FocusRow> = store
        .messages
        .iter()
        .filter(|m| {
            matches!(
                folder_kind(store, m),
                Some(FolderKind::Inbox) | Some(FolderKind::Custom)
            ) && !m.flags.deleted
                && !store.snoozed.is_snoozed(&m.id, now)
        })
        .map(|m| {
            let (score, reasons) = focus_score(store, m, now);
            FocusRow {
                message_id: m.id.clone(),
                subject: clean(&m.subject, 200),
                sender: clean(&m.from.email, 200),
                score,
                reasons,
                age_days: ((now - m.date_unix).max(0)) / 86_400,
                unread: !m.flags.read,
                flagged: m.flags.flagged,
            }
        })
        .collect();
    rows.sort_by(|a, b| b.score.cmp(&a.score).then(a.message_id.cmp(&b.message_id)));
    rows.truncate(limit.min(MAX_FOCUS_ROWS));
    rows
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusAction {
    Archive,
    Flag,
    SnoozeTomorrow,
    MarkRead,
}

impl FocusAction {
    pub fn parse(s: &str) -> Result<FocusAction, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "archive" => Ok(FocusAction::Archive),
            "flag" => Ok(FocusAction::Flag),
            "snooze" | "snooze-tomorrow" => Ok(FocusAction::SnoozeTomorrow),
            "mark-read" | "read" => Ok(FocusAction::MarkRead),
            other => Err(format!(
                "unknown focus action {other:?} (archive|flag|snooze|mark-read)"
            )),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            FocusAction::Archive => "archive",
            FocusAction::Flag => "flag",
            FocusAction::SnoozeTomorrow => "snooze-tomorrow",
            FocusAction::MarkRead => "mark-read",
        }
    }
}

/// Apply one focus action to the given ids. Archive moves to
/// the account Archive folder only (never delete); unknown ids
/// are counted as skipped, never silently dropped.
pub fn apply_focus_action(
    store: &mut MailStore,
    action: FocusAction,
    ids: &[String],
    now: i64,
) -> (usize, usize) {
    let mut done = 0usize;
    let mut skipped = 0usize;
    for id in ids.iter().take(MAX_FOCUS_ROWS) {
        let Some(msg) = store.messages.iter().find(|m| &m.id == id) else {
            skipped += 1;
            continue;
        };
        let account_id = msg.account_id.clone();
        let ok = match action {
            FocusAction::Archive => match store.system_folder(&account_id, FolderKind::Archive) {
                Some(f) => {
                    let fid = f.id.clone();
                    store.move_message(id, &fid)
                }
                None => false,
            },
            FocusAction::Flag => store.set_flagged(id, true),
            FocusAction::MarkRead => {
                if let Some(m) = store.messages.iter_mut().find(|m| &m.id == id) {
                    m.flags.read = true;
                    true
                } else {
                    false
                }
            }
            FocusAction::SnoozeTomorrow => {
                store.snoozed.snooze(id, now + 86_400);
                true
            }
        };
        if ok {
            done += 1;
        } else {
            skipped += 1;
        }
    }
    (done, skipped)
}

// ------------------------------------------------------------ follow-ups

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingOn {
    pub message_id: String,
    pub subject: String,
    pub recipients: Vec<String>,
    pub sent_days_ago: i64,
    pub nudge_draft: String,
}

impl WaitingOn {
    pub fn summary(&self) -> String {
        format!(
            "sent {}d ago to {}: {} (no stored reply references it)",
            self.sent_days_ago,
            self.recipients.join(", "),
            self.subject
        )
    }
}

/// Sent mail older than `min_days` with no stored message
/// whose In-Reply-To/References cite its Message-ID. A nudge
/// is drafted as text only; nothing is sent or queued.
pub fn waiting_on(store: &MailStore, now: i64, min_days: i64) -> Vec<WaitingOn> {
    let replied: Vec<String> = store
        .messages
        .iter()
        .flat_map(|m| {
            let mut v: Vec<String> = m.references.clone();
            if let Some(r) = &m.in_reply_to {
                v.push(r.clone());
            }
            v
        })
        .collect();
    let mut out: Vec<WaitingOn> = store
        .messages
        .iter()
        .filter(|m| folder_kind(store, m) == Some(FolderKind::Sent) && !m.flags.deleted)
        .filter_map(|m| {
            let days = (now - m.date_unix) / 86_400;
            if days < min_days.max(1) {
                return None;
            }
            if let Some(mid) = &m.message_id_header {
                if replied.iter().any(|r| r == mid) {
                    return None;
                }
            }
            let recipients: Vec<String> = m.to.iter().map(|a| clean(&a.email, 200)).collect();
            Some(WaitingOn {
                message_id: m.id.clone(),
                subject: clean(&m.subject, 200),
                nudge_draft: format!(
                    "Hi,\n\nJust following up on \"{}\" from {} day(s) ago. \
                     Happy to add detail if useful.\n\nThanks",
                    clean(&m.subject, 120),
                    days
                ),
                recipients,
                sent_days_ago: days,
            })
        })
        .collect();
    out.sort_by(|a, b| b.sent_days_ago.cmp(&a.sent_days_ago));
    out.truncate(MAX_FOLLOWUPS);
    out
}

// ------------------------------------------------------------ attachment audit

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRow {
    pub message_id: String,
    pub subject: String,
    pub filename: String,
    pub size_bytes: u64,
    pub verdict: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentAudit {
    pub total_attachments: usize,
    pub total_bytes: u64,
    pub risky: usize,
    pub disguised: usize,
    pub large: usize,
    pub duplicate_groups: usize,
    pub duplicate_bytes: u64,
    pub rows: Vec<AttachmentRow>,
}

impl AttachmentAudit {
    pub fn summary(&self) -> String {
        format!(
            "{} attachment(s), {} bytes; {} risky, {} disguised, {} large, {} duplicate group(s) wasting {} bytes",
            self.total_attachments,
            self.total_bytes,
            self.risky,
            self.disguised,
            self.large,
            self.duplicate_groups,
            self.duplicate_bytes
        )
    }
}

pub fn attachment_verdict(filename: &str, size_bytes: u64) -> (&'static str, String) {
    let lower = filename.to_ascii_lowercase();
    let parts: Vec<&str> = lower.rsplit('.').collect();
    let ext = parts.first().copied().unwrap_or("");
    let inner = parts.get(1).copied().unwrap_or("");
    if RISKY_EXTENSIONS.contains(&ext) && DISGUISE_INNER.contains(&inner) {
        return (
            "disguised",
            format!("double extension .{inner}.{ext} disguises an executable"),
        );
    }
    if RISKY_EXTENSIONS.contains(&ext) {
        return (
            "risky",
            format!(".{ext} can execute code; never opened here"),
        );
    }
    if size_bytes >= LARGE_ATTACHMENT_BYTES {
        return ("large", format!("{size_bytes} bytes (10 MiB+)"));
    }
    ("ok", String::new())
}

/// Audit every stored attachment by name/size only. Duplicates
/// are same filename + same size in different messages (a
/// heuristic, labelled as such; bodies are not hashed here
/// because metadata-only attachments have no local body).
pub fn attachment_audit(store: &MailStore) -> AttachmentAudit {
    let mut audit = AttachmentAudit::default();
    let mut groups: BTreeMap<(String, u64), usize> = BTreeMap::new();
    for msg in &store.messages {
        if msg.flags.deleted {
            continue;
        }
        for att in &msg.attachments {
            audit.total_attachments += 1;
            audit.total_bytes += att.size_bytes;
            *groups
                .entry((att.filename.to_ascii_lowercase(), att.size_bytes))
                .or_default() += 1;
            let (verdict, detail) = attachment_verdict(&att.filename, att.size_bytes);
            match verdict {
                "risky" => audit.risky += 1,
                "disguised" => audit.disguised += 1,
                "large" => audit.large += 1,
                _ => {}
            }
            if verdict != "ok" && audit.rows.len() < MAX_ATTACHMENT_ROWS {
                audit.rows.push(AttachmentRow {
                    message_id: msg.id.clone(),
                    subject: clean(&msg.subject, 160),
                    filename: clean(&att.filename, 200),
                    size_bytes: att.size_bytes,
                    verdict,
                    detail,
                });
            }
        }
    }
    for ((_, size), count) in groups {
        if count > 1 {
            audit.duplicate_groups += 1;
            audit.duplicate_bytes += size * (count as u64 - 1);
        }
    }
    audit.rows.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    audit
}

// ------------------------------------------------------------ folder forecast

#[derive(Clone, Debug, PartialEq)]
pub struct FolderForecast {
    pub folder_id: String,
    pub folder_name: String,
    pub messages: usize,
    pub bytes: u64,
    pub bytes_last_30d: u64,
    pub daily_growth_bytes: f64,
    /// Days until `quota_bytes` at current growth; `None` when
    /// no quota is recorded or growth is zero (never invented).
    pub days_to_quota: Option<f64>,
}

impl FolderForecast {
    pub fn summary(&self) -> String {
        let quota = match self.days_to_quota {
            Some(d) => format!(", quota in ~{d:.0} day(s) at this rate"),
            None => ", quota ETA unknown (no recorded quota or no growth)".into(),
        };
        format!(
            "{}: {} message(s), {} bytes, +{:.0} bytes/day (30d){}",
            self.folder_name, self.messages, self.bytes, self.daily_growth_bytes, quota
        )
    }
}

pub fn folder_forecasts(
    store: &MailStore,
    now: i64,
    quota_bytes: Option<u64>,
) -> Vec<FolderForecast> {
    let cutoff = now - 30 * 86_400;
    let mut out: Vec<FolderForecast> = store
        .folders
        .iter()
        .map(|f| {
            let msgs: Vec<&Message> = store
                .messages
                .iter()
                .filter(|m| m.folder_id == f.id && !m.flags.deleted)
                .collect();
            let bytes: u64 = msgs.iter().map(|m| message_size_bytes(m)).sum();
            let recent: u64 = msgs
                .iter()
                .filter(|m| m.date_unix >= cutoff && m.date_unix <= now)
                .map(|m| message_size_bytes(m))
                .sum();
            let daily = recent as f64 / 30.0;
            let days = match quota_bytes {
                Some(quota) if daily > 0.0 && quota > bytes => Some((quota - bytes) as f64 / daily),
                _ => None,
            };
            FolderForecast {
                folder_id: f.id.clone(),
                folder_name: clean(&f.name, 120),
                messages: msgs.len(),
                bytes,
                bytes_last_30d: recent,
                daily_growth_bytes: daily,
                days_to_quota: days,
            }
        })
        .collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_mailbox, Address, Attachment, Flags};

    fn msg(id: &str, folder: &str, subject: &str, date: i64) -> Message {
        let mut m = demo_mailbox(date).messages.into_iter().next().unwrap();
        m.id = id.into();
        m.folder_id = folder.into();
        m.subject = subject.into();
        m.date_unix = date;
        m.attachments.clear();
        m.list_id = None;
        m.auto_submitted = None;
        m
    }

    #[test]
    fn focus_queue_scores_explains_and_hides_snoozed() {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let inbox = store
            .system_folder(&store.accounts[0].id.clone(), FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        store.messages.clear();
        let mut hot = msg("hot", &inbox, "Urgent: action required", now - 3 * 86_400);
        hot.flags = Flags::default();
        hot.flags.flagged = true;
        hot.to = vec![Address::new(None, "me@example.com")];
        hot.cc.clear();
        let mut list = msg("list", &inbox, "Weekly digest", now - 86_400);
        list.flags.read = true;
        list.list_id = Some("news.example.com".into());
        store.messages = vec![list, hot];
        let queue = focus_queue(&store, now, 10);
        assert_eq!(queue[0].message_id, "hot");
        assert!(queue[0].reasons.iter().any(|r| r.contains("flagged")));
        assert!(queue[1].score < queue[0].score);
        store.snoozed.snooze("hot", now + 86_400);
        let queue = focus_queue(&store, now, 10);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].message_id, "list");
    }

    #[test]
    fn focus_action_archive_flag_snooze() {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let inbox = store
            .system_folder(&store.accounts[0].id.clone(), FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        store.messages = vec![msg("a", &inbox, "One", now), msg("b", &inbox, "Two", now)];
        assert_eq!(
            apply_focus_action(
                &mut store,
                FocusAction::Flag,
                &["a".into(), "nope".into()],
                now
            ),
            (1, 1)
        );
        assert!(store.messages[0].flags.flagged);
        assert_eq!(
            apply_focus_action(&mut store, FocusAction::Archive, &["b".into()], now),
            (1, 0)
        );
        let kind = folder_kind(&store, &store.messages[1]);
        assert_eq!(kind, Some(FolderKind::Archive));
        assert!(FocusAction::parse("delete").is_err());
    }

    #[test]
    fn waiting_on_skips_replied_and_recent() {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let acct = store.accounts[0].id.clone();
        let sent = store
            .system_folder(&acct, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        let inbox = store
            .system_folder(&acct, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut waiting = msg("s1", &sent, "Proposal", now - 9 * 86_400);
        waiting.message_id_header = Some("s1@example.com".into());
        let mut answered = msg("s2", &sent, "Answered", now - 9 * 86_400);
        answered.message_id_header = Some("s2@example.com".into());
        let mut reply = msg("r1", &inbox, "Re: Answered", now - 8 * 86_400);
        reply.in_reply_to = Some("s2@example.com".into());
        let recent = msg("s3", &sent, "Recent", now - 86_400);
        store.messages = vec![waiting, answered, reply, recent];
        let ups = waiting_on(&store, now, 3);
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].message_id, "s1");
        assert!(ups[0].nudge_draft.contains("Proposal"));
    }

    #[test]
    fn attachment_audit_verdicts_and_duplicates() {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let inbox = store
            .system_folder(&store.accounts[0].id.clone(), FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let att = |name: &str, size: u64| Attachment {
            filename: name.into(),
            content_type: "application/octet-stream".into(),
            size_bytes: size,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        };
        let mut a = msg("a", &inbox, "Files", now);
        a.attachments = vec![
            att("invoice.pdf.exe", 100),
            att("setup.msi", 200),
            att("video.mp4", LARGE_ATTACHMENT_BYTES + 1),
            att("report.pdf", 500),
        ];
        let mut b = msg("b", &inbox, "Again", now);
        b.attachments = vec![att("report.pdf", 500)];
        store.messages = vec![a, b];
        let audit = attachment_audit(&store);
        assert_eq!(audit.disguised, 1);
        assert_eq!(audit.risky, 1);
        assert_eq!(audit.large, 1);
        assert_eq!(audit.duplicate_groups, 1);
        assert_eq!(audit.duplicate_bytes, 500);
    }

    #[test]
    fn forecast_growth_and_quota_honesty() {
        let now = 1_800_000_000;
        let mut store = demo_mailbox(now);
        let inbox = store
            .system_folder(&store.accounts[0].id.clone(), FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut m = msg("a", &inbox, "Recent", now - 86_400);
        m.body_text = "x".repeat(30_000);
        store.messages = vec![m];
        let no_quota = folder_forecasts(&store, now, None);
        let row = no_quota.iter().find(|f| f.folder_id == inbox).unwrap();
        assert!(row.daily_growth_bytes > 900.0);
        assert_eq!(row.days_to_quota, None);
        let with = folder_forecasts(&store, now, Some(row.bytes + 30_000));
        let row2 = with.iter().find(|f| f.folder_id == inbox).unwrap();
        assert!(row2.days_to_quota.unwrap() > 0.0);
    }
}
