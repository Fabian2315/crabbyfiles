//! Mail Leap-4: conversation-level actions and focused-inbox
//! classification.
//!
//! Thread *grouping* existed since Leap-1 ([`crate::group_threads`]),
//! but everything a user does with a conversation was missing:
//! mute a noisy thread, archive/mark-read the whole conversation
//! in one action, see at a glance who is waiting on whom, and
//! split the inbox into Focused vs Other with honest reasons.
//!
//! All local and deterministic. Muting is a local view state
//! (like snooze): it never deletes, moves, or tells a server
//! anything, and a muted thread resurfaces on expiry or when
//! the user unmutes it. Classification is a transparent rule
//! score over evidence in the message itself (list headers,
//! sender relationship, direct addressing, flags) — every
//! verdict carries its reasons, and nothing is hidden: Other
//! is a tab, not a trash can.

use crate::{group_threads, MailStore, Message, MessageId, Thread};
use std::collections::{HashMap, HashSet};

pub const MAX_MUTED_THREADS: usize = 4_096;
/// Longest a mute may run (a year; renew it if still noisy).
pub const MAX_MUTE_SECS: i64 = 366 * 86_400;

/// Stable identity for a conversation: the normalized subject
/// plus the sorted participant addresses, so the same thread
/// keeps its mute across folders and new arrivals join it.
pub fn thread_key(thread: &Thread, messages: &[Message]) -> String {
    let mut participants: Vec<String> = Vec::new();
    for id in &thread.message_ids {
        if let Some(m) = messages.iter().find(|m| &m.id == id) {
            let email = m.from.email.to_ascii_lowercase();
            if !participants.contains(&email) {
                participants.push(email);
            }
        }
    }
    participants.sort();
    format!(
        "{}|{}",
        crate::normalize_subject(&thread.subject).to_ascii_lowercase(),
        participants.join(",")
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutedThread {
    pub key: String,
    pub subject: String,
    /// `None` = muted until manually unmuted.
    pub until_unix: Option<i64>,
}

/// Local mute list for conversations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MuteList {
    items: Vec<MutedThread>,
}

impl MuteList {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn items(&self) -> &[MutedThread] {
        &self.items
    }

    /// Mute `key` until `until_unix` (or forever when `None`).
    /// Refuses empty/oversized keys, past deadlines, deadlines
    /// more than a year out, and a full list. Re-muting updates
    /// the deadline.
    pub fn mute(
        &mut self,
        key: &str,
        subject: &str,
        until_unix: Option<i64>,
        now_unix: i64,
    ) -> bool {
        if key.trim().is_empty() || key.len() > 1_024 || key.contains(['\t', '\n', '\r']) {
            return false;
        }
        if let Some(until) = until_unix {
            if until <= now_unix || until - now_unix > MAX_MUTE_SECS {
                return false;
            }
        }
        if let Some(existing) = self.items.iter_mut().find(|i| i.key == key) {
            existing.until_unix = until_unix;
            existing.subject = subject.chars().take(200).collect();
            return true;
        }
        if self.items.len() >= MAX_MUTED_THREADS {
            return false;
        }
        self.items.push(MutedThread {
            key: key.to_string(),
            subject: subject.chars().take(200).collect(),
            until_unix,
        });
        true
    }

    pub fn unmute(&mut self, key: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.key != key);
        self.items.len() != before
    }

    pub fn is_muted(&self, key: &str, now_unix: i64) -> bool {
        self.items
            .iter()
            .any(|i| i.key == key && i.until_unix.map(|until| until > now_unix).unwrap_or(true))
    }

    /// Drop expired mutes; returns the keys that resurfaced.
    pub fn expire(&mut self, now_unix: i64) -> Vec<String> {
        let mut resurfaced = Vec::new();
        self.items.retain(|i| {
            let expired = i.until_unix.map(|until| until <= now_unix).unwrap_or(false);
            if expired {
                resurfaced.push(i.key.clone());
            }
            !expired
        });
        resurfaced
    }

    /// Tab-separated lines, same store-file discipline as the
    /// Leap-3 queues. Malformed lines are skipped, never fatal.
    pub fn serialize(&self) -> String {
        self.items
            .iter()
            .map(|i| {
                format!(
                    "{}\t{}\t{}",
                    i.key,
                    i.until_unix.map(|u| u.to_string()).unwrap_or_default(),
                    i.subject.replace(['\t', '\n', '\r'], " ")
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn deserialize(text: &str) -> MuteList {
        let mut list = MuteList::new();
        for line in text.lines().take(MAX_MUTED_THREADS) {
            let mut parts = line.splitn(3, '\t');
            let (Some(key), Some(until), Some(subject)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if key.trim().is_empty() || key.len() > 1_024 {
                continue;
            }
            let until_unix = if until.is_empty() {
                None
            } else {
                match until.parse::<i64>() {
                    Ok(u) => Some(u),
                    Err(_) => continue,
                }
            };
            if !list.items.iter().any(|i| i.key == key) {
                list.items.push(MutedThread {
                    key: key.to_string(),
                    subject: subject.chars().take(200).collect(),
                    until_unix,
                });
            }
        }
        list
    }
}

/// One-glance conversation state for the thread list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationSummary {
    pub key: String,
    pub subject: String,
    pub message_count: usize,
    pub unread_count: usize,
    pub participants: Vec<String>,
    pub latest_unix: i64,
    pub latest_sender: String,
    pub has_attachment: bool,
    pub any_flagged: bool,
    /// True when the newest message is from someone else and
    /// unread — the ball is in the user's court.
    pub awaiting_reply: bool,
    pub muted: bool,
}

pub fn summarize_conversations(
    messages: &[Message],
    own_addresses: &[String],
    mutes: &MuteList,
    now_unix: i64,
) -> Vec<ConversationSummary> {
    let refs: Vec<&Message> = messages.iter().collect();
    let own: HashSet<String> = own_addresses
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .collect();
    group_threads(&refs)
        .into_iter()
        .map(|thread| {
            let key = thread_key(&thread, messages);
            let members: Vec<&Message> = thread
                .message_ids
                .iter()
                .filter_map(|id| messages.iter().find(|m| &m.id == id))
                .collect();
            let latest = members.iter().max_by_key(|m| m.date_unix);
            ConversationSummary {
                muted: mutes.is_muted(&key, now_unix),
                awaiting_reply: latest
                    .map(|m| m.is_unread() && !own.contains(&m.from.email.to_ascii_lowercase()))
                    .unwrap_or(false),
                has_attachment: members.iter().any(|m| m.has_attachment()),
                any_flagged: members.iter().any(|m| m.flags.flagged),
                latest_sender: latest.map(|m| m.from.display()).unwrap_or_default(),
                key,
                subject: thread.subject.clone(),
                message_count: thread.count(),
                unread_count: thread.unread_count,
                participants: thread.participants.clone(),
                latest_unix: thread.latest_unix,
            }
        })
        .collect()
}

/// A bulk conversation action, planned before it is applied so
/// the UI/agent can show exactly which messages it touches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationAction {
    MarkRead,
    MarkUnread,
    Flag,
    Unflag,
    Archive,
    Trash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationPlan {
    pub action: ConversationAction,
    pub message_ids: Vec<MessageId>,
}

impl ConversationPlan {
    pub fn describe(&self) -> String {
        let verb = match self.action {
            ConversationAction::MarkRead => "mark read",
            ConversationAction::MarkUnread => "mark unread",
            ConversationAction::Flag => "flag",
            ConversationAction::Unflag => "unflag",
            ConversationAction::Archive => "archive",
            ConversationAction::Trash => "move to trash",
        };
        format!("{verb} {} message(s)", self.message_ids.len())
    }
}

/// Plan `action` over a thread, skipping messages already in
/// the target state (mark-read plans only the unread ones).
pub fn plan_conversation_action(
    thread: &Thread,
    messages: &[Message],
    action: ConversationAction,
) -> ConversationPlan {
    let message_ids = thread
        .message_ids
        .iter()
        .filter(|id| {
            let Some(m) = messages.iter().find(|m| &m.id == *id) else {
                return false;
            };
            match action {
                ConversationAction::MarkRead => m.is_unread(),
                ConversationAction::MarkUnread => !m.is_unread(),
                ConversationAction::Flag => !m.flags.flagged,
                ConversationAction::Unflag => m.flags.flagged,
                ConversationAction::Archive | ConversationAction::Trash => !m.flags.deleted,
            }
        })
        .cloned()
        .collect();
    ConversationPlan {
        action,
        message_ids,
    }
}

/// Apply a planned conversation action to the store. Returns
/// how many messages actually changed; archive/trash resolve
/// each message's own account system folder.
pub fn apply_conversation_plan(store: &mut MailStore, plan: &ConversationPlan) -> usize {
    let mut changed = 0;
    for id in &plan.message_ids {
        let ok = match plan.action {
            ConversationAction::MarkRead => store.mark_read(id, true),
            ConversationAction::MarkUnread => store.mark_read(id, false),
            ConversationAction::Flag => store.set_flagged(id, true),
            ConversationAction::Unflag => store.set_flagged(id, false),
            ConversationAction::Trash => store.trash_message(id),
            ConversationAction::Archive => {
                let target = store
                    .message(id)
                    .map(|m| m.account_id.clone())
                    .and_then(|acc| {
                        store
                            .system_folder(&acc, crate::FolderKind::Archive)
                            .map(|f| f.id.clone())
                    });
                match target {
                    Some(folder) => store.move_message(id, &folder),
                    None => false,
                }
            }
        };
        if ok {
            changed += 1;
        }
    }
    changed
}

// ---------------- focused inbox ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Focused,
    Other,
}

/// Transparent classification: score plus the evidence, so the
/// UI can say *why* a message landed in Other and the user can
/// disagree with facts, not a black box.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusVerdict {
    pub focus: Focus,
    pub score: i32,
    pub reasons: Vec<String>,
}

/// Evidence the classifier may use. `known_senders` are
/// addresses the user has mailed before (built from Sent);
/// `own_addresses` detects direct-vs-list addressing.
#[derive(Clone, Debug, Default)]
pub struct FocusContext {
    pub own_addresses: HashSet<String>,
    pub known_senders: HashSet<String>,
}

impl FocusContext {
    pub fn from_store(store: &MailStore, account_id: &str) -> FocusContext {
        let mut ctx = FocusContext::default();
        if let Some(account) = store.accounts.iter().find(|a| a.id == account_id) {
            ctx.own_addresses
                .insert(account.email.trim().to_ascii_lowercase());
        }
        // Anyone the user has written to is a known sender.
        for message in &store.messages {
            if ctx
                .own_addresses
                .contains(&message.from.email.to_ascii_lowercase())
            {
                for addr in message.to.iter().chain(&message.cc) {
                    ctx.known_senders.insert(addr.email.to_ascii_lowercase());
                }
            }
        }
        ctx
    }
}

const BULK_SUBJECT_MARKERS: &[&str] = &[
    "unsubscribe",
    "newsletter",
    "digest",
    "% off",
    "sale ends",
    "limited time",
    "webinar",
    "no-reply",
    "noreply",
    "do not reply",
];

pub fn classify_focus(message: &Message, ctx: &FocusContext) -> FocusVerdict {
    let mut score: i32 = 0;
    let mut reasons = Vec::new();
    let from = message.from.email.to_ascii_lowercase();

    if ctx.known_senders.contains(&from) {
        score += 40;
        reasons.push("sender you have written to before".into());
    }
    if message.flags.flagged {
        score += 30;
        reasons.push("flagged".into());
    }
    if message.in_reply_to.is_some() || !message.references.is_empty() {
        score += 25;
        reasons.push("part of a conversation".into());
    }
    let addressed_to_me = message
        .to
        .iter()
        .any(|a| ctx.own_addresses.contains(&a.email.to_ascii_lowercase()));
    if addressed_to_me && message.to.len() + message.cc.len() <= 3 {
        score += 20;
        reasons.push("addressed directly to you".into());
    }
    if message.has_attachment() {
        score += 5;
        reasons.push("has an attachment".into());
    }
    if message.list_id.is_some() || message.list_unsubscribe.is_some() {
        score -= 50;
        reasons.push("mailing-list headers".into());
    }
    let local = from.split('@').next().unwrap_or("");
    if [
        "no-reply",
        "noreply",
        "notifications",
        "newsletter",
        "mailer-daemon",
    ]
    .contains(&local)
    {
        score -= 40;
        reasons.push("automated sender address".into());
    }
    let subject = message.subject.to_ascii_lowercase();
    if BULK_SUBJECT_MARKERS.iter().any(|m| subject.contains(m)) {
        score -= 25;
        reasons.push("bulk-mail subject wording".into());
    }
    if message.to.len() + message.cc.len() > 10 {
        score -= 20;
        reasons.push("sent to many recipients".into());
    }
    FocusVerdict {
        focus: if score >= 0 {
            Focus::Focused
        } else {
            Focus::Other
        },
        score,
        reasons,
    }
}

/// Split messages into (Focused, Other), preserving input
/// order within each. Nothing is dropped.
pub fn split_focused<'a>(
    messages: &[&'a Message],
    ctx: &FocusContext,
) -> (Vec<&'a Message>, Vec<&'a Message>) {
    let mut focused = Vec::new();
    let mut other = Vec::new();
    for message in messages {
        match classify_focus(message, ctx).focus {
            Focus::Focused => focused.push(*message),
            Focus::Other => other.push(*message),
        }
    }
    (focused, other)
}

/// Sender volume report: who fills the inbox, for the
/// "manage subscriptions / block sender" surface. Sorted by
/// message count, then unread count, then address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderVolume {
    pub email: String,
    pub display: String,
    pub count: usize,
    pub unread: usize,
    pub with_list_headers: usize,
    pub latest_unix: i64,
}

pub fn sender_volume(messages: &[Message], limit: usize) -> Vec<SenderVolume> {
    let mut by_sender: HashMap<String, SenderVolume> = HashMap::new();
    for message in messages {
        let email = message.from.email.to_ascii_lowercase();
        let entry = by_sender.entry(email.clone()).or_insert(SenderVolume {
            email,
            display: message.from.display(),
            count: 0,
            unread: 0,
            with_list_headers: 0,
            latest_unix: i64::MIN,
        });
        entry.count += 1;
        if message.is_unread() {
            entry.unread += 1;
        }
        if message.list_id.is_some() || message.list_unsubscribe.is_some() {
            entry.with_list_headers += 1;
        }
        entry.latest_unix = entry.latest_unix.max(message.date_unix);
    }
    let mut out: Vec<SenderVolume> = by_sender.into_values().collect();
    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.unread.cmp(&a.unread))
            .then_with(|| a.email.cmp(&b.email))
    });
    out.truncate(limit.min(500));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_mailbox, Address, Flags};

    fn msg(id: &str, from: &str, subject: &str, date: i64) -> Message {
        Message {
            id: id.into(),
            account_id: "acc".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(None, from),
            to: vec![Address::new(None, "me@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: subject.into(),
            date_unix: date,
            body_text: "hi".into(),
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
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    #[test]
    fn mute_roundtrip_expiry_and_bounds() {
        let mut mutes = MuteList::new();
        assert!(mutes.mute("k1", "Noisy", Some(2_000), 1_000));
        assert!(mutes.is_muted("k1", 1_500));
        assert!(!mutes.mute("k2", "Past", Some(500), 1_000));
        assert!(!mutes.mute("", "Empty", None, 1_000));
        let restored = MuteList::deserialize(&mutes.serialize());
        assert!(restored.is_muted("k1", 1_500));
        assert_eq!(mutes.expire(2_000), vec!["k1".to_string()]);
        assert!(!mutes.is_muted("k1", 1_500));
        assert!(mutes.mute("forever", "F", None, 1_000));
        assert!(mutes.is_muted("forever", i64::MAX - 1));
        assert!(mutes.unmute("forever"));
    }

    #[test]
    fn conversation_summary_and_plan() {
        let mut a = msg("a", "alice@example.com", "Plan", 100);
        a.message_id_header = Some("a@x".into());
        let mut b = msg("b", "alice@example.com", "Re: Plan", 200);
        b.in_reply_to = Some("a@x".into());
        b.flags.read = true;
        let messages = vec![a, b];
        let summaries =
            summarize_conversations(&messages, &["me@example.com".into()], &MuteList::new(), 300);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].message_count, 2);
        assert_eq!(summaries[0].unread_count, 1);
        // Latest is read, so not awaiting reply.
        assert!(!summaries[0].awaiting_reply);

        let refs: Vec<&Message> = messages.iter().collect();
        let thread = &group_threads(&refs)[0];
        let plan = plan_conversation_action(thread, &messages, ConversationAction::MarkRead);
        assert_eq!(plan.message_ids, vec!["a".to_string()]);
        assert!(plan.describe().contains("1 message"));
    }

    #[test]
    fn focus_classification_is_explained() {
        let mut ctx = FocusContext::default();
        ctx.own_addresses.insert("me@example.com".into());
        ctx.known_senders.insert("alice@example.com".into());
        let personal = msg("p", "alice@example.com", "Dinner", 100);
        let verdict = classify_focus(&personal, &ctx);
        assert_eq!(verdict.focus, Focus::Focused);
        assert!(!verdict.reasons.is_empty());

        let mut bulk = msg("n", "newsletter@shop.example", "Weekly newsletter", 100);
        bulk.list_unsubscribe = Some("<https://example.com/u>".into());
        bulk.list_id = Some("shop.example".into());
        let verdict = classify_focus(&bulk, &ctx);
        assert_eq!(verdict.focus, Focus::Other);
        assert!(verdict.reasons.iter().any(|r| r.contains("mailing-list")));

        let (focused, other) = split_focused(&[&personal, &bulk], &ctx);
        assert_eq!(focused.len(), 1);
        assert_eq!(other.len(), 1);
    }

    #[test]
    fn sender_volume_and_demo_store_context() {
        let messages = vec![
            msg("1", "a@x.example", "One", 10),
            msg("2", "a@x.example", "Two", 20),
            msg("3", "b@x.example", "Three", 30),
        ];
        let volume = sender_volume(&messages, 10);
        assert_eq!(volume[0].email, "a@x.example");
        assert_eq!(volume[0].count, 2);
        // FocusContext builds from a real store without panic.
        let store = demo_mailbox(1_700_000_000);
        let account_id = store.accounts[0].id.clone();
        let _ctx = FocusContext::from_store(&store, &account_id);
    }
}
