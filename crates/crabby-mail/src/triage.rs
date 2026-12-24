//! Mail Leap-3 triage layer: scheduled send (send later),
//! follow-up reminders ("nudge me if no reply"), sender
//! allow/block lists, and duplicate detection.
//!
//! All local and deterministic, like [`crate::productivity`]:
//! queues carry explicit deadlines the caller drains into the
//! existing Outbox / inbox surfaces. Nothing here talks to a
//! server and nothing pretends a message was sent, delivered,
//! or answered before there is evidence in the local store.
//! Follow-up reply detection is evidence-based: a reply counts
//! only when a stored message references the sent message
//! (In-Reply-To / References) or shares its normalized subject
//! from a different sender after the send instant.

use crate::{Message, MessageId};
use std::collections::HashMap;

/// Hard caps so a hostile or corrupted local store file cannot
/// grow these queues without bound (Leap-2 bounds discipline).
pub const MAX_SCHEDULED_SENDS: usize = 512;
pub const MAX_FOLLOW_UPS: usize = 512;
pub const MAX_SENDER_RULES: usize = 1024;
/// Furthest a send may be scheduled / a follow-up set, seconds.
pub const MAX_SCHEDULE_AHEAD_SECS: i64 = 366 * 86_400;

fn bounded_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 512 && !id.contains(['\t', '\n', '\r'])
}

// ---------------- scheduled send ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledSend {
    pub draft_id: String,
    pub send_at_unix: i64,
}

/// Send-later queue. Scheduling the same draft again moves its
/// deadline. `drain_due` hands drafts to the caller (which
/// queues them to the Outbox); until then the draft is still a
/// draft, never shown as sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledSendQueue {
    items: Vec<ScheduledSend>,
}

impl ScheduledSendQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedule `draft_id` for `send_at_unix`. Refuses (false)
    /// empty/oversized ids, past instants, instants more than a
    /// year out, and a full queue — honestly, never clamped.
    pub fn schedule(&mut self, draft_id: &str, send_at_unix: i64, now_unix: i64) -> bool {
        if !bounded_id(draft_id)
            || send_at_unix <= now_unix
            || send_at_unix - now_unix > MAX_SCHEDULE_AHEAD_SECS
        {
            return false;
        }
        if let Some(item) = self.items.iter_mut().find(|i| i.draft_id == draft_id) {
            item.send_at_unix = send_at_unix;
        } else {
            if self.items.len() >= MAX_SCHEDULED_SENDS {
                return false;
            }
            self.items.push(ScheduledSend {
                draft_id: draft_id.to_string(),
                send_at_unix,
            });
        }
        self.items.sort_by(|a, b| {
            a.send_at_unix
                .cmp(&b.send_at_unix)
                .then(a.draft_id.cmp(&b.draft_id))
        });
        true
    }

    pub fn cancel(&mut self, draft_id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.draft_id != draft_id);
        self.items.len() != before
    }

    pub fn send_at(&self, draft_id: &str) -> Option<i64> {
        self.items
            .iter()
            .find(|i| i.draft_id == draft_id)
            .map(|i| i.send_at_unix)
    }

    /// Remove and return drafts due at `now_unix`, earliest first.
    pub fn drain_due(&mut self, now_unix: i64) -> Vec<String> {
        let mut due = Vec::new();
        self.items.retain(|i| {
            if i.send_at_unix <= now_unix {
                due.push(i.draft_id.clone());
                false
            } else {
                true
            }
        });
        due
    }

    pub fn pending(&self) -> &[ScheduledSend] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `draft_id<TAB>send_at` lines for the local store file.
    pub fn serialize(&self) -> String {
        self.items
            .iter()
            .map(|i| format!("{}\t{}", i.draft_id, i.send_at_unix))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Bounded, forgiving load: malformed/duplicate lines are
    /// skipped (last deadline wins), the cap is enforced.
    pub fn deserialize(text: &str) -> ScheduledSendQueue {
        let mut q = ScheduledSendQueue::new();
        for line in text.lines().take(MAX_SCHEDULED_SENDS * 2) {
            if let Some((id, at)) = line.split_once('\t') {
                if let Ok(at) = at.trim().parse::<i64>() {
                    // now=at-1: any stored instant is schedulable
                    // shape-wise; past ones drain on first tick.
                    q.schedule(id.trim(), at, at.saturating_sub(1));
                }
            }
        }
        q
    }
}

/// Common send-later presets, mirroring snooze presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendLaterPreset {
    TomorrowMorning,
    NextWeekMorning,
    Custom(i64),
}

impl SendLaterPreset {
    pub fn label(self) -> &'static str {
        match self {
            SendLaterPreset::TomorrowMorning => "Tomorrow morning",
            SendLaterPreset::NextWeekMorning => "Next week",
            SendLaterPreset::Custom(_) => "Custom time",
        }
    }
    pub fn all() -> [SendLaterPreset; 2] {
        [
            SendLaterPreset::TomorrowMorning,
            SendLaterPreset::NextWeekMorning,
        ]
    }
}

/// Preset instant at 08:00 local (fixed offset; DST can shift
/// the wall hour by one — same honest limit as snooze).
pub fn send_later_at(preset: SendLaterPreset, now_unix: i64, utc_offset_secs: i64) -> i64 {
    const DAY: i64 = 86_400;
    let start = (now_unix + utc_offset_secs).div_euclid(DAY) * DAY - utc_offset_secs;
    match preset {
        SendLaterPreset::Custom(t) => t.max(now_unix + 60),
        SendLaterPreset::TomorrowMorning => start + DAY + 8 * 3600,
        SendLaterPreset::NextWeekMorning => {
            let days = (start + utc_offset_secs).div_euclid(DAY);
            let weekday = (days + 3).rem_euclid(7); // Mon=0
            let until_monday = if weekday == 0 { 7 } else { 7 - weekday };
            start + until_monday * DAY + 8 * 3600
        }
    }
}

// ---------------- follow-up reminders ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowUp {
    /// Local id of the sent message being watched.
    pub message_id: MessageId,
    /// RFC 5322 Message-ID header (no brackets), when known;
    /// reply matching prefers this over subject fallback.
    pub message_id_header: Option<String>,
    pub subject: String,
    pub sent_at_unix: i64,
    pub remind_at_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FollowUpState {
    /// Deadline not reached and no reply seen.
    Waiting,
    /// A reply was found in the store; reminder is moot.
    Replied { reply_id: MessageId },
    /// Deadline passed with no reply: surface the nudge.
    Due,
}

/// Subject key for reply matching: the crate's thread
/// normalization (Re:/Fwd:/[list] stripping) plus `Re[n]:`
/// handling and case folding.
pub fn followup_subject_key(subject: &str) -> String {
    let bounded: String = subject.chars().take(512).collect();
    let mut s = bounded.trim().to_string();
    loop {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("re[") {
            if let Some(end) = s.find("]:") {
                s = s[end + 2..].trim_start().to_string();
                continue;
            }
        }
        break;
    }
    crate::normalize_subject(&s).to_lowercase()
}

/// Has `messages` gained a reply to `follow`? Evidence only:
/// In-Reply-To/References naming the sent Message-ID, or (when
/// no header id is known) a later message from someone other
/// than `my_addresses` with the same normalized subject.
/// The sent message itself never counts.
pub fn reply_for<'a>(
    follow: &FollowUp,
    messages: &'a [Message],
    my_addresses: &[&str],
) -> Option<&'a Message> {
    let mine: Vec<String> = my_addresses
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .collect();
    let want_subject = followup_subject_key(&follow.subject);
    messages
        .iter()
        .filter(|m| m.id != follow.message_id && m.date_unix >= follow.sent_at_unix)
        .filter(|m| !mine.contains(&m.from.email.trim().to_ascii_lowercase()))
        .find(|m| {
            if let Some(h) = &follow.message_id_header {
                let h = h.trim().trim_matches(['<', '>']);
                if !h.is_empty()
                    && (m
                        .in_reply_to
                        .as_deref()
                        .map(|v| v.trim().trim_matches(['<', '>']) == h)
                        .unwrap_or(false)
                        || m.references
                            .iter()
                            .any(|r| r.trim().trim_matches(['<', '>']) == h))
                {
                    return true;
                }
                // Header known: subject-only matches are too weak
                // (same-subject new threads are common).
                return false;
            }
            !want_subject.is_empty() && followup_subject_key(&m.subject) == want_subject
        })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FollowUpQueue {
    items: Vec<FollowUp>,
}

impl FollowUpQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn watch(&mut self, follow: FollowUp) -> bool {
        if !bounded_id(&follow.message_id)
            || follow.remind_at_unix <= follow.sent_at_unix
            || follow.remind_at_unix - follow.sent_at_unix > MAX_SCHEDULE_AHEAD_SECS
            || follow.subject.len() > 512
        {
            return false;
        }
        if let Some(item) = self
            .items
            .iter_mut()
            .find(|i| i.message_id == follow.message_id)
        {
            *item = follow;
        } else {
            if self.items.len() >= MAX_FOLLOW_UPS {
                return false;
            }
            self.items.push(follow);
        }
        self.items.sort_by(|a, b| {
            a.remind_at_unix
                .cmp(&b.remind_at_unix)
                .then(a.message_id.cmp(&b.message_id))
        });
        true
    }

    pub fn cancel(&mut self, message_id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|i| i.message_id != message_id);
        self.items.len() != before
    }

    pub fn state(
        &self,
        message_id: &str,
        messages: &[Message],
        my_addresses: &[&str],
        now_unix: i64,
    ) -> Option<FollowUpState> {
        let f = self.items.iter().find(|i| i.message_id == message_id)?;
        if let Some(reply) = reply_for(f, messages, my_addresses) {
            return Some(FollowUpState::Replied {
                reply_id: reply.id.clone(),
            });
        }
        Some(if now_unix >= f.remind_at_unix {
            FollowUpState::Due
        } else {
            FollowUpState::Waiting
        })
    }

    /// Remove and return follow-ups that are due with no reply.
    /// Replied ones are silently retired (also removed) and
    /// counted in the second return value, so the caller can
    /// report "2 nudges cancelled by replies" honestly.
    pub fn drain_due(
        &mut self,
        messages: &[Message],
        my_addresses: &[&str],
        now_unix: i64,
    ) -> (Vec<FollowUp>, usize) {
        let mut due = Vec::new();
        let mut replied = 0usize;
        let items = std::mem::take(&mut self.items);
        for f in items {
            if reply_for(&f, messages, my_addresses).is_some() {
                replied += 1;
            } else if now_unix >= f.remind_at_unix {
                due.push(f);
            } else {
                self.items.push(f);
            }
        }
        (due, replied)
    }

    pub fn pending(&self) -> &[FollowUp] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// `id<TAB>header-or-empty<TAB>sent<TAB>remind<TAB>subject`
    /// lines (subject last, tabs/newlines stripped from it).
    pub fn serialize(&self) -> String {
        self.items
            .iter()
            .map(|f| {
                let subject: String = f
                    .subject
                    .chars()
                    .map(|c| {
                        if matches!(c, '\t' | '\n' | '\r') {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
                format!(
                    "{}\t{}\t{}\t{}\t{}",
                    f.message_id,
                    f.message_id_header.as_deref().unwrap_or(""),
                    f.sent_at_unix,
                    f.remind_at_unix,
                    subject
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn deserialize(text: &str) -> FollowUpQueue {
        let mut q = FollowUpQueue::new();
        for line in text.lines().take(MAX_FOLLOW_UPS * 2) {
            let parts: Vec<&str> = line.splitn(5, '\t').collect();
            if parts.len() == 5 {
                if let (Ok(sent), Ok(remind)) = (
                    parts[2].trim().parse::<i64>(),
                    parts[3].trim().parse::<i64>(),
                ) {
                    q.watch(FollowUp {
                        message_id: parts[0].trim().to_string(),
                        message_id_header: {
                            let h = parts[1].trim();
                            if h.is_empty() {
                                None
                            } else {
                                Some(h.to_string())
                            }
                        },
                        subject: parts[4].to_string(),
                        sent_at_unix: sent,
                        remind_at_unix: remind,
                    });
                }
            }
        }
        q
    }
}

// ---------------- sender allow/block ----------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderVerdict {
    Allowed,
    Blocked,
    Neutral,
}

/// Allow/block list over exact addresses and whole domains.
/// Precedence: exact address beats domain; allow beats block
/// at the same specificity (an explicit allow is the user's
/// last word for a known sender inside a blocked domain).
/// Matching is case-insensitive; entries are validated so a
/// malformed rule can never silently match everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderList {
    allow: Vec<String>,
    block: Vec<String>,
}

fn normalize_sender_entry(entry: &str) -> Option<String> {
    let e = entry.trim().trim_start_matches('@').to_ascii_lowercase();
    if e.is_empty() || e.len() > 254 || e.contains([' ', '\t', '\n', '\r', '<', '>']) {
        return None;
    }
    // Either a bare domain (has a dot, no @) or an address.
    if let Some((local, domain)) = e.split_once('@') {
        if local.is_empty() || !valid_domain(domain) {
            return None;
        }
    } else if !valid_domain(&e) {
        return None;
    }
    Some(e)
}

fn valid_domain(d: &str) -> bool {
    d.len() >= 3
        && d.contains('.')
        && !d.starts_with(['.', '-'])
        && !d.ends_with(['.', '-'])
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !d.contains("..")
}

impl SenderList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&mut self, entry: &str) -> bool {
        Self::add(&mut self.allow, entry)
    }
    pub fn block(&mut self, entry: &str) -> bool {
        Self::add(&mut self.block, entry)
    }
    fn add(list: &mut Vec<String>, entry: &str) -> bool {
        let Some(e) = normalize_sender_entry(entry) else {
            return false;
        };
        if list.contains(&e) {
            return true;
        }
        if list.len() >= MAX_SENDER_RULES {
            return false;
        }
        list.push(e);
        list.sort();
        true
    }

    pub fn remove(&mut self, entry: &str) -> bool {
        let Some(e) = normalize_sender_entry(entry) else {
            return false;
        };
        let before = self.allow.len() + self.block.len();
        self.allow.retain(|x| *x != e);
        self.block.retain(|x| *x != e);
        self.allow.len() + self.block.len() != before
    }

    pub fn verdict(&self, email: &str) -> SenderVerdict {
        let email = email.trim().to_ascii_lowercase();
        let domain = email.rsplit('@').next().unwrap_or("");
        let exact_allow = self.allow.iter().any(|e| *e == email);
        let exact_block = self.block.iter().any(|e| *e == email);
        if exact_allow {
            return SenderVerdict::Allowed;
        }
        if exact_block {
            return SenderVerdict::Blocked;
        }
        let dom_allow = self.allow.iter().any(|e| e == domain);
        let dom_block = self.block.iter().any(|e| e == domain);
        if dom_allow {
            SenderVerdict::Allowed
        } else if dom_block {
            SenderVerdict::Blocked
        } else {
            SenderVerdict::Neutral
        }
    }

    pub fn allowed(&self) -> &[String] {
        &self.allow
    }
    pub fn blocked(&self) -> &[String] {
        &self.block
    }
    pub fn len(&self) -> usize {
        self.allow.len() + self.block.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `allow<TAB>entry` / `block<TAB>entry` lines.
    pub fn serialize(&self) -> String {
        self.allow
            .iter()
            .map(|e| format!("allow\t{e}"))
            .chain(self.block.iter().map(|e| format!("block\t{e}")))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn deserialize(text: &str) -> SenderList {
        let mut list = SenderList::new();
        for line in text.lines().take(MAX_SENDER_RULES * 4) {
            if let Some((kind, entry)) = line.split_once('\t') {
                match kind.trim() {
                    "allow" => {
                        list.allow(entry);
                    }
                    "block" => {
                        list.block(entry);
                    }
                    _ => {}
                }
            }
        }
        list
    }
}

// ---------------- duplicate detection ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    /// Why these group: shared Message-ID header, or identical
    /// sender+subject+date+body fingerprint.
    pub key: String,
    pub message_ids: Vec<MessageId>,
}

/// FNV-1a fingerprint over bounded body text; a grouping hint,
/// never a security claim.
fn fingerprint(msg: &Message) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes.iter().take(8192) {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    feed(msg.from.email.trim().to_ascii_lowercase().as_bytes());
    feed(b"\0");
    feed(followup_subject_key(&msg.subject).as_bytes());
    feed(b"\0");
    feed(msg.date_unix.to_string().as_bytes());
    feed(b"\0");
    feed(msg.body_text.as_bytes());
    format!("fp:{hash:016x}")
}

/// Group likely duplicates (same message imported/synced twice,
/// e.g. mbox import overlapping IMAP). Groups of one are
/// omitted; ids inside a group are sorted; groups are sorted
/// by first id. Nothing is deleted here — the caller shows the
/// groups and the user decides.
pub fn duplicate_groups(messages: &[Message]) -> Vec<DuplicateGroup> {
    let mut by_key: HashMap<String, Vec<MessageId>> = HashMap::new();
    for msg in messages.iter().take(100_000) {
        let key = match &msg.message_id_header {
            Some(h) if !h.trim().is_empty() => {
                format!(
                    "mid:{}",
                    h.trim().trim_matches(['<', '>']).to_ascii_lowercase()
                )
            }
            _ => fingerprint(msg),
        };
        by_key.entry(key).or_default().push(msg.id.clone());
    }
    let mut groups: Vec<DuplicateGroup> = by_key
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .map(|(key, mut message_ids)| {
            message_ids.sort();
            message_ids.dedup();
            DuplicateGroup { key, message_ids }
        })
        .filter(|g| g.message_ids.len() > 1)
        .collect();
    groups.sort_by(|a, b| a.message_ids[0].cmp(&b.message_ids[0]));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, Flags, MailStore};

    fn msg(id: &str, from: &str, subject: &str, date: i64) -> Message {
        Message {
            id: id.into(),
            account_id: "a".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: vec![],
            from: Address::new(None, from),
            to: vec![],
            cc: vec![],
            bcc: vec![],
            subject: subject.into(),
            date_unix: date,
            body_text: "body".into(),
            body_html: None,
            flags: Flags::default(),
            attachments: vec![],
            labels: vec![],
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
    fn scheduled_send_lifecycle_and_bounds() {
        let mut q = ScheduledSendQueue::new();
        assert!(q.schedule("d1", 2_000, 1_000));
        assert!(q.schedule("d2", 1_500, 1_000));
        assert!(q.schedule("d1", 1_800, 1_000), "reschedule moves");
        assert_eq!(q.send_at("d1"), Some(1_800));
        assert!(!q.schedule("past", 900, 1_000));
        assert!(!q.schedule("", 2_000, 1_000));
        assert!(!q.schedule("far", 1_000 + MAX_SCHEDULE_AHEAD_SECS + 1, 1_000));
        assert_eq!(q.drain_due(1_600), vec!["d2".to_string()]);
        assert!(q.cancel("d1"));
        assert!(!q.cancel("d1"));
        assert!(q.is_empty());
        // Round-trip, malformed lines skipped.
        assert!(q.schedule("x", 5_000, 1_000));
        let back = ScheduledSendQueue::deserialize(&format!("{}\nbad line\n\ty", q.serialize()));
        assert_eq!(back.pending(), q.pending());
        // Presets land at 08:00 local tomorrow.
        let at = send_later_at(SendLaterPreset::TomorrowMorning, 0, 0);
        assert_eq!(at, 86_400 + 8 * 3600);
    }

    #[test]
    fn follow_up_reply_evidence_rules() {
        let mut sent = msg("s1", "me@example.com", "Quote", 1_000);
        sent.message_id_header = Some("abc@x".into());
        let follow = FollowUp {
            message_id: "s1".into(),
            message_id_header: Some("abc@x".into()),
            subject: "Quote".into(),
            sent_at_unix: 1_000,
            remind_at_unix: 2_000,
        };
        // Same subject, no threading headers: NOT a reply when
        // the header id is known.
        let same_subject = msg("r0", "them@example.com", "Re: Quote", 1_500);
        assert!(reply_for(&follow, &[same_subject], &["me@example.com"]).is_none());
        // Threaded reply counts; my own later mail does not.
        let mut reply = msg("r1", "them@example.com", "Re: Quote", 1_600);
        reply.in_reply_to = Some("<abc@x>".into());
        let mut mine = msg("m1", "me@example.com", "Re: Quote", 1_700);
        mine.references = vec!["abc@x".into()];
        assert_eq!(
            reply_for(&follow, &[mine, reply], &["me@example.com"]).map(|m| m.id.as_str()),
            Some("r1")
        );
        // Without a header id, normalized-subject fallback works.
        let bare = FollowUp {
            message_id_header: None,
            ..follow.clone()
        };
        let subj = msg("r2", "them@example.com", "RE[2]:  Quote ", 1_500);
        assert!(reply_for(&bare, &[subj], &["me@example.com"]).is_some());
        assert_eq!(
            followup_subject_key("Fwd: Re:  Hello   World"),
            "hello world"
        );

        let mut q = FollowUpQueue::new();
        assert!(q.watch(follow));
        assert_eq!(
            q.state("s1", &[], &["me@example.com"], 1_500),
            Some(FollowUpState::Waiting)
        );
        assert_eq!(
            q.state("s1", &[], &["me@example.com"], 2_500),
            Some(FollowUpState::Due)
        );
        let (due, replied) = q.drain_due(&[], &["me@example.com"], 2_500);
        assert_eq!(due.len(), 1);
        assert_eq!(replied, 0);
        // Serialize round-trip.
        let mut q2 = FollowUpQueue::new();
        assert!(q2.watch(FollowUp {
            message_id: "s9".into(),
            message_id_header: None,
            subject: "Hi\tthere".into(),
            sent_at_unix: 10,
            remind_at_unix: 20,
        }));
        let back = FollowUpQueue::deserialize(&q2.serialize());
        assert_eq!(back.len(), 1);
        assert_eq!(back.pending()[0].subject, "Hi there");
    }

    #[test]
    fn sender_list_precedence_and_validation() {
        let mut list = SenderList::new();
        assert!(list.block("spam.example"));
        assert!(list.allow("friend@spam.example"));
        assert!(list.block("bad@good.example"));
        assert!(list.allow("good.example"));
        assert_eq!(list.verdict("anyone@spam.example"), SenderVerdict::Blocked);
        assert_eq!(list.verdict("Friend@Spam.Example"), SenderVerdict::Allowed);
        // Exact block beats domain allow.
        assert_eq!(list.verdict("bad@good.example"), SenderVerdict::Blocked);
        assert_eq!(list.verdict("ok@good.example"), SenderVerdict::Allowed);
        assert_eq!(list.verdict("x@other.example"), SenderVerdict::Neutral);
        // Malformed entries never match everything.
        assert!(!list.block("*"));
        assert!(!list.block("@"));
        assert!(!list.block("no-dot"));
        assert!(!list.allow("a b@c.example"));
        let back = SenderList::deserialize(&list.serialize());
        assert_eq!(back, list);
        assert!(list.remove("spam.example"));
        assert_eq!(list.verdict("anyone@spam.example"), SenderVerdict::Neutral);
    }

    #[test]
    fn triage_state_survives_store_round_trip() {
        let mut store = MailStore::new();
        assert!(store.scheduled_sends.schedule("d1", 5_000, 1_000));
        assert!(store.follow_ups.watch(FollowUp {
            message_id: "s1".into(),
            message_id_header: Some("abc@x".into()),
            subject: "Quote".into(),
            sent_at_unix: 1_000,
            remind_at_unix: 9_000,
        }));
        assert!(store.sender_list.block("spam.example"));
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.scheduled_sends.send_at("d1"), Some(5_000));
        assert_eq!(back.follow_ups.len(), 1);
        assert_eq!(
            back.sender_list.verdict("x@spam.example"),
            SenderVerdict::Blocked
        );
        // Older stores without the keys load with empty queues.
        let legacy =
            MailStore::deserialize("{\"format\":\"crabby-mail-store\",\"version\":1}").unwrap();
        assert!(legacy.scheduled_sends.is_empty());
        assert!(legacy.follow_ups.is_empty());
        assert!(legacy.sender_list.is_empty());
    }

    #[test]
    fn duplicate_groups_by_header_and_fingerprint() {
        let mut a = msg("a", "x@example.com", "Hi", 100);
        a.message_id_header = Some("<same@x>".into());
        let mut b = msg("b", "x@example.com", "Hi (copy)", 200);
        b.message_id_header = Some("same@x".into());
        let c = msg("c", "y@example.com", "Report", 300);
        let d = msg("d", "y@example.com", "Re: Report", 300);
        let e = msg("e", "z@example.com", "Unique", 400);
        let groups = duplicate_groups(&[a, b, c, d, e]);
        assert_eq!(groups.len(), 2);
        assert_eq!(
            groups[0].message_ids,
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(groups[0].key.starts_with("mid:"));
        assert_eq!(
            groups[1].message_ids,
            vec!["c".to_string(), "d".to_string()]
        );
        assert!(groups[1].key.starts_with("fp:"));
    }
}
