//! Notification digest: what was silenced, summarized once.
//!
//! While focus / do-not-disturb / quiet hours (or a per-app
//! banners-off permission) keeps notifications from banner-ing,
//! they used to just accumulate silently in the inbox with no
//! "here is what you missed" moment. A [`DigestQueue`] collects
//! a bounded, title-only record of each silenced notification
//! and, when due (oldest entry older than the policy interval,
//! or the queue reaches the flush threshold), produces one
//! grouped [`DigestSummary`] the caller can banner.
//!
//! Privacy/bounds, matching the rest of the center: entries
//! carry no body text (titles only, sanitized and capped like
//! live items), transient notifications are never enqueued by
//! [`crate::model::Center`], the queue and per-app counts are
//! hard-capped with oldest-non-critical eviction, stale entries
//! age out, and every timestamp is clamped/saturating so
//! hostile restored state cannot overflow or pin the queue
//! forever. Critical notifications normally banner even under
//! DND; one silenced by a banners-off permission still lands
//! here and is flagged in the summary.
//!
//! Wiring: `Center::deliver_due_digest` is the delivery path
//! (GUI tick, `--digest` CLI, agent `flush_digest`);
//! automatic delivery defers while a focus mode is in
//! effect, per-app opt-out lives on the permission row
//! (`AppPermission::digest`), and the summary posts under
//! its own app identity, never re-queueing itself. See the
//! crate README for the remaining honest limits (no OS
//! banner/sound, summary only while a Crabby process runs
//! the tick or a flush is invoked).

use crate::model::{clamp_timestamp, sanitize_text, Urgency, MAX_NOTIFICATION_ID, MAX_TITLE_CHARS};

/// Hard cap on queued digest entries (shared with persist).
pub const MAX_DIGEST_ENTRIES: usize = 500;
/// Hard cap per app, so one flooding app cannot evict every
/// other app's missed notifications from the digest.
pub const MAX_DIGEST_PER_APP: usize = 100;
/// Titles shown per app group in a summary body.
pub const MAX_DIGEST_TITLES_PER_GROUP: usize = 3;
/// App groups spelled out in a summary body; the rest collapse
/// into a "+N more apps" line.
pub const MAX_DIGEST_GROUPS_SHOWN: usize = 8;
/// Summary body cap, same as a notification body.
pub const MAX_DIGEST_BODY_CHARS: usize = 1000;

pub const MIN_DIGEST_INTERVAL_SECS: i64 = 60;
pub const MAX_DIGEST_INTERVAL_SECS: i64 = 7 * 24 * 3600;
pub const MIN_DIGEST_MAX_AGE_SECS: i64 = 3600;
pub const MAX_DIGEST_MAX_AGE_SECS: i64 = 30 * 24 * 3600;
pub const MAX_DIGEST_THRESHOLD: usize = MAX_DIGEST_ENTRIES;

/// When silenced notifications are summarized. Fields are
/// public (hand-built/restored values are clamped by the
/// `effective_*` accessors, never trusted raw).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestPolicy {
    pub enabled: bool,
    /// Flush once the oldest entry is this old.
    pub interval_secs: i64,
    /// Flush early once this many entries are queued.
    pub flush_threshold: usize,
    /// Entries older than this are dropped, never summarized:
    /// a week-old "you missed this" is noise, and the item
    /// itself is still in the inbox/history.
    pub max_age_secs: i64,
}

impl Default for DigestPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            flush_threshold: 20,
            max_age_secs: 7 * 24 * 3600,
        }
    }
}

impl DigestPolicy {
    pub fn effective_interval_secs(&self) -> i64 {
        self.interval_secs
            .clamp(MIN_DIGEST_INTERVAL_SECS, MAX_DIGEST_INTERVAL_SECS)
    }
    pub fn effective_threshold(&self) -> usize {
        self.flush_threshold.clamp(1, MAX_DIGEST_THRESHOLD)
    }
    pub fn effective_max_age_secs(&self) -> i64 {
        self.max_age_secs
            .clamp(MIN_DIGEST_MAX_AGE_SECS, MAX_DIGEST_MAX_AGE_SECS)
    }
    /// The more restrictive of two policies (merge conflict):
    /// disabled wins, longer interval / higher threshold /
    /// shorter memory wins. A merge must never make digests
    /// more frequent than either side configured.
    pub fn restrictive(self, other: DigestPolicy) -> DigestPolicy {
        DigestPolicy {
            enabled: self.enabled && other.enabled,
            interval_secs: self
                .effective_interval_secs()
                .max(other.effective_interval_secs()),
            flush_threshold: self.effective_threshold().max(other.effective_threshold()),
            max_age_secs: self
                .effective_max_age_secs()
                .min(other.effective_max_age_secs()),
        }
    }
}

/// One silenced notification, title only. `notification_id`
/// ties it to the live item so handling the item (dismiss,
/// action, read, clear, expiry) removes it from the digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestEntry {
    pub notification_id: u64,
    pub app_id: String,
    pub app_name: String,
    pub title: String,
    pub urgency: Urgency,
    pub queued_unix: i64,
}

impl DigestEntry {
    /// Sanitize/clamp a candidate; `None` if it cannot be a
    /// real entry (no id, empty app/title after cleaning).
    pub fn sanitized(mut self, now_unix: i64) -> Option<DigestEntry> {
        if self.notification_id == 0 || self.notification_id > MAX_NOTIFICATION_ID {
            return None;
        }
        self.app_id = sanitize_text(&self.app_id, 128, false);
        self.app_name = sanitize_text(&self.app_name, 60, false);
        self.title = sanitize_text(&self.title, MAX_TITLE_CHARS, false);
        if self.app_id.is_empty() || self.app_name.is_empty() || self.title.is_empty() {
            return None;
        }
        // A future-dated entry (clock skew / crafted store)
        // would never become due and never age out; pin it to
        // now so both clocks run from a sane point.
        self.queued_unix = clamp_timestamp(self.queued_unix).min(clamp_timestamp(now_unix));
        Some(self)
    }
}

/// One app's slice of a [`DigestSummary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestGroup {
    pub app_id: String,
    pub app_name: String,
    pub count: usize,
    pub critical: usize,
    pub latest_unix: i64,
    /// Newest distinct titles (capped), each with its repeat
    /// count, newest first.
    pub titles: Vec<(String, usize)>,
}

/// The grouped "what you missed" summary. `title()`/`body()`
/// are bounded and ready to post/banner as one notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSummary {
    pub generated_unix: i64,
    pub total: usize,
    pub critical: usize,
    pub oldest_unix: i64,
    pub newest_unix: i64,
    pub groups: Vec<DigestGroup>,
}

impl DigestSummary {
    pub fn title(&self) -> String {
        if self.total == 1 {
            "1 notification while you were away".into()
        } else {
            format!("{} notifications while you were away", self.total)
        }
    }

    pub fn body(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        for group in self.groups.iter().take(MAX_DIGEST_GROUPS_SHOWN) {
            let mut line = format!("{} ({})", group.app_name, group.count);
            if group.critical > 0 {
                line.push_str(&format!(", {} critical", group.critical));
            }
            line.push(':');
            for (title, repeats) in &group.titles {
                line.push_str(&format!("\n  {title}"));
                if *repeats > 1 {
                    line.push_str(&format!(" (x{repeats})"));
                }
            }
            let shown: usize = group.titles.iter().map(|(_, n)| n).sum();
            if group.count > shown {
                line.push_str(&format!("\n  +{} more", group.count - shown));
            }
            lines.push(line);
        }
        if self.groups.len() > MAX_DIGEST_GROUPS_SHOWN {
            let rest: usize = self.groups[MAX_DIGEST_GROUPS_SHOWN..]
                .iter()
                .map(|g| g.count)
                .sum();
            lines.push(format!(
                "+{} more from {} other apps",
                rest,
                self.groups.len() - MAX_DIGEST_GROUPS_SHOWN
            ));
        }
        sanitize_text(&lines.join("\n"), MAX_DIGEST_BODY_CHARS, true)
    }
}

/// Counts-only digest state for status surfaces (GUI card,
/// CLI `--digest status`, agent `digest_status`): no titles,
/// so reading it leaks no notification content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestStatus {
    pub enabled: bool,
    pub queued: usize,
    pub critical: usize,
    pub apps: usize,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
    pub interval_secs: i64,
    pub flush_threshold: usize,
    pub max_age_secs: i64,
    pub next_due_unix: Option<i64>,
    /// Policy-due now (interval elapsed or threshold hit).
    pub due: bool,
    /// Due, but a focus mode defers automatic delivery.
    pub deferred_by_focus: bool,
}

impl DigestStatus {
    /// One-line machine-readable form (counts/policy only).
    pub fn line(&self) -> String {
        format!(
            "digest_enabled={} digest_queued={} digest_critical={} digest_apps={} \
             digest_interval_secs={} digest_threshold={} digest_max_age_secs={} \
             digest_next_due={} digest_due={} digest_deferred_focus={}",
            u8::from(self.enabled),
            self.queued,
            self.critical,
            self.apps,
            self.interval_secs,
            self.flush_threshold,
            self.max_age_secs,
            self.next_due_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "none".into()),
            u8::from(self.due),
            u8::from(self.deferred_by_focus),
        )
    }
}

/// Bounded queue of silenced notifications awaiting summary.
/// Entries are kept oldest-first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigestQueue {
    pub policy: DigestPolicy,
    entries: Vec<DigestEntry>,
}

impl DigestQueue {
    pub fn new(policy: DigestPolicy) -> Self {
        Self {
            policy,
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[DigestEntry] {
        &self.entries
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn count_for_app(&self, app_id: &str) -> usize {
        self.entries.iter().filter(|e| e.app_id == app_id).count()
    }

    /// Queue one silenced notification. Re-queueing the same
    /// live id (a `replaces_id` update that stays silenced)
    /// updates the entry in place and keeps the original
    /// queued time, so replacements cannot defer the digest
    /// forever. Returns false for an unusable entry or when
    /// the policy is disabled.
    pub fn enqueue(&mut self, entry: DigestEntry, now_unix: i64) -> bool {
        if !self.policy.enabled {
            return false;
        }
        let Some(entry) = entry.sanitized(now_unix) else {
            return false;
        };
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.notification_id == entry.notification_id)
        {
            existing.app_id = entry.app_id;
            existing.app_name = entry.app_name;
            existing.title = entry.title;
            existing.urgency = entry.urgency;
            return true;
        }
        self.entries.push(entry);
        self.enforce_caps();
        true
    }

    /// Restore persisted/hand-built entries: sanitized,
    /// deduped by id (first wins, so a crafted duplicate
    /// cannot relabel an entry), capped. Unlike `enqueue`
    /// this keeps entries even if the policy is disabled, so
    /// toggling the policy does not silently drop a queue
    /// another writer persisted; `take_due` still refuses to
    /// auto-flush while disabled.
    pub fn restore(&mut self, entries: Vec<DigestEntry>, now_unix: i64) {
        let mut restored: Vec<DigestEntry> = Vec::new();
        for entry in entries.into_iter().take(MAX_DIGEST_ENTRIES * 2) {
            let Some(entry) = entry.sanitized(now_unix) else {
                continue;
            };
            if restored
                .iter()
                .any(|e: &DigestEntry| e.notification_id == entry.notification_id)
            {
                continue;
            }
            restored.push(entry);
            if restored.len() >= MAX_DIGEST_ENTRIES {
                break;
            }
        }
        restored.sort_by(|a, b| {
            a.queued_unix
                .cmp(&b.queued_unix)
                .then_with(|| a.notification_id.cmp(&b.notification_id))
        });
        self.entries = restored;
        self.enforce_caps();
    }

    fn enforce_caps(&mut self) {
        // Per-app first: a flooding app evicts its own oldest
        // non-critical entries, never another app's.
        let mut apps: Vec<String> = Vec::new();
        for e in &self.entries {
            if !apps.contains(&e.app_id) {
                apps.push(e.app_id.clone());
            }
        }
        for app in apps {
            while self.count_for_app(&app) > MAX_DIGEST_PER_APP {
                let idx = self
                    .entries
                    .iter()
                    .position(|e| e.app_id == app && e.urgency != Urgency::Critical)
                    .or_else(|| self.entries.iter().position(|e| e.app_id == app));
                match idx {
                    Some(idx) => {
                        self.entries.remove(idx);
                    }
                    None => break,
                }
            }
        }
        while self.entries.len() > MAX_DIGEST_ENTRIES {
            let idx = self
                .entries
                .iter()
                .position(|e| e.urgency != Urgency::Critical)
                .unwrap_or(0);
            self.entries.remove(idx);
        }
    }

    /// The user handled the live item; it is no longer missed.
    pub fn remove(&mut self, notification_id: u64) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| e.notification_id != notification_id);
        self.entries.len() != before
    }

    pub fn remove_app(&mut self, app_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.app_id != app_id);
        before - self.entries.len()
    }

    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// Drop entries past the policy max age. Returns how many.
    pub fn prune(&mut self, now_unix: i64) -> usize {
        let cutoff = clamp_timestamp(now_unix).saturating_sub(self.policy.effective_max_age_secs());
        let before = self.entries.len();
        self.entries.retain(|e| e.queued_unix >= cutoff);
        before - self.entries.len()
    }

    /// When the next automatic flush becomes due, if any.
    pub fn next_due_unix(&self) -> Option<i64> {
        if !self.policy.enabled || self.entries.is_empty() {
            return None;
        }
        if self.entries.len() >= self.policy.effective_threshold() {
            return Some(
                self.entries
                    .iter()
                    .map(|e| e.queued_unix)
                    .min()
                    .unwrap_or(0),
            );
        }
        let oldest = self.entries.iter().map(|e| e.queued_unix).min()?;
        Some(clamp_timestamp(
            oldest.saturating_add(self.policy.effective_interval_secs()),
        ))
    }

    /// Counts-only status at `now_unix`; entries past the
    /// policy max age are excluded (they will prune, never
    /// summarize) without mutating the queue.
    pub fn status(&self, now_unix: i64, focus_active: bool) -> DigestStatus {
        let now_unix = clamp_timestamp(now_unix);
        let cutoff = now_unix.saturating_sub(self.policy.effective_max_age_secs());
        let live: Vec<&DigestEntry> = self
            .entries
            .iter()
            .filter(|e| e.queued_unix >= cutoff)
            .collect();
        let mut apps: Vec<&str> = Vec::new();
        for e in &live {
            if !apps.contains(&e.app_id.as_str()) {
                apps.push(&e.app_id);
            }
        }
        let due = !live.is_empty() && self.is_due(now_unix);
        DigestStatus {
            enabled: self.policy.enabled,
            queued: live.len(),
            critical: live
                .iter()
                .filter(|e| e.urgency == Urgency::Critical)
                .count(),
            apps: apps.len(),
            oldest_unix: live.iter().map(|e| e.queued_unix).min(),
            newest_unix: live.iter().map(|e| e.queued_unix).max(),
            interval_secs: self.policy.effective_interval_secs(),
            flush_threshold: self.policy.effective_threshold(),
            max_age_secs: self.policy.effective_max_age_secs(),
            next_due_unix: if live.is_empty() {
                None
            } else {
                self.next_due_unix()
            },
            due,
            deferred_by_focus: due && focus_active,
        }
    }

    pub fn is_due(&self, now_unix: i64) -> bool {
        self.next_due_unix()
            .is_some_and(|due| clamp_timestamp(now_unix) >= due)
    }

    /// Drain the queue into a summary when due. `force`
    /// flushes immediately (manual "show digest now"), even
    /// while disabled; an empty (or fully aged-out) queue
    /// yields `None` either way.
    pub fn take_due(&mut self, now_unix: i64, force: bool) -> Option<DigestSummary> {
        let now_unix = clamp_timestamp(now_unix);
        self.prune(now_unix);
        if self.entries.is_empty() || (!force && !self.is_due(now_unix)) {
            return None;
        }
        let entries = std::mem::take(&mut self.entries);
        Some(summarize(entries, now_unix))
    }
}

fn summarize(entries: Vec<DigestEntry>, generated_unix: i64) -> DigestSummary {
    let total = entries.len();
    let critical = entries
        .iter()
        .filter(|e| e.urgency == Urgency::Critical)
        .count();
    let oldest_unix = entries.iter().map(|e| e.queued_unix).min().unwrap_or(0);
    let newest_unix = entries.iter().map(|e| e.queued_unix).max().unwrap_or(0);
    let mut groups: Vec<DigestGroup> = Vec::new();
    // Newest first so each group's titles come out newest-first.
    let mut sorted = entries;
    sorted.sort_by(|a, b| {
        b.queued_unix
            .cmp(&a.queued_unix)
            .then_with(|| b.notification_id.cmp(&a.notification_id))
    });
    for entry in sorted {
        let group = match groups.iter_mut().find(|g| g.app_id == entry.app_id) {
            Some(g) => g,
            None => {
                groups.push(DigestGroup {
                    app_id: entry.app_id.clone(),
                    app_name: entry.app_name.clone(),
                    count: 0,
                    critical: 0,
                    latest_unix: entry.queued_unix,
                    titles: Vec::new(),
                });
                groups.last_mut().expect("just pushed")
            }
        };
        group.count += 1;
        if entry.urgency == Urgency::Critical {
            group.critical += 1;
        }
        group.latest_unix = group.latest_unix.max(entry.queued_unix);
        if let Some((_, repeats)) = group.titles.iter_mut().find(|(t, _)| *t == entry.title) {
            *repeats += 1;
        } else if group.titles.len() < MAX_DIGEST_TITLES_PER_GROUP {
            group.titles.push((entry.title, 1));
        }
    }
    // Critical-bearing groups first, then busiest, then newest.
    groups.sort_by(|a, b| {
        b.critical
            .cmp(&a.critical)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| b.latest_unix.cmp(&a.latest_unix))
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    DigestSummary {
        generated_unix,
        total,
        critical,
        oldest_unix,
        newest_unix,
        groups,
    }
}

/// Three-way merge of digest queues (shared-store writers):
/// entries merge by notification id with deletion winning
/// (a flushed/handled entry on either side stays gone),
/// additions from both sides union, conflicting edits keep
/// the newer-queued row, and a policy changed on both sides
/// resolves restrictively. Caps are re-enforced.
pub fn merge_digest(base: &DigestQueue, local: &DigestQueue, disk: &DigestQueue) -> DigestQueue {
    let policy = if local.policy == disk.policy || base.policy == disk.policy {
        local.policy
    } else if base.policy == local.policy {
        disk.policy
    } else {
        local.policy.restrictive(disk.policy)
    };
    let mut ids: Vec<u64> = Vec::new();
    for e in disk
        .entries()
        .iter()
        .chain(local.entries())
        .chain(base.entries())
    {
        if !ids.contains(&e.notification_id) {
            ids.push(e.notification_id);
        }
    }
    let mut entries: Vec<DigestEntry> = Vec::new();
    for id in ids {
        let b = base.entries().iter().find(|e| e.notification_id == id);
        let l = local.entries().iter().find(|e| e.notification_id == id);
        let d = disk.entries().iter().find(|e| e.notification_id == id);
        let chosen = match (b, l, d) {
            _ if l == d => l,
            _ if b == l => d,
            _ if b == d => l,
            // Deleted on one side, present on the other: the
            // deletion (flush/dismiss) wins.
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => None,
            (None, Some(l), Some(d)) | (Some(_), Some(l), Some(d)) => {
                Some(if l.queued_unix > d.queued_unix { l } else { d })
            }
            _ => None,
        };
        if let Some(entry) = chosen {
            entries.push(entry.clone());
        }
    }
    entries.sort_by(|a, b| {
        a.queued_unix
            .cmp(&b.queued_unix)
            .then_with(|| a.notification_id.cmp(&b.notification_id))
    });
    let mut queue = DigestQueue::new(policy);
    // Bypass restore()'s now-clamp: merged timestamps were
    // already sanitized when queued/restored, and clamping
    // to an unknown "now" here could move them.
    queue.entries = entries;
    queue.enforce_caps();
    queue
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, app: &str, title: &str, queued: i64) -> DigestEntry {
        DigestEntry {
            notification_id: id,
            app_id: app.into(),
            app_name: format!("App {app}"),
            title: title.into(),
            urgency: Urgency::Normal,
            queued_unix: queued,
        }
    }

    #[test]
    fn due_by_interval_and_threshold() {
        let mut q = DigestQueue::default();
        assert!(!q.is_due(10_000));
        assert!(q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000));
        assert_eq!(q.next_due_unix(), Some(1_000 + 3600));
        assert!(!q.is_due(4_599));
        assert!(q.is_due(4_600));
        assert!(q.take_due(4_599, false).is_none());
        let summary = q.take_due(4_600, false).expect("due");
        assert_eq!(summary.total, 1);
        assert_eq!(summary.title(), "1 notification while you were away");
        assert!(q.is_empty());

        let mut q = DigestQueue::new(DigestPolicy {
            flush_threshold: 3,
            ..DigestPolicy::default()
        });
        for id in 1..=3 {
            assert!(q.enqueue(entry(id, "mail", "Hi", 1_000), 1_000));
        }
        assert!(q.is_due(1_000), "threshold flushes early");
    }

    #[test]
    fn disabled_policy_collects_nothing_and_never_auto_flushes() {
        let mut q = DigestQueue::new(DigestPolicy {
            enabled: false,
            ..DigestPolicy::default()
        });
        assert!(!q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000));
        // Restored entries survive a disabled policy but only
        // a forced flush drains them.
        q.restore(vec![entry(2, "mail", "Kept", 1_000)], 1_000);
        assert_eq!(q.len(), 1);
        assert!(q.take_due(9_999, false).is_none());
        assert_eq!(q.take_due(2_000, true).expect("forced").total, 1);
    }

    #[test]
    fn replacement_updates_in_place_and_keeps_queued_time() {
        let mut q = DigestQueue::default();
        q.enqueue(entry(1, "mail", "Old", 1_000), 1_000);
        q.enqueue(entry(1, "mail", "New", 3_000), 3_000);
        assert_eq!(q.len(), 1);
        assert_eq!(q.entries()[0].title, "New");
        assert_eq!(q.entries()[0].queued_unix, 1_000);
        assert!(q.is_due(4_600), "replacements cannot defer forever");
    }

    #[test]
    fn summary_groups_counts_repeats_and_bounds_body() {
        let mut q = DigestQueue::default();
        let mut id = 0;
        for app in 0..12 {
            for n in 0..5 {
                id += 1;
                let mut e = entry(
                    id,
                    &format!("app{app}"),
                    &format!("Title {n}"),
                    1_000 + id as i64,
                );
                if app == 3 && n == 0 {
                    e.urgency = Urgency::Critical;
                }
                q.enqueue(e, 2_000);
            }
        }
        // Repeats of the same title fold with a count.
        id += 1;
        q.enqueue(entry(id, "app0", "Title 4", 1_999), 2_000);
        let summary = q.take_due(2_000, true).expect("summary");
        assert_eq!(summary.total, 61);
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.groups[0].app_id, "app3", "critical group first");
        let body = summary.body();
        assert!(body.chars().count() <= MAX_DIGEST_BODY_CHARS);
        assert!(body.contains("other apps"), "{body}");
        assert!(body.contains("1 critical"), "{body}");
    }

    #[test]
    fn hostile_entries_are_rejected_or_sanitized() {
        let mut q = DigestQueue::default();
        assert!(!q.enqueue(entry(0, "mail", "Hi", 1_000), 1_000));
        assert!(!q.enqueue(entry(u64::MAX, "mail", "Hi", 1_000), 1_000));
        assert!(!q.enqueue(entry(1, "mail", "\u{202e}\u{200b}", 1_000), 1_000));
        let mut big = entry(2, &"a".repeat(10_000), &"t".repeat(10_000), i64::MAX);
        big.app_name = "n".repeat(10_000);
        assert!(q.enqueue(big, 1_000));
        let stored = &q.entries()[0];
        assert!(stored.app_id.chars().count() <= 128);
        assert!(stored.title.chars().count() <= MAX_TITLE_CHARS);
        assert_eq!(stored.queued_unix, 1_000, "future pinned to now");
        // Extreme policy fields clamp instead of overflowing.
        let wild = DigestPolicy {
            enabled: true,
            interval_secs: i64::MAX,
            flush_threshold: usize::MAX,
            max_age_secs: i64::MIN,
        };
        assert_eq!(wild.effective_interval_secs(), MAX_DIGEST_INTERVAL_SECS);
        assert_eq!(wild.effective_threshold(), MAX_DIGEST_THRESHOLD);
        assert_eq!(wild.effective_max_age_secs(), MIN_DIGEST_MAX_AGE_SECS);
        let mut q = DigestQueue::new(wild);
        q.enqueue(entry(1, "mail", "Hi", 1_000), 1_000);
        assert!(q.next_due_unix().is_some());
        let _ = q.take_due(i64::MAX, false);
    }

    #[test]
    fn caps_evict_oldest_non_critical_and_per_app_flood_is_contained() {
        let mut q = DigestQueue::default();
        // One flooding app cannot evict another app's entry.
        q.enqueue(entry(1, "quiet", "Keep me", 1_000), 1_000);
        for id in 2..=(MAX_DIGEST_PER_APP as u64 + 50) {
            q.enqueue(entry(id, "flood", "Spam", 1_000 + id as i64), 2_000);
        }
        assert_eq!(q.count_for_app("flood"), MAX_DIGEST_PER_APP);
        assert_eq!(q.count_for_app("quiet"), 1);
        // Critical entries survive eviction ahead of normal ones.
        let mut q = DigestQueue::default();
        let mut crit = entry(1, "mail", "Critical", 1_000);
        crit.urgency = Urgency::Critical;
        q.enqueue(crit, 1_000);
        for id in 2..=(MAX_DIGEST_ENTRIES as u64 + 10) {
            q.enqueue(
                entry(id, &format!("app{}", id % 50), "Hi", 1_000 + id as i64),
                9_999,
            );
        }
        assert_eq!(q.len(), MAX_DIGEST_ENTRIES);
        assert!(q.entries().iter().any(|e| e.notification_id == 1));
    }

    #[test]
    fn stale_entries_age_out_instead_of_summarizing() {
        let mut q = DigestQueue::default();
        q.enqueue(entry(1, "mail", "Ancient", 1_000), 1_000);
        let later = 1_000 + 8 * 24 * 3600;
        assert!(q.take_due(later, true).is_none());
        assert!(q.is_empty());
    }

    #[test]
    fn restore_dedupes_first_wins_and_caps() {
        let mut q = DigestQueue::default();
        let mut entries = vec![
            entry(1, "mail", "First", 1_000),
            entry(1, "evil", "Relabel", 1_000),
        ];
        for id in 2..2_000u64 {
            entries.push(entry(id, &format!("app{}", id % 20), "Hi", 1_000));
        }
        q.restore(entries, 2_000);
        assert!(q.len() <= MAX_DIGEST_ENTRIES);
        assert_eq!(q.entries()[0].app_id, "mail");
        assert_eq!(q.entries()[0].title, "First");
    }

    #[test]
    fn merge_unions_additions_deletion_wins_policy_restrictive() {
        let mut base = DigestQueue::default();
        base.enqueue(entry(1, "mail", "Base", 1_000), 1_000);
        let mut local = base.clone();
        local.enqueue(entry(2, "mail", "Local", 1_100), 1_100);
        local.policy.interval_secs = 600;
        let mut disk = base.clone();
        disk.remove(1); // flushed on disk
        disk.enqueue(entry(3, "chat", "Disk", 1_200), 1_200);
        disk.policy.interval_secs = 7200;
        disk.policy.enabled = false;
        let merged = merge_digest(&base, &local, &disk);
        let ids: Vec<u64> = merged.entries().iter().map(|e| e.notification_id).collect();
        assert_eq!(ids, vec![2, 3], "deletion wins, additions union");
        assert!(!merged.policy.enabled, "disabled wins");
        assert_eq!(merged.policy.interval_secs, 7200, "longer interval wins");
    }

    #[test]
    fn center_collects_silenced_and_forgets_handled() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        let a = c
            .post(
                NewNotification::new("mail", "Mail", "Invoice", "secret body"),
                1_000,
            )
            .unwrap();
        assert!(!a.delivery.is_banner());
        // Transient silenced items never queue.
        c.post(
            NewNotification::new("mail", "Mail", "Code 123456", "").transient(true),
            1_000,
        )
        .unwrap();
        // Critical banners through DND: not missed, not queued.
        c.post(
            NewNotification::new("sec", "Security", "Alert", "").urgency(Urgency::Critical),
            1_000,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        assert_eq!(c.digest.entries()[0].title, "Invoice");
        // Handling the item removes it from the digest.
        assert!(c.mark_read(a.id.unwrap()));
        assert!(c.digest.is_empty());
        // Banners-off critical is silenced and flagged.
        c.permission_mut("sec", "Security").banners = false;
        c.post(
            NewNotification::new("sec", "Security", "Alert 2", "").urgency(Urgency::Critical),
            1_100,
        )
        .unwrap();
        assert_eq!(c.digest.len(), 1);
        let summary = c.take_due_digest(1_100 + 3600, false).expect("due");
        assert_eq!(summary.critical, 1);
        assert!(!summary.body().contains("secret"), "no bodies in digest");
        // Dismiss/clear also forget.
        let b = c
            .post(NewNotification::new("mail", "Mail", "Again", ""), 2_000)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        assert!(c.dismiss(b.id.unwrap(), 2_100));
        assert!(c.digest.is_empty());
    }

    #[test]
    fn delivery_defers_under_focus_then_banners_summary_once() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification, DIGEST_APP_ID};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(
            NewNotification::new("mail", "Mail", "Invoice", "secret body"),
            1_000,
        )
        .unwrap();
        c.post(NewNotification::new("chat", "Chat", "Hello", ""), 1_100)
            .unwrap();
        // Due by interval, but DND still on: automatic
        // delivery defers and keeps the queue.
        let out = c.deliver_due_digest(1_000 + 3600, false);
        assert!(matches!(
            out,
            DigestOutcome::DeferredFocus { queued: 2, .. }
        ));
        assert_eq!(c.digest.len(), 2);
        let status = c.digest_status(1_000 + 3600);
        assert!(status.due && status.deferred_by_focus && status.queued == 2);
        // Focus ends: one summary banners, queue drains, the
        // summary itself never queues, bodies never leak.
        c.focus = FocusMode::Off;
        let out = c.deliver_due_digest(1_000 + 3600, false);
        let (summary, outcome) = out.delivered().expect("delivered");
        assert_eq!(summary.total, 2);
        assert!(outcome.delivery.is_banner());
        assert!(c.digest.is_empty());
        let item = c.get(outcome.id.unwrap()).expect("summary item");
        assert_eq!(item.app_id, DIGEST_APP_ID);
        assert!(item.body.contains("Invoice") && !item.body.contains("secret body"));
        // Second tick: nothing to deliver, no duplicate.
        assert!(matches!(
            c.deliver_due_digest(1_000 + 7200, false),
            DigestOutcome::Empty
        ));
        assert_eq!(
            c.items()
                .iter()
                .filter(|n| n.app_id == DIGEST_APP_ID)
                .count(),
            1
        );
    }

    #[test]
    fn manual_flush_under_dnd_is_silent_and_never_requeues() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "Invoice", ""), 1_000)
            .unwrap();
        let out = c.deliver_due_digest(1_100, true);
        let (_, outcome) = out.delivered().expect("manual flush delivers");
        assert!(!outcome.delivery.is_banner(), "DND silences the summary");
        assert!(c.digest.is_empty(), "summary must not re-queue itself");
        assert_eq!(c.items().len(), 2, "original + summary in inbox");
    }

    #[test]
    fn per_app_opt_out_never_queues_and_drops_queued() {
        use crate::model::{Center, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        c.post(NewNotification::new("chat", "Chat", "Two", ""), 1_000)
            .unwrap();
        assert_eq!(c.digest.len(), 2);
        // Opting out drops already-queued entries for that app.
        assert_eq!(c.set_app_digest("mail", "Mail", false).unwrap(), 1);
        assert_eq!(c.digest.len(), 1);
        assert_eq!(c.digest.entries()[0].app_id, "chat");
        // New silenced mail never queues; replacement neither.
        let again = c
            .post(NewNotification::new("mail", "Mail", "Three", ""), 1_100)
            .unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 0);
        let mut repl = NewNotification::new("mail", "Mail", "Three v2", "");
        repl.replaces_id = again.id;
        c.post(repl, 1_200).unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 0);
        // Opting back in does not retro-queue.
        assert_eq!(c.set_app_digest("mail", "Mail", true).unwrap(), 0);
        assert_eq!(c.digest.count_for_app("mail"), 0);
        c.post(NewNotification::new("mail", "Mail", "Four", ""), 1_300)
            .unwrap();
        assert_eq!(c.digest.count_for_app("mail"), 1);
        assert!(c.set_app_digest("", "X", false).is_err());
    }

    #[test]
    fn blocked_digest_app_drains_nothing_banners_off_is_silent() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification, DIGEST_APP_ID};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        c.permission_mut(DIGEST_APP_ID, "Crabby Digest").allowed = false;
        c.focus = FocusMode::Off;
        assert!(matches!(
            c.deliver_due_digest(1_000 + 3600, true),
            DigestOutcome::Blocked { queued: 1 }
        ));
        assert_eq!(
            c.digest.len(),
            1,
            "blocked: queue kept, not summarized away"
        );
        // Banners-off instead: delivers silently to the inbox.
        let perm = c.permission_mut(DIGEST_APP_ID, "Crabby Digest");
        perm.allowed = true;
        perm.banners = false;
        let out = c.deliver_due_digest(1_000 + 3600, true);
        let (_, outcome) = out.delivered().expect("delivered");
        assert!(!outcome.delivery.is_banner());
        assert!(c.digest.is_empty());
    }

    #[test]
    fn not_due_and_disabled_policy_hold_queue() {
        use crate::model::{Center, DigestOutcome, FocusMode, NewNotification};
        let mut c = Center::default();
        c.focus = FocusMode::DoNotDisturb;
        c.post(NewNotification::new("mail", "Mail", "One", ""), 1_000)
            .unwrap();
        assert!(matches!(
            c.deliver_due_digest(2_000, false),
            DigestOutcome::NotDue { queued: 1, .. }
        ));
        // Disabling stops collecting; queued entry survives
        // for a manual flush but never auto-delivers.
        let mut policy = c.digest.policy;
        policy.enabled = false;
        c.set_digest_policy(policy);
        c.post(NewNotification::new("mail", "Mail", "Two", ""), 1_100)
            .unwrap();
        assert_eq!(c.digest.len(), 1);
        c.focus = FocusMode::Off;
        assert!(matches!(
            c.deliver_due_digest(1_000 + 7200, false),
            DigestOutcome::NotDue { .. }
        ));
        assert!(c
            .deliver_due_digest(1_000 + 7200, true)
            .delivered()
            .is_some());
    }
}
