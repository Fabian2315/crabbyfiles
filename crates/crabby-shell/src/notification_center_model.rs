//! Notification-center Leap-4 presentation model (shell side).
//!
//! The store itself (`crate::NotificationCenter`) and the
//! delivery policy (`settings_notifications`: per-app settings,
//! focus profiles, lock-screen previews) already exist. What
//! the center *surface* was missing: grouping by app with
//! collapsed summaries, snooze/remind-later, a toast queue that
//! coalesces bursts instead of stacking fifty banners, history
//! search/filter, and per-app unread summaries for badges.
//! This module is that presentation layer over borrowed
//! `Notification` values — it never mutates the store, sends
//! D-Bus signals, or executes actions; the integrator applies
//! the decisions. (Tejaswi's `crabby-notifications` backend
//! crate is untouched.)

use std::collections::BTreeMap;

use crate::{Notification, Urgency};

pub const MAX_TOASTS_VISIBLE: usize = 3;
pub const COALESCE_WINDOW_SECS: i64 = 120;
/// Hostile-input bounds: notification fields come from other
/// apps over D-Bus, so app/title text, the snooze map and the
/// toast backlog must not grow without limit under a burst or
/// a crafted persisted file.
pub const MAX_SNOOZED: usize = 1_024;
pub const MAX_QUEUED_TOASTS: usize = 64;
pub const MAX_TOAST_APP_CHARS: usize = 128;
pub const MAX_TOAST_TITLE_CHARS: usize = 256;
pub const MAX_HISTORY_QUERY_CHARS: usize = 512;

fn bounded_display(v: &str, max_chars: usize) -> String {
    // Spoof set widened to the proof16 charmap set: bidi
    // controls, zero-width/format chars, soft hyphen,
    // combining grapheme joiner, fillers, interlinear
    // anchors, tag chars and variation selectors all render
    // invisibly or reorder text, so none may reach a banner.
    v.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{00ad}' | '\u{034f}'
                        | '\u{180e}' | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                        | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{3164}'
                        | '\u{ffa0}' | '\u{17b4}' | '\u{17b5}'
                        | '\u{fff9}'..='\u{fffb}' | '\u{e0001}'
                        | '\u{e0020}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}'
                )
        })
        .take(max_chars)
        .collect()
}

// ---------------------------------------------------------------- grouping

#[derive(Clone, Debug, PartialEq)]
pub struct NotificationGroup<'a> {
    pub app: &'a str,
    /// Newest first, as stored.
    pub items: Vec<&'a Notification>,
    pub unread: usize,
    pub has_critical: bool,
    pub newest_unix: i64,
}

impl<'a> NotificationGroup<'a> {
    /// Collapsed-row summary, e.g. "3 notifications, 2 unread".
    pub fn summary(&self) -> String {
        let n = self.items.len();
        let noun = if n == 1 {
            "notification"
        } else {
            "notifications"
        };
        if self.unread == 0 {
            format!("{n} {noun}")
        } else if self.unread == n {
            format!("{n} unread {noun}")
        } else {
            format!("{n} {noun}, {} unread", self.unread)
        }
    }
    pub fn latest(&self) -> Option<&'a Notification> {
        self.items.first().copied()
    }
}

/// Group by app. Groups are ordered critical-first, then by
/// newest item; items keep store order (newest first).
pub fn group_by_app(items: &[Notification]) -> Vec<NotificationGroup<'_>> {
    let mut groups: Vec<NotificationGroup> = Vec::new();
    for item in items {
        let group = match groups.iter_mut().find(|g| g.app == item.app) {
            Some(g) => g,
            None => {
                groups.push(NotificationGroup {
                    app: &item.app,
                    items: Vec::new(),
                    unread: 0,
                    has_critical: false,
                    newest_unix: item.created_unix,
                });
                groups.last_mut().expect("just pushed")
            }
        };
        group.unread += usize::from(!item.read);
        group.has_critical |= item.urgency == Urgency::Critical && !item.read;
        group.newest_unix = group.newest_unix.max(item.created_unix);
        group.items.push(item);
    }
    groups.sort_by(|a, b| {
        b.has_critical
            .cmp(&a.has_critical)
            .then(b.newest_unix.cmp(&a.newest_unix))
            .then(a.app.cmp(b.app))
    });
    groups
}

/// Per-app unread counts (badge feed), app-sorted for stability.
pub fn unread_by_app(items: &[Notification]) -> Vec<(&str, usize)> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in items.iter().filter(|n| !n.read) {
        *counts.entry(item.app.as_str()).or_default() += 1;
    }
    counts.into_iter().collect()
}

// ---------------------------------------------------------------- search / filter

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    pub unread_only: bool,
    pub critical_only: bool,
    /// Inclusive unix-second bounds; None = open.
    pub since_unix: Option<i64>,
    pub until_unix: Option<i64>,
}

/// Case-insensitive substring search over app/title/body plus
/// structured filters. Empty query matches everything the
/// filter allows. Order preserved (newest first).
pub fn search_history<'a>(
    items: &'a [Notification],
    query: &str,
    filter: HistoryFilter,
) -> Vec<&'a Notification> {
    let q: String = query
        .trim()
        .chars()
        .take(MAX_HISTORY_QUERY_CHARS)
        .collect::<String>()
        .to_ascii_lowercase();
    items
        .iter()
        .filter(|n| {
            if filter.unread_only && n.read {
                return false;
            }
            if filter.critical_only && n.urgency != Urgency::Critical {
                return false;
            }
            if filter.since_unix.is_some_and(|s| n.created_unix < s) {
                return false;
            }
            if filter.until_unix.is_some_and(|u| n.created_unix > u) {
                return false;
            }
            q.is_empty()
                || n.app.to_ascii_lowercase().contains(&q)
                || n.title.to_ascii_lowercase().contains(&q)
                || n.body.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// Relative age label for center rows: "now", "5m", "3h", "2d",
/// then a plain day count. Future timestamps (clock skew) read
/// as "now" rather than a negative age.
pub fn age_label(created_unix: i64, now_unix: i64) -> String {
    let age = now_unix.saturating_sub(created_unix).max(0);
    match age {
        0..=44 => "now".into(),
        45..=3599 => format!("{}m", age.saturating_add(30) / 60),
        3600..=86_399 => format!("{}h", age.saturating_add(1800) / 3600),
        _ => format!("{}d", age.saturating_add(43_200) / 86_400),
    }
}

// ---------------------------------------------------------------- snooze

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnoozePreset {
    FifteenMinutes,
    OneHour,
    ThreeHours,
    /// Next 09:00 local-naive (caller supplies local now as
    /// unix + offset seconds; see `wake_at`).
    TomorrowMorning,
}

impl SnoozePreset {
    pub fn label(self) -> &'static str {
        match self {
            SnoozePreset::FifteenMinutes => "Remind in 15 minutes",
            SnoozePreset::OneHour => "Remind in 1 hour",
            SnoozePreset::ThreeHours => "Remind in 3 hours",
            SnoozePreset::TomorrowMorning => "Remind tomorrow morning",
        }
    }
    /// Wake time (unix seconds). `tz_offset_secs` is the local
    /// offset from UTC, used only for TomorrowMorning.
    pub fn wake_at(self, now_unix: i64, tz_offset_secs: i64) -> i64 {
        match self {
            SnoozePreset::FifteenMinutes => now_unix.saturating_add(15 * 60),
            SnoozePreset::OneHour => now_unix.saturating_add(3600),
            SnoozePreset::ThreeHours => now_unix.saturating_add(3 * 3600),
            SnoozePreset::TomorrowMorning => {
                // Saturating throughout: a hostile clock/offset
                // near i64::MAX must not panic (debug) or wrap
                // into the past (release), which would wake the
                // notification immediately.
                let tz = tz_offset_secs.clamp(-86_400, 86_400);
                let local = now_unix.saturating_add(tz);
                let day_start = local.div_euclid(86_400).saturating_mul(86_400);
                let nine_am_today = day_start.saturating_add(9 * 3600);
                let target = if local < nine_am_today {
                    nine_am_today
                } else {
                    nine_am_today.saturating_add(86_400)
                };
                target.saturating_sub(tz)
            }
        }
    }
}

/// Snoozed notification ids -> wake time. Snoozing hides the
/// item from the center's main list (the integrator filters
/// with `is_snoozed`); waking re-surfaces it as unread — the
/// integrator marks it unread and may re-toast once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnoozeStore {
    wake: BTreeMap<u64, i64>,
}

impl SnoozeStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Returns whether the snooze was stored: at capacity a
    /// new id is dropped, and reporting success there left
    /// the notification visible while claiming it snoozed.
    pub fn snooze(&mut self, id: u64, wake_unix: i64) -> bool {
        if self.wake.contains_key(&id) || self.wake.len() < MAX_SNOOZED {
            self.wake.insert(id, wake_unix);
            true
        } else {
            false
        }
    }
    pub fn snooze_preset(
        &mut self,
        id: u64,
        preset: SnoozePreset,
        now: i64,
        tz_offset: i64,
    ) -> Option<i64> {
        let wake = preset.wake_at(now, tz_offset);
        // At capacity, expired entries must not block a new
        // snooze: prune the ones already due (only when room
        // is actually needed, so `take_due` still gets to
        // report expiries in the normal case).
        if !self.wake.contains_key(&id) && self.wake.len() >= MAX_SNOOZED {
            self.wake.retain(|_, w| *w > now);
        }
        self.snooze(id, wake).then_some(wake)
    }
    pub fn unsnooze(&mut self, id: u64) -> bool {
        self.wake.remove(&id).is_some()
    }
    pub fn is_snoozed(&self, id: u64, now_unix: i64) -> bool {
        self.wake.get(&id).is_some_and(|w| *w > now_unix)
    }
    pub fn wake_at(&self, id: u64) -> Option<i64> {
        self.wake.get(&id).copied()
    }
    pub fn len(&self) -> usize {
        self.wake.len()
    }
    pub fn is_empty(&self) -> bool {
        self.wake.is_empty()
    }
    /// Ids due to wake at `now` (removed from the store),
    /// earliest wake first.
    pub fn take_due(&mut self, now_unix: i64) -> Vec<u64> {
        let mut due: Vec<(i64, u64)> = self
            .wake
            .iter()
            .filter(|(_, w)| **w <= now_unix)
            .map(|(id, w)| (*w, *id))
            .collect();
        due.sort();
        for (_, id) in &due {
            self.wake.remove(id);
        }
        due.into_iter().map(|(_, id)| id).collect()
    }
    /// Drop snoozes for notifications that no longer exist.
    pub fn prune(&mut self, live_ids: &[u64]) -> usize {
        let before = self.wake.len();
        self.wake.retain(|id, _| live_ids.contains(id));
        before - self.wake.len()
    }
    /// Visible center list: everything not currently snoozed.
    pub fn visible<'a>(&self, items: &'a [Notification], now_unix: i64) -> Vec<&'a Notification> {
        items
            .iter()
            .filter(|n| !self.is_snoozed(n.id, now_unix))
            .collect()
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby notification snooze v1\n");
        for (id, wake) in &self.wake {
            out.push_str(&format!("{id}\t{wake}\n"));
        }
        out
    }
    pub fn deserialize(text: &str) -> SnoozeStore {
        let mut store = SnoozeStore::new();
        // Header is mandatory (a foreign file is not our store),
        // canonical decimal spellings only, and the first row
        // for an id wins: an appended duplicate must not extend
        // a snooze. Scan the whole byte-bounded file so a junk
        // prefix cannot crowd out a valid row.
        if text.len() > 1024 * 1024 {
            return store;
        }
        let mut lines = text.lines();
        if lines.next() != Some("# Crabby notification snooze v1") {
            return store;
        }
        let canonical = |v: &str, signed: bool| {
            let digits = if signed {
                v.strip_prefix('-').unwrap_or(v)
            } else {
                v
            };
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && !(digits.len() > 1 && digits.starts_with('0'))
                && digits != "0"
                || v == "0"
        };
        for line in lines {
            if line.len() > 64 {
                continue;
            }
            if let Some((id, wake)) = line.split_once('\t') {
                if canonical(id, false) && canonical(wake, true) {
                    if let (Ok(id), Ok(wake)) = (id.parse::<u64>(), wake.parse::<i64>()) {
                        if !store.wake.contains_key(&id) {
                            store.snooze(id, wake);
                        }
                    }
                }
            }
        }
        store
    }
}

// ---------------------------------------------------------------- toast queue

#[derive(Clone, Debug, PartialEq)]
pub struct Toast {
    pub notification_id: u64,
    pub app: String,
    pub title: String,
    pub urgency: Urgency,
    pub shown_unix: i64,
    /// Extra notifications folded into this toast by coalescing.
    pub coalesced: u32,
}

impl Toast {
    pub fn summary(&self) -> String {
        if self.coalesced == 0 {
            self.title.clone()
        } else {
            format!("{} (+{} more)", self.title, self.coalesced)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastDecision {
    Show,
    /// Folded into an already-visible toast from the same app.
    Coalesced,
    /// Held until a visible toast expires/dismisses.
    Queued,
    /// Do-not-disturb: stored in center, no banner. Critical
    /// notifications are never suppressed this way.
    SuppressedDnd,
    /// Queue at cap with nothing sheddable (all critical):
    /// the banner was dropped, not queued. The notification
    /// still lives in the center history.
    Dropped,
}

/// Bounded toast surface: at most `MAX_TOASTS_VISIBLE` banners,
/// same-app bursts inside the coalesce window fold into one
/// banner with a "+N more" count, the rest queue in arrival
/// order (critical jumps the queue). Policy (whether a banner
/// may show at all) stays in `settings_notifications`; this
/// queue only shapes what the surface does with approved ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ToastQueue {
    visible: Vec<Toast>,
    queued: Vec<Toast>,
    pub do_not_disturb: bool,
}

impl ToastQueue {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn visible(&self) -> &[Toast] {
        &self.visible
    }
    pub fn queued_len(&self) -> usize {
        self.queued.len()
    }

    pub fn offer(&mut self, n: &Notification, now_unix: i64) -> ToastDecision {
        // A spoof-only (or blank) app/title cleans to nothing:
        // a blank banner is dropped whole, never shown, queued
        // or coalesced over a real toast's title.
        let clean_app = bounded_display(&n.app, MAX_TOAST_APP_CHARS);
        let clean_title = bounded_display(&n.title, MAX_TOAST_TITLE_CHARS);
        if clean_app.trim().is_empty() || clean_title.trim().is_empty() {
            return ToastDecision::Dropped;
        }
        if self.do_not_disturb && n.urgency != Urgency::Critical {
            return ToastDecision::SuppressedDnd;
        }
        // One id, one banner (proof25): a duplicate id
        // (visible or queued) is a replay, never a second
        // banner dismissal would remove together.
        if self
            .visible
            .iter()
            .chain(self.queued.iter())
            .any(|t| t.notification_id == n.id)
        {
            return ToastDecision::Dropped;
        }
        // Coalesce into a visible same-app toast in-window
        // (critical always gets its own banner).
        if n.urgency != Urgency::Critical {
            if let Some(toast) = self.visible.iter_mut().find(|t| {
                t.app == clean_app
                    && t.urgency != Urgency::Critical
                    && (0..=COALESCE_WINDOW_SECS).contains(&now_unix.saturating_sub(t.shown_unix))
            }) {
                toast.coalesced = toast.coalesced.saturating_add(1);
                toast.title = clean_title.clone();
                toast.notification_id = n.id;
                return ToastDecision::Coalesced;
            }
        }
        let toast = Toast {
            notification_id: n.id,
            app: clean_app,
            title: clean_title,
            urgency: n.urgency,
            shown_unix: now_unix,
            coalesced: 0,
        };
        if self.visible.len() < MAX_TOASTS_VISIBLE {
            self.visible.push(toast);
            ToastDecision::Show
        } else if n.urgency == Urgency::Critical {
            // Critical preempts the oldest non-critical banner,
            // which returns to the head of the queue.
            if let Some(pos) = self
                .visible
                .iter()
                .position(|t| t.urgency != Urgency::Critical)
            {
                let demoted = self.visible.remove(pos);
                // Demotion goes through the same backlog cap
                // as any enqueue: shed the oldest non-critical
                // queued toast to make room, or — when the
                // queue is all critical — shed the demoted
                // (non-critical) banner itself. Inserting
                // unchecked let each preemption grow the queue
                // past MAX_QUEUED_TOASTS.
                if self.queued.len() >= MAX_QUEUED_TOASTS {
                    match self
                        .queued
                        .iter()
                        .position(|t| t.urgency != Urgency::Critical)
                    {
                        Some(shed) => {
                            self.queued.remove(shed);
                            self.queued.insert(0, demoted);
                        }
                        None => {} // demoted banner dropped; center keeps it
                    }
                } else {
                    self.queued.insert(0, demoted);
                }
                self.visible.push(toast);
                return ToastDecision::Show;
            }
            self.enqueue_front(toast);
            ToastDecision::Queued
        } else if self.enqueue_back(toast) {
            ToastDecision::Queued
        } else {
            // Shed at the cap: report the drop honestly
            // instead of claiming it queued.
            ToastDecision::Dropped
        }
    }

    /// Backlog cap: past `MAX_QUEUED_TOASTS` the oldest
    /// non-critical queued toast is dropped (it stays in the
    /// center history; only its banner is shed). A critical
    /// arrival is never the one dropped. Returns whether
    /// `toast` itself was queued (false when it is the one
    /// shed, so callers do not report it as queued).
    fn enqueue_back(&mut self, toast: Toast) -> bool {
        if self.queued.len() >= MAX_QUEUED_TOASTS {
            match self
                .queued
                .iter()
                .position(|t| t.urgency != Urgency::Critical)
            {
                Some(pos) => {
                    self.queued.remove(pos);
                }
                None if toast.urgency != Urgency::Critical => return false,
                None => {
                    self.queued.remove(0);
                }
            }
        }
        self.queued.push(toast);
        true
    }
    fn enqueue_front(&mut self, toast: Toast) {
        if self.queued.len() >= MAX_QUEUED_TOASTS {
            match self
                .queued
                .iter()
                .rposition(|t| t.urgency != Urgency::Critical)
            {
                Some(pos) => {
                    self.queued.remove(pos);
                }
                None => {
                    self.queued.pop();
                }
            }
        }
        self.queued.insert(0, toast);
    }

    /// A visible toast expired or was dismissed: promote the
    /// next queued toast (critical first). Returns the promoted
    /// toast's notification id.
    pub fn dismiss(&mut self, notification_id: u64, now_unix: i64) -> Option<u64> {
        let before = self.visible.len();
        self.visible
            .retain(|t| t.notification_id != notification_id);
        self.queued.retain(|t| t.notification_id != notification_id);
        if self.visible.len() == before {
            return None;
        }
        self.promote(now_unix)
    }

    /// Expire visible toasts older than `ttl_secs` (critical
    /// toasts are sticky and never auto-expire). Returns how
    /// many expired; queued toasts promote into freed slots.
    pub fn expire(&mut self, now_unix: i64, ttl_secs: i64) -> usize {
        let before = self.visible.len();
        self.visible.retain(|t| {
            t.urgency == Urgency::Critical
                || now_unix.saturating_sub(t.shown_unix) < ttl_secs.max(0)
        });
        let expired = before - self.visible.len();
        while self.visible.len() < MAX_TOASTS_VISIBLE && self.promote(now_unix).is_some() {}
        expired
    }

    fn promote(&mut self, now_unix: i64) -> Option<u64> {
        if self.visible.len() >= MAX_TOASTS_VISIBLE || self.queued.is_empty() {
            return None;
        }
        // DND suppresses promotion too, not just new offers:
        // a toast queued before DND must not surface after it
        // starts. Critical toasts still promote.
        let pos = match self
            .queued
            .iter()
            .position(|t| t.urgency == Urgency::Critical)
        {
            Some(pos) => pos,
            None if self.do_not_disturb => return None,
            None => 0,
        };
        let mut toast = self.queued.remove(pos);
        toast.shown_unix = now_unix;
        let id = toast.notification_id;
        self.visible.push(toast);
        Some(id)
    }

    pub fn clear(&mut self) {
        self.visible.clear();
        self.queued.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notif(
        id: u64,
        app: &str,
        title: &str,
        urgency: Urgency,
        at: i64,
        read: bool,
    ) -> Notification {
        let mut n = Notification::new(id, app, title, "body", urgency, at);
        n.read = read;
        n
    }

    #[test]
    fn grouping_order_and_summaries() {
        let items = vec![
            notif(3, "mail", "new", Urgency::Normal, 300, false),
            notif(2, "chat", "ping", Urgency::Normal, 200, false),
            notif(1, "mail", "old", Urgency::Normal, 100, true),
            notif(4, "alarm", "wake", Urgency::Critical, 50, false),
        ];
        let groups = group_by_app(&items);
        assert_eq!(groups[0].app, "alarm"); // critical first despite age
        assert_eq!(groups[1].app, "mail");
        assert_eq!(groups[1].summary(), "2 notifications, 1 unread");
        assert_eq!(groups[1].latest().unwrap().id, 3);
        assert_eq!(
            unread_by_app(&items),
            [("alarm", 1), ("chat", 1), ("mail", 1)]
        );
    }

    #[test]
    fn search_filter_and_age() {
        let items = vec![
            notif(2, "mail", "Invoice ready", Urgency::Normal, 200, false),
            notif(1, "chat", "invoice?", Urgency::Low, 100, true),
        ];
        let hits = search_history(&items, "INVOICE", HistoryFilter::default());
        assert_eq!(hits.len(), 2);
        let unread = search_history(
            &items,
            "invoice",
            HistoryFilter {
                unread_only: true,
                ..Default::default()
            },
        );
        assert_eq!(unread.len(), 1);
        assert_eq!(age_label(1000, 1000), "now");
        assert_eq!(age_label(1000, 1000 + 5 * 60), "5m");
        assert_eq!(age_label(1000, 1000 + 3 * 3600), "3h");
        assert_eq!(age_label(1000, 1000 + 2 * 86_400), "2d");
        assert_eq!(age_label(2000, 1000), "now"); // clock skew
    }

    #[test]
    fn snooze_presets_due_and_persist() {
        // 2026-12-18 08:00 UTC = day boundary + 8h.
        let day = 86_400 * 20_000;
        assert_eq!(
            SnoozePreset::TomorrowMorning.wake_at(day + 8 * 3600, 0),
            day + 9 * 3600
        );
        assert_eq!(
            SnoozePreset::TomorrowMorning.wake_at(day + 10 * 3600, 0),
            day + 86_400 + 9 * 3600
        );
        let mut store = SnoozeStore::new();
        store.snooze(1, 500);
        store.snooze(2, 300);
        store.snooze(3, 900);
        assert!(store.is_snoozed(1, 400));
        assert_eq!(store.take_due(500), [2, 1]);
        assert_eq!(store.len(), 1);
        let back = SnoozeStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        assert_eq!(store.prune(&[]), 1);
    }

    #[test]
    fn toast_coalesce_queue_dnd_and_critical_preempt() {
        let mut queue = ToastQueue::new();
        let a = notif(1, "mail", "one", Urgency::Normal, 0, false);
        let b = notif(2, "mail", "two", Urgency::Normal, 0, false);
        assert_eq!(queue.offer(&a, 100), ToastDecision::Show);
        assert_eq!(queue.offer(&b, 110), ToastDecision::Coalesced);
        assert_eq!(queue.visible()[0].summary(), "two (+1 more)");
        // Fill remaining slots, then queue.
        queue.offer(&notif(3, "chat", "hi", Urgency::Normal, 0, false), 120);
        queue.offer(&notif(4, "news", "hi", Urgency::Normal, 0, false), 120);
        assert_eq!(
            queue.offer(&notif(5, "news2", "hi", Urgency::Normal, 0, false), 120),
            ToastDecision::Queued
        );
        // Critical preempts the oldest non-critical banner.
        assert_eq!(
            queue.offer(&notif(6, "alarm", "wake", Urgency::Critical, 0, false), 130),
            ToastDecision::Show
        );
        assert!(queue.visible().iter().any(|t| t.notification_id == 6));
        // Dismissing promotes from the queue.
        let promoted = queue.dismiss(6, 140);
        assert!(promoted.is_some());
        // DND suppresses normal, never critical.
        queue.do_not_disturb = true;
        assert_eq!(
            queue.offer(&notif(7, "mail", "x", Urgency::Normal, 0, false), 150),
            ToastDecision::SuppressedDnd
        );
        queue.clear();
        assert_eq!(
            queue.offer(&notif(8, "alarm", "wake", Urgency::Critical, 0, false), 150),
            ToastDecision::Show
        );
        // Critical toasts do not auto-expire.
        assert_eq!(queue.expire(150 + 9999, 10), 0);
        assert_eq!(queue.visible().len(), 1);
    }

    #[test]
    fn hostile_burst_clock_and_text_are_bounded() {
        // Clock/offset extremes saturate instead of wrapping.
        assert_eq!(SnoozePreset::OneHour.wake_at(i64::MAX, 0), i64::MAX);
        let w = SnoozePreset::TomorrowMorning.wake_at(i64::MAX - 10, i64::MAX);
        assert!(w > i64::MAX - 200_000);
        // Snooze map and persisted form are capped.
        let mut store = SnoozeStore::new();
        for id in 0..(MAX_SNOOZED as u64 + 50) {
            store.snooze(id, 9_999);
        }
        assert_eq!(store.len(), MAX_SNOOZED);
        let mut text = String::from("# Crabby notification snooze v1\n");
        for id in 0..5_000u64 {
            text.push_str(&format!("{id}\t9999\n"));
        }
        assert_eq!(SnoozeStore::deserialize(&text).len(), MAX_SNOOZED);
        // Toast backlog sheds oldest non-critical, keeps critical,
        // and app/title text is bounded and control-free.
        let mut queue = ToastQueue::new();
        for id in 0..(MAX_QUEUED_TOASTS as u64 + 20) {
            let n = notif(
                id,
                &format!("app{id}"),
                &"t".repeat(5_000),
                Urgency::Normal,
                0,
                false,
            );
            queue.offer(&n, 1_000 + id as i64 * 1_000);
        }
        assert!(queue.queued_len() <= MAX_QUEUED_TOASTS);
        assert!(queue
            .visible()
            .iter()
            .all(|t| t.title.chars().count() <= MAX_TOAST_TITLE_CHARS));
        // A clock set backwards does not coalesce forever.
        let mut q2 = ToastQueue::new();
        q2.offer(&notif(1, "mail", "one", Urgency::Normal, 0, false), 10_000);
        assert_eq!(
            q2.offer(&notif(2, "mail", "two", Urgency::Normal, 0, false), 0),
            ToastDecision::Show
        );
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    fn n(id: u64, urgency: Urgency) -> Notification {
        Notification::new(id, &format!("app{id}"), "t", "b", urgency, 0)
    }
    #[test]
    fn proof5_toast_demotion_respects_queue_cap() {
        let mut q = ToastQueue::new();
        for id in 0..3 {
            q.offer(&n(id, Urgency::Normal), 0);
        }
        for id in 10..10 + MAX_QUEUED_TOASTS as u64 {
            q.offer(&n(id, Urgency::Normal), 0);
        }
        assert_eq!(q.queued_len(), MAX_QUEUED_TOASTS);
        for id in 200..203 {
            q.offer(&n(id, Urgency::Critical), 0);
            assert!(
                q.queued_len() <= MAX_QUEUED_TOASTS,
                "demotion breached cap: {}",
                q.queued_len()
            );
        }
    }
    #[test]
    fn proof5_toast_dropped_at_all_critical_cap_not_reported_queued() {
        let mut q = ToastQueue::new();
        for id in 0..3 {
            q.offer(&n(id, Urgency::Critical), 0);
        }
        for id in 10..10 + MAX_QUEUED_TOASTS as u64 {
            q.offer(&n(id, Urgency::Critical), 0);
        }
        let decision = q.offer(&n(999, Urgency::Normal), 0);
        assert_ne!(
            decision,
            ToastDecision::Queued,
            "dropped toast claimed queued"
        );
    }
    #[test]
    fn proof5_snooze_preset_prunes_expired_at_cap() {
        let mut s = SnoozeStore::new();
        for id in 0..MAX_SNOOZED as u64 {
            s.snooze(id, 10); // all expired by now=1000
        }
        let _ = s.snooze_preset(999_999, SnoozePreset::OneHour, 1_000, 0);
        assert!(
            s.is_snoozed(999_999, 1_000),
            "expired entries blocked a new snooze"
        );
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_snooze_at_capacity_reports_drop() {
        let mut s = SnoozeStore::new();
        for id in 0..MAX_SNOOZED as u64 {
            s.snooze(id, 10_000);
        }
        assert_eq!(s.snooze_preset(999_999, SnoozePreset::OneHour, 0, 0), None);
        assert_eq!(s.wake_at(999_999), None);
        // Re-snoozing an existing id still works at capacity.
        assert!(s.snooze_preset(0, SnoozePreset::OneHour, 0, 0).is_some());
    }
    #[test]
    fn proof7_dnd_blocks_promotion_of_queued_noncritical() {
        let mut q = ToastQueue::new();
        for id in 1..=4u64 {
            q.offer(
                &Notification::new(id, &format!("app{id}"), "t", "", Urgency::Normal, 0),
                0,
            );
        }
        assert_eq!(q.visible().len(), MAX_TOASTS_VISIBLE);
        assert_eq!(q.queued_len(), 1);
        q.do_not_disturb = true;
        q.dismiss(1, 10);
        assert_eq!(
            q.visible().len(),
            MAX_TOASTS_VISIBLE - 1,
            "queued toast promoted under DND"
        );
        assert_eq!(q.queued_len(), 1);
        q.do_not_disturb = false;
        q.expire(10_000, 60);
        assert!(q.visible().iter().any(|t| t.notification_id == 4));
    }
    #[test]
    fn proof7_age_label_extreme_no_overflow() {
        let label = age_label(0, i64::MAX);
        assert!(label.ends_with('d') && !label.starts_with('-'), "{label}");
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_snooze_duplicate_append_cannot_extend() {
        let s = SnoozeStore::deserialize(
            "# Crabby notification snooze v1\n7\t100\n7\t9223372036854775807\n",
        );
        assert_eq!(
            s.wake_at(7),
            Some(100),
            "appended duplicate extended snooze"
        );
        // Non-canonical id spellings do not alias a real id.
        let s = SnoozeStore::deserialize("# Crabby notification snooze v1\n+7\t100\n007\t200\n");
        assert_eq!(s.wake_at(7), None);
        // Missing header: not our store format.
        let s = SnoozeStore::deserialize("7\t100\n");
        assert_eq!(s.wake_at(7), None);
        // Junk prefix must not crowd out a valid row.
        let mut text = String::from("# Crabby notification snooze v1\n");
        for _ in 0..4096 {
            text.push_str("junk\n");
        }
        text.push_str("7\t100\n");
        assert_eq!(SnoozeStore::deserialize(&text).wake_at(7), Some(100));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    // Same shape as the `tests` module helper (private there).
    fn notif(id: u64, app: &str, title: &str, urgency: Urgency, at: i64) -> Notification {
        Notification::new(id, app, title, "body", urgency, at)
    }

    #[test]
    fn proof17_spoof_only_title_toast_is_dropped() {
        // A title made only of bidi/zero-width spoof codepoints
        // renders as a blank banner; it must be dropped, not
        // shown (and not queued for later either).
        let mut queue = ToastQueue::new();
        let n = notif(1, "Mail", "\u{202e}\u{200b}", Urgency::Normal, 0);
        assert_eq!(
            queue.offer(&n, 100),
            ToastDecision::Dropped,
            "spoof-only title was not dropped"
        );
        assert!(queue.visible().is_empty(), "blank toast visible");
        assert_eq!(queue.queued_len(), 0, "blank toast queued");
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    fn notif(id: u64, app: &str) -> Notification {
        Notification::new(id, app, "title", "body", Urgency::Normal, 0)
    }
    #[test]
    fn proof25_toast_duplicate_id_never_two_banners() {
        let mut q = ToastQueue::new();
        assert_eq!(q.offer(&notif(1, "mail"), 100), ToastDecision::Show);
        assert_eq!(q.offer(&notif(1, "chat"), 200), ToastDecision::Dropped);
        assert_eq!(q.visible().len(), 1);
        assert_eq!(q.visible()[0].app, "mail");
        // Coalescing onto an id already queued is a duplicate too.
        let mut q2 = ToastQueue::new();
        for (id, app) in [(1, "a"), (2, "b"), (3, "c"), (4, "d")] {
            q2.offer(&notif(id, app), 100);
        }
        assert_eq!(q2.offer(&notif(5, "e"), 100), ToastDecision::Queued);
        assert_eq!(q2.offer(&notif(5, "a"), 110), ToastDecision::Dropped);
        assert_eq!(q2.queued_len(), 2);
    }
}
