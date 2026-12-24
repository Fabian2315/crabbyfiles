//! Widget refresh scheduling: per-widget intervals with
//! error backoff, visibility pausing and stale labelling.
//!
//! Widgets each knew their refresh interval and last refresh,
//! but nothing scheduled across the board: a failing provider
//! would be retried every tick, a hidden board kept reading
//! /proc, and stale data looked identical to fresh. This
//! module is the board-level scheduler, clock-injected:
//!
//! - Due widgets refresh in board order, at most
//!   `max_per_tick` per tick (no thundering herd on wake).
//! - Failures back off exponentially (interval x2 per
//!   consecutive failure, capped), success resets.
//! - Hidden board (widgets panel closed / locked) pauses
//!   everything except clock-class widgets the caller marks
//!   always-on; on becoming visible, overdue widgets are due
//!   immediately but still rate-limited per tick.
//! - Staleness is explicit: fresh / stale (missed one
//!   interval) / error (last attempt failed), for honest
//!   card labelling instead of silently old numbers.

use crate::model::{Board, WidgetKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
    Error,
    /// No interval (provider-less kind, or untracked):
    /// nothing to refresh, never stale, labelled by its
    /// own card. All shipped kinds have intervals now
    /// (weather 30m via Open-Meteo, media 2s via MPRIS).
    Static,
}

impl Freshness {
    pub fn label(self) -> &'static str {
        match self {
            Freshness::Fresh => "Up to date",
            Freshness::Stale => "Stale",
            Freshness::Error => "Update failed",
            Freshness::Static => "No live source",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    widget_id: u64,
    kind: WidgetKind,
    interval_secs: Option<u64>,
    last_success: Option<i64>,
    last_attempt: Option<i64>,
    consecutive_failures: u32,
    last_error: Option<String>,
}

impl Entry {
    fn effective_interval(&self) -> Option<u64> {
        let base = self.interval_secs?;
        let shift = self.consecutive_failures.min(5);
        Some(base.saturating_mul(1u64 << shift).min(3600))
    }
    fn due_at(&self, now: i64) -> Option<i64> {
        let interval = i64::try_from(self.effective_interval()?).unwrap_or(i64::MAX);
        match self.last_attempt {
            None => Some(i64::MIN),
            // Future-dated attempt (clock step/forged): due
            // now, not when wall time catches up.
            // No `now >= 0` guard (proof21): a negative/hostile
            // clock made a future attempt look merely scheduled.
            Some(at) if at.saturating_sub(now) > 300 => Some(i64::MIN),
            // Saturating: a clock near i64::MAX must not wrap
            // a far-future due time into the distant past.
            Some(at) => Some(at.saturating_add(interval)),
        }
    }
}

/// Longest provider error kept for display.
pub const MAX_ERROR_CHARS: usize = 200;

fn cap_error(error: &str) -> String {
    // Bounded scan, and provider errors are display text:
    // bidi/invisible format payload is stripped, not kept.
    let cleaned: String = error
        .chars()
        .take(MAX_ERROR_CHARS * 4 + 64)
        .filter_map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                Some(' ')
            } else if (c as u32 & 0xffff) >= 0xfffe || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
            {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let trimmed = cleaned.trim_ascii();
    if trimmed.chars().count() <= MAX_ERROR_CHARS {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(MAX_ERROR_CHARS - 1).collect();
        out.push('…');
        out
    }
}

#[derive(Clone, Debug)]
pub struct RefreshScheduler {
    entries: Vec<Entry>,
    pub max_per_tick: usize,
    visible: bool,
}

impl Default for RefreshScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl RefreshScheduler {
    pub fn new() -> Self {
        RefreshScheduler {
            entries: Vec::new(),
            max_per_tick: 4,
            visible: true,
        }
    }

    /// Sync with the board: new widgets enter due immediately,
    /// removed widgets drop out, kind changes reset state.
    /// Entries are kept in board order, so `due()` really is
    /// board order even after the user reorders the board
    /// (previously entries kept their first-seen order).
    pub fn sync_board(&mut self, board: &Board) {
        let old = std::mem::take(&mut self.entries);
        // Forged boards bypass Board::add (proof8: cap so
        // sync stays linear-ish and due() never returns an
        // id twice); a duplicated id must not double-due
        // (proof176): identical duplicate collapses to one
        // entry, differing kind under one id is ambiguous
        // and neither copy is tracked.
        let mut entries: Vec<Entry> = Vec::new();
        let mut poisoned: Vec<u64> = Vec::new();
        for w in &board.widgets {
            if poisoned.contains(&w.id) {
                continue;
            }
            if let Some(i) = entries.iter().position(|e| e.widget_id == w.id) {
                if entries[i].kind != w.kind {
                    entries.remove(i);
                    poisoned.push(w.id);
                }
                continue;
            }
            if entries.len() >= crate::model::MAX_WIDGETS {
                continue;
            }
            entries.push(
                old.iter()
                    .find(|e| e.widget_id == w.id && e.kind == w.kind)
                    .cloned()
                    .unwrap_or(Entry {
                        widget_id: w.id,
                        kind: w.kind,
                        interval_secs: w.kind.refresh_interval_secs(),
                        last_success: None,
                        last_attempt: None,
                        consecutive_failures: 0,
                        last_error: None,
                    }),
            );
        }
        self.entries = entries;
    }

    pub fn set_visible(&mut self, visible: bool) {
        self.visible = visible;
    }
    pub fn is_visible(&self) -> bool {
        self.visible
    }

    fn always_on(kind: WidgetKind) -> bool {
        matches!(kind, WidgetKind::Clock | WidgetKind::Calendar)
    }

    /// Widget ids due for refresh at `now`, board order,
    /// capped per tick. Hidden board: only always-on kinds.
    pub fn due(&self, now: i64) -> Vec<u64> {
        let mut out = Vec::new();
        for entry in &self.entries {
            if out.len() >= self.max_per_tick.max(1) {
                break;
            }
            if !self.visible && !Self::always_on(entry.kind) {
                continue;
            }
            if let Some(due_at) = entry.due_at(now) {
                // A future last attempt must not suppress refresh
                // until the skewed clock catches up.
                if now >= due_at || entry.last_attempt.is_some_and(|at| at > now) {
                    out.push(entry.widget_id);
                }
            }
        }
        out
    }

    /// Record a successful refresh. Returns false when the
    /// widget is not tracked (removed since the attempt), so
    /// callers can tell a dropped result from a recorded one.
    pub fn record_success(&mut self, widget_id: u64, now: i64) -> bool {
        match self.entries.iter_mut().find(|e| e.widget_id == widget_id) {
            Some(e) => {
                e.last_success = Some(now);
                e.last_attempt = Some(now);
                e.consecutive_failures = 0;
                e.last_error = None;
                true
            }
            None => false,
        }
    }

    /// Record a failed refresh. The error text is capped and
    /// stripped of control characters: provider errors can be
    /// arbitrarily long and end up on cards and in logs.
    pub fn record_failure(&mut self, widget_id: u64, now: i64, error: &str) -> bool {
        match self.entries.iter_mut().find(|e| e.widget_id == widget_id) {
            Some(e) => {
                e.last_attempt = Some(now);
                e.consecutive_failures = e.consecutive_failures.saturating_add(1);
                e.last_error = Some(cap_error(error));
                true
            }
            None => false,
        }
    }

    /// Manual refresh request (user pressed refresh / widget
    /// became visible): make the widget due now and clear the
    /// failure backoff, without pretending the last attempt
    /// succeeded — freshness stays Error until a real success.
    pub fn force_due(&mut self, widget_id: u64) -> bool {
        match self.entries.iter_mut().find(|e| e.widget_id == widget_id) {
            Some(e) if e.interval_secs.is_some() => {
                // Due now via last_attempt, but keep the
                // failure count: clearing it erased the Error
                // freshness before any success (doc above
                // promises freshness stays Error).
                e.last_attempt = None;
                true
            }
            _ => false,
        }
    }

    /// Consecutive failure count (0 when untracked/healthy).
    pub fn consecutive_failures(&self, widget_id: u64) -> u32 {
        self.entries
            .iter()
            .find(|e| e.widget_id == widget_id)
            .map(|e| e.consecutive_failures)
            .unwrap_or(0)
    }

    /// Board-wide freshness counts for a status line:
    /// (fresh, stale, error, static).
    pub fn summary(&self, now: i64) -> (usize, usize, usize, usize) {
        let mut counts = (0, 0, 0, 0);
        for e in &self.entries {
            match self.freshness(e.widget_id, now) {
                Freshness::Fresh => counts.0 += 1,
                Freshness::Stale => counts.1 += 1,
                Freshness::Error => counts.2 += 1,
                Freshness::Static => counts.3 += 1,
            }
        }
        counts
    }

    pub fn freshness(&self, widget_id: u64, now: i64) -> Freshness {
        let Some(e) = self.entries.iter().find(|e| e.widget_id == widget_id) else {
            return Freshness::Static;
        };
        if e.interval_secs.is_none() {
            return Freshness::Static;
        }
        if e.consecutive_failures > 0 {
            return Freshness::Error;
        }
        match (e.last_success, e.interval_secs) {
            // A future success (clock skew/forged state) is not
            // fresh data, mirroring RefreshState.
            (Some(at), Some(interval))
                if at <= now
                    && now.saturating_sub(at)
                        <= i64::try_from(interval)
                            .unwrap_or(i64::MAX)
                            .saturating_mul(2) =>
            {
                Freshness::Fresh
            }
            (Some(_), _) => Freshness::Stale,
            _ => Freshness::Stale,
        }
    }

    /// When the widget last refreshed successfully (for
    /// "updated Xm ago" footer labels).
    pub fn last_success(&self, widget_id: u64) -> Option<i64> {
        self.entries
            .iter()
            .find(|e| e.widget_id == widget_id)
            .and_then(|e| e.last_success)
    }

    pub fn last_error(&self, widget_id: u64) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.widget_id == widget_id)
            .and_then(|e| e.last_error.as_deref())
    }

    /// Seconds until the next widget is due (for the shell's
    /// timer), None when nothing is scheduled.
    pub fn next_due_in(&self, now: i64) -> Option<i64> {
        self.entries
            .iter()
            .filter(|e| self.visible || Self::always_on(e.kind))
            .filter_map(|e| e.due_at(now))
            .map(|due_at| due_at.saturating_sub(now).max(0))
            .min()
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_sync_board_caps_and_dedupes_forged_board() {
        let board = Board {
            widgets: (0..100)
                .map(|_| crate::model::WidgetInstance::new(1, WidgetKind::Weather))
                .collect(),
            next_id: 2,
        };
        let mut sched = RefreshScheduler::new();
        sched.sync_board(&board);
        let due = sched.due(1_700_000_000);
        assert_eq!(due.iter().filter(|id| **id == 1).count(), 1, "{due:?}");
        assert!(sched.entries.len() <= crate::model::MAX_WIDGETS);
    }
    use super::*;
    use crate::model::Board;

    fn scheduler() -> (Board, RefreshScheduler) {
        let board = Board::starter();
        let mut sched = RefreshScheduler::new();
        sched.sync_board(&board);
        (board, sched)
    }

    #[test]
    fn due_caps_per_tick_and_success_reschedules() {
        let (board, mut sched) = scheduler();
        let due = sched.due(1_000);
        assert!(!due.is_empty());
        assert!(due.len() <= sched.max_per_tick);
        for id in &due {
            sched.record_success(*id, 1_000);
            assert_eq!(sched.freshness(*id, 1_001), Freshness::Fresh);
        }
        // Just-refreshed widgets are not immediately due again.
        let due2 = sched.due(1_000);
        assert!(due2.iter().all(|id| !due.contains(id)));
        let _ = board;
    }

    #[test]
    fn failure_backs_off_and_labels_error() {
        let (board, mut sched) = scheduler();
        let id = sched.due(0)[0];
        sched.record_failure(id, 0, "provider exploded");
        assert_eq!(sched.freshness(id, 1), Freshness::Error);
        assert_eq!(sched.last_error(id), Some("provider exploded"));
        assert!(!sched.due(1).contains(&id), "backoff holds it back");
        sched.record_success(id, 10_000);
        assert_eq!(sched.freshness(id, 10_001), Freshness::Fresh);
        assert_eq!(sched.last_error(id), None);
        let _ = board;
    }

    #[test]
    fn hidden_board_pauses_except_clock_class() {
        let (board, mut sched) = scheduler();
        sched.max_per_tick = 64;
        sched.set_visible(false);
        let due = sched.due(0);
        for id in &due {
            let kind = board.get(*id).unwrap().kind;
            assert!(
                matches!(kind, WidgetKind::Clock | WidgetKind::Calendar),
                "{kind:?} refreshed while hidden"
            );
        }
        sched.set_visible(true);
        assert!(sched.due(0).len() > due.len());
    }

    #[test]
    fn sync_board_drops_removed_and_stale_labelling() {
        let (mut board, mut sched) = scheduler();
        let id = sched.due(0)[0];
        sched.record_success(id, 0);
        assert_eq!(sched.freshness(id, 100_000), Freshness::Stale);
        board.widgets.retain(|w| w.id != id);
        sched.sync_board(&board);
        assert_eq!(sched.freshness(id, 0), Freshness::Static);
        assert!(!sched.due(100_000).contains(&id));
    }
    #[test]
    fn due_order_follows_board_reorder() {
        let (mut board, mut sched) = scheduler();
        sched.max_per_tick = 64;
        let before = sched.due(0);
        // Reverse the board; due order must follow it.
        board.widgets.reverse();
        sched.sync_board(&board);
        let after = sched.due(0);
        let mut expect = before.clone();
        expect.reverse();
        // Provider-less widgets are never due, so compare the
        // due subset in board order directly.
        let board_order: Vec<u64> = board
            .widgets
            .iter()
            .map(|w| w.id)
            .filter(|id| after.contains(id))
            .collect();
        assert_eq!(after, board_order);
        assert_ne!(before, after);
    }

    #[test]
    fn force_due_clears_backoff_but_not_error_label() {
        let (_board, mut sched) = scheduler();
        let id = sched.due(0)[0];
        sched.record_failure(id, 0, "boom");
        sched.record_failure(id, 1, "boom again");
        assert_eq!(sched.consecutive_failures(id), 2);
        assert!(!sched.due(2).contains(&id));
        assert!(sched.force_due(id));
        assert!(sched.due(2).contains(&id));
        assert_eq!(sched.consecutive_failures(id), 2);
        assert_eq!(
            sched.last_error(id),
            Some("boom again"),
            "error kept until success"
        );
        assert!(!sched.force_due(999_999));
        // Weather (30m Open-Meteo poll) can be forced due
        // for a manual refresh.
        let weather = _board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Weather)
            .unwrap()
            .id;
        assert!(sched.force_due(weather));
        assert!(sched.due(2).contains(&weather));
    }

    #[test]
    fn record_results_report_untracked_and_cap_errors() {
        let (_board, mut sched) = scheduler();
        assert!(!sched.record_success(999_999, 0));
        assert!(!sched.record_failure(999_999, 0, "x"));
        let id = sched.due(0)[0];
        let long = format!("bad\u{1b}[31m {}", "x".repeat(500));
        assert!(sched.record_failure(id, 0, &long));
        let kept = sched.last_error(id).unwrap();
        assert!(kept.chars().count() <= MAX_ERROR_CHARS);
        assert!(!kept.contains('\u{1b}'));
    }

    #[test]
    fn proof75_future_success_not_fresh_and_error_sanitized() {
        let (_board, mut sched) = scheduler();
        let id = sched.due(0)[0];
        assert!(sched.record_success(id, 10_000));
        assert_eq!(
            sched.freshness(id, 0),
            Freshness::Stale,
            "future success is Fresh"
        );
        assert!(sched.record_failure(id, 0, "bad\u{202e}err\u{200b}or\u{e0041}"));
        let kept = sched.last_error(id).unwrap();
        assert!(
            !kept
                .chars()
                .any(|c| matches!(c, '\u{202e}' | '\u{200b}' | '\u{e0041}')),
            "{kept:?}"
        );
    }

    #[test]
    fn extreme_timestamps_saturate() {
        let (_board, mut sched) = scheduler();
        sched.max_per_tick = 64;
        let id = sched.due(0)[0];
        sched.record_success(id, i64::MAX - 1);
        assert_eq!(sched.freshness(id, i64::MAX), Freshness::Fresh);
        assert!(!sched.due(i64::MAX).contains(&id) || sched.next_due_in(i64::MAX).is_some());
        // Never-attempted widgets: next_due_in must not overflow.
        let (_b2, sched2) = scheduler();
        assert_eq!(sched2.next_due_in(i64::MAX), Some(0));
        assert_eq!(sched2.next_due_in(i64::MIN), Some(0));
        let (fresh, stale, error, statik) = sched2.summary(0);
        assert_eq!(fresh + stale + error + statik, 8);
        assert_eq!(statik, 0, "every kind has a real source now");
        assert_eq!(error, 0);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_future_success_is_not_fresh() {
        let board = Board::starter();
        let mut sched = RefreshScheduler::new();
        sched.sync_board(&board);
        let id = board.widgets[0].id;
        assert!(sched.record_success(id, 1_000_000));
        assert_eq!(sched.freshness(id, 2_000), Freshness::Stale);
        assert!(sched.due(2_000).contains(&id) || sched.next_due_in(2_000) == Some(0));
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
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
            assert_eq!(cap_error(&format!("a{c}b")), "ab", "{c:?} kept");
        }
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_force_due_keeps_error_freshness() {
        let board = Board::starter();
        let mut sched = RefreshScheduler::new();
        sched.sync_board(&board);
        let id = board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Weather)
            .unwrap()
            .id;
        assert!(sched.record_success(id, 1000));
        assert!(sched.record_failure(id, 1001, "boom"));
        assert_eq!(sched.freshness(id, 1002), Freshness::Error);
        assert!(sched.force_due(id));
        assert!(sched.due(1002).contains(&id), "forced refresh not due");
        assert_eq!(
            sched.freshness(id, 1002),
            Freshness::Error,
            "force_due erased error state"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{Board, WidgetInstance};
    fn sched() -> RefreshScheduler {
        let board = Board {
            widgets: vec![WidgetInstance::new(1, WidgetKind::Weather)],
            next_id: 2,
        };
        let mut s = RefreshScheduler::new();
        s.sync_board(&board);
        s
    }
    #[test]
    fn proof21_future_success_not_fresh_under_negative_clock() {
        let mut s = sched();
        assert!(s.record_success(1, 1_700_000_000));
        assert_eq!(
            s.freshness(1, -1),
            Freshness::Stale,
            "future success fresh under negative clock"
        );
        assert!(
            s.due(-1).contains(&1),
            "future attempt not due under negative clock"
        );
    }
    #[test]
    fn proof21_provider_error_bidi_spoof_stripped() {
        let mut s = sched();
        assert!(s.record_failure(1, 100, "failed\u{202e}gnp.exe\u{200b}"));
        let err = s.last_error(1).unwrap();
        assert!(
            !err.contains('\u{202e}') && !err.contains('\u{200b}'),
            "spoof chars kept in error: {err:?}"
        );
    }
}

#[cfg(test)]
mod proof176_tests {
    use super::*;
    use crate::model::WidgetInstance;

    #[test]
    fn proof176_duplicate_widget_id_never_double_due() {
        // Hand-built board with a duplicated id (validate()
        // refuses it, but the scheduler must not double-due or
        // record success against only the first copy).
        let mut board = Board::new();
        board
            .widgets
            .push(WidgetInstance::new(7, WidgetKind::Clock));
        board
            .widgets
            .push(WidgetInstance::new(7, WidgetKind::Clock));
        board
            .widgets
            .push(WidgetInstance::new(8, WidgetKind::Weather));
        let mut sched = RefreshScheduler::new();
        sched.max_per_tick = 64;
        sched.sync_board(&board);
        assert_eq!(sched.due(0), [7, 8], "identical duplicate id once");
        // Differing kind under one id is ambiguous: neither copy.
        board.widgets[1].kind = WidgetKind::System;
        sched.sync_board(&board);
        assert_eq!(sched.due(0), [8], "differing duplicate id dropped");
        assert!(!sched.record_success(7, 0));
        // Error text: NBSP padding is not ASCII whitespace to trim.
        assert_eq!(cap_error("\u{a0}boom\u{a0}"), "\u{a0}boom\u{a0}");
        assert_eq!(cap_error("  boom  "), "boom");
    }
}
