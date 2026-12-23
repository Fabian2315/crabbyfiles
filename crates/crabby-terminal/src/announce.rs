//! Accessibility announcement queue (Leap-6).
//!
//! The window registers accessible names/roles for its
//! controls, but *events* — a background tab ringing the
//! bell, a command finishing, find results changing, a
//! notification arriving — had no live-region model at all:
//! either they were silent for screen-reader users or any
//! future wiring would have announced raw program output
//! verbatim, at whatever rate the program produced it.
//!
//! [`Announcer`] is the bounded queue between events and the
//! live region:
//!
//! - **Politeness**: [`Politeness::Assertive`] (bell in a
//!   background tab, command failure) pre-empts queued polite
//!   chatter; polite items wait their turn.
//! - **Coalescing**: the same event repeated inside a window
//!   (a program ringing BEL in a loop, find-as-you-type
//!   counts) becomes one announcement with a repeat count,
//!   not fifty.
//! - **Rate limiting**: polite announcements are spaced so a
//!   chatty program cannot monopolise the speech queue;
//!   assertive ones are never delayed.
//! - **Sanitising**: announcement text passes through
//!   [`crate::host_osc::sanitize_host_text`] — controls, bidi
//!   overrides and zero-width marks from program output never
//!   reach the accessibility tree, and length is capped.
//! - **Expiry**: stale announcements (a find count from a
//!   minute ago) are dropped instead of spoken late.
//!
//! Time is supplied by the caller (`now_ms`), like the rest
//! of the crate's pure models, so behaviour is deterministic
//! under test.

use crate::host_osc::sanitize_host_text;
use std::collections::VecDeque;

/// Queued announcements retained. Past this, oldest polite
/// items are dropped first (assertive items are kept).
pub const MAX_QUEUED: usize = 32;
/// Announcement text cap (chars) after sanitising.
pub const MAX_ANNOUNCE_CHARS: usize = 200;
/// Same category+text inside this window coalesces.
pub const COALESCE_WINDOW_MS: u64 = 5_000;
/// Minimum spacing between polite announcements.
pub const POLITE_INTERVAL_MS: u64 = 800;
/// Announcements older than this are dropped unspoken.
pub const EXPIRY_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Politeness {
    #[default]
    Polite,
    Assertive,
}

/// What kind of event an announcement describes. Categories
/// drive coalescing and let the UI clear a class of pending
/// announcements (e.g. find counts when the find bar closes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnnounceCategory {
    Bell,
    CommandFinished,
    Search,
    TabActivity,
    Notification,
    Progress,
    ModeChange,
    General,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Announcement {
    pub text: String,
    pub politeness: Politeness,
    pub category: AnnounceCategory,
    pub created_ms: u64,
    /// How many identical events this one stands for (>= 1).
    pub repeat_count: u32,
}

// Debug carries lengths/counts only: announcement text is
// program/user content (proof 18).
impl std::fmt::Debug for Announcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Announcement")
            .field("text_len", &self.text.len())
            .field("politeness", &self.politeness)
            .field("category", &self.category)
            .field("created_ms", &self.created_ms)
            .field("repeat_count", &self.repeat_count)
            .finish()
    }
}

impl std::fmt::Debug for Announcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Announcer")
            .field("queued", &self.queue.len())
            .field("spoken", &self.spoken)
            .field("coalesced", &self.coalesced)
            .field("dropped", &self.dropped)
            .field("expired", &self.expired)
            .finish_non_exhaustive()
    }
}

impl Announcement {
    /// Spoken form: repeats are named, not repeated.
    /// Fields are public, so a forged announcement is
    /// re-sanitised here exactly as `announce` would:
    /// sequences stripped, controls/spoof removed, length
    /// capped, examined input bounded. `repeat_count == 0`
    /// violates the documented invariant and fails closed
    /// to silence (proof14 late audit).
    pub fn spoken(&self) -> String {
        if self.repeat_count == 0 {
            return String::new();
        }
        let mut end = self.text.len().min(8192);
        while end > 0 && !self.text.is_char_boundary(end) {
            end -= 1;
        }
        let stripped = crate::vt::strip_sequences(self.text[..end].as_bytes());
        let text = sanitize_host_text(&stripped, MAX_ANNOUNCE_CHARS);
        if text.is_empty() {
            return String::new();
        }
        if self.repeat_count > 1 {
            format!("{} ({} times)", text, self.repeat_count)
        } else {
            text
        }
    }
}

/// Signed age: a future timestamp has negative age, not
/// age 0 forever (proof14 late audit).
fn age_ms(now_ms: u64, then_ms: u64) -> i128 {
    now_ms as i128 - then_ms as i128
}

/// Counts for status/agent reporting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnnouncerSummary {
    pub queued: usize,
    pub queued_assertive: usize,
    pub spoken: u64,
    pub coalesced: u64,
    pub dropped: u64,
    pub expired: u64,
}

#[derive(Clone, Default)]
pub struct Announcer {
    queue: VecDeque<Announcement>,
    last_polite_spoken_ms: Option<u64>,
    spoken: u64,
    coalesced: u64,
    dropped: u64,
    expired: u64,
}

impl Announcer {
    pub fn new() -> Announcer {
        Announcer::default()
    }

    /// Queue one announcement. Text is sanitised and capped;
    /// empty-after-sanitising text is refused. Returns true
    /// when a new queue entry was created (false when the
    /// event coalesced into a pending/recent one or was
    /// refused).
    pub fn announce(
        &mut self,
        text: &str,
        politeness: Politeness,
        category: AnnounceCategory,
        now_ms: u64,
    ) -> bool {
        // Strip escape sequences first: sanitising alone
        // would leave the printable tail of a CSI (`[31m`)
        // to be spoken aloud.
        let mut end = text.len().min(8192);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let stripped = crate::vt::strip_sequences(text[..end].as_bytes());
        let text = sanitize_host_text(&stripped, MAX_ANNOUNCE_CHARS);
        if text.is_empty() {
            return false;
        }
        self.prune_expired(now_ms);
        // Coalesce into a pending identical announcement.
        for pending in self.queue.iter_mut() {
            if pending.category == category
                && pending.text == text
                && (0..COALESCE_WINDOW_MS as i128).contains(&age_ms(now_ms, pending.created_ms))
            {
                pending.repeat_count = pending.repeat_count.saturating_add(1);
                // An assertive repeat upgrades politeness: the
                // second bell matters more than the first.
                if politeness > pending.politeness {
                    pending.politeness = politeness;
                }
                self.coalesced += 1;
                return false;
            }
        }
        if self.queue.len() >= MAX_QUEUED {
            // Drop the oldest polite item to make room; if the
            // queue is all assertive, drop the incoming polite
            // item instead of evicting an assertive one.
            match self
                .queue
                .iter()
                .position(|a| a.politeness == Politeness::Polite)
            {
                Some(idx) => {
                    self.queue.remove(idx);
                    self.dropped += 1;
                }
                None if politeness == Politeness::Polite => {
                    self.dropped += 1;
                    return false;
                }
                None => {
                    self.queue.pop_front();
                    self.dropped += 1;
                }
            }
        }
        self.queue.push_back(Announcement {
            text,
            politeness,
            category,
            created_ms: now_ms,
            repeat_count: 1,
        });
        true
    }

    /// The next announcement to speak at `now_ms`, if any.
    /// Assertive items go first (oldest assertive first);
    /// polite items respect [`POLITE_INTERVAL_MS`] spacing.
    pub fn next(&mut self, now_ms: u64) -> Option<Announcement> {
        self.prune_expired(now_ms);
        if let Some(idx) = self
            .queue
            .iter()
            .position(|a| a.politeness == Politeness::Assertive)
        {
            let announcement = self.queue.remove(idx)?;
            self.spoken += 1;
            return Some(announcement);
        }
        if let Some(last) = self.last_polite_spoken_ms {
            if now_ms < last {
                // Clock regression / poisoned future
                // timestamp: spacing has elapsed, reset
                // instead of locking polite speech out
                // forever.
                self.last_polite_spoken_ms = None;
            } else if now_ms - last < POLITE_INTERVAL_MS {
                return None;
            }
        }
        let announcement = self.queue.pop_front()?;
        self.last_polite_spoken_ms = Some(now_ms);
        self.spoken += 1;
        Some(announcement)
    }

    /// Drop every queued announcement in `category` (find bar
    /// closed, tab visited, …). Returns how many were dropped.
    pub fn clear_category(&mut self, category: AnnounceCategory) -> usize {
        let before = self.queue.len();
        self.queue.retain(|a| a.category != category);
        let dropped = before - self.queue.len();
        self.dropped += dropped as u64;
        dropped
    }

    pub fn clear(&mut self) {
        self.dropped += self.queue.len() as u64;
        self.queue.clear();
    }

    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    pub fn summary(&self) -> AnnouncerSummary {
        AnnouncerSummary {
            queued: self.queue.len(),
            queued_assertive: self
                .queue
                .iter()
                .filter(|a| a.politeness == Politeness::Assertive)
                .count(),
            spoken: self.spoken,
            coalesced: self.coalesced,
            dropped: self.dropped,
            expired: self.expired,
        }
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let before = self.queue.len();
        // proof21: a future-dated announcement (clock
        // stepped back) has negative age and was pruned as
        // expired. Keep it within one expiry window of
        // clock regression; an absurdly future stamp still
        // prunes so the queue recovers (proof14).
        self.queue.retain(|a| {
            let age = age_ms(now_ms, a.created_ms);
            age > -(EXPIRY_MS as i128) && age < EXPIRY_MS as i128
        });
        self.expired += (before - self.queue.len()) as u64;
    }
}

/// Strip sequences from a bounded prefix only
/// (proof15): the helpers below previously stripped
/// the whole unbounded input before capping, unlike
/// `announce`/`spoken`'s 8192-byte examined bound.
fn bounded_strip(text: &str) -> String {
    let mut end = text.len().min(8192);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    crate::vt::strip_sequences(text[..end].as_bytes())
}

/// "Command finished" announcement from shell-integration
/// data. Failures are assertive; successes polite (a screen
/// reader user running `ls` does not need interrupting).
/// The command text is sanitised by [`Announcer::announce`]
/// like everything else; callers pass it raw.
pub fn command_finished(
    command: &str,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
) -> (String, Politeness) {
    let duration = match duration_ms {
        Some(ms) if ms >= 60_000 => format!(" in {}m {}s", ms / 60_000, (ms % 60_000) / 1000),
        Some(ms) if ms >= 1000 => format!(" in {:.1}s", ms as f64 / 1000.0),
        Some(ms) => format!(" in {ms}ms"),
        None => String::new(),
    };
    // Sanitise here, not only in Announcer::announce: direct
    // speakers of this helper must not voice raw program text.
    // The name is capped to leave room for the status
    // suffix: capping it at the whole budget first let a
    // long command name truncate "failed with exit code N"
    // away in announce()'s cap (proof 19).
    let (suffix, politeness) = match exit_code {
        Some(0) => (format!(" finished{duration}"), Politeness::Polite),
        // Unknown is not success (proof round 10).
        None => (
            format!(" finished (exit status unknown){duration}"),
            Politeness::Polite,
        ),
        Some(code) => (
            format!(" failed with exit code {code}{duration}"),
            Politeness::Assertive,
        ),
    };
    let stripped = bounded_strip(command);
    let name_budget = MAX_ANNOUNCE_CHARS.saturating_sub(suffix.chars().count());
    let name = sanitize_host_text(&stripped, name_budget);
    let name = if name.is_empty() {
        "Command".to_string()
    } else {
        name
    };
    (format!("{name}{suffix}"), politeness)
}

/// Find-bar announcement: `3 of 12 matches`, `No matches`.
/// An out-of-range `current` (stale find state) claims no
/// position rather than fabricating `6 of 5` — and never
/// overflows at `usize::MAX`.
pub fn search_results(current: Option<usize>, total: usize) -> String {
    match (current, total) {
        (_, 0) => "No matches".to_string(),
        (Some(current), total) if current < total => {
            format!("{} of {total} matches", current + 1)
        }
        (_, total) => format!("{total} matches"),
    }
}

/// Background-tab bell/activity announcement.
pub fn tab_activity(title: &str, bell: bool) -> (String, Politeness) {
    let stripped = bounded_strip(title);
    // Leave room for the actual prefix: the non-bell one
    // is longer, and budgeting from the bell prefix let
    // activity announcements exceed the cap (proof 20).
    let prefix = if bell {
        "Bell in tab "
    } else {
        "New output in tab "
    };
    let title = sanitize_host_text(&stripped, MAX_ANNOUNCE_CHARS.saturating_sub(prefix.len()));
    let title = if title.is_empty() {
        "untitled".to_string()
    } else {
        title
    };
    if bell {
        (format!("{prefix}{title}"), Politeness::Assertive)
    } else {
        (format!("{prefix}{title}"), Politeness::Polite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polite_spacing_and_assertive_preemption() {
        let mut announcer = Announcer::new();
        announcer.announce("first", Politeness::Polite, AnnounceCategory::General, 0);
        announcer.announce("second", Politeness::Polite, AnnounceCategory::General, 0);
        announcer.announce("urgent", Politeness::Assertive, AnnounceCategory::Bell, 0);
        // Assertive jumps the queue and ignores polite spacing.
        assert_eq!(announcer.next(0).unwrap().text, "urgent");
        assert_eq!(announcer.next(0).unwrap().text, "first");
        // Second polite item waits out the interval.
        assert_eq!(announcer.next(100), None);
        assert_eq!(announcer.next(POLITE_INTERVAL_MS).unwrap().text, "second");
        assert_eq!(announcer.next(10_000), None);
        assert_eq!(announcer.summary().spoken, 3);
    }

    #[test]
    fn identical_events_coalesce_with_count() {
        let mut announcer = Announcer::new();
        assert!(announcer.announce(
            "Bell in tab bash",
            Politeness::Polite,
            AnnounceCategory::Bell,
            0
        ));
        for i in 1..10 {
            assert!(!announcer.announce(
                "Bell in tab bash",
                Politeness::Assertive,
                AnnounceCategory::Bell,
                i * 100
            ));
        }
        assert_eq!(announcer.pending(), 1);
        let announcement = announcer.next(1000).unwrap();
        assert_eq!(announcement.repeat_count, 10);
        assert_eq!(announcement.spoken(), "Bell in tab bash (10 times)");
        // Repeat upgraded politeness.
        assert_eq!(announcement.politeness, Politeness::Assertive);
        assert_eq!(announcer.summary().coalesced, 9);
        // Outside the coalesce window it is a new announcement.
        assert!(announcer.announce(
            "Bell in tab bash",
            Politeness::Polite,
            AnnounceCategory::Bell,
            1000 + COALESCE_WINDOW_MS + 1
        ));
    }

    #[test]
    fn sanitising_caps_and_empty_refusal() {
        let mut announcer = Announcer::new();
        assert!(!announcer.announce(
            "\x1b[31m\u{202e}\u{200b}",
            Politeness::Polite,
            AnnounceCategory::General,
            0
        ));
        assert_eq!(announcer.pending(), 0);
        let long = "word ".repeat(200);
        assert!(announcer.announce(&long, Politeness::Polite, AnnounceCategory::General, 0));
        let announcement = announcer.next(0).unwrap();
        assert!(announcement.text.chars().count() <= MAX_ANNOUNCE_CHARS);
        assert!(!announcement.text.contains('\u{202e}'));
    }

    #[test]
    fn expiry_and_category_clear() {
        let mut announcer = Announcer::new();
        announcer.announce(
            "3 of 12 matches",
            Politeness::Polite,
            AnnounceCategory::Search,
            0,
        );
        announcer.announce("Bell", Politeness::Assertive, AnnounceCategory::Bell, 0);
        assert_eq!(announcer.clear_category(AnnounceCategory::Search), 1);
        assert_eq!(announcer.pending(), 1);
        // The bell expires unspoken after EXPIRY_MS.
        assert_eq!(announcer.next(EXPIRY_MS + 1), None);
        assert_eq!(announcer.summary().expired, 1);
    }

    #[test]
    fn queue_is_bounded_and_assertive_survives() {
        let mut announcer = Announcer::new();
        for i in 0..MAX_QUEUED {
            announcer.announce(
                &format!("polite {i}"),
                Politeness::Polite,
                AnnounceCategory::General,
                0,
            );
        }
        assert_eq!(announcer.pending(), MAX_QUEUED);
        // Assertive evicts the oldest polite, not itself.
        announcer.announce("urgent", Politeness::Assertive, AnnounceCategory::Bell, 0);
        assert_eq!(announcer.pending(), MAX_QUEUED);
        assert_eq!(announcer.next(0).unwrap().text, "urgent");
        assert!(announcer.summary().dropped >= 1);
    }

    #[test]
    fn event_text_helpers() {
        let (text, politeness) = command_finished("cargo test", Some(0), Some(65_000));
        assert_eq!(text, "cargo test finished in 1m 5s");
        assert_eq!(politeness, Politeness::Polite);
        let (text, politeness) = command_finished("make", Some(2), Some(1500));
        assert_eq!(text, "make failed with exit code 2 in 1.5s");
        assert_eq!(politeness, Politeness::Assertive);
        let (text, _) = command_finished("", None, None);
        assert_eq!(text, "Command finished (exit status unknown)");
        assert_eq!(search_results(Some(2), 12), "3 of 12 matches");
        assert_eq!(search_results(None, 0), "No matches");
        assert_eq!(search_results(None, 4), "4 matches");
        let (text, politeness) = tab_activity("bash", true);
        assert_eq!(text, "Bell in tab bash");
        assert_eq!(politeness, Politeness::Assertive);
    }
}
