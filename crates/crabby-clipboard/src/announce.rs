//! Leap-7 accessibility announcement planning for shell
//! surfaces (clipboard, quick settings, widgets, lock/login
//! and window-manager feedback share this planner).
//!
//! `collections::announce` renders one operation to one
//! string. This module plans a *stream* of announcements the
//! way a screen-reader live region needs them: priorities
//! (polite vs assertive), coalescing of rapid repeats,
//! rate limiting so a burst of copies does not queue minutes
//! of speech, verbosity levels, and sanitisation so entry
//! text can never inject bidi/control spoofing or read a
//! secret aloud.
//!
//! Privacy: announcements about sensitive entries say only
//! that a sensitive entry changed — never a preview, kind
//! detail or length beyond what the masked preview already
//! shows. Entry text is included only for non-sensitive
//! entries, truncated at a word boundary, with control and
//! bidi-format characters stripped (same rule as
//! [`Entry::preview`], applied again here because callers
//! pass raw labels too).
//!
//! The planner is pure and clock-injected: feed it events
//! with timestamps, get back the announcements to speak and
//! when. No audio, no platform calls, no state beyond the
//! queue the caller owns.

use crate::model::{looks_sensitive, Entry};

/// Events retained in one planning pass.
pub const MAX_ANNOUNCE_EVENTS: usize = 512;
/// Spoken text cap per announcement, in characters.
pub const MAX_ANNOUNCE_CHARS: usize = 240;
/// Default minimum gap between polite announcements.
pub const DEFAULT_POLITE_GAP_MS: i64 = 700;
/// Default window in which identical polite events coalesce.
pub const DEFAULT_COALESCE_WINDOW_MS: i64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    /// Queued after current speech; may coalesce or drop
    /// under rate limiting.
    Polite = 0,
    /// Interrupts; never coalesced away or rate-limited.
    /// Reserved for errors and security state changes
    /// (lock, sensitive-entry cleared).
    Assertive = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verbosity {
    /// Counts and outcomes only ("3 entries copied").
    Terse,
    /// Outcome plus a short label ("Copied URL example.com").
    Standard,
    /// Outcome, label, kind and position detail.
    Verbose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellSurface {
    Clipboard,
    QuickSettings,
    Widgets,
    LockScreen,
    Login,
    WindowManager,
}

impl ShellSurface {
    pub fn label(self) -> &'static str {
        match self {
            ShellSurface::Clipboard => "Clipboard",
            ShellSurface::QuickSettings => "Quick settings",
            ShellSurface::Widgets => "Widgets",
            ShellSurface::LockScreen => "Lock screen",
            ShellSurface::Login => "Sign in",
            ShellSurface::WindowManager => "Windows",
        }
    }
}

/// What happened, in surface-neutral terms. Entry-carrying
/// variants hold the entry so sensitivity is re-detected at
/// render time, never trusted from a caller-supplied flag.
/// Hand-written `Debug`: caller strings (titles, labels,
/// error messages) and entry payloads must never ride a
/// `{:?}` into logs. Variant name and counts only.
impl std::fmt::Debug for AnnounceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            AnnounceEvent::Copied { .. } => "Copied",
            AnnounceEvent::Pasted { .. } => "Pasted",
            AnnounceEvent::Pinned { .. } => "Pinned",
            AnnounceEvent::Unpinned { .. } => "Unpinned",
            AnnounceEvent::Deleted { .. } => "Deleted",
            AnnounceEvent::ClearedUnpinned { .. } => "ClearedUnpinned",
            AnnounceEvent::ClearedSensitive { .. } => "ClearedSensitive",
            AnnounceEvent::SearchResults { .. } => "SearchResults",
            AnnounceEvent::TransformApplied { .. } => "TransformApplied",
            AnnounceEvent::Exported { .. } => "Exported",
            AnnounceEvent::Imported { .. } => "Imported",
            AnnounceEvent::SettingToggled { .. } => "SettingToggled",
            AnnounceEvent::WidgetUpdated { .. } => "WidgetUpdated",
            AnnounceEvent::Locked => "Locked",
            AnnounceEvent::Unlocked => "Unlocked",
            AnnounceEvent::SignInFailed { .. } => "SignInFailed",
            AnnounceEvent::WindowFocused { .. } => "WindowFocused",
            AnnounceEvent::WindowClosed { .. } => "WindowClosed",
            AnnounceEvent::Error { .. } => "Error",
        };
        f.debug_struct("AnnounceEvent")
            .field("variant", &name)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub enum AnnounceEvent {
    Copied {
        entry: Option<Entry>,
    },
    Pasted {
        entry: Option<Entry>,
    },
    Pinned {
        entry: Entry,
    },
    Unpinned {
        entry: Entry,
    },
    Deleted {
        entry: Entry,
    },
    ClearedUnpinned {
        count: usize,
    },
    ClearedSensitive {
        count: usize,
    },
    SearchResults {
        query_len: usize,
        count: usize,
    },
    TransformApplied {
        label: String,
    },
    Exported {
        count: usize,
    },
    Imported {
        count: usize,
        refused: usize,
    },
    SettingToggled {
        surface: ShellSurface,
        name: String,
        on: bool,
    },
    WidgetUpdated {
        name: String,
    },
    Locked,
    Unlocked,
    SignInFailed {
        attempts_left: Option<u32>,
    },
    WindowFocused {
        title: String,
    },
    WindowClosed {
        title: String,
    },
    Error {
        surface: ShellSurface,
        message: String,
    },
}

impl AnnounceEvent {
    pub fn priority(&self) -> Priority {
        match self {
            AnnounceEvent::ClearedSensitive { .. }
            | AnnounceEvent::Locked
            | AnnounceEvent::SignInFailed { .. }
            | AnnounceEvent::Error { .. } => Priority::Assertive,
            _ => Priority::Polite,
        }
    }
    /// Coalescing key: events with the same key inside the
    /// coalesce window collapse into one counted announcement.
    /// Assertive events never coalesce.
    fn coalesce_key(&self) -> Option<&'static str> {
        match self {
            AnnounceEvent::Copied { .. } => Some("copied"),
            AnnounceEvent::Pasted { .. } => Some("pasted"),
            AnnounceEvent::WidgetUpdated { .. } => Some("widget-updated"),
            AnnounceEvent::SearchResults { .. } => Some("search-results"),
            AnnounceEvent::WindowFocused { .. } => Some("window-focused"),
            _ => None,
        }
    }
    fn involves_sensitive(&self) -> bool {
        match self {
            AnnounceEvent::Copied { entry } | AnnounceEvent::Pasted { entry } => {
                entry.as_ref().is_some_and(|e| e.is_sensitive())
            }
            AnnounceEvent::Pinned { entry }
            | AnnounceEvent::Unpinned { entry }
            | AnnounceEvent::Deleted { entry } => entry.is_sensitive(),
            AnnounceEvent::ClearedSensitive { .. } => true,
            _ => false,
        }
    }
}

/// Strip control and bidi/format characters, collapse
/// whitespace, and truncate at a word boundary. Applied to
/// every caller-supplied label/title/message and to entry
/// previews before they can reach a live region.
pub fn sanitize_spoken(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(text.len().min(1024));
    let mut cleaned_chars = 0usize;
    let mut last_space = true; // also trims leading space
                               // Bounded scan: a whitespace/control flood must not
                               // be walked whole to reach spoken text past it.
    let scan_cap = max_chars.saturating_mul(8).saturating_add(1024);
    // Strip ANSI escape sequences whole first: removing
    // only the ESC byte would leave `[31m` to be spoken.
    let stripped;
    let text = if text.contains('\u{1b}') {
        stripped = crate::paste::strip_ansi_escapes(text).0;
        &stripped
    } else {
        text
    };
    for c in text.chars().take(scan_cap) {
        let spoofing = c.is_control()
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    | '\u{61c}' | '\u{feff}' | '\u{200b}' | '\u{2060}'
            );
        if spoofing || c.is_whitespace() {
            if !last_space {
                cleaned.push(' ');
                cleaned_chars += 1;
                last_space = true;
            }
        } else {
            cleaned.push(c);
            cleaned_chars += 1;
            last_space = false;
        }
        if cleaned_chars > max_chars.saturating_add(64) {
            break;
        }
    }
    let cleaned = cleaned.trim_end().to_string();
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    // Truncate at the last word boundary inside the budget,
    // reserving one char for the ellipsis.
    let budget = max_chars.saturating_sub(1);
    let mut out = String::new();
    for word in cleaned.split(' ') {
        let needed = if out.is_empty() {
            word.chars().count()
        } else {
            out.chars().count() + 1 + word.chars().count()
        };
        if needed > budget {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.is_empty() {
        // One giant word: hard-truncate on a char boundary.
        out = cleaned.chars().take(budget).collect();
    }
    out.push('…');
    out
}

/// Caller-supplied strings (error messages, window
/// titles, transform/setting/widget names) are spoken
/// verbatim only when they do not look sensitive and
/// carry no email address: an error like "sync failed
/// for alice@example.com token …" must not be read
/// aloud or land in a live-region log. Sensitive-looking
/// strings collapse to a generic label.
fn spoken_caller_string(text: &str, max_chars: usize, generic: &str) -> String {
    // Check what will actually be spoken (the sanitised
    // prefix) plus a bounded head of the original: a
    // secret far past the truncation point is never
    // spoken and must not collapse a benign label, and
    // the detector never scans an unbounded caller
    // string.
    let spoken = sanitize_spoken(text, max_chars);
    if spoken.is_empty() {
        return generic.to_string();
    }
    let mut head_end = text.len().min(4096);
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    if looks_sensitive(&spoken)
        || contains_email_shape(&spoken)
        || looks_sensitive(&text[..head_end])
        || contains_email_shape(&text[..head_end])
    {
        return generic.to_string();
    }
    spoken
}

fn contains_email_shape(text: &str) -> bool {
    text.split_whitespace().any(|token| {
        let token = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '@');
        match token.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && domain.contains('.')
                    && domain.rsplit_once('.').is_some_and(|(_, tld)| {
                        tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                    })
            }
            None => false,
        }
    })
}

fn entry_label(entry: &Entry, verbosity: Verbosity) -> String {
    if entry.is_sensitive() {
        return "a sensitive entry".to_string();
    }
    match verbosity {
        Verbosity::Terse => format!("a {} entry", entry.kind.label().to_lowercase()),
        Verbosity::Standard | Verbosity::Verbose => {
            // A non-sensitive preview can still be
            // personal data (an email address is a normal
            // clipboard entry); speak the kind only.
            if contains_email_shape(&entry.preview()) {
                return format!("a {} entry", entry.kind.label().to_lowercase());
            }
            let preview = sanitize_spoken(&entry.preview(), 60);
            if preview.is_empty() {
                format!("a {} entry", entry.kind.label().to_lowercase())
            } else {
                format!("{}: {}", entry.kind.label(), preview)
            }
        }
    }
}

fn plural(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Render one event at `verbosity`. `repeat` is the coalesced
/// count (1 = single occurrence).
pub fn render_event(event: &AnnounceEvent, verbosity: Verbosity, repeat: usize) -> String {
    let repeat = repeat.max(1);
    let text = match event {
        AnnounceEvent::Copied { entry } => match (entry, verbosity) {
            (Some(e), Verbosity::Verbose) => format!(
                "Copied {}. {} in history position is newest.",
                entry_label(e, verbosity),
                if e.pinned { "Pinned." } else { "Not pinned." }
            ),
            (Some(e), _) => format!("Copied {}", entry_label(e, verbosity)),
            (None, _) => "Copied to clipboard".to_string(),
        },
        AnnounceEvent::Pasted { entry } => match entry {
            Some(e) => format!("Pasted {}", entry_label(e, verbosity)),
            None => "Pasted from clipboard".to_string(),
        },
        AnnounceEvent::Pinned { entry } => {
            if entry.is_sensitive() {
                "Pinned a sensitive entry".to_string()
            } else {
                format!("Pinned {}", entry_label(entry, verbosity))
            }
        }
        AnnounceEvent::Unpinned { entry } => {
            format!("Unpinned {}", entry_label(entry, verbosity))
        }
        AnnounceEvent::Deleted { entry } => {
            format!("Deleted {}", entry_label(entry, verbosity))
        }
        AnnounceEvent::ClearedUnpinned { count } => {
            format!(
                "Cleared {}",
                plural(*count, "unpinned entry", "unpinned entries")
            )
        }
        AnnounceEvent::ClearedSensitive { count } => format!(
            "Cleared {}",
            plural(*count, "sensitive entry", "sensitive entries")
        ),
        AnnounceEvent::SearchResults { count, .. } => match count {
            0 => "No matching entries".to_string(),
            1 => "1 matching entry".to_string(),
            n => format!("{n} matching entries"),
        },
        AnnounceEvent::TransformApplied { label } => {
            format!("Applied {}", spoken_caller_string(label, 60, "a transform"))
        }
        AnnounceEvent::Exported { count } => {
            format!("Exported {}", plural(*count, "entry", "entries"))
        }
        AnnounceEvent::Imported { count, refused } => {
            if *refused > 0 {
                format!(
                    "Imported {}; {} refused",
                    plural(*count, "entry", "entries"),
                    plural(*refused, "entry was", "entries were")
                )
            } else {
                format!("Imported {}", plural(*count, "entry", "entries"))
            }
        }
        AnnounceEvent::SettingToggled { surface, name, on } => format!(
            "{}: {} {}",
            surface.label(),
            spoken_caller_string(name, 60, "a setting"),
            if *on { "on" } else { "off" }
        ),
        AnnounceEvent::WidgetUpdated { name } => {
            format!("{} widget updated", spoken_caller_string(name, 60, "a"))
        }
        AnnounceEvent::Locked => "Screen locked".to_string(),
        AnnounceEvent::Unlocked => "Screen unlocked".to_string(),
        AnnounceEvent::SignInFailed { attempts_left } => match attempts_left {
            Some(0) => "Sign-in failed. No attempts left.".to_string(),
            Some(n) => format!(
                "Sign-in failed. {} left.",
                plural(*n as usize, "attempt", "attempts")
            ),
            None => "Sign-in failed".to_string(),
        },
        AnnounceEvent::WindowFocused { title } => {
            format!("{} window", spoken_caller_string(title, 80, "a"))
        }
        AnnounceEvent::WindowClosed { title } => {
            format!("Closed {} window", spoken_caller_string(title, 80, "a"))
        }
        AnnounceEvent::Error { surface, message } => format!(
            "{} error: {}",
            surface.label(),
            spoken_caller_string(message, 160, "an error occurred")
        ),
    };
    let text = if repeat > 1 {
        // Coalesced repeats read as a count, not a stutter.
        match event {
            AnnounceEvent::Copied { .. } => {
                format!("Copied {} entries", repeat)
            }
            AnnounceEvent::Pasted { .. } => format!("Pasted {} times", repeat),
            AnnounceEvent::WidgetUpdated { .. } => {
                format!("{} widget updates", repeat)
            }
            _ => format!("{text} ({repeat} times)"),
        }
    } else {
        text
    };
    sanitize_spoken(&text, MAX_ANNOUNCE_CHARS)
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for TimedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimedEvent")
            .field("at_ms", &self.at_ms)
            .field("event", &self.event)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct TimedEvent {
    pub at_ms: i64,
    pub event: AnnounceEvent,
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for PlannedAnnouncement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedAnnouncement")
            .field("speak_at_ms", &self.speak_at_ms)
            .field("priority", &self.priority)
            .field("text_bytes", &self.text.len())
            .field("covers", &self.covers)
            .field("involves_sensitive", &self.involves_sensitive)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct PlannedAnnouncement {
    pub speak_at_ms: i64,
    pub priority: Priority,
    pub text: String,
    /// How many events this announcement covers (coalescing).
    pub covers: usize,
    pub involves_sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AnnouncementPlan {
    pub announcements: Vec<PlannedAnnouncement>,
    /// Polite events dropped by rate limiting (their content
    /// is covered by a later summary announcement when any
    /// were dropped — see planner docs).
    pub dropped_polite: usize,
    /// Events beyond [`MAX_ANNOUNCE_EVENTS`], not planned.
    pub truncated: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AnnounceConfig {
    pub verbosity: Verbosity,
    pub polite_gap_ms: i64,
    pub coalesce_window_ms: i64,
    /// Maximum polite announcements in one plan; excess
    /// collapse into a summary. Assertive always pass.
    pub max_polite: usize,
}

impl Default for AnnounceConfig {
    fn default() -> Self {
        Self {
            verbosity: Verbosity::Standard,
            polite_gap_ms: DEFAULT_POLITE_GAP_MS,
            coalesce_window_ms: DEFAULT_COALESCE_WINDOW_MS,
            max_polite: 12,
        }
    }
}

/// Plan announcements for `events` (any order; sorted by
/// time, stable for ties).
///
/// Rules:
/// - Assertive events speak at their time, interrupt polite
///   ones, and are never dropped or coalesced.
/// - Polite events with the same coalesce key within
///   `coalesce_window_ms` of the previous one collapse into
///   a counted announcement at the last event's time.
/// - Remaining polite announcements are spaced at least
///   `polite_gap_ms` apart (delayed, not dropped).
/// - Beyond `max_polite`, the oldest polite announcements
///   collapse into one summary ("N earlier updates") so the
///   queue stays bounded; the newest are kept verbatim.
pub fn plan_announcements(events: &[TimedEvent], config: AnnounceConfig) -> AnnouncementPlan {
    let truncated = events.len().saturating_sub(MAX_ANNOUNCE_EVENTS);
    // Assertive events are never dropped: selection for
    // the cap is by priority first, so a safety event
    // after 512 polite ones still plans. Polite events
    // fill the remaining slots in input order.
    // Selection is by priority, then time (stable for
    // ties): input order must not decide which assertive
    // event the cap discards (proof19).
    let mut indexed: Vec<(usize, &TimedEvent)> = events.iter().enumerate().collect();
    indexed.sort_by(|a, b| {
        let rank = |e: &TimedEvent| match e.event.priority() {
            Priority::Assertive => 0,
            Priority::Polite => 1,
        };
        rank(a.1)
            .cmp(&rank(b.1))
            .then(a.1.at_ms.cmp(&b.1.at_ms))
            .then(a.0.cmp(&b.0))
    });
    indexed.truncate(MAX_ANNOUNCE_EVENTS);
    let mut sorted: Vec<&TimedEvent> = indexed.into_iter().map(|(_, e)| e).collect();
    sorted.sort_by_key(|e| e.at_ms);

    // Coalesce consecutive polite events sharing a key.
    struct Group<'a> {
        last: &'a TimedEvent,
        count: usize,
        sensitive: bool,
    }
    let mut groups: Vec<Group> = Vec::new();
    for timed in sorted {
        let key = timed.event.coalesce_key();
        let can_coalesce = timed.event.priority() == Priority::Polite && key.is_some();
        if can_coalesce {
            if let Some(group) = groups.last_mut() {
                let same_key = group.last.event.coalesce_key() == key;
                let within = timed.at_ms.saturating_sub(group.last.at_ms)
                    <= config.coalesce_window_ms.max(0);
                if same_key && within {
                    group.count += 1;
                    group.sensitive |= timed.event.involves_sensitive();
                    group.last = timed;
                    continue;
                }
            }
        }
        groups.push(Group {
            sensitive: timed.event.involves_sensitive(),
            last: timed,
            count: 1,
        });
    }

    // Rate-limit polite volume: collapse the oldest excess.
    let polite_total = groups
        .iter()
        .filter(|g| g.last.event.priority() == Priority::Polite)
        .count();
    let mut dropped_polite = 0usize;
    let mut dropped_sensitive = false;
    let mut summary_at: Option<i64> = None;
    // `max_polite: 0` means no polite announcement passes
    // verbatim — all collapse into the summary. It must
    // not disable rate limiting.
    if polite_total > config.max_polite {
        let excess = polite_total - config.max_polite;
        let mut seen_polite = 0usize;
        let mut kept: Vec<Group> = Vec::with_capacity(groups.len());
        for group in groups {
            if group.last.event.priority() == Priority::Polite {
                seen_polite += 1;
                if seen_polite <= excess {
                    dropped_polite += group.count;
                    dropped_sensitive |= group.sensitive;
                    summary_at = Some(group.last.at_ms);
                    continue;
                }
            }
            kept.push(group);
        }
        groups = kept;
    }

    let mut announcements: Vec<PlannedAnnouncement> = Vec::new();
    if dropped_polite > 0 {
        announcements.push(PlannedAnnouncement {
            speak_at_ms: summary_at.unwrap_or(0),
            priority: Priority::Polite,
            text: format!(
                "{} earlier {}",
                dropped_polite,
                if dropped_polite == 1 {
                    "update"
                } else {
                    "updates"
                }
            ),
            covers: dropped_polite,
            involves_sensitive: dropped_sensitive,
        });
    }
    let mut next_polite_at: Option<i64> = None;
    for group in groups {
        let priority = group.last.event.priority();
        let speak_at = match priority {
            Priority::Assertive => group.last.at_ms,
            Priority::Polite => {
                let at = match next_polite_at {
                    Some(next) => group.last.at_ms.max(next),
                    None => group.last.at_ms,
                };
                next_polite_at = Some(at.saturating_add(config.polite_gap_ms.max(0)));
                at
            }
        };
        announcements.push(PlannedAnnouncement {
            speak_at_ms: speak_at,
            priority,
            text: render_event(&group.last.event, config.verbosity, group.count),
            covers: group.count,
            involves_sensitive: group.sensitive,
        });
    }
    // Speak order: by time, assertive first on ties.
    announcements.sort_by(|a, b| {
        a.speak_at_ms
            .cmp(&b.speak_at_ms)
            .then(b.priority.cmp(&a.priority))
    });
    AnnouncementPlan {
        announcements,
        dropped_polite,
        truncated,
    }
}

/// Focus-order / tab-order sanity for shell surfaces: given
/// focusable element labels in traversal order, report
/// problems a screen-reader user would hit — empty labels,
/// duplicate labels (indistinguishable stops), and labels
/// that sanitize to nothing. Content-free beyond the labels
/// the caller supplied (which are UI chrome, not entries).
#[derive(Clone, Debug, PartialEq)]
pub struct FocusAudit {
    pub stops: usize,
    pub empty_labels: Vec<usize>,
    pub duplicate_labels: Vec<String>,
    pub ok: bool,
}

pub fn audit_focus_order(labels: &[&str]) -> FocusAudit {
    // Every label is examined: stopping at a window and
    // reporting `ok` would bless empty/duplicate stops
    // beyond it. Reported lists are capped, the verdict
    // is not.
    let mut empty_labels = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut duplicate_labels: Vec<String> = Vec::new();
    let mut any_empty = false;
    let mut any_duplicate = false;
    for (i, label) in labels.iter().enumerate() {
        let clean = sanitize_spoken(label, MAX_ANNOUNCE_CHARS);
        if clean.is_empty() {
            any_empty = true;
            if empty_labels.len() < MAX_ANNOUNCE_EVENTS {
                empty_labels.push(i);
            }
            continue;
        }
        let key = clean.to_lowercase();
        if !seen.insert(key) {
            any_duplicate = true;
            if duplicate_labels.len() < MAX_ANNOUNCE_EVENTS && !duplicate_labels.contains(&clean) {
                duplicate_labels.push(clean);
            }
        }
    }
    FocusAudit {
        stops: labels.len(),
        ok: !any_empty && !any_duplicate,
        empty_labels,
        duplicate_labels,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, looks_sensitive, Source};

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn timed(at_ms: i64, event: AnnounceEvent) -> TimedEvent {
        TimedEvent { at_ms, event }
    }

    #[test]
    fn sanitize_strips_spoofing_and_truncates() {
        assert_eq!(sanitize_spoken("a\u{202e}b\u{2066}c", 100), "a b c");
        assert_eq!(sanitize_spoken("  hello \n\t world  ", 100), "hello world");
        assert_eq!(sanitize_spoken("\u{feff}\u{200b}", 100), "");
        let long = "word ".repeat(100);
        let out = sanitize_spoken(&long, 40);
        assert!(out.chars().count() <= 40, "{out}");
        assert!(out.ends_with('…'));
        // Multibyte safety.
        let crabs = "🦀".repeat(100);
        let out = sanitize_spoken(&crabs, 10);
        assert_eq!(out.chars().count(), 10);
    }

    #[test]
    fn sensitive_entries_never_spoken() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut e = entry(1, &secret);
        e.sensitive = false; // re-detection must still mask
        for event in [
            AnnounceEvent::Copied {
                entry: Some(e.clone()),
            },
            AnnounceEvent::Pasted {
                entry: Some(e.clone()),
            },
            AnnounceEvent::Pinned { entry: e.clone() },
            AnnounceEvent::Deleted { entry: e.clone() },
        ] {
            for verbosity in [Verbosity::Terse, Verbosity::Standard, Verbosity::Verbose] {
                let text = render_event(&event, verbosity, 1);
                assert!(!text.contains("ghp_"), "{text}");
                assert!(text.contains("sensitive"), "{text}");
            }
        }
    }

    #[test]
    fn renders_surfaces_and_counts() {
        assert_eq!(
            render_event(&AnnounceEvent::Locked, Verbosity::Standard, 1),
            "Screen locked"
        );
        assert_eq!(
            render_event(
                &AnnounceEvent::SettingToggled {
                    surface: ShellSurface::QuickSettings,
                    name: "Wi-Fi".into(),
                    on: true,
                },
                Verbosity::Standard,
                1
            ),
            "Quick settings: Wi-Fi on"
        );
        assert_eq!(
            render_event(
                &AnnounceEvent::SearchResults {
                    query_len: 3,
                    count: 0
                },
                Verbosity::Standard,
                1
            ),
            "No matching entries"
        );
        assert_eq!(
            render_event(
                &AnnounceEvent::Imported {
                    count: 5,
                    refused: 2
                },
                Verbosity::Standard,
                1
            ),
            "Imported 5 entries; 2 entries were refused"
        );
        assert_eq!(
            render_event(
                &AnnounceEvent::SignInFailed {
                    attempts_left: Some(2)
                },
                Verbosity::Standard,
                1
            ),
            "Sign-in failed. 2 attempts left."
        );
        // Hostile window title cannot inject bidi spoofing.
        let text = render_event(
            &AnnounceEvent::WindowFocused {
                title: "Bank\u{202e}evil".into(),
            },
            Verbosity::Standard,
            1,
        );
        assert!(!text.contains('\u{202e}'));
    }

    #[test]
    fn coalesces_rapid_copies() {
        let events: Vec<TimedEvent> = (0..5)
            .map(|i| {
                timed(
                    i * 200,
                    AnnounceEvent::Copied {
                        entry: Some(entry(i as u64, "note")),
                    },
                )
            })
            .collect();
        let plan = plan_announcements(&events, AnnounceConfig::default());
        assert_eq!(plan.announcements.len(), 1);
        assert_eq!(plan.announcements[0].covers, 5);
        assert_eq!(plan.announcements[0].text, "Copied 5 entries");
        assert_eq!(plan.dropped_polite, 0);
    }

    #[test]
    fn assertive_never_coalesced_or_dropped() {
        let mut events: Vec<TimedEvent> = (0..30)
            .map(|i| timed(i * 10, AnnounceEvent::Exported { count: 1 }))
            .collect();
        events.push(timed(150, AnnounceEvent::Locked));
        events.push(timed(160, AnnounceEvent::ClearedSensitive { count: 2 }));
        let config = AnnounceConfig {
            max_polite: 4,
            ..AnnounceConfig::default()
        };
        let plan = plan_announcements(&events, config);
        let assertive: Vec<_> = plan
            .announcements
            .iter()
            .filter(|a| a.priority == Priority::Assertive)
            .collect();
        assert_eq!(assertive.len(), 2);
        assert!(plan.dropped_polite > 0);
        // Summary + kept polite + assertive, bounded.
        assert!(plan.announcements.len() <= 4 + 1 + 2);
        assert!(plan
            .announcements
            .iter()
            .any(|a| a.text.contains("earlier updates")));
    }

    #[test]
    fn polite_spacing_and_ordering() {
        let events = vec![
            timed(0, AnnounceEvent::Exported { count: 3 }),
            timed(
                100,
                AnnounceEvent::Imported {
                    count: 2,
                    refused: 0,
                },
            ),
            timed(200, AnnounceEvent::Locked),
        ];
        let plan = plan_announcements(&events, AnnounceConfig::default());
        assert_eq!(plan.announcements.len(), 3);
        let polite: Vec<i64> = plan
            .announcements
            .iter()
            .filter(|a| a.priority == Priority::Polite)
            .map(|a| a.speak_at_ms)
            .collect();
        assert!(polite[1] - polite[0] >= DEFAULT_POLITE_GAP_MS);
        // Assertive speaks at its own time, not queued behind.
        let locked = plan
            .announcements
            .iter()
            .find(|a| a.text == "Screen locked")
            .unwrap();
        assert_eq!(locked.speak_at_ms, 200);
    }

    #[test]
    fn truncation_is_reported() {
        let events: Vec<TimedEvent> = (0..MAX_ANNOUNCE_EVENTS + 10)
            .map(|i| timed(i as i64 * 5000, AnnounceEvent::Exported { count: 1 }))
            .collect();
        let plan = plan_announcements(&events, AnnounceConfig::default());
        assert_eq!(plan.truncated, 10);
    }

    #[test]
    fn focus_audit_finds_empty_and_duplicates() {
        let audit = audit_focus_order(&["Copy", "Paste", "", "copy", "\u{202e}", "Delete"]);
        assert_eq!(audit.stops, 6);
        assert_eq!(audit.empty_labels, vec![2, 4]);
        assert_eq!(audit.duplicate_labels.len(), 1);
        assert!(!audit.ok);
        assert!(audit_focus_order(&["Copy", "Paste", "Delete"]).ok);
    }
}
