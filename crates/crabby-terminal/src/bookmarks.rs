//! Scrollback bookmarks: pin absolute line numbers in a tab's
//! history and jump between them.
//!
//! Lines are addressed the way find addresses them (0 = oldest
//! retained scrollback line, live screen last; see
//! `search.rs`). That addressing has one sharp edge: when the
//! scrollback ring drops its oldest lines, every absolute line
//! number shifts down. A bookmark that does not shift with it
//! silently points at the wrong output — worse than no
//! bookmark. So the set's core operations are the shift/prune
//! pair the session calls when lines drop
//! ([`BookmarkSet::on_lines_dropped`]) and when new output
//! appends (no shift: absolute numbers of retained lines only
//! move on drop, which is exactly why this addressing was
//! chosen).
//!
//! Labels are untrusted (typed by the user, but also seedable
//! from a command line): control/bidi characters are stripped
//! and length is capped at the boundary, same discipline as
//! tab titles. The set is bounded; toggling past the cap
//! refuses instead of evicting a bookmark the user placed.

/// Bookmarks kept per tab. Far beyond what anyone navigates
/// by keyboard; the cap exists so a scripted toggle loop
/// cannot grow the set without limit.
pub const MAX_BOOKMARKS: usize = 256;
/// Characters kept in a bookmark label.
pub const MAX_LABEL_CHARS: usize = 80;

/// One pinned line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    /// Absolute line (0 = oldest retained scrollback line).
    pub line: usize,
    /// Optional user label, sanitized; empty = unlabelled.
    pub label: String,
}

/// Sanitize a label for display: strip controls, bidi
/// overrides/isolates and zero-width marks (a label must read
/// the way it renders), collapse whitespace, cap length.
pub fn sanitize_label(label: &str) -> String {
    let mut out = String::new();
    let mut last_space = true; // also trims leading space
                               // Bounded examined input (proof14 late audit).
    for c in label.chars().take(4096) {
        // Build a little past the cap so the cluster-safe
        // truncation below can drop a whole flag/ZWJ
        // cluster instead of keeping half of it (proof22).
        if out.chars().count() >= MAX_LABEL_CHARS + 16 {
            break;
        }
        let hidden = c.is_control() || crate::proof3::is_spoof_format(c);
        if hidden {
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(c);
        last_space = false;
    }
    crate::width::truncate_chars_cluster_safe(out.trim_end(), MAX_LABEL_CHARS).to_string()
}

/// A tab's bookmarks, kept sorted by line with at most one
/// bookmark per line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkSet {
    marks: Vec<Bookmark>,
}

impl BookmarkSet {
    pub fn new() -> BookmarkSet {
        BookmarkSet::default()
    }

    pub fn len(&self) -> usize {
        self.marks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Bookmark> {
        self.marks.iter()
    }

    pub fn get(&self, line: usize) -> Option<&Bookmark> {
        self.marks
            .binary_search_by_key(&line, |b| b.line)
            .ok()
            .map(|i| &self.marks[i])
    }

    pub fn contains(&self, line: usize) -> bool {
        self.get(line).is_some()
    }

    /// Add or replace the bookmark at `line`. Returns false
    /// (changing nothing) when the set is at capacity and
    /// `line` is new; replacing an existing line's label
    /// always succeeds.
    pub fn set(&mut self, line: usize, label: &str) -> bool {
        match self.marks.binary_search_by_key(&line, |b| b.line) {
            Ok(i) => {
                self.marks[i].label = sanitize_label(label);
                true
            }
            Err(i) => {
                if self.marks.len() >= MAX_BOOKMARKS {
                    return false;
                }
                self.marks.insert(
                    i,
                    Bookmark {
                        line,
                        label: sanitize_label(label),
                    },
                );
                true
            }
        }
    }

    /// Remove the bookmark at `line`; returns it if present.
    pub fn remove(&mut self, line: usize) -> Option<Bookmark> {
        let i = self.marks.binary_search_by_key(&line, |b| b.line).ok()?;
        Some(self.marks.remove(i))
    }

    /// Toggle: remove if present (returns `None`), else add
    /// with `label` (returns the bookmark). At capacity a
    /// toggle-on is refused and returns `None` — callers that
    /// must distinguish "removed" from "refused" check
    /// [`Self::contains`] first, or use [`Self::set`].
    pub fn toggle(&mut self, line: usize, label: &str) -> Option<Bookmark> {
        if self.contains(line) {
            self.remove(line);
            None
        } else if self.set(line, label) {
            self.get(line).cloned()
        } else {
            None
        }
    }

    pub fn clear(&mut self) {
        self.marks.clear();
    }

    /// Next bookmark strictly after `line`, wrapping to the
    /// first. `None` when empty. Strictness is what makes
    /// repeated "next" presses walk the set instead of
    /// sticking on the current one.
    pub fn next_after(&self, line: usize) -> Option<&Bookmark> {
        if self.marks.is_empty() {
            return None;
        }
        match self.marks.binary_search_by_key(&line, |b| b.line) {
            Ok(i) => Some(&self.marks[(i + 1) % self.marks.len()]),
            Err(i) => Some(&self.marks[i % self.marks.len()]),
        }
    }

    /// Previous bookmark strictly before `line`, wrapping to
    /// the last. `None` when empty.
    pub fn prev_before(&self, line: usize) -> Option<&Bookmark> {
        if self.marks.is_empty() {
            return None;
        }
        match self.marks.binary_search_by_key(&line, |b| b.line) {
            Ok(0) | Err(0) => self.marks.last(),
            Ok(i) | Err(i) => Some(&self.marks[i - 1]),
        }
    }

    /// The scrollback dropped its oldest `dropped` lines:
    /// bookmarks on dropped lines are gone (their output is
    /// gone), the rest shift down by `dropped`. Returns how
    /// many bookmarks were pruned, so the UI can say so
    /// instead of letting them vanish silently.
    pub fn on_lines_dropped(&mut self, dropped: usize) -> usize {
        if dropped == 0 {
            return 0;
        }
        let before = self.marks.len();
        self.marks.retain_mut(|b| {
            if b.line < dropped {
                false
            } else {
                b.line -= dropped;
                true
            }
        });
        before - self.marks.len()
    }

    /// Drop bookmarks at or past `total_lines` (the tab was
    /// cleared / resized / restored shorter than the marks
    /// remember). Returns how many were pruned.
    pub fn prune_beyond(&mut self, total_lines: usize) -> usize {
        let before = self.marks.len();
        self.marks.retain(|b| b.line < total_lines);
        before - self.marks.len()
    }

    /// Bookmarks in `[start, end)` — the visible window's
    /// gutter marks, without scanning the whole set per frame
    /// beyond the binary searches.
    pub fn in_range(&self, start: usize, end: usize) -> &[Bookmark] {
        if start >= end {
            return &[];
        }
        let lo = self
            .marks
            .binary_search_by_key(&start, |b| b.line)
            .unwrap_or_else(|i| i);
        let hi = self
            .marks
            .binary_search_by_key(&end, |b| b.line)
            .unwrap_or_else(|i| i);
        if lo >= hi {
            &[]
        } else {
            &self.marks[lo..hi]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_with(lines: &[usize]) -> BookmarkSet {
        let mut s = BookmarkSet::new();
        for &l in lines {
            assert!(s.set(l, ""));
        }
        s
    }

    #[test]
    fn sorted_unique_and_label_replace() {
        let mut s = BookmarkSet::new();
        assert!(s.set(50, "later"));
        assert!(s.set(10, "early"));
        assert!(s.set(50, "renamed"));
        assert_eq!(s.len(), 2);
        assert_eq!(s.get(50).unwrap().label, "renamed");
        let order: Vec<usize> = s.iter().map(|b| b.line).collect();
        assert_eq!(order, vec![10, 50]);
        assert!(s.contains(10));
        assert!(!s.contains(11));
    }

    #[test]
    fn toggle_on_off() {
        let mut s = BookmarkSet::new();
        assert_eq!(s.toggle(7, "x").unwrap().line, 7);
        assert!(s.toggle(7, "x").is_none());
        assert!(s.is_empty());
    }

    #[test]
    fn navigation_wraps_and_is_strict() {
        let s = set_with(&[10, 20, 30]);
        assert_eq!(s.next_after(10).unwrap().line, 20);
        assert_eq!(s.next_after(15).unwrap().line, 20);
        assert_eq!(s.next_after(30).unwrap().line, 10);
        assert_eq!(s.next_after(usize::MAX).unwrap().line, 10);
        assert_eq!(s.prev_before(30).unwrap().line, 20);
        assert_eq!(s.prev_before(25).unwrap().line, 20);
        assert_eq!(s.prev_before(10).unwrap().line, 30);
        assert_eq!(s.prev_before(0).unwrap().line, 30);
        assert!(BookmarkSet::new().next_after(0).is_none());
        assert!(BookmarkSet::new().prev_before(0).is_none());
    }

    #[test]
    fn lines_dropped_shifts_and_prunes() {
        let mut s = set_with(&[0, 5, 10, 100]);
        assert_eq!(s.on_lines_dropped(10), 2);
        let order: Vec<usize> = s.iter().map(|b| b.line).collect();
        assert_eq!(order, vec![0, 90]);
        assert_eq!(s.on_lines_dropped(0), 0);
        assert_eq!(s.on_lines_dropped(usize::MAX), 2);
        assert!(s.is_empty());
    }

    #[test]
    fn prune_beyond_and_range() {
        let mut s = set_with(&[0, 10, 20, 30]);
        assert_eq!(s.in_range(10, 30).len(), 2);
        assert_eq!(s.in_range(11, 19).len(), 0);
        assert_eq!(s.in_range(30, 10).len(), 0);
        assert_eq!(s.prune_beyond(20), 2);
        assert_eq!(s.len(), 2);
        assert_eq!(s.prune_beyond(0), 2);
    }

    #[test]
    fn capacity_refuses_new_but_allows_replace() {
        let mut s = BookmarkSet::new();
        for l in 0..MAX_BOOKMARKS {
            assert!(s.set(l, ""));
        }
        assert!(!s.set(MAX_BOOKMARKS + 1, ""));
        assert!(s.set(0, "still ok"));
        assert_eq!(s.get(0).unwrap().label, "still ok");
        assert!(s.toggle(MAX_BOOKMARKS + 5, "").is_none());
        assert_eq!(s.len(), MAX_BOOKMARKS);
    }

    #[test]
    fn labels_are_sanitized() {
        assert_eq!(
            sanitize_label("  build\u{1b}[31m  failed \n"),
            "build[31m failed"
        );
        assert_eq!(sanitize_label("a\u{202e}b\u{200b}c"), "abc");
        assert_eq!(sanitize_label("\u{0}\u{7}"), "");
        let long = "é".repeat(200);
        assert_eq!(sanitize_label(&long).chars().count(), MAX_LABEL_CHARS);
    }
}
