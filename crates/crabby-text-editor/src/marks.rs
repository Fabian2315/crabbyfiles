//! Bookmarks and jump history (Leap-5): the navigation
//! state a Notepad/VS Code-class editor keeps per document —
//! toggleable line bookmarks with labels, next/previous
//! cycling, and a back/forward jump history — as pure models
//! the view can drive. Both track line edits so marks move
//! with the text instead of pointing at whatever line now
//! happens to have their number.
//!
//! Edit tracking contract: the host reports each edit as
//! `(start_line, removed_lines, inserted_lines)` (the line
//! span replaced). Marks before the span stay, marks after
//! shift by the delta, and marks inside a removed span
//! collapse to `start_line` (bookmarks dedupe; history keeps
//! its entries). This is the same approximation every
//! line-based editor makes — it never invents a position
//! outside the document.

/// Cap on bookmarks per document.
pub const MAX_BOOKMARKS: usize = 1_024;
/// Cap on a bookmark label in chars.
pub const MAX_BOOKMARK_LABEL_CHARS: usize = 80;
/// Cap on jump-history entries.
pub const MAX_JUMP_HISTORY: usize = 256;

fn sanitise_label(label: &str) -> String {
    // Bound the scan before filtering: `.filter(..).take(80)`
    // scanned an unbounded hostile prefix looking for 80
    // keepers (proof11).
    // Trim before the cap: leading whitespace consumed the
    // whole 80-char budget and stored an empty label
    // (proof13). The scan stays bounded (proof11).
    label
        .chars()
        .take(MAX_BOOKMARK_LABEL_CHARS * 16)
        .filter(|c| !crate::unicode_audit::is_display_hostile(*c))
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_BOOKMARK_LABEL_CHARS)
        .collect()
}

fn shift_line(line: usize, start: usize, removed: usize, inserted: usize) -> usize {
    if line < start {
        line
    } else if line < start.saturating_add(removed) {
        // Inside the removed span: collapse to its start
        // (or the first inserted line, same thing).
        start
    } else {
        line.saturating_sub(removed).saturating_add(inserted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bookmark {
    /// 0-based line.
    pub line: usize,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bookmarks {
    /// Sorted by line, at most one per line.
    marks: Vec<Bookmark>,
}

impl Bookmarks {
    pub fn new() -> Bookmarks {
        Bookmarks::default()
    }

    pub fn len(&self) -> usize {
        self.marks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }
    pub fn all(&self) -> &[Bookmark] {
        &self.marks
    }
    pub fn lines(&self) -> Vec<usize> {
        self.marks.iter().map(|m| m.line).collect()
    }
    pub fn contains(&self, line: usize) -> bool {
        self.marks.binary_search_by_key(&line, |m| m.line).is_ok()
    }
    pub fn get(&self, line: usize) -> Option<&Bookmark> {
        self.marks
            .binary_search_by_key(&line, |m| m.line)
            .ok()
            .map(|i| &self.marks[i])
    }

    /// Add or relabel a bookmark. False when the cap is hit
    /// and this would be a new line.
    pub fn add(&mut self, line: usize, label: &str) -> bool {
        match self.marks.binary_search_by_key(&line, |m| m.line) {
            Ok(i) => {
                self.marks[i].label = sanitise_label(label);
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
                        label: sanitise_label(label),
                    },
                );
                true
            }
        }
    }

    pub fn remove(&mut self, line: usize) -> bool {
        match self.marks.binary_search_by_key(&line, |m| m.line) {
            Ok(i) => {
                self.marks.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Toggle a bookmark; returns true when it is now set.
    pub fn toggle(&mut self, line: usize, label: &str) -> bool {
        if self.contains(line) {
            self.remove(line);
            false
        } else {
            self.add(line, label)
        }
    }

    pub fn clear(&mut self) {
        self.marks.clear();
    }

    /// Next bookmark strictly after `line`, wrapping to the
    /// first when `wrap` is set.
    pub fn next(&self, line: usize, wrap: bool) -> Option<&Bookmark> {
        self.marks.iter().find(|m| m.line > line).or_else(|| {
            if wrap {
                self.marks.first()
            } else {
                None
            }
        })
    }

    /// Previous bookmark strictly before `line`, wrapping to
    /// the last when `wrap` is set.
    pub fn prev(&self, line: usize, wrap: bool) -> Option<&Bookmark> {
        self.marks.iter().rev().find(|m| m.line < line).or_else(|| {
            if wrap {
                self.marks.last()
            } else {
                None
            }
        })
    }

    /// Track an edit replacing `removed` lines at `start`
    /// with `inserted` lines. Bookmarks that collapse onto
    /// the same line dedupe (first label wins).
    pub fn apply_edit(&mut self, start: usize, removed: usize, inserted: usize) {
        for mark in &mut self.marks {
            mark.line = shift_line(mark.line, start, removed, inserted);
        }
        self.marks.sort_by_key(|m| m.line);
        self.marks.dedup_by_key(|m| m.line);
    }

    /// Drop bookmarks at or past `line_count` (document
    /// shrank under them); returns how many were dropped.
    pub fn clamp_to(&mut self, line_count: usize) -> usize {
        let before = self.marks.len();
        self.marks.retain(|m| m.line < line_count);
        before - self.marks.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JumpLocation {
    /// 0-based line.
    pub line: usize,
    /// 0-based column in chars.
    pub col: usize,
}

/// Back/forward navigation history (Alt+Left / Alt+Right).
/// Pushing after going back truncates the forward branch,
/// like a browser. Consecutive duplicates are not recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JumpHistory {
    entries: Vec<JumpLocation>,
    /// Index of the current entry; `entries.len()` when the
    /// caret has not jumped anywhere yet… in practice the
    /// host pushes the origin before the first jump, so
    /// `current` is the last pushed/visited location.
    cursor: Option<usize>,
}

impl JumpHistory {
    pub fn new() -> JumpHistory {
        JumpHistory::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn current(&self) -> Option<JumpLocation> {
        self.cursor.map(|i| self.entries[i])
    }
    pub fn can_back(&self) -> bool {
        self.cursor.is_some_and(|i| i > 0)
    }
    pub fn can_forward(&self) -> bool {
        self.cursor.is_some_and(|i| i + 1 < self.entries.len())
    }

    /// Record arriving at `location` (a jump target, or the
    /// origin before jumping). Returns false for a duplicate
    /// of the current entry.
    pub fn push(&mut self, location: JumpLocation) -> bool {
        if self.current() == Some(location) {
            return false;
        }
        if let Some(cursor) = self.cursor {
            self.entries.truncate(cursor + 1);
        }
        self.entries.push(location);
        if self.entries.len() > MAX_JUMP_HISTORY {
            let excess = self.entries.len() - MAX_JUMP_HISTORY;
            self.entries.drain(..excess);
        }
        self.cursor = Some(self.entries.len() - 1);
        true
    }

    pub fn back(&mut self) -> Option<JumpLocation> {
        let cursor = self.cursor?;
        if cursor == 0 {
            return None;
        }
        self.cursor = Some(cursor - 1);
        self.current()
    }

    pub fn forward(&mut self) -> Option<JumpLocation> {
        let cursor = self.cursor?;
        if cursor + 1 >= self.entries.len() {
            return None;
        }
        self.cursor = Some(cursor + 1);
        self.current()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.cursor = None;
    }

    /// Track an edit (same contract as [`Bookmarks::apply_edit`]).
    pub fn apply_edit(&mut self, start: usize, removed: usize, inserted: usize) {
        for entry in &mut self.entries {
            entry.line = shift_line(entry.line, start, removed, inserted);
        }
    }

    /// Drop entries at or past `line_count`, keeping the
    /// cursor on a surviving entry where possible.
    pub fn clamp_to(&mut self, line_count: usize) {
        let cursor = self.cursor;
        let mut kept: Vec<JumpLocation> = Vec::new();
        let mut new_cursor = None;
        let mut kept_before = 0usize;
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.line < line_count {
                if Some(i) == cursor {
                    new_cursor = Some(kept.len());
                }
                if cursor.is_some_and(|c| i < c) {
                    kept_before += 1;
                }
                kept.push(*entry);
            }
        }
        self.entries = kept;
        self.cursor = new_cursor.or_else(|| {
            // Cursor entry dropped: land on the nearest
            // surviving entry at or before it, never teleport
            // forward to a later entry (proof13). `kept_before`
            // counts survivors before the old cursor.
            if self.entries.is_empty() {
                None
            } else if kept_before > 0 {
                Some(kept_before - 1)
            } else {
                Some(0)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmark_toggle_cycle_and_labels() {
        let mut marks = Bookmarks::new();
        assert!(marks.toggle(10, "entry\npoint\u{7}"));
        assert!(marks.toggle(3, ""));
        assert!(marks.toggle(25, "exit"));
        assert_eq!(marks.lines(), vec![3, 10, 25]);
        assert_eq!(marks.get(10).unwrap().label, "entrypoint");
        assert!(!marks.toggle(10, ""));
        assert_eq!(marks.lines(), vec![3, 25]);
        assert_eq!(marks.next(3, false).unwrap().line, 25);
        assert_eq!(marks.next(25, false), None);
        assert_eq!(marks.next(25, true).unwrap().line, 3);
        assert_eq!(marks.prev(25, false).unwrap().line, 3);
        assert_eq!(marks.prev(3, true).unwrap().line, 25);
        // Relabel in place.
        assert!(marks.add(3, "start"));
        assert_eq!(marks.get(3).unwrap().label, "start");
        assert_eq!(marks.len(), 2);
    }

    #[test]
    fn bookmarks_track_edits() {
        let mut marks = Bookmarks::new();
        for line in [2, 5, 9, 14] {
            marks.add(line, "");
        }
        // Insert 3 lines at line 4: 2 stays, rest shift +3.
        marks.apply_edit(4, 0, 3);
        assert_eq!(marks.lines(), vec![2, 8, 12, 17]);
        // Delete lines 8..12 (4 lines) replaced by 1: the
        // bookmark at 8 collapses to 8, 12 -> 9, 17 -> 14.
        marks.apply_edit(8, 4, 1);
        assert_eq!(marks.lines(), vec![2, 8, 9, 14]);
        // Delete a span containing two bookmarks: they
        // collapse and dedupe.
        marks.apply_edit(8, 3, 0);
        assert_eq!(marks.lines(), vec![2, 8, 11]);
        assert_eq!(marks.clamp_to(10), 1);
        assert_eq!(marks.lines(), vec![2, 8]);
    }

    #[test]
    fn bookmark_cap() {
        let mut marks = Bookmarks::new();
        for line in 0..MAX_BOOKMARKS {
            assert!(marks.add(line, ""));
        }
        assert!(!marks.add(MAX_BOOKMARKS + 1, ""));
        // Relabelling at the cap still works.
        assert!(marks.add(0, "first"));
    }

    #[test]
    fn jump_history_back_forward_truncate() {
        let mut history = JumpHistory::new();
        assert!(!history.can_back());
        assert_eq!(history.back(), None);
        let at = |line| JumpLocation { line, col: 0 };
        assert!(history.push(at(0)));
        assert!(!history.push(at(0))); // duplicate
        history.push(at(40));
        history.push(at(12));
        assert_eq!(history.current(), Some(at(12)));
        assert_eq!(history.back(), Some(at(40)));
        assert_eq!(history.back(), Some(at(0)));
        assert_eq!(history.back(), None);
        assert!(history.can_forward());
        assert_eq!(history.forward(), Some(at(40)));
        // A new jump truncates the forward branch (12 is gone).
        history.push(at(99));
        assert!(!history.can_forward());
        assert_eq!(history.back(), Some(at(40)));
        assert_eq!(history.forward(), Some(at(99)));
    }

    #[test]
    fn jump_history_tracks_edits_and_caps() {
        let mut history = JumpHistory::new();
        for line in [1, 10, 20] {
            history.push(JumpLocation { line, col: 2 });
        }
        history.apply_edit(5, 0, 5);
        assert_eq!(history.back().unwrap().line, 15);
        assert_eq!(history.back().unwrap().line, 1);
        history.clamp_to(16);
        assert!(!history.can_forward() || history.forward().unwrap().line < 16);

        let mut history = JumpHistory::new();
        for line in 0..(MAX_JUMP_HISTORY + 50) {
            history.push(JumpLocation { line, col: 0 });
        }
        assert_eq!(history.len(), MAX_JUMP_HISTORY);
        assert_eq!(history.current().unwrap().line, MAX_JUMP_HISTORY + 49);
        // Oldest entries were dropped, back still works.
        assert!(history.back().is_some());
    }
    #[test]
    fn proof4_hostile_edit_counts_saturate() {
        let mut marks = Bookmarks::new();
        marks.add(5, "x");
        marks.apply_edit(0, 0, usize::MAX);
        assert_eq!(marks.all()[0].line, usize::MAX);
        let mut history = JumpHistory::new();
        history.push(JumpLocation { line: 5, col: 0 });
        history.apply_edit(0, 0, usize::MAX);
        assert_eq!(history.current().unwrap().line, usize::MAX);
    }
    #[test]
    fn proof9_bookmark_label_strips_format_spoofing() {
        assert_eq!(sanitise_label("a\u{202e}b\u{e0041}c"), "abc");
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_label_scan_bounded_before_filtering() {
        // Hostile chars are filtered, but the scan must be bounded:
        // valid text after a huge hostile prefix is not reached.
        let label = format!("{}hello", "\u{202e}".repeat(100_000));
        let mut marks = Bookmarks::new();
        assert!(marks.add(0, &label));
        assert_eq!(
            marks.get(0).unwrap().label,
            "",
            "unbounded scan reached text past hostile flood"
        );
        let mut marks = Bookmarks::new();
        assert!(marks.add(0, "  hello\u{202e}world  "));
        assert_eq!(marks.get(0).unwrap().label, "helloworld");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_jump_clamp_cursor_stays_at_or_before() {
        let mut history = JumpHistory::new();
        for line in [5, 100, 6] {
            history.push(JumpLocation { line, col: 0 });
        }
        assert_eq!(history.back().unwrap().line, 100);
        history.clamp_to(50);
        assert_eq!(
            history.current().map(|l| l.line),
            Some(5),
            "cursor teleported to a later entry"
        );
    }
    #[test]
    fn proof13_label_cap_not_consumed_by_leading_space() {
        let mut marks = Bookmarks::new();
        assert!(marks.add(0, &format!("{}hello", " ".repeat(80))));
        assert_eq!(marks.get(0).unwrap().label, "hello");
    }
}
