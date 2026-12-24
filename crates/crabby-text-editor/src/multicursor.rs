//! Multi-cursor editing model (VS Code-style).
//!
//! The primary selection stays in [`Document::cursor`] /
//! [`Document::anchor`] so every existing single-cursor path keeps
//! working; [`MultiCursor`] holds the full selection set (primary
//! included) and syncs the primary back into the document after
//! each operation. Invariants, re-established by `normalize` after
//! every mutation:
//! - selections are sorted by start offset, non-overlapping
//!   (overlapping selections merge, and an empty caret touching a
//!   selection edge is absorbed into it; two non-empty selections
//!   that merely touch — adjacent occurrences — stay separate),
//! - every offset sits on a char boundary inside the text,
//! - `primary` indexes a live selection, tracked by identity
//!   through sorting/merging/edits, never re-guessed from offsets.
//!
//! A multi-cursor edit is ONE undo step: the document snapshot is
//! taken once, before any of the per-cursor edits. Single typed
//! characters coalesce across keystrokes like single-cursor
//! typing; any cursor movement breaks the coalescing.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::{compute_folds, Document, EditKind};

/// Most selections in one cursor set. Occurrence selection
/// and session restore are capped here: an unbounded set
/// (every `a` in a multi-megabyte file) made every edit,
/// movement and paint pass over the set quadratic-or-worse
/// and could allocate without bound.
pub const MAX_SELECTIONS: usize = 8192;
/// Largest document a multi-cursor edit may produce.
/// Inserting a large paste at thousands of cursors is an
/// allocation multiplier; past this the edit is a no-op
/// rather than an out-of-memory abort.
pub const MAX_MULTI_EDIT_RESULT_BYTES: usize = 64 * 1024 * 1024;
/// Most indent bytes Enter copies per cursor.
const MAX_COPIED_INDENT: usize = 1024;

/// One cursor + its selection anchor (byte offsets, char boundaries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub anchor: usize,
    pub head: usize,
}

impl Selection {
    pub fn caret(at: usize) -> Selection {
        Selection {
            anchor: at,
            head: at,
        }
    }
    pub fn range(&self) -> (usize, usize) {
        (self.anchor.min(self.head), self.anchor.max(self.head))
    }
    pub fn is_empty(&self) -> bool {
        self.anchor == self.head
    }
}

#[derive(Clone, Debug)]
pub struct MultiCursor {
    sels: Vec<Selection>,
    primary: usize,
    /// Per-cursor goal column (chars) for vertical movement,
    /// parallel to `sels`: a cursor clamped by a short line
    /// returns to its column on the next long line, like the
    /// single-cursor `goal_col`. Reset by horizontal movement
    /// and edits.
    goal_cols: Vec<Option<usize>>,
}

impl MultiCursor {
    pub fn single(anchor: usize, head: usize) -> MultiCursor {
        MultiCursor {
            sels: vec![Selection { anchor, head }],
            primary: 0,
            goal_cols: vec![None],
        }
    }

    /// Seed from the document's current single selection.
    pub fn from_doc(doc: &Document) -> MultiCursor {
        MultiCursor {
            sels: vec![Selection {
                anchor: doc.anchor,
                head: doc.cursor,
            }],
            primary: 0,
            goal_cols: vec![None],
        }
    }

    pub fn count(&self) -> usize {
        self.sels.len()
    }

    pub fn is_multi(&self) -> bool {
        self.sels.len() > 1
    }

    pub fn selections(&self) -> &[Selection] {
        &self.sels
    }

    pub fn primary(&self) -> Selection {
        self.sels[self.primary]
    }

    pub fn primary_index(&self) -> usize {
        self.primary
    }

    /// Drop every cursor except the primary (Esc). The primary
    /// selection itself (not just a caret) survives.
    pub fn collapse(&mut self, doc: &mut Document) {
        self.normalize(doc);
        let p = self.primary();
        let goal = self.goal_cols.get(self.primary).copied().flatten();
        self.sels = vec![p];
        self.goal_cols = vec![goal];
        self.primary = 0;
        doc.break_coalesce();
        self.sync(doc);
    }

    /// Restore a saved selection set (session restore):
    /// offsets clamp to char boundaries inside the current
    /// text and overlaps merge, so a set saved against a
    /// since-changed file degrades safely instead of pointing
    /// outside the document. Returns the restored count.
    pub fn restore(
        &mut self,
        doc: &mut Document,
        selections: &[(usize, usize)],
        primary: usize,
    ) -> usize {
        if selections.is_empty() {
            self.reseed(doc);
            return self.count();
        }
        // Cap the set, keeping the primary selection even when
        // it sits past the cap.
        let primary = primary.min(selections.len() - 1);
        let mut kept: Vec<(usize, usize)> =
            selections.iter().take(MAX_SELECTIONS).copied().collect();
        let primary = if primary >= MAX_SELECTIONS {
            kept[MAX_SELECTIONS - 1] = selections[primary];
            MAX_SELECTIONS - 1
        } else {
            primary
        };
        self.sels = kept
            .iter()
            .map(|&(anchor, head)| Selection { anchor, head })
            .collect();
        self.goal_cols = vec![None; self.sels.len()];
        self.primary = primary;
        self.normalize(doc);
        self.sync(doc);
        self.count()
    }

    /// Re-seed from the document after an outside action (click,
    /// find jump, undo) moved the single cursor.
    pub fn reseed(&mut self, doc: &Document) {
        *self = MultiCursor::from_doc(doc);
    }

    fn sync(&self, doc: &mut Document) {
        let p = self.primary();
        doc.cursor = p.head.min(doc.text.len());
        doc.anchor = p.anchor.min(doc.text.len());
    }

    /// Sort, clamp to char boundaries, merge overlaps. The
    /// primary selection and each goal column are carried by
    /// identity through the sort/merge (a merged selection is
    /// primary if any constituent was), so an edit that shifts
    /// every offset cannot silently move the primary to a
    /// different cursor.
    fn normalize(&mut self, doc: &Document) {
        if self.sels.len() > MAX_SELECTIONS {
            let primary = self.primary.min(self.sels.len() - 1);
            let mut kept: Vec<Selection> = self.sels.iter().take(MAX_SELECTIONS).copied().collect();
            let mut goals: Vec<Option<usize>> = self
                .goal_cols
                .iter()
                .take(MAX_SELECTIONS)
                .copied()
                .collect();
            goals.resize(MAX_SELECTIONS, None);
            if primary >= MAX_SELECTIONS {
                kept[MAX_SELECTIONS - 1] = self.sels[primary];
                goals[MAX_SELECTIONS - 1] = self.goal_cols.get(primary).copied().flatten();
                self.primary = MAX_SELECTIONS - 1;
            } else {
                self.primary = primary;
            }
            self.sels = kept;
            self.goal_cols = goals;
        }
        // (selection, is_primary, goal_col)
        let mut sels: Vec<(Selection, bool, Option<usize>)> = self
            .sels
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    Selection {
                        anchor: clamp_boundary(&doc.text, s.anchor),
                        head: clamp_boundary(&doc.text, s.head),
                    },
                    i == self.primary,
                    self.goal_cols.get(i).copied().flatten(),
                )
            })
            .collect();
        sels.sort_by_key(|(s, _, _)| (s.range().0, s.range().1));
        let mut merged: Vec<(Selection, bool, Option<usize>)> = Vec::with_capacity(sels.len());
        for (sel, is_primary, goal) in sels {
            match merged.last_mut() {
                Some((last, last_primary, last_goal))
                    if sel.range().0 < last.range().1
                        || (sel.range().0 == last.range().1
                            && (sel.is_empty() || last.is_empty())) =>
                {
                    // Overlap, duplicate caret, or a caret touching
                    // a selection edge: absorb. A caret absorbed
                    // into a selection keeps the selection (and its
                    // direction) so typing replaces it exactly
                    // once; two non-empty selections that merely
                    // touch stay separate (adjacent occurrences).
                    if last.is_empty() && !sel.is_empty() {
                        *last = sel;
                    } else if !sel.is_empty() {
                        let start = last.range().0;
                        let end = last.range().1.max(sel.range().1);
                        *last = Selection {
                            anchor: start,
                            head: end,
                        };
                    }
                    if is_primary {
                        *last_primary = true;
                        *last_goal = goal.or(*last_goal);
                    }
                }
                _ => merged.push((sel, is_primary, goal)),
            }
        }
        if merged.is_empty() {
            merged.push((Selection::caret(doc.cursor.min(doc.text.len())), true, None));
        }
        self.primary = merged
            .iter()
            .position(|(_, is_primary, _)| *is_primary)
            .unwrap_or(0);
        self.goal_cols = merged.iter().map(|(_, _, goal)| *goal).collect();
        self.sels = merged.into_iter().map(|(s, _, _)| s).collect();
    }

    /// Add a caret at `offset` (Alt+click), clamped to a char
    /// boundary inside the text. The new caret becomes primary;
    /// adding one on an existing caret or on a selection edge
    /// merges instead of duplicating. Returns the new count.
    pub fn add_caret(&mut self, doc: &mut Document, offset: usize) -> usize {
        self.normalize(doc);
        if self.sels.len() >= MAX_SELECTIONS {
            self.sync(doc);
            return self.count();
        }
        self.sels
            .push(Selection::caret(clamp_boundary(&doc.text, offset)));
        self.goal_cols.push(None);
        self.primary = self.sels.len() - 1;
        self.normalize(doc);
        doc.break_coalesce();
        self.sync(doc);
        self.count()
    }

    /// Add a cursor one line above (`delta < 0`) or below
    /// (`delta > 0`; only the sign matters) the extreme cursor in
    /// that direction, same column (clamped to the target line,
    /// remembered as the goal column). This is Ctrl+Alt+Up/Down.
    /// Returns false for `delta == 0` and at the first/last line.
    /// A single-line base selection spawns a selection over the
    /// same columns (direction preserved, clamped per column);
    /// a multi-line base spawns a caret at its head column.
    pub fn add_cursor_vertical(&mut self, doc: &mut Document, delta: isize) -> bool {
        self.normalize(doc);
        if delta == 0 || self.sels.len() >= MAX_SELECTIONS {
            self.sync(doc);
            return false;
        }
        let delta = delta.signum();
        let base = if delta < 0 {
            *self.sels.first().unwrap()
        } else {
            *self.sels.last().unwrap()
        };
        let (line, col) = doc.line_col(base.head);
        let target = line as isize + delta;
        if target < 0 || target as usize >= doc.line_count() {
            self.sync(doc);
            return false;
        }
        let target = target as usize;
        let (s, e) = base.range();
        let (sl, start_col) = doc.line_col(s);
        let (el, end_col) = doc.line_col(e);
        let sel = if !base.is_empty() && sl == el {
            let start = doc.offset_of(target, start_col);
            let end = doc.offset_of(target, end_col);
            if base.anchor <= base.head {
                Selection {
                    anchor: start,
                    head: end,
                }
            } else {
                Selection {
                    anchor: end,
                    head: start,
                }
            }
        } else {
            Selection::caret(doc.offset_of(target, col))
        };
        self.sels.push(sel);
        self.goal_cols.push(Some(col));
        self.primary = self.sels.len() - 1;
        self.normalize(doc);
        doc.break_coalesce();
        self.sync(doc);
        true
    }

    /// Ctrl+D: select the word under the primary cursor if nothing
    /// is selected, else add the next occurrence of the selected
    /// text (wrapping) as a new selection. Occurrences overlapping
    /// an existing selection are skipped, so `"aa"` in `"aaa"` has
    /// no second occurrence to add. Multi-line selections work:
    /// the needle may span lines, and overlapping candidates are
    /// skipped the same way. Returns false when every occurrence
    /// is already selected.
    pub fn add_next_occurrence(&mut self, doc: &mut Document) -> bool {
        self.normalize(doc);
        if self.sels.len() >= MAX_SELECTIONS {
            self.sync(doc);
            return false;
        }
        let p = self.primary();
        if p.is_empty() {
            doc.select_word_at(p.head);
            if doc.has_selection() {
                self.sels[self.primary] = Selection {
                    anchor: doc.anchor,
                    head: doc.cursor,
                };
                self.normalize(doc);
                self.sync(doc);
                return true;
            }
            self.sync(doc);
            return false;
        }
        let (s, e) = p.range();
        let needle = doc.text[s..e].to_string();
        if needle.is_empty() {
            self.sync(doc);
            return false;
        }
        // Taken ranges are sorted (normalize). Candidates are
        // streamed in two passes -- after the last selection,
        // then wrapping -- instead of collecting every
        // occurrence into a Vec and testing each against every
        // selection, which was quadratic in occurrence count.
        let taken: Vec<(usize, usize)> = self.sels.iter().map(|s| s.range()).collect();
        let last_end = taken.iter().map(|&(_, e)| e).max().unwrap_or(e);
        let overlaps = |a: usize, b: usize| -> bool {
            // First taken range ending after `a` is the only
            // one that can overlap [a, b) from the left; check
            // it and its successor.
            let idx = taken.partition_point(|&(_, te)| te <= a);
            taken[idx..]
                .iter()
                .take(2)
                .any(|&(ts, te)| a < te && ts < b)
        };
        // KMP candidate stream per pass: restarting find()
        // after each overlapping candidate re-preprocessed a
        // long needle per candidate.
        for (from, until) in [(last_end, doc.text.len()), (0, last_end)] {
            let mut found: Option<usize> = None;
            crate::for_each_kmp_match(&doc.text, &needle, &mut |a| {
                if a < from {
                    return true;
                }
                if a >= until {
                    return false;
                }
                if !overlaps(a, a + needle.len()) {
                    found = Some(a);
                    return false;
                }
                true
            });
            if let Some(a) = found {
                self.sels.push(Selection {
                    anchor: a,
                    head: a + needle.len(),
                });
                self.goal_cols.push(None);
                self.primary = self.sels.len() - 1;
                self.normalize(doc);
                doc.break_coalesce();
                self.sync(doc);
                return true;
            }
        }
        self.sync(doc);
        false
    }

    /// Ctrl+Shift+L: select every occurrence of the primary
    /// selection (or word under cursor), replacing any existing
    /// cursor set; the original selection stays primary.
    /// Occurrences are non-overlapping, left to right; adjacent
    /// occurrences stay separate selections. The selection may
    /// span lines. Returns the total count. When there are
    /// more occurrences than [`MAX_SELECTIONS`], the current
    /// set is left untouched (returning its count) rather
    /// than building an unbounded set or silently selecting
    /// a prefix that loses the primary.
    pub fn select_all_occurrences(&mut self, doc: &mut Document) -> usize {
        self.normalize(doc);
        let p = self.primary();
        if p.is_empty() {
            doc.select_word_at(p.head);
            if !doc.has_selection() {
                self.sync(doc);
                return self.count();
            }
            self.sels[self.primary] = Selection {
                anchor: doc.anchor,
                head: doc.cursor,
            };
            self.normalize(doc);
        }
        let (s, e) = self.primary().range();
        let needle = doc.text[s..e].to_string();
        if needle.is_empty() {
            self.sync(doc);
            return self.count();
        }
        // Anchored at the primary occurrence (proof23): a
        // primary selection off the greedy scan grid
        // (`aa` at offset 1 in `aaa`) was silently replaced
        // by the grid occurrence at 0, discarding the
        // user's actual selection. Occurrences before the
        // primary must end at or before it, occurrences
        // after start at or after its end, and the primary
        // itself is always in the set. Past MAX_SELECTIONS
        // the capped set is selected (primary slot
        // reserved) instead of abandoning the operation.
        let mut sels = Vec::new();
        let mut from = 0;
        while sels.len() + 1 < MAX_SELECTIONS {
            let Some(rel) = doc.text[from..s].find(&needle) else {
                break;
            };
            let a = from + rel;
            sels.push(Selection {
                anchor: a,
                head: a + needle.len(),
            });
            from = a + needle.len().max(1);
        }
        let primary_at = sels.len();
        sels.push(self.primary());
        let mut from = e;
        while sels.len() < MAX_SELECTIONS {
            let Some(rel) = doc.text[from..].find(&needle) else {
                break;
            };
            let a = from + rel;
            sels.push(Selection {
                anchor: a,
                head: a + needle.len(),
            });
            from = a + needle.len().max(1);
        }
        self.primary = primary_at;
        self.goal_cols = vec![None; sels.len()];
        self.sels = sels;
        self.normalize(doc);
        doc.break_coalesce();
        self.sync(doc);
        self.count()
    }

    /// Insert `text` at every cursor, replacing selections. One
    /// undo step (single typed characters coalesce with the
    /// previous keystroke, like single-cursor typing). Cursors
    /// land after the inserted text. Empty text is a no-op that
    /// keeps the selections.
    pub fn insert(&mut self, doc: &mut Document, text: &str) {
        // Normalize at entry like every sibling operation, so a
        // hostile/stale selection set is clamped before any
        // slicing rather than relying on edit_all's internals.
        self.normalize(doc);
        if text.is_empty() {
            self.sync(doc);
            return;
        }
        let kind = if !text.contains('\n') && text.chars().count() == 1 {
            EditKind::Typing
        } else {
            EditKind::Other
        };
        // Borrowed, not cloned per cursor; edit_all enforces
        // the result-size cap before rebuilding.
        self.edit_all(doc, kind, |_, _| Cow::Borrowed(text));
    }

    /// Enter at every cursor: newline plus each cursor line's
    /// indent (and one extra level after `{`/`[`/`(`/`:`),
    /// mirroring single-cursor `Document::insert_newline` per
    /// cursor instead of inserting a bare newline. Indents are
    /// read from the pre-edit text, so cursors on later lines
    /// are not shifted by earlier cursors' newlines. One undo
    /// step; selections are replaced like typing.
    pub fn insert_newline(&mut self, doc: &mut Document) {
        self.normalize(doc);
        // One forward scan over the pre-edit text: resolving
        // each cursor's line with line_col/line_range rescanned
        // the document per cursor (quadratic), and copying a
        // whole line's indent per cursor amplified a
        // pathological indent. Indent copies are capped.
        let mut replacements: Vec<String> = Vec::with_capacity(self.sels.len());
        let mut scan = 0usize;
        let mut line_start = 0usize;
        let mut last_non_ws: Option<char> = None;
        let mut indent_cache: Option<(usize, String)> = None;
        for sel in &self.sels {
            let start = sel.range().0;
            for (off, ch) in doc.text[scan..start].char_indices() {
                if ch == '\n' {
                    line_start = scan + off + 1;
                    last_non_ws = None;
                } else if !ch.is_whitespace() {
                    last_non_ws = Some(ch);
                }
            }
            scan = start;
            let indent = match &indent_cache {
                Some((cached_start, indent)) if *cached_start == line_start => indent.clone(),
                _ => {
                    let indent: String = doc.text[line_start..]
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .take(MAX_COPIED_INDENT)
                        .collect();
                    indent_cache = Some((line_start, indent.clone()));
                    indent
                }
            };
            let extra = if matches!(last_non_ws, Some('{' | '[' | '(' | ':')) {
                "    "
            } else {
                ""
            };
            replacements.push(format!("\n{indent}{extra}"));
        }
        self.edit_all(doc, EditKind::Other, |i, _| {
            Cow::Owned(replacements.get(i).cloned().unwrap_or_else(|| "\n".into()))
        });
    }

    /// Backspace at every cursor: delete the selection, or the char
    /// before an empty caret. One undo step.
    pub fn backspace(&mut self, doc: &mut Document) {
        self.normalize(doc);
        // Expand empty carets to cover the preceding char first so
        // the shared edit path (and its overlap merge) applies.
        for sel in &mut self.sels {
            if sel.is_empty() && sel.head > 0 {
                let prev = prev_boundary(&doc.text, sel.head);
                sel.anchor = prev;
            }
        }
        self.normalize(doc);
        self.edit_all(doc, EditKind::Other, |_, _| Cow::Borrowed(""));
    }

    /// Delete-forward at every cursor. One undo step.
    pub fn delete_forward(&mut self, doc: &mut Document) {
        self.normalize(doc);
        for sel in &mut self.sels {
            if sel.is_empty() && sel.head < doc.text.len() {
                sel.head = next_boundary(&doc.text, sel.head);
            }
        }
        self.normalize(doc);
        self.edit_all(doc, EditKind::Other, |_, _| Cow::Borrowed(""));
    }

    /// Shared multi-edit: `replacement(index, selected_text)` per
    /// selection, applied in one rebuild so offsets never drift.
    /// A rebuild that changes nothing and replaces no selection
    /// (backspace with every caret at offset 0, delete-forward
    /// with every caret at EOF) takes no snapshot and leaves the
    /// dirty flag alone.
    fn edit_all<'a, F: FnMut(usize, &str) -> Cow<'a, str>>(
        &mut self,
        doc: &mut Document,
        kind: EditKind,
        mut replacement: F,
    ) {
        self.normalize(doc);
        // Nothing to do if every selection is empty and the
        // replacement is empty (backspace at offset 0 everywhere).
        let any_range = self.sels.iter().any(|s| !s.is_empty());
        // Collect replacements first and budget the result:
        // building straight into a String let a large paste at
        // thousands of cursors attempt an unbounded allocation.
        let replacements: Vec<Cow<'a, str>> = self
            .sels
            .iter()
            .enumerate()
            .map(|(i, sel)| {
                let (s, e) = sel.range();
                replacement(i, &doc.text[s..e])
            })
            .collect();
        let selected_bytes: usize = self.sels.iter().map(|s| s.range().1 - s.range().0).sum();
        let replacement_bytes: usize = replacements.iter().map(|r| r.len()).sum();
        let result_len = doc
            .text
            .len()
            .saturating_sub(selected_bytes)
            .saturating_add(replacement_bytes);
        if result_len > MAX_MULTI_EDIT_RESULT_BYTES {
            self.sync(doc);
            return;
        }
        let mut out = String::with_capacity(result_len);
        let mut new_sels = Vec::with_capacity(self.sels.len());
        let mut pos = 0usize;
        for (sel, rep) in self.sels.iter().zip(&replacements) {
            let (s, e) = sel.range();
            out.push_str(&doc.text[pos..s]);
            let head = out.len() + rep.len();
            out.push_str(rep);
            new_sels.push(Selection::caret(head));
            pos = e;
        }
        out.push_str(&doc.text[pos..]);
        if out == doc.text && !any_range {
            self.sync(doc);
            return;
        }
        doc.snapshot(kind);
        doc.text = out;
        doc.dirty = true;
        doc.goal_col = None;
        self.goal_cols = vec![None; new_sels.len()];
        self.sels = new_sels;
        self.normalize(doc);
        self.sync(doc);
    }

    /// Move every cursor left/right by one grapheme cluster,
    /// collapsing selections to their edge first (like
    /// single-cursor arrows). Extending a head into a
    /// neighbouring selection merges the two; collapsing two
    /// selections onto one caret merges them.
    pub fn move_horizontal(&mut self, doc: &mut Document, delta: isize, extend: bool) {
        self.normalize(doc);
        if delta == 0 {
            // Zero is a no-op (as in move_vertical), not a
            // step right / collapse to the selection end.
            self.sync(doc);
            return;
        }
        for sel in &mut self.sels {
            if extend {
                sel.head = step_boundary(&doc.text, sel.head, delta);
            } else if !sel.is_empty() {
                let (s, e) = sel.range();
                *sel = Selection::caret(if delta < 0 { s } else { e });
            } else {
                *sel = Selection::caret(step_boundary(&doc.text, sel.head, delta));
            }
        }
        self.goal_cols.iter_mut().for_each(|g| *g = None);
        self.normalize(doc);
        doc.break_coalesce();
        doc.goal_col = None;
        self.sync(doc);
    }

    /// Move every cursor up/down by `delta` lines, mirroring
    /// single-cursor vertical movement: each head keeps its goal
    /// column (clamped to short lines, restored on long ones),
    /// collapsed folds are stepped over so no cursor lands on a
    /// hidden line, and without `extend` each selection collapses
    /// to its moved head. Cursors converging on one offset merge.
    pub fn move_vertical(&mut self, doc: &mut Document, delta: isize, extend: bool) {
        self.normalize(doc);
        if delta == 0 {
            self.sync(doc);
            return;
        }
        // Index lines once: line_col/offset_of/line_count and
        // visible_step each rescanned the document (or rebuilt
        // the visible-line list) per cursor, so moving a large
        // cursor set was quadratic in document size.
        let mut line_starts = vec![0usize];
        line_starts.extend(
            doc.text
                .bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| i + 1),
        );
        let total_lines = line_starts.len();
        let line_of =
            |offset: usize| -> usize { line_starts.partition_point(|&start| start <= offset) - 1 };
        let visible: Option<Vec<usize>> = if doc.folds.collapsed_count() > 0 {
            let folds = compute_folds(doc);
            Some(doc.folds.visible_lines(&folds, total_lines))
        } else {
            None
        };
        // Goal columns in one forward scan over heads sorted
        // by offset: counting from the line start per cursor
        // is quadratic when many cursors share a long line.
        let mut cols = vec![0usize; self.sels.len()];
        {
            let mut order: Vec<usize> = (0..self.sels.len()).collect();
            order.sort_by_key(|&i| self.sels[i].head);
            let (mut pos, mut col) = (0usize, 0usize);
            for i in order {
                let head = self.sels[i].head;
                for ch in doc.text[pos..head].chars() {
                    if ch == '\n' {
                        col = 0;
                    } else {
                        col += 1;
                    }
                }
                pos = head;
                cols[i] = col;
            }
        }
        let mut offset_cache: HashMap<(usize, usize), usize> = HashMap::new();
        for (i, sel) in self.sels.iter_mut().enumerate() {
            let line = line_of(sel.head);
            let col = cols[i];
            let goal = self.goal_cols.get(i).copied().flatten().unwrap_or(col);
            let target = match &visible {
                Some(vis) => {
                    if vis.is_empty() {
                        0
                    } else {
                        let idx = match vis.binary_search(&line) {
                            Ok(i) => i as isize,
                            Err(i) => i as isize - 1,
                        };
                        let idx = idx.saturating_add(delta).clamp(0, vis.len() as isize - 1);
                        vis[idx as usize]
                    }
                }
                None => (line as isize)
                    .saturating_add(delta)
                    .clamp(0, total_lines as isize - 1) as usize,
            };
            let offset = *offset_cache.entry((target, goal)).or_insert_with(|| {
                let start = line_starts[target];
                let end = line_starts
                    .get(target + 1)
                    .map(|next| next - 1)
                    .unwrap_or(doc.text.len());
                let mut off = start;
                for ch in doc.text[start..end].chars().take(goal) {
                    off += ch.len_utf8();
                }
                off
            });
            sel.head = offset;
            if !extend {
                sel.anchor = offset;
            }
            if let Some(slot) = self.goal_cols.get_mut(i) {
                *slot = Some(goal);
            }
        }
        self.normalize(doc);
        doc.break_coalesce();
        doc.goal_col = self.goal_cols.get(self.primary).copied().flatten();
        self.sync(doc);
    }
}

fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut o = offset.min(text.len());
    while o > 0 && !text.is_char_boundary(o) {
        o -= 1;
    }
    o
}

/// Multi-cursor horizontal steps are grapheme steps, like
/// single-cursor movement.
fn prev_boundary(text: &str, offset: usize) -> usize {
    crate::grapheme::prev_grapheme(text, offset)
}

fn next_boundary(text: &str, offset: usize) -> usize {
    crate::grapheme::next_grapheme(text, offset)
}

fn step_boundary(text: &str, offset: usize, delta: isize) -> usize {
    if delta < 0 {
        prev_boundary(text, offset)
    } else {
        next_boundary(text, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(text: &str) -> Document {
        Document::from_path(PathBuf::from("t.rs"), text.to_string())
    }

    #[test]
    fn add_cursor_below_and_type_at_all() {
        let mut d = doc("alpha\nbeta\ngamma\n");
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert_eq!(mc.count(), 3);
        mc.insert(&mut d, "// ");
        assert_eq!(d.text, "// alpha\n// beta\n// gamma\n");
        assert_eq!(mc.count(), 3);
        // One undo restores everything.
        assert!(d.undo());
        assert_eq!(d.text, "alpha\nbeta\ngamma\n");
    }

    #[test]
    fn add_cursor_vertical_clamps_and_stops_at_edges() {
        let mut d = doc("long line here\nx\n");
        d.move_to(9, false); // col 9
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        // Clamped to end of "x".
        assert_eq!(mc.primary().head, 16);
        // Trailing newline means a third (empty) line exists; adding
        // below again lands there, and only then stops.
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert!(!mc.add_cursor_vertical(&mut d, 1));
        let mut d2 = doc("only\n");
        let mut mc2 = MultiCursor::from_doc(&d2);
        assert!(!mc2.add_cursor_vertical(&mut d2, -1));
    }

    #[test]
    fn ctrl_d_selects_word_then_next_occurrences() {
        let mut d = doc("crab crab crab\n");
        d.move_to(1, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_next_occurrence(&mut d)); // selects first "crab"
        assert_eq!(mc.count(), 1);
        assert!(mc.add_next_occurrence(&mut d));
        assert!(mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 3);
        assert!(!mc.add_next_occurrence(&mut d)); // all taken
        mc.insert(&mut d, "🦀");
        assert_eq!(d.text, "🦀 🦀 🦀\n");
    }

    #[test]
    fn select_all_occurrences_and_backspace() {
        let mut d = doc("foo bar foo baz foo");
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 3);
        mc.backspace(&mut d); // deletes the selections
        assert_eq!(d.text, " bar  baz ");
        assert_eq!(mc.count(), 3);
        mc.backspace(&mut d); // deletes char before each caret
        assert_eq!(d.text, " bar baz");
    }

    #[test]
    fn overlapping_selections_merge() {
        let mut d = doc("abcdefghij");
        d.move_to(2, false);
        d.move_to(6, true);
        let mut mc = MultiCursor::from_doc(&d);
        mc.sels.push(Selection { anchor: 4, head: 8 });
        mc.normalize(&d);
        assert_eq!(mc.count(), 1);
        assert_eq!(mc.primary().range(), (2, 8));
    }

    #[test]
    fn move_horizontal_collapses_and_extends() {
        let mut d = doc("abcd\nefgh\n");
        d.move_to(1, false);
        let mut mc = MultiCursor::from_doc(&d);
        mc.add_cursor_vertical(&mut d, 1);
        mc.move_horizontal(&mut d, 1, true);
        assert!(mc
            .selections()
            .iter()
            .all(|s| s.range().1 - s.range().0 == 1));
        mc.move_horizontal(&mut d, -1, false); // collapse to start
        assert!(mc.selections().iter().all(|s| s.is_empty()));
        mc.collapse(&mut d);
        assert_eq!(mc.count(), 1);
    }

    #[test]
    fn unicode_boundaries_respected() {
        let mut d = doc("é🦀x\né🦀x\n");
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert_eq!(mc.count(), 2);
        mc.delete_forward(&mut d);
        assert_eq!(d.text, "🦀x\n🦀x\n");
        // Caret 1 is at offset 0 (no-op); caret 2 sits at a line
        // start, so backspace joins the lines — VS Code behaviour.
        mc.backspace(&mut d);
        assert_eq!(d.text, "🦀x🦀x\n");
    }

    #[test]
    fn primary_identity_survives_offset_shifting_edit() {
        let mut d = doc("abcd efgh");
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        mc.add_caret(&mut d, 5);
        mc.add_caret(&mut d, 0); // duplicate: primary back to first
        assert_eq!(mc.primary_index(), 0);
        mc.insert(&mut d, "XYZ");
        assert_eq!(d.text, "XYZabcd XYZefgh");
        // Primary is still the first cursor, not re-guessed from
        // its old offset (0, which no new caret contains).
        assert_eq!(mc.primary_index(), 0);
        assert_eq!(mc.primary().head, 3);
        assert_eq!(d.cursor, 3);
        mc.backspace(&mut d);
        assert_eq!(d.text, "XYabcd XYefgh");
        assert_eq!(mc.primary().head, 2);
        assert_eq!(d.cursor, 2);
    }

    #[test]
    fn caret_on_selection_edge_is_absorbed_not_duplicated() {
        // Alt+click at either edge of a selection merges into it;
        // typing then replaces the selection exactly once.
        for edge in [2, 6] {
            let mut d = doc("abcdefghij");
            d.move_to(2, false);
            d.move_to(6, true);
            let mut mc = MultiCursor::from_doc(&d);
            assert_eq!(mc.add_caret(&mut d, edge), 1);
            assert_eq!(mc.primary().range(), (2, 6));
            mc.insert(&mut d, "X");
            assert_eq!(d.text, "abXghij");
        }
        // Reversed selection keeps its direction when absorbing.
        let mut d = doc("abcdefghij");
        d.move_to(6, false);
        d.move_to(2, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.add_caret(&mut d, 2), 1);
        assert_eq!((mc.primary().anchor, mc.primary().head), (6, 2));
        // But adjacent non-empty selections stay separate:
        // select-all on "foofoo" is two selections, typing gives
        // one replacement each, and backspace merges the carets
        // that land on the same offset.
        let mut d = doc("foofoo");
        d.move_to(0, false);
        d.move_to(3, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 2);
        mc.insert(&mut d, "X");
        assert_eq!(d.text, "XX");
        assert_eq!(mc.count(), 2);
        let mut d = doc("foofoo");
        d.move_to(0, false);
        d.move_to(3, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 2);
        mc.backspace(&mut d);
        assert_eq!(d.text, "");
        assert_eq!(mc.count(), 1);
    }

    #[test]
    fn add_next_occurrence_multibyte_exhaustion_does_not_panic() {
        let mut d = doc("é é");
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_next_occurrence(&mut d)); // selects first é
        assert!(mc.add_next_occurrence(&mut d)); // adds second é
        assert_eq!(mc.count(), 2);
        // Wrap-around scan must step char-wise, not byte-wise.
        assert!(!mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 2);
    }

    #[test]
    fn add_next_occurrence_skips_overlaps_and_wraps_to_gaps() {
        // "aa" in "aaa": the only other candidate overlaps.
        let mut d = doc("aaa");
        d.move_to(0, false);
        d.move_to(2, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(!mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 1);
        assert_eq!(mc.primary().range(), (0, 2));
        // "aa" in "aaaa": adjacent occurrence is fine, then done.
        let mut d = doc("aaaa");
        d.move_to(0, false);
        d.move_to(2, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 2);
        assert!(!mc.add_next_occurrence(&mut d));
        // Untaken occurrence between selections, primary first:
        // wrap-around must still find it.
        let mut d = doc("x x x x");
        d.move_to(0, false);
        d.move_to(1, true);
        let mut mc = MultiCursor::from_doc(&d);
        mc.sels.push(Selection { anchor: 6, head: 7 });
        mc.goal_cols.push(None);
        mc.normalize(&d);
        assert_eq!(mc.primary_index(), 0);
        assert!(mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 3);
        assert_eq!(mc.primary().range(), (2, 3));
    }

    #[test]
    fn occurrence_search_refuses_multiline_selection() {
        let mut d = doc("ab\nab\n");
        d.move_to(0, false);
        d.move_to(4, true); // "ab\na"
        let mut mc = MultiCursor::from_doc(&d);
        assert!(!mc.add_next_occurrence(&mut d));
        assert_eq!(mc.select_all_occurrences(&mut d), 1);
        assert_eq!(mc.primary().range(), (0, 4));
    }

    #[test]
    fn add_cursor_vertical_preserves_selection_columns() {
        // Cols 2..5 selected: the spawned selection covers cols
        // 2..5 on the next line, not head-col..head-col+width.
        let mut d = doc("abcdef\nabcdef\n");
        d.move_to(2, false);
        d.move_to(5, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert_eq!(mc.primary().range(), (9, 12));
        // Direction preserved for a reversed selection.
        let mut d = doc("abcdef\nabcdef\n");
        d.move_to(5, false);
        d.move_to(2, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert_eq!((mc.primary().anchor, mc.primary().head), (12, 9));
        // Columns are char columns, clamped per column on a short
        // line: cols 1..4 of "éééé" onto "xy" selects just "y".
        let mut d = doc("éééé\nxy\n");
        d.move_to(2, false);
        d.move_to(8, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        assert_eq!(mc.primary().range(), (10, 11));
        // delta == 0 adds nothing; only the sign matters.
        let mut d = doc("a\nb\nc\n");
        let mut mc = MultiCursor::from_doc(&d);
        assert!(!mc.add_cursor_vertical(&mut d, 0));
        assert_eq!(mc.count(), 1);
        assert!(mc.add_cursor_vertical(&mut d, 5));
        assert_eq!(d.line_col(mc.primary().head), (1, 0));
    }

    #[test]
    fn move_vertical_moves_all_and_keeps_goal_columns() {
        let mut d = doc("abcdef\nx\nabcdef\n");
        d.move_to(5, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1)); // clamped to "x" end
        assert_eq!(d.line_col(mc.primary().head), (1, 1));
        mc.move_vertical(&mut d, 1, false);
        // First cursor clamped on the short line, second restored
        // to column 5 from its goal column.
        let heads: Vec<(usize, usize)> =
            mc.selections().iter().map(|s| d.line_col(s.head)).collect();
        assert_eq!(heads, vec![(1, 1), (2, 5)]);
        mc.move_vertical(&mut d, -1, false);
        let heads: Vec<(usize, usize)> =
            mc.selections().iter().map(|s| d.line_col(s.head)).collect();
        assert_eq!(heads, vec![(0, 5), (1, 1)]);
        // Extending moves heads only; anchors stay.
        mc.move_vertical(&mut d, 1, true);
        assert!(mc.selections().iter().all(|s| !s.is_empty()));
        assert_eq!(d.line_col(mc.selections()[0].anchor), (0, 5));
        // Converging on the last line merges cursors.
        let mut d = doc("a\nb\n");
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        mc.move_vertical(&mut d, 1, false);
        mc.move_vertical(&mut d, 1, false);
        assert_eq!(mc.count(), 1);
        assert_eq!(d.line_col(mc.primary().head), (2, 0));
    }

    #[test]
    fn move_vertical_steps_over_collapsed_folds() {
        let mut d = doc("fn f() {\n    a();\n    b();\n}\nlast\n");
        let folds = crate::compute_folds(&d);
        let fold = *folds.iter().find(|f| f.start_line == 0).unwrap();
        assert!(d.folds.toggle_range(&fold));
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        let last = d.text.find("last").unwrap();
        mc.add_caret(&mut d, last);
        mc.move_vertical(&mut d, -1, false);
        // Top cursor already on the first visible line; the
        // "last" cursor steps to the fold's closing line, never
        // onto a hidden line.
        let lines: Vec<usize> = mc
            .selections()
            .iter()
            .map(|s| d.line_col(s.head).0)
            .collect();
        assert_eq!(lines, vec![0, 3]);
    }

    #[test]
    fn extend_into_neighbour_merges() {
        let mut d = doc("abcd");
        d.move_to(1, false);
        let mut mc = MultiCursor::from_doc(&d);
        mc.add_caret(&mut d, 3);
        mc.move_horizontal(&mut d, 1, true); // (1,2) (3,4)
        assert_eq!(mc.count(), 2);
        mc.move_horizontal(&mut d, 1, true); // (1,3) (3,4): touching, separate
        assert_eq!(mc.count(), 2);
        mc.move_horizontal(&mut d, 1, true); // (1,4) (3,4): overlap, merge
        assert_eq!(mc.count(), 1);
        assert_eq!(mc.primary().range(), (1, 4));
    }

    #[test]
    fn noop_backspace_and_delete_take_no_snapshot() {
        let mut d = doc("ab");
        let mut mc = MultiCursor::from_doc(&d); // caret at 0
        mc.backspace(&mut d);
        assert_eq!(d.text, "ab");
        assert!(!d.dirty);
        assert!(!d.undo());
        // Mixed no-op + real caret: one snapshot for the real edit.
        mc.add_caret(&mut d, 2);
        mc.backspace(&mut d);
        assert_eq!(d.text, "a");
        assert!(d.undo());
        assert_eq!(d.text, "ab");
        assert!(!d.undo());
        // Delete-forward with every caret at EOF.
        let mut d = doc("ab");
        d.move_to(2, false);
        let mut mc = MultiCursor::from_doc(&d);
        mc.delete_forward(&mut d);
        assert_eq!(d.text, "ab");
        assert!(!d.dirty);
        assert!(!d.undo());
        // Empty insert keeps selections, takes no snapshot.
        let mut d = doc("foo foo");
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 2);
        mc.insert(&mut d, "");
        assert_eq!(mc.count(), 2);
        assert!(!d.dirty);
        assert!(!d.undo());
    }

    #[test]
    fn multiline_insert_replaces_unequal_selections() {
        let mut d = doc("a bcdef");
        d.move_to(0, false);
        d.move_to(1, true);
        let mut mc = MultiCursor::from_doc(&d);
        mc.sels.push(Selection { anchor: 3, head: 6 });
        mc.goal_cols.push(None);
        mc.normalize(&d);
        mc.insert(&mut d, "x\ny");
        assert_eq!(d.text, "x\ny bx\nyf");
        let heads: Vec<usize> = mc.selections().iter().map(|s| s.head).collect();
        assert_eq!(heads, vec![3, 8]);
        assert_eq!(mc.primary_index(), 0);
        assert!(d.undo());
        assert_eq!(d.text, "a bcdef");
    }

    #[test]
    fn typed_characters_coalesce_into_one_undo() {
        let mut d = doc("a\nb\n");
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        mc.insert(&mut d, "x");
        mc.insert(&mut d, "y");
        assert_eq!(d.text, "xya\nxyb\n");
        assert!(d.undo()); // both keystrokes, both cursors
        assert_eq!(d.text, "a\nb\n");
        assert!(!d.undo());
        // Cursor movement breaks coalescing. (Undo restores text
        // only; main reseeds the cursor set, mirrored here.)
        d.move_to(0, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_cursor_vertical(&mut d, 1));
        mc.insert(&mut d, "x");
        mc.move_horizontal(&mut d, 1, false);
        mc.insert(&mut d, "y");
        assert_eq!(d.text, "xay\nxby\n");
        assert!(d.undo());
        assert_eq!(d.text, "xa\nxb\n");
    }

    #[test]
    fn add_caret_clamps_and_tracks_primary_index() {
        let mut d = doc("éx");
        d.move_to(2, false);
        let mut mc = MultiCursor::from_doc(&d);
        // Mid-char offset clamps down to the char boundary.
        assert_eq!(mc.add_caret(&mut d, 1), 2);
        assert_eq!(mc.primary_index(), 0);
        assert_eq!(d.cursor, 0);
        // Past EOF clamps to EOF.
        assert_eq!(mc.add_caret(&mut d, 999), 3);
        assert_eq!(mc.primary().head, 3);
        assert_eq!(d.cursor, 3);
        // Collapse keeps the primary selection, not just a caret.
        let mut d = doc("foo bar foo");
        d.move_to(8, false);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 2);
        mc.collapse(&mut d);
        assert_eq!(mc.count(), 1);
        assert_eq!(mc.primary().range(), (8, 11));
        assert_eq!(d.selection(), (8, 11));
    }

    #[test]
    fn outside_single_cursor_action_drops_stale_cursors() {
        // Home/click/jump without an explicit reseed: the next
        // multi edit must act only at the moved primary.
        let mut d = doc("abcd efgh");
        d.move_to(0, false);
        assert_eq!(d.add_caret_at(5), 2);
        d.move_to(2, false);
        d.multi_insert("X");
        assert_eq!(d.text, "abXcd efgh");
        assert_eq!(d.multi.count(), 1);
        // Ctrl+A then typing replaces everything, not the stale set.
        assert_eq!(d.add_caret_at(6), 2);
        d.select_all();
        d.multi_insert("X");
        assert_eq!(d.text, "X");
        // Document-level vertical move: multi moves all cursors,
        // single keeps its goal column across a short line.
        let mut d = doc("abcdef\nx\nabcdef\n");
        d.move_to(5, false);
        d.multi_move_vertical(1, false);
        assert_eq!(d.line_col(d.cursor), (1, 1));
        d.multi_move_vertical(1, false);
        assert_eq!(d.line_col(d.cursor), (2, 5));
        d.move_to(0, false);
        assert_eq!(d.add_caret_at(8), 2);
        d.multi_move_vertical(1, false);
        assert_eq!(d.multi.count(), 2);
    }

    #[test]
    fn restore_clamps_saved_selections_to_current_text() {
        // Saved against a longer file: offsets clamp to char
        // boundaries inside the current text, overlaps merge,
        // primary identity is kept.
        let mut d = doc("éé x");
        let mut mc = MultiCursor::from_doc(&d);
        let n = mc.restore(&mut d, &[(0, 2), (4, 999), (5, 5)], 2);
        assert_eq!(n, 2);
        // The caret inside the clamped selection is absorbed
        // into it, and that merged selection stays primary.
        assert_eq!(mc.primary().range(), (4, 6));
        assert_eq!(d.cursor, 6);
        for sel in mc.selections() {
            assert!(d.text.is_char_boundary(sel.anchor));
            assert!(d.text.is_char_boundary(sel.head));
        }
        // Empty set reseeds from the document caret.
        assert_eq!(mc.restore(&mut d, &[], 0), 1);
    }

    #[test]
    fn multiline_occurrences_add_and_select_all() {
        // A selection spanning lines is a valid needle now.
        let mut d = doc("ab\ncd\nxx\nab\ncd\nxx\nab\ncd\n");
        d.move_to(0, false);
        d.move_to(5, true); // "ab\ncd"
        let mut mc = MultiCursor::from_doc(&d);
        assert!(mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 2);
        assert!(mc.add_next_occurrence(&mut d));
        assert_eq!(mc.count(), 3);
        assert!(!mc.add_next_occurrence(&mut d));
        mc.insert(&mut d, "Z");
        assert_eq!(d.text, "Z\nxx\nZ\nxx\nZ\n");
        assert!(d.undo());
        // Select-all with a multi-line needle, non-overlapping.
        let mut d = doc("a\na\na\na\n");
        d.move_to(0, false);
        d.move_to(3, true); // "a\na"
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 2);
        // Overlapping candidate ("a\na" at offset 2) is skipped,
        // exactly like single-line needles.
        let ranges: Vec<_> = mc.selections().iter().map(|s| s.range()).collect();
        assert_eq!(ranges, vec![(0, 3), (4, 7)]);
    }

    #[test]
    fn enter_copies_indent_at_every_cursor() {
        let mut d = doc("fn a() {\n    x\n}\nif y:\n        z\n");
        d.move_to(8, false); // after "{"
        assert_eq!(d.add_caret_at(14), 2); // after "x" (indented line)
        d.multi_insert_newline();
        // Cursor 1: newline + extra level after "{".
        // Cursor 2: newline + its line's 4-space indent.
        assert_eq!(d.text, "fn a() {\n    \n    x\n    \n}\nif y:\n        z\n");
        assert_eq!(d.multi.count(), 2);
        // One undo step for both newlines.
        assert!(d.undo());
        assert_eq!(d.text, "fn a() {\n    x\n}\nif y:\n        z\n");
        // Single-cursor Enter still auto-indents.
        let mut d = doc("    x");
        d.move_to(5, false);
        d.multi_insert_newline();
        assert_eq!(d.text, "    x\n    ");
    }
}

impl Document {
    /// Run `f` with the document's multi-cursor set taken out
    /// (borrow-safe) and put back afterwards. The set is first
    /// re-seeded from the single cursor when it is not multi, or
    /// when the document's cursor/anchor no longer mirror the
    /// primary selection — an outside single-cursor action (Home,
    /// End, word move, Ctrl+A, shift-click, undo, a jump) moved
    /// the primary without going through the multi-cursor model,
    /// so the extra cursors are stale and must not be edited at.
    /// Every multi-cursor operation syncs the primary back into
    /// the document, so a mismatch can only come from outside.
    fn with_multi<R>(&mut self, f: impl FnOnce(&mut MultiCursor, &mut Document) -> R) -> R {
        let mut mc = std::mem::replace(&mut self.multi, MultiCursor::single(0, 0));
        let mirrored = mc.primary()
            == Selection {
                anchor: self.anchor,
                head: self.cursor,
            };
        if !mc.is_multi() || !mirrored {
            mc.reseed(self);
        }
        let r = f(&mut mc, self);
        self.multi = mc;
        r
    }

    pub fn multi_insert(&mut self, text: &str) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.insert(doc, text));
        } else {
            self.insert(text);
        }
    }

    /// Enter: auto-indent newline at every cursor when multi,
    /// else the single-cursor path.
    pub fn multi_insert_newline(&mut self) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.insert_newline(doc));
        } else {
            self.insert_newline();
        }
    }

    pub fn multi_backspace(&mut self) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.backspace(doc));
        } else {
            self.backspace();
        }
    }

    pub fn multi_delete_forward(&mut self) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.delete_forward(doc));
        } else {
            self.delete_forward();
        }
    }

    /// Up/Down: every cursor moves when multi (fold-aware, goal
    /// columns kept); otherwise the single-cursor path, with its
    /// own goal column and fold stepping.
    pub fn multi_move_vertical(&mut self, delta: isize, extend: bool) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.move_vertical(doc, delta, extend));
        } else {
            self.move_vertical(delta, extend);
            self.reseed_multi();
        }
    }

    pub fn add_cursor_vertical(&mut self, delta: isize) -> bool {
        self.with_multi(|mc, doc| mc.add_cursor_vertical(doc, delta))
    }

    pub fn add_next_occurrence(&mut self) -> bool {
        self.with_multi(|mc, doc| mc.add_next_occurrence(doc))
    }

    pub fn select_all_occurrences(&mut self) -> usize {
        self.with_multi(|mc, doc| mc.select_all_occurrences(doc))
    }

    pub fn add_caret_at(&mut self, offset: usize) -> usize {
        self.with_multi(|mc, doc| mc.add_caret(doc, offset))
    }

    pub fn collapse_multi(&mut self) {
        if self.multi.is_multi() {
            self.with_multi(|mc, doc| mc.collapse(doc));
        }
    }

    /// Forget extra cursors after a click / jump / undo moved the
    /// primary selection outside the multi-cursor model.
    pub fn reseed_multi(&mut self) {
        self.multi = MultiCursor::from_doc(self);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(text: &str) -> Document {
        Document::from_path(PathBuf::from("t.rs"), text.to_string())
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    fn assert_invariants(mc: &MultiCursor, d: &Document) {
        assert!(
            mc.count() >= 1 && mc.count() <= 8192,
            "count {}",
            mc.count()
        );
        assert!(mc.primary_index() < mc.count());
        for pair in mc.selections().windows(2) {
            let (a, b) = (pair[0].range(), pair[1].range());
            assert!(a.0 <= b.0, "unsorted {a:?} {b:?}");
            assert!(
                b.0 >= a.1 || (b.0 == a.1 && !pair[0].is_empty() && !pair[1].is_empty()),
                "overlap {a:?} {b:?}"
            );
            if b.0 == a.1 {
                assert!(
                    !pair[0].is_empty() && !pair[1].is_empty(),
                    "caret touch {a:?} {b:?}"
                );
            }
        }
        for sel in mc.selections() {
            for offset in [sel.anchor, sel.head] {
                assert!(offset <= d.text.len(), "offset {offset} past end");
                assert!(d.text.is_char_boundary(offset), "offset {offset} mid-char");
            }
        }
        assert_eq!(d.cursor, mc.primary().head);
        assert_eq!(d.anchor, mc.primary().anchor);
    }

    #[test]
    fn proof_hostile_offsets_never_panic() {
        // Selections seeded with out-of-range / mid-char offsets
        // (stale session, hand-built state) must degrade, not
        // panic, on every operation.
        for (anchor, head) in [(999, 1), (1, 999), (usize::MAX, 0), (3, 3), (5, 2)] {
            let mut d = doc("éé x\nsecond line\n");
            let mut mc = MultiCursor::single(anchor, head);
            mc.insert(&mut d, "x");
            assert_invariants(&mc, &d);

            let mut d = doc("éé x\nsecond line\n");
            let mut mc = MultiCursor::single(anchor, head);
            mc.insert_newline(&mut d);
            assert_invariants(&mc, &d);

            let mut d = doc("éé x\nsecond line\n");
            let mut mc = MultiCursor::single(anchor, head);
            let _ = mc.add_next_occurrence(&mut d);
            assert_invariants(&mc, &d);

            let mut d = doc("éé x\nsecond line\n");
            let mut mc = MultiCursor::single(anchor, head);
            let _ = mc.select_all_occurrences(&mut d);
            assert_invariants(&mc, &d);

            let mut d = doc("éé x\nsecond line\n");
            let mut mc = MultiCursor::single(anchor, head);
            mc.backspace(&mut d);
            assert_invariants(&mc, &d);
            mc.delete_forward(&mut d);
            assert_invariants(&mc, &d);
            mc.move_horizontal(&mut d, -1, true);
            assert_invariants(&mc, &d);
            mc.move_horizontal(&mut d, 1, false);
            assert_invariants(&mc, &d);
            mc.move_vertical(&mut d, 1, true);
            assert_invariants(&mc, &d);
            let _ = mc.add_cursor_vertical(&mut d, 1);
            assert_invariants(&mc, &d);
            mc.collapse(&mut d);
            assert_invariants(&mc, &d);
        }
    }

    #[test]
    fn proof_selection_count_is_capped() {
        // Restore of an absurd set is capped, primary kept.
        let text = "a ".repeat(30_000);
        let mut d = doc(&text);
        let mut mc = MultiCursor::from_doc(&d);
        let sels: Vec<(usize, usize)> = (0..20_000).map(|i| (i * 2, i * 2)).collect();
        let n = mc.restore(&mut d, &sels, 19_999);
        assert!(n <= 8192, "{n}");
        assert_eq!(mc.primary().range(), (39_998, 39_998));
        assert_invariants(&mc, &d);
        // Adding at the cap does not grow the set.
        let before = mc.count();
        mc.add_caret(&mut d, 1);
        assert!(mc.count() <= before.max(8192));
        assert!(!mc.add_cursor_vertical(&mut d, 1) || mc.count() <= 8192);

        // Select-all over more occurrences than the cap
        // selects the capped set (proof23: it used to
        // abandon the operation and keep the single
        // selection, although the cap exists to bound the
        // set, not to refuse it).
        let mut d = doc(&"a ".repeat(10_000));
        d.move_to(0, false);
        d.move_to(1, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), MAX_SELECTIONS);
        assert_eq!(mc.primary().range(), (0, 1));
        // Under the cap it still selects everything.
        let mut d = doc(&"a ".repeat(100));
        d.move_to(0, false);
        d.move_to(1, true);
        let mut mc = MultiCursor::from_doc(&d);
        assert_eq!(mc.select_all_occurrences(&mut d), 100);
    }

    #[test]
    fn proof_insert_amplification_is_bounded() {
        // Pasting a large text at thousands of cursors must
        // not attempt a multi-hundred-MB rebuild.
        let text = "a ".repeat(20_000);
        let mut d = doc(&text);
        let mut mc = MultiCursor::from_doc(&d);
        let sels: Vec<(usize, usize)> = (0..8192).map(|i| (i * 2, i * 2)).collect();
        mc.restore(&mut d, &sels, 0);
        let before = d.text.clone();
        mc.insert(&mut d, &"x".repeat(100_000));
        assert_eq!(d.text, before);
        assert!(!d.dirty);
        // A modest insert at many cursors still works.
        mc.insert(&mut d, "z");
        assert_eq!(d.text.matches('z').count(), 8192);
    }

    #[test]
    fn proof_insert_newline_indent_is_bounded() {
        // A line with kilobytes of indent, Enter at two
        // cursors: copied indent is capped per cursor.
        let indent = " ".repeat(5000);
        let text = format!("{indent}x\n{indent}y\n");
        let mut d = doc(&text);
        let mut mc = MultiCursor::from_doc(&d);
        mc.restore(&mut d, &[(5001, 5001), (10003, 10003)], 0);
        let before = d.text.len();
        mc.insert_newline(&mut d);
        let grew = d.text.len() - before;
        assert!(grew <= 2 * (1 + 1024 + 4), "grew by {grew}");
        assert_invariants(&mc, &d);
        // Ordinary indent still copies exactly.
        let mut d = doc("    x\n        y\n");
        let mut mc = MultiCursor::from_doc(&d);
        mc.restore(&mut d, &[(5, 5), (15, 15)], 0);
        mc.insert_newline(&mut d);
        assert_eq!(d.text, "    x\n    \n        y\n        \n");
    }

    #[test]
    fn proof_add_next_occurrence_streaming_correctness() {
        // Repeated Ctrl+D selects each non-overlapping
        // occurrence exactly once, wrapping, multibyte and
        // multi-line needles included.
        for (text, start, end) in [
            ("éé éé éé éé", 0, 4),
            ("ab\ncd xx ab\ncd xx ab\ncd", 0, 5),
            ("aaaaaa", 0, 2),
            ("aXaXaXa", 0, 1),
        ] {
            let mut d = doc(text);
            d.move_to(start, false);
            d.move_to(end, true);
            let mut mc = MultiCursor::from_doc(&d);
            let needle = &text[start..end];
            let mut guard = 0;
            while mc.add_next_occurrence(&mut d) {
                guard += 1;
                assert!(guard < 100);
                assert_invariants(&mc, &d);
            }
            for sel in mc.selections() {
                let (s, e) = sel.range();
                assert_eq!(&d.text[s..e], needle);
            }
            // Every occurrence is either selected or overlaps
            // a selection.
            let mut from = 0;
            while let Some(rel) = d.text[from..].find(needle) {
                let a = from + rel;
                let b = a + needle.len();
                assert!(
                    mc.selections()
                        .iter()
                        .any(|s| a < s.range().1 && s.range().0 < b),
                    "occurrence at {a} neither selected nor overlapped in {text:?}"
                );
                from = a + 1;
                while from < d.text.len() && !d.text.is_char_boundary(from) {
                    from += 1;
                }
            }
        }
    }

    #[test]
    fn proof_move_vertical_goal_columns_multibyte() {
        let mut d = doc("ééééé\nx\n🦀🦀🦀🦀\n");
        let mut mc = MultiCursor::from_doc(&d);
        // Carets at char column 4 of line 0 (byte 8).
        mc.restore(&mut d, &[(8, 8)], 0);
        mc.move_vertical(&mut d, 1, false);
        // Short line clamps to its end (byte 12).
        assert_eq!(mc.primary().head, 12);
        mc.move_vertical(&mut d, 1, false);
        // Goal column 4 restored on the crab line: byte
        // 13 + 4*4 = 29.
        assert_eq!(mc.primary().head, 29);
        mc.move_vertical(&mut d, -99, false);
        assert_eq!(mc.primary().head, 8);
        assert_invariants(&mc, &d);
    }

    #[test]
    fn proof_seeded_random_operations_keep_invariants() {
        let pieces = [
            "a",
            "b",
            "é",
            "🦀",
            " ",
            "\n",
            "ab",
            "  ",
            "{",
            ":",
            "x y",
            "\t",
            "e\u{301}",
            "👨‍👩‍👧",
            "🇫🇷",
        ];
        let mut rng = Rng(0xABCD_1234);
        for _round in 0..60 {
            let mut text = String::new();
            for _ in 0..rng.below(80) {
                text.push_str(pieces[rng.below(pieces.len())]);
            }
            let mut d = doc(&text);
            let mut mc = MultiCursor::from_doc(&d);
            for _step in 0..120 {
                match rng.below(12) {
                    0 => {
                        mc.add_caret(&mut d, rng.below(text.len() + 50));
                    }
                    1 => {
                        mc.move_horizontal(
                            &mut d,
                            if rng.below(2) == 0 { -1 } else { 1 },
                            rng.below(2) == 0,
                        );
                    }
                    2 => {
                        mc.move_vertical(&mut d, rng.below(7) as isize - 3, rng.below(2) == 0);
                    }
                    3 => mc.insert(&mut d, pieces[rng.below(pieces.len())]),
                    4 => mc.backspace(&mut d),
                    5 => mc.delete_forward(&mut d),
                    6 => mc.insert_newline(&mut d),
                    7 => {
                        let _ = mc.add_next_occurrence(&mut d);
                    }
                    8 => {
                        let _ = mc.select_all_occurrences(&mut d);
                    }
                    9 => {
                        let _ =
                            mc.add_cursor_vertical(&mut d, if rng.below(2) == 0 { -1 } else { 1 });
                    }
                    10 => {
                        let sels: Vec<(usize, usize)> = (0..rng.below(8))
                            .map(|_| (rng.below(500), rng.below(500)))
                            .collect();
                        let primary = rng.below(10);
                        mc.restore(&mut d, &sels, primary);
                    }
                    _ => {
                        if rng.below(4) == 0 {
                            mc.collapse(&mut d);
                        } else {
                            let _ = d.undo();
                            mc.reseed(&d);
                        }
                    }
                }
                assert_invariants(&mc, &d);
            }
        }
    }
    #[test]
    fn proof7b_move_vertical_extreme_and_occurrence_flood() {
        let mut d = doc("one\ntwo\nthree\n");
        d.move_to(5, false);
        let mut mc = MultiCursor::from_doc(&d);
        mc.move_vertical(&mut d, isize::MAX, false);
        assert_eq!(d.line_col(d.cursor).0, 3);
        mc.move_vertical(&mut d, isize::MIN, false);
        assert_eq!(d.line_col(d.cursor).0, 0);
        // Overlapping-candidate flood: needle 20k in 200k run.
        let mut d2 = doc(&"a".repeat(200_000));
        d2.anchor = 0;
        d2.cursor = 20_000;
        let mut mc2 = MultiCursor::from_doc(&d2);
        assert!(mc2.add_next_occurrence(&mut d2));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use std::path::PathBuf;
    #[test]
    fn proof14_move_horizontal_zero_is_noop() {
        let mut doc = Document::from_path(PathBuf::from("t.txt"), "abc".into());
        let mut mc = MultiCursor::single(1, 1);
        mc.move_horizontal(&mut doc, 0, false);
        assert_eq!(doc.cursor, 1);
        let mut mc = MultiCursor::single(0, 3);
        mc.move_horizontal(&mut doc, 0, false);
        assert_eq!(mc.sels[0].range(), (0, 3));
        mc.move_horizontal(&mut doc, 0, true);
        assert_eq!(mc.sels[0].range(), (0, 3));
    }
}
