//! Selection and line-transform depth (Leap-2): the editing
//! operations a Notepad/VS Code-class editor is expected to
//! have that the first passes did not grow — delete-word-
//! forward, select-line, expand-selection, reverse lines,
//! remove duplicate lines, indentation conversion,
//! increment/decrement number, and transpose characters.
//!
//! Shared rules, matching the existing palette commands in
//! `lib.rs` (`sort_lines`, `join_lines`, …):
//! - Line commands act on the selected lines, or the whole
//!   document when nothing is selected. The empty line after a
//!   trailing newline is never treated as a real line.
//! - Every mutation is exactly one undo step; a no-op takes no
//!   undo step and does not dirty the buffer (honest `false` /
//!   `0` returns, never phantom success).
//! - Nothing here loses user text beyond what the command
//!   names: duplicate removal keeps the first occurrence,
//!   indentation conversion rewrites leading whitespace only
//!   (blank lines untouched), and a number token that cannot
//!   be adjusted safely (overflow, identifier-embedded) is
//!   left byte-identical rather than mangled.
//! - All offsets stay on char boundaries; hostile text (NULs,
//!   huge lines, combining marks, bidi controls) cannot panic
//!   these paths.

use std::collections::HashSet;

use crate::{highlight, word_bounds, word_right, Document, EditKind, TokenKind};

/// Most net bytes one indentation conversion may add to the
/// converted span. Tabs-to-spaces at width 16 expands each
/// tab to up to 16 spaces, so an uncapped conversion turned
/// 10 MB of tabs into ~160 MB of spaces (proof19). 16 MiB
/// matches the crate's other expansion budgets
/// (`MAX_ALIGN_PAD_BYTES`, `MAX_ALIGN_OUTPUT_BYTES`); a
/// conversion that would grow the span by more is refused
/// whole. Shrinking/same-size conversions are never refused
/// by this cap, however large the span already is.
const MAX_CONVERT_INDENTATION_EXPANSION_BYTES: usize = 16 * 1024 * 1024;

impl Document {
    /// Line span a line command acts on: the selected lines, or
    /// the whole document when nothing is selected, with the
    /// trailing-newline phantom line excluded (same rule as
    /// `sort_lines`).
    fn transform_line_span(&self) -> (usize, usize) {
        let (first, last) = if self.has_selection() {
            self.command_line_span()
        } else {
            (0, self.line_count() - 1)
        };
        let last = if last > first && self.line_text(last).is_empty() && self.text.ends_with('\n') {
            last - 1
        } else {
            last
        };
        (first, last)
    }

    /// Ctrl+Delete: delete the word after the caret (the mirror
    /// of `delete_word_back`, which Ctrl+Backspace already had).
    /// A selection is deleted as-is, like Backspace/Delete.
    pub fn delete_word_forward(&mut self) {
        self.normalize_caret();
        if self.has_selection() {
            self.backspace();
            return;
        }
        let target = word_right(&self.text, self.cursor);
        if target == self.cursor {
            return;
        }
        self.snapshot(EditKind::Other);
        self.text.replace_range(self.cursor..target, "");
        self.anchor = self.cursor;
        self.dirty = true;
        self.goal_col = None;
    }

    /// Ctrl+L: select the caret line including its trailing
    /// newline (so copy/cut carry the whole line). Pressing
    /// again when the selection is already whole lines extends
    /// it one line down, VS Code style; at the last line it is
    /// a no-op returning false. The final line has no trailing
    /// newline to include, so it is selected bare.
    pub fn select_line(&mut self) -> bool {
        let (a, b) = self.selection();
        // Whole-lines selection: starts at a line start and ends
        // at a line start (or at EOF on the last line).
        let (_, first_col) = self.line_col(a);
        let whole_lines = self.has_selection()
            && first_col == 0
            && (b == self.text.len() || self.text[..b].ends_with('\n'));
        let target = if whole_lines {
            // Extend to the end of the line after the selection.
            let (end_line, end_col) = self.line_col(b);
            let next = if end_col == 0 && b < self.text.len() {
                end_line
            } else if end_line + 1 < self.line_count() {
                end_line + 1
            } else {
                return false;
            };
            let (_, line_end) = self.line_range(next);
            let extended = if line_end < self.text.len() {
                line_end + 1 // include the newline
            } else {
                line_end
            };
            if extended <= b {
                return false;
            }
            (a, extended)
        } else {
            let (line, _) = self.line_col(self.cursor);
            let (s, e) = self.line_range(line);
            let end = if e < self.text.len() { e + 1 } else { e };
            (s, end)
        };
        if target == (a, b) && self.anchor == target.0 {
            return false;
        }
        self.anchor = target.0;
        self.cursor = target.1;
        self.break_coalesce();
        self.goal_col = None;
        true
    }

    /// Expand the selection to the next enclosing unit
    /// (Shift+Alt+Right): word → string content → string with
    /// quotes → bracket interior → brackets included → line(s)
    /// → paragraph (blank-line-delimited block) → whole
    /// document. Each press picks the smallest candidate that
    /// strictly contains the current selection, so repeating
    /// walks outward and a selection that already equals a
    /// unit moves to the next one. Returns false when the
    /// whole document is already selected (or it is empty).
    /// Each step is remembered for [`Document::shrink_selection`]
    /// (Shift+Alt+Left), keyed to the text it was computed on:
    /// editing the text or moving the selection off the ladder
    /// makes shrink refuse rather than guess.
    /// Bracket/string detection is lexical (the highlighter's
    /// tokenisation masks strings/comments), not a parser;
    /// mismatched closers are ignored, never guessed at.
    pub fn expand_selection(&mut self) -> bool {
        if self.text.is_empty() {
            return false;
        }
        let (a, b) = self.selection();
        if a == 0 && b == self.text.len() {
            return false;
        }
        let mut candidates: Vec<(usize, usize)> = Vec::new();
        // Word at the selection (probe its start, or the caret
        // when nothing is selected).
        candidates.push(word_bounds(&self.text, a));
        // String literals containing the selection, content-only
        // and with quotes. Spans are line-relative; a string
        // span includes its quotes when they are on the line.
        let mut masked = vec![false; self.text.len()];
        let mut line_start = 0usize;
        for line_spans in highlight(&self.text, self.language()) {
            for span in line_spans {
                if matches!(span.kind, TokenKind::String | TokenKind::Comment) {
                    let a = (line_start + span.start).min(self.text.len());
                    let b = (line_start + span.end).min(self.text.len());
                    // Slice fill, not take/skip: skip(a)
                    // re-walked from 0 per string/comment
                    // span, quadratic on span-heavy text.
                    masked[a..b].fill(true);
                }
                if span.kind == TokenKind::String {
                    let s = (line_start + span.start).min(self.text.len());
                    let e = (line_start + span.end).min(self.text.len());
                    if s <= a && b <= e && s < e {
                        candidates.push((s, e));
                        // Content inside matching quotes, when the
                        // span really starts/ends with the same
                        // quote char and has room inside.
                        let bytes = self.text[s..e].as_bytes();
                        if bytes.len() >= 2
                            && matches!(bytes[0], b'"' | b'\'' | b'`')
                            && bytes[bytes.len() - 1] == bytes[0]
                        {
                            candidates.push((s + 1, e - 1));
                        }
                    }
                }
            }
            line_start += self.text[line_start..]
                .find('\n')
                .map(|off| off + 1)
                .unwrap_or(self.text.len() - line_start);
        }
        // Enclosing bracket pairs (interior and inclusive).
        for (open, close) in bracket_pairs(&self.text, &masked) {
            if open < a && b <= close {
                candidates.push((open + 1, close));
                candidates.push((open, close + 1));
            } else if open <= a && b <= close + 1 {
                candidates.push((open, close + 1));
            }
        }
        // Line(s) the selection touches (bare, no newline).
        let (first, last) = self.command_line_span();
        candidates.push((self.line_range(first).0, self.line_range(last).1));
        // Paragraph: maximal run of non-blank lines around the
        // selection. A selection inside blank lines has no
        // paragraph candidate beyond its own line.
        if let Some(paragraph) = self.paragraph_range(first, last) {
            candidates.push(paragraph);
        }
        candidates.push((0, self.text.len()));
        let best = candidates
            .into_iter()
            .filter(|&(s, e)| s <= a && b <= e && (e - s) > (b - a))
            .min_by_key(|&(s, e)| (e - s, usize::MAX - s));
        match best {
            Some((s, e)) => {
                // Remember the step for shrink-selection. A
                // ladder whose top no longer matches the
                // current selection (the user clicked or
                // typed between expansions) restarts here
                // instead of stacking unrelated steps.
                let hash = selection_text_hash(&self.text);
                if self
                    .selection_history
                    .last()
                    .is_some_and(|&(_, expanded, h)| expanded != (a, b) || h != hash)
                {
                    self.selection_history.clear();
                }
                self.selection_history.push(((a, b), (s, e), hash));
                if self.selection_history.len() > 64 {
                    self.selection_history.remove(0);
                }
                self.anchor = s;
                self.cursor = e;
                self.break_coalesce();
                self.goal_col = None;
                true
            }
            None => false,
        }
    }

    /// Shift+Alt+Left: walk the expand-selection ladder back
    /// down one step, restoring the exact selection the last
    /// expansion grew from. Returns false (and clears the
    /// ladder) when there is nothing to shrink, when the
    /// current selection is not the ladder's top step (the
    /// user moved it since), or when the text changed since
    /// the expansion — stale offsets are never selected.
    pub fn shrink_selection(&mut self) -> bool {
        let Some(&(previous, expanded, hash)) = self.selection_history.last() else {
            return false;
        };
        if self.selection() != expanded || selection_text_hash(&self.text) != hash {
            self.selection_history.clear();
            return false;
        }
        self.selection_history.pop();
        let (s, e) = previous;
        // The hash guarantees the text is the one the offsets
        // were computed on; clamp anyway so no caller-visible
        // state can ever sit off a char boundary.
        let clamp = |offset: usize| {
            let mut offset = offset.min(self.text.len());
            while !self.text.is_char_boundary(offset) {
                offset -= 1;
            }
            offset
        };
        self.anchor = clamp(s);
        self.cursor = clamp(e).max(self.anchor);
        self.break_coalesce();
        self.goal_col = None;
        true
    }

    /// Byte range of the blank-line-delimited block containing
    /// lines `first..=last`, or None when any of those lines is
    /// blank (the block is then not well-defined).
    fn paragraph_range(&self, first: usize, last: usize) -> Option<(usize, usize)> {
        // One pass over the document's lines with offsets:
        // line_text(l) per probe rescanned from byte 0, so
        // expanding in a long paragraph was quadratic.
        let mut top: Option<(usize, usize)> = None; // (line, start)
        let mut bottom: Option<(usize, usize)> = None; // (line, end)
        let mut offset = 0usize;
        for (i, line) in self.text.split('\n').enumerate() {
            let start = offset;
            let end = offset + line.len();
            offset = end + 1;
            if line.trim().is_empty() {
                if i >= first && i <= last {
                    return None;
                }
                if i < first {
                    top = None;
                }
                if i > last {
                    break;
                }
                continue;
            }
            if i <= last && top.is_none() {
                // Candidate paragraph start: first non-blank
                // line after the last blank before `first`,
                // tracked by resetting on blanks above. But
                // lines before the paragraph that follow a
                // blank are its start only if no blank
                // intervenes before `first`; resetting on
                // every blank before first ensures that.
                if i <= first {
                    top = Some((i, start));
                }
            }
            if i >= first {
                bottom = Some((i, end));
                if i == last {
                    // Keep scanning to the paragraph's end.
                    continue;
                }
            }
        }
        let (_, start) = top?;
        let (_, end) = bottom?;
        Some((start, end))
    }

    /// Reverse the order of the selected lines (whole document
    /// when nothing is selected). One undo step; a single line
    /// or an already-palindromic span is a no-op.
    pub fn reverse_lines(&mut self) -> bool {
        let (first, last) = self.transform_line_span();
        if last <= first {
            return false;
        }
        let mut lines: Vec<String> = self.line_span_texts(first, last);
        lines.reverse();
        self.replace_lines(first, last, lines)
    }

    /// Remove duplicate lines, keeping the first occurrence of
    /// each (exact, case-sensitive match — `Foo` and `foo` are
    /// different lines, and blank lines dedupe like any other).
    /// Acts on the selected lines or the whole document.
    /// Returns how many lines were removed; 0 is a no-op with
    /// no undo step. One undo step restores everything, so the
    /// removal is never a silent loss.
    pub fn remove_duplicate_lines(&mut self) -> usize {
        let (first, last) = self.transform_line_span();
        if last <= first {
            return 0;
        }
        let mut seen: HashSet<String> = HashSet::new();
        let mut kept: Vec<String> = Vec::new();
        let mut removed = 0usize;
        for line in self.line_span_texts(first, last) {
            if seen.insert(line.clone()) {
                kept.push(line);
            } else {
                removed += 1;
            }
        }
        if removed == 0 {
            return 0;
        }
        if self.replace_lines(first, last, kept) {
            removed
        } else {
            0
        }
    }

    /// Convert leading indentation to spaces (`to_tabs` false)
    /// or to tabs (`true`), at `width` columns per tab stop
    /// (clamped to 1..=16). Only the leading whitespace of
    /// non-blank lines is rewritten — interior tabs/spaces
    /// (alignment, string content) are never touched, and
    /// whitespace-only lines are left byte-identical so a
    /// conversion cannot quietly strip a blank line's bytes.
    /// The visual column is preserved: a tab advances to the
    /// next multiple of `width`. Acts on the selected lines or
    /// the whole document; returns lines changed. A conversion
    /// whose expanded output would grow the span by more than
    /// `MAX_CONVERT_INDENTATION_EXPANSION_BYTES` is refused
    /// whole (returns 0, text unchanged) rather than building
    /// the expanded text first.
    pub fn convert_indentation(&mut self, to_tabs: bool, width: usize) -> usize {
        let width = width.clamp(1, 16);
        let (first, last) = self.transform_line_span();
        let span_lines = self.line_span_texts(first, last);
        // Measure the expanded output before building any new
        // strings: total converted span size against the
        // original span size plus the expansion budget.
        let original_bytes: usize = span_lines
            .iter()
            .map(|line| line.len())
            .fold(0usize, usize::saturating_add);
        let output_cap = original_bytes.saturating_add(MAX_CONVERT_INDENTATION_EXPANSION_BYTES);
        let mut output_bytes = 0usize;
        for line in &span_lines {
            let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
            let (indent, rest) = line.split_at(indent_len);
            let new_len = if rest.is_empty() || indent.is_empty() {
                line.len()
            } else {
                let mut col = 0usize;
                for c in indent.chars() {
                    col = if c == '\t' {
                        (col / width + 1).saturating_mul(width)
                    } else {
                        col.saturating_add(1)
                    };
                }
                let new_indent_len = if to_tabs {
                    col / width + col % width
                } else {
                    col
                };
                rest.len().saturating_add(new_indent_len)
            };
            output_bytes = output_bytes.saturating_add(new_len);
            if output_bytes > output_cap {
                return 0;
            }
        }
        let mut changed = 0usize;
        let lines: Vec<String> = span_lines
            .iter()
            .map(|line| {
                let line = line.as_str();
                let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
                let (indent, rest) = line.split_at(indent_len);
                if rest.is_empty() || indent.is_empty() {
                    return line.to_string();
                }
                let mut col = 0usize;
                for c in indent.chars() {
                    col = if c == '\t' {
                        (col / width + 1).saturating_mul(width)
                    } else {
                        col.saturating_add(1)
                    };
                }
                let new_indent = if to_tabs {
                    let mut s = "\t".repeat(col / width);
                    s.extend(std::iter::repeat_n(' ', col % width));
                    s
                } else {
                    " ".repeat(col)
                };
                if new_indent == indent {
                    line.to_string()
                } else {
                    changed += 1;
                    format!("{new_indent}{rest}")
                }
            })
            .collect();
        if changed == 0 {
            return 0;
        }
        let (anchor, cursor) = (self.anchor, self.cursor);
        if self.replace_lines(first, last, lines) {
            // Keep the caret near where it was (clamped to a
            // boundary), like trim_trailing_whitespace, rather
            // than selecting the whole rewritten span.
            self.anchor = crate::clamp_boundary(&self.text, anchor.min(self.text.len()));
            self.cursor = crate::clamp_boundary(&self.text, cursor.min(self.text.len()));
            changed
        } else {
            0
        }
    }

    /// Increment (`delta` > 0) or decrement (`delta` < 0) the
    /// number at the caret, or every number fully inside the
    /// selection. Returns how many numbers changed; 0 leaves
    /// the text, selection and undo stack untouched.
    ///
    /// Recognised forms: decimal integers (`42`, `-7`, `007` —
    /// zero padding preserved, growing past it when needed),
    /// decimals (`1.25` steps by 0.01, fraction width kept),
    /// and `0x`/`0b`/`0o` literals (prefix and digit width
    /// kept; hex letter case follows the original). A leading
    /// `-` counts as a sign only when it is not glued to a
    /// word/number before it, so `a-1` adjusts the `1`, not a
    /// phantom `-1`. Digits embedded in identifiers (`v2`,
    /// `abc123`, `1_000`) are never touched, and a token too
    /// large to adjust exactly is skipped rather than rounded.
    /// With no selection the adjusted number becomes selected,
    /// so repeating the command keeps adjusting it. One undo
    /// step for the whole operation.
    pub fn adjust_number(&mut self, delta: i64) -> usize {
        if delta == 0 || self.text.is_empty() {
            return 0;
        }
        let (a, b) = self.selection();
        let tokens: Vec<(usize, usize, String)> = if self.has_selection() {
            number_tokens(&self.text)
                .into_iter()
                .filter(|&(s, e)| a <= s && e <= b)
                .filter_map(|(s, e)| adjust_token(&self.text[s..e], delta).map(|new| (s, e, new)))
                .collect()
        } else {
            // The token containing the caret, or ending exactly
            // at it (caret just past the last digit).
            number_tokens(&self.text)
                .into_iter()
                .find(|&(s, e)| s < self.cursor && self.cursor <= e || s == self.cursor)
                .and_then(|(s, e)| {
                    adjust_token(&self.text[s..e], delta).map(|new| vec![(s, e, new)])
                })
                .unwrap_or_default()
        };
        if tokens.is_empty() {
            return 0;
        }
        self.snapshot(EditKind::Other);
        // Rebuild in one pass: replace_range per token
        // memmoved the document tail each time, quadratic
        // when a selection held many numbers.
        let mut shift: isize = 0;
        let mut first_new: Option<(usize, usize)> = None;
        let mut rebuilt = String::with_capacity(self.text.len());
        let mut cursor = 0usize;
        for (s, e, new) in &tokens {
            rebuilt.push_str(&self.text[cursor..*s]);
            if first_new.is_none() {
                first_new = Some((rebuilt.len(), rebuilt.len() + new.len()));
            }
            rebuilt.push_str(new);
            shift += new.len() as isize - (*e - *s) as isize;
            cursor = *e;
        }
        rebuilt.push_str(&self.text[cursor..]);
        self.text = rebuilt;
        if self.has_selection() || tokens.len() > 1 {
            self.anchor = a;
            self.cursor = (b as isize + shift).max(a as isize) as usize;
        } else if let Some((s, e)) = first_new {
            self.anchor = s;
            self.cursor = e;
        }
        self.dirty = true;
        self.goal_col = None;
        tokens.len()
    }

    /// Transpose the characters either side of the caret
    /// (Emacs Ctrl+T): `ab|` → `ba|` with the caret advancing
    /// past both. At the start of a line the first two
    /// characters swap; at the end, the last two. A selection
    /// transposes with the character after it. Grapheme
    /// clusters move whole, so combining marks and emoji are
    /// never split. False (no undo step) when there is nothing
    /// to swap: empty/short line, caret alone on a line, or a
    /// selection reaching EOF.
    pub fn transpose_chars(&mut self) -> bool {
        use crate::grapheme::{next_grapheme, prev_grapheme};
        self.normalize_caret();
        // A hostile/stale caret or selection end inside a
        // grapheme cluster split the cluster (proof16):
        // prev/next from mid-cluster treated the halves as
        // separate units. Snap the caret/selection start
        // down to the cluster start and the selection end
        // up to the cluster end first.
        let snap_down = |text: &str, mut at: usize| loop {
            if at == 0 {
                return 0;
            }
            let prev = prev_grapheme(text, at);
            if prev >= at || next_grapheme(text, prev) <= at {
                return at;
            }
            at = prev;
        };
        let snap_up = |text: &str, at: usize| {
            if at >= text.len() {
                return text.len();
            }
            let prev = prev_grapheme(text, at);
            let end = next_grapheme(text, prev);
            if end > at {
                end
            } else {
                at
            }
        };
        if self.has_selection() {
            let (a, b) = self.selection();
            let (a, b) = (snap_down(&self.text, a), snap_up(&self.text, b));
            if self.anchor <= self.cursor {
                self.anchor = a;
                self.cursor = b;
            } else {
                self.anchor = b;
                self.cursor = a;
            }
        } else {
            self.cursor = snap_down(&self.text, self.cursor);
            self.anchor = self.cursor;
        }
        let (a, b) = self.selection();
        let (left, mid, right) = if self.has_selection() {
            if b >= self.text.len() {
                return false;
            }
            (a, b, next_grapheme(&self.text, b))
        } else {
            let (line, _) = self.line_col(self.cursor);
            let (s, e) = self.line_range(line);
            if s == e {
                return false;
            }
            if self.cursor <= s {
                let mid = next_grapheme(&self.text, s);
                if mid >= e {
                    return false;
                }
                (s, mid, next_grapheme(&self.text, mid).min(e))
            } else if self.cursor >= e {
                let mid = prev_grapheme(&self.text, e);
                if mid <= s {
                    return false;
                }
                (prev_grapheme(&self.text, mid), mid, e)
            } else {
                (
                    prev_grapheme(&self.text, self.cursor),
                    self.cursor,
                    next_grapheme(&self.text, self.cursor).min(e),
                )
            }
        };
        if left >= mid || mid >= right {
            return false;
        }
        let left_text = self.text[left..mid].to_string();
        let right_text = self.text[mid..right].to_string();
        if left_text == right_text {
            if self.has_selection() {
                // Identical selection transpose is a no-op
                // (proof25): no undo step, no dirty flag, no
                // phantom success, selection kept.
                return false;
            }
            // Swapping identical clusters changes nothing; still
            // advance the caret like Emacs, but take no undo step
            // and do not dirty the buffer.
            self.cursor = right;
            self.anchor = right;
            self.break_coalesce();
            return true;
        }
        self.snapshot(EditKind::Other);
        self.text
            .replace_range(left..right, &format!("{right_text}{left_text}"));
        self.anchor = right;
        self.cursor = right;
        self.dirty = true;
        self.goal_col = None;
        true
    }
}

/// All matched bracket pairs in `text` as (open, close) byte
/// offsets, skipping offsets masked as string/comment by the
/// highlighter (same masking as `bracket_match`). A closer
/// that does not match the innermost opener is ignored
/// (recovery), so hostile/mismatched text yields the pairs
/// that are unambiguous and nothing invented.
/// Hash of the document text a selection-ladder step was
/// computed on (see `Document::shrink_selection`).
fn selection_text_hash(text: &str) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

fn bracket_pairs(text: &str, masked: &[bool]) -> Vec<(usize, usize)> {
    let mut stack: Vec<(char, usize)> = Vec::new();
    let mut pairs = Vec::new();
    for (i, c) in text.char_indices() {
        if masked[i] {
            continue;
        }
        match c {
            '(' | '[' | '{' => stack.push((c, i)),
            ')' | ']' | '}' => {
                let want = match c {
                    ')' => '(',
                    ']' => '[',
                    _ => '{',
                };
                if let Some(&(open, at)) = stack.last() {
                    if open == want {
                        stack.pop();
                        pairs.push((at, i));
                    }
                }
            }
            _ => {}
        }
    }
    pairs
}

/// Byte ranges of standalone number tokens in `text` (see
/// `adjust_number` for the recognised forms). Digits glued to
/// an identifier character, `_`, or a `.` on either side are
/// part of something else and are not tokens.
fn number_tokens(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let glued = |i: usize| -> bool {
        // Char before byte i glues a token to an identifier.
        if i == 0 {
            return false;
        }
        let prev = text[..i].chars().next_back().unwrap_or(' ');
        prev.is_alphanumeric() || prev == '_' || prev == '.'
    };
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        // Optional sign: '-' directly before a digit, not glued
        // to a word/number before it.
        let start = if c == '-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() && !glued(i)
        {
            i
        } else if c.is_ascii_digit() && !glued(i) {
            i
        } else {
            i += text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            continue;
        };
        let digits_start = if bytes[start] == b'-' {
            start + 1
        } else {
            start
        };
        // Radix literals: 0x / 0b / 0o (no sign handling beyond
        // the '-' already consumed).
        if bytes[digits_start] == b'0'
            && digits_start + 1 < bytes.len()
            && matches!(
                bytes[digits_start + 1],
                b'x' | b'X' | b'b' | b'B' | b'o' | b'O'
            )
        {
            let radix = match bytes[digits_start + 1].to_ascii_lowercase() {
                b'x' => 16,
                b'b' => 2,
                _ => 8,
            };
            let mut end = digits_start + 2;
            while end < bytes.len() && (bytes[end] as char).is_digit(radix) {
                end += 1;
            }
            // Need at least one digit, and the token must not be
            // glued to an identifier char after it (`0x1g`).
            let after_glued = end < bytes.len() && {
                let next = text[end..].chars().next().unwrap_or(' ');
                next.is_alphanumeric() || next == '_'
            };
            if end > digits_start + 2 && !after_glued {
                tokens.push((start, end));
            }
            i = end.max(start + 1);
            continue;
        }
        // Decimal integer or fraction.
        let mut end = digits_start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end < bytes.len()
            && bytes[end] == b'.'
            && end + 1 < bytes.len()
            && bytes[end + 1].is_ascii_digit()
        {
            end += 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
        }
        let after_glued = end < bytes.len() && {
            let next = text[end..].chars().next().unwrap_or(' ');
            next.is_alphanumeric()
                || next == '_'
                // `1.2.3` is a version, not the fraction `1.2`.
                || (next == '.'
                    && end + 1 < bytes.len()
                    && bytes[end + 1].is_ascii_digit())
        };
        if !after_glued {
            tokens.push((start, end));
        }
        i = end.max(start + 1);
    }
    tokens
}

/// Adjust one number token by `delta`, preserving its form.
/// None when the value cannot be represented exactly (very
/// long tokens) — the caller then leaves it untouched.
fn adjust_token(token: &str, delta: i64) -> Option<String> {
    let (sign, body) = match token.strip_prefix('-') {
        Some(rest) => (-1i128, rest),
        None => (1i128, token),
    };
    // Radix literals.
    if body.len() > 2 && body.starts_with('0') {
        let (radix, digits) = match body.as_bytes()[1] {
            b'x' | b'X' => (16, &body[2..]),
            b'b' | b'B' => (2, &body[2..]),
            b'o' | b'O' => (8, &body[2..]),
            _ => (0, ""),
        };
        if radix != 0 {
            if digits.len() > 30 {
                return None;
            }
            let value = i128::from_str_radix(digits, radix).ok()? * sign;
            let new = value.checked_add(i128::from(delta))?;
            let upper = digits.chars().any(|c| c.is_ascii_uppercase());
            let rendered = render_radix(new.unsigned_abs(), radix, upper);
            let padded = format!("{rendered:0>width$}", width = digits.len());
            let prefix = &body[..2];
            return Some(if new < 0 {
                format!("-{prefix}{padded}")
            } else {
                format!("{prefix}{padded}")
            });
        }
    }
    // Decimal fraction: step by one unit in the last place.
    if let Some((int_part, frac_part)) = body.split_once('.') {
        if int_part.len() + frac_part.len() > 30 {
            return None;
        }
        let scale = 10i128.checked_pow(frac_part.len() as u32)?;
        let units =
            (int_part.parse::<i128>().ok()? * scale + frac_part.parse::<i128>().ok()?) * sign;
        let new = units.checked_add(i128::from(delta))?;
        // Integer zero-padding preserved too (proof20:
        // 007.50 adjusted to 7.51).
        let rendered = format!(
            "{:0>int_width$}.{:0>width$}",
            new.unsigned_abs() / scale as u128,
            new.unsigned_abs() % scale as u128,
            int_width = int_part.len(),
            width = frac_part.len()
        );
        // Preserve a leading zero the original had (`0.5`, not
        // `.5` — the token always has an integer part, and the
        // render above always emits one).
        return Some(if new < 0 {
            format!("-{rendered}")
        } else {
            rendered
        });
    }
    // Plain decimal integer, zero padding preserved.
    if body.len() > 30 {
        return None;
    }
    let value = body.parse::<i128>().ok()? * sign;
    let new = value.checked_add(i128::from(delta))?;
    let rendered = format!("{:0>width$}", new.unsigned_abs(), width = body.len());
    Some(if new < 0 {
        format!("-{rendered}")
    } else {
        rendered
    })
}

fn render_radix(mut value: u128, radix: u32, upper: bool) -> String {
    if value == 0 {
        return "0".to_string();
    }
    let mut out = Vec::new();
    while value > 0 {
        let digit = (value % u128::from(radix)) as u32;
        let c = char::from_digit(digit, radix).unwrap_or('0');
        out.push(if upper { c.to_ascii_uppercase() } else { c });
        value /= u128::from(radix);
    }
    out.iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn doc(text: &str) -> Document {
        Document::from_path(PathBuf::from("test.rs"), text.to_string())
    }

    fn caret(doc: &mut Document, offset: usize) {
        doc.cursor = offset;
        doc.anchor = offset;
    }

    fn select(doc: &mut Document, a: usize, b: usize) {
        doc.anchor = a;
        doc.cursor = b;
    }

    fn select_all(doc: &mut Document) {
        doc.anchor = 0;
        doc.cursor = doc.text.len();
    }

    // ---- delete_word_forward ----

    #[test]
    fn delete_word_forward_mirrors_back() {
        let mut d = doc("foo bar baz");
        caret(&mut d, 0);
        d.delete_word_forward();
        assert_eq!(d.text, " bar baz");
        // Whitespace then word go together, like word_right.
        d.delete_word_forward();
        assert_eq!(d.text, " baz");
        assert!(d.undo());
        assert_eq!(d.text, " bar baz");
    }

    #[test]
    fn delete_word_forward_selection_and_eof_noop() {
        let mut d = doc("hello world");
        select(&mut d, 0, 5);
        d.delete_word_forward();
        assert_eq!(d.text, " world");
        let end = d.text.len();
        caret(&mut d, end);
        let dirty = d.dirty;
        d.delete_word_forward();
        assert_eq!(d.text, " world");
        assert_eq!(d.dirty, dirty);
        // Punctuation run is its own word, as with move_word_right.
        let mut d = doc("a...b");
        caret(&mut d, 1);
        d.delete_word_forward();
        assert_eq!(d.text, "ab");
    }

    // ---- select_line ----

    #[test]
    fn select_line_includes_newline_and_extends() {
        let mut d = doc("one\ntwo\nthree\n");
        caret(&mut d, 5); // inside "two"
        assert!(d.select_line());
        assert_eq!(d.selected_text(), "two\n");
        assert!(d.select_line());
        assert_eq!(d.selected_text(), "two\nthree\n");
        // Already to EOF: no-op.
        assert!(!d.select_line());
        assert_eq!(d.selected_text(), "two\nthree\n");
    }

    #[test]
    fn select_line_last_line_without_newline() {
        let mut d = doc("one\ntwo");
        caret(&mut d, 6);
        assert!(d.select_line());
        assert_eq!(d.selected_text(), "two");
        assert!(!d.select_line());
        // Empty document: selecting the one empty line is a
        // no-op, not a phantom selection.
        let mut d = doc("");
        assert!(!d.select_line());
    }

    // ---- expand_selection ----

    #[test]
    fn expand_walks_word_bracket_line_paragraph_document() {
        let mut d = doc("let x = f(alpha + beta);\nsecond line\n\nnext para\n");
        caret(&mut d, 10); // inside alpha
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "alpha");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "alpha + beta");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "(alpha + beta)");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "let x = f(alpha + beta);");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "let x = f(alpha + beta);\nsecond line");
        assert!(d.expand_selection());
        assert_eq!(
            d.selected_text(),
            "let x = f(alpha + beta);\nsecond line\n\nnext para\n"
        );
        assert!(!d.expand_selection());
    }

    #[test]
    fn shrink_walks_the_expand_ladder_back_down() {
        let mut d = doc("let x = f(alpha + beta);\nsecond line\n");
        caret(&mut d, 10);
        // Nothing expanded yet: shrink is an honest no-op.
        assert!(!d.shrink_selection());
        let mut seen = Vec::new();
        while d.expand_selection() {
            seen.push(d.selection());
        }
        assert!(seen.len() >= 3);
        // Shrink restores each previous selection exactly,
        // ending back at the original caret.
        for expected in seen.iter().rev().skip(1) {
            assert!(d.shrink_selection());
            assert_eq!(d.selection(), *expected);
        }
        assert!(d.shrink_selection());
        assert_eq!(d.selection(), (10, 10));
        assert!(!d.shrink_selection());
        // Re-expanding after shrinking starts a fresh ladder
        // that shrinks again.
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "alpha");
        assert!(d.shrink_selection());
        assert_eq!(d.selection(), (10, 10));
    }

    #[test]
    fn shrink_refuses_after_edit_or_manual_move() {
        // Editing between expand and shrink invalidates the
        // ladder: stale offsets are never selected.
        let mut d = doc("alpha beta\n");
        caret(&mut d, 1);
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "alpha");
        d.insert("x"); // replaces the selection, text changes
        assert!(!d.shrink_selection());
        // Moving the selection off the ladder also refuses,
        // and clears it so a later shrink cannot resurrect it.
        let mut d = doc("alpha beta\n");
        caret(&mut d, 1);
        assert!(d.expand_selection());
        caret(&mut d, 8);
        assert!(!d.shrink_selection());
        assert!(!d.shrink_selection());
    }

    #[test]
    fn expand_inside_string_and_nested_brackets() {
        let mut d = doc("call(\"hello world\", [1, {2: 3}])\n");
        caret(&mut d, 8); // inside hello
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "hello");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "hello world");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "\"hello world\"");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "\"hello world\", [1, {2: 3}]");
    }

    #[test]
    fn expand_ignores_brackets_in_strings_and_comments() {
        // The `)` inside the string and the one in the comment
        // must not close either call.
        let mut d = doc("g(f(\")\")) // ) comment\n");
        caret(&mut d, 2);
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "f");
        assert!(d.expand_selection());
        // Interior of the outer call (the string/comment
        // closers did not end either call early).
        assert_eq!(d.selected_text(), "f(\")\")");
        assert!(d.expand_selection());
        assert_eq!(d.selected_text(), "(f(\")\"))");
    }

    #[test]
    fn expand_hostile_text_never_panics() {
        for text in [
            "",
            "((((",
            "))))",
            "([)]",
            "\0\0 ( \u{202e} x ) \0",
            "a".repeat(100_000).as_str(),
        ] {
            let mut d = doc(text);
            caret(&mut d, text.len() / 2);
            for _ in 0..12 {
                if !d.expand_selection() {
                    break;
                }
                let (a, b) = d.selection();
                assert!(d.text.is_char_boundary(a) && d.text.is_char_boundary(b));
            }
        }
    }

    // ---- reverse / dedupe ----

    #[test]
    fn reverse_lines_document_and_selection() {
        let mut d = doc("a\nb\nc\n");
        assert!(d.reverse_lines());
        assert_eq!(d.text, "c\nb\na\n");
        assert!(d.undo());
        assert_eq!(d.text, "a\nb\nc\n");
        select(&mut d, 0, 3); // lines a, b
        assert!(d.reverse_lines());
        assert_eq!(d.text, "b\na\nc\n");
        // Single line / palindrome: no-op, no dirty flag.
        let mut d = doc("only\n");
        assert!(!d.reverse_lines());
        assert!(!d.dirty);
        let mut d = doc("a\nb\na\n");
        assert!(!d.reverse_lines());
        assert!(!d.dirty);
    }

    #[test]
    fn remove_duplicate_lines_keeps_first() {
        let mut d = doc("b\na\nb\nA\na\n\n\n");
        assert_eq!(d.remove_duplicate_lines(), 3);
        assert_eq!(d.text, "b\na\nA\n\n");
        assert!(d.undo());
        assert_eq!(d.text, "b\na\nb\nA\na\n\n\n");
        // Selection scope only.
        select(&mut d, 0, 5); // b, a, b
        assert_eq!(d.remove_duplicate_lines(), 1);
        assert_eq!(d.text, "b\na\nA\na\n\n\n");
        // No duplicates: honest 0, untouched.
        let mut d = doc("x\ny\n");
        assert_eq!(d.remove_duplicate_lines(), 0);
        assert!(!d.dirty);
        assert!(!d.undo());
    }

    // ---- convert_indentation ----

    #[test]
    fn convert_indentation_both_ways_preserves_columns() {
        let mut d = doc("\tfoo\n\t\tbar\n  baz\nno indent\n\t\n");
        assert_eq!(d.convert_indentation(false, 4), 2);
        assert_eq!(d.text, "    foo\n        bar\n  baz\nno indent\n\t\n");
        assert_eq!(d.convert_indentation(true, 4), 2);
        assert_eq!(d.text, "\tfoo\n\t\tbar\n  baz\nno indent\n\t\n");
        // Mixed indent: tab advances to the next stop.
        let mut d = doc("  \tfoo\n");
        assert_eq!(d.convert_indentation(false, 4), 1);
        assert_eq!(d.text, "    foo\n");
        // Remainder spaces survive conversion to tabs.
        let mut d = doc("      foo\n");
        assert_eq!(d.convert_indentation(true, 4), 1);
        assert_eq!(d.text, "\t  foo\n");
        // Interior whitespace is never touched.
        let mut d = doc("\ta\tb  c\n");
        d.convert_indentation(false, 2);
        assert_eq!(d.text, "  a\tb  c\n");
        // Already converted: honest 0.
        let mut d = doc("    foo\n");
        assert_eq!(d.convert_indentation(false, 4), 0);
        assert!(!d.dirty);
    }

    #[test]
    fn convert_indentation_selection_scope_and_width_clamp() {
        let mut d = doc("\ta\n\tb\n");
        select(&mut d, 0, 2); // first line only
        assert_eq!(d.convert_indentation(false, 4), 1);
        assert_eq!(d.text, "    a\n\tb\n");
        // Width 0 / huge widths clamp instead of dividing by 0.
        let mut d = doc("\ta\n");
        assert_eq!(d.convert_indentation(false, 0), 1);
        assert_eq!(d.text, " a\n");
        let mut d = doc("\ta\n");
        d.convert_indentation(false, usize::MAX);
        assert_eq!(d.text, format!("{}a\n", " ".repeat(16)));
    }

    // ---- adjust_number ----

    #[test]
    fn adjust_number_decimal_forms() {
        let mut d = doc("count = 41\n");
        caret(&mut d, 9);
        assert_eq!(d.adjust_number(1), 1);
        assert_eq!(d.text, "count = 42\n");
        assert_eq!(d.selected_text(), "42");
        // Repeat on the selection keeps adjusting.
        assert_eq!(d.adjust_number(-2), 1);
        assert_eq!(d.text, "count = 40\n");
        assert!(d.undo());
        assert_eq!(d.text, "count = 42\n");
        // Zero padding preserved, growing when needed.
        let mut d = doc("id 007 and 099");
        caret(&mut d, 4);
        d.adjust_number(1);
        assert_eq!(d.text, "id 008 and 099");
        caret(&mut d, 13);
        d.adjust_number(1);
        assert_eq!(d.text, "id 008 and 100");
        // Negative numbers and crossing zero.
        let mut d = doc("temp -1 deg");
        caret(&mut d, 6);
        d.adjust_number(1);
        assert_eq!(d.text, "temp 0 deg");
        d.adjust_number(-1);
        assert_eq!(d.text, "temp -1 deg");
        // `a-1`: the minus is an operator, adjust the 1.
        let mut d = doc("x = a-1");
        caret(&mut d, 6);
        d.adjust_number(1);
        assert_eq!(d.text, "x = a-2");
    }

    #[test]
    fn adjust_number_fraction_and_radix() {
        let mut d = doc("pi ~ 3.14, ratio 0.5");
        caret(&mut d, 6);
        d.adjust_number(1);
        assert_eq!(d.text, "pi ~ 3.15, ratio 0.5");
        caret(&mut d, 19);
        d.adjust_number(-1);
        assert_eq!(d.text, "pi ~ 3.15, ratio 0.4");
        // Fraction borrow across the point.
        let mut d = doc("1.00");
        caret(&mut d, 1);
        d.adjust_number(-1);
        assert_eq!(d.text, "0.99");
        // Hex keeps prefix, width and letter case.
        let mut d = doc("mask 0x00FF and 0xab");
        caret(&mut d, 8);
        d.adjust_number(1);
        assert_eq!(d.text, "mask 0x0100 and 0xab");
        caret(&mut d, 20);
        d.adjust_number(1);
        assert_eq!(d.text, "mask 0x0100 and 0xac");
        // Binary / octal.
        let mut d = doc("0b101 0o17");
        caret(&mut d, 2);
        d.adjust_number(1);
        assert_eq!(d.text, "0b110 0o17");
        caret(&mut d, 9);
        d.adjust_number(1);
        assert_eq!(d.text, "0b110 0o20");
    }

    #[test]
    fn adjust_number_selection_all_and_identifier_safety() {
        let mut d = doc("v2 has 3 cats and 10 dogs, id abc123, n 1_000");
        select_all(&mut d);
        // Only the standalone 3 and 10 change.
        assert_eq!(d.adjust_number(1), 2);
        assert_eq!(d.text, "v2 has 4 cats and 11 dogs, id abc123, n 1_000");
        assert!(d.undo());
        // Caret on identifier digits: nothing.
        caret(&mut d, 1);
        assert_eq!(d.adjust_number(1), 0);
        assert_eq!(d.text, "v2 has 3 cats and 10 dogs, id abc123, n 1_000");
        // No number at caret.
        caret(&mut d, 4);
        assert_eq!(d.adjust_number(1), 0);
        // Huge token: skipped, never rounded or panicking.
        let big = format!("n {} end", "9".repeat(40));
        let mut d = doc(&big);
        caret(&mut d, 5);
        assert_eq!(d.adjust_number(1), 0);
        assert_eq!(d.text, big);
        // Version-like dotted numbers are not fractions.
        let mut d = doc("version 1.2.3");
        select_all(&mut d);
        assert_eq!(d.adjust_number(1), 0);
        assert_eq!(d.text, "version 1.2.3");
    }

    // ---- transpose_chars ----

    #[test]
    fn transpose_chars_positions() {
        let mut d = doc("abcd");
        caret(&mut d, 2);
        assert!(d.transpose_chars());
        assert_eq!(d.text, "acbd");
        assert_eq!(d.cursor, 3);
        // Line start swaps the first two.
        caret(&mut d, 0);
        assert!(d.transpose_chars());
        assert_eq!(d.text, "cabd");
        // Line end swaps the last two.
        caret(&mut d, 4);
        assert!(d.transpose_chars());
        assert_eq!(d.text, "cadb");
        assert!(d.undo());
        assert_eq!(d.text, "cabd");
        // Selection swaps with the following character.
        select(&mut d, 0, 2);
        assert!(d.transpose_chars());
        assert_eq!(d.text, "bcad");
    }

    #[test]
    fn transpose_chars_graphemes_and_noops() {
        // Combining mark moves with its base character.
        let mut d = doc("e\u{301}x");
        caret(&mut d, 3); // after é cluster
        assert!(d.transpose_chars());
        assert_eq!(d.text, "xe\u{301}");
        // Single char / empty line / selection at EOF: no-op.
        let mut d = doc("a\n\nb");
        caret(&mut d, 0);
        assert!(!d.transpose_chars());
        caret(&mut d, 2);
        assert!(!d.transpose_chars());
        select(&mut d, 3, 4);
        assert!(!d.transpose_chars());
        assert!(!d.dirty);
        // Identical neighbours: caret advances, no undo step.
        let mut d = doc("aa");
        caret(&mut d, 1);
        assert!(d.transpose_chars());
        assert_eq!(d.cursor, 2);
        assert!(!d.dirty);
        assert!(!d.undo());
    }

    #[test]
    fn transforms_hostile_input_never_panics_or_loses_text() {
        let text = "\0\t\0\n\u{202e}evil\u{202c}\n\0\t\0\n99999999999999999999999999999999999999\n";
        let mut d = doc(text);
        assert_eq!(d.remove_duplicate_lines(), 1);
        assert!(d.undo());
        assert_eq!(d.text, text);
        d.convert_indentation(false, 4);
        d.convert_indentation(true, 4);
        d.reverse_lines();
        d.reverse_lines();
        select_all(&mut d);
        d.adjust_number(1);
        // Every line is still present after the round trips
        // (order/content of the number line may differ by the
        // documented skip: it is too large, so it is intact).
        assert_eq!(d.line_count(), 5);
        assert!(d.text.contains("99999999999999999999999999999999999999"));
    }
    #[test]
    fn proof7_forged_caret_transforms_do_not_panic() {
        // delete_word_forward/transpose_chars used the pub
        // cursor raw: forged past-end / mid-char carets panicked.
        for (text, cursor) in [
            ("hello world", usize::MAX),
            ("éx", 1),
            ("aé b", 2),
            ("hello", 999),
        ] {
            let mut doc = Document::untitled(1);
            doc.text = text.to_string();
            doc.cursor = cursor;
            doc.anchor = cursor;
            doc.delete_word_forward();
            let mut doc = Document::untitled(1);
            doc.text = text.to_string();
            doc.cursor = cursor;
            doc.anchor = cursor;
            let _ = doc.transpose_chars();
        }
    }
}
