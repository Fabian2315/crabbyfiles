//! Mouse text selection over the terminal grid + scrollback.
//!
//! Pure model (no PTY, no window): a selection is an anchor and a
//! head in *absolute* line coordinates — the same indexing
//! `search::SearchMatch::line` and `TabSession::search_lines` use
//! (oldest scrollback line first, live screen last) — so a
//! selection stays put while the view scrolls. Columns are cell
//! columns. Extraction trims trailing blanks per line (terminals
//! pad rows with spaces; copying that padding is never wanted)
//! and joins lines with `\n`.
//!
//! Two modes, like Windows Terminal: linear (stream) selection
//! by default, and block (rectangular) selection with Alt+drag,
//! which selects the same column span on every line in the
//! rectangle — the way to lift one column out of tabular output.
//! Block extraction treats cells past a short line's end as
//! spaces, then trims trailing blanks per line like the linear
//! form, so every extracted row starts at the same column.
//!
//! When scrollback trims at its cap,
//! [`Selection::shift_for_trim`] re-anchors the selection to
//! the same text (clamping to the first retained line on a
//! partial trim, clearing when the whole selection was
//! trimmed away), so the highlight and a later copy never
//! silently point at newer text. Typing, pasting, or
//! switching tabs still clears the selection in the GUI.

/// Caps for [`Selection::extract`]. Real selections are bounded
/// by the grid (2,000-line scrollback, terminal width), so these
/// only bite on hostile/hand-built coordinates: without them a
/// selection spanning `0..=usize::MAX` lines or columns would
/// loop/allocate without bound building the copy text.
pub const MAX_EXTRACT_LINES: usize = 100_000;
/// Widest row [`Selection::extract`] will materialise.
pub const MAX_EXTRACT_COLS: usize = 16_384;
/// Largest copy text [`Selection::extract`] will build.
pub const MAX_EXTRACT_BYTES: usize = 16 * 1024 * 1024;
/// Longest token [`word_range`] will expand to.
pub const MAX_WORD_CHARS: usize = 8_192;
/// Aggregate examined-chars budget per extract (proof 17:
/// rows of spaces collect+trim 16k chars each and the byte
/// cap only saw the post-trim row, so examined work was
/// unbounded and truncation stayed false).
pub const MAX_EXTRACT_EXAMINED_CHARS: usize = 16 * 1024 * 1024;

/// One cell position: absolute line + cell column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CellPos {
    pub line: usize,
    pub col: usize,
}

impl CellPos {
    pub fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

/// Which pane a selection belongs to (the split pane is a second
/// session; a selection never spans both).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneId {
    Primary,
    Secondary,
}

/// How a drag selection covers cells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SelectionMode {
    /// Stream selection: from the start cell to the end cell,
    /// whole lines in between (the plain-drag default).
    #[default]
    Linear,
    /// Rectangular selection: the same column span on every
    /// line between the anchor and head lines (Alt+drag).
    Block,
}

/// An in-progress or finished drag selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub pane: PaneId,
    pub anchor: CellPos,
    pub head: CellPos,
    pub mode: SelectionMode,
    /// True while the mouse button is still down (dragging).
    pub dragging: bool,
}

impl Selection {
    pub fn start(pane: PaneId, at: CellPos) -> Self {
        Self::start_mode(pane, at, SelectionMode::Linear)
    }

    /// Start a block (rectangular) selection, Alt+drag.
    pub fn start_block(pane: PaneId, at: CellPos) -> Self {
        Self::start_mode(pane, at, SelectionMode::Block)
    }

    pub fn start_mode(pane: PaneId, at: CellPos, mode: SelectionMode) -> Self {
        Self {
            pane,
            anchor: at,
            head: at,
            mode,
            dragging: true,
        }
    }

    pub fn is_block(&self) -> bool {
        self.mode == SelectionMode::Block
    }

    /// Normalised rectangle for a block selection:
    /// `(first_line, last_line, first_col, last_col)`, all
    /// inclusive, regardless of drag direction. For a linear
    /// selection this is still the bounding box of its range,
    /// which is not the set of selected cells — check
    /// [`Selection::is_block`] before treating it as one.
    pub fn block_rect(&self) -> (usize, usize, usize, usize) {
        (
            self.anchor.line.min(self.head.line),
            self.anchor.line.max(self.head.line),
            self.anchor.col.min(self.head.col),
            self.anchor.col.max(self.head.col),
        )
    }

    /// `(lines, columns)` the selection spans: for a block, the
    /// rectangle's size; for linear, the line count and the
    /// widest line's selected width is not tracked, so columns
    /// is the bounding-box width.
    pub fn dimensions(&self) -> (usize, usize) {
        let (first_line, last_line, first_col, last_col) = self.block_rect();
        // Saturating: hostile endpoints at usize::MAX must not
        // overflow (debug panic / release wrap to a tiny size
        // the status bar would then report as fact).
        (
            (last_line - first_line).saturating_add(1),
            (last_col - first_col).saturating_add(1),
        )
    }

    pub fn extend_to(&mut self, at: CellPos) {
        self.head = at;
    }

    /// Move the head by a signed delta (keyboard selection),
    /// saturating at 0 and at `usize::MAX` instead of wrapping
    /// for extreme deltas such as `isize::MIN`.
    pub fn extend_by(&mut self, dline: isize, dcol: isize) {
        self.head = CellPos::new(
            self.head.line.saturating_add_signed(dline),
            self.head.col.saturating_add_signed(dcol),
        );
    }

    /// Geometric containment: block selections contain their
    /// whole rectangle, linear selections their stream range
    /// (whole lines between the endpoints). A click (empty
    /// selection) geometrically contains its one cell even
    /// though it selects nothing for copy purposes.
    pub fn contains(&self, pos: CellPos) -> bool {
        if self.is_block() {
            let (first_line, last_line, first_col, last_col) = self.block_rect();
            (first_line..=last_line).contains(&pos.line)
                && (first_col..=last_col).contains(&pos.col)
        } else {
            let (start, end) = self.range();
            if pos.line < start.line || pos.line > end.line {
                return false;
            }
            if pos.line == start.line && pos.col < start.col {
                return false;
            }
            !(pos.line == end.line && pos.col > end.col)
        }
    }

    pub fn finish(&mut self) {
        self.dragging = false;
    }

    /// Re-anchor after the grid dropped `trimmed` oldest
    /// scrollback lines: every retained line's absolute index
    /// decreases by `trimmed`, so the endpoints must too or the
    /// highlight (and a later copy) points at newer text than
    /// the user selected.
    ///
    /// Returns `false` when nothing of the selection survives —
    /// both endpoints were trimmed away, or clamping collapsed
    /// a finished selection to a single cell (a plain click
    /// selects nothing) — and the caller clears it. A partial
    /// trim clamps the lost endpoint to the first retained
    /// line: column 0 for a linear selection, so the retained
    /// suffix stays selected and a copy returns that suffix;
    /// its own column for a block selection, so the
    /// rectangle's column span is preserved. A selection still
    /// being dragged is kept even if it collapses: the head
    /// will move in the new coordinates as the drag continues.
    pub fn shift_for_trim(&mut self, trimmed: usize) -> bool {
        if trimmed == 0 {
            return true;
        }
        if self.range().1.line < trimmed {
            return false;
        }
        let block = self.is_block();
        let shift = |pos: CellPos| {
            if pos.line >= trimmed {
                CellPos::new(pos.line - trimmed, pos.col)
            } else if block {
                CellPos::new(0, pos.col)
            } else {
                CellPos::new(0, 0)
            }
        };
        self.anchor = shift(self.anchor);
        self.head = shift(self.head);
        self.dragging || !self.is_empty()
    }

    /// Ordered (start, end) regardless of drag direction. `end`
    /// is inclusive: the cell under the mouse is selected.
    pub fn range(&self) -> (CellPos, CellPos) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    /// A click with no drag selects nothing (single cell counts
    /// only once the user actually dragged onto it — anchor ==
    /// head after mouse-up means "just a click", clear it).
    pub fn is_empty(&self) -> bool {
        self.anchor == self.head
    }

    /// Inclusive column span selected on absolute `line`, if any.
    /// `line_len` is the line's length in cells/chars (not
    /// bytes — a byte length overextends the highlight on
    /// multi-byte text) and bounds the span for middle lines.
    /// A block selection yields its rectangle's column span on
    /// every line in the rectangle, clipped to the line; a line
    /// shorter than the rectangle's left edge selects nothing.
    pub fn cols_on_line(&self, line: usize, line_len: usize) -> Option<(usize, usize)> {
        // A click selects nothing (see is_empty): it must
        // not highlight or extract the cell under it
        // (proof 17).
        if self.is_empty() {
            return None;
        }
        if self.is_block() {
            let (first_line, last_line, first_col, last_col) = self.block_rect();
            if line < first_line || line > last_line || first_col >= line_len {
                return None;
            }
            return Some((first_col, last_col.min(line_len - 1)));
        }
        let (start, end) = self.range();
        if line < start.line || line > end.line {
            return None;
        }
        if line_len == 0 {
            return None;
        }
        // A start column past this (short) line's end selects
        // nothing on it — clamping to the last cell would
        // highlight a cell extract() does not return.
        if line == start.line && start.col >= line_len {
            return None;
        }
        let last = line_len - 1;
        let from = if line == start.line { start.col } else { 0 };
        let to = if line == end.line {
            end.col.min(last)
        } else {
            last
        };
        Some((from, to.max(from)))
    }

    /// Extract the selected text from absolute lines (as produced
    /// by `TabSession::search_lines`, trailing blanks already
    /// trimmed there; trimmed again here so any caller is safe).
    /// A block selection extracts the rectangle's column span
    /// from every line in it: cells past a short line's end read
    /// as spaces, and trailing blanks are trimmed per line, so
    /// every extracted row starts at the rectangle's left edge.
    /// Lines past the end of `lines` contribute an empty row in
    /// both modes, so the selection's line count is preserved.
    ///
    /// Bounded by [`MAX_EXTRACT_LINES`]/[`MAX_EXTRACT_COLS`]/
    /// [`MAX_EXTRACT_BYTES`] so hostile coordinates cannot loop
    /// or allocate without limit; use
    /// [`Selection::extract_capped`] to learn whether the caps
    /// truncated the text (real grid selections never reach
    /// them).
    pub fn extract(&self, lines: &[String]) -> String {
        self.extract_capped(lines).0
    }

    /// [`Selection::extract`] plus whether a cap truncated the
    /// result. Truncation keeps the first rows/columns/bytes.
    pub fn extract_capped(&self, lines: &[String]) -> (String, bool) {
        if self.is_empty() {
            return (String::new(), false);
        }
        let (first_line, last_line) = if self.is_block() {
            let (first, last, _, _) = self.block_rect();
            (first, last)
        } else {
            let (start, end) = self.range();
            (start.line, end.line)
        };
        let span = (last_line - first_line).saturating_add(1);
        let rows = span.min(MAX_EXTRACT_LINES);
        let mut truncated = span > rows;
        let mut out = String::new();
        let mut examined = 0usize;
        for offset in 0..rows {
            // offset < span, so this cannot overflow.
            let line_idx = first_line + offset;
            let (row, row_examined) =
                self.extract_row(lines.get(line_idx), line_idx, &mut truncated);
            examined = examined.saturating_add(row_examined);
            if examined > MAX_EXTRACT_EXAMINED_CHARS {
                truncated = true;
                // Keep what was already extracted; the row
                // that crossed the budget is not appended.
                break;
            }
            let sep = usize::from(offset > 0);
            if out.len() + sep + row.len() > MAX_EXTRACT_BYTES {
                if offset > 0 && out.len() < MAX_EXTRACT_BYTES {
                    out.push('\n');
                }
                let room = MAX_EXTRACT_BYTES.saturating_sub(out.len());
                let mut cut = room.min(row.len());
                while cut > 0 && !row.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&row[..cut]);
                truncated = true;
                break;
            }
            if offset > 0 {
                out.push('\n');
            }
            out.push_str(&row);
        }
        (out, truncated)
    }

    /// Returns the row text and how many chars were
    /// examined to produce it (bounded counting: a huge
    /// line with a small selection was counted whole,
    /// proof 17).
    fn extract_row(
        &self,
        line: Option<&String>,
        line_idx: usize,
        truncated: &mut bool,
    ) -> (String, usize) {
        let Some(line) = line else {
            return (String::new(), 0);
        };
        if self.is_block() {
            let (_, _, first_col, last_col) = self.block_rect();
            let width = (last_col - first_col).saturating_add(1);
            if width > MAX_EXTRACT_COLS {
                *truncated = true;
            }
            let take = width.min(MAX_EXTRACT_COLS);
            // Charge the real skip (proof 18), but only what
            // iteration actually reaches (proof21): a short
            // row at a huge first_col was charged first_col
            // examined chars although skip() stops at the
            // line end. Counting is capped at the budget.
            let examined = line
                .chars()
                .take(
                    first_col
                        .saturating_add(take)
                        .min(MAX_EXTRACT_EXAMINED_CHARS + 1),
                )
                .count();
            let row: String = line.chars().skip(first_col).take(take).collect();
            return (row.trim_end().to_string(), examined);
        }
        let (start, end) = self.range();
        let from_want = if line_idx == start.line { start.col } else { 0 };
        let to_want = if line_idx == end.line {
            end.col.saturating_add(1)
        } else {
            usize::MAX
        };
        // Only count as far as the answer can depend on:
        // from + cap + 1 (to judge truncation), or the
        // selection end, whichever is smaller.
        let count_cap = from_want
            .saturating_add(MAX_EXTRACT_COLS)
            .saturating_add(1)
            .min(to_want.max(from_want));
        let char_len = line.chars().take(count_cap).count();
        let from = from_want.min(char_len);
        let to = to_want.min(char_len);
        if char_len.saturating_sub(from) > MAX_EXTRACT_COLS {
            *truncated = true;
        }
        let take = to.saturating_sub(from).min(MAX_EXTRACT_COLS);
        let row: String = line.chars().skip(from).take(take).collect();
        (row.trim_end().to_string(), char_len)
    }
}

/// Expand a click position to the word around it (double-click).
/// Word characters are alphanumerics (plus combining marks, so
/// a decomposed accent does not split the word) and
/// `_-.`/`/`/`~`/`:`/`\\`/`@`/`+`/`=`/`$`/`%`, so file paths
/// (POSIX and Windows), `user@host:path`, `--flag=value`,
/// `$HOME/bin`, and `C++` select as one token, matching what
/// users copy out of terminals. A trailing `.` or `:` that
/// follows an alphanumeric is sentence punctuation, not part
/// of the token (`see file.txt.` / `error: msg`), and is
/// trimmed; `..` and a leading `--`/`.` are kept. Expansion is
/// capped at [`MAX_WORD_CHARS`]. Returns `None` on whitespace
/// or past the line's end. `col` is a char/cell column.
pub fn word_range(line: &str, col: usize) -> Option<(usize, usize)> {
    // Collect only the window expansion can reach: the whole
    // line was allocated before the cap applied, so a click
    // at column 0 of a 64 MiB line cost ~256 MiB (proof 12).
    let half = MAX_WORD_CHARS / 2;
    let win_start = col.saturating_sub(half);
    let chars: Vec<char> = line
        .chars()
        .skip(win_start)
        .take(half.saturating_mul(2).saturating_add(1))
        .collect();
    let col = col - win_start;
    let ch = *chars.get(col)?;
    if !is_word_char(ch) {
        return None;
    }
    let mut start = col;
    while start > 0 && col - start < MAX_WORD_CHARS / 2 && is_word_char(chars[start - 1]) {
        start -= 1;
    }
    // Expansion stopped at the cap with word characters
    // still beyond it (or beyond the examined window):
    // the range would be a silently truncated token, so
    // refuse instead of presenting part as the word
    // (proof 16).
    if col - start >= MAX_WORD_CHARS / 2
        && ((start == 0 && win_start > 0) || (start > 0 && is_word_char(chars[start - 1])))
    {
        return None;
    }
    let mut end = col;
    while end + 1 < chars.len() && end - col < MAX_WORD_CHARS / 2 && is_word_char(chars[end + 1]) {
        end += 1;
    }
    if end - col >= MAX_WORD_CHARS / 2
        && ((end + 1 < chars.len() && is_word_char(chars[end + 1]))
            || (end + 1 >= chars.len() && line.chars().nth(win_start + end + 1).is_some()))
    {
        return None;
    }
    // Exact-fit boundary (proof23): half-cap each side
    // plus the clicked char is MAX_WORD_CHARS + 1.
    if end - start + 1 > MAX_WORD_CHARS {
        return None;
    }
    while end > start && matches!(chars[end], '.' | ':') && chars[end - 1].is_alphanumeric() {
        end -= 1;
    }
    // Clicking the trimmed punctuation itself still selects
    // the token before it.
    Some((start + win_start, end + win_start))
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '/' | '~' | ':' | '\\' | '@' | '+' | '=' | '$' | '%'
        )
        // Combining diacritical marks and joiners: part of the
        // preceding grapheme, not token boundaries.
        || matches!(c, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}' | '\u{200c}' | '\u{200d}')
}

/// Prepare clipboard text for pasting into the PTY, plain form:
/// control characters other than tab/newline are stripped (a
/// pasted ESC sequence must never reach the shell), CRLF/CR
/// become the `\r` a terminal sends for Enter, and a trailing
/// newline is kept — the caller warns in the status bar when a
/// paste contains newlines, since each one executes a command
/// line. Implementation is shared with the CrabbyFiles embedded
/// terminal via the included VT model (`crate::core`).
pub fn sanitize_paste(text: &str) -> String {
    crate::core::sanitize_paste_text(text)
}

/// Prepare clipboard text for the focused pane. When the
/// foreground program enabled bracketed paste (DECSET 2004,
/// tracked by the VT grid), the sanitized text is wrapped in
/// `ESC[200~` .. `ESC[201~` so it is inserted literally —
/// multi-line pastes do not run — and any embedded paste
/// terminator in the clipboard is stripped so it cannot close
/// the bracket early. With the mode off this is exactly
/// [`sanitize_paste`]'s safe plain paste.
pub fn prepare_paste(text: &str, bracketed: bool) -> String {
    crate::core::prepare_paste(text, bracketed)
}

/// True when pasting this text would submit at least one
/// non-blank command line: any newline (CR, LF, or CRLF) after
/// non-whitespace content, including a single trailing one —
/// `ls\n` runs `ls` on paste just as surely as `ls\npwd`
/// does, so it must not slip past the caller's warning.
/// Blank lines alone submit nothing.
pub fn paste_submits(text: &str) -> bool {
    // A newline submits whatever non-blank text precedes it
    // on its line; text after the last newline is only typed.
    // Blank is defined the way the paste path + shell see
    // it: sanitize_paste strips controls (except tab), and
    // only ASCII space/tab are shell whitespace. NBSP-family
    // chars survive paste and are not IFS whitespace, so a
    // line containing only NBSP still submits a command
    // (proof14 late audit).
    let mut line_has_content = false;
    for c in text.chars() {
        if c == '\r' || c == '\n' {
            if line_has_content {
                return true;
            }
            line_has_content = false;
        } else if c == ' ' || c == '\t' || c.is_control() {
            // Blank or stripped by sanitize_paste.
        } else {
            line_has_content = true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines() -> Vec<String> {
        vec![
            "hello world   ".into(),
            "second line here".into(),
            "".into(),
            "last".into(),
        ]
    }

    #[test]
    fn extract_single_line_trims_padding() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(0, 6));
        sel.extend_to(CellPos::new(0, 12));
        assert_eq!(sel.extract(&lines()), "world");
    }

    #[test]
    fn extract_multi_line_and_reverse_drag() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(1, 7));
        sel.extend_to(CellPos::new(0, 6));
        // Each line's trailing blanks are trimmed on extract.
        assert_eq!(sel.extract(&lines()), "world\nsecond l");
    }

    #[test]
    fn extract_spans_blank_line() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(1, 0));
        sel.extend_to(CellPos::new(3, 3));
        assert_eq!(sel.extract(&lines()), "second line here\n\nlast");
    }

    #[test]
    fn click_without_drag_is_empty() {
        let sel = Selection::start(PaneId::Secondary, CellPos::new(2, 2));
        assert!(sel.is_empty());
    }

    #[test]
    fn cols_on_line_bounds() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(0, 3));
        sel.extend_to(CellPos::new(2, 5));
        assert_eq!(sel.cols_on_line(0, 10), Some((3, 9)));
        assert_eq!(sel.cols_on_line(1, 10), Some((0, 9)));
        assert_eq!(sel.cols_on_line(2, 10), Some((0, 5)));
        assert_eq!(sel.cols_on_line(3, 10), None);
        assert_eq!(sel.cols_on_line(1, 0), None);
    }

    fn table() -> Vec<String> {
        vec![
            "name     size  mode".into(),
            "alpha    4096  0644".into(),
            "beta       12  0755".into(),
            "g".into(),
            "delta   65536  0600".into(),
        ]
    }

    #[test]
    fn block_extract_lifts_one_column() {
        // Alt+drag over the size column (cols 8..=12).
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(1, 8));
        sel.extend_to(CellPos::new(4, 12));
        sel.finish();
        assert!(sel.is_block());
        assert_eq!(sel.dimensions(), (4, 5));
        // Short line "g" contributes an empty row, keeping the
        // rectangle's line count and column alignment.
        assert_eq!(sel.extract(&table()), " 4096\n   12\n\n65536");
    }

    #[test]
    fn block_reverse_drag_and_single_column() {
        // Dragged up-left: same rectangle as down-right.
        let mut sel = Selection::start_block(PaneId::Secondary, CellPos::new(4, 12));
        sel.extend_to(CellPos::new(1, 8));
        assert_eq!(sel.block_rect(), (1, 4, 8, 12));
        assert_eq!(sel.extract(&table()), " 4096\n   12\n\n65536");
        // One column wide over several lines is not empty, and a
        // one-line block is not empty either; only a click is.
        let mut col = Selection::start_block(PaneId::Primary, CellPos::new(0, 0));
        col.extend_to(CellPos::new(2, 0));
        assert!(!col.is_empty());
        assert_eq!(col.extract(&table()), "n\na\nb");
        let click = Selection::start_block(PaneId::Primary, CellPos::new(2, 2));
        assert!(click.is_empty());
    }

    #[test]
    fn block_cols_on_line_clips_to_line() {
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(1, 8));
        sel.extend_to(CellPos::new(4, 12));
        assert_eq!(sel.cols_on_line(0, 20), None); // above rectangle
        assert_eq!(sel.cols_on_line(1, 20), Some((8, 12)));
        assert_eq!(sel.cols_on_line(2, 20), Some((8, 12))); // same span
        assert_eq!(sel.cols_on_line(3, 1), None); // line ends before block
        assert_eq!(sel.cols_on_line(4, 10), Some((8, 9))); // clipped
        assert_eq!(sel.cols_on_line(5, 20), None); // below rectangle
                                                   // Linear mode is unaffected by the block path.
        let mut lin = Selection::start(PaneId::Primary, CellPos::new(1, 8));
        lin.extend_to(CellPos::new(2, 12));
        assert!(!lin.is_block());
        assert_eq!(lin.cols_on_line(1, 20), Some((8, 19)));
        assert_eq!(lin.cols_on_line(2, 20), Some((0, 12)));
    }

    #[test]
    fn block_extract_past_last_line_keeps_rows() {
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(3, 0));
        sel.extend_to(CellPos::new(6, 3));
        // Lines 5 and 6 do not exist: empty rows, not a panic or
        // a silently shortened rectangle.
        assert_eq!(sel.extract(&table()), "g\ndelt\n\n");
    }

    #[test]
    fn word_range_paths_and_flags() {
        let line = "run cargo test --release in ~/dev/crabby-files now";
        // click inside ~/dev/crabby-files
        let (a, b) = word_range(line, 35).unwrap();
        assert_eq!(&line[a..=b], "~/dev/crabby-files");
        let (a, b) = word_range(line, 18).unwrap();
        assert_eq!(&line[a..=b], "--release");
        assert_eq!(word_range(line, 3), None); // space
        assert_eq!(word_range(line, 999), None);
    }

    fn finished(anchor: (usize, usize), head: (usize, usize)) -> Selection {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(anchor.0, anchor.1));
        sel.extend_to(CellPos::new(head.0, head.1));
        sel.finish();
        sel
    }

    #[test]
    fn trim_above_selection_shifts_both_endpoints() {
        let mut sel = finished((10, 3), (12, 5));
        assert!(sel.shift_for_trim(4));
        assert_eq!(sel.range(), (CellPos::new(6, 3), CellPos::new(8, 5)));
        assert_eq!(sel.cols_on_line(6, 20), Some((3, 19)));
        assert_eq!(sel.cols_on_line(8, 20), Some((0, 5)));
        assert_eq!(sel.cols_on_line(10, 20), None);
    }

    #[test]
    fn trim_exactly_to_selection_start_preserves_column() {
        let mut sel = finished((10, 3), (12, 5));
        assert!(sel.shift_for_trim(10));
        assert_eq!(sel.range(), (CellPos::new(0, 3), CellPos::new(2, 5)));
    }

    #[test]
    fn trim_into_selection_clamps_start_to_first_retained_line() {
        let mut sel = finished((10, 3), (12, 5));
        assert!(sel.shift_for_trim(11));
        assert_eq!(sel.range(), (CellPos::new(0, 0), CellPos::new(1, 5)));
        // Copy after a partial trim returns the retained suffix
        // from the start of the oldest retained line.
        let retained: Vec<String> = vec!["retained line".into(), "second line here".into()];
        assert_eq!(sel.extract(&retained), "retained line\nsecond");
    }

    #[test]
    fn trim_past_selection_clears_it() {
        let mut sel = finished((2, 0), (4, 5));
        assert!(!sel.shift_for_trim(5));
        // Boundary: trimming exactly end.line + 1 also clears.
        let mut sel = finished((2, 0), (4, 5));
        assert!(!sel.shift_for_trim(4 + 1));
    }

    #[test]
    fn trim_reverse_drag_partial_overlap_clamps_head() {
        // Dragged upward: anchor below, head above.
        let mut sel = finished((12, 5), (10, 3));
        assert!(sel.shift_for_trim(11));
        assert_eq!(sel.head, CellPos::new(0, 0));
        assert_eq!(sel.anchor, CellPos::new(1, 5));
        assert_eq!(sel.range(), (CellPos::new(0, 0), CellPos::new(1, 5)));
    }

    #[test]
    fn trim_zero_is_noop_and_preserves_dragging() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(3, 1));
        sel.extend_to(CellPos::new(3, 1));
        assert!(sel.shift_for_trim(0));
        assert!(sel.dragging);
        assert_eq!(sel.anchor, CellPos::new(3, 1));
        assert_eq!(sel.head, CellPos::new(3, 1));
    }

    #[test]
    fn extract_after_trim_returns_same_text() {
        let all: Vec<String> = (0..8).map(|i| format!("line {i} text")).collect();
        let mut sel = finished((5, 5), (7, 6));
        let before = sel.extract(&all);
        let retained: Vec<String> = all[4..].to_vec();
        assert!(sel.shift_for_trim(4));
        assert_eq!(sel.extract(&retained), before);
        assert_eq!(before, "5 text\nline 6 text\nline 7");
    }

    #[test]
    fn trim_collapsing_to_single_cell_clears_when_finished() {
        // Start clamps to (0,0), end shifts to (0,0): a finished
        // single-cell selection is just a click, so it clears.
        let mut sel = finished((10, 3), (11, 0));
        assert!(!sel.shift_for_trim(11));
        // Mid-drag the same collapse is kept; the head will move
        // in the new coordinates.
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(10, 3));
        sel.extend_to(CellPos::new(11, 0));
        assert!(sel.shift_for_trim(11));
        assert!(sel.dragging);
    }

    #[test]
    fn block_trim_partial_preserves_column_span() {
        // Block over cols 8..=12, lines 10..=12; trimming 11
        // drops the top two rows. The lost endpoint clamps to
        // line 0 keeping its column, so the rectangle's span
        // survives on the retained row.
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(10, 8));
        sel.extend_to(CellPos::new(12, 12));
        sel.finish();
        assert!(sel.shift_for_trim(11));
        assert_eq!(sel.block_rect(), (0, 1, 8, 12));
        assert_eq!(sel.cols_on_line(0, 20), Some((8, 12)));
        assert_eq!(sel.cols_on_line(1, 20), Some((8, 12)));
        // Fully trimmed block clears.
        let mut sel = Selection::start_block(PaneId::Primary, CellPos::new(1, 8));
        sel.extend_to(CellPos::new(3, 12));
        sel.finish();
        assert!(!sel.shift_for_trim(4));
    }

    #[test]
    fn paste_sanitizes_controls_and_newlines() {
        assert_eq!(sanitize_paste("ls -la\r\npwd\n"), "ls -la\rpwd\r");
        assert_eq!(sanitize_paste("a\x1b[31mb\x07c"), "a[31mbc");
        assert_eq!(sanitize_paste("tab\there"), "tab\there");
        // Bracketed form wraps; plain form is the safe fallback.
        assert_eq!(
            prepare_paste("one\ntwo", true),
            "\x1b[200~one\rtwo\x1b[201~"
        );
        assert_eq!(prepare_paste("one\ntwo", false), "one\rtwo");
        // Embedded terminator cannot close the bracket early.
        let out = prepare_paste("x\x1b[201~evil\r", true);
        assert_eq!(out, "\x1b[200~xevil\r\x1b[201~");
        assert_eq!(out.matches("\x1b[201~").count(), 1);
        assert!(paste_submits("one\ntwo"));
        // A single trailing newline still submits the line.
        assert!(paste_submits("one\n"));
        assert!(!paste_submits("one"));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn hostile_coordinates_do_not_overflow_or_allocate() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(0, 0));
        sel.extend_to(CellPos::new(usize::MAX, usize::MAX));
        assert_eq!(sel.dimensions(), (usize::MAX, usize::MAX));
        // Extract is capped, preserves empty rows, reports it.
        let (text, truncated) = sel.extract_capped(&["hi".to_string()]);
        assert!(truncated);
        assert!(text.starts_with("hi\n"));
        assert_eq!(text.matches('\n').count(), MAX_EXTRACT_LINES - 1);
        assert!(text.len() <= MAX_EXTRACT_BYTES);
        // Block width cap.
        let mut block = Selection::start_block(PaneId::Primary, CellPos::new(0, 0));
        block.extend_to(CellPos::new(0, usize::MAX));
        let (text, truncated) = block.extract_capped(&["x".repeat(20_000)]);
        assert!(truncated);
        assert_eq!(text.chars().count(), MAX_EXTRACT_COLS);
        // end.col + 1 must not overflow.
        let mut one = Selection::start(PaneId::Primary, CellPos::new(0, 0));
        one.extend_to(CellPos::new(0, usize::MAX));
        assert_eq!(one.extract(&["abc".to_string()]), "abc");
    }

    #[test]
    fn cols_on_line_start_past_short_line_is_none() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(0, 50));
        sel.extend_to(CellPos::new(2, 5));
        assert_eq!(sel.cols_on_line(0, 10), None);
        assert_eq!(sel.cols_on_line(1, 10), Some((0, 9)));
        assert_eq!(sel.cols_on_line(2, 10), Some((0, 5)));
        // Extract agrees: first row contributes nothing.
        let lines: Vec<String> = vec!["short".into(), "middle".into(), "end line".into()];
        assert_eq!(sel.extract(&lines), "\nmiddle\nend li");
    }

    #[test]
    fn linear_extract_preserves_missing_rows() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(1, 0));
        sel.extend_to(CellPos::new(4, 3));
        assert_eq!(sel.extract(&["a".into(), "bb".into()]), "bb\n\n\n");
    }

    #[test]
    fn extend_by_and_contains_saturate() {
        let mut sel = Selection::start(PaneId::Primary, CellPos::new(5, 5));
        sel.extend_by(isize::MIN, isize::MAX);
        assert_eq!(sel.head, CellPos::new(0, 5 + isize::MAX as usize));
        sel.extend_by(isize::MAX, isize::MIN);
        assert_eq!(sel.head.line, isize::MAX as usize);
        assert_eq!(sel.head.col, 4);
        sel.extend_to(CellPos::new(usize::MAX, usize::MAX));
        sel.extend_by(1, 1);
        assert_eq!(sel.head, CellPos::new(usize::MAX, usize::MAX));
        let mut lin = Selection::start(PaneId::Primary, CellPos::new(1, 3));
        lin.extend_to(CellPos::new(3, 2));
        assert!(lin.contains(CellPos::new(1, 3)));
        assert!(lin.contains(CellPos::new(2, 999)));
        assert!(lin.contains(CellPos::new(3, 2)));
        assert!(!lin.contains(CellPos::new(1, 2)));
        assert!(!lin.contains(CellPos::new(3, 3)));
        let mut block = Selection::start_block(PaneId::Primary, CellPos::new(3, 8));
        block.extend_to(CellPos::new(1, 4));
        assert!(block.contains(CellPos::new(2, 8)));
        assert!(!block.contains(CellPos::new(2, 9)));
    }

    #[test]
    fn word_range_tokens_and_sentence_punctuation() {
        let cases = [
            (
                "open C:\\Users\\ros\\file.txt now",
                10,
                "C:\\Users\\ros\\file.txt",
            ),
            (
                "ssh user@host.example:/srv/app ok",
                8,
                "user@host.example:/srv/app",
            ),
            ("run --flag=value and $HOME/bin/x", 8, "--flag=value"),
            ("run --flag=value and $HOME/bin/x", 25, "$HOME/bin/x"),
            ("see file.txt. Next", 6, "file.txt"),
            ("error: failed", 2, "error"),
            ("cd .. && ls", 4, ".."),
            ("lang C++ rocks", 6, "C++"),
        ];
        for (line, col, want) in cases {
            let (a, b) = word_range(line, col).unwrap();
            let got: String = line.chars().skip(a).take(b - a + 1).collect();
            assert_eq!(got, want, "{line} @{col}");
        }
        // Decomposed accent does not split the word.
        let line = "cafe\u{301} open";
        let (a, b) = word_range(line, 1).unwrap();
        assert_eq!((a, b), (0, 4));
        // Expansion cap: an over-cap token is refused,
        // not returned as a truncated range (proof 16).
        let long = "a".repeat(50_000);
        assert_eq!(word_range(&long, 25_000), None);
    }

    #[test]
    fn paste_submits_trailing_newline_counts() {
        assert!(paste_submits("ls\n"));
        assert!(paste_submits("ls\r\n"));
        assert!(paste_submits("ls\n\n"));
        assert!(paste_submits("\nls\n"));
        assert!(!paste_submits("ls"));
        assert!(!paste_submits("\nls"));
        assert!(!paste_submits("\n\n"));
        assert!(!paste_submits("  \n  "));
        assert!(!paste_submits(""));
    }
}
