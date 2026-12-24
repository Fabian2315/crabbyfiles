//! Column (block / rectangular) selection model (Leap-6).
//!
//! Multi-cursor (`multicursor.rs`) covers many carets, but the
//! other classic selection shape was missing: the rectangle —
//! Alt-drag in VS Code / Notepad++ — where the same visual
//! column range is selected on every line it spans, for
//! extracting a table column, deleting a gutter, inserting a
//! prefix down a block, or numbering rows. This module is that
//! model as pure functions over `&str`, so the view, the agent
//! facade and tests all share one definition.
//!
//! Coordinates are (line, visual column): tabs expand to the
//! next multiple of the tab width, East-Asian wide scalars take
//! two columns, combining marks and controls take none. A column
//! that falls inside a tab or a wide scalar snaps to that
//! scalar's start for the left edge and its end for the right
//! edge, so a block never splits a character and always covers
//! what the user saw highlighted. Lines shorter than the left
//! edge contribute an empty slice (and are padded only by the
//! operations that explicitly insert).
//!
//! Hostile-input rules: line/column inputs clamp, block height
//! and extracted/inserted bytes are capped, and every operation
//! is total — no panics on multibyte text, tabs, or absurd
//! coordinates.

use crate::multicursor::Selection;

/// Cap on lines one block may span.
pub const MAX_BLOCK_LINES: usize = 10_000;
/// Cap on bytes one block operation may produce.
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// Widest tab stop honoured; larger requests clamp.
pub const MAX_TAB_WIDTH: usize = 16;

/// Visual width of one scalar in terminal/editor columns:
/// 0 for controls/combining marks, 2 for the common East-Asian
/// wide/fullwidth ranges, 1 otherwise. Tab is handled by the
/// caller (its width depends on position). This is a bounded
/// table, not full UAX #11 — the same honesty rule as
/// `grapheme.rs`.
pub fn char_width(ch: char) -> usize {
    // Canonical invisible-format set is zero-width here too
    // (proof9: isolates, tags, Egyptian, noncharacters were
    // width 1, misplacing every caret after them).
    if crate::unicode_audit::is_invisible_format(ch)
        || matches!(ch, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
    {
        return 0;
    }
    let c = ch as u32;
    if c < 0x20 || (0x7f..0xa0).contains(&c) {
        return 0;
    }
    if matches!(
        c,
        0x0300..=0x036f   // combining diacriticals
        | 0x0483..=0x0489
        | 0x0591..=0x05bd
        | 0x0610..=0x061a
        | 0x064b..=0x065f
        | 0x0670
        | 0x06d6..=0x06dc
        | 0x0e31
        | 0x0e34..=0x0e3a
        | 0x0e47..=0x0e4e
        | 0x1ab0..=0x1aff
        | 0x1dc0..=0x1dff
        | 0x200b..=0x200f // zero-width + directional marks
        | 0x202a..=0x202e
        | 0x2060..=0x2064
        | 0x20d0..=0x20ff // combining marks for symbols
        | 0xfe00..=0xfe0f // variation selectors
        | 0xfe20..=0xfe2f
        | 0xfeff
    ) {
        return 0;
    }
    if matches!(
        c,
        0x1100..=0x115f   // Hangul Jamo
        | 0x2e80..=0x303e // CJK radicals, ideographic desc.
        | 0x3041..=0x33ff // Hiragana..CJK compat
        | 0x3400..=0x4dbf // CJK ext A
        | 0x4e00..=0x9fff // CJK unified
        | 0xa000..=0xa4cf // Yi
        | 0xac00..=0xd7a3 // Hangul syllables
        | 0xf900..=0xfaff // CJK compat ideographs
        | 0xfe30..=0xfe4f // CJK compat forms
        | 0xff00..=0xff60 // fullwidth forms
        | 0xffe0..=0xffe6
        | 0x1f300..=0x1f64f // emoji blocks (common)
        | 0x1f900..=0x1f9ff
        | 0x20000..=0x2fffd
        | 0x30000..=0x3fffd
    ) {
        return 2;
    }
    1
}

fn clamp_tab(tab_width: usize) -> usize {
    tab_width.clamp(1, MAX_TAB_WIDTH)
}

/// Visual column of byte offset `byte_in_line` within one line.
pub fn visual_col(line: &str, byte_in_line: usize, tab: usize) -> usize {
    let tab = clamp_tab(tab);
    let mut col = 0usize;
    let mut pos = 0usize;
    for ch in line.chars() {
        // Snap down: an offset inside a scalar reports the
        // column where that scalar starts, never past it.
        if pos >= byte_in_line || pos + ch.len_utf8() > byte_in_line {
            break;
        }
        if ch == '\t' {
            col += tab - (col % tab);
        } else {
            col = col.saturating_add(char_width(ch));
        }
        pos += ch.len_utf8();
    }
    col
}

/// Byte offset in `line` for visual column `col`. A column
/// inside a tab/wide scalar resolves to that scalar's start
/// (`snap_end == false`, for a block's left edge) or its end
/// (`snap_end == true`, right edge). Past-the-end columns clamp
/// to the line end.
pub fn byte_at_visual_col(line: &str, col: usize, tab: usize, snap_end: bool) -> usize {
    let tab = clamp_tab(tab);
    let mut at_col = 0usize;
    let mut pos = 0usize;
    for ch in line.chars() {
        let width = if ch == '\t' {
            tab - (at_col % tab)
        } else {
            char_width(ch)
        };
        if col < at_col + width {
            // Inside (or at the start of) this scalar. Zero-width
            // scalars at exactly `col` belong to the left edge's
            // following text, so only snap when strictly inside
            // a wide scalar or at its start.
            if col == at_col && width == 0 {
                pos += ch.len_utf8();
                continue;
            }
            return if snap_end && col > at_col {
                pos + ch.len_utf8()
            } else {
                pos
            };
        }
        at_col += width;
        pos += ch.len_utf8();
    }
    line.len()
}

/// A rectangular selection: anchor and head corners in
/// (line, visual column). Either corner may be first; use
/// [`ColumnSelection::normalized`] for the canonical rectangle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnSelection {
    pub anchor_line: usize,
    pub anchor_col: usize,
    pub head_line: usize,
    pub head_col: usize,
    pub tab_width: usize,
}

/// Canonical rectangle: `top <= bottom`, `left <= right`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRect {
    pub top: usize,
    pub bottom: usize,
    pub left: usize,
    pub right: usize,
}

impl BlockRect {
    pub fn height(&self) -> usize {
        self.bottom.saturating_sub(self.top).saturating_add(1)
    }
    pub fn width(&self) -> usize {
        self.right.saturating_sub(self.left)
    }
    pub fn is_caret(&self) -> bool {
        self.left == self.right
    }
}

impl ColumnSelection {
    pub fn new(
        anchor_line: usize,
        anchor_col: usize,
        head_line: usize,
        head_col: usize,
        tab_width: usize,
    ) -> ColumnSelection {
        ColumnSelection {
            anchor_line,
            anchor_col,
            head_line,
            head_col,
            tab_width: clamp_tab(tab_width),
        }
    }

    pub fn normalized(&self) -> BlockRect {
        BlockRect {
            top: self.anchor_line.min(self.head_line),
            bottom: self.anchor_line.max(self.head_line),
            left: self.anchor_col.min(self.head_col),
            right: self.anchor_col.max(self.head_col),
        }
    }

    /// Move the head corner by (dlines, dcols), saturating at 0.
    pub fn extend(&mut self, dlines: isize, dcols: isize) {
        self.head_line = self.head_line.saturating_add_signed(dlines);
        self.head_col = self.head_col.saturating_add_signed(dcols);
    }

    /// Per-line byte ranges `(line, start, end)` the block
    /// covers in `text`, in document order. Height is capped at
    /// [`MAX_BLOCK_LINES`]; lines past the document end are not
    /// invented.
    pub fn line_ranges(&self, text: &str) -> Vec<(usize, usize, usize)> {
        let rect = self.normalized();
        let mut out = Vec::new();
        let mut offset = 0usize;
        // Stream the split: collecting every line of a huge
        // document to serve a small block at its top was an
        // unbounded allocation the caps never accounted for.
        for (i, line) in text.split('\n').enumerate() {
            if i > rect.bottom || out.len() >= MAX_BLOCK_LINES {
                break;
            }
            if i >= rect.top {
                let start = offset + byte_at_visual_col(line, rect.left, self.tab_width, false);
                let end = offset + byte_at_visual_col(line, rect.right, self.tab_width, true);
                out.push((i, start, end.max(start)));
            }
            offset += line.len() + 1;
        }
        out
    }

    /// Effective spanned height within `text`, refusing past
    /// [`MAX_BLOCK_LINES`]: block ops used to silently apply
    /// to only the first capped lines and report success.
    fn check_height(&self, text: &str) -> Result<BlockRect, String> {
        let rect = self.normalized();
        let line_total = text.bytes().filter(|b| *b == b'\n').count() + 1;
        if rect.top >= line_total {
            // A block wholly past the document used to report
            // Ok(unchanged) from every mutating op (proof11).
            return Err("column block is beyond the document".into());
        }
        if rect.top < line_total {
            let effective = rect.bottom.min(line_total - 1) - rect.top + 1;
            if effective > MAX_BLOCK_LINES {
                return Err(format!(
                    "column block spans {effective} lines (max {MAX_BLOCK_LINES})"
                ));
            }
        }
        Ok(rect)
    }

    /// The block's text: each line's slice joined by `\n`
    /// (short lines contribute an empty row, preserving shape).
    /// Refuses past [`MAX_BLOCK_BYTES`].
    pub fn extract(&self, text: &str) -> Result<String, String> {
        self.check_height(text)?;
        let ranges = self.line_ranges(text);
        let total: usize = ranges.iter().map(|(_, s, e)| e - s + 1).sum();
        if total > MAX_BLOCK_BYTES {
            return Err(format!(
                "column block too large (max {MAX_BLOCK_BYTES} bytes)"
            ));
        }
        let mut out = String::with_capacity(total);
        for (n, (_, s, e)) in ranges.iter().enumerate() {
            if n > 0 {
                out.push('\n');
            }
            out.push_str(&text[*s..*e]);
        }
        Ok(out)
    }

    /// Delete the block from `text`, returning the new text.
    /// Lines and their newlines survive; only the rectangle's
    /// columns are removed.
    pub fn delete(&self, text: &str) -> Result<String, String> {
        self.check_height(text)?;
        let ranges = self.line_ranges(text);
        if ranges.is_empty() {
            return Ok(text.to_string());
        }
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        for (_, s, e) in ranges {
            out.push_str(&text[pos..s]);
            pos = e;
        }
        out.push_str(&text[pos..]);
        Ok(out)
    }

    /// Insert `insert` at the block's left column on every
    /// spanned line (the classic "comment/prefix a block").
    /// Lines shorter than the column are space-padded up to it
    /// so the inserted text aligns. `insert` must be single-line.
    pub fn insert_each_line(&self, text: &str, insert: &str) -> Result<String, String> {
        if insert.contains(['\n', '\r']) {
            return Err("column insert must be a single line".into());
        }
        let rect = self.check_height(text)?;
        // Effective height (proof20: unclamped bottom made
        // a 2-row insert refuse as too large).
        let line_total = text.bytes().filter(|b| *b == b'\n').count() + 1;
        let height = rect
            .height()
            .min(MAX_BLOCK_LINES)
            .min(line_total.saturating_sub(rect.top));
        // Padding counts toward the cap: a hostile left
        // column (e.g. usize::MAX) previously reached
        // `" ".repeat(rect.left - have)` unchecked — a huge
        // allocation / capacity-overflow panic.
        if rect.left > MAX_BLOCK_BYTES
            || rect.left.saturating_mul(height) > MAX_BLOCK_BYTES
            || insert.len().saturating_mul(height) > MAX_BLOCK_BYTES
            || text
                .len()
                .saturating_add(insert.len().saturating_mul(height))
                .saturating_add(rect.left.saturating_mul(height))
                > MAX_BLOCK_BYTES * 4
        {
            return Err("column insert too large".into());
        }
        // Stream lines into one output; cloning every line
        // into a Vec<String> first doubled the document.
        let mut out = String::with_capacity(text.len());
        for (i, line) in text.split('\n').enumerate() {
            if i > 0 {
                out.push('\n');
            }
            if i >= rect.top && i <= rect.bottom && i - rect.top < MAX_BLOCK_LINES {
                let at = byte_at_visual_col(line, rect.left, self.tab_width, false);
                let have = visual_col(line, at, self.tab_width);
                out.push_str(&line[..at]);
                if have < rect.left {
                    out.extend(std::iter::repeat_n(' ', rect.left - have));
                }
                out.push_str(insert);
                out.push_str(&line[at..]);
            } else {
                out.push_str(line);
            }
        }
        Ok(out)
    }

    /// Replace the block with the rows of `replacement` (split on
    /// `\n`): row *i* replaces line *top+i*'s slice; missing rows
    /// delete, extra rows are dropped, so the document's line
    /// count never changes. This is paste-over-block.
    pub fn replace(&self, text: &str, replacement: &str) -> Result<String, String> {
        self.check_height(text)?;
        if replacement.len() > MAX_BLOCK_BYTES {
            return Err(format!(
                "column replacement too large (max {MAX_BLOCK_BYTES} bytes)"
            ));
        }
        // Rows lazily: a replacement of millions of empty
        // rows must not materialise a Vec of them first.
        let mut rows = replacement.split('\n');
        let ranges = self.line_ranges(text);
        let mut out = String::with_capacity(text.len() + replacement.len());
        let mut pos = 0usize;
        for (_, s, e) in ranges.iter() {
            out.push_str(&text[pos..*s]);
            if let Some(row) = rows.next() {
                out.push_str(row);
            }
            pos = *e;
        }
        out.push_str(&text[pos..]);
        Ok(out)
    }

    /// Number the block's rows: insert `start, start+step, …`
    /// (zero-padded to the widest value, followed by `suffix`)
    /// at the left column of each spanned line. Returns the new
    /// text; arithmetic is checked and overflow is refused.
    pub fn insert_sequence(
        &self,
        text: &str,
        start: i64,
        step: i64,
        suffix: &str,
    ) -> Result<String, String> {
        if suffix.contains(['\n', '\r']) || suffix.len() > 64 {
            return Err("sequence suffix must be a short single line".into());
        }
        let rect = self.check_height(text)?;
        let line_total = text.bytes().filter(|b| *b == b'\n').count() + 1;
        let height = rect
            .height()
            .min(MAX_BLOCK_LINES)
            .min(line_total.saturating_sub(rect.top));
        // Same padding cap as insert_each_line: the left
        // column is caller-controlled and was repeated
        // unchecked on every row.
        if rect.left > MAX_BLOCK_BYTES || rect.left.saturating_mul(height) > MAX_BLOCK_BYTES {
            return Err("column sequence too large".into());
        }
        // Checked in i128: saturating produced duplicate
        // sequence numbers at the i64 edges (proof11).
        let mut values: Vec<i64> = Vec::with_capacity(height);
        for i in 0..height {
            let value = start as i128 + step as i128 * i as i128;
            match i64::try_from(value) {
                Ok(v) => values.push(v),
                Err(_) => return Err("column sequence overflows i64".into()),
            }
        }
        let width = values
            .iter()
            .map(|v| v.to_string().len())
            .max()
            .unwrap_or(1);
        let mut out = String::with_capacity(text.len());
        for (i, line) in text.split('\n').enumerate() {
            if i > 0 {
                out.push('\n');
            }
            if i >= rect.top && i - rect.top < height {
                let value = values[i - rect.top];
                let label = if value < 0 {
                    format!("-{:0>w$}", value.unsigned_abs(), w = width - 1)
                } else {
                    format!("{value:0>width$}")
                };
                let at = byte_at_visual_col(line, rect.left, self.tab_width, false);
                let have = visual_col(line, at, self.tab_width);
                out.push_str(&line[..at]);
                if have < rect.left {
                    out.extend(std::iter::repeat_n(' ', rect.left - have));
                }
                out.push_str(&label);
                out.push_str(suffix);
                out.push_str(&line[at..]);
            } else {
                out.push_str(line);
            }
        }
        Ok(out)
    }

    /// The block as multi-cursor selections (one per line), so
    /// the existing multi-cursor editing paths can take over.
    pub fn to_selections(&self, text: &str) -> Result<Vec<Selection>, String> {
        self.check_height(text)?;
        Ok(self
            .line_ranges(text)
            .into_iter()
            .map(|(_, s, e)| Selection { anchor: s, head: e })
            .collect())
    }

    /// Widen/narrow the rectangle horizontally by `delta`
    /// columns on the head side (saturating).
    pub fn grow_columns(&mut self, delta: isize) {
        self.head_col = self.head_col.saturating_add_signed(delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "name  age city\nalice 30  NYC\nbob   7   LA\n";

    #[test]
    fn extract_rectangle() {
        // Columns 6..9 = the age column.
        let sel = ColumnSelection::new(0, 6, 2, 9, 4);
        assert_eq!(sel.extract(TABLE).unwrap(), "age\n30 \n7  ");
    }

    #[test]
    fn reversed_corners_normalize() {
        let sel = ColumnSelection::new(2, 9, 0, 6, 4);
        assert_eq!(
            sel.normalized(),
            BlockRect {
                top: 0,
                bottom: 2,
                left: 6,
                right: 9
            }
        );
        assert_eq!(sel.extract(TABLE).unwrap(), "age\n30 \n7  ");
    }

    #[test]
    fn delete_rectangle_keeps_lines() {
        let sel = ColumnSelection::new(0, 6, 2, 10, 4);
        assert_eq!(
            sel.delete(TABLE).unwrap(),
            "name  city\nalice NYC\nbob   LA\n"
        );
    }

    #[test]
    fn insert_each_line_pads_short_lines() {
        let text = "longer line\nx\nmedium\n";
        let sel = ColumnSelection::new(0, 4, 2, 4, 4);
        let out = sel.insert_each_line(text, "|").unwrap();
        assert_eq!(out, "long|er line\nx   |\nmedi|um\n");
        assert!(sel.insert_each_line(text, "a\nb").is_err());
    }

    #[test]
    fn replace_block_rows() {
        let sel = ColumnSelection::new(1, 6, 2, 9, 4);
        let out = sel.replace(TABLE, "31\n8").unwrap();
        assert_eq!(out, "name  age city\nalice 31 NYC\nbob   8 LA\n");
        // Missing rows delete; extra rows drop.
        let out = sel.replace(TABLE, "99").unwrap();
        assert!(out.contains("alice 99 NYC"));
        assert!(out.contains("bob    LA"));
    }

    #[test]
    fn sequence_numbering_pads() {
        let text = "a\nb\nc\nd\n";
        let sel = ColumnSelection::new(0, 0, 3, 0, 4);
        let out = sel.insert_sequence(text, 8, 1, ". ").unwrap();
        assert_eq!(out, "08. a\n09. b\n10. c\n11. d\n");
        let out = sel.insert_sequence(text, -1, -1, " ").unwrap();
        assert_eq!(out, "-1 a\n-2 b\n-3 c\n-4 d\n");
    }

    #[test]
    fn tabs_expand_and_snap() {
        let line = "a\tb"; // tab width 4: a=0, tab spans 1..4, b=4
        assert_eq!(visual_col(line, 2, 4), 4);
        assert_eq!(byte_at_visual_col(line, 2, 4, false), 1); // tab start
        assert_eq!(byte_at_visual_col(line, 2, 4, true), 2); // tab end
        assert_eq!(byte_at_visual_col(line, 4, 4, false), 2);
        let sel = ColumnSelection::new(0, 4, 0, 5, 4);
        assert_eq!(sel.extract("a\tb\n").unwrap(), "b");
    }

    #[test]
    fn wide_and_combining_widths() {
        assert_eq!(char_width('你'), 2);
        assert_eq!(char_width('e'), 1);
        assert_eq!(char_width('\u{0301}'), 0);
        let line = "你好x"; // cols: 你0-2 好2-4 x4
        assert_eq!(byte_at_visual_col(line, 3, 4, false), 3); // 好 start
        assert_eq!(byte_at_visual_col(line, 3, 4, true), 6); // 好 end
        assert_eq!(visual_col(line, 6, 4), 4);
        let sel = ColumnSelection::new(0, 2, 0, 4, 4);
        assert_eq!(sel.extract("你好x\n").unwrap(), "好");
    }

    #[test]
    fn short_lines_extract_empty_rows() {
        let text = "abcdef\nx\nabcdef\n";
        let sel = ColumnSelection::new(0, 3, 2, 5, 4);
        assert_eq!(sel.extract(text).unwrap(), "de\n\nde");
    }

    #[test]
    fn hostile_coordinates_clamp() {
        let sel = ColumnSelection::new(usize::MAX, usize::MAX, 0, 0, 999);
        assert_eq!(sel.tab_width, MAX_TAB_WIDTH);
        // Height cap + document end: no panic, bounded output.
        let out = sel.extract("ab\ncd\n").unwrap();
        assert!(out.len() <= MAX_BLOCK_BYTES);
        let mut sel = ColumnSelection::new(0, 0, 0, 0, 4);
        sel.extend(-5, -5);
        assert_eq!((sel.head_line, sel.head_col), (0, 0));
        sel.grow_columns(-1);
        assert_eq!(sel.head_col, 0);
    }

    #[test]
    fn to_selections_matches_ranges() {
        let sel = ColumnSelection::new(0, 6, 1, 9, 4);
        let sels = sel.to_selections(TABLE).unwrap();
        assert_eq!(sels.len(), 2);
        assert_eq!(&TABLE[sels[0].range().0..sels[0].range().1], "age");
        assert_eq!(&TABLE[sels[1].range().0..sels[1].range().1], "30 ");
    }

    #[test]
    fn empty_text_and_caret_block() {
        let sel = ColumnSelection::new(0, 0, 0, 0, 4);
        assert!(sel.normalized().is_caret());
        assert_eq!(sel.extract("").unwrap(), "");
        assert_eq!(sel.delete("").unwrap(), "");
        assert_eq!(sel.insert_each_line("", "#").unwrap(), "#");
    }
    #[test]
    fn proof7_column_over_height_refused_not_partial() {
        // Block ops silently applied to only the first
        // MAX_BLOCK_LINES lines and reported success.
        let text = "ab\n".repeat(MAX_BLOCK_LINES + 5);
        let sel = ColumnSelection::new(0, 0, MAX_BLOCK_LINES + 4, 1, 4);
        assert!(sel.extract(&text).is_err());
        assert!(sel.delete(&text).is_err());
        assert!(sel.insert_each_line(&text, "#").is_err());
        assert!(sel.replace(&text, "x").is_err());
        assert!(sel.insert_sequence(&text, 1, 1, "").is_err());
        assert!(sel.to_selections(&text).is_err());
    }
    #[test]
    fn proof9_char_width_zero_for_canonical_format_set() {
        for c in [
            '\u{e0041}',
            '\u{e0100}',
            '\u{fff0}',
            '\u{2066}',
            '\u{2069}',
            '\u{206a}',
            '\u{061c}',
            '\u{180e}',
            '\u{00ad}',
            '\u{2065}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{1fffe}',
            '\u{e0000}',
            '\u{034f}',
        ] {
            assert_eq!(char_width(c), 0, "U+{:04X}", c as u32);
        }
        assert_eq!(char_width('a'), 1);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_beyond_document_and_sequence_overflow_refused() {
        let sel = ColumnSelection::new(100, 0, 100, 1, 4);
        assert!(
            sel.replace("a\nb", "X").is_err(),
            "replace past document reported success"
        );
        assert!(sel.insert_each_line("a\nb", "X").is_err());
        assert!(sel.insert_sequence("a\nb", 1, 1, ". ").is_err());
        assert!(sel.delete("a\nb").is_err());
        assert!(sel.extract("a\nb").is_err());
        assert!(sel.to_selections("a\nb").is_err());
        // Sequence arithmetic must not saturate into duplicate numbers.
        let rows = ColumnSelection::new(0, 0, 2, 0, 4);
        assert!(rows
            .insert_sequence("a\nb\nc", i64::MAX - 1, 1, " ")
            .is_err());
        assert!(rows
            .insert_sequence("a\nb\nc", i64::MIN + 1, -1, " ")
            .is_err());
        assert!(rows.insert_sequence("a\nb\nc", 8, 1, " ").is_ok());
        // Partially overlapping block still works (bottom past end clamps to doc).
        let partial = ColumnSelection::new(1, 0, 100, 1, 4);
        assert_eq!(partial.replace("a\nb", "X").unwrap(), "a\nX");
    }
}
