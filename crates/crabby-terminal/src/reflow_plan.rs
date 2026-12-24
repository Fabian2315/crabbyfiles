//! Anchor-preserving resize reflow planning (Leap-14).
//!
//! `width::reflow` rewraps text rows at a new width. A live grid
//! resizing needs more than rewrapped text: the *cursor* must land
//! on the same logical character, a selection must still cover
//! the same text, the prompt line must stay on screen (rows that
//! fall off the top go to scrollback, blank rows at the bottom
//! are pulled back up when growing), and every new row must know
//! which old logical line it came from so bookmarks / shell-
//! integration marks / OSC 8 spans can be remapped instead of
//! silently pointing at unrelated text.
//!
//! This module is that planner. Input is the old grid as rows
//! with exact soft-wrap metadata (the grid knows; text consumers
//! guess — see `width::reflow`), plus cursor/selection anchors in
//! old coordinates. Output is a [`ReflowPlan`]: new rows with
//! provenance, remapped anchors, and the scrollback/screen split.
//! Wrapping is cluster- and wide-char-aware via `width.rs` and
//! hard-breaks (no word wrap: a grid reflow must be lossless and
//! reversible, word wrap is neither).
//!
//! Invariants the tests pin down:
//! - Lossless: concatenating new rows per logical line reproduces
//!   the logical line exactly (modulo trailing-blank policy).
//! - Reversible: reflowing A→B→A restores row texts and anchors.
//! - Anchors clamp, never panic, on hostile coordinates.
//! - Caps: row/line counts and total cells are bounded; excess
//!   is reported in the plan, not allocated.

use crate::width::{cluster_ranges, cluster_width, str_width, Ambiguous};

/// Max old rows accepted.
pub const MAX_ROWS: usize = 200_000;
/// Max cells (chars) across all input rows.
pub const MAX_CELLS: usize = 8_000_000;
/// Max anchors remapped in one plan.
pub const MAX_ANCHORS: usize = 4096;
/// Max planned output rows. Input caps alone allowed
/// 200k rows x 40 cells to rewrap at 1 column into 8M
/// planned rows (proof 12); excess is truncated+reported.
pub const MAX_PLANNED_ROWS: usize = 1_000_000;
/// Grid dimension ceiling.
pub const MAX_DIM: usize = 1024;

/// One old grid row with exact wrap metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GridRow {
    pub text: String,
    /// True when this row continues on the next (soft wrap).
    pub soft_wrap: bool,
}

impl GridRow {
    pub fn new(text: impl Into<String>, soft_wrap: bool) -> Self {
        Self {
            text: text.into(),
            soft_wrap,
        }
    }
}

/// A position in grid coordinates (0-based row, cell column).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Anchor {
    pub row: usize,
    pub col: usize,
}

/// What to do with trailing blanks on a logical line. Grids pad
/// rows with blanks; keeping them makes every line full-width
/// forever, trimming them loses intentional trailing spaces in
/// the *last* row of a line only (interior rows are exact).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TrailingPolicy {
    #[default]
    TrimLastRow,
    Keep,
}

/// One new row plus where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedRow {
    pub text: String,
    pub soft_wrap: bool,
    /// Index of the logical line (0 = oldest).
    pub logical_line: usize,
    /// Cell offset of this row's first cell within the logical line.
    pub logical_offset: usize,
    /// First old row this planned row's text came from.
    pub old_row: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReflowPlan {
    pub rows: Vec<PlannedRow>,
    pub new_cols: usize,
    pub new_rows: usize,
    /// Rows before this index belong in scrollback; the screen
    /// is `rows[screen_start..]` padded to `new_rows`.
    pub screen_start: usize,
    pub cursor: Anchor,
    /// Remapped extra anchors, same order as input (capped).
    pub anchors: Vec<Anchor>,
    pub logical_lines: usize,
    /// Input rows dropped by caps.
    pub dropped_rows: usize,
    /// True when input exceeded a cap.
    pub truncated: bool,
}

impl ReflowPlan {
    pub fn screen_rows(&self) -> &[PlannedRow] {
        // Never more than new_rows rows, even when the cursor
        // pulled screen_start above the tail window or the
        // plan fields were forged (proof14 late audit).
        let start = self.screen_start.min(self.rows.len());
        let end = start
            .saturating_add(self.new_rows.min(MAX_DIM))
            .min(self.rows.len());
        &self.rows[start..end]
    }
    pub fn scrollback_rows(&self) -> usize {
        self.screen_start.min(self.rows.len())
    }
    /// Map an old logical-line index to its first new row, for
    /// remapping bookmarks / command marks. None if dropped.
    pub fn first_row_of_line(&self, logical_line: usize) -> Option<usize> {
        // Rows are emitted in logical-line order, so the first
        // row of a line is a binary search, not a scan.
        let idx = self.rows.partition_point(|r| r.logical_line < logical_line);
        match self.rows.get(idx) {
            Some(r) if r.logical_line == logical_line => Some(idx),
            _ => None,
        }
    }
}

struct LogicalLine {
    text: String,
    /// Byte offset where the last constituent row begins;
    /// TrimLastRow may only trim at/after it (proof 19).
    last_row_start: usize,
    first_old_row: usize,
    /// Cell offset where each constituent old row starts.
    row_offsets: Vec<(usize, usize)>, // (old_row, cell offset)
    /// Running cell width of `text` so far, accumulated per
    /// constituent row. Tracking it incrementally keeps the
    /// join linear: re-measuring the accumulated line for
    /// every row is O(rows^2) on one long soft-wrapped line
    /// (measured 20s for 1000 rows x 40 cells before this).
    /// Sum-of-row-widths is also the grid truth: each old row
    /// occupied exactly its own cells, even if a cluster
    /// straddles the wrap boundary.
    width: usize,
}

/// Plan a resize from `old_cols` to `new_cols` × `new_rows`.
/// `cursor` and `anchors` are old-grid coordinates; the cursor
/// row is kept visible by construction of `screen_start`.
pub fn plan_reflow(
    old_rows: &[GridRow],
    old_cols: usize,
    new_cols: usize,
    new_rows: usize,
    cursor: Anchor,
    anchors: &[Anchor],
    policy: TrailingPolicy,
) -> ReflowPlan {
    let old_cols = old_cols.clamp(1, MAX_DIM);
    let new_cols = new_cols.clamp(1, MAX_DIM);
    let new_rows = new_rows.clamp(1, MAX_DIM);
    let amb = Ambiguous::Narrow;

    // --- Join soft-wrapped rows into logical lines (capped). ---
    let mut lines: Vec<LogicalLine> = Vec::new();
    let mut cells = 0usize;
    let mut dropped_rows = 0usize;
    let mut truncated = false;
    let mut current: Option<LogicalLine> = None;
    for (idx, row) in old_rows.iter().enumerate() {
        if idx >= MAX_ROWS || cells >= MAX_CELLS {
            dropped_rows = old_rows.len() - idx;
            truncated = true;
            break;
        }
        let budget = MAX_CELLS - cells;
        let text: String = row.text.chars().take(budget).collect();
        let taken = text.chars().count();
        if taken == budget && row.text.chars().nth(budget).is_some() {
            truncated = true;
        }
        cells = cells.saturating_add(taken);
        let line = current.get_or_insert_with(|| LogicalLine {
            text: String::new(),
            last_row_start: 0,
            first_old_row: idx,
            row_offsets: Vec::new(),
            width: 0,
        });
        line.row_offsets.push((idx, line.width));
        line.width = line.width.saturating_add(str_width(&text, amb));
        line.last_row_start = line.text.len();
        line.text.push_str(&text);
        if !row.soft_wrap {
            lines.push(current.take().expect("current set above"));
        }
    }
    if let Some(line) = current.take() {
        lines.push(line);
    }
    if lines.is_empty() {
        lines.push(LogicalLine {
            text: String::new(),
            last_row_start: 0,
            first_old_row: 0,
            row_offsets: vec![(0, 0)],
            width: 0,
        });
    }
    // Trailing-blank policy on the last constituent row only:
    // interior padding is real content positions.
    if policy == TrailingPolicy::TrimLastRow {
        for line in &mut lines {
            // Only the last constituent row's padding is
            // trimmable; interior rows are exact, so an
            // interior trailing space survives even when
            // the last row is empty (proof 19).
            let trimmed = line
                .text
                .trim_end_matches(' ')
                .len()
                .max(line.last_row_start);
            line.text.truncate(trimmed);
        }
    }

    // --- Rewrap each logical line, recording provenance. ---
    let mut rows: Vec<PlannedRow> = Vec::new();
    // Planned-row range per logical line, for O(log n) anchor
    // remap instead of scanning every row per anchor.
    let mut line_row_ranges: Vec<(usize, usize)> = Vec::with_capacity(lines.len());
    for (line_idx, line) in lines.iter().enumerate() {
        let range_start = rows.len();
        if rows.len() >= MAX_PLANNED_ROWS {
            truncated = true;
            dropped_rows = dropped_rows.saturating_add(line.row_offsets.len());
            line_row_ranges.push((range_start, range_start));
            continue;
        }
        let budget = MAX_PLANNED_ROWS - rows.len();
        let mut wrapped = hard_wrap_capped(&line.text, new_cols, amb, budget + 1);
        let line_truncated = wrapped.len() > budget;
        if line_truncated {
            truncated = true;
            dropped_rows = dropped_rows.saturating_add(1);
            wrapped.truncate(budget);
        }
        let mut offset = 0usize;
        let count = wrapped.len();
        // Constituent-row pointer: planned offsets increase
        // monotonically, so advance instead of rescanning
        // row_offsets from the end for every planned row
        // (that was a second quadratic on long wrapped lines).
        let mut constituent = 0usize;
        for (i, text) in wrapped.into_iter().enumerate() {
            let w = str_width(&text, amb);
            while constituent + 1 < line.row_offsets.len()
                && line.row_offsets[constituent + 1].1 <= offset
            {
                constituent += 1;
            }
            let old_row = line
                .row_offsets
                .get(constituent)
                .map(|(r, _)| *r)
                .unwrap_or(line.first_old_row);
            rows.push(PlannedRow {
                text,
                soft_wrap: i + 1 < count || line_truncated,
                logical_line: line_idx,
                logical_offset: offset,
                old_row,
            });
            offset = offset.saturating_add(w);
            // A wide cluster pushed to the next row leaves one
            // blank cell; hard_wrap accounts by construction since
            // offsets are text widths, and the blank is not text.
        }
        line_row_ranges.push((range_start, rows.len()));
    }

    // --- Anchor remap: old (row,col) -> logical offset -> new. ---
    // Both hops are indexed once up front (old row -> line/offset
    // map, then binary search within the line's planned rows):
    // scanning all lines/rows per anchor is
    // O(anchors x rows) = 4096 x 200k worst case.
    let mut old_row_map: std::collections::HashMap<usize, (usize, usize)> =
        std::collections::HashMap::new();
    for (line_idx, line) in lines.iter().enumerate() {
        for &(r, off) in &line.row_offsets {
            old_row_map.insert(r, (line_idx, off));
        }
    }
    let remap = |anchor: Anchor| -> Anchor {
        let old_row = anchor.row.min(old_rows.len().saturating_sub(1));
        let Some(&(line_idx, off)) = old_row_map.get(&old_row) else {
            return Anchor {
                row: rows.len().saturating_sub(1),
                col: 0,
            };
        };
        let offset = off.saturating_add(anchor.col.min(old_cols));
        let (start, end) = line_row_ranges[line_idx];
        let slice = &rows[start..end];
        // Last planned row of that line starting at or before offset.
        let idx = slice.partition_point(|r| r.logical_offset <= offset);
        if idx == 0 {
            return Anchor {
                row: start.min(rows.len().saturating_sub(1)),
                col: 0,
            };
        }
        let r = &slice[idx - 1];
        Anchor {
            row: start + idx - 1,
            col: offset.saturating_sub(r.logical_offset).min(new_cols - 1),
        }
    };
    let new_cursor = remap(cursor);
    let new_anchors: Vec<Anchor> = anchors
        .iter()
        .take(MAX_ANCHORS)
        .map(|a| remap(*a))
        .collect();
    if anchors.len() > MAX_ANCHORS {
        truncated = true;
    }

    // --- Screen split: cursor visible, prefer showing the tail. ---
    let total = rows.len();
    let mut screen_start = total.saturating_sub(new_rows);
    if new_cursor.row < screen_start {
        screen_start = new_cursor.row;
    }
    if new_cursor.row >= screen_start.saturating_add(new_rows) {
        screen_start = new_cursor.row + 1 - new_rows;
    }

    ReflowPlan {
        logical_lines: lines.len(),
        rows,
        new_cols,
        new_rows,
        screen_start,
        cursor: new_cursor,
        anchors: new_anchors,
        dropped_rows,
        truncated,
    }
}

/// Hard-wrap one logical line at `cols` cells, cluster-safe.
/// A wide cluster that would straddle moves to the next row.
/// Always returns at least one row (possibly empty).
pub fn hard_wrap(text: &str, cols: usize, amb: Ambiguous) -> Vec<String> {
    hard_wrap_capped(text, cols, amb, MAX_CELLS)
}

fn hard_wrap_capped(text: &str, cols: usize, amb: Ambiguous, max_rows: usize) -> Vec<String> {
    let cols = cols.max(1);
    if text.is_empty() {
        return vec![String::new()];
    }
    // Stream clusters (proof22): materialising every
    // cluster first meant the row cap could not stop
    // anything, and one mega zero-width cluster landed
    // whole in a single row. Rows are also byte-capped;
    // a cluster past the cap is split across rows at
    // char boundaries so concatenation stays lossless.
    // Chief-call: 8192-byte row cap, split not truncate.
    const MAX_ROW_BYTES: usize = 8192;
    let mut rows = Vec::new();
    let row_cap = max_rows.saturating_add(1);
    let mut current = String::new();
    let mut used = 0usize;
    for (s, e) in cluster_ranges(text) {
        let cluster = &text[s..e];
        let w = cluster_width(cluster, amb);
        if w > 0 && used + w > cols && used > 0 {
            rows.push(std::mem::take(&mut current));
            if rows.len() >= row_cap {
                return rows;
            }
            used = 0;
        }
        if cluster.len() <= MAX_ROW_BYTES
            && !current.is_empty()
            && current.len() + cluster.len() > MAX_ROW_BYTES
        {
            rows.push(std::mem::take(&mut current));
            if rows.len() >= row_cap {
                return rows;
            }
            used = 0;
        }
        let mut rest = cluster;
        while !rest.is_empty() {
            let room = MAX_ROW_BYTES - current.len();
            if rest.len() <= room {
                current.push_str(rest);
                break;
            }
            if room == 0 {
                rows.push(std::mem::take(&mut current));
                if rows.len() >= row_cap {
                    return rows;
                }
                used = 0;
                continue;
            }
            let mut cut = room.min(rest.len());
            while cut > 0 && !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            if cut == 0 {
                rows.push(std::mem::take(&mut current));
                if rows.len() >= row_cap {
                    return rows;
                }
                used = 0;
                continue;
            }
            current.push_str(&rest[..cut]);
            rest = &rest[cut..];
            rows.push(std::mem::take(&mut current));
            if rows.len() >= row_cap {
                return rows;
            }
            used = 0;
        }
        used = used.saturating_add(w);
        if used >= cols {
            rows.push(std::mem::take(&mut current));
            if rows.len() >= row_cap {
                return rows;
            }
            used = 0;
        }
    }
    if !current.is_empty() || rows.is_empty() {
        rows.push(current);
    }
    rows
}

/// Estimate-only summary for agent/audit: counts, never text.
pub fn summary(plan: &ReflowPlan) -> String {
    format!(
        "reflow plan: {} logical line(s) -> {} row(s) at {} col(s), screen_start={}, scrollback={}, cursor=({},{}) anchors={} dropped={} truncated={}",
        plan.logical_lines,
        plan.rows.len(),
        plan.new_cols,
        plan.screen_start,
        plan.scrollback_rows(),
        plan.cursor.row,
        plan.cursor.col,
        plan.anchors.len(),
        plan.dropped_rows,
        plan.truncated
    )
}

/// Cheap size estimate without planning (agent verb): rows a
/// resize would produce for `lines` logical lines averaging
/// `avg_cells`, saturating.
pub fn estimate_rows(lines: usize, avg_cells: usize, new_cols: usize) -> usize {
    let cols = new_cols.clamp(1, MAX_DIM);
    let per_line = avg_cells.max(1).div_ceil(cols);
    lines.min(MAX_ROWS).saturating_mul(per_line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(spec: &[(&str, bool)]) -> Vec<GridRow> {
        spec.iter().map(|(t, w)| GridRow::new(*t, *w)).collect()
    }

    #[test]
    fn narrowing_rewraps_and_keeps_cursor_on_same_char() {
        // "hello world" wrapped at 8, cursor on 'r' (row1 col2).
        let old = rows(&[("hello wo", true), ("rld", false), ("$ ", false)]);
        let plan = plan_reflow(
            &old,
            8,
            4,
            10,
            Anchor { row: 1, col: 0 },
            &[],
            TrailingPolicy::Keep,
        );
        let texts: Vec<&str> = plan.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["hell", "o wo", "rld", "$ "]);
        assert_eq!(plan.cursor, Anchor { row: 2, col: 0 });
        assert_eq!(plan.rows[2].logical_line, 0);
        assert_eq!(plan.rows[3].logical_line, 1);
    }

    #[test]
    fn widening_joins_soft_wraps_losslessly() {
        let old = rows(&[("abcd", true), ("efgh", true), ("ij", false)]);
        let plan = plan_reflow(
            &old,
            4,
            80,
            24,
            Anchor { row: 2, col: 1 },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.rows.len(), 1);
        assert_eq!(plan.rows[0].text, "abcdefghij");
        assert_eq!(plan.cursor, Anchor { row: 0, col: 9 });
    }

    #[test]
    fn reversible_round_trip() {
        let old = rows(&[("the quick brown fox", false), ("jumps", false)]);
        let narrow = plan_reflow(
            &old,
            20,
            6,
            24,
            Anchor { row: 0, col: 10 },
            &[],
            TrailingPolicy::Keep,
        );
        let back_rows: Vec<GridRow> = narrow
            .rows
            .iter()
            .map(|r| GridRow::new(r.text.clone(), r.soft_wrap))
            .collect();
        let back = plan_reflow(
            &back_rows,
            6,
            20,
            24,
            narrow.cursor,
            &[],
            TrailingPolicy::Keep,
        );
        let texts: Vec<&str> = back.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["the quick brown fox", "jumps"]);
        assert_eq!(back.cursor, Anchor { row: 0, col: 10 });
    }

    #[test]
    fn wide_chars_never_straddle_or_split() {
        let old = rows(&[("a你好b", false)]);
        let plan = plan_reflow(
            &old,
            10,
            3,
            10,
            Anchor { row: 0, col: 5 },
            &[],
            TrailingPolicy::Keep,
        );
        for r in &plan.rows {
            assert!(str_width(&r.text, Ambiguous::Narrow) <= 3, "{:?}", r.text);
        }
        let joined: String = plan.rows.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(joined, "a你好b");
    }

    #[test]
    fn cursor_stays_visible_screen_split() {
        let mut old = Vec::new();
        for i in 0..100 {
            old.push(GridRow::new(format!("line {i}"), false));
        }
        // Cursor near the top, screen only 10 rows.
        let plan = plan_reflow(
            &old,
            80,
            80,
            10,
            Anchor { row: 5, col: 0 },
            &[],
            TrailingPolicy::Keep,
        );
        assert!(plan.cursor.row >= plan.screen_start);
        assert!(plan.cursor.row < plan.screen_start + 10);
        // Cursor at the end: screen is the tail.
        let plan = plan_reflow(
            &old,
            80,
            80,
            10,
            Anchor { row: 99, col: 0 },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.screen_start, 90);
        assert_eq!(plan.scrollback_rows(), 90);
    }

    #[test]
    fn selection_anchors_remap_together() {
        let old = rows(&[("0123456789", false)]);
        let anchors = [Anchor { row: 0, col: 2 }, Anchor { row: 0, col: 8 }];
        let plan = plan_reflow(
            &old,
            10,
            4,
            10,
            Anchor { row: 0, col: 0 },
            &anchors,
            TrailingPolicy::Keep,
        );
        assert_eq!(
            plan.anchors,
            vec![Anchor { row: 0, col: 2 }, Anchor { row: 2, col: 0 }]
        );
    }

    #[test]
    fn trailing_policy_and_empty_input() {
        let old = rows(&[("hi      ", false)]);
        let plan = plan_reflow(
            &old,
            8,
            8,
            5,
            Anchor { row: 0, col: 0 },
            &[],
            TrailingPolicy::TrimLastRow,
        );
        assert_eq!(plan.rows[0].text, "hi");
        let plan = plan_reflow(
            &old,
            8,
            8,
            5,
            Anchor { row: 0, col: 0 },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.rows[0].text, "hi      ");
        let plan = plan_reflow(
            &[],
            0,
            0,
            0,
            Anchor { row: 999, col: 999 },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.rows.len(), 1);
        assert_eq!(plan.new_cols, 1);
    }

    #[test]
    fn hostile_anchors_clamp() {
        let old = rows(&[("abc", false)]);
        let plan = plan_reflow(
            &old,
            usize::MAX,
            2,
            2,
            Anchor {
                row: usize::MAX,
                col: usize::MAX,
            },
            &[Anchor { row: 50, col: 50 }],
            TrailingPolicy::Keep,
        );
        assert!(plan.cursor.col < 2);
        assert!(plan.anchors[0].row < plan.rows.len());
        assert!(!summary(&plan).contains("abc"));
    }

    #[test]
    fn provenance_maps_lines_for_marks() {
        let old = rows(&[("aaaa", true), ("bb", false), ("cc", false)]);
        let plan = plan_reflow(
            &old,
            4,
            3,
            10,
            Anchor { row: 0, col: 0 },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.first_row_of_line(0), Some(0));
        assert_eq!(plan.first_row_of_line(1), Some(2));
        assert_eq!(plan.first_row_of_line(99), None);
        assert_eq!(plan.rows[1].old_row, 0);
    }

    #[test]
    fn long_wrapped_line_reflows_linearly_with_many_anchors() {
        // Regression (Glint cross-review): plan_reflow used to
        // re-measure the accumulated logical line for every
        // constituent row (1000 rows x 40 cells took ~20s) and
        // scan every row per anchor. 2000 wrapped rows + the
        // full anchor cap must now be effectively instant;
        // this test completing inside the suite is the pin.
        let n = 2000usize;
        let old: Vec<GridRow> = (0..n)
            .map(|i| GridRow::new("a".repeat(40), i + 1 < n))
            .collect();
        let anchors: Vec<Anchor> = (0..MAX_ANCHORS)
            .map(|i| Anchor {
                row: i % n,
                col: 39,
            })
            .collect();
        let plan = plan_reflow(
            &old,
            40,
            40,
            24,
            Anchor {
                row: n - 1,
                col: 39,
            },
            &anchors,
            TrailingPolicy::Keep,
        );
        assert_eq!(plan.logical_lines, 1);
        assert_eq!(plan.rows.len(), n);
        assert_eq!(
            plan.cursor,
            Anchor {
                row: n - 1,
                col: 39
            }
        );
        assert_eq!(plan.anchors.len(), MAX_ANCHORS);
        assert_eq!(plan.anchors[0], Anchor { row: 0, col: 39 });
        assert_eq!(
            plan.anchors[n - 1],
            Anchor {
                row: n - 1,
                col: 39
            }
        );
        assert_eq!(plan.rows[n - 1].old_row, n - 1);
        assert_eq!(plan.rows[n - 1].logical_offset, (n - 1) * 40);
        // Narrowing the same line: twice the rows, cursor still
        // on the final character.
        let narrow = plan_reflow(
            &old,
            40,
            20,
            24,
            Anchor {
                row: n - 1,
                col: 39,
            },
            &[],
            TrailingPolicy::Keep,
        );
        assert_eq!(narrow.rows.len(), 2 * n);
        assert_eq!(
            narrow.cursor,
            Anchor {
                row: 2 * n - 1,
                col: 19
            }
        );
    }

    #[test]
    fn estimate_is_saturating() {
        assert_eq!(estimate_rows(10, 100, 80), 20);
        assert_eq!(
            estimate_rows(usize::MAX, usize::MAX, 1),
            MAX_ROWS.saturating_mul(usize::MAX.max(1))
        );
    }
}
