//! Soft word-wrap model: partition one logical line into
//! display rows of at most `width` visual columns (tabs expand
//! to 4-stops, matching the renderer's `visual_col`).
//!
//! Breaks prefer the last whitespace boundary inside the row
//! (the whitespace stays at the end of the row it breaks
//! after, so caret columns map 1:1 and no character is ever
//! hidden); a word longer than the row hard-breaks. Segments
//! are char-column ranges that partition the line exactly:
//! concatenating them reproduces the line, which is what makes
//! caret/mouse mapping in the GUI a simple offset.

/// Visual width of `line[..char_col]` with tabs to 4-stops.
pub fn visual_width(line: &str, char_col: usize) -> usize {
    let mut v = 0;
    for ch in line.chars().take(char_col) {
        if ch == '\t' {
            v += 4 - (v % 4);
        } else {
            // Wide scalars take two columns, combining /
            // invisible ones none (column::char_width is the
            // canonical table); counting every char as 1
            // wrapped CJK lines at half the visual width.
            v += crate::column::char_width(ch);
        }
    }
    v
}

/// Partition `line` into (start_col, end_col) char ranges,
/// each at most `width` visual columns wide. Always returns
/// at least one segment (empty line -> one empty segment).
/// `width` is clamped to at least 1; a single char wider than
/// the row (a tab at width < 4) still gets its own segment.
pub fn wrap_line(line: &str, width: usize) -> Vec<(usize, usize)> {
    let width = width.max(1);
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![(0, 0)];
    }
    // Visual column of each char boundary.
    let mut vcol = Vec::with_capacity(chars.len() + 1);
    let mut v = 0usize;
    vcol.push(0);
    for &ch in &chars {
        if ch == '\t' {
            v += 4 - (v % 4);
        } else {
            v += crate::column::char_width(ch);
        }
        vcol.push(v);
    }
    let mut segments = Vec::new();
    let mut start = 0usize;
    while start < chars.len() {
        let row_start_v = vcol[start];
        // Furthest end that fits.
        let mut end = start;
        while end < chars.len() && vcol[end + 1] - row_start_v <= width {
            end += 1;
        }
        if end == chars.len() {
            segments.push((start, end));
            break;
        }
        if end == start {
            // One char wider than the row: it goes alone.
            end = start + 1;
            segments.push((start, end));
            start = end;
            continue;
        }
        // Prefer breaking after the last whitespace that fits,
        // unless that would leave a row of only whitespace or
        // the next char is whitespace anyway (hard break then
        // keeps leading spaces visible on the next row).
        let mut brk = end;
        if !chars[end].is_whitespace() {
            let mut i = end;
            while i > start {
                if chars[i - 1].is_whitespace() {
                    // Break after the whitespace run.
                    if start == 0 && chars[..i].iter().all(|c| c.is_whitespace()) {
                        break;
                    }
                    brk = i;
                    break;
                }
                i -= 1;
            }
            if brk == start {
                brk = end;
            }
        }
        segments.push((start, brk));
        start = brk;
    }
    segments
}

/// Which segment of `segments` (from [`wrap_line`]) a caret at
/// char column `col` renders on: the segment containing it,
/// with a caret exactly at a break point rendering at the
/// start of the next row — except at end of line, where it
/// stays on the last row.
pub fn segment_for_col(segments: &[(usize, usize)], col: usize) -> usize {
    segment_for_col_affinity(segments, col, false)
}

/// [`segment_for_col`] with caret affinity: with `upstream`
/// affinity a caret exactly at a break point renders at the
/// *end* of the row it breaks after, so the visual end of a
/// wrapped row is a representable caret position (End key,
/// Up/Down landing clamped by a short row, click past a short
/// row's text). Without it those positions were unreachable:
/// the caret always showed at the next row's start and the
/// next Up/Down skipped the short row's interior.
pub fn segment_for_col_affinity(segments: &[(usize, usize)], col: usize, upstream: bool) -> usize {
    for (i, &(start, end)) in segments.iter().enumerate() {
        if col < end || (col == end && (upstream || i + 1 == segments.len())) {
            let _ = start;
            return i;
        }
    }
    segments.len().saturating_sub(1)
}

/// Char column inside segment `(start, end)` of `line` whose
/// visual offset from the segment start is the largest value
/// `<= goal_vcol` (tabs count by their expansion). Landing
/// column for Up/Down with a preserved visual goal column.
pub fn col_at_goal(line: &str, segment: (usize, usize), goal_vcol: usize) -> usize {
    // Clamp a stale/hostile segment into the line and walk it
    // once, tracking visual width incrementally (recomputing
    // visual_width per column was quadratic on long lines).
    // Tab stops are absolute, so seed from the segment start.
    let total = line.chars().count();
    let start = segment.0.min(total);
    let end = segment.1.clamp(start, total);
    let base = visual_width(line, start);
    let mut v = base;
    let mut col = start;
    for ch in line.chars().take(end).skip(start) {
        let w = if ch == '\t' {
            4 - (v % 4)
        } else {
            crate::column::char_width(ch)
        };
        if v - base + w > goal_vcol {
            break;
        }
        v += w;
        col += 1;
    }
    col
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(line: &str, width: usize) -> Vec<String> {
        let chars: Vec<char> = line.chars().collect();
        wrap_line(line, width)
            .iter()
            .map(|&(a, b)| chars[a..b].iter().collect())
            .collect()
    }

    #[test]
    fn wraps_at_word_boundaries_and_partitions() {
        assert_eq!(
            texts("the quick brown fox jumps", 10),
            vec!["the quick ", "brown fox ", "jumps"]
        );
        assert_eq!(texts("short", 10), vec!["short"]);
        assert_eq!(texts("", 10), vec![""]);
        // Long word hard-breaks.
        assert_eq!(texts("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        // Partition property on mixed content.
        let line = "  indented code with\ttabs and averyverylongword here";
        for width in [1, 3, 7, 16, 40] {
            let joined: String = texts(line, width).concat();
            assert_eq!(joined, line, "width {width}");
            for (a, b) in wrap_line(line, width) {
                assert!(b > a || line.is_empty());
            }
        }
    }

    #[test]
    fn tabs_and_caret_segment() {
        // Tab expands to the next 4-stop.
        assert_eq!(visual_width("\tx", 1), 4);
        assert_eq!(visual_width("ab\tc", 3), 4);
        let segs = wrap_line("aaaa bbbb cccc", 5);
        assert_eq!(segs, vec![(0, 5), (5, 10), (10, 14)]);
        assert_eq!(segment_for_col(&segs, 0), 0);
        assert_eq!(segment_for_col(&segs, 4), 0);
        assert_eq!(segment_for_col(&segs, 5), 1, "break point: next row");
        assert_eq!(segment_for_col(&segs, 14), 2, "end of line: last row");
    }

    #[test]
    fn upstream_affinity_and_goal_column() {
        let segs = vec![(0, 10), (10, 13), (13, 23)];
        // Break point: downstream = next row start, upstream =
        // end of the row it breaks after.
        assert_eq!(segment_for_col_affinity(&segs, 10, false), 1);
        assert_eq!(segment_for_col_affinity(&segs, 10, true), 0);
        assert_eq!(segment_for_col_affinity(&segs, 13, true), 1);
        assert_eq!(segment_for_col_affinity(&segs, 23, true), 2);
        assert_eq!(segment_for_col_affinity(&segs, 11, true), 1);
        // Goal column clamps into a short segment and returns.
        let line = "0123456789abc0123456789";
        assert_eq!(col_at_goal(line, (10, 13), 9), 13);
        assert_eq!(col_at_goal(line, (13, 23), 9), 22);
        assert_eq!(col_at_goal(line, (10, 13), 1), 11);
        assert_eq!(col_at_goal(line, (0, 10), 0), 0);
        // Tabs: goal counts visual columns, not chars.
        assert_eq!(col_at_goal("\tabcdef", (0, 7), 4), 1);
        assert_eq!(col_at_goal("\tabcdef", (0, 7), 5), 2);
    }
    #[test]
    fn proof4_hostile_segment_and_long_line() {
        // Segment past end of line clamps into the line, never past it.
        assert_eq!(col_at_goal("abc", (10, 20), 5), 3);
        assert_eq!(col_at_goal("abc", (2, 1), 5), 2);
        let line = "word ".repeat(20_000);
        let segs = wrap_line(&line, 40);
        assert_eq!(segs.last().unwrap().1, line.chars().count());
    }
    #[test]
    fn proof12_wide_and_combining_visual_width() {
        assert_eq!(visual_width("你好x", 3), 5);
        assert_eq!(visual_width("e\u{301}x", 3), 2);
        assert_eq!(wrap_line("你好你好", 4), vec![(0, 2), (2, 4)]);
    }
}
