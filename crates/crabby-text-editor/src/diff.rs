//! Buffer diff depth (Leap-4): a Myers line diff between two
//! texts, hunk grouping, unified-diff rendering, and intra-line
//! word spans for highlighting what changed inside a paired
//! delete/insert. Pure logic, no GUI: the view (or the agent
//! facade) decides how to present it.
//!
//! Hostile-input rules, matching the rest of the crate:
//! - Common prefix/suffix lines are trimmed before the Myers
//!   search, so a one-line change in a huge file stays cheap.
//! - If the remaining middle is still too large for the trace
//!   table ([`MAX_MYERS_LINES`]), the diff degrades honestly to
//!   "delete the old middle, insert the new middle" and says so
//!   via [`Diff::coarse`] — it is still a *valid* diff (applying
//!   it reconstructs the new text), just not a minimal one.
//! - Line splitting never invents or drops a final line: the
//!   trailing-newline state of both sides is recorded and the
//!   unified renderer emits the `\ No newline at end of file`
//!   marker where it applies.

/// Cap on (old + new) lines fed to the Myers trace after
/// common prefix/suffix trimming. The trace is O(D^2) `i32`s;
/// at this cap that is ~2M entries worst case, and real edits
/// (small D) use far less.
pub const MAX_MYERS_LINES: usize = 2_000;

/// One step of a line diff. Indices are 0-based line numbers
/// into [`Diff::old_lines`] / [`Diff::new_lines`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffOp {
    Equal { old: usize, new: usize },
    Delete { old: usize },
    Insert { new: usize },
}

impl DiffOp {
    pub fn is_change(&self) -> bool {
        !matches!(self, DiffOp::Equal { .. })
    }
}

/// Counts derived from a diff, for status bars and audit logs
/// (counts only, never text).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiffStats {
    pub equal: usize,
    pub deleted: usize,
    pub inserted: usize,
}

impl DiffStats {
    /// Lines touched by the change (deleted + inserted).
    pub fn changed(&self) -> usize {
        self.deleted.saturating_add(self.inserted)
    }
    pub fn is_identical(&self) -> bool {
        self.deleted == 0 && self.inserted == 0
    }
}

/// A computed line diff between two texts.
#[derive(Clone, Debug, PartialEq)]
pub struct Diff {
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
    pub ops: Vec<DiffOp>,
    /// True when the middle was too large for Myers and the
    /// diff fell back to replace-the-middle. Still valid,
    /// not minimal.
    pub coarse: bool,
    pub old_trailing_newline: bool,
    pub new_trailing_newline: bool,
}

/// Split into lines without terminators. `""` is zero lines;
/// `"a\n"` is one line plus the trailing-newline flag; `"a\n\n"`
/// is two lines (`"a"`, `""`) plus the flag.
fn split_lines(text: &str) -> (Vec<String>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let trailing = text.ends_with('\n');
    let body = if trailing {
        &text[..text.len() - 1]
    } else {
        text
    };
    // Normalise CRLF/CR the same way Document does, so a diff
    // of an un-normalised buffer against a normalised one does
    // not report every line as changed.
    let parts: Vec<&str> = body.split('\n').collect();
    let last = parts.len() - 1;
    let lines = parts
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            // Only a CR that is part of a CRLF terminator is
            // normalised; a lone trailing CR on the final
            // unterminated line is content (proof13).
            if trailing || i < last {
                l.strip_suffix('\r').unwrap_or(l).to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    (lines, trailing)
}

/// Generic Myers diff over two slices. Returns ops as
/// (kind, old_idx, new_idx) with the unused index set to the
/// position it would have had, or `None` when the trimmed
/// middle exceeds `cap` (caller decides the fallback).
fn myers<T: PartialEq>(old: &[T], new: &[T], cap: usize) -> Option<Vec<(u8, usize, usize)>> {
    // Trim common prefix/suffix first.
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < old.len() - prefix
        && suffix < new.len() - prefix
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let a = &old[prefix..old.len() - suffix];
    let b = &new[prefix..new.len() - suffix];
    if a.len().saturating_add(b.len()) > cap {
        return None;
    }
    let mut ops: Vec<(u8, usize, usize)> = Vec::new();
    for i in 0..prefix {
        ops.push((b'=', i, i));
    }
    ops.extend(myers_middle(a, b, prefix));
    for i in 0..suffix {
        ops.push((b'=', old.len() - suffix + i, new.len() - suffix + i));
    }
    Some(ops)
}

/// The Myers O(ND) search proper over already-trimmed middles;
/// `offset` is added to both indices (the trimmed prefix).
fn myers_middle<T: PartialEq>(a: &[T], b: &[T], offset: usize) -> Vec<(u8, usize, usize)> {
    let n = a.len() as i32;
    let m = b.len() as i32;
    if n == 0 {
        return (0..b.len()).map(|j| (b'+', offset, offset + j)).collect();
    }
    if m == 0 {
        return (0..a.len()).map(|i| (b'-', offset + i, offset)).collect();
    }
    let max = n + m;
    let width = (2 * max + 1) as usize;
    let idx = |k: i32| (k + max) as usize;
    let mut v = vec![0i32; width];
    // Trace snapshots trimmed to the k-range live at each d
    // (k in -d..=d): cloning the whole width-(2max+1) array
    // per d was O(max^2) memory traffic (~32 MiB at the cap).
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut found_d: Option<i32> = None;
    'outer: for d in 0..=max {
        trace.push(v[idx(-d)..=idx(d)].to_vec());
        let mut k = -d;
        while k <= d {
            let mut x = if k == -d || (k != d && v[idx(k - 1)] < v[idx(k + 1)]) {
                v[idx(k + 1)]
            } else {
                v[idx(k - 1)] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx(k)] = x;
            if x >= n && y >= m {
                found_d = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }
    let total_d = found_d.unwrap_or(max);
    // Backtrack through the trace.
    let mut rev: Vec<(u8, usize, usize)> = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (0..=total_d).rev() {
        // trace[d] holds v for k in -d..=d, offset by d.
        let vprev = &trace[d as usize];
        let at = |k: i32| vprev[(k + d) as usize];
        let k = x - y;
        // d == 0 has no predecessor: the snake runs from the
        // origin. (The untrimmed trace read a zeroed slot at
        // k = 1 here; the trimmed snapshot has no such slot.)
        let (prev_x, prev_y) = if d == 0 {
            (0, 0)
        } else {
            let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
                k + 1
            } else {
                k - 1
            };
            let prev_x = at(prev_k);
            (prev_x, prev_x - prev_k)
        };
        while x > prev_x && y > prev_y {
            rev.push((b'=', offset + (x - 1) as usize, offset + (y - 1) as usize));
            x -= 1;
            y -= 1;
        }
        if d == 0 {
            break;
        }
        if x == prev_x {
            // Down move: insertion of b[y-1].
            rev.push((b'+', offset + x as usize, offset + (y - 1) as usize));
            y -= 1;
        } else {
            // Right move: deletion of a[x-1].
            rev.push((b'-', offset + (x - 1) as usize, offset + y as usize));
            x -= 1;
        }
    }
    rev.reverse();
    rev
}

/// Diff two texts line by line.
pub fn diff_texts(old: &str, new: &str) -> Diff {
    let (old_lines, old_trailing_newline) = split_lines(old);
    let (new_lines, new_trailing_newline) = split_lines(new);
    let (ops, coarse) = match myers(&old_lines, &new_lines, MAX_MYERS_LINES) {
        Some(raw) => (
            raw.into_iter()
                .map(|(kind, o, n)| match kind {
                    b'+' => DiffOp::Insert { new: n },
                    b'-' => DiffOp::Delete { old: o },
                    _ => DiffOp::Equal { old: o, new: n },
                })
                .collect(),
            false,
        ),
        None => {
            // Coarse fallback: keep the common prefix/suffix,
            // replace everything between. Valid, not minimal.
            let mut prefix = 0usize;
            while prefix < old_lines.len()
                && prefix < new_lines.len()
                && old_lines[prefix] == new_lines[prefix]
            {
                prefix += 1;
            }
            let mut suffix = 0usize;
            while suffix < old_lines.len() - prefix
                && suffix < new_lines.len() - prefix
                && old_lines[old_lines.len() - 1 - suffix]
                    == new_lines[new_lines.len() - 1 - suffix]
            {
                suffix += 1;
            }
            let mut ops = Vec::new();
            for i in 0..prefix {
                ops.push(DiffOp::Equal { old: i, new: i });
            }
            for i in prefix..old_lines.len() - suffix {
                ops.push(DiffOp::Delete { old: i });
            }
            for j in prefix..new_lines.len() - suffix {
                ops.push(DiffOp::Insert { new: j });
            }
            for i in 0..suffix {
                ops.push(DiffOp::Equal {
                    old: old_lines.len() - suffix + i,
                    new: new_lines.len() - suffix + i,
                });
            }
            (ops, true)
        }
    };
    let mut ops = ops;
    // A trailing-newline-only change ("a" -> "a\n") must not
    // diff as identical: stats/hunks/render all derive from
    // ops, so rewrite the final Equal into Delete+Insert of
    // the same line, which the renderer marks with the
    // no-newline note on the side that lacks it. (When the
    // last lines already differ, ops already carry a change
    // and the markers apply there.)
    if old_trailing_newline != new_trailing_newline
        && !old_lines.is_empty()
        && !new_lines.is_empty()
    {
        // The boundary Equal may be last on only one side
        // (tail lines deleted/inserted after it): converting
        // just the both-sides case left the marker off the
        // rendered patch, which then reconstructed the wrong
        // trailing state (proof14). Convert that Equal to
        // Delete+Insert, placing each half where its side's
        // order requires: the Delete stays in place, the
        // Insert moves past any following Deletes (new side
        // exhausted) or, when inserts follow, stays before
        // them. This matches git's rendering.
        let last_old = old_lines.len() - 1;
        let last_new = new_lines.len() - 1;
        if let Some(pos) = ops.iter().position(|op| {
            matches!(op, DiffOp::Equal { old, new }
                if *old == last_old || *new == last_new)
        }) {
            if let DiffOp::Equal { old, new } = ops[pos] {
                ops[pos] = DiffOp::Delete { old };
                let mut at = pos + 1;
                while at < ops.len() && matches!(ops[at], DiffOp::Delete { .. }) {
                    at += 1;
                }
                ops.insert(at, DiffOp::Insert { new });
            }
        }
    }
    Diff {
        old_lines,
        new_lines,
        ops,
        coarse,
        old_trailing_newline,
        new_trailing_newline,
    }
}

impl Diff {
    pub fn stats(&self) -> DiffStats {
        let mut s = DiffStats::default();
        for op in &self.ops {
            match op {
                DiffOp::Equal { .. } => s.equal += 1,
                DiffOp::Delete { .. } => s.deleted += 1,
                DiffOp::Insert { .. } => s.inserted += 1,
            }
        }
        s
    }

    /// Similarity in `0.0..=1.0`: equal lines over the larger
    /// side. Two empty texts are identical (1.0).
    pub fn similarity(&self) -> f64 {
        let denom = self.old_lines.len().max(self.new_lines.len());
        if denom == 0 {
            return 1.0;
        }
        // Forged ops can claim more equals than lines
        // (proof20: similarity returned 100.0).
        (self.stats().equal as f64 / denom as f64).min(1.0)
    }

    /// Reconstruct the new text from the ops alone (the proof
    /// a diff is valid). Line endings are LF; the trailing
    /// newline follows the new side.
    pub fn reconstruct_new(&self) -> String {
        let mut out = String::new();
        let mut first = true;
        for op in &self.ops {
            // `get`, not indexing: Diff's fields are public
            // and a forged op index must not panic a host.
            let line = match op {
                DiffOp::Equal { new, .. } => self.new_lines.get(*new),
                DiffOp::Insert { new } => self.new_lines.get(*new),
                DiffOp::Delete { .. } => None,
            };
            if let Some(line) = line {
                if !first {
                    out.push('\n');
                }
                first = false;
                out.push_str(line);
            }
        }
        if self.new_trailing_newline && !self.new_lines.is_empty() {
            out.push('\n');
        }
        out
    }

    /// Group ops into hunks with `context` equal lines around
    /// each change; hunks whose context would overlap merge.
    pub fn hunks(&self, context: usize) -> Vec<Hunk> {
        let change_at: Vec<usize> = self
            .ops
            .iter()
            .enumerate()
            .filter(|(_, op)| op.is_change())
            .map(|(i, _)| i)
            .collect();
        if change_at.is_empty() {
            return Vec::new();
        }
        // (start_op, end_op_exclusive) ranges, merged.
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for &i in &change_at {
            let start = i.saturating_sub(context);
            let end = i
                .saturating_add(context)
                .saturating_add(1)
                .min(self.ops.len());
            match ranges.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => ranges.push((start, end)),
            }
        }
        // Prefix cursors: (old, new) line counts before each
        // op, computed once — rescanning per hunk would be
        // quadratic in hunks x ops.
        let mut prefix_cursors: Vec<(usize, usize)> = Vec::with_capacity(self.ops.len() + 1);
        let (mut oc, mut nc) = (0usize, 0usize);
        prefix_cursors.push((0, 0));
        for op in &self.ops {
            match op {
                DiffOp::Equal { .. } => {
                    oc += 1;
                    nc += 1;
                }
                DiffOp::Delete { .. } => oc += 1,
                DiffOp::Insert { .. } => nc += 1,
            }
            prefix_cursors.push((oc, nc));
        }
        ranges
            .into_iter()
            .map(|(start, end)| {
                let ops = self.ops[start..end].to_vec();
                // Exact old/new cursors at the hunk start,
                // from the ops before it. Deriving a pure-
                // insertion hunk's old_start from new_start
                // (the old code) was wrong whenever earlier
                // hunks had shifted the two sides apart.
                let (old_cursor, new_cursor) = prefix_cursors[start];
                let mut old_start = None;
                let mut new_start = None;
                let mut old_count = 0usize;
                let mut new_count = 0usize;
                for op in &ops {
                    match *op {
                        DiffOp::Equal { old, new } => {
                            old_start.get_or_insert(old);
                            new_start.get_or_insert(new);
                            old_count += 1;
                            new_count += 1;
                        }
                        DiffOp::Delete { old } => {
                            old_start.get_or_insert(old);
                            // A pure-insertion hunk reports the
                            // old line *before* the insertion;
                            // handled below via new_start only.
                            old_count += 1;
                        }
                        DiffOp::Insert { new } => {
                            new_start.get_or_insert(new);
                            new_count += 1;
                        }
                    }
                }
                // For a hunk with no old/new lines, unified
                // format uses the line number before the
                // insertion/deletion: the exact cursor.
                let old_start = old_start.unwrap_or(old_cursor);
                let new_start = new_start.unwrap_or(new_cursor);
                Hunk {
                    old_start,
                    old_count,
                    new_start,
                    new_count,
                    ops,
                }
            })
            .collect()
    }

    /// Render a unified diff (`---`/`+++` headers, `@@` hunks)
    /// with `context` lines of context. Identical texts render
    /// as just the two headers (callers may suppress). Labels
    /// are sanitised of newlines so a hostile file name cannot
    /// forge extra header lines.
    pub fn render_unified(&self, old_label: &str, new_label: &str, context: usize) -> String {
        // Newlines forge header lines; escapes/format chars
        // spoof the label itself (proof9).
        let clean = |s: &str| {
            s.chars()
                .map(|c| {
                    if crate::unicode_audit::is_display_hostile(c) {
                        ' '
                    } else {
                        c
                    }
                })
                .collect::<String>()
        };
        // Line content too (proof20: a forged line with an
        // embedded newline forged +++/@@ header lines).
        // Tabs are legitimate content and stay.
        let clean_line = |s: &str| {
            s.chars()
                .map(|c| {
                    if c != '\t' && crate::unicode_audit::is_display_hostile(c) {
                        ' '
                    } else {
                        c
                    }
                })
                .collect::<String>()
        };
        let mut out = format!("--- {}\n+++ {}\n", clean(old_label), clean(new_label));
        for hunk in self.hunks(context) {
            // Unified headers are 1-based; a zero-count side
            // reports the line before, which is exactly the
            // 0-based start we stored.
            let old_disp = if hunk.old_count == 0 {
                hunk.old_start
            } else {
                hunk.old_start.saturating_add(1)
            };
            let new_disp = if hunk.new_count == 0 {
                hunk.new_start
            } else {
                hunk.new_start.saturating_add(1)
            };
            out.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                old_disp, hunk.old_count, new_disp, hunk.new_count
            ));
            for op in &hunk.ops {
                match *op {
                    DiffOp::Equal { old, .. } => {
                        out.push(' ');
                        out.push_str(&clean_line(
                            self.old_lines.get(old).map_or("", String::as_str),
                        ));
                        out.push('\n');
                        if old.checked_add(1) == Some(self.old_lines.len())
                            && !self.old_trailing_newline
                        {
                            out.push_str("\\ No newline at end of file\n");
                        }
                    }
                    DiffOp::Delete { old } => {
                        out.push('-');
                        out.push_str(&clean_line(
                            self.old_lines.get(old).map_or("", String::as_str),
                        ));
                        out.push('\n');
                        if old.checked_add(1) == Some(self.old_lines.len())
                            && !self.old_trailing_newline
                        {
                            out.push_str("\\ No newline at end of file\n");
                        }
                    }
                    DiffOp::Insert { new } => {
                        out.push('+');
                        out.push_str(&clean_line(
                            self.new_lines.get(new).map_or("", String::as_str),
                        ));
                        out.push('\n');
                        if new.checked_add(1) == Some(self.new_lines.len())
                            && !self.new_trailing_newline
                        {
                            out.push_str("\\ No newline at end of file\n");
                        }
                    }
                }
            }
        }
        out
    }
}

/// One hunk of a diff: a run of ops plus the 0-based start
/// lines and counts each side contributes.
#[derive(Clone, Debug, PartialEq)]
pub struct Hunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub ops: Vec<DiffOp>,
}

/// A changed byte span inside one line, for intra-line
/// highlighting of a paired delete/insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordSpan {
    pub start: usize,
    pub end: usize,
}

/// Tokenise a line into (byte_start, token) where tokens are
/// maximal runs of alphanumeric/`_` or single other chars;
/// whitespace runs are their own tokens. Concatenating the
/// tokens reproduces the line exactly.
/// Token cap for word diff: tokenising a multi-megabyte
/// single line into millions of tokens before the Myers cap
/// could refuse was itself the unbounded allocation.
pub const MAX_WORD_TOKENS: usize = 100_000;

fn tokenize(line: &str) -> Option<Vec<(usize, &str)>> {
    let mut out = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        let class = |c: char| {
            if c.is_alphanumeric() || c == '_' {
                0
            } else if c.is_whitespace() {
                1
            } else {
                2
            }
        };
        let mut end = start + ch.len_utf8();
        if class(ch) != 2 {
            while let Some(&(i, c)) = chars.peek() {
                if class(c) != class(ch) {
                    break;
                }
                end = i + c.len_utf8();
                chars.next();
            }
        }
        out.push((start, &line[start..end]));
        if out.len() > MAX_WORD_TOKENS {
            return None;
        }
    }
    Some(out)
}

/// Word-level changed spans between two versions of a line:
/// (spans in `old`, spans in `new`). Adjacent changed tokens
/// merge into one span. Lines too token-heavy for the trace
/// report the whole line as changed on both sides (honest,
/// still highlightable).
pub fn word_diff_spans(old: &str, new: &str) -> (Vec<WordSpan>, Vec<WordSpan>) {
    if old == new {
        return (Vec::new(), Vec::new());
    }
    let (Some(a), Some(b)) = (tokenize(old), tokenize(new)) else {
        return (
            vec![WordSpan {
                start: 0,
                end: old.len(),
            }],
            vec![WordSpan {
                start: 0,
                end: new.len(),
            }],
        );
    };
    let a_toks: Vec<&str> = a.iter().map(|(_, t)| *t).collect();
    let b_toks: Vec<&str> = b.iter().map(|(_, t)| *t).collect();
    let Some(ops) = myers(&a_toks, &b_toks, MAX_MYERS_LINES) else {
        return (
            vec![WordSpan {
                start: 0,
                end: old.len(),
            }],
            vec![WordSpan {
                start: 0,
                end: new.len(),
            }],
        );
    };
    let mut old_spans: Vec<WordSpan> = Vec::new();
    let mut new_spans: Vec<WordSpan> = Vec::new();
    let push = |spans: &mut Vec<WordSpan>, start: usize, end: usize| match spans.last_mut() {
        Some(last) if last.end == start => last.end = end,
        _ => spans.push(WordSpan { start, end }),
    };
    for (kind, o, n) in ops {
        match kind {
            b'-' => push(&mut old_spans, a[o].0, a[o].0 + a[o].1.len()),
            b'+' => push(&mut new_spans, b[n].0, b[n].0 + b[n].1.len()),
            _ => {}
        }
    }
    (old_spans, new_spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_and_empty() {
        let d = diff_texts("a\nb\n", "a\nb\n");
        assert!(d.stats().is_identical());
        assert_eq!(d.similarity(), 1.0);
        assert!(d.hunks(3).is_empty());
        assert_eq!(d.reconstruct_new(), "a\nb\n");
        let e = diff_texts("", "");
        assert_eq!(e.stats(), DiffStats::default());
        assert_eq!(e.similarity(), 1.0);
        assert_eq!(e.reconstruct_new(), "");
    }

    #[test]
    fn insert_delete_replace() {
        let d = diff_texts("a\nb\nc\n", "a\nx\nc\nd\n");
        let s = d.stats();
        assert_eq!((s.equal, s.deleted, s.inserted), (2, 1, 2));
        assert_eq!(d.reconstruct_new(), "a\nx\nc\nd\n");
        assert!(!d.coarse);
    }

    #[test]
    fn minimal_diff_beats_replace_all() {
        // One moved line: Myers finds delete+insert (2 changes),
        // not a rewrite of the block.
        let d = diff_texts("1\n2\n3\n4\n5\n", "2\n3\n4\n5\n1\n");
        assert_eq!(d.stats().changed(), 2);
        assert_eq!(d.reconstruct_new(), "2\n3\n4\n5\n1\n");
    }

    #[test]
    fn unified_rendering_and_hunk_headers() {
        let old: String = (0..20).map(|i| format!("line{i}\n")).collect();
        let new = old.replace("line10\n", "changed\n");
        let d = diff_texts(&old, &new);
        let u = d.render_unified("a/f.txt", "b/f.txt", 3);
        assert!(u.starts_with("--- a/f.txt\n+++ b/f.txt\n@@ -8,7 +8,7 @@\n"));
        assert!(u.contains("-line10\n+changed\n"));
        assert!(u.contains(" line7\n"));
        assert!(!u.contains("line0"));
    }

    #[test]
    fn distant_changes_make_two_hunks_nearby_merge() {
        let old: String = (0..30).map(|i| format!("l{i}\n")).collect();
        let new = old.replace("l2\n", "X\n").replace("l25\n", "Y\n");
        assert_eq!(diff_texts(&old, &new).hunks(3).len(), 2);
        let near = old.replace("l10\n", "X\n").replace("l13\n", "Y\n");
        assert_eq!(diff_texts(&old, &near).hunks(3).len(), 1);
    }

    #[test]
    fn pure_insertion_and_deletion_headers() {
        let d = diff_texts("a\nc\n", "a\nb\nc\n");
        let u = d.render_unified("a", "b", 0);
        assert!(u.contains("@@ -1,0 +2,1 @@"), "{u}");
        assert!(u.contains("+b\n"));
        let d2 = diff_texts("a\nb\nc\n", "a\nc\n");
        let u2 = d2.render_unified("a", "b", 0);
        assert!(u2.contains("@@ -2,1 +1,0 @@"), "{u2}");
    }

    #[test]
    fn no_trailing_newline_marker_and_crlf() {
        let d = diff_texts("a\nb", "a\nc");
        let u = d.render_unified("a", "b", 3);
        assert!(u.contains("-b\n\\ No newline at end of file\n"), "{u}");
        assert_eq!(d.reconstruct_new(), "a\nc");
        // CRLF vs LF is not a change.
        let d2 = diff_texts("a\r\nb\r\n", "a\nb\n");
        assert!(d2.stats().is_identical());
    }

    #[test]
    fn labels_cannot_forge_headers() {
        let d = diff_texts("a\n", "b\n");
        let u = d.render_unified("x\n+++ forged", "y\r\n@@ -1 +1 @@", 3);
        assert_eq!(u.lines().filter(|l| l.starts_with("+++")).count(), 1);
        assert_eq!(u.lines().filter(|l| l.starts_with("@@")).count(), 1);
    }

    #[test]
    fn huge_middle_falls_back_coarse_but_valid() {
        let old: String = (0..3000).map(|i| format!("old{i}\n")).collect();
        let new: String = (0..3000).map(|i| format!("new{i}\n")).collect();
        let d = diff_texts(&old, &new);
        assert!(d.coarse);
        assert_eq!(d.reconstruct_new(), new);
        // A small change inside a huge file still diffs fine
        // thanks to prefix/suffix trimming.
        let big: String = (0..50_000).map(|i| format!("l{i}\n")).collect();
        let tweaked = big.replace("l25000\n", "mid\n");
        let d2 = diff_texts(&big, &tweaked);
        assert!(!d2.coarse);
        assert_eq!(d2.stats().changed(), 2);
    }

    #[test]
    fn word_spans_highlight_only_changed_tokens() {
        let (o, n) = word_diff_spans("let x = foo(bar);", "let x = foo(baz);");
        assert_eq!(o.len(), 1);
        assert_eq!(&"let x = foo(bar);"[o[0].start..o[0].end], "bar");
        assert_eq!(&"let x = foo(baz);"[n[0].start..n[0].end], "baz");
        let (o2, n2) = word_diff_spans("same", "same");
        assert!(o2.is_empty() && n2.is_empty());
        // Multibyte safe.
        let (o3, n3) = word_diff_spans("héllo wörld", "héllo monde");
        assert_eq!(&"héllo wörld"[o3[0].start..o3[0].end], "wörld");
        assert_eq!(&"héllo monde"[n3[0].start..n3[0].end], "monde");
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        for (a, b) in [
            ("\0\0\n\u{202e}evil\n", "\0\n"),
            ("🎉🎉🎉\n", "🎉\n🎉\n"),
            ("\n\n\n", ""),
            ("", "\n"),
            ("no newline at all", ""),
        ] {
            let d = diff_texts(a, b);
            let _ = d.render_unified("a", "b", 3);
            let _ = d.hunks(0);
            // Reconstruction matches b up to CRLF normalisation.
            assert_eq!(d.reconstruct_new(), b.replace("\r\n", "\n"));
        }
    }
    #[test]
    fn proof7_forged_diff_render_does_not_panic() {
        // render_unified did old+1/new+1 on forged op indices:
        // overflow panic in debug, wrap in release.
        let d = Diff {
            old_lines: vec![],
            new_lines: vec![],
            ops: vec![
                DiffOp::Delete { old: usize::MAX },
                DiffOp::Insert { new: usize::MAX },
                DiffOp::Equal {
                    old: usize::MAX,
                    new: usize::MAX,
                },
            ],
            coarse: false,
            old_trailing_newline: false,
            new_trailing_newline: false,
        };
        let out = d.render_unified("a", "b", 0);
        assert!(out.contains("@@"));
    }
    #[test]
    fn proof9_unified_labels_strip_format_and_escape() {
        let d = diff_texts("a\n", "b\n");
        let out = d.render_unified("a\u{1b}[31m\u{202e}x", "b\u{e0041}y", 0);
        assert!(!out.contains('\u{1b}'), "{out:?}");
        assert!(!out.contains('\u{202e}'), "{out:?}");
        assert!(!out.contains('\u{e0041}'), "{out:?}");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_lone_trailing_cr_is_content() {
        let d = diff_texts("a\r", "a");
        assert!(!d.stats().is_identical(), "{:?}", d.stats());
        assert!(d.similarity() < 1.0);
        // CRLF line endings still normalise away.
        assert!(diff_texts("a\r\nb\r\n", "a\nb\n").stats().is_identical());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_trailing_newline_change_with_tail_edits() {
        // New side's last line is an Equal with deletes after
        // it: the no-newline marker must land on an inserted
        // copy at the end, as git renders it.
        let d = diff_texts("a\nb\n", "a");
        let rendered = d.render_unified("old", "new", 3);
        assert!(
            rendered.contains("-a\n-b\n+a\n\\ No newline at end of file\n"),
            "{rendered}"
        );
        assert_eq!(d.reconstruct_new(), "a");
        // Mirror: old last line Equal with inserts after it.
        let d = diff_texts("a", "a\nb\n");
        let rendered = d.render_unified("old", "new", 3);
        assert!(
            rendered.contains("-a\n\\ No newline at end of file\n+a\n+b\n"),
            "{rendered}"
        );
        assert_eq!(d.reconstruct_new(), "a\nb\n");
    }
}
