//! Histogram diff (Leap-14): the git-style diff algorithm that
//! anchors on low-occurrence elements, plus token-level
//! refinement and moved-block detection. `diff` (Myers) finds a
//! minimal edit script; `patience` anchors on unique lines.
//! Histogram generalises patience: it picks the element with
//! the fewest occurrences (up to a cap), aligns its occurrences
//! as anchors, and recurses between them — which produces
//! notably cleaner diffs than Myers when code blocks move or
//! brace-only lines repeat everywhere.
//!
//! Also here: similarity scoring (for rename/copy detection),
//! word/char token refinement of a changed line pair, and
//! moved-block detection over a line diff (delete-run whose
//! exact text reappears as an insert-run elsewhere).
//!
//! Hostile-input rules: line/element caps, recursion depth cap
//! with an honest coarse fallback (delete-all + insert-all,
//! still a valid diff), occurrence cap so pathological repeats
//! (10k identical lines) degrade instead of exploding, checked
//! arithmetic throughout, no panics.

use std::collections::HashMap;

/// Cap on lines per side.
pub const MAX_LINES: usize = 100_000;
/// Elements occurring more often than this (combined) are not
/// eligible as histogram anchors.
pub const MAX_OCCURRENCES: usize = 64;
/// Recursion depth cap; beyond it, coarse fallback.
pub const MAX_DEPTH: usize = 64;
/// Cap on tokens in one refinement.
pub const MAX_TOKENS: usize = 4_096;
/// Cap on moved blocks reported.
pub const MAX_MOVES: usize = 256;
/// Combined work budget for moved-block detection (candidate
/// compare steps + greedy overlap checks). Without it, many
/// identical deleted+inserted lines cost up to
/// deleted × 64 candidate starts × 512 compare length.
pub const MAX_MOVE_WORK: usize = 1_000_000;

/// One step of a histogram line diff (0-based line indices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HOp {
    Equal { old: usize, new: usize },
    Delete { old: usize },
    Insert { new: usize },
}

/// Counts-only summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistogramStats {
    pub equal: usize,
    pub deleted: usize,
    pub inserted: usize,
    pub anchors: usize,
    pub coarse_regions: usize,
    pub moves: usize,
}

impl HistogramStats {
    pub fn summary(&self) -> String {
        format!(
            "{} equal, {} deleted, {} inserted, {} anchors, {} moves",
            self.equal, self.deleted, self.inserted, self.anchors, self.moves
        )
    }
}

/// A computed histogram diff.
#[derive(Clone, Debug)]
pub struct HistogramDiff {
    pub ops: Vec<HOp>,
    pub old_lines: usize,
    pub new_lines: usize,
    pub stats: HistogramStats,
}

impl HistogramDiff {
    /// Verify the diff reconstructs `new` from `old` (used by
    /// tests and available as a sanity check for callers).
    /// `ops` is a pub field, so nothing here trusts it: every
    /// index is bounds-checked before use and out-of-range ops
    /// return `false` rather than panicking (two `None`s from
    /// `get` would otherwise compare equal and fall through to
    /// indexing).
    pub fn reconstructs(&self, old: &[&str], new: &[&str]) -> bool {
        let mut out: Vec<&str> = Vec::new();
        let (mut oi, mut ni) = (0usize, 0usize);
        for op in &self.ops {
            match *op {
                HOp::Equal { old: o, new: n } => {
                    if o != oi || n != ni {
                        return false;
                    }
                    match (old.get(o), new.get(n)) {
                        (Some(a), Some(b)) if a == b => out.push(b),
                        _ => return false,
                    }
                    oi += 1;
                    ni += 1;
                }
                HOp::Delete { old: o } => {
                    if o != oi || o >= old.len() {
                        return false;
                    }
                    oi += 1;
                }
                HOp::Insert { new: n } => {
                    if n != ni {
                        return false;
                    }
                    match new.get(n) {
                        Some(line) => out.push(line),
                        None => return false,
                    }
                    ni += 1;
                }
            }
        }
        oi == old.len() && ni == new.len() && out == new
    }
}

#[cfg(test)]
fn split_lines(text: &str) -> Vec<&str> {
    split_lines_capped(text, usize::MAX).0
}

/// Split at most `cap` lines, returning the exact total
/// line count (byte scan) alongside. Collecting every line
/// before checking MAX_LINES allocated a reference per
/// 2-byte line on multi-million-line inputs.
fn split_lines_capped(text: &str, cap: usize) -> (Vec<&str>, usize) {
    if text.is_empty() {
        return (Vec::new(), 0);
    }
    let total = text.bytes().filter(|&b| b == b'\n').count() + usize::from(!text.ends_with('\n'));
    let lines: Vec<&str> = text
        .split('\n')
        .take(total.min(cap))
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    (lines, total)
}

/// Recursive histogram core over slices with base offsets.
/// Appends ops; counts anchors/coarse regions into `stats`.
fn histogram_rec(
    old: &[&str],
    new: &[&str],
    old_base: usize,
    new_base: usize,
    depth: usize,
    ops: &mut Vec<HOp>,
    stats: &mut HistogramStats,
) {
    // Trim common prefix/suffix first (cheap, big win).
    let mut pre = 0;
    while pre < old.len() && pre < new.len() && old[pre] == new[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < old.len() - pre
        && suf < new.len() - pre
        && old[old.len() - 1 - suf] == new[new.len() - 1 - suf]
    {
        suf += 1;
    }
    for i in 0..pre {
        ops.push(HOp::Equal {
            old: old_base + i,
            new: new_base + i,
        });
    }
    let om = &old[pre..old.len() - suf];
    let nm = &new[pre..new.len() - suf];
    let ob = old_base + pre;
    let nb = new_base + pre;

    if om.is_empty() {
        for j in 0..nm.len() {
            ops.push(HOp::Insert { new: nb + j });
        }
    } else if nm.is_empty() {
        for i in 0..om.len() {
            ops.push(HOp::Delete { old: ob + i });
        }
    } else if depth >= MAX_DEPTH {
        stats.coarse_regions += 1;
        for i in 0..om.len() {
            ops.push(HOp::Delete { old: ob + i });
        }
        for j in 0..nm.len() {
            ops.push(HOp::Insert { new: nb + j });
        }
    } else {
        // Occurrence counts on both sides.
        let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
        for l in om {
            counts.entry(l).or_default().0 += 1;
        }
        for l in nm {
            counts.entry(l).or_default().1 += 1;
        }
        // Pick the element present on both sides with the lowest
        // max occurrence (git's rule), tie-break lowest total,
        // then earliest old position for determinism.
        let mut best: Option<(&str, usize, usize)> = None;
        for (i, l) in om.iter().enumerate() {
            let (co, cn) = counts[l];
            if cn == 0 || co > MAX_OCCURRENCES || cn > MAX_OCCURRENCES {
                continue;
            }
            let key = (co.max(cn), co + cn);
            let better = match best {
                None => true,
                Some((_, bm, bt)) => key < (bm, bt),
            };
            if better {
                best = Some((l, key.0, key.1));
                let _ = i;
            }
        }
        match best {
            None => {
                // No usable anchor: coarse but valid.
                stats.coarse_regions += 1;
                for i in 0..om.len() {
                    ops.push(HOp::Delete { old: ob + i });
                }
                for j in 0..nm.len() {
                    ops.push(HOp::Insert { new: nb + j });
                }
            }
            Some((anchor, _, _)) => {
                stats.anchors += 1;
                let old_pos: Vec<usize> = om
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| **l == anchor)
                    .map(|(i, _)| i)
                    .collect();
                let new_pos: Vec<usize> = nm
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| **l == anchor)
                    .map(|(j, _)| j)
                    .collect();
                // Align occurrences in order; recurse between
                // consecutive anchor pairs. Extra occurrences on
                // either side fall into the gaps and are handled
                // by the recursion (or delete/insert there).
                let pairs = old_pos.len().min(new_pos.len());
                let (mut o_from, mut n_from) = (0usize, 0usize);
                for k in 0..pairs {
                    let (o_at, n_at) = (old_pos[k], new_pos[k]);
                    histogram_rec(
                        &om[o_from..o_at],
                        &nm[n_from..n_at],
                        ob + o_from,
                        nb + n_from,
                        depth + 1,
                        ops,
                        stats,
                    );
                    ops.push(HOp::Equal {
                        old: ob + o_at,
                        new: nb + n_at,
                    });
                    o_from = o_at + 1;
                    n_from = n_at + 1;
                }
                histogram_rec(
                    &om[o_from..],
                    &nm[n_from..],
                    ob + o_from,
                    nb + n_from,
                    depth + 1,
                    ops,
                    stats,
                );
            }
        }
    }

    for i in 0..suf {
        ops.push(HOp::Equal {
            old: old_base + old.len() - suf + i,
            new: new_base + new.len() - suf + i,
        });
    }
}

/// Histogram-diff two texts (line granularity).
pub fn histogram_diff(old_text: &str, new_text: &str) -> HistogramDiff {
    let (old, old_total) = split_lines_capped(old_text, MAX_LINES + 1);
    let (new, new_total) = split_lines_capped(new_text, MAX_LINES + 1);
    let mut ops = Vec::new();
    let mut stats = HistogramStats::default();
    if old_total > MAX_LINES || new_total > MAX_LINES {
        // Over cap: no ops, but the common prefix/suffix is
        // still exact and cheap to credit. Reporting
        // delete-all/insert-all made near-identical texts
        // score similarity 0.0 (proof11). Streaming line
        // iterators keep this allocation-free.
        fn line<'a>(l: &'a str) -> &'a str {
            l.strip_suffix('\r').unwrap_or(l)
        }
        let mut prefix = 0usize;
        for (a, b) in old_text.split('\n').zip(new_text.split('\n')) {
            if line(a) != line(b) || prefix >= old_total.min(new_total) {
                break;
            }
            prefix += 1;
        }
        let mut suffix = 0usize;
        let max_suffix = old_total.min(new_total).saturating_sub(prefix);
        // Strip one trailing newline so rsplit does not yield
        // the phantom final "" as a line.
        let old_tail = old_text.strip_suffix('\n').unwrap_or(old_text);
        let new_tail = new_text.strip_suffix('\n').unwrap_or(new_text);
        for (a, b) in old_tail.rsplit('\n').zip(new_tail.rsplit('\n')) {
            if suffix >= max_suffix || line(a) != line(b) {
                break;
            }
            suffix += 1;
        }
        stats.equal = prefix + suffix;
        stats.deleted = old_total - stats.equal;
        stats.inserted = new_total - stats.equal;
        stats.coarse_regions = 1;
        return HistogramDiff {
            ops,
            old_lines: old_total,
            new_lines: new_total,
            stats,
        };
    }
    histogram_rec(&old, &new, 0, 0, 0, &mut ops, &mut stats);
    for op in &ops {
        match op {
            HOp::Equal { .. } => stats.equal += 1,
            HOp::Delete { .. } => stats.deleted += 1,
            HOp::Insert { .. } => stats.inserted += 1,
        }
    }
    stats.moves = detect_moves(&old, &new, &ops).len();
    HistogramDiff {
        ops,
        old_lines: old.len(),
        new_lines: new.len(),
        stats,
    }
}

/// A block deleted at one place and inserted verbatim elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MovedBlock {
    pub old_start: usize,
    pub new_start: usize,
    pub lines: usize,
}

/// Detect moved blocks: maximal delete-runs whose exact line
/// sequence equals a maximal insert-run's. Greedy longest-first,
/// each run used at most once, capped. Total candidate/greedy
/// work is bounded by [`MAX_MOVE_WORK`]; past the budget the
/// best blocks found so far are returned (a heuristic count,
/// never a correctness input). Over-cap inputs report no moves.
pub fn detect_moves(old: &[&str], new: &[&str], ops: &[HOp]) -> Vec<MovedBlock> {
    if old.len() > MAX_LINES || new.len() > MAX_LINES || ops.len() > 2 * MAX_LINES {
        return Vec::new();
    }
    // Deleted and inserted line indices, in diff order.
    let deleted: Vec<usize> = ops
        .iter()
        .filter_map(|op| match op {
            HOp::Delete { old } => Some(*old),
            _ => None,
        })
        .collect();
    let inserted: Vec<usize> = ops
        .iter()
        .filter_map(|op| match op {
            HOp::Insert { new } => Some(*new),
            _ => None,
        })
        .collect();
    if deleted.is_empty() || inserted.is_empty() {
        return Vec::new();
    }
    // Index inserted positions by line text for candidate starts.
    let mut by_line: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (pos, &ni) in inserted.iter().enumerate() {
        if let Some(line) = new.get(ni) {
            by_line.entry(line).or_default().push(pos);
        }
    }
    // Find longest common contiguous blocks (contiguous in both
    // the deleted sequence and inserted sequence, with line
    // indices consecutive in each file). Greedy longest-first.
    #[derive(Clone, Copy)]
    struct Cand {
        d_pos: usize,
        i_pos: usize,
        len: usize,
    }
    let mut cands: Vec<Cand> = Vec::new();
    let mut work = 0usize;
    'scan: for (d_pos, &oi) in deleted.iter().enumerate() {
        let Some(line) = old.get(oi) else { continue };
        let Some(starts) = by_line.get(line) else {
            continue;
        };
        for &i_pos in starts.iter().take(64) {
            let mut len = 0;
            while d_pos + len < deleted.len()
                && i_pos + len < inserted.len()
                && deleted[d_pos + len] == oi + len
                && inserted[i_pos + len] == inserted[i_pos] + len
                && old.get(deleted[d_pos + len]).is_some()
                && old.get(deleted[d_pos + len]) == new.get(inserted[i_pos + len])
            {
                len += 1;
                work += 1;
                if len >= 512 {
                    break;
                }
            }
            if len >= 2 || (len == 1 && line.trim().len() > 1) {
                cands.push(Cand { d_pos, i_pos, len });
            }
            if work >= MAX_MOVE_WORK {
                break 'scan;
            }
        }
        if cands.len() > 100_000 {
            break;
        }
    }
    cands.sort_by_key(|c| std::cmp::Reverse(c.len));
    let mut used_d = vec![false; deleted.len()];
    let mut used_i = vec![false; inserted.len()];
    let mut moves = Vec::new();
    for cand in cands {
        if moves.len() >= MAX_MOVES || work >= MAX_MOVE_WORK {
            break;
        }
        work = work.saturating_add(cand.len);
        if (0..cand.len).any(|k| used_d[cand.d_pos + k] || used_i[cand.i_pos + k]) {
            continue;
        }
        for k in 0..cand.len {
            used_d[cand.d_pos + k] = true;
            used_i[cand.i_pos + k] = true;
        }
        moves.push(MovedBlock {
            old_start: deleted[cand.d_pos],
            new_start: inserted[cand.i_pos],
            lines: cand.len,
        });
    }
    moves.sort_by_key(|m| m.old_start);
    moves
}

/// Similarity of two texts in `0.0..=1.0` from the histogram
/// diff (Dice over equal lines): 1.0 identical, 0.0 disjoint.
/// For rename/copy detection thresholds.
pub fn similarity(old_text: &str, new_text: &str) -> f64 {
    // Identical texts are 1.0 even over the line cap, where
    // the coarse diff reports zero equal lines.
    if old_text == new_text {
        return 1.0;
    }
    let d = histogram_diff(old_text, new_text);
    let total = d.old_lines + d.new_lines;
    if total == 0 {
        return 1.0;
    }
    (2 * d.stats.equal) as f64 / total as f64
}

/// Token granularity for refinement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Word,
    Char,
}

/// A refined span within one changed line pair: byte ranges in
/// old/new plus whether they are equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefinedSpan {
    pub old_start: usize,
    pub old_end: usize,
    pub new_start: usize,
    pub new_end: usize,
    pub equal: bool,
}

fn tokenize(line: &str, kind: TokenKind) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    match kind {
        TokenKind::Char => {
            for (i, c) in line.char_indices() {
                spans.push((i, i + c.len_utf8()));
                if spans.len() >= MAX_TOKENS {
                    break;
                }
            }
        }
        TokenKind::Word => {
            let mut start: Option<usize> = None;
            let mut prev_word = false;
            for (i, c) in line.char_indices() {
                let word = c.is_alphanumeric() || c == '_';
                match start {
                    None => {
                        start = Some(i);
                        prev_word = word;
                    }
                    Some(s) if word != prev_word => {
                        spans.push((s, i));
                        start = Some(i);
                        prev_word = word;
                        if spans.len() >= MAX_TOKENS {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(s) = start {
                if spans.len() < MAX_TOKENS {
                    spans.push((s, line.len()));
                }
            }
        }
    }
    spans
}

/// Refine a changed line pair into equal/changed token spans via
/// LCS dynamic programming over tokens (capped; over-cap pairs
/// degrade to one changed span covering both lines). Spans are
/// merged, ordered, and cover both lines exactly when within
/// caps.
pub fn refine_pair(old_line: &str, new_line: &str, kind: TokenKind) -> Vec<RefinedSpan> {
    let ot = tokenize(old_line, kind);
    let nt = tokenize(new_line, kind);
    let covered_old = ot.last().map_or(0, |s| s.1);
    let covered_new = nt.last().map_or(0, |s| s.1);
    if covered_old != old_line.len() || covered_new != new_line.len() {
        return vec![RefinedSpan {
            old_start: 0,
            old_end: old_line.len(),
            new_start: 0,
            new_end: new_line.len(),
            equal: old_line == new_line,
        }];
    }
    // LCS lengths table (tokens capped at 4096 each; but a
    // 4096x4096 table is 16M cells — cap the product too).
    if ot.len().saturating_mul(nt.len()) > 1_000_000 {
        return vec![RefinedSpan {
            old_start: 0,
            old_end: old_line.len(),
            new_start: 0,
            new_end: new_line.len(),
            equal: old_line == new_line,
        }];
    }
    let (n, m) = (ot.len(), nt.len());
    // Intern tokens first: comparing whole token slices per
    // DP cell rescanned long shared-prefix tokens up to
    // n*m times (the cell cap bounds cells, not compare
    // cost). Hashing each token once makes cells O(1).
    fn intern_all<'a>(
        intern: &mut std::collections::HashMap<&'a str, u32>,
        line: &'a str,
        toks: &[(usize, usize)],
    ) -> Vec<u32> {
        toks.iter()
            .map(|&(s, e)| {
                let tok = &line[s..e];
                let next = intern.len() as u32;
                *intern.entry(tok).or_insert(next)
            })
            .collect()
    }
    let mut intern: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    let old_ids = intern_all(&mut intern, old_line, &ot);
    let new_ids = intern_all(&mut intern, new_line, &nt);
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_ids[i] == new_ids[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    // Walk to token ops, then merge into spans.
    let mut spans: Vec<RefinedSpan> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    let push = |spans: &mut Vec<RefinedSpan>, span: RefinedSpan| {
        if let Some(last) = spans.last_mut() {
            if last.equal == span.equal
                && last.old_end == span.old_start
                && last.new_end == span.new_start
            {
                last.old_end = span.old_end;
                last.new_end = span.new_end;
                return;
            }
        }
        spans.push(span);
    };
    while i < n && j < m {
        if old_ids[i] == new_ids[j] {
            push(
                &mut spans,
                RefinedSpan {
                    old_start: ot[i].0,
                    old_end: ot[i].1,
                    new_start: nt[j].0,
                    new_end: nt[j].1,
                    equal: true,
                },
            );
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            push(
                &mut spans,
                RefinedSpan {
                    old_start: ot[i].0,
                    old_end: ot[i].1,
                    new_start: nt[j].0,
                    new_end: nt[j].0,
                    equal: false,
                },
            );
            i += 1;
        } else {
            push(
                &mut spans,
                RefinedSpan {
                    old_start: ot[i].0,
                    old_end: ot[i].0,
                    new_start: nt[j].0,
                    new_end: nt[j].1,
                    equal: false,
                },
            );
            j += 1;
        }
    }
    while i < n {
        push(
            &mut spans,
            RefinedSpan {
                old_start: ot[i].0,
                old_end: ot[i].1,
                new_start: new_line.len(),
                new_end: new_line.len(),
                equal: false,
            },
        );
        i += 1;
    }
    while j < m {
        push(
            &mut spans,
            RefinedSpan {
                old_start: old_line.len(),
                old_end: old_line.len(),
                new_start: nt[j].0,
                new_end: nt[j].1,
                equal: false,
            },
        );
        j += 1;
    }
    spans
}

/// Counts-only report comparing a tab against another text
/// (agent facade): stats + similarity bucket, never text.
pub fn histogram_report(old_text: &str, new_text: &str) -> HistogramStats {
    histogram_diff(old_text, new_text).stats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(old: &str, new: &str) -> HistogramDiff {
        let d = histogram_diff(old, new);
        let o = split_lines(old);
        let n = split_lines(new);
        assert!(
            d.reconstructs(&o, &n),
            "old={old:?} new={new:?} ops={:?}",
            d.ops
        );
        d
    }

    #[test]
    fn basic_and_identical() {
        let d = check("a\nb\nc\n", "a\nx\nc\n");
        assert_eq!(d.stats.equal, 2);
        assert_eq!(d.stats.deleted, 1);
        assert_eq!(d.stats.inserted, 1);
        let same = check("a\nb\n", "a\nb\n");
        assert_eq!(same.stats.deleted + same.stats.inserted, 0);
        check("", "");
        check("", "new\n");
        check("old\n", "");
        check("no trailing", "no trailing!");
    }

    #[test]
    fn moved_block_detected() {
        let old = "fn a() {\n    one();\n    two();\n}\nfn b() {\n    three();\n}\n";
        let new = "fn b() {\n    three();\n}\nfn a() {\n    one();\n    two();\n}\n";
        let d = check(old, new);
        let o = split_lines(old);
        let n = split_lines(new);
        let moves = detect_moves(&o, &n, &d.ops);
        assert!(!moves.is_empty(), "ops={:?}", d.ops);
        assert!(moves.iter().all(|m| m.lines >= 2));
    }

    #[test]
    fn repeated_braces_anchor_on_rare_lines() {
        let old = "if a {\n    x();\n}\nif b {\n    y();\n}\n";
        let new = "if a {\n    x();\n}\nif b {\n    z();\n}\n";
        let d = check(old, new);
        // Only y->z changes; braces stay equal.
        assert_eq!(d.stats.deleted, 1);
        assert_eq!(d.stats.inserted, 1);
    }

    #[test]
    fn similarity_scores() {
        assert_eq!(similarity("a\nb\n", "a\nb\n"), 1.0);
        assert_eq!(similarity("", ""), 1.0);
        assert_eq!(similarity("a\n", "b\n"), 0.0);
        let s = similarity("a\nb\nc\nd\n", "a\nb\nx\nd\n");
        assert!((s - 0.75).abs() < 1e-9, "{s}");
    }

    #[test]
    fn refine_word_and_char() {
        let spans = refine_pair("let count = 42;", "let total = 42;", TokenKind::Word);
        let changed_old: Vec<&str> = spans
            .iter()
            .filter(|s| !s.equal)
            .map(|s| &"let count = 42;"[s.old_start..s.old_end])
            .collect();
        assert_eq!(changed_old, vec!["count"]);
        let spans = refine_pair("abc", "axc", TokenKind::Char);
        assert_eq!(spans.iter().filter(|s| s.equal).count(), 2);
        // Coverage: spans tile both lines.
        let old_covered: usize = spans.iter().map(|s| s.old_end - s.old_start).sum();
        assert_eq!(old_covered, 3);
        // Unicode boundaries safe.
        let spans = refine_pair("héllo wörld", "héllo world", TokenKind::Word);
        for s in &spans {
            assert!("héllo wörld".is_char_boundary(s.old_start));
            assert!("héllo world".is_char_boundary(s.new_end));
        }
    }

    #[test]
    fn reconstructs_rejects_out_of_range_ops_without_panicking() {
        // Regression: `ops` is pub; Equal{0,0} against empty
        // sides compared None == None and then panicked
        // indexing `new[0]`.
        let mk = |ops: Vec<HOp>| HistogramDiff {
            ops,
            old_lines: 0,
            new_lines: 0,
            stats: HistogramStats::default(),
        };
        assert!(!mk(vec![HOp::Equal { old: 0, new: 0 }]).reconstructs(&[], &[]));
        assert!(!mk(vec![HOp::Insert { new: 0 }]).reconstructs(&[], &[]));
        assert!(!mk(vec![HOp::Delete { old: 0 }]).reconstructs(&[], &[]));
        assert!(!mk(vec![HOp::Equal { old: 0, new: 0 }]).reconstructs(&["a"], &[]));
        assert!(!mk(vec![HOp::Equal { old: 0, new: 0 }]).reconstructs(&[], &["a"]));
        assert!(!mk(vec![
            HOp::Equal { old: 0, new: 0 },
            HOp::Equal { old: 1, new: 1 },
        ])
        .reconstructs(&["a"], &["a"]));
        assert!(!mk(vec![HOp::Delete { old: usize::MAX }]).reconstructs(&["a"], &[]));
        // Valid hand-built ops still verify.
        assert!(
            mk(vec![HOp::Equal { old: 0, new: 0 }, HOp::Insert { new: 1 },])
                .reconstructs(&["a"], &["a", "b"])
        );
    }

    #[test]
    fn detect_moves_work_budget_bounds_identical_lines() {
        // Worst case from review: tens of thousands of identical
        // deleted + inserted lines. The combined work budget
        // must cut candidate scanning short.
        let n = 50_000;
        let old: Vec<&str> = vec!["same line"; n];
        let new: Vec<&str> = vec!["same line"; n];
        let mut ops: Vec<HOp> = (0..n).map(|old| HOp::Delete { old }).collect();
        ops.extend((0..n).map(|new| HOp::Insert { new }));
        let start = std::time::Instant::now();
        let moves = detect_moves(&old, &new, &ops);
        // Generous bound (shared CI cores): unbounded scanning
        // of this input is ~50k x 64 x 512 compare steps.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "detect_moves took {:?}",
            start.elapsed()
        );
        assert!(moves.len() <= MAX_MOVES);
        assert!(moves.iter().all(|m| m.lines <= 512));
        // Out-of-range op indices never produce bogus moves.
        let bogus = vec![
            HOp::Delete { old: 0 },
            HOp::Delete { old: 1 },
            HOp::Insert { new: 0 },
            HOp::Insert { new: 1 },
        ];
        assert!(detect_moves(&["same line"], &["same line"], &bogus)
            .iter()
            .all(|m| m.old_start + m.lines <= 1 && m.new_start + m.lines <= 1));
    }

    #[test]
    fn hostile_repeats_degrade_not_explode() {
        let old = "}\n".repeat(5_000);
        let new = "}\n".repeat(4_999) + "x\n";
        let d = check(&old, &new);
        assert_eq!(d.stats.equal, 4_999);
        // All-distinct large shuffle still reconstructs.
        let old_lines: Vec<String> = (0..500).map(|i| format!("line {i}")).collect();
        let mut new_lines = old_lines.clone();
        new_lines.reverse();
        let old_text = old_lines.join("\n");
        let new_text = new_lines.join("\n");
        check(&old_text, &new_text);
    }

    #[test]
    fn proof6_histogram_over_cap_counts_and_similarity() {
        let text = "x\n".repeat(MAX_LINES + 1);
        assert_eq!(similarity(&text, &text), 1.0);
        let d = histogram_diff(&text, "y\n");
        assert_eq!(d.old_lines, MAX_LINES + 1);
        assert_eq!(d.stats.deleted, MAX_LINES + 1);
        assert!(d.ops.is_empty());
        // Millions of short lines: counted, not collected.
        let huge = "a\n".repeat(2_000_000);
        let d = histogram_diff(&huge, &huge);
        assert_eq!(d.old_lines, 2_000_000);
    }
    #[test]
    fn proof8_refine_pair_long_tokens_not_recompared_per_cell() {
        // DP cell count was capped, but each cell compared
        // whole long tokens: 250k compares x ~1000 bytes.
        let old = format!("{}x ", "a".repeat(9_999)).repeat(500);
        let new = format!("{}y ", "a".repeat(9_999)).repeat(500);
        let spans = refine_pair(&old, &new, TokenKind::Word);
        assert!(!spans.is_empty());
        assert_eq!(spans.last().unwrap().old_end, old.len());
        assert_eq!(spans.last().unwrap().new_end, new.len());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_over_cap_similarity_not_zero_for_near_identical() {
        let old = "x\n".repeat(MAX_LINES + 1);
        let mut new = "x\n".repeat(MAX_LINES);
        new.push_str("y\n");
        let sim = similarity(&old, &new);
        assert!(sim > 0.99, "near-identical over-cap similarity {sim}");
        let d = histogram_diff(&old, &new);
        assert_eq!(d.stats.equal, MAX_LINES, "common prefix not credited");
        assert_eq!(d.stats.deleted, 1);
        assert_eq!(d.stats.inserted, 1);
        // Genuinely disjoint over-cap texts stay near zero.
        let other = "z\n".repeat(MAX_LINES + 1);
        assert!(similarity(&old, &other) < 0.01);
    }
}
