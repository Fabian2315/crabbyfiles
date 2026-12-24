//! Patience + histogram diff depth (Leap-12): alternative diff
//! algorithms beside the Myers line diff in `diff.rs`, plus a
//! character-level diff and an honest algorithm chooser.
//!
//! Myers minimises edit count, which on code with many repeated
//! blank/brace lines can produce technically-minimal but
//! unreadable hunks (a moved function smeared across the file).
//! The two classic answers, both implemented here as pure logic:
//!
//! - [`patience_diff`]: anchor on lines unique to both sides,
//!   take their longest increasing subsequence as the spine,
//!   and recurse between anchors (falling back to a bounded LCS
//!   when a region has no unique lines). Moved blocks stay
//!   recognisable.
//! - [`histogram_diff`]: anchor on the least-common line shared
//!   by both sides (Git's histogram algorithm), recurse on both
//!   sides of the anchor occurrence pair that maximises the
//!   match. Better than patience when unique lines are scarce
//!   but rare lines exist.
//! - [`char_diff`]: bounded LCS over chars for intra-line
//!   highlighting at finer grain than `diff.rs` word spans.
//! - [`choose_algorithm`] / [`compare_algorithms`]: score each
//!   algorithm's output (changed lines, hunk count, anchor
//!   quality) and recommend, with the numbers shown — the
//!   chooser never claims one algorithm is "correct".
//!
//! Every algorithm emits the same [`POp`] stream and every
//! stream is verifiable: [`apply_ops`] reconstructs the new
//! text from the old lines + ops, and the tests assert that
//! invariant on every case including hostile ones.
//!
//! Hostile-input rules: line counts, recursion depth and the
//! LCS table are capped; past a cap the region degrades to
//! delete-all/insert-all (still a valid, reconstructable diff)
//! and says so via [`PDiff::coarse`]. No panics, checked
//! arithmetic, multibyte text is only ever split on `\n`.

use std::collections::HashMap;

/// Cap on lines per side fed to patience/histogram recursion.
pub const MAX_DIFF_LINES: usize = 20_000;
/// Cap on recursion depth (anchor nesting).
pub const MAX_DIFF_DEPTH: usize = 64;
/// Cap on LCS table cells for fallback/char diff.
pub const MAX_LCS_CELLS: usize = 4_000_000;
/// Cap on chars per side for [`char_diff`].
pub const MAX_CHAR_DIFF_CHARS: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffAlgorithm {
    Patience,
    Histogram,
    /// Bounded LCS fallback (also the no-anchor region solver).
    Lcs,
}

impl DiffAlgorithm {
    pub fn label(&self) -> &'static str {
        match self {
            DiffAlgorithm::Patience => "patience",
            DiffAlgorithm::Histogram => "histogram",
            DiffAlgorithm::Lcs => "lcs",
        }
    }
}

/// One step of a line diff; indices are 0-based line numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum POp {
    Equal { old: usize, new: usize },
    Delete { old: usize },
    Insert { new: usize },
}

impl POp {
    pub fn is_change(&self) -> bool {
        !matches!(self, POp::Equal { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PDiff {
    pub algorithm: DiffAlgorithm,
    pub ops: Vec<POp>,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
    /// True when some region degraded to delete/insert-all.
    pub coarse: bool,
    /// Anchors the algorithm committed to (unique lines for
    /// patience, rare-line anchors for histogram, 0 for LCS).
    pub anchors: usize,
    /// Trailing-newline state per side: `a` vs `a\n` is a
    /// real difference the line ops alone cannot show.
    pub old_trailing_newline: bool,
    pub new_trailing_newline: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PDiffStats {
    pub equal: usize,
    pub deleted: usize,
    pub inserted: usize,
    /// Contiguous change runs.
    pub hunks: usize,
}

impl PDiff {
    pub fn stats(&self) -> PDiffStats {
        let mut s = PDiffStats::default();
        let mut in_hunk = false;
        for op in &self.ops {
            match op {
                POp::Equal { .. } => {
                    s.equal += 1;
                    in_hunk = false;
                }
                POp::Delete { .. } => {
                    s.deleted += 1;
                    if !in_hunk {
                        s.hunks += 1;
                        in_hunk = true;
                    }
                }
                POp::Insert { .. } => {
                    s.inserted += 1;
                    if !in_hunk {
                        s.hunks += 1;
                        in_hunk = true;
                    }
                }
            }
        }
        s
    }

    pub fn summary(&self) -> String {
        let s = self.stats();
        format!(
            "{} diff: {} equal, {} deleted, {} inserted, {} hunks, {} anchors{}",
            self.algorithm.label(),
            s.equal,
            s.deleted,
            s.inserted,
            s.hunks,
            self.anchors,
            if self.coarse { ", coarse" } else { "" }
        )
    }

    /// Quality score for comparison: fewer changed lines and
    /// fewer hunks score higher; anchors break ties. Lower is
    /// better (it is a cost). Saturating throughout.
    pub fn cost(&self) -> usize {
        let s = self.stats();
        (s.deleted + s.inserted)
            .saturating_mul(10)
            .saturating_add(s.hunks.saturating_mul(3))
            .saturating_sub(self.anchors.min(9))
            .saturating_add(if self.coarse { 1_000 } else { 0 })
    }
}

fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = text.split('\n').map(|s| s.to_string()).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

/// Reconstruct the new lines from old lines + ops. Returns
/// `None` if the op stream is inconsistent (out-of-range or
/// non-monotonic indices) — the verifier hosts can run on any
/// diff, including one received from elsewhere.
pub fn apply_ops(old_lines: &[String], new_lines: &[String], ops: &[POp]) -> Option<Vec<String>> {
    // Every op consumes an old and/or a new line, so a valid
    // stream is at most old+new long. The old fixed cap
    // (2*MAX_DIFF_LINES+2) rejected patience_diff's own
    // coarse streams past the line cap (proof25).
    if ops.len() > old_lines.len().saturating_add(new_lines.len()) {
        return None;
    }
    let mut out = Vec::new();
    let (mut oi, mut ni) = (0usize, 0usize);
    for op in ops {
        match *op {
            POp::Equal { old, new } => {
                if old != oi || new != ni {
                    return None;
                }
                if old_lines.get(old)? != new_lines.get(new)? {
                    return None;
                }
                out.push(new_lines[new].clone());
                oi += 1;
                ni += 1;
            }
            POp::Delete { old } => {
                if old != oi || old >= old_lines.len() {
                    return None;
                }
                oi += 1;
            }
            POp::Insert { new } => {
                if new != ni {
                    return None;
                }
                out.push(new_lines.get(new)?.clone());
                ni += 1;
            }
        }
    }
    if oi != old_lines.len() || ni != new_lines.len() {
        return None;
    }
    Some(out)
}

struct Ctx<'a> {
    old: &'a [String],
    new: &'a [String],
    ops: Vec<POp>,
    coarse: bool,
    anchors: usize,
}

impl Ctx<'_> {
    fn emit_coarse(&mut self, o: std::ops::Range<usize>, n: std::ops::Range<usize>) {
        // Trim common prefix/suffix first so even the coarse
        // path stays tight around the actual change.
        let (mut os, mut ns) = (o.start, n.start);
        let (mut oe, mut ne) = (o.end, n.end);
        while os < oe && ns < ne && self.old[os] == self.new[ns] {
            self.ops.push(POp::Equal { old: os, new: ns });
            os += 1;
            ns += 1;
        }
        let mut suffix = Vec::new();
        while oe > os && ne > ns && self.old[oe - 1] == self.new[ne - 1] {
            oe -= 1;
            ne -= 1;
            suffix.push(POp::Equal { old: oe, new: ne });
        }
        if os < oe || ns < ne {
            self.coarse = true;
        }
        for old in os..oe {
            self.ops.push(POp::Delete { old });
        }
        for new in ns..ne {
            self.ops.push(POp::Insert { new });
        }
        suffix.reverse();
        self.ops.extend(suffix);
    }

    /// Bounded LCS over a region; degrades to coarse past the
    /// table cap.
    fn emit_lcs(&mut self, o: std::ops::Range<usize>, n: std::ops::Range<usize>) {
        let (ol, nl) = (o.end - o.start, n.end - n.start);
        if ol == 0 || nl == 0 {
            for old in o {
                self.ops.push(POp::Delete { old });
            }
            for new in n {
                self.ops.push(POp::Insert { new });
            }
            return;
        }
        let cells = (ol + 1).checked_mul(nl + 1).unwrap_or(usize::MAX);
        if cells > MAX_LCS_CELLS {
            self.emit_coarse(o, n);
            return;
        }
        // dp[i][j] = LCS length of old[o.start+i..], new[n.start+j..]
        let mut dp = vec![vec![0u32; nl + 1]; ol + 1];
        for i in (0..ol).rev() {
            for j in (0..nl).rev() {
                dp[i][j] = if self.old[o.start + i] == self.new[n.start + j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < ol && j < nl {
            if self.old[o.start + i] == self.new[n.start + j] {
                self.ops.push(POp::Equal {
                    old: o.start + i,
                    new: n.start + j,
                });
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                self.ops.push(POp::Delete { old: o.start + i });
                i += 1;
            } else {
                self.ops.push(POp::Insert { new: n.start + j });
                j += 1;
            }
        }
        while i < ol {
            self.ops.push(POp::Delete { old: o.start + i });
            i += 1;
        }
        while j < nl {
            self.ops.push(POp::Insert { new: n.start + j });
            j += 1;
        }
    }
}

/// Longest strictly-increasing subsequence of `seq` (by value),
/// returned as indices into `seq`. Patience-sort based, O(n log n).
fn lis_indices(seq: &[usize]) -> Vec<usize> {
    if seq.is_empty() {
        return Vec::new();
    }
    // tails[k] = index in seq of smallest tail of an increasing
    // subsequence of length k+1; prev[] links the chain.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; seq.len()];
    for (i, &v) in seq.iter().enumerate() {
        let pos = tails.partition_point(|&t| seq[t] < v);
        if pos > 0 {
            prev[i] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(i);
        } else {
            tails[pos] = i;
        }
    }
    let mut out = Vec::new();
    let mut cur = tails.last().copied();
    while let Some(i) = cur {
        out.push(i);
        cur = prev[i];
    }
    out.reverse();
    out
}

fn patience_region(
    ctx: &mut Ctx,
    o: std::ops::Range<usize>,
    n: std::ops::Range<usize>,
    depth: usize,
) {
    if o.is_empty() || n.is_empty() || depth > MAX_DIFF_DEPTH {
        if depth > MAX_DIFF_DEPTH && !o.is_empty() && !n.is_empty() {
            ctx.emit_coarse(o, n);
        } else {
            ctx.emit_lcs(o, n);
        }
        return;
    }
    // Count occurrences per side within the region.
    let mut old_pos: HashMap<&str, (usize, usize)> = HashMap::new(); // line -> (count, first)
    for i in o.clone() {
        let e = old_pos.entry(ctx.old[i].as_str()).or_insert((0, i));
        e.0 += 1;
    }
    let mut new_pos: HashMap<&str, (usize, usize)> = HashMap::new();
    for j in n.clone() {
        let e = new_pos.entry(ctx.new[j].as_str()).or_insert((0, j));
        e.0 += 1;
    }
    // Unique-in-both anchors, ordered by old index.
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    for i in o.clone() {
        if let (Some(&(1, _)), Some(&(1, j))) = (
            old_pos.get(ctx.old[i].as_str()),
            new_pos.get(ctx.old[i].as_str()),
        ) {
            anchors.push((i, j));
        }
    }
    if anchors.is_empty() {
        ctx.emit_lcs(o, n);
        return;
    }
    let seq: Vec<usize> = anchors.iter().map(|a| a.1).collect();
    let spine: Vec<(usize, usize)> = lis_indices(&seq).iter().map(|&i| anchors[i]).collect();
    ctx.anchors += spine.len();
    let (mut co, mut cn) = (o.start, n.start);
    for (ao, an) in spine {
        patience_region(ctx, co..ao, cn..an, depth + 1);
        ctx.ops.push(POp::Equal { old: ao, new: an });
        co = ao + 1;
        cn = an + 1;
    }
    patience_region(ctx, co..o.end, cn..n.end, depth + 1);
}

fn histogram_region(
    ctx: &mut Ctx,
    o: std::ops::Range<usize>,
    n: std::ops::Range<usize>,
    depth: usize,
) {
    if o.is_empty() || n.is_empty() || depth > MAX_DIFF_DEPTH {
        if depth > MAX_DIFF_DEPTH && !o.is_empty() && !n.is_empty() {
            ctx.emit_coarse(o, n);
        } else {
            ctx.emit_lcs(o, n);
        }
        return;
    }
    // Occurrence lists per side.
    let mut old_occ: HashMap<&str, Vec<usize>> = HashMap::new();
    for i in o.clone() {
        old_occ.entry(ctx.old[i].as_str()).or_default().push(i);
    }
    let mut new_occ: HashMap<&str, Vec<usize>> = HashMap::new();
    for j in n.clone() {
        new_occ.entry(ctx.new[j].as_str()).or_default().push(j);
    }
    // Least-common shared line (by max of the two counts, then
    // sum); ties broken by earliest old occurrence for
    // determinism.
    let mut best: Option<(&str, usize, usize)> = None; // line, score, first_old
    for (line, occ) in &old_occ {
        if let Some(nocc) = new_occ.get(line) {
            let score = occ.len().max(nocc.len()) * 1000 + occ.len() + nocc.len();
            let cand = (*line, score, occ[0]);
            let better = match best {
                None => true,
                Some((_, bs, bf)) => score < bs || (score == bs && occ[0] < bf),
            };
            if better {
                best = Some(cand);
            }
        }
    }
    let Some((line, _, _)) = best else {
        ctx.emit_lcs(o, n);
        return;
    };
    // If even the rarest shared line is very common, histogram
    // anchoring is noise; LCS is more honest.
    let occ_o = &old_occ[line];
    let occ_n = &new_occ[line];
    if occ_o.len() > 64 && occ_n.len() > 64 {
        ctx.emit_lcs(o, n);
        return;
    }
    // Choose the occurrence pair with the longest equal run
    // extending forward (bounded scan).
    let mut best_pair = (occ_o[0], occ_n[0]);
    let mut best_run = 0usize;
    for &i in occ_o.iter().take(64) {
        for &j in occ_n.iter().take(64) {
            let mut run = 0usize;
            while i + run < o.end
                && j + run < n.end
                && run < 256
                && ctx.old[i + run] == ctx.new[j + run]
            {
                run += 1;
            }
            if run > best_run {
                best_run = run;
                best_pair = (i, j);
            }
        }
    }
    let (ao, an) = best_pair;
    ctx.anchors += 1;
    histogram_region(ctx, o.start..ao, n.start..an, depth + 1);
    for k in 0..best_run.max(1) {
        ctx.ops.push(POp::Equal {
            old: ao + k,
            new: an + k,
        });
    }
    let run = best_run.max(1);
    histogram_region(ctx, ao + run..o.end, an + run..n.end, depth + 1);
}

fn run_diff(old: &str, new: &str, algorithm: DiffAlgorithm) -> PDiff {
    let old_lines = split_lines(old);
    let new_lines = split_lines(new);
    let mut ctx = Ctx {
        old: &old_lines,
        new: &new_lines,
        ops: Vec::new(),
        coarse: false,
        anchors: 0,
    };
    if old_lines.len() > MAX_DIFF_LINES || new_lines.len() > MAX_DIFF_LINES {
        ctx.emit_coarse(0..old_lines.len(), 0..new_lines.len());
    } else {
        match algorithm {
            DiffAlgorithm::Patience => {
                patience_region(&mut ctx, 0..old_lines.len(), 0..new_lines.len(), 0)
            }
            DiffAlgorithm::Histogram => {
                histogram_region(&mut ctx, 0..old_lines.len(), 0..new_lines.len(), 0)
            }
            DiffAlgorithm::Lcs => ctx.emit_lcs(0..old_lines.len(), 0..new_lines.len()),
        }
    }
    let Ctx {
        ops,
        coarse,
        anchors,
        ..
    } = ctx;
    PDiff {
        algorithm,
        ops,
        old_lines,
        new_lines,
        coarse,
        anchors,
        old_trailing_newline: old.ends_with('\n'),
        new_trailing_newline: new.ends_with('\n'),
    }
}

pub fn patience_diff(old: &str, new: &str) -> PDiff {
    run_diff(old, new, DiffAlgorithm::Patience)
}
pub fn histogram_diff(old: &str, new: &str) -> PDiff {
    run_diff(old, new, DiffAlgorithm::Histogram)
}
pub fn lcs_diff(old: &str, new: &str) -> PDiff {
    run_diff(old, new, DiffAlgorithm::Lcs)
}

/// Run all three and return them cheapest-first by [`PDiff::cost`].
pub fn compare_algorithms(old: &str, new: &str) -> Vec<PDiff> {
    let mut diffs = vec![
        patience_diff(old, new),
        histogram_diff(old, new),
        lcs_diff(old, new),
    ];
    diffs.sort_by_key(|d| d.cost());
    diffs
}

/// Recommend an algorithm for these texts, with a human reason.
/// The recommendation is the cheapest by cost; ties prefer
/// patience (moved blocks read best), then histogram.
pub fn choose_algorithm(old: &str, new: &str) -> (DiffAlgorithm, String) {
    let diffs = compare_algorithms(old, new);
    let best = &diffs[0];
    let stats = best.stats();
    if stats.deleted == 0 && stats.inserted == 0 {
        if best.old_trailing_newline != best.new_trailing_newline {
            return (
                DiffAlgorithm::Patience,
                "texts differ only in trailing newline".into(),
            );
        }
        return (
            DiffAlgorithm::Patience,
            "texts are identical; any algorithm agrees".into(),
        );
    }
    (
        best.algorithm,
        format!(
            "{} wins: {} changed lines in {} hunks ({} anchors{})",
            best.algorithm.label(),
            stats.deleted + stats.inserted,
            stats.hunks,
            best.anchors,
            if best.coarse { ", coarse region" } else { "" }
        ),
    )
}

/// One char-level step; indices are char indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum COp {
    Equal { old: usize, new: usize },
    Delete { old: usize },
    Insert { new: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharDiff {
    pub ops: Vec<COp>,
    pub coarse: bool,
    /// Past [`MAX_CHAR_DIFF_CHARS`] the coarse ops cover only
    /// the capped prefix of each side; they do not
    /// reconstruct the full texts.
    pub truncated: bool,
}

impl CharDiff {
    /// Merged (kind, text) runs for highlight rendering, where
    /// kind is `'='`, `'-'` or `'+'`.
    pub fn runs(&self, old: &str, new: &str) -> Vec<(char, String)> {
        let old_chars: Vec<char> = old.chars().collect();
        let new_chars: Vec<char> = new.chars().collect();
        let mut out: Vec<(char, String)> = Vec::new();
        let mut push = |kind: char, ch: char| {
            if let Some((k, s)) = out.last_mut() {
                if *k == kind {
                    s.push(ch);
                    return;
                }
            }
            out.push((kind, ch.to_string()));
        };
        for op in &self.ops {
            match *op {
                COp::Equal { new, .. } => {
                    if let Some(c) = new_chars.get(new) {
                        push('=', *c);
                    }
                }
                COp::Delete { old } => {
                    if let Some(c) = old_chars.get(old) {
                        push('-', *c);
                    }
                }
                COp::Insert { new } => {
                    if let Some(c) = new_chars.get(new) {
                        push('+', *c);
                    }
                }
            }
        }
        out
    }
}

/// Character-level LCS diff, capped; past the cap it degrades
/// to delete-all/insert-all with `coarse: true`.
pub fn char_diff(old: &str, new: &str) -> CharDiff {
    let a: Vec<char> = old.chars().take(MAX_CHAR_DIFF_CHARS + 1).collect();
    let b: Vec<char> = new.chars().take(MAX_CHAR_DIFF_CHARS + 1).collect();
    if a.len() > MAX_CHAR_DIFF_CHARS || b.len() > MAX_CHAR_DIFF_CHARS {
        let mut ops = Vec::new();
        for i in 0..old.chars().count().min(MAX_CHAR_DIFF_CHARS) {
            ops.push(COp::Delete { old: i });
        }
        for j in 0..new.chars().count().min(MAX_CHAR_DIFF_CHARS) {
            ops.push(COp::Insert { new: j });
        }
        return CharDiff {
            ops,
            coarse: true,
            truncated: true,
        };
    }
    let (ol, nl) = (a.len(), b.len());
    let mut dp = vec![vec![0u32; nl + 1]; ol + 1];
    for i in (0..ol).rev() {
        for j in (0..nl).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut ops = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < ol && j < nl {
        if a[i] == b[j] {
            ops.push(COp::Equal { old: i, new: j });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(COp::Delete { old: i });
            i += 1;
        } else {
            ops.push(COp::Insert { new: j });
            j += 1;
        }
    }
    while i < ol {
        ops.push(COp::Delete { old: i });
        i += 1;
    }
    while j < nl {
        ops.push(COp::Insert { new: j });
        j += 1;
    }
    CharDiff {
        ops,
        coarse: false,
        truncated: false,
    }
}

/// Similarity ratio 0..=100: equal lines over the larger side.
/// 100 = identical line sets in order (per patience anchors).
pub fn similarity_percent(old: &str, new: &str) -> usize {
    let diff = patience_diff(old, new);
    let s = diff.stats();
    let denom = diff.old_lines.len().max(diff.new_lines.len());
    if denom == 0 {
        return 100;
    }
    (s.equal * 100 / denom).min(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_valid(diff: &PDiff) {
        let rebuilt = apply_ops(&diff.old_lines, &diff.new_lines, &diff.ops)
            .expect("op stream must reconstruct");
        assert_eq!(rebuilt, diff.new_lines);
    }

    #[test]
    fn identical_and_empty() {
        for f in [patience_diff, histogram_diff, lcs_diff] {
            let d = f("a\nb\nc\n", "a\nb\nc\n");
            assert_valid(&d);
            assert_eq!(d.stats().deleted + d.stats().inserted, 0);
            let d = f("", "x\ny\n");
            assert_valid(&d);
            assert_eq!(d.stats().inserted, 2);
            let d = f("x\ny\n", "");
            assert_valid(&d);
            assert_eq!(d.stats().deleted, 2);
            assert_valid(&f("", ""));
        }
    }

    #[test]
    fn moved_block_patience_anchors() {
        let old = "fn a() {\n}\nfn b() {\n}\nfn c() {\n}\n";
        let new = "fn b() {\n}\nfn c() {\n}\nfn a() {\n}\n";
        let d = patience_diff(old, new);
        assert_valid(&d);
        assert!(d.anchors >= 2, "unique fn lines anchor: {}", d.summary());
        assert_valid(&histogram_diff(old, new));
        assert_valid(&lcs_diff(old, new));
    }

    #[test]
    fn repeated_lines_histogram() {
        let old = "}\n}\n}\nunique_old\n}\n}\n";
        let new = "}\n}\nunique_new\n}\n}\n}\n";
        let d = histogram_diff(old, new);
        assert_valid(&d);
        assert!(d.anchors >= 1);
        assert_valid(&patience_diff(old, new));
    }

    #[test]
    fn apply_ops_rejects_garbage() {
        let old = vec!["a".to_string()];
        let new = vec!["b".to_string()];
        assert!(apply_ops(&old, &new, &[POp::Equal { old: 0, new: 0 }]).is_none());
        assert!(apply_ops(&old, &new, &[POp::Delete { old: 5 }]).is_none());
        assert!(apply_ops(&old, &new, &[]).is_none());
        assert_eq!(
            apply_ops(
                &old,
                &new,
                &[POp::Delete { old: 0 }, POp::Insert { new: 0 }]
            ),
            Some(new)
        );
    }

    #[test]
    fn chooser_and_similarity() {
        let (algo, reason) = choose_algorithm("a\nb\n", "a\nb\n");
        assert_eq!(algo, DiffAlgorithm::Patience);
        assert!(reason.contains("identical"));
        assert_eq!(similarity_percent("a\nb\n", "a\nb\n"), 100);
        assert_eq!(similarity_percent("", ""), 100);
        assert!(similarity_percent("a\nb\nc\n", "a\nx\nc\n") >= 60);
        let ranked = compare_algorithms("a\nb\nc\n", "a\nx\nc\nd\n");
        assert_eq!(ranked.len(), 3);
        assert!(ranked[0].cost() <= ranked[1].cost());
        for d in &ranked {
            assert_valid(d);
        }
    }

    #[test]
    fn char_diff_runs() {
        let d = char_diff("hello", "hallo!");
        assert!(!d.coarse);
        let runs = d.runs("hello", "hallo!");
        let rebuilt: String = runs
            .iter()
            .filter(|(k, _)| *k != '-')
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(rebuilt, "hallo!");
        // Multibyte safety.
        let d = char_diff("héllo→", "héllo←x");
        let runs = d.runs("héllo→", "héllo←x");
        let rebuilt: String = runs
            .iter()
            .filter(|(k, _)| *k != '-')
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(rebuilt, "héllo←x");
        // Cap degrades honestly.
        let big = "x".repeat(MAX_CHAR_DIFF_CHARS + 10);
        assert!(char_diff(&big, "y").coarse);
    }

    #[test]
    fn hostile_large_inputs_stay_valid() {
        // Many repeated lines: no unique anchors anywhere.
        let old = "}\n".repeat(5_000);
        let mut new = "}\n".repeat(4_999);
        new.push_str("changed\n");
        for f in [patience_diff, histogram_diff, lcs_diff] {
            assert_valid(&f(&old, &new));
        }
        // Over the line cap: coarse but valid.
        let old = (0..MAX_DIFF_LINES + 100)
            .map(|i| format!("l{i}\n"))
            .collect::<String>();
        let new = old.replace("l5\n", "changed\n");
        let d = patience_diff(&old, &new);
        assert!(d.coarse);
        assert_valid(&d);
    }

    #[test]
    fn random_diffs_always_reconstruct() {
        let mut state: u64 = 0xdead_beef_cafe_f00d;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        let vocab = ["alpha", "beta", "}", "", "fn x() {", "gamma", "} "];
        for _ in 0..120 {
            let mk = |next: &mut dyn FnMut() -> usize| -> String {
                let n = next() % 30;
                (0..n)
                    .map(|_| vocab[next() % vocab.len()])
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let old = mk(&mut next);
            let new = mk(&mut next);
            assert_valid(&patience_diff(&old, &new));
            assert_valid(&histogram_diff(&old, &new));
            assert_valid(&lcs_diff(&old, &new));
        }
    }

    #[test]
    fn lis_basics() {
        assert_eq!(lis_indices(&[]), Vec::<usize>::new());
        assert_eq!(lis_indices(&[3, 1, 2]), vec![1, 2]);
        assert_eq!(lis_indices(&[1, 2, 3]), vec![0, 1, 2]);
        assert_eq!(lis_indices(&[3, 2, 1]).len(), 1);
    }
    #[test]
    fn proof7_patience_trailing_newline_and_char_truncation() {
        let d = patience_diff("a", "a\n");
        assert!(!d.old_trailing_newline && d.new_trailing_newline);
        let (_, reason) = choose_algorithm("a", "a\n");
        assert!(!reason.contains("identical"), "{reason}");
        let old = "x".repeat(MAX_CHAR_DIFF_CHARS + 500);
        let cd = char_diff(&old, "y");
        assert!(cd.coarse && cd.truncated);
    }
}
