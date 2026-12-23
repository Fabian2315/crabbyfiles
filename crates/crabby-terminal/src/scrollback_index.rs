//! Scrollback search indexing (Leap-11).
//!
//! `search.rs` answers find-in-scrollback by scanning every line
//! on every keystroke. That is fine for a screenful and wrong for
//! the 100k-line scrollback a long build produces: each query is
//! O(total text), and the find bar re-runs it per typed character.
//! This module is the pure index underneath a fast find:
//!
//! - A **trigram inverted index** over case-folded line text.
//!   A query of 3+ characters intersects the posting lists of its
//!   rarest trigrams to get a small candidate line set; the
//!   caller then verifies candidates with the exact matcher
//!   (`search.rs`), so the index can only ever *narrow*, never
//!   invent or lose a match. Queries shorter than a trigram, or
//!   whose trigrams are all too common, honestly report
//!   [`QueryPlan::ScanAll`] instead of pretending to accelerate.
//! - **Incremental maintenance** matching the scrollback ring:
//!   [`ScrollbackIndex::append_line`] as output arrives and
//!   [`ScrollbackIndex::drop_oldest`] when the ring evicts.
//!   Lines keep stable absolute ids (monotonic, never reused),
//!   so eviction is a watermark, not a renumbering — the same
//!   discipline `bookmarks.rs` uses. Posting lists are pruned
//!   lazily on query and eagerly by [`ScrollbackIndex::compact`].
//! - A **token index** alongside: whole-word lookup for the
//!   find bar's `W` toggle and for "jump to next error/warning"
//!   style navigation, without scanning.
//! - **Budgeting**: [`estimate_index_bytes`] and hard caps, so a
//!   hostile program printing megabytes of distinct text cannot
//!   grow the index without bound; past the caps the index
//!   degrades to scan-all and says so in its stats.
//!
//! Hostile-input discipline: line length, line count, distinct
//! trigrams/tokens and posting entries are all capped with
//! checked arithmetic; indexing a line never allocates in
//! proportion to anything but the capped prefix of that line.
//! The index stores no line text itself — only folded trigram
//! and token keys with line ids — so it cannot leak scrollback
//! content into a summary or an agent read.

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Max lines the index will track; beyond this, appends are
/// counted as overflow and queries degrade to scan-all for the
/// unindexed tail (reported, never silent).
pub const MAX_INDEXED_LINES: usize = 200_000;
/// Max characters indexed per line (a single line longer than
/// this is indexed by its prefix and flagged in stats).
pub const MAX_INDEXED_LINE_CHARS: usize = 8_192;
/// Max distinct trigrams retained.
pub const MAX_TRIGRAMS: usize = 1 << 18;
/// Max distinct tokens retained.
pub const MAX_TOKENS: usize = 1 << 17;
/// Max total posting entries (trigram + token) retained.
pub const MAX_POSTINGS: usize = 8_000_000;
/// A trigram appearing on more than this fraction (per mille)
/// of indexed lines is "common" and useless for narrowing.
pub const COMMON_PER_MILLE: usize = 250;
/// Max candidate lines a query plan will hand back; more than
/// this and scanning is honestly cheaper.
pub const MAX_CANDIDATES: usize = 20_000;
/// Max query characters considered.
pub const MAX_QUERY_CHARS: usize = 512;

/// Fold one character for indexing/search: ASCII + simple
/// Unicode lowercase, one char in, at most one char out (the
/// first scalar of the lowercase mapping) so columns stay
/// aligned with the original line. This matches the spirit of
/// `search.rs` smart-case folding without claiming full case
/// folding (ß/SS etc. are verified by the exact matcher).
pub fn fold_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Fold a string char-by-char (length-preserving in chars).
pub fn fold(text: &str) -> String {
    text.chars()
        .take(MAX_QUERY_CHARS.max(MAX_INDEXED_LINE_CHARS))
        .map(fold_char)
        .collect()
}

fn trigrams_of(folded: &[char]) -> BTreeSet<(char, char, char)> {
    let mut out = BTreeSet::new();
    if folded.len() < 3 {
        return out;
    }
    for w in folded.windows(3) {
        out.insert((w[0], w[1], w[2]));
    }
    out
}

/// Longest token indexed/looked up whole. Longer tokens are
/// not indexed at all: truncating them to a shared prefix
/// made distinct long tokens collide in whole-token lookup
/// (proof round 6).
const MAX_TOKEN_CHARS: usize = 64;

fn tokens_of(folded: &[char]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    let mut overlong = false;
    for &c in folded {
        if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' {
            cur_len += 1;
            if cur_len <= MAX_TOKEN_CHARS {
                cur.push(c);
            } else {
                overlong = true;
            }
        } else {
            if !cur.is_empty() && !overlong {
                out.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
            cur_len = 0;
            overlong = false;
        }
    }
    if !cur.is_empty() && !overlong {
        out.insert(cur);
    }
    out
}

/// What a query should do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryPlan {
    /// Verify exactly these absolute line ids (ascending).
    Candidates(Vec<u64>),
    /// The index cannot narrow this query; scan everything.
    /// `reason` is a stable machine-readable code.
    ScanAll { reason: &'static str },
}

impl QueryPlan {
    pub fn is_scan_all(&self) -> bool {
        matches!(self, QueryPlan::ScanAll { .. })
    }
    pub fn candidate_count(&self) -> usize {
        match self {
            QueryPlan::Candidates(v) => v.len(),
            QueryPlan::ScanAll { .. } => 0,
        }
    }
}

/// Index health / size accounting. Counts only, no content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexStats {
    pub lines_indexed: usize,
    pub lines_overflowed: usize,
    pub lines_truncated: usize,
    pub distinct_trigrams: usize,
    pub distinct_tokens: usize,
    pub postings: usize,
    pub oldest_live_id: u64,
    pub next_id: u64,
    pub degraded: bool,
}

/// Rough byte estimate for an index over `lines` lines averaging
/// `avg_chars` characters, for the settings UI ("indexing this
/// scrollback costs ~X") and for agent planning. Saturating;
/// absurd inputs saturate rather than wrap.
pub fn estimate_index_bytes(lines: usize, avg_chars: usize) -> u64 {
    let lines = lines.min(MAX_INDEXED_LINES) as u64;
    let avg = avg_chars.min(MAX_INDEXED_LINE_CHARS) as u64;
    // Per line: ~avg distinct trigrams worst case, each posting
    // is an 8-byte id in a Vec plus amortised key overhead.
    let postings = lines.saturating_mul(avg).min(MAX_POSTINGS as u64);
    postings
        .saturating_mul(8)
        .saturating_add(lines.saturating_mul(16))
        .saturating_add(64 * 1024)
}

/// The index. Line ids are absolute and monotonic from 0;
/// `drop_oldest` advances a watermark.
#[derive(Clone, Debug, Default)]
pub struct ScrollbackIndex {
    trigrams: HashMap<(char, char, char), Vec<u64>>,
    tokens: HashMap<String, Vec<u64>>,
    postings: usize,
    next_id: u64,
    oldest_live: u64,
    lines_overflowed: usize,
    lines_truncated: usize,
    /// Inclusive id ranges that are not fully indexed
    /// (overflow/truncated/partial). Degradation is a
    /// property of *live* lines: once these ids are evicted
    /// the index recovers, instead of degrading for the
    /// pane's lifetime after 200k lines (proof 12).
    unindexed: Vec<(u64, u64)>,
}

impl ScrollbackIndex {
    pub fn new() -> ScrollbackIndex {
        ScrollbackIndex::default()
    }

    fn mark_unindexed(&mut self, id: u64) {
        match self.unindexed.last_mut() {
            Some((_, end)) if *end + 1 == id => *end = id,
            Some((_, end)) if *end >= id => {}
            _ => self.unindexed.push((id, id)),
        }
    }

    fn mark_unindexed_range(&mut self, start: u64, end: u64) {
        if start > end {
            return;
        }
        // Ranges arrive in ascending order from append/merge.
        match self.unindexed.last_mut() {
            Some((_, last_end)) if *last_end + 1 >= start => {
                *last_end = (*last_end).max(end);
            }
            _ => self.unindexed.push((start, end)),
        }
    }

    fn live_degraded(&self) -> bool {
        self.unindexed
            .iter()
            .any(|&(_, end)| end >= self.oldest_live)
    }

    fn live_indexed(&self) -> usize {
        let live = self.next_id.saturating_sub(self.oldest_live);
        let unindexed: u64 = self
            .unindexed
            .iter()
            .map(|&(start, end)| {
                let start = start.max(self.oldest_live);
                if end >= start {
                    end - start + 1
                } else {
                    0
                }
            })
            .sum();
        live.saturating_sub(unindexed) as usize
    }

    /// Index one newly arrived line; returns its absolute id.
    /// Past the caps the line is counted as overflow and
    /// queries degrade to scan-all while it is live.
    pub fn append_line(&mut self, line: &str) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let live_before = id.saturating_sub(self.oldest_live);
        if live_before >= MAX_INDEXED_LINES as u64 || self.postings >= MAX_POSTINGS {
            self.lines_overflowed = self.lines_overflowed.saturating_add(1);
            self.mark_unindexed(id);
            return id;
        }
        let mut chars: Vec<char> = Vec::new();
        let mut truncated = false;
        for c in line.chars() {
            if chars.len() >= MAX_INDEXED_LINE_CHARS {
                truncated = true;
                break;
            }
            chars.push(fold_char(c));
        }
        let mut partial = truncated;
        if truncated {
            self.lines_truncated = self.lines_truncated.saturating_add(1);
        }
        for tri in trigrams_of(&chars) {
            if self.postings >= MAX_POSTINGS {
                partial = true;
                break;
            }
            if !self.trigrams.contains_key(&tri) && self.trigrams.len() >= MAX_TRIGRAMS {
                partial = true;
                continue;
            }
            self.trigrams.entry(tri).or_default().push(id);
            self.postings += 1;
        }
        for tok in tokens_of(&chars) {
            if self.postings >= MAX_POSTINGS {
                partial = true;
                break;
            }
            if !self.tokens.contains_key(&tok) && self.tokens.len() >= MAX_TOKENS {
                partial = true;
                continue;
            }
            self.tokens.entry(tok).or_default().push(id);
            self.postings += 1;
        }
        if partial {
            self.mark_unindexed(id);
        }
        id
    }

    /// Append many lines, returning the first id assigned.
    pub fn append_lines<'a, I: IntoIterator<Item = &'a str>>(&mut self, lines: I) -> u64 {
        let first = self.next_id;
        for line in lines {
            self.append_line(line);
        }
        first
    }

    /// The scrollback ring evicted `count` oldest lines.
    /// Watermark only; posting lists are pruned lazily.
    pub fn drop_oldest(&mut self, count: usize) {
        let target = self
            .oldest_live
            .saturating_add(count as u64)
            .min(self.next_id);
        self.oldest_live = target;
        self.unindexed.retain(|&(_, end)| end >= target);
    }

    /// Physically remove postings for evicted lines and empty
    /// keys. Returns postings removed.
    pub fn compact(&mut self) -> usize {
        let oldest = self.oldest_live;
        let mut removed = 0usize;
        self.trigrams.retain(|_, ids| {
            let before = ids.len();
            ids.retain(|&id| id >= oldest);
            removed += before - ids.len();
            !ids.is_empty()
        });
        self.tokens.retain(|_, ids| {
            let before = ids.len();
            ids.retain(|&id| id >= oldest);
            removed += before - ids.len();
            !ids.is_empty()
        });
        self.postings = self.postings.saturating_sub(removed);
        removed
    }

    pub fn stats(&self) -> IndexStats {
        IndexStats {
            lines_indexed: self.live_indexed(),
            lines_overflowed: self.lines_overflowed,
            lines_truncated: self.lines_truncated,
            distinct_trigrams: self.trigrams.len(),
            distinct_tokens: self.tokens.len(),
            postings: self.postings,
            oldest_live_id: self.oldest_live,
            next_id: self.next_id,
            degraded: self.live_degraded(),
        }
    }

    fn live<'a>(&self, ids: &'a [u64]) -> impl Iterator<Item = u64> + 'a {
        let oldest = self.oldest_live;
        ids.iter().copied().filter(move |&id| id >= oldest)
    }

    /// Plan a substring query. Case-insensitive narrowing: the
    /// exact matcher still decides case/whole-word semantics on
    /// the candidate lines, so folding here can only widen the
    /// candidate set, never shrink it below the true matches —
    /// except when degraded/truncated, where we refuse to
    /// narrow at all.
    pub fn plan_query(&self, query: &str) -> QueryPlan {
        // Overlong queries scan: narrowing by a truncated
        // prefix then verifying the whole query would report
        // no matches for lines that contain it.
        if query.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS {
            return QueryPlan::ScanAll {
                reason: "query-too-long",
            };
        }
        if self.live_degraded() {
            return QueryPlan::ScanAll {
                reason: "index-degraded",
            };
        }
        // proof21: index folding is one-char-in/one-char-out
        // (İ indexes as i), while a query carrying the
        // expanded fold (i + combining dot) or a character
        // whose lowercase expands cannot be narrowed by
        // trigrams without losing true matches.
        if query.chars().any(|c| {
            c.to_lowercase().count() > 1
                || matches!(c as u32, 0x300..=0x36F | 0x483..=0x489 | 0x591..=0x5BD | 0x610..=0x61A | 0x64B..=0x65F | 0x20D0..=0x20F0 | 0xFE20..=0xFE2F)
        }) {
            return QueryPlan::ScanAll {
                reason: "query-fold-expansion",
            };
        }
        let folded: Vec<char> = query.chars().take(MAX_QUERY_CHARS).map(fold_char).collect();
        if folded.len() < 3 {
            return QueryPlan::ScanAll {
                reason: "query-too-short",
            };
        }
        if self.live_indexed() == 0 {
            return QueryPlan::Candidates(Vec::new());
        }
        let tris = trigrams_of(&folded);
        // Rarest trigram first: intersect starting from the
        // shortest live posting list.
        let mut lists: Vec<BTreeSet<u64>> = Vec::new();
        for tri in &tris {
            match self.trigrams.get(tri) {
                None => return QueryPlan::Candidates(Vec::new()),
                Some(ids) => {
                    let live: BTreeSet<u64> = self.live(ids).collect();
                    if live.is_empty() {
                        return QueryPlan::Candidates(Vec::new());
                    }
                    lists.push(live);
                }
            }
        }
        lists.sort_by_key(|s| s.len());
        // If even the rarest trigram is on a large fraction of
        // lines, narrowing buys nothing.
        let rarest = lists.first().map(|s| s.len()).unwrap_or(0);
        if rarest.saturating_mul(1000) > self.live_indexed().saturating_mul(COMMON_PER_MILLE)
            && rarest > MAX_CANDIDATES
        {
            return QueryPlan::ScanAll {
                reason: "trigrams-too-common",
            };
        }
        let mut result = lists.into_iter();
        let mut acc = match result.next() {
            Some(first) => first,
            None => {
                return QueryPlan::ScanAll {
                    reason: "query-too-short",
                }
            }
        };
        for other in result {
            acc.retain(|id| other.contains(id));
            if acc.is_empty() {
                break;
            }
        }
        if acc.len() > MAX_CANDIDATES {
            return QueryPlan::ScanAll {
                reason: "too-many-candidates",
            };
        }
        QueryPlan::Candidates(acc.into_iter().collect())
    }

    /// Whole-token lookup (find bar `W`, jump-to-error). Returns
    /// live line ids containing the folded token, ascending,
    /// capped. Empty when degraded — caller scans instead; use
    /// [`Self::stats`] to tell "none" from "unknown".
    pub fn token_lines(&self, token: &str) -> Vec<u64> {
        if self.live_degraded() {
            return Vec::new();
        }
        if token.chars().count() > MAX_TOKEN_CHARS {
            // Never indexed whole (see tokens_of); a truncated
            // lookup would match a different token's prefix.
            return Vec::new();
        }
        let key: String = token.chars().map(fold_char).collect();
        match self.tokens.get(&key) {
            None => Vec::new(),
            Some(ids) => self.live(ids).take(MAX_CANDIDATES).collect(),
        }
    }

    /// Most frequent tokens (for a "common terms" affordance),
    /// count-descending then alphabetical, live lines only.
    /// Bounded output; token text is scrollback-derived, so
    /// callers must treat it as output, not metadata.
    pub fn top_tokens(&self, limit: usize) -> Vec<(String, usize)> {
        let limit = limit.min(256);
        let mut counts: Vec<(String, usize)> = self
            .tokens
            .iter()
            .map(|(tok, ids)| (tok.clone(), self.live(ids).count()))
            .filter(|(_, n)| *n > 0)
            .collect();
        counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        counts.truncate(limit);
        counts
    }

    /// Distinct-token count per prefix (autocomplete for the
    /// find bar), bounded scan over the token map keys.
    pub fn token_prefix_count(&self, prefix: &str) -> usize {
        if prefix.chars().count() > MAX_TOKEN_CHARS {
            return 0;
        }
        let key: String = prefix.chars().map(fold_char).collect();
        if key.is_empty() {
            return 0;
        }
        self.tokens
            .keys()
            .filter(|tok| tok.starts_with(&key))
            .count()
    }

    /// Merge another index built over a later chunk, rebasing
    /// its ids by this index's `next_id`. Used when a tab's
    /// scrollback is restored in pieces. Caps still apply:
    /// postings past the cap are dropped and degrade the index.
    pub fn merge(&mut self, other: &ScrollbackIndex) {
        let base = self.next_id;
        // Rebase by live ids only: evicted ids in `other`
        // must not become phantom live lines here
        // (proof 19).
        let rebase = |id: u64| base.saturating_add(id.saturating_sub(other.oldest_live));
        let mut merge_incomplete = false;
        for (tri, ids) in &other.trigrams {
            for &id in ids {
                if id < other.oldest_live || self.postings >= MAX_POSTINGS {
                    if self.postings >= MAX_POSTINGS && id >= other.oldest_live {
                        merge_incomplete = true;
                    }
                    continue;
                }
                if !self.trigrams.contains_key(tri) && self.trigrams.len() >= MAX_TRIGRAMS {
                    merge_incomplete = true;
                    continue;
                }
                self.trigrams.entry(*tri).or_default().push(rebase(id));
                self.postings += 1;
            }
        }
        for (tok, ids) in &other.tokens {
            for &id in ids {
                if id < other.oldest_live || self.postings >= MAX_POSTINGS {
                    if self.postings >= MAX_POSTINGS && id >= other.oldest_live {
                        merge_incomplete = true;
                    }
                    continue;
                }
                if !self.tokens.contains_key(tok) && self.tokens.len() >= MAX_TOKENS {
                    merge_incomplete = true;
                    continue;
                }
                self.tokens.entry(tok.clone()).or_default().push(rebase(id));
                self.postings += 1;
            }
        }
        // proof21: merging two at-cap indexes bypassed the
        // indexed-line cap entirely (lines_indexed doubled,
        // degraded=false). Lines past the cap are unindexed
        // and degrade queries while live.
        let live_before = base.saturating_sub(self.oldest_live);
        let other_live = other.next_id.saturating_sub(other.oldest_live);
        if live_before.saturating_add(other_live) > MAX_INDEXED_LINES as u64 {
            let keep = (MAX_INDEXED_LINES as u64).saturating_sub(live_before);
            if other_live > keep {
                self.mark_unindexed_range(
                    base.saturating_add(keep),
                    base.saturating_add(other_live - 1),
                );
                self.lines_overflowed = self
                    .lines_overflowed
                    .saturating_add((other_live - keep) as usize);
            }
        }
        self.next_id = base.saturating_add(other_live);
        self.lines_overflowed = self.lines_overflowed.saturating_add(other.lines_overflowed);
        self.lines_truncated = self.lines_truncated.saturating_add(other.lines_truncated);
        // Only the other index's *live* unindexed ranges
        // degrade the merge; evicted ones do not (proof 12).
        for &(start, end) in &other.unindexed {
            let start = start.max(other.oldest_live);
            if end >= start {
                self.mark_unindexed_range(rebase(start), rebase(end));
            }
        }
        if merge_incomplete && other.next_id > other.oldest_live {
            self.mark_unindexed_range(base, rebase(other.next_id - 1));
        }
        // Keep posting lists ascending after merge, and
        // recount postings after dedup.
        for ids in self.trigrams.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        for ids in self.tokens.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        self.postings = self
            .trigrams
            .values()
            .map(Vec::len)
            .sum::<usize>()
            .saturating_add(self.tokens.values().map(Vec::len).sum::<usize>());
    }
}

/// Group candidate ids into contiguous runs, so the caller can
/// fetch/verify ranges instead of single lines.
pub fn candidate_runs(ids: &[u64]) -> Vec<(u64, u64)> {
    // Caller order is not trusted: sort/dedup first so
    // unsorted or duplicate ids cannot mint false runs.
    let mut sorted: Vec<u64> = ids.iter().copied().take(MAX_CANDIDATES).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &id in &sorted {
        match runs.last_mut() {
            Some((_, end)) if *end == id => {}
            Some((_, end)) if end.checked_add(1) == Some(id) => *end = id,
            _ => runs.push((id, id)),
        }
    }
    runs
}

/// Verify candidates against the actual lines (the exact-match
/// step the index deliberately does not do): returns ids whose
/// line contains `query` case-insensitively (folded). Lines are
/// addressed by absolute id via `line_of`; missing lines skip.
pub fn verify_candidates<F: Fn(u64) -> Option<String>>(
    candidates: &[u64],
    query: &str,
    line_of: F,
) -> Vec<u64> {
    // A query past the cap must not verify against its
    // truncated prefix: that reports hits for text the line
    // does not contain. No candidates verify; the caller
    // scans with the exact matcher instead.
    if query.chars().count() > MAX_QUERY_CHARS {
        return Vec::new();
    }
    let needle: Vec<char> = query.chars().map(fold_char).collect();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for &id in candidates.iter().take(MAX_CANDIDATES) {
        let Some(line) = line_of(id) else { continue };
        let hay: Vec<char> = line
            .chars()
            .take(MAX_INDEXED_LINE_CHARS)
            .map(fold_char)
            .collect();
        if contains_kmp(&hay, &needle) {
            out.push(id);
        }
    }
    out
}

fn contains_kmp(hay: &[char], needle: &[char]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    let mut fail = vec![0usize; needle.len()];
    let mut k = 0usize;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = fail[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        fail[i] = k;
    }
    let mut matched = 0usize;
    for &c in hay {
        while matched > 0 && c != needle[matched] {
            matched = fail[matched - 1];
        }
        if c == needle[matched] {
            matched += 1;
            if matched == needle.len() {
                return true;
            }
        }
    }
    false
}

/// Content-free summary for logs/agent reads.
pub fn summary(stats: &IndexStats) -> String {
    format!(
        "scrollback index: {} line(s) indexed, {} overflowed, {} truncated, \
         {} trigram(s), {} token(s), {} posting(s), live from {}, degraded={}",
        stats.lines_indexed,
        stats.lines_overflowed,
        stats.lines_truncated,
        stats.distinct_trigrams,
        stats.distinct_tokens,
        stats.postings,
        stats.oldest_live_id,
        stats.degraded
    )
}

/// A deterministic fingerprint of index shape (counts only) for
/// tests/diagnostics; not a content hash.
pub fn shape_fingerprint(stats: &IndexStats) -> BTreeMap<&'static str, u64> {
    let mut m = BTreeMap::new();
    m.insert("lines", stats.lines_indexed as u64);
    m.insert("trigrams", stats.distinct_trigrams as u64);
    m.insert("tokens", stats.distinct_tokens as u64);
    m.insert("postings", stats.postings as u64);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ScrollbackIndex {
        let mut ix = ScrollbackIndex::new();
        ix.append_lines([
            "cargo build --release",
            "error[E0308]: mismatched types",
            "warning: unused variable",
            "error: could not compile crabby-terminal",
            "Finished release profile",
        ]);
        ix
    }

    #[test]
    fn narrows_substring_queries() {
        let ix = sample();
        assert_eq!(ix.plan_query("mismatched"), QueryPlan::Candidates(vec![1]));
        assert_eq!(ix.plan_query("ERROR"), QueryPlan::Candidates(vec![1, 3]));
        assert_eq!(ix.plan_query("nonexistent"), QueryPlan::Candidates(vec![]));
        // Short queries honestly scan.
        assert_eq!(
            ix.plan_query("er"),
            QueryPlan::ScanAll {
                reason: "query-too-short"
            }
        );
        assert!(ix.plan_query("").is_scan_all());
    }

    #[test]
    fn candidates_are_a_superset_of_true_matches() {
        let lines = [
            "Alpha beta GAMMA",
            "beta only",
            "gamma rays and alpha",
            "nothing here",
            "ALPHABET soup",
        ];
        let mut ix = ScrollbackIndex::new();
        ix.append_lines(lines);
        for q in ["alpha", "beta", "gamma", "soup", "rays"] {
            let plan = ix.plan_query(q);
            let QueryPlan::Candidates(cands) = plan else {
                panic!("expected candidates for {q}");
            };
            let truth: Vec<u64> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| fold(l).contains(&fold(q)))
                .map(|(i, _)| i as u64)
                .collect();
            for t in &truth {
                assert!(cands.contains(t), "{q}: missing {t} in {cands:?}");
            }
            let verified = verify_candidates(&cands, q, |id| {
                lines.get(id as usize).map(|s| s.to_string())
            });
            assert_eq!(verified, truth, "{q}");
        }
    }

    #[test]
    fn eviction_watermark_and_compact() {
        let mut ix = sample();
        ix.drop_oldest(2);
        assert_eq!(ix.stats().oldest_live_id, 2);
        // Line 1 evicted: "mismatched" no longer a candidate.
        assert_eq!(ix.plan_query("mismatched"), QueryPlan::Candidates(vec![]));
        assert_eq!(ix.token_lines("error"), vec![3]);
        let removed = ix.compact();
        assert!(removed > 0);
        assert_eq!(ix.plan_query("error"), QueryPlan::Candidates(vec![3]));
        // Dropping past the end clamps.
        ix.drop_oldest(usize::MAX);
        assert_eq!(ix.stats().oldest_live_id, 5);
    }

    #[test]
    fn token_lookup_and_top_tokens() {
        let ix = sample();
        assert_eq!(ix.token_lines("error"), vec![1, 3]);
        assert_eq!(ix.token_lines("ERROR"), vec![1, 3]);
        assert!(ix.token_lines("err").is_empty());
        let top = ix.top_tokens(3);
        assert_eq!(top[0], ("error".to_string(), 2));
        assert_eq!(ix.token_prefix_count("err"), 1);
        assert_eq!(ix.token_prefix_count(""), 0);
    }

    #[test]
    fn truncated_line_degrades_honestly() {
        let mut ix = ScrollbackIndex::new();
        let long = "x".repeat(MAX_INDEXED_LINE_CHARS + 10);
        ix.append_line(&long);
        assert!(ix.stats().degraded);
        assert_eq!(ix.stats().lines_truncated, 1);
        assert_eq!(
            ix.plan_query("xxx"),
            QueryPlan::ScanAll {
                reason: "index-degraded"
            }
        );
        assert!(ix.token_lines("xxx").is_empty());
    }

    #[test]
    fn merge_rebases_ids() {
        let mut a = ScrollbackIndex::new();
        a.append_lines(["first chunk error", "second line"]);
        let mut b = ScrollbackIndex::new();
        b.append_lines(["third error here", "fourth"]);
        a.merge(&b);
        assert_eq!(a.stats().next_id, 4);
        assert_eq!(a.plan_query("error"), QueryPlan::Candidates(vec![0, 2]));
        assert_eq!(a.token_lines("fourth"), vec![3]);
    }

    #[test]
    fn runs_and_estimates() {
        assert_eq!(
            candidate_runs(&[1, 2, 3, 7, 9, 10]),
            vec![(1, 3), (7, 7), (9, 10)]
        );
        assert!(candidate_runs(&[]).is_empty());
        assert!(estimate_index_bytes(0, 0) > 0);
        assert!(estimate_index_bytes(100_000, 120) > estimate_index_bytes(1_000, 120));
        // Saturating, never wraps.
        assert_eq!(
            estimate_index_bytes(usize::MAX, usize::MAX),
            estimate_index_bytes(MAX_INDEXED_LINES, MAX_INDEXED_LINE_CHARS)
        );
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let mut ix = ScrollbackIndex::new();
        ix.append_line("");
        ix.append_line("\u{1b}[31mred\u{202e}evil");
        ix.append_line(&"é".repeat(100));
        ix.append_line(&"a ".repeat(5000));
        let _ = ix.plan_query(&"q".repeat(10_000));
        let _ = ix.token_lines(&"t".repeat(10_000));
        assert!(summary(&ix.stats()).contains("scrollback index"));
        assert_eq!(shape_fingerprint(&ix.stats()).len(), 4);
    }

    #[test]
    fn empty_index_plans_empty() {
        let ix = ScrollbackIndex::new();
        assert_eq!(ix.plan_query("anything"), QueryPlan::Candidates(vec![]));
        assert!(ix.token_lines("x").is_empty());
        assert!(ix.top_tokens(5).is_empty());
    }
}
