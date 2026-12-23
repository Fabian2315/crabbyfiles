//! Leap-22 string algorithms and scored sequence alignment (std only, no
//! `crate::` imports), over `Vec<char>` so positions are char indices and
//! multibyte text never splits a code point. String side: suffix
//! array/LCP, longest repeated/common substrings, distinct substrings,
//! occurrence search, Manacher palindromes, Z-algorithm, KMP prefix
//! function, minimal period, Booth minimal rotation, Duval Lyndon
//! factorization, tandem repeats. Alignment side: Needleman-Wunsch,
//! Smith-Waterman, Gotoh affine gaps, LCS, banded edit distance,
//! Damerau-Levenshtein (optimal string alignment). Entry points validate
//! caps before allocating proportionally to the input (see the `MAX_*`
//! constants; longest-common-substring caps combined length, matrix DP
//! caps cells, position lists truncate with exact counts), iterate
//! instead of recursing, use checked/saturating arithmetic, and error
//! instead of panicking. Scoring is bounded (match positive,
//! mismatch/gap non-positive); tie-breaking is deterministic; ordering
//! is by Unicode scalar value.
use std::cmp::{Ordering, Reverse};
use std::fmt;
pub const MAX_SUFFIX_CHARS: usize = 200_000; // linear/suffix-array inputs
pub const MAX_TANDEM_CHARS: usize = 8_000; // O(n^2) tandem-repeat scan
pub const MAX_DP_CHARS: usize = 4_000; // per side, any O(n*m) DP
pub const MAX_DP_CELLS: usize = 4_000_000; // (n+1)*(m+1), matrix DP only
pub const MAX_OCCURRENCE_POSITIONS: usize = 10_000; // positions returned
pub const MAX_TANDEM_REPEATS: usize = 10_000; // repeats returned
pub const MAX_SCORE_MAGNITUDE: i32 = 10_000; // |any scoring parameter|
const NEG_INF: i32 = i32::MIN / 4; // DP cells that must never win
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leap22StringsError {
    pub message: String,
}
impl Leap22StringsError {
    pub fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        Self { message }
    }
}
impl fmt::Display for Leap22StringsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for Leap22StringsError {}
pub type Result<T> = std::result::Result<T, Leap22StringsError>;
fn err<T>(message: String) -> Result<T> {
    Err(Leap22StringsError::new(message))
}
fn capped(s: &str, cap: usize) -> Result<Vec<char>> {
    let out: Vec<char> = s.chars().take(cap + 1).collect();
    if out.len() > cap {
        return err(format!("input exceeds the {cap}-char limit"));
    }
    Ok(out)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub length: usize,
}
impl Span {
    pub fn end(&self) -> usize {
        self.start.saturating_add(self.length)
    }
}
fn text_of(chars: &[char], start: usize, length: usize) -> String {
    chars[start..start + length].iter().collect()
}
fn codes_of(chars: &[char]) -> Vec<i64> {
    chars.iter().map(|&ch| ch as i64 + 1).collect()
}
fn counting_sort(sa: &[usize], keys: &[usize], max_key: usize) -> Vec<usize> {
    let mut counts = vec![0usize; max_key + 2];
    for &pos in sa {
        counts[keys[pos] + 1] += 1;
    }
    for i in 1..counts.len() {
        counts[i] += counts[i - 1];
    }
    let mut out = vec![0usize; sa.len()];
    for &pos in sa {
        out[counts[keys[pos]]] = pos;
        counts[keys[pos]] += 1;
    }
    out
}
fn build_suffix_array(codes: &[i64]) -> Vec<usize> {
    let n = codes.len();
    if n == 0 {
        return Vec::new();
    }
    let mut sorted = codes.to_vec(); // compress codes to dense ranks
    sorted.sort_unstable();
    sorted.dedup();
    let mut rank: Vec<usize> = codes
        .iter()
        .map(|c| sorted.partition_point(|&x| x < *c))
        .collect();
    let (mut sa, mut tmp, mut k) = ((0..n).collect::<Vec<_>>(), vec![0usize; n], 1usize);
    loop {
        let max_rank = rank.iter().copied().max().unwrap_or(0);
        // Sort by (rank[i], rank[i+k] or -1), second key first (radix);
        // second keys shift by 1 so "past the end" sorts as 0.
        let key2: Vec<usize> = (0..n)
            .map(|i| if i + k < n { rank[i + k] + 1 } else { 0 })
            .collect();
        sa = counting_sort(&counting_sort(&sa, &key2, max_rank + 1), &rank, max_rank);
        let pair = |i: usize| (rank[i], if i + k < n { rank[i + k] as i64 } else { -1 });
        tmp[sa[0]] = 0;
        let mut new_rank = 0usize;
        for w in 1..n {
            new_rank += usize::from(pair(sa[w]) != pair(sa[w - 1]));
            tmp[sa[w]] = new_rank;
        }
        rank.copy_from_slice(&tmp);
        if new_rank == n - 1 || 2 * k >= n {
            break;
        }
        k *= 2;
    }
    sa
}
fn lcp_kasai(codes: &[i64], sa: &[usize]) -> Vec<usize> {
    let n = codes.len();
    let (mut lcp, mut rank, mut h) = (vec![0usize; n], vec![0usize; n], 0usize);
    for (i, &pos) in sa.iter().enumerate() {
        rank[pos] = i;
    }
    for pos in 0..n {
        if rank[pos] == 0 {
            continue;
        }
        let prev = sa[rank[pos] - 1];
        while pos + h < n && prev + h < n && codes[pos + h] == codes[prev + h] {
            h += 1;
        }
        lcp[rank[pos]] = h;
        h = h.saturating_sub(1);
    }
    lcp
}
fn suffix_data(s: &str) -> Result<(Vec<char>, Vec<usize>, Vec<usize>)> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    let codes = codes_of(&chars);
    let sa = build_suffix_array(&codes);
    Ok((chars, sa.clone(), lcp_kasai(&codes, &sa)))
}
pub fn suffix_array(s: &str) -> Result<Vec<usize>> {
    Ok(build_suffix_array(&codes_of(&capped(s, MAX_SUFFIX_CHARS)?)))
}
pub fn lcp_array(s: &str, sa: &[usize]) -> Result<Vec<usize>> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    if sa.len() != chars.len() {
        return err(format!(
            "suffix array length {} != text length {}",
            sa.len(),
            chars.len()
        ));
    }
    let mut seen = vec![false; chars.len()];
    for &pos in sa {
        match seen.get_mut(pos) {
            Some(slot) if !*slot => *slot = true,
            _ => return err("suffix array is not a permutation".into()),
        }
    }
    // A permutation is not necessarily the suffix order;
    // Kasai over a forged order returns plausible garbage
    // (proof11). Recompute and compare — same cost class
    // as building the array the caller claims to pass.
    let codes = codes_of(&chars);
    if build_suffix_array(&codes) != sa {
        return err("suffix array is not the suffix order of the text".into());
    }
    Ok(lcp_kasai(&codes, sa))
}
pub fn distinct_substrings(s: &str) -> Result<u64> {
    let (chars, _, lcp) = suffix_data(s)?;
    let n = chars.len() as u64;
    let total = n.saturating_mul(n.saturating_add(1)) / 2;
    Ok(total.saturating_sub(lcp.iter().map(|&v| v as u64).sum()))
}
/// Full `count`; `positions` ascending, truncated to [`MAX_OCCURRENCE_POSITIONS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Occurrences {
    pub count: usize,
    pub positions: Vec<usize>,
}
pub fn substring_occurrences(text: &str, pattern: &str) -> Result<Occurrences> {
    let (chars, sa, _) = suffix_data(text)?;
    let pat = capped(pattern, MAX_SUFFIX_CHARS)?;
    if pat.is_empty() {
        return err("search pattern must not be empty".into());
    }
    if pat.len() > chars.len() {
        return Ok(Occurrences::default());
    }
    // Pattern-length prefixes are non-decreasing along the suffix array,
    // so partition_point gives the exact occurrence interval.
    let cmp = |pos: usize| chars[pos..(pos + pat.len()).min(chars.len())].cmp(&pat[..]);
    let lo = sa.partition_point(|&p| cmp(p) == Ordering::Less);
    let hi = sa.partition_point(|&p| cmp(p) != Ordering::Greater);
    let mut positions: Vec<usize> = sa[lo..hi].to_vec();
    let count = positions.len();
    positions.sort_unstable();
    positions.truncate(MAX_OCCURRENCE_POSITIONS);
    Ok(Occurrences { count, positions })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatedSubstring {
    pub text: String,
    pub start: usize,
    pub occurrences: usize,
    pub positions: Vec<usize>,
}
pub fn longest_repeated_substring(s: &str) -> Result<Option<RepeatedSubstring>> {
    let (chars, sa, lcp) = suffix_data(s)?;
    let (best_idx, best_len) = lcp
        .iter()
        .enumerate()
        .max_by_key(|&(i, v)| (v, Reverse(i)))
        .map(|(i, &v)| (i, v))
        .unwrap_or((0, 0));
    if chars.len() < 2 || best_len == 0 {
        return Ok(None);
    }
    // Expand to the full suffix-array interval sharing this prefix.
    let mut lo = best_idx - 1;
    while lo > 0 && lcp[lo] >= best_len {
        lo -= 1;
    }
    let mut hi = best_idx;
    while hi + 1 < chars.len() && lcp[hi + 1] >= best_len {
        hi += 1;
    }
    let mut positions: Vec<usize> = sa[lo..=hi].to_vec();
    let occurrences = positions.len();
    positions.sort_unstable();
    let start = positions[0];
    positions.truncate(MAX_OCCURRENCE_POSITIONS);
    let text = text_of(&chars, start, best_len);
    Ok(Some(RepeatedSubstring {
        text,
        start,
        occurrences,
        positions,
    }))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonSubstring {
    pub text: String,
    pub start_a: usize,
    pub start_b: usize,
}
pub fn longest_common_substring(a: &str, b: &str) -> Result<Option<CommonSubstring>> {
    let chars_a = capped(a, MAX_SUFFIX_CHARS)?;
    let chars_b = capped(b, MAX_SUFFIX_CHARS)?;
    if chars_a.len() + chars_b.len() + 1 > MAX_SUFFIX_CHARS {
        return err(format!(
            "combined length {} exceeds the {MAX_SUFFIX_CHARS}-char limit",
            chars_a.len() + chars_b.len()
        ));
    }
    if chars_a.is_empty() || chars_b.is_empty() {
        return Ok(None);
    }
    let na = chars_a.len();
    // Sentinel 0 is smaller than every real char code.
    let codes: Vec<i64> = codes_of(&chars_a)
        .into_iter()
        .chain([0])
        .chain(codes_of(&chars_b))
        .collect();
    let sa = build_suffix_array(&codes);
    let lcp = lcp_kasai(&codes, &sa);
    let mut best: Option<(usize, usize, usize)> = None; // (length, start_a, start_b)
    for i in 1..sa.len() {
        let (p, q) = (sa[i - 1], sa[i]);
        let (start_a, start_b) = if p < na && q > na {
            (p, q - na - 1)
        } else if q < na && p > na {
            (q, p - na - 1)
        } else {
            continue;
        };
        let len = lcp[i];
        let better = len > 0
            && best.map_or(true, |(bl, ba, bb)| {
                len > bl || (len == bl && (start_a, start_b) < (ba, bb))
            });
        if better {
            best = Some((len, start_a, start_b));
        }
    }
    Ok(best.map(|(length, start_a, start_b)| {
        let text = text_of(&chars_a, start_a, length);
        CommonSubstring {
            text,
            start_a,
            start_b,
        }
    }))
}
/// Manacher radii: `odd[i]`/`even[i]` count odd/even palindromes at `i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PalindromeRadii {
    pub odd: Vec<usize>,
    pub even: Vec<usize>,
}
fn manacher_chars(chars: &[char]) -> PalindromeRadii {
    // One Manacher pass over `#c0#c1#...#`; radius p at center 2i+1 is
    // 2*odd[i]-1, at center 2i is 2*even[i].
    let n = chars.len();
    let t: Vec<Option<char>> = chars
        .iter()
        .flat_map(|&ch| [None, Some(ch)])
        .chain([None])
        .collect();
    let mut p = vec![0usize; t.len()];
    let (mut center, mut right) = (0usize, 0usize);
    for i in 0..t.len() {
        p[i] = if i < right {
            p[2 * center - i].min(right - i)
        } else {
            0
        };
        while i > p[i] && i + p[i] + 1 < t.len() && t[i - p[i] - 1] == t[i + p[i] + 1] {
            p[i] += 1;
        }
        if i + p[i] > right {
            (center, right) = (i, i + p[i]);
        }
    }
    let odd = (0..n).map(|i| (p[2 * i + 1] + 1) / 2).collect();
    let even = (0..n).map(|i| p[2 * i] / 2).collect();
    PalindromeRadii { odd, even }
}
pub fn manacher(s: &str) -> Result<PalindromeRadii> {
    Ok(manacher_chars(&capped(s, MAX_SUFFIX_CHARS)?))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstringMatch {
    pub text: String,
    pub start: usize,
}
pub fn longest_palindromic_substring(s: &str) -> Result<Option<SubstringMatch>> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    if chars.is_empty() {
        return Ok(None);
    }
    let radii = manacher_chars(&chars);
    let (mut start, mut best_len) = (0usize, 1usize);
    for i in 0..chars.len() {
        for (len, at) in [
            (2 * radii.odd[i] - 1, i + 1 - radii.odd[i]),
            (2 * radii.even[i], i.saturating_sub(radii.even[i])),
        ] {
            if len > best_len || (len == best_len && len > 0 && at < start) {
                (best_len, start) = (len, at);
            }
        }
    }
    let text = text_of(&chars, start, best_len);
    Ok(Some(SubstringMatch { text, start }))
}
pub fn palindromic_substring_count(s: &str) -> Result<u64> {
    let radii = manacher(s)?;
    Ok(radii.odd.iter().chain(&radii.even).map(|&v| v as u64).sum())
}
pub fn z_algorithm(s: &str) -> Result<Vec<usize>> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    let n = chars.len();
    let mut z = vec![0usize; n];
    let (mut l, mut r) = (0usize, 0usize);
    for i in 1..n {
        z[i] = if i < r { z[i - l].min(r - i) } else { 0 };
        while i + z[i] < n && chars[z[i]] == chars[i + z[i]] {
            z[i] += 1;
        }
        if i + z[i] > r {
            (l, r) = (i, i + z[i]);
        }
    }
    Ok(z)
}
fn prefix_chars(chars: &[char]) -> Vec<usize> {
    let mut pi = vec![0usize; chars.len()];
    for i in 1..chars.len() {
        let mut k = pi[i - 1];
        while k > 0 && chars[k] != chars[i] {
            k = pi[k - 1];
        }
        k += usize::from(chars[k] == chars[i]);
        pi[i] = k;
    }
    pi
}
pub fn prefix_function(s: &str) -> Result<Vec<usize>> {
    Ok(prefix_chars(&capped(s, MAX_SUFFIX_CHARS)?))
}
pub fn minimal_period(s: &str) -> Result<Option<usize>> {
    let pi = prefix_function(s)?;
    Ok((!pi.is_empty()).then(|| pi.len() - pi[pi.len() - 1]))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub start: usize,
    pub text: String,
}
pub fn minimal_rotation(s: &str) -> Result<Option<Rotation>> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    let n = chars.len();
    if n == 0 {
        return Ok(None);
    }
    let doubled: Vec<char> = chars.iter().chain(&chars).copied().collect();
    let mut failure = vec![-1isize; 2 * n];
    let mut k = 0usize; // start of the least rotation seen so far
    for j in 1..2 * n {
        let mut i = failure[j - k - 1];
        while i != -1 && doubled[j] != doubled[(k as isize + i + 1) as usize] {
            if doubled[j] < doubled[(k as isize + i + 1) as usize] {
                k = (j as isize - i - 1) as usize;
            }
            i = failure[i as usize];
        }
        if doubled[j] != doubled[(k as isize + i + 1) as usize] {
            if doubled[j] < doubled[k] {
                k = j;
            }
            failure[j - k] = -1;
        } else {
            failure[j - k] = i + 1;
        }
    }
    let (start, text) = (k, text_of(&doubled, k, n));
    Ok(Some(Rotation { start, text }))
}
pub fn lyndon_factorization(s: &str) -> Result<Vec<Span>> {
    let chars = capped(s, MAX_SUFFIX_CHARS)?;
    let (mut spans, mut i) = (Vec::new(), 0usize);
    while i < chars.len() {
        let (mut j, mut k) = (i + 1, i); // extend non-decreasing run, peel words
        while j < chars.len() && chars[k] <= chars[j] {
            k = if chars[k] < chars[j] { i } else { k + 1 };
            j += 1;
        }
        while i <= k {
            spans.push(Span {
                start: i,
                length: j - k,
            });
            i += j - k;
        }
    }
    Ok(spans)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TandemRepeat {
    pub start: usize,
    pub half_length: usize,
}
pub fn tandem_repeats(s: &str, limit: usize) -> Result<Vec<TandemRepeat>> {
    if limit == 0 || limit > MAX_TANDEM_REPEATS {
        return err(format!(
            "tandem-repeat limit must be 1..={MAX_TANDEM_REPEATS}, got {limit}"
        ));
    }
    let chars = capped(s, MAX_TANDEM_CHARS)?;
    let n = chars.len();
    const BASE: u64 = 131;
    let (mut prefix, mut power) = (vec![0u64; n + 1], vec![1u64; n + 1]);
    for i in 0..n {
        prefix[i + 1] = prefix[i]
            .wrapping_mul(BASE)
            .wrapping_add(chars[i] as u64 + 1007);
        power[i + 1] = power[i].wrapping_mul(BASE);
    }
    let hash = |s: usize, l: usize| prefix[s + l].wrapping_sub(prefix[s].wrapping_mul(power[l]));
    let mut out = Vec::new();
    for start in 0..n {
        for half_length in 1..=(n - start) / 2 {
            if hash(start, half_length) == hash(start + half_length, half_length)
                && chars[start..start + half_length]
                    == chars[start + half_length..start + 2 * half_length]
            {
                out.push(TandemRepeat { start, half_length });
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
    }
    Ok(out)
}
fn validate_score(name: &str, value: i32, min: i32, max: i32) -> Result<()> {
    if !(min..=max).contains(&value) {
        return err(format!("{name} score {value} outside {min}..={max}"));
    }
    Ok(())
}
fn pair_score(match_score: i32, mismatch_score: i32, a: char, b: char) -> i32 {
    [mismatch_score, match_score][usize::from(a == b)]
}
/// Linear-gap scoring: match positive, mismatch/gap non-positive, bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scoring {
    pub match_score: i32,
    pub mismatch_score: i32,
    pub gap_score: i32,
}
impl Default for Scoring {
    fn default() -> Self {
        Self {
            match_score: 2,
            mismatch_score: -1,
            gap_score: -2,
        }
    }
}
impl Scoring {
    pub fn validate(&self) -> Result<()> {
        validate_score("match", self.match_score, 1, MAX_SCORE_MAGNITUDE)?;
        validate_score("mismatch", self.mismatch_score, -MAX_SCORE_MAGNITUDE, 0)?;
        validate_score("gap", self.gap_score, -MAX_SCORE_MAGNITUDE, 0)
    }
}
/// Affine-gap scoring: run of length `L` costs `gap_open + (L-1)*gap_extend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffineScoring {
    pub match_score: i32,
    pub mismatch_score: i32,
    pub gap_open: i32,
    pub gap_extend: i32,
}
impl Default for AffineScoring {
    fn default() -> Self {
        Self {
            match_score: 2,
            mismatch_score: -1,
            gap_open: -3,
            gap_extend: -1,
        }
    }
}
impl AffineScoring {
    pub fn validate(&self) -> Result<()> {
        validate_score("match", self.match_score, 1, MAX_SCORE_MAGNITUDE)?;
        validate_score("mismatch", self.mismatch_score, -MAX_SCORE_MAGNITUDE, 0)?;
        validate_score("gap-open", self.gap_open, -MAX_SCORE_MAGNITUDE, 0)?;
        validate_score("gap-extend", self.gap_extend, -MAX_SCORE_MAGNITUDE, 0)?;
        if self.gap_open == 0 && self.gap_extend == 0 {
            return err("gap-open and gap-extend must not both be zero".into());
        }
        Ok(())
    }
    fn gap_run(&self, len: usize) -> i32 {
        // Only called with len >= 1 (boundary gap runs).
        self.gap_open
            .saturating_add(((len - 1) as i32).saturating_mul(self.gap_extend))
    }
}
/// One alignment column (`Transposition`: Damerau only, two chars/side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditOp {
    Match,
    Substitution,
    Insertion,
    Deletion,
    Transposition,
}
fn diag_op(a: char, b: char) -> EditOp {
    let op = if a == b {
        EditOp::Match
    } else {
        EditOp::Substitution
    };
    op
}
/// Alignment: score, gap-padded strings, ops, char start/end per input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alignment {
    pub score: i32,
    pub aligned_a: String,
    pub aligned_b: String,
    pub ops: Vec<EditOp>,
    pub a_start: usize,
    pub a_end: usize,
    pub b_start: usize,
    pub b_end: usize,
}
fn dp_chars(a: &str, b: &str, keep_matrix: bool) -> Result<(Vec<char>, Vec<char>)> {
    let chars_a = capped(a, MAX_DP_CHARS)?;
    let chars_b = capped(b, MAX_DP_CHARS)?;
    if keep_matrix {
        // Per-side caps bound this product far below usize overflow.
        let cells = (chars_a.len() + 1).saturating_mul(chars_b.len() + 1);
        if cells > MAX_DP_CELLS {
            return err(format!("DP cells {cells} over the {MAX_DP_CELLS} limit"));
        }
    }
    Ok((chars_a, chars_b))
}
fn pick<T: Ord + Copy, const N: usize>(candidates: [(T, u8); N]) -> (T, u8) {
    let mut best = candidates[0];
    for cand in candidates.into_iter().skip(1) {
        if cand.0 > best.0 {
            best = cand;
        }
    }
    best
}
fn alignment_from_ops(
    score: i32,
    a: &[char],
    b: &[char],
    a_start: usize,
    b_start: usize,
    ops: Vec<EditOp>,
) -> Alignment {
    let (mut aligned_a, mut aligned_b) = (String::new(), String::new());
    let (mut i, mut j) = (a_start, b_start);
    for &op in &ops {
        let (ca, cb) = match op {
            EditOp::Insertion => (None, Some(b[j])),
            EditOp::Deletion => (Some(a[i]), None),
            _ => (Some(a[i]), Some(b[j])),
        };
        aligned_a.push(ca.unwrap_or('-'));
        aligned_b.push(cb.unwrap_or('-'));
        i += usize::from(ca.is_some());
        j += usize::from(cb.is_some());
    }
    let (a_end, b_end) = (i, j);
    Alignment {
        score,
        aligned_a,
        aligned_b,
        ops,
        a_start,
        a_end,
        b_start,
        b_end,
    }
}
// Traceback direction codes: 1 = diagonal, 2 = deletion, 3 = insertion,
// 4 = transposition (Damerau only).
pub fn needleman_wunsch(a: &str, b: &str, scoring: &Scoring) -> Result<Alignment> {
    linear_align(a, b, scoring, false)
}
pub fn smith_waterman(a: &str, b: &str, scoring: &Scoring) -> Result<Alignment> {
    linear_align(a, b, scoring, true)
}
fn linear_align(a: &str, b: &str, scoring: &Scoring, local: bool) -> Result<Alignment> {
    scoring.validate()?;
    let pair = |x, y| pair_score(scoring.match_score, scoring.mismatch_score, x, y);
    let (chars_a, chars_b) = dp_chars(a, b, true)?;
    let (n, m, width) = (chars_a.len(), chars_b.len(), chars_b.len() + 1);
    let mut score = vec![0i32; (n + 1) * width];
    let mut dir = vec![0u8; (n + 1) * width];
    if !local {
        for i in 1..=n {
            score[i * width] = (i as i32).saturating_mul(scoring.gap_score);
            dir[i * width] = 2;
        }
        for j in 1..=m {
            score[j] = (j as i32).saturating_mul(scoring.gap_score);
            dir[j] = 3;
        }
    }
    let (mut best_score, mut best_i, mut best_j) = (0i32, n, m);
    for i in 1..=n {
        for j in 1..=m {
            let diag =
                score[(i - 1) * width + j - 1].saturating_add(pair(chars_a[i - 1], chars_b[j - 1]));
            let del = score[(i - 1) * width + j].saturating_add(scoring.gap_score);
            let ins = score[i * width + j - 1].saturating_add(scoring.gap_score);
            let (best, d) = pick([(diag, 1), (del, 2), (ins, 3)]);
            if !local || best > 0 {
                score[i * width + j] = best;
                dir[i * width + j] = d;
                if local && best > best_score {
                    (best_score, best_i, best_j) = (best, i, j);
                }
            }
        }
    }
    if local && best_score == 0 {
        return Ok(alignment_from_ops(0, &chars_a, &chars_b, 0, 0, Vec::new()));
    }
    let (mut i, mut j) = if local { (best_i, best_j) } else { (n, m) };
    let total = if local {
        best_score
    } else {
        score[n * width + m]
    };
    let mut ops = Vec::new();
    while (i > 0 || j > 0) && (!local || (i > 0 && j > 0 && score[i * width + j] > 0)) {
        let (op, di, dj) = match dir[i * width + j] {
            2 => (EditOp::Deletion, 1, 0),
            3 => (EditOp::Insertion, 0, 1),
            _ => (diag_op(chars_a[i - 1], chars_b[j - 1]), 1, 1),
        };
        ops.push(op);
        (i, j) = (i - di, j - dj);
    }
    ops.reverse();
    Ok(alignment_from_ops(total, &chars_a, &chars_b, i, j, ops))
}
pub fn gotoh(a: &str, b: &str, scoring: &AffineScoring) -> Result<Alignment> {
    scoring.validate()?;
    let pair = |x, y| pair_score(scoring.match_score, scoring.mismatch_score, x, y);
    let (chars_a, chars_b) = dp_chars(a, b, true)?;
    let (n, m, width) = (chars_a.len(), chars_b.len(), chars_b.len() + 1);
    // Per cell [M, Ix, Iy]: M = last column aligned, Ix = gap in b
    // (deleting from a), Iy = gap in a (inserting from b).
    let mut mat = vec![[NEG_INF; 3]; (n + 1) * width];
    let mut dir = vec![[0u8; 3]; (n + 1) * width];
    mat[0][0] = 0;
    for i in 1..=n {
        mat[i * width][0] = scoring.gap_run(i);
        mat[i * width][1] = scoring.gap_run(i);
        dir[i * width][1] = if i == 1 { 0 } else { 1 };
    }
    for j in 1..=m {
        mat[j][0] = scoring.gap_run(j);
        mat[j][2] = scoring.gap_run(j);
        dir[j][2] = if j == 1 { 0 } else { 2 };
    }
    for i in 1..=n {
        for j in 1..=m {
            let idx = i * width + j;
            let pair = pair(chars_a[i - 1], chars_b[j - 1]);
            let diag = mat[(i - 1) * width + j - 1];
            (mat[idx][0], dir[idx][0]) = pick([
                (diag[0].saturating_add(pair), 0),
                (diag[1].saturating_add(pair), 1),
                (diag[2].saturating_add(pair), 2),
            ]);
            let up = mat[(i - 1) * width + j];
            (mat[idx][1], dir[idx][1]) = pick([
                (up[1].saturating_add(scoring.gap_extend), 1),
                (up[0].saturating_add(scoring.gap_open), 0),
                (up[2].saturating_add(scoring.gap_open), 2),
            ]);
            let left = mat[i * width + j - 1];
            (mat[idx][2], dir[idx][2]) = pick([
                (left[2].saturating_add(scoring.gap_extend), 2),
                (left[0].saturating_add(scoring.gap_open), 0),
                (left[1].saturating_add(scoring.gap_open), 1),
            ]);
        }
    }
    let last = mat[n * width + m];
    let (best_score, mut state) = pick([(last[0], 0), (last[1], 1), (last[2], 2)]);
    let (mut ops, mut i, mut j) = (Vec::new(), n, m);
    for _ in 0..=(n + m) {
        // Each step consumes >= 1 char, so n + m steps bound the loop.
        if i == 0 && j == 0 {
            break;
        }
        let (op, next, di, dj) = match (state, i, j) {
            (1, 0, _) | (2, _, 0) => break,
            (1, _, _) => (EditOp::Deletion, dir[i * width + j][1], 1, 0),
            (2, _, _) => (EditOp::Insertion, dir[i * width + j][2], 0, 1),
            (_, 0, _) => (EditOp::Insertion, 0, 0, 1),
            (_, _, 0) => (EditOp::Deletion, 0, 1, 0),
            _ => (
                diag_op(chars_a[i - 1], chars_b[j - 1]),
                dir[i * width + j][0],
                1,
                1,
            ),
        };
        ops.push(op);
        state = next;
        (i, j) = (i - di, j - dj);
    }
    ops.reverse();
    Ok(alignment_from_ops(
        best_score, &chars_a, &chars_b, 0, 0, ops,
    ))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LcsResult {
    pub length: usize,
    pub subsequence: String,
}
pub fn longest_common_subsequence(a: &str, b: &str) -> Result<LcsResult> {
    let (chars_a, chars_b) = dp_chars(a, b, true)?;
    let (n, m, width) = (chars_a.len(), chars_b.len(), chars_b.len() + 1);
    let mut dp = vec![0u32; (n + 1) * width];
    for i in 1..=n {
        for j in 1..=m {
            let idx = i * width + j;
            dp[idx] = if chars_a[i - 1] == chars_b[j - 1] {
                dp[idx - width - 1] + 1
            } else {
                dp[idx - width].max(dp[idx - 1])
            };
        }
    }
    let (mut i, mut j, mut sub) = (n, m, Vec::new());
    while i > 0 && j > 0 {
        let idx = i * width + j;
        if chars_a[i - 1] == chars_b[j - 1] && dp[idx] == dp[idx - width - 1] + 1 {
            sub.push(chars_a[i - 1]);
            (i, j) = (i - 1, j - 1);
        } else if dp[idx - width] >= dp[idx - 1] {
            i -= 1;
        } else {
            j -= 1;
        }
    }
    sub.reverse();
    let length = dp[n * width + m] as usize;
    let subsequence = sub.into_iter().collect();
    Ok(LcsResult {
        length,
        subsequence,
    })
}
pub fn edit_distance(a: &str, b: &str) -> Result<usize> {
    Ok(banded_edit_distance(a, b, usize::MAX)?.unwrap_or(0))
}
/// Banded edit distance: `Some(d)` iff `d <= band` (`O(band*n)`).
pub fn banded_edit_distance(a: &str, b: &str, band: usize) -> Result<Option<usize>> {
    let (chars_a, chars_b) = dp_chars(a, b, false)?;
    let (n, m) = (chars_a.len(), chars_b.len());
    if n.abs_diff(m) > band {
        return Ok(None);
    }
    let band = band.min(n.max(m));
    const INF: usize = usize::MAX / 4;
    let (mut prev, mut cur) = (vec![INF; m + 1], vec![INF; m + 1]);
    for (j, slot) in prev.iter_mut().enumerate().take(m.min(band) + 1) {
        *slot = j;
    }
    for i in 1..=n {
        cur.fill(INF);
        let mut row_min = INF;
        for j in i.saturating_sub(band)..=m.min(i + band) {
            let value = if j == 0 {
                i
            } else {
                prev[j - 1]
                    .saturating_add(usize::from(chars_a[i - 1] != chars_b[j - 1]))
                    .min(prev[j].saturating_add(1))
                    .min(cur[j - 1].saturating_add(1))
            };
            cur[j] = value;
            row_min = row_min.min(value);
        }
        if row_min > band {
            return Ok(None); // every path crosses this row over budget
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Ok(if prev[m] <= band { Some(prev[m]) } else { None })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamerauResult {
    pub distance: usize,
    pub ops: Vec<EditOp>,
}
/// Damerau-Levenshtein (OSA: `"ca"`->`"abc"` costs 3) plus ops.
pub fn damerau_levenshtein(a: &str, b: &str) -> Result<DamerauResult> {
    let (chars_a, chars_b) = dp_chars(a, b, true)?;
    let (n, m, width) = (chars_a.len(), chars_b.len(), chars_b.len() + 1);
    let mut dp = vec![0u32; (n + 1) * width];
    let mut dir = vec![0u8; (n + 1) * width];
    for i in 1..=n {
        dp[i * width] = i as u32;
        dir[i * width] = 2;
    }
    for j in 1..=m {
        dp[j] = j as u32;
        dir[j] = 3;
    }
    for i in 1..=n {
        for j in 1..=m {
            let transposable = i > 1
                && j > 1
                && chars_a[i - 1] == chars_b[j - 2]
                && chars_a[i - 2] == chars_b[j - 1];
            let transpose = if transposable {
                dp[(i - 2) * width + j - 2] + 1
            } else {
                u32::MAX
            };
            let diag = dp[(i - 1) * width + j - 1] + u32::from(chars_a[i - 1] != chars_b[j - 1]);
            let (best, d) = pick([
                (Reverse(diag), 1),
                (Reverse(transpose), 4),
                (Reverse(dp[(i - 1) * width + j] + 1), 2),
                (Reverse(dp[i * width + j - 1] + 1), 3),
            ]);
            dp[i * width + j] = best.0;
            dir[i * width + j] = d;
        }
    }
    let (mut ops, mut i, mut j) = (Vec::new(), n, m);
    while i > 0 || j > 0 {
        let (op, di, dj) = match dir[i * width + j] {
            2 => (EditOp::Deletion, 1, 0),
            3 => (EditOp::Insertion, 0, 1),
            4 => (EditOp::Transposition, 2, 2),
            _ => (diag_op(chars_a[i - 1], chars_b[j - 1]), 1, 1),
        };
        ops.push(op);
        (i, j) = (i - di, j - dj);
    }
    ops.reverse();
    let distance = dp[n * width + m] as usize;
    Ok(DamerauResult { distance, ops })
}

#[cfg(test)]
mod tests {
    use super::EditOp::*;
    use super::*;
    use std::collections::HashSet;
    fn lcg(st: &mut u64) -> u64 {
        *st = st
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *st >> 33
    }
    fn gen(st: &mut u64, max: usize, alpha: u64) -> String {
        let len = (lcg(st) % (max as u64 + 1)) as usize;
        (0..len)
            .map(|_| (b'a' + (lcg(st) % alpha) as u8) as char)
            .collect()
    }
    fn ok<T>(r: Result<T>) -> T {
        r.unwrap()
    }
    fn some<T>(o: Option<T>) -> T {
        o.unwrap()
    }
    fn bad<T>(r: Result<T>) -> bool {
        r.is_err()
    }
    fn eq<A: PartialEq<B> + std::fmt::Debug, B: std::fmt::Debug>(a: A, b: B) {
        assert_eq!(a, b);
    }
    fn is<A: PartialEq<B>, B>(a: A, b: B) -> bool {
        a == b
    }
    fn cnt(al: &Alignment, op: EditOp) -> usize {
        al.ops.iter().filter(|&&x| x == op).count()
    }
    fn slice(s: &str, start: usize, end: usize) -> String {
        s.chars().skip(start).take(end - start).collect()
    }
    fn check(al: &Alignment, a: &str, b: &str) {
        let strip = |s: &str| s.chars().filter(|&c| c != '-').collect::<String>();
        eq(strip(&al.aligned_a), slice(a, al.a_start, al.a_end));
        eq(strip(&al.aligned_b), slice(b, al.b_start, al.b_end));
        eq(al.aligned_a.chars().count(), al.ops.len());
        eq(al.aligned_b.chars().count(), al.ops.len());
    }
    #[test]
    fn suffix_array_known_edges_and_bad_lcp() {
        eq(ok(suffix_array("banana")), vec![5, 3, 1, 0, 4, 2]);
        eq(
            ok(lcp_array("banana", &[5, 3, 1, 0, 4, 2])),
            vec![0, 1, 3, 0, 0, 2],
        );
        eq(ok(suffix_array("")), Vec::<usize>::new());
        eq(ok(suffix_array("x")), vec![0]);
        eq(ok(suffix_array("aaaa")), vec![3, 2, 1, 0]);
        eq(ok(lcp_array("aaaa", &[3, 2, 1, 0])), vec![0, 1, 2, 3]);
        eq(ok(suffix_array("héllo")), vec![0, 2, 3, 4, 1]); // é sorts after o
        assert!(bad(lcp_array("abc", &[0, 1])) && bad(lcp_array("abc", &[0, 0, 1])));
        assert!(bad(lcp_array("abc", &[0, 1, 3])) && ok(lcp_array("", &[])).is_empty());
    }
    #[test]
    fn suffix_array_and_lcp_match_naive() {
        let mut st = 0x1234_5678u64;
        let mut cases = vec!["banana".into(), "mississippi".into(), "aaaaabaaaaa".into()];
        cases.extend((0..40).map(|_| gen(&mut st, 40, 3)));
        for s in &cases {
            let chars: Vec<char> = s.chars().collect();
            let mut naive: Vec<usize> = (0..chars.len()).collect();
            naive.sort_by(|&x, &y| chars[x..].cmp(&chars[y..]));
            let sa = ok(suffix_array(s));
            assert_eq!(sa, naive, "suffix array of {s:?}");
            let lcp = ok(lcp_array(s, &sa));
            for i in 1..sa.len() {
                let (x, y) = (sa[i - 1], sa[i]);
                let h = chars[x..]
                    .iter()
                    .zip(&chars[y..])
                    .take_while(|(a, b)| a == b)
                    .count();
                assert_eq!(lcp[i], h, "lcp[{i}] of {s:?}");
            }
        }
    }
    #[test]
    fn distinct_substrings_known_and_brute() {
        for (s, n) in [("banana", 15), ("aaaa", 4), ("", 0), ("abc", 6)] {
            eq(ok(distinct_substrings(s)), n);
        }
        for s in ["banana", "abab", "mississippi", "héllo"] {
            let n = s.chars().count();
            let set: HashSet<String> = (0..n)
                .flat_map(|i| (i + 1..=n).map(move |j| slice(s, i, j)))
                .collect();
            eq(ok(distinct_substrings(s)), set.len() as u64);
        }
    }
    #[test]
    fn longest_repeated_substring_cases() {
        let r = some(ok(longest_repeated_substring("banana")));
        eq((r.text.as_str(), r.start, r.occurrences), ("ana", 1, 2));
        eq(r.positions, vec![1, 3]);
        let r = some(ok(longest_repeated_substring("aaaa")));
        eq(
            (r.text.as_str(), r.occurrences, r.positions),
            ("aaa", 2, vec![0, 1]),
        );
        for s in ["", "x", "abc"] {
            assert!(ok(longest_repeated_substring(s)).is_none(), "{s}");
        }
    }
    #[test]
    fn occurrences_cases() {
        let occ = ok(substring_occurrences("banana", "ana"));
        eq((occ.count, occ.positions), (2, vec![1, 3]));
        let occ = ok(substring_occurrences("aaaa", "aa"));
        eq((occ.count, occ.positions), (3, vec![0, 1, 2]));
        for (t, p) in [("abc", "d"), ("ab", "abc"), ("", "a")] {
            eq(ok(substring_occurrences(t, p)).count, 0);
        }
        eq(
            ok(substring_occurrences("😀a😀a", "😀a")).positions,
            vec![0, 2],
        );
        assert!(bad(substring_occurrences("abc", "")));
    }
    #[test]
    fn occurrences_position_cap() {
        let occ = ok(substring_occurrences(&"a".repeat(20_000), "a"));
        eq(occ.count, 20_000);
        eq(occ.positions.len(), MAX_OCCURRENCE_POSITIONS);
        eq(*occ.positions.last().unwrap(), MAX_OCCURRENCE_POSITIONS - 1);
    }
    #[test]
    fn longest_common_substring_cases() {
        let c = some(ok(longest_common_substring("banana", "ananas")));
        eq((c.text.as_str(), c.start_a, c.start_b), ("anana", 1, 0));
        let c = some(ok(longest_common_substring("abcdef", "zbcdf")));
        eq((c.text.as_str(), c.start_a, c.start_b), ("bcd", 1, 1));
        assert!(ok(longest_common_substring("", "abc")).is_none());
        assert!(ok(longest_common_substring("abc", "xyz")).is_none());
        let c = some(ok(longest_common_substring("ab", "ba")));
        eq((c.text.as_str(), c.start_a, c.start_b), ("a", 0, 1)); // tie: smallest
    }
    #[test]
    fn manacher_radii_known() {
        let r = ok(manacher("ababa"));
        eq((r.odd, r.even), (vec![1, 2, 3, 2, 1], vec![0; 5]));
        let r = ok(manacher("aaaa"));
        eq((r.odd, r.even), (vec![1, 2, 2, 1], vec![0, 1, 2, 1]));
        assert!(ok(manacher("")).odd.is_empty());
    }
    #[test]
    fn palindrome_longest_and_count() {
        let p = some(ok(longest_palindromic_substring("babad")));
        eq((p.text.as_str(), p.start), ("bab", 0));
        let p = some(ok(longest_palindromic_substring("cbbd")));
        eq((p.text.as_str(), p.start), ("bb", 1));
        assert!(ok(longest_palindromic_substring("")).is_none());
        eq(some(ok(longest_palindromic_substring("x"))).text, "x");
        for (s, n) in [("aaa", 6), ("aaaa", 10), ("abc", 3), ("abca", 4), ("", 0)] {
            eq(ok(palindromic_substring_count(s)), n);
        }
    }
    #[test]
    fn manacher_matches_brute_force() {
        let mut st = 0x9e37_79b9u64;
        for _ in 0..60 {
            let s = gen(&mut st, 24, 2);
            let chars: Vec<char> = s.chars().collect();
            let n = chars.len();
            let pals: Vec<(usize, usize)> = (0..n)
                .flat_map(|i| (i + 1..=n).map(move |j| (i, j)))
                .filter(|&(i, j)| chars[i..j].iter().eq(chars[i..j].iter().rev()))
                .collect();
            eq(ok(palindromic_substring_count(&s)), pals.len() as u64);
            let longest = pals.iter().map(|&(i, j)| j - i).max().unwrap_or(0);
            let found = ok(longest_palindromic_substring(&s)).map(|p| p.text.chars().count());
            eq(found.unwrap_or(0), longest);
        }
    }
    #[test]
    fn z_prefix_and_minimal_period() {
        eq(ok(z_algorithm("aaaa")), vec![0, 3, 2, 1]);
        eq(ok(z_algorithm("ababab")), vec![0, 0, 4, 0, 2, 0]);
        eq(ok(z_algorithm("abc")), vec![0, 0, 0]);
        assert!(ok(z_algorithm("")).is_empty() && ok(z_algorithm("x")) == vec![0]);
        eq(ok(prefix_function("ababaca")), vec![0, 0, 1, 2, 3, 0, 1]);
        eq(ok(prefix_function("aaaa")), vec![0, 1, 2, 3]);
        assert!(ok(prefix_function("")).is_empty());
        for (s, p) in [("abcab", 3), ("aaaa", 1), ("abcd", 4), ("x", 1)] {
            eq(ok(minimal_period(s)), Some(p));
        }
        eq(ok(minimal_period("abcabcabc")), Some(3));
        eq(ok(minimal_period("")), None);
    }
    #[test]
    fn minimal_rotation_known_and_brute() {
        let r = some(ok(minimal_rotation("banana")));
        eq((r.text.as_str(), r.start), ("abanan", 5));
        let r = some(ok(minimal_rotation("cba")));
        eq((r.text.as_str(), r.start), ("acb", 2));
        eq(some(ok(minimal_rotation("aaaa"))).start, 0);
        assert!(ok(minimal_rotation("")).is_none());
        let mut st = 0x51ab_cdefu64;
        for _ in 0..60 {
            let s = gen(&mut st, 20, 3);
            if s.is_empty() {
                continue;
            }
            let doubled = format!("{s}{s}");
            let brute = (0..s.len())
                .map(|k| slice(&doubled, k, k + s.len()))
                .min()
                .unwrap();
            eq(some(ok(minimal_rotation(&s))).text, brute);
        }
    }
    #[test]
    fn lyndon_factorization_known_and_properties() {
        let words = |s: &str| -> Vec<String> {
            ok(lyndon_factorization(s))
                .iter()
                .map(|sp| slice(s, sp.start, sp.end()))
                .collect()
        };
        eq(words("banana"), vec!["b", "an", "an", "a"]);
        eq(ok(lyndon_factorization("aaaa")).len(), 4);
        eq(ok(lyndon_factorization("abcab")).len(), 2);
        assert!(ok(lyndon_factorization("")).is_empty());
        for s in ["banana", "mississippi", "abcababcab", "zyx", "aaaaabaaaaa"] {
            let ws = words(s);
            eq(ws.concat(), s);
            for w in &ws {
                let chars: Vec<char> = w.chars().collect();
                assert!(
                    (1..chars.len()).all(|k| chars[..] < chars[k..]),
                    "{w} in {s}"
                );
            }
            assert!(ws.windows(2).all(|p| p[0] >= p[1]), "order in {s}");
        }
    }
    #[test]
    fn tandem_repeats_known() {
        let r = ok(tandem_repeats("abcabc", 100));
        eq((r.len(), r[0].start, r[0].half_length), (1, 0, 3));
        eq(ok(tandem_repeats("aaaa", 100)).len(), 4);
        eq(ok(tandem_repeats("ababab", 100)).len(), 3);
        assert!(ok(tandem_repeats("abcd", 100)).is_empty());
        assert!(ok(tandem_repeats("", 100)).is_empty());
    }
    #[test]
    fn tandem_repeats_brute_and_caps() {
        let mut st = 0x77aa_3311u64;
        for _ in 0..40 {
            let s = gen(&mut st, 18, 2);
            let chars: Vec<char> = s.chars().collect();
            let n = chars.len();
            let brute: Vec<(usize, usize)> = (0..n)
                .flat_map(|i| (1..=(n - i) / 2).map(move |h| (i, h)))
                .filter(|&(i, h)| chars[i..i + h] == chars[i + h..i + 2 * h])
                .collect();
            let got: Vec<_> = ok(tandem_repeats(&s, MAX_TANDEM_REPEATS))
                .iter()
                .map(|r| (r.start, r.half_length))
                .collect();
            eq(got, brute);
        }
        let capped = ok(tandem_repeats(&"a".repeat(100), 5));
        eq(capped.len(), 5);
        eq((capped[0].start, capped[0].half_length), (0, 1));
        assert!(bad(tandem_repeats("aaaa", 0)));
        assert!(bad(tandem_repeats("aaaa", MAX_TANDEM_REPEATS + 1)));
        assert!(bad(tandem_repeats(&"a".repeat(MAX_TANDEM_CHARS + 1), 5)));
    }
    #[test]
    fn hostile_over_cap_and_error_display() {
        eq(Leap22StringsError::new("bad").to_string(), "bad");
        let huge = "a".repeat(MAX_SUFFIX_CHARS + 1);
        assert!(bad(suffix_array(&huge)) && bad(manacher(&huge)));
        assert!(bad(z_algorithm(&huge)) && bad(minimal_rotation(&huge)));
        assert!(bad(lyndon_factorization(&huge)));
        let half = "a".repeat(MAX_SUFFIX_CHARS / 2 + 1);
        assert!(bad(longest_common_substring(&half, &half)));
    }
    #[test]
    fn multibyte_positions_and_alignment() {
        let p = some(ok(longest_palindromic_substring("xa😀ay")));
        eq((p.text.as_str(), p.start), ("a😀a", 1));
        let d = Scoring::default();
        let al = ok(needleman_wunsch("héllo", "hello", &d));
        eq((al.score, al.aligned_a.as_str()), (7, "héllo"));
        check(&al, "héllo", "hello");
        let al = ok(needleman_wunsch("a😀b", "a😀c", &d));
        eq((cnt(&al, Match), cnt(&al, Substitution)), (2, 1));
        eq(ok(edit_distance("😀😀", "😀")), 1);
        eq(ok(longest_common_subsequence("héllo", "hello")).length, 4);
    }
    #[test]
    fn needleman_wunsch_cases() {
        let d = Scoring::default();
        let al = ok(needleman_wunsch("ACGT", "ACGT", &d));
        eq((al.score, al.ops.clone()), (8, vec![Match; 4]));
        let al = ok(needleman_wunsch("ACGT", "AGT", &d));
        eq(
            (al.score, al.aligned_a.as_str(), al.aligned_b.as_str()),
            (4, "ACGT", "A-GT"),
        );
        eq(al.ops.clone(), vec![Match, Deletion, Match, Match]);
        check(&al, "ACGT", "AGT");
        let al = ok(needleman_wunsch("ACGT", "AGGT", &d));
        eq(
            (al.score, cnt(&al, Match), cnt(&al, Substitution)),
            (5, 3, 1),
        );
    }
    #[test]
    fn needleman_wunsch_empty_and_all_same() {
        let d = Scoring::default();
        let al = ok(needleman_wunsch("", "ab", &d));
        eq(
            (al.score, al.aligned_a.as_str(), cnt(&al, Insertion)),
            (-4, "--", 2),
        );
        let al = ok(needleman_wunsch("ab", "", &d));
        eq(
            (al.score, al.aligned_b.as_str(), cnt(&al, Deletion)),
            (-4, "--", 2),
        );
        let al = ok(needleman_wunsch("", "", &d));
        eq((al.score, al.ops.len()), (0, 0));
        let al = ok(needleman_wunsch("aaaa", "aa", &d));
        eq((al.score, cnt(&al, Match), cnt(&al, Deletion)), (0, 2, 2));
        check(&al, "aaaa", "aa");
    }
    #[test]
    fn smith_waterman_cases() {
        let d = Scoring::default();
        let al = ok(smith_waterman("TTACGTAA", "ACGT", &d));
        eq(
            (al.score, al.a_start, al.a_end, al.b_start, al.b_end),
            (8, 2, 6, 0, 4),
        );
        eq(al.aligned_a.as_str(), "ACGT");
        check(&al, "TTACGTAA", "ACGT");
        let al = ok(smith_waterman("AAA", "TTT", &d));
        eq((al.score, al.ops.len(), al.a_start), (0, 0, 0));
        eq(ok(smith_waterman("", "ACGT", &d)).score, 0);
        let al = ok(smith_waterman("x", "x", &d));
        eq((al.score, cnt(&al, Match)), (2, 1));
        let mut scoring = Scoring::default();
        scoring.gap_score = -1;
        let al = ok(smith_waterman("TTACGGTAA", "ACGT", &scoring));
        eq((al.score, al.a_start, cnt(&al, Deletion)), (7, 2, 1));
        check(&al, "TTACGGTAA", "ACGT");
    }
    #[test]
    fn gotoh_affine_cost() {
        let mut scoring = AffineScoring::default();
        scoring.gap_open = -5;
        let al = ok(gotoh("ACGTACGT", "ACGT", &scoring));
        eq(al.score, 0); // 4 matches (8) - gap run of 4 (-5 + 3 * -1)
        eq((cnt(&al, Match), cnt(&al, Deletion)), (4, 4));
        check(&al, "ACGTACGT", "ACGT");
        assert!(is(
            ok(gotoh("ACGTACGT", "ACGT", &AffineScoring::default())).score,
            2
        ));
        assert!(is(
            ok(needleman_wunsch("ACGTACGT", "ACGT", &Scoring::default())).score,
            0
        ));
    }
    #[test]
    fn gotoh_empty_and_identical() {
        let d = AffineScoring::default();
        let al = ok(gotoh("ACGT", "ACGT", &d));
        eq((al.score, cnt(&al, Match)), (8, 4));
        let al = ok(gotoh("", "abc", &d));
        eq((al.score, cnt(&al, Insertion)), (-5, 3)); // one run: -3 + 2 * -1
        check(&al, "", "abc");
        let al = ok(gotoh("abc", "", &d));
        eq((al.score, cnt(&al, Deletion)), (-5, 3));
        assert!(ok(gotoh("", "", &d)).ops.is_empty());
    }
    #[test]
    fn scoring_validation() {
        let max = MAX_SCORE_MAGNITUDE;
        let scoring = |m, mm, g| {
            let mut s = Scoring::default();
            s.match_score = m;
            s.mismatch_score = mm;
            s.gap_score = g;
            s
        };
        assert!(scoring(0, -1, -2).validate().is_err() && scoring(2, 1, -2).validate().is_err());
        assert!(
            scoring(2, -1, 1).validate().is_err() && scoring(max + 1, -1, -2).validate().is_err()
        );
        assert!(
            scoring(2, -max - 1, -2).validate().is_err() && scoring(1, 0, 0).validate().is_ok()
        );
        let affine = |o, e| {
            let mut s = AffineScoring::default();
            s.gap_open = o;
            s.gap_extend = e;
            s
        };
        assert!(affine(0, 0).validate().is_err() && affine(1, -1).validate().is_err());
        assert!(affine(-3, 1).validate().is_err() && affine(0, -1).validate().is_ok());
        assert!(bad(needleman_wunsch("a", "a", &scoring(-1, 0, 0))));
        assert!(bad(smith_waterman("a", "a", &scoring(-1, 0, 0))));
        assert!(bad(gotoh("a", "a", &affine(0, 0))));
    }
    #[test]
    fn alignments_reconstruct_random_pairs() {
        let mut st = 0xabcd_1234u64;
        for _ in 0..40 {
            let (a, b) = (gen(&mut st, 14, 4), gen(&mut st, 14, 4));
            let nw = ok(needleman_wunsch(&a, &b, &Scoring::default()));
            check(&nw, &a, &b);
            eq((nw.a_start, nw.b_start), (0, 0));
            eq((nw.a_end, nw.b_end), (a.len(), b.len()));
            let sw = ok(smith_waterman(&a, &b, &Scoring::default()));
            check(&sw, &a, &b);
            assert!(sw.score >= 0);
            let go = ok(gotoh(&a, &b, &AffineScoring::default()));
            check(&go, &a, &b);
            eq((go.a_end, go.b_end), (a.len(), b.len()));
        }
    }
    #[test]
    fn alignment_scores_rescore_from_ops() {
        let mut st = 0x5555_aaaa_u64;
        for _ in 0..30 {
            let (a, b) = (gen(&mut st, 12, 3), gen(&mut st, 12, 3));
            let al = ok(needleman_wunsch(&a, &b, &Scoring::default()));
            let gaps = cnt(&al, Insertion) + cnt(&al, Deletion);
            let (m, s) = (cnt(&al, Match) as i32, cnt(&al, Substitution) as i32);
            eq(al.score, 2 * m - s - 2 * gaps as i32);
            let al = ok(gotoh(&a, &b, &AffineScoring::default()));
            let (mut total, mut prev_gap) = (0i32, None);
            for op in &al.ops {
                total += match op {
                    Match => 2,
                    Substitution => -1,
                    Insertion | Deletion if prev_gap == Some(*op) => -1,
                    Insertion | Deletion => -3,
                    Transposition => 0,
                };
                prev_gap = matches!(op, Insertion | Deletion).then_some(*op);
            }
            eq(al.score, total);
        }
    }
    #[test]
    fn lcs_classic_and_edges() {
        let r = ok(longest_common_subsequence("ABCBDAB", "BDCABA"));
        eq((r.length, r.subsequence.chars().count()), (4, 4));
        let lcs = longest_common_subsequence;
        assert!(is(ok(lcs("", "abc")).length, 0) && is(ok(lcs("abc", "xyz")).length, 0));
        let r = ok(longest_common_subsequence("abc", "abc"));
        eq((r.length, r.subsequence.as_str()), (3, "abc"));
        eq(
            ok(longest_common_subsequence("AGGTAB", "GXTXAYB")).length,
            4,
        );
    }
    #[test]
    fn lcs_is_subsequence_of_both() {
        let mut st = 0x1111_2222u64;
        for _ in 0..40 {
            let (a, b) = (gen(&mut st, 16, 3), gen(&mut st, 16, 3));
            let r = ok(longest_common_subsequence(&a, &b));
            let sub = |h: &str| {
                let mut it = h.chars();
                r.subsequence.chars().all(|c| it.any(|x| x == c))
            };
            assert!(sub(&a) && sub(&b), "{a:?} {b:?} {r:?}");
            eq(r.length, r.subsequence.chars().count());
        }
    }
    #[test]
    fn edit_and_banded_distance_known() {
        let ed = edit_distance;
        let bed = banded_edit_distance;
        assert!(is(ok(ed("kitten", "sitting")), 3) && is(ok(ed("saturday", "sunday")), 3));
        assert!(is(ok(ed("flaw", "lawn")), 2) && is(ok(ed("", "abc")), 3));
        assert!(is(ok(ed("abc", "")), 3) && is(ok(ed("", "")), 0));
        assert!(is(ok(ed("same", "same")), 0));
        assert!(is(ok(bed("kitten", "sitting", 3)), Some(3)));
        assert!(is(ok(bed("kitten", "sitting", 2)), None));
        assert!(is(ok(bed("flaw", "lawn", 2)), Some(2)) && is(ok(bed("abc", "abc", 0)), Some(0)));
        assert!(is(ok(bed("abc", "abd", 0)), None) && is(ok(bed("", "abc", 3)), Some(3)));
        assert!(is(ok(bed("", "abc", 2)), None));
        assert!(is(ok(bed("kitten", "sitting", usize::MAX)), Some(3)));
    }
    fn naive_edit_distance(a: &str, b: &str) -> usize {
        let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
        let row = |i: usize| {
            (0..=b.len())
                .map(|j| if i == 0 { j } else { i })
                .collect::<Vec<_>>()
        };
        let mut dp: Vec<Vec<usize>> = (0..=a.len()).map(row).collect();
        for i in 1..=a.len() {
            for j in 1..=b.len() {
                let (diag, up, left) = (dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
                dp[i][j] = (diag + usize::from(a[i - 1] != b[j - 1]))
                    .min(up + 1)
                    .min(left + 1);
            }
        }
        dp[a.len()][b.len()]
    }
    #[test]
    fn banded_matches_full_distance() {
        let mut st = 0x3333_4444u64;
        for _ in 0..60 {
            let (a, b) = (gen(&mut st, 14, 3), gen(&mut st, 14, 3));
            let full = naive_edit_distance(&a, &b);
            eq(ok(edit_distance(&a, &b)), full);
            for band in 0..=6usize {
                let expected = if full <= band { Some(full) } else { None };
                eq(ok(banded_edit_distance(&a, &b, band)), expected);
            }
        }
    }
    #[test]
    fn damerau_transposition_and_osa() {
        let r = ok(damerau_levenshtein("ab", "ba"));
        eq((r.distance, r.ops), (1, vec![Transposition]));
        // "ca" -> "abc" is 3 under OSA (unrestricted Damerau would be 2).
        for (a, b, d) in [("abcd", "abdc", 1), ("kitten", "sitting", 3), ("", "ab", 2)] {
            eq(ok(damerau_levenshtein(a, b)).distance, d);
        }
        eq(ok(damerau_levenshtein("ca", "abc")).distance, 3);
    }
    #[test]
    fn damerau_ops_transform_a_into_b() {
        let mut st = 0x6666_7777u64;
        let mut cases: Vec<(String, String)> =
            [("ab", "ba"), ("ca", "abc"), ("", "xy"), ("xy", "")]
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect();
        cases.extend((0..40).map(|_| (gen(&mut st, 12, 3), gen(&mut st, 12, 3))));
        for (a, b) in &cases {
            let r = ok(damerau_levenshtein(a, b));
            eq(r.distance, r.ops.iter().filter(|op| **op != Match).count());
            let (ca, cb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
            let (mut i, mut j, mut out) = (0usize, 0usize, String::new());
            for op in &r.ops {
                let (di, dj) = match op {
                    Deletion => (1, 0),
                    Insertion => (0, 1),
                    Transposition => (2, 2),
                    _ => (1, 1),
                };
                if *op == Transposition {
                    out.extend([ca[i + 1], ca[i]]);
                } else {
                    out.extend(&cb[j..j + dj]);
                }
                (i, j) = (i + di, j + dj);
            }
            eq(&out, b);
            eq((i, j), (ca.len(), cb.len()));
        }
    }
    #[test]
    fn dp_caps_enforced() {
        let too_long = "a".repeat(MAX_DP_CHARS + 1);
        assert!(bad(needleman_wunsch(&too_long, "a", &Scoring::default())));
        assert!(bad(edit_distance(&too_long, "a")));
        assert!(bad(longest_common_subsequence(&too_long, "a")));
        let side = "a".repeat(2_100); // per-side OK, matrix cells over cap
        assert!(bad(needleman_wunsch(&side, &side, &Scoring::default())));
        assert!(bad(gotoh(&side, &side, &AffineScoring::default())));
        assert!(bad(damerau_levenshtein(&side, &side)));
        eq(ok(edit_distance(&side, &side)), 0); // two-row DP accepts
        eq(ok(banded_edit_distance(&side, &side, 0)), Some(0));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_forged_suffix_array_refused() {
        // A permutation that is not the suffix order must not yield
        // a plausible-looking LCP array.
        assert!(
            lcp_array("banana", &[0, 1, 2, 3, 4, 5]).is_err(),
            "forged SA accepted"
        );
        assert!(lcp_array("banana", &[5, 3, 1, 0, 4, 2]).is_ok());
        assert!(lcp_array("aaaa", &[3, 2, 1, 0]).is_ok());
        assert!(lcp_array("aaaa", &[0, 1, 2, 3]).is_err());
    }
}
