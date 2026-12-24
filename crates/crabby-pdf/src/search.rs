//! Text search over extracted page text: find all, next/prev
//! with wrap-around, case and whole-word options, snippets for
//! the results list, and on-page match rectangles derived
//! from the positioned extraction runs (`match_rects`).
//! Rectangles use glyph-weighted spans scaled to each run's
//! measured width (approximate to a glyph on proportional
//! fonts); phrases split across adjacent same-line runs get
//! one rectangle per run portion.

/// Hard caps so a one-letter query over a huge/hostile
/// document cannot materialise unbounded hits or rectangles.
/// Reaching a cap is signalled (`truncated`), never silent:
/// see [`find_all_capped`] / [`match_rects_capped`] and
/// [`SearchSession::status_label`].
pub const MAX_SEARCH_HITS: usize = 10_000;
pub const MAX_MATCH_RECTS: usize = 10_000;
/// Query length cap: a flood query is signalled capped
/// (`truncated`), never a silent "no results" and never an
/// unbounded needle/failure-table allocation.
pub const MAX_SEARCH_QUERY_CHARS: usize = 4096;

fn query_over_cap(query: &str) -> bool {
    // Byte length first: >4 bytes/char max, so a huge query
    // is rejected without counting every char.
    query.len() > MAX_SEARCH_QUERY_CHARS * 4 || query.chars().count() > MAX_SEARCH_QUERY_CHARS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchOptions {
    pub case_sensitive: bool,
    pub whole_word: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            case_sensitive: false,
            whole_word: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub page: usize,
    /// Char offset of the match within the page text.
    pub offset: usize,
    /// Match length in chars.
    pub len: usize,
    /// Context snippet with the match kept verbatim.
    pub snippet: String,
}

#[derive(Clone, Debug, Default)]
pub struct SearchSession {
    pub query: String,
    pub options: SearchOptions,
    pub hits: Vec<SearchHit>,
    /// Index into `hits` of the current match.
    pub current: Option<usize>,
    /// True when more matches exist past [`MAX_SEARCH_HITS`]
    /// and `hits` holds only the first cap-many.
    pub truncated: bool,
}

impl SearchSession {
    pub fn run(&mut self, page_texts: &[String], query: &str, options: SearchOptions) {
        // Trim before capping (matching find_all): capping
        // a leading-space flood first stored only spaces
        // and blanked the status label despite real hits.
        self.query = query
            .trim()
            .chars()
            .take(MAX_SEARCH_QUERY_CHARS + 1)
            .collect();
        self.options = options;
        let (hits, truncated) = find_all_capped(page_texts, query, options);
        self.hits = hits;
        self.truncated = truncated;
        self.current = if self.hits.is_empty() { None } else { Some(0) };
    }

    pub fn clear(&mut self) {
        self.query.clear();
        self.hits.clear();
        self.current = None;
        self.truncated = false;
    }

    pub fn current_hit(&self) -> Option<&SearchHit> {
        self.current.and_then(|i| self.hits.get(i))
    }

    /// Advance to the next hit (wraps). Returns the hit.
    pub fn next(&mut self) -> Option<&SearchHit> {
        if self.hits.is_empty() {
            return None;
        }
        // A forged/stale current past the end reads as None
        // (usize::MAX + 1 would panic in debug builds).
        let i = match self.current.filter(|i| *i < self.hits.len()) {
            Some(i) => (i + 1) % self.hits.len(),
            None => 0,
        };
        self.current = Some(i);
        self.hits.get(i)
    }

    pub fn prev(&mut self) -> Option<&SearchHit> {
        if self.hits.is_empty() {
            return None;
        }
        let i = match self.current.filter(|i| *i < self.hits.len()) {
            Some(0) | None => self.hits.len() - 1,
            Some(i) => i - 1,
        };
        self.current = Some(i);
        self.hits.get(i)
    }

    /// "3 of 17" / "No results" status text.
    pub fn status_label(&self) -> String {
        if self.query.trim().is_empty() {
            String::new()
        } else if self.hits.is_empty() && self.truncated {
            "Search capped (query too long)".into()
        } else if self.hits.is_empty() {
            "No results".into()
        } else if self.truncated {
            format!(
                "{} of {}+ (capped)",
                self.current
                    .filter(|i| *i < self.hits.len())
                    .map(|i| i + 1)
                    .unwrap_or(0),
                self.hits.len()
            )
        } else {
            format!(
                "{} of {}",
                self.current
                    .filter(|i| *i < self.hits.len())
                    .map(|i| i + 1)
                    .unwrap_or(0),
                self.hits.len()
            )
        }
    }
}

/// First [`MAX_SEARCH_HITS`] hits; use [`find_all_capped`]
/// when the caller must know whether more exist.
pub fn find_all(page_texts: &[String], query: &str, options: SearchOptions) -> Vec<SearchHit> {
    find_all_capped(page_texts, query, options).0
}

/// [`find_all`] plus a truncation flag: `true` when a
/// (cap + 1)-th match exists and was not returned. Scanning
/// stops at that match, so a flood query stays bounded.
pub fn find_all_capped(
    page_texts: &[String],
    query: &str,
    options: SearchOptions,
) -> (Vec<SearchHit>, bool) {
    let query = query.trim();
    if query.is_empty() {
        return (Vec::new(), false);
    }
    if query_over_cap(query) {
        return (Vec::new(), true);
    }
    let needle = normalize_mapped(query, options).0;
    let mut hits = Vec::new();
    let mut truncated = false;
    for (page, text) in page_texts.iter().enumerate() {
        let (hay, map) = normalize_mapped(text, options);
        let orig: Vec<char> = text.chars().collect();
        if needle.len() > hay.len() {
            continue;
        }
        // KMP scan (linear even for a flood needle like
        // "aaaa...b" over "aaaa..."), non-overlapping hits;
        // a whole-word rejection does not consume the span,
        // so an overlapping later match can still count.
        let mut next_allowed = 0usize;
        for_each_match(&hay, &needle, &mut |start| {
            if start < next_allowed {
                return true;
            }
            if options.whole_word && !is_whole_word(&hay, start, needle.len()) {
                return true;
            }
            if hits.len() >= MAX_SEARCH_HITS {
                truncated = true;
                return false;
            }
            // Offsets/lengths are in original page-text
            // chars: lowercasing can expand a char (İ ->
            // i + combining dot), so map back.
            let orig_start = map[start];
            let orig_end = map[start + needle.len() - 1] + 1;
            hits.push(SearchHit {
                page,
                offset: orig_start,
                len: orig_end - orig_start,
                snippet: snippet(&orig, orig_start, orig_end - orig_start),
            });
            next_allowed = start + needle.len();
            true
        });
        if truncated {
            return (hits, true);
        }
    }
    (hits, false)
}

/// On-page rectangle for one search match, in page points
/// with a top-left origin (the annotation-rect convention).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MatchRect {
    pub page: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Match rectangles for `query` over positioned extraction
/// runs. `page_heights[i]` flips run baselines (PDF
/// bottom-left origin) to top-left page coordinates; pages
/// without a height are skipped. Matching mirrors
/// `find_all` (trimmed query, case/whole-word options) but
/// is per-run: a phrase split across runs is a hit in
/// `find_all` yet has no rectangle here.

fn char_weight(c: char) -> f32 {
    match c {
        ' ' => 0.55,
        'i' | 'l' | 'j' | '|' | '.' | ',' | ':' | ';' | '\'' | '!' => 0.45,
        'm' | 'w' | 'M' | 'W' | '@' | '%' => 1.45,
        c if c.is_uppercase() => 1.15,
        c if (c as u32) > 0x2e7f => 1.6,
        _ => 1.0,
    }
}
/// Clamp a rect component to a finite, sane page-point range.
/// Hostile run geometry (huge/negative font size or width,
/// coordinates near f32::MAX) must never yield a non-finite
/// or absurd rectangle for the painter.
fn clamp_component(v: f32, lo: f32, hi: f32) -> f32 {
    if v.is_nan() {
        0.0_f32.clamp(lo, hi)
    } else if v == f32::INFINITY {
        hi
    } else if v == f32::NEG_INFINITY {
        lo
    } else {
        v.clamp(lo, hi)
    }
}

/// First [`MAX_MATCH_RECTS`] rectangles; use
/// [`match_rects_capped`] when the caller must know whether
/// more exist.
pub fn match_rects(
    page_runs: &[Vec<crate::extract::TextRun>],
    page_heights: &[f32],
    query: &str,
    options: SearchOptions,
) -> Vec<MatchRect> {
    match_rects_capped(page_runs, page_heights, query, options).0
}

/// [`match_rects`] plus a truncation flag: `true` when a
/// (cap + 1)-th rectangle exists and was not returned.
pub fn match_rects_capped(
    page_runs: &[Vec<crate::extract::TextRun>],
    page_heights: &[f32],
    query: &str,
    options: SearchOptions,
) -> (Vec<MatchRect>, bool) {
    let query = query.trim();
    if query.is_empty() {
        return (Vec::new(), false);
    }
    if query_over_cap(query) {
        return (Vec::new(), true);
    }
    let needle = normalize_mapped(query, options).0;
    let mut out = Vec::new();
    for (page, runs) in page_runs.iter().enumerate() {
        let Some(&page_h) = page_heights.get(page) else {
            continue;
        };
        if !page_h.is_finite() {
            continue;
        }
        // Per-run char/prefix-weight cache (glyph-weighted
        // spans scaled to each run's measured width): a flood
        // query over one huge run must not rescan the run for
        // every rectangle.
        let mut run_cache: std::collections::HashMap<usize, (Vec<char>, Vec<f32>)> =
            std::collections::HashMap::new();
        // Group adjacent same-line runs so phrases split across
        // runs still get rectangles (one per run portion).
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for (idx, run) in runs.iter().enumerate() {
            let join = groups
                .last()
                .and_then(|g: &Vec<usize>| g.last())
                .map(|&prev| {
                    let p = &runs[prev];
                    (p.y - run.y).abs() < 1.0
                        && run.x >= p.x + p.width - 1.0
                        && run.x - (p.x + p.width) < run.font_size.max(1.0) * 2.0
                })
                .unwrap_or(false);
            if join {
                groups.last_mut().unwrap().push(idx);
            } else {
                groups.push(vec![idx]);
            }
        }
        for group in groups {
            // Concatenated text + per-char (run, local index) map.
            let mut text: Vec<char> = Vec::new();
            let mut map: Vec<(usize, usize)> = Vec::new();
            for (gi, &ri) in group.iter().enumerate() {
                let run = &runs[ri];
                if gi > 0 {
                    let prev = &runs[group[gi - 1]];
                    let gap = run.x - (prev.x + prev.width);
                    if gap > run.font_size * 0.2
                        && text.last().map(|c| !c.is_whitespace()).unwrap_or(false)
                        && !run.text.starts_with(char::is_whitespace)
                    {
                        text.push(' ');
                        map.push((group[gi - 1], prev.text.chars().count()));
                    }
                }
                for (li, c) in run.text.chars().enumerate() {
                    text.push(c);
                    map.push((ri, li));
                }
            }
            let text_string: String = text.iter().collect();
            let (hay, hay_map) = normalize_mapped(&text_string, options);
            if needle.len() > hay.len() {
                continue;
            }
            // Emit rectangles as matches stream in, stopping
            // only when a match would actually emit past the
            // cap. Collecting starts first and signalling on
            // count alone reported truncation for floods of
            // matches in invalid geometry that emit no rects
            // at all — and allocated the starts Vec.
            let mut truncated = false;
            let mut next_allowed = 0usize;
            for_each_match(&hay, &needle, &mut |norm_start| {
                if norm_start < next_allowed {
                    return true;
                }
                if options.whole_word && !is_whole_word(&hay, norm_start, needle.len()) {
                    return true;
                }
                next_allowed = norm_start + needle.len();
                // Map the normalized span back to text chars
                // (lowercase expansion, as in find_all).
                let i = hay_map[norm_start];
                let match_end = hay_map[norm_start + needle.len() - 1] + 1;
                let needle_len = match_end - i;
                // Emit one rect per contiguous run portion.
                let mut j = i;
                while j < i + needle_len {
                    let (ri, li) = map[j];
                    let mut k = j;
                    while k < i + needle_len && map[k].0 == ri {
                        k += 1;
                    }
                    let run = &runs[ri];
                    if ![run.x, run.y, run.width, run.font_size]
                        .iter()
                        .all(|v| v.is_finite())
                        || run.font_size <= 0.0
                    {
                        j = k;
                        continue;
                    }
                    let (run_chars, prefix) = run_cache.entry(ri).or_insert_with(|| {
                        let chars: Vec<char> = run.text.chars().collect();
                        let mut prefix = Vec::with_capacity(chars.len() + 1);
                        prefix.push(0.0f32);
                        for c in &chars {
                            prefix.push(prefix.last().unwrap() + char_weight(*c));
                        }
                        (chars, prefix)
                    });
                    // Effective geometry is clamped before
                    // any arithmetic: a font size of 1e38 is
                    // finite yet every product overflows.
                    let font_size = clamp_component(run.font_size, 0.0, 10_000.0);
                    let run_w = if run.width > 0.0 {
                        clamp_component(run.width, 0.0, 1_000_000.0)
                    } else {
                        clamp_component(font_size * 0.5 * run_chars.len() as f32, 0.0, 1_000_000.0)
                    };
                    let local_len = (k - j).min(run_chars.len().saturating_sub(li));
                    if local_len > 0 {
                        if out.len() >= MAX_MATCH_RECTS {
                            truncated = true;
                            return false;
                        }
                        let total = *prefix.last().unwrap_or(&0.0);
                        let (dx, w) = if total > 0.0 {
                            let unit = run_w / total;
                            (
                                prefix[li] * unit,
                                (prefix[li + local_len] - prefix[li]) * unit,
                            )
                        } else {
                            (0.0, 0.0)
                        };
                        out.push(MatchRect {
                            page,
                            x: clamp_component(run.x + dx, -1_000_000.0, 1_000_000.0),
                            y: clamp_component(
                                page_h - run.y - font_size * 0.85,
                                -1_000_000.0,
                                1_000_000.0,
                            ),
                            w: clamp_component(w, 0.0, 1_000_000.0),
                            h: clamp_component(font_size * 1.15, 0.0, 1_000_000.0),
                        });
                    }
                    j = k;
                }
                true
            });
            if truncated {
                return (out, true);
            }
        }
    }
    (out, false)
}

/// Lowercase (unless case-sensitive) with a map from each
/// normalized char index back to its original char index.
/// Lowercasing is not length-preserving (İ expands to two
/// chars), so offsets computed on the normalized text must
/// be mapped back before they are reported or sliced with.
pub(crate) fn normalize_mapped(s: &str, options: SearchOptions) -> (Vec<char>, Vec<usize>) {
    let mut chars = Vec::new();
    let mut map = Vec::new();
    for (orig_idx, c) in s.chars().enumerate() {
        if options.case_sensitive {
            chars.push(c);
            map.push(orig_idx);
        } else {
            // Case folding beyond to_lowercase for the
            // common expansions it misses: ß/ẞ fold to "ss"
            // (query "strasse" must find "Straße"), final
            // sigma ς folds to σ, and Latin ligatures unfold.
            // Each folded char maps back to the same
            // original char, like the İ expansion.
            let folded: &[char] = match c {
                '\u{df}' | '\u{1e9e}' => &['s', 's'],
                '\u{3c2}' => &['\u{3c3}'],
                '\u{fb00}' => &['f', 'f'],
                '\u{fb01}' => &['f', 'i'],
                '\u{fb02}' => &['f', 'l'],
                '\u{fb03}' => &['f', 'f', 'i'],
                '\u{fb04}' => &['f', 'f', 'l'],
                '\u{fb05}' | '\u{fb06}' => &['s', 't'],
                _ => &[],
            };
            if folded.is_empty() {
                for lc in c.to_lowercase() {
                    // ẞ lowercases to ß, handled above; a
                    // lowercase result of ß/ς from any other
                    // char folds the same way.
                    match lc {
                        '\u{df}' => {
                            chars.extend(['s', 's']);
                            map.extend([orig_idx, orig_idx]);
                        }
                        '\u{3c2}' => {
                            chars.push('\u{3c3}');
                            map.push(orig_idx);
                        }
                        _ => {
                            chars.push(lc);
                            map.push(orig_idx);
                        }
                    }
                }
            } else {
                for fc in folded {
                    chars.push(*fc);
                    map.push(orig_idx);
                }
            }
        }
    }
    (chars, map)
}

/// KMP scan: call `on_match(start)` for every (possibly
/// overlapping) match in order; returning false stops the
/// scan. Linear in hay + needle, unlike slice-compare at
/// every offset, which a repeated-char needle makes
/// quadratic.
pub(crate) fn for_each_match(
    hay: &[char],
    needle: &[char],
    on_match: &mut impl FnMut(usize) -> bool,
) {
    if needle.is_empty() || needle.len() > hay.len() {
        return;
    }
    // Failure table: longest proper prefix of needle[..i]
    // that is also a suffix.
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
    let mut j = 0usize; // chars of needle matched so far
    for (i, &c) in hay.iter().enumerate() {
        while j > 0 && c != needle[j] {
            j = fail[j - 1];
        }
        if c == needle[j] {
            j += 1;
        }
        if j == needle.len() {
            if !on_match(i + 1 - needle.len()) {
                return;
            }
            j = fail[j - 1];
        }
    }
}

fn is_whole_word(hay: &[char], start: usize, len: usize) -> bool {
    // Underscore is a word character (identifiers like
    // crabby_files): "crabby" is not a whole word inside it.
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let before_ok = start == 0 || !word(hay[start - 1]);
    let after = start + len;
    let after_ok = after >= hay.len() || !word(hay[after]);
    before_ok && after_ok
}

fn snippet(orig: &[char], start: usize, len: usize) -> String {
    const CONTEXT: usize = 28;
    let from = start.saturating_sub(CONTEXT).min(orig.len());
    let to = (start + len + CONTEXT).min(orig.len());
    let mut s = String::new();
    if from > 0 {
        s.push_str("...");
    }
    for ch in &orig[from..to] {
        // Snippets land in UI/log text: control chars from
        // extracted text (ESC, NUL, ...) read as spaces, and
        // bidi/format spoofing chars (overrides, isolates,
        // zero-width, tag chars) must not reorder the
        // displayed snippet versus the searched text --
        // same set CMap extraction sanitizes.
        let spoofing = matches!(ch,
            '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
            | '\u{feff}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}');
        s.push(if ch.is_control() || spoofing {
            ' '
        } else {
            *ch
        });
    }
    if to < orig.len() {
        s.push_str("...");
    }
    s.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages() -> Vec<String> {
        vec![
            "Crabby PDF reader. Crabby suite.".into(),
            "Search the crabby way, crabbyfiles included.".into(),
        ]
    }

    #[test]
    fn find_all_case_insensitive() {
        let hits = find_all(&pages(), "crabby", SearchOptions::default());
        // Page 1: 2, page 2: "crabby" + inside "crabbyfiles" = 2.
        assert_eq!(hits.len(), 4);
        assert_eq!(hits[0].page, 0);
        assert_eq!(hits[2].page, 1);
        assert!(hits[0].snippet.contains("Crabby PDF"));
    }

    #[test]
    fn whole_word_and_case() {
        let hits = find_all(
            &pages(),
            "crabby",
            SearchOptions {
                case_sensitive: false,
                whole_word: true,
            },
        );
        assert_eq!(hits.len(), 3);
        let hits = find_all(
            &pages(),
            "Crabby",
            SearchOptions {
                case_sensitive: true,
                whole_word: false,
            },
        );
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn session_wraps() {
        let mut s = SearchSession::default();
        s.run(&pages(), "crabby", SearchOptions::default());
        assert_eq!(s.status_label(), "1 of 4");
        assert_eq!(s.next().unwrap().page, 0);
        s.next();
        s.next();
        assert_eq!(s.status_label(), "4 of 4");
        s.next(); // wraps
        assert_eq!(s.status_label(), "1 of 4");
        s.prev(); // wraps back
        assert_eq!(s.status_label(), "4 of 4");
        s.run(&pages(), "zebra", SearchOptions::default());
        assert_eq!(s.status_label(), "No results");
        assert!(s.next().is_none());
    }

    #[test]
    fn match_rects_from_runs() {
        use crate::extract::TextRun;
        let runs = vec![vec![
            TextRun {
                text: "Crabby PDF crabby".into(),
                x: 72.0,
                y: 700.0,
                font_size: 12.0,
                width: 170.0,
            },
            TextRun {
                text: "nothing here".into(),
                x: 72.0,
                y: 680.0,
                font_size: 12.0,
                width: 120.0,
            },
        ]];
        let rects = match_rects(&runs, &[792.0], "crabby", SearchOptions::default());
        assert_eq!(rects.len(), 2);
        assert_eq!(rects[0].page, 0);
        assert!((rects[0].x - 72.0).abs() < 0.01);
        assert!((rects[0].y - (792.0 - 700.0 - 10.2)).abs() < 0.01);
        assert!(rects[1].x > rects[0].x + rects[0].w);
        // Whole-word drops the crabbyfiles-style partial.
        let runs2 = vec![vec![TextRun {
            text: "crabbyfiles".into(),
            x: 0.0,
            y: 700.0,
            font_size: 10.0,
            width: 110.0,
        }]];
        assert!(match_rects(
            &runs2,
            &[792.0],
            "crabby",
            SearchOptions {
                case_sensitive: false,
                whole_word: true
            }
        )
        .is_empty());
        // No page height: skipped, never guessed.
        assert!(match_rects(&runs, &[], "crabby", SearchOptions::default()).is_empty());
    }

    #[test]
    fn empty_query_no_hits() {
        assert!(find_all(&pages(), "  ", SearchOptions::default()).is_empty());
    }

    #[test]
    fn match_rects_across_runs_weighted() {
        let runs = vec![vec![
            crate::extract::TextRun {
                text: "hello ".into(),
                x: 10.0,
                y: 700.0,
                width: 30.0,
                font_size: 10.0,
            },
            crate::extract::TextRun {
                text: "world".into(),
                x: 42.0,
                y: 700.0,
                width: 28.0,
                font_size: 10.0,
            },
        ]];
        let rects = match_rects(&runs, &[792.0], "hello world", SearchOptions::default());
        assert_eq!(rects.len(), 2, "{rects:?}");
        assert!((rects[1].x - 42.0).abs() < 0.01);
        // Weighted: 'i' narrower than 'm' at same run width.
        let runs2 = vec![vec![crate::extract::TextRun {
            text: "im".into(),
            x: 0.0,
            y: 700.0,
            width: 20.0,
            font_size: 10.0,
        }]];
        let r = match_rects(&runs2, &[792.0], "i", SearchOptions::default());
        assert!(r[0].w < 10.0, "{r:?}");
    }

    #[test]
    fn match_rects_skip_non_finite_geometry() {
        let runs = vec![vec![crate::extract::TextRun {
            text: "hello".into(),
            x: f32::NAN,
            y: 700.0,
            width: 30.0,
            font_size: 10.0,
        }]];
        assert!(match_rects(&runs, &[792.0], "hello", SearchOptions::default()).is_empty());
        let runs = vec![vec![crate::extract::TextRun {
            text: "hello".into(),
            x: 10.0,
            y: 700.0,
            width: f32::INFINITY,
            font_size: 10.0,
        }]];
        assert!(match_rects(&runs, &[f32::NAN], "hello", SearchOptions::default()).is_empty());
    }

    #[test]
    fn flood_query_capped_and_signalled() {
        let pages = vec!["a ".repeat(MAX_SEARCH_HITS + 500)];
        let (hits, truncated) = find_all_capped(&pages, "a", SearchOptions::default());
        assert_eq!(hits.len(), MAX_SEARCH_HITS);
        assert!(truncated);
        assert_eq!(
            find_all(&pages, "a", SearchOptions::default()).len(),
            MAX_SEARCH_HITS
        );
        // Exactly at the cap is not truncation.
        let pages = vec!["a ".repeat(MAX_SEARCH_HITS)];
        let (hits, truncated) = find_all_capped(&pages, "a", SearchOptions::default());
        assert_eq!(hits.len(), MAX_SEARCH_HITS);
        assert!(!truncated);
        // Session surfaces the cap in its status label.
        let pages = vec!["a ".repeat(MAX_SEARCH_HITS + 1)];
        let mut session = SearchSession::default();
        session.run(&pages, "a", SearchOptions::default());
        assert!(session.truncated);
        assert_eq!(
            session.status_label(),
            format!("1 of {MAX_SEARCH_HITS}+ (capped)")
        );
        session.clear();
        assert!(!session.truncated);
    }

    #[test]
    fn match_rect_flood_capped_and_signalled() {
        let runs = vec![vec![crate::extract::TextRun {
            text: "a ".repeat(MAX_MATCH_RECTS + 100),
            x: 0.0,
            y: 700.0,
            width: 100_000.0,
            font_size: 10.0,
        }]];
        let (rects, truncated) = match_rects_capped(&runs, &[792.0], "a", SearchOptions::default());
        assert_eq!(rects.len(), MAX_MATCH_RECTS);
        assert!(truncated);
    }

    #[test]
    fn huge_and_negative_geometry_never_non_finite() {
        let mk = |x: f32, y: f32, width: f32, font_size: f32| {
            vec![vec![crate::extract::TextRun {
                text: "hello world".into(),
                x,
                y,
                width,
                font_size,
            }]]
        };
        // Huge-but-finite geometry: rects stay finite and bounded.
        for runs in [
            mk(3.0e38, -3.0e38, 3.0e38, 3.0e38),
            mk(-3.0e38, 3.0e38, -50.0, 1.0e30),
            mk(0.0, 0.0, 0.0, f32::MAX),
        ] {
            let rects = match_rects(&runs, &[3.0e38], "hello", SearchOptions::default());
            assert_eq!(rects.len(), 1, "{rects:?}");
            let r = rects[0];
            assert!([r.x, r.y, r.w, r.h].iter().all(|v| v.is_finite()), "{r:?}");
            assert!(r.w >= 0.0 && r.h > 0.0, "{r:?}");
            assert!(
                r.x.abs() <= 1_000_000.0 && r.y.abs() <= 1_000_000.0,
                "{r:?}"
            );
        }
        // Non-positive font size: no rect at all.
        for font_size in [0.0, -12.0] {
            let runs = mk(10.0, 700.0, 100.0, font_size);
            assert!(
                match_rects(&runs, &[792.0], "hello", SearchOptions::default()).is_empty(),
                "font_size {font_size}"
            );
        }
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    #[test]
    fn proof2_lowercase_expansion_offsets_are_original_chars() {
        // İ lowercases to i + combining dot (2 chars).
        let pages = vec!["xİy İ".to_string()];
        let hits = find_all(&pages, "i\u{307}", SearchOptions::default());
        assert_eq!(
            hits.iter().map(|h| (h.offset, h.len)).collect::<Vec<_>>(),
            vec![(1, 1), (4, 1)],
            "{hits:?}"
        );
        let pages = vec!["ai\u{307}b".to_string()];
        let hits = find_all(&pages, "İ", SearchOptions::default());
        assert_eq!(
            hits.iter().map(|h| (h.offset, h.len)).collect::<Vec<_>>(),
            vec![(1, 2)],
            "{hits:?}"
        );
    }
    #[test]
    fn proof2_forged_session_index_and_snippet_controls() {
        let mut s = SearchSession::default();
        s.run(&["hello".to_string()], "hello", SearchOptions::default());
        s.current = Some(usize::MAX);
        assert!(s.status_label().contains("of 1"));
        assert_eq!(s.next().map(|h| h.offset), Some(0));
        s.current = Some(usize::MAX);
        assert_eq!(s.prev().map(|h| h.offset), Some(0));
        let hits = find_all(
            &["a\u{1b}[31mRED\u{0}b".to_string()],
            "RED",
            SearchOptions::default(),
        );
        assert!(
            !hits[0].snippet.contains('\u{1b}') && !hits[0].snippet.contains('\0'),
            "{:?}",
            hits[0].snippet
        );
    }
    #[test]
    fn proof2_kmp_partial_fallback_and_nonoverlap() {
        let hits = find_all(&["aaaab".to_string()], "aaab", SearchOptions::default());
        assert_eq!(hits.iter().map(|h| h.offset).collect::<Vec<_>>(), vec![1]);
        let hits = find_all(&["aaaa".to_string()], "aa", SearchOptions::default());
        assert_eq!(
            hits.iter().map(|h| h.offset).collect::<Vec<_>>(),
            vec![0, 2]
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_rect_cap_not_signalled_when_matches_emit_no_rects() {
        // Flood of matches in non-finite geometry: zero rects
        // exist, so nothing was truncated.
        let runs = vec![vec![crate::extract::TextRun {
            text: "a ".repeat(MAX_MATCH_RECTS + 100),
            x: f32::NAN,
            y: 700.0,
            width: 100_000.0,
            font_size: 10.0,
        }]];
        let (rects, truncated) = match_rects_capped(&runs, &[792.0], "a", SearchOptions::default());
        assert!(rects.is_empty());
        assert!(!truncated, "false truncation signal");
        // A flood query past the query cap is signalled capped,
        // never a silent "no results".
        let pages = vec!["hello".to_string()];
        let (hits, truncated) =
            find_all_capped(&pages, &"h".repeat(100_000), SearchOptions::default());
        assert!(hits.is_empty());
        assert!(truncated);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    #[test]
    fn proof17_session_status_survives_leading_space_flood() {
        // The stored query is capped; capping before trim
        // stored only spaces and blanked the status label
        // despite real hits.
        let pages = vec!["hello world".to_string()];
        let mut s = SearchSession::default();
        s.run(
            &pages,
            &format!("{}hello", " ".repeat(5_000)),
            SearchOptions::default(),
        );
        assert_eq!(s.hits.len(), 1);
        assert_eq!(s.status_label(), "1 of 1");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_whole_word_underscore_is_a_word_char() {
        let pages = vec!["crabby_files and crabby files".to_string()];
        let hits = find_all(
            &pages,
            "crabby",
            SearchOptions {
                case_sensitive: false,
                whole_word: true,
            },
        );
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].offset, 17);
    }
    #[test]
    fn proof21_case_fold_sharp_s_and_final_sigma() {
        // to_lowercase alone never matches ß/ss or ς/σ, so a
        // case-insensitive search silently missed real hits.
        let pages = vec![
            "Die Straße ist lang. \u{3a3}\u{3af}\u{3c3}\u{3c5}\u{3c6}\u{3bf}\u{3c2}".to_string(),
        ];
        assert_eq!(
            find_all(&pages, "STRASSE", SearchOptions::default()).len(),
            1
        );
        assert_eq!(
            find_all(&pages, "strasse", SearchOptions::default()).len(),
            1
        );
        let sigma = "\u{3c3}\u{3af}\u{3c3}\u{3c5}\u{3c6}\u{3bf}\u{3c3}";
        assert_eq!(find_all(&pages, sigma, SearchOptions::default()).len(), 1);
        // Case-sensitive search stays exact.
        assert!(find_all(
            &pages,
            "STRASSE",
            SearchOptions {
                case_sensitive: true,
                whole_word: false
            }
        )
        .is_empty());
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_snippet_strips_bidi_spoofing() {
        let pages = vec!["invoice \u{202e}fdp.exe \u{2066}x\u{2069} \u{200b}y".to_string()];
        let hits = find_all(&pages, "invoice", SearchOptions::default());
        assert_eq!(hits.len(), 1);
        for c in ['\u{202e}', '\u{2066}', '\u{2069}', '\u{200b}'] {
            assert!(
                !hits[0].snippet.contains(c),
                "snippet {:?}",
                hits[0].snippet
            );
        }
    }
}
