//! Find-in-scrollback: pure matching over the tab's text lines
//! (oldest scrollback line first, live screen last), so it is
//! unit-tested without a PTY or a window.
//!
//! Matching defaults to *smart-case* (like Windows Terminal /
//! VS Code): an all-lowercase query matches case-insensitively,
//! any uppercase letter makes it case-sensitive. The find bar's
//! Aa toggle cycles smart -> sensitive -> insensitive, and its
//! W toggle restricts matches to whole words (see
//! [`SearchOptions`]). Columns are cell (char) indices,
//! matching the grid the UI paints. Matches do not overlap:
//! `aa` in `aaa` is one match, then scanning resumes after it.
//!
//! Leap-2 adds regex find (`SearchOptions::regex`, engine in
//! `regex.rs`): the same case/whole-word toggles apply, smart
//! case looks at uppercase literals in the pattern, empty
//! matches are skipped (highlighting nothing helps nobody), and
//! a pattern that cannot compile is an error the find bar
//! shows — see [`find_matches_checked`].

/// One match: absolute line (0 = oldest scrollback line),
/// starting cell column, and length in cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    pub line: usize,
    pub col: usize,
    pub len: usize,
}

/// Case handling for find. `Smart` is the default (see module
/// docs); the other two are explicit overrides from the find
/// bar's Aa toggle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaseMode {
    #[default]
    Smart,
    Sensitive,
    Insensitive,
}

impl CaseMode {
    /// Aa toggle order: smart -> sensitive -> insensitive.
    pub fn cycle(self) -> Self {
        match self {
            CaseMode::Smart => CaseMode::Sensitive,
            CaseMode::Sensitive => CaseMode::Insensitive,
            CaseMode::Insensitive => CaseMode::Smart,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            CaseMode::Smart => "smart case",
            CaseMode::Sensitive => "match case",
            CaseMode::Insensitive => "ignore case",
        }
    }
    fn sensitive(self, query: &str) -> bool {
        match self {
            CaseMode::Smart => query.chars().any(|c| c.is_uppercase()),
            CaseMode::Sensitive => true,
            CaseMode::Insensitive => false,
        }
    }
}

/// Find options from the find bar toggles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub case: CaseMode,
    /// Only matches bounded by non-word characters (or line
    /// edges). A query edge that is itself a non-word character
    /// imposes no constraint on that side, so `error:` still
    /// matches in `error: boom` but not in `xerror: boom`.
    pub whole_word: bool,
    /// Treat the query as a regular expression (`regex.rs`)
    /// instead of literal text. Whole-word then constrains the
    /// match span's edges, and smart case keys off uppercase
    /// literals in the pattern.
    pub regex: bool,
}

/// Max plain-query characters examined; longer queries
/// match nothing instead of allocating an unbounded
/// needle/KMP table (proof14 late audit).
pub const MAX_QUERY_CHARS: usize = 4096;
/// Max characters examined per line; matches past this
/// are not found by materialising a hostile line whole.
pub const MAX_LINE_CHARS: usize = 100_000;
/// Max lines examined in one find.
pub const MAX_SEARCH_LINES: usize = 200_000;
/// Aggregate examined-characters budget per find (proof
/// 17: 200k lines x 100k chars caps multiplied to 20B
/// examined chars when nothing matched).
pub const MAX_EXAMINED_CHARS: usize = 16_777_216;

/// A find result with honest truncation signalling (proof
/// 17: match/line/query caps were silent, so "100,000
/// matches" and "0 matches" could both be lies). The
/// legacy Vec-returning wrappers are lossy; the find bar
/// should use this.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchReport {
    pub matches: Vec<SearchMatch>,
    /// Any cap below cut the search short.
    pub truncated: bool,
    pub match_cap_hit: bool,
    pub lines_dropped: usize,
    pub lines_truncated: usize,
    pub query_too_long: bool,
    /// The aggregate examined-chars budget ran out.
    pub examined_truncated: bool,
}

impl SearchReport {
    fn finish(mut self) -> Self {
        self.truncated = self.match_cap_hit
            || self.lines_dropped > 0
            || self.lines_truncated > 0
            || self.query_too_long
            || self.examined_truncated;
        self
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn fold(c: char, sensitive: bool) -> Vec<char> {
    if sensitive {
        vec![c]
    } else {
        c.to_lowercase().collect()
    }
}

/// All non-overlapping matches of `query` in `lines`.
/// Empty / whitespace-only queries match nothing (a find bar
/// full of spaces would otherwise highlight the whole grid).
pub fn find_matches(lines: &[String], query: &str) -> Vec<SearchMatch> {
    find_matches_with(lines, query, SearchOptions::default())
}

/// [`find_matches`] with explicit case / whole-word options.
pub fn find_matches_with(
    lines: &[String],
    query: &str,
    options: SearchOptions,
) -> Vec<SearchMatch> {
    // Legacy lossy wrapper; see SearchReport.
    find_matches_reported(lines, query, options)
        .map(|report| report.matches)
        .unwrap_or_default()
}

/// [`find_matches_with`] with truncation signalling and
/// regex pattern errors.
pub fn find_matches_reported(
    lines: &[String],
    query: &str,
    options: SearchOptions,
) -> Result<SearchReport, crate::regex::RegexError> {
    if options.regex {
        return regex_matches_reported(lines, query, options);
    }
    Ok(plain_matches_reported(lines, query, options))
}

fn plain_matches_reported(lines: &[String], query: &str, options: SearchOptions) -> SearchReport {
    let mut report = SearchReport {
        lines_dropped: lines.len().saturating_sub(MAX_SEARCH_LINES),
        ..SearchReport::default()
    };
    if query.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS {
        report.query_too_long = true;
        return report.finish();
    }
    if query.trim().is_empty() {
        return report.finish();
    }
    let sensitive = options.case.sensitive(query);
    let needle: Vec<char> = query.chars().flat_map(|c| fold(c, sensitive)).collect();
    let qchars: Vec<char> = query.chars().collect();
    // KMP failure table: plain find was O(n*m) on
    // a^100k-style queries, and whole-word re-collected the
    // query per hit (proof 12).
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
    let mut out = Vec::new();
    // Buffers reused across lines; fold inlined (a Vec per
    // char even when case-sensitive was ~100k allocations
    // per hostile line, proof 17).
    let mut hay: Vec<char> = Vec::new();
    let mut cols: Vec<usize> = Vec::new();
    let mut cells: Vec<char> = Vec::new();
    let mut examined = 0usize;
    let batch = lines.len().min(MAX_SEARCH_LINES);
    for (line_idx, line) in lines.iter().take(MAX_SEARCH_LINES).enumerate() {
        if out.len() >= MAX_PLAIN_MATCHES {
            report.match_cap_hit = true;
            break;
        }
        cells.clear();
        cells.extend(line.chars().take(MAX_LINE_CHARS + 1));
        let line_truncated = cells.len() > MAX_LINE_CHARS;
        cells.truncate(MAX_LINE_CHARS);
        if examined.saturating_add(cells.len()) > MAX_EXAMINED_CHARS {
            report.examined_truncated = true;
            report.lines_dropped += batch - line_idx;
            break;
        }
        examined += cells.len();
        if line_truncated {
            report.lines_truncated += 1;
        }
        hay.clear();
        cols.clear();
        for (col, c) in cells.iter().enumerate() {
            if sensitive {
                hay.push(*c);
                cols.push(col);
            } else {
                for f in c.to_lowercase() {
                    hay.push(f);
                    cols.push(col);
                }
            }
        }
        // Whole-word uses the match's actual end cell: case
        // folding can expand one cell to several folded
        // chars (İ -> i + combining dot), so col + qlen is
        // not the end (proof14 late audit).
        let whole_word_ok = |col: usize, end_col: usize| -> bool {
            if !options.whole_word {
                return true;
            }
            let before_word = is_word_char(qchars[0]) || is_word_char(cells[col]);
            let after_word =
                is_word_char(qchars[qchars.len() - 1]) || is_word_char(cells[end_col - 1]);
            let before_ok = !before_word || col == 0 || !is_word_char(cells[col - 1]);
            let after_ok = !after_word
                || (end_col < cells.len() && !is_word_char(cells[end_col]))
                || (end_col >= cells.len() && !line_truncated);
            before_ok && after_ok
        };
        let mut matched = 0usize; // needle prefix length
        let mut i = 0usize;
        while i < hay.len() && out.len() < MAX_PLAIN_MATCHES {
            while matched > 0 && hay[i] != needle[matched] {
                matched = fail[matched - 1];
            }
            if hay[i] == needle[matched] {
                matched += 1;
            }
            i += 1;
            if matched == needle.len() {
                let start = i - needle.len();
                let starts_at_cell = start == 0 || cols[start] != cols[start - 1];
                let ends_at_cell = i >= hay.len() || cols[i] != cols[i - 1];
                let col = cols[start];
                let end_col = cols[i - 1] + 1;
                if starts_at_cell && ends_at_cell && whole_word_ok(col, end_col) {
                    out.push(SearchMatch {
                        line: line_idx,
                        col,
                        len: end_col - col,
                    });
                    while i < hay.len() && cols[i] < end_col {
                        i += 1;
                    }
                    matched = 0;
                } else {
                    matched = fail[matched - 1];
                }
            }
        }
        if out.len() >= MAX_PLAIN_MATCHES
            && (i < hay.len() || line_idx + 1 < batch || line_truncated)
        {
            report.match_cap_hit = true;
        }
    }
    report.matches = out;
    report.finish()
}

/// Match cap for regex find. Scrollback is bounded (2,000
/// lines of grid width), so this only bites on a pattern like
/// `.` over a huge grid.
pub const MAX_REGEX_MATCHES: usize = 100_000;
/// Match cap for plain find (proof 12): a one-char query over
/// hostile scrollback must not mint unbounded matches.
pub const MAX_PLAIN_MATCHES: usize = 100_000;

/// [`find_matches_with`] that reports a regex pattern error
/// instead of returning no matches, so the find bar can show
/// *why* there are no results. Plain (non-regex) queries never
/// error.
pub fn find_matches_checked(
    lines: &[String],
    query: &str,
    options: SearchOptions,
) -> Result<Vec<SearchMatch>, crate::regex::RegexError> {
    // Legacy lossy wrapper; see SearchReport.
    Ok(find_matches_reported(lines, query, options)?.matches)
}

fn regex_matches_reported(
    lines: &[String],
    query: &str,
    options: SearchOptions,
) -> Result<SearchReport, crate::regex::RegexError> {
    let mut report = SearchReport {
        lines_dropped: lines.len().saturating_sub(MAX_SEARCH_LINES),
        ..SearchReport::default()
    };
    if query.is_empty() {
        return Ok(report.finish());
    }
    let sensitive = match options.case {
        CaseMode::Smart => crate::regex::has_uppercase_literal(query),
        CaseMode::Sensitive => true,
        CaseMode::Insensitive => false,
    };
    let re = crate::regex::Regex::new(query, !sensitive)?;
    let mut out = Vec::new();
    let mut examined = 0usize;
    let batch = lines.len().min(MAX_SEARCH_LINES);
    for (line_idx, line) in lines.iter().take(MAX_SEARCH_LINES).enumerate() {
        let mut cells: Vec<char> = line.chars().take(MAX_LINE_CHARS + 1).collect();
        // A match ending at the examined cap may be
        // anchored (`$`, whole-word) on a boundary that
        // is not the line's: refuse it (proof 16).
        let line_truncated = cells.len() > MAX_LINE_CHARS;
        cells.truncate(MAX_LINE_CHARS);
        if examined.saturating_add(cells.len()) > MAX_EXAMINED_CHARS {
            report.examined_truncated = true;
            report.lines_dropped += batch - line_idx;
            break;
        }
        examined += cells.len();
        if line_truncated {
            report.lines_truncated += 1;
        }
        let mut from = 0usize;
        // proof21: rejected matches resumed at start+1 and
        // rescanned the line each time (quadratic). Charge
        // each search's span against a per-line work budget;
        // past it the search is honestly truncated.
        let mut work = 0usize;
        let work_budget = cells.len().saturating_mul(8).saturating_add(4096);
        // Keep searching one match past the cap: exactly
        // cap-many matches is a complete search, not a
        // truncated one (proof 18; plain find already
        // guards this).
        while from <= cells.len() {
            let Some((start, end)) = re.search_from(&cells, from) else {
                break;
            };
            work = work.saturating_add(end.saturating_sub(from).max(1));
            if work > work_budget {
                report.examined_truncated = true;
                break;
            }
            if start == end {
                // Empty match: nothing to highlight; step past
                // it so a pattern like `a*` still finds the
                // non-empty runs after a gap.
                from = end + 1;
                continue;
            }
            if line_truncated && end >= cells.len() {
                from = start + 1;
                continue;
            }
            if options.whole_word && !regex_whole_word_ok(&cells, start, end) {
                // proof21: when the match starts inside a word,
                // every later start whose first char and
                // preceding char are both word chars fails the
                // same way; resume at the first start that
                // could pass instead of start+1 (a long a+ run
                // after a word char was quadratic).
                let before_bad =
                    is_word_char(cells[start]) && start > 0 && is_word_char(cells[start - 1]);
                if before_bad {
                    let mut p = start + 1;
                    while p < end && is_word_char(cells[p]) && is_word_char(cells[p - 1]) {
                        p += 1;
                    }
                    from = p;
                } else {
                    from = start + 1;
                }
                continue;
            }
            if out.len() >= MAX_REGEX_MATCHES {
                report.match_cap_hit = true;
                break;
            }
            out.push(SearchMatch {
                line: line_idx,
                col: start,
                len: end - start,
            });
            from = end;
        }
        if report.match_cap_hit {
            break;
        }
    }
    report.matches = out;
    Ok(report.finish())
}

/// Whole-word test for a regex match span: a word-char match
/// edge must not sit against another word char (the plain-find
/// rule applied to the span instead of the query).
fn regex_whole_word_ok(cells: &[char], start: usize, end: usize) -> bool {
    let before_ok = !is_word_char(cells[start]) || start == 0 || !is_word_char(cells[start - 1]);
    let after_ok = !is_word_char(cells[end - 1]) || end >= cells.len() || !is_word_char(cells[end]);
    before_ok && after_ok
}

/// Index of the next/previous match from `current`, wrapping.
/// With no current match, forward starts at the first match and
/// backward at the last.
pub fn step(matches: &[SearchMatch], current: Option<usize>, forward: bool) -> Option<usize> {
    if matches.is_empty() {
        return None;
    }
    // A forged/stale `current` past the end refuses
    // instead of clamping into wrong navigation
    // (proof16 supplement; supersedes proof9 clamp).
    if current.is_some_and(|i| i >= matches.len()) {
        return None;
    }
    Some(match (current, forward) {
        (None, true) => 0,
        (None, false) => matches.len() - 1,
        (Some(i), true) => (i + 1) % matches.len(),
        (Some(i), false) => (i + matches.len() - 1) % matches.len(),
    })
}

/// First match at or after absolute line `line` (used to land on
/// the match nearest the live screen when find opens), wrapping
/// to the first match when none is at/after it.
pub fn first_at_or_after(matches: &[SearchMatch], line: usize) -> Option<usize> {
    // Examined cap like the siblings (proof 19): a forged
    // slice was scanned whole. Legit find output is
    // already capped at MAX_PLAIN_MATCHES; past the cap
    // the answer is unknown, not a wrapped guess.
    let examined = &matches[..matches.len().min(MAX_PLAIN_MATCHES)];
    if examined.is_empty() {
        return None;
    }
    match examined.iter().position(|m| m.line >= line) {
        Some(i) => Some(i),
        None if matches.len() > MAX_PLAIN_MATCHES => None,
        None => Some(0),
    }
}

/// One painted highlight run on one line: cells `[start, end)`.
/// `current` marks the run containing the find bar's current
/// match, which the pane paints in the stronger colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighlightSpan {
    pub line: usize,
    pub start: usize,
    pub end: usize,
    pub current: bool,
}

/// Merge matches into highlight spans for painting: matches on
/// the same line that overlap or touch become one run (a query
/// like `aa` over `aaaa` paints one bar, not two abutting
/// ones with a seam), and the run containing match `current`
/// is flagged. Input need not be sorted; zero-length matches
/// paint nothing and are dropped. Output is sorted by
/// (line, start) so the painter can walk it once.
pub fn highlight_spans(matches: &[SearchMatch], current: Option<usize>) -> Vec<HighlightSpan> {
    // Forged matches: examined count, column and length
    // capped to the searched-line domain so no unbounded
    // paint range is minted (proof16 supplement).
    let mut spans: Vec<HighlightSpan> = matches
        .iter()
        .take(MAX_PLAIN_MATCHES)
        .enumerate()
        .filter(|(_, m)| m.len > 0 && m.col <= MAX_LINE_CHARS)
        .map(|(i, m)| HighlightSpan {
            line: m.line,
            start: m.col,
            end: m.col.saturating_add(m.len.min(MAX_LINE_CHARS)),
            current: current == Some(i),
        })
        .collect();
    spans.sort_by_key(|s| (s.line, s.start, s.end));
    let mut merged: Vec<HighlightSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if last.line == span.line && span.start <= last.end => {
                last.end = last.end.max(span.end);
                last.current |= span.current;
            }
            _ => merged.push(span),
        }
    }
    merged
}

/// Spans on one line only — the per-row slice the painter
/// needs, via binary search over [`highlight_spans`] output
/// (which is sorted by line).
pub fn spans_on_line(spans: &[HighlightSpan], line: usize) -> &[HighlightSpan] {
    // Examined cap like the siblings (proof 19): legit
    // highlight_spans output is already bounded, a forged
    // slice was scanned and returned whole.
    let spans = &spans[..spans.len().min(MAX_PLAIN_MATCHES)];
    // Sorted input (highlight_spans output) takes the
    // binary-search path. Unsorted forged input cannot be
    // represented by a slice return without silently
    // omitting later spans on the line, so it refuses
    // with empty (proof 19, superseding the proof16
    // first-contiguous-run fallback).
    if spans.windows(2).all(|w| w[0].line <= w[1].line) {
        let lo = spans.partition_point(|s| s.line < line);
        let hi = spans.partition_point(|s| s.line <= line);
        if lo >= hi {
            &[]
        } else {
            &spans[lo..hi]
        }
    } else {
        &[]
    }
}

/// Index of the match covering cell (`line`, `col`), for
/// click-to-select-a-match. When matches overlap (regex find
/// can produce abutting but not overlapping matches; a caller
/// merging two queries could), the first covering match wins.
pub fn match_at(matches: &[SearchMatch], line: usize, col: usize) -> Option<usize> {
    matches
        .iter()
        .take(MAX_PLAIN_MATCHES)
        .position(|m| m.line == line && col >= m.col && col < m.col.saturating_add(m.len))
}

/// Per-line match counts, sorted by line: the density strip
/// beside the scrollbar (where in history the matches cluster)
/// without painting every match. Only lines with matches
/// appear.
pub fn match_density(matches: &[SearchMatch]) -> Vec<(usize, usize)> {
    // Examined cap like highlight_spans: a forged slice
    // was collected and sorted whole (proof 17).
    let mut sorted: Vec<usize> = matches
        .iter()
        .take(MAX_PLAIN_MATCHES)
        .map(|m| m.line)
        .collect();
    sorted.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for line in sorted {
        match out.last_mut() {
            Some((l, n)) if *l == line => *n += 1,
            _ => out.push((line, 1)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn smart_case() {
        let l = lines(&["Crabby crab CRABBY", "nothing here"]);
        // Lowercase query: case-insensitive, all three.
        let m = find_matches(&l, "crabby");
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[0],
            SearchMatch {
                line: 0,
                col: 0,
                len: 6
            }
        );
        assert_eq!(m[1].col, 12);
        // Uppercase in query: sensitive.
        assert_eq!(find_matches(&l, "Crabby").len(), 1);
        assert_eq!(find_matches(&l, "CRABBY").len(), 1);
        assert!(find_matches(&l, "Crab").iter().all(|m| m.col == 0));
    }

    #[test]
    fn non_overlapping_and_empty() {
        let l = lines(&["aaaa", "  "]);
        assert_eq!(find_matches(&l, "aa").len(), 2);
        assert!(find_matches(&l, "").is_empty());
        assert!(find_matches(&l, "   ").is_empty());
        assert!(find_matches(&l, "zz").is_empty());
        assert!(find_matches(&[], "aa").is_empty());
    }

    #[test]
    fn unicode_columns_are_cells() {
        let l = lines(&["aé🦀 crabby"]);
        let m = find_matches(&l, "crabby");
        assert_eq!(
            m,
            vec![SearchMatch {
                line: 0,
                col: 4,
                len: 6
            }]
        );
        // Case folding that expands (İ -> i̇) must not panic or
        // misplace the following match.
        let l2 = lines(&["İstanbul crabby"]);
        assert_eq!(find_matches(&l2, "crabby")[0].col, 9);
    }

    #[test]
    fn case_mode_overrides() {
        let l = lines(&["Error error ERROR"]);
        let opts = |case| SearchOptions {
            case,
            whole_word: false,
            regex: false,
        };
        // Smart: lowercase query insensitive (3), mixed sensitive.
        assert_eq!(
            find_matches_with(&l, "error", opts(CaseMode::Smart)).len(),
            3
        );
        assert_eq!(
            find_matches_with(&l, "Error", opts(CaseMode::Smart)).len(),
            1
        );
        // Sensitive: even lowercase query is exact.
        let m = find_matches_with(&l, "error", opts(CaseMode::Sensitive));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].col, 6);
        // Insensitive: even uppercase query folds.
        assert_eq!(
            find_matches_with(&l, "ERROR", opts(CaseMode::Insensitive)).len(),
            3
        );
        assert_eq!(CaseMode::Smart.cycle(), CaseMode::Sensitive);
        assert_eq!(CaseMode::Sensitive.cycle(), CaseMode::Insensitive);
        assert_eq!(CaseMode::Insensitive.cycle(), CaseMode::Smart);
    }

    #[test]
    fn whole_word_boundaries() {
        let l = lines(&["error errors xerror error: (error) error_code error2"]);
        let opts = SearchOptions {
            case: CaseMode::Smart,
            whole_word: true,
            regex: false,
        };
        let cols: Vec<usize> = find_matches_with(&l, "error", opts)
            .iter()
            .map(|m| m.col)
            .collect();
        // error, error: , (error) match; errors/xerror/error_code/
        // error2 do not (underscore and digits are word chars).
        assert_eq!(cols, vec![0, 20, 28]);
        // Non-word query edge imposes no constraint that side.
        let m = find_matches_with(&lines(&["error: xerror:"]), "error:", opts);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].col, 0);
        // Whole word at line edges and with unicode neighbours.
        assert_eq!(
            find_matches_with(&lines(&["caf\u{e9} error"]), "error", opts).len(),
            1
        );
        assert!(find_matches_with(&lines(&["errors"]), "error", opts).is_empty());
    }

    #[test]
    fn regex_find_with_case_and_whole_word() {
        let l = lines(&["error 42 errors 7 Error 123"]);
        let opts = |case, whole_word| SearchOptions {
            case,
            whole_word,
            regex: true,
        };
        // Smart case: lowercase pattern is insensitive.
        let m = find_matches_checked(&l, r"error \d+", opts(CaseMode::Smart, false)).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].col, m[0].len), (0, 8));
        // Uppercase literal makes smart case sensitive.
        let m = find_matches_checked(&l, r"Error \d+", opts(CaseMode::Smart, false)).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].col, 18);
        // Whole word rejects the span inside "errors".
        let m = find_matches_checked(&l, "error", opts(CaseMode::Smart, true)).unwrap();
        assert_eq!(m.iter().map(|m| m.col).collect::<Vec<_>>(), vec![0, 18]);
        // Anchors and alternation across lines.
        let l2 = lines(&["WARN disk", "ok", "ERROR disk"]);
        let m = find_matches_checked(&l2, "^(WARN|ERROR)", opts(CaseMode::Smart, false)).unwrap();
        assert_eq!(m.iter().map(|m| m.line).collect::<Vec<_>>(), vec![0, 2]);
    }

    #[test]
    fn regex_empty_matches_skipped_and_errors_surface() {
        let opts = SearchOptions {
            case: CaseMode::Smart,
            whole_word: false,
            regex: true,
        };
        // a* matches empty in the gaps; only real runs highlight.
        let m = find_matches_checked(&lines(&["baa caa"]), "a+", opts).unwrap();
        assert_eq!(
            m.iter().map(|m| (m.col, m.len)).collect::<Vec<_>>(),
            vec![(1, 2), (5, 2)]
        );
        let m = find_matches_checked(&lines(&["baa"]), "a*", opts).unwrap();
        assert_eq!(
            m.iter().map(|m| (m.col, m.len)).collect::<Vec<_>>(),
            vec![(1, 2)]
        );
        // Bad pattern: checked API errors, legacy wrapper is empty.
        assert!(find_matches_checked(&lines(&["x"]), "(abc", opts).is_err());
        assert!(find_matches_with(&lines(&["x"]), "(abc", opts).is_empty());
        assert!(find_matches_checked(&lines(&["x"]), "", opts)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn stepping_wraps() {
        let m = find_matches(&lines(&["x x x"]), "x");
        assert_eq!(m.len(), 3);
        assert_eq!(step(&m, None, true), Some(0));
        assert_eq!(step(&m, None, false), Some(2));
        assert_eq!(step(&m, Some(2), true), Some(0));
        assert_eq!(step(&m, Some(0), false), Some(2));
        assert_eq!(step(&[], None, true), None);
        assert_eq!(first_at_or_after(&m, 0), Some(0));
        assert_eq!(first_at_or_after(&m, 99), Some(0));
    }

    #[test]
    fn highlight_spans_merge_and_flag_current() {
        // Unsorted input, touching matches, a zero-length match.
        let m = vec![
            SearchMatch {
                line: 2,
                col: 5,
                len: 2,
            },
            SearchMatch {
                line: 0,
                col: 0,
                len: 2,
            },
            SearchMatch {
                line: 0,
                col: 2,
                len: 2,
            },
            SearchMatch {
                line: 0,
                col: 9,
                len: 0,
            },
            SearchMatch {
                line: 2,
                col: 1,
                len: 2,
            },
        ];
        let spans = highlight_spans(&m, Some(2));
        assert_eq!(
            spans,
            vec![
                HighlightSpan {
                    line: 0,
                    start: 0,
                    end: 4,
                    current: true
                },
                HighlightSpan {
                    line: 2,
                    start: 1,
                    end: 3,
                    current: false
                },
                HighlightSpan {
                    line: 2,
                    start: 5,
                    end: 7,
                    current: false
                },
            ]
        );
        assert_eq!(spans_on_line(&spans, 2).len(), 2);
        assert!(spans_on_line(&spans, 1).is_empty());
        assert!(highlight_spans(&[], None).is_empty());
        // Current index past the end flags nothing, no panic.
        assert!(highlight_spans(&m, Some(99)).iter().all(|s| !s.current));
    }

    #[test]
    fn match_at_and_density() {
        let m = find_matches(&lines(&["aa aa", "bb", "aa"]), "aa");
        assert_eq!(match_at(&m, 0, 1), Some(0));
        assert_eq!(match_at(&m, 0, 2), None);
        assert_eq!(match_at(&m, 2, 0), Some(2));
        assert_eq!(match_density(&m), vec![(0, 2), (2, 1)]);
        assert!(match_density(&[]).is_empty());
    }
}
