//! Leap-12 typo-tolerant history search: the existing
//! search stack (`model` grammar, `query` boolean
//! language, `collections` ranked search, `frecency`)
//! all require the user to spell terms correctly or as
//! subsequences. This module adds the missing layer:
//!
//! * bounded Damerau-Levenshtein edit distance (adjacent
//!   transposition costs one edit — the commonest typo);
//! * per-term match classification: exact, prefix,
//!   substring, initials/acronym, phonetic (Soundex),
//!   and typo (distance-budgeted by term length);
//! * scored history search with content-free match
//! Privacy: sensitive entries/inputs are refused or
//! excluded-and-uncounted in every path here.
//! Hostile-input caps + checked arithmetic; no panics.

use crate::model::{looks_sensitive, Entry, History, MAX_ENTRY_BYTES};
use std::collections::HashMap;

/// Query byte cap.
pub const MAX_FUZZY_QUERY_BYTES: usize = 1_024;
/// Query terms considered.
pub const MAX_FUZZY_TERMS: usize = 16;
/// Entries scanned per search.
pub const MAX_FUZZY_ENTRIES: usize = 5_000;
/// Tokens examined per entry.
pub const MAX_FUZZY_TOKENS: usize = 512;
/// Token characters considered for distance work.
pub const MAX_FUZZY_TOKEN_CHARS: usize = 48;
/// Hits returned.
pub const MAX_FUZZY_HITS: usize = 256;
/// Suggestions returned.
pub const MAX_SUGGESTIONS: usize = 8;
/// Byte budget for entry text charged before the
/// sensitivity scan in one search/suggestion pass.
/// Entry-count caps alone let 5,000 maximal entries
/// (over a gigabyte) reach the detector; entries over
/// `MAX_ENTRY_BYTES` are skipped from length alone.
pub const MAX_FUZZY_SCAN_BYTES: usize = 1 << 20;

/// Edit budget for a term of this length: short terms
/// get none (too many false friends), longer terms
/// tolerate proportionally more typos.
pub fn edit_budget(term_chars: usize) -> usize {
    match term_chars {
        0..=3 => 0,
        4..=6 => 1,
        7..=11 => 2,
        _ => 3,
    }
}

/// Bounded Damerau-Levenshtein distance. Returns `None`
/// when the distance provably exceeds `budget` (or the
/// inputs exceed the token cap), so callers never pay
/// for a full matrix on hostile tokens.
pub fn damerau_levenshtein(a: &str, b: &str, budget: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().take(MAX_FUZZY_TOKEN_CHARS + 1).collect();
    let b: Vec<char> = b.chars().take(MAX_FUZZY_TOKEN_CHARS + 1).collect();
    if a.len() > MAX_FUZZY_TOKEN_CHARS || b.len() > MAX_FUZZY_TOKEN_CHARS {
        return None;
    }
    if a.len().abs_diff(b.len()) > budget {
        return None;
    }
    // Full matrix is at most 49x49 after the caps; the
    // budget early-exit is per-row minimum.
    let (n, m) = (a.len(), b.len());
    let mut prev2: Vec<usize> = vec![0; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur: Vec<usize> = vec![0; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            let mut best = (prev[j] + 1) // deletion
                .min(cur[j - 1] + 1) // insertion
                .min(prev[j - 1] + cost); // substitution
                                          // Adjacent transposition.
            if i >= 2 && j >= 2 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            cur[j] = best;
            row_min = row_min.min(best);
        }
        if row_min > budget {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    let distance = prev[m];
    if distance <= budget {
        Some(distance)
    } else {
        None
    }
}

/// Classic American Soundex code (letter + 3 digits).
/// Non-ASCII letters yield an empty code (no phonetic
/// match) rather than a wrong one.
pub fn soundex(word: &str) -> String {
    // The code is defined by the word's first letter:
    // leading digits/non-ASCII must not be skipped to
    // invent a code for a different word (proof19).
    if !word.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return String::new();
    }
    let mut letters = word.chars().filter(|c| c.is_ascii_alphabetic());
    let Some(first) = letters.next() else {
        return String::new();
    };
    let code = |c: char| -> Option<char> {
        match c.to_ascii_uppercase() {
            'B' | 'F' | 'P' | 'V' => Some('1'),
            'C' | 'G' | 'J' | 'K' | 'Q' | 'S' | 'X' | 'Z' => Some('2'),
            'D' | 'T' => Some('3'),
            'L' => Some('4'),
            'M' | 'N' => Some('5'),
            'R' => Some('6'),
            _ => None,
        }
    };
    let mut out = String::new();
    out.push(first.to_ascii_uppercase());
    let mut last = code(first);
    for c in letters {
        if out.len() >= 4 {
            break;
        }
        let upper = c.to_ascii_uppercase();
        if upper == 'H' || upper == 'W' {
            continue; // do not break adjacency
        }
        let digit = code(c);
        if digit.is_some() && digit != last {
            out.push(digit.expect("checked"));
        }
        if digit.is_some() {
            last = digit;
        } else {
            last = None; // vowels break adjacency
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out
}

/// How one query term matched one entry token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TermMatch {
    Exact,
    Prefix,
    Substring,
    Initials,
    Phonetic,
    Typo(usize),
}

impl TermMatch {
    pub fn label(self) -> String {
        match self {
            TermMatch::Exact => "exact".into(),
            TermMatch::Prefix => "prefix".into(),
            TermMatch::Substring => "substring".into(),
            TermMatch::Initials => "initials".into(),
            TermMatch::Phonetic => "sounds-like".into(),
            TermMatch::Typo(d) => format!("typo({d})"),
        }
    }
    /// Score weight: exact dominates, typo decays.
    fn weight(self) -> f64 {
        match self {
            TermMatch::Exact => 1.0,
            TermMatch::Prefix => 0.85,
            TermMatch::Substring => 0.7,
            TermMatch::Initials => 0.6,
            TermMatch::Phonetic => 0.45,
            TermMatch::Typo(1) => 0.55,
            TermMatch::Typo(2) => 0.4,
            TermMatch::Typo(_) => 0.3,
        }
    }
    fn rank(self) -> u8 {
        match self {
            TermMatch::Exact => 0,
            TermMatch::Prefix => 1,
            TermMatch::Substring => 2,
            TermMatch::Initials => 3,
            TermMatch::Phonetic => 4,
            TermMatch::Typo(_) => 5,
        }
    }
}

/// Classify `term` against one lowercased `token`.
/// Both are expected lowercased by the caller.
pub fn classify_term(term: &str, token: &str) -> Option<TermMatch> {
    if term.is_empty() || token.is_empty() {
        return None;
    }
    if token == term {
        return Some(TermMatch::Exact);
    }
    if token.starts_with(term) {
        return Some(TermMatch::Prefix);
    }
    if token.contains(term) {
        return Some(TermMatch::Substring);
    }
    let budget = edit_budget(term.chars().count());
    if budget > 0 {
        if let Some(distance) = damerau_levenshtein(term, token, budget) {
            if distance > 0 {
                return Some(TermMatch::Typo(distance));
            }
        }
        // Phonetic only when spelling is already close in
        // length, to avoid "cat" ~ "dog"-grade noise via
        // shared codes on short words.
        if term.chars().count() >= 4
            && term.len().abs_diff(token.len()) <= 2
            && !soundex(term).is_empty()
            && soundex(term) == soundex(token)
        {
            return Some(TermMatch::Phonetic);
        }
    }
    None
}

/// Token with its byte span in the source text.
struct Token {
    lower: String,
    start: usize,
    end: usize,
}

fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if c.is_alphanumeric() || c == '_' || c == '-' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            tokens.push(Token {
                lower: text[s..i].to_lowercase(),
                start: s,
                end: i,
            });
            if tokens.len() >= MAX_FUZZY_TOKENS {
                return tokens;
            }
        }
    }
    if let Some(s) = start {
        if tokens.len() < MAX_FUZZY_TOKENS {
            tokens.push(Token {
                lower: text[s..].to_lowercase(),
                start: s,
                end: text.len(),
            });
        }
    }
    tokens
}

/// Initials of a token sequence ("new york city" -> "nyc").
fn initials(tokens: &[Token]) -> String {
    tokens
        .iter()
        .filter_map(|t| t.lower.chars().next())
        .take(32)
        .collect()
}

/// One fuzzy hit. Reasons name caller terms; spans are
/// byte offsets into the entry text (non-sensitive only,
/// since sensitive entries never produce hits).
#[derive(Clone, Debug, PartialEq)]
pub struct FuzzyHit {
    pub id: u64,
    pub score: f64,
    /// (query term, how it matched) per matched term.
    pub matches: Vec<(String, TermMatch)>,
    /// Highlight byte ranges, sorted, non-overlapping.
    pub spans: Vec<(usize, usize)>,
    pub pinned: bool,
}

/// Search report with diagnostics.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FuzzyReport {
    pub hits: Vec<FuzzyHit>,
    /// Non-sensitive entries scanned (sensitive entries
    /// are not counted).
    pub scanned: usize,
    /// Query terms that matched nothing anywhere.
    pub unmatched_terms: Vec<String>,
    /// Query terms that matched only fuzzily (no exact /
    /// prefix / substring hit in any entry).
    pub fuzzy_only_terms: Vec<String>,
    pub truncated: bool,
}

impl FuzzyReport {
    pub fn summary(&self) -> String {
        format!(
            "{} hit(s) over {} scanned{}",
            self.hits.len(),
            self.scanned,
            if self.unmatched_terms.is_empty() {
                String::new()
            } else {
                format!(", unmatched: {}", self.unmatched_terms.join(", "))
            }
        )
    }
}

fn query_terms(query: &str) -> Result<Vec<String>, String> {
    if query.len() > MAX_FUZZY_QUERY_BYTES {
        return Err(format!(
            "query is {} bytes; the limit is {MAX_FUZZY_QUERY_BYTES}",
            query.len()
        ));
    }
    // A sensitive query is refused, never echoed back in
    // unmatched terms or suggestions (as in query and
    // ranksearch).
    if looks_sensitive(query) {
        return Err("sensitive query is refused".into());
    }
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    // Refuse overlong queries rather than silently
    // dropping terms: AND semantics would widen and a
    // hit could be reported for a query that was never
    // actually run.
    if terms.len() > MAX_FUZZY_TERMS {
        return Err(format!("query has more than {MAX_FUZZY_TERMS} terms"));
    }
    if terms.is_empty() {
        return Err("query has no terms".into());
    }
    Ok(terms)
}

/// Typo-tolerant search over non-sensitive entries.
/// Every query term must match somewhere in an entry
/// (AND semantics, like the model grammar); score is
/// the mean term weight with a small pin/copy boost.
pub fn fuzzy_search(history: &History, query: &str, limit: usize) -> Result<FuzzyReport, String> {
    let terms = query_terms(query)?;
    if limit == 0 {
        return Err("limit must be at least 1".into());
    }
    let limit = limit.min(MAX_FUZZY_HITS);
    let mut report = FuzzyReport::default();
    let mut term_matched = vec![false; terms.len()];
    let mut term_matched_strong = vec![false; terms.len()];
    let mut scan_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_FUZZY_ENTRIES) {
        if entry.text.len() > MAX_ENTRY_BYTES
            || scan_bytes.saturating_add(entry.text.len()) > MAX_FUZZY_SCAN_BYTES
        {
            report.truncated = true;
            if entry.text.len() <= MAX_ENTRY_BYTES {
                break;
            }
            continue;
        }
        scan_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        report.scanned += 1;
        // Initials come from the full token sequence
        // (explain_fuzzy does the same); deduping first
        // made search and explain disagree whenever a
        // token repeated.
        let mut tokens = tokenize(&entry.text);
        let entry_initials = initials(&tokens);
        // Dedupe tokens before classification: repeated
        // tokens must not multiply edit-distance work.
        {
            let mut seen = std::collections::HashSet::new();
            tokens.retain(|t| seen.insert(t.lower.clone()));
        }
        let mut matches: Vec<(String, TermMatch)> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut total = 0.0f64;
        let mut all_matched = true;
        for (ti, term) in terms.iter().enumerate() {
            let mut best: Option<(TermMatch, usize, usize)> = None;
            for token in &tokens {
                if let Some(kind) = classify_term(term, &token.lower) {
                    let better = match &best {
                        None => true,
                        Some((existing, _, _)) => kind.rank() < existing.rank(),
                    };
                    if better {
                        best = Some((kind, token.start, token.end));
                        if kind == TermMatch::Exact {
                            break;
                        }
                    }
                }
            }
            // Initials/acronym match across the whole entry.
            if best.is_none() && term.chars().count() >= 2 && entry_initials.starts_with(term) {
                best = Some((TermMatch::Initials, 0, 0));
            }
            match best {
                Some((kind, start, end)) => {
                    term_matched[ti] = true;
                    if matches!(
                        kind,
                        TermMatch::Exact | TermMatch::Prefix | TermMatch::Substring
                    ) {
                        term_matched_strong[ti] = true;
                    }
                    total += kind.weight();
                    matches.push((term.clone(), kind));
                    if end > start {
                        spans.push((start, end));
                    }
                }
                None => {
                    all_matched = false;
                    // Keep scanning other terms for the
                    // diagnostics, but this entry is out.
                }
            }
        }
        if all_matched {
            spans.sort_unstable();
            spans.dedup();
            let mut score = total / terms.len() as f64;
            if entry.pinned {
                score += 0.05;
            }
            score += (entry.copy_count.min(20) as f64) * 0.002;
            report.hits.push(FuzzyHit {
                id: entry.id,
                score,
                matches,
                spans,
                pinned: entry.pinned,
            });
        }
    }
    if history.entries.len() > MAX_FUZZY_ENTRIES {
        report.truncated = true;
    }
    for (ti, term) in terms.iter().enumerate() {
        if !term_matched[ti] {
            report.unmatched_terms.push(term.clone());
        } else if !term_matched_strong[ti] {
            report.fuzzy_only_terms.push(term.clone());
        }
    }
    report.hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.id.cmp(&b.id))
    });
    if report.hits.len() > limit {
        report.hits.truncate(limit);
        report.truncated = true;
    }
    Ok(report)
}

/// One "did you mean" suggestion: a vocabulary word from
/// non-sensitive entries close to a query term.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub term: String,
    pub suggestion: String,
    pub distance: usize,
    /// Entries containing the suggested word.
    pub entries: usize,
}

/// Suggest corrections for query terms that match
/// nothing exactly. Vocabulary comes only from
/// non-sensitive entries; sensitive words cannot leak.
pub fn suggest_terms(history: &History, query: &str) -> Result<Vec<Suggestion>, String> {
    let terms = query_terms(query)?;
    // Vocabulary: word -> entry count.
    let mut vocab: HashMap<String, usize> = HashMap::new();
    let mut scan_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_FUZZY_ENTRIES) {
        if entry.text.len() > MAX_ENTRY_BYTES {
            continue;
        }
        if scan_bytes.saturating_add(entry.text.len()) > MAX_FUZZY_SCAN_BYTES {
            break;
        }
        scan_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        let mut seen: Vec<String> = Vec::new();
        for token in tokenize(&entry.text) {
            if token.lower.chars().count() >= 3
                && token.lower.chars().count() <= MAX_FUZZY_TOKEN_CHARS
                && !seen.contains(&token.lower)
            {
                seen.push(token.lower);
            }
            if seen.len() >= MAX_FUZZY_TOKENS {
                break;
            }
        }
        for word in seen {
            *vocab.entry(word).or_insert(0) += 1;
            if vocab.len() > 50_000 {
                break;
            }
        }
    }
    let mut suggestions = Vec::new();
    for term in &terms {
        if vocab.contains_key(term) {
            continue; // spelled right; nothing to suggest
        }
        let budget = edit_budget(term.chars().count()).max(1);
        let mut candidates: Vec<(usize, usize, String)> = Vec::new();
        for (word, count) in &vocab {
            if let Some(distance) = damerau_levenshtein(term, word, budget) {
                if distance > 0 {
                    candidates.push((distance, *count, word.clone()));
                }
            } else if term.chars().count() >= 4
                && soundex(term) == soundex(word)
                && !soundex(term).is_empty()
            {
                candidates.push((budget + 1, *count, word.clone()));
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        for (distance, entries, word) in candidates.into_iter().take(3) {
            if suggestions.len() >= MAX_SUGGESTIONS {
                break;
            }
            suggestions.push(Suggestion {
                term: term.clone(),
                suggestion: word,
                distance,
                entries,
            });
        }
    }
    Ok(suggestions)
}

/// Explain one entry against a query (per-term verdicts).
/// Sensitive entries refused.
pub fn explain_fuzzy(
    entry: &Entry,
    query: &str,
) -> Result<Vec<(String, Option<TermMatch>)>, String> {
    if entry.text.len() > MAX_ENTRY_BYTES {
        return Err("entry exceeds the scan byte cap".into());
    }
    if entry.is_sensitive() {
        return Err("sensitive entry refused".into());
    }
    let terms = query_terms(query)?;
    let tokens = tokenize(&entry.text);
    let entry_initials = initials(&tokens);
    Ok(terms
        .into_iter()
        .map(|term| {
            let mut best: Option<TermMatch> = None;
            for token in &tokens {
                if let Some(kind) = classify_term(&term, &token.lower) {
                    if best.is_none_or(|b| kind.rank() < b.rank()) {
                        best = Some(kind);
                    }
                }
            }
            if best.is_none() && term.chars().count() >= 2 && entry_initials.starts_with(&term) {
                best = Some(TermMatch::Initials);
            }
            (term, best)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn history_with(texts: &[&str]) -> History {
        let mut history = History::new(50);
        for (i, text) in texts.iter().enumerate() {
            history.entries.push(Entry {
                id: (i + 1) as u64,
                text: text.to_string(),
                kind: EntryKind::Text,
                pinned: false,
                created_unix: 100 + i as i64,
                source: Source::Manual,
                sensitive: false,
                copy_count: 1,
            });
        }
        history
    }

    #[test]
    fn edit_distance_with_transposition_and_budget() {
        assert_eq!(damerau_levenshtein("form", "from", 1), Some(1));
        assert_eq!(damerau_levenshtein("kitten", "sitting", 3), Some(3));
        assert_eq!(damerau_levenshtein("kitten", "sitting", 2), None);
        assert_eq!(damerau_levenshtein("same", "same", 0), Some(0));
        assert_eq!(damerau_levenshtein("a", "abcdefghij", 3), None);
        assert_eq!(edit_budget(3), 0);
        assert_eq!(edit_budget(5), 1);
        assert_eq!(edit_budget(9), 2);
        assert_eq!(edit_budget(20), 3);
    }

    #[test]
    fn soundex_codes() {
        assert_eq!(soundex("Robert"), "R163");
        assert_eq!(soundex("Rupert"), "R163");
        assert_eq!(soundex("Ashcraft"), "A261");
        assert_eq!(soundex(""), "");
        assert_eq!(soundex("123"), "");
    }

    #[test]
    fn classify_term_kinds() {
        assert_eq!(classify_term("invoice", "invoice"), Some(TermMatch::Exact));
        assert_eq!(classify_term("inv", "invoice"), Some(TermMatch::Prefix));
        assert_eq!(
            classify_term("voice", "invoice"),
            Some(TermMatch::Substring)
        );
        assert_eq!(classify_term("invoce", "invoice"), Some(TermMatch::Typo(1)));
        assert_eq!(classify_term("cat", "dog"), None);
        // Short terms get no typo budget.
        assert_eq!(classify_term("cta", "cat"), None);
    }

    #[test]
    fn search_ranks_exact_over_typo_and_reports_spans() {
        let history = history_with(&[
            "invoice for March services",
            "invoce draft notes",
            "grocery list milk eggs",
        ]);
        let report = fuzzy_search(&history, "invoice", 10).unwrap();
        assert_eq!(report.hits.len(), 2);
        assert_eq!(report.hits[0].id, 1);
        assert_eq!(report.hits[0].matches[0].1, TermMatch::Exact);
        assert_eq!(report.hits[1].matches[0].1, TermMatch::Typo(1));
        assert_eq!(report.hits[0].spans, vec![(0, 7)]);
        assert_eq!(report.scanned, 3);
        assert!(report.unmatched_terms.is_empty());
    }

    #[test]
    fn and_semantics_and_diagnostics() {
        let history = history_with(&["invoice march", "invoice april", "march report"]);
        let report = fuzzy_search(&history, "invoice march", 10).unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].id, 1);
        let report = fuzzy_search(&history, "invoce zzzqq", 10).unwrap();
        assert!(report.hits.is_empty());
        assert_eq!(report.unmatched_terms, vec!["zzzqq"]);
        assert_eq!(report.fuzzy_only_terms, vec!["invoce"]);
    }

    #[test]
    fn initials_match() {
        let history = history_with(&["New York City trip plan"]);
        let report = fuzzy_search(&history, "nyc", 10).unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].matches[0].1, TermMatch::Initials);
    }

    #[test]
    fn suggestions_come_from_vocabulary() {
        let history = history_with(&["invoice march", "invoice april", "receipt total"]);
        let suggestions = suggest_terms(&history, "invoce").unwrap();
        assert_eq!(suggestions[0].suggestion, "invoice");
        assert_eq!(suggestions[0].entries, 2);
        // Correctly spelled terms get no suggestion.
        assert!(suggest_terms(&history, "invoice").unwrap().is_empty());
    }

    #[test]
    fn sensitive_entries_never_searched_or_suggested() {
        let mut history = history_with(&["invoice march"]);
        history.entries.push(Entry {
            id: 99,
            text: "password: hunter2secret invoicing".into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 200,
            source: Source::Manual,
            sensitive: false, // flag cleared; re-detection must catch it
            copy_count: 1,
        });
        // "invoicing" may phonetically match the visible
        // "invoice", but must never hit the secret entry.
        let report = fuzzy_search(&history, "invoicing", 10).unwrap();
        assert!(report.hits.iter().all(|h| h.id != 99), "{report:?}");
        assert_eq!(report.scanned, 1);
        let suggestions = suggest_terms(&history, "invoicng").unwrap();
        assert!(
            suggestions.iter().all(|s| s.suggestion != "invoicing"),
            "{suggestions:?}"
        );
        let secret = &history.entries[1];
        assert!(explain_fuzzy(secret, "invoicing").is_err());
    }

    #[test]
    fn hostile_queries_bounded() {
        let history = history_with(&["invoice"]);
        assert!(fuzzy_search(&history, "", 10).is_err());
        assert!(fuzzy_search(&history, &"x".repeat(MAX_FUZZY_QUERY_BYTES + 1), 10).is_err());
        // Round 15: limit 0 is refused, not clamped to 1.
        assert!(fuzzy_search(&history, "invoice", 0).is_err());
        assert!(damerau_levenshtein(&"a".repeat(500), &"b".repeat(500), 3).is_none());
    }
}
