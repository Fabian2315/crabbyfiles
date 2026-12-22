//! Search Leap-3: query explanation, result grouping/facets,
//! bounded pagination, and typo-correction suggestions.
//!
//! Pure model code shared by the overlay and the agent API:
//! it explains *how* a query will be interpreted (scope,
//! tokens, phrases, negations, `key:value` operators) without
//! running it, groups an already-ranked result list into
//! category sections with facet counts for filter chips,
//! pages through results with an honest total, and suggests
//! corrections for a query that matched nothing, drawn only
//! from candidate titles the caller already holds (never
//! invented words, never a network dictionary).
//!
//! Honest limits: suggestions are edit-distance over title
//! words, so they fix typos, not synonyms; grouping preserves
//! the engine's ranking inside each section and does not
//! re-rank; the agent facade wires these helpers behind
//! `AgentApi::explain_query` (permission-filtered suggestion
//! vocabulary), and the overlay renders them as
//! query-understanding chips (`overlay_chips`).

use crate::model::{parse_query, tokenize_query, Category, QueryToken, ScoredItem};
use crate::unit_convert;

/// Caps so a hostile query or result list cannot turn one
/// keystroke into unbounded work.
pub const MAX_SUGGESTION_CANDIDATES: usize = 4_000;
pub const MAX_SUGGESTION_WORD_CHARS: usize = 48;
pub const MAX_SUGGESTIONS: usize = 8;
pub const MAX_PAGE_SIZE: usize = 200;

/// How a raw query will be interpreted, for UI hints
/// ("Searching Files for …", operator chips) and for the
/// agent API to echo back what it understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryExplanation {
    /// Category scope from a prefix (`file:`, `>`, `=`), if any.
    pub scope: Option<Category>,
    /// Text actually searched, scope prefix stripped.
    pub text: String,
    /// Positive bare-word tokens (AND semantics).
    pub terms: Vec<String>,
    /// Positive quoted phrases, matched as units.
    pub phrases: Vec<String>,
    /// Negated tokens/phrases that exclude matches.
    pub exclusions: Vec<String>,
    /// `key:value` operator tokens (e.g. `ext:pdf`), lowercased key.
    pub operators: Vec<(String, String)>,
    /// True when nothing positive remains (empty or only
    /// negations): the engine answers with recents/suggestions.
    pub is_browse: bool,
    /// Set when the query parses completely as a unit
    /// conversion (`5 km in miles`): the quick-answer line the
    /// overlay will offer. Currency/cross-dimension stay None.
    pub conversion: Option<String>,
}

fn is_operator(token: &QueryToken) -> Option<(String, String)> {
    if token.phrase || token.negated {
        return None;
    }
    let (key, value) = token.text.split_once(':')?;
    if key.is_empty()
        || value.is_empty()
        || !key.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
    {
        return None;
    }
    Some((key.to_ascii_lowercase(), value.to_string()))
}

/// Explain a raw query exactly as [`crate::model::Engine`]
/// parses it: same scope prefixes, same tokenizer.
pub fn explain_query(raw: &str) -> QueryExplanation {
    let parsed = parse_query(raw);
    let tokens = tokenize_query(&parsed.text);
    let mut terms = Vec::new();
    let mut phrases = Vec::new();
    let mut exclusions = Vec::new();
    let mut operators = Vec::new();
    for token in &tokens {
        if token.negated {
            exclusions.push(token.text.clone());
        } else if let Some(op) = is_operator(token) {
            operators.push(op);
        } else if token.phrase {
            phrases.push(token.text.clone());
        } else {
            terms.push(token.text.clone());
        }
    }
    let is_browse = terms.is_empty() && phrases.is_empty() && operators.is_empty();
    // A conversion quick-answer is only offered unscoped or
    // calculator-scoped: inside `file:`/`app:` scope the same
    // text is a scoped search, not a unit question.
    let conversion = if matches!(parsed.scope, None | Some(Category::Calculator)) {
        unit_convert::parse_conversion(&parsed.text).map(|c| c.answer_line())
    } else {
        None
    };
    QueryExplanation {
        scope: parsed.scope,
        text: parsed.text,
        terms,
        phrases,
        exclusions,
        operators,
        is_browse,
        conversion,
    }
}

impl QueryExplanation {
    /// One-line human summary, e.g.
    /// `Files · terms: report, q3 · excluding: draft · ext=pdf`.
    pub fn summary(&self) -> String {
        // Echoed query text is rendered/announced: strip
        // control and format/bidi spoofing characters.
        let clean = |s: &str| -> String {
            s.chars()
                .filter(|c| !c.is_control() && !crate::model::is_format_char(*c))
                .collect()
        };
        let clean_list = |v: &[String]| -> Vec<String> { v.iter().map(|s| clean(s)).collect() };
        let mut parts: Vec<String> = Vec::new();
        parts.push(match self.scope {
            Some(cat) => cat.label().to_string(),
            None => "All categories".to_string(),
        });
        if self.is_browse {
            parts.push("browse (recents first)".to_string());
        }
        if !self.terms.is_empty() {
            parts.push(format!("terms: {}", clean_list(&self.terms).join(", ")));
        }
        if !self.phrases.is_empty() {
            parts.push(format!("phrases: {}", clean_list(&self.phrases).join(", ")));
        }
        if !self.exclusions.is_empty() {
            parts.push(format!(
                "excluding: {}",
                clean_list(&self.exclusions).join(", ")
            ));
        }
        for (key, value) in &self.operators {
            parts.push(format!("{}={}", clean(key), clean(value)));
        }
        if let Some(answer) = &self.conversion {
            parts.push(format!("conversion: {answer}"));
        }
        parts.join(" · ")
    }
}

/// One category section of a grouped result list. Items keep
/// the engine's ranked order inside the section.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultGroup {
    pub category: Category,
    pub items: Vec<ScoredItem>,
}

impl ResultGroup {
    pub fn label(&self) -> &'static str {
        self.category.label()
    }
    /// Best (first, since ranked) score in the section.
    pub fn top_score(&self) -> Option<i32> {
        self.items.first().map(|i| i.score)
    }
}

/// Group ranked results by category. Sections are ordered by
/// their best item's score (so the section containing the
/// overall top hit leads), ties broken by category order in
/// [`Category::ALL`]. Empty sections are omitted.
pub fn group_results(results: Vec<ScoredItem>) -> Vec<ResultGroup> {
    let mut groups: Vec<ResultGroup> = Vec::new();
    for item in results {
        match groups.iter_mut().find(|g| g.category == item.item.category) {
            Some(group) => group.items.push(item),
            None => groups.push(ResultGroup {
                category: item.item.category,
                items: vec![item],
            }),
        }
    }
    groups.sort_by(|a, b| {
        b.top_score().cmp(&a.top_score()).then_with(|| {
            let rank = |c: Category| {
                Category::ALL
                    .iter()
                    .position(|x| *x == c)
                    .unwrap_or(usize::MAX)
            };
            rank(a.category).cmp(&rank(b.category))
        })
    });
    groups
}

/// Facet counts for filter chips: every category with its
/// result count, in [`Category::ALL`] order, zeros included
/// so chips can render disabled instead of disappearing.
pub fn facet_counts(results: &[ScoredItem]) -> Vec<(Category, usize)> {
    Category::ALL
        .iter()
        .map(|cat| {
            (
                *cat,
                results.iter().filter(|r| r.item.category == *cat).count(),
            )
        })
        .collect()
}

/// One page of results with the honest total, for agent/API
/// consumers that cannot take the whole ranked list.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultPage {
    pub items: Vec<ScoredItem>,
    pub total: usize,
    pub offset: usize,
    /// Offset of the next page, `None` when exhausted.
    pub next_offset: Option<usize>,
}

/// Page through ranked results. `page_size` is clamped to
/// `1..=MAX_PAGE_SIZE`; an offset past the end yields an
/// empty page with the true total, never a panic or wrap.
pub fn page_results(results: &[ScoredItem], offset: usize, page_size: usize) -> ResultPage {
    let total = results.len();
    let size = page_size.clamp(1, MAX_PAGE_SIZE);
    let start = offset.min(total);
    let end = start.saturating_add(size).min(total);
    ResultPage {
        items: results[start..end].to_vec(),
        total,
        offset: start,
        next_offset: if end < total { Some(end) } else { None },
    }
}

/// Bounded Levenshtein distance: returns `None` as soon as
/// the distance provably exceeds `max`, so long words stay
/// cheap. Operates on chars, case-insensitively.
fn edit_distance_at_most(a: &str, b: &str, max: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().flat_map(|c| c.to_lowercase()).collect();
    let b: Vec<char> = b.chars().flat_map(|c| c.to_lowercase()).collect();
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur: Vec<usize> = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            row_min = row_min.min(cur[j]);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let dist = prev[b.len()];
    (dist <= max).then_some(dist)
}

/// A suggested corrected query, with the word it fixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    /// Full corrected query text, ready to re-run.
    pub query: String,
    /// The mistyped term as typed.
    pub mistyped: String,
    /// The candidate word it was corrected to.
    pub correction: String,
    pub distance: usize,
}

/// Suggest typo corrections for the positive terms of a
/// query, drawn from words in `candidate_titles` (the titles
/// the caller already holds, e.g. provider catalogs). A term
/// that already appears verbatim in some title is left alone.
/// Short terms (<4 chars) are never "corrected" — too many
/// false friends. At most [`MAX_SUGGESTIONS`] suggestions,
/// closest first, duplicates removed.
pub fn suggest_corrections(raw_query: &str, candidate_titles: &[&str]) -> Vec<Suggestion> {
    let explanation = explain_query(raw_query);
    // Vocabulary: distinct title words, bounded in titles
    // scanned, chars scanned per title, and distinct words
    // kept — one huge title must not turn a keystroke into
    // unbounded vocabulary harvesting (dedup is hashed, not
    // the old quadratic scan).
    const MAX_VOCAB_WORDS: usize = 4_096;
    const MAX_TITLE_SCAN_CHARS: usize = 4_096;
    let mut vocab: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    'titles: for title in candidate_titles.iter().take(MAX_SUGGESTION_CANDIDATES) {
        let scanned: String = title.chars().take(MAX_TITLE_SCAN_CHARS).collect();
        for word in scanned.split(|c: char| !c.is_alphanumeric()) {
            let n = word.chars().count();
            if (3..=MAX_SUGGESTION_WORD_CHARS).contains(&n)
                && seen.insert(word.to_ascii_lowercase())
            {
                vocab.push(word.to_string());
                if vocab.len() >= MAX_VOCAB_WORDS {
                    break 'titles;
                }
            }
        }
    }
    let mut out: Vec<Suggestion> = Vec::new();
    for term in &explanation.terms {
        let term_len = term.chars().count();
        if term_len < 4 || term_len > MAX_SUGGESTION_WORD_CHARS {
            continue;
        }
        if vocab.iter().any(|w| w.eq_ignore_ascii_case(term)) {
            continue; // spelled as some real title spells it
        }
        // Allow 1 edit for short words, 2 for longer ones
        // (a transposition like reprot/report costs 2).
        let max_dist = if term_len >= 6 { 2 } else { 1 };
        let mut best: Vec<(usize, &String)> = vocab
            .iter()
            .filter_map(|w| edit_distance_at_most(term, w, max_dist).map(|d| (d, w)))
            .filter(|(d, _)| *d > 0)
            .collect();
        best.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase()))
        });
        for (distance, correction) in best.into_iter().take(3) {
            // Rebuild from the original tokens in order, with
            // this one term replaced: scope, operators
            // (`ext:pdf`), phrases and negated phrases all
            // survive — dropping an operator silently widened
            // the corrected search.
            // An escaped scope (`\app:notes reprot`) must keep
            // its backslash, or re-running the correction
            // would scope the search the user escaped from.
            let trimmed = raw_query.trim_start();
            let escaped_scope = explanation.scope.is_none()
                && trimmed
                    .strip_prefix('\\')
                    .is_some_and(|rest| parse_query(rest).scope.is_some());
            let prefix = if escaped_scope {
                "\\"
            } else {
                match explanation.scope {
                    Some(cat) if cat != Category::Calculator => cat.prefix(),
                    _ => "",
                }
            };
            let quote = |text: &str| -> String {
                format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
            };
            let parts: Vec<String> = tokenize_query(&explanation.text)
                .iter()
                .map(|tok| {
                    let body = if tok.phrase {
                        quote(&tok.text)
                    } else if !tok.negated && is_operator(tok).is_none() && tok.text == *term {
                        correction.clone()
                    } else {
                        tok.text.clone()
                    };
                    if tok.negated {
                        format!("-{body}")
                    } else {
                        body
                    }
                })
                .collect();
            let query = format!("{prefix}{}", parts.join(" "));
            let suggestion = Suggestion {
                query,
                mistyped: term.clone(),
                correction: correction.clone(),
                distance,
            };
            if !out.contains(&suggestion) {
                out.push(suggestion);
            }
        }
    }
    out.sort_by(|a, b| {
        a.distance
            .cmp(&b.distance)
            .then_with(|| a.query.to_lowercase().cmp(&b.query.to_lowercase()))
    });
    out.truncate(MAX_SUGGESTIONS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemAction, Preview, SearchItem, SourceStatus};

    fn scored(id: &str, title: &str, category: Category, score: i32) -> ScoredItem {
        ScoredItem {
            item: SearchItem {
                id: id.to_string(),
                title: title.to_string(),
                subtitle: String::new(),
                category,
                keywords: Vec::new(),
                provider: "test".to_string(),
                status: SourceStatus::Live,
                action: ItemAction::Info,
                preview: Preview {
                    heading: title.to_string(),
                    body: Vec::new(),
                    meta: Vec::new(),
                },
                sensitive: false,
                rank_hint: None,
            },
            score,
            matched: Vec::new(),
            uses: 0,
            last_used_unix: 0,
        }
    }

    #[test]
    fn explain_scoped_query_with_phrase_exclusion_operator() {
        let e = explain_query("file:report \"q3 final\" -draft ext:pdf");
        assert_eq!(e.scope, Some(Category::File));
        assert_eq!(e.terms, vec!["report"]);
        assert_eq!(e.phrases, vec!["q3 final"]);
        assert_eq!(e.exclusions, vec!["draft"]);
        assert_eq!(e.operators, vec![("ext".to_string(), "pdf".to_string())]);
        assert!(!e.is_browse);
        assert!(e.summary().contains("Files"));
        assert!(e.summary().contains("ext=pdf"));
    }

    #[test]
    fn explain_browse_and_action_and_calc_scopes() {
        assert!(explain_query("").is_browse);
        assert!(explain_query("-draft").is_browse);
        assert_eq!(explain_query(">theme").scope, Some(Category::Action));
        assert_eq!(explain_query("=2+2").scope, Some(Category::Calculator));
        assert_eq!(explain_query("terminal").scope, None);
    }

    #[test]
    fn explain_escaped_scope_is_literal_term() {
        let e = explain_query("\\app:notes");
        assert_eq!(e.scope, None);
    }

    #[test]
    fn operator_requires_alpha_key_and_value() {
        let e = explain_query("12:30 a: :b path:/tmp/x");
        assert_eq!(
            e.operators,
            vec![("path".to_string(), "/tmp/x".to_string())]
        );
        assert!(e.terms.contains(&"12:30".to_string()));
    }

    #[test]
    fn group_orders_sections_by_top_score_and_keeps_rank() {
        let groups = group_results(vec![
            scored("f1", "report.pdf", Category::File, 500),
            scored("a1", "Reports", Category::App, 900),
            scored("f2", "report2.pdf", Category::File, 400),
            scored("s1", "Report settings", Category::Setting, 100),
        ]);
        let cats: Vec<Category> = groups.iter().map(|g| g.category).collect();
        assert_eq!(cats, vec![Category::App, Category::File, Category::Setting]);
        assert_eq!(groups[1].items.len(), 2);
        assert_eq!(groups[1].items[0].item.id, "f1");
        assert_eq!(groups[0].top_score(), Some(900));
        assert!(group_results(Vec::new()).is_empty());
    }

    #[test]
    fn facet_counts_include_zero_categories() {
        let results = vec![
            scored("a1", "A", Category::App, 1),
            scored("a2", "B", Category::App, 1),
            scored("f1", "C", Category::File, 1),
        ];
        let facets = facet_counts(&results);
        assert_eq!(facets.len(), Category::ALL.len());
        assert_eq!(facets[0], (Category::App, 2));
        assert_eq!(facets[1], (Category::File, 1));
        assert_eq!(facets[5], (Category::Clipboard, 0));
    }

    #[test]
    fn paging_is_bounded_and_honest() {
        let results: Vec<ScoredItem> = (0..5)
            .map(|i| scored(&format!("i{i}"), "T", Category::File, 100 - i))
            .collect();
        let page = page_results(&results, 0, 2);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total, 5);
        assert_eq!(page.next_offset, Some(2));
        let last = page_results(&results, 4, 2);
        assert_eq!(last.items.len(), 1);
        assert_eq!(last.next_offset, None);
        let past = page_results(&results, 999, 2);
        assert!(past.items.is_empty());
        assert_eq!(past.total, 5);
        assert_eq!(past.offset, 5);
        // Zero/huge page sizes clamp, never panic.
        assert_eq!(page_results(&results, 0, 0).items.len(), 1);
        assert_eq!(page_results(&results, 0, usize::MAX).items.len(), 5);
    }

    #[test]
    fn suggestions_fix_typo_from_candidate_titles_only() {
        let titles = ["Terminal", "Text Editor", "Quarterly report.pdf"];
        let s = suggest_corrections("terminl", &titles);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].correction, "Terminal");
        assert_eq!(s[0].query, "Terminal");
        assert_eq!(s[0].distance, 1);
    }

    #[test]
    fn suggestions_leave_correct_and_short_terms_alone() {
        let titles = ["Terminal", "Cat"];
        assert!(suggest_corrections("terminal", &titles).is_empty());
        assert!(suggest_corrections("cta", &titles).is_empty());
        assert!(suggest_corrections("", &titles).is_empty());
    }

    #[test]
    fn suggestions_preserve_scope_phrases_exclusions() {
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("file:reprot \"q3\" -draft", &titles);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].query, "file:report \"q3\" -draft");
    }

    #[test]
    fn edit_distance_is_bounded_and_case_insensitive() {
        assert_eq!(edit_distance_at_most("Report", "report", 1), Some(0));
        assert_eq!(edit_distance_at_most("reprot", "report", 2), Some(2));
        assert_eq!(edit_distance_at_most("aaaa", "bbbb", 2), None);
        assert_eq!(edit_distance_at_most("a", "abcdefghij", 2), None);
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_suggestions_preserve_operators_and_negated_phrases() {
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("file:reprot ext:pdf -\"draft final\"", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "file:report ext:pdf -\"draft final\"");
        // A phrase containing a quote round-trips escaped.
        let s = suggest_corrections("reprot \"say \\\"hi\\\" now\"", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "report \"say \\\"hi\\\" now\"");
        // Summary must not echo bidi/control spoofing from terms.
        let e = explain_query("rep\u{202e}ort\u{7}");
        assert!(!e.summary().contains('\u{202e}'));
        assert!(!e.summary().contains('\u{7}'));
        // Vocabulary scan is bounded: a correction buried past
        // the scan cap in one huge title is not harvested.
        let mut huge = String::new();
        for i in 0..20_000 {
            huge.push_str(&format!("word{i} "));
        }
        huge.push_str("report");
        assert!(suggest_corrections("reprot", &[&huge]).is_empty());
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_suggestion_keeps_escape_and_scoped_conversion() {
        // A corrected query must not lose the scope escape:
        // re-running it would scope to Apps instead of
        // searching the literal text.
        let titles = ["Quarterly report.pdf"];
        let s = suggest_corrections("\\app:notes reprot", &titles);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].query, "\\app:notes report");
        // A conversion is only offered unscoped / calc-scoped;
        // inside Files scope the text is a file search.
        assert!(explain_query("5 km in miles").conversion.is_some());
        assert!(explain_query("file:5 km in miles").conversion.is_none());
        assert!(explain_query("app:5 km in miles").conversion.is_none());
    }
}
