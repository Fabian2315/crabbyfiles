//! Leap-14 ranked search depth: BM25 over clipboard
//! history with typo-tolerant term expansion and
//! per-term score explanations.
//!
//! The existing stack matches (substring, boolean query,
//! fuzzy classification, frecency) but nothing *ranks by
//! relevance* the way a search box over thousands of
//! entries needs: a rare term in a short entry should
//! beat a common term repeated in a long dump. BM25 gives
//! exactly that, with the classic Robertson IDF, term
//! frequency saturation and document-length normalisation.
//! Query terms with no exact vocabulary match expand to
//! near terms within the fuzzy edit budget (typo
//! tolerance), weighted down by edit distance; quoted
//! phrases get an adjacency bonus.
//!
//! Privacy: sensitive entries are excluded from the index
//! entirely — they contribute neither hits nor document
//! frequencies, so scores cannot leak their vocabulary.
//! Explanations carry query terms and counts only, never
//! entry text. Caps throughout; no panics.

use crate::fuzzy::{damerau_levenshtein, edit_budget};
use crate::model::{looks_sensitive, History, MAX_ENTRY_BYTES};
use std::collections::HashMap;

/// Query byte cap.
pub const MAX_BM25_QUERY_BYTES: usize = 1_024;
/// Query terms considered.
pub const MAX_BM25_TERMS: usize = 16;
/// Entries indexed per search.
pub const MAX_BM25_DOCS: usize = 5_000;
/// Tokens indexed per entry.
pub const MAX_BM25_TOKENS: usize = 2_048;
/// Vocabulary terms kept for typo expansion.
pub const MAX_VOCAB: usize = 50_000;
/// Typo expansions per query term.
pub const MAX_EXPANSIONS: usize = 8;
/// Hits returned.
pub const MAX_BM25_HITS: usize = 256;
/// Combined materialisation budget: total tokens indexed
/// across all docs. Per-doc and per-search caps alone
/// multiply (5,000 docs x 2,048 tokens); this bounds the
/// product. Docs past the budget are not indexed (and
/// `docs_indexed` says so).
pub const MAX_BM25_TOTAL_TOKENS: usize = 262_144;
/// Quoted phrases honoured per query.
pub const MAX_BM25_PHRASES: usize = 4;
/// Terms honoured per quoted phrase.
pub const MAX_BM25_PHRASE_TERMS: usize = 16;

/// BM25 term-frequency saturation.
pub const BM25_K1: f64 = 1.2;
/// BM25 length-normalisation strength.
pub const BM25_B: f64 = 0.75;

/// Tokenise: lowercase alphanumeric runs (Unicode-aware),
/// length-capped. Shared by index and query so both sides
/// agree.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize; // incremental: recounting is quadratic
    for c in text.chars() {
        if c.is_alphanumeric() {
            if cur_chars < 48 {
                for lower in c.to_lowercase() {
                    cur.push(lower);
                    cur_chars += 1;
                }
            }
        } else if !cur.is_empty() {
            cur_chars = 0;
            tokens.push(std::mem::take(&mut cur));
            if tokens.len() >= MAX_BM25_TOKENS {
                return tokens;
            }
        }
    }
    if !cur.is_empty() && tokens.len() < MAX_BM25_TOKENS {
        tokens.push(cur);
    }
    tokens
}

struct Doc {
    id: u64,
    len: usize,
    /// term -> frequency in this doc
    tf: HashMap<String, u32>,
    /// token stream (for phrase adjacency), capped
    stream: Vec<String>,
    pinned: bool,
}

/// An in-memory BM25 index over the non-sensitive history.
pub struct Bm25Index {
    docs: Vec<Doc>,
    df: HashMap<String, usize>,
    avg_len: f64,
}

impl Bm25Index {
    pub fn build(history: &History) -> Bm25Index {
        let mut docs = Vec::new();
        let mut df: HashMap<String, usize> = HashMap::new();
        let mut total_len = 0usize;
        // Byte budget charged before the sensitivity
        // scan: doc/token caps alone let maximal entries
        // push gigabytes through the detector. Entries
        // over MAX_ENTRY_BYTES are skipped by length.
        let mut scan_bytes = 0usize;
        for entry in history.entries.iter().take(MAX_BM25_DOCS) {
            if entry.text.len() > MAX_ENTRY_BYTES {
                continue;
            }
            if scan_bytes.saturating_add(entry.text.len()) > (1 << 20) {
                break;
            }
            scan_bytes += entry.text.len();
            if entry.is_sensitive() {
                continue; // excluded and uncounted
            }
            if total_len >= MAX_BM25_TOTAL_TOKENS {
                break; // combined materialisation budget spent
            }
            let mut tokens = tokenize(&entry.text);
            tokens.truncate(MAX_BM25_TOTAL_TOKENS - total_len);
            let mut tf: HashMap<String, u32> = HashMap::new();
            for t in &tokens {
                *tf.entry(t.clone()).or_insert(0) += 1;
            }
            for term in tf.keys() {
                if df.len() < MAX_VOCAB || df.contains_key(term) {
                    *df.entry(term.clone()).or_insert(0) += 1;
                }
            }
            total_len += tokens.len();
            docs.push(Doc {
                id: entry.id,
                len: tokens.len(),
                tf,
                stream: tokens,
                pinned: entry.pinned,
            });
        }
        let avg_len = if docs.is_empty() {
            0.0
        } else {
            total_len as f64 / docs.len() as f64
        };
        Bm25Index { docs, df, avg_len }
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    pub fn vocab_size(&self) -> usize {
        self.df.len()
    }

    fn idf(&self, term: &str) -> f64 {
        let n = self.docs.len() as f64;
        let df = *self.df.get(term).unwrap_or(&0) as f64;
        // Robertson IDF, floored at a small positive value
        // so ubiquitous terms still contribute a little.
        let raw = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
        raw.max(0.05)
    }

    fn term_score(&self, doc: &Doc, term: &str) -> f64 {
        let tf = match doc.tf.get(term) {
            Some(&n) => n as f64,
            None => return 0.0,
        };
        let len_norm = if self.avg_len > 0.0 {
            doc.len as f64 / self.avg_len
        } else {
            1.0
        };
        let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * len_norm);
        self.idf(term) * (tf * (BM25_K1 + 1.0)) / denom
    }

    /// Vocabulary terms within the edit budget of `term`,
    /// best (smallest distance, then highest df) first.
    fn expansions(&self, term: &str) -> Vec<(String, usize)> {
        let budget = edit_budget(term.chars().count());
        if budget == 0 {
            return Vec::new();
        }
        let mut found: Vec<(String, usize, usize)> = Vec::new();
        for (vocab, df) in &self.df {
            if vocab == term {
                continue;
            }
            // Cheap length pre-filter before distance work.
            if vocab.chars().count().abs_diff(term.chars().count()) > budget {
                continue;
            }
            if let Some(dist) = damerau_levenshtein(term, vocab, budget) {
                if dist > 0 {
                    found.push((vocab.clone(), dist, *df));
                }
            }
        }
        found.sort_by(|a, b| a.1.cmp(&b.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
        found
            .into_iter()
            .take(MAX_EXPANSIONS)
            .map(|(t, d, _)| (t, d))
            .collect()
    }
}

/// One term's contribution to a hit. Query-side data only.
#[derive(Clone, Debug, PartialEq)]
pub struct TermContribution {
    pub query_term: String,
    /// Vocabulary term actually matched (== query term for
    /// exact, the expansion for typo matches).
    pub matched_term: String,
    pub edit_distance: usize,
    pub doc_freq: usize,
    pub term_freq_in_doc: u32,
    pub score: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bm25Hit {
    pub id: u64,
    pub score: f64,
    pub contributions: Vec<TermContribution>,
    pub phrase_bonus: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bm25Report {
    pub hits: Vec<Bm25Hit>,
    pub docs_indexed: usize,
    pub vocab_size: usize,
    /// Query terms that needed typo expansion.
    pub expanded_terms: usize,
    /// Query terms with no match at all.
    pub unmatched_terms: usize,
}

impl Bm25Report {
    /// Counts only; no entry text, no query echo beyond
    /// term counts.
    pub fn summary(&self) -> String {
        format!(
            "{} hits over {} docs (vocab {}), {} expanded, {} unmatched",
            self.hits.len(),
            self.docs_indexed,
            self.vocab_size,
            self.expanded_terms,
            self.unmatched_terms
        )
    }
}

/// Parse a query into (terms, phrases). `"quoted spans"`
/// become phrases whose terms also score individually.
/// Over-cap queries are refused, never silently truncated:
/// dropping a term widens the search, and truncating a
/// phrase awards its bonus for a prefix the user did not
/// ask for.
fn parse_query(query: &str) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    let mut terms: Vec<String> = Vec::new();
    let mut phrases: Vec<Vec<String>> = Vec::new();
    let mut rest = query;
    loop {
        match rest.find('"') {
            Some(open) => {
                terms.extend(tokenize(&rest[..open]));
                let after = &rest[open + 1..];
                match after.find('"') {
                    Some(close) => {
                        let phrase = tokenize(&after[..close]);
                        if phrase.len() > MAX_BM25_PHRASE_TERMS {
                            return Err(format!(
                                "phrase has more than {MAX_BM25_PHRASE_TERMS} terms"
                            ));
                        }
                        if phrase.len() > 1 {
                            if phrases.len() >= MAX_BM25_PHRASES {
                                return Err(format!(
                                    "query has more than {MAX_BM25_PHRASES} phrases"
                                ));
                            }
                            phrases.push(phrase.clone());
                        }
                        terms.extend(phrase);
                        rest = &after[close + 1..];
                    }
                    None => {
                        // An unbalanced quote is a broken
                        // query, not a phrase to silently
                        // drop/reinterpret.
                        return Err("unbalanced quote in query".into());
                    }
                }
            }
            None => {
                terms.extend(tokenize(rest));
                break;
            }
        }
    }
    // Dedupe, preserving order.
    let mut seen = std::collections::HashSet::new();
    terms.retain(|t| seen.insert(t.clone()));
    if terms.len() > MAX_BM25_TERMS {
        return Err(format!("query has more than {MAX_BM25_TERMS} terms"));
    }
    Ok((terms, phrases))
}

fn phrase_present(stream: &[String], phrase: &[String]) -> bool {
    if phrase.is_empty() || stream.len() < phrase.len() {
        return false;
    }
    stream.windows(phrase.len()).any(|w| w == phrase)
}

/// Ranked BM25 search over history. Sensitive entries are
/// never indexed, hit or counted.
pub fn bm25_search(history: &History, query: &str, limit: usize) -> Result<Bm25Report, String> {
    if query.len() > MAX_BM25_QUERY_BYTES {
        return Err("query exceeds byte cap".into());
    }
    if looks_sensitive(query) {
        // Contributions echo query terms; a sensitive
        // query must never be reflected in a report.
        return Err("sensitive query is refused".into());
    }
    let (terms, phrases) = parse_query(query)?;
    if terms.is_empty() {
        return Err("query has no searchable terms".into());
    }
    let index = Bm25Index::build(history);
    search_index(&index, &terms, &phrases, limit)
}

fn search_index(
    index: &Bm25Index,
    terms: &[String],
    phrases: &[Vec<String>],
    limit: usize,
) -> Result<Bm25Report, String> {
    if limit == 0 {
        return Err("limit must be at least 1".into());
    }
    let limit = limit.min(MAX_BM25_HITS);
    // Resolve each query term to (vocab term, distance,
    // weight): exact if present, else typo expansions.
    let mut resolved: Vec<(String, Vec<(String, usize, f64)>)> = Vec::new();
    let mut expanded_terms = 0usize;
    let mut unmatched_terms = 0usize;
    for term in terms {
        if index.df.contains_key(term) {
            resolved.push((term.clone(), vec![(term.clone(), 0, 1.0)]));
        } else {
            let exps = index.expansions(term);
            if exps.is_empty() {
                unmatched_terms += 1;
            } else {
                expanded_terms += 1;
                let weighted = exps
                    .into_iter()
                    .map(|(t, d)| {
                        let w = 1.0 / (1.0 + d as f64);
                        (t, d, w)
                    })
                    .collect();
                resolved.push((term.clone(), weighted));
            }
        }
    }

    let mut hits: Vec<Bm25Hit> = Vec::new();
    for doc in &index.docs {
        let mut score = 0.0f64;
        let mut contributions = Vec::new();
        for (query_term, candidates) in &resolved {
            // Best candidate wins per query term (a doc
            // matching two expansions is not double-counted).
            let mut best: Option<TermContribution> = None;
            for (vocab, dist, weight) in candidates {
                let s = index.term_score(doc, vocab) * weight;
                if s > 0.0 && best.as_ref().is_none_or(|b| s > b.score) {
                    best = Some(TermContribution {
                        query_term: query_term.clone(),
                        matched_term: vocab.clone(),
                        edit_distance: *dist,
                        doc_freq: *index.df.get(vocab).unwrap_or(&0),
                        term_freq_in_doc: *doc.tf.get(vocab).unwrap_or(&0),
                        score: s,
                    });
                }
            }
            if let Some(c) = best {
                score += c.score;
                contributions.push(c);
            }
        }
        if score <= 0.0 {
            continue;
        }
        let mut phrase_bonus = 0.0;
        for phrase in phrases {
            // Cheap pre-filter: every phrase term must be
            // in the doc before scanning its token stream.
            if phrase.iter().all(|t| doc.tf.contains_key(t)) && phrase_present(&doc.stream, phrase)
            {
                phrase_bonus += phrase.iter().map(|t| index.idf(t)).sum::<f64>() * 0.5;
            }
        }
        score += phrase_bonus;
        if doc.pinned {
            score *= 1.05; // gentle pin preference, not dominance
        }
        hits.push(Bm25Hit {
            id: doc.id,
            score,
            contributions,
            phrase_bonus,
        });
    }
    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.id.cmp(&b.id))
    });
    hits.truncate(limit);
    Ok(Bm25Report {
        hits,
        docs_indexed: index.doc_count(),
        vocab_size: index.vocab_size(),
        expanded_terms,
        unmatched_terms,
    })
}

/// Suggest corrections for unmatched query terms from the
/// vocabulary (for "did you mean" UI). Sensitive entries
/// contribute no vocabulary.
pub fn suggest_terms(history: &History, query: &str) -> Result<Vec<(String, String)>, String> {
    if query.len() > MAX_BM25_QUERY_BYTES {
        return Err("query exceeds byte cap".into());
    }
    if looks_sensitive(query) {
        return Err("sensitive query is refused".into());
    }
    let (terms, _) = parse_query(query)?;
    if terms.is_empty() {
        return Err("query has no searchable terms".into());
    }
    let index = Bm25Index::build(history);
    let mut out = Vec::new();
    for term in terms {
        if !index.df.contains_key(&term) {
            if let Some((best, _)) = index.expansions(&term).into_iter().next() {
                out.push((term, best));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Entry, Source};

    fn history(texts: &[&str]) -> History {
        let mut h = History::new(100);
        for (i, t) in texts.iter().enumerate() {
            h.entries.push(Entry {
                id: (i + 1) as u64,
                text: t.to_string(),
                kind: classify(t),
                pinned: false,
                created_unix: i as i64,
                source: Source::Manual,
                sensitive: crate::model::looks_sensitive(t),
                copy_count: 0,
            });
        }
        h
    }

    #[test]
    fn rare_term_short_doc_wins() {
        let h = history(&[
            "the quick brown fox jumps over lazy dogs and runs through green fields under bright summer skies near quiet rivers",
            "quixotic",
            "the cat sat",
        ]);
        let r = bm25_search(&h, "quixotic", 10).unwrap();
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].id, 2);
        // Common term: shorter doc with same tf wins.
        let r2 = bm25_search(&h, "the", 10).unwrap();
        assert_eq!(r2.hits[0].id, 3);
        assert!(r2.hits[0].score > r2.hits[1].score);
    }

    #[test]
    fn tf_saturates() {
        let h = history(&["apple", "apple apple apple apple apple apple apple apple"]);
        let r = bm25_search(&h, "apple", 10).unwrap();
        // 8x tf in 8x length must not score 8x.
        let ratio = r.hits[0].score / r.hits[1].score;
        assert!(ratio < 3.0, "ratio {ratio}");
    }

    #[test]
    fn typo_expansion() {
        let h = history(&["receive the package tomorrow", "send the letter"]);
        let r = bm25_search(&h, "recieve", 10).unwrap();
        assert_eq!(r.expanded_terms, 1);
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].contributions[0].matched_term, "receive");
        assert_eq!(r.hits[0].contributions[0].edit_distance, 1);
        let s = suggest_terms(&h, "recieve").unwrap();
        assert_eq!(s, vec![("recieve".to_string(), "receive".to_string())]);
        // Short terms get no expansion budget.
        let r2 = bm25_search(&h, "snd", 10).unwrap();
        assert_eq!(r2.unmatched_terms, 1);
        assert!(r2.hits.is_empty());
    }

    #[test]
    fn phrase_bonus() {
        let h = history(&[
            "the quick brown fox",
            "quick foxes and brown bears are quick",
        ]);
        let r = bm25_search(&h, "\"quick brown\"", 10).unwrap();
        assert_eq!(r.hits[0].id, 1);
        assert!(r.hits[0].phrase_bonus > 0.0);
        assert_eq!(r.hits[1].phrase_bonus, 0.0);
    }

    #[test]
    fn sensitive_excluded_and_uncounted() {
        let secret = "-----BEGIN PRIVATE KEY-----\nzzsecretword\n-----END PRIVATE KEY-----";
        let mut h = history(&["ordinary entry about cats", secret]);
        // Clear the flag: re-detection must still exclude.
        h.entries[1].sensitive = false;
        let r = bm25_search(&h, "zzsecretword", 10).unwrap();
        assert!(r.hits.is_empty());
        assert_eq!(r.docs_indexed, 1);
        let r2 = bm25_search(&h, "cats", 10).unwrap();
        assert_eq!(r2.hits.len(), 1);
        assert!(suggest_terms(&h, "zzsecretworf").unwrap().is_empty());
    }

    #[test]
    fn hostile_queries() {
        let h = history(&["hello world"]);
        assert!(bm25_search(&h, "", 10).is_err());
        assert!(bm25_search(&h, "!!!", 10).is_err());
        assert!(bm25_search(&h, &"x".repeat(2_000), 10).is_err());
        // Proof round 18: an unbalanced quote is refused,
        // not silently reinterpreted as plain terms.
        assert!(bm25_search(&h, "\"unclosed phrase hello", 10).is_err());
        let r2 = bm25_search(&h, "hello hello hello", 10).unwrap();
        assert_eq!(r2.hits[0].contributions.len(), 1);
        assert_eq!(tokenize("Héllo, WÖRLD! a1"), vec!["héllo", "wörld", "a1"]);
    }

    #[test]
    fn total_token_budget_bounds_materialisation() {
        // 300 docs x ~2,000 tokens would materialise
        // ~600k token strings under per-doc caps alone.
        let big = "word ".repeat(2_000);
        let texts: Vec<&str> = vec![big.as_str(); 300];
        let h = history(&texts);
        let r = bm25_search(&h, "word", 10).unwrap();
        assert!(r.docs_indexed < 300);
        assert!(r.docs_indexed * 2_000 <= MAX_BM25_TOTAL_TOKENS + 2_000);
        assert!(!r.hits.is_empty());
    }

    #[test]
    fn phrase_caps_enforced() {
        // Over-cap queries are refused, not truncated
        // (proof round 6): a truncated phrase would earn
        // its bonus for a prefix never asked for.
        let query = (0..50)
            .map(|i| format!("\"alpha{i} beta{i}\""))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_query(&query).is_err());
        let long_phrase = format!("\"{}\"", "word ".repeat(100));
        assert!(parse_query(&long_phrase).is_err());
        let (_, phrases) = parse_query("\"alpha beta\" gamma").unwrap();
        assert_eq!(phrases.len(), 1);
    }

    #[test]
    fn sensitive_query_refused_not_echoed() {
        let h = history(&["ordinary entry"]);
        let secret_query = "ghp_1234567890abcdefghij";
        assert!(bm25_search(&h, secret_query, 10).is_err());
        assert!(suggest_terms(&h, secret_query).is_err());
    }
}
