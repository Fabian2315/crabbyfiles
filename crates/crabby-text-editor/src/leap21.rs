//! Leap-21: information-retrieval and text-mining depth.
//!
//! Six self-contained engines that earlier leaps did not cover
//! (Myers/patience/histogram diff and three-way merge live in
//! `diff`/`patience`/`histogram`/`merge3`; SymSpell/BK-tree spell
//! indexes live in `leap15`):
//!
//! 1. TF-IDF + BM25 inverted-index search with field weighting,
//!    phrase/must/must-not query syntax, score explanations and
//!    char-boundary-safe snippets.
//! 2. Multinomial and Bernoulli naive-Bayes text classification
//!    with Laplace smoothing, feature explanations and an
//!    evaluation report (accuracy, confusion, precision/recall/F1).
//! 3. Character n-gram language identification (Cavnar-Trenkle
//!    rank-order profiles), trainable plus a small built-in set,
//!    and a Unicode script histogram.
//! 4. TextRank extractive summarization (sentence graph +
//!    PageRank, optional MMR diversification) and TextRank
//!    keyword extraction over a word co-occurrence graph.
//! 5. RAKE keyphrase extraction.
//! 6. Deterministic k-means clustering of documents over TF-IDF
//!    vectors (seeded k-means++), plus cosine/Jaccard text
//!    similarity helpers.
//!
//! Hostile-input rules, matching the rest of the crate: every
//! input is size-capped before work is charged against it, token /
//! document / class / sentence / iteration counts are capped,
//! arithmetic on counts is checked or saturating, float parameters
//! must be finite and in range, slicing only ever happens on char
//! boundaries, and outputs are deterministic (ordered maps and
//! explicit tie-breaks everywhere; no hash-map iteration order can
//! leak into a result).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Most bytes one Leap-21 text input may carry by default.
pub const MAX_LEAP21_BYTES: usize = 1024 * 1024;
/// Most bytes one rendered output (snippet, summary) may carry.
pub const MAX_LEAP21_OUTPUT: usize = 4 * 1024 * 1024;
/// Most documents in one index / clustering / training set.
pub const MAX_LEAP21_DOCS: usize = 4_096;
/// Aggregate title+body bytes one index build retains
/// (proof18: per-document caps alone allowed gigabytes).
pub const MAX_LEAP21_CORPUS_BYTES: usize = 16 * 1024 * 1024;
/// Most tokens in one document.
pub const MAX_LEAP21_TOKENS_PER_DOC: usize = 20_000;
/// Most tokens across a whole corpus operation.
pub const MAX_LEAP21_TOTAL_TOKENS: usize = 500_000;
/// Most distinct terms in one vocabulary.
pub const MAX_LEAP21_VOCAB: usize = 100_000;
/// Most classes in one classifier / languages in one identifier.
pub const MAX_LEAP21_CLASSES: usize = 256;
/// Most sentences fed to the summarizer.
pub const MAX_LEAP21_SENTENCES: usize = 2_000;
/// Most iterations any iterative solver here will run.
pub const MAX_LEAP21_ITERATIONS: usize = 1_000;
/// Most results any ranked list here will return.
pub const MAX_LEAP21_RESULTS: usize = 1_000;
/// Longest label / document id, in chars.
pub const MAX_LEAP21_LABEL_CHARS: usize = 256;

/// A Leap-21 error with a byte offset where one is meaningful
/// (`usize::MAX` when it is not).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leap21Error {
    pub offset: usize,
    pub message: String,
}

impl Leap21Error {
    fn at(offset: usize, message: impl Into<String>) -> Self {
        Leap21Error {
            offset,
            message: message.into(),
        }
    }
    fn plain(message: impl Into<String>) -> Self {
        Leap21Error::at(usize::MAX, message)
    }
}

impl fmt::Display for Leap21Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.offset == usize::MAX {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at byte {})", self.message, self.offset)
        }
    }
}

impl std::error::Error for Leap21Error {}

type Res<T> = Result<T, Leap21Error>;

fn err(message: impl Into<String>) -> Leap21Error {
    Leap21Error::plain(message)
}

fn reject_if(cond: bool, message: impl Into<String>) -> Res<()> {
    if cond {
        Err(err(message))
    } else {
        Ok(())
    }
}

fn check_text(text: &str, what: &str) -> Res<()> {
    reject_if(
        text.len() > MAX_LEAP21_BYTES,
        format!("{what} exceeds {MAX_LEAP21_BYTES} bytes"),
    )
}

fn check_finite(value: f64, what: &str) -> Res<()> {
    reject_if(!value.is_finite(), format!("{what} must be finite"))
}

fn check_range(value: f64, lo: f64, hi: f64, what: &str) -> Res<()> {
    check_finite(value, what)?;
    reject_if(
        value < lo || value > hi,
        format!("{what} must be within [{lo}, {hi}]"),
    )
}

fn check_label(label: &str, what: &str) -> Res<()> {
    reject_if(label.is_empty(), format!("{what} must not be empty"))?;
    reject_if(
        label.chars().count() > MAX_LEAP21_LABEL_CHARS,
        format!("{what} exceeds {MAX_LEAP21_LABEL_CHARS} chars"),
    )?;
    reject_if(
        label.chars().any(|c| c.is_control()),
        format!("{what} must not contain control characters"),
    )
}

/// A work budget charged *before* the work it pays for, so hostile
/// inputs are refused up front instead of after allocating.
#[derive(Clone, Debug)]
struct Budget {
    remaining: usize,
}

impl Budget {
    fn new(total: usize) -> Self {
        Budget { remaining: total }
    }
    fn charge(&mut self, amount: usize, what: &str) -> Res<()> {
        match self.remaining.checked_sub(amount) {
            Some(left) => {
                self.remaining = left;
                Ok(())
            }
            None => Err(err(format!("{what} exceeds the work budget"))),
        }
    }
}

/// Small built-in English stopword list shared by the mining
/// engines (summarization, RAKE, keywords). Kept short and stable
/// so results are reproducible.
pub const LEAP21_STOPWORDS: &[&str] = &[
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "as", "at", "be", "because", "been", "before", "being", "below", "between", "both", "but",
    "by", "could", "did", "do", "does", "doing", "down", "during", "each", "few", "for", "from",
    "further", "had", "has", "have", "having", "he", "her", "here", "hers", "him", "his", "how",
    "i", "if", "in", "into", "is", "it", "its", "just", "me", "more", "most", "my", "no", "nor",
    "not", "of", "off", "on", "once", "only", "or", "other", "our", "out", "over", "own", "same",
    "she", "should", "so", "some", "such", "than", "that", "the", "their", "them", "then", "there",
    "these", "they", "this", "those", "through", "to", "too", "under", "until", "up", "very",
    "was", "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why", "will",
    "with", "you", "your",
];

/// Is `word` (already lowercased) in [`LEAP21_STOPWORDS`]?
pub fn is_leap21_stopword(word: &str) -> bool {
    LEAP21_STOPWORDS.binary_search(&word).is_ok()
}

/// One token: a maximal run of alphanumeric chars, lowercased,
/// with its byte span in the source and its 0-based position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrToken {
    pub term: String,
    pub start: usize,
    pub end: usize,
    pub position: usize,
}

/// Tokenize `text` into lowercase alphanumeric terms. Apostrophes
/// inside a word are kept (`don't` stays one token) when flanked
/// by letters on both sides. Caps are enforced before returning.
pub fn ir_tokenize(text: &str) -> Res<Vec<IrToken>> {
    check_text(text, "text")?;
    let mut tokens = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let keep_apos = c == '\''
            && cur.is_some()
            && matches!(chars.peek(), Some((_, n)) if n.is_alphanumeric());
        if c.is_alphanumeric() || keep_apos {
            match &mut cur {
                Some((_, buf)) => buf.extend(c.to_lowercase()),
                None => {
                    let mut buf = String::new();
                    buf.extend(c.to_lowercase());
                    cur = Some((i, buf));
                }
            }
        } else if let Some((start, buf)) = cur.take() {
            reject_if(
                tokens.len() >= MAX_LEAP21_TOKENS_PER_DOC,
                format!("document exceeds {MAX_LEAP21_TOKENS_PER_DOC} tokens"),
            )?;
            let position = tokens.len();
            tokens.push(IrToken {
                term: buf,
                start,
                end: i,
                position,
            });
        }
    }
    if let Some((start, buf)) = cur.take() {
        reject_if(
            tokens.len() >= MAX_LEAP21_TOKENS_PER_DOC,
            format!("document exceeds {MAX_LEAP21_TOKENS_PER_DOC} tokens"),
        )?;
        let position = tokens.len();
        tokens.push(IrToken {
            term: buf,
            start,
            end: text.len(),
            position,
        });
    }
    Ok(tokens)
}

/// Term frequencies of one text, in deterministic (sorted) order.
pub fn term_frequencies(text: &str) -> Res<BTreeMap<String, usize>> {
    let tokens = ir_tokenize(text)?;
    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for tok in tokens {
        let entry = freq.entry(tok.term).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    reject_if(
        freq.len() > MAX_LEAP21_VOCAB,
        format!("vocabulary exceeds {MAX_LEAP21_VOCAB} terms"),
    )?;
    Ok(freq)
}

/// Snap `offset` down to a char boundary of `text`.
fn floor_boundary(text: &str, mut offset: usize) -> usize {
    if offset >= text.len() {
        return text.len();
    }
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

/// Snap `offset` up to a char boundary of `text`.

/// Deterministic descending sort for scored items: score first
/// (total float order), then the caller's tie-break key.
fn sort_scored<T>(items: &mut [(f64, T)], tie: impl Fn(&T, &T) -> std::cmp::Ordering) {
    items.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| tie(&a.1, &b.1)));
}

// 1. TF-IDF + BM25 inverted-index search
/// One document to index: a stable id plus title/body fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexDocument {
    pub id: String,
    pub title: String,
    pub body: String,
}

impl IndexDocument {
    pub fn new(id: impl Into<String>, title: impl Into<String>, body: impl Into<String>) -> Self {
        IndexDocument {
            id: id.into(),
            title: title.into(),
            body: body.into(),
        }
    }
}

/// Which ranking function [`SearchIndex::search`] applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RankingMode {
    /// Okapi BM25 with the Robertson idf.
    Bm25,
    /// Log-tf * smoothed idf, cosine-length normalized.
    TfIdf,
}

/// Options for one search. All floats are range-checked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SearchOptions {
    pub mode: RankingMode,
    /// BM25 term-frequency saturation, in (0, 10]. Default 1.2.
    pub k1: f64,
    /// BM25 length normalization, in [0, 1]. Default 0.75.
    pub b: f64,
    /// Multiplier for title-field matches, in [0, 100]. Default 3.
    pub title_weight: f64,
    /// Most hits to return, capped at [`MAX_LEAP21_RESULTS`].
    pub limit: usize,
    /// Attach a snippet around the first body match.
    pub snippets: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            mode: RankingMode::Bm25,
            k1: 1.2,
            b: 0.75,
            title_weight: 3.0,
            limit: 20,
            snippets: true,
        }
    }
}

impl SearchOptions {
    fn validate(&self) -> Res<()> {
        check_range(self.k1, f64::MIN_POSITIVE, 10.0, "k1")?;
        check_range(self.b, 0.0, 1.0, "b")?;
        check_range(self.title_weight, 0.0, 100.0, "title_weight")?;
        reject_if(self.limit == 0, "limit must be at least 1")?;
        reject_if(
            self.limit > MAX_LEAP21_RESULTS,
            format!("limit exceeds {MAX_LEAP21_RESULTS}"),
        )
    }
}

/// Field a query clause is restricted to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryField {
    Any,
    Title,
    Body,
}

/// One parsed query clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryClause {
    /// A single term; `required` = `+term`, `excluded` = `-term`.
    Term {
        term: String,
        field: QueryField,
        required: bool,
        excluded: bool,
    },
    /// A `"quoted phrase"` that must occur consecutively.
    Phrase {
        terms: Vec<String>,
        field: QueryField,
        excluded: bool,
    },
}

/// A parsed search query (see [`parse_search_query`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
    pub clauses: Vec<QueryClause>,
}

/// Most clauses one query may carry.
pub const MAX_QUERY_CLAUSES: usize = 64;
/// Most terms in one quoted phrase.
pub const MAX_PHRASE_TERMS: usize = 16;

/// Parse a query: whitespace-separated terms, `"quoted phrases"`,
/// `+required`, `-excluded`, and `title:` / `body:` field
/// prefixes (combinable, e.g. `+title:rust`, `-"exact phrase"`).
/// Terms are lowercased with the index tokenizer, so punctuation
/// inside a bare word splits it into separate clauses.
pub fn parse_search_query(query: &str) -> Res<SearchQuery> {
    check_text(query, "query")?;
    reject_if(query.len() > 8 * 1024, "query exceeds 8192 bytes")?;
    let mut clauses: Vec<QueryClause> = Vec::new();
    let bytes = query.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Char-wise whitespace: casting a UTF-8 continuation
        // byte to char misreads e.g. 0xA0 as NBSP and stops
        // mid-char, panicking the slice below.
        while i < bytes.len() {
            let c = query[i..].chars().next().unwrap_or('\0');
            if !c.is_whitespace() {
                break;
            }
            i += c.len_utf8();
        }
        if i >= bytes.len() {
            break;
        }
        reject_if(
            clauses.len() >= MAX_QUERY_CLAUSES,
            format!("query exceeds {MAX_QUERY_CLAUSES} clauses"),
        )?;
        let mut required = false;
        let mut excluded = false;
        if bytes[i] == b'+' || bytes[i] == b'-' {
            required = bytes[i] == b'+';
            excluded = bytes[i] == b'-';
            i += 1;
        }
        let mut field = QueryField::Any;
        for (prefix, f) in [("title:", QueryField::Title), ("body:", QueryField::Body)] {
            if query[i..].starts_with(prefix) {
                field = f;
                i += prefix.len();
                break;
            }
        }
        if i < bytes.len() && bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            reject_if(end >= bytes.len(), "unterminated quoted phrase in query")?;
            let inner = &query[start..end];
            let terms: Vec<String> = ir_tokenize(inner)?.into_iter().map(|t| t.term).collect();
            reject_if(terms.is_empty(), "quoted phrase must contain a term")?;
            reject_if(
                terms.len() > MAX_PHRASE_TERMS,
                format!("phrase exceeds {MAX_PHRASE_TERMS} terms"),
            )?;
            clauses.push(QueryClause::Phrase {
                terms,
                field,
                excluded,
            });
            i = end + 1;
        } else {
            let start = i;
            while i < bytes.len() {
                let c = query[i..].chars().next().unwrap_or('\0');
                if c.is_whitespace() {
                    break;
                }
                i += c.len_utf8();
            }
            reject_if(i == start, "empty clause in query")?;
            let word = &query[start..i];
            let terms = ir_tokenize(word)?;
            reject_if(terms.is_empty(), format!("clause {word:?} has no term"))?;
            for tok in terms {
                reject_if(
                    clauses.len() >= MAX_QUERY_CLAUSES,
                    format!("query exceeds {MAX_QUERY_CLAUSES} clauses"),
                )?;
                clauses.push(QueryClause::Term {
                    term: tok.term,
                    field,
                    required,
                    excluded,
                });
            }
        }
    }
    reject_if(clauses.is_empty(), "query must contain at least one clause")?;
    reject_if(
        clauses.iter().all(|c| match c {
            QueryClause::Term { excluded, .. } => *excluded,
            QueryClause::Phrase { excluded, .. } => *excluded,
        }),
        "query must contain at least one positive clause",
    )?;
    Ok(SearchQuery { clauses })
}

#[derive(Clone, Debug)]
struct Posting {
    doc: usize,
    title_positions: Vec<u32>,
    body_positions: Vec<u32>,
}

#[derive(Clone, Debug)]
struct DocMeta {
    id: String,
    title: String,
    body: String,
    title_len: usize,
    body_len: usize,
}

/// Corpus statistics for an index.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IndexStats {
    pub documents: usize,
    pub vocabulary: usize,
    pub total_tokens: usize,
    pub average_doc_len: f64,
}

/// Per-term contribution to one hit's score.
#[derive(Clone, Debug, PartialEq)]
pub struct TermScore {
    pub term: String,
    pub idf: f64,
    pub title_tf: usize,
    pub body_tf: usize,
    pub contribution: f64,
}

/// One search hit.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub doc_id: String,
    pub title: String,
    pub score: f64,
    pub matched_terms: Vec<String>,
    pub explanation: Vec<TermScore>,
    pub snippet: Option<String>,
}

/// An inverted index over a fixed document set. Build once, query
/// many times; queries never mutate it.
#[derive(Clone, Debug)]
pub struct SearchIndex {
    docs: Vec<DocMeta>,
    postings: BTreeMap<String, Vec<Posting>>,
    total_tokens: usize,
    average_doc_len: f64,
}

impl SearchIndex {
    /// Build an index. Duplicate ids, oversize documents and
    /// corpus-wide token/vocabulary overflow are refused before
    /// the offending document is indexed.
    pub fn build(documents: &[IndexDocument]) -> Res<SearchIndex> {
        reject_if(
            documents.len() > MAX_LEAP21_DOCS,
            format!("corpus exceeds {MAX_LEAP21_DOCS} documents"),
        )?;
        let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
        let mut docs: Vec<DocMeta> = Vec::with_capacity(documents.len());
        let mut postings: BTreeMap<String, Vec<Posting>> = BTreeMap::new();
        let mut total_tokens = 0usize;
        let mut corpus_bytes = 0usize;
        for (doc_idx, doc) in documents.iter().enumerate() {
            corpus_bytes = corpus_bytes
                .saturating_add(doc.id.len())
                .saturating_add(doc.title.len())
                .saturating_add(doc.body.len());
            reject_if(
                corpus_bytes > MAX_LEAP21_CORPUS_BYTES,
                format!("corpus exceeds {MAX_LEAP21_CORPUS_BYTES} bytes"),
            )?;
            check_label(&doc.id, "document id")?;
            reject_if(
                !seen_ids.insert(doc.id.as_str()),
                format!("duplicate document id {:?}", doc.id),
            )?;
            check_text(&doc.title, "title")?;
            check_text(&doc.body, "body")?;
            // Byte caps above are charged before tokenizing; the
            // corpus token cap is checked per document below.
            let title_tokens = ir_tokenize(&doc.title)?;
            let body_tokens = ir_tokenize(&doc.body)?;
            let doc_tokens = title_tokens.len().saturating_add(body_tokens.len());
            total_tokens = total_tokens.saturating_add(doc_tokens);
            reject_if(
                total_tokens > MAX_LEAP21_TOTAL_TOKENS,
                format!("corpus exceeds {MAX_LEAP21_TOTAL_TOKENS} tokens"),
            )?;
            // Per-document term -> positions, then merge into the
            // global postings in sorted term order.
            let mut local: BTreeMap<String, (Vec<u32>, Vec<u32>)> = BTreeMap::new();
            for tok in &title_tokens {
                local
                    .entry(tok.term.clone())
                    .or_default()
                    .0
                    .push(tok.position as u32);
            }
            for tok in &body_tokens {
                local
                    .entry(tok.term.clone())
                    .or_default()
                    .1
                    .push(tok.position as u32);
            }
            for (term, (title_positions, body_positions)) in local {
                if !postings.contains_key(&term) {
                    reject_if(
                        postings.len() >= MAX_LEAP21_VOCAB,
                        format!("vocabulary exceeds {MAX_LEAP21_VOCAB} terms"),
                    )?;
                }
                postings.entry(term).or_default().push(Posting {
                    doc: doc_idx,
                    title_positions,
                    body_positions,
                });
            }
            docs.push(DocMeta {
                id: doc.id.clone(),
                title: doc.title.clone(),
                body: doc.body.clone(),
                title_len: title_tokens.len(),
                body_len: body_tokens.len(),
            });
        }
        let average_doc_len = if docs.is_empty() {
            0.0
        } else {
            total_tokens as f64 / docs.len() as f64
        };
        Ok(SearchIndex {
            docs,
            postings,
            total_tokens,
            average_doc_len,
        })
    }

    pub fn stats(&self) -> IndexStats {
        IndexStats {
            documents: self.docs.len(),
            vocabulary: self.postings.len(),
            total_tokens: self.total_tokens,
            average_doc_len: self.average_doc_len,
        }
    }

    /// Documents containing `term` (lowercased before lookup).
    pub fn document_frequency(&self, term: &str) -> usize {
        if term.len() > MAX_LEAP21_BYTES {
            return 0;
        }
        let key: String = term.chars().flat_map(|c| c.to_lowercase()).collect();
        self.postings.get(&key).map_or(0, |p| p.len())
    }

    /// Robertson BM25 idf of `term`; 0 for unseen terms. Always
    /// non-negative thanks to the `1 +` form.
    pub fn idf(&self, term: &str) -> f64 {
        let df = self.document_frequency(term) as f64;
        if df == 0.0 || self.docs.is_empty() {
            return 0.0;
        }
        let n = self.docs.len() as f64;
        (1.0 + (n - df + 0.5) / (df + 0.5)).ln()
    }

    fn posting_for(&self, term: &str, doc: usize) -> Option<&Posting> {
        let list = self.postings.get(term)?;
        list.binary_search_by_key(&doc, |p| p.doc)
            .ok()
            .and_then(|i| list.get(i))
    }

    fn phrase_in(&self, terms: &[String], field: QueryField, doc: usize) -> bool {
        if terms.is_empty() {
            return false;
        }
        let fields: &[bool] = match field {
            QueryField::Any => &[true, false],
            QueryField::Title => &[true],
            QueryField::Body => &[false],
        };
        for &is_title in fields {
            let Some(first) = self.posting_for(&terms[0], doc) else {
                continue;
            };
            let starts = if is_title {
                &first.title_positions
            } else {
                &first.body_positions
            };
            'outer: for &start in starts {
                for (offset, term) in terms.iter().enumerate().skip(1) {
                    let want = start.saturating_add(offset as u32);
                    let found = self.posting_for(term, doc).is_some_and(|p| {
                        let positions = if is_title {
                            &p.title_positions
                        } else {
                            &p.body_positions
                        };
                        positions.binary_search(&want).is_ok()
                    });
                    if !found {
                        continue 'outer;
                    }
                }
                return true;
            }
        }
        false
    }

    fn term_present(&self, term: &str, field: QueryField, doc: usize) -> bool {
        match self.posting_for(term, doc) {
            None => false,
            Some(p) => match field {
                QueryField::Any => true,
                QueryField::Title => !p.title_positions.is_empty(),
                QueryField::Body => !p.body_positions.is_empty(),
            },
        }
    }

    /// Run a parsed query. Hits are score-descending with doc-id
    /// tie-breaks, so equal scores never reorder between runs.
    pub fn search(&self, query: &SearchQuery, options: &SearchOptions) -> Res<Vec<SearchHit>> {
        options.validate()?;
        reject_if(query.clauses.is_empty(), "query must contain a clause")?;
        reject_if(
            query.clauses.len() > MAX_QUERY_CLAUSES,
            format!("query exceeds {MAX_QUERY_CLAUSES} clauses"),
        )?;
        // Validate a forged SearchQuery like the parser
        // would (proof17: phrase length / empty terms /
        // all-excluded escaped parse-time caps).
        let mut has_positive = false;
        for clause in &query.clauses {
            match clause {
                QueryClause::Term {
                    term,
                    required,
                    excluded,
                    ..
                } => {
                    reject_if(term.is_empty(), "query term must not be empty")?;
                    reject_if(
                        *required && *excluded,
                        "query term cannot be both required and excluded",
                    )?;
                    has_positive |= !excluded;
                }
                QueryClause::Phrase {
                    terms, excluded, ..
                } => {
                    reject_if(terms.is_empty(), "quoted phrase must contain a term")?;
                    reject_if(
                        terms.len() > MAX_PHRASE_TERMS,
                        format!("phrase exceeds {MAX_PHRASE_TERMS} terms"),
                    )?;
                    reject_if(
                        terms.iter().any(|t| t.is_empty()),
                        "phrase term must not be empty",
                    )?;
                    has_positive |= !excluded;
                }
            }
        }
        reject_if(!has_positive, "query must contain a positive clause")?;
        // Candidate docs: union of positive-clause postings.
        let mut candidates: BTreeSet<usize> = BTreeSet::new();
        for clause in &query.clauses {
            match clause {
                QueryClause::Term { term, excluded, .. } if !excluded => {
                    if let Some(list) = self.postings.get(term) {
                        candidates.extend(list.iter().map(|p| p.doc));
                    }
                }
                QueryClause::Phrase {
                    terms, excluded, ..
                } if !excluded => {
                    if let Some(first) = terms.first() {
                        if let Some(list) = self.postings.get(first) {
                            candidates.extend(list.iter().map(|p| p.doc));
                        }
                    }
                }
                _ => {}
            }
        }
        let n = self.docs.len() as f64;
        let mut scored: Vec<(f64, SearchHit)> = Vec::new();
        for doc_idx in candidates {
            let Some(meta) = self.docs.get(doc_idx) else {
                continue;
            };
            let mut ok = true;
            for clause in &query.clauses {
                match clause {
                    QueryClause::Term {
                        term,
                        field,
                        required,
                        excluded,
                    } => {
                        let present = self.term_present(term, *field, doc_idx);
                        if (*required && !present) || (*excluded && present) {
                            ok = false;
                            break;
                        }
                    }
                    QueryClause::Phrase {
                        terms,
                        field,
                        excluded,
                    } => {
                        let present = self.phrase_in(terms, *field, doc_idx);
                        if (!excluded && !present) || (*excluded && present) {
                            ok = false;
                            break;
                        }
                    }
                }
            }
            if !ok {
                continue;
            }
            // Score each distinct positive term once.
            let mut terms: BTreeMap<&str, QueryField> = BTreeMap::new();
            for clause in &query.clauses {
                match clause {
                    QueryClause::Term {
                        term,
                        field,
                        excluded,
                        ..
                    } if !excluded => {
                        terms.entry(term.as_str()).or_insert(*field);
                    }
                    QueryClause::Phrase {
                        terms: phrase,
                        field,
                        excluded,
                    } if !excluded => {
                        for term in phrase {
                            terms.entry(term.as_str()).or_insert(*field);
                        }
                    }
                    _ => {}
                }
            }
            let doc_len = (meta.title_len + meta.body_len) as f64;
            let mut score = 0.0f64;
            let mut explanation = Vec::new();
            let mut matched = Vec::new();
            for (term, field) in &terms {
                let Some(posting) = self.posting_for(term, doc_idx) else {
                    continue;
                };
                let title_tf = if *field == QueryField::Body {
                    0
                } else {
                    posting.title_positions.len()
                };
                let body_tf = if *field == QueryField::Title {
                    0
                } else {
                    posting.body_positions.len()
                };
                if title_tf == 0 && body_tf == 0 {
                    continue;
                }
                let df = self.document_frequency(term) as f64;
                let contribution = match options.mode {
                    RankingMode::Bm25 => {
                        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
                        let weighted_tf = body_tf as f64 + options.title_weight * title_tf as f64;
                        let norm = if self.average_doc_len > 0.0 {
                            1.0 - options.b + options.b * doc_len / self.average_doc_len
                        } else {
                            1.0
                        };
                        idf * weighted_tf * (options.k1 + 1.0) / (weighted_tf + options.k1 * norm)
                    }
                    RankingMode::TfIdf => {
                        let idf = ((n + 1.0) / (df + 1.0)).ln() + 1.0;
                        let tf = |count: usize| {
                            if count == 0 {
                                0.0
                            } else {
                                1.0 + (count as f64).ln()
                            }
                        };
                        let length_norm = if doc_len > 0.0 { doc_len.sqrt() } else { 1.0 };
                        idf * (tf(body_tf) + options.title_weight * tf(title_tf)) / length_norm
                    }
                };
                if !contribution.is_finite() {
                    continue;
                }
                score += contribution;
                matched.push((*term).to_string());
                explanation.push(TermScore {
                    term: (*term).to_string(),
                    idf: self.idf(term),
                    title_tf,
                    body_tf,
                    contribution,
                });
            }
            if matched.is_empty() || !score.is_finite() || score <= 0.0 {
                continue;
            }
            let snippet = if options.snippets {
                make_snippet(&meta.body, &matched, 160)
            } else {
                None
            };
            scored.push((
                score,
                SearchHit {
                    doc_id: meta.id.clone(),
                    title: meta.title.clone(),
                    score,
                    matched_terms: matched,
                    explanation,
                    snippet,
                },
            ));
        }
        sort_scored(&mut scored, |a, b| a.doc_id.cmp(&b.doc_id));
        scored.truncate(options.limit);
        Ok(scored.into_iter().map(|(_, hit)| hit).collect())
    }

    /// Convenience: parse then search.
    pub fn search_text(&self, query: &str, options: &SearchOptions) -> Res<Vec<SearchHit>> {
        self.search(&parse_search_query(query)?, options)
    }
}

/// A char-boundary-safe snippet of `body` around the first token
/// matching one of `terms`, at most about `width` bytes, with
/// ellipses marking truncation. `None` when nothing matches.
pub fn make_snippet(body: &str, terms: &[String], width: usize) -> Option<String> {
    if body.is_empty() || terms.is_empty() || width == 0 {
        return None;
    }
    let width = width.min(MAX_LEAP21_OUTPUT);
    let tokens = ir_tokenize(body).ok()?;
    let term_set: BTreeSet<&str> = terms.iter().map(|t| t.as_str()).collect();
    let hit = tokens.iter().find(|t| term_set.contains(t.term.as_str()))?;
    let half = width / 2;
    let start = floor_boundary(body, hit.start.saturating_sub(half));
    // Cap the window at `width` (proof18: a huge matched
    // token was returned whole).
    let end = floor_boundary(
        body,
        hit.end
            .saturating_add(half)
            .min(body.len())
            .min(start.saturating_add(width)),
    )
    .max(start);
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.push_str(body[start..end].trim());
    if end < body.len() {
        out.push('…');
    }
    Some(out)
}

// 2. Naive-Bayes text classification
/// Which naive-Bayes event model to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NbModelKind {
    /// Token counts matter (classic spam-filter model).
    Multinomial,
    /// Only token presence/absence matters.
    Bernoulli,
}

/// One labeled training/evaluation sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabeledText {
    pub label: String,
    pub text: String,
}

impl LabeledText {
    pub fn new(label: impl Into<String>, text: impl Into<String>) -> Self {
        LabeledText {
            label: label.into(),
            text: text.into(),
        }
    }
}

/// Posterior score for one class.
#[derive(Clone, Debug, PartialEq)]
pub struct ClassScore {
    pub label: String,
    pub log_probability: f64,
    /// Softmax-normalized posterior in [0, 1]; sums to 1.
    pub probability: f64,
}

/// One feature's pull toward a class, for explanations.
#[derive(Clone, Debug, PartialEq)]
pub struct FeatureContribution {
    pub term: String,
    pub count: usize,
    pub log_likelihood: f64,
    pub contribution: f64,
}

#[derive(Clone, Debug, Default)]
struct NbClass {
    documents: usize,
    token_total: u64,
    counts: BTreeMap<String, u64>,
    doc_counts: BTreeMap<String, u64>,
}

/// A naive-Bayes classifier over lowercase word tokens with
/// Laplace (add-alpha) smoothing. Train in bulk or incrementally;
/// predictions are deterministic with label tie-breaks.
#[derive(Clone, Debug)]
pub struct NaiveBayes {
    kind: NbModelKind,
    alpha: f64,
    classes: BTreeMap<String, NbClass>,
    vocabulary: BTreeSet<String>,
    total_documents: usize,
    total_tokens: usize,
}

impl NaiveBayes {
    /// An empty classifier. `alpha` must be finite and in (0, 100].
    pub fn new(kind: NbModelKind, alpha: f64) -> Res<NaiveBayes> {
        check_range(alpha, f64::MIN_POSITIVE, 100.0, "alpha")?;
        Ok(NaiveBayes {
            kind,
            alpha,
            classes: BTreeMap::new(),
            vocabulary: BTreeSet::new(),
            total_documents: 0,
            total_tokens: 0,
        })
    }

    /// Train from scratch on `samples` (at least two classes).
    pub fn train(samples: &[LabeledText], kind: NbModelKind, alpha: f64) -> Res<NaiveBayes> {
        let mut model = NaiveBayes::new(kind, alpha)?;
        model.add_samples(samples)?;
        reject_if(
            model.classes.len() < 2,
            "training needs at least two classes",
        )?;
        Ok(model)
    }

    pub fn add_samples(&mut self, samples: &[LabeledText]) -> Res<()> {
        reject_if(
            samples.len().saturating_add(self.total_documents) > MAX_LEAP21_DOCS,
            format!("training set exceeds {MAX_LEAP21_DOCS} documents"),
        )?;
        for sample in samples {
            self.add_sample(sample)?;
        }
        Ok(())
    }

    /// Add one training sample incrementally.
    pub fn add_sample(&mut self, sample: &LabeledText) -> Res<()> {
        check_label(&sample.label, "label")?;
        check_text(&sample.text, "sample text")?;
        reject_if(
            self.total_documents >= MAX_LEAP21_DOCS,
            format!("training set exceeds {MAX_LEAP21_DOCS} documents"),
        )?;
        if !self.classes.contains_key(&sample.label) {
            reject_if(
                self.classes.len() >= MAX_LEAP21_CLASSES,
                format!("classifier exceeds {MAX_LEAP21_CLASSES} classes"),
            )?;
        }
        let tokens = ir_tokenize(&sample.text)?;
        reject_if(
            self.total_tokens.saturating_add(tokens.len()) > MAX_LEAP21_TOTAL_TOKENS,
            format!("training set exceeds {MAX_LEAP21_TOTAL_TOKENS} tokens"),
        )?;
        let mut freq: BTreeMap<String, u64> = BTreeMap::new();
        for tok in &tokens {
            *freq.entry(tok.term.clone()).or_insert(0) += 1;
        }
        let new_terms = freq
            .keys()
            .filter(|t| !self.vocabulary.contains(*t))
            .count();
        reject_if(
            self.vocabulary.len().saturating_add(new_terms) > MAX_LEAP21_VOCAB,
            format!("vocabulary exceeds {MAX_LEAP21_VOCAB} terms"),
        )?;
        for term in freq.keys() {
            self.vocabulary.insert(term.clone());
        }
        let class = self.classes.entry(sample.label.clone()).or_default();
        class.documents = class.documents.saturating_add(1);
        class.token_total = class.token_total.saturating_add(tokens.len() as u64);
        for (term, count) in freq {
            *class.counts.entry(term.clone()).or_insert(0) += count;
            *class.doc_counts.entry(term).or_insert(0) += 1;
        }
        self.total_documents = self.total_documents.saturating_add(1);
        self.total_tokens = self.total_tokens.saturating_add(tokens.len());
        Ok(())
    }

    pub fn kind(&self) -> NbModelKind {
        self.kind
    }
    pub fn class_labels(&self) -> Vec<String> {
        self.classes.keys().cloned().collect()
    }
    pub fn vocabulary_size(&self) -> usize {
        self.vocabulary.len()
    }
    pub fn training_documents(&self) -> usize {
        self.total_documents
    }

    fn log_likelihood(&self, class: &NbClass, term: &str) -> f64 {
        match self.kind {
            NbModelKind::Multinomial => {
                let count = class.counts.get(term).copied().unwrap_or(0) as f64;
                let denom = class.token_total as f64 + self.alpha * self.vocabulary.len() as f64;
                ((count + self.alpha) / denom.max(f64::MIN_POSITIVE)).ln()
            }
            NbModelKind::Bernoulli => {
                let docs = class.doc_counts.get(term).copied().unwrap_or(0) as f64;
                let denom = class.documents as f64 + 2.0 * self.alpha;
                ((docs + self.alpha) / denom.max(f64::MIN_POSITIVE)).ln()
            }
        }
    }

    /// Ranked class posteriors for `text`, best first. Unseen
    /// terms are ignored (they carry no class evidence here).
    pub fn predict(&self, text: &str) -> Res<Vec<ClassScore>> {
        check_text(text, "text")?;
        reject_if(self.classes.len() < 2, "classifier is not trained")?;
        let tokens = ir_tokenize(text)?;
        let mut freq: BTreeMap<String, usize> = BTreeMap::new();
        for tok in tokens {
            if self.vocabulary.contains(&tok.term) {
                *freq.entry(tok.term).or_insert(0) += 1;
            }
        }
        let mut scored: Vec<(f64, ClassScore)> = Vec::new();
        for (label, class) in &self.classes {
            let prior = (class.documents as f64 / self.total_documents.max(1) as f64).ln();
            let mut log_prob = prior;
            match self.kind {
                NbModelKind::Multinomial => {
                    for (term, count) in &freq {
                        log_prob += *count as f64 * self.log_likelihood(class, term);
                    }
                }
                NbModelKind::Bernoulli => {
                    // Presence terms plus absence terms over the
                    // whole vocabulary.
                    for term in &self.vocabulary {
                        let ll = self.log_likelihood(class, term);
                        if freq.contains_key(term) {
                            log_prob += ll;
                        } else {
                            // log(1 - p) where ll = log(p); guard
                            // p == 1 (cannot happen with alpha > 0
                            // unless documents == 0).
                            let p = ll.exp().min(1.0 - 1e-12);
                            log_prob += (1.0 - p).ln();
                        }
                    }
                }
            }
            reject_if(!log_prob.is_finite(), "non-finite class score")?;
            scored.push((
                log_prob,
                ClassScore {
                    label: label.clone(),
                    log_probability: log_prob,
                    probability: 0.0,
                },
            ));
        }
        // Softmax with max-subtraction for stability.
        let max = scored
            .iter()
            .map(|(s, _)| *s)
            .fold(f64::NEG_INFINITY, f64::max);
        let denom: f64 = scored.iter().map(|(s, _)| (s - max).exp()).sum();
        for (score, class_score) in &mut scored {
            class_score.probability = if denom > 0.0 && denom.is_finite() {
                (*score - max).exp() / denom
            } else {
                0.0
            };
        }
        sort_scored(&mut scored, |a, b| a.label.cmp(&b.label));
        Ok(scored.into_iter().map(|(_, s)| s).collect())
    }

    /// The single most likely label for `text`.
    pub fn classify(&self, text: &str) -> Res<ClassScore> {
        self.predict(text)?
            .into_iter()
            .next()
            .ok_or_else(|| err("classifier produced no scores"))
    }

    /// Top features pulling `text` toward `label`, strongest
    /// first (contribution = count * log-likelihood).
    pub fn explain(&self, text: &str, label: &str, limit: usize) -> Res<Vec<FeatureContribution>> {
        check_text(text, "text")?;
        reject_if(limit == 0, "limit must be at least 1")?;
        reject_if(
            limit > MAX_LEAP21_RESULTS,
            format!("limit exceeds {MAX_LEAP21_RESULTS}"),
        )?;
        let class = self
            .classes
            .get(label)
            .ok_or_else(|| err(format!("unknown label {label:?}")))?;
        let tokens = ir_tokenize(text)?;
        let mut freq: BTreeMap<String, usize> = BTreeMap::new();
        for tok in tokens {
            if self.vocabulary.contains(&tok.term) {
                *freq.entry(tok.term).or_insert(0) += 1;
            }
        }
        let mut rows: Vec<(f64, FeatureContribution)> = freq
            .into_iter()
            .map(|(term, count)| {
                let ll = self.log_likelihood(class, &term);
                let weight = match self.kind {
                    NbModelKind::Multinomial => count as f64,
                    NbModelKind::Bernoulli => 1.0,
                };
                (
                    // Log-likelihoods are negative; rank by the
                    // magnitude of the pull toward the class.
                    (weight * ll).abs(),
                    FeatureContribution {
                        term,
                        count,
                        log_likelihood: ll,
                        contribution: weight * ll,
                    },
                )
            })
            .collect();
        sort_scored(&mut rows, |a, b| a.term.cmp(&b.term));
        rows.truncate(limit);
        Ok(rows.into_iter().map(|(_, r)| r).collect())
    }

    /// Most indicative terms of a class (highest smoothed
    /// log-likelihood), strongest first.
    pub fn top_terms(&self, label: &str, limit: usize) -> Res<Vec<FeatureContribution>> {
        reject_if(limit == 0, "limit must be at least 1")?;
        reject_if(
            limit > MAX_LEAP21_RESULTS,
            format!("limit exceeds {MAX_LEAP21_RESULTS}"),
        )?;
        let class = self
            .classes
            .get(label)
            .ok_or_else(|| err(format!("unknown label {label:?}")))?;
        let mut rows: Vec<(f64, FeatureContribution)> = self
            .vocabulary
            .iter()
            .map(|term| {
                let ll = self.log_likelihood(class, term);
                (
                    ll,
                    FeatureContribution {
                        term: term.clone(),
                        count: class.counts.get(term).copied().unwrap_or(0) as usize,
                        log_likelihood: ll,
                        contribution: ll,
                    },
                )
            })
            .collect();
        sort_scored(&mut rows, |a, b| a.term.cmp(&b.term));
        rows.truncate(limit);
        Ok(rows.into_iter().map(|(_, r)| r).collect())
    }
}

/// Per-class precision/recall/F1 from an evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct ClassMetrics {
    pub label: String,
    pub support: usize,
    pub predicted: usize,
    pub true_positives: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// One confusion-matrix cell (actual -> predicted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfusionCell {
    pub actual: String,
    pub predicted: String,
    pub count: usize,
}

/// Result of [`evaluate_classifier`].
#[derive(Clone, Debug, PartialEq)]
pub struct EvalReport {
    pub samples: usize,
    pub correct: usize,
    pub accuracy: f64,
    pub macro_f1: f64,
    pub per_class: Vec<ClassMetrics>,
    pub confusion: Vec<ConfusionCell>,
}

/// Evaluate a trained classifier on labeled samples. Labels the
/// classifier never saw still appear in the report (recall 0).
pub fn evaluate_classifier(model: &NaiveBayes, samples: &[LabeledText]) -> Res<EvalReport> {
    reject_if(samples.is_empty(), "evaluation needs at least one sample")?;
    reject_if(
        samples.len() > MAX_LEAP21_DOCS,
        format!("evaluation exceeds {MAX_LEAP21_DOCS} samples"),
    )?;
    let mut confusion: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut labels: BTreeSet<String> = model.class_labels().into_iter().collect();
    let mut correct = 0usize;
    for sample in samples {
        check_label(&sample.label, "label")?;
        labels.insert(sample.label.clone());
        let predicted = model.classify(&sample.text)?.label;
        if predicted == sample.label {
            correct = correct.saturating_add(1);
        }
        *confusion
            .entry((sample.label.clone(), predicted))
            .or_insert(0) += 1;
    }
    reject_if(
        labels.len() > MAX_LEAP21_CLASSES,
        format!("evaluation exceeds {MAX_LEAP21_CLASSES} classes"),
    )?;
    let mut per_class = Vec::new();
    let mut f1_sum = 0.0f64;
    for label in &labels {
        let support: usize = confusion
            .iter()
            .filter(|((actual, _), _)| actual == label)
            .map(|(_, c)| *c)
            .sum();
        let predicted: usize = confusion
            .iter()
            .filter(|((_, pred), _)| pred == label)
            .map(|(_, c)| *c)
            .sum();
        let tp = confusion
            .get(&(label.clone(), label.clone()))
            .copied()
            .unwrap_or(0);
        let precision = if predicted > 0 {
            tp as f64 / predicted as f64
        } else {
            0.0
        };
        let recall = if support > 0 {
            tp as f64 / support as f64
        } else {
            0.0
        };
        let f1 = if precision + recall > 0.0 {
            2.0 * precision * recall / (precision + recall)
        } else {
            0.0
        };
        f1_sum += f1;
        per_class.push(ClassMetrics {
            label: label.clone(),
            support,
            predicted,
            true_positives: tp,
            precision,
            recall,
            f1,
        });
    }
    let macro_f1 = if per_class.is_empty() {
        0.0
    } else {
        f1_sum / per_class.len() as f64
    };
    Ok(EvalReport {
        samples: samples.len(),
        correct,
        accuracy: correct as f64 / samples.len() as f64,
        macro_f1,
        per_class,
        confusion: confusion
            .into_iter()
            .map(|((actual, predicted), count)| ConfusionCell {
                actual,
                predicted,
                count,
            })
            .collect(),
    })
}

// 3. Character n-gram language identification
/// Most n-grams kept in one language profile.
pub const MAX_LANG_PROFILE_GRAMS: usize = 400;
/// Largest character n-gram length used for profiles.
pub const MAX_LANG_NGRAM: usize = 5;

/// Normalize text for language profiles: lowercase, keep letters
/// and apostrophes, collapse everything else to single spaces.
pub fn normalize_for_langid(text: &str) -> Res<String> {
    check_text(text, "text")?;
    let mut out = String::with_capacity(text.len().min(MAX_LEAP21_BYTES));
    let mut last_space = true;
    for c in text.chars() {
        if c.is_alphabetic() || c == '\'' {
            out.extend(c.to_lowercase());
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    Ok(out)
}

/// Character n-gram counts (n = 1..=max_n) over the normalized
/// text, each word padded with a leading and trailing space so
/// word-edge grams are captured.
pub fn char_ngram_counts(text: &str, max_n: usize) -> Res<BTreeMap<String, usize>> {
    reject_if(max_n == 0, "max_n must be at least 1")?;
    reject_if(
        max_n > MAX_LANG_NGRAM,
        format!("max_n exceeds {MAX_LANG_NGRAM}"),
    )?;
    let normalized = normalize_for_langid(text)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut budget = Budget::new(MAX_LEAP21_TOTAL_TOKENS);
    for word in normalized.split(' ') {
        if word.is_empty() {
            continue;
        }
        let padded: Vec<char> = std::iter::once(' ')
            .chain(word.chars())
            .chain(std::iter::once(' '))
            .collect();
        budget.charge(padded.len().saturating_mul(max_n), "n-gram extraction")?;
        for n in 1..=max_n {
            if padded.len() < n {
                break;
            }
            for window in padded.windows(n) {
                let gram: String = window.iter().collect();
                let entry = counts.entry(gram).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
        reject_if(
            counts.len() > MAX_LEAP21_VOCAB,
            format!("n-gram vocabulary exceeds {MAX_LEAP21_VOCAB}"),
        )?;
    }
    Ok(counts)
}

/// Rank profile: most frequent grams first, ties broken by the
/// gram itself so profiles are reproducible.
fn rank_profile(counts: &BTreeMap<String, usize>, size: usize) -> BTreeMap<String, usize> {
    let mut rows: Vec<(&String, usize)> = counts.iter().map(|(g, c)| (g, *c)).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    rows.truncate(size);
    rows.into_iter()
        .enumerate()
        .map(|(rank, (gram, _))| (gram.clone(), rank))
        .collect()
}

/// One language's rank-order n-gram profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LangProfile {
    pub language: String,
    pub ranks: BTreeMap<String, usize>,
}

/// Score for one candidate language; lower distance is better.
#[derive(Clone, Debug, PartialEq)]
pub struct LangScore {
    pub language: String,
    /// Cavnar-Trenkle out-of-place distance.
    pub distance: usize,
    /// Margin-based confidence in [0, 1] relative to the runner-up
    /// (1.0 for the winner when it is the only candidate).
    pub confidence: f64,
}

/// A trainable language identifier.
#[derive(Clone, Debug)]
pub struct LangIdentifier {
    profiles: Vec<LangProfile>,
    profile_size: usize,
    max_n: usize,
}

impl LangIdentifier {
    /// Train from `(language, sample_text)` pairs. Repeated
    /// languages merge their samples. Needs at least two
    /// languages with alphabetic content.
    pub fn train(samples: &[(String, String)], profile_size: usize, max_n: usize) -> Res<Self> {
        reject_if(profile_size == 0, "profile_size must be at least 1")?;
        reject_if(
            profile_size > MAX_LANG_PROFILE_GRAMS,
            format!("profile_size exceeds {MAX_LANG_PROFILE_GRAMS}"),
        )?;
        reject_if(samples.is_empty(), "training needs at least one sample")?;
        reject_if(
            samples.len() > MAX_LEAP21_DOCS,
            format!("training exceeds {MAX_LEAP21_DOCS} samples"),
        )?;
        let mut merged: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for (language, text) in samples {
            check_label(language, "language")?;
            if !merged.contains_key(language) {
                reject_if(
                    merged.len() >= MAX_LEAP21_CLASSES,
                    format!("identifier exceeds {MAX_LEAP21_CLASSES} languages"),
                )?;
            }
            let counts = char_ngram_counts(text, max_n)?;
            let entry = merged.entry(language.clone()).or_default();
            for (gram, count) in counts {
                let slot = entry.entry(gram).or_insert(0);
                *slot = slot.saturating_add(count);
            }
        }
        reject_if(merged.len() < 2, "training needs at least two languages")?;
        let mut profiles = Vec::new();
        for (language, counts) in merged {
            reject_if(
                counts.is_empty(),
                format!("language {language:?} has no alphabetic sample text"),
            )?;
            profiles.push(LangProfile {
                language,
                ranks: rank_profile(&counts, profile_size),
            });
        }
        Ok(LangIdentifier {
            profiles,
            profile_size,
            max_n,
        })
    }

    pub fn languages(&self) -> Vec<String> {
        self.profiles.iter().map(|p| p.language.clone()).collect()
    }

    /// Rank candidate languages for `text`, best (lowest
    /// distance) first, language-name tie-breaks.
    pub fn identify(&self, text: &str) -> Res<Vec<LangScore>> {
        let counts = char_ngram_counts(text, self.max_n)?;
        reject_if(counts.is_empty(), "text has no alphabetic content")?;
        let doc_profile = rank_profile(&counts, self.profile_size);
        let penalty = self.profile_size;
        let mut rows: Vec<(usize, String)> = self
            .profiles
            .iter()
            .map(|profile| {
                let mut distance = 0usize;
                for (gram, doc_rank) in &doc_profile {
                    match profile.ranks.get(gram) {
                        Some(lang_rank) => {
                            distance = distance.saturating_add(doc_rank.abs_diff(*lang_rank));
                        }
                        None => distance = distance.saturating_add(penalty),
                    }
                }
                (distance, profile.language.clone())
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let best = rows.first().map(|r| r.0).unwrap_or(0) as f64;
        let second = rows.get(1).map(|r| r.0).unwrap_or(usize::MAX) as f64;
        let out = rows
            .into_iter()
            .enumerate()
            .map(|(i, (distance, language))| {
                let confidence = if i == 0 {
                    if second.is_finite() && second > best {
                        ((second - best) / second).clamp(0.0, 1.0)
                    } else if second == best {
                        0.0
                    } else {
                        1.0
                    }
                } else {
                    0.0
                };
                LangScore {
                    language,
                    distance,
                    confidence,
                }
            })
            .collect();
        Ok(out)
    }

    /// The single most likely language for `text`.
    pub fn detect(&self, text: &str) -> Res<LangScore> {
        self.identify(text)?
            .into_iter()
            .next()
            .ok_or_else(|| err("identifier produced no scores"))
    }
}

/// Built-in training samples (short public-domain-style prose
/// written for this module) for eight Latin-script languages.
const BUILTIN_LANG_SAMPLES: &[(&str, &str)] = &[
    (
        "en",
        "The quick brown fox jumps over the lazy dog near the river bank. \
         When the morning light came through the window, she opened the \
         book and began to read the story of the old house on the hill. \
         People who work with their hands often know things that others \
         never learn, and the value of patience is clear to anyone who \
         has waited for the right moment to act.",
    ),
    (
        "es",
        "El zorro marrón rápido salta sobre el perro perezoso cerca del río. \
         Cuando la luz de la mañana entró por la ventana, ella abrió el \
         libro y comenzó a leer la historia de la casa vieja en la colina. \
         Las personas que trabajan con las manos a menudo saben cosas que \
         otros nunca aprenden, y el valor de la paciencia es claro para \
         cualquiera que haya esperado el momento adecuado para actuar.",
    ),
    (
        "fr",
        "Le renard brun rapide saute par-dessus le chien paresseux près de \
         la rivière. Quand la lumière du matin est entrée par la fenêtre, \
         elle a ouvert le livre et a commencé à lire l'histoire de la \
         vieille maison sur la colline. Les gens qui travaillent de leurs \
         mains savent souvent des choses que les autres n'apprennent \
         jamais, et la valeur de la patience est claire pour quiconque a \
         attendu le bon moment pour agir.",
    ),
    (
        "de",
        "Der schnelle braune Fuchs springt über den faulen Hund in der Nähe \
         des Flusses. Als das Morgenlicht durch das Fenster kam, öffnete \
         sie das Buch und begann, die Geschichte des alten Hauses auf dem \
         Hügel zu lesen. Menschen, die mit ihren Händen arbeiten, wissen \
         oft Dinge, die andere nie lernen, und der Wert der Geduld ist \
         jedem klar, der auf den richtigen Moment zum Handeln gewartet hat.",
    ),
    (
        "pt",
        "A raposa marrom rápida salta sobre o cachorro preguiçoso perto do \
         rio. Quando a luz da manhã entrou pela janela, ela abriu o livro \
         e começou a ler a história da casa velha na colina. As pessoas \
         que trabalham com as mãos muitas vezes sabem coisas que os \
         outros nunca aprendem, e o valor da paciência é claro para \
         qualquer pessoa que esperou o momento certo para agir.",
    ),
    (
        "it",
        "La volpe marrone veloce salta sopra il cane pigro vicino al fiume. \
         Quando la luce del mattino è entrata dalla finestra, ha aperto il \
         libro e ha iniziato a leggere la storia della vecchia casa sulla \
         collina. Le persone che lavorano con le mani spesso sanno cose \
         che gli altri non imparano mai, e il valore della pazienza è \
         chiaro per chiunque abbia aspettato il momento giusto per agire.",
    ),
    (
        "nl",
        "De snelle bruine vos springt over de luie hond in de buurt van de \
         rivier. Toen het ochtendlicht door het raam kwam, opende ze het \
         boek en begon ze het verhaal van het oude huis op de heuvel te \
         lezen. Mensen die met hun handen werken, weten vaak dingen die \
         anderen nooit leren, en de waarde van geduld is duidelijk voor \
         iedereen die op het juiste moment heeft gewacht om te handelen.",
    ),
    (
        "sv",
        "Den snabba bruna räven hoppar över den lata hunden nära floden. \
         När morgonljuset kom genom fönstret öppnade hon boken och började \
         läsa berättelsen om det gamla huset på kullen. Människor som \
         arbetar med sina händer vet ofta saker som andra aldrig lär sig, \
         och värdet av tålamod är tydligt för alla som har väntat på rätt \
         ögonblick att agera.",
    ),
];

/// Languages the built-in identifier knows.
pub fn builtin_languages() -> Vec<&'static str> {
    BUILTIN_LANG_SAMPLES.iter().map(|(lang, _)| *lang).collect()
}

/// Identify the language of `text` against the built-in profiles.
/// Short texts (under ~20 letters) are inherently unreliable;
/// the returned confidence reflects the winning margin.
pub fn identify_language(text: &str) -> Res<Vec<LangScore>> {
    let samples: Vec<(String, String)> = BUILTIN_LANG_SAMPLES
        .iter()
        .map(|(lang, sample)| ((*lang).to_string(), (*sample).to_string()))
        .collect();
    let identifier = LangIdentifier::train(&samples, 300, MAX_LANG_NGRAM)?;
    identifier.identify(text)
}

/// Coarse Unicode script buckets for the histogram below.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Script21 {
    Latin,
    Cyrillic,
    Greek,
    Arabic,
    Hebrew,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Devanagari,
    Armenian,
    Georgian,
    Thai,
    Other,
}

fn script_of(c: char) -> Script21 {
    match c as u32 {
        0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => Script21::Latin,
        0x0400..=0x04FF | 0x0500..=0x052F => Script21::Cyrillic,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => Script21::Greek,
        0x0590..=0x05FF => Script21::Hebrew,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF => Script21::Arabic,
        0x0900..=0x097F => Script21::Devanagari,
        0x0E00..=0x0E7F => Script21::Thai,
        0x10A0..=0x10FF => Script21::Georgian,
        0x0530..=0x058F => Script21::Armenian,
        0x3040..=0x309F => Script21::Hiragana,
        0x30A0..=0x30FF => Script21::Katakana,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => Script21::Han,
        0xAC00..=0xD7AF | 0x1100..=0x11FF => Script21::Hangul,
        _ => Script21::Other,
    }
}

/// One row of [`script_histogram`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScriptShare {
    pub script: Script21,
    pub letters: usize,
    pub fraction: f64,
}

/// Letter counts by script, largest first (script tie-break).
/// Non-letters are ignored.
pub fn script_histogram(text: &str) -> Res<Vec<ScriptShare>> {
    check_text(text, "text")?;
    let mut counts: BTreeMap<Script21, usize> = BTreeMap::new();
    let mut total = 0usize;
    for c in text.chars() {
        if c.is_alphabetic() {
            *counts.entry(script_of(c)).or_insert(0) += 1;
            total = total.saturating_add(1);
        }
    }
    let mut rows: Vec<(f64, ScriptShare)> = counts
        .into_iter()
        .map(|(script, letters)| {
            let fraction = if total > 0 {
                letters as f64 / total as f64
            } else {
                0.0
            };
            (
                fraction,
                ScriptShare {
                    script,
                    letters,
                    fraction,
                },
            )
        })
        .collect();
    sort_scored(&mut rows, |a, b| a.script.cmp(&b.script));
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

/// The dominant script of `text`, if it has any letters.
pub fn dominant_script(text: &str) -> Res<Option<Script21>> {
    Ok(script_histogram(text)?.first().map(|row| row.script))
}

// 4. TextRank extractive summarization + keywords
/// One sentence with its byte span in the source text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sentence21 {
    pub text: String,
    pub start: usize,
    pub end: usize,
    pub index: usize,
}

const SENTENCE_ABBREVIATIONS: &[&str] = &[
    "mr", "mrs", "ms", "dr", "prof", "sr", "jr", "st", "vs", "etc", "e.g", "i.e", "fig", "no",
    "vol", "pp", "approx", "dept", "est", "inc", "ltd", "co", "u.s", "u.k", "a.m", "p.m",
];

/// Split prose into sentences. Handles abbreviations (`Dr.`,
/// `e.g.`), decimals (`3.14`), initials (`J. R. R.`), ellipses and
/// closing quotes/brackets after the terminator. A trailing
/// fragment without a terminator still counts as a sentence.
pub fn split_sentences21(text: &str) -> Res<Vec<Sentence21>> {
    check_text(text, "text")?;
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut sentences: Vec<Sentence21> = Vec::new();
    let mut start: Option<usize> = None; // byte offset of sentence start
    let mut i = 0usize;
    let push = |sentences: &mut Vec<Sentence21>, from: usize, to: usize| -> Res<()> {
        let slice = &text[from..to];
        let trimmed = slice.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        reject_if(
            sentences.len() >= MAX_LEAP21_SENTENCES,
            format!("text exceeds {MAX_LEAP21_SENTENCES} sentences"),
        )?;
        let lead = slice.len() - slice.trim_start().len();
        let index = sentences.len();
        sentences.push(Sentence21 {
            text: trimmed.to_string(),
            start: from + lead,
            end: from + lead + trimmed.len(),
            index,
        });
        Ok(())
    };
    while i < chars.len() {
        let (byte, c) = chars[i];
        if start.is_none() {
            if c.is_whitespace() {
                i += 1;
                continue;
            }
            start = Some(byte);
        }
        if c == '.' || c == '!' || c == '?' || c == '…' {
            // Decimal point between digits is not a terminator.
            if c == '.' {
                let prev_digit = i > 0 && chars[i - 1].1.is_ascii_digit();
                let next_digit = chars.get(i + 1).is_some_and(|(_, n)| n.is_ascii_digit());
                if prev_digit && next_digit {
                    i += 1;
                    continue;
                }
                // Abbreviation / initial check: word before '.'.
                // Only the longest abbreviation (6 chars) or a
                // single initial can match, so scan back a
                // bounded window: an unbounded walk (with
                // insert(0)) is quadratic/cubic on dotted floods.
                let mut rev: Vec<char> = Vec::new();
                let mut j = i;
                while j > 0 && rev.len() < 16 {
                    let pc = chars[j - 1].1;
                    if pc.is_alphabetic() || pc == '.' {
                        rev.push(pc.to_ascii_lowercase());
                        j -= 1;
                    } else {
                        break;
                    }
                }
                let truncated = j > 0
                    && rev.len() == 16
                    && (chars[j - 1].1.is_alphabetic() || chars[j - 1].1 == '.');
                let word: String = if truncated {
                    String::new()
                } else {
                    rev.iter().rev().collect()
                };
                let word = word.trim_end_matches('.');
                if SENTENCE_ABBREVIATIONS.contains(&word)
                    || (word.chars().count() == 1 && word.chars().all(|c| c.is_alphabetic()))
                {
                    i += 1;
                    continue;
                }
            }
            // Consume terminator run (..., ?!, …) and closers.
            let mut end_byte = byte + c.len_utf8();
            let mut k = i + 1;
            while k < chars.len() && matches!(chars[k].1, '.' | '!' | '?' | '…') {
                end_byte = chars[k].0 + chars[k].1.len_utf8();
                k += 1;
            }
            while k < chars.len() && matches!(chars[k].1, '"' | '\'' | ')' | ']' | '}' | '”' | '’')
            {
                end_byte = chars[k].0 + chars[k].1.len_utf8();
                k += 1;
            }
            // Only a boundary if followed by whitespace or end.
            let boundary = k >= chars.len() || chars[k].1.is_whitespace();
            if boundary {
                if let Some(from) = start.take() {
                    push(&mut sentences, from, end_byte)?;
                }
                i = k;
                continue;
            }
        }
        i += 1;
    }
    if let Some(from) = start.take() {
        push(&mut sentences, from, text.len())?;
    }
    Ok(sentences)
}

/// Options for [`summarize_textrank`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SummaryOptions {
    /// Most sentences to select (1..=100).
    pub max_sentences: usize,
    /// PageRank damping in [0, 1). Default 0.85.
    pub damping: f64,
    /// MMR trade-off in [0, 1]: 1 = pure TextRank order,
    /// lower values penalize redundancy. Default 0.7.
    pub mmr_lambda: f64,
    /// Sentences with fewer content tokens are not selectable
    /// (unless nothing else qualifies). Default 3.
    pub min_content_tokens: usize,
}

impl Default for SummaryOptions {
    fn default() -> Self {
        SummaryOptions {
            max_sentences: 3,
            damping: 0.85,
            mmr_lambda: 0.7,
            min_content_tokens: 3,
        }
    }
}

impl SummaryOptions {
    fn validate(&self) -> Res<()> {
        reject_if(self.max_sentences == 0, "max_sentences must be at least 1")?;
        reject_if(self.max_sentences > 100, "max_sentences exceeds 100")?;
        check_range(self.damping, 0.0, 0.999, "damping")?;
        check_range(self.mmr_lambda, 0.0, 1.0, "mmr_lambda")?;
        reject_if(
            self.min_content_tokens > 1_000,
            "min_content_tokens exceeds 1000",
        )
    }
}

/// One selected summary sentence.
#[derive(Clone, Debug, PartialEq)]
pub struct SummarySentence {
    pub index: usize,
    pub text: String,
    pub score: f64,
}

/// Result of [`summarize_textrank`].
#[derive(Clone, Debug, PartialEq)]
pub struct Summary21 {
    /// Selected sentences in original document order.
    pub sentences: Vec<SummarySentence>,
    /// The selected sentences joined with single spaces.
    pub text: String,
    pub total_sentences: usize,
    pub iterations: usize,
    pub converged: bool,
}

fn content_terms(text: &str) -> Res<BTreeSet<String>> {
    let tokens = ir_tokenize(text)?;
    Ok(tokens
        .into_iter()
        .map(|t| t.term)
        .filter(|t| !is_leap21_stopword(t))
        .collect())
}

/// Classic TextRank sentence similarity: shared content terms
/// normalized by log sentence lengths.
fn sentence_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let shared = a.intersection(b).count() as f64;
    if shared == 0.0 {
        return 0.0;
    }
    let denom = (a.len() as f64).ln() + (b.len() as f64).ln();
    if denom <= 0.0 {
        // Both single-term sentences sharing that term.
        return shared;
    }
    shared / denom
}

/// Weighted PageRank over a dense similarity matrix. Returns
/// (scores, iterations run, converged). Deterministic: fixed
/// node order, no randomness.
fn pagerank(weights: &[Vec<f64>], damping: f64) -> (Vec<f64>, usize, bool) {
    let n = weights.len();
    if n == 0 {
        return (Vec::new(), 0, true);
    }
    let out_sum: Vec<f64> = weights
        .iter()
        .map(|row| row.iter().filter(|w| w.is_finite() && **w > 0.0).sum())
        .collect();
    let mut scores = vec![1.0 / n as f64; n];
    let mut iterations = 0usize;
    let mut converged = false;
    for iter in 0..MAX_LEAP21_ITERATIONS.min(200) {
        iterations = iter + 1;
        let mut next = vec![(1.0 - damping) / n as f64; n];
        for (j, row) in weights.iter().enumerate() {
            if out_sum[j] <= 0.0 {
                // Dangling node: spread its mass uniformly.
                let share = damping * scores[j] / n as f64;
                for slot in next.iter_mut() {
                    *slot += share;
                }
                continue;
            }
            for (i, w) in row.iter().enumerate() {
                if *w > 0.0 && w.is_finite() && i != j {
                    next[i] += damping * scores[j] * w / out_sum[j];
                }
            }
        }
        let delta: f64 = next
            .iter()
            .zip(scores.iter())
            .map(|(a, b)| (a - b).abs())
            .sum();
        scores = next;
        if delta < 1e-6 {
            converged = true;
            break;
        }
    }
    (scores, iterations, converged)
}

/// Extractive summary: TextRank over the sentence similarity
/// graph, then MMR selection, presented in document order.
pub fn summarize_textrank(text: &str, options: &SummaryOptions) -> Res<Summary21> {
    options.validate()?;
    let sentences = split_sentences21(text)?;
    reject_if(sentences.is_empty(), "text has no sentences")?;
    let mut term_sets: Vec<BTreeSet<String>> = Vec::with_capacity(sentences.len());
    let mut budget = Budget::new(MAX_LEAP21_TOTAL_TOKENS);
    for sentence in &sentences {
        budget.charge(
            sentence.text.len().min(MAX_LEAP21_TOKENS_PER_DOC),
            "summary",
        )?;
        term_sets.push(content_terms(&sentence.text)?);
    }
    let n = sentences.len();
    // Similarity matrix; n is capped at MAX_LEAP21_SENTENCES so
    // this is at most 2000x2000 f64 in the worst case, and the
    // budget charge below refuses pathological inputs first.
    let mut pair_budget = Budget::new(4_000_000);
    pair_budget.charge(n.saturating_mul(n), "sentence similarity matrix")?;
    let mut weights = vec![vec![0.0f64; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let sim = sentence_similarity(&term_sets[i], &term_sets[j]);
            weights[i][j] = sim;
            weights[j][i] = sim;
        }
    }
    let (scores, iterations, converged) = pagerank(&weights, options.damping);
    let max_score = scores.iter().copied().fold(0.0f64, f64::max);
    let eligible: Vec<usize> = (0..n)
        .filter(|&i| term_sets[i].len() >= options.min_content_tokens)
        .collect();
    let pool: Vec<usize> = if eligible.is_empty() {
        (0..n).collect()
    } else {
        eligible
    };
    // MMR greedy selection.
    let mut selected: Vec<usize> = Vec::new();
    let mut remaining: Vec<usize> = pool;
    while selected.len() < options.max_sentences && !remaining.is_empty() {
        let mut best: Option<(f64, usize)> = None;
        for &cand in &remaining {
            let relevance = if max_score > 0.0 {
                scores[cand] / max_score
            } else {
                0.0
            };
            let redundancy = selected
                .iter()
                .map(|&sel| sentence_similarity(&term_sets[cand], &term_sets[sel]))
                .fold(0.0f64, f64::max);
            let value =
                options.mmr_lambda * relevance - (1.0 - options.mmr_lambda) * redundancy.min(1.0);
            let better = match best {
                None => true,
                Some((best_value, best_idx)) => {
                    value.total_cmp(&best_value) == std::cmp::Ordering::Greater
                        || (value == best_value && cand < best_idx)
                }
            };
            if better {
                best = Some((value, cand));
            }
        }
        let Some((_, chosen)) = best else { break };
        selected.push(chosen);
        remaining.retain(|&i| i != chosen);
    }
    selected.sort_unstable();
    let summary_sentences: Vec<SummarySentence> = selected
        .iter()
        .map(|&i| SummarySentence {
            index: sentences[i].index,
            text: sentences[i].text.clone(),
            score: scores[i],
        })
        .collect();
    let joined = summary_sentences
        .iter()
        .map(|s| s.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    reject_if(
        joined.len() > MAX_LEAP21_OUTPUT,
        "summary exceeds output cap",
    )?;
    Ok(Summary21 {
        sentences: summary_sentences,
        text: joined,
        total_sentences: n,
        iterations,
        converged,
    })
}

/// One TextRank keyword.
#[derive(Clone, Debug, PartialEq)]
pub struct Keyword21 {
    pub term: String,
    pub score: f64,
    pub occurrences: usize,
}

/// TextRank keywords: PageRank over the content-word
/// co-occurrence graph (window of 4 tokens), best first.
pub fn textrank_keywords(text: &str, limit: usize) -> Res<Vec<Keyword21>> {
    check_text(text, "text")?;
    reject_if(limit == 0, "limit must be at least 1")?;
    reject_if(
        limit > MAX_LEAP21_RESULTS,
        format!("limit exceeds {MAX_LEAP21_RESULTS}"),
    )?;
    let tokens = ir_tokenize(text)?;
    let content: Vec<String> = tokens
        .into_iter()
        .map(|t| t.term)
        .filter(|t| !is_leap21_stopword(t) && t.chars().count() > 1)
        .collect();
    reject_if(content.is_empty(), "text has no content words")?;
    let mut vocab: BTreeMap<String, usize> = BTreeMap::new();
    let mut occurrences: Vec<usize> = Vec::new();
    for term in &content {
        match vocab.get(term) {
            Some(&idx) => occurrences[idx] = occurrences[idx].saturating_add(1),
            None => {
                reject_if(
                    vocab.len() >= 2_000,
                    "keyword graph exceeds 2000 distinct terms",
                )?;
                vocab.insert(term.clone(), occurrences.len());
                occurrences.push(1);
            }
        }
    }
    let n = vocab.len();
    let ids: Vec<usize> = content.iter().map(|t| vocab[t]).collect();
    let mut weights = vec![vec![0.0f64; n]; n];
    const WINDOW: usize = 4;
    for (pos, &a) in ids.iter().enumerate() {
        for &b in ids.iter().skip(pos + 1).take(WINDOW - 1) {
            if a != b {
                weights[a][b] += 1.0;
                weights[b][a] += 1.0;
            }
        }
    }
    let (scores, _, _) = pagerank(&weights, 0.85);
    let mut rows: Vec<(f64, Keyword21)> = vocab
        .into_iter()
        .map(|(term, idx)| {
            (
                scores[idx],
                Keyword21 {
                    term,
                    score: scores[idx],
                    occurrences: occurrences[idx],
                },
            )
        })
        .collect();
    sort_scored(&mut rows, |a, b| a.term.cmp(&b.term));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

// 5. RAKE keyphrase extraction
/// Options for [`rake_keyphrases`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RakeOptions {
    /// Longest candidate phrase, in words (1..=8). Default 4.
    pub max_phrase_words: usize,
    /// Phrases occurring fewer times are dropped. Default 1.
    pub min_frequency: usize,
    /// Most phrases to return. Default 20.
    pub limit: usize,
}

impl Default for RakeOptions {
    fn default() -> Self {
        RakeOptions {
            max_phrase_words: 4,
            min_frequency: 1,
            limit: 20,
        }
    }
}

/// One RAKE keyphrase.
#[derive(Clone, Debug, PartialEq)]
pub struct Keyphrase21 {
    pub phrase: String,
    pub score: f64,
    pub frequency: usize,
    pub words: usize,
}

/// RAKE (Rapid Automatic Keyword Extraction): candidate phrases
/// are maximal content-word runs split by stopwords and
/// punctuation; each word scores degree/frequency over the
/// candidate co-occurrence graph, and a phrase scores the sum of
/// its word scores. Deterministic phrase tie-breaks.
pub fn rake_keyphrases(text: &str, options: &RakeOptions) -> Res<Vec<Keyphrase21>> {
    check_text(text, "text")?;
    reject_if(options.max_phrase_words == 0, "max_phrase_words at least 1")?;
    reject_if(options.max_phrase_words > 8, "max_phrase_words exceeds 8")?;
    reject_if(options.min_frequency == 0, "min_frequency at least 1")?;
    reject_if(options.limit == 0, "limit must be at least 1")?;
    reject_if(
        options.limit > MAX_LEAP21_RESULTS,
        format!("limit exceeds {MAX_LEAP21_RESULTS}"),
    )?;
    // Candidate phrases: split on stopwords and on any character
    // that is not alphanumeric/apostrophe/space.
    let mut candidates: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut budget = Budget::new(MAX_LEAP21_TOTAL_TOKENS);
    let flush = |current: &mut Vec<String>, candidates: &mut Vec<Vec<String>>| {
        if !current.is_empty() {
            // Over-long runs are chunked, not dropped, so a
            // stopword-free wall of text still yields phrases.
            for chunk in current.chunks(options.max_phrase_words) {
                candidates.push(chunk.to_vec());
            }
            current.clear();
        }
    };
    for segment in text.split(|c: char| !(c.is_alphanumeric() || c == '\'' || c.is_whitespace())) {
        for word in segment.split_whitespace() {
            budget.charge(1, "RAKE token scan")?;
            let term: String = word
                .trim_matches('\'')
                .chars()
                .flat_map(|c| c.to_lowercase())
                .collect();
            if term.is_empty() || is_leap21_stopword(&term) || term.chars().all(|c| c.is_numeric())
            {
                flush(&mut current, &mut candidates);
            } else {
                current.push(term);
            }
        }
        flush(&mut current, &mut candidates);
    }
    flush(&mut current, &mut candidates);
    reject_if(candidates.is_empty(), "text has no candidate phrases")?;
    // Word frequency and degree (co-occurrences within phrases,
    // counting the word itself, per the original RAKE paper).
    let mut frequency: BTreeMap<String, usize> = BTreeMap::new();
    let mut degree: BTreeMap<String, usize> = BTreeMap::new();
    for phrase in &candidates {
        for word in phrase {
            *frequency.entry(word.clone()).or_insert(0) += 1;
            let slot = degree.entry(word.clone()).or_insert(0);
            *slot = slot.saturating_add(phrase.len());
        }
    }
    reject_if(
        frequency.len() > MAX_LEAP21_VOCAB,
        format!("vocabulary exceeds {MAX_LEAP21_VOCAB} terms"),
    )?;
    let word_score = |word: &str| -> f64 {
        let freq = frequency.get(word).copied().unwrap_or(0) as f64;
        let deg = degree.get(word).copied().unwrap_or(0) as f64;
        if freq > 0.0 {
            deg / freq
        } else {
            0.0
        }
    };
    let mut phrase_rows: BTreeMap<String, (f64, usize, usize)> = BTreeMap::new();
    for phrase in &candidates {
        let key = phrase.join(" ");
        let score: f64 = phrase.iter().map(|w| word_score(w)).sum();
        let entry = phrase_rows.entry(key).or_insert((score, 0, phrase.len()));
        entry.1 = entry.1.saturating_add(1);
    }
    let mut rows: Vec<(f64, Keyphrase21)> = phrase_rows
        .into_iter()
        .filter(|(_, (_, freq, _))| *freq >= options.min_frequency)
        .map(|(phrase, (score, frequency, words))| {
            (
                score,
                Keyphrase21 {
                    phrase,
                    score,
                    frequency,
                    words,
                },
            )
        })
        .collect();
    sort_scored(&mut rows, |a, b| a.phrase.cmp(&b.phrase));
    rows.truncate(options.limit);
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

/// One row of [`keyword_density`].
#[derive(Clone, Debug, PartialEq)]
pub struct DensityRow {
    pub term: String,
    pub count: usize,
    /// Occurrences as a percentage of all tokens.
    pub percent: f64,
}

/// Most frequent content terms with their density, best first.
pub fn keyword_density(text: &str, limit: usize, include_stopwords: bool) -> Res<Vec<DensityRow>> {
    reject_if(limit == 0, "limit must be at least 1")?;
    reject_if(
        limit > MAX_LEAP21_RESULTS,
        format!("limit exceeds {MAX_LEAP21_RESULTS}"),
    )?;
    let tokens = ir_tokenize(text)?;
    reject_if(tokens.is_empty(), "text has no tokens")?;
    let total = tokens.len() as f64;
    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for tok in tokens {
        if include_stopwords || !is_leap21_stopword(&tok.term) {
            *freq.entry(tok.term).or_insert(0) += 1;
        }
    }
    let mut rows: Vec<(f64, DensityRow)> = freq
        .into_iter()
        .map(|(term, count)| {
            (
                count as f64,
                DensityRow {
                    term,
                    count,
                    percent: count as f64 * 100.0 / total,
                },
            )
        })
        .collect();
    sort_scored(&mut rows, |a, b| a.term.cmp(&b.term));
    rows.truncate(limit);
    Ok(rows.into_iter().map(|(_, r)| r).collect())
}

// 6. K-means document clustering + text similarity
/// Deterministic xorshift64* PRNG for k-means++ seeding. Same
/// seed, same clusters, on every platform and run.
#[derive(Clone, Debug)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        XorShift64 {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [0, 1).
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// Options for [`cluster_documents`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterOptions {
    /// Number of clusters (1..=64, at most the document count).
    pub k: usize,
    /// Lloyd iteration cap (1..=1000). Default 100.
    pub max_iterations: usize,
    /// Seed for k-means++ initialization. Default 42.
    pub seed: u64,
    /// Top terms reported per cluster. Default 5.
    pub top_terms: usize,
}

impl Default for ClusterOptions {
    fn default() -> Self {
        ClusterOptions {
            k: 3,
            max_iterations: 100,
            seed: 42,
            top_terms: 5,
        }
    }
}

/// One cluster from [`cluster_documents`].
#[derive(Clone, Debug, PartialEq)]
pub struct Cluster21 {
    pub id: usize,
    /// Indices into the input slice, ascending.
    pub documents: Vec<usize>,
    pub top_terms: Vec<String>,
    /// Mean cosine distance of members to the centroid.
    pub mean_distance: f64,
}

/// Result of [`cluster_documents`].
#[derive(Clone, Debug, PartialEq)]
pub struct ClusterReport {
    pub clusters: Vec<Cluster21>,
    /// Cluster id per input document, in input order.
    pub assignments: Vec<usize>,
    pub iterations: usize,
    pub converged: bool,
    /// Sum of squared cosine distances to assigned centroids.
    pub inertia: f64,
    pub vocabulary: usize,
}

type SparseVec = BTreeMap<usize, f64>;

fn sparse_dot(a: &SparseVec, b: &SparseVec) -> f64 {
    // Iterate the smaller map; BTreeMap order is deterministic.
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    small
        .iter()
        .map(|(idx, value)| value * large.get(idx).copied().unwrap_or(0.0))
        .sum()
}

fn sparse_norm(a: &SparseVec) -> f64 {
    a.values().map(|v| v * v).sum::<f64>().sqrt()
}

fn normalize_sparse(a: &mut SparseVec) {
    let norm = sparse_norm(a);
    if norm > 0.0 && norm.is_finite() {
        for value in a.values_mut() {
            *value /= norm;
        }
    }
}

/// Build L2-normalized TF-IDF vectors for a corpus. Shared by
/// clustering; returns (vectors, vocabulary in index order).
fn tfidf_vectors(texts: &[&str]) -> Res<(Vec<SparseVec>, Vec<String>)> {
    reject_if(texts.is_empty(), "corpus must contain a document")?;
    reject_if(
        texts.len() > MAX_LEAP21_DOCS,
        format!("corpus exceeds {MAX_LEAP21_DOCS} documents"),
    )?;
    let mut per_doc: Vec<BTreeMap<String, usize>> = Vec::with_capacity(texts.len());
    let mut doc_freq: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_tokens = 0usize;
    for text in texts {
        check_text(text, "document")?;
        let freq = term_frequencies(text)?;
        let doc_tokens: usize = freq.values().sum();
        total_tokens = total_tokens.saturating_add(doc_tokens);
        reject_if(
            total_tokens > MAX_LEAP21_TOTAL_TOKENS,
            format!("corpus exceeds {MAX_LEAP21_TOTAL_TOKENS} tokens"),
        )?;
        for term in freq.keys() {
            *doc_freq.entry(term.clone()).or_insert(0) += 1;
        }
        per_doc.push(freq);
    }
    reject_if(
        doc_freq.len() > MAX_LEAP21_VOCAB,
        format!("vocabulary exceeds {MAX_LEAP21_VOCAB} terms"),
    )?;
    let vocabulary: Vec<String> = doc_freq.keys().cloned().collect();
    let term_index: BTreeMap<&str, usize> = vocabulary
        .iter()
        .enumerate()
        .map(|(i, t)| (t.as_str(), i))
        .collect();
    let n = texts.len() as f64;
    let mut vectors = Vec::with_capacity(texts.len());
    for freq in &per_doc {
        let mut vector: SparseVec = BTreeMap::new();
        for (term, count) in freq {
            let df = doc_freq.get(term).copied().unwrap_or(1) as f64;
            let idf = ((n + 1.0) / (df + 1.0)).ln() + 1.0;
            let tf = 1.0 + (*count as f64).ln();
            if let Some(&idx) = term_index.get(term.as_str()) {
                vector.insert(idx, tf * idf);
            }
        }
        normalize_sparse(&mut vector);
        vectors.push(vector);
    }
    Ok((vectors, vocabulary))
}

/// Cluster documents with k-means over TF-IDF vectors using
/// cosine distance. Initialization is seeded k-means++, empty
/// clusters are reseeded to the worst-served document, and every
/// tie breaks toward the lowest index, so a given (corpus,
/// options) pair always yields the same report.
pub fn cluster_documents(texts: &[&str], options: &ClusterOptions) -> Res<ClusterReport> {
    reject_if(options.k == 0, "k must be at least 1")?;
    reject_if(options.k > 64, "k exceeds 64")?;
    reject_if(
        options.k > texts.len(),
        "k must not exceed the document count",
    )?;
    reject_if(options.max_iterations == 0, "max_iterations at least 1")?;
    reject_if(
        options.max_iterations > MAX_LEAP21_ITERATIONS,
        format!("max_iterations exceeds {MAX_LEAP21_ITERATIONS}"),
    )?;
    reject_if(options.top_terms > 50, "top_terms exceeds 50")?;
    let (vectors, vocabulary) = tfidf_vectors(texts)?;
    let n = vectors.len();
    let k = options.k;
    let mut rng = XorShift64::new(options.seed);
    // k-means++ seeding.
    let mut centroids: Vec<SparseVec> = Vec::with_capacity(k);
    centroids.push(vectors[rng.below(n)].clone());
    while centroids.len() < k {
        let distances: Vec<f64> = vectors
            .iter()
            .map(|v| {
                centroids
                    .iter()
                    .map(|c| 1.0 - sparse_dot(v, c))
                    .fold(f64::INFINITY, f64::min)
                    .max(0.0)
            })
            .collect();
        let total: f64 = distances.iter().map(|d| d * d).sum();
        let chosen = if total <= 0.0 || !total.is_finite() {
            // All documents coincide with a centroid; take the
            // first document not already a centroid verbatim.
            (0..n)
                .find(|&i| !centroids.contains(&vectors[i]))
                .unwrap_or(0)
        } else {
            let mut target = rng.next_f64() * total;
            let mut pick = n - 1;
            for (i, d) in distances.iter().enumerate() {
                target -= d * d;
                if target <= 0.0 {
                    pick = i;
                    break;
                }
            }
            pick
        };
        centroids.push(vectors[chosen].clone());
    }
    // Lloyd iterations.
    let mut assignments = vec![usize::MAX; n];
    let mut iterations = 0usize;
    let mut converged = false;
    for iter in 0..options.max_iterations {
        iterations = iter + 1;
        let mut changed = false;
        for (i, vector) in vectors.iter().enumerate() {
            let mut best = 0usize;
            let mut best_dist = f64::INFINITY;
            for (c, centroid) in centroids.iter().enumerate() {
                let dist = 1.0 - sparse_dot(vector, centroid);
                if dist < best_dist {
                    best_dist = dist;
                    best = c;
                }
            }
            if assignments[i] != best {
                assignments[i] = best;
                changed = true;
            }
        }
        // Recompute centroids; reseed empty ones.
        let mut sums: Vec<SparseVec> = vec![BTreeMap::new(); k];
        let mut counts = vec![0usize; k];
        for (i, vector) in vectors.iter().enumerate() {
            counts[assignments[i]] += 1;
            for (idx, value) in vector {
                *sums[assignments[i]].entry(*idx).or_insert(0.0) += value;
            }
        }
        for c in 0..k {
            if counts[c] > 0 {
                let mut centroid = std::mem::take(&mut sums[c]);
                normalize_sparse(&mut centroid);
                centroids[c] = centroid;
            } else {
                // Reseed to the document farthest from its own
                // centroid (lowest index on ties).
                let mut worst = 0usize;
                let mut worst_dist = f64::NEG_INFINITY;
                for (i, vector) in vectors.iter().enumerate() {
                    let dist = 1.0 - sparse_dot(vector, &centroids[assignments[i]]);
                    if dist > worst_dist {
                        worst_dist = dist;
                        worst = i;
                    }
                }
                // proof17: reseeding to an identical /
                // worst-distance-0 document changed nothing
                // yet forced max_iterations of Lloyd rounds
                // and reported non-convergence.
                if worst_dist > 0.0 && centroids[c] != vectors[worst] {
                    centroids[c] = vectors[worst].clone();
                    changed = true;
                }
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    // Final report.
    let mut inertia = 0.0f64;
    let mut clusters: Vec<Cluster21> = Vec::with_capacity(k);
    for c in 0..k {
        let members: Vec<usize> = (0..n).filter(|&i| assignments[i] == c).collect();
        let mut dist_sum = 0.0f64;
        for &i in &members {
            let dist = (1.0 - sparse_dot(&vectors[i], &centroids[c])).max(0.0);
            dist_sum += dist;
            inertia += dist * dist;
        }
        let mut term_rows: Vec<(f64, String)> = centroids[c]
            .iter()
            .filter_map(|(idx, weight)| vocabulary.get(*idx).map(|t| (*weight, t.clone())))
            .collect();
        sort_scored(&mut term_rows, |a, b| a.cmp(b));
        term_rows.truncate(options.top_terms);
        clusters.push(Cluster21 {
            id: c,
            documents: members.clone(),
            top_terms: term_rows.into_iter().map(|(_, t)| t).collect(),
            mean_distance: if members.is_empty() {
                0.0
            } else {
                dist_sum / members.len() as f64
            },
        });
    }
    Ok(ClusterReport {
        clusters,
        assignments,
        iterations,
        converged,
        inertia,
        vocabulary: vocabulary.len(),
    })
}

/// Cosine similarity of two texts over raw term frequencies, in
/// [0, 1]. Empty texts score 0 against everything.
pub fn cosine_similarity_texts(a: &str, b: &str) -> Res<f64> {
    let fa = term_frequencies(a)?;
    let fb = term_frequencies(b)?;
    if fa.is_empty() || fb.is_empty() {
        return Ok(0.0);
    }
    let dot: f64 = fa
        .iter()
        .map(|(term, count)| *count as f64 * fb.get(term).copied().unwrap_or(0) as f64)
        .sum();
    let norm = |f: &BTreeMap<String, usize>| -> f64 {
        f.values()
            .map(|c| (*c as f64) * (*c as f64))
            .sum::<f64>()
            .sqrt()
    };
    let denom = norm(&fa) * norm(&fb);
    if denom <= 0.0 || !denom.is_finite() {
        return Ok(0.0);
    }
    Ok((dot / denom).clamp(0.0, 1.0))
}

/// Jaccard similarity of the distinct term sets of two texts.
pub fn jaccard_similarity_texts(a: &str, b: &str) -> Res<f64> {
    let fa = term_frequencies(a)?;
    let fb = term_frequencies(b)?;
    if fa.is_empty() && fb.is_empty() {
        return Ok(1.0);
    }
    if fa.is_empty() || fb.is_empty() {
        return Ok(0.0);
    }
    let intersection = fa.keys().filter(|t| fb.contains_key(*t)).count() as f64;
    let union = (fa.len() + fb.len()) as f64 - intersection;
    if union <= 0.0 {
        return Ok(0.0);
    }
    Ok((intersection / union).clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_index() -> SearchIndex {
        SearchIndex::build(&[
            IndexDocument::new(
                "rust-guide",
                "Rust programming guide",
                "Rust is a systems programming language. Rust emphasizes \
                 safety and speed. Cargo builds Rust projects.",
            ),
            IndexDocument::new(
                "python-guide",
                "Python programming guide",
                "Python is a scripting language. Python emphasizes \
                 readability. Pip installs Python packages.",
            ),
            IndexDocument::new(
                "cooking",
                "Cooking basics",
                "Fresh basil and tomatoes make a simple sauce. \
                 Cook the pasta in salted water.",
            ),
            IndexDocument::new(
                "rust-async",
                "Async Rust",
                "Async Rust uses futures and executors. Tokio is a \
                 popular async runtime for Rust services.",
            ),
        ])
        .unwrap()
    }

    // --- tokenizer / shared ---

    #[test]
    fn tokenize_basic_offsets_and_case() {
        let tokens = ir_tokenize("Hello, WORLD! foo42").unwrap();
        let terms: Vec<&str> = tokens.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(terms, ["hello", "world", "foo42"]);
        assert_eq!((tokens[0].start, tokens[0].end), (0, 5));
        assert_eq!(tokens[2].position, 2);
    }

    #[test]
    fn tokenize_apostrophes() {
        let tokens = ir_tokenize("don't stop 'quoted' rock'n'roll").unwrap();
        let terms: Vec<&str> = tokens.iter().map(|t| t.term.as_str()).collect();
        assert_eq!(terms, ["don't", "stop", "quoted", "rock'n'roll"]);
    }

    #[test]
    fn tokenize_unicode() {
        let tokens = ir_tokenize("café naïve 東京").unwrap();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].term, "café");
        // Byte offsets stay on char boundaries.
        for t in &tokens {
            assert!("café naïve 東京".is_char_boundary(t.start));
            assert!("café naïve 東京".is_char_boundary(t.end));
        }
    }

    #[test]
    fn tokenize_empty_and_punct_only() {
        assert!(ir_tokenize("").unwrap().is_empty());
        assert!(ir_tokenize("!?.,;—…").unwrap().is_empty());
    }

    #[test]
    fn tokenize_oversize_refused() {
        let big = "a ".repeat(MAX_LEAP21_BYTES);
        assert!(ir_tokenize(&big).is_err());
    }

    #[test]
    fn tokenize_token_cap_refused() {
        let many = "word ".repeat(MAX_LEAP21_TOKENS_PER_DOC + 1);
        assert!(ir_tokenize(&many).is_err());
    }

    #[test]
    fn stopwords_sorted_and_lookup() {
        let mut sorted = LEAP21_STOPWORDS.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, LEAP21_STOPWORDS);
        assert!(is_leap21_stopword("the"));
        assert!(!is_leap21_stopword("rust"));
        assert!(!is_leap21_stopword(""));
    }

    #[test]
    fn term_frequencies_counts() {
        let freq = term_frequencies("b a b c a b").unwrap();
        assert_eq!(freq.get("a"), Some(&2));
        assert_eq!(freq.get("b"), Some(&3));
        assert_eq!(freq.get("c"), Some(&1));
    }

    // --- search ---

    #[test]
    fn bm25_ranks_relevant_first() {
        let index = sample_index();
        let hits = index
            .search_text("rust programming", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits[0].doc_id, "rust-guide");
        assert!(hits.iter().all(|h| h.score > 0.0 && h.score.is_finite()));
        // Cooking doc shares no terms and must not appear.
        assert!(hits.iter().all(|h| h.doc_id != "cooking"));
    }

    #[test]
    fn tfidf_mode_also_ranks() {
        let index = sample_index();
        let options = SearchOptions {
            mode: RankingMode::TfIdf,
            ..SearchOptions::default()
        };
        let hits = index.search_text("python packages", &options).unwrap();
        assert_eq!(hits[0].doc_id, "python-guide");
    }

    #[test]
    fn title_weight_boosts_title_matches() {
        let index = SearchIndex::build(&[
            IndexDocument::new("body-doc", "unrelated", "zebra zebra"),
            IndexDocument::new("title-doc", "zebra", "unrelated words here"),
        ])
        .unwrap();
        let hits = index
            .search_text("zebra", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits[0].doc_id, "title-doc");
        let no_boost = SearchOptions {
            title_weight: 0.0,
            ..SearchOptions::default()
        };
        let hits = index.search_text("zebra", &no_boost).unwrap();
        assert_eq!(hits[0].doc_id, "body-doc");
    }

    #[test]
    fn phrase_query_requires_consecutive() {
        let index = sample_index();
        let hits = index
            .search_text("\"systems programming\"", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_id, "rust-guide");
        let hits = index
            .search_text("\"programming systems\"", &SearchOptions::default())
            .unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn required_and_excluded_terms() {
        let index = sample_index();
        let hits = index
            .search_text("rust +async", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_id, "rust-async");
        let hits = index
            .search_text("programming -python", &SearchOptions::default())
            .unwrap();
        assert!(hits.iter().all(|h| h.doc_id != "python-guide"));
        assert!(hits.iter().any(|h| h.doc_id == "rust-guide"));
    }

    #[test]
    fn field_restricted_query() {
        let index = sample_index();
        let hits = index
            .search_text("title:cooking", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_id, "cooking");
        // "basil" is body-only.
        let hits = index
            .search_text("title:basil", &SearchOptions::default())
            .unwrap();
        assert!(hits.is_empty());
        let hits = index
            .search_text("body:basil", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn explanation_sums_to_score() {
        let index = sample_index();
        let hits = index
            .search_text("rust safety cargo", &SearchOptions::default())
            .unwrap();
        let hit = &hits[0];
        let sum: f64 = hit.explanation.iter().map(|t| t.contribution).sum();
        assert!((sum - hit.score).abs() < 1e-9);
        assert_eq!(hit.matched_terms.len(), hit.explanation.len());
    }

    #[test]
    fn snippet_contains_match_and_ellipses() {
        let index = sample_index();
        let hits = index
            .search_text("basil", &SearchOptions::default())
            .unwrap();
        let snippet = hits[0].snippet.as_deref().unwrap();
        assert!(snippet.to_lowercase().contains("basil"));
    }

    #[test]
    fn snippet_unicode_boundaries() {
        let body = format!("{} needle {}", "é".repeat(200), "ü".repeat(200));
        let snippet = make_snippet(&body, &["needle".to_string()], 40).unwrap();
        assert!(snippet.contains("needle"));
        assert!(snippet.starts_with('…'));
        assert!(make_snippet(&body, &["absent".to_string()], 40).is_none());
        assert!(make_snippet("", &["x".to_string()], 40).is_none());
        assert!(make_snippet(&body, &[], 40).is_none());
        assert!(make_snippet(&body, &["needle".to_string()], 0).is_none());
    }

    #[test]
    fn index_stats_and_df_idf() {
        let index = sample_index();
        let stats = index.stats();
        assert_eq!(stats.documents, 4);
        assert!(stats.vocabulary > 10);
        assert!(stats.average_doc_len > 0.0);
        assert_eq!(index.document_frequency("RUST"), 2);
        assert_eq!(index.document_frequency("nonexistent"), 0);
        assert!(index.idf("basil") > index.idf("rust"));
        assert_eq!(index.idf("nonexistent"), 0.0);
    }

    #[test]
    fn search_limit_and_empty_index() {
        let index = sample_index();
        let options = SearchOptions {
            limit: 1,
            ..SearchOptions::default()
        };
        assert_eq!(index.search_text("rust", &options).unwrap().len(), 1);
        let empty = SearchIndex::build(&[]).unwrap();
        assert!(empty
            .search_text("rust", &SearchOptions::default())
            .unwrap()
            .is_empty());
        assert_eq!(empty.stats().documents, 0);
    }

    #[test]
    fn search_deterministic_tie_break() {
        let docs: Vec<IndexDocument> = ["b-doc", "a-doc", "c-doc"]
            .iter()
            .map(|id| IndexDocument::new(*id, "same", "identical body text"))
            .collect();
        let index = SearchIndex::build(&docs).unwrap();
        let hits = index
            .search_text("identical", &SearchOptions::default())
            .unwrap();
        let ids: Vec<&str> = hits.iter().map(|h| h.doc_id.as_str()).collect();
        assert_eq!(ids, ["a-doc", "b-doc", "c-doc"]);
    }

    #[test]
    fn index_rejects_duplicates_and_bad_ids() {
        let dup = [
            IndexDocument::new("x", "t", "b"),
            IndexDocument::new("x", "t", "b"),
        ];
        assert!(SearchIndex::build(&dup).is_err());
        assert!(SearchIndex::build(&[IndexDocument::new("", "t", "b")]).is_err());
        assert!(SearchIndex::build(&[IndexDocument::new("a\nb", "t", "b")]).is_err());
    }

    #[test]
    fn query_parse_errors() {
        assert!(parse_search_query("").is_err());
        assert!(parse_search_query("   ").is_err());
        assert!(parse_search_query("-only -excluded").is_err());
        assert!(parse_search_query("\"unterminated").is_err());
        assert!(parse_search_query("\"\"").is_err());
        assert!(parse_search_query("+").is_err());
        let too_many = "term ".repeat(MAX_QUERY_CLAUSES + 1);
        assert!(parse_search_query(&too_many).is_err());
    }

    #[test]
    fn query_parse_shapes() {
        let q = parse_search_query("+title:rust -\"exact phrase\" body:cargo plain").unwrap();
        assert_eq!(q.clauses.len(), 4);
        assert!(matches!(
            q.clauses[0],
            QueryClause::Term {
                required: true,
                field: QueryField::Title,
                ..
            }
        ));
        assert!(matches!(
            q.clauses[1],
            QueryClause::Phrase { excluded: true, .. }
        ));
    }

    #[test]
    fn search_options_validated() {
        let index = sample_index();
        for options in [
            SearchOptions {
                k1: f64::NAN,
                ..SearchOptions::default()
            },
            SearchOptions {
                k1: 0.0,
                ..SearchOptions::default()
            },
            SearchOptions {
                b: 1.5,
                ..SearchOptions::default()
            },
            SearchOptions {
                b: f64::INFINITY,
                ..SearchOptions::default()
            },
            SearchOptions {
                title_weight: -1.0,
                ..SearchOptions::default()
            },
            SearchOptions {
                limit: 0,
                ..SearchOptions::default()
            },
            SearchOptions {
                limit: MAX_LEAP21_RESULTS + 1,
                ..SearchOptions::default()
            },
        ] {
            assert!(index.search_text("rust", &options).is_err());
        }
    }

    // --- naive Bayes ---

    fn spam_samples() -> Vec<LabeledText> {
        vec![
            LabeledText::new("spam", "win money now free prize claim your cash"),
            LabeledText::new("spam", "free money winner claim prize now"),
            LabeledText::new("spam", "cheap pills buy now discount offer"),
            LabeledText::new("ham", "meeting moved to friday afternoon please"),
            LabeledText::new("ham", "the report is attached for your review"),
            LabeledText::new("ham", "lunch tomorrow with the team at noon"),
        ]
    }

    #[test]
    fn nb_multinomial_classifies() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Multinomial, 1.0).unwrap();
        assert_eq!(model.classify("free prize money").unwrap().label, "spam");
        assert_eq!(model.classify("team meeting friday").unwrap().label, "ham");
        let scores = model.predict("free money").unwrap();
        let total: f64 = scores.iter().map(|s| s.probability).sum();
        assert!((total - 1.0).abs() < 1e-9);
        assert!(scores[0].probability > scores[1].probability);
    }

    #[test]
    fn nb_bernoulli_classifies() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Bernoulli, 1.0).unwrap();
        assert_eq!(model.classify("winner cash prize").unwrap().label, "spam");
        assert_eq!(
            model.classify("report review attached").unwrap().label,
            "ham"
        );
    }

    #[test]
    fn nb_incremental_training() {
        let mut model = NaiveBayes::new(NbModelKind::Multinomial, 0.5).unwrap();
        assert!(model.predict("anything").is_err());
        model.add_samples(&spam_samples()).unwrap();
        assert_eq!(model.training_documents(), 6);
        assert_eq!(model.class_labels(), ["ham", "spam"]);
        assert!(model.vocabulary_size() > 10);
        assert_eq!(model.classify("free cash").unwrap().label, "spam");
    }

    #[test]
    fn nb_unseen_terms_and_empty_text() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Multinomial, 1.0).unwrap();
        // All-unseen terms: falls back to the (equal) priors,
        // deterministically the alphabetically first label.
        let scores = model.predict("zanzibar quixotic").unwrap();
        assert_eq!(scores.len(), 2);
        assert!((scores[0].probability - 0.5).abs() < 1e-9);
        assert!(model.predict("").is_ok());
    }

    #[test]
    fn nb_explain_and_top_terms() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Multinomial, 1.0).unwrap();
        let rows = model.explain("free free money", "spam", 5).unwrap();
        assert_eq!(rows[0].term, "free");
        assert_eq!(rows[0].count, 2);
        assert!(model.explain("free", "nope", 5).is_err());
        assert!(model.explain("free", "spam", 0).is_err());
        let top = model.top_terms("spam", 3).unwrap();
        assert_eq!(top.len(), 3);
        assert!(top
            .iter()
            .any(|r| ["free", "money", "now", "prize"].contains(&r.term.as_str())));
    }

    #[test]
    fn nb_alpha_validated() {
        for alpha in [0.0, -1.0, f64::NAN, f64::INFINITY, 101.0] {
            assert!(NaiveBayes::new(NbModelKind::Multinomial, alpha).is_err());
        }
        assert!(NaiveBayes::train(&spam_samples()[..1], NbModelKind::Multinomial, 1.0).is_err());
    }

    #[test]
    fn nb_evaluation_report() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Multinomial, 1.0).unwrap();
        let report = evaluate_classifier(&model, &spam_samples()).unwrap();
        assert_eq!(report.samples, 6);
        assert!(report.accuracy > 0.8);
        assert_eq!(report.confusion.iter().map(|c| c.count).sum::<usize>(), 6);
        for class in &report.per_class {
            assert!((0.0..=1.0).contains(&class.precision));
            assert!((0.0..=1.0).contains(&class.recall));
            assert!((0.0..=1.0).contains(&class.f1));
        }
        assert!(evaluate_classifier(&model, &[]).is_err());
    }

    #[test]
    fn nb_evaluation_unseen_label() {
        let model = NaiveBayes::train(&spam_samples(), NbModelKind::Multinomial, 1.0).unwrap();
        let samples = vec![LabeledText::new("other", "free money prize")];
        let report = evaluate_classifier(&model, &samples).unwrap();
        assert_eq!(report.accuracy, 0.0);
        let other = report
            .per_class
            .iter()
            .find(|c| c.label == "other")
            .unwrap();
        assert_eq!(other.recall, 0.0);
        assert_eq!(other.support, 1);
    }

    // --- language identification ---

    #[test]
    fn langid_builtin_english() {
        let scores = identify_language(
            "The history of the small town by the river is long and the \
             people who live there have always worked the land with care.",
        )
        .unwrap();
        assert_eq!(scores[0].language, "en");
        assert!(scores[0].confidence > 0.0);
    }

    #[test]
    fn langid_builtin_spanish_french_german() {
        let es = identify_language(
            "La historia del pueblo pequeño junto al río es larga y la \
             gente que vive allí siempre ha trabajado la tierra con cuidado.",
        )
        .unwrap();
        assert_eq!(es[0].language, "es");
        let fr = identify_language(
            "L'histoire du petit village près de la rivière est longue et \
             les gens qui y vivent ont toujours travaillé la terre avec soin.",
        )
        .unwrap();
        assert_eq!(fr[0].language, "fr");
        let de = identify_language(
            "Die Geschichte der kleinen Stadt am Fluss ist lang und die \
             Menschen, die dort leben, haben das Land immer mit Sorgfalt \
             bearbeitet und ihre Häuser mit eigenen Händen gebaut.",
        )
        .unwrap();
        assert_eq!(de[0].language, "de");
    }

    #[test]
    fn langid_custom_training() {
        let samples = vec![
            (
                "xx".to_string(),
                "aaaa bbbb aaaa cccc aaaa bbbb dddd aaaa".to_string(),
            ),
            (
                "yy".to_string(),
                "zzzz yyyy zzzz xxxx zzzz yyyy wwww zzzz".to_string(),
            ),
        ];
        let id = LangIdentifier::train(&samples, 100, 3).unwrap();
        assert_eq!(id.languages(), ["xx", "yy"]);
        assert_eq!(id.detect("aaaa bbbb aaaa").unwrap().language, "xx");
        assert_eq!(id.detect("zzzz yyyy").unwrap().language, "yy");
    }

    #[test]
    fn langid_errors() {
        assert!(identify_language("12345 !!!").is_err());
        assert!(identify_language("").is_err());
        assert!(LangIdentifier::train(&[], 100, 3).is_err());
        let one = vec![("en".to_string(), "hello world".to_string())];
        assert!(LangIdentifier::train(&one, 100, 3).is_err());
        let two = vec![
            ("en".to_string(), "hello world".to_string()),
            ("fr".to_string(), "bonjour monde".to_string()),
        ];
        assert!(LangIdentifier::train(&two, 0, 3).is_err());
        assert!(LangIdentifier::train(&two, MAX_LANG_PROFILE_GRAMS + 1, 3).is_err());
        assert!(LangIdentifier::train(&two, 100, 0).is_err());
        assert!(LangIdentifier::train(&two, 100, MAX_LANG_NGRAM + 1).is_err());
        let blank = vec![
            ("en".to_string(), "hello world".to_string()),
            ("fr".to_string(), "12345".to_string()),
        ];
        assert!(LangIdentifier::train(&blank, 100, 3).is_err());
    }

    #[test]
    fn langid_normalize_and_ngrams() {
        assert_eq!(
            normalize_for_langid("Hello,  WORLD! 42").unwrap(),
            "hello world"
        );
        let counts = char_ngram_counts("ab ab", 2).unwrap();
        assert_eq!(counts.get("ab"), Some(&2));
        assert!(counts.contains_key(" a"));
        assert!(char_ngram_counts("ab", 0).is_err());
    }

    #[test]
    fn script_histogram_buckets() {
        let rows = script_histogram("hello мир γειά").unwrap();
        assert_eq!(rows[0].script, Script21::Latin);
        assert!(rows.iter().any(|r| r.script == Script21::Cyrillic));
        assert!(rows.iter().any(|r| r.script == Script21::Greek));
        let total: f64 = rows.iter().map(|r| r.fraction).sum();
        assert!((total - 1.0).abs() < 1e-9);
        assert_eq!(
            dominant_script("你好世界朋友 hi").unwrap(),
            Some(Script21::Han)
        );
        assert_eq!(dominant_script("12345").unwrap(), None);
        assert_eq!(
            dominant_script("こんにちは").unwrap(),
            Some(Script21::Hiragana)
        );
        assert_eq!(
            dominant_script("안녕하세요").unwrap(),
            Some(Script21::Hangul)
        );
        assert_eq!(dominant_script("مرحبا").unwrap(), Some(Script21::Arabic));
    }

    #[test]
    fn builtin_languages_listed() {
        assert_eq!(builtin_languages().len(), 8);
        assert!(builtin_languages().contains(&"en"));
    }

    // --- summarization ---

    const ARTICLE: &str = "Cats are small domesticated mammals known for their independence. \
        Dogs are loyal domesticated animals often called humanity's best friend. \
        Cats sleep for long hours and groom themselves carefully every day. \
        Many households keep cats as pets because cats are quiet and clean. \
        Dogs need daily walks and regular exercise to stay healthy and happy. \
        The history of cats as pets stretches back thousands of years to Egypt. \
        Birds can fly using wings covered with light feathers. \
        Cats hunt mice and small birds with remarkable patience and skill.";

    #[test]
    fn sentence_split_basic() {
        let sentences = split_sentences21("One here. Two there! Three where?").unwrap();
        assert_eq!(sentences.len(), 3);
        assert_eq!(sentences[0].text, "One here.");
        assert_eq!(sentences[2].index, 2);
    }

    #[test]
    fn sentence_split_abbreviations_decimals_initials() {
        let text = "Dr. Smith paid 3.14 dollars, e.g. in cash. J. R. Tolkien wrote books. \
                    It was 5 p.m. when he left.";
        let sentences = split_sentences21(text).unwrap();
        assert_eq!(sentences.len(), 3);
        assert!(sentences[0].text.starts_with("Dr. Smith"));
        assert!(sentences[1].text.starts_with("J. R. Tolkien"));
    }

    #[test]
    fn sentence_split_quotes_ellipsis_fragment() {
        let sentences =
            split_sentences21("She said \"go now.\" Then waited... finally left").unwrap();
        assert_eq!(sentences.len(), 3);
        assert_eq!(sentences[2].text, "finally left");
        assert!(split_sentences21("").unwrap().is_empty());
        assert!(split_sentences21("   \n  ").unwrap().is_empty());
    }

    #[test]
    fn sentence_split_offsets_slice_source() {
        let text = "  First sentence here. Second one follows!  ";
        let sentences = split_sentences21(text).unwrap();
        for s in &sentences {
            assert_eq!(&text[s.start..s.end], s.text);
        }
    }

    #[test]
    fn textrank_summary_picks_central_sentences() {
        let summary = summarize_textrank(
            ARTICLE,
            &SummaryOptions {
                max_sentences: 2,
                ..SummaryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(summary.sentences.len(), 2);
        assert_eq!(summary.total_sentences, 8);
        assert!(summary.converged);
        // Selected in document order, about the dominant topic.
        assert!(summary.sentences[0].index < summary.sentences[1].index);
        assert!(summary.text.to_lowercase().contains("cat"));
        assert!(summary.sentences.iter().all(|s| s.score > 0.0));
    }

    #[test]
    fn textrank_summary_all_and_single() {
        let one = summarize_textrank("Only one sentence lives here.", &SummaryOptions::default())
            .unwrap();
        assert_eq!(one.sentences.len(), 1);
        let all = summarize_textrank(
            ARTICLE,
            &SummaryOptions {
                max_sentences: 100,
                mmr_lambda: 1.0,
                ..SummaryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(all.sentences.len(), 8);
    }

    #[test]
    fn textrank_mmr_diversifies() {
        let text = "The river flows through the valley toward the sea. \
                    The river flows through the valley toward the ocean. \
                    Mountains rise above the valley with snowy peaks. \
                    The river valley supports farms and small villages.";
        let pure = summarize_textrank(
            text,
            &SummaryOptions {
                max_sentences: 2,
                mmr_lambda: 1.0,
                ..SummaryOptions::default()
            },
        )
        .unwrap();
        let diverse = summarize_textrank(
            text,
            &SummaryOptions {
                max_sentences: 2,
                mmr_lambda: 0.0,
                ..SummaryOptions::default()
            },
        )
        .unwrap();
        // Pure relevance may take both near-duplicates; MMR with
        // lambda 0 must not.
        let diverse_idx: Vec<usize> = diverse.sentences.iter().map(|s| s.index).collect();
        assert!(!(diverse_idx.contains(&0) && diverse_idx.contains(&1)));
        assert_eq!(pure.sentences.len(), 2);
    }

    #[test]
    fn summary_options_validated() {
        for options in [
            SummaryOptions {
                max_sentences: 0,
                ..SummaryOptions::default()
            },
            SummaryOptions {
                max_sentences: 101,
                ..SummaryOptions::default()
            },
            SummaryOptions {
                damping: 1.0,
                ..SummaryOptions::default()
            },
            SummaryOptions {
                damping: f64::NAN,
                ..SummaryOptions::default()
            },
            SummaryOptions {
                mmr_lambda: -0.1,
                ..SummaryOptions::default()
            },
            SummaryOptions {
                mmr_lambda: f64::INFINITY,
                ..SummaryOptions::default()
            },
        ] {
            assert!(summarize_textrank(ARTICLE, &options).is_err());
        }
        assert!(summarize_textrank("", &SummaryOptions::default()).is_err());
        assert!(summarize_textrank("   ", &SummaryOptions::default()).is_err());
    }

    #[test]
    fn summary_sentence_cap() {
        let text = "Short one. ".repeat(MAX_LEAP21_SENTENCES + 1);
        assert!(split_sentences21(&text).is_err());
        assert!(summarize_textrank(&text, &SummaryOptions::default()).is_err());
    }

    #[test]
    fn textrank_keywords_rank_topic_words() {
        let keywords = textrank_keywords(ARTICLE, 5).unwrap();
        assert_eq!(keywords.len(), 5);
        assert!(keywords.iter().any(|k| k.term == "cats"));
        assert!(keywords.windows(2).all(|w| w[0].score >= w[1].score));
        assert!(textrank_keywords("", 5).is_err());
        assert!(textrank_keywords(ARTICLE, 0).is_err());
        assert!(textrank_keywords("the and of to", 5).is_err());
    }

    // --- RAKE / density ---

    #[test]
    fn rake_extracts_keyphrases() {
        let text = "Machine learning models learn from data. \
                    Deep machine learning uses neural networks. \
                    Machine learning applications include speech recognition \
                    and machine translation systems.";
        let phrases = rake_keyphrases(text, &RakeOptions::default()).unwrap();
        assert!(!phrases.is_empty());
        assert!(phrases
            .iter()
            .any(|p| p.phrase.contains("machine learning")));
        assert!(phrases.windows(2).all(|w| w[0].score >= w[1].score));
        assert!(phrases.iter().all(|p| p.words <= 4));
    }

    #[test]
    fn rake_min_frequency_and_limit() {
        let text = "red fox jumps. red fox jumps. blue bird sings.";
        let phrases = rake_keyphrases(
            text,
            &RakeOptions {
                min_frequency: 2,
                limit: 5,
                ..RakeOptions::default()
            },
        )
        .unwrap();
        assert!(phrases.iter().all(|p| p.frequency >= 2));
        assert!(phrases
            .iter()
            .any(|p| p.phrase == "red fox jumps" || p.phrase.contains("red fox")));
        let limited = rake_keyphrases(
            text,
            &RakeOptions {
                limit: 1,
                ..RakeOptions::default()
            },
        )
        .unwrap();
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn rake_errors_and_hostile() {
        assert!(rake_keyphrases("", &RakeOptions::default()).is_err());
        assert!(rake_keyphrases("the and of", &RakeOptions::default()).is_err());
        assert!(rake_keyphrases(
            "hello world",
            &RakeOptions {
                max_phrase_words: 0,
                ..RakeOptions::default()
            }
        )
        .is_err());
        assert!(rake_keyphrases(
            "hello world",
            &RakeOptions {
                max_phrase_words: 9,
                ..RakeOptions::default()
            }
        )
        .is_err());
        // Stopword-free wall chunks instead of exploding.
        let wall = "alpha ".repeat(5_000);
        let phrases = rake_keyphrases(&wall, &RakeOptions::default()).unwrap();
        assert!(phrases.iter().all(|p| p.words <= 4));
    }

    #[test]
    fn keyword_density_rows() {
        let rows = keyword_density("cat dog cat bird cat dog", 3, false).unwrap();
        assert_eq!(rows[0].term, "cat");
        assert_eq!(rows[0].count, 3);
        assert!((rows[0].percent - 50.0).abs() < 1e-9);
        let with_stop = keyword_density("the cat and the dog", 5, true).unwrap();
        assert_eq!(with_stop[0].term, "the");
        assert!(keyword_density("", 3, false).is_err());
        assert!(keyword_density("cat", 0, false).is_err());
    }

    // --- clustering / similarity ---

    fn topic_docs() -> Vec<&'static str> {
        vec![
            "the cat sat on the mat and the cat purred",
            "dogs bark and dogs run in the park with dogs",
            "cats and kittens play with yarn and cats sleep",
            "the dog fetched the ball and the dog ran",
            "quantum computers use qubits and quantum gates",
            "qubits entangle in quantum circuits and computers",
        ]
    }

    #[test]
    fn kmeans_separates_topics() {
        let docs = topic_docs();
        let report = cluster_documents(
            &docs,
            &ClusterOptions {
                k: 3,
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.assignments.len(), 6);
        assert_eq!(report.clusters.len(), 3);
        // Quantum docs cluster together, apart from pets.
        assert_eq!(report.assignments[4], report.assignments[5]);
        assert_ne!(report.assignments[4], report.assignments[0]);
        assert!(report.inertia.is_finite() && report.inertia >= 0.0);
        assert!(report.vocabulary > 10);
        let total: usize = report.clusters.iter().map(|c| c.documents.len()).sum();
        assert_eq!(total, 6);
    }

    #[test]
    fn kmeans_deterministic_same_seed() {
        let docs = topic_docs();
        let options = ClusterOptions {
            k: 3,
            seed: 7,
            ..ClusterOptions::default()
        };
        let a = cluster_documents(&docs, &options).unwrap();
        let b = cluster_documents(&docs, &options).unwrap();
        assert_eq!(a.assignments, b.assignments);
        assert_eq!(a.inertia, b.inertia);
    }

    #[test]
    fn kmeans_k_equals_n_and_one() {
        let docs = topic_docs();
        let report = cluster_documents(
            &docs,
            &ClusterOptions {
                k: 6,
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        assert!(report.clusters.iter().all(|c| c.documents.len() == 1));
        let one = cluster_documents(
            &docs,
            &ClusterOptions {
                k: 1,
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        assert_eq!(one.clusters[0].documents.len(), 6);
        assert!(!one.clusters[0].top_terms.is_empty());
    }

    #[test]
    fn kmeans_identical_docs_no_panic() {
        let docs = vec!["same words here", "same words here", "same words here"];
        let report = cluster_documents(
            &docs,
            &ClusterOptions {
                k: 2,
                max_iterations: 10,
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.assignments.len(), 3);
        assert!(report.inertia.is_finite());
    }

    #[test]
    fn kmeans_errors() {
        let docs = topic_docs();
        assert!(cluster_documents(
            &docs,
            &ClusterOptions {
                k: 0,
                ..Default::default()
            }
        )
        .is_err());
        assert!(cluster_documents(
            &docs,
            &ClusterOptions {
                k: 7,
                ..Default::default()
            }
        )
        .is_err());
        assert!(cluster_documents(
            &docs,
            &ClusterOptions {
                k: 65,
                ..Default::default()
            }
        )
        .is_err());
        assert!(cluster_documents(
            &docs,
            &ClusterOptions {
                max_iterations: 0,
                ..Default::default()
            }
        )
        .is_err());
        assert!(cluster_documents(&[], &ClusterOptions::default()).is_err());
    }

    #[test]
    fn cosine_and_jaccard_similarity() {
        assert!((cosine_similarity_texts("a b c", "a b c").unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(cosine_similarity_texts("a b", "c d").unwrap(), 0.0);
        assert_eq!(cosine_similarity_texts("", "a").unwrap(), 0.0);
        let partial = cosine_similarity_texts("cat dog cat", "cat bird").unwrap();
        assert!(partial > 0.0 && partial < 1.0);
        assert_eq!(jaccard_similarity_texts("a b", "b a").unwrap(), 1.0);
        assert_eq!(jaccard_similarity_texts("", "").unwrap(), 1.0);
        assert_eq!(jaccard_similarity_texts("a", "").unwrap(), 0.0);
        let j = jaccard_similarity_texts("a b c", "b c d").unwrap();
        assert!((j - 0.5).abs() < 1e-9);
    }

    // --- hostile / cross-cutting ---

    #[test]
    fn hostile_inputs_do_not_panic() {
        let hostile = [
            "\u{0}\u{1}\u{2} control chars \u{7f}",
            "🦀🦀🦀 crab crab crab 🦀",
            "a\u{0301} combining marks e\u{0301} test",
            "\u{202e}reversed bidi text\u{202c} normal",
            "word\u{00a0}nbsp\u{2003}em-space",
        ];
        for text in hostile {
            let _ = ir_tokenize(text).unwrap();
            let _ = split_sentences21(text).unwrap();
            let _ = script_histogram(text).unwrap();
            let _ = rake_keyphrases(text, &RakeOptions::default());
            let _ = summarize_textrank(text, &SummaryOptions::default());
            let _ = textrank_keywords(text, 5);
            let _ = cosine_similarity_texts(text, text).unwrap();
        }
    }

    #[test]
    fn error_display_offsets() {
        let plain = Leap21Error::plain("boom");
        assert_eq!(format!("{plain}"), "boom");
        let at = Leap21Error::at(42, "boom");
        assert_eq!(format!("{at}"), "boom (at byte 42)");
    }

    #[test]
    fn repeated_word_floods_stay_bounded() {
        // One token repeated: vocabulary stays 1, scores finite.
        let text = "spam ".repeat(10_000);
        let model = NaiveBayes::train(
            &[
                LabeledText::new("a", text.clone()),
                LabeledText::new("b", "ham eggs toast"),
            ],
            NbModelKind::Bernoulli,
            1.0,
        )
        .unwrap();
        let scores = model.predict(&text).unwrap();
        assert!(scores.iter().all(|s| s.probability.is_finite()));
        let index = SearchIndex::build(&[IndexDocument::new("d", "t", text.as_str())]).unwrap();
        let hits = index
            .search_text("spam", &SearchOptions::default())
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].score.is_finite());
    }
    #[test]
    fn proof7b_query_and_sentence_hostile() {
        // NBSP / NEL continuation bytes must not be read as
        // whitespace mid-char.
        for q in ["a\u{a0}b", "Å\u{85}b", "\u{a0}", "title:a\u{a0}b"] {
            let _ = parse_search_query(q);
        }
        assert!(parse_search_query("rust editor").is_ok());
        // Abbreviation scan must stay bounded on dotted floods.
        let text = "a.".repeat(100_000);
        let s = split_sentences21(&text).unwrap();
        assert!(!s.is_empty());
        assert_eq!(
            split_sentences21("Dr. Smith left. He stayed.")
                .unwrap()
                .len(),
            2
        );
    }
}
