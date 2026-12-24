//! Concordance and corpus statistics (Leap-11): word
//! frequencies, n-grams, keyword-in-context (KWIC) lines,
//! collocations, dispersion, and log-likelihood keyness
//! against a reference text. `analysis` reports document
//! size/readability and `spell` checks words against a
//! dictionary; neither answers "what does this text actually
//! say, and which words are distinctive?"
//!
//! Tokenisation is deliberately simple and documented: a
//! word is a run of alphabetic characters with internal
//! apostrophes/hyphens kept (`don't`, `well-known` stay
//! whole; leading/trailing ones are trimmed). Digits break
//! words. Case folding is on by default. Sentence boundaries
//! (`.`, `!`, `?`, blank lines) stop n-grams and collocation
//! windows from leaking across sentences.
//!
//! Keyness uses the standard log-likelihood (G²) statistic
//! comparing a target text against a reference text, signed
//! so over-used words are positive and under-used negative.
//! It is a ranking aid, not a significance claim — no
//! p-values are printed because with editor-sized texts they
//! would mostly be theatre.
//!
//! Hostile-input rules: scanned bytes, token counts, stored
//! vocabulary and result lists are capped (totals stay
//! exact), and tokenisation is char-based so multibyte text
//! cannot panic it.

use std::collections::BTreeMap;

/// Most text one analysis scans.
pub const MAX_CONCORDANCE_BYTES: usize = 1024 * 1024;
/// Most tokens retained for n-gram/KWIC work.
pub const MAX_TOKENS: usize = 200_000;
/// Most distinct words stored in a frequency table.
pub const MAX_VOCABULARY: usize = 50_000;
/// Largest n for n-grams.
pub const MAX_NGRAM: usize = 5;
/// Cap on KWIC context words per side; an unbounded context
/// cloned the whole sentence per hit (quadratic memory).
pub const MAX_KWIC_CONTEXT: usize = 64;
/// Most KWIC lines one call returns (proof18: an unbounded
/// limit materialised every occurrence with cloned context).
pub const MAX_KWIC_RESULTS: usize = 1_000;

/// Common English stopwords filtered by default in frequency
/// and collocation views (never in KWIC — the user asked for
/// that word).
pub const STOPWORDS: &[&str] = &[
    "a", "about", "above", "after", "again", "all", "am", "an", "and", "any", "are", "as", "at",
    "be", "because", "been", "before", "being", "below", "between", "both", "but", "by", "could",
    "did", "do", "does", "doing", "down", "during", "each", "few", "for", "from", "further", "had",
    "has", "have", "having", "he", "her", "here", "hers", "him", "his", "how", "i", "if", "in",
    "into", "is", "it", "its", "just", "me", "more", "most", "my", "no", "nor", "not", "now", "of",
    "off", "on", "once", "only", "or", "other", "our", "out", "over", "own", "same", "she",
    "should", "so", "some", "such", "than", "that", "the", "their", "them", "then", "there",
    "these", "they", "this", "those", "through", "to", "too", "under", "until", "up", "very",
    "was", "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why", "will",
    "with", "you", "your",
];

pub fn is_stopword(word: &str) -> bool {
    STOPWORDS.binary_search(&word).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConcordanceOptions {
    pub case_fold: bool,
    pub exclude_stopwords: bool,
    /// Shortest word counted in frequency views.
    pub min_word_chars: usize,
}

impl Default for ConcordanceOptions {
    fn default() -> Self {
        ConcordanceOptions {
            case_fold: true,
            exclude_stopwords: true,
            min_word_chars: 1,
        }
    }
}

/// One token with its position. `sentence` increments at each
/// sentence boundary so windows can respect them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub word: String,
    pub start: usize,
    pub line: usize,
    pub sentence: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenStream {
    pub tokens: Vec<Token>,
    /// Exact token total, even past the storage cap.
    pub total_tokens: usize,
    pub sentences: usize,
    pub truncated: bool,
}

/// Tokenise `text` per the module rules.
pub fn tokenize(text: &str, case_fold: bool) -> TokenStream {
    let scan_len = text.len().min(MAX_CONCORDANCE_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    let mut stream = TokenStream {
        truncated: scan_end < text.len(),
        ..Default::default()
    };
    let scanned = &text[..scan_end];
    let mut line = 1usize;
    let mut sentence = 0usize;
    let mut current: Option<(usize, String)> = None; // (start, word)
    let mut prev_was_newline = false;

    let flush = |stream: &mut TokenStream,
                 current: &mut Option<(usize, String)>,
                 line: usize,
                 sentence: usize| {
        if let Some((start, raw)) = current.take() {
            let word = raw
                .trim_matches(|c| c == '\'' || c == '-' || c == '\u{2019}')
                .to_string();
            if word.chars().any(|c| c.is_alphabetic()) {
                stream.total_tokens += 1;
                if stream.tokens.len() < MAX_TOKENS {
                    stream.tokens.push(Token {
                        word,
                        start,
                        line,
                        sentence,
                    });
                } else {
                    stream.truncated = true;
                }
            }
        }
    };

    for (idx, ch) in scanned.char_indices() {
        if ch.is_alphabetic()
            || ((ch == '\'' || ch == '-' || ch == '\u{2019}') && current.is_some())
        {
            match &mut current {
                Some((_, word)) => {
                    if case_fold {
                        word.extend(ch.to_lowercase());
                    } else {
                        word.push(ch);
                    }
                }
                None => {
                    let mut word = String::new();
                    if case_fold {
                        word.extend(ch.to_lowercase());
                    } else {
                        word.push(ch);
                    }
                    current = Some((idx, word));
                }
            }
            prev_was_newline = false;
            continue;
        }
        flush(&mut stream, &mut current, line, sentence);
        match ch {
            '\n' => {
                line += 1;
                if prev_was_newline {
                    sentence += 1;
                }
                prev_was_newline = true;
            }
            '.' | '!' | '?' => {
                sentence += 1;
                prev_was_newline = false;
            }
            _ => {
                if !ch.is_whitespace() {
                    prev_was_newline = false;
                }
            }
        }
    }
    flush(&mut stream, &mut current, line, sentence);
    stream.sentences = if stream.total_tokens == 0 {
        0
    } else {
        sentence + 1
    };
    stream
}

fn keep(word: &str, options: &ConcordanceOptions) -> bool {
    word.chars().count() >= options.min_word_chars.max(1)
        && !(options.exclude_stopwords && is_stopword(&word.to_ascii_lowercase()))
}

/// One row of a frequency table.
#[derive(Clone, Debug, PartialEq)]
pub struct WordFreq {
    pub word: String,
    pub count: usize,
    /// Share of all kept tokens, `0.0..=1.0`.
    pub share: f64,
    pub first_line: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct FrequencyReport {
    pub words: Vec<WordFreq>,
    /// Tokens kept after filtering (the share denominator).
    pub kept_tokens: usize,
    pub total_tokens: usize,
    /// Distinct kept words.
    pub types: usize,
    /// Words occurring exactly once.
    pub hapax: usize,
    /// Types / kept tokens.
    pub type_token_ratio: f64,
    pub truncated: bool,
}

/// Word frequencies, most frequent first (ties alphabetical),
/// capped at `limit` rows (stats cover the whole vocabulary).
pub fn word_frequencies(text: &str, options: &ConcordanceOptions, limit: usize) -> FrequencyReport {
    let stream = tokenize(text, options.case_fold);
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut kept = 0usize;
    let mut vocab_truncated = false;
    for token in &stream.tokens {
        if !keep(&token.word, options) {
            continue;
        }
        kept += 1;
        match counts.get_mut(&token.word) {
            Some(entry) => entry.0 += 1,
            None => {
                if counts.len() < MAX_VOCABULARY {
                    counts.insert(token.word.clone(), (1, token.line));
                } else {
                    vocab_truncated = true;
                }
            }
        }
    }
    let types = counts.len();
    let hapax = counts.values().filter(|(c, _)| *c == 1).count();
    let mut words: Vec<WordFreq> = counts
        .into_iter()
        .map(|(word, (count, first_line))| WordFreq {
            word,
            count,
            share: if kept == 0 {
                0.0
            } else {
                count as f64 / kept as f64
            },
            first_line,
        })
        .collect();
    words.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.word.cmp(&b.word)));
    words.truncate(limit);
    FrequencyReport {
        words,
        kept_tokens: kept,
        total_tokens: stream.total_tokens,
        types,
        hapax,
        type_token_ratio: if kept == 0 {
            0.0
        } else {
            types as f64 / kept as f64
        },
        truncated: stream.truncated || vocab_truncated,
    }
}

/// One n-gram row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ngram {
    pub words: Vec<String>,
    pub count: usize,
}

impl Ngram {
    pub fn text(&self) -> String {
        self.words.join(" ")
    }
}

/// Most frequent n-grams (`n` clamped to `1..=MAX_NGRAM`),
/// never crossing sentence boundaries. Stopword filtering
/// applies to the token stream first, so with it on, bigrams
/// are of content words — documented, and the reason the
/// option exists.
pub fn ngrams(text: &str, n: usize, options: &ConcordanceOptions, limit: usize) -> Vec<Ngram> {
    let n = n.clamp(1, MAX_NGRAM);
    let stream = tokenize(text, options.case_fold);
    let kept: Vec<&Token> = stream
        .tokens
        .iter()
        .filter(|t| keep(&t.word, options))
        .collect();
    let mut counts: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    if kept.len() >= n {
        for window in kept.windows(n) {
            if window[0].sentence != window[n - 1].sentence {
                continue;
            }
            let key: Vec<String> = window.iter().map(|t| t.word.clone()).collect();
            if counts.len() < MAX_VOCABULARY || counts.contains_key(&key) {
                *counts.entry(key).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<Ngram> = counts
        .into_iter()
        .map(|(words, count)| Ngram { words, count })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.words.cmp(&b.words)));
    out.truncate(limit);
    out
}

/// One keyword-in-context line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kwic {
    pub line: usize,
    pub start: usize,
    /// Context words before the match (same sentence).
    pub left: Vec<String>,
    /// The matched word or phrase, as tokenised.
    pub keyword: String,
    pub right: Vec<String>,
}

impl Kwic {
    pub fn render(&self) -> String {
        let left = self.left.join(" ");
        let right = self.right.join(" ");
        match (left.is_empty(), right.is_empty()) {
            (true, true) => format!("[{}]", self.keyword),
            (true, false) => format!("[{}] {}", self.keyword, right),
            (false, true) => format!("{} [{}]", left, self.keyword),
            (false, false) => format!("{} [{}] {}", left, self.keyword, right),
        }
    }
}

/// Every occurrence of `query` (one word or a phrase) with
/// `context_words` of same-sentence context each side,
/// capped at `limit` lines. Matching is whole-token and
/// case-folded; stopwords are never filtered here.
pub fn kwic(text: &str, query: &str, context_words: usize, limit: usize) -> Vec<Kwic> {
    let limit = limit.min(MAX_KWIC_RESULTS);
    if limit == 0 {
        return Vec::new();
    }
    let context_words = context_words.min(MAX_KWIC_CONTEXT);
    let query_tokens = tokenize(query, true);
    let needle: Vec<String> = query_tokens.tokens.iter().map(|t| t.word.clone()).collect();
    if needle.is_empty() || needle.len() > MAX_NGRAM {
        return Vec::new();
    }
    let stream = tokenize(text, true);
    let tokens = &stream.tokens;
    let mut out = Vec::new();
    if tokens.len() < needle.len() {
        return out;
    }
    for i in 0..=tokens.len() - needle.len() {
        let window = &tokens[i..i + needle.len()];
        if window.iter().map(|t| &t.word).ne(needle.iter()) {
            continue;
        }
        if window[0].sentence != window[needle.len() - 1].sentence {
            continue;
        }
        let sentence = window[0].sentence;
        let mut left = Vec::new();
        let mut j = i;
        while j > 0 && left.len() < context_words && tokens[j - 1].sentence == sentence {
            j -= 1;
            left.push(tokens[j].word.clone());
        }
        left.reverse();
        let mut right = Vec::new();
        let mut k = i + needle.len();
        while k < tokens.len() && right.len() < context_words && tokens[k].sentence == sentence {
            right.push(tokens[k].word.clone());
            k += 1;
        }
        out.push(Kwic {
            line: window[0].line,
            start: window[0].start,
            left,
            keyword: needle.join(" "),
            right,
        });
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// Words that keep company with `word` within `window` tokens
/// on either side (same sentence), most frequent first.
/// Stopwords and the word itself are excluded.
pub fn collocates(text: &str, word: &str, window: usize, limit: usize) -> Vec<(String, usize)> {
    let window = window.clamp(1, 10);
    let target: String = word.trim().chars().flat_map(|c| c.to_lowercase()).collect();
    let stream = tokenize(text, true);
    let tokens = &stream.tokens;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (i, token) in tokens.iter().enumerate() {
        if token.word != target {
            continue;
        }
        let from = i.saturating_sub(window);
        let to = (i + window + 1).min(tokens.len());
        for neighbour in &tokens[from..to] {
            if neighbour.sentence != token.sentence
                || neighbour.word == target
                || is_stopword(&neighbour.word)
            {
                continue;
            }
            if counts.len() < MAX_VOCABULARY || counts.contains_key(&neighbour.word) {
                *counts.entry(neighbour.word.clone()).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.truncate(limit);
    out
}

/// How a word is spread across `sections` equal token slices
/// of the document: one count per section. A word used
/// throughout differs from one clustered in a single passage.
pub fn dispersion(text: &str, word: &str, sections: usize) -> Vec<usize> {
    let sections = sections.clamp(1, 100);
    let target: String = word.trim().chars().flat_map(|c| c.to_lowercase()).collect();
    let stream = tokenize(text, true);
    let total = stream.tokens.len();
    let mut out = vec![0usize; sections];
    if total == 0 {
        return out;
    }
    for (i, token) in stream.tokens.iter().enumerate() {
        if token.word == target {
            let section = (i * sections / total).min(sections - 1);
            out[section] += 1;
        }
    }
    out
}

/// One keyness row: signed G² (positive = over-used in the
/// target relative to the reference).
#[derive(Clone, Debug, PartialEq)]
pub struct Keyness {
    pub word: String,
    pub target_count: usize,
    pub reference_count: usize,
    pub g2: f64,
}

fn count_map(text: &str, options: &ConcordanceOptions) -> (BTreeMap<String, usize>, usize, bool) {
    let stream = tokenize(text, options.case_fold);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;
    let mut truncated = stream.truncated;
    for token in &stream.tokens {
        if !keep(&token.word, options) {
            continue;
        }
        total += 1;
        if counts.len() < MAX_VOCABULARY || counts.contains_key(&token.word) {
            *counts.entry(token.word.clone()).or_insert(0) += 1;
        } else {
            truncated = true;
        }
    }
    (counts, total, truncated)
}

/// Log-likelihood keyness of `target` against `reference`,
/// ranked by |G²| descending, capped at `limit`. Words below
/// `min_total` combined occurrences are skipped as noise.
/// Empty when either side exceeds the token/vocabulary caps:
/// counts past a cap would be fabricated, not measured.
pub fn keyness(
    target: &str,
    reference: &str,
    options: &ConcordanceOptions,
    min_total: usize,
    limit: usize,
) -> Vec<Keyness> {
    let (a_counts, a_total, a_truncated) = count_map(target, options);
    let (b_counts, b_total, b_truncated) = count_map(reference, options);
    if a_total == 0 || b_total == 0 || a_truncated || b_truncated {
        // A word dropped by the vocabulary/token caps would
        // be reported with count 0 and an inflated G² as if
        // exact (proof11); refuse whole instead.
        return Vec::new();
    }
    let mut words: Vec<&String> = a_counts.keys().chain(b_counts.keys()).collect();
    words.sort();
    words.dedup();
    let grand = (a_total + b_total) as f64;
    let mut out: Vec<Keyness> = Vec::new();
    for word in words {
        let a = *a_counts.get(word).unwrap_or(&0) as f64;
        let b = *b_counts.get(word).unwrap_or(&0) as f64;
        if (a + b) < min_total.max(1) as f64 {
            continue;
        }
        let expected_a = a_total as f64 * (a + b) / grand;
        let expected_b = b_total as f64 * (a + b) / grand;
        let term = |observed: f64, expected: f64| {
            if observed <= 0.0 || expected <= 0.0 {
                0.0
            } else {
                observed * (observed / expected).ln()
            }
        };
        let g2 = 2.0 * (term(a, expected_a) + term(b, expected_b));
        let signed = if a / a_total as f64 >= b / b_total as f64 {
            g2
        } else {
            -g2
        };
        out.push(Keyness {
            word: word.clone(),
            target_count: a as usize,
            reference_count: b as usize,
            g2: signed,
        });
    }
    out.sort_by(|x, y| {
        y.g2.abs()
            .partial_cmp(&x.g2.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| x.word.cmp(&y.word))
    });
    out.truncate(limit);
    out
}

/// Counts-only summary (safe for audit logs).
pub fn concordance_summary(report: &FrequencyReport) -> String {
    format!(
        "{} tokens, {} kept, {} types, {} hapax",
        report.total_tokens, report.kept_tokens, report.types, report.hapax
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ConcordanceOptions {
        ConcordanceOptions::default()
    }

    #[test]
    fn tokenisation_rules() {
        let s = tokenize(
            "Don't split well-known words. Numbers 42 break.\n\nNew para here",
            true,
        );
        let words: Vec<&str> = s.tokens.iter().map(|t| t.word.as_str()).collect();
        assert_eq!(
            words,
            vec![
                "don't",
                "split",
                "well-known",
                "words",
                "numbers",
                "break",
                "new",
                "para",
                "here"
            ]
        );
        assert_eq!(s.tokens[0].sentence, 0);
        assert_eq!(s.tokens[4].sentence, 1);
        assert_eq!(s.tokens[6].sentence, 3, "blank line is a boundary");
        assert_eq!(s.tokens[6].line, 3);
    }

    #[test]
    fn frequencies_with_stopwords_and_stats() {
        let text = "the cat sat. the cat ran. the dog sat.";
        let r = word_frequencies(text, &opts(), 10);
        assert_eq!(r.total_tokens, 9);
        assert_eq!(r.kept_tokens, 6, "the x3 filtered");
        assert_eq!(r.words[0].word, "cat");
        assert_eq!(r.words[0].count, 2);
        assert!((r.words[0].share - 2.0 / 6.0).abs() < 1e-9);
        assert_eq!(r.types, 4);
        assert_eq!(r.hapax, 2, "ran, dog");
        assert!((r.type_token_ratio - 4.0 / 6.0).abs() < 1e-9);
        let all = word_frequencies(
            text,
            &ConcordanceOptions {
                exclude_stopwords: false,
                ..opts()
            },
            10,
        );
        assert_eq!(all.words[0].word, "the");
        assert_eq!(all.words[0].count, 3);
    }

    #[test]
    fn ngrams_respect_sentences() {
        let text = "red fox runs. red fox sleeps. dog runs fast";
        let no_filter = ConcordanceOptions {
            exclude_stopwords: false,
            ..opts()
        };
        let bigrams = ngrams(text, 2, &no_filter, 10);
        assert_eq!(bigrams[0].text(), "red fox");
        assert_eq!(bigrams[0].count, 2);
        assert!(
            bigrams.iter().all(|g| g.text() != "runs red"),
            "no cross-sentence bigram"
        );
        let trigrams = ngrams(text, 3, &no_filter, 10);
        assert!(trigrams.iter().all(|g| g.count == 1));
        assert_eq!(
            ngrams(text, 99, &no_filter, 10).len(),
            0,
            "n clamped, no 5-grams in a sentence"
        );
    }

    #[test]
    fn kwic_word_and_phrase() {
        let text = "the quick brown fox jumps. a quick red fox runs.\nquick!";
        let lines = kwic(text, "quick", 2, 10);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].render(), "the [quick] brown fox");
        assert_eq!(lines[0].line, 1);
        assert_eq!(lines[2].line, 2);
        let phrase = kwic(text, "red fox", 1, 10);
        assert_eq!(phrase.len(), 1);
        assert_eq!(phrase[0].keyword, "red fox");
        assert!(kwic(text, "", 2, 10).is_empty());
        assert!(kwic(text, "absent", 2, 10).is_empty());
        assert_eq!(kwic(text, "quick", 2, 2).len(), 2, "limit honoured");
    }

    #[test]
    fn collocates_and_dispersion() {
        let text = "the cat sat on the mat. the cat slept. dogs bark loudly today";
        let cols = collocates(text, "cat", 2, 10);
        assert!(cols.iter().any(|(w, _)| w == "sat"));
        assert!(cols.iter().all(|(w, _)| w != "the" && w != "cat"));
        let spread = dispersion("x a a a b b b b x", "x", 2);
        assert_eq!(spread, vec![1, 1]);
        let clustered = dispersion("x x x a b c d e", "x", 4);
        assert_eq!(clustered[0], 2);
        assert_eq!(clustered.iter().sum::<usize>(), 3);
    }

    #[test]
    fn keyness_ranks_distinctive_words() {
        let target = "apple apple apple banana orchard orchard fruit";
        let reference = "banana banana fruit fruit grape grape grape";
        let rows = keyness(target, reference, &opts(), 1, 10);
        let apple = rows.iter().find(|r| r.word == "apple").unwrap();
        assert!(apple.g2 > 0.0, "over-used in target");
        assert_eq!(apple.target_count, 3);
        assert_eq!(apple.reference_count, 0);
        let grape = rows.iter().find(|r| r.word == "grape").unwrap();
        assert!(grape.g2 < 0.0, "under-used in target");
        assert_eq!(rows[0].word, "apple", "largest |G2| first");
        assert!(keyness("", reference, &opts(), 1, 10).is_empty());
        assert!(keyness(target, reference, &opts(), 100, 10).is_empty());
    }

    #[test]
    fn case_sensitive_option() {
        let r = word_frequencies(
            "Cat cat CAT",
            &ConcordanceOptions {
                case_fold: false,
                exclude_stopwords: false,
                min_word_chars: 1,
            },
            10,
        );
        assert_eq!(r.types, 3);
        let folded = word_frequencies("Cat cat CAT", &opts(), 10);
        assert_eq!(folded.types, 1);
        assert_eq!(folded.words[0].count, 3);
    }

    #[test]
    fn hostile_input_never_panics() {
        let text = "héllo wörld \u{1f600} ".repeat(50_000);
        let r = word_frequencies(&text, &opts(), 5);
        assert!(r.total_tokens > 0);
        assert!(r.truncated || r.total_tokens <= MAX_TOKENS);
        let _ = kwic(&text, "héllo", 3, 5);
        let _ = ngrams(&text, 5, &opts(), 5);
        assert_eq!(word_frequencies("", &opts(), 5).kept_tokens, 0);
        assert!(concordance_summary(&r).contains("tokens"));
    }
    #[test]
    fn proof4_kwic_context_capped_and_unicode_target() {
        let text = format!("{} needle {}", "word ".repeat(5_000), "tail ".repeat(5_000));
        let hits = kwic(&text, "needle", usize::MAX, 10);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].left.len() <= 64, "{}", hits[0].left.len());
        assert!(hits[0].right.len() <= 64, "{}", hits[0].right.len());
        // Unicode case folding: Éclair tokenised lowercase, query upper.
        assert_eq!(dispersion("Éclair éclair", "ÉCLAIR", 2), vec![1, 1]);
        assert!(!collocates("Éclair sweet éclair sweet", "ÉCLAIR", 2, 10).is_empty());
    }
    #[test]
    fn proof8_kwic_zero_limit_returns_none() {
        // Limit check ran after the push: limit 0 returned 1.
        assert!(kwic("the cat sat", "cat", 2, 0).is_empty());
        assert_eq!(kwic("the cat sat", "cat", 2, 1).len(), 1);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_keyness_refuses_truncated_vocabulary() {
        // Reference vocabulary overflows the cap before 'zebra' arrives;
        // reporting reference_count=0 for zebra would be fabricated.
        let mut reference = String::new();
        for i in 0..=MAX_VOCABULARY {
            // distinct 4-letter words
            let mut n = i;
            let w: String = (0..4)
                .map(|_| {
                    let c = (b'a' + (n % 26) as u8) as char;
                    n /= 26;
                    c
                })
                .collect();
            reference.push_str(&w);
            reference.push(' ');
        }
        reference.push_str(&"zebra ".repeat(10));
        let target = "zebra ".repeat(10);
        let rows = keyness(
            &target,
            &reference,
            &ConcordanceOptions {
                exclude_stopwords: false,
                ..ConcordanceOptions::default()
            },
            1,
            10,
        );
        assert!(
            rows.is_empty(),
            "keyness over truncated vocabulary reported as exact: {rows:?}"
        );
        // Small inputs still rank.
        let rows = keyness(
            "apple apple banana",
            "banana cherry",
            &ConcordanceOptions::default(),
            1,
            10,
        );
        assert!(!rows.is_empty());
    }
}
