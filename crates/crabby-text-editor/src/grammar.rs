//! Grammar heuristics (Leap-9): the mechanical English
//! errors a spell checker (`spell.rs`) and the style linter
//! (`prose.rs`) deliberately do not claim.
//!
//! `prose.rs` says it plainly: its linter "is a set of
//! mechanical rules, not a grammar checker". This module is
//! the next honest layer — still not a parser, still no
//! claim to understand a sentence, but a table of
//! high-precision local patterns that are wrong in standard
//! written English almost every time they appear:
//!
//! - article agreement (`a apple`, `an university`,
//!   `a hour`) with the usual sound-based exceptions;
//! - `could of` and friends, `alot`-class fused words;
//! - pronoun/verb agreement from a closed table
//!   (`they was`, `he don't`, `I is`);
//! - confused homophones in unambiguous contexts
//!   (`its a`, `their is`, `your going`, `more then`,
//!   `less people`);
//! - missing apostrophes in contractions (`dont`, `isnt`),
//!   excluding words that are real without one (`cant`,
//!   `wont`, `ill`);
//! - standalone lowercase `i` for the pronoun;
//! - double negatives, repeated terminal punctuation and
//!   unbalanced double quotes per paragraph;
//! - optionally (style severity, on by default): passive
//!   voice (`was taken`), wordy phrases (`due to the fact
//!   that`), and very long sentences.
//!
//! Every finding carries a byte range, 0-based line/col, a
//! message and, where the fix is mechanical, a suggestion.
//! Fenced code blocks and inline code spans are skipped —
//! grammar rules applied to code are noise. Findings and
//! scanned bytes are capped; the report says when it
//! truncated instead of pretending completeness.

/// Most findings one check returns.
pub const MAX_GRAMMAR_FINDINGS: usize = 500;
/// Most bytes one check scans (prefix, on a char boundary).
pub const MAX_GRAMMAR_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrammarRule {
    ArticleAgreement,
    CouldOf,
    FusedWord,
    PronounVerbAgreement,
    HomophoneConfusion,
    MissingApostrophe,
    LowercasePronounI,
    DoubleNegative,
    RepeatedPunctuation,
    UnbalancedQuotes,
    PassiveVoice,
    Wordiness,
    LongSentence,
}

impl GrammarRule {
    pub fn name(self) -> &'static str {
        match self {
            GrammarRule::ArticleAgreement => "article-agreement",
            GrammarRule::CouldOf => "could-of",
            GrammarRule::FusedWord => "fused-word",
            GrammarRule::PronounVerbAgreement => "pronoun-verb-agreement",
            GrammarRule::HomophoneConfusion => "homophone-confusion",
            GrammarRule::MissingApostrophe => "missing-apostrophe",
            GrammarRule::LowercasePronounI => "lowercase-pronoun-i",
            GrammarRule::DoubleNegative => "double-negative",
            GrammarRule::RepeatedPunctuation => "repeated-punctuation",
            GrammarRule::UnbalancedQuotes => "unbalanced-quotes",
            GrammarRule::PassiveVoice => "passive-voice",
            GrammarRule::Wordiness => "wordiness",
            GrammarRule::LongSentence => "long-sentence",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrammarSeverity {
    /// Wrong in standard written English.
    Error,
    /// Usually wrong; context could excuse it.
    Warning,
    /// A style preference, not an error.
    Style,
}

impl GrammarSeverity {
    pub fn name(self) -> &'static str {
        match self {
            GrammarSeverity::Error => "error",
            GrammarSeverity::Warning => "warning",
            GrammarSeverity::Style => "style",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GrammarFinding {
    pub rule: GrammarRule,
    pub severity: GrammarSeverity,
    /// Byte range of the offending text.
    pub start: usize,
    pub end: usize,
    /// 0-based line / column-in-chars of `start`.
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GrammarOptions {
    pub max_findings: usize,
    pub check_passive: bool,
    pub check_wordiness: bool,
    /// Sentences longer than this many words are flagged
    /// (style). `0` disables the rule.
    pub max_sentence_words: usize,
}

impl Default for GrammarOptions {
    fn default() -> Self {
        GrammarOptions {
            max_findings: MAX_GRAMMAR_FINDINGS,
            check_passive: true,
            check_wordiness: true,
            max_sentence_words: 45,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GrammarReport {
    pub findings: Vec<GrammarFinding>,
    pub words_checked: usize,
    pub sentences: usize,
    /// True when findings hit the cap or the text exceeded
    /// the scan cap; counts are then lower bounds.
    pub truncated: bool,
}

impl GrammarReport {
    pub fn count(&self, rule: GrammarRule) -> usize {
        self.findings.iter().filter(|f| f.rule == rule).count()
    }

    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == GrammarSeverity::Error)
            .count()
    }

    pub fn is_clean(&self) -> bool {
        // A truncated scan never examined the tail, so it
        // cannot claim the document is clean (proof13).
        !self.truncated && self.findings.is_empty()
    }
}

#[derive(Clone, Debug)]
struct Word {
    lower: String,
    start: usize,
    end: usize,
    line: usize,
    col: usize,
}

/// Byte ranges to skip: fenced code blocks and inline code
/// spans. Returned sorted and non-overlapping.
fn code_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut in_fence = false;
    let mut fence_start = 0usize;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            if in_fence {
                ranges.push((fence_start, offset + line.len()));
                in_fence = false;
            } else {
                in_fence = true;
                fence_start = offset;
            }
        } else if !in_fence {
            // Inline code: pairs of backticks on one line.
            let bytes = line.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    if let Some(close) = line[i + 1..].find('`') {
                        ranges.push((offset + i, offset + i + 1 + close + 1));
                        i += close + 2;
                        continue;
                    }
                }
                i += 1;
            }
        }
        offset += line.len();
    }
    if in_fence {
        ranges.push((fence_start, text.len()));
    }
    ranges
}

fn in_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if pos < start {
                std::cmp::Ordering::Greater
            } else if pos >= end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Word tokens (letters with internal apostrophes) outside
/// code ranges, with positions. URLs/emails are not
/// special-cased word by word; their fragments rarely match
/// the closed tables below, and code spans cover the
/// common paste case.
fn tokenize(text: &str, ranges: &[(usize, usize)]) -> Vec<Word> {
    let mut words = Vec::new();
    let mut line = 0usize;
    // Column tracked incrementally: recounting chars from
    // line start per word was quadratic on a long line
    // inside the scan cap.
    let mut col = 0usize;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\n' {
            line += 1;
            col = 0;
            continue;
        }
        if !c.is_alphabetic() || in_ranges(ranges, i) {
            col += 1;
            continue;
        }
        let start = i;
        let word_col = col;
        col += 1;
        let mut end = i + c.len_utf8();
        while let Some(&(j, next)) = chars.peek() {
            if next.is_alphabetic() {
                end = j + next.len_utf8();
                col += 1;
                chars.next();
            } else if next == '\'' || next == '\u{2019}' {
                // Internal apostrophe only (`don't`, not
                // `'quoted'` or `dogs'`).
                let mut lookahead = chars.clone();
                lookahead.next();
                match lookahead.next() {
                    Some((_, after)) if after.is_alphabetic() => {
                        end = j + next.len_utf8();
                        col += 1;
                        chars.next();
                    }
                    _ => break,
                }
            } else {
                break;
            }
        }
        let raw = &text[start..end];
        words.push(Word {
            lower: raw.to_lowercase().replace('\u{2019}', "'"),
            start,
            end,
            line,
            col: word_col,
        });
    }
    words
}

/// Words that take `a` despite a vowel letter (yoo-/wun-
/// sounds) and `an` despite a consonant letter (silent h).
fn article_for(word: &str) -> &'static str {
    const A_SOUND: &[&str] = &[
        "university",
        "unicorn",
        "uniform",
        "union",
        "unique",
        "unit",
        "united",
        "user",
        "useful",
        "usual",
        "utility",
        "european",
        "eulogy",
        "one",
        "once",
        "ouija",
    ];
    const AN_SOUND: &[&str] = &[
        "hour", "hours", "honest", "honestly", "honor", "honour", "heir", "herb",
    ];
    if A_SOUND.contains(&word) {
        return "a";
    }
    if AN_SOUND.contains(&word) {
        return "an";
    }
    match word.chars().next() {
        Some(c) if "aeiou".contains(c) => "an",
        _ => "a",
    }
}

const FUSED_WORDS: &[(&str, &str)] = &[
    ("alot", "a lot"),
    ("aswell", "as well"),
    ("atleast", "at least"),
    ("eachother", "each other"),
    ("infront", "in front"),
    ("infact", "in fact"),
    ("inspite", "in spite"),
    ("ofcourse", "of course"),
    ("ontop", "on top"),
    ("thankyou", "thank you"),
];

const MISSING_APOSTROPHE: &[(&str, &str)] = &[
    ("dont", "don't"),
    ("isnt", "isn't"),
    ("didnt", "didn't"),
    ("doesnt", "doesn't"),
    ("couldnt", "couldn't"),
    ("shouldnt", "shouldn't"),
    ("wouldnt", "wouldn't"),
    ("havent", "haven't"),
    ("hasnt", "hasn't"),
    ("hadnt", "hadn't"),
    ("wasnt", "wasn't"),
    ("werent", "weren't"),
    ("arent", "aren't"),
    ("aint", "ain't"),
    ("im", "I'm"),
    ("ive", "I've"),
    ("thats", "that's"),
    ("whats", "what's"),
    ("heres", "here's"),
    ("theres", "there's"),
];

/// (wrong pair, suggestion for the second word).
const PRONOUN_VERB: &[((&str, &str), &str)] = &[
    (("they", "was"), "were"),
    (("we", "was"), "were"),
    (("you", "was"), "were"),
    (("they", "is"), "are"),
    (("we", "is"), "are"),
    (("you", "is"), "are"),
    (("he", "are"), "is"),
    (("she", "are"), "is"),
    (("it", "are"), "is"),
    (("i", "is"), "am"),
    (("i", "are"), "am"),
    (("he", "don't"), "doesn't"),
    (("she", "don't"), "doesn't"),
    (("it", "don't"), "doesn't"),
    (("they", "doesn't"), "don't"),
    (("we", "doesn't"), "don't"),
    (("you", "doesn't"), "don't"),
    (("he", "have"), "has"),
    (("she", "have"), "has"),
    (("it", "have"), "has"),
    (("they", "has"), "have"),
    (("we", "has"), "have"),
];

const WORDY_PHRASES: &[(&[&str], &str)] = &[
    (&["due", "to", "the", "fact", "that"], "because"),
    (&["in", "spite", "of", "the", "fact", "that"], "although"),
    (&["at", "this", "point", "in", "time"], "now"),
    (&["a", "large", "number", "of"], "many"),
    (&["in", "the", "event", "that"], "if"),
    (&["has", "the", "ability", "to"], "can"),
    (&["is", "able", "to"], "can"),
    (&["are", "able", "to"], "can"),
    (&["in", "order", "to"], "to"),
    (&["prior", "to"], "before"),
    (&["subsequent", "to"], "after"),
    (&["for", "the", "purpose", "of"], "to"),
];

const BE_VERBS: &[&str] = &["am", "is", "are", "was", "were", "be", "been", "being"];
const IRREGULAR_PARTICIPLES: &[&str] = &[
    "taken",
    "given",
    "seen",
    "done",
    "made",
    "known",
    "shown",
    "written",
    "chosen",
    "broken",
    "spoken",
    "built",
    "sent",
    "kept",
    "held",
    "told",
    "found",
    "brought",
    "thought",
    "taught",
    "caught",
    "sold",
    "paid",
    "met",
    "left",
    "lost",
    "won",
    "drawn",
    "grown",
    "thrown",
    "worn",
    "born",
    "hidden",
    "forgotten",
    "driven",
    "eaten",
    "fallen",
    "risen",
    "shaken",
    "stolen",
];
/// Participles that are plain adjectives after a be-verb.
const PARTICIPLE_ADJECTIVES: &[&str] = &[
    "tired",
    "interested",
    "excited",
    "married",
    "pleased",
    "surprised",
    "worried",
    "bored",
    "concerned",
    "satisfied",
    "convinced",
    "delighted",
    "amazed",
    "confused",
];

const COUNTABLE_PLURALS: &[&str] = &[
    "people",
    "items",
    "days",
    "years",
    "things",
    "words",
    "lines",
    "files",
    "errors",
    "times",
    "ways",
    "reasons",
    "problems",
    "questions",
    "students",
    "users",
    "members",
    "options",
];

fn is_participle(word: &str) -> bool {
    !PARTICIPLE_ADJECTIVES.contains(&word)
        && (IRREGULAR_PARTICIPLES.contains(&word) || (word.len() > 3 && word.ends_with("ed")))
}

/// Two words are adjacent for pair rules when only
/// whitespace (at most one line break) separates them.
fn adjacent(scanned: &str, a: &Word, b: &Word) -> bool {
    let gap = &scanned[a.end..b.start];
    !gap.is_empty()
        && gap.chars().all(|c| c.is_whitespace())
        && gap.matches('\n').count() <= 1
        && gap.chars().count() <= 4
}

/// Check `text` for the grammar patterns above.
pub fn check_grammar(text: &str, options: &GrammarOptions) -> GrammarReport {
    let max_findings = options.max_findings.clamp(1, MAX_GRAMMAR_FINDINGS);
    let truncated = text.len() > MAX_GRAMMAR_BYTES;
    let scanned = if truncated {
        let mut end = MAX_GRAMMAR_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let ranges = code_ranges(scanned);
    let words = tokenize(scanned, &ranges);
    let mut report = GrammarReport {
        findings: Vec::new(),
        words_checked: words.len(),
        sentences: 0,
        truncated: false,
    };
    let mut push = |report: &mut GrammarReport, finding: GrammarFinding| {
        if report.findings.len() >= max_findings {
            report.truncated = true;
        } else {
            report.findings.push(finding);
        }
    };
    let finding =
        |rule, severity, word: &Word, end: usize, message: String, suggestion| GrammarFinding {
            rule,
            severity,
            start: word.start,
            end,
            line: word.line,
            col: word.col,
            message,
            suggestion,
        };

    for (idx, word) in words.iter().enumerate() {
        let next = words.get(idx + 1);
        let w = word.lower.as_str();

        // Single-word tables.
        if let Some((_, fix)) = FUSED_WORDS.iter().find(|(bad, _)| *bad == w) {
            push(
                &mut report,
                finding(
                    GrammarRule::FusedWord,
                    GrammarSeverity::Error,
                    word,
                    word.end,
                    format!("\"{w}\" is two words"),
                    Some(fix.to_string()),
                ),
            );
        }
        if let Some((_, fix)) = MISSING_APOSTROPHE.iter().find(|(bad, _)| *bad == w) {
            push(
                &mut report,
                finding(
                    GrammarRule::MissingApostrophe,
                    GrammarSeverity::Error,
                    word,
                    word.end,
                    format!("\"{w}\" needs an apostrophe"),
                    Some(fix.to_string()),
                ),
            );
        }
        if w == "i" && &scanned[word.start..word.end] == "i" {
            // Skip list markers (`i.` at a line start) and
            // roman-numeral-ish uses followed by `)`.
            let after = scanned[word.end..].chars().next();
            let list_marker = word.col <= 3 && matches!(after, Some('.') | Some(')'));
            if !list_marker {
                push(
                    &mut report,
                    finding(
                        GrammarRule::LowercasePronounI,
                        GrammarSeverity::Error,
                        word,
                        word.end,
                        "the pronoun \"I\" is capitalised".into(),
                        Some("I".into()),
                    ),
                );
            }
        }

        let Some(next) = next else { continue };
        let n = next.lower.as_str();
        // Pair rules only across a whitespace gap within a
        // sentence: "a. Apple" / "could. Of" flagged across
        // the full stop because the gap was merely short
        // (proof14).
        if !adjacent(scanned, word, next) {
            continue;
        }

        if w == "a" || w == "an" {
            let want = article_for(n);
            if want != w {
                push(
                    &mut report,
                    finding(
                        GrammarRule::ArticleAgreement,
                        GrammarSeverity::Error,
                        word,
                        word.end,
                        format!("\"{w} {n}\" should be \"{want} {n}\""),
                        Some(want.to_string()),
                    ),
                );
            }
        }
        if matches!(w, "could" | "would" | "should" | "must" | "might") && n == "of" {
            push(
                &mut report,
                finding(
                    GrammarRule::CouldOf,
                    GrammarSeverity::Error,
                    next,
                    next.end,
                    format!("\"{w} of\" should be \"{w} have\""),
                    Some("have".into()),
                ),
            );
        }
        if let Some((_, fix)) = PRONOUN_VERB.iter().find(|((a, b), _)| *a == w && *b == n) {
            push(
                &mut report,
                finding(
                    GrammarRule::PronounVerbAgreement,
                    GrammarSeverity::Error,
                    next,
                    next.end,
                    format!("\"{w} {n}\" should be \"{w} {fix}\""),
                    Some(fix.to_string()),
                ),
            );
        }
        // Homophones in unambiguous contexts.
        let homophone: Option<(&str, String)> = match (w, n) {
            ("its", "a" | "an" | "the" | "not" | "very" | "going" | "been" | "time") => {
                Some(("it's", format!("\"its {n}\" should be \"it's {n}\"")))
            }
            ("it's", "own") => Some(("its", "\"it's own\" should be \"its own\"".into())),
            ("their", "is" | "are" | "was" | "were") => {
                Some(("there", format!("\"their {n}\" should be \"there {n}\"")))
            }
            ("your", "welcome") => Some((
                "you're",
                "\"your welcome\" should be \"you're welcome\"".into(),
            )),
            ("your", verb) if verb.ends_with("ing") && verb.len() > 4 => {
                Some(("you're", format!("\"your {n}\" should be \"you're {n}\"")))
            }
            ("more" | "better" | "rather" | "other" | "less" | "greater", "then") => {
                Some(("than", format!("\"{w} then\" should be \"{w} than\"")))
            }
            ("less", noun) if COUNTABLE_PLURALS.contains(&noun) => {
                Some(("fewer", format!("\"less {n}\" should be \"fewer {n}\"")))
            }
            ("amount", "of") => words
                .get(idx + 2)
                .filter(|third| {
                    COUNTABLE_PLURALS.contains(&third.lower.as_str())
                        && adjacent(scanned, next, third)
                })
                .map(|_| {
                    (
                        "number",
                        "\"amount of\" with countable nouns is \"number of\"".into(),
                    )
                }),
            _ => None,
        };
        if let Some((fix, message)) = homophone {
            // For `amount of`, the flagged word is `amount`;
            // for the rest it is the first of the pair.
            push(
                &mut report,
                finding(
                    GrammarRule::HomophoneConfusion,
                    GrammarSeverity::Warning,
                    word,
                    word.end,
                    message,
                    Some(fix.to_string()),
                ),
            );
        }
        // `lets go` for `let's go`.
        if w == "lets" && matches!(n, "go" | "do" | "see" | "try" | "start" | "begin" | "talk") {
            push(
                &mut report,
                finding(
                    GrammarRule::MissingApostrophe,
                    GrammarSeverity::Warning,
                    word,
                    word.end,
                    format!("\"lets {n}\" should be \"let's {n}\""),
                    Some("let's".into()),
                ),
            );
        }
        // Passive voice: be-verb (+ adverb) + participle.
        if options.check_passive && BE_VERBS.contains(&w) {
            let participle = if is_participle(n) {
                Some(next)
            } else if n.ends_with("ly") {
                words
                    .get(idx + 2)
                    .filter(|third| is_participle(&third.lower) && adjacent(scanned, next, third))
            } else {
                None
            };
            if let Some(part) = participle {
                push(
                    &mut report,
                    finding(
                        GrammarRule::PassiveVoice,
                        GrammarSeverity::Style,
                        word,
                        part.end,
                        format!(
                            "passive voice (\"{} {}\"); consider naming the actor",
                            w, part.lower
                        ),
                        None,
                    ),
                );
            }
        }
    }

    // Wordy phrases (multi-word).
    if options.check_wordiness {
        for (phrase, fix) in WORDY_PHRASES {
            if words.len() < phrase.len() {
                continue;
            }
            for window in words.windows(phrase.len()) {
                if window
                    .iter()
                    .zip(phrase.iter())
                    .all(|(word, want)| word.lower == *want)
                    && window
                        .windows(2)
                        .all(|pair| adjacent(scanned, &pair[0], &pair[1]))
                {
                    let first = &window[0];
                    let last = &window[window.len() - 1];
                    push(
                        &mut report,
                        finding(
                            GrammarRule::Wordiness,
                            GrammarSeverity::Style,
                            first,
                            last.end,
                            format!("\"{}\" is wordy", phrase.join(" ")),
                            Some(fix.to_string()),
                        ),
                    );
                }
            }
        }
    }

    // Double negatives: negative auxiliary … no/nothing/
    // never/nobody within three words.
    const NEG_AUX: &[&str] = &[
        "don't",
        "doesn't",
        "didn't",
        "can't",
        "cannot",
        "won't",
        "isn't",
        "aren't",
        "wasn't",
        "weren't",
        "haven't",
        "hasn't",
        "hadn't",
        "wouldn't",
        "couldn't",
        "shouldn't",
        "never",
        "hardly",
        "barely",
    ];
    const NEG_WORDS: &[&str] = &["no", "nothing", "nobody", "nowhere", "none", "never"];
    for (idx, word) in words.iter().enumerate() {
        if !NEG_AUX.contains(&word.lower.as_str()) {
            continue;
        }
        for ahead in words.iter().skip(idx + 1).take(3) {
            if ahead.line > word.line + 1 {
                break;
            }
            if NEG_WORDS.contains(&ahead.lower.as_str()) {
                push(
                    &mut report,
                    finding(
                        GrammarRule::DoubleNegative,
                        GrammarSeverity::Warning,
                        ahead,
                        ahead.end,
                        format!(
                            "double negative (\"{} … {}\") in standard written English",
                            word.lower, ahead.lower
                        ),
                        None,
                    ),
                );
                break;
            }
        }
    }

    // Repeated terminal punctuation and unbalanced quotes,
    // per paragraph (blank-line separated), code skipped.
    let mut quote_positions: Vec<(usize, usize, usize)> = Vec::new();
    let mut line_no = 0usize;
    let mut line_start = 0usize;
    for line in scanned.split_inclusive('\n') {
        let line_end = line_start + line.len();
        if line.trim().is_empty() {
            if quote_positions.len() % 2 == 1 {
                if let Some(&pos) = quote_positions.last() {
                    push_quote_finding(&mut report, pos, &mut push);
                }
            }
            quote_positions.clear();
        } else {
            // No whole-line gate (proof25): a line starting
            // inside an inline-code span still has prose
            // after the span; per-position range checks skip
            // the code itself.
            {
                for (col, (j, c)) in line.char_indices().enumerate() {
                    let pos = line_start + j;
                    if in_ranges(&ranges, pos) {
                        continue;
                    }
                    if c == '"' {
                        quote_positions.push((pos, line_no, col));
                    }
                }
                // Repeated punctuation runs: !! ?? ,, and
                // .. (but not the ellipsis ...).
                let bytes = line.as_bytes();
                let mut j = 0usize;
                // Char column tracked incrementally (recount
                // from line start per run was quadratic).
                let mut col = 0usize;
                while j < bytes.len() {
                    let b = bytes[j];
                    if matches!(b, b'!' | b'?' | b',' | b'.') {
                        let mut k = j;
                        while k < bytes.len() && bytes[k] == b {
                            k += 1;
                        }
                        let run = k - j;
                        let bad = match b {
                            b'.' => run == 2 || run > 3,
                            _ => run >= 2,
                        };
                        if bad && !in_ranges(&ranges, line_start + j) {
                            let pos = line_start + j;
                            push(
                                &mut report,
                                GrammarFinding {
                                    rule: GrammarRule::RepeatedPunctuation,
                                    severity: GrammarSeverity::Style,
                                    start: pos,
                                    end: line_start + k,
                                    line: line_no,
                                    col,
                                    message: format!("repeated punctuation \"{}\"", &line[j..k]),
                                    suggestion: Some((b as char).to_string()),
                                },
                            );
                        }
                        col += run;
                        j = k;
                    } else {
                        if b & 0xC0 != 0x80 {
                            col += 1;
                        }
                        j += 1;
                    }
                }
            }
        }
        line_no += 1;
        line_start = line_end;
    }
    if quote_positions.len() % 2 == 1 {
        if let Some(&pos) = quote_positions.last() {
            push_quote_finding(&mut report, pos, &mut push);
        }
    }

    // Sentence count + long sentences, from word positions
    // and terminal punctuation between words.
    let mut sentence_start_idx = 0usize;
    for (idx, word) in words.iter().enumerate() {
        let after = &scanned[word.end..];
        let terminal = after
            .chars()
            .next()
            .map(|c| matches!(c, '.' | '!' | '?'))
            .unwrap_or(false);
        if terminal || idx + 1 == words.len() {
            report.sentences += 1;
            let count = idx + 1 - sentence_start_idx;
            if options.max_sentence_words > 0 && count > options.max_sentence_words {
                let first = &words[sentence_start_idx];
                push(
                    &mut report,
                    finding(
                        GrammarRule::LongSentence,
                        GrammarSeverity::Style,
                        first,
                        word.end,
                        format!("sentence of {count} words; consider splitting"),
                        None,
                    ),
                );
            }
            sentence_start_idx = idx + 1;
        }
    }

    report.findings.sort_by_key(|f| (f.start, f.rule.name()));
    report.truncated = report.truncated || truncated;
    report
}

fn push_quote_finding(
    report: &mut GrammarReport,
    (pos, line, col): (usize, usize, usize),
    push: &mut dyn FnMut(&mut GrammarReport, GrammarFinding),
) {
    // Line/col were recorded when the quote was seen;
    // rescanning the whole prefix per paragraph was
    // quadratic on quote floods.
    push(
        report,
        GrammarFinding {
            rule: GrammarRule::UnbalancedQuotes,
            severity: GrammarSeverity::Warning,
            start: pos,
            end: pos + 1,
            line,
            col,
            message: "unbalanced double quote in this paragraph".into(),
            suggestion: None,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str) -> GrammarReport {
        check_grammar(text, &GrammarOptions::default())
    }

    #[test]
    fn article_agreement_with_exceptions() {
        let report = check("I ate a apple at an university in a hour.");
        assert_eq!(report.count(GrammarRule::ArticleAgreement), 3);
        let clean = check("An apple, a university, an hour, a one-time thing.");
        assert_eq!(clean.count(GrammarRule::ArticleAgreement), 0, "{clean:?}");
    }

    #[test]
    fn could_of_fused_and_apostrophes() {
        let report = check("You could of told me alot sooner; i dont mind.");
        assert_eq!(report.count(GrammarRule::CouldOf), 1);
        assert_eq!(report.count(GrammarRule::FusedWord), 1);
        assert_eq!(report.count(GrammarRule::MissingApostrophe), 1);
        assert_eq!(report.count(GrammarRule::LowercasePronounI), 1);
        let suggestion = report
            .findings
            .iter()
            .find(|f| f.rule == GrammarRule::CouldOf)
            .unwrap()
            .suggestion
            .clone();
        assert_eq!(suggestion.as_deref(), Some("have"));
        // Real words without apostrophes stay clean.
        let clean = check("The cant of the ill sailor was wont to fade.");
        assert_eq!(clean.count(GrammarRule::MissingApostrophe), 0);
    }

    #[test]
    fn pronoun_verb_and_homophones() {
        let report = check("They was sure he don't know its a trick.");
        assert_eq!(report.count(GrammarRule::PronounVerbAgreement), 2);
        assert_eq!(report.count(GrammarRule::HomophoneConfusion), 1);
        let report = check("Their is more then enough for your going home.");
        assert_eq!(report.count(GrammarRule::HomophoneConfusion), 3);
        let report = check("Less people came; the amount of items fell.");
        assert_eq!(report.count(GrammarRule::HomophoneConfusion), 2);
        let clean = check("Its color is red; it's a fine day and you're welcome.");
        assert_eq!(clean.count(GrammarRule::HomophoneConfusion), 0, "{clean:?}");
    }

    #[test]
    fn passive_wordiness_and_long_sentence_are_style() {
        let report = check("The report was written due to the fact that it was needed.");
        assert!(report.count(GrammarRule::PassiveVoice) >= 1);
        assert_eq!(report.count(GrammarRule::Wordiness), 1);
        assert!(report
            .findings
            .iter()
            .all(|f| f.severity == GrammarSeverity::Style));
        // Adjectival participles are not passive voice.
        let clean = check("She is tired and interested.");
        assert_eq!(clean.count(GrammarRule::PassiveVoice), 0);
        let options = GrammarOptions {
            max_sentence_words: 5,
            ..GrammarOptions::default()
        };
        let report = check_grammar("One two three four five six seven.", &options);
        assert_eq!(report.count(GrammarRule::LongSentence), 1);
        assert_eq!(report.sentences, 1);
    }

    #[test]
    fn double_negative_punctuation_and_quotes() {
        let report = check("I don't have no money!! She said \"hello.");
        assert_eq!(report.count(GrammarRule::DoubleNegative), 1);
        assert_eq!(report.count(GrammarRule::RepeatedPunctuation), 1);
        assert_eq!(report.count(GrammarRule::UnbalancedQuotes), 1);
        // Ellipsis and balanced quotes are fine.
        let clean = check("Wait... she said \"hello\" twice.");
        assert_eq!(clean.count(GrammarRule::RepeatedPunctuation), 0);
        assert_eq!(clean.count(GrammarRule::UnbalancedQuotes), 0);
    }

    #[test]
    fn code_is_skipped() {
        let text =
            "Clean prose here.\n\n```\nthey was dont alot a apple\n```\n\nUse `they was` inline.\n";
        let report = check(text);
        assert!(report.is_clean(), "{report:?}");
    }

    #[test]
    fn positions_and_caps() {
        let report = check("First line is fine.\nSecond line: they was late.");
        let finding = &report.findings[0];
        assert_eq!(finding.line, 1);
        assert!(finding.col > 0);
        assert_eq!(
            &"First line is fine.\nSecond line: they was late."[finding.start..finding.end],
            "was"
        );
        // Findings cap truncates honestly.
        let options = GrammarOptions {
            max_findings: 3,
            ..GrammarOptions::default()
        };
        let report = check_grammar(&"alot ".repeat(50), &options);
        assert_eq!(report.findings.len(), 3);
        assert!(report.truncated);
        // Hostile text does not panic.
        let report = check("\0\u{202e} they was \u{1f600} dont");
        assert!(report.words_checked >= 3);
        assert!(check("").is_clean());
    }

    #[test]
    fn proof6_grammar_long_line_and_quote_floods_linear() {
        // Column recount per word / prefix rescan per
        // paragraph made capped 1 MiB inputs quadratic.
        let report = check(&"a ".repeat(200_000));
        assert_eq!(report.words_checked, 200_000);
        let report = check(&"\"x\n\n".repeat(50_000));
        assert!(report.findings.iter().all(|f| f.col <= 1));
        let report = check(&"!! ".repeat(100_000));
        assert!(report.truncated);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_truncated_report_not_clean() {
        let text = format!("{}a apple.", "Clean. ".repeat(200_000));
        let report = check_grammar(&text, &GrammarOptions::default());
        assert!(report.truncated);
        assert!(!report.is_clean(), "unscanned tail claimed clean");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_pair_rules_do_not_cross_boundaries() {
        for text in [
            "a. Apple fell.",
            "could. Of course.",
            "due to\n\nthe fact that x",
        ] {
            let report = check_grammar(text, &GrammarOptions::default());
            assert!(
                report.findings.iter().all(|f| !matches!(
                    f.rule,
                    GrammarRule::ArticleAgreement | GrammarRule::CouldOf | GrammarRule::Wordiness
                )),
                "{text:?}: {:?}",
                report.findings
            );
        }
        // Same-sentence forms still flag.
        let report = check_grammar("a apple and could of", &GrammarOptions::default());
        assert!(report.count(GrammarRule::ArticleAgreement) >= 1);
        assert!(report.count(GrammarRule::CouldOf) >= 1);
    }
}
