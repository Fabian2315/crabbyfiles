//! Text metrics for clipboard entries: size/shape counts,
//! readability (Flesch reading ease, Flesch–Kincaid grade,
//! Gunning fog), reading/speaking time, lexical diversity,
//! character-class and script breakdowns, and Shannon
//! entropy.
//!
//! Honest limits: syllable counting is the usual
//! vowel-group heuristic tuned for English; readability
//! scores on code, URLs or non-English text are reported
//! anyway but flagged via `likely_prose` so a UI can hide
//! them. Metrics never include entry text, and the entry
//! wrapper refuses sensitive entries outright (even
//! content-free metrics like entropy would leak shape).

use crate::model::Entry;
use std::collections::HashMap;

/// Cap on metrics input bytes.
pub const MAX_METRICS_INPUT_BYTES: usize = 1_048_576;
/// Words-per-minute assumption for reading time.
pub const READING_WPM: f64 = 200.0;
/// Words-per-minute assumption for speaking time.
pub const SPEAKING_WPM: f64 = 130.0;

/// Content-free metrics for one text.
#[derive(Clone, Debug, PartialEq)]
pub struct TextMetrics {
    pub bytes: usize,
    pub chars: usize,
    pub grapheme_approx: usize,
    pub words: usize,
    pub unique_words: usize,
    pub sentences: usize,
    pub paragraphs: usize,
    pub lines: usize,
    pub longest_line_chars: usize,
    pub longest_word_chars: usize,
    pub syllables: usize,
    pub complex_words: usize,
    /// Type-token ratio (unique / total words), 0..=1.
    pub lexical_diversity: f64,
    pub avg_word_chars: f64,
    pub avg_sentence_words: f64,
    /// Flesch reading ease (higher = easier); 0 when no words.
    pub flesch_reading_ease: f64,
    /// Flesch–Kincaid grade level; 0 when no words.
    pub flesch_kincaid_grade: f64,
    /// Gunning fog index; 0 when no words.
    pub gunning_fog: f64,
    pub reading_seconds: f64,
    pub speaking_seconds: f64,
    /// Shannon entropy of the byte distribution, bits/byte.
    pub entropy_bits_per_byte: f64,
    pub letters: usize,
    pub digits: usize,
    pub whitespace: usize,
    pub punctuation: usize,
    pub symbols: usize,
    pub uppercase_letters: usize,
    pub lowercase_letters: usize,
    /// Dominant Unicode script by letter count.
    pub dominant_script: &'static str,
    /// Heuristic: enough sentences/words and mostly letters
    /// that readability scores mean anything.
    pub likely_prose: bool,
}

fn script_of(c: char) -> Option<&'static str> {
    let cp = c as u32;
    Some(match cp {
        0x0041..=0x024F | 0x1E00..=0x1EFF => "Latin",
        0x0370..=0x03FF => "Greek",
        0x0400..=0x04FF => "Cyrillic",
        0x0590..=0x05FF => "Hebrew",
        0x0600..=0x06FF | 0x0750..=0x077F => "Arabic",
        0x0900..=0x097F => "Devanagari",
        0x3040..=0x309F => "Hiragana",
        0x30A0..=0x30FF => "Katakana",
        0x4E00..=0x9FFF => "Han",
        0xAC00..=0xD7AF => "Hangul",
        0x0E00..=0x0E7F => "Thai",
        0x10A0..=0x10FF => "Georgian",
        0x0530..=0x058F => "Armenian",
        _ => return None,
    })
}

/// English vowel-group syllable heuristic: count vowel
/// groups, drop a silent trailing `e`, floor at 1 for any
/// alphabetic word.
pub fn count_syllables(word: &str) -> usize {
    let letters: Vec<char> = word
        .chars()
        .filter(|c| c.is_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if letters.is_empty() {
        return 0;
    }
    if letters.len() <= 3 {
        return 1;
    }
    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y');
    let mut groups = 0usize;
    let mut prev_vowel = false;
    for &c in &letters {
        let v = is_vowel(c);
        if v && !prev_vowel {
            groups += 1;
        }
        prev_vowel = v;
    }
    // Silent trailing e (but not -le after a consonant,
    // e.g. "table", and not -ee/-ye/-oe).
    let n = letters.len();
    if letters[n - 1] == 'e'
        && !matches!(letters[n - 2], 'e' | 'y' | 'o')
        && !(letters[n - 2] == 'l' && !is_vowel(letters[n - 3]))
        && groups > 1
    {
        groups -= 1;
    }
    groups.max(1)
}

/// Compute metrics for arbitrary text (capped).
pub fn text_metrics(text: &str) -> Result<TextMetrics, String> {
    if text.len() > MAX_METRICS_INPUT_BYTES {
        return Err(format!(
            "metrics input too large: {} bytes (cap {MAX_METRICS_INPUT_BYTES})",
            text.len()
        ));
    }
    let mut letters = 0;
    let mut digits = 0;
    let mut whitespace = 0;
    let mut punctuation = 0;
    let mut symbols = 0;
    let mut uppercase = 0;
    let mut lowercase = 0;
    let mut scripts: HashMap<&'static str, usize> = HashMap::new();
    let mut grapheme_approx = 0usize;
    for c in text.chars() {
        // Approximation: combining marks and variation
        // selectors join the previous grapheme; ZWJ
        // sequences are not merged (documented approx).
        let cp = c as u32;
        if !(0x0300..=0x036F).contains(&cp) && !(0xFE00..=0xFE0F).contains(&cp) {
            grapheme_approx += 1;
        }
        if c.is_alphabetic() {
            letters += 1;
            if c.is_uppercase() {
                uppercase += 1;
            }
            if c.is_lowercase() {
                lowercase += 1;
            }
            if let Some(script) = script_of(c) {
                *scripts.entry(script).or_default() += 1;
            }
        } else if c.is_numeric() {
            digits += 1;
        } else if c.is_whitespace() {
            whitespace += 1;
        } else if c.is_ascii_punctuation() {
            punctuation += 1;
        } else {
            symbols += 1;
        }
    }
    let dominant_script = scripts
        .iter()
        .max_by_key(|(_, &count)| count)
        .map(|(name, _)| *name)
        .unwrap_or("None");

    let words_vec: Vec<&str> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '\'' || c == '-'))
        .filter(|w| w.chars().any(|c| c.is_alphanumeric()))
        .collect();
    let words = words_vec.len();
    let mut unique: HashMap<String, usize> = HashMap::new();
    let mut syllables = 0usize;
    let mut complex_words = 0usize;
    let mut longest_word_chars = 0usize;
    let mut word_chars_total = 0usize;
    for word in &words_vec {
        *unique.entry(word.to_lowercase()).or_default() += 1;
        let syl = count_syllables(word);
        syllables += syl;
        if syl >= 3 {
            complex_words += 1;
        }
        let len = word.chars().count();
        longest_word_chars = longest_word_chars.max(len);
        word_chars_total += len;
    }
    let sentences = count_sentences(text, words);
    let paragraphs = text.split("\n\n").filter(|p| !p.trim().is_empty()).count();
    let lines_vec: Vec<&str> = text.lines().collect();
    let lines = if text.is_empty() { 0 } else { lines_vec.len() };
    let longest_line_chars = lines_vec
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0);

    let (flesch, grade, fog) = if words > 0 && sentences > 0 {
        let wps = words as f64 / sentences as f64;
        let spw = syllables as f64 / words as f64;
        (
            206.835 - 1.015 * wps - 84.6 * spw,
            0.39 * wps + 11.8 * spw - 15.59,
            0.4 * (wps + 100.0 * complex_words as f64 / words as f64),
        )
    } else {
        (0.0, 0.0, 0.0)
    };

    // Byte entropy.
    let entropy = if text.is_empty() {
        0.0
    } else {
        let mut counts = [0usize; 256];
        for &b in text.as_bytes() {
            counts[b as usize] += 1;
        }
        let total = text.len() as f64;
        counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / total;
                -p * p.log2()
            })
            .sum()
    };

    let chars = text.chars().count();
    let likely_prose =
        words >= 20 && sentences >= 2 && chars > 0 && (letters as f64 / chars as f64) > 0.55;

    Ok(TextMetrics {
        bytes: text.len(),
        chars,
        grapheme_approx,
        words,
        unique_words: unique.len(),
        sentences,
        paragraphs,
        lines,
        longest_line_chars,
        longest_word_chars,
        syllables,
        complex_words,
        lexical_diversity: if words > 0 {
            unique.len() as f64 / words as f64
        } else {
            0.0
        },
        avg_word_chars: if words > 0 {
            word_chars_total as f64 / words as f64
        } else {
            0.0
        },
        avg_sentence_words: if sentences > 0 {
            words as f64 / sentences as f64
        } else {
            0.0
        },
        flesch_reading_ease: flesch,
        flesch_kincaid_grade: grade,
        gunning_fog: fog,
        reading_seconds: words as f64 / READING_WPM * 60.0,
        speaking_seconds: words as f64 / SPEAKING_WPM * 60.0,
        entropy_bits_per_byte: entropy,
        letters,
        digits,
        whitespace,
        punctuation,
        symbols,
        uppercase_letters: uppercase,
        lowercase_letters: lowercase,
        dominant_script,
        likely_prose,
    })
}

fn count_sentences(text: &str, words: usize) -> usize {
    if words == 0 {
        return 0;
    }
    let mut count = 0usize;
    let mut chars = text.chars().peekable();
    let mut prev: Option<char> = None;
    while let Some(c) = chars.next() {
        if matches!(c, '.' | '!' | '?') {
            // Skip decimals (3.14) and ellipsis runs.
            let next = chars.peek().copied();
            let decimal = c == '.'
                && prev.is_some_and(|p| p.is_ascii_digit())
                && next.is_some_and(|n| n.is_ascii_digit());
            let ellipsis = next == Some(c);
            if !decimal && !ellipsis {
                count += 1;
            }
        }
        if !c.is_whitespace() {
            prev = Some(c);
        }
    }
    count.max(1)
}

/// Entry-gated metrics: sensitive entries are refused so
/// even shape statistics cannot leak.
pub fn entry_metrics(entry: &Entry) -> Result<TextMetrics, String> {
    // Length first: no sensitivity scan/oracle for an
    // over-cap forged entry.
    if entry.text.len() > MAX_METRICS_INPUT_BYTES {
        return Err("metrics input too large".into());
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not measured".into());
    }
    text_metrics(&entry.text)
}

/// Most frequent words (lowercased), content-bearing: the
/// caller must gate sensitive entries (see
/// `entry_top_words`). Ties break alphabetically for
/// determinism. `limit` is capped at 100.
pub fn top_words(text: &str, limit: usize) -> Result<Vec<(String, usize)>, String> {
    if limit == 0 {
        return Err("top-words limit must be at least 1".into());
    }
    if text.len() > MAX_METRICS_INPUT_BYTES {
        return Err("metrics input too large".into());
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for word in text
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .filter(|w| w.chars().any(|c| c.is_alphabetic()))
    {
        *counts.entry(word.to_lowercase()).or_default() += 1;
    }
    let mut vec: Vec<(String, usize)> = counts.into_iter().collect();
    vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    vec.truncate(limit.min(100));
    Ok(vec)
}

/// Entry-gated top words (sensitive refused).
pub fn entry_top_words(entry: &Entry, limit: usize) -> Result<Vec<(String, usize)>, String> {
    if entry.text.len() > MAX_METRICS_INPUT_BYTES {
        return Err("metrics input too large".into());
    }
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not measured".into());
    }
    top_words(&entry.text, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 1,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    #[test]
    fn syllable_heuristic() {
        assert_eq!(count_syllables("cat"), 1);
        assert_eq!(count_syllables("table"), 2);
        assert_eq!(count_syllables("make"), 1);
        assert_eq!(count_syllables("beautiful"), 3);
        assert_eq!(count_syllables("clipboard"), 2);
        assert_eq!(count_syllables("123"), 0);
        assert_eq!(count_syllables(""), 0);
    }

    #[test]
    fn prose_metrics() {
        let text = "The quick brown fox jumps over the lazy dog. \
                    It was a bright cold day in April, and the clocks were striking thirteen. \
                    All happy families are alike in their own way.";
        let m = text_metrics(text).unwrap();
        assert!(m.words >= 30);
        assert_eq!(m.sentences, 3);
        assert!(m.likely_prose);
        assert!(m.flesch_reading_ease > 50.0);
        assert_eq!(m.dominant_script, "Latin");
        assert!(m.lexical_diversity > 0.5 && m.lexical_diversity <= 1.0);
        assert!(m.reading_seconds > 0.0);
        assert!(m.entropy_bits_per_byte > 3.0);
    }

    #[test]
    fn empty_and_code() {
        let m = text_metrics("").unwrap();
        assert_eq!(m.words, 0);
        assert_eq!(m.sentences, 0);
        assert_eq!(m.flesch_reading_ease, 0.0);
        let code = text_metrics("fn main() { println!(\"{}\", 42); }").unwrap();
        assert!(!code.likely_prose);
        assert!(code.punctuation > 0);
        assert!(code.digits >= 2);
    }

    #[test]
    fn sentences_decimals_and_ellipsis() {
        let m = text_metrics("Pi is 3.14 roughly. Wait... really? Yes!").unwrap();
        assert_eq!(m.sentences, 4);
    }

    #[test]
    fn scripts_and_graphemes() {
        let m = text_metrics("Привет мир").unwrap();
        assert_eq!(m.dominant_script, "Cyrillic");
        let m = text_metrics("e\u{0301}").unwrap(); // e + combining acute
        assert_eq!(m.chars, 2);
        assert_eq!(m.grapheme_approx, 1);
    }

    #[test]
    fn top_words_deterministic() {
        let top = top_words("b a b c a b", 2).unwrap();
        assert_eq!(top, vec![("b".to_string(), 3), ("a".to_string(), 2)]);
        assert!(top_words("x", 1000).unwrap().len() <= 100);
    }

    #[test]
    fn sensitive_refused_and_cap() {
        assert!(entry_metrics(&entry("ghp_1234567890abcdefghij")).is_err());
        assert!(entry_top_words(&entry("ghp_1234567890abcdefghij"), 5).is_err());
        let big = "a ".repeat(MAX_METRICS_INPUT_BYTES);
        assert!(text_metrics(&big).is_err());
    }
}
