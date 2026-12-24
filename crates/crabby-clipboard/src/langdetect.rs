//! Script and language detection, directionality and
//! text-hygiene analysis (Clipboard Leap-11).
//!
//! The crate has UI translations (`i18n`), text metrics
//! (`metrics`) and deep classification (`analytics`),
//! but nothing that looks at *which writing system* a
//! clipboard entry is in. That matters for a clipboard:
//! paste targets need directionality (RTL text pasted
//! into an LTR field reorders visually), search wants a
//! language hint, and mixed-script tokens are the
//! classic homoglyph-spoofing shape ("pаypal" with a
//! Cyrillic а) that a clipboard manager is well placed
//! to flag before the user pastes it somewhere trusting.
//!
//! Provided here, all heuristic and labelled as such:
//!
//! * script census by Unicode block ranges (Latin,
//!   Cyrillic, Greek, Arabic, Hebrew, Han, kana, Hangul,
//!   Devanagari, Thai, Armenian, Georgian, Ethiopic,
//!   Bengali, Tamil, ...), dominant script, mixed-script
//!   detection;
//! * directionality: RTL share, bidi-control presence,
//!   and a paste recommendation (plain / isolate /
//!   warn);
//! * language guessing for Latin-script text via
//!   stopword scoring (en/es/fr/de/pt/it/nl) plus
//!   diacritic hints, and for Cyrillic via distinctive
//!   letters (Ukrainian і/ї/є, Russian ы/э/ё, Bulgarian
//!   ъ usage), with confidence and runner-up margin —
//!   `Unknown` when evidence is thin, never a forced
//!   guess;
//! * hygiene: combining-mark load, zero-width and NBSP
//!   counts, smart-quote presence, homoglyph-risk tokens
//!   (one token mixing Latin with Cyrillic/Greek);
//! * history-wide script/language distribution over
//!   non-sensitive entries.
//!
//! Privacy: per-entry analysis refuses sensitive
//! entries; history distribution excludes them and does
//! not count them. Reports carry counts, ratios and
//! labels — never entry text, and homoglyph findings
//! report token *positions* (index), not the tokens.
//!
//! Hostile-input bounds: analysis scans at most
//! [`MAX_LANG_SCAN_BYTES`] of an entry (and says when
//! it truncated), tokenisation is capped, and all
//! counting is saturating.

use crate::model::{Entry, History};
use std::collections::HashMap;

/// Bytes scanned per entry analysis.
pub const MAX_LANG_SCAN_BYTES: usize = 64 * 1024;
/// Tokens examined for stopwords/homoglyphs.
pub const MAX_LANG_TOKENS: usize = 4_096;
/// Entries in one history distribution.
pub const MAX_LANG_ENTRIES: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Script {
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
    Bengali,
    Tamil,
    Thai,
    Armenian,
    Georgian,
    Ethiopic,
    Other,
}

impl Script {
    pub const ALL: [Script; 17] = [
        Script::Latin,
        Script::Cyrillic,
        Script::Greek,
        Script::Arabic,
        Script::Hebrew,
        Script::Han,
        Script::Hiragana,
        Script::Katakana,
        Script::Hangul,
        Script::Devanagari,
        Script::Bengali,
        Script::Tamil,
        Script::Thai,
        Script::Armenian,
        Script::Georgian,
        Script::Ethiopic,
        Script::Other,
    ];
    pub fn token(self) -> &'static str {
        match self {
            Script::Latin => "latin",
            Script::Cyrillic => "cyrillic",
            Script::Greek => "greek",
            Script::Arabic => "arabic",
            Script::Hebrew => "hebrew",
            Script::Han => "han",
            Script::Hiragana => "hiragana",
            Script::Katakana => "katakana",
            Script::Hangul => "hangul",
            Script::Devanagari => "devanagari",
            Script::Bengali => "bengali",
            Script::Tamil => "tamil",
            Script::Thai => "thai",
            Script::Armenian => "armenian",
            Script::Georgian => "georgian",
            Script::Ethiopic => "ethiopic",
            Script::Other => "other",
        }
    }
    pub fn is_rtl(self) -> bool {
        matches!(self, Script::Arabic | Script::Hebrew)
    }
}

/// Classify one character into a script by block range.
/// Returns `None` for digits, punctuation, whitespace,
/// symbols and emoji (not letters of any script here).
pub fn script_of(c: char) -> Option<Script> {
    // Block ranges include digits, punctuation and format
    // characters (e.g. U+FEFF in the Arabic presentation
    // range, '×' in Latin-1): only letters have a script.
    if !c.is_alphabetic() {
        return None;
    }
    let cp = c as u32;
    let script = match cp {
        0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => Script::Latin,
        0x0400..=0x04FF | 0x0500..=0x052F => Script::Cyrillic,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => Script::Greek,
        0x0590..=0x05FF => Script::Hebrew,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
            Script::Arabic
        }
        0x0900..=0x097F => Script::Devanagari,
        0x0980..=0x09FF => Script::Bengali,
        0x0B80..=0x0BFF => Script::Tamil,
        0x0E00..=0x0E7F => Script::Thai,
        0x0530..=0x058F => Script::Armenian,
        0x10A0..=0x10FF => Script::Georgian,
        0x1200..=0x137F => Script::Ethiopic,
        0x3040..=0x309F => Script::Hiragana,
        0x30A0..=0x30FF | 0x31F0..=0x31FF => Script::Katakana,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => Script::Han,
        0xAC00..=0xD7AF | 0x1100..=0x11FF => Script::Hangul,
        _ => {
            if c.is_alphabetic() {
                Script::Other
            } else {
                return None;
            }
        }
    };
    Some(script)
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScriptCensus {
    /// (script, letter count), descending by count,
    /// ties by script token for determinism.
    pub counts: Vec<(Script, usize)>,
    pub letters: usize,
    pub dominant: Option<Script>,
    /// Dominant share of letters, permille.
    pub dominant_permille: u32,
    /// More than one script at >= 5% of letters.
    pub mixed: bool,
    pub rtl_letters: usize,
    pub rtl_permille: u32,
}

pub fn script_census(text: &str) -> ScriptCensus {
    let mut map: HashMap<Script, usize> = HashMap::new();
    let mut letters = 0usize;
    let mut rtl = 0usize;
    for c in text.chars() {
        if let Some(script) = script_of(c) {
            *map.entry(script).or_insert(0) += 1;
            letters = letters.saturating_add(1);
            if script.is_rtl() {
                rtl = rtl.saturating_add(1);
            }
        }
    }
    let mut counts: Vec<(Script, usize)> = map.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.token().cmp(b.0.token())));
    let dominant = counts.first().map(|(s, _)| *s);
    let permille = |part: usize| -> u32 {
        if letters == 0 {
            0
        } else {
            ((part as u64 * 1000) / letters as u64).min(1000) as u32
        }
    };
    let significant = counts.iter().filter(|(_, n)| permille(*n) >= 50).count();
    ScriptCensus {
        dominant_permille: counts.first().map(|(_, n)| permille(*n)).unwrap_or(0),
        counts,
        letters,
        dominant,
        mixed: significant > 1,
        rtl_letters: rtl,
        rtl_permille: permille(rtl),
    }
}

// ---------------------------------------------------------------------
// Directionality
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteDirection {
    /// Plain LTR; paste as-is.
    LeftToRight,
    /// Predominantly RTL; paste targets should set
    /// direction or wrap in isolates.
    RightToLeft,
    /// Substantial mix: wrap in Unicode isolates
    /// (U+2066..U+2069) so surrounding text is not
    /// reordered.
    MixedIsolate,
    /// Bidi controls present in the text itself: warn —
    /// they can visually spoof what will be pasted.
    BidiControlsPresent,
}

impl PasteDirection {
    pub fn token(self) -> &'static str {
        match self {
            PasteDirection::LeftToRight => "left-to-right",
            PasteDirection::RightToLeft => "right-to-left",
            PasteDirection::MixedIsolate => "mixed-isolate",
            PasteDirection::BidiControlsPresent => "bidi-controls-present",
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{61c}'
    )
}

pub fn count_bidi_controls(text: &str) -> usize {
    text.chars().filter(|c| is_bidi_control(*c)).count()
}

pub fn paste_direction(text: &str) -> PasteDirection {
    if count_bidi_controls(text) > 0 {
        return PasteDirection::BidiControlsPresent;
    }
    let census = script_census(text);
    if census.rtl_permille >= 600 {
        PasteDirection::RightToLeft
    } else if census.rtl_permille >= 100 {
        PasteDirection::MixedIsolate
    } else {
        PasteDirection::LeftToRight
    }
}

// ---------------------------------------------------------------------
// Language guessing
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Language {
    English,
    Spanish,
    French,
    German,
    Portuguese,
    Italian,
    Dutch,
    Russian,
    Ukrainian,
    Bulgarian,
    Unknown,
}

impl Language {
    pub fn token(self) -> &'static str {
        match self {
            Language::English => "en",
            Language::Spanish => "es",
            Language::French => "fr",
            Language::German => "de",
            Language::Portuguese => "pt",
            Language::Italian => "it",
            Language::Dutch => "nl",
            Language::Russian => "ru",
            Language::Ukrainian => "uk",
            Language::Bulgarian => "bg",
            Language::Unknown => "unknown",
        }
    }
}

const STOPWORDS: &[(Language, &[&str])] = &[
    (
        Language::English,
        &[
            "the", "and", "of", "to", "in", "is", "you", "that", "it", "for", "on", "are", "with",
            "as", "this",
        ],
    ),
    (
        Language::Spanish,
        &[
            "el", "la", "de", "que", "en", "los", "del", "una", "por", "con", "para", "las", "es",
            "se", "su",
        ],
    ),
    (
        Language::French,
        &[
            "le", "la", "de", "des", "et", "les", "une", "dans", "que", "pour", "pas", "sur",
            "plus", "est", "par",
        ],
    ),
    (
        Language::German,
        &[
            "der", "die", "und", "den", "von", "das", "mit", "sich", "des", "auf", "für", "ist",
            "im", "ein", "eine",
        ],
    ),
    (
        Language::Portuguese,
        &[
            "de", "a", "o", "que", "e", "do", "da", "em", "um", "para", "com", "não", "uma", "os",
            "no",
        ],
    ),
    (
        Language::Italian,
        &[
            "di", "che", "e", "la", "per", "un", "in", "con", "del", "sono", "le", "si", "dei",
            "a", "da",
        ],
    ),
    (
        Language::Dutch,
        &[
            "de", "het", "een", "van", "ik", "te", "dat", "die", "in", "is", "hij", "het", "niet",
            "zijn", "op",
        ],
    ),
];

#[derive(Clone, Debug, PartialEq)]
pub struct LanguageGuess {
    pub language: Language,
    /// Stopword hits for the winner.
    pub hits: usize,
    /// Hits for the runner-up (margin = hits - this).
    pub runner_up_hits: usize,
    pub runner_up: Option<Language>,
    /// Tokens examined.
    pub tokens: usize,
    /// hits / tokens, permille.
    pub confidence_permille: u32,
}

fn tokens_of(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphabetic())
        .filter(|t| !t.is_empty())
        .take(MAX_LANG_TOKENS)
        .map(|t| t.to_lowercase())
        .collect()
}

/// Guess the language of a text. Latin-script text is
/// scored against stopword lists; Cyrillic text against
/// distinctive letters. Thin evidence yields `Unknown`
/// with the best score still reported.
pub fn guess_language(text: &str) -> LanguageGuess {
    let census = script_census(text);
    let tokens = tokens_of(text);
    let unknown = |hits, runner_up_hits, runner_up| LanguageGuess {
        language: Language::Unknown,
        hits,
        runner_up_hits,
        runner_up,
        tokens: tokens.len(),
        confidence_permille: 0,
    };
    match census.dominant {
        Some(Script::Cyrillic) => {
            // Distinctive letters: Ukrainian і ї є ґ,
            // Russian ы э ё ъ (ъ also Bulgarian, common
            // there), Bulgarian ъ frequency.
            let (mut uk, mut ru, mut bg) = (0usize, 0usize, 0usize);
            for c in text.chars() {
                match c {
                    'і' | 'ї' | 'є' | 'ґ' | 'І' | 'Ї' | 'Є' | 'Ґ' => uk += 1,
                    'ы' | 'э' | 'ё' | 'Ы' | 'Э' | 'Ё' => ru += 1,
                    'ъ' | 'Ъ' => bg += 1,
                    _ => {}
                }
            }
            let mut scored = [
                (Language::Ukrainian, uk),
                (Language::Russian, ru),
                (Language::Bulgarian, bg),
            ];
            scored.sort_by(|a, b| b.1.cmp(&a.1));
            if scored[0].1 == 0 {
                return unknown(0, 0, None);
            }
            // Bulgarian ъ alone is weak (also Russian);
            // require it to dominate.
            let language = if scored[0].0 == Language::Bulgarian && bg <= ru + uk {
                Language::Russian
            } else {
                scored[0].0
            };
            LanguageGuess {
                language,
                hits: scored[0].1,
                runner_up_hits: scored[1].1,
                runner_up: Some(scored[1].0),
                tokens: tokens.len(),
                confidence_permille: if tokens.is_empty() {
                    0
                } else {
                    ((scored[0].1 as u64 * 1000) / tokens.len() as u64).min(1000) as u32
                },
            }
        }
        Some(Script::Latin) | None => {
            if tokens.len() < 4 {
                return unknown(0, 0, None);
            }
            let mut scored: Vec<(Language, usize)> = STOPWORDS
                .iter()
                .map(|(lang, words)| {
                    let hits = tokens
                        .iter()
                        .filter(|t| words.contains(&t.as_str()))
                        .count();
                    (*lang, hits)
                })
                .collect();
            // Diacritic hints break stopword ties:
            // ñ -> es, ã/õ -> pt, ß/ä/ö/ü -> de,
            // à/è/ç -> fr (ç also pt), ĳ -> nl.
            let hint =
                |chars: &str| -> usize { text.chars().filter(|c| chars.contains(*c)).count() };
            let add = |scored: &mut Vec<(Language, usize)>, lang: Language, n: usize| {
                if let Some(slot) = scored.iter_mut().find(|(l, _)| *l == lang) {
                    slot.1 += n;
                }
            };
            add(&mut scored, Language::Spanish, hint("ñÑ") * 2);
            add(&mut scored, Language::Portuguese, hint("ãõÃÕ") * 2);
            add(&mut scored, Language::German, hint("ßäöüÄÖÜ"));
            add(&mut scored, Language::French, hint("àèêëîïùÀÈÊËÎÏÙ"));
            scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.token().cmp(b.0.token())));
            let (best_lang, best) = scored[0];
            let (runner_lang, runner) = scored[1];
            // Require at least 2 hits and a margin, or a
            // strong hit rate, before naming a language.
            // An exact tie is not evidence for the
            // alphabetically-first language, however high
            // the hit rate (proof19).
            let confident = best >= 2 && best > runner;
            if !confident {
                return LanguageGuess {
                    language: Language::Unknown,
                    hits: best,
                    runner_up_hits: runner,
                    runner_up: Some(runner_lang),
                    tokens: tokens.len(),
                    confidence_permille: 0,
                };
            }
            LanguageGuess {
                language: best_lang,
                hits: best,
                runner_up_hits: runner,
                runner_up: Some(runner_lang),
                tokens: tokens.len(),
                confidence_permille: ((best as u64 * 1000) / tokens.len() as u64).min(1000) as u32,
            }
        }
        Some(_) => unknown(0, 0, None),
    }
}

// ---------------------------------------------------------------------
// Hygiene + homoglyphs
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct HygieneReport {
    pub chars: usize,
    pub combining_marks: usize,
    pub zero_width: usize,
    pub nbsp: usize,
    pub smart_quotes: usize,
    pub bidi_controls: usize,
    pub control_chars: usize,
    /// Token indexes (0-based, alphabetic tokens) that
    /// mix Latin with Cyrillic or Greek — the homoglyph
    /// spoofing shape. Positions only, never the tokens.
    pub homoglyph_token_indexes: Vec<usize>,
    pub tokens: usize,
    /// Distinct tokens / tokens, permille.
    pub type_token_permille: u32,
}

pub fn hygiene_report(text: &str) -> HygieneReport {
    let mut combining = 0usize;
    let mut zero_width = 0usize;
    let mut nbsp = 0usize;
    let mut smart = 0usize;
    let mut bidi = 0usize;
    let mut control = 0usize;
    for c in text.chars() {
        match c {
            '\u{0300}'..='\u{036f}' => combining += 1,
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' => zero_width += 1,
            '\u{00a0}' => nbsp += 1,
            '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}' => smart += 1,
            _ => {}
        }
        if is_bidi_control(c) {
            bidi += 1;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            control += 1;
        }
    }
    // Homoglyph scan over raw (non-lowercased) tokens.
    let mut homoglyph = Vec::new();
    let mut token_count = 0usize;
    let mut distinct: std::collections::HashSet<String> = std::collections::HashSet::new();
    for token in text
        .split(|c: char| !c.is_alphabetic())
        .filter(|t| !t.is_empty())
        .take(MAX_LANG_TOKENS)
    {
        let scripts: std::collections::HashSet<Script> =
            token.chars().filter_map(script_of).collect();
        if scripts.contains(&Script::Latin)
            && (scripts.contains(&Script::Cyrillic) || scripts.contains(&Script::Greek))
        {
            homoglyph.push(token_count);
        }
        distinct.insert(token.to_lowercase());
        token_count += 1;
    }
    HygieneReport {
        chars: text.chars().count(),
        combining_marks: combining,
        zero_width,
        nbsp,
        smart_quotes: smart,
        bidi_controls: bidi,
        control_chars: control,
        homoglyph_token_indexes: homoglyph,
        tokens: token_count,
        type_token_permille: if token_count == 0 {
            0
        } else {
            ((distinct.len() as u64 * 1000) / token_count as u64).min(1000) as u32
        },
    }
}

// ---------------------------------------------------------------------
// Entry + history reports
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct LanguageReport {
    pub census: ScriptCensus,
    pub direction: PasteDirection,
    pub guess: LanguageGuess,
    pub hygiene: HygieneReport,
    /// True when the entry exceeded the scan cap and
    /// only the head was analysed.
    pub truncated: bool,
    pub scanned_bytes: usize,
}

fn scan_slice(text: &str) -> (&str, bool) {
    if text.len() <= MAX_LANG_SCAN_BYTES {
        return (text, false);
    }
    let mut end = MAX_LANG_SCAN_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Analyse raw text. Byte-level primitive; entry and
/// history wrappers enforce the sensitive rules.
pub fn analyze_text(text: &str) -> LanguageReport {
    let (slice, truncated) = scan_slice(text);
    LanguageReport {
        census: script_census(slice),
        direction: paste_direction(slice),
        guess: guess_language(slice),
        hygiene: hygiene_report(slice),
        truncated,
        scanned_bytes: slice.len(),
    }
}

/// Analyse one entry. Sensitive entries are refused:
/// script/language of a secret is still information
/// about the secret.
pub fn analyze_entry(entry: &Entry) -> Result<LanguageReport, String> {
    // Length first: an entry past the model cap is
    // refused from its size alone, never scanned.
    if entry.text.len() > crate::model::MAX_ENTRY_BYTES {
        return Err("entry too large: language report withheld".into());
    }
    if entry.is_sensitive() {
        return Err("sensitive entry refused: language report withheld".into());
    }
    Ok(analyze_text(&entry.text))
}

#[derive(Clone, Debug, PartialEq)]
pub struct LanguageDistribution {
    /// Non-sensitive entries examined.
    pub examined: usize,
    pub truncated: bool,
    /// (script token, entries whose dominant script it
    /// is), descending, ties by token.
    pub by_dominant_script: Vec<(&'static str, usize)>,
    /// (language token, entries), descending, ties by
    /// token. Unknown included.
    pub by_language: Vec<(&'static str, usize)>,
    pub mixed_script_entries: usize,
    pub rtl_entries: usize,
    pub homoglyph_entries: usize,
    pub bidi_control_entries: usize,
}

pub fn language_distribution(history: &History) -> LanguageDistribution {
    let mut by_script: HashMap<&'static str, usize> = HashMap::new();
    let mut by_language: HashMap<&'static str, usize> = HashMap::new();
    let mut examined = 0usize;
    let mut truncated = false;
    let (mut mixed, mut rtl, mut homoglyph, mut bidi) = (0, 0, 0, 0);
    // Byte budget charged before the sensitivity scan:
    // filtering first let a forged history scan
    // megabytes before the entry cap tripped.
    const MAX_LANG_SCAN_BUDGET: usize = 4 << 20;
    let mut charged = 0usize;
    for entry in &history.entries {
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > crate::model::MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_LANG_SCAN_BUDGET
        {
            truncated = true;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        if examined >= MAX_LANG_ENTRIES {
            truncated = true;
            break;
        }
        examined += 1;
        let report = analyze_text(&entry.text);
        if let Some(dominant) = report.census.dominant {
            *by_script.entry(dominant.token()).or_insert(0) += 1;
        }
        *by_language
            .entry(report.guess.language.token())
            .or_insert(0) += 1;
        if report.census.mixed {
            mixed += 1;
        }
        if report.census.rtl_permille >= 100 {
            rtl += 1;
        }
        if !report.hygiene.homoglyph_token_indexes.is_empty() {
            homoglyph += 1;
        }
        if report.hygiene.bidi_controls > 0 {
            bidi += 1;
        }
    }
    let sorted = |map: HashMap<&'static str, usize>| -> Vec<(&'static str, usize)> {
        let mut v: Vec<_> = map.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        v
    };
    LanguageDistribution {
        examined,
        truncated,
        by_dominant_script: sorted(by_script),
        by_language: sorted(by_language),
        mixed_script_entries: mixed,
        rtl_entries: rtl,
        homoglyph_entries: homoglyph,
        bidi_control_entries: bidi,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, History, Source};

    fn secret() -> String {
        ["sk", "-1234567890abcdef1234567890"].concat()
    }

    #[test]
    fn script_census_dominant_and_mixed() {
        let c = script_census("hello world");
        assert_eq!(c.dominant, Some(Script::Latin));
        assert_eq!(c.dominant_permille, 1000);
        assert!(!c.mixed);
        let mixed = script_census("hello \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}");
        assert!(mixed.mixed);
        assert_eq!(mixed.counts.len(), 2);
        let empty = script_census("12345 !!!");
        assert_eq!(empty.letters, 0);
        assert_eq!(empty.dominant, None);
        assert_eq!(script_of('あ'), Some(Script::Hiragana));
        assert_eq!(script_of('한'), Some(Script::Hangul));
        assert_eq!(script_of('5'), None);
    }

    #[test]
    fn directionality_rtl_mixed_and_bidi() {
        // Hebrew letters.
        let hebrew = "\u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{5e2}\u{5d5}\u{5dc}\u{5dd}";
        assert_eq!(paste_direction(hebrew), PasteDirection::RightToLeft);
        let mixed = format!("hello {hebrew} world this is mostly english text here");
        assert_eq!(paste_direction(&mixed), PasteDirection::MixedIsolate);
        assert_eq!(
            paste_direction("plain english"),
            PasteDirection::LeftToRight
        );
        let spoof = "admin\u{202e}txt.exe";
        assert_eq!(paste_direction(spoof), PasteDirection::BidiControlsPresent);
        assert_eq!(count_bidi_controls(spoof), 1);
    }

    #[test]
    fn language_guesses_latin() {
        let en = guess_language("the quick brown fox and the lazy dog are in the garden with you");
        assert_eq!(en.language, Language::English, "{en:?}");
        let es =
            guess_language("el zorro y la casa de los amigos en una ciudad con para las personas");
        assert_eq!(es.language, Language::Spanish, "{es:?}");
        let de = guess_language(
            "der hund und die katze sind in dem haus mit den kindern für eine weile",
        );
        assert_eq!(de.language, Language::German, "{de:?}");
        let fr = guess_language(
            "le chat et le chien sont dans la maison pour les enfants avec des amis",
        );
        assert_eq!(fr.language, Language::French, "{fr:?}");
        // Thin evidence: unknown, not a forced guess.
        assert_eq!(guess_language("xyzzy plugh").language, Language::Unknown);
        assert_eq!(guess_language("").language, Language::Unknown);
        assert!(en.confidence_permille > 0);
        assert!(en.hits > en.runner_up_hits);
    }

    #[test]
    fn language_guesses_cyrillic() {
        // Ukrainian distinctive letters і ї є.
        let uk = guess_language("\u{456} \u{457} \u{454} \u{43a}\u{438}\u{457}\u{432}");
        assert_eq!(uk.language, Language::Ukrainian, "{uk:?}");
        // Russian ы э.
        let ru = guess_language("\u{44b} \u{44d} \u{43c}\u{43e}\u{441}\u{43a}\u{432}\u{430}");
        assert_eq!(ru.language, Language::Russian, "{ru:?}");
        // Plain Cyrillic with no distinctive letters.
        let plain = guess_language("\u{43c}\u{43e}\u{441}\u{43a}\u{432}\u{430}");
        assert_eq!(plain.language, Language::Unknown);
    }

    #[test]
    fn hygiene_and_homoglyph_positions() {
        // "paypal" with Cyrillic а as second token.
        let text = "visit p\u{430}ypal today\u{00a0}please \u{201c}now\u{201d}\u{200b}";
        let h = hygiene_report(text);
        assert_eq!(h.homoglyph_token_indexes, vec![1]);
        assert_eq!(h.nbsp, 1);
        assert_eq!(h.smart_quotes, 2);
        assert_eq!(h.zero_width, 1);
        assert!(h.type_token_permille > 0);
        let clean = hygiene_report("perfectly ordinary text");
        assert!(clean.homoglyph_token_indexes.is_empty());
        assert_eq!(clean.control_chars, 0);
        let combining = hygiene_report("e\u{301}clair");
        assert_eq!(combining.combining_marks, 1);
    }

    #[test]
    fn entry_refusal_and_distribution_excludes_sensitive() {
        let now = 1_797_372_330;
        let mut h = demo_history(now);
        let before = language_distribution(&h);
        h.add(&secret(), Source::Manual, now + 5);
        let after = language_distribution(&h);
        assert_eq!(before.examined, after.examined);
        assert_eq!(before.by_language, after.by_language);
        let sec = h.entries.iter().find(|e| e.is_sensitive()).unwrap();
        assert!(analyze_entry(sec).is_err());
        let plain = h.entries.iter().find(|e| !e.is_sensitive()).unwrap();
        assert!(analyze_entry(plain).is_ok());
    }

    #[test]
    fn distribution_counts_scripts() {
        let mut h = History::new(50);
        h.add("the and of to in is you that it for", Source::Manual, 100);
        h.add(
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{5e2}\u{5d5}\u{5dc}\u{5dd}",
            Source::Manual,
            101,
        );
        h.add("visit p\u{430}ypal today", Source::Manual, 102);
        let d = language_distribution(&h);
        assert_eq!(d.examined, 3);
        assert_eq!(d.rtl_entries, 1);
        assert_eq!(d.homoglyph_entries, 1);
        assert!(d
            .by_dominant_script
            .iter()
            .any(|(s, n)| *s == "hebrew" && *n == 1));
        assert!(d.by_language.iter().any(|(l, _)| *l == "en"));
    }

    #[test]
    fn scan_cap_truncates_on_char_boundary() {
        let big = "é".repeat(MAX_LANG_SCAN_BYTES); // 2 bytes each
        let report = analyze_text(&big);
        assert!(report.truncated);
        assert!(report.scanned_bytes <= MAX_LANG_SCAN_BYTES);
        assert_eq!(report.census.dominant, Some(Script::Latin));
        let small = analyze_text("hello");
        assert!(!small.truncated);
        assert_eq!(small.scanned_bytes, 5);
    }
}
