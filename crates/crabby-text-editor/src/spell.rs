//! Spell-check model depth (Leap-4): a dictionary, word
//! extraction that understands prose in a code editor
//! (identifiers, URLs, emails and acronyms are not flagged),
//! and edit-distance suggestions. Pure logic — the view
//! underlines, this decides.
//!
//! Honesty notes: the built-in word list is a small core
//! vocabulary, not a full English dictionary; hosts are
//! expected to layer a real word list (and the user's own
//! words) via [`Dictionary::from_words`] /
//! [`Dictionary::add_word`]. Suggestions are Damerau
//! edit distance ≤ 2 (≤ 1 for short words), ranked by
//! distance then alphabetically — no frequency model is
//! claimed.
//!
//! Hostile-input rules: dictionary and scan sizes are
//! capped, suggestion search pre-filters by length, and
//! multibyte/combining text cannot panic the tokenizer.

use std::collections::HashSet;

/// Most words a dictionary will hold; extra input is dropped.
pub const MAX_DICTIONARY_WORDS: usize = 200_000;
/// Longest word stored or checked (longer tokens are skipped
/// as identifiers/hashes, not flagged).
pub const MAX_WORD_CHARS: usize = 64;
/// Most text one `check_text` scan will examine.
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;
/// Most misspellings one scan returns.
pub const MAX_MISSPELLINGS: usize = 500;
/// Most suggestions attached to one misspelling.
pub const MAX_SUGGESTIONS: usize = 5;
/// Candidate-scan budget for suggestions in one
/// `check_text` call (proof17: distinct misspellings each
/// rescanned the whole dictionary). Past it, misspellings
/// are still reported, with empty suggestions and
/// `truncated` set.
pub const MAX_SUGGESTION_SCAN: usize = 250_000;

/// A lowercase word set with the usual editor casing rules.
#[derive(Clone, Debug, Default)]
pub struct Dictionary {
    words: HashSet<String>,
}

impl Dictionary {
    pub fn new() -> Dictionary {
        Dictionary {
            words: HashSet::new(),
        }
    }

    /// Build from any word iterator (one word per item;
    /// surrounding whitespace and case are normalised).
    /// Words with digits or over [`MAX_WORD_CHARS`] are
    /// skipped; the set is capped at
    /// [`MAX_DICTIONARY_WORDS`].
    pub fn from_words<'a>(words: impl IntoIterator<Item = &'a str>) -> Dictionary {
        let mut d = Dictionary::new();
        for w in words {
            if d.words.len() >= MAX_DICTIONARY_WORDS {
                break;
            }
            d.add_word(w);
        }
        d
    }

    /// The small built-in core vocabulary. Deliberately
    /// modest: enough that plain prose in tests and demos is
    /// not a sea of underlines, small enough to audit.
    pub fn builtin() -> Dictionary {
        Dictionary::from_words(BUILTIN_WORDS.split_whitespace())
    }

    /// Add one user word. Returns false when the word is
    /// unusable (empty, digits, too long) or already present.
    pub fn add_word(&mut self, word: &str) -> bool {
        let w = word.trim().to_lowercase();
        if w.is_empty()
            || w.chars().count() > MAX_WORD_CHARS
            || !w.chars().all(|c| c.is_alphabetic() || c == '\'')
            || self.words.len() >= MAX_DICTIONARY_WORDS
        {
            return false;
        }
        self.words.insert(w)
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Is `word` (any casing) known? Handles Capitalised and
    /// ALL-CAPS forms of a lowercase entry, possessives
    /// (`editor's`), and the contraction suffixes editors
    /// meet constantly (`don't` via `don` + `t` is *not*
    /// assumed — contractions are stored whole when known;
    /// `n't`/`'re`/`'ve`/`'ll`/`'d`/`'s` suffixes are stripped
    /// and the stem checked).
    pub fn contains(&self, word: &str) -> bool {
        // proof17: lowercasing an unbounded word allocated
        // its full size per call. Stored words are at most
        // MAX_WORD_CHARS, plus a contraction suffix.
        if word.len() > (MAX_WORD_CHARS + 3) * 4
            || word.chars().take(MAX_WORD_CHARS + 4).count() > MAX_WORD_CHARS + 3
        {
            return false;
        }
        let lower = word.to_lowercase();
        // Irregular contraction stems.
        let lower = match lower.as_str() {
            "can't" => "can".to_string(),
            "won't" => "will".to_string(),
            _ => lower,
        };
        if self.words.contains(&lower) {
            return true;
        }
        for suffix in ["'s", "n't", "'re", "'ve", "'ll", "'d", "'m"] {
            if let Some(stem) = lower.strip_suffix(suffix) {
                if !stem.is_empty() && self.words.contains(stem) {
                    return true;
                }
            }
        }
        false
    }

    /// Suggestions for a misspelled word, best first, with
    /// the misspelling's capitalisation pattern applied
    /// (`Teh` → `The`, `TEH` → `THE`).
    pub fn suggest(&self, word: &str) -> Vec<String> {
        if self.contains(word) {
            return Vec::new();
        }
        let lower: Vec<char> = word.to_lowercase().chars().collect();
        if lower.is_empty() || lower.len() > MAX_WORD_CHARS {
            return Vec::new();
        }
        let max_dist = if lower.len() <= 4 { 1 } else { 2 };
        let mut scored: Vec<(usize, &String)> = Vec::new();
        for cand in &self.words {
            // Byte length bounds char length; skip most
            // candidates without counting/collecting chars.
            if cand.len() > (lower.len() + max_dist) * 4
                || cand.len() * 4 < lower.len().saturating_sub(max_dist)
            {
                continue;
            }
            let clen = cand.chars().count();
            if clen.abs_diff(lower.len()) > max_dist {
                continue;
            }
            let cand_chars: Vec<char> = cand.chars().collect();
            if let Some(d) = edit_distance(&lower, &cand_chars, max_dist) {
                if d > 0 {
                    scored.push((d, cand));
                }
            }
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        scored.truncate(MAX_SUGGESTIONS);
        scored
            .into_iter()
            .map(|(_, w)| apply_case_pattern(word, w))
            .collect()
    }
}

fn apply_case_pattern(pattern: &str, word: &str) -> String {
    let mut pchars = pattern.chars();
    let first_upper = pchars.next().map(|c| c.is_uppercase()).unwrap_or(false);
    let rest_upper = pchars.any(|c| c.is_uppercase());
    if first_upper && rest_upper {
        word.to_uppercase()
    } else if first_upper {
        let mut out = String::new();
        let mut chars = word.chars();
        if let Some(c) = chars.next() {
            out.extend(c.to_uppercase());
            out.push_str(chars.as_str());
        }
        out
    } else {
        word.to_string()
    }
}

/// Damerau–Levenshtein distance (insert/delete/substitute/
/// adjacent-transpose), or `None` when it exceeds `max`.
/// Rows are capped by the caller's length pre-filter, so
/// this stays tiny.
fn edit_distance(a: &[char], b: &[char], max: usize) -> Option<usize> {
    let (n, m) = (a.len(), b.len());
    if n.abs_diff(m) > max {
        return None;
    }
    let mut prev2: Vec<usize> = Vec::new();
    let mut prev: Vec<usize> = (0..=m).collect();
    for i in 1..=n {
        let mut cur = vec![i; m + 1];
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                cur[j] = cur[j].min(prev2[j - 2] + 1);
            }
            row_min = row_min.min(cur[j]);
        }
        if row_min > max {
            return None;
        }
        prev2 = prev;
        prev = cur;
    }
    let d = prev[m];
    if d <= max {
        Some(d)
    } else {
        None
    }
}

/// One flagged word.
#[derive(Clone, Debug, PartialEq)]
pub struct Misspelling {
    pub word: String,
    /// Byte offset of the word in the checked text.
    pub offset: usize,
    /// 0-based line and column-in-chars.
    pub line: usize,
    pub col: usize,
    pub suggestions: Vec<String>,
}

/// Result of one scan. `truncated` says the scan stopped at
/// a cap (text size or misspelling count) — the caller must
/// not present a truncated scan as "all clear".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpellReport {
    pub misspellings: Vec<Misspelling>,
    pub words_checked: usize,
    pub truncated: bool,
}

/// Should this token be checked at all? Code-editor prose is
/// full of things that are not words: identifiers with
/// digits or inner capitals (`parseConfig`, `utf8`), short
/// ALL-CAPS acronyms (`HTTP`, `JSON`), single letters, and
/// over-long tokens (hashes, base64).
fn checkable(token: &str) -> bool {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() < 2 || chars.len() > MAX_WORD_CHARS {
        return false;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        return false;
    }
    let all_caps = chars.iter().all(|c| !c.is_lowercase());
    if all_caps && chars.len() <= 6 {
        return false; // acronym
    }
    // Inner capital after a lowercase start = identifier.
    if chars[0].is_lowercase() && chars[1..].iter().any(|c| c.is_uppercase()) {
        return false;
    }
    true
}

/// Check `text` against `dict`. Tokens inside whitespace-
/// delimited chunks that look like URLs or emails
/// (`://`, `@`) are skipped whole. Repeated identical
/// misspellings are each reported (the view underlines
/// occurrences), up to the caps.
pub fn check_text(text: &str, dict: &Dictionary) -> SpellReport {
    let mut report = SpellReport::default();
    let scan = if text.len() > MAX_SCAN_BYTES {
        report.truncated = true;
        let mut end = MAX_SCAN_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    // Suggestion cache by token: suggest() scans the whole
    // dictionary, and repeated identical misspellings (up
    // to MAX_MISSPELLINGS) repeated that scan per occurrence
    // — dictionary cap x misspelling cap work.
    let mut suggestion_cache: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut suggestion_scan: usize = 0;
    // Walk whitespace-delimited chunks so URL/email chunks
    // can be skipped as a unit; track line/col as we go.
    let mut line = 0usize;
    let mut line_start = 0usize; // byte offset of line start
                                 // Column cache (line_start, offset, col): recounting
                                 // chars from line start per misspelling was quadratic
                                 // on one long line with many findings. Offsets only
                                 // move forward, so each char is counted once.
    let mut col_cache = (0usize, 0usize, 0usize);
    let mut i = 0usize;
    while i < scan.len() {
        // Skip whitespace, tracking lines.
        let ch = scan[i..].chars().next().unwrap_or(' ');
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                line_start = i + 1;
            }
            i += ch.len_utf8();
            continue;
        }
        let chunk_start = i;
        while i < scan.len() {
            let c = scan[i..].chars().next().unwrap_or(' ');
            if c.is_whitespace() {
                break;
            }
            i += c.len_utf8();
        }
        let chunk = &scan[chunk_start..i];
        if chunk.contains("://") || chunk.contains('@') {
            continue;
        }
        // Tokens inside the chunk: alphabetic runs with
        // internal apostrophes (don't, editor's). A token
        // glued to a digit is an identifier (utf8, h264).
        let mut j = 0usize;
        let cbytes = chunk.as_bytes();
        while j < chunk.len() {
            let c = chunk[j..].chars().next().unwrap_or(' ');
            if !c.is_alphabetic() {
                j += c.len_utf8();
                continue;
            }
            let start = j;
            let mut end = j;
            while end < chunk.len() {
                let c = chunk[end..].chars().next().unwrap_or(' ');
                if c.is_alphabetic() {
                    end += c.len_utf8();
                } else if c == '\''
                    && end + 1 < chunk.len()
                    && chunk[end + 1..]
                        .chars()
                        .next()
                        .is_some_and(|n| n.is_alphabetic())
                {
                    end += 1;
                } else {
                    break;
                }
            }
            let token = &chunk[start..end];
            let glued_digit = (start > 0 && (cbytes[start - 1] as char).is_ascii_digit())
                || (end < chunk.len() && (cbytes[end] as char).is_ascii_digit());
            j = end;
            if glued_digit || !checkable(token) {
                continue;
            }
            report.words_checked += 1;
            if !dict.contains(token) {
                if report.misspellings.len() >= MAX_MISSPELLINGS {
                    report.truncated = true;
                    return report;
                }
                let offset = chunk_start + start;
                let col = if col_cache.0 == line_start && col_cache.1 <= offset {
                    col_cache.2 + scan[col_cache.1..offset].chars().count()
                } else {
                    scan[line_start..offset].chars().count()
                };
                col_cache = (line_start, offset, col);
                let suggestions = match suggestion_cache.get(token) {
                    Some(cached) => cached.clone(),
                    None => {
                        // Charge the dictionary scan per
                        // distinct token (proof17).
                        suggestion_scan = suggestion_scan.saturating_add(dict.len());
                        let fresh = if suggestion_scan > MAX_SUGGESTION_SCAN {
                            report.truncated = true;
                            Vec::new()
                        } else {
                            dict.suggest(token)
                        };
                        suggestion_cache.insert(token.to_string(), fresh.clone());
                        fresh
                    }
                };
                report.misspellings.push(Misspelling {
                    word: token.to_string(),
                    offset,
                    line,
                    col,
                    suggestions,
                });
            }
        }
    }
    report
}

/// A repeated word (`the the`) — the other classic prose
/// slip a spell checker is expected to catch.
#[derive(Clone, Debug, PartialEq)]
pub struct RepeatedWord {
    pub word: String,
    /// Byte offset of the second occurrence.
    pub offset: usize,
    pub line: usize,
    pub col: usize,
}

/// Result of a repeated-word scan. `truncated` says the
/// scan stopped at a cap (text size or repeat count) —
/// proof17: the bare Vec made a capped scan look complete.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RepeatedWordReport {
    pub repeats: Vec<RepeatedWord>,
    pub truncated: bool,
}

/// Find immediately repeated words (case-insensitive, only
/// whitespace between them, same line). Capped like the
/// spell scan.
pub fn find_repeated_words(text: &str) -> RepeatedWordReport {
    let mut truncated = text.len() > MAX_SCAN_BYTES;
    let scan = if text.len() > MAX_SCAN_BYTES {
        let mut end = MAX_SCAN_BYTES;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let mut out = Vec::new();
    let mut prev: Option<(String, usize)> = None; // (lower, end offset)
    let mut line = 0usize;
    let mut line_start = 0usize;
    let mut col_cache = (0usize, 0usize, 0usize);
    let mut i = 0usize;
    while i < scan.len() {
        let c = scan[i..].chars().next().unwrap_or(' ');
        if c == '\n' {
            line += 1;
            line_start = i + 1;
            prev = None;
            i += 1;
            continue;
        }
        if !c.is_alphabetic() {
            // Punctuation between words breaks the repeat
            // ("end. End" is fine); plain spaces do not.
            if !c.is_whitespace() {
                prev = None;
            }
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < scan.len() {
            let c = scan[i..].chars().next().unwrap_or(' ');
            if c.is_alphabetic() || c == '\'' {
                i += c.len_utf8();
            } else {
                break;
            }
        }
        let word = &scan[start..i];
        // Over-long tokens cannot repeat a stored word and
        // lowercasing them allocates unboundedly; cap the
        // comparison at a sane word length.
        let lower = if word.len() > (MAX_WORD_CHARS + 3) * 4 {
            String::new()
        } else {
            word.to_lowercase()
        };
        if let Some((p, _)) = &prev {
            if !lower.is_empty() && *p == lower && out.len() >= MAX_MISSPELLINGS {
                truncated = true;
                break;
            }
            if !lower.is_empty() && *p == lower && out.len() < MAX_MISSPELLINGS {
                let col = if col_cache.0 == line_start && col_cache.1 <= start {
                    col_cache.2 + scan[col_cache.1..start].chars().count()
                } else {
                    scan[line_start..start].chars().count()
                };
                col_cache = (line_start, start, col);
                out.push(RepeatedWord {
                    word: word.to_string(),
                    offset: start,
                    line,
                    col,
                });
            }
        }
        prev = Some((lower, i));
    }
    RepeatedWordReport {
        repeats: out,
        truncated,
    }
}

/// Core vocabulary (see [`Dictionary::builtin`]).
const BUILTIN_WORDS: &str = "\
at or mail email about above across after again against along among around because before below between both during into like more most much only over own per same should so than through under until upon very via within without the of and a an to in is it you that he she we they i me him her us them my your his its our their this that these those \
am are was were be been being have has had do does did will would shall should can could may might must \
not no yes if then else when while where which who whom what why how all any some none each every other another same \
one two three four five six seven eight nine ten first second third new old good bad big small large long short \
time year people way day man woman child world life hand part place case week company system program question work \
government number night point home water room mother area money story fact month lot right study book eye job word \
business issue side kind head house service friend father power hour game line end member law car city community \
name team minute idea body information back parent face others level office door health person art war history \
party result change morning reason research girl boy moment air teacher force education love human set policy \
process music market sense nation plan college interest death experience effect use class control care field \
development role effort rate heart drug show leader light voice wife whole police mind finally price report son \
view relationship town road drive arm true federal break difference value building action full model join \
season society tax director early position player agree especially record pick wear paper space form event \
official matter everyone center couple site project activity star table need court produce eat american teach \
oil situation cost industry figure street image itself phone either data cover quite picture clear practice \
piece land recent describe product doctor wall patient worker news test movie certain north love personal open \
support simply third technology catch step baby computer type attention draw film tree source red nearly \
organization choose cause hair look point century evidence window difficult listen soon culture billion chance \
brother energy period course summer less realize hundred available plant likely opportunity term short letter \
condition choice place single rule daughter administration south husband call campaign medical hospital church \
close thousand risk current fire future wrong involve defense anyone increase security bank myself certainly \
west sport board seek per subject officer private rest behavior deal performance fight throw top quickly past \
goal second bed order author fill represent focus foreign drop plan blood upon agency push nature color recently \
store reduce sound note fine before near movement page enter share than common poor other natural race concern \
series significant similar hot language each usually response dead rise animal factor decade article shoot east \
save seven artist away scene stock career despite central eight thus treatment beyond happy exactly protect \
approach lie size dog fund serious occur media ready sign thought list individual simple quality pressure \
accept answer hard resource identify left meeting determine prepare disease whatever success argue cup particularly \
amount ability staff recognize indicate character growth loss degree wonder attack herself region television box \
tv training pretty trade election physical lay general feeling standard bill message fail outside arrive \
analysis benefit name sex forward lawyer present section environmental glass answer skill sister pm professor \
operation financial crime stage ok compare authority miss design sort one act ten knowledge gun station blue \
state strategy little clearly discuss indeed force truth song example environment leg dark public various rather \
laugh guess executive set study prove hang entire design enough forget since claim note remove manager help \
close sound enjoy network legal religious cold form final main science green memory card above seat cell \
establish nice trial expert spring firm radio visit management care avoid imagine tonight huge ball talk theory \
impact respond statement maintain charge popular traditional onto reveal direction weapon employee cultural \
contain peace head control base pain apply play measure wide shake fly interview manage chair fish particular \
camera structure politics perform bit weight suddenly discover candidate top production treat trip evening \
affect inside conference unit best style adult worry range mention rather far deep past edge individual specific \
writer trouble necessary throughout challenge fear shoulder institution middle sea dream bar beautiful property \
instead improve stuff claim western fund check customer capital bright gas station foreign teacher hospital \
editor text file line lines word words page document open save close find replace search select cursor window \
but here uses used using make makes made take takes get gets go goes come comes see sees know knows think thinks want wants look looks give gives find finds tell tells become becomes leave leaves feel feels put puts mean means keep keeps let lets begin begins seem seems help helps talk talks turn turns start starts show shows hear hears play plays run runs move moves live lives bring brings happen happens write writes sit sits stand stands lose loses pay pays meet meets include includes continue continues set sets learn learns change changes lead leads understand understands watch watches follow follows stop stops create creates speak speaks allow allows add adds spend spends grow grows walk walks win wins teach teaches offer offers remember remembers consider considers appear appears buy buys wait waits serve serves die dies send sends build builds stay stays fall falls cut cuts reach reaches kill kills remain remains tab tabs menu button click type write read code program software computer screen keyboard mouse user users \
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_and_casing_rules() {
        let d = Dictionary::builtin();
        assert!(d.len() > 500);
        assert!(d.contains("the"));
        assert!(d.contains("The"));
        assert!(d.contains("THE"));
        assert!(d.contains("editor's"));
        assert!(!d.contains("zxqv"));
        let mut d2 = Dictionary::new();
        assert!(d2.add_word("Crabby"));
        assert!(d2.contains("crabby"));
        assert!(!d2.add_word("abc123"));
        assert!(!d2.add_word(""));
    }

    #[test]
    fn suggestions_ranked_and_cased() {
        let d = Dictionary::from_words(["the", "then", "them", "cat", "bat", "receive"]);
        let s = d.suggest("teh");
        assert_eq!(s.first().map(|x| x.as_str()), Some("the"));
        assert_eq!(d.suggest("Teh").first().map(|x| x.as_str()), Some("The"));
        assert_eq!(d.suggest("TEH").first().map(|x| x.as_str()), Some("THE"));
        assert_eq!(
            d.suggest("recieve").first().map(|x| x.as_str()),
            Some("receive")
        );
        assert!(d.suggest("the").is_empty()); // correct word: no suggestions
    }

    #[test]
    fn check_skips_code_urls_and_acronyms() {
        let d = Dictionary::builtin();
        let text = "The parseConfig uses HTTP and utf8 at https://example.com/teh \
                    or mail bob@example.com, but teh editor is here.";
        let r = check_text(text, &d);
        let words: Vec<&str> = r.misspellings.iter().map(|m| m.word.as_str()).collect();
        assert_eq!(words, vec!["teh"], "{r:?}");
        assert!(!r.truncated);
    }

    #[test]
    fn positions_are_line_and_char_col() {
        let d = Dictionary::builtin();
        let r = check_text("the editor\nteh wörld\n", &d);
        assert_eq!(r.misspellings.len(), 2);
        assert_eq!((r.misspellings[0].line, r.misspellings[0].col), (1, 0));
        assert_eq!(r.misspellings[1].word, "wörld");
        assert_eq!(r.misspellings[1].col, 4);
    }

    #[test]
    fn repeated_words_found() {
        let reps = find_repeated_words("the the editor\nend. End of the\nline line").repeats;
        assert_eq!(reps.len(), 2);
        assert_eq!(reps[0].word, "the");
        assert_eq!(reps[1].word, "line");
        assert!(find_repeated_words("no repeats here").repeats.is_empty());
    }

    #[test]
    fn caps_and_hostile_input() {
        let d = Dictionary::builtin();
        let big = "teh ".repeat(MAX_MISSPELLINGS + 100);
        let r = check_text(&big, &d);
        assert_eq!(r.misspellings.len(), MAX_MISSPELLINGS);
        assert!(r.truncated);
        for text in ["\0\0 teh \u{202e}", "🎉🎉 teh", "don't can't won't", ""] {
            let _ = check_text(text, &d);
            let _ = find_repeated_words(text);
        }
        // Contractions of known stems are not flagged.
        let d2 = Dictionary::from_words(["do", "can", "will"]);
        assert!(check_text("don't can't", &d2).misspellings.is_empty());
    }
}

// ------------------------------------------------------------------
// User dictionary + ignore state (Leap-8)
// ------------------------------------------------------------------
//
// `Dictionary` above is one flat word set. A real editor
// needs three distinct states for a word the base
// dictionary does not know: added to the personal
// dictionary (persisted, offered as a suggestion),
// ignored for this session only ("ignore once" / ignore
// all in this document), and ignored permanently without
// becoming a suggestion. `UserDictionary` models exactly
// that, plus a plain-text wordlist format for persistence:
//
// ```text
// # crabby personal dictionary
// crabbyfiles
// !teh            <- permanently ignored, never suggested
// ```
//
// Session ignores are deliberately not serialised.

use std::collections::HashSet as Leap8Set;

impl Dictionary {
    /// Remove a word. Returns whether it was present.
    pub fn remove_word(&mut self, word: &str) -> bool {
        self.words.remove(&word.trim().to_lowercase())
    }

    /// All words, sorted — the deterministic order
    /// persistence and diffs need (the set itself is not).
    pub fn words_sorted(&self) -> Vec<String> {
        let mut words: Vec<String> = self.words.iter().cloned().collect();
        words.sort();
        words
    }

    /// Merge another dictionary into this one, respecting
    /// the size cap. Returns words actually added.
    pub fn merge(&mut self, other: &Dictionary) -> usize {
        let mut added = 0usize;
        for word in &other.words {
            if self.words.len() >= MAX_DICTIONARY_WORDS {
                break;
            }
            if self.words.insert(word.clone()) {
                added += 1;
            }
        }
        added
    }
}

/// Outcome of parsing a wordlist file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WordlistReport {
    pub personal_added: usize,
    pub ignored_added: usize,
    pub duplicates: usize,
    /// Lines skipped as unusable (digits, too long, junk).
    pub skipped: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct UserDictionary {
    personal: Dictionary,
    /// Permanently ignored: never flagged, never suggested.
    ignored: Leap8Set<String>,
    /// Session-only ignores: never flagged until cleared,
    /// never persisted.
    session_ignored: Leap8Set<String>,
}

/// A word that can be ignored and survive the wordlist
/// round-trip: no whitespace/controls (format injection via
/// embedded newlines, proof13), no leading `!`/`#` (prefix
/// confusion). Digits are fine: ignoring a token like
/// `teh9` is legitimate.
fn ignorable(lower: &str) -> bool {
    !lower.is_empty()
        && lower.chars().count() <= MAX_WORD_CHARS
        && !lower.starts_with(['!', '#'])
        && lower.chars().all(|c| !c.is_whitespace() && !c.is_control())
}

impl UserDictionary {
    pub fn new() -> UserDictionary {
        UserDictionary::default()
    }

    /// Add to the personal dictionary (persisted, and used
    /// for suggestions). Adding a word also un-ignores it:
    /// the newest explicit decision wins.
    pub fn add_personal(&mut self, word: &str) -> bool {
        // A failed add must not mutate: un-ignoring first
        // made a rejected word flaggable (proof13).
        let lower = word.trim().to_lowercase();
        let already = self.personal.contains(&lower);
        let added = self.personal.add_word(word);
        if added || already {
            self.ignored.remove(&lower);
            self.session_ignored.remove(&lower);
        }
        added
    }

    pub fn remove_personal(&mut self, word: &str) -> bool {
        self.personal.remove_word(word)
    }

    /// Ignore permanently (persisted with `!` prefix).
    pub fn ignore(&mut self, word: &str) -> bool {
        let lower = word.trim().to_lowercase();
        if !ignorable(&lower) {
            return false;
        }
        let inserted = self.ignored.insert(lower.clone());
        if inserted {
            self.personal.remove_word(&lower);
        }
        inserted
    }

    /// Ignore for this session only.
    pub fn ignore_session(&mut self, word: &str) -> bool {
        let lower = word.trim().to_lowercase();
        if !ignorable(&lower) {
            return false;
        }
        self.session_ignored.insert(lower)
    }

    pub fn unignore(&mut self, word: &str) -> bool {
        let lower = word.trim().to_lowercase();
        self.ignored.remove(&lower) | self.session_ignored.remove(&lower)
    }

    pub fn clear_session_ignores(&mut self) {
        self.session_ignored.clear();
    }

    pub fn is_ignored(&self, word: &str) -> bool {
        let lower = word.to_lowercase();
        self.ignored.contains(&lower) || self.session_ignored.contains(&lower)
    }

    pub fn personal_len(&self) -> usize {
        self.personal.len()
    }

    pub fn ignored_len(&self) -> usize {
        self.ignored.len()
    }

    pub fn session_ignored_len(&self) -> usize {
        self.session_ignored.len()
    }

    /// The dictionary to check/suggest with: base plus
    /// personal words. Ignored words are filtered from
    /// the report instead, so they never become
    /// suggestions.
    pub fn effective_dictionary(&self, base: &Dictionary) -> Dictionary {
        let mut dict = base.clone();
        dict.merge(&self.personal);
        dict
    }

    /// Check text against base + personal, dropping
    /// ignored (permanent or session) words from the
    /// report. `words_checked` still counts them: they
    /// were examined, just not flagged.
    pub fn check(&self, text: &str, base: &Dictionary) -> SpellReport {
        let dict = self.effective_dictionary(base);
        let mut report = check_text(text, &dict);
        report.misspellings.retain(|m| !self.is_ignored(&m.word));
        report
    }

    /// Parse the wordlist format (see module note). Junk
    /// lines are counted, never fatal; input is capped.
    pub fn from_wordlist(text: &str) -> (UserDictionary, WordlistReport) {
        let mut user = UserDictionary::new();
        let mut report = WordlistReport::default();
        let mut seen: Leap8Set<String> = Leap8Set::new();
        for line in text.lines().take(MAX_DICTIONARY_WORDS) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (ignored, word) = match line.strip_prefix('!') {
                Some(rest) => (true, rest.trim()),
                None => (false, line),
            };
            let key = format!("{}{}", if ignored { "!" } else { "" }, word.to_lowercase());
            if !seen.insert(key) {
                report.duplicates += 1;
                continue;
            }
            let added = if ignored {
                user.ignore(word)
            } else {
                user.add_personal(word)
            };
            if added {
                if ignored {
                    report.ignored_added += 1;
                } else {
                    report.personal_added += 1;
                }
            } else {
                report.skipped += 1;
            }
        }
        if text.lines().count() > MAX_DICTIONARY_WORDS {
            report.truncated = true;
        }
        (user, report)
    }

    /// Serialise deterministically: header, personal words
    /// sorted, then `!`-prefixed ignored words sorted.
    /// Session ignores are not written.
    pub fn to_wordlist(&self) -> String {
        let mut out = String::from("# crabby personal dictionary\n");
        for word in self.personal.words_sorted() {
            out.push_str(&word);
            out.push('\n');
        }
        let mut ignored: Vec<&String> = self.ignored.iter().collect();
        ignored.sort();
        for word in ignored {
            out.push('!');
            out.push_str(word);
            out.push('\n');
        }
        out
    }

    /// Merge another user dictionary (personal + permanent
    /// ignores; session state is not merged). Personal
    /// wins over ignored on conflict.
    pub fn merge(&mut self, other: &UserDictionary) {
        for word in other.personal.words_sorted() {
            self.add_personal(&word);
        }
        for word in &other.ignored {
            if !self.personal.contains(word) {
                self.ignore(word);
            }
        }
    }
}

#[cfg(test)]
mod user_dictionary_tests {
    use super::*;

    #[test]
    fn personal_ignored_and_session_states() {
        let base = Dictionary::builtin();
        let mut user = UserDictionary::new();
        assert_eq!(user.check("teh crabbyfiles", &base).misspellings.len(), 2);
        assert!(user.add_personal("crabbyfiles"));
        assert!(user.ignore_session("teh"));
        assert!(user.check("teh crabbyfiles", &base).misspellings.is_empty());
        user.clear_session_ignores();
        let flagged: Vec<String> = user
            .check("teh crabbyfiles", &base)
            .misspellings
            .into_iter()
            .map(|m| m.word)
            .collect();
        assert_eq!(flagged, vec!["teh".to_string()]);
        // Permanent ignore, then personal add overrides it.
        assert!(user.ignore("teh"));
        assert!(user.is_ignored("TEH"));
        assert!(user.add_personal("teh"));
        assert!(!user.is_ignored("teh"));
        assert_eq!(user.personal_len(), 2);
        assert!(user.remove_personal("teh"));
        assert!(user.unignore("teh") == false);
    }

    #[test]
    fn wordlist_round_trip_and_junk() {
        let (user, report) = UserDictionary::from_wordlist(
            "# comment\nzebra\napple\n!teh\napple\nbad9word\n\n!teh\n",
        );
        assert_eq!(report.personal_added, 2);
        assert_eq!(report.ignored_added, 1);
        assert_eq!(report.duplicates, 2);
        assert_eq!(report.skipped, 1);
        let text = user.to_wordlist();
        assert_eq!(text, "# crabby personal dictionary\napple\nzebra\n!teh\n");
        let (again, _) = UserDictionary::from_wordlist(&text);
        assert_eq!(again.to_wordlist(), text);
        // Session ignores never persist.
        let mut user = user;
        user.ignore_session("sessionword");
        assert!(!user.to_wordlist().contains("sessionword"));
    }

    #[test]
    fn dictionary_remove_merge_sorted() {
        let mut d = Dictionary::from_words(["banana", "apple"]);
        assert_eq!(d.words_sorted(), vec!["apple", "banana"]);
        assert!(d.remove_word("APPLE"));
        assert!(!d.remove_word("apple"));
        let other = Dictionary::from_words(["cherry", "banana"]);
        assert_eq!(d.merge(&other), 1);
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn user_dictionary_hostile() {
        let mut user = UserDictionary::new();
        assert!(!user.add_personal(""));
        assert!(!user.ignore(""));
        assert!(!user.ignore_session(&"x".repeat(MAX_WORD_CHARS + 1)));
        let (user, report) = UserDictionary::from_wordlist("!\n#\n😀\n");
        assert_eq!(user.personal_len(), 0);
        assert!(report.skipped >= 1);
    }

    #[test]
    fn proof6_check_text_repeated_misspelling_cached() {
        // 500 repeats of one misspelling against a large
        // same-length dictionary repeated the full
        // suggestion scan per occurrence.
        let words: Vec<String> = (0..20_000)
            .map(|i| {
                let mut w = String::from("aaaa");
                w.push((b'a' + (i % 26) as u8) as char);
                w.push((b'a' + ((i / 26) % 26) as u8) as char);
                w.push((b'a' + ((i / 676) % 26) as u8) as char);
                w
            })
            .collect();
        let dict = Dictionary::from_words(words.iter().map(|w| w.as_str()));
        let report = check_text(&"zzzzz ".repeat(500), &dict);
        assert_eq!(report.misspellings.len(), MAX_MISSPELLINGS);
        assert!(report
            .misspellings
            .iter()
            .all(|m| m.suggestions == report.misspellings[0].suggestions));
    }
    #[test]
    fn proof8_spell_column_not_recounted_per_finding() {
        // Column was recounted from line start per misspelling:
        // 500 findings x ~800KB single line.
        let text = format!("{}{}", "the ".repeat(200_000), "zzzzz ".repeat(500));
        let report = check_text(&text, &Dictionary::builtin());
        assert_eq!(report.misspellings.len(), 500);
        assert_eq!(report.misspellings[499].col, 800_000 + 499 * 6);
        // Alternating prefix (no repeats) so the capped
        // findings land at the end of a long line.
        let text = format!("{}{}", "aa bb ".repeat(100_000), "cat ".repeat(600));
        let repeated = find_repeated_words(&text).repeats;
        assert_eq!(repeated.len(), 500);
        assert_eq!(repeated[499].col, 600_000 + 500 * 4);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_ignore_validates_and_failed_add_is_atomic() {
        let mut user = UserDictionary::new();
        assert!(!user.ignore("a\nb"));
        assert_eq!(user.ignored_len(), 0);
        assert!(user.ignore("teh9"));
        assert!(!user.add_personal("teh9"));
        assert!(user.is_ignored("teh9"), "failed add removed the ignore");
    }
}
