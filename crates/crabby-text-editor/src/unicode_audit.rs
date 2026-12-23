//! Unicode safety audit (Leap-5): the invisible-character
//! attacks and accidents a code editor should surface —
//! bidi controls that make source display differently from
//! how it compiles (Trojan Source, CVE-2021-42574), zero-width
//! and tag characters that smuggle hidden text, homoglyph
//! identifiers (`pаypal` with a Cyrillic а), mixed-script
//! words, whitespace lookalikes, noncharacters and stray
//! control characters.
//!
//! Honest scope: script detection is a bounded range table
//! for the scripts that commonly mix in identifiers, not full
//! UAX #24; the confusable table covers the classic
//! Cyrillic/Greek/Armenian lookalikes of ASCII letters, not
//! all of UTS #39. Findings are capped, counts are exact,
//! and the scan is linear. Nothing is flagged for ordinary
//! non-ASCII prose: a wholly Cyrillic or Arabic word is fine —
//! only *mixing* scripts inside one word, or a lookalike
//! inside an otherwise-ASCII word, is reported.

use crate::Document;

/// Cap on findings collected (counts stay exact).
pub const MAX_FINDINGS: usize = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// U+202A–202E, U+2066–2069: reorder displayed text.
    BidiControl,
    /// Zero-width and other invisible format characters
    /// (see [`is_invisible_format`]).
    ZeroWidth,
    /// U+E0000–E0FFF tag characters (invisible payload).
    TagCharacter,
    /// Variation selectors (legitimate after emoji/CJK;
    /// reported at info level, and medium in runs).
    VariationSelector,
    /// Private-use area code points.
    PrivateUse,
    /// U+FDD0–FDEF and U+xFFFE/U+xFFFF noncharacters.
    Noncharacter,
    /// C0/C1 controls other than \n, \r, \t.
    ControlCharacter,
    /// NBSP and other spaces that are not U+0020, line/paragraph
    /// separators.
    WhitespaceLookalike,
    /// A non-ASCII lookalike of an ASCII letter inside a word
    /// that also contains ASCII letters.
    ConfusableInWord,
    /// One word spanning multiple scripts (no confusable).
    MixedScriptWord,
    /// U+00AD soft hyphen (invisible unless line-broken).
    SoftHyphen,
}

impl FindingKind {
    pub fn name(self) -> &'static str {
        match self {
            FindingKind::BidiControl => "bidi_control",
            FindingKind::ZeroWidth => "zero_width",
            FindingKind::TagCharacter => "tag_character",
            FindingKind::VariationSelector => "variation_selector",
            FindingKind::PrivateUse => "private_use",
            FindingKind::Noncharacter => "noncharacter",
            FindingKind::ControlCharacter => "control_character",
            FindingKind::WhitespaceLookalike => "whitespace_lookalike",
            FindingKind::ConfusableInWord => "confusable_in_word",
            FindingKind::MixedScriptWord => "mixed_script_word",
            FindingKind::SoftHyphen => "soft_hyphen",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Byte offset of the character (or word start).
    pub offset: usize,
    /// 0-based line.
    pub line: usize,
    /// 0-based column in chars.
    pub col: usize,
    pub ch: char,
    pub kind: FindingKind,
    pub severity: Severity,
    pub message: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnicodeAudit {
    pub findings: Vec<Finding>,
    pub total_findings: usize,
    pub truncated: bool,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl UnicodeAudit {
    pub fn is_clean(&self) -> bool {
        // A truncated audit never examined the tail, so it
        // cannot claim the text is clean (proof14).
        !self.truncated && self.total_findings == 0
    }
    /// Highest severity present, if any.
    pub fn worst(&self) -> Option<Severity> {
        if self.high > 0 {
            Some(Severity::High)
        } else if self.medium > 0 {
            Some(Severity::Medium)
        } else if self.low > 0 {
            Some(Severity::Low)
        } else if self.info > 0 {
            Some(Severity::Info)
        } else {
            None
        }
    }
}

/// The canonical invisible-format set for the whole crate:
/// every scalar that renders as nothing (or only reorders /
/// annotates surrounding text) and so can spoof names, labels
/// and source. Sanitizers, name validators, width tables and
/// the bidi classifier all consult this one set — proof9
/// found each site carrying its own partial copy (Egyptian
/// format controls U+13430–1343F, specials U+FFF0–FFF8,
/// interlinear annotation U+FFF9–FFFB, the tags-plane tail,
/// noncharacters and the smaller Cf blocks were missing from
/// some or all of them). Variation selectors are excluded:
/// they legitimately follow emoji/CJK. ZWJ/ZWNJ are included;
/// document stripping keeps them explicitly.
pub fn is_invisible_format(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F
        | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F
        | 0x0890..=0x0891 | 0x08E2
        | 0x115F..=0x1160 | 0x17B4..=0x17B5
        | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F
        | 0x3164 | 0xFEFF | 0xFFA0
        | 0xFFF0..=0xFFFB
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D182
        | 0xE0000..=0xE00FF | 0xE0200..=0xE0FFF) // tags plane, minus VS supplement
        || is_noncharacter(c)
}

/// U+FDD0–FDEF and the plane-final U+xFFFE/U+xFFFF
/// noncharacters: permanently unassigned, never valid text.
pub fn is_noncharacter(c: char) -> bool {
    let n = c as u32;
    (0xFDD0..=0xFDEF).contains(&n) || (n >= 0xFFFE && n & 0xFFFE == 0xFFFE)
}

/// Controls plus the canonical invisible-format set: what
/// must never reach a label, name or status line from
/// untrusted text.
pub fn is_display_hostile(c: char) -> bool {
    c.is_control() || is_invisible_format(c)
}

/// ASCII skeleton of a confusable character, if it is a known
/// lookalike (Cyrillic/Greek/Armenian/fullwidth).
pub fn confusable_skeleton_char(c: char) -> Option<char> {
    Some(match c {
        // Cyrillic lookalikes
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'А' => 'A',
        'В' => 'B',
        'Е' => 'E',
        'К' => 'K',
        'М' => 'M',
        'Н' => 'H',
        'О' => 'O',
        'Р' => 'P',
        'С' => 'C',
        'Т' => 'T',
        'Х' => 'X',
        'і' => 'i',
        'І' => 'I',
        'ј' => 'j',
        'ѕ' => 's',
        'һ' => 'h',
        'ԁ' => 'd',
        'ԝ' => 'w',
        'ԛ' => 'q',
        'Ԝ' => 'W',
        'Ԛ' => 'Q',
        // Greek lookalikes
        'α' => 'a',
        'ο' => 'o',
        'ρ' => 'p',
        'τ' => 't',
        'υ' => 'u',
        'χ' => 'x',
        'Α' => 'A',
        'Β' => 'B',
        'Ε' => 'E',
        'Η' => 'H',
        'Ι' => 'I',
        'Κ' => 'K',
        'Μ' => 'M',
        'Ν' => 'N',
        'Ο' => 'O',
        'Ρ' => 'P',
        'Τ' => 'T',
        'Χ' => 'X',
        'Ζ' => 'Z',
        'ν' => 'v',
        'κ' => 'k',
        // Armenian lookalikes
        'ո' => 'n',
        'ս' => 'u',
        'ց' => 'g',
        'Օ' => 'O',
        'Տ' => 'S',
        // Fullwidth ASCII letters/digits
        'Ａ'..='Ｚ' => char::from_u32(c as u32 - 'Ａ' as u32 + 'A' as u32)?,
        'ａ'..='ｚ' => char::from_u32(c as u32 - 'ａ' as u32 + 'a' as u32)?,
        '０'..='９' => char::from_u32(c as u32 - '０' as u32 + '0' as u32)?,
        _ => return None,
    })
}

/// Map every known confusable to its ASCII skeleton; other
/// characters pass through. Two identifiers whose skeletons
/// match but whose bytes differ are homoglyphs of each other.
pub fn skeleton(text: &str) -> String {
    // Invisible format chars drop out: `admin` and
    // `admin\u{e0041}` look identical and must skeletonise
    // identically (proof9).
    text.chars()
        .filter(|c| !is_invisible_format(*c))
        .map(|c| confusable_skeleton_char(c).unwrap_or(c))
        .collect()
}

/// True when `a` and `b` differ but look identical under the
/// confusable skeleton.
pub fn are_confusable(a: &str, b: &str) -> bool {
    a != b && skeleton(a) == skeleton(b)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Armenian,
    Hebrew,
    Arabic,
    Devanagari,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Georgian,
    Thai,
    Other,
}

fn script_of(c: char) -> Option<Script> {
    let n = c as u32;
    Some(match n {
        0x41..=0x5A | 0x61..=0x7A | 0xC0..=0x24F | 0x1E00..=0x1EFF => Script::Latin,
        0x400..=0x4FF | 0x500..=0x52F => Script::Cyrillic,
        0x370..=0x3FF | 0x1F00..=0x1FFF => Script::Greek,
        0x530..=0x58F => Script::Armenian,
        0x590..=0x5FF => Script::Hebrew,
        0x600..=0x6FF | 0x750..=0x77F | 0x8A0..=0x8FF => Script::Arabic,
        0x900..=0x97F => Script::Devanagari,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => Script::Han,
        0x3040..=0x309F => Script::Hiragana,
        0x30A0..=0x30FF => Script::Katakana,
        0xAC00..=0xD7AF | 0x1100..=0x11FF => Script::Hangul,
        0x10A0..=0x10FF => Script::Georgian,
        0xE00..=0xE7F => Script::Thai,
        _ if c.is_alphabetic() => Script::Other,
        _ => return None,
    })
}

fn classify_char(c: char, offset: usize) -> Option<(FindingKind, Severity, &'static str)> {
    let n = c as u32;
    Some(match n {
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C | 0x206A..=0x206F => (
            FindingKind::BidiControl,
            Severity::High,
            "bidi control reorders displayed text (Trojan Source)",
        ),
        0x200B
        | 0x2060..=0x2065
        | 0x180B..=0x180F
        | 0x034F
        | 0x0600..=0x0605
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x115F..=0x1160
        | 0x17B4..=0x17B5
        | 0x3164
        | 0xFFA0
        | 0xFFF0..=0xFFFB
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D182 => (
            FindingKind::ZeroWidth,
            Severity::Medium,
            "zero-width/format character is invisible in the editor",
        ),
        0xFEFF if offset > 0 => (
            FindingKind::ZeroWidth,
            Severity::Medium,
            "byte-order mark in the middle of the text",
        ),
        0xE0000..=0xE00FF | 0xE0200..=0xE0FFF => (
            FindingKind::TagCharacter,
            Severity::High,
            "tag character carries invisible payload text",
        ),
        0xFE00..=0xFE0F | 0xE0100..=0xE01EF => (
            FindingKind::VariationSelector,
            Severity::Info,
            "variation selector changes the previous glyph",
        ),
        0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD => (
            FindingKind::PrivateUse,
            Severity::Low,
            "private-use code point has no standard meaning",
        ),
        0xFDD0..=0xFDEF => (
            FindingKind::Noncharacter,
            Severity::Medium,
            "Unicode noncharacter",
        ),
        _ if n & 0xFFFE == 0xFFFE && n >= 0xFFFE => (
            FindingKind::Noncharacter,
            Severity::Medium,
            "Unicode noncharacter",
        ),
        0x00AD => (
            FindingKind::SoftHyphen,
            Severity::Low,
            "soft hyphen is invisible unless the line breaks there",
        ),
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => (
            FindingKind::WhitespaceLookalike,
            Severity::Low,
            "space character that is not U+0020",
        ),
        0x2028 | 0x2029 => (
            FindingKind::WhitespaceLookalike,
            Severity::Medium,
            "line/paragraph separator is not a newline",
        ),
        _ if (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => (
            FindingKind::ControlCharacter,
            Severity::Medium,
            "control character in text",
        ),
        _ => return None,
    })
}

/// Audit `text` for invisible/confusable Unicode hazards.
pub fn audit_unicode(text: &str) -> UnicodeAudit {
    let mut audit = UnicodeAudit::default();
    let push = |audit: &mut UnicodeAudit, finding: Finding| {
        audit.total_findings += 1;
        match finding.severity {
            Severity::High => audit.high += 1,
            Severity::Medium => audit.medium += 1,
            Severity::Low => audit.low += 1,
            Severity::Info => audit.info += 1,
        }
        if audit.findings.len() < MAX_FINDINGS {
            audit.findings.push(finding);
        } else {
            audit.truncated = true;
        }
    };

    // Per-character findings, tracking line/col.
    let (mut line, mut col) = (0usize, 0usize);
    let mut vs_run = 0usize;
    for (offset, c) in text.char_indices() {
        if let Some((kind, severity, message)) = classify_char(c, offset) {
            // A run of variation selectors is the classic
            // invisible-payload encoding; escalate past the
            // first couple.
            let severity = if kind == FindingKind::VariationSelector {
                vs_run += 1;
                if vs_run > 2 {
                    Severity::Medium
                } else {
                    severity
                }
            } else {
                vs_run = 0;
                severity
            };
            push(
                &mut audit,
                Finding {
                    offset,
                    line,
                    col,
                    ch: c,
                    kind,
                    severity,
                    message,
                },
            );
        } else if !matches!(c, '\u{fe00}'..='\u{fe0f}') {
            vs_run = 0;
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }

    // Word-level findings: confusables and mixed scripts.
    // Words are alphanumeric + underscore runs.
    let mut word_start: Option<(usize, usize, usize)> = None; // offset, line, col
    let (mut line, mut col) = (0usize, 0usize);
    let finish_word = |audit: &mut UnicodeAudit, start: (usize, usize, usize), end: usize| {
        let word = &text[start.0..end];
        let mut scripts: Vec<Script> = Vec::new();
        let mut has_ascii_letter = false;
        let mut first_confusable: Option<(usize, char)> = None;
        for (rel, c) in word.char_indices() {
            if c.is_ascii_alphabetic() {
                has_ascii_letter = true;
            }
            if let Some(script) = script_of(c) {
                if !scripts.contains(&script) {
                    scripts.push(script);
                }
            }
            if first_confusable.is_none() && !c.is_ascii() && confusable_skeleton_char(c).is_some()
            {
                first_confusable = Some((start.0 + rel, c));
            }
        }
        if let Some((offset, ch)) = first_confusable {
            if has_ascii_letter {
                push(
                    audit,
                    Finding {
                        offset,
                        line: start.1,
                        col: start.2 + word[..offset - start.0].chars().count(),
                        ch,
                        kind: FindingKind::ConfusableInWord,
                        severity: Severity::High,
                        message: "lookalike character inside an ASCII word (homoglyph)",
                    },
                );
                return;
            }
        }
        // Han+Hiragana/Katakana mixing is ordinary Japanese;
        // Latin+Cyrillic/Greek/etc. inside one word is not.
        let japanese = scripts
            .iter()
            .all(|s| matches!(s, Script::Han | Script::Hiragana | Script::Katakana));
        if scripts.len() > 1 && !japanese {
            let ch = word.chars().next().unwrap_or('\0');
            push(
                audit,
                Finding {
                    offset: start.0,
                    line: start.1,
                    col: start.2,
                    ch,
                    kind: FindingKind::MixedScriptWord,
                    severity: Severity::Medium,
                    message: "word mixes multiple scripts",
                },
            );
        }
    };
    for (offset, c) in text.char_indices() {
        let in_word = c.is_alphanumeric() || c == '_';
        match (word_start, in_word) {
            (None, true) => word_start = Some((offset, line, col)),
            (Some(start), false) => {
                finish_word(&mut audit, start, offset);
                word_start = None;
            }
            _ => {}
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    if let Some(start) = word_start {
        finish_word(&mut audit, start, text.len());
    }
    audit.findings.sort_by_key(|f| (f.offset, f.kind.name()));
    audit
}

fn is_dangerous(offset: usize, c: char) -> bool {
    // The canonical set, minus the joiners real text needs
    // and a leading BOM (a file signature, not payload).
    // Controls other than \n/\r/\t go too: the audit rates
    // them Medium, so leaving them made "stripped" text
    // still audit dirty (proof9).
    if matches!(c, '\u{200c}' | '\u{200d}') {
        return false;
    }
    if c == '\u{feff}' {
        return offset > 0;
    }
    is_invisible_format(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

/// Where a byte offset in `text` lands after stripping:
/// kept bytes before it, so a cursor past removed chars
/// shifts left by their width instead of staying at the
/// old numeric offset. Offsets inside a removed (or kept)
/// char land at that char's mapped start.
fn map_offset_through_strip(text: &str, offset: usize) -> usize {
    let mut mapped = 0usize;
    for (at, c) in text.char_indices() {
        if at >= offset {
            break;
        }
        if at + c.len_utf8() > offset {
            break;
        }
        if !is_dangerous(at, c) {
            mapped += c.len_utf8();
        }
    }
    mapped
}

/// Remove the dangerous invisible characters: the whole
/// canonical format set ([`is_invisible_format`]) plus
/// controls other than \n/\r/\t. ZWJ/ZWNJ (U+200D/U+200C)
/// are kept — emoji and Persian/Arabic text need them — as
/// are variation selectors, a leading BOM and all visible
/// text. Returns the cleaned text and the removal count.
pub fn strip_dangerous(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut removed = 0usize;
    for (offset, c) in text.char_indices() {
        if is_dangerous(offset, c) {
            removed += 1;
        } else {
            out.push(c);
        }
    }
    (out, removed)
}

impl Document {
    pub fn unicode_audit(&self) -> UnicodeAudit {
        audit_unicode(&self.text)
    }

    /// Strip dangerous invisible characters as one undo step;
    /// returns how many were removed (0 = no change).
    pub fn strip_dangerous_unicode(&mut self) -> usize {
        let (cleaned, removed) = strip_dangerous(&self.text);
        if removed > 0 {
            let cursor = map_offset_through_strip(&self.text, self.cursor);
            let anchor = map_offset_through_strip(&self.text, self.anchor);
            if self.apply_formatted_text(cleaned, cursor, anchor) {
                self.reseed_multi();
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bidi_and_tag_characters_are_high() {
        let text = "let access = \"user\";\u{202e} // comment\n";
        let audit = audit_unicode(text);
        assert_eq!(audit.high, 1);
        assert_eq!(audit.findings[0].kind, FindingKind::BidiControl);
        assert_eq!(audit.worst(), Some(Severity::High));
        let tagged = "hello\u{e0041}\u{e0042}world";
        let audit = audit_unicode(tagged);
        assert_eq!(audit.high, 2);
        assert!(audit
            .findings
            .iter()
            .all(|f| f.kind == FindingKind::TagCharacter));
    }

    #[test]
    fn homoglyph_word_flagged_plain_scripts_not() {
        // Cyrillic а in "paypal".
        let audit = audit_unicode("let p\u{430}ypal = 1;\n");
        assert_eq!(audit.high, 1);
        assert_eq!(audit.findings[0].kind, FindingKind::ConfusableInWord);
        assert_eq!(audit.findings[0].line, 0);
        // Wholly Cyrillic / Arabic / Japanese words are fine.
        assert!(audit_unicode("привет мир\n").is_clean());
        assert!(audit_unicode("مرحبا بالعالم\n").is_clean());
        assert!(audit_unicode("漢字かなカナ\n").is_clean());
        assert!(audit_unicode("plain ascii text 123\n").is_clean());
        // Mixed scripts without a confusable: medium.
        let audit = audit_unicode("abc\u{434}\u{444}\u{436}\n");
        assert_eq!(audit.medium, 1);
        assert_eq!(audit.findings[0].kind, FindingKind::MixedScriptWord);
    }

    #[test]
    fn skeleton_and_confusable_pairs() {
        assert!(are_confusable("paypal", "p\u{430}ypal"));
        assert!(are_confusable("admin", "\u{430}dmin"));
        assert!(!are_confusable("admin", "admin"));
        assert!(!are_confusable("admin", "root"));
        assert_eq!(skeleton("p\u{430}yp\u{430}l"), "paypal");
        assert_eq!(skeleton("ｈｅｌｌｏ"), "hello");
    }

    #[test]
    fn invisible_and_lookalike_classes() {
        let audit = audit_unicode("a\u{200b}b\u{00a0}c\u{2028}d\u{0007}e\u{fdd0}f\u{e000}g");
        let kinds: Vec<FindingKind> = audit.findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&FindingKind::ZeroWidth));
        assert!(kinds.contains(&FindingKind::WhitespaceLookalike));
        assert!(kinds.contains(&FindingKind::ControlCharacter));
        assert!(kinds.contains(&FindingKind::Noncharacter));
        assert!(kinds.contains(&FindingKind::PrivateUse));
        // BOM at offset 0 is fine; mid-text is not.
        assert!(audit_unicode("\u{feff}hello").is_clean());
        assert_eq!(audit_unicode("hel\u{feff}lo").total_findings, 1);
        // ZWJ emoji sequence is not flagged.
        assert!(audit_unicode("👩\u{200d}💻").is_clean());
        // Variation selector run escalates.
        let audit = audit_unicode("a\u{fe0f}\u{fe0e}\u{fe0f}\u{fe0e}");
        assert!(audit.medium >= 1);
    }

    #[test]
    fn strip_dangerous_keeps_legitimate_text() {
        let text = "a\u{202e}b\u{200b}c\u{e0041}d\u{200d}e\u{feff}f";
        let (cleaned, removed) = strip_dangerous(text);
        assert_eq!(cleaned, "abcd\u{200d}ef");
        assert_eq!(removed, 4);
        assert_eq!(strip_dangerous("clean\n"), ("clean\n".to_string(), 0));
        // Leading BOM preserved.
        assert_eq!(strip_dangerous("\u{feff}x").0, "\u{feff}x");
    }

    #[test]
    fn positions_and_caps() {
        let audit = audit_unicode("one\ntwo \u{202e}x\n");
        assert_eq!((audit.findings[0].line, audit.findings[0].col), (1, 4));
        let many = "\u{200b}".repeat(MAX_FINDINGS + 50);
        let audit = audit_unicode(&many);
        assert_eq!(audit.total_findings, MAX_FINDINGS + 50);
        assert_eq!(audit.findings.len(), MAX_FINDINGS);
        assert!(audit.truncated);
    }

    #[test]
    fn document_strip_is_one_undo_step() {
        let mut doc = Document::untitled(1);
        doc.text = "safe\u{202e}text\n".into();
        assert_eq!(doc.unicode_audit().high, 1);
        assert_eq!(doc.strip_dangerous_unicode(), 1);
        assert_eq!(doc.text, "safetext\n");
        assert!(doc.undo());
        assert_eq!(doc.text, "safe\u{202e}text\n");
        let mut clean = Document::untitled(2);
        clean.text = "clean\n".into();
        assert_eq!(clean.strip_dangerous_unicode(), 0);
        assert!(!clean.dirty);
    }

    #[test]
    fn proof5_strip_maps_cursor_past_removed_chars() {
        // Cursor after "b"; the bidi control before it is
        // removed, so the cursor must shift left by its bytes
        // instead of landing at end-of-text.
        let mut doc = Document::untitled(9);
        doc.text = "a\u{202e}bc".into();
        doc.cursor = 5; // after b (a=0, control=1..4, b=4)
        doc.anchor = 5;
        assert_eq!(doc.strip_dangerous_unicode(), 1);
        assert_eq!(doc.text, "abc");
        assert_eq!(doc.cursor, 2);
    }
    #[test]
    fn proof7b_bidi_marks_flagged_and_stripped() {
        for mark in ['\u{200e}', '\u{200f}', '\u{61c}', '\u{206a}', '\u{206f}'] {
            let text = format!("let x = 1;{mark}// comment");
            let audit = audit_unicode(&text);
            assert!(
                audit
                    .findings
                    .iter()
                    .any(|f| f.kind == FindingKind::BidiControl),
                "U+{:04X} not flagged",
                mark as u32
            );
            let (stripped, removed) = strip_dangerous(&text);
            assert_eq!(removed, 1, "U+{:04X}", mark as u32);
            assert!(!stripped.contains(mark));
        }
    }
    #[test]
    fn proof9_canonical_format_set_audit_and_strip() {
        // Every invisible-format family, not just the classic
        // bidi/tag/zero-width set: Egyptian format controls,
        // invisible operators, specials, interlinear annotation,
        // tags-plane tail, noncharacters, other Cf, invisible Mn.
        let hostile = [
            '\u{13430}',
            '\u{1343f}',
            '\u{2061}',
            '\u{2065}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0080}',
            '\u{e0fff}',
            '\u{fdd0}',
            '\u{1fffe}',
            '\u{10ffff}',
            '\u{034f}',
            '\u{0600}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{08e2}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{17b4}',
            '\u{180b}',
            '\u{115f}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{206a}',
            '\u{00ad}',
            '\u{180e}',
            '\u{1b}',
        ];
        for c in hostile {
            let text = format!("a{c}b");
            assert!(
                !audit_unicode(&text).is_clean(),
                "U+{:04X} audits clean",
                c as u32
            );
            let (stripped, removed) = strip_dangerous(&text);
            assert_eq!(
                (stripped.as_str(), removed),
                ("ab", 1),
                "U+{:04X}",
                c as u32
            );
        }
        // Joiners and variation selectors are legitimate text.
        let (kept, removed) = strip_dangerous("a\u{200d}\u{200c}\u{fe0f}\u{e0100}b");
        assert_eq!(removed, 0);
        assert_eq!(kept, "a\u{200d}\u{200c}\u{fe0f}\u{e0100}b");
        // Post-strip text must not still audit dirty for the
        // dangerous families (false "cleaned" claim).
        let dirty: String = hostile.iter().collect();
        let (stripped, _) = strip_dangerous(&format!("x{dirty}y"));
        assert_eq!(stripped, "xy");
        assert!(audit_unicode(&stripped).is_clean());
        assert!(are_confusable("admin", "admin\u{e0041}"));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_unicode_is_clean_respects_truncation() {
        let audit = UnicodeAudit {
            truncated: true,
            ..Default::default()
        };
        assert!(!audit.is_clean());
    }
}
