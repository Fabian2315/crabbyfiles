//! Bidirectional-text and confusable guard (Leap-13).
//!
//! Several modules strip bidi controls from titles and labels
//! (`host_osc`, `bookmarks`, `paste_guard` each carry a small
//! stripper), but none of them *analyse* the text: a terminal
//! constantly displays untrusted strings — file names, branch
//! names, host names, command output — where Unicode direction
//! controls are a spoofing primitive (the "Trojan Source"
//! class: an RLO in a filename makes `report<RLO>fdp.exe`
//! display as `reportexe.pdf`-style reversals; a Cyrillic `а`
//! in `pаypal` is not the Latin word it looks like). This module
//! is the shared analysis underneath the strippers:
//!
//! - [`analyze`] classifies every scalar (strong L / R / AL,
//!   weak number classes, neutrals, explicit controls), tracks
//!   the embedding/isolate stack the way UAX #9's explicit
//!   phase does (depth cap, unmatched PDF/PDI, unterminated
//!   embeddings at end of text), and reports findings with
//!   severities instead of a bare bool.
//! - [`skeleton`] folds confusables (Cyrillic/Greek lookalikes,
//!   fullwidth forms, zero-width joiners/marks) to a comparison
//!   form, so [`skeleton_equal`] catches lookalike identifiers
//!   and [`mixed_script_tokens`] flags tokens that mix scripts
//!   in the way homoglyph attacks do (while leaving ordinary
//!   multilingual prose alone: mixing is judged per token).
//! - [`visual_order`] is a deliberately small, documented
//!   subset of UAX #9 for run-level display planning: strong
//!   types get levels, then the L2 rule reverses runs from the
//!   highest level down. It is a planner for "what will this
//!   label look like", not a text-layout engine.
//! - [`sanitize`] / [`wrap_isolate`] are the remediation side:
//!   strip overrides, or wrap untrusted text in FSI…PDI so its
//!   internal direction cannot leak into surrounding UI text.
//!
//! Honest scope: classification tables are curated ranges for
//! the scripts terminal text actually contains, not generated
//! UCD tables. Everything is capped and total on hostile input;
//! analysis processes a bounded prefix and says when it did.

/// Max characters [`analyze`] examines; beyond this the report
/// is marked truncated and only the prefix is judged.
pub const MAX_ANALYZE_CHARS: usize = 100_000;
/// Max explicit embedding/isolate depth tracked (UAX #9 caps
/// at 125; a label needing more is hostile by construction).
pub const MAX_EMBEDDING_DEPTH: usize = 32;
/// Max findings retained in one report.
pub const MAX_FINDINGS: usize = 256;
/// Max runs retained in one report.
pub const MAX_RUNS: usize = 4096;

/// Directional class (curated subset of UAX #9 classes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidiClass {
    /// Strong left-to-right.
    L,
    /// Strong right-to-left (Hebrew).
    R,
    /// Strong right-to-left Arabic.
    AL,
    /// European number.
    EN,
    /// Arabic number.
    AN,
    /// Non-spacing mark (combining).
    NSM,
    /// Neutral (space, punctuation, symbols).
    Neutral,
    /// Explicit embedding/override/isolate control.
    Explicit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    Latin,
    Greek,
    Cyrillic,
    Hebrew,
    Arabic,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    /// Digits, punctuation, symbols: belongs to no script.
    Common,
    /// Combining marks: inherits the base character's script.
    Inherited,
    Other,
}

impl Script {
    pub fn name(self) -> &'static str {
        match self {
            Script::Latin => "Latin",
            Script::Greek => "Greek",
            Script::Cyrillic => "Cyrillic",
            Script::Hebrew => "Hebrew",
            Script::Arabic => "Arabic",
            Script::Han => "Han",
            Script::Hiragana => "Hiragana",
            Script::Katakana => "Katakana",
            Script::Hangul => "Hangul",
            Script::Common => "Common",
            Script::Inherited => "Inherited",
            Script::Other => "Other",
        }
    }
    fn is_strong_script(self) -> bool {
        !matches!(self, Script::Common | Script::Inherited | Script::Other)
    }
}

/// Explicit directional formatting characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Explicit {
    Lre,
    Rle,
    Lro,
    Rlo,
    Pdf,
    Lri,
    Rli,
    Fsi,
    Pdi,
}

pub fn explicit_of(c: char) -> Option<Explicit> {
    Some(match c {
        '\u{202A}' => Explicit::Lre,
        '\u{202B}' => Explicit::Rle,
        '\u{202D}' => Explicit::Lro,
        '\u{202E}' => Explicit::Rlo,
        '\u{202C}' => Explicit::Pdf,
        '\u{2066}' => Explicit::Lri,
        '\u{2067}' => Explicit::Rli,
        '\u{2068}' => Explicit::Fsi,
        '\u{2069}' => Explicit::Pdi,
        _ => return None,
    })
}

impl Explicit {
    pub fn is_override(self) -> bool {
        matches!(self, Explicit::Lro | Explicit::Rlo)
    }
    pub fn is_isolate(self) -> bool {
        matches!(self, Explicit::Lri | Explicit::Rli | Explicit::Fsi)
    }
    pub fn is_embedding(self) -> bool {
        matches!(
            self,
            Explicit::Lre | Explicit::Rle | Explicit::Lro | Explicit::Rlo
        )
    }
}

/// Zero-width / invisible format characters that can hide
/// inside an identifier: the shared spoof-format set (ALM,
/// tag characters, Egyptian format controls, noncharacters,
/// …) plus ZWNJ/ZWJ, which are legitimate in prose but hide
/// inside an identifier. Variation selectors are *not*
/// included: they are legitimate in emoji sequences. (Proof
/// round 9: this was a six-character private copy, so the
/// analyzer called ALM/tag/Egyptian text display-safe.)
pub fn is_invisible(c: char) -> bool {
    // Explicit embedding/isolate controls are tracked by
    // `explicit_of`/`analyze` separately: a balanced isolate
    // is not an invisible-character finding.
    (crate::proof3::is_spoof_format(c) && explicit_of(c).is_none())
        || matches!(c, '\u{200C}' | '\u{200D}')
}

pub fn script_of(c: char) -> Script {
    match c as u32 {
        0x0300..=0x036F | 0x0483..=0x0489 | 0x0591..=0x05BD => Script::Inherited,
        0x0041..=0x005A | 0x0061..=0x007A | 0x00C0..=0x024F | 0x1E00..=0x1EFF => Script::Latin,
        0x0370..=0x03FF | 0x1F00..=0x1FFF => Script::Greek,
        0x0400..=0x04FF | 0x0500..=0x052F => Script::Cyrillic,
        0x0590..=0x05FF => Script::Hebrew,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
            Script::Arabic
        }
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => Script::Han,
        0x3040..=0x309F => Script::Hiragana,
        0x30A0..=0x30FF => Script::Katakana,
        0xAC00..=0xD7AF => Script::Hangul,
        0x0020..=0x0040 | 0x005B..=0x0060 | 0x007B..=0x00BF => Script::Common,
        _ => Script::Other,
    }
}

pub fn bidi_class(c: char) -> BidiClass {
    if explicit_of(c).is_some() {
        return BidiClass::Explicit;
    }
    match c as u32 {
        // Hebrew letters and presentation forms.
        0x05D0..=0x05EA | 0x05F0..=0x05F2 | 0xFB1D..=0xFB4F => BidiClass::R,
        0x0300..=0x036F
        | 0x0483..=0x0489
        | 0x0591..=0x05BD
        | 0x0610..=0x061A
        | 0x064B..=0x065F
        | 0x0670 => BidiClass::NSM,
        // Arabic letters (digits handled below).
        0x0620..=0x064A
        | 0x066E..=0x06D3
        | 0x06FA..=0x06FC
        | 0x06FF
        | 0x0750..=0x077F
        | 0x08A0..=0x08FF
        | 0xFB50..=0xFDCF
        | 0xFDF0..=0xFDFF
        | 0xFE70..=0xFEFC => BidiClass::AL,
        0x0660..=0x0669 | 0x06F0..=0x06F9 => BidiClass::AN,
        0x0030..=0x0039 => BidiClass::EN,
        _ if c.is_alphabetic() => BidiClass::L,
        _ => BidiClass::Neutral,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// LRO/RLO present: displayed order can lie about content.
    Override,
    /// Embedding/isolate opened and never closed.
    UnterminatedEmbedding,
    /// PDF/PDI with nothing to close, or closing the wrong kind.
    UnmatchedTerminator,
    /// Nesting beyond [`MAX_EMBEDDING_DEPTH`].
    ExcessiveNesting,
    /// Invisible format character inside the text.
    InvisibleCharacter,
    /// One token mixes two strong scripts (homoglyph shape).
    MixedScriptToken,
    /// Strong L and strong R/AL in the same text (normal for
    /// multilingual prose; informational for labels).
    MixedDirection,
}

impl FindingKind {
    pub fn severity(self) -> Severity {
        match self {
            FindingKind::Override | FindingKind::ExcessiveNesting => Severity::High,
            FindingKind::UnterminatedEmbedding
            | FindingKind::UnmatchedTerminator
            | FindingKind::InvisibleCharacter
            | FindingKind::MixedScriptToken => Severity::Warning,
            FindingKind::MixedDirection => Severity::Info,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            FindingKind::Override => "bidi override",
            FindingKind::UnterminatedEmbedding => "unterminated embedding/isolate",
            FindingKind::UnmatchedTerminator => "unmatched PDF/PDI",
            FindingKind::ExcessiveNesting => "excessive bidi nesting",
            FindingKind::InvisibleCharacter => "invisible character",
            FindingKind::MixedScriptToken => "mixed-script token",
            FindingKind::MixedDirection => "mixed direction",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    /// Character index of the offending scalar.
    pub char_index: usize,
}

/// A maximal run of one directional class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub class: BidiClass,
    pub start: usize,
    pub len: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BidiReport {
    pub chars: usize,
    pub truncated: bool,
    pub strong_l: usize,
    pub strong_r: usize,
    pub strong_al: usize,
    pub numbers: usize,
    pub neutrals: usize,
    pub explicit_controls: usize,
    pub overrides: usize,
    pub isolates: usize,
    pub invisibles: usize,
    pub max_depth: usize,
    pub findings: Vec<Finding>,
    pub runs: Vec<Run>,
    pub runs_truncated: bool,
}

impl BidiReport {
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.kind.severity()).max()
    }
    /// True when nothing above Info was found: safe to display
    /// as-is in a label (mixed-direction prose included). A
    /// truncated report is never display-safe: the unexamined
    /// tail may hold exactly the override the prefix lacked,
    /// so "no findings in the part we looked at" must not read
    /// as "safe".
    pub fn is_display_safe(&self) -> bool {
        if self.truncated {
            return false;
        }
        self.worst_severity()
            .map(|s| s == Severity::Info)
            .unwrap_or(true)
    }
    pub fn finding_count(&self, kind: FindingKind) -> usize {
        self.findings.iter().filter(|f| f.kind == kind).count()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StackEntry {
    Embedding,
    Isolate,
}

/// Analyse `text` for bidi/confusable hazards. See module docs.
pub fn analyze(text: &str) -> BidiReport {
    let mut report = BidiReport::default();
    let mut stack: Vec<StackEntry> = Vec::new();
    let push_finding = |report: &mut BidiReport, kind: FindingKind, at: usize| {
        if report.findings.len() < MAX_FINDINGS {
            report.findings.push(Finding {
                kind,
                char_index: at,
            });
        } else if let Some(slot) = report
            .findings
            .iter_mut()
            .filter(|f| f.kind.severity() < kind.severity())
            .min_by_key(|f| f.kind.severity())
        {
            // Cap must not hide severity (proof23): a flood
            // of warnings evicts for a later override.
            *slot = Finding {
                kind,
                char_index: at,
            };
        }
    };
    for (index, c) in text.chars().enumerate() {
        if index >= MAX_ANALYZE_CHARS {
            report.truncated = true;
            break;
        }
        report.chars += 1;
        let class = bidi_class(c);
        match class {
            BidiClass::L => report.strong_l += 1,
            BidiClass::R => report.strong_r += 1,
            BidiClass::AL => report.strong_al += 1,
            BidiClass::EN | BidiClass::AN => report.numbers += 1,
            BidiClass::Neutral | BidiClass::NSM => report.neutrals += 1,
            BidiClass::Explicit => report.explicit_controls += 1,
        }
        // Runs (explicit controls break runs but form none).
        if class != BidiClass::Explicit {
            match report.runs.last_mut() {
                Some(run) if run.class == class && run.start + run.len == index => {
                    run.len += 1;
                }
                _ => {
                    if report.runs.len() < MAX_RUNS {
                        report.runs.push(Run {
                            class,
                            start: index,
                            len: 1,
                        });
                    } else {
                        report.runs_truncated = true;
                    }
                }
            }
        }
        if is_invisible(c) {
            report.invisibles += 1;
            push_finding(&mut report, FindingKind::InvisibleCharacter, index);
        }
        if let Some(explicit) = explicit_of(c) {
            if explicit.is_override() {
                report.overrides += 1;
                push_finding(&mut report, FindingKind::Override, index);
            }
            if explicit.is_isolate() {
                report.isolates += 1;
            }
            match explicit {
                e if e.is_embedding() => {
                    if stack.len() >= MAX_EMBEDDING_DEPTH {
                        push_finding(&mut report, FindingKind::ExcessiveNesting, index);
                    } else {
                        stack.push(StackEntry::Embedding);
                    }
                }
                e if e.is_isolate() => {
                    if stack.len() >= MAX_EMBEDDING_DEPTH {
                        push_finding(&mut report, FindingKind::ExcessiveNesting, index);
                    } else {
                        stack.push(StackEntry::Isolate);
                    }
                }
                Explicit::Pdf => match stack.last() {
                    Some(StackEntry::Embedding) => {
                        stack.pop();
                    }
                    _ => push_finding(&mut report, FindingKind::UnmatchedTerminator, index),
                },
                Explicit::Pdi => {
                    // PDI closes the nearest isolate, discarding
                    // any embeddings opened inside it (UAX #9 X6a).
                    match stack.iter().rposition(|e| *e == StackEntry::Isolate) {
                        Some(pos) => stack.truncate(pos),
                        None => push_finding(&mut report, FindingKind::UnmatchedTerminator, index),
                    }
                }
                _ => unreachable!(),
            }
            report.max_depth = report.max_depth.max(stack.len());
        }
    }
    if !stack.is_empty() {
        let at = report.chars.saturating_sub(1);
        push_finding(&mut report, FindingKind::UnterminatedEmbedding, at);
    }
    if report.strong_l > 0 && (report.strong_r > 0 || report.strong_al > 0) {
        push_finding(&mut report, FindingKind::MixedDirection, 0);
    }
    for (start, _token) in mixed_script_tokens(text) {
        push_finding(&mut report, FindingKind::MixedScriptToken, start);
    }
    report
}

/// Tokens (maximal alphanumeric runs) that mix two or more
/// strong scripts — the homoglyph shape. Returns
/// `(char_index, token)` pairs, capped. Ordinary prose mixing
/// scripts across spaces is not flagged; Japanese text mixing
/// Han+Hiragana+Katakana is one writing system and is exempt,
/// as is Han+Hangul.
pub fn mixed_script_tokens(text: &str) -> Vec<(usize, String)> {
    if overlong(text) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut token = String::new();
    let mut token_start = 0usize;
    let mut scripts: Vec<Script> = Vec::new();
    let flush = |out: &mut Vec<(usize, String)>,
                 token: &mut String,
                 scripts: &mut Vec<Script>,
                 start: usize| {
        if !token.is_empty() {
            let japanese = scripts
                .iter()
                .all(|s| matches!(s, Script::Han | Script::Hiragana | Script::Katakana));
            let korean = scripts
                .iter()
                .all(|s| matches!(s, Script::Han | Script::Hangul));
            if scripts.len() >= 2 && !japanese && !korean && out.len() < MAX_FINDINGS {
                out.push((start, std::mem::take(token)));
            } else {
                token.clear();
            }
            scripts.clear();
        }
    };
    for (index, c) in text.chars().enumerate() {
        if index >= MAX_ANALYZE_CHARS {
            break;
        }
        if c.is_alphanumeric() {
            if token.is_empty() {
                token_start = index;
            }
            token.push(c);
            let script = script_of(c);
            if script.is_strong_script() && !scripts.contains(&script) {
                scripts.push(script);
            }
        } else {
            flush(&mut out, &mut token, &mut scripts, token_start);
        }
    }
    flush(&mut out, &mut token, &mut scripts, token_start);
    out
}

/// Confusable skeleton: fold lookalikes to a comparison form.
/// Curated map (Cyrillic/Greek homoglyphs of Latin, fullwidth,
/// common digit/letter swaps are *not* folded — `0` vs `O` is a
/// font question, not a skeleton one), invisibles and combining
/// marks dropped, case folded.
/// True when `text` is past the analysis cap: the
/// String-returning helpers below refuse (empty) rather
/// than silently dropping the tail, so two distinct
/// overlong labels never collapse to one string
/// (proof15; `analyze`/`looks_like` already fail closed).
fn overlong(text: &str) -> bool {
    text.chars().take(MAX_ANALYZE_CHARS + 1).count() > MAX_ANALYZE_CHARS
}

pub fn skeleton(text: &str) -> String {
    if overlong(text) {
        return String::new();
    }
    // Pre-allocation is capped like the scan: hostile input length
    // must not dictate allocation (chief review #687).
    let mut out = String::with_capacity(text.len().min(MAX_ANALYZE_CHARS));
    for c in text.chars().take(MAX_ANALYZE_CHARS) {
        if is_invisible(c) || explicit_of(c).is_some() {
            continue;
        }
        let folded = match c {
            // Cyrillic lookalikes.
            'а' | 'А' => 'a',
            'е' | 'Е' => 'e',
            'о' | 'О' => 'o',
            'р' | 'Р' => 'p',
            'с' | 'С' => 'c',
            'х' | 'Х' => 'x',
            'у' | 'У' => 'y',
            'к' | 'К' => 'k',
            'м' | 'М' => 'm',
            'н' | 'Н' => 'h',
            'т' | 'Т' => 't',
            'в' | 'В' => 'b',
            'ѕ' | 'Ѕ' => 's',
            'і' | 'І' => 'i',
            'ј' | 'Ј' => 'j',
            // Greek lookalikes.
            'α' => 'a',
            'ο' | 'Ο' => 'o',
            'ρ' | 'Ρ' => 'p',
            'τ' | 'Τ' => 't',
            'ν' => 'v',
            'κ' | 'Κ' => 'k',
            'χ' | 'Χ' => 'x',
            'Α' => 'a',
            'Β' => 'b',
            'Ε' => 'e',
            'Η' => 'h',
            'Ι' => 'i',
            'Μ' => 'm',
            'Ν' => 'n',
            'Ζ' => 'z',
            // Fullwidth ASCII.
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFF01 + 0x21).unwrap_or(c),
            '\u{3000}' => ' ',
            // Combining marks: skeleton of the base letters.
            c if (0x0300..=0x036F).contains(&(c as u32)) => continue,
            c => c,
        };
        for lower in folded.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// True when two strings look alike under [`skeleton`] but are
/// not byte-identical — the impersonation shape. Identical
/// strings are trivially equal and not a finding.
pub fn looks_like(a: &str, b: &str) -> bool {
    // Skeletons are computed over a capped prefix: two
    // strings past the cap whose tails differ completely
    // must not compare alike on the shared prefix (proof
    // 14). Fail closed: unjudged is not alike.
    if a.chars().take(MAX_ANALYZE_CHARS + 1).count() > MAX_ANALYZE_CHARS
        || b.chars().take(MAX_ANALYZE_CHARS + 1).count() > MAX_ANALYZE_CHARS
    {
        return false;
    }
    a != b && skeleton(a) == skeleton(b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseDirection {
    Ltr,
    Rtl,
}

/// Simplified visual order: returns the input's characters
/// (explicit controls removed) in display order for a label
/// with the given base direction. Levels: strong L and numbers
/// sit at the base level in LTR text, strong R/AL one level
/// deeper; mirrored in RTL text. Then UAX #9 rule L2 reverses
/// contiguous runs at each level from the highest down to the
/// lowest odd level. Neutrals take the surrounding level when
/// both sides agree, else the base level.
pub fn visual_order(text: &str, base: BaseDirection) -> String {
    if overlong(text) {
        return String::new();
    }
    let chars: Vec<char> = text
        .chars()
        .take(MAX_ANALYZE_CHARS)
        .filter(|c| explicit_of(*c).is_none())
        .collect();
    if chars.is_empty() {
        return String::new();
    }
    let base_level: u8 = match base {
        BaseDirection::Ltr => 0,
        BaseDirection::Rtl => 1,
    };
    let strong_level = |class: BidiClass| -> Option<u8> {
        match (base, class) {
            (BaseDirection::Ltr, BidiClass::L) => Some(0),
            (BaseDirection::Ltr, BidiClass::R | BidiClass::AL) => Some(1),
            (BaseDirection::Ltr, BidiClass::EN | BidiClass::AN) => Some(0),
            (BaseDirection::Rtl, BidiClass::R | BidiClass::AL) => Some(1),
            (BaseDirection::Rtl, BidiClass::L) => Some(2),
            (BaseDirection::Rtl, BidiClass::EN | BidiClass::AN) => Some(2),
            _ => None,
        }
    };
    // Strong level per character, computed once. Neutrals
    // adopt the surrounding level when both sides agree; the
    // nearest strong level on each side is precomputed in two
    // linear passes. (Rescanning both directions per neutral
    // is quadratic: a long run of spaces between strong text
    // took seconds at 20k chars and minutes at the cap.)
    let strong: Vec<Option<u8>> = chars.iter().map(|c| strong_level(bidi_class(*c))).collect();
    let mut prev_strong: Vec<Option<u8>> = Vec::with_capacity(chars.len());
    let mut seen: Option<u8> = None;
    for level in &strong {
        prev_strong.push(seen);
        if level.is_some() {
            seen = *level;
        }
    }
    let mut next_strong: Vec<Option<u8>> = vec![None; chars.len()];
    seen = None;
    for i in (0..chars.len()).rev() {
        next_strong[i] = seen;
        if strong[i].is_some() {
            seen = strong[i];
        }
    }
    let levels: Vec<u8> = strong
        .iter()
        .enumerate()
        .map(|(i, level)| match level {
            Some(l) => *l,
            None => match (prev_strong[i], next_strong[i]) {
                (Some(b), Some(a)) if b == a => b,
                _ => base_level,
            },
        })
        .collect();
    let mut order: Vec<usize> = (0..chars.len()).collect();
    let max_level = levels.iter().copied().max().unwrap_or(0);
    let min_odd = levels.iter().copied().filter(|l| l % 2 == 1).min();
    if let Some(min_odd) = min_odd {
        for level in (min_odd..=max_level).rev() {
            let mut i = 0usize;
            while i < order.len() {
                if levels[order[i]] >= level {
                    let start = i;
                    while i < order.len() && levels[order[i]] >= level {
                        i += 1;
                    }
                    order[start..i].reverse();
                } else {
                    i += 1;
                }
            }
        }
    }
    order.iter().map(|&i| chars[i]).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SanitizePolicy {
    /// Drop LRO/RLO (almost always yes for labels).
    pub strip_overrides: bool,
    /// Drop embeddings/isolates too, leaving plain text.
    pub strip_all_explicit: bool,
    /// Drop zero-width/invisible format characters.
    pub strip_invisibles: bool,
}

impl Default for SanitizePolicy {
    fn default() -> Self {
        SanitizePolicy {
            strip_overrides: true,
            strip_all_explicit: false,
            strip_invisibles: true,
        }
    }
}

pub fn sanitize(text: &str, policy: SanitizePolicy) -> String {
    if overlong(text) {
        return String::new();
    }
    text.chars()
        .take(MAX_ANALYZE_CHARS)
        .filter(|c| {
            if policy.strip_invisibles && is_invisible(*c) {
                return false;
            }
            match explicit_of(*c) {
                Some(_) if policy.strip_all_explicit => false,
                Some(e) if policy.strip_overrides && e.is_override() => false,
                _ => true,
            }
        })
        .collect()
}

/// Wrap untrusted text in FSI…PDI so its directionality cannot
/// reorder surrounding UI text. *All* explicit controls inside
/// are stripped first: an override is not neutralised by an
/// isolate around it, and an inner PDI would close our isolate
/// early and let the remainder escape into surrounding text
/// (likewise an inner isolate/embedding opener would leave the
/// closing PDI mismatched). The result therefore contains
/// exactly the two controls we added.
pub fn wrap_isolate(text: &str) -> String {
    if overlong(text) {
        return String::new();
    }
    // Strip the whole spoof-format set (explicit controls
    // included), not merely the explicit ones: an inner ALM
    // or Egyptian format control is still a direction/format
    // control inside the isolate. ZWNJ/ZWJ and variation
    // selectors are legitimate text and stay.
    let inner: String = text
        .chars()
        .take(MAX_ANALYZE_CHARS)
        .filter(|c| !crate::proof3::is_spoof_format(*c))
        .collect();
    format!("\u{2068}{inner}\u{2069}")
}

/// Counts-only summary for agent/audit surfaces: never echoes
/// the analysed text.
pub fn summary(report: &BidiReport) -> String {
    format!(
        "bidi analysis: {} char(s), {} strong-L, {} strong-R/AL, {} explicit control(s) ({} override(s), {} isolate(s)), {} invisible(s), max depth {}, {} finding(s), worst {:?}, display-safe {}",
        report.chars,
        report.strong_l,
        report.strong_r + report.strong_al,
        report.explicit_controls,
        report.overrides,
        report.isolates,
        report.invisibles,
        report.max_depth,
        report.findings.len(),
        report.worst_severity(),
        report.is_display_safe()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_latin_is_safe() {
        let r = analyze("hello world 123");
        assert!(r.is_display_safe());
        assert_eq!(r.strong_l, 10);
        assert_eq!(r.numbers, 3);
        assert!(r.findings.is_empty());
    }

    #[test]
    fn override_is_high_severity() {
        // Trojan-source shape: RLO before the extension.
        let r = analyze("report\u{202E}fdp.exe");
        assert_eq!(r.overrides, 1);
        assert_eq!(r.worst_severity(), Some(Severity::High));
        assert!(!r.is_display_safe());
        assert_eq!(r.finding_count(FindingKind::Override), 1);
        // Also unterminated: the override is never closed.
        assert_eq!(r.finding_count(FindingKind::UnterminatedEmbedding), 1);
    }

    #[test]
    fn balanced_isolate_is_clean() {
        let r = analyze("file \u{2068}name\u{2069} done");
        assert_eq!(r.isolates, 1);
        assert!(r.is_display_safe());
        assert_eq!(r.max_depth, 1);
    }

    #[test]
    fn unmatched_terminators_flagged() {
        assert_eq!(
            analyze("abc\u{202C}").finding_count(FindingKind::UnmatchedTerminator),
            1
        );
        assert_eq!(
            analyze("abc\u{2069}").finding_count(FindingKind::UnmatchedTerminator),
            1
        );
        // PDF cannot close an isolate.
        let r = analyze("\u{2066}abc\u{202C}\u{2069}");
        assert_eq!(r.finding_count(FindingKind::UnmatchedTerminator), 1);
    }

    #[test]
    fn excessive_nesting_capped() {
        let text = "\u{2066}".repeat(MAX_EMBEDDING_DEPTH + 5);
        let r = analyze(&text);
        assert_eq!(r.max_depth, MAX_EMBEDDING_DEPTH);
        assert!(r.finding_count(FindingKind::ExcessiveNesting) >= 1);
    }

    #[test]
    fn mixed_direction_prose_is_info_only() {
        let r = analyze("hello שלום world");
        assert!(r.strong_r > 0);
        assert_eq!(r.worst_severity(), Some(Severity::Info));
        assert!(r.is_display_safe());
    }

    #[test]
    fn homoglyph_skeleton() {
        // Cyrillic а in "pаypal".
        assert!(looks_like("p\u{0430}ypal", "paypal"));
        assert!(!looks_like("paypal", "paypal"));
        assert!(!looks_like("paypal", "paypa1"));
        assert_eq!(skeleton("ＰＡＹＰＡＬ"), "paypal");
        assert_eq!(skeleton("a\u{200B}b"), "ab");
        assert_eq!(skeleton("e\u{0301}"), "e");
    }

    #[test]
    fn mixed_script_tokens_flag_homoglyph_not_prose() {
        let flagged = mixed_script_tokens("open p\u{0430}ypal now");
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].1, "p\u{0430}ypal");
        // Scripts separated by spaces: ordinary multilingual text.
        assert!(mixed_script_tokens("hello שלום привет").is_empty());
        // Japanese mixing is one writing system.
        assert!(mixed_script_tokens("漢字かなカナ").is_empty());
    }

    #[test]
    fn invisibles_flagged_and_stripped() {
        let r = analyze("ad\u{200B}min");
        assert_eq!(r.invisibles, 1);
        assert_eq!(
            sanitize("ad\u{200B}min", SanitizePolicy::default()),
            "admin"
        );
    }

    #[test]
    fn sanitize_and_wrap() {
        let dirty = "a\u{202E}b\u{2066}c\u{2069}";
        assert_eq!(
            sanitize(dirty, SanitizePolicy::default()),
            "ab\u{2066}c\u{2069}"
        );
        let all = SanitizePolicy {
            strip_all_explicit: true,
            ..Default::default()
        };
        assert_eq!(sanitize(dirty, all), "abc");
        let wrapped = wrap_isolate("שלום");
        assert!(wrapped.starts_with('\u{2068}') && wrapped.ends_with('\u{2069}'));
        assert!(analyze(&wrapped).is_display_safe());
    }

    #[test]
    fn visual_order_reverses_rtl_runs() {
        // LTR base: Hebrew run displays reversed, Latin intact.
        assert_eq!(
            visual_order("abc אבג def", BaseDirection::Ltr),
            "abc גבא def"
        );
        assert_eq!(visual_order("hello", BaseDirection::Ltr), "hello");
        // RTL base: whole line right-to-left, Latin word intact
        // but positioned at the left end.
        assert_eq!(visual_order("אבג abc", BaseDirection::Rtl), "abc גבא");
        // Explicit controls are not displayed.
        assert_eq!(visual_order("a\u{202E}b", BaseDirection::Ltr), "ab");
    }

    #[test]
    fn runs_and_truncation() {
        let r = analyze("abc 123 אבג");
        assert_eq!(r.runs[0].class, BidiClass::L);
        assert!(r.runs.iter().any(|run| run.class == BidiClass::EN));
        assert!(r.runs.iter().any(|run| run.class == BidiClass::R));
        let long = "a".repeat(MAX_ANALYZE_CHARS + 10);
        let r = analyze(&long);
        assert!(r.truncated);
        assert_eq!(r.chars, MAX_ANALYZE_CHARS);
        // Over-cap skeleton refuses empty instead of
        // silently truncating the tail (proof15).
        assert_eq!(skeleton(&long), "");
    }

    #[test]
    fn wrap_isolate_strips_inner_pdi_and_all_explicit() {
        // Regression (Glint #687.2): an inner PDI must not close
        // the isolate early and let the tail escape.
        let wrapped = wrap_isolate("abc\u{2069}evil\u{202E}fdp");
        assert_eq!(wrapped, "\u{2068}abcevilfdp\u{2069}");
        assert_eq!(wrapped.matches('\u{2069}').count(), 1);
        assert!(analyze(&wrapped).is_display_safe());
        // Inner isolate/embedding openers and PDF go too.
        let wrapped = wrap_isolate("a\u{2066}b\u{202A}c\u{202C}d\u{2067}e");
        assert_eq!(wrapped, "\u{2068}abcde\u{2069}");
        assert!(analyze(&wrapped).is_display_safe());
    }

    #[test]
    fn truncated_analysis_is_not_display_safe() {
        // Regression (Glint #687.4): an override just past the
        // analysis cap must not report safe.
        let mut text = "a".repeat(MAX_ANALYZE_CHARS);
        text.push('\u{202E}');
        let r = analyze(&text);
        assert!(r.truncated);
        assert!(!r.is_display_safe());
        // Even a benign-looking truncated prefix is unjudged.
        let r = analyze(&"a".repeat(MAX_ANALYZE_CHARS + 1));
        assert!(r.truncated && !r.is_display_safe());
    }

    #[test]
    fn visual_order_long_neutral_run_is_linear_and_correct() {
        // Regression (Glint #687.3): neutrals between equal
        // strong levels adopt that level; a 50k-space run inside
        // an RTL run must stay inside the reversal, and must
        // not take quadratic time (this test completing is the
        // timing evidence).
        let spaces = " ".repeat(50_000);
        let text = format!("א{spaces}ב");
        let out = visual_order(&text, BaseDirection::Ltr);
        assert_eq!(out.chars().count(), 50_002);
        assert!(out.starts_with('ב') && out.ends_with('א'));
        // Neutrals between differing levels take the base level.
        assert_eq!(
            visual_order("abc אבג def", BaseDirection::Ltr),
            "abc גבא def"
        );
        assert_eq!(
            visual_order(&" ".repeat(50_000), BaseDirection::Ltr).len(),
            50_000
        );
    }

    #[test]
    fn summary_never_echoes_text() {
        let s = summary(&analyze("secretname\u{202E}x"));
        assert!(!s.contains("secretname"));
        assert!(s.contains("override"));
    }
}
