//! Leap-19 depth: regular-expression pattern inventory and
//! safety lint, package-manifest auditing (Cargo / npm /
//! pip requirements / Go modules), a word n-gram sequence
//! model with next-word continuations, Markdown code-fence
//! inventory with a language census, and keyboard-shortcut
//! chord inventory with canonicalisation. All report-only:
//! nothing is compiled, executed, fetched, installed or
//! mutated. (Regex linting, manifest auditing and n-gram
//! modelling were explicitly left for later by Leap-18.)
//!
//! None of this duplicates earlier leaps: the shell lint
//! (Leap-16) parses shell grammar and the SQL lint
//! (Leap-17) parses statements, neither parses a regex
//! pattern's group/class/quantifier structure or scores
//! backtracking risk; structured conversion (Leap-13)
//! converts TOML/JSON values generically, it does not audit
//! a manifest's dependency pinning, sections or scripts;
//! TF-IDF topics (Leap-15) rank terms by document
//! frequency and fingerprint shingles (Leap-8) hash word
//! windows for similarity, neither builds a sequence model
//! (bigram/trigram counts, conditional continuations,
//! unigram entropy); Markdown conversion (Leap-12) renders
//! documents, it does not census fenced blocks, languages
//! or unclosed fences across a history; and no earlier
//! module inventories or canonicalises shortcut chords.
//! (Markdown/HTML conversion, CSV/JSON table conversion,
//! colour and unit conversion, and base/percent encodings
//! were considered for this leap and rejected as already
//! covered by Leap-12, Leap-9/13/14, Leap-9 and Leap-6/16.)
//!
//! Privacy stance, matching Leap-15/16/17/18 and stricter
//! where a subsystem could leak by design:
//! effective-sensitive entries (stored flag OR re-detection
//! from the text, see [`Entry::is_sensitive`]) are excluded
//! from every history scan, and no report carries a
//! withheld count, so a caller cannot learn how many
//! sensitive entries exist, how large they are, or whether
//! a given id is sensitive. Per-entry entry points refuse
//! sensitive entries, and text handed in directly is
//! refused when it looks sensitive (anti-laundering).
//! Beyond that gate: a regex pattern's text is never
//! reported (only shape counts and validated group names),
//! manifest script *bodies* and URL/path dependency targets
//! are never stored (only counts and pin kinds) and a
//! secret-shaped manifest key carrying a non-placeholder
//! value refuses the whole input even when the generic
//! detector would pass it, n-gram terms are length-capped
//! single words re-checked before listing (long digit runs,
//! which read as identifiers, are dropped), fenced code
//! *content* is never reported (only line/byte counts and
//! the language label), and shortcut descriptions are never
//! stored (only the canonical chord built from parsed
//! modifier/key names). Every label that could appear in a
//! report is re-checked with [`looks_sensitive`] and
//! withheld if it trips.
//!
//! Hostile-input hardening, including the Leap-13 lesson
//! (#690) applied from the start: history scans charge
//! *all* work against byte budgets. Entries are examined
//! under a cap; a set sensitive flag excludes in O(1)
//! uncharged; an over-long entry is skipped before any
//! scan; every flag-false entry that reaches sensitivity
//! detection is charged its full length against the
//! sensitivity-scan budget *before* scanning, whatever the
//! outcome, and every admitted entry is charged its full
//! length against the parse budget. An entry over the
//! remaining budget is skipped unscanned (a later, smaller
//! entry may still fit) and is never included unchecked,
//! so flag-false secret-looking entries cannot make a
//! census pay unbounded `looks_sensitive` passes. Census
//! code parses through internal unchecked paths after the
//! gate, so no entry is sensitivity-scanned twice. Label
//! re-checks are bounded by construction (labels are
//! length-capped and count-capped before re-checking).
//! Direct text over the scan cap is refused, not truncated.
//! All parsing is char-boundary safe, depth/node/token/
//! line counts are capped before allocation grows,
//! arithmetic is checked or saturating, ratios are clamped
//! to finite ranges, and there are no pairwise quadratic
//! scans (hash maps plus one deterministic sort each).

use crate::model::{looks_sensitive, Entry, History};
use std::collections::HashMap;

/// Entries admitted to one Leap-19 history scan.
pub const MAX_LEAP19_ENTRIES: usize = 5_000;
/// Entries examined (including sensitive/oversized/budget
/// skips) per history scan, so a huge history cannot make
/// the scan itself unbounded.
pub const MAX_LEAP19_EXAMINED: usize = 8_192;
/// Bytes of one entry / text input scanned. Oversize
/// direct text is refused, not cut.
pub const MAX_LEAP19_SCAN_BYTES: usize = 64 * 1024;
/// Total input bytes one history scan may feed through
/// sensitivity detection. Charged before scanning,
/// whatever the outcome (see module docs).
pub const MAX_LEAP19_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
/// Total input bytes one history scan may feed through
/// Leap-19 parsers.
pub const MAX_LEAP19_PARSE_BYTES: usize = 4 << 20;
/// Items listed in any one report.
pub const MAX_LEAP19_LISTED: usize = 256;
/// Lines examined by the line-oriented scans.
pub const MAX_LEAP19_LINES: usize = 8_192;
/// Characters in one regex pattern examined.
pub const MAX_REGEX_CHARS: usize = 8_192;
/// Group nesting depth retained in one regex report.
pub const MAX_REGEX_DEPTH: usize = 128;
/// Dependencies retained from one manifest.
pub const MAX_MANIFEST_DEPS: usize = 1_024;
/// Tokens fed to one n-gram model.
pub const MAX_NGRAM_TOKENS: usize = 65_536;
/// Distinct n-grams retained while aggregating.
pub const MAX_NGRAM_DISTINCT: usize = 16_384;
/// Fenced blocks retained from one fence scan.
pub const MAX_FENCE_BLOCKS: usize = 1_024;
/// Shortcut chords retained from one shortcut scan.
pub const MAX_SHORTCUT_CHORDS: usize = 1_024;

/// Non-sensitive entries of `history` admitted under the
/// examined / sensitivity-scan / parse budgets, newest
/// first as stored. The single gate every history
/// subsystem below passes through: sensitive entries are
/// dropped here, before any of their text is touched by
/// Leap-19 parsing, and the scan that drops a flag-false
/// secret-looking entry is charged like any other.
fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP19_EXAMINED) {
        if out.len() >= MAX_LEAP19_ENTRIES {
            break;
        }
        // A set flag excludes in O(1): `is_sensitive`
        // short-circuits before any text scan, so
        // flag-true entries are charged nothing.
        if entry.sensitive {
            continue;
        }
        // Length next: oversized entries are skipped
        // without paying a sensitivity scan over them.
        if entry.text.len() > MAX_LEAP19_SCAN_BYTES {
            continue;
        }
        // Charge both budgets before doing the work,
        // whatever the outcome. Over-budget entries are
        // skipped unscanned; a later, smaller entry may
        // still fit. Nothing is included unchecked.
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP19_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP19_PARSE_BYTES
        {
            continue;
        }
        sensitivity_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        parse_bytes += entry.text.len();
        out.push(entry);
    }
    out
}

/// Gate for text handed in directly: bounded and not
/// sensitive-looking. The refusal message is identical
/// for every sensitive shape, so it is not an oracle.
fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP19_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP19_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

/// Gate for a single entry. The flag is checked before
/// any text scan; an over-long flag-false entry is
/// refused on length before detection runs.
fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP19_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP19_SCAN_BYTES} byte scan cap"
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP19_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP19_LISTED}"));
    }
    Ok(())
}

fn clamp_ratio(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// First `max_chars` chars of `s`, char-boundary safe.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// A report label, or `None` when it must be withheld:
/// empty, over-long after truncation, control-bearing, or
/// sensitive-looking on re-check. Callers cap label
/// length before this, so the re-check scan is bounded
/// by construction.
fn safe_label(raw: &str, max_chars: usize) -> Option<String> {
    let label = truncate_chars(raw.trim(), max_chars);
    if label.is_empty() || label.chars().any(|c| c.is_control()) {
        return None;
    }
    if looks_sensitive(&label) {
        return None;
    }
    Some(label)
}

/// Placeholder values that may ride in a credential-shaped
/// slot without refusing the input: documentation shapes,
/// never real secrets.
fn is_placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches('"').trim_matches('\'').trim();
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        || (v.starts_with("${") && v.ends_with('}'))
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "redacted" | "placeholder" | "example" | "changeme" | "your-token" | "token"
        )
}

/// Deterministic top-`limit` of a count map: count
/// descending, then key ascending, so reports never
/// depend on hash iteration order.
fn top_counts(map: &HashMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

// ----------------------------------------------------------------
// 1. Regular-expression pattern inventory and safety lint
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexFindingKind {
    /// A quantified group whose body itself contains a
    /// quantifier: the classic catastrophic-backtracking
    /// shape, e.g. `(a+)+`.
    NestedQuantifier,
    /// `.*` / `.+`: an unbounded wildcard run.
    GreedyDotStar,
    /// A quantifier with no preceding atom, e.g. `*abc`.
    DanglingQuantifier,
    /// Two quantifiers stacked on one atom, e.g. `a**`.
    StackedQuantifier,
    /// `{m,n}` with `m > n`, or a bound over the cap.
    InvalidRepeatRange,
    /// An alternation branch that matches empty: `a||b`,
    /// `(|a)`, `a|`.
    EmptyAlternation,
    UnclosedGroup,
    UnclosedClass,
    UnmatchedCloseParen,
    /// `\1`..`\9` or `\k<name>`.
    Backreference,
    /// `(?=`, `(?!`, `(?<=`, `(?<!`.
    Lookaround,
    /// An unbounded quantifier over an alternation whose
    /// branches share a first literal, e.g. `(a|ab)+`.
    OverlappingAlternation,
    /// Nesting deeper than [`MAX_REGEX_DEPTH`].
    ExcessiveDepth,
    /// A trailing backslash with nothing after it.
    TrailingEscape,
}

impl RegexFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            RegexFindingKind::NestedQuantifier => "nested quantifier",
            RegexFindingKind::GreedyDotStar => "greedy dot-star",
            RegexFindingKind::DanglingQuantifier => "dangling quantifier",
            RegexFindingKind::StackedQuantifier => "stacked quantifier",
            RegexFindingKind::InvalidRepeatRange => "invalid repeat range",
            RegexFindingKind::EmptyAlternation => "empty alternation branch",
            RegexFindingKind::UnclosedGroup => "unclosed group",
            RegexFindingKind::UnclosedClass => "unclosed character class",
            RegexFindingKind::UnmatchedCloseParen => "unmatched close paren",
            RegexFindingKind::Backreference => "backreference",
            RegexFindingKind::Lookaround => "lookaround",
            RegexFindingKind::OverlappingAlternation => "overlapping alternation",
            RegexFindingKind::ExcessiveDepth => "excessive group depth",
            RegexFindingKind::TrailingEscape => "trailing escape",
        }
    }

    /// Contribution to the 0..=100 risk score. Structural
    /// errors and backtracking shapes weigh most; a
    /// backreference or lookaround is legal but worth
    /// flagging to whoever pastes the pattern onward.
    fn weight(self) -> usize {
        match self {
            RegexFindingKind::NestedQuantifier => 45,
            RegexFindingKind::OverlappingAlternation => 35,
            RegexFindingKind::GreedyDotStar => 15,
            RegexFindingKind::InvalidRepeatRange => 25,
            RegexFindingKind::UnclosedGroup
            | RegexFindingKind::UnclosedClass
            | RegexFindingKind::UnmatchedCloseParen
            | RegexFindingKind::DanglingQuantifier
            | RegexFindingKind::StackedQuantifier
            | RegexFindingKind::TrailingEscape => 20,
            RegexFindingKind::ExcessiveDepth => 20,
            RegexFindingKind::EmptyAlternation => 10,
            RegexFindingKind::Backreference => 10,
            RegexFindingKind::Lookaround => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexVerdict {
    Low,
    Moderate,
    High,
}

impl RegexVerdict {
    pub fn label(self) -> &'static str {
        match self {
            RegexVerdict::Low => "low risk",
            RegexVerdict::Moderate => "moderate risk",
            RegexVerdict::High => "high risk",
        }
    }
}

/// Shape of one regex pattern. The pattern text itself is
/// never carried; only counts, validated group names and
/// flag letters.
#[derive(Clone, Debug, PartialEq)]
pub struct RegexReport {
    /// False when the input does not read as a pattern at
    /// all (multi-line prose, no metacharacters).
    pub is_pattern: bool,
    pub chars: usize,
    pub groups: usize,
    pub capturing_groups: usize,
    pub noncapturing_groups: usize,
    pub named_groups: Vec<String>,
    pub classes: usize,
    pub negated_classes: usize,
    pub class_ranges: usize,
    pub quantifiers: usize,
    pub unbounded_quantifiers: usize,
    pub lazy_quantifiers: usize,
    pub alternations: usize,
    pub anchors: usize,
    pub escapes: usize,
    pub class_escapes: usize,
    pub wildcard_dots: usize,
    pub literal_chars: usize,
    pub max_depth: usize,
    /// Validated flag letters from a `/.../flags` literal
    /// or an inline `(?flags)` group, sorted, deduplicated.
    pub flags: String,
    pub findings: Vec<RegexFindingKind>,
    /// 0..=100, from finding weights (see the enum).
    pub risk_score: usize,
    pub verdict: RegexVerdict,
}

impl RegexReport {
    fn empty() -> Self {
        RegexReport {
            is_pattern: false,
            chars: 0,
            groups: 0,
            capturing_groups: 0,
            noncapturing_groups: 0,
            named_groups: Vec::new(),
            classes: 0,
            negated_classes: 0,
            class_ranges: 0,
            quantifiers: 0,
            unbounded_quantifiers: 0,
            lazy_quantifiers: 0,
            alternations: 0,
            anchors: 0,
            escapes: 0,
            class_escapes: 0,
            wildcard_dots: 0,
            literal_chars: 0,
            max_depth: 0,
            flags: String::new(),
            findings: Vec::new(),
            risk_score: 0,
            verdict: RegexVerdict::Low,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexHit {
    pub id: u64,
    pub risk_score: usize,
    pub groups: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexCensus {
    /// Non-sensitive entries admitted under the budgets.
    pub scanned: usize,
    pub with_pattern: usize,
    pub high_risk: usize,
    pub total_groups: usize,
    pub hits: Vec<RegexHit>,
}

/// One open group while scanning a pattern.
struct GroupFrame {
    /// A quantifier appeared anywhere inside this group.
    has_inner_quantifier: bool,
    /// First literal char of each top-level branch of
    /// this group, for overlap detection. Capped.
    branch_firsts: Vec<char>,
    /// Whether the current branch has any atom yet.
    branch_has_atom: bool,
    /// Whether this group contains a top-level `|`.
    has_alternation: bool,
}

fn push_finding(report: &mut RegexReport, kind: RegexFindingKind) {
    if !report.findings.contains(&kind) {
        report.findings.push(kind);
    }
}

/// Split a `/pattern/flags` literal, if that is what the
/// trimmed text is. Returns `(pattern, flags)`. The
/// closing slash is the last unescaped `/` whose tail is
/// all flag letters; anything else is not a literal.
fn split_regex_literal(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('/')?;
    let bytes = rest.as_bytes();
    let mut last_slash: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'/' => {
                last_slash = Some(i);
                i += 1;
            }
            _ => i += 1,
        }
    }
    let idx = last_slash?;
    let (pattern, tail) = rest.split_at(idx);
    let flags = &tail[1..];
    if pattern.is_empty() || flags.len() > 8 || !flags.chars().all(|c| "gimsuyx".contains(c)) {
        return None;
    }
    Some((pattern, flags))
}

/// Does this text read as a regex pattern worth linting?
/// A slash literal always does; a bare pattern must be a
/// single line carrying at least two metacharacters, so
/// ordinary prose with one parenthesis is left alone.
fn looks_like_pattern(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REGEX_CHARS {
        return false;
    }
    if split_regex_literal(trimmed).is_some() {
        return true;
    }
    if trimmed.contains('\n') {
        return false;
    }
    let metas = trimmed
        .chars()
        .filter(|c| "\\^$.|?*+()[]{}".contains(*c))
        .count();
    // Parentheses alone are prose punctuation; a pattern
    // needs at least one strong metacharacter as well.
    let strong = trimmed
        .chars()
        .filter(|c| "\\^$[]{}*+|".contains(*c))
        .count();
    metas >= 2 && strong >= 1
}

/// Parse a `{m}`, `{m,}` or `{m,n}` repeat at `chars[i]`
/// (which is `{`). Returns `(consumed, lower, upper)` with
/// `upper == None` for open-ended, or `None` when the
/// braces are literal text (as most engines treat them).
fn parse_repeat(chars: &[char], i: usize) -> Option<(usize, u64, Option<u64>)> {
    // Saturating values: an 11+-digit bound is still a
    // repeat (and an invalid one), not literal text that
    // evades InvalidRepeatRange (proof19).
    let digits = |chars: &[char], j: &mut usize| -> Option<u64> {
        let mut value: u64 = 0;
        let mut any = false;
        while *j < chars.len() && chars[*j].is_ascii_digit() {
            any = true;
            value = value
                .saturating_mul(10)
                .saturating_add(u64::from(chars[*j] as u8 - b'0'));
            *j += 1;
        }
        any.then_some(value)
    };
    let mut j = i + 1;
    let lo = digits(chars, &mut j)?;
    if j < chars.len() && chars[j] == '}' {
        return Some((j - i + 1, lo, Some(lo)));
    }
    if j >= chars.len() || chars[j] != ',' {
        return None;
    }
    j += 1;
    let hi = digits(chars, &mut j);
    if j >= chars.len() || chars[j] != '}' {
        return None;
    }
    Some((j - i + 1, lo, hi))
}

/// Previous significant token kind, for dangling /
/// stacked / empty-branch detection.
#[derive(Clone, Copy, PartialEq)]
enum Prev {
    Start,
    Atom,
    Quantifier,
    Open,
    Alternation,
    Anchor,
}

fn regex_report_unchecked(text: &str) -> RegexReport {
    let mut report = RegexReport::empty();
    let trimmed = text.trim();
    if !looks_like_pattern(trimmed) {
        return report;
    }
    let (pattern, literal_flags) = match split_regex_literal(trimmed) {
        Some((p, f)) => (p, f),
        None => (trimmed, ""),
    };
    let chars: Vec<char> = pattern.chars().take(MAX_REGEX_CHARS).collect();
    report.is_pattern = true;
    report.chars = chars.len();
    let mut flags: Vec<char> = literal_flags.chars().collect();

    let mut stack: Vec<GroupFrame> = Vec::new();
    let mut prev = Prev::Start;
    // The atom a quantifier would bind to: whether it was
    // a wildcard dot, and the frame it closed (for nested
    // quantifier / overlapping alternation checks).
    let mut prev_was_dot = false;
    let mut closed_frame: Option<GroupFrame> = None;

    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                report.escapes += 1;
                if i + 1 >= chars.len() {
                    push_finding(&mut report, RegexFindingKind::TrailingEscape);
                    i += 1;
                    prev = Prev::Atom;
                    continue;
                }
                let next = chars[i + 1];
                match next {
                    'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'h' | 'H' | 'v' | 'V' => {
                        report.class_escapes += 1;
                        i += 2;
                    }
                    'b' | 'B' | 'A' | 'z' | 'G' => {
                        report.anchors += 1;
                        i += 2;
                        prev = Prev::Anchor;
                        prev_was_dot = false;
                        closed_frame = None;
                        continue;
                    }
                    '1'..='9' => {
                        push_finding(&mut report, RegexFindingKind::Backreference);
                        i += 2;
                    }
                    'k' if i + 2 < chars.len() && chars[i + 2] == '<' => {
                        push_finding(&mut report, RegexFindingKind::Backreference);
                        // Skip to the closing '>' if present.
                        let mut j = i + 3;
                        while j < chars.len() && chars[j] != '>' && j - i <= 40 {
                            j += 1;
                        }
                        i = if j < chars.len() && chars[j] == '>' {
                            j + 1
                        } else {
                            i + 2
                        };
                    }
                    'p' | 'P' if i + 2 < chars.len() && chars[i + 2] == '{' => {
                        report.class_escapes += 1;
                        let mut j = i + 3;
                        while j < chars.len() && chars[j] != '}' && j - i <= 40 {
                            j += 1;
                        }
                        i = if j < chars.len() && chars[j] == '}' {
                            j + 1
                        } else {
                            i + 2
                        };
                    }
                    'x' if i + 2 < chars.len() && chars[i + 2] == '{' => {
                        let mut j = i + 3;
                        while j < chars.len() && chars[j] != '}' && j - i <= 12 {
                            j += 1;
                        }
                        i = if j < chars.len() && chars[j] == '}' {
                            j + 1
                        } else {
                            i + 2
                        };
                    }
                    _ => {
                        report.literal_chars += 1;
                        i += 2;
                    }
                }
                mark_branch_atom(&mut stack, None);
                prev = Prev::Atom;
                prev_was_dot = false;
                closed_frame = None;
            }
            '[' => {
                report.classes += 1;
                let mut j = i + 1;
                if j < chars.len() && chars[j] == '^' {
                    report.negated_classes += 1;
                    j += 1;
                }
                // A ']' as the first class char is a literal.
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                let mut closed = false;
                let mut prev_class_char = false;
                while j < chars.len() {
                    match chars[j] {
                        '\\' => {
                            report.escapes += 1;
                            j += 2;
                            prev_class_char = true;
                        }
                        '[' if j + 1 < chars.len() && chars[j + 1] == ':' => {
                            // POSIX class [:alpha:] inside [].
                            let mut k = j + 2;
                            while k + 1 < chars.len()
                                && !(chars[k] == ':' && chars[k + 1] == ']')
                                && k - j <= 24
                            {
                                k += 1;
                            }
                            j = if k + 1 < chars.len() { k + 2 } else { j + 1 };
                            prev_class_char = true;
                        }
                        ']' => {
                            closed = true;
                            j += 1;
                            break;
                        }
                        '-' if prev_class_char && j + 1 < chars.len() && chars[j + 1] != ']' => {
                            report.class_ranges += 1;
                            j += 1;
                            prev_class_char = false;
                        }
                        _ => {
                            j += 1;
                            prev_class_char = true;
                        }
                    }
                }
                if !closed {
                    push_finding(&mut report, RegexFindingKind::UnclosedClass);
                }
                i = j.min(chars.len());
                mark_branch_atom(&mut stack, None);
                prev = Prev::Atom;
                prev_was_dot = false;
                closed_frame = None;
            }
            '(' => {
                report.groups += 1;
                let mut capturing = true;
                let mut advance = 1usize;
                if i + 1 < chars.len() && chars[i + 1] == '?' {
                    capturing = false;
                    advance = 2;
                    if i + 2 < chars.len() {
                        match chars[i + 2] {
                            ':' => advance = 3,
                            '=' | '!' => {
                                push_finding(&mut report, RegexFindingKind::Lookaround);
                                advance = 3;
                            }
                            '<' => {
                                if i + 3 < chars.len()
                                    && (chars[i + 3] == '=' || chars[i + 3] == '!')
                                {
                                    push_finding(&mut report, RegexFindingKind::Lookaround);
                                    advance = 4;
                                } else {
                                    // (?<name>...)
                                    let (name, used) = read_group_name(&chars, i + 3);
                                    if let Some(name) = name {
                                        capturing = true;
                                        if report.named_groups.len() < 32 {
                                            if let Some(label) = safe_label(&name, 32) {
                                                report.named_groups.push(label);
                                            }
                                        }
                                    }
                                    advance = 3 + used;
                                }
                            }
                            'P' if i + 3 < chars.len() && chars[i + 3] == '<' => {
                                let (name, used) = read_group_name(&chars, i + 4);
                                if let Some(name) = name {
                                    capturing = true;
                                    if report.named_groups.len() < 32 {
                                        if let Some(label) = safe_label(&name, 32) {
                                            report.named_groups.push(label);
                                        }
                                    }
                                }
                                advance = 4 + used;
                            }
                            'P' if i + 3 < chars.len() && chars[i + 3] == '=' => {
                                push_finding(&mut report, RegexFindingKind::Backreference);
                                advance = 4;
                            }
                            '>' => advance = 3, // atomic group
                            _ => {
                                // Inline flags (?imsx) or (?imsx:...)
                                let mut j = i + 2;
                                let mut saw_flag = false;
                                while j < chars.len()
                                    && "gimsuyx-".contains(chars[j])
                                    && j - i <= 12
                                {
                                    if chars[j] != '-' {
                                        flags.push(chars[j]);
                                        saw_flag = true;
                                    }
                                    j += 1;
                                }
                                if saw_flag && j < chars.len() && chars[j] == ')' {
                                    // Flag-only group: not a real group.
                                    report.groups -= 1;
                                    i = j + 1;
                                    continue;
                                }
                                if saw_flag && j < chars.len() && chars[j] == ':' {
                                    advance = j - i + 1;
                                }
                            }
                        }
                    }
                }
                if capturing {
                    report.capturing_groups += 1;
                } else {
                    report.noncapturing_groups += 1;
                }
                // The group itself is an atom of its parent.
                mark_branch_atom(&mut stack, None);
                if stack.len() >= MAX_REGEX_DEPTH {
                    push_finding(&mut report, RegexFindingKind::ExcessiveDepth);
                } else {
                    stack.push(GroupFrame {
                        has_inner_quantifier: false,
                        branch_firsts: Vec::new(),
                        branch_has_atom: false,
                        has_alternation: false,
                    });
                    report.max_depth = report.max_depth.max(stack.len());
                }
                i += advance;
                prev = Prev::Open;
                prev_was_dot = false;
                closed_frame = None;
            }
            ')' => {
                if stack.is_empty() {
                    push_finding(&mut report, RegexFindingKind::UnmatchedCloseParen);
                    closed_frame = None;
                } else {
                    let frame = stack.pop().expect("checked non-empty");
                    if frame.has_alternation && !frame.branch_has_atom {
                        push_finding(&mut report, RegexFindingKind::EmptyAlternation);
                    }
                    closed_frame = Some(frame);
                }
                i += 1;
                prev = Prev::Atom;
                prev_was_dot = false;
            }
            '|' => {
                report.alternations += 1;
                if prev == Prev::Start || prev == Prev::Open || prev == Prev::Alternation {
                    push_finding(&mut report, RegexFindingKind::EmptyAlternation);
                }
                if let Some(frame) = stack.last_mut() {
                    frame.has_alternation = true;
                    frame.branch_has_atom = false;
                }
                i += 1;
                prev = Prev::Alternation;
                prev_was_dot = false;
                closed_frame = None;
            }
            '*' | '+' | '?' => {
                let unbounded = c != '?';
                apply_quantifier(
                    &mut report,
                    &mut stack,
                    prev,
                    prev_was_dot,
                    &closed_frame,
                    unbounded,
                );
                i += 1;
                if i < chars.len() && chars[i] == '?' {
                    report.lazy_quantifiers += 1;
                    i += 1;
                } else if i < chars.len() && chars[i] == '+' {
                    i += 1; // possessive marker
                }
                prev = Prev::Quantifier;
                prev_was_dot = false;
                closed_frame = None;
            }
            '{' => match parse_repeat(&chars, i) {
                Some((consumed, lo, hi)) => {
                    if hi.is_some_and(|h| h < lo) || lo > 100_000 || hi.is_some_and(|h| h > 100_000)
                    {
                        push_finding(&mut report, RegexFindingKind::InvalidRepeatRange);
                    }
                    apply_quantifier(
                        &mut report,
                        &mut stack,
                        prev,
                        prev_was_dot,
                        &closed_frame,
                        hi.is_none(),
                    );
                    i += consumed;
                    if i < chars.len() && chars[i] == '?' {
                        report.lazy_quantifiers += 1;
                        i += 1;
                    }
                    prev = Prev::Quantifier;
                    prev_was_dot = false;
                    closed_frame = None;
                }
                None => {
                    report.literal_chars += 1;
                    mark_branch_atom(&mut stack, Some(c));
                    i += 1;
                    prev = Prev::Atom;
                    prev_was_dot = false;
                    closed_frame = None;
                }
            },
            '^' | '$' => {
                report.anchors += 1;
                i += 1;
                prev = Prev::Anchor;
                prev_was_dot = false;
                closed_frame = None;
            }
            '.' => {
                report.wildcard_dots += 1;
                mark_branch_atom(&mut stack, None);
                i += 1;
                prev = Prev::Atom;
                prev_was_dot = true;
                closed_frame = None;
            }
            _ => {
                report.literal_chars += 1;
                mark_branch_atom(&mut stack, Some(c));
                i += 1;
                prev = Prev::Atom;
                prev_was_dot = false;
                closed_frame = None;
            }
        }
    }
    if !stack.is_empty() {
        push_finding(&mut report, RegexFindingKind::UnclosedGroup);
    }
    if prev == Prev::Alternation {
        push_finding(&mut report, RegexFindingKind::EmptyAlternation);
    }
    flags.sort_unstable();
    flags.dedup();
    report.flags = flags.into_iter().collect();
    report.risk_score = report
        .findings
        .iter()
        .map(|f| f.weight())
        .sum::<usize>()
        .min(100);
    report.verdict = if report.risk_score >= 40 {
        RegexVerdict::High
    } else if report.risk_score >= 15 {
        RegexVerdict::Moderate
    } else {
        RegexVerdict::Low
    };
    report
}

/// Record that the innermost open group saw an atom, and
/// remember the branch's first literal for overlap checks.
fn mark_branch_atom(stack: &mut [GroupFrame], literal: Option<char>) {
    if let Some(frame) = stack.last_mut() {
        if !frame.branch_has_atom {
            if let Some(c) = literal {
                if frame.branch_firsts.len() < 32 {
                    frame.branch_firsts.push(c);
                }
            }
        }
        frame.branch_has_atom = true;
    }
}

/// Read a group name starting at `start`, up to `>`.
/// Returns the name (when valid) and chars consumed
/// including the `>`.
fn read_group_name(chars: &[char], start: usize) -> (Option<String>, usize) {
    let mut j = start;
    let mut name = String::new();
    while j < chars.len() && chars[j] != '>' && j - start <= 40 {
        name.push(chars[j]);
        j += 1;
    }
    if j < chars.len() && chars[j] == '>' {
        let valid = !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.chars().next().is_some_and(|c| c.is_ascii_digit());
        (if valid { Some(name) } else { None }, j - start + 1)
    } else {
        (None, j - start)
    }
}

fn apply_quantifier(
    report: &mut RegexReport,
    stack: &mut [GroupFrame],
    prev: Prev,
    prev_was_dot: bool,
    closed_frame: &Option<GroupFrame>,
    unbounded: bool,
) {
    report.quantifiers += 1;
    if unbounded {
        report.unbounded_quantifiers += 1;
    }
    match prev {
        Prev::Start | Prev::Open | Prev::Alternation | Prev::Anchor => {
            push_finding(report, RegexFindingKind::DanglingQuantifier);
        }
        Prev::Quantifier => {
            push_finding(report, RegexFindingKind::StackedQuantifier);
        }
        Prev::Atom => {}
    }
    if prev_was_dot && unbounded {
        push_finding(report, RegexFindingKind::GreedyDotStar);
    }
    if let Some(frame) = closed_frame {
        if frame.has_inner_quantifier && unbounded {
            push_finding(report, RegexFindingKind::NestedQuantifier);
        }
        if frame.has_alternation && unbounded {
            let mut firsts = frame.branch_firsts.clone();
            firsts.sort_unstable();
            if firsts.windows(2).any(|w| w[0] == w[1]) {
                push_finding(report, RegexFindingKind::OverlappingAlternation);
            }
        }
    }
    for frame in stack.iter_mut() {
        frame.has_inner_quantifier = true;
    }
}

/// Lint one regex pattern handed in directly. The pattern
/// is never compiled or executed, and its text is never
/// carried in the report.
pub fn regex_report_text(text: &str) -> Result<RegexReport, String> {
    check_text(text)?;
    Ok(regex_report_unchecked(text))
}

/// Lint an entry's text as a regex pattern. Sensitive
/// entries are refused.
pub fn regex_report_entry(entry: &Entry) -> Result<RegexReport, String> {
    check_entry(entry)?;
    Ok(regex_report_unchecked(&entry.text))
}

/// Census of regex-shaped entries in a history.
/// Sensitive entries are excluded before any scanning and
/// are never counted.
pub fn regex_census_history(history: &History, limit: usize) -> Result<RegexCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = RegexCensus {
        scanned: entries.len(),
        with_pattern: 0,
        high_risk: 0,
        total_groups: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        let report = regex_report_unchecked(&entry.text);
        if report.is_pattern {
            census.with_pattern = census.with_pattern.saturating_add(1);
            if report.verdict == RegexVerdict::High {
                census.high_risk = census.high_risk.saturating_add(1);
            }
            census.total_groups = census.total_groups.saturating_add(report.groups);
            if census.hits.len() < limit {
                census.hits.push(RegexHit {
                    id: entry.id,
                    risk_score: report.risk_score,
                    groups: report.groups,
                    finding_count: report.findings.len(),
                });
            }
        }
    }
    Ok(census)
}

pub fn regex_summary_lines(report: &RegexReport) -> Vec<String> {
    if !report.is_pattern {
        return vec!["not a regex pattern".to_string()];
    }
    let mut lines = vec![
        format!(
            "regex: {} chars, {} groups ({} capturing), {} classes, {} quantifiers, {}",
            report.chars,
            report.groups,
            report.capturing_groups,
            report.classes,
            report.quantifiers,
            report.verdict.label()
        ),
        format!("risk score {}/100", report.risk_score),
    ];
    for finding in &report.findings {
        lines.push(format!("finding: {}", finding.label()));
    }
    lines
}

// ----------------------------------------------------------------
// 2. Package-manifest auditing
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestKind {
    Cargo,
    NpmPackage,
    PipRequirements,
    GoMod,
}

impl ManifestKind {
    pub fn label(self) -> &'static str {
        match self {
            ManifestKind::Cargo => "Cargo.toml",
            ManifestKind::NpmPackage => "package.json",
            ManifestKind::PipRequirements => "requirements.txt",
            ManifestKind::GoMod => "go.mod",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinKind {
    /// `=1.2.3` / `==1.2.3`: one exact version.
    Exact,
    /// `^1.2.3`, or a bare Cargo version (caret by default).
    Caret,
    /// `~1.2.3` / `~=1.2.3`.
    Tilde,
    /// A comparator range (`>=`, `<`, `||`, ...).
    Range,
    /// `*`, `1.x`, `latest`.
    Wildcard,
    /// No version constraint at all.
    Unpinned,
    /// A URL/git/path/workspace target. The target itself
    /// is never stored, only this kind.
    External,
}

impl PinKind {
    pub fn label(self) -> &'static str {
        match self {
            PinKind::Exact => "exact",
            PinKind::Caret => "caret",
            PinKind::Tilde => "tilde",
            PinKind::Range => "range",
            PinKind::Wildcard => "wildcard",
            PinKind::Unpinned => "unpinned",
            PinKind::External => "external target",
        }
    }

    /// Bounded to a compatible-version window or tighter.
    fn is_bounded(self) -> bool {
        matches!(self, PinKind::Exact | PinKind::Caret | PinKind::Tilde)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestFindingKind {
    UnpinnedDependency,
    WildcardVersion,
    ExternalDependency,
    DuplicateDependency,
    MissingName,
    MissingVersion,
    PrereleaseVersion,
    /// npm `scripts` are present. Bodies are never
    /// stored; this only says install-time code exists.
    ScriptsPresent,
    /// A `replace` / editable / index-url directive
    /// redirects where code comes from.
    SourceRedirect,
    PrivatePackage,
}

impl ManifestFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            ManifestFindingKind::UnpinnedDependency => "unpinned dependency",
            ManifestFindingKind::WildcardVersion => "wildcard version",
            ManifestFindingKind::ExternalDependency => "external dependency target",
            ManifestFindingKind::DuplicateDependency => "duplicate dependency",
            ManifestFindingKind::MissingName => "missing package name",
            ManifestFindingKind::MissingVersion => "missing package version",
            ManifestFindingKind::PrereleaseVersion => "prerelease version",
            ManifestFindingKind::ScriptsPresent => "scripts present",
            ManifestFindingKind::SourceRedirect => "source redirect directive",
            ManifestFindingKind::PrivatePackage => "private package",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestDependency {
    pub name: String,
    /// The version requirement, when it is a plain
    /// version-shaped string. External targets are
    /// withheld (`None` with `PinKind::External`).
    pub version_req: Option<String>,
    pub pin: PinKind,
    /// Section the dependency was declared in, e.g.
    /// `dependencies`, `devDependencies`, `require`.
    pub section: String,
}

/// Shape of one package manifest. Script bodies and
/// external dependency targets are never carried.
#[derive(Clone, Debug, PartialEq)]
pub struct ManifestReport {
    pub is_manifest: bool,
    pub kind: Option<ManifestKind>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub license_present: bool,
    pub dependencies: Vec<ManifestDependency>,
    pub total_dependencies: usize,
    /// npm script names (never bodies), capped.
    pub script_names: Vec<String>,
    pub findings: Vec<ManifestFindingKind>,
    /// Share of dependencies bounded to a compatible
    /// window or tighter, 0.0..=1.0.
    pub bounded_ratio: f64,
}

impl ManifestReport {
    fn empty() -> Self {
        ManifestReport {
            is_manifest: false,
            kind: None,
            name: None,
            version: None,
            license_present: false,
            dependencies: Vec::new(),
            total_dependencies: 0,
            script_names: Vec::new(),
            findings: Vec::new(),
            bounded_ratio: 0.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestHit {
    pub id: u64,
    pub kind: ManifestKind,
    pub dependencies: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestCensus {
    pub scanned: usize,
    pub with_manifest: usize,
    pub cargo: usize,
    pub npm: usize,
    pub pip: usize,
    pub go_mod: usize,
    pub total_dependencies: usize,
    pub hits: Vec<ManifestHit>,
}

fn push_manifest_finding(report: &mut ManifestReport, kind: ManifestFindingKind) {
    if !report.findings.contains(&kind) {
        report.findings.push(kind);
    }
}

/// Classify a version requirement string. `bare_is_caret`
/// is Cargo's rule (a bare `1.2` means `^1.2`); elsewhere
/// a bare version is exact.
fn classify_pin(req: &str, bare_is_caret: bool) -> PinKind {
    let r = req.trim();
    if r.is_empty() {
        return PinKind::Unpinned;
    }
    let lower = r.to_ascii_lowercase();
    if lower.contains("://")
        || lower.starts_with("git+")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("workspace:")
        || lower.starts_with("path:")
        || r.starts_with('.')
        || r.starts_with('/')
    {
        return PinKind::External;
    }
    if r == "*" || lower == "latest" || r.ends_with(".x") || r.ends_with(".*") {
        return PinKind::Wildcard;
    }
    if let Some(rest) = r.strip_prefix('^') {
        let _ = rest;
        return PinKind::Caret;
    }
    if r.starts_with('~') {
        return PinKind::Tilde;
    }
    if r.starts_with("==") || r.starts_with('=') && !r.starts_with(">=") && !r.starts_with("<=") {
        // `=1.2.3` exact; `==` handled by the same arm.
        if r.starts_with('=') {
            return PinKind::Exact;
        }
    }
    if r.contains(">=")
        || r.contains("<=")
        || r.contains('>')
        || r.contains('<')
        || r.contains("||")
        || r.contains(',')
        || r.contains(" - ")
        || r.contains("!=")
    {
        return PinKind::Range;
    }
    if bare_is_caret {
        PinKind::Caret
    } else {
        PinKind::Exact
    }
}

/// A version requirement safe to carry in a report:
/// short, version-shaped characters only, re-checked.
fn safe_version_req(req: &str) -> Option<String> {
    let r = req.trim();
    if r.is_empty() || r.chars().count() > 48 {
        return None;
    }
    if !r
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-+^~<>=!|,* ".contains(c))
    {
        return None;
    }
    safe_label(r, 48)
}

fn is_prerelease(req: &str) -> bool {
    let r = req
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', ' ']);
    // A '-' after the numeric core marks a prerelease in
    // SemVer; build metadata after '+' does not.
    let core = r.split('+').next().unwrap_or(r);
    core.contains('-')
        && core
            .split('-')
            .next()
            .is_some_and(|head| head.chars().any(|c| c.is_ascii_digit()))
}

fn add_dependency(
    report: &mut ManifestReport,
    raw_name: &str,
    req: Option<&str>,
    section: &str,
    bare_is_caret: bool,
) {
    let Some(name) = safe_label(raw_name, 96) else {
        return;
    };
    // Package names are identifier-shaped; anything with
    // whitespace or markup is not a name we will carry.
    if name
        .chars()
        .any(|c| c.is_whitespace() || "<>\"'`".contains(c))
    {
        return;
    }
    report.total_dependencies = report.total_dependencies.saturating_add(1);
    let pin = match req {
        Some(r) => classify_pin(r, bare_is_caret),
        None => PinKind::Unpinned,
    };
    match pin {
        PinKind::Unpinned => push_manifest_finding(report, ManifestFindingKind::UnpinnedDependency),
        PinKind::Wildcard => push_manifest_finding(report, ManifestFindingKind::WildcardVersion),
        PinKind::External => push_manifest_finding(report, ManifestFindingKind::ExternalDependency),
        _ => {}
    }
    if req.is_some_and(is_prerelease) {
        push_manifest_finding(report, ManifestFindingKind::PrereleaseVersion);
    }
    if report
        .dependencies
        .iter()
        .any(|d| d.name == name && d.section == section)
    {
        push_manifest_finding(report, ManifestFindingKind::DuplicateDependency);
    }
    if report.dependencies.len() < MAX_MANIFEST_DEPS {
        report.dependencies.push(ManifestDependency {
            name,
            version_req: if pin == PinKind::External {
                None
            } else {
                req.and_then(safe_version_req)
            },
            pin,
            section: section.to_string(),
        });
    }
}

/// Secret-shaped keys whose non-placeholder value refuses
/// the whole manifest, even when the generic detector
/// would pass it (a manifest is exactly where a pasted
/// registry token hides).
fn manifest_has_secret(text: &str) -> bool {
    const SECRET_KEYS: [&str; 9] = [
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "auth",
        "_authToken",
        "private_key",
    ];
    for line in text.lines().take(MAX_LEAP19_LINES) {
        let lower = line.to_ascii_lowercase();
        for key in SECRET_KEYS {
            if let Some(pos) = lower.find(&key.to_ascii_lowercase()) {
                let after = &line[pos + key.len()..];
                let after = after.trim_start_matches(['"', '\'', ' ', '\t']);
                if let Some(value) = after.strip_prefix(':').or_else(|| after.strip_prefix('=')) {
                    let value = value.trim().trim_end_matches(',').trim();
                    if !value.is_empty()
                        && value != "{"
                        && value != "true"
                        && value != "false"
                        && !is_placeholder_value(value)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Extract `"key": "value"` string pairs from the object
/// that follows `"section"` in JSON-ish text. A bounded
/// scanner, not a JSON parser (Leap-13 converts JSON
/// properly); it only ever returns keys and plain string
/// values of one named section.
fn json_section_pairs(text: &str, section: &str) -> Vec<(String, String)> {
    let needle = format!("\"{section}\"");
    let Some(start) = text.find(&needle) else {
        return Vec::new();
    };
    let rest = &text[start + needle.len()..];
    let Some(open) = rest.find('{') else {
        return Vec::new();
    };
    // The '{' must belong to this key, not a later one.
    if rest[..open].contains('"') {
        return Vec::new();
    }
    let body = &rest[open + 1..];
    let chars: Vec<char> = body.chars().take(MAX_LEAP19_SCAN_BYTES).collect();
    let mut pairs = Vec::new();
    let mut i = 0usize;
    let mut depth = 1usize;
    while i < chars.len() && depth >= 1 && pairs.len() < MAX_MANIFEST_DEPS {
        match chars[i] {
            '{' => {
                depth += 1;
                i += 1;
            }
            '}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    break;
                }
            }
            '"' if depth == 1 => {
                let (key, used) = read_json_string(&chars, i);
                let mut j = i + used;
                while j < chars.len() && (chars[j].is_whitespace() || chars[j] == ':') {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '"' {
                    let (value, vused) = read_json_string(&chars, j);
                    if let (Some(k), Some(v)) = (key, value) {
                        pairs.push((k, v));
                    }
                    i = j + vused;
                } else {
                    // Non-string value: skip the key only.
                    i = j.max(i + used);
                }
            }
            _ => i += 1,
        }
    }
    pairs
}

/// Read a JSON string at `chars[i] == '"'`, returning the
/// unescaped value (capped) and chars consumed.
fn read_json_string(chars: &[char], i: usize) -> (Option<String>, usize) {
    let mut out = String::new();
    let mut j = i + 1;
    while j < chars.len() {
        match chars[j] {
            '"' => return (Some(out), j - i + 1),
            '\\' if j + 1 < chars.len() => {
                let esc = chars[j + 1];
                out.push(match esc {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                });
                j += 2;
            }
            c => {
                if out.chars().count() < 512 {
                    out.push(c);
                }
                j += 1;
            }
        }
        if j - i > 4_096 {
            break;
        }
    }
    (None, j - i)
}

fn json_top_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = text.find(&needle)?;
    let rest = &text[start + needle.len()..];
    let colon = rest.find(':')?;
    if colon > 8 {
        return None;
    }
    let value = rest[colon + 1..].trim_start();
    let chars: Vec<char> = value.chars().take(600).collect();
    if chars.first() != Some(&'"') {
        return None;
    }
    read_json_string(&chars, 0).0
}

fn manifest_npm(text: &str) -> Option<ManifestReport> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let has_deps = [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ]
    .iter()
    .any(|s| text.contains(&format!("\"{s}\"")));
    let name = json_top_string(text, "name");
    let version = json_top_string(text, "version");
    if !has_deps && !(name.is_some() && version.is_some()) {
        return None;
    }
    let mut report = ManifestReport::empty();
    report.is_manifest = true;
    report.kind = Some(ManifestKind::NpmPackage);
    report.name = name.as_deref().and_then(|n| safe_label(n, 96));
    report.version = version.as_deref().and_then(safe_version_req);
    report.license_present = json_top_string(text, "license").is_some();
    if text.contains("\"private\"") && text.contains("true") {
        // Only a shape hint; the value is not carried.
        if json_top_string(text, "private").is_none()
            && text.split("\"private\"").nth(1).is_some_and(|tail| {
                tail.trim_start_matches([' ', '\t', ':'])
                    .starts_with("true")
            })
        {
            push_manifest_finding(&mut report, ManifestFindingKind::PrivatePackage);
        }
    }
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        for (dep, req) in json_section_pairs(text, section) {
            add_dependency(&mut report, &dep, Some(&req), section, false);
        }
    }
    for (script, _body) in json_section_pairs(text, "scripts") {
        // Names only; the body is dropped here and never
        // reaches the report.
        if report.script_names.len() < 64 {
            if let Some(label) = safe_label(&script, 48) {
                report.script_names.push(label);
            }
        }
    }
    if !report.script_names.is_empty() {
        push_manifest_finding(&mut report, ManifestFindingKind::ScriptsPresent);
    }
    Some(report)
}

/// Value of `key = "value"` / `key = 'value'` on a TOML
/// line, if that is the line's shape.
fn toml_string_value(line: &str, key: &str) -> Option<String> {
    let (lhs, rhs) = line.split_once('=')?;
    if lhs.trim().trim_matches('"') != key {
        return None;
    }
    let rhs = rhs.trim();
    let quote = rhs.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rhs[quote.len_utf8()..];
    let end = inner.find(quote)?;
    Some(inner[..end].to_string())
}

fn manifest_cargo(text: &str) -> Option<ManifestReport> {
    let mut report = ManifestReport::empty();
    let mut section = String::new();
    let mut saw_package = false;
    let mut saw_deps = false;
    // Table-form dependency being collected:
    // `[dependencies.foo]` then `version = "1"` lines.
    let mut pending: Option<(String, String, Option<String>)> = None;
    fn flush(report: &mut ManifestReport, pending: &mut Option<(String, String, Option<String>)>) {
        if let Some((name, section, req)) = pending.take() {
            add_dependency(report, &name, req.as_deref(), &section, true);
        }
    }
    // Plain, workspace, and target-specific dependency
    // sections: `[target.'cfg(unix)'.dependencies]` is as
    // much a dependency list as `[dependencies]` (proof19).
    fn is_dep_section(section: &str) -> bool {
        matches!(
            section,
            "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
        ) || (section.starts_with("target.")
            && (section.ends_with(".dependencies")
                || section.ends_with(".dev-dependencies")
                || section.ends_with(".build-dependencies")))
    }
    fn table_dep_name(section: &str) -> Option<String> {
        for marker in [
            "dependencies.",
            "dev-dependencies.",
            "build-dependencies.",
            "workspace.dependencies.",
        ] {
            let rest = if let Some(rest) = section.strip_prefix(marker) {
                Some(rest)
            } else {
                section
                    .rsplit_once(&format!(".{marker}"))
                    .map(|(_, rest)| rest)
            };
            if let Some(name) = rest {
                let name = name.trim_matches('"');
                if !name.is_empty() && !name.contains('.') {
                    return Some(name.to_string());
                }
            }
        }
        None
    }
    for raw in text.lines().take(MAX_LEAP19_LINES) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.contains(']') {
            flush(&mut report, &mut pending);
            section = line
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if section == "package" || section == "workspace.package" {
                saw_package = true;
            }
            if let Some(name) = table_dep_name(&section) {
                saw_deps = true;
                pending = Some((name, section.clone(), None));
            }
            continue;
        }
        if section == "package" || section == "workspace.package" {
            if report.name.is_none() {
                if let Some(v) = toml_string_value(line, "name") {
                    report.name = safe_label(&v, 96);
                }
            }
            if report.version.is_none() {
                if let Some(v) = toml_string_value(line, "version") {
                    report.version = safe_version_req(&v);
                }
            }
            if toml_string_value(line, "license").is_some() {
                report.license_present = true;
            }
        } else if is_dep_section(&section) {
            let Some((lhs, rhs)) = line.split_once('=') else {
                continue;
            };
            let dep = lhs.trim().trim_matches('"');
            if dep.is_empty() || dep.contains('.') {
                // `foo.version = ...` dotted keys belong
                // to an inline table declared elsewhere.
                continue;
            }
            saw_deps = true;
            let rhs = rhs.trim();
            if rhs.starts_with('{') {
                if rhs.contains("path") || rhs.contains("git") {
                    add_dependency(&mut report, dep, Some("path:"), &section, true);
                } else if let Some(v) = inline_toml_value(rhs, "version") {
                    add_dependency(&mut report, dep, Some(&v), &section, true);
                } else if rhs.contains("workspace") {
                    add_dependency(&mut report, dep, Some("workspace:"), &section, true);
                } else {
                    add_dependency(&mut report, dep, None, &section, true);
                }
            } else {
                let v = rhs.trim_matches(['"', '\'']);
                add_dependency(&mut report, dep, Some(v), &section, true);
            }
        } else if let Some((_, _, req)) = &mut pending {
            if let Some(v) = toml_string_value(line, "version") {
                *req = Some(v);
            } else if line.starts_with("path") || line.starts_with("git") {
                *req = Some("path:".to_string());
            } else if line.starts_with("workspace") {
                *req = Some("workspace:".to_string());
            }
        }
    }
    flush(&mut report, &mut pending);
    if !saw_package && !saw_deps {
        return None;
    }
    report.is_manifest = true;
    report.kind = Some(ManifestKind::Cargo);
    Some(report)
}

/// `version = "1.2"` inside a one-line inline table.
fn inline_toml_value(table: &str, key: &str) -> Option<String> {
    for part in table.trim_matches(['{', '}']).split(',') {
        if let Some(v) = toml_string_value(part.trim(), key) {
            return Some(v);
        }
    }
    None
}

fn manifest_pip(text: &str) -> Option<ManifestReport> {
    let mut report = ManifestReport::empty();
    let mut parsed = 0usize;
    let mut pinned = 0usize;
    for raw in text.lines().take(MAX_LEAP19_LINES) {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('-') {
            // -r / -e / --index-url redirect where code
            // comes from; the target is never stored.
            push_manifest_finding(&mut report, ManifestFindingKind::SourceRedirect);
            continue;
        }
        // name[extras] <op> version ; marker
        let head = line.split(';').next().unwrap_or(line).trim();
        let name_end = head
            .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)))
            .unwrap_or(head.len());
        if name_end == 0 {
            continue;
        }
        let name = &head[..name_end];
        let rest = head[name_end..].trim();
        let rest = if let Some(stripped) = rest.strip_prefix('[') {
            match stripped.find(']') {
                Some(end) => stripped[end + 1..].trim(),
                None => continue,
            }
        } else {
            rest
        };
        if rest.is_empty() {
            parsed += 1;
            add_dependency(&mut report, name, None, "requirements", false);
        } else if let Some(url) = rest.strip_prefix('@') {
            let _ = url; // target withheld
            parsed += 1;
            add_dependency(&mut report, name, Some("https://"), "requirements", false);
        } else if ["==", ">=", "<=", "~=", "!=", ">", "<", "="]
            .iter()
            .any(|op| rest.starts_with(op))
        {
            parsed += 1;
            if rest.starts_with("==") {
                pinned += 1;
            }
            add_dependency(&mut report, name, Some(rest), "requirements", false);
        }
        // Lines that match none of these are not counted;
        // prose with a stray word stays prose.
    }
    // Require a convincing shape: several requirement
    // lines, or at least one exact pin.
    if parsed < 3 && pinned == 0 {
        return None;
    }
    report.is_manifest = true;
    report.kind = Some(ManifestKind::PipRequirements);
    Some(report)
}

fn manifest_go(text: &str) -> Option<ManifestReport> {
    let mut report = ManifestReport::empty();
    let mut in_require_block = false;
    let mut saw_module = false;
    for raw in text.lines().take(MAX_LEAP19_LINES) {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(module) = line.strip_prefix("module ") {
            saw_module = true;
            report.name = safe_label(module.trim(), 128);
            continue;
        }
        if let Some(go_version) = line.strip_prefix("go ") {
            report.version = safe_version_req(go_version.trim());
            continue;
        }
        if line == "require (" {
            in_require_block = true;
            continue;
        }
        if in_require_block && line == ")" {
            in_require_block = false;
            continue;
        }
        if line.starts_with("replace ") || line.starts_with("exclude ") {
            push_manifest_finding(&mut report, ManifestFindingKind::SourceRedirect);
            continue;
        }
        let dep_line = if in_require_block {
            Some(line)
        } else {
            line.strip_prefix("require ")
        };
        if let Some(dep_line) = dep_line {
            let mut parts = dep_line.split_whitespace();
            if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
                add_dependency(&mut report, name, Some(version), "require", false);
            }
        }
    }
    if !saw_module {
        return None;
    }
    report.is_manifest = true;
    report.kind = Some(ManifestKind::GoMod);
    Some(report)
}

fn manifest_report_unchecked(text: &str) -> Option<ManifestReport> {
    if manifest_has_secret(text) {
        return None;
    }
    let mut report = manifest_npm(text)
        .or_else(|| manifest_cargo(text))
        .or_else(|| manifest_go(text))
        .or_else(|| manifest_pip(text))?;
    if report.name.is_none() && report.kind != Some(ManifestKind::PipRequirements) {
        push_manifest_finding(&mut report, ManifestFindingKind::MissingName);
    }
    if report.version.is_none()
        && matches!(
            report.kind,
            Some(ManifestKind::Cargo) | Some(ManifestKind::NpmPackage)
        )
    {
        push_manifest_finding(&mut report, ManifestFindingKind::MissingVersion);
    }
    if report.total_dependencies > 0 {
        let bounded = report
            .dependencies
            .iter()
            .filter(|d| d.pin.is_bounded())
            .count();
        // The retained list is capped; the ratio is over
        // retained dependencies, which is the whole list
        // for any manifest under the cap.
        report.bounded_ratio =
            clamp_ratio(bounded as f64 / report.dependencies.len().max(1) as f64);
    }
    Some(report)
}

/// Audit one manifest handed in directly. A manifest
/// carrying a secret-shaped key with a non-placeholder
/// value is refused outright.
pub fn manifest_report_text(text: &str) -> Result<ManifestReport, String> {
    check_text(text)?;
    if manifest_has_secret(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(manifest_report_unchecked(text).unwrap_or_else(ManifestReport::empty))
}

pub fn manifest_report_entry(entry: &Entry) -> Result<ManifestReport, String> {
    check_entry(entry)?;
    if manifest_has_secret(&entry.text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(manifest_report_unchecked(&entry.text).unwrap_or_else(ManifestReport::empty))
}

pub fn manifest_census_history(history: &History, limit: usize) -> Result<ManifestCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = ManifestCensus {
        scanned: entries.len(),
        with_manifest: 0,
        cargo: 0,
        npm: 0,
        pip: 0,
        go_mod: 0,
        total_dependencies: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        // A secret-carrying manifest vanishes silently:
        // counting it would leak that it exists.
        let Some(report) = manifest_report_unchecked(&entry.text) else {
            continue;
        };
        if !report.is_manifest {
            continue;
        }
        census.with_manifest = census.with_manifest.saturating_add(1);
        match report.kind {
            Some(ManifestKind::Cargo) => census.cargo += 1,
            Some(ManifestKind::NpmPackage) => census.npm += 1,
            Some(ManifestKind::PipRequirements) => census.pip += 1,
            Some(ManifestKind::GoMod) => census.go_mod += 1,
            None => {}
        }
        census.total_dependencies = census
            .total_dependencies
            .saturating_add(report.total_dependencies);
        if census.hits.len() < limit {
            if let Some(kind) = report.kind {
                census.hits.push(ManifestHit {
                    id: entry.id,
                    kind,
                    dependencies: report.total_dependencies,
                    finding_count: report.findings.len(),
                });
            }
        }
    }
    Ok(census)
}

pub fn manifest_summary_lines(report: &ManifestReport) -> Vec<String> {
    if !report.is_manifest {
        return vec!["not a package manifest".to_string()];
    }
    let kind = report.kind.map(|k| k.label()).unwrap_or("manifest");
    let mut lines = vec![format!(
        "{kind}: {} dependencies, {:.0}% bounded",
        report.total_dependencies,
        report.bounded_ratio * 100.0
    )];
    for finding in &report.findings {
        lines.push(format!("finding: {}", finding.label()));
    }
    lines
}

// ----------------------------------------------------------------
// 3. Word n-gram sequence model
// ----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct NgramCount {
    /// Terms joined with single spaces.
    pub phrase: String,
    pub count: usize,
    /// Share of all n-grams of this order, 0.0..=1.0.
    pub share: f64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermCount {
    pub term: String,
    pub count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NgramReport {
    pub tokens: usize,
    pub unique_tokens: usize,
    /// Terms seen exactly once.
    pub hapax: usize,
    pub type_token_ratio: f64,
    pub avg_token_chars: f64,
    /// Unigram entropy in bits: how unpredictable the
    /// next word is from frequencies alone.
    pub entropy_bits: f64,
    pub top_terms: Vec<TermCount>,
    pub bigrams: Vec<NgramCount>,
    pub trigrams: Vec<NgramCount>,
    /// True when a cap stopped aggregation early, so the
    /// counts are a prefix of the input, not the whole.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Continuation {
    pub term: String,
    pub count: usize,
    /// P(term | prefix) under the counted model.
    pub probability: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NgramCensus {
    pub scanned: usize,
    pub entries_with_tokens: usize,
    pub tokens: usize,
    pub unique_tokens: usize,
    pub entropy_bits: f64,
    pub top_terms: Vec<TermCount>,
    pub bigrams: Vec<NgramCount>,
    pub trigrams: Vec<NgramCount>,
    pub truncated: bool,
}

/// Tokenise into lowercase word terms. Terms are 2..=32
/// chars, alphanumeric with internal apostrophes; long
/// pure-digit runs (identifier-shaped) and anything
/// sensitive-looking are dropped before they can be
/// counted or listed.
fn ngram_tokens(text: &str, budget: usize) -> (Vec<String>, bool) {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut truncated = false;
    let flush = |current: &mut String, tokens: &mut Vec<String>| {
        let term = current.trim_matches('\'').to_string();
        current.clear();
        if term.chars().count() < 2 || term.chars().count() > 32 {
            return;
        }
        if term.chars().all(|c| c.is_ascii_digit()) && term.len() >= 6 {
            return;
        }
        if looks_sensitive(&term) {
            return;
        }
        tokens.push(term);
    };
    for c in text.chars() {
        if tokens.len() >= budget {
            truncated = true;
            break;
        }
        if c.is_alphanumeric() || (c == '\'' && !current.is_empty()) {
            if current.chars().count() < 40 {
                for lower in c.to_lowercase() {
                    current.push(lower);
                }
            }
        } else if !current.is_empty() {
            flush(&mut current, &mut tokens);
        }
    }
    if !current.is_empty() && tokens.len() < budget {
        flush(&mut current, &mut tokens);
    }
    (tokens, truncated)
}

struct NgramModel {
    tokens: usize,
    unigrams: HashMap<String, usize>,
    bigrams: HashMap<String, usize>,
    trigrams: HashMap<String, usize>,
    total_bigrams: usize,
    total_trigrams: usize,
    token_chars: usize,
    truncated: bool,
}

impl NgramModel {
    fn new() -> Self {
        NgramModel {
            tokens: 0,
            unigrams: HashMap::new(),
            bigrams: HashMap::new(),
            trigrams: HashMap::new(),
            total_bigrams: 0,
            total_trigrams: 0,
            token_chars: 0,
            truncated: false,
        }
    }

    fn add_tokens(&mut self, tokens: &[String]) {
        for (idx, token) in tokens.iter().enumerate() {
            self.tokens = self.tokens.saturating_add(1);
            self.token_chars = self.token_chars.saturating_add(token.chars().count());
            bump(&mut self.unigrams, token, &mut self.truncated);
            if idx >= 1 {
                self.total_bigrams = self.total_bigrams.saturating_add(1);
                let key = format!("{} {}", tokens[idx - 1], token);
                bump(&mut self.bigrams, &key, &mut self.truncated);
            }
            if idx >= 2 {
                self.total_trigrams = self.total_trigrams.saturating_add(1);
                let key = format!("{} {} {}", tokens[idx - 2], tokens[idx - 1], token);
                bump(&mut self.trigrams, &key, &mut self.truncated);
            }
        }
    }

    fn entropy_bits(&self) -> f64 {
        if self.tokens == 0 {
            return 0.0;
        }
        let total = self.tokens as f64;
        let entropy: f64 = self
            .unigrams
            .values()
            .map(|count| {
                let p = *count as f64 / total;
                if p > 0.0 {
                    -p * p.log2()
                } else {
                    0.0
                }
            })
            .sum();
        if entropy.is_finite() {
            entropy.clamp(0.0, 32.0)
        } else {
            0.0
        }
    }

    fn report(&self, limit: usize) -> NgramReport {
        let ngram_list = |map: &HashMap<String, usize>, total: usize| {
            top_counts(map, limit)
                .into_iter()
                .map(|(phrase, count)| NgramCount {
                    phrase,
                    count,
                    share: if total > 0 {
                        clamp_ratio(count as f64 / total as f64)
                    } else {
                        0.0
                    },
                })
                .collect()
        };
        NgramReport {
            tokens: self.tokens,
            unique_tokens: self.unigrams.len(),
            hapax: self.unigrams.values().filter(|c| **c == 1).count(),
            type_token_ratio: if self.tokens > 0 {
                clamp_ratio(self.unigrams.len() as f64 / self.tokens as f64)
            } else {
                0.0
            },
            avg_token_chars: if self.tokens > 0 {
                (self.token_chars as f64 / self.tokens as f64).clamp(0.0, 32.0)
            } else {
                0.0
            },
            entropy_bits: self.entropy_bits(),
            top_terms: top_counts(&self.unigrams, limit)
                .into_iter()
                .map(|(term, count)| TermCount { term, count })
                .collect(),
            bigrams: ngram_list(&self.bigrams, self.total_bigrams),
            trigrams: ngram_list(&self.trigrams, self.total_trigrams),
            truncated: self.truncated,
        }
    }
}

/// Increment a count, refusing *new* keys once the
/// distinct cap is reached so hostile text cannot grow
/// the map without bound. Existing keys keep counting.
fn bump(map: &mut HashMap<String, usize>, key: &str, truncated: &mut bool) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_add(1);
    } else if map.len() < MAX_NGRAM_DISTINCT {
        map.insert(key.to_string(), 1);
    } else {
        *truncated = true;
    }
}

fn ngram_report_unchecked(text: &str, limit: usize) -> NgramReport {
    let (tokens, truncated) = ngram_tokens(text, MAX_NGRAM_TOKENS);
    let mut model = NgramModel::new();
    model.truncated = truncated;
    model.add_tokens(&tokens);
    model.report(limit)
}

/// Build an n-gram model over text handed in directly.
pub fn ngram_report_text(text: &str, limit: usize) -> Result<NgramReport, String> {
    check_text(text)?;
    check_limit(limit)?;
    Ok(ngram_report_unchecked(text, limit))
}

pub fn ngram_report_entry(entry: &Entry, limit: usize) -> Result<NgramReport, String> {
    check_entry(entry)?;
    check_limit(limit)?;
    Ok(ngram_report_unchecked(&entry.text, limit))
}

/// Most likely next terms after a one- or two-word
/// prefix, under a model built from `text`. The prefix
/// is gated like any direct text, so it cannot be used
/// to probe for sensitive content.
pub fn ngram_continuations_text(
    text: &str,
    prefix: &str,
    limit: usize,
) -> Result<Vec<Continuation>, String> {
    check_text(text)?;
    check_limit(limit)?;
    if prefix.len() > 128 || looks_sensitive(prefix) {
        return Err("sensitive-looking input is refused".into());
    }
    let (prefix_tokens, _) = ngram_tokens(prefix, 4);
    if prefix_tokens.is_empty() || prefix_tokens.len() > 2 {
        return Err("prefix must be one or two words".into());
    }
    let (tokens, _) = ngram_tokens(text, MAX_NGRAM_TOKENS);
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut truncated = false;
    let mut total = 0usize;
    let width = prefix_tokens.len();
    if tokens.len() > width {
        for window in tokens.windows(width + 1) {
            if window[..width] == prefix_tokens[..] {
                total = total.saturating_add(1);
                bump(&mut counts, &window[width], &mut truncated);
            }
        }
    }
    Ok(top_counts(&counts, limit)
        .into_iter()
        .map(|(term, count)| Continuation {
            term,
            count,
            probability: if total > 0 {
                clamp_ratio(count as f64 / total as f64)
            } else {
                0.0
            },
        })
        .collect())
}

/// Aggregate n-gram model over a history. Sensitive
/// entries are excluded before any tokenising and are
/// never counted; tokenisation stops at the token cap.
pub fn ngram_census_history(history: &History, limit: usize) -> Result<NgramCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut model = NgramModel::new();
    let mut entries_with_tokens = 0usize;
    for entry in &entries {
        if model.tokens >= MAX_NGRAM_TOKENS {
            model.truncated = true;
            break;
        }
        let remaining = MAX_NGRAM_TOKENS - model.tokens;
        let (tokens, truncated) = ngram_tokens(&entry.text, remaining);
        if truncated {
            model.truncated = true;
        }
        if !tokens.is_empty() {
            entries_with_tokens = entries_with_tokens.saturating_add(1);
        }
        // N-grams never cross an entry boundary: each
        // entry is added as its own token sequence.
        model.add_tokens(&tokens);
    }
    let report = model.report(limit);
    Ok(NgramCensus {
        scanned: entries.len(),
        entries_with_tokens,
        tokens: report.tokens,
        unique_tokens: report.unique_tokens,
        entropy_bits: report.entropy_bits,
        top_terms: report.top_terms,
        bigrams: report.bigrams,
        trigrams: report.trigrams,
        truncated: report.truncated,
    })
}

pub fn ngram_summary_lines(report: &NgramReport) -> Vec<String> {
    let mut lines = vec![format!(
        "ngrams: {} tokens, {} unique, entropy {:.2} bits",
        report.tokens, report.unique_tokens, report.entropy_bits
    )];
    for bigram in report.bigrams.iter().take(5) {
        lines.push(format!("bigram '{}' x{}", bigram.phrase, bigram.count));
    }
    lines
}

// ----------------------------------------------------------------
// 4. Markdown code-fence inventory
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceKind {
    Backtick,
    Tilde,
}

impl FenceKind {
    pub fn label(self) -> &'static str {
        match self {
            FenceKind::Backtick => "backtick",
            FenceKind::Tilde => "tilde",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceBlock {
    /// Canonical language label, when the info string
    /// carried a recognisable one. Code content is never
    /// carried, only counts.
    pub language: Option<String>,
    pub kind: FenceKind,
    pub fence_len: usize,
    /// 1-based line of the opening fence.
    pub start_line: usize,
    pub code_lines: usize,
    pub code_bytes: usize,
    pub blank_lines: usize,
    pub max_line_chars: usize,
    /// Extra info-string tokens beyond the language
    /// (counted, never stored).
    pub info_attributes: usize,
    pub closed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanguageCount {
    pub language: String,
    pub blocks: usize,
    pub code_lines: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceReport {
    pub blocks: Vec<FenceBlock>,
    pub total_blocks: usize,
    pub closed_blocks: usize,
    pub unclosed_blocks: usize,
    pub total_code_lines: usize,
    pub total_code_bytes: usize,
    pub languages: Vec<LanguageCount>,
    pub unknown_language_blocks: usize,
    /// Lines inside a block that themselves look like a
    /// fence of the other kind or a shorter fence: a
    /// nesting/escaping smell worth surfacing.
    pub inner_fence_lines: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceHit {
    pub id: u64,
    pub blocks: usize,
    pub code_lines: usize,
    pub unclosed_blocks: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceCensus {
    pub scanned: usize,
    pub with_fences: usize,
    pub total_blocks: usize,
    pub unclosed_blocks: usize,
    pub languages: Vec<LanguageCount>,
    pub hits: Vec<FenceHit>,
}

/// Canonical language label for an info-string word, or
/// `None` when it is not language-shaped. Aliases fold
/// to one name so the census does not split `js` and
/// `javascript`.
fn canonical_language(raw: &str) -> Option<String> {
    let word = raw.trim().trim_start_matches('{').trim_end_matches('}');
    if word.is_empty()
        || word.chars().count() > 32
        || !word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+#._-".contains(c))
    {
        return None;
    }
    let lower = word.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "js" | "mjs" | "cjs" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "py" | "python3" => "python",
        "rs" => "rust",
        "sh" | "bash" | "zsh" | "shell" => "shell",
        "yml" => "yaml",
        "md" => "markdown",
        "c++" | "cpp" | "cxx" => "cpp",
        "c#" | "cs" => "csharp",
        "golang" => "go",
        "rb" => "ruby",
        "kt" => "kotlin",
        "hs" => "haskell",
        "ml" => "ocaml",
        "ex" => "elixir",
        "erl" => "erlang",
        "ps1" | "powershell" => "powershell",
        "dockerfile" => "dockerfile",
        "text" | "txt" | "plain" => "text",
        _ => return safe_label(&lower, 32),
    };
    Some(canonical.to_string())
}

/// Parse a fence line: up to three leading spaces, then
/// at least three backticks or tildes, then the info
/// string. Returns `(kind, fence_len, info)`.
fn parse_fence_line(line: &str) -> Option<(FenceKind, usize, &str)> {
    let mut rest = line;
    let mut spaces = 0usize;
    while let Some(stripped) = rest.strip_prefix(' ') {
        spaces += 1;
        if spaces > 3 {
            return None; // indented code block, not a fence
        }
        rest = stripped;
    }
    let (kind, marker) = if rest.starts_with('`') {
        (FenceKind::Backtick, '`')
    } else if rest.starts_with('~') {
        (FenceKind::Tilde, '~')
    } else {
        return None;
    };
    let fence_len = rest.chars().take_while(|c| *c == marker).count();
    if fence_len < 3 {
        return None;
    }
    let info = &rest[fence_len * marker.len_utf8()..];
    // CommonMark: a backtick fence's info string may not
    // itself contain backticks.
    if kind == FenceKind::Backtick && info.contains('`') {
        return None;
    }
    Some((kind, fence_len, info.trim()))
}

fn fence_report_unchecked(text: &str) -> FenceReport {
    let mut report = FenceReport {
        blocks: Vec::new(),
        total_blocks: 0,
        closed_blocks: 0,
        unclosed_blocks: 0,
        total_code_lines: 0,
        total_code_bytes: 0,
        languages: Vec::new(),
        unknown_language_blocks: 0,
        inner_fence_lines: 0,
    };
    let mut language_blocks: HashMap<String, usize> = HashMap::new();
    let mut language_lines: HashMap<String, usize> = HashMap::new();
    let mut open: Option<FenceBlock> = None;

    let finish = |report: &mut FenceReport,
                  block: FenceBlock,
                  language_blocks: &mut HashMap<String, usize>,
                  language_lines: &mut HashMap<String, usize>| {
        report.total_blocks = report.total_blocks.saturating_add(1);
        if block.closed {
            report.closed_blocks = report.closed_blocks.saturating_add(1);
        } else {
            report.unclosed_blocks = report.unclosed_blocks.saturating_add(1);
        }
        report.total_code_lines = report.total_code_lines.saturating_add(block.code_lines);
        report.total_code_bytes = report.total_code_bytes.saturating_add(block.code_bytes);
        match &block.language {
            Some(language) => {
                *language_blocks.entry(language.clone()).or_insert(0) += 1;
                *language_lines.entry(language.clone()).or_insert(0) += block.code_lines;
            }
            None => {
                report.unknown_language_blocks = report.unknown_language_blocks.saturating_add(1);
            }
        }
        if report.blocks.len() < MAX_FENCE_BLOCKS {
            report.blocks.push(block);
        }
    };

    for (idx, line) in text.lines().take(MAX_LEAP19_LINES).enumerate() {
        match &mut open {
            None => {
                if let Some((kind, fence_len, info)) = parse_fence_line(line) {
                    let mut words = info.split_whitespace();
                    let language = words.next().and_then(canonical_language);
                    let info_attributes = words.count();
                    open = Some(FenceBlock {
                        language,
                        kind,
                        fence_len,
                        start_line: idx + 1,
                        code_lines: 0,
                        code_bytes: 0,
                        blank_lines: 0,
                        max_line_chars: 0,
                        info_attributes,
                        closed: false,
                    });
                }
            }
            Some(block) => {
                let is_close = parse_fence_line(line).is_some_and(|(kind, fence_len, info)| {
                    kind == block.kind && fence_len >= block.fence_len && info.is_empty()
                });
                if is_close {
                    let mut done = open.take().expect("open checked");
                    done.closed = true;
                    finish(&mut report, done, &mut language_blocks, &mut language_lines);
                } else {
                    if parse_fence_line(line).is_some() {
                        report.inner_fence_lines = report.inner_fence_lines.saturating_add(1);
                    }
                    block.code_lines = block.code_lines.saturating_add(1);
                    block.code_bytes = block.code_bytes.saturating_add(line.len() + 1);
                    if line.trim().is_empty() {
                        block.blank_lines = block.blank_lines.saturating_add(1);
                    }
                    block.max_line_chars = block.max_line_chars.max(line.chars().count());
                }
            }
        }
    }
    if let Some(block) = open.take() {
        finish(
            &mut report,
            block,
            &mut language_blocks,
            &mut language_lines,
        );
    }
    let mut languages: Vec<LanguageCount> = language_blocks
        .into_iter()
        .map(|(language, blocks)| LanguageCount {
            code_lines: language_lines.get(&language).copied().unwrap_or(0),
            language,
            blocks,
        })
        .collect();
    languages.sort_by(|a, b| {
        b.blocks
            .cmp(&a.blocks)
            .then_with(|| a.language.cmp(&b.language))
    });
    languages.truncate(MAX_LEAP19_LISTED);
    report.languages = languages;
    report
}

/// Inventory the fenced code blocks in text handed in
/// directly. Code content is never carried.
pub fn fence_report_text(text: &str) -> Result<FenceReport, String> {
    check_text(text)?;
    // Refuse rather than silently truncating at the line
    // cap, which reported closed blocks as unclosed
    // (proof19).
    if text.lines().count() > MAX_LEAP19_LINES {
        return Err(format!("input exceeds {MAX_LEAP19_LINES} line scan cap"));
    }
    Ok(fence_report_unchecked(text))
}

pub fn fence_report_entry(entry: &Entry) -> Result<FenceReport, String> {
    check_entry(entry)?;
    if entry.text.lines().count() > MAX_LEAP19_LINES {
        return Err(format!("input exceeds {MAX_LEAP19_LINES} line scan cap"));
    }
    Ok(fence_report_unchecked(&entry.text))
}

pub fn fence_census_history(history: &History, limit: usize) -> Result<FenceCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = FenceCensus {
        scanned: entries.len(),
        with_fences: 0,
        total_blocks: 0,
        unclosed_blocks: 0,
        languages: Vec::new(),
        hits: Vec::new(),
    };
    let mut language_blocks: HashMap<String, usize> = HashMap::new();
    let mut language_lines: HashMap<String, usize> = HashMap::new();
    for entry in entries {
        let report = fence_report_unchecked(&entry.text);
        if report.total_blocks == 0 {
            continue;
        }
        census.with_fences = census.with_fences.saturating_add(1);
        census.total_blocks = census.total_blocks.saturating_add(report.total_blocks);
        census.unclosed_blocks = census
            .unclosed_blocks
            .saturating_add(report.unclosed_blocks);
        for language in &report.languages {
            *language_blocks
                .entry(language.language.clone())
                .or_insert(0) += language.blocks;
            *language_lines.entry(language.language.clone()).or_insert(0) += language.code_lines;
        }
        if census.hits.len() < limit {
            census.hits.push(FenceHit {
                id: entry.id,
                blocks: report.total_blocks,
                code_lines: report.total_code_lines,
                unclosed_blocks: report.unclosed_blocks,
            });
        }
    }
    let mut languages: Vec<LanguageCount> = language_blocks
        .into_iter()
        .map(|(language, blocks)| LanguageCount {
            code_lines: language_lines.get(&language).copied().unwrap_or(0),
            language,
            blocks,
        })
        .collect();
    languages.sort_by(|a, b| {
        b.blocks
            .cmp(&a.blocks)
            .then_with(|| a.language.cmp(&b.language))
    });
    languages.truncate(limit);
    census.languages = languages;
    Ok(census)
}

pub fn fence_summary_lines(report: &FenceReport) -> Vec<String> {
    let mut lines = vec![format!(
        "fences: {} blocks ({} unclosed), {} code lines",
        report.total_blocks, report.unclosed_blocks, report.total_code_lines
    )];
    for language in report.languages.iter().take(5) {
        lines.push(format!(
            "{}: {} blocks, {} lines",
            language.language, language.blocks, language.code_lines
        ));
    }
    lines
}

// ----------------------------------------------------------------
// 5. Keyboard-shortcut chord inventory
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShortcutFindingKind {
    /// The same canonical chord appears more than once:
    /// a binding conflict if both are live.
    DuplicateChord,
    /// A modifier run with no key, e.g. `Ctrl+Shift`.
    ModifierOnly,
    /// A chord with no modifier at all (bare key).
    BareKey,
    /// Four modifiers on one key.
    TooManyModifiers,
    /// Uses Meta/Cmd: will not travel to other platforms
    /// unchanged.
    PlatformSpecific,
    /// Shift plus a symbol key, whose shifted glyph
    /// differs by layout (`Shift+1` is `!` or `¡`...).
    ShiftSymbolAmbiguity,
    /// The same modifier named twice, e.g. `Ctrl+Control+K`.
    RepeatedModifier,
}

impl ShortcutFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            ShortcutFindingKind::DuplicateChord => "duplicate chord",
            ShortcutFindingKind::ModifierOnly => "modifier-only chord",
            ShortcutFindingKind::BareKey => "bare key",
            ShortcutFindingKind::TooManyModifiers => "too many modifiers",
            ShortcutFindingKind::PlatformSpecific => "platform-specific modifier",
            ShortcutFindingKind::ShiftSymbolAmbiguity => "shift+symbol ambiguity",
            ShortcutFindingKind::RepeatedModifier => "repeated modifier",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChordInfo {
    /// Canonical form: modifiers in Ctrl, Alt, Shift,
    /// Meta order, then the key, joined with `+`. Built
    /// only from parsed modifier/key names.
    pub canonical: String,
    pub modifiers: usize,
    pub key: String,
    pub uses_meta: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutReport {
    pub chords: Vec<ChordInfo>,
    pub total_chords: usize,
    pub unique_chords: usize,
    /// Canonical chords seen more than once, sorted.
    pub duplicates: Vec<String>,
    pub modifier_only: usize,
    pub findings: Vec<ShortcutFindingKind>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutHit {
    pub id: u64,
    pub chords: usize,
    pub duplicate_chords: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutCensus {
    pub scanned: usize,
    pub with_shortcuts: usize,
    pub total_chords: usize,
    /// Most common canonical chords across the history.
    pub top_chords: Vec<TermCount>,
    pub hits: Vec<ShortcutHit>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Modifier {
    Ctrl,
    Alt,
    Shift,
    Meta,
}

impl Modifier {
    fn label(self) -> &'static str {
        match self {
            Modifier::Ctrl => "Ctrl",
            Modifier::Alt => "Alt",
            Modifier::Shift => "Shift",
            Modifier::Meta => "Meta",
        }
    }
    fn order(self) -> usize {
        match self {
            Modifier::Ctrl => 0,
            Modifier::Alt => 1,
            Modifier::Shift => 2,
            Modifier::Meta => 3,
        }
    }
}

fn parse_modifier(word: &str) -> Option<Modifier> {
    match word.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "ctl" | "^" => Some(Modifier::Ctrl),
        "alt" | "option" | "opt" | "⌥" => Some(Modifier::Alt),
        "shift" | "⇧" => Some(Modifier::Shift),
        "meta" | "cmd" | "command" | "super" | "win" | "windows" | "⌘" | "mod" => {
            Some(Modifier::Meta)
        }
        _ => None,
    }
}

/// Canonical key name, or `None` when the word is not a
/// key we recognise. Single characters uppercase; named
/// keys fold synonyms (`Return` -> `Enter`, `Esc` ->
/// `Escape`, `PgUp` -> `PageUp`).
fn canonical_key(word: &str) -> Option<String> {
    let w = word.trim();
    if w.chars().count() == 1 {
        let c = w.chars().next().expect("one char");
        if c.is_control() || c.is_whitespace() {
            return None;
        }
        // An uppercase that expands (ß -> SS, ligatures)
        // would mint a canonical form this parser then
        // rejects; refuse instead (proof19).
        let upper: String = c.to_uppercase().collect();
        if upper.chars().count() != 1 {
            return None;
        }
        return Some(upper);
    }
    let lower = w.to_ascii_lowercase();
    let named = match lower.as_str() {
        "enter" | "return" | "⏎" => "Enter",
        "esc" | "escape" => "Escape",
        "space" | "spacebar" => "Space",
        "tab" => "Tab",
        "backspace" | "bksp" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" | "ins" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "pgup" | "page-up" => "PageUp",
        "pagedown" | "pgdn" | "page-down" => "PageDown",
        "up" | "arrowup" | "↑" => "Up",
        "down" | "arrowdown" | "↓" => "Down",
        "left" | "arrowleft" | "←" => "Left",
        "right" | "arrowright" | "→" => "Right",
        "plus" => "Plus",
        "minus" => "Minus",
        "comma" => "Comma",
        "period" | "dot" => "Period",
        "slash" => "Slash",
        "backslash" => "Backslash",
        "semicolon" => "Semicolon",
        "apostrophe" | "quote" => "Quote",
        "bracketleft" | "leftbracket" => "BracketLeft",
        "bracketright" | "rightbracket" => "BracketRight",
        "printscreen" | "prtsc" => "PrintScreen",
        "capslock" => "CapsLock",
        _ => {
            // Function keys F1..=F24.
            if let Some(num) = lower.strip_prefix('f') {
                if let Ok(n) = num.parse::<u32>() {
                    if (1..=24).contains(&n) && num.chars().all(|c| c.is_ascii_digit()) {
                        return Some(format!("F{n}"));
                    }
                }
            }
            return None;
        }
    };
    Some(named.to_string())
}

enum ChordParse {
    Chord(ChordInfo),
    ModifierOnly,
    NotAChord,
}

/// Parse one `A+B+C` candidate. Every part but the last
/// must be a modifier; the last must be a key (or a
/// modifier, making the whole thing modifier-only).
fn parse_chord(candidate: &str) -> (ChordParse, Vec<ShortcutFindingKind>) {
    let mut findings = Vec::new();
    // `Ctrl++` is Ctrl plus the Plus key: a trailing
    // empty part after '+' means the key is '+' itself.
    let mut parts: Vec<&str> = candidate.split('+').collect();
    if parts.len() >= 2 && parts.last() == Some(&"") && parts[parts.len() - 2] == "" {
        parts.truncate(parts.len() - 2);
        parts.push("Plus");
    }
    if parts.is_empty() || parts.len() > 6 {
        return (ChordParse::NotAChord, findings);
    }
    let mut modifiers: Vec<Modifier> = Vec::new();
    for part in &parts[..parts.len() - 1] {
        match parse_modifier(part.trim()) {
            Some(modifier) => {
                if modifiers.contains(&modifier) {
                    findings.push(ShortcutFindingKind::RepeatedModifier);
                } else {
                    modifiers.push(modifier);
                }
            }
            None => return (ChordParse::NotAChord, findings),
        }
    }
    let last = parts[parts.len() - 1].trim();
    if parse_modifier(last).is_some() {
        if modifiers.is_empty() {
            // A lone modifier word in prose is not a chord.
            return (ChordParse::NotAChord, findings);
        }
        return (ChordParse::ModifierOnly, findings);
    }
    let Some(key) = canonical_key(last) else {
        return (ChordParse::NotAChord, findings);
    };
    if modifiers.is_empty() && parts.len() == 1 {
        // A bare key only counts when it is a function or
        // named key; a lone letter in prose is not one.
        if key.chars().count() == 1 {
            return (ChordParse::NotAChord, findings);
        }
        findings.push(ShortcutFindingKind::BareKey);
    }
    if modifiers.len() >= 4 {
        findings.push(ShortcutFindingKind::TooManyModifiers);
    }
    let uses_meta = modifiers.contains(&Modifier::Meta);
    if uses_meta {
        findings.push(ShortcutFindingKind::PlatformSpecific);
    }
    if modifiers.contains(&Modifier::Shift)
        && key.chars().count() == 1
        && !key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        findings.push(ShortcutFindingKind::ShiftSymbolAmbiguity);
    }
    modifiers.sort_by_key(|m| m.order());
    let mut canonical_parts: Vec<String> =
        modifiers.iter().map(|m| m.label().to_string()).collect();
    canonical_parts.push(key.clone());
    (
        ChordParse::Chord(ChordInfo {
            canonical: canonical_parts.join("+"),
            modifiers: modifiers.len(),
            key,
            uses_meta,
        }),
        findings,
    )
}

/// Candidate chord tokens in a line: runs of word/`+`
/// characters that contain a `+`, plus lone function /
/// named keys at line start (a binding list's left
/// column). Descriptions after the chord are never kept.
fn chord_candidates(line: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, candidates: &mut Vec<String>| {
        let token =
            current.trim_matches(['(', ')', '[', ']', '<', '>', '"', '\'', '`', ',', ';', ':']);
        if token.contains('+') && token.chars().count() <= 48 {
            candidates.push(token.to_string());
        }
        current.clear();
    };
    for c in line.chars() {
        if c.is_alphanumeric() || "+-⌘⌥⇧^".contains(c) {
            current.push(c);
        } else if c == ' ' && current.ends_with('+') {
            // `Ctrl + Shift + P`: spaces around '+' belong
            // to the chord. A space not after '+' ends it,
            // and the next word must start a modifier or
            // the candidate will fail parsing anyway.
            continue;
        } else if c == ' ' && !current.is_empty() {
            // Look ahead is not available char-by-char;
            // keep the token and let parse_chord judge.
            // A following '+' is handled because '+' is a
            // chord character and resumes the same token
            // only when no space intervened... so instead:
            // peek by buffering is overkill; flush here.
            flush(&mut current, &mut candidates);
        } else {
            flush(&mut current, &mut candidates);
        }
    }
    flush(&mut current, &mut candidates);
    // Spaced form `Ctrl + P` arrives as `Ctrl+` + `P`
    // fragments above; re-join a fragment ending in '+'
    // with the next candidate-less word is handled by
    // the caller passing whole lines through a second
    // pass below.
    candidates
}

/// Second candidate pass for the spaced form
/// `Ctrl + Shift + P`, which the tokeniser splits.
fn spaced_chord_candidates(line: &str) -> Vec<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < words.len() {
        if parse_modifier(words[i].trim_matches(['(', '[', '`'])).is_some() {
            let mut parts = vec![words[i].trim_matches(['(', '[', '`'])];
            let mut j = i;
            while j + 2 < words.len() && words[j + 1] == "+" {
                parts.push(words[j + 2].trim_matches([')', ']', '`', ',', ';']));
                j += 2;
            }
            if parts.len() >= 2 {
                out.push(parts.join("+"));
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn shortcut_report_unchecked(text: &str) -> ShortcutReport {
    let mut report = ShortcutReport {
        chords: Vec::new(),
        total_chords: 0,
        unique_chords: 0,
        duplicates: Vec::new(),
        modifier_only: 0,
        findings: Vec::new(),
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    let push_finding = |report: &mut ShortcutReport, kind: ShortcutFindingKind| {
        if !report.findings.contains(&kind) {
            report.findings.push(kind);
        }
    };
    for line in text.lines().take(MAX_LEAP19_LINES) {
        let mut candidates = chord_candidates(line);
        // The spaced pass would double-count `Ctrl+P`
        // only if it also matched, which it cannot (no
        // standalone '+' word), so both passes are safe.
        candidates.extend(spaced_chord_candidates(line));
        if candidates.is_empty() {
            // Lone named/function key as a whole line or
            // table cell: `F5`, `Escape`.
            let trimmed = line.trim().trim_matches(['|', '`', ' ']);
            if !trimmed.is_empty() && trimmed.chars().count() <= 16 {
                candidates.push(trimmed.to_string());
            }
        }
        for candidate in candidates {
            let (parsed, findings) = parse_chord(&candidate);
            for finding in findings {
                push_finding(&mut report, finding);
            }
            match parsed {
                ChordParse::Chord(chord) => {
                    report.total_chords = report.total_chords.saturating_add(1);
                    *counts.entry(chord.canonical.clone()).or_insert(0) += 1;
                    if report.chords.len() < MAX_SHORTCUT_CHORDS {
                        report.chords.push(chord);
                    }
                }
                ChordParse::ModifierOnly => {
                    report.modifier_only = report.modifier_only.saturating_add(1);
                    push_finding(&mut report, ShortcutFindingKind::ModifierOnly);
                }
                ChordParse::NotAChord => {}
            }
        }
    }
    report.unique_chords = counts.len();
    let mut duplicates: Vec<String> = counts
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(chord, _)| chord)
        .collect();
    duplicates.sort();
    duplicates.truncate(MAX_LEAP19_LISTED);
    if !duplicates.is_empty() {
        push_finding(&mut report, ShortcutFindingKind::DuplicateChord);
    }
    report.duplicates = duplicates;
    report
}

/// Inventory the shortcut chords in text handed in
/// directly. Descriptions are never carried.
pub fn shortcut_report_text(text: &str) -> Result<ShortcutReport, String> {
    check_text(text)?;
    Ok(shortcut_report_unchecked(text))
}

pub fn shortcut_report_entry(entry: &Entry) -> Result<ShortcutReport, String> {
    check_entry(entry)?;
    Ok(shortcut_report_unchecked(&entry.text))
}

/// Canonicalise one chord or space-separated chord
/// sequence (`shift+ctrl+p` -> `Ctrl+Shift+P`,
/// `cmd+k cmd+c` -> `Meta+K Meta+C`).
pub fn canonicalize_shortcut_text(text: &str) -> Result<String, String> {
    check_text(text)?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 {
        return Err("shortcut is empty or too long".into());
    }
    let mut canonical = Vec::new();
    for part in trimmed.split(|c: char| c.is_whitespace() || c == ',') {
        if part.is_empty() {
            continue;
        }
        match parse_chord(part).0 {
            ChordParse::Chord(chord) => canonical.push(chord.canonical),
            _ => return Err("not a recognisable shortcut chord".into()),
        }
        if canonical.len() > 8 {
            return Err("shortcut sequence too long".into());
        }
    }
    if canonical.is_empty() {
        return Err("not a recognisable shortcut chord".into());
    }
    Ok(canonical.join(" "))
}

pub fn shortcut_census_history(history: &History, limit: usize) -> Result<ShortcutCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = ShortcutCensus {
        scanned: entries.len(),
        with_shortcuts: 0,
        total_chords: 0,
        top_chords: Vec::new(),
        hits: Vec::new(),
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut truncated = false;
    for entry in entries {
        let report = shortcut_report_unchecked(&entry.text);
        if report.total_chords == 0 {
            continue;
        }
        census.with_shortcuts = census.with_shortcuts.saturating_add(1);
        census.total_chords = census.total_chords.saturating_add(report.total_chords);
        for chord in &report.chords {
            bump(&mut counts, &chord.canonical, &mut truncated);
        }
        if census.hits.len() < limit {
            census.hits.push(ShortcutHit {
                id: entry.id,
                chords: report.total_chords,
                duplicate_chords: report.duplicates.len(),
            });
        }
    }
    census.top_chords = top_counts(&counts, limit)
        .into_iter()
        .map(|(term, count)| TermCount { term, count })
        .collect();
    Ok(census)
}

pub fn shortcut_summary_lines(report: &ShortcutReport) -> Vec<String> {
    let mut lines = vec![format!(
        "shortcuts: {} chords, {} unique, {} duplicated",
        report.total_chords,
        report.unique_chords,
        report.duplicates.len()
    )];
    for finding in &report.findings {
        lines.push(format!("finding: {}", finding.label()));
    }
    lines
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(20_000);
        history.entries = entries;
        history
    }

    /// Flag-false but secret-looking: only re-detection
    /// can withhold it.
    fn secret_entry(id: u64) -> Entry {
        let mut e = entry(id, SECRET);
        e.sensitive = false;
        assert!(e.is_sensitive());
        e
    }

    // --- Gate / budgets ---

    #[test]
    fn sensitive_refused_everywhere() {
        assert!(regex_report_text(SECRET).is_err());
        assert!(manifest_report_text(SECRET).is_err());
        assert!(ngram_report_text(SECRET, 8).is_err());
        assert!(fence_report_text(SECRET).is_err());
        assert!(shortcut_report_text(SECRET).is_err());
        assert!(canonicalize_shortcut_text(SECRET).is_err());
        let e = secret_entry(1);
        assert!(regex_report_entry(&e).is_err());
        assert!(manifest_report_entry(&e).is_err());
        assert!(ngram_report_entry(&e, 8).is_err());
        assert!(fence_report_entry(&e).is_err());
        assert!(shortcut_report_entry(&e).is_err());
    }

    #[test]
    fn censuses_exclude_sensitive_without_counting() {
        let h = history(vec![
            entry(1, r"^\d{4}-\d{2}$"),
            secret_entry(2),
            entry(3, "the quick brown fox"),
        ]);
        let regex = regex_census_history(&h, 8).unwrap();
        assert_eq!(regex.scanned, 2);
        assert_eq!(regex.with_pattern, 1);
        assert!(regex.hits.iter().all(|hit| hit.id != 2));
        let ngram = ngram_census_history(&h, 8).unwrap();
        assert_eq!(ngram.scanned, 2);
        assert!(ngram.top_terms.iter().all(|t| !t.term.contains("hunter")));
        let manifest = manifest_census_history(&h, 8).unwrap();
        assert_eq!(manifest.scanned, 2);
        let fence = fence_census_history(&h, 8).unwrap();
        assert_eq!(fence.scanned, 2);
        let shortcut = shortcut_census_history(&h, 8).unwrap();
        assert_eq!(shortcut.scanned, 2);
    }

    #[test]
    fn oversize_direct_text_refused_not_truncated() {
        let big = "word ".repeat(MAX_LEAP19_SCAN_BYTES);
        assert!(ngram_report_text(&big, 8).is_err());
        assert!(regex_report_text(&big).is_err());
        assert!(fence_report_text(&big).is_err());
    }

    #[test]
    fn limit_bounds_checked() {
        let h = history(vec![entry(1, "hello world again")]);
        assert!(ngram_census_history(&h, 0).is_err());
        assert!(regex_census_history(&h, MAX_LEAP19_LISTED + 1).is_err());
        assert!(fence_census_history(&h, 0).is_err());
        assert!(shortcut_census_history(&h, 0).is_err());
        assert!(manifest_census_history(&h, 0).is_err());
    }

    #[test]
    fn gated_entries_charge_before_scanning() {
        // Many flag-false secret-looking entries: each is
        // charged before detection, so the census stays
        // bounded and none is ever included unchecked. A
        // small clean entry after them still fits.
        let mut entries: Vec<Entry> = (0..64).map(|i| secret_entry(100 + i)).collect();
        entries.push(entry(1, "clean words here"));
        let h = history(entries);
        let gated = gated_entries(&h);
        assert_eq!(gated.len(), 1);
        assert_eq!(gated[0].id, 1);
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        for text in [
            "((((((((",
            "[a-",
            "\\",
            "{999999999999}",
            "a{2,1}",
            "```rust\nunclosed",
            "~~~~\n~~~~~~",
            "Ctrl+",
            "+++",
            "{\"dependencies\":",
            "[dependencies]\nfoo = {",
            "the the the the",
            "\u{1f600}\u{1f600} words \u{202e} here",
            "a|",
            "(?P<>x)",
            "(?<1bad>x)",
        ] {
            let _ = regex_report_text(text);
            let _ = manifest_report_text(text);
            let _ = ngram_report_text(text, 8);
            let _ = fence_report_text(text);
            let _ = shortcut_report_text(text);
            let _ = canonicalize_shortcut_text(text);
        }
    }

    // --- Regex ---

    #[test]
    fn regex_basic_shape() {
        let report = regex_report_text(r"^([a-z]+)-([a-z]+)$").unwrap();
        assert!(report.is_pattern);
        assert_eq!(report.groups, 2);
        assert_eq!(report.capturing_groups, 2);
        assert_eq!(report.classes, 2);
        assert_eq!(report.anchors, 2);
        assert_eq!(report.verdict, RegexVerdict::Low);
    }

    #[test]
    fn regex_nested_quantifier_is_high_risk() {
        let report = regex_report_text(r"^([a-z]+)+$").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::NestedQuantifier));
        assert_eq!(report.verdict, RegexVerdict::High);
    }

    #[test]
    fn regex_slash_literal_flags() {
        let report = regex_report_text(r"/colou?r/gi").unwrap();
        assert!(report.is_pattern);
        assert_eq!(report.flags, "gi");
        assert_eq!(report.quantifiers, 1);
    }

    #[test]
    fn regex_named_and_noncapturing_groups() {
        let report = regex_report_text(r"(?<y>\d+)-(?:x)").unwrap();
        assert_eq!(report.named_groups, vec!["y".to_string()]);
        assert_eq!(report.capturing_groups, 1);
        assert_eq!(report.noncapturing_groups, 1);
    }

    #[test]
    fn regex_findings_for_broken_patterns() {
        let report = regex_report_text(r"*abc[def").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::DanglingQuantifier));
        assert!(report.findings.contains(&RegexFindingKind::UnclosedClass));
        let report = regex_report_text(r"a**").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::StackedQuantifier));
        let report = regex_report_text(r"a{3,2}").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::InvalidRepeatRange));
        let report = regex_report_text(r"(a||b)").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::EmptyAlternation));
        let report = regex_report_text(r"(abc+").unwrap();
        assert!(report.findings.contains(&RegexFindingKind::UnclosedGroup));
    }

    #[test]
    fn regex_greedy_dot_and_backreference() {
        let report = regex_report_text(r"<(.*)>\1").unwrap();
        assert!(report.findings.contains(&RegexFindingKind::GreedyDotStar));
        assert!(report.findings.contains(&RegexFindingKind::Backreference));
        assert_eq!(report.wildcard_dots, 1);
    }

    #[test]
    fn regex_overlapping_alternation() {
        let report = regex_report_text(r"^(a|ab)+$").unwrap();
        assert!(report
            .findings
            .contains(&RegexFindingKind::OverlappingAlternation));
    }

    #[test]
    fn regex_prose_is_not_a_pattern() {
        let report = regex_report_text("hello world, this is prose (really)").unwrap();
        assert!(!report.is_pattern);
        let report = regex_report_text("line one\nline two with [brackets]").unwrap();
        assert!(!report.is_pattern);
    }

    #[test]
    fn regex_lazy_quantifier_not_stacked() {
        let report = regex_report_text(r"a+?b*?").unwrap();
        assert_eq!(report.lazy_quantifiers, 2);
        assert!(!report
            .findings
            .contains(&RegexFindingKind::StackedQuantifier));
    }

    #[test]
    fn regex_census_counts() {
        let h = history(vec![
            entry(1, r"^([a-z]+)+$"),
            entry(2, r"^\d+$"),
            entry(3, "just some prose here"),
        ]);
        let census = regex_census_history(&h, 8).unwrap();
        assert_eq!(census.with_pattern, 2);
        assert_eq!(census.high_risk, 1);
        assert_eq!(census.hits.len(), 2);
    }

    // --- Manifest ---

    #[test]
    fn manifest_cargo() {
        let text = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n\n[dependencies]\nserde = \"1.0\"\nlocal = { path = \"../local\" }\nwild = \"*\"\n\n[dev-dependencies]\nproptest = \"1\"\n";
        let report = manifest_report_text(text).unwrap();
        assert!(report.is_manifest);
        assert_eq!(report.kind, Some(ManifestKind::Cargo));
        assert_eq!(report.name.as_deref(), Some("demo"));
        assert_eq!(report.version.as_deref(), Some("0.1.0"));
        assert!(report.license_present);
        assert_eq!(report.total_dependencies, 4);
        let serde = &report.dependencies[0];
        assert_eq!(serde.pin, PinKind::Caret); // bare Cargo version
        let local = &report.dependencies[1];
        assert_eq!(local.pin, PinKind::External);
        assert_eq!(local.version_req, None); // target withheld
        assert!(report
            .findings
            .contains(&ManifestFindingKind::WildcardVersion));
        assert!(report
            .findings
            .contains(&ManifestFindingKind::ExternalDependency));
    }

    #[test]
    fn manifest_npm_scripts_names_only() {
        let text = r#"{
          "name": "demo-app",
          "version": "1.2.3",
          "license": "MIT",
          "scripts": { "build": "tsc -p .", "test": "vitest run" },
          "dependencies": { "react": "^18.2.0", "left-pad": "*" },
          "devDependencies": { "typescript": "~5.0.0" }
        }"#;
        let report = manifest_report_text(text).unwrap();
        assert_eq!(report.kind, Some(ManifestKind::NpmPackage));
        assert_eq!(report.total_dependencies, 3);
        assert_eq!(report.script_names.len(), 2);
        assert!(report
            .findings
            .contains(&ManifestFindingKind::ScriptsPresent));
        // Script bodies never appear anywhere.
        let debug = format!("{report:?}");
        assert!(!debug.contains("vitest"));
        assert!(!debug.contains("tsc"));
        let react = report
            .dependencies
            .iter()
            .find(|d| d.name == "react")
            .unwrap();
        assert_eq!(react.pin, PinKind::Caret);
    }

    #[test]
    fn manifest_pip_requirements() {
        let text = "requests==2.31.0\nflask>=2.0\nnumpy\n-r other.txt\n";
        let report = manifest_report_text(text).unwrap();
        assert_eq!(report.kind, Some(ManifestKind::PipRequirements));
        assert_eq!(report.total_dependencies, 3);
        assert_eq!(report.dependencies[0].pin, PinKind::Exact);
        assert_eq!(report.dependencies[1].pin, PinKind::Range);
        assert_eq!(report.dependencies[2].pin, PinKind::Unpinned);
        assert!(report
            .findings
            .contains(&ManifestFindingKind::SourceRedirect));
        assert!(report
            .findings
            .contains(&ManifestFindingKind::UnpinnedDependency));
    }

    #[test]
    fn manifest_go_mod() {
        let text = "module example.com/demo\n\ngo 1.21\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n\tgolang.org/x/text v0.14.0\n)\n\nreplace example.com/old => ../old\n";
        let report = manifest_report_text(text).unwrap();
        assert_eq!(report.kind, Some(ManifestKind::GoMod));
        assert_eq!(report.name.as_deref(), Some("example.com/demo"));
        assert_eq!(report.total_dependencies, 2);
        assert!(report
            .findings
            .contains(&ManifestFindingKind::SourceRedirect));
        let debug = format!("{report:?}");
        assert!(!debug.contains("../old"));
    }

    #[test]
    fn manifest_secret_key_refuses_whole_input() {
        let text = "{\n  \"name\": \"demo\",\n  \"version\": \"1.0.0\",\n  \"_authToken\": \"npm_abc123def456\"\n}";
        assert!(manifest_report_text(text).is_err());
        // A placeholder is documentation, not a secret.
        let ok = "{\n  \"name\": \"demo\",\n  \"version\": \"1.0.0\",\n  \"_authToken\": \"${NPM_TOKEN}\"\n}";
        assert!(manifest_report_text(ok).is_ok());
        // And in a census the secret manifest vanishes
        // without a trace (not even a count).
        let h = history(vec![entry(1, text), entry(2, "plain prose here")]);
        let census = manifest_census_history(&h, 8).unwrap();
        assert_eq!(census.with_manifest, 0);
    }

    #[test]
    fn manifest_duplicate_and_prerelease() {
        let text = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\nfoo = \"1.0.0-beta.1\"\nfoo = \"1.0\"\n";
        let report = manifest_report_text(text).unwrap();
        assert!(report
            .findings
            .contains(&ManifestFindingKind::DuplicateDependency));
        assert!(report
            .findings
            .contains(&ManifestFindingKind::PrereleaseVersion));
    }

    #[test]
    fn manifest_prose_is_not_a_manifest() {
        let report = manifest_report_text("remember to buy milk and eggs").unwrap();
        assert!(!report.is_manifest);
        let report = manifest_report_text("{\"unrelated\": true}").unwrap();
        assert!(!report.is_manifest);
    }

    #[test]
    fn manifest_census_by_kind() {
        let h = history(vec![
            entry(
                1,
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
            ),
            entry(2, "requests==2.31.0\nflask==2.0\nnumpy==1.0\n"),
            entry(3, "prose only, nothing to see"),
        ]);
        let census = manifest_census_history(&h, 8).unwrap();
        assert_eq!(census.with_manifest, 2);
        assert_eq!(census.cargo, 1);
        assert_eq!(census.pip, 1);
        assert_eq!(census.total_dependencies, 4);
    }

    // --- N-gram ---

    #[test]
    fn ngram_counts_and_top() {
        let report = ngram_report_text("the cat sat on the mat the cat slept", 8).unwrap();
        assert_eq!(report.tokens, 9);
        assert_eq!(report.top_terms[0].term, "the");
        assert_eq!(report.top_terms[0].count, 3);
        assert_eq!(report.bigrams[0].phrase, "the cat");
        assert_eq!(report.bigrams[0].count, 2);
        assert!(report.entropy_bits > 0.0);
        assert!(report.type_token_ratio > 0.0 && report.type_token_ratio <= 1.0);
    }

    #[test]
    fn ngram_trigrams() {
        let report = ngram_report_text("a b c a b c a b d", 8).unwrap();
        // Single letters are dropped (min length 2), so
        // use real words for the trigram check.
        assert_eq!(report.tokens, 0);
        let report = ngram_report_text("one two three one two three one two four", 8).unwrap();
        assert_eq!(report.trigrams[0].phrase, "one two three");
        assert_eq!(report.trigrams[0].count, 2);
    }

    #[test]
    fn ngram_continuations() {
        let text = "the cat sat the cat slept the dog barked";
        let next = ngram_continuations_text(text, "the", 8).unwrap();
        assert_eq!(next[0].term, "cat");
        assert_eq!(next[0].count, 2);
        assert!((next[0].probability - 2.0 / 3.0).abs() < 1e-9);
        let next = ngram_continuations_text(text, "the cat", 8).unwrap();
        assert_eq!(next.len(), 2);
        assert!(ngram_continuations_text(text, "one two three", 8).is_err());
        assert!(ngram_continuations_text(text, SECRET, 8).is_err());
    }

    #[test]
    fn ngram_drops_identifier_shaped_tokens() {
        let report = ngram_report_text("call 123456789 or 42 today please", 8).unwrap();
        assert!(report.top_terms.iter().all(|t| t.term != "123456789"));
        assert!(report.top_terms.iter().any(|t| t.term == "call"));
    }

    #[test]
    fn ngram_census_never_crosses_entries() {
        let h = history(vec![entry(1, "alpha beta"), entry(2, "gamma delta")]);
        let census = ngram_census_history(&h, 8).unwrap();
        assert_eq!(census.tokens, 4);
        assert_eq!(census.entries_with_tokens, 2);
        // "beta gamma" would be the cross-boundary bigram.
        assert!(census.bigrams.iter().all(|b| b.phrase != "beta gamma"));
        assert_eq!(census.bigrams.len(), 2);
    }

    #[test]
    fn ngram_deterministic_order() {
        let a = ngram_report_text("bb aa bb aa cc", 8).unwrap();
        let b = ngram_report_text("bb aa bb aa cc", 8).unwrap();
        assert_eq!(a, b);
        // Equal counts sort by term ascending.
        assert_eq!(a.top_terms[0].term, "aa");
        assert_eq!(a.top_terms[1].term, "bb");
    }

    // --- Code fences ---

    #[test]
    fn fence_basic_inventory() {
        let text =
            "intro\n```rust\nfn main() {}\n\nlet x = 1;\n```\nmid\n```js\nconsole.log(1)\n```\n";
        let report = fence_report_text(text).unwrap();
        assert_eq!(report.total_blocks, 2);
        assert_eq!(report.closed_blocks, 2);
        assert_eq!(report.unclosed_blocks, 0);
        assert_eq!(report.blocks[0].language.as_deref(), Some("rust"));
        assert_eq!(report.blocks[0].code_lines, 3);
        assert_eq!(report.blocks[0].blank_lines, 1);
        // Alias folds js -> javascript.
        assert_eq!(report.blocks[1].language.as_deref(), Some("javascript"));
        assert_eq!(report.languages.len(), 2);
        // Code content never appears.
        let debug = format!("{report:?}");
        assert!(!debug.contains("console"));
        assert!(!debug.contains("main"));
    }

    #[test]
    fn fence_unclosed_and_tilde() {
        let text = "~~~python\nprint(1)\n";
        let report = fence_report_text(text).unwrap();
        assert_eq!(report.total_blocks, 1);
        assert_eq!(report.unclosed_blocks, 1);
        assert_eq!(report.blocks[0].kind, FenceKind::Tilde);
        assert_eq!(report.blocks[0].language.as_deref(), Some("python"));
    }

    #[test]
    fn fence_longer_close_and_inner() {
        // A four-backtick fence can contain three-backtick
        // lines; they are inner fence lines, not closers.
        let text = "````markdown\n```rust\ncode\n```\n````\n";
        let report = fence_report_text(text).unwrap();
        assert_eq!(report.total_blocks, 1);
        assert_eq!(report.closed_blocks, 1);
        assert_eq!(report.blocks[0].code_lines, 3);
        assert_eq!(report.inner_fence_lines, 2);
    }

    #[test]
    fn fence_no_language_and_attributes() {
        let text = "```\nplain\n```\n```rust linenums title=demo\ncode\n```\n";
        let report = fence_report_text(text).unwrap();
        assert_eq!(report.unknown_language_blocks, 1);
        assert_eq!(report.blocks[1].info_attributes, 2);
        assert_eq!(report.blocks[1].language.as_deref(), Some("rust"));
    }

    #[test]
    fn fence_indented_is_not_a_fence() {
        let text = "    ```rust\n    code\n";
        let report = fence_report_text(text).unwrap();
        assert_eq!(report.total_blocks, 0);
    }

    #[test]
    fn fence_census_languages() {
        let h = history(vec![
            entry(1, "```rust\ncode\n```\n```rs\nmore\n```\n"),
            entry(2, "```python\ncode\n"),
            entry(3, "no fences here"),
        ]);
        let census = fence_census_history(&h, 8).unwrap();
        assert_eq!(census.with_fences, 2);
        assert_eq!(census.total_blocks, 3);
        assert_eq!(census.unclosed_blocks, 1);
        assert_eq!(census.languages[0].language, "rust");
        assert_eq!(census.languages[0].blocks, 2);
    }

    // --- Shortcuts ---

    #[test]
    fn shortcut_inventory_and_duplicates() {
        let text = "Ctrl+Shift+P — command palette\nctrl+shift+p — again\nAlt+F4 — close\n";
        let report = shortcut_report_text(text).unwrap();
        assert_eq!(report.total_chords, 3);
        assert_eq!(report.unique_chords, 2);
        assert_eq!(report.duplicates, vec!["Ctrl+Shift+P".to_string()]);
        assert!(report
            .findings
            .contains(&ShortcutFindingKind::DuplicateChord));
    }

    #[test]
    fn shortcut_canonicalisation() {
        assert_eq!(
            canonicalize_shortcut_text("shift+ctrl+p").unwrap(),
            "Ctrl+Shift+P"
        );
        assert_eq!(
            canonicalize_shortcut_text("cmd+k cmd+c").unwrap(),
            "Meta+K Meta+C"
        );
        assert_eq!(
            canonicalize_shortcut_text("ctrl+opt+del").unwrap(),
            "Ctrl+Alt+Delete"
        );
        assert_eq!(canonicalize_shortcut_text("F5").unwrap(), "F5");
        assert!(canonicalize_shortcut_text("banana").is_err());
        assert!(canonicalize_shortcut_text("Ctrl+").is_err());
    }

    #[test]
    fn shortcut_spaced_form() {
        let report = shortcut_report_text("press Ctrl + Shift + P to open").unwrap();
        assert_eq!(report.total_chords, 1);
        assert_eq!(report.chords[0].canonical, "Ctrl+Shift+P");
    }

    #[test]
    fn shortcut_findings() {
        let report = shortcut_report_text("Cmd+K\nShift+1\nCtrl+Control+K\nCtrl+Shift\n").unwrap();
        assert!(report
            .findings
            .contains(&ShortcutFindingKind::PlatformSpecific));
        assert!(report
            .findings
            .contains(&ShortcutFindingKind::ShiftSymbolAmbiguity));
        assert!(report
            .findings
            .contains(&ShortcutFindingKind::RepeatedModifier));
        assert!(report.findings.contains(&ShortcutFindingKind::ModifierOnly));
        assert_eq!(report.modifier_only, 1);
    }

    #[test]
    fn shortcut_prose_not_chords() {
        let report = shortcut_report_text("the cat sat on the mat\nhello world again").unwrap();
        assert_eq!(report.total_chords, 0);
    }

    #[test]
    fn shortcut_census_top() {
        let h = history(vec![
            entry(1, "Ctrl+C copy\nCtrl+V paste"),
            entry(2, "Ctrl+C again"),
            entry(3, "nothing here"),
        ]);
        let census = shortcut_census_history(&h, 8).unwrap();
        assert_eq!(census.with_shortcuts, 2);
        assert_eq!(census.total_chords, 3);
        assert_eq!(census.top_chords[0].term, "Ctrl+C");
        assert_eq!(census.top_chords[0].count, 2);
    }

    #[test]
    fn summary_lines_render() {
        let regex = regex_report_text(r"^\d+$").unwrap();
        assert!(regex_summary_lines(&regex)[0].contains("regex"));
        let manifest = manifest_report_text("requests==2.0\nflask==2.0\nnumpy==1.0\n").unwrap();
        assert!(manifest_summary_lines(&manifest)[0].contains("requirements"));
        let ngram = ngram_report_text("one two three", 4).unwrap();
        assert!(ngram_summary_lines(&ngram)[0].contains("ngrams"));
        let fence = fence_report_text("```rust\ncode\n```").unwrap();
        assert!(fence_summary_lines(&fence)[0].contains("fences"));
        let shortcut = shortcut_report_text("Ctrl+P").unwrap();
        assert!(shortcut_summary_lines(&shortcut)[0].contains("shortcuts"));
    }
}
