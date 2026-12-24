//! Leap-16 depth: six subsystems earlier leaps did not grow.
//!
//! The obvious candidates were already taken — snippets with
//! tabstops/mirrors/transforms/choices (`snippets.rs`,
//! `snippet_regex.rs`), multi-cursor editing (`multicursor.rs`,
//! `multi_plan.rs`), indent/bracket folding (`folding.rs`),
//! bracket colouring and diagnosis (`guides.rs`, `brackets.rs`),
//! Markdown/CSV tables (`analysis.rs`, `table.rs`,
//! `table_ops.rs`) and the readability suite (`analysis.rs`:
//! Flesch, Flesch-Kincaid, Gunning Fog, SMOG, Coleman-Liau,
//! ARI). What the crate did not have, and what this module adds
//! as pure logic:
//!
//! 1. **Code metrics** — per-function cyclomatic complexity
//!    (lexical decision points, strings/comments excluded),
//!    nesting depth, parameter counts, comment ratio, Halstead
//!    volume/difficulty/effort and a maintainability index.
//!    Function extents are found heuristically (brace blocks for
//!    C-family/Rust/Go/JS, indentation for Python `def`); this
//!    is a reporting heuristic, not a parser, and says so.
//! 2. **Clone detection** — duplicated-block finding over
//!    whitespace-normalised, non-trivial lines: rolling windows
//!    hashed with FNV-1a, verified by exact comparison (a hash
//!    collision can never fabricate a clone), extended to
//!    maximal blocks, with a duplication percentage.
//! 3. **`.gitignore` engine** — full pattern semantics:
//!    negation, directory-only patterns, anchoring, `**`
//!    (leading/trailing/middle), `*`/`?`/character classes,
//!    escaped `#`/`!`/trailing spaces, last-match-wins, and
//!    git's rule that a file cannot be re-included once a
//!    parent directory is excluded. Decisions can be explained
//!    (which rule, which line) and a path list audited.
//! 4. **SemVer + ranges** — strict SemVer 2.0.0 parsing and
//!    precedence (build metadata ignored for ordering), bumps,
//!    and npm-style ranges: exact, `^`, `~`, comparison
//!    operators, hyphen ranges, `||` unions, x-ranges, and the
//!    prerelease gating rule (a prerelease only satisfies a
//!    comparator set that mentions a prerelease of the same
//!    `[major, minor, patch]`).
//! 5. **CSS selector specificity** — (id, class, type) triples
//!    with the modern rules: `:is()`/`:not()`/`:has()` take
//!    their most specific argument, `:where()` contributes
//!    zero, `:nth-*(… of S)` adds the most specific selector
//!    in `S`, legacy single-colon pseudo-elements count as
//!    types, namespaces and attribute selectors are handled,
//!    and a per-part breakdown explains the score.
//! 6. **Cron expressions** — five-field parsing (lists, ranges,
//!    steps, month/weekday names, `@daily`-style aliases),
//!    Vixie day-of-month/day-of-week OR semantics, a
//!    human-readable description, matching, and next-occurrence
//!    computation in UTC with field-wise jumping (no
//!    minute-by-minute scan) and proleptic Gregorian date
//!    conversion. Impossible schedules (February 30th) return
//!    `None` instead of searching forever.
//!
//! Hostile-input rules, matching the rest of the crate: every
//! scan, rule set, result list and search is capped and the
//! truncation is flagged, never silent; arithmetic hostile
//! input can inflate (version components, date conversion,
//! window extension) is checked or saturating; offsets and
//! slicing are char-boundary safe; and no input — huge,
//! multibyte, deeply nested, `u64::MAX` version numbers,
//! February 30th — can panic.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

/// Cap on bytes one Leap-16 text scan (metrics, clones,
/// gitignore) will examine. Beyond it the scan works on a
/// char-boundary-safe prefix and reports `truncated`.
pub const MAX_LEAP16_BYTES: usize = 2 * 1024 * 1024;
/// Cap on lines one scan will examine.
pub const MAX_LEAP16_LINES: usize = 100_000;
/// Cap on functions reported by [`code_metrics`].
pub const MAX_METRIC_FUNCTIONS: usize = 2_048;
/// Cap on clone groups reported by [`find_clones`].
pub const MAX_CLONE_GROUPS: usize = 200;
/// Cap on occurrences kept per clone group.
pub const MAX_CLONE_OCCURRENCES: usize = 256;
/// Cap on gitignore rules kept.
pub const MAX_IGNORE_RULES: usize = 4_096;
/// Cap on one gitignore pattern, in bytes.
pub const MAX_IGNORE_PATTERN_BYTES: usize = 1_024;
/// Cap on paths one gitignore audit will decide.
pub const MAX_IGNORE_AUDIT_PATHS: usize = 4_096;
/// Cap on path segments one gitignore decision will walk
/// (proof17: uncapped depth was quadratic and recursed per
/// segment, overflowing the stack). Past it the decision
/// fails closed (`ignored`, `truncated`).
pub const MAX_IGNORE_PATH_SEGMENTS: usize = 512;
/// Work budget (segment-DP cells) for one gitignore
/// decision; past it the decision fails closed.
pub const MAX_IGNORE_WORK: u64 = 2_000_000;
/// Aggregate work budget for one `audit` call (proof18:
/// the per-decision budget reset per path).
pub const MAX_IGNORE_AUDIT_WORK: u64 = 8_000_000;
/// Cap on one version / range string, in bytes.
pub const MAX_VERSION_BYTES: usize = 1_024;
/// Cap on comparator sets (`||` branches) in one range.
pub const MAX_RANGE_SETS: usize = 64;
/// Cap on comparators in one comparator set.
pub const MAX_RANGE_COMPARATORS: usize = 64;
/// Cap on one CSS selector, in bytes.
pub const MAX_SELECTOR_BYTES: usize = 8_192;
/// Deepest functional-pseudo-class nesting (`:is(:is(…))`).
pub const MAX_SELECTOR_DEPTH: usize = 16;
/// Cap on one cron expression, in bytes.
pub const MAX_CRON_BYTES: usize = 512;
/// Most next-occurrences one call will compute.
pub const MAX_CRON_NEXT: usize = 100;

/// The char-boundary-safe prefix of `text` within the byte cap,
/// plus whether anything was cut.
fn capped_prefix(text: &str) -> (&str, bool) {
    if text.len() <= MAX_LEAP16_BYTES {
        return (text, false);
    }
    let mut end = MAX_LEAP16_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// Lines of the capped prefix (no line terminators), at most
/// [`MAX_LEAP16_LINES`], plus the truncation flag. A trailing
/// newline does not invent a final empty line, matching how
/// editors count lines; an empty text has zero lines.
fn capped_lines(text: &str) -> (Vec<&str>, bool) {
    let (prefix, mut truncated) = capped_prefix(text);
    if prefix.is_empty() {
        return (Vec::new(), truncated);
    }
    let mut lines: Vec<&str> = Vec::new();
    for line in prefix.split('\n') {
        if lines.len() >= MAX_LEAP16_LINES {
            truncated = true;
            break;
        }
        lines.push(line.strip_suffix('\r').unwrap_or(line));
    }
    // `split` yields a trailing "" for a final newline; that is
    // the start of a line the file does not contain.
    if prefix.ends_with('\n') && lines.last() == Some(&"") {
        lines.pop();
    }
    (lines, truncated)
}

/// FNV-1a 64-bit, the crate's usual fingerprint hash.
fn fnv1a(bytes: &[u8], mut hash: u64) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

// ---------------------------------------------------------------------
// 1. Code metrics
// ---------------------------------------------------------------------

/// Metrics for one heuristically-found function.
#[derive(Clone, Debug, PartialEq)]
pub struct FunctionMetric {
    pub name: String,
    /// 1-based first line (the signature line).
    pub start_line: usize,
    /// 1-based last line of the body (inclusive).
    pub end_line: usize,
    /// Lines spanned, signature through closing line.
    pub lines: usize,
    pub code_lines: usize,
    pub comment_lines: usize,
    pub blank_lines: usize,
    /// 1 + decision points in the body (nested functions'
    /// decisions are counted in the outer function too — this
    /// is a lexical heuristic, documented as such).
    pub cyclomatic: usize,
    /// Deepest bracket nesting inside the body.
    pub max_nesting: usize,
    /// Declared parameter count (0 when unparseable).
    pub params: usize,
}

/// Halstead measures over the whole text's stripped code.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Halstead {
    pub distinct_operators: usize,
    pub distinct_operands: usize,
    pub total_operators: usize,
    pub total_operands: usize,
    /// distinct operators + distinct operands.
    pub vocabulary: usize,
    /// total operators + total operands.
    pub length: usize,
    /// length * log2(vocabulary); 0 when vocabulary < 2.
    pub volume: f64,
    /// (distinct_operators / 2) * (total_operands /
    /// distinct_operands); 0 when there are no operands.
    pub difficulty: f64,
    /// difficulty * volume.
    pub effort: f64,
}

/// Whole-text code metrics.
#[derive(Clone, Debug, PartialEq)]
pub struct CodeMetrics {
    pub lines: usize,
    pub code_lines: usize,
    pub comment_lines: usize,
    pub blank_lines: usize,
    /// comment_lines / (code_lines + comment_lines); 0 when
    /// both are 0.
    pub comment_ratio: f64,
    pub functions: Vec<FunctionMetric>,
    /// Sum of per-function cyclomatic complexity; when no
    /// function was found, 1 + the whole text's decision
    /// points (module-level code still has a complexity).
    pub total_cyclomatic: usize,
    pub max_cyclomatic: usize,
    pub mean_cyclomatic: f64,
    /// Deepest bracket nesting anywhere in the text.
    pub max_nesting: usize,
    pub halstead: Halstead,
    /// 0..=100, the common normalised form:
    /// `max(0, (171 - 5.2 ln V - 0.23 CC - 16.2 ln LOC) * 100 / 171)`
    /// with V = Halstead volume, CC = total cyclomatic,
    /// LOC = code lines. 100 for empty/trivial input.
    pub maintainability_index: f64,
    pub truncated: bool,
}

impl CodeMetrics {
    /// Counts-only summary, safe for audit logs (no text).
    pub fn summary(&self) -> String {
        format!(
            "{} lines ({} code, {} comment, {} blank), {} functions, cyclomatic total {} max {}, nesting {}, MI {:.1}{}",
            self.lines,
            self.code_lines,
            self.comment_lines,
            self.blank_lines,
            self.functions.len(),
            self.total_cyclomatic,
            self.max_cyclomatic,
            self.max_nesting,
            self.maintainability_index,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// One line after lexical stripping: code with string contents
/// and comments removed, plus how the line classified.
struct StrippedLine {
    code: String,
    has_code: bool,
    has_comment: bool,
}

/// Strip `//`, `#` (only when it starts the trimmed line or
/// follows whitespace — `a#b` in Rust/C is not a comment, but
/// `#` in a URL fragment inside a string is already inside a
/// string), `/* … */` block comments, and the contents of
/// `"…"`, `` `…` `` and Python triple-quoted strings. Single
/// quotes are *not* string delimiters: Rust lifetimes (`'a`)
/// and apostrophes would otherwise eat the rest of the line.
/// Honest scope: regex literals and raw strings can fool this.
fn strip_lines(lines: &[&str]) -> Vec<StrippedLine> {
    let mut out: Vec<StrippedLine> = Vec::with_capacity(lines.len());
    let mut in_block_comment = false;
    let mut in_triple: Option<&'static str> = None;
    for line in lines {
        let mut code = String::new();
        // Tracked incrementally: `code.trim().is_empty()` per
        // `#` rescanned a long indent for every attribute
        // flood element (proof18, quadratic).
        let mut code_has_non_ws = false;
        let mut has_comment = in_block_comment || in_triple.is_some();
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            if in_block_comment {
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(q) = in_triple {
                let qc = q.chars().next().unwrap_or('"');
                if chars[i] == qc && chars.get(i + 1) == Some(&qc) && chars.get(i + 2) == Some(&qc)
                {
                    in_triple = None;
                    i += 3;
                } else {
                    i += 1;
                }
                continue;
            }
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            // Triple-quoted string openers (Python).
            if (c == '"' || c == '\'') && next == Some(c) && chars.get(i + 2) == Some(&c) {
                // `'''`/`"""`: contents are string (often a
                // docstring); count the line as comment-ish
                // only if nothing else is code — handled by
                // has_code staying false for the contents.
                in_triple = Some(if c == '"' { "\"\"\"" } else { "'''" });
                has_comment = true;
                i += 3;
                continue;
            }
            if c == '/' && next == Some('/') {
                has_comment = true;
                break;
            }
            if c == '/' && next == Some('*') {
                has_comment = true;
                in_block_comment = true;
                i += 2;
                continue;
            }
            if c == '#' && (!code_has_non_ws || code.ends_with(|ch: char| ch.is_whitespace())) {
                // `#` comment (Python/shell/YAML/TOML) or a Rust
                // attribute `#[derive]` — attributes are code.
                if next == Some('[') || next == Some('!') {
                    code.push(c);
                    code_has_non_ws = true;
                    i += 1;
                    continue;
                }
                has_comment = true;
                break;
            }
            if c == '"' || c == '`' {
                // String literal: keep the delimiters (so token
                // shapes survive) but drop the contents, so a
                // keyword inside a string is never a decision.
                code.push(c);
                code_has_non_ws = true;
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' && c == '"' {
                        i = (i + 2).min(chars.len());
                        continue;
                    }
                    if chars[i] == c {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                code.push(c);
                continue;
            }
            code.push(c);
            code_has_non_ws |= !c.is_whitespace();
            i += 1;
        }
        let has_code = code_has_non_ws;
        out.push(StrippedLine {
            code,
            has_code,
            has_comment,
        });
    }
    out
}

/// Decision-point keywords (word-boundary matched on stripped
/// code). `match`/`switch` themselves are not counted — their
/// arms/cases are (`case`, `=>` is too overloaded with
/// closures, so match arms are counted via `=>` only in lines
/// that also look like arms… simpler and documented: `=>` is
/// not counted; `case`/`when` cover C/Java/Kotlin/Scala).
const DECISION_KEYWORDS: &[&str] = &[
    "if", "elif", "for", "while", "case", "catch", "when", "and", "or",
];

/// Count decision points in one stripped line: keywords above,
/// `&&`, `||`, and ternary `?` when it is not `?.`/`??`
/// (null-coalescing/optional-chaining are decisions too, but
/// counting them *and* the `?` would double-count; they count
/// once each via their own check).
fn decision_points(code: &str) -> usize {
    let mut count = 0usize;
    let bytes = code.as_bytes();
    // proof17: rescanning the suffix for ':' per bare '?'
    // was quadratic on one long line. A bare '?' counts
    // only when a ':' follows it on the line, i.e. when it
    // sits before the last colon.
    let last_colon = bytes.iter().rposition(|&b| b == b':');
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'&' && bytes.get(i + 1) == Some(&b'&') {
            count += 1;
            i += 2;
            continue;
        }
        if b == b'|' && bytes.get(i + 1) == Some(&b'|') {
            count += 1;
            i += 2;
            continue;
        }
        if b == b'?' {
            // `?.` optional chain, `??` null-coalescing, bare
            // `?` ternary / Rust try-operator. Try-operator is
            // not a branch in the source; it is followed by
            // `;`, `)`, `,`, `.` or whitespace+operator, while
            // a ternary `?` is followed by an expression and a
            // matching `:` later on the line. Heuristic: count
            // `?.`/`??` always; count bare `?` only when a `:`
            // follows on the same line.
            match bytes.get(i + 1) {
                Some(b'.') => {
                    count += 1;
                    i += 2;
                }
                Some(b'?') => {
                    count += 1;
                    i += 2;
                }
                _ => {
                    if last_colon.is_some_and(|c| c > i) {
                        count += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &code[start..i];
            if DECISION_KEYWORDS.contains(&word) {
                count += 1;
            }
            continue;
        }
        i += 1;
    }
    count
}

/// Bracket depth delta of a stripped line (`{}`, `[]`, `()`
/// all count; only `{}` drive function extents, all three
/// drive nesting).
fn bracket_deltas(code: &str) -> (i64, i64) {
    let mut braces: i64 = 0;
    let mut all: i64 = 0;
    for c in code.chars() {
        match c {
            '{' => {
                braces += 1;
                all += 1;
            }
            '}' => {
                braces -= 1;
                all -= 1;
            }
            '(' | '[' => all += 1,
            ')' | ']' => all -= 1,
            _ => {}
        }
    }
    (braces, all)
}

/// Leading indentation width in columns (tab = 4).
fn indent_width(line: &str) -> usize {
    let mut width = 0usize;
    for c in line.chars() {
        match c {
            ' ' => width += 1,
            '\t' => width += 4,
            _ => break,
        }
    }
    width
}

/// If `code` (stripped) declares a function, return
/// `(name, params, is_python_def)`. Recognises Rust `fn`,
/// Python `def`, JS/TS `function` and `const name = (…) =>`,
/// Go `func` (with receiver), and the C/Java/C# shape
/// `modifiers type name(params) {`. Control-flow lines
/// (`if (…) {`) are refused by name.
fn function_declaration(code: &str) -> Option<(String, usize, bool)> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Split into word-ish tokens, keeping `(` attached info.
    let words: Vec<&str> = trimmed
        .split(|c: char| c.is_whitespace() || c == '(')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return None;
    }
    let params_of = |code: &str| -> usize {
        if code.contains("(void)") {
            return 0;
        }
        // Count top-level commas inside the first paren group.
        let Some(open) = code.find('(') else {
            return 0;
        };
        let mut depth = 0i64;
        let mut commas = 0usize;
        let mut any = false;
        for c in code[open..].chars() {
            match c {
                '(' | '[' | '<' => depth += 1,
                ')' | ']' | '>' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                ',' if depth == 1 => commas += 1,
                c if depth >= 1 && !c.is_whitespace() => any = true,
                _ => {}
            }
        }
        if any {
            commas + 1
        } else {
            0
        }
    };
    let clean_name = |w: &str| -> String {
        w.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_'))
            .to_string()
    };
    // Keyword-led declarations, allowing leading modifiers.
    for (idx, w) in words.iter().enumerate() {
        match *w {
            "fn" | "def" | "function" => {
                let name = words.get(idx + 1).map(|s| clean_name(s))?;
                if name.is_empty() {
                    return None;
                }
                return Some((name, params_of(code), *w == "def"));
            }
            "func" => {
                // Go: `func name(` or `func (recv) name(`.
                let rest = &trimmed[trimmed.find("func")? + 4..];
                let rest = rest.trim_start();
                let name = if rest.starts_with('(') {
                    let close = rest.find(')')?;
                    rest[close + 1..]
                        .trim_start()
                        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("")
                        .to_string()
                } else {
                    rest.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("")
                        .to_string()
                };
                if name.is_empty() {
                    return None;
                }
                return Some((name, params_of(code), false));
            }
            _ => {}
        }
        // Only scan the modifier prefix; a `fn` deep inside a
        // line is a closure/type, not a declaration.
        if idx >= 6 {
            break;
        }
    }
    // JS/TS arrow: `const name = (args) => {` / `name = args =>`.
    if trimmed.contains("=>") {
        if let Some(eq) = trimmed.find('=') {
            let lhs = trimmed[..eq].trim();
            let name = lhs
                .split_whitespace()
                .last()
                .map(clean_name)
                .unwrap_or_default();
            let declarators = ["const", "let", "var", "export"];
            if !name.is_empty()
                && lhs
                    .split_whitespace()
                    .all(|w| declarators.contains(&w) || clean_name(w) == name)
            {
                return Some((name, params_of(code), false));
            }
        }
    }
    // C/Java/C# shape: `type name(params)` ending with `{` or
    // with the brace on a following line (caller checks), and
    // at least two words before the paren (a bare call
    // `foo(x) {` is not a declaration).
    if let Some(open) = trimmed.find('(') {
        let before = trimmed[..open].trim();
        let parts: Vec<&str> = before.split_whitespace().collect();
        if parts.len() >= 2 {
            let name = clean_name(parts[parts.len() - 1]);
            const NOT_FUNCTIONS: &[&str] = &[
                "if",
                "for",
                "while",
                "switch",
                "catch",
                "return",
                "sizeof",
                "match",
                "else",
                "do",
                "new",
                "throw",
                "case",
                "synchronized",
            ];
            let type_word = parts[parts.len() - 2];
            if !name.is_empty()
                && !NOT_FUNCTIONS.contains(&name.as_str())
                && !type_word.ends_with(['=', '+', '-', '*', '/', '%', '.', ','])
                && !trimmed.ends_with(';')
                && (trimmed.contains('{') || trimmed.ends_with(')'))
            {
                return Some((name, params_of(code), false));
            }
        }
    }
    None
}

/// Halstead operator keywords.
const OPERATOR_KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "return",
    "match",
    "switch",
    "case",
    "break",
    "continue",
    "new",
    "delete",
    "typeof",
    "instanceof",
    "in",
    "of",
    "yield",
    "await",
    "throw",
    "try",
    "catch",
    "finally",
    "and",
    "or",
    "not",
    "is",
    "as",
];

/// Tokenise stripped code into Halstead operators/operands.
fn halstead(stripped: &[StrippedLine]) -> Halstead {
    const MULTI_OPS: &[&str] = &[
        "...", "===", "!==", "**=", "//=", "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "+=",
        "-=", "*=", "/=", "%=", "->", "=>", "::", "++", "--", "<<", ">>", "**", "??", "?.", "..",
        ":=", "&=", "|=", "^=",
    ];
    let mut operators: HashMap<String, usize> = HashMap::new();
    let mut operands: HashMap<String, usize> = HashMap::new();
    let mut total_operators = 0usize;
    let mut total_operands = 0usize;
    for line in stripped {
        let code = &line.code;
        let bytes = code.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
                let start = i;
                while i < bytes.len() {
                    let c = code[i..].chars().next().unwrap_or(' ');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                if i == start {
                    // A multibyte symbol (arrow, combining
                    // mark, …) that is not alphanumeric: skip
                    // one scalar. Without this the scan would
                    // not advance.
                    i += code[i..].chars().next().map_or(1, |c| c.len_utf8());
                    continue;
                }
                let word = &code[start..i];
                if OPERATOR_KEYWORDS.contains(&word) {
                    *operators.entry(word.to_string()).or_insert(0) += 1;
                    total_operators += 1;
                } else {
                    *operands.entry(word.to_string()).or_insert(0) += 1;
                    total_operands += 1;
                }
                continue;
            }
            if b.is_ascii_digit() {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
                {
                    i += 1;
                }
                *operands.entry(code[start..i].to_string()).or_insert(0) += 1;
                total_operands += 1;
                continue;
            }
            if b == b'"' || b == b'`' {
                // Stripped string literal: one operand.
                *operands.entry("\"\"".to_string()).or_insert(0) += 1;
                total_operands += 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b {
                    i += 1;
                }
                i = (i + 1).min(bytes.len());
                continue;
            }
            let rest = &code[i..];
            if let Some(op) = MULTI_OPS.iter().find(|op| rest.starts_with(**op)) {
                *operators.entry((*op).to_string()).or_insert(0) += 1;
                total_operators += 1;
                i += op.len();
                continue;
            }
            if b"+-*/%=<>!&|^~?:.,;()[]{}".contains(&b) {
                *operators.entry((b as char).to_string()).or_insert(0) += 1;
                total_operators += 1;
                i += 1;
                continue;
            }
            i += 1;
        }
    }
    let distinct_operators = operators.len();
    let distinct_operands = operands.len();
    let vocabulary = distinct_operators + distinct_operands;
    let length = total_operators + total_operands;
    let volume = if vocabulary >= 2 {
        length as f64 * (vocabulary as f64).log2()
    } else {
        0.0
    };
    let difficulty = if distinct_operands > 0 {
        (distinct_operators as f64 / 2.0) * (total_operands as f64 / distinct_operands as f64)
    } else {
        0.0
    };
    Halstead {
        distinct_operators,
        distinct_operands,
        total_operators,
        total_operands,
        vocabulary,
        length,
        volume,
        difficulty,
        effort: difficulty * volume,
    }
}

/// Compute code metrics for `text`. Pure and capped; see the
/// module docs for the heuristic scope.
pub fn code_metrics(text: &str) -> CodeMetrics {
    let (lines, truncated) = capped_lines(text);
    let stripped = strip_lines(&lines);
    let mut code_lines = 0usize;
    let mut comment_lines = 0usize;
    let mut blank_lines = 0usize;
    for line in &stripped {
        if line.has_code {
            code_lines += 1;
        } else if line.has_comment {
            comment_lines += 1;
        } else {
            blank_lines += 1;
        }
    }
    // Per-line decision points and nesting profile.
    let decisions: Vec<usize> = stripped.iter().map(|l| decision_points(&l.code)).collect();
    let mut depth: i64 = 0;
    let mut max_nesting = 0usize;
    let mut line_max_depth: Vec<usize> = Vec::with_capacity(stripped.len());
    for line in &stripped {
        // Peak within the line: openers before closers.
        let mut peak = depth;
        let mut cur = depth;
        for c in line.code.chars() {
            match c {
                '{' | '(' | '[' => {
                    cur += 1;
                    peak = peak.max(cur);
                }
                '}' | ')' | ']' => cur -= 1,
                _ => {}
            }
        }
        depth = cur;
        max_nesting = max_nesting.max(peak.max(0) as usize);
        line_max_depth.push(peak.max(0) as usize);
    }
    // Functions and their extents. Proof19: every nested
    // function re-scanned its whole extent (brace deltas,
    // `;` search, indent widths, aggregate loop), so
    // 2,048 nested functions over ~66k lines was
    // quadratic. Precompute per-line arrays, prefix sums,
    // a next-less-or-equal indent stack (Python extents)
    // and segment trees (brace-depth first-return and
    // range-max nesting) so each function is O(log n).
    let n = stripped.len();
    let indents: Vec<usize> = lines.iter().map(|l| indent_width(l)).collect();
    let nonempty: Vec<bool> = stripped.iter().map(|l| !l.code.trim().is_empty()).collect();
    // prev_nonempty[i]: largest nonempty index <= i.
    let mut prev_nonempty: Vec<Option<usize>> = Vec::with_capacity(n);
    let mut last_nonempty: Option<usize> = None;
    for i in 0..n {
        if nonempty[i] {
            last_nonempty = Some(i);
        }
        prev_nonempty.push(last_nonempty);
    }
    // next_le[i]: first j > i, nonempty, indent[j] <= indent[i].
    let mut next_le: Vec<Option<usize>> = vec![None; n];
    let mut stack: Vec<usize> = Vec::new();
    for i in (0..n).rev() {
        // Blank lines neither answer nor disturb the stack:
        // letting a shallow blank pop deeper entries made a
        // nested def's extent swallow its sibling def.
        if !nonempty[i] {
            continue;
        }
        while let Some(&top) = stack.last() {
            if indents[top] <= indents[i] {
                break;
            }
            stack.pop();
        }
        next_le[i] = stack.last().copied();
        stack.push(i);
    }
    // Brace deltas and their prefix sums.
    let mut brace_prefix: Vec<i64> = Vec::with_capacity(n + 1);
    brace_prefix.push(0);
    let mut has_brace: Vec<bool> = Vec::with_capacity(n);
    let mut has_semi: Vec<bool> = Vec::with_capacity(n);
    for line in &stripped {
        let (delta, _) = bracket_deltas(&line.code);
        brace_prefix.push(brace_prefix.last().copied().unwrap_or(0) + delta);
        has_brace.push(line.code.contains('{'));
        has_semi.push(line.code.contains(';'));
    }
    // Iterative segment tree over brace_prefix for
    // first-position-with-value <= threshold searches.
    let seg_size = (n + 1).next_power_of_two().max(1);
    let mut seg_min = vec![i64::MAX; 2 * seg_size];
    seg_min[seg_size..seg_size + n + 1].copy_from_slice(&brace_prefix);
    for i in (1..seg_size).rev() {
        seg_min[i] = seg_min[2 * i].min(seg_min[2 * i + 1]);
    }
    // First index >= from with brace_prefix[index] <=
    // threshold. A plain descent preferring the left child
    // is wrong when `from` falls inside that child: its
    // minimum may come from a position before `from`, and
    // the descent then lands before the search start
    // (proof19 nested functions reported end_line 15).
    // Prune segments that end at/before `from` or whose
    // minimum exceeds the threshold; depth is O(log n).
    fn first_prefix_le(
        seg_min: &[i64],
        node: usize,
        lo: usize,
        hi: usize,
        from: usize,
        threshold: i64,
        n: usize,
    ) -> Option<usize> {
        if hi <= from || lo > n || seg_min[node] > threshold {
            return None;
        }
        if hi - lo == 1 {
            return Some(lo);
        }
        let mid = (lo + hi) / 2;
        first_prefix_le(seg_min, 2 * node, lo, mid, from, threshold, n)
            .or_else(|| first_prefix_le(seg_min, 2 * node + 1, mid, hi, from, threshold, n))
    }
    let first_prefix_le = |from: usize, threshold: i64| -> Option<usize> {
        if from > n {
            return None;
        }
        first_prefix_le(&seg_min, 1, 0, seg_size, from, threshold, n)
    };
    // Prefix sums for per-function aggregates.
    let mut pref_code = vec![0usize; n + 1];
    let mut pref_comment = vec![0usize; n + 1];
    let mut pref_blank = vec![0usize; n + 1];
    let mut pref_decisions = vec![0usize; n + 1];
    for i in 0..n {
        pref_code[i + 1] = pref_code[i] + usize::from(stripped[i].has_code);
        pref_comment[i + 1] =
            pref_comment[i] + usize::from(!stripped[i].has_code && stripped[i].has_comment);
        pref_blank[i + 1] =
            pref_blank[i] + usize::from(!stripped[i].has_code && !stripped[i].has_comment);
        pref_decisions[i + 1] = pref_decisions[i] + decisions[i];
    }
    // Segment tree for range-max line_max_depth.
    let mut seg_max = vec![0usize; 2 * seg_size];
    seg_max[seg_size..seg_size + n].copy_from_slice(&line_max_depth);
    for i in (1..seg_size).rev() {
        seg_max[i] = seg_max[2 * i].max(seg_max[2 * i + 1]);
    }
    let range_max_depth = |lo: usize, hi: usize| -> usize {
        // Inclusive range max.
        let (mut l, mut r) = (lo + seg_size, hi + seg_size);
        let mut best = 0usize;
        while l <= r {
            if l % 2 == 1 {
                best = best.max(seg_max[l]);
                l += 1;
            }
            if r % 2 == 0 {
                best = best.max(seg_max[r]);
                r = r.saturating_sub(1);
            }
            l /= 2;
            r /= 2;
        }
        best
    };
    let mut functions: Vec<FunctionMetric> = Vec::new();
    let mut idx = 0usize;
    while idx < n && functions.len() < MAX_METRIC_FUNCTIONS {
        let Some((name, params, is_python)) = function_declaration(&stripped[idx].code) else {
            idx += 1;
            continue;
        };
        let end = if is_python {
            match next_le[idx] {
                Some(break_j) if break_j > idx + 1 => {
                    prev_nonempty[break_j - 1].unwrap_or(idx).max(idx)
                }
                Some(_) => idx,
                None => prev_nonempty[n - 1].unwrap_or(idx).max(idx),
            }
        } else {
            // Brace extent: opening brace within the next
            // few lines (signature wrapping); a `;` first
            // means a declaration without a body.
            let window_end = (idx + 8).min(n - 1);
            let mut seen_open = false;
            let mut end = idx;
            let mut declaration = false;
            let mut j = idx;
            while j <= window_end {
                let delta = brace_prefix[j + 1] - brace_prefix[j];
                if !seen_open && has_semi[j] && delta <= 0 {
                    end = idx;
                    declaration = true;
                    break;
                }
                if delta > 0 || has_brace[j] {
                    seen_open = true;
                }
                end = j;
                if seen_open && brace_prefix[j + 1] <= brace_prefix[idx] {
                    break;
                }
                j += 1;
            }
            if !declaration && seen_open && brace_prefix[end + 1] > brace_prefix[idx] {
                // Still open past the window: first line
                // where cumulative depth returns to start.
                end = match first_prefix_le(end + 2, brace_prefix[idx]) {
                    Some(p) => p - 1,
                    None => n - 1,
                };
            }
            end
        };
        let hi = end.min(n.saturating_sub(1));
        let fc = pref_code[hi + 1] - pref_code[idx];
        let fcomment = pref_comment[hi + 1] - pref_comment[idx];
        let fblank = pref_blank[hi + 1] - pref_blank[idx];
        let fdecisions = pref_decisions[hi + 1] - pref_decisions[idx];
        let fnesting = range_max_depth(idx, hi);
        functions.push(FunctionMetric {
            name,
            start_line: idx + 1,
            end_line: end + 1,
            lines: end + 1 - idx,
            code_lines: fc,
            comment_lines: fcomment,
            blank_lines: fblank,
            cyclomatic: 1 + fdecisions,
            max_nesting: fnesting,
            params,
        });
        idx += 1;
    }
    // Function cap (proof20): totals over a capped subset
    // reported truncated=false. One more declaration past
    // the cap marks the report truncated.
    let truncated = truncated
        || (functions.len() >= MAX_METRIC_FUNCTIONS
            && (idx..n).any(|i| function_declaration(&stripped[i].code).is_some()));
    let total_decisions: usize = decisions.iter().sum();
    let (total_cyclomatic, max_cyclomatic, mean_cyclomatic) = if functions.is_empty() {
        let total = 1 + total_decisions;
        (total, total, total as f64)
    } else {
        let total: usize = functions.iter().map(|f| f.cyclomatic).sum();
        let max = functions.iter().map(|f| f.cyclomatic).max().unwrap_or(0);
        (total, max, total as f64 / functions.len() as f64)
    };
    let halstead = halstead(&stripped);
    let maintainability_index = if code_lines == 0 {
        100.0
    } else {
        let volume = halstead.volume.max(1.0);
        let raw = 171.0
            - 5.2 * volume.ln()
            - 0.23 * total_cyclomatic as f64
            - 16.2 * (code_lines as f64).ln();
        (raw * 100.0 / 171.0).clamp(0.0, 100.0)
    };
    let comment_ratio = if code_lines + comment_lines > 0 {
        comment_lines as f64 / (code_lines + comment_lines) as f64
    } else {
        0.0
    };
    CodeMetrics {
        lines: lines.len(),
        code_lines,
        comment_lines,
        blank_lines,
        comment_ratio,
        functions,
        total_cyclomatic,
        max_cyclomatic,
        mean_cyclomatic,
        max_nesting,
        halstead,
        maintainability_index,
        truncated,
    }
}

// ---------------------------------------------------------------------
// 2. Clone detection
// ---------------------------------------------------------------------

/// Options for [`find_clones`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneOptions {
    /// Minimum duplicated block length, in considered lines
    /// (clamped to 3..=200).
    pub window_lines: usize,
}

impl Default for CloneOptions {
    fn default() -> Self {
        CloneOptions { window_lines: 6 }
    }
}

/// One occurrence of a duplicated block (1-based, inclusive,
/// in original line numbers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneOccurrence {
    pub start_line: usize,
    pub end_line: usize,
}

/// A maximal duplicated block and where it occurs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneGroup {
    /// Block length in considered (non-trivial) lines.
    pub lines: usize,
    pub occurrences: Vec<CloneOccurrence>,
    /// First normalised line of the block, truncated — enough
    /// to recognise it, never the whole block.
    pub preview: String,
}

impl CloneGroup {
    /// Lines this group duplicates beyond the first copy.
    pub fn duplicated_lines(&self) -> usize {
        self.lines
            .saturating_mul(self.occurrences.len().saturating_sub(1))
    }
}

/// Result of [`find_clones`].
#[derive(Clone, Debug, PartialEq)]
pub struct CloneReport {
    pub total_lines: usize,
    /// Lines that took part (non-blank, containing an
    /// alphanumeric — pure-brace/blank lines cannot form a
    /// clone on their own).
    pub considered_lines: usize,
    /// Considered lines covered by at least one occurrence of
    /// a reported group (union, so overlaps count once).
    pub duplicated_lines: usize,
    /// duplicated / considered * 100; 0 when nothing considered.
    pub duplication_percent: f64,
    /// Sorted by duplicated lines, descending.
    pub groups: Vec<CloneGroup>,
    pub truncated: bool,
}

impl CloneReport {
    /// Counts-only summary, safe for audit logs.
    pub fn summary(&self) -> String {
        format!(
            "{} lines, {} considered, {} clone groups, {:.1}% duplicated{}",
            self.total_lines,
            self.considered_lines,
            self.groups.len(),
            self.duplication_percent,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Normalise a line for clone comparison: collapse whitespace
/// runs to one space, trim. Case and punctuation stay — this
/// is exact-clone (Type-1) detection modulo layout.
fn normalise_clone_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut last_space = true; // also trims the left edge
    for c in line.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(c);
            last_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Find duplicated blocks of at least `options.window_lines`
/// considered lines. Blocks are extended to maximal length;
/// occurrences of one group never overlap each other.
pub fn find_clones(text: &str, options: CloneOptions) -> CloneReport {
    let window = options.window_lines.clamp(3, 200);
    let (lines, mut truncated) = capped_lines(text);
    // (original 0-based line, normalised text) for lines that
    // can take part in a clone.
    let mut considered: Vec<(usize, String)> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let norm = normalise_clone_line(line);
        if norm.chars().any(|c| c.is_alphanumeric()) {
            considered.push((i, norm));
        }
    }
    let n = considered.len();
    let mut groups: Vec<CloneGroup> = Vec::new();
    let mut covered: Vec<bool> = vec![false; n];
    if n >= window {
        // Rolling hash of each window; buckets are verified by
        // exact comparison before anything is reported.
        let line_hash: Vec<u64> = considered
            .iter()
            .map(|(_, s)| fnv1a(s.as_bytes(), 0xcbf2_9ce4_8422_2325))
            .collect();
        let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
        for start in 0..=n - window {
            let mut hash = 0xcbf2_9ce4_8422_2325u64;
            for k in start..start + window {
                hash = fnv1a(&line_hash[k].to_le_bytes(), hash);
            }
            buckets.entry(hash).or_default().push(start);
        }
        // Deterministic processing order: by first occurrence.
        let mut bucket_list: Vec<Vec<usize>> =
            buckets.into_values().filter(|v| v.len() >= 2).collect();
        bucket_list.sort_by_key(|v| v[0]);
        for bucket in bucket_list {
            // Partition by exact window equality (collision
            // safety): each position joins the first partition
            // whose representative window equals its own.
            let mut partitions: Vec<Vec<usize>> = Vec::new();
            for pos in bucket {
                let mut placed = false;
                for part in partitions.iter_mut() {
                    let rep = part[0];
                    if (0..window).all(|k| considered[rep + k].1 == considered[pos + k].1) {
                        part.push(pos);
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    partitions.push(vec![pos]);
                }
            }
            for part in partitions {
                if part.len() < 2 {
                    continue;
                }
                // Maximality on the left: if every occurrence
                // is preceded by the same considered line, this
                // window is the tail of a longer block that
                // starts earlier and will be (or was) reported.
                if part.iter().all(|&p| p > 0)
                    && part
                        .iter()
                        .all(|&p| considered[p - 1].1 == considered[part[0] - 1].1)
                {
                    continue;
                }
                // Extend to maximal length.
                let mut len = window;
                while part.iter().all(|&p| p + len < n)
                    && part
                        .iter()
                        .all(|&p| considered[p + len].1 == considered[part[0] + len].1)
                {
                    len += 1;
                }
                // Occurrences must not overlap each other
                // (periodic text would otherwise self-clone).
                let mut occurrences: Vec<CloneOccurrence> = Vec::new();
                let mut kept_starts: Vec<usize> = Vec::new();
                let mut next_free = 0usize;
                for &p in &part {
                    if p < next_free {
                        continue;
                    }
                    if occurrences.len() >= MAX_CLONE_OCCURRENCES {
                        truncated = true;
                        break;
                    }
                    next_free = p + len;
                    kept_starts.push(p);
                    occurrences.push(CloneOccurrence {
                        start_line: considered[p].0 + 1,
                        end_line: considered[p + len - 1].0 + 1,
                    });
                }
                if occurrences.len() < 2 {
                    continue;
                }
                for &p in &kept_starts {
                    for slot in covered.iter_mut().skip(p).take(len) {
                        *slot = true;
                    }
                }
                let preview_full = &considered[part[0]].1;
                let preview: String = preview_full.chars().take(80).collect();
                groups.push(CloneGroup {
                    lines: len,
                    occurrences,
                    preview,
                });
                if groups.len() >= MAX_CLONE_GROUPS {
                    truncated = true;
                    break;
                }
            }
            if groups.len() >= MAX_CLONE_GROUPS {
                break;
            }
        }
    }
    groups.sort_by(|a, b| {
        b.duplicated_lines()
            .cmp(&a.duplicated_lines())
            .then_with(|| {
                a.occurrences[0]
                    .start_line
                    .cmp(&b.occurrences[0].start_line)
            })
    });
    let duplicated_lines = covered.iter().filter(|&&c| c).count();
    let duplication_percent = if n > 0 {
        duplicated_lines as f64 * 100.0 / n as f64
    } else {
        0.0
    };
    CloneReport {
        total_lines: lines.len(),
        considered_lines: n,
        duplicated_lines,
        duplication_percent,
        groups,
        truncated,
    }
}

// ---------------------------------------------------------------------
// 3. .gitignore engine
// ---------------------------------------------------------------------

/// One parsed gitignore rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoreRule {
    /// 1-based line in the source text.
    pub line: usize,
    /// The pattern as written (trimmed of the negation and
    /// directory markers it also carries as flags).
    pub pattern: String,
    pub negated: bool,
    pub dir_only: bool,
    /// Anchored to the gitignore's directory (contains a slash
    /// at the start or middle); unanchored patterns match the
    /// basename at any depth.
    pub anchored: bool,
    /// Pattern split into path segments.
    segments: Vec<String>,
}

/// A parsed `.gitignore` file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IgnoreSet {
    pub rules: Vec<IgnoreRule>,
    /// `(line, reason)` for lines that could not be used.
    pub diagnostics: Vec<(usize, String)>,
    pub truncated: bool,
}

/// The decision for one path, with its explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoreDecision {
    pub path: String,
    pub is_dir: bool,
    pub ignored: bool,
    /// 1-based source line of the deciding rule, if any.
    pub rule_line: Option<usize>,
    /// The deciding rule's pattern as written, if any.
    pub rule_pattern: Option<String>,
    /// True when the deciding rule was a negation.
    pub negated: bool,
    /// True when the path is ignored only because a parent
    /// directory is excluded (git cannot re-include below an
    /// excluded directory).
    pub via_parent: bool,
    /// True when the path/work caps stopped evaluation and
    /// the decision failed closed (proof17).
    pub truncated: bool,
}

/// Audit of a path list against an [`IgnoreSet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoreAudit {
    pub total: usize,
    pub ignored: usize,
    pub allowed: usize,
    pub decisions: Vec<IgnoreDecision>,
    pub truncated: bool,
}

impl IgnoreAudit {
    /// Counts-only summary, safe for audit logs (no paths).
    pub fn summary(&self) -> String {
        format!(
            "{} paths, {} ignored, {} allowed{}",
            self.total,
            self.ignored,
            self.allowed,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Parse `.gitignore` text. Blank lines and `#` comments are
/// skipped; `\#`, `\!` and `\ ` escapes are honoured; trailing
/// spaces are stripped unless escaped.
pub fn parse_gitignore(text: &str) -> IgnoreSet {
    let (lines, mut truncated) = capped_lines(text);
    let mut set = IgnoreSet {
        truncated,
        ..IgnoreSet::default()
    };
    for (i, raw) in lines.iter().enumerate() {
        let line_no = i + 1;
        // Strip unescaped trailing spaces.
        let mut line = *raw;
        loop {
            if let Some(stripped) = line.strip_suffix(' ') {
                if stripped.ends_with('\\') && !stripped.ends_with("\\\\") {
                    break;
                }
                line = stripped;
            } else {
                break;
            }
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let _ = rest;
            continue;
        }
        let mut pattern = line.to_string();
        if let Some(rest) = pattern.strip_prefix("\\#") {
            pattern = format!("#{rest}");
        }
        let mut negated = false;
        if let Some(rest) = pattern.strip_prefix("\\!") {
            pattern = format!("!{rest}");
        } else if let Some(rest) = pattern.strip_prefix('!') {
            negated = true;
            pattern = rest.to_string();
        }
        // Unescape escaped trailing spaces now that trimming
        // is done.
        pattern = pattern.replace("\\ ", " ");
        if pattern.is_empty() {
            set.diagnostics.push((line_no, "empty pattern".to_string()));
            continue;
        }
        if pattern.len() > MAX_IGNORE_PATTERN_BYTES {
            set.diagnostics.push((
                line_no,
                format!("pattern over {MAX_IGNORE_PATTERN_BYTES} bytes"),
            ));
            continue;
        }
        if set.rules.len() >= MAX_IGNORE_RULES {
            truncated = true;
            set.truncated = true;
            break;
        }
        let dir_only = pattern.ends_with('/');
        let body = pattern.trim_end_matches('/');
        if body.is_empty() {
            set.diagnostics
                .push((line_no, "pattern is only slashes".to_string()));
            continue;
        }
        let anchored = body.contains('/');
        let body = body.strip_prefix('/').unwrap_or(body);
        let segments: Vec<String> = body
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        if segments.is_empty() {
            set.diagnostics.push((line_no, "empty pattern".to_string()));
            continue;
        }
        // A `**` that is not a whole segment is just two
        // stars to git; segment globbing already treats it so.
        set.rules.push(IgnoreRule {
            line: line_no,
            pattern: pattern.clone(),
            negated,
            dir_only,
            anchored,
            segments,
        });
    }
    set.truncated = truncated;
    set
}

/// One token of a path-segment glob.
#[derive(Clone, Debug, PartialEq, Eq)]
enum GlobToken {
    Literal(char),
    Star,
    Question,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        singles: Vec<char>,
    },
}

/// Tokenise one segment glob. An unterminated `[` is a literal
/// `[` (fnmatch behaviour), never an error.
fn glob_tokens(segment: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = segment.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                tokens.push(GlobToken::Star);
                i += 1;
            }
            '?' => {
                tokens.push(GlobToken::Question);
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                tokens.push(GlobToken::Literal(chars[i + 1]));
                i += 2;
            }
            '[' => {
                let mut j = i + 1;
                let mut negated = false;
                if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
                    negated = true;
                    j += 1;
                }
                let mut ranges = Vec::new();
                let mut singles = Vec::new();
                // A `]` immediately after `[`/`[!` is literal.
                if j < chars.len() && chars[j] == ']' {
                    singles.push(']');
                    j += 1;
                }
                let mut closed = false;
                while j < chars.len() {
                    if chars[j] == ']' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    let lo = if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 1;
                        chars[j]
                    } else {
                        chars[j]
                    };
                    if j + 2 < chars.len() && chars[j + 1] == '-' && chars[j + 2] != ']' {
                        let hi = chars[j + 2];
                        ranges.push((lo.min(hi), lo.max(hi)));
                        j += 3;
                    } else {
                        singles.push(lo);
                        j += 1;
                    }
                }
                if closed {
                    tokens.push(GlobToken::Class {
                        negated,
                        ranges,
                        singles,
                    });
                    i = j;
                } else {
                    tokens.push(GlobToken::Literal('['));
                    i += 1;
                }
            }
            c => {
                tokens.push(GlobToken::Literal(c));
                i += 1;
            }
        }
    }
    tokens
}

/// Match one path segment against one glob segment. DP over
/// (token, char) so star-heavy hostile patterns stay
/// polynomial; `*`/`?`/classes never match `/` (segments
/// contain none by construction).
fn segment_matches(pattern: &str, text: &str, budget: &mut u64) -> Option<bool> {
    let tokens = glob_tokens(pattern);
    let chars: Vec<char> = text.chars().collect();
    // Charge DP cells before running them (proof17: rules
    // x tokens x chars escaped every cap). A class token
    // weighs its singles+ranges (proof21: it counted once
    // but every cell scanned all of them).
    let weight: u64 = tokens
        .iter()
        .map(|tok| match tok {
            GlobToken::Class {
                ranges, singles, ..
            } => 1 + (ranges.len() + singles.len()) as u64,
            _ => 1,
        })
        .sum();
    let cells = weight.saturating_mul(chars.len() as u64 + 1);
    if cells > *budget {
        return None;
    }
    *budget -= cells;
    // dp[t] = tokens[..t] matches chars[..c] for current c.
    let mut dp: Vec<bool> = vec![false; tokens.len() + 1];
    dp[0] = true;
    for (t, tok) in tokens.iter().enumerate() {
        if *tok == GlobToken::Star {
            dp[t + 1] = dp[t];
        }
    }
    for &ch in &chars {
        let mut next = vec![false; tokens.len() + 1];
        for (t, tok) in tokens.iter().enumerate() {
            if !dp[t] && !(matches!(tok, GlobToken::Star) && next[t]) {
                // Star can also consume from the state reached
                // by consuming earlier chars in this round.
                if !(matches!(tok, GlobToken::Star) && dp[t + 1]) {
                    continue;
                }
            }
            let consumes = match tok {
                GlobToken::Star => true,
                GlobToken::Question => true,
                GlobToken::Literal(c) => *c == ch,
                GlobToken::Class {
                    negated,
                    ranges,
                    singles,
                } => {
                    let inside = singles.contains(&ch)
                        || ranges.iter().any(|(lo, hi)| *lo <= ch && ch <= *hi);
                    inside != *negated
                }
            };
            if consumes {
                if matches!(tok, GlobToken::Star) {
                    next[t + 1] = true;
                    // Staying in the star is implicit: dp for
                    // the next char recomputes from next[].
                    next[t] = next[t] || dp[t];
                } else {
                    next[t + 1] = true;
                }
            }
        }
        // Epsilon closure for trailing stars in this round:
        // a star matches empty, so reachability propagates.
        for t in 0..tokens.len() {
            if next[t] && tokens[t] == GlobToken::Star {
                next[t + 1] = true;
            }
        }
        dp = next;
    }
    Some(dp[tokens.len()])
}

/// Match pattern segments against path segments, with `**`
/// (a whole segment) matching zero or more path segments.
/// Memoised recursion; segment counts are capped by the
/// pattern/path caps, so the table stays small.
fn segments_match(pattern: &[String], path: &[&str], budget: &mut u64) -> Option<bool> {
    fn go(
        pattern: &[String],
        path: &[&str],
        trailing_globstar: bool,
        memo: &mut HashMap<(usize, usize), bool>,
        budget: &mut u64,
    ) -> Option<bool> {
        if pattern.is_empty() {
            return Some(path.is_empty());
        }
        let key = (pattern.len(), path.len());
        if let Some(&hit) = memo.get(&key) {
            return Some(hit);
        }
        let result = if pattern[0] == "**" {
            if pattern.len() == 1 && trailing_globstar {
                // `abc/**` matches everything *inside* abc,
                // not abc itself.
                !path.is_empty()
            } else {
                // Zero segments, or consume one and stay.
                if go(&pattern[1..], path, trailing_globstar, memo, budget)? {
                    true
                } else {
                    !path.is_empty() && go(pattern, &path[1..], trailing_globstar, memo, budget)?
                }
            }
        } else if path.is_empty() {
            false
        } else {
            segment_matches(&pattern[0], path[0], budget)?
                && go(&pattern[1..], &path[1..], trailing_globstar, memo, budget)?
        };
        memo.insert(key, result);
        Some(result)
    }
    let trailing_globstar = pattern.len() > 1 && pattern[pattern.len() - 1] == "**";
    go(
        pattern,
        path,
        trailing_globstar,
        &mut HashMap::new(),
        budget,
    )
}

/// Normalise a query path into segments: `\` becomes `/`,
/// leading `./` and `/` are dropped, `.` and empty components
/// are dropped, `..` is kept literally (it matches nothing a
/// sane pattern names, which is the safe answer).
fn path_segments(path: &str) -> Vec<String> {
    // Early cap (proof20: replace+collect materialised
    // millions of segment Strings before the segment cap
    // was checked). One past the cap is enough for the
    // caller to fail closed.
    let mut out: Vec<String> = Vec::new();
    for part in path.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        out.push(part.to_string());
        if out.len() > MAX_IGNORE_PATH_SEGMENTS {
            break;
        }
    }
    out
}

impl IgnoreRule {
    /// Does this rule match exactly this path (not a parent)?
    fn matches_path(&self, segments: &[String], is_dir: bool, budget: &mut u64) -> Option<bool> {
        if self.dir_only && !is_dir {
            return Some(false);
        }
        if segments.is_empty() {
            return Some(false);
        }
        if self.anchored {
            let path: Vec<&str> = segments.iter().map(|s| s.as_str()).collect();
            segments_match(&self.segments, &path, budget)
        } else {
            // Single segment, matched against the basename.
            // (An unanchored pattern has exactly one segment:
            // any slash would have anchored it.)
            segment_matches(&self.segments[0], &segments[segments.len() - 1], budget)
        }
    }
}

impl IgnoreSet {
    /// Decide one path, honouring last-match-wins and git's
    /// no-re-include-below-an-excluded-directory rule.
    pub fn explain(&self, path: &str, is_dir: bool) -> IgnoreDecision {
        let mut budget = MAX_IGNORE_WORK;
        self.explain_budgeted(path, is_dir, &mut budget)
    }

    fn explain_budgeted(&self, path: &str, is_dir: bool, budget: &mut u64) -> IgnoreDecision {
        let segments = path_segments(path);
        let mut decision = IgnoreDecision {
            // Echo bounded (proof20: a multi-MB path was
            // cloned into every decision).
            path: {
                let mut end = path.len().min(8_192);
                while end > 0 && !path.is_char_boundary(end) {
                    end -= 1;
                }
                path[..end].to_string()
            },
            is_dir,
            ignored: false,
            rule_line: None,
            rule_pattern: None,
            negated: false,
            via_parent: false,
            truncated: false,
        };
        if segments.is_empty() {
            return decision;
        }
        if segments.len() > MAX_IGNORE_PATH_SEGMENTS {
            // Fail closed: never silently drop trailing
            // segments (that could flip ignored to allowed).
            decision.ignored = true;
            decision.truncated = true;
            return decision;
        }
        // Walk prefixes: every proper prefix is a directory.
        // If a prefix ends up ignored, everything below it is
        // ignored too, whatever later negations say about the
        // file itself.
        for depth in 1..=segments.len() {
            let prefix = &segments[..depth];
            let prefix_is_dir = depth < segments.len() || is_dir;
            let mut last: Option<&IgnoreRule> = None;
            for rule in &self.rules {
                match rule.matches_path(prefix, prefix_is_dir, budget) {
                    Some(true) => last = Some(rule),
                    Some(false) => {}
                    None => {
                        decision.ignored = true;
                        decision.truncated = true;
                        return decision;
                    }
                }
            }
            if let Some(rule) = last {
                decision.ignored = !rule.negated;
                decision.rule_line = Some(rule.line);
                decision.rule_pattern = Some(rule.pattern.clone());
                decision.negated = rule.negated;
                decision.via_parent = depth < segments.len();
                if decision.ignored && depth < segments.len() {
                    return decision;
                }
            } else if depth == segments.len() {
                // No rule speaks about the path itself; any
                // parent decision recorded above was "allowed"
                // (an ignored parent would have returned).
                decision.ignored = false;
                decision.via_parent = false;
            }
        }
        decision
    }

    /// Convenience: is this path ignored?
    pub fn is_ignored(&self, path: &str, is_dir: bool) -> bool {
        self.explain(path, is_dir).ignored
    }

    /// Decide a list of `(path, is_dir)` pairs, capped.
    pub fn audit(&self, paths: &[(&str, bool)]) -> IgnoreAudit {
        let mut truncated = paths.len() > MAX_IGNORE_AUDIT_PATHS;
        // One shared budget across the audit (proof18);
        // decisions past it fail closed as ignored+truncated,
        // and any truncated decision truncates the audit.
        let mut shared = MAX_IGNORE_AUDIT_WORK;
        let decisions: Vec<IgnoreDecision> = paths
            .iter()
            .take(MAX_IGNORE_AUDIT_PATHS)
            .map(|(p, d)| {
                let cap = shared.min(MAX_IGNORE_WORK);
                let mut budget = cap;
                let decision = self.explain_budgeted(p, *d, &mut budget);
                shared -= cap - budget;
                if decision.truncated {
                    truncated = true;
                }
                decision
            })
            .collect();
        let ignored = decisions.iter().filter(|d| d.ignored).count();
        IgnoreAudit {
            total: decisions.len(),
            ignored,
            allowed: decisions.len() - ignored,
            decisions,
            truncated,
        }
    }
}

// ---------------------------------------------------------------------
// 4. SemVer + ranges
// ---------------------------------------------------------------------

/// One prerelease identifier: numeric identifiers compare
/// numerically and sort before alphanumeric ones (SemVer
/// §11.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreId {
    Num(u64),
    Str(String),
}

/// A SemVer 2.0.0 version. Equality and ordering are by
/// *precedence*: build metadata is preserved for display but
/// ignored for `==`/`Ord`, per spec §10–11.
#[derive(Clone, Debug)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PreId>,
    pub build: String,
}

impl Version {
    pub fn new(major: u64, minor: u64, patch: u64) -> Version {
        Version {
            major,
            minor,
            patch,
            prerelease: Vec::new(),
            build: String::new(),
        }
    }

    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// The `[major, minor, patch]` triple (prerelease gating
    /// in ranges compares triples).
    pub fn triple(&self) -> (u64, u64, u64) {
        (self.major, self.minor, self.patch)
    }

    /// Bump one component, clearing prerelease/build.
    /// `Prerelease` on a release version starts `…-0`; on a
    /// prerelease it increments the last numeric identifier
    /// (or appends `.0` when there is none), npm-style.
    /// Checked arithmetic: bumping `u64::MAX` is an error,
    /// never a wrap.
    pub fn bump(&self, kind: BumpKind) -> Result<Version, String> {
        let mut v = self.clone();
        v.build.clear();
        match kind {
            BumpKind::Major => {
                v.major = v.major.checked_add(1).ok_or("major version overflow")?;
                v.minor = 0;
                v.patch = 0;
                v.prerelease.clear();
            }
            BumpKind::Minor => {
                v.minor = v.minor.checked_add(1).ok_or("minor version overflow")?;
                v.patch = 0;
                v.prerelease.clear();
            }
            BumpKind::Patch => {
                v.patch = v.patch.checked_add(1).ok_or("patch version overflow")?;
                v.prerelease.clear();
            }
            BumpKind::Prerelease => {
                if v.prerelease.is_empty() {
                    v.patch = v.patch.checked_add(1).ok_or("patch version overflow")?;
                    v.prerelease = vec![PreId::Num(0)];
                } else if let Some(pos) = v
                    .prerelease
                    .iter()
                    .rposition(|p| matches!(p, PreId::Num(_)))
                {
                    if let PreId::Num(n) = &mut v.prerelease[pos] {
                        *n = n.checked_add(1).ok_or("prerelease overflow")?;
                    }
                } else {
                    v.prerelease.push(PreId::Num(0));
                }
            }
        }
        Ok(v)
    }

    /// Does this version satisfy `range`?
    pub fn satisfies(&self, range: &VersionRange) -> bool {
        range.satisfies(self)
    }
}

/// Which component [`Version::bump`] increments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BumpKind {
    Major,
    Minor,
    Patch,
    Prerelease,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            write!(f, "-")?;
            for (i, id) in self.prerelease.iter().enumerate() {
                if i > 0 {
                    write!(f, ".")?;
                }
                match id {
                    PreId::Num(n) => write!(f, "{n}")?,
                    PreId::Str(s) => write!(f, "{s}")?,
                }
            }
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build)?;
        }
        Ok(())
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Version {}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.triple().cmp(&other.triple()).then_with(|| {
            match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release outranks its prereleases.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                        let ord = match (a, b) {
                            (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
                            (PreId::Num(_), PreId::Str(_)) => Ordering::Less,
                            (PreId::Str(_), PreId::Num(_)) => Ordering::Greater,
                            (PreId::Str(x), PreId::Str(y)) => x.cmp(y),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    // Shorter prerelease list sorts first when
                    // it is a prefix of the longer.
                    self.prerelease.len().cmp(&other.prerelease.len())
                }
            }
        })
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse one numeric component: digits only, no leading zeros
/// (except `0` itself), checked against `u64` overflow.
fn parse_version_number(s: &str, what: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {what}: {s:?}"));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(format!("{what} has a leading zero: {s:?}"));
    }
    s.parse::<u64>()
        .map_err(|_| format!("{what} overflows u64: {s:?}"))
}

/// Validate a dot-separated identifier list (prerelease or
/// build): `[0-9A-Za-z-]` identifiers, none empty. Numeric
/// prerelease identifiers additionally forbid leading zeros.
fn parse_identifiers(s: &str, prerelease: bool) -> Result<Vec<PreId>, String> {
    if s.is_empty() {
        return Err("empty identifier list".to_string());
    }
    let mut out = Vec::new();
    for part in s.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!("invalid identifier: {part:?}"));
        }
        if part.bytes().all(|b| b.is_ascii_digit()) {
            if prerelease {
                out.push(PreId::Num(parse_version_number(part, "prerelease")?));
            } else {
                // Build identifiers keep their text (leading
                // zeros are legal there).
                out.push(PreId::Str(part.to_string()));
            }
        } else {
            out.push(PreId::Str(part.to_string()));
        }
        if out.len() > 64 {
            return Err("too many identifiers".to_string());
        }
    }
    Ok(out)
}

/// Parse a strict SemVer 2.0.0 version. A leading `v` is
/// accepted (`v1.2.3`, as tags are written); everything else
/// is spec-strict.
pub fn parse_version(input: &str) -> Result<Version, String> {
    let s = input.trim();
    if s.len() > MAX_VERSION_BYTES {
        return Err(format!("version over {MAX_VERSION_BYTES} bytes"));
    }
    let s = s.strip_prefix('v').unwrap_or(s);
    let (core_pre, build) = match s.split_once('+') {
        Some((head, tail)) => {
            // Validate build identifiers, keep the text.
            parse_identifiers(tail, false)?;
            (head, tail.to_string())
        }
        None => (s, String::new()),
    };
    let (core, prerelease) = match core_pre.split_once('-') {
        Some((head, tail)) => (head, parse_identifiers(tail, true)?),
        None => (core_pre, Vec::new()),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("version core must be major.minor.patch: {input:?}"));
    }
    Ok(Version {
        major: parse_version_number(parts[0], "major")?,
        minor: parse_version_number(parts[1], "minor")?,
        patch: parse_version_number(parts[2], "patch")?,
        prerelease,
        build,
    })
}

/// Comparison operator of one range comparator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

impl CmpOp {
    fn test(&self, ord: Ordering) -> bool {
        match self {
            CmpOp::Eq => ord == Ordering::Equal,
            CmpOp::Gt => ord == Ordering::Greater,
            CmpOp::Ge => ord != Ordering::Less,
            CmpOp::Lt => ord == Ordering::Less,
            CmpOp::Le => ord != Ordering::Greater,
        }
    }
    fn symbol(&self) -> &'static str {
        match self {
            CmpOp::Eq => "=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
        }
    }
}

/// One comparator inside a range set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparator {
    pub op: CmpOp,
    pub version: Version,
}

/// An npm-style version range: a union (`||`) of comparator
/// sets, each set a conjunction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRange {
    pub sets: Vec<Vec<Comparator>>,
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, set) in self.sets.iter().enumerate() {
            if i > 0 {
                write!(f, " || ")?;
            }
            if set.is_empty() {
                write!(f, "*")?;
            }
            for (j, c) in set.iter().enumerate() {
                if j > 0 {
                    write!(f, " ")?;
                }
                write!(f, "{}{}", c.op.symbol(), c.version)?;
            }
        }
        Ok(())
    }
}

impl VersionRange {
    /// npm prerelease gating: within one set, a version with
    /// a prerelease tag only satisfies if some comparator in
    /// the set has the same triple *and* a prerelease tag.
    pub fn satisfies(&self, version: &Version) -> bool {
        self.sets.iter().any(|set| {
            if version.is_prerelease()
                && !set
                    .iter()
                    .any(|c| c.version.is_prerelease() && c.version.triple() == version.triple())
            {
                return false;
            }
            set.iter().all(|c| c.op.test(version.cmp(&c.version)))
        })
    }
}

/// A possibly-partial version from a range: `1`, `1.2`,
/// `1.2.x`, with optional prerelease (only on a full triple).
struct Partial {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    prerelease: Vec<PreId>,
}

fn parse_partial(s: &str) -> Result<Partial, String> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let (core_pre, _build) = match s.split_once('+') {
        Some((head, tail)) => {
            parse_identifiers(tail, false)?;
            (head, tail)
        }
        None => (s, ""),
    };
    let (core, prerelease) = match core_pre.split_once('-') {
        Some((head, tail)) => (head, parse_identifiers(tail, true)?),
        None => (core_pre, Vec::new()),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 3 {
        return Err(format!("too many version components: {s:?}"));
    }
    let mut nums: [Option<u64>; 3] = [None, None, None];
    let mut seen_wild = false;
    for (i, part) in parts.iter().enumerate() {
        if matches!(*part, "x" | "X" | "*") {
            seen_wild = true;
            nums[i] = None;
        } else {
            if seen_wild {
                return Err(format!("numeric component after wildcard: {s:?}"));
            }
            nums[i] = Some(parse_version_number(part, "version component")?);
        }
    }
    if !prerelease.is_empty() && nums.iter().any(|n| n.is_none()) {
        return Err("prerelease needs a full major.minor.patch".to_string());
    }
    Ok(Partial {
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
        prerelease,
    })
}

impl Partial {
    /// Fill missing components with 0.
    fn floor(&self) -> Version {
        Version {
            major: self.major.unwrap_or(0),
            minor: self.minor.unwrap_or(0),
            patch: self.patch.unwrap_or(0),
            prerelease: self.prerelease.clone(),
            build: String::new(),
        }
    }
    fn is_full(&self) -> bool {
        self.major.is_some() && self.minor.is_some() && self.patch.is_some()
    }
}

/// Checked increment for range upper bounds: a range over
/// `u64::MAX` is an error, never a wrap or a panic.
fn inc(n: u64) -> Result<u64, String> {
    n.checked_add(1)
        .ok_or_else(|| "version component overflow in range".to_string())
}

/// Expand one comparator token (`^1.2`, `>=2`, `1.2.x`, …)
/// into primitive comparators.
fn expand_comparator(token: &str) -> Result<Vec<Comparator>, String> {
    let (op_str, rest) = {
        let mut split = 0usize;
        for prefix in [">=", "<=", ">", "<", "=", "^", "~"] {
            if token.starts_with(prefix) {
                split = prefix.len();
                break;
            }
        }
        token.split_at(split)
    };
    if rest.is_empty() {
        return Err(format!("comparator without a version: {token:?}"));
    }
    let p = parse_partial(rest)?;
    let cmp = |op: CmpOp, version: Version| Comparator { op, version };
    // Wildcard major (`*`, `x`): matches everything (subject
    // to prerelease gating, which an empty set enforces).
    if p.major.is_none() {
        return match op_str {
            "" | "=" | "^" | "~" | ">=" => Ok(Vec::new()),
            _ => Err(format!("operator {op_str} with a wildcard version")),
        };
    }
    let major = p.major.unwrap_or(0);
    match op_str {
        "^" => {
            // Left-most non-zero component may not change;
            // missing components widen the bound.
            let upper = match (p.minor, p.patch) {
                (None, _) => Version::new(inc(major)?, 0, 0),
                (Some(minor), None) => {
                    if major == 0 {
                        Version::new(0, inc(minor)?, 0)
                    } else {
                        Version::new(inc(major)?, 0, 0)
                    }
                }
                (Some(minor), Some(patch)) => {
                    if major > 0 {
                        Version::new(inc(major)?, 0, 0)
                    } else if minor > 0 {
                        Version::new(0, inc(minor)?, 0)
                    } else {
                        Version::new(0, 0, inc(patch)?)
                    }
                }
            };
            Ok(vec![cmp(CmpOp::Ge, p.floor()), cmp(CmpOp::Lt, upper)])
        }
        "~" => {
            let upper = match p.minor {
                None => Version::new(inc(major)?, 0, 0),
                Some(minor) => Version::new(major, inc(minor)?, 0),
            };
            Ok(vec![cmp(CmpOp::Ge, p.floor()), cmp(CmpOp::Lt, upper)])
        }
        "" | "=" => {
            if p.is_full() {
                Ok(vec![cmp(CmpOp::Eq, p.floor())])
            } else if p.minor.is_none() {
                Ok(vec![
                    cmp(CmpOp::Ge, Version::new(major, 0, 0)),
                    cmp(CmpOp::Lt, Version::new(inc(major)?, 0, 0)),
                ])
            } else {
                let minor = p.minor.unwrap_or(0);
                Ok(vec![
                    cmp(CmpOp::Ge, Version::new(major, minor, 0)),
                    cmp(CmpOp::Lt, Version::new(major, inc(minor)?, 0)),
                ])
            }
        }
        ">=" => Ok(vec![cmp(CmpOp::Ge, p.floor())]),
        "<=" => {
            if p.is_full() {
                Ok(vec![cmp(CmpOp::Le, p.floor())])
            } else if p.minor.is_none() {
                Ok(vec![cmp(CmpOp::Lt, Version::new(inc(major)?, 0, 0))])
            } else {
                let minor = p.minor.unwrap_or(0);
                Ok(vec![cmp(CmpOp::Lt, Version::new(major, inc(minor)?, 0))])
            }
        }
        ">" => {
            if p.is_full() {
                Ok(vec![cmp(CmpOp::Gt, p.floor())])
            } else if p.minor.is_none() {
                Ok(vec![cmp(CmpOp::Ge, Version::new(inc(major)?, 0, 0))])
            } else {
                let minor = p.minor.unwrap_or(0);
                Ok(vec![cmp(CmpOp::Ge, Version::new(major, inc(minor)?, 0))])
            }
        }
        "<" => Ok(vec![cmp(CmpOp::Lt, p.floor())]),
        _ => Err(format!("unknown operator in {token:?}")),
    }
}

/// Parse an npm-style range: `^1.2.3`, `>=1 <2 || >=3`,
/// `1.2.3 - 2.3.4`, `1.2.x`, `*`, …
pub fn parse_range(input: &str) -> Result<VersionRange, String> {
    let s = input.trim();
    if s.len() > MAX_VERSION_BYTES {
        return Err(format!("range over {MAX_VERSION_BYTES} bytes"));
    }
    if s.is_empty() {
        return Err("empty range".to_string());
    }
    let mut sets = Vec::new();
    for branch in s.split("||") {
        let branch = branch.trim();
        if branch.is_empty() {
            return Err("empty comparator set in range".to_string());
        }
        let mut set: Vec<Comparator> = Vec::new();
        // Hyphen range: `a - b` (spaces are required around
        // the hyphen, which is how it differs from a
        // prerelease hyphen).
        if let Some((lo, hi)) = branch.split_once(" - ") {
            let lo = parse_partial(lo.trim())?;
            let hi = parse_partial(hi.trim())?;
            if lo.major.is_none() || hi.major.is_none() {
                return Err("hyphen range needs concrete bounds".to_string());
            }
            set.push(Comparator {
                op: CmpOp::Ge,
                version: lo.floor(),
            });
            if hi.is_full() {
                set.push(Comparator {
                    op: CmpOp::Le,
                    version: hi.floor(),
                });
            } else if hi.minor.is_none() {
                set.push(Comparator {
                    op: CmpOp::Lt,
                    version: Version::new(inc(hi.major.unwrap_or(0))?, 0, 0),
                });
            } else {
                set.push(Comparator {
                    op: CmpOp::Lt,
                    version: Version::new(hi.major.unwrap_or(0), inc(hi.minor.unwrap_or(0))?, 0),
                });
            }
        } else {
            for token in branch.split_whitespace() {
                set.extend(expand_comparator(token)?);
                if set.len() > MAX_RANGE_COMPARATORS {
                    return Err("too many comparators in range".to_string());
                }
            }
        }
        sets.push(set);
        if sets.len() > MAX_RANGE_SETS {
            return Err("too many comparator sets in range".to_string());
        }
    }
    Ok(VersionRange { sets })
}

/// The highest version in `versions` satisfying `range`
/// (precedence order; build metadata does not break ties —
/// the first maximal version wins).
pub fn max_satisfying<'a>(versions: &'a [Version], range: &VersionRange) -> Option<&'a Version> {
    versions
        .iter()
        .filter(|v| range.satisfies(v))
        .max_by(|a, b| a.cmp(b))
}

/// Sort versions by precedence, ascending (stable).
pub fn sort_versions(versions: &mut [Version]) {
    versions.sort();
}

// ---------------------------------------------------------------------
// 5. CSS selector specificity
// ---------------------------------------------------------------------

/// A specificity triple: (IDs, classes/attributes/pseudo-
/// classes, types/pseudo-elements). Ordered lexicographically,
/// as the cascade compares them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity {
    pub ids: usize,
    pub classes: usize,
    pub types: usize,
}

impl Specificity {
    pub fn new(ids: usize, classes: usize, types: usize) -> Specificity {
        Specificity {
            ids,
            classes,
            types,
        }
    }
    fn add(&mut self, other: Specificity) {
        self.ids = self.ids.saturating_add(other.ids);
        self.classes = self.classes.saturating_add(other.classes);
        self.types = self.types.saturating_add(other.types);
    }
}

impl fmt::Display for Specificity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {}, {})", self.ids, self.classes, self.types)
    }
}

/// What kind of selector part contributed to a score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorPartKind {
    Id,
    Class,
    Attribute,
    PseudoClass,
    Type,
    PseudoElement,
    Universal,
    /// `:where(…)` — parsed and validated, contributes zero.
    Zero,
}

impl SelectorPartKind {
    pub fn name(&self) -> &'static str {
        match self {
            SelectorPartKind::Id => "id",
            SelectorPartKind::Class => "class",
            SelectorPartKind::Attribute => "attribute",
            SelectorPartKind::PseudoClass => "pseudo-class",
            SelectorPartKind::Type => "type",
            SelectorPartKind::PseudoElement => "pseudo-element",
            SelectorPartKind::Universal => "universal",
            SelectorPartKind::Zero => "zero (:where)",
        }
    }
}

/// One contributing part of a selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectorPart {
    pub kind: SelectorPartKind,
    /// The part as written (truncated at 64 chars).
    pub text: String,
    pub contribution: Specificity,
}

/// Specificity plus its explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectorReport {
    pub selector: String,
    pub specificity: Specificity,
    pub parts: Vec<SelectorPart>,
    /// The breakdown hit its cap; `specificity` is still
    /// exact, but `parts` is a prefix (proof16).
    pub parts_truncated: bool,
}

/// Legacy pseudo-elements that count as types even with a
/// single colon.
const LEGACY_PSEUDO_ELEMENTS: &[&str] = &["before", "after", "first-line", "first-letter"];
/// Functional pseudo-classes scored by their most specific
/// argument selector.
const MAX_ARG_PSEUDOS: &[&str] = &["is", "not", "has", "matches"];
/// Functional pseudo-classes whose argument is a selector
/// list after `of` (`:nth-child(2n of .item)`).
const NTH_PSEUDOS: &[&str] = &[
    "nth-child",
    "nth-last-child",
    "nth-of-type",
    "nth-last-of-type",
];

struct SelectorParser<'a> {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
    parts: Vec<SelectorPart>,
    parts_truncated: bool,
    source: &'a str,
}

impl<'a> SelectorParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
        self.pos > start
    }
    fn err(&self, what: &str) -> String {
        format!(
            "{what} at character {} of selector {:?}",
            self.pos, self.source
        )
    }
    fn record(&mut self, kind: SelectorPartKind, text: String, contribution: Specificity) {
        if self.parts.len() >= 512 {
            self.parts_truncated = true;
        }
        if self.parts.len() < 512 {
            self.parts.push(SelectorPart {
                kind,
                text: text.chars().take(64).collect(),
                contribution,
            });
        }
    }

    /// Parse a CSS identifier (with `\` escapes), returning it
    /// unescaped-lowercased for keyword comparison plus the
    /// raw text. Identifiers may not start with a digit.
    fn ident(&mut self) -> Result<String, String> {
        let mut out = String::new();
        let mut first = true;
        while let Some(c) = self.peek() {
            if c == '\\' {
                self.pos += 1;
                // Hex escape: up to 6 hex digits + optional ws.
                let mut hex = String::new();
                while hex.len() < 6 && matches!(self.peek(), Some(h) if h.is_ascii_hexdigit()) {
                    hex.push(self.bump().unwrap_or('0'));
                }
                if !hex.is_empty() {
                    if matches!(self.peek(), Some(w) if w.is_whitespace()) {
                        self.pos += 1;
                    }
                    let code = u32::from_str_radix(&hex, 16).unwrap_or(0xFFFD);
                    out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                } else if let Some(escaped) = self.bump() {
                    out.push(escaped);
                } else {
                    return Err(self.err("dangling escape"));
                }
                first = false;
                continue;
            }
            if c.is_alphanumeric() || c == '-' || c == '_' || (c as u32) >= 0x80 {
                if first && c.is_ascii_digit() {
                    return Err(self.err("identifier starts with a digit"));
                }
                out.push(c);
                self.pos += 1;
                first = false;
                continue;
            }
            break;
        }
        if out.is_empty() || out == "-" {
            return Err(self.err("expected an identifier"));
        }
        Ok(out)
    }

    /// Consume a balanced `(…)` group (the opening paren is
    /// current), returning the inner text. Strings inside are
    /// honoured so `")"` cannot close the group early.
    fn paren_group(&mut self) -> Result<String, String> {
        if self.bump() != Some('(') {
            return Err(self.err("expected '('"));
        }
        let mut depth = 1usize;
        let mut inner = String::new();
        while let Some(c) = self.bump() {
            match c {
                '"' | '\'' => {
                    inner.push(c);
                    loop {
                        match self.bump() {
                            None => return Err(self.err("unterminated string")),
                            Some('\\') => {
                                inner.push('\\');
                                if let Some(escaped) = self.bump() {
                                    inner.push(escaped);
                                }
                            }
                            Some(q) if q == c => {
                                inner.push(q);
                                break;
                            }
                            Some(other) => inner.push(other),
                        }
                    }
                }
                '(' => {
                    depth += 1;
                    if depth > MAX_SELECTOR_DEPTH * 4 {
                        return Err(self.err("parentheses nested too deep"));
                    }
                    inner.push(c);
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(inner);
                    }
                    inner.push(c);
                }
                _ => inner.push(c),
            }
        }
        Err(self.err("unterminated '('"))
    }

    /// Consume an attribute selector `[…]` (the `[` is
    /// current), returning its raw text. The grammar is
    /// validated (proof16: anything up to `]` was accepted,
    /// so `[!!!]`, `[]` and `[a==b]` scored as valid):
    /// optional namespace, identifier, optional operator
    /// (`= ~= |= ^= $= *=`) with identifier/string value and
    /// optional `i`/`s` modifier.
    fn attribute(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.bump(); // '['
        self.skip_ws();
        // Optional namespace prefix: `ns|`, `*|`, `|`
        // (but `|=` after the name is the dash-match op).
        if self.peek() == Some('|') && self.chars.get(self.pos + 1) != Some(&'=') {
            self.pos += 1;
        } else if self.peek() == Some('*')
            && self.chars.get(self.pos + 1) == Some(&'|')
            && self.chars.get(self.pos + 2) != Some(&'=')
        {
            self.pos += 2;
        } else {
            let save = self.pos;
            if self.ident().is_ok()
                && self.peek() == Some('|')
                && self.chars.get(self.pos + 1) != Some(&'=')
            {
                self.pos += 1;
            } else {
                self.pos = save;
            }
        }
        self.ident()?;
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(self.chars[start..self.pos].iter().collect());
        }
        match self.peek() {
            Some('=') => {
                self.pos += 1;
            }
            Some(c @ ('~' | '|' | '^' | '$' | '*')) => {
                if self.chars.get(self.pos + 1) != Some(&'=') {
                    return Err(self.err(&format!("bad attribute operator '{c}'")));
                }
                self.pos += 2;
            }
            _ => return Err(self.err("expected attribute operator or ']'")),
        }
        self.skip_ws();
        match self.peek() {
            Some(quote @ ('"' | '\'')) => {
                self.pos += 1;
                loop {
                    match self.bump() {
                        None => return Err(self.err("unterminated string")),
                        Some('\\') => {
                            self.bump();
                        }
                        Some(q) if q == quote => break,
                        Some(_) => {}
                    }
                }
            }
            _ => {
                self.ident()?;
            }
        }
        self.skip_ws();
        // Optional case modifier.
        if matches!(self.peek(), Some(c) if c.is_alphabetic()) {
            let modifier = self.ident()?;
            if !modifier.eq_ignore_ascii_case("i") && !modifier.eq_ignore_ascii_case("s") {
                return Err(self.err("bad attribute modifier"));
            }
            self.skip_ws();
        }
        if self.peek() != Some(']') {
            return Err(self.err("expected ']' after attribute selector"));
        }
        self.pos += 1;
        if self.pos - start > MAX_SELECTOR_BYTES {
            return Err(self.err("attribute selector too long"));
        }
        Ok(self.chars[start..self.pos].iter().collect())
    }

    /// Specificity of a selector *list* argument: the maximum
    /// over its comma-separated selectors (top-level commas
    /// only — commas inside `:is(…)` or strings don't split).
    fn list_specificity(&mut self, inner: &str) -> Result<Specificity, String> {
        if self.depth >= MAX_SELECTOR_DEPTH {
            return Err(self.err("functional pseudo-classes nested too deep"));
        }
        let mut best = Specificity::default();
        for part in split_selector_list(inner) {
            let part = part.trim();
            if part.is_empty() {
                return Err(self.err("empty selector in list"));
            }
            let mut sub = SelectorParser {
                chars: part.chars().collect(),
                pos: 0,
                depth: self.depth + 1,
                parts: Vec::new(),
                parts_truncated: false,
                source: self.source,
            };
            let spec = sub.complex_selector()?;
            sub.skip_ws();
            if sub.pos != sub.chars.len() {
                return Err(sub.err("trailing characters"));
            }
            best = best.max(spec);
        }
        Ok(best)
    }

    /// One compound selector: optional type/universal, then
    /// any number of id/class/attribute/pseudo parts.
    fn compound(&mut self) -> Result<Specificity, String> {
        let mut spec = Specificity::default();
        let mut any = false;
        // Namespace prefix: `ns|`, `*|`, `|`.
        let save = self.pos;
        let mut namespaced = false;
        if self.peek() == Some('|') {
            self.pos += 1;
            namespaced = true;
        } else if self.peek() == Some('*')
            && self.chars.get(self.pos + 1) == Some(&'|')
            && self.chars.get(self.pos + 2) != Some(&'|')
        {
            self.pos += 2;
            namespaced = true;
        } else {
            // Try `ident|`; rewind if the bar isn't there.
            let ident_save = self.pos;
            if self.ident().is_ok()
                && self.peek() == Some('|')
                && self.chars.get(self.pos + 1) != Some(&'|')
            {
                self.pos += 1;
                namespaced = true;
            } else {
                self.pos = ident_save;
            }
        }
        let _ = save;
        match self.peek() {
            Some('*') => {
                self.pos += 1;
                self.record(
                    SelectorPartKind::Universal,
                    "*".to_string(),
                    Specificity::default(),
                );
                any = true;
            }
            Some(c)
                if c.is_alphabetic() || c == '_' || c == '-' || c == '\\' || (c as u32) >= 0x80 =>
            {
                let name = self.ident()?;
                spec.add(Specificity::new(0, 0, 1));
                self.record(SelectorPartKind::Type, name, Specificity::new(0, 0, 1));
                any = true;
            }
            _ => {
                if namespaced {
                    return Err(self.err("namespace without a type selector"));
                }
            }
        }
        loop {
            match self.peek() {
                Some('#') => {
                    self.pos += 1;
                    let name = self.ident()?;
                    spec.add(Specificity::new(1, 0, 0));
                    self.record(
                        SelectorPartKind::Id,
                        format!("#{name}"),
                        Specificity::new(1, 0, 0),
                    );
                    any = true;
                }
                Some('.') => {
                    self.pos += 1;
                    let name = self.ident()?;
                    spec.add(Specificity::new(0, 1, 0));
                    self.record(
                        SelectorPartKind::Class,
                        format!(".{name}"),
                        Specificity::new(0, 1, 0),
                    );
                    any = true;
                }
                Some('[') => {
                    let text = self.attribute()?;
                    spec.add(Specificity::new(0, 1, 0));
                    self.record(SelectorPartKind::Attribute, text, Specificity::new(0, 1, 0));
                    any = true;
                }
                Some(':') => {
                    self.pos += 1;
                    let double_colon = self.peek() == Some(':');
                    if double_colon {
                        self.pos += 1;
                    }
                    let name = self.ident()?.to_ascii_lowercase();
                    let functional = self.peek() == Some('(');
                    if double_colon {
                        // Pseudo-element; functional ones like
                        // ::slotted(…) add their argument too.
                        let mut contribution = Specificity::new(0, 0, 1);
                        if functional {
                            let inner = self.paren_group()?;
                            if name == "slotted" || name == "part" {
                                contribution.add(self.list_specificity(&inner)?);
                            }
                        }
                        spec.add(contribution);
                        self.record(
                            SelectorPartKind::PseudoElement,
                            format!("::{name}"),
                            contribution,
                        );
                    } else if LEGACY_PSEUDO_ELEMENTS.contains(&name.as_str()) && !functional {
                        spec.add(Specificity::new(0, 0, 1));
                        self.record(
                            SelectorPartKind::PseudoElement,
                            format!(":{name}"),
                            Specificity::new(0, 0, 1),
                        );
                    } else if MAX_ARG_PSEUDOS.contains(&name.as_str()) {
                        if !functional {
                            return Err(self.err("pseudo-class needs an argument"));
                        }
                        let inner = self.paren_group()?;
                        // `:has()` arguments are relative
                        // selectors; a leading combinator is
                        // allowed and contributes nothing.
                        let inner = inner.trim_start();
                        let inner = inner
                            .strip_prefix(['>', '+', '~'])
                            .map(|s| s.trim_start())
                            .unwrap_or(inner);
                        let contribution = self.list_specificity(inner)?;
                        spec.add(contribution);
                        self.record(
                            SelectorPartKind::PseudoClass,
                            format!(":{name}(…)"),
                            contribution,
                        );
                    } else if name == "where" {
                        if !functional {
                            return Err(self.err(":where needs an argument"));
                        }
                        let inner = self.paren_group()?;
                        // Validate the argument, score zero.
                        let _ = self.list_specificity(inner.trim())?;
                        self.record(
                            SelectorPartKind::Zero,
                            ":where(…)".to_string(),
                            Specificity::default(),
                        );
                    } else if NTH_PSEUDOS.contains(&name.as_str()) {
                        if !functional {
                            return Err(self.err("nth pseudo-class needs an argument"));
                        }
                        let inner = self.paren_group()?;
                        let mut contribution = Specificity::new(0, 1, 0);
                        // Validate the An+B microsyntax
                        // (proof16: `:nth-child(banana)` and a
                        // dangling `of` scored as valid).
                        let (an_plus_b, of_part) = match split_nth_of(&inner) {
                            Some((head, tail)) => (head, Some(tail)),
                            None => (inner.as_str(), None),
                        };
                        if !valid_an_plus_b(an_plus_b) {
                            return Err(self.err("invalid An+B argument"));
                        }
                        if let Some(of_part) = of_part {
                            contribution.add(self.list_specificity(of_part.trim())?);
                        }
                        spec.add(contribution);
                        self.record(
                            SelectorPartKind::PseudoClass,
                            format!(":{name}(…)"),
                            contribution,
                        );
                    } else {
                        if functional {
                            // :lang(en), :dir(rtl), … — argument
                            // is not a selector; skip it.
                            let _ = self.paren_group()?;
                        }
                        spec.add(Specificity::new(0, 1, 0));
                        self.record(
                            SelectorPartKind::PseudoClass,
                            format!(":{name}"),
                            Specificity::new(0, 1, 0),
                        );
                    }
                    any = true;
                }
                _ => break,
            }
        }
        if !any {
            return Err(self.err("expected a selector"));
        }
        Ok(spec)
    }

    /// A complex selector: compounds joined by combinators
    /// (descendant whitespace, `>`, `+`, `~`).
    fn complex_selector(&mut self) -> Result<Specificity, String> {
        self.skip_ws();
        let mut spec = self.compound()?;
        loop {
            let had_ws = self.skip_ws();
            match self.peek() {
                None | Some(',') | Some(')') => break,
                Some('>') | Some('+') | Some('~') => {
                    self.pos += 1;
                    self.skip_ws();
                    spec.add(self.compound()?);
                }
                Some(_) if had_ws => {
                    spec.add(self.compound()?);
                }
                Some(c) => {
                    return Err(self.err(&format!("unexpected character {c:?}")));
                }
            }
        }
        Ok(spec)
    }
}

/// Split a selector list on top-level commas.
fn split_selector_list(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth_paren = 0i64;
    let mut depth_bracket = 0i64;
    let mut quote: Option<char> = None;
    let mut current = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            current.push(c);
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => {
                quote = Some(c);
                current.push(c);
            }
            '(' => {
                depth_paren += 1;
                current.push(c);
            }
            ')' => {
                depth_paren -= 1;
                current.push(c);
            }
            '[' => {
                depth_bracket += 1;
                current.push(c);
            }
            ']' => {
                depth_bracket -= 1;
                current.push(c);
            }
            ',' if depth_paren == 0 && depth_bracket == 0 => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    out.push(current);
    out
}

/// An+B microsyntax: `odd`, `even`, a signed integer, or
/// `[sign][coefficient]n [sign integer]` (whitespace is
/// allowed around the B sign, not inside tokens).
fn valid_an_plus_b(text: &str) -> bool {
    let text = text.trim().to_ascii_lowercase();
    if text == "odd" || text == "even" {
        return true;
    }
    // Reject whitespace inside tokens (`2 n`, `+ 1`): only
    // spaces around a `+`/`-` that follows the `n` term are
    // legal, which the compact check below then verifies.
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return false;
    }
    let bytes = compact.as_bytes();
    let mut i = 0usize;
    if matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    let coeff_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == bytes.len() {
        return i > coeff_start; // plain integer
    }
    if bytes[i] != b'n' {
        return false;
    }
    i += 1;
    if i == bytes.len() {
        return true;
    }
    if !matches!(bytes[i], b'+' | b'-') {
        return false;
    }
    i += 1;
    let b_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i == bytes.len() && i > b_start
}

/// Split `:nth-child(2n+1 of .item, #x)` into the An+B part
/// and the selector list, on a top-level ` of `.
fn split_nth_of(inner: &str) -> Option<(&str, &str)> {
    let lower = inner.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(found) = lower[search_from..].find(" of ") {
        let at = search_from + found;
        // Only a top-level `of` counts.
        let before = &inner[..at];
        if before.matches('(').count() == before.matches(')').count() {
            return Some((&inner[..at], &inner[at + 4..]));
        }
        search_from = at + 4;
    }
    None
}

/// Specificity of one complex selector (no top-level commas —
/// use [`specificity_list`] for a list), with a breakdown.
pub fn selector_report(selector: &str) -> Result<SelectorReport, String> {
    if selector.len() > MAX_SELECTOR_BYTES {
        return Err(format!("selector over {MAX_SELECTOR_BYTES} bytes"));
    }
    if selector.trim().is_empty() {
        return Err("empty selector".to_string());
    }
    let mut parser = SelectorParser {
        chars: selector.chars().collect(),
        pos: 0,
        depth: 0,
        parts: Vec::new(),
        parts_truncated: false,
        source: selector,
    };
    let specificity = parser.complex_selector()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err(parser.err("trailing characters (comma lists need specificity_list)"));
    }
    Ok(SelectorReport {
        selector: selector.to_string(),
        specificity,
        parts: parser.parts,
        parts_truncated: parser.parts_truncated,
    })
}

/// Specificity of one complex selector.
pub fn specificity(selector: &str) -> Result<Specificity, String> {
    Ok(selector_report(selector)?.specificity)
}

/// Specificity of each selector in a comma-separated list.
pub fn specificity_list(list: &str) -> Result<Vec<(String, Specificity)>, String> {
    if list.len() > MAX_SELECTOR_BYTES {
        return Err(format!("selector over {MAX_SELECTOR_BYTES} bytes"));
    }
    let mut out = Vec::new();
    for part in split_selector_list(list) {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty selector in list".to_string());
        }
        out.push((part.to_string(), specificity(part)?));
        if out.len() > 256 {
            return Err("too many selectors in list".to_string());
        }
    }
    Ok(out)
}

/// Compare two selectors by specificity.
pub fn compare_selectors(a: &str, b: &str) -> Result<Ordering, String> {
    Ok(specificity(a)?.cmp(&specificity(b)?))
}

/// Sort selectors ascending by specificity (stable: equal
/// scores keep source order, as the cascade falls back to it).
pub fn sort_selectors(selectors: &[&str]) -> Result<Vec<String>, String> {
    let mut scored: Vec<(Specificity, usize, String)> = Vec::new();
    for (i, s) in selectors.iter().enumerate() {
        scored.push((specificity(s)?, i, s.to_string()));
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    Ok(scored.into_iter().map(|(_, _, s)| s).collect())
}

// ---------------------------------------------------------------------
// 6. Cron expressions
// ---------------------------------------------------------------------

const MONTH_NAMES: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DOW_NAMES: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const MONTH_FULL: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DOW_FULL: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// A parsed five-field cron expression (UTC semantics for
/// [`CronExpr::matches`] / [`CronExpr::next_after`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronExpr {
    pub source: String,
    minutes: [bool; 60],
    hours: [bool; 24],
    /// 1..=31 (index 0 unused).
    days_of_month: [bool; 32],
    /// 1..=12 (index 0 unused).
    months: [bool; 13],
    /// 0 = Sunday .. 6 = Saturday.
    days_of_week: [bool; 7],
    dom_restricted: bool,
    dow_restricted: bool,
}

/// Days from civil date (Howard Hinnant's algorithm),
/// proleptic Gregorian; 1970-01-01 = 0.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = i64::from((m + 9) % 12); // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date from days since 1970-01-01: `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Broken-down UTC time for a Unix timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CronTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    /// 0 = Sunday.
    pub weekday: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Break a Unix timestamp (seconds, UTC) into calendar fields.
/// Works for negative timestamps (pre-1970) too.
pub fn cron_time(unix_seconds: i64) -> CronTime {
    let days = unix_seconds.div_euclid(86_400);
    let secs = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was a Thursday (4).
    let weekday = (days + 4).rem_euclid(7) as u32;
    CronTime {
        year,
        month,
        day,
        weekday,
        hour: (secs / 3600) as u32,
        minute: ((secs % 3600) / 60) as u32,
        second: (secs % 60) as u32,
    }
}

/// Unix timestamp for calendar fields (UTC). Returns `None`
/// for impossible dates (February 30th) or out-of-range
/// fields — never a silently rolled-over date.
pub fn cron_timestamp(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    // Bound the year before civil conversion: era * 146097
    // and y - 1 overflow for extreme i64 years long before
    // the final checked_mul can reject them. 1e12 years is
    // far past the i64-seconds range (~2.9e11 years).
    if !(-1_000_000_000_000..=1_000_000_000_000).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

/// Parse one cron field into a set over `min..=max`, with
/// optional names (`names[i]` is value `min + i`, for month /
/// weekday fields). Supports `*`, `?` (= `*`), lists, ranges
/// and steps (`*/5`, `1-10/2`, `2/3` = `2-max/3`).
fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    names: Option<&[&str]>,
    what: &str,
) -> Result<Vec<bool>, String> {
    // Index by value; sized max+1 so callers can copy slices.
    let mut set = vec![false; (max + 1) as usize];
    let value_of = |tok: &str| -> Result<u32, String> {
        let lower = tok.to_ascii_lowercase();
        if let Some(names) = names {
            if let Some(pos) = names.iter().position(|n| *n == lower) {
                return Ok(min + pos as u32);
            }
        }
        tok.parse::<u32>()
            .map_err(|_| format!("invalid {what} value: {tok:?}"))
    };
    for item in field.split(',') {
        if item.is_empty() {
            return Err(format!("empty item in {what} field"));
        }
        let (range_part, step) = match item.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s
                    .parse()
                    .map_err(|_| format!("invalid step in {what}: {s:?}"))?;
                if step == 0 {
                    return Err(format!("step of zero in {what}"));
                }
                (r, step)
            }
            None => (item, 1),
        };
        let (lo, hi) = if range_part == "*" || range_part == "?" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            (value_of(a)?, value_of(b)?)
        } else {
            let v = value_of(range_part)?;
            if item.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };
        if lo < min || hi > max || lo > hi {
            return Err(format!("{what} range {lo}-{hi} outside {min}-{max}"));
        }
        let mut v = lo;
        while v <= hi {
            set[v as usize] = true;
            match v.checked_add(step) {
                Some(next) if next > v => v = next,
                _ => break,
            }
        }
    }
    Ok(set)
}

/// Parse a five-field cron expression or an `@alias`
/// (`@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`,
/// `@midnight`, `@hourly`). `@reboot` is refused: it is not a
/// schedule. Day-of-week accepts 0–7 (both 0 and 7 are
/// Sunday) and `sun`–`sat`; months accept `jan`–`dec`.
pub fn parse_cron(input: &str) -> Result<CronExpr, String> {
    let s = input.trim();
    if s.len() > MAX_CRON_BYTES {
        return Err(format!("cron expression over {MAX_CRON_BYTES} bytes"));
    }
    let expanded = match s.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        "@reboot" => return Err("@reboot is not a schedule".to_string()),
        _ => s,
    };
    let fields: Vec<&str> = expanded.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "cron needs 5 fields (minute hour day-of-month month day-of-week), got {}",
            fields.len()
        ));
    }
    let minutes = parse_cron_field(fields[0], 0, 59, None, "minute")?;
    let hours = parse_cron_field(fields[1], 0, 23, None, "hour")?;
    let dom = parse_cron_field(fields[2], 1, 31, None, "day-of-month")?;
    let months = parse_cron_field(fields[3], 1, 12, Some(&MONTH_NAMES), "month")?;
    // Day-of-week parses over 0..=7, then folds 7 into 0.
    let dow_raw = parse_cron_field(fields[4], 0, 7, Some(&DOW_NAMES), "day-of-week")?;
    let mut expr = CronExpr {
        source: s.to_string(),
        minutes: [false; 60],
        hours: [false; 24],
        days_of_month: [false; 32],
        months: [false; 13],
        days_of_week: [false; 7],
        // Vixie star flag: a field starting with '*' (*/1,
        // */2) is unrestricted for the dom/dow OR rule, even
        // though its value set is a step subset (proof14).
        dom_restricted: !fields[2].starts_with('*') && fields[2] != "?",
        dow_restricted: !fields[4].starts_with('*') && fields[4] != "?",
    };
    expr.minutes.copy_from_slice(&minutes[..60]);
    expr.hours.copy_from_slice(&hours[..24]);
    expr.days_of_month.copy_from_slice(&dom[..32]);
    expr.months.copy_from_slice(&months[..13]);
    for d in 0..7 {
        expr.days_of_week[d] = dow_raw[d];
    }
    if dow_raw[7] {
        expr.days_of_week[0] = true;
    }
    Ok(expr)
}

impl CronExpr {
    fn day_matches(&self, t: &CronTime) -> bool {
        let dom_ok = self.days_of_month[t.day as usize];
        let dow_ok = self.days_of_week[t.weekday as usize];
        // Vixie cron: when both day fields are restricted, a
        // day matches if *either* does.
        match (self.dom_restricted, self.dow_restricted) {
            (true, true) => dom_ok || dow_ok,
            (true, false) => dom_ok,
            (false, true) => dow_ok,
            (false, false) => true,
        }
    }

    /// Does this schedule fire in the minute containing
    /// `unix_seconds` (UTC)? Seconds are ignored.
    pub fn matches(&self, unix_seconds: i64) -> bool {
        let t = cron_time(unix_seconds);
        self.minutes[t.minute as usize]
            && self.hours[t.hour as usize]
            && self.months[t.month as usize]
            && self.day_matches(&t)
    }

    /// The next firing time strictly after `unix_seconds`
    /// (minute-aligned, UTC), or `None` when the schedule
    /// cannot fire within five years (e.g. February 30th).
    /// Field-wise jumping keeps this fast even for yearly
    /// schedules; the jump count is capped as a backstop.
    pub fn next_after(&self, unix_seconds: i64) -> Option<i64> {
        // Start at the next whole minute.
        let mut candidate = unix_seconds
            .div_euclid(60)
            .checked_add(1)?
            .checked_mul(60)?;
        let limit = candidate.checked_add(5 * 366 * 86_400)?;
        for _ in 0..200_000 {
            if candidate > limit {
                return None;
            }
            let t = cron_time(candidate);
            if !self.months[t.month as usize] {
                // Jump to the first of next month, 00:00.
                let (y, m) = if t.month == 12 {
                    (t.year + 1, 1)
                } else {
                    (t.year, t.month + 1)
                };
                candidate = cron_timestamp(y, m, 1, 0, 0, 0)?;
                continue;
            }
            if !self.day_matches(&t) {
                // Jump to tomorrow, 00:00.
                let days = candidate.div_euclid(86_400) + 1;
                candidate = days.checked_mul(86_400)?;
                continue;
            }
            if !self.hours[t.hour as usize] {
                candidate = candidate
                    .div_euclid(3600)
                    .checked_add(1)?
                    .checked_mul(3600)?;
                continue;
            }
            if !self.minutes[t.minute as usize] {
                candidate = candidate.checked_add(60)?;
                continue;
            }
            return Some(candidate);
        }
        None
    }

    /// The next `count` firing times after `unix_seconds`
    /// (count clamped to [`MAX_CRON_NEXT`]).
    pub fn next_n(&self, unix_seconds: i64, count: usize) -> Vec<i64> {
        let mut out = Vec::new();
        let mut from = unix_seconds;
        for _ in 0..count.min(MAX_CRON_NEXT) {
            match self.next_after(from) {
                Some(next) => {
                    out.push(next);
                    from = next;
                }
                None => break,
            }
        }
        out
    }

    /// The values a field allows, ascending (for display and
    /// tests). `field` is 0=minute, 1=hour, 2=day-of-month,
    /// 3=month, 4=day-of-week.
    pub fn field_values(&self, field: usize) -> Vec<u32> {
        let collect = |set: &[bool]| -> Vec<u32> {
            set.iter()
                .enumerate()
                .filter(|(_, &on)| on)
                .map(|(i, _)| i as u32)
                .collect()
        };
        match field {
            0 => collect(&self.minutes),
            1 => collect(&self.hours),
            2 => collect(&self.days_of_month),
            3 => collect(&self.months),
            4 => collect(&self.days_of_week),
            _ => Vec::new(),
        }
    }

    /// A plain-English description, e.g. "At 09:30, Monday
    /// through Friday" or "Every 15 minutes, every hour, on
    /// day 1 of the month, in January".
    pub fn describe(&self) -> String {
        fn list(values: &[u32], names: Option<&[&str]>) -> String {
            let render = |v: u32| -> String {
                match names {
                    Some(names) => names
                        .get(v as usize)
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| v.to_string()),
                    None => v.to_string(),
                }
            };
            match values.len() {
                0 => "never".to_string(),
                1 => render(values[0]),
                2 => format!("{} and {}", render(values[0]), render(values[1])),
                _ => {
                    let head: Vec<String> = values[..values.len() - 1]
                        .iter()
                        .map(|&v| render(v))
                        .collect();
                    format!(
                        "{}, and {}",
                        head.join(", "),
                        render(values[values.len() - 1])
                    )
                }
            }
        }
        fn is_range(values: &[u32]) -> bool {
            values.len() >= 3 && values.windows(2).all(|w| w[1] == w[0] + 1)
        }
        let minutes = self.field_values(0);
        let hours = self.field_values(1);
        let dom = self.field_values(2);
        let months = self.field_values(3);
        let dow = self.field_values(4);

        let mut parts: Vec<String> = Vec::new();
        // Time part.
        if minutes.len() == 60 && hours.len() == 24 {
            parts.push("Every minute".to_string());
        } else if minutes.len() == 1 && hours.len() == 1 {
            parts.push(format!("At {:02}:{:02}", hours[0], minutes[0]));
        } else if minutes.len() == 1 && hours.len() == 24 {
            parts.push(format!("At minute {} past every hour", minutes[0]));
        } else if minutes.len() > 1
            && minutes[0] == 0
            && minutes.windows(2).all(|w| w[1] - w[0] == minutes[1])
            && minutes[minutes.len() - 1] + minutes[1] == 60
        {
            // A step pattern covering the whole hour: */15.
            if hours.len() == 24 {
                parts.push(format!("Every {} minutes", minutes[1]));
            } else if is_range(&hours) {
                parts.push(format!(
                    "Every {} minutes, hours {} through {}",
                    minutes[1],
                    hours[0],
                    hours[hours.len() - 1]
                ));
            } else {
                parts.push(format!(
                    "Every {} minutes, hour {}",
                    minutes[1],
                    list(&hours, None)
                ));
            }
        } else {
            let minute_part = if minutes.len() == 60 {
                "every minute".to_string()
            } else {
                format!("minute {}", list(&minutes, None))
            };
            let hour_part = if hours.len() == 24 {
                "every hour".to_string()
            } else if is_range(&hours) {
                format!("hours {} through {}", hours[0], hours[hours.len() - 1])
            } else {
                format!("hour {}", list(&hours, None))
            };
            parts.push(format!("At {minute_part}, {hour_part}"));
        }
        // Day part.
        let dow_part = if self.dow_restricted {
            if is_range(&dow) {
                Some(format!(
                    "{} through {}",
                    DOW_FULL[dow[0] as usize],
                    DOW_FULL[dow[dow.len() - 1] as usize]
                ))
            } else {
                Some(list(&dow, Some(&DOW_FULL)))
            }
        } else {
            None
        };
        let dom_part = if self.dom_restricted {
            Some(format!("on day {} of the month", list(&dom, None)))
        } else {
            None
        };
        match (dom_part, dow_part) {
            (Some(d), Some(w)) => {
                parts.push(format!("{d} or {w}"));
            }
            (Some(d), None) => parts.push(d),
            (None, Some(w)) => parts.push(w),
            (None, None) => {}
        }
        // Month part.
        if months.len() < 12 {
            let shifted: Vec<u32> = months.iter().map(|m| m - 1).collect();
            if is_range(&shifted) {
                parts.push(format!(
                    "in {} through {}",
                    MONTH_FULL[shifted[0] as usize],
                    MONTH_FULL[shifted[shifted.len() - 1] as usize]
                ));
            } else {
                parts.push(format!("in {}", list(&shifted, Some(&MONTH_FULL))));
            }
        }
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- code metrics ----

    #[test]
    fn metrics_rust_function() {
        let text = "fn add(a: i32, b: i32) -> i32 {\n    if a > 0 && b > 0 {\n        a + b\n    } else {\n        0\n    }\n}\n";
        let m = code_metrics(text);
        assert_eq!(m.lines, 7);
        assert_eq!(m.functions.len(), 1);
        let f = &m.functions[0];
        assert_eq!(f.name, "add");
        assert_eq!(f.params, 2);
        assert_eq!(f.start_line, 1);
        assert_eq!(f.end_line, 7);
        assert_eq!(f.cyclomatic, 3); // if + &&
        assert_eq!(f.max_nesting, 2);
        assert_eq!(m.total_cyclomatic, 3);
        assert_eq!(m.max_cyclomatic, 3);
        assert!(m.summary().contains("1 functions"));
    }

    #[test]
    fn metrics_strings_and_comments_are_not_decisions() {
        let text = "fn f() {\n    let s = \"if for while && ||\";\n    // if if if\n    /* while for */\n    let t = 1;\n}\n";
        let m = code_metrics(text);
        assert_eq!(m.functions[0].cyclomatic, 1);
        assert_eq!(m.comment_lines, 2);
        assert!(m.comment_ratio > 0.0 && m.comment_ratio < 1.0);
    }

    #[test]
    fn metrics_python_indent_extents() {
        let text = "def f(x):\n    if x:\n        return 1\n    return 0\n\ndef g():\n    pass\n";
        let m = code_metrics(text);
        assert_eq!(m.functions.len(), 2);
        assert_eq!(m.functions[0].name, "f");
        assert_eq!(m.functions[0].end_line, 4);
        assert_eq!(m.functions[0].cyclomatic, 2);
        assert_eq!(m.functions[0].params, 1);
        assert_eq!(m.functions[1].name, "g");
        assert_eq!(m.functions[1].start_line, 6);
        assert_eq!(m.blank_lines, 1);
    }

    #[test]
    fn metrics_js_go_and_c_shapes() {
        let js = "const handler = (req, res) => {\n    if (req) { res(); }\n};\n";
        let m = code_metrics(js);
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "handler");
        assert_eq!(m.functions[0].params, 2);

        let go = "func (s *Server) Start(port int) error {\n    for {\n        break\n    }\n}\n";
        let m = code_metrics(go);
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "Start");
        assert_eq!(m.functions[0].cyclomatic, 2);

        let c = "int main(void) {\n    while (1) { break; }\n    return 0;\n}\n";
        let m = code_metrics(c);
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "main");
        assert_eq!(m.functions[0].params, 0);
    }

    #[test]
    fn metrics_control_flow_is_not_a_function() {
        let text = "if (x) {\n    foo(bar);\n}\nwhile (y) {\n    baz();\n}\n";
        let m = code_metrics(text);
        assert!(m.functions.is_empty());
        // Module-level complexity still reported.
        assert_eq!(m.total_cyclomatic, 3); // 1 + if + while
    }

    #[test]
    fn metrics_ternary_and_try_operator() {
        let ternary = code_metrics("let y = a ? b : c;\n");
        assert_eq!(ternary.total_cyclomatic, 2);
        let try_op = code_metrics("fn f() {\n    foo()?;\n    bar()?;\n}\n");
        assert_eq!(try_op.functions[0].cyclomatic, 1);
        let chain = code_metrics("let z = a?.b ?? c;\n");
        assert_eq!(chain.total_cyclomatic, 3);
    }

    #[test]
    fn metrics_empty_and_blank() {
        let m = code_metrics("");
        assert_eq!(m.lines, 0);
        assert_eq!(m.maintainability_index, 100.0);
        assert_eq!(m.comment_ratio, 0.0);
        let m = code_metrics("\n\n\n");
        assert_eq!(m.blank_lines, 3);
        assert_eq!(m.code_lines, 0);
    }

    #[test]
    fn metrics_halstead_counts() {
        let m = code_metrics("let x = a + b;\n");
        assert_eq!(m.halstead.total_operators, 3); // = + ;
        assert!(m.halstead.total_operands >= 3); // x, a, b (+ let)
        assert!(m.halstead.volume > 0.0);
        assert!(m.halstead.effort > 0.0);
        assert_eq!(
            m.halstead.vocabulary,
            m.halstead.distinct_operators + m.halstead.distinct_operands
        );
    }

    #[test]
    fn metrics_maintainability_drops_with_complexity() {
        let simple = code_metrics("fn f() {\n    1\n}\n");
        let mut complex = String::from("fn g() {\n");
        for i in 0..40 {
            complex.push_str(&format!("    if x{i} && y{i} || z{i} {{ a(); }}\n"));
        }
        complex.push_str("}\n");
        let complex = code_metrics(&complex);
        assert!(complex.maintainability_index < simple.maintainability_index);
        assert!(complex.functions[0].cyclomatic > 100);
    }

    #[test]
    fn metrics_hostile_input() {
        // Huge, multibyte, unbalanced, lone combining marks.
        let huge = "é\u{0301} if {\n".repeat(300_000);
        let m = code_metrics(&huge);
        assert!(m.truncated);
        let m = code_metrics("fn f( {\n\"unterminated\n/* never closed\nif if if");
        assert!(m.lines >= 3);
        // Multibyte symbols / combining marks must advance
        // the Halstead tokeniser (regression: infinite loop).
        let m = code_metrics("a \u{2192} b \u{0301} \u{00AB}x\u{00BB}\n");
        assert_eq!(m.lines, 1);
        let m = code_metrics(&"}".repeat(100_000));
        assert_eq!(m.max_nesting, 0);
    }

    // ---- clone detection ----

    fn clone_text() -> String {
        let block = "let alpha = compute_one();\nlet beta = compute_two();\nlet gamma = compute_three();\nlet delta = compute_four();\nlet epsilon = compute_five();\nlet zeta = compute_six();\n";
        format!("fn first() {{\n{block}}}\nfn unique() {{\n    something_else();\n}}\nfn second() {{\n{block}}}\n")
    }

    #[test]
    fn clones_find_duplicated_block() {
        let report = find_clones(&clone_text(), CloneOptions::default());
        assert_eq!(report.groups.len(), 1);
        let g = &report.groups[0];
        assert_eq!(g.lines, 6);
        assert_eq!(g.occurrences.len(), 2);
        assert_eq!(g.occurrences[0].start_line, 2);
        assert!(g.preview.contains("alpha"));
        assert!(report.duplication_percent > 50.0);
        assert!(report.summary().contains("1 clone groups"));
    }

    #[test]
    fn clones_ignore_indentation_and_blank_lines() {
        let a = "one();\ntwo();\nthree();\nfour();\nfive();\nsix();\n";
        let b = "    one();\n\n        two();\n    three();\nfour();\n    five();\nsix();\n";
        let report = find_clones(&format!("{a}unique();\n{b}"), CloneOptions::default());
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].occurrences.len(), 2);
    }

    #[test]
    fn clones_none_when_unique() {
        let text: String = (0..50).map(|i| format!("line_number_{i}();\n")).collect();
        let report = find_clones(&text, CloneOptions::default());
        assert!(report.groups.is_empty());
        assert_eq!(report.duplication_percent, 0.0);
    }

    #[test]
    fn clones_window_is_clamped() {
        // Two identical lines cannot clone even with window 1
        // (clamped to 3).
        let report = find_clones(
            "same();\nsame();\nother();\n",
            CloneOptions { window_lines: 1 },
        );
        assert!(report.groups.is_empty());
        // A smaller window finds a 3-line clone.
        let text = "a();\nb();\nc();\nx();\na();\nb();\nc();\n";
        let report = find_clones(text, CloneOptions { window_lines: 3 });
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].lines, 3);
    }

    #[test]
    fn clones_extend_to_maximal_block() {
        let block: String = (0..10).map(|i| format!("step_{i}();\n")).collect();
        let text = format!("{block}separator();\n{block}");
        let report = find_clones(&text, CloneOptions::default());
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].lines, 10);
    }

    #[test]
    fn clones_periodic_text_does_not_self_overlap() {
        let text = "same_line();\n".repeat(12);
        let report = find_clones(&text, CloneOptions::default());
        assert_eq!(report.groups.len(), 1);
        let g = &report.groups[0];
        assert_eq!(g.occurrences.len(), 2);
        assert!(g.occurrences[0].end_line < g.occurrences[1].start_line);
    }

    #[test]
    fn clones_brace_only_lines_do_not_form_clones() {
        let text = "{\n}\n{\n}\n{\n}\n{\n}\n{\n}\n{\n}\n";
        let report = find_clones(text, CloneOptions::default());
        assert_eq!(report.considered_lines, 0);
        assert!(report.groups.is_empty());
    }

    #[test]
    fn clones_hostile_input() {
        let huge = "café();\n".repeat(400_000);
        let report = find_clones(&huge, CloneOptions::default());
        assert!(report.truncated || report.considered_lines > 0);
        let report = find_clones("", CloneOptions::default());
        assert_eq!(report.total_lines, 0);
        assert_eq!(report.duplication_percent, 0.0);
    }

    // ---- .gitignore ----

    #[test]
    fn gitignore_basename_and_negation() {
        let set = parse_gitignore("*.log\n!keep.log\n");
        assert!(set.is_ignored("a.log", false));
        assert!(set.is_ignored("deep/nested/a.log", false));
        assert!(!set.is_ignored("keep.log", false));
        assert!(!set.is_ignored("deep/keep.log", false));
        assert!(!set.is_ignored("a.txt", false));
        let d = set.explain("deep/keep.log", false);
        assert!(d.negated);
        assert_eq!(d.rule_line, Some(2));
    }

    #[test]
    fn gitignore_dir_only_and_parent_exclusion() {
        let set = parse_gitignore("build/\n");
        assert!(set.is_ignored("build", true));
        assert!(!set.is_ignored("build", false));
        assert!(set.is_ignored("build/out.o", false));
        assert!(set.is_ignored("src/build/out.o", false));
        let d = set.explain("build/out.o", false);
        assert!(d.via_parent);
    }

    #[test]
    fn gitignore_anchoring() {
        let set = parse_gitignore("/root.txt\ndoc/*.txt\n");
        assert!(set.is_ignored("root.txt", false));
        assert!(!set.is_ignored("sub/root.txt", false));
        assert!(set.is_ignored("doc/a.txt", false));
        assert!(!set.is_ignored("doc/sub/a.txt", false));
        assert!(!set.is_ignored("other/doc/a.txt", false));
    }

    #[test]
    fn gitignore_globstar() {
        let set = parse_gitignore("**/temp\nlogs/**\na/**/b\n");
        assert!(set.is_ignored("temp", false));
        assert!(set.is_ignored("x/temp", true));
        assert!(set.is_ignored("x/y/temp", false));
        assert!(set.is_ignored("logs/a.txt", false));
        assert!(set.is_ignored("logs/x/y.txt", false));
        assert!(!set.is_ignored("logs", true));
        assert!(set.is_ignored("a/b", false));
        assert!(set.is_ignored("a/x/b", false));
        assert!(set.is_ignored("a/x/y/b", false));
        assert!(!set.is_ignored("a/x/c", false));
    }

    #[test]
    fn gitignore_character_classes_and_question() {
        let set = parse_gitignore("file[0-9].txt\nfile[!0-9].md\n?.tmp\n");
        assert!(set.is_ignored("file7.txt", false));
        assert!(!set.is_ignored("filex.txt", false));
        assert!(set.is_ignored("filex.md", false));
        assert!(!set.is_ignored("file7.md", false));
        assert!(set.is_ignored("a.tmp", false));
        assert!(!set.is_ignored("ab.tmp", false));
    }

    #[test]
    fn gitignore_comments_escapes_and_trailing_space() {
        let set = parse_gitignore("# a comment\n\\#literal\n\\!bang\nname\\ \nplain   \n");
        assert_eq!(set.rules.len(), 4);
        assert!(set.is_ignored("#literal", false));
        assert!(set.is_ignored("!bang", false));
        assert!(set.is_ignored("name ", false));
        assert!(!set.is_ignored("name", false));
        assert!(set.is_ignored("plain", false));
    }

    #[test]
    fn gitignore_last_match_wins() {
        let set = parse_gitignore("!keep.log\n*.log\n");
        assert!(set.is_ignored("keep.log", false));
        let set = parse_gitignore("*.log\n!keep.log\n*.log\n");
        assert!(set.is_ignored("keep.log", false));
    }

    #[test]
    fn gitignore_no_reinclude_below_excluded_dir() {
        // git: impossible to re-include a file inside an
        // excluded directory.
        let set = parse_gitignore("build/\n!build/keep.txt\n");
        let d = set.explain("build/keep.txt", false);
        assert!(d.ignored);
        assert!(d.via_parent);
        // But excluding the *contents* allows re-inclusion.
        let set = parse_gitignore("build/*\n!build/keep.txt\n");
        assert!(!set.is_ignored("build/keep.txt", false));
        assert!(set.is_ignored("build/other.txt", false));
        // Re-including the directory itself also works.
        let set = parse_gitignore("*\n!src/\n!src/main.rs\n");
        assert!(!set.is_ignored("src/main.rs", false));
        assert!(set.is_ignored("other.txt", false));
    }

    #[test]
    fn gitignore_star_matches_dotfiles_and_mid_pattern() {
        let set = parse_gitignore("*\n");
        assert!(set.is_ignored(".hidden", false));
        let set = parse_gitignore("a*b*c\n");
        assert!(set.is_ignored("axbyc", false));
        assert!(!set.is_ignored("axbyd", false));
        assert!(set.is_ignored("abc", false));
    }

    #[test]
    fn gitignore_audit_counts() {
        let set = parse_gitignore("*.log\nbuild/\n");
        let audit = set.audit(&[
            ("a.log", false),
            ("b.txt", false),
            ("build", true),
            ("src/main.rs", false),
        ]);
        assert_eq!(audit.total, 4);
        assert_eq!(audit.ignored, 2);
        assert_eq!(audit.allowed, 2);
        assert!(audit.summary().contains("2 ignored"));
    }

    #[test]
    fn gitignore_hostile_input() {
        let set = parse_gitignore(&"*\n".repeat(10_000));
        assert!(set.truncated);
        assert_eq!(set.rules.len(), MAX_IGNORE_RULES);
        // Star-heavy pattern against a long name stays fast
        // (DP matching, no exponential backtracking).
        let set = parse_gitignore("*a*a*a*a*a*a*a*a*b\n");
        assert!(!set.is_ignored(&"a".repeat(500), false));
        assert!(set.is_ignored(&format!("{}b", "a".repeat(500)), false));
        // Unterminated class is a literal bracket.
        let set = parse_gitignore("file[.txt\n");
        assert!(set.is_ignored("file[.txt", false));
        // Empty / weird paths decide safely.
        let set = parse_gitignore("*.log\n");
        assert!(!set.is_ignored("", false));
        assert!(!set.is_ignored("./", true));
        assert!(set.is_ignored("./a.log", false));
    }

    // ---- SemVer ----

    #[test]
    fn semver_parse_and_display() {
        let v = parse_version("1.2.3-alpha.1+build.42").unwrap();
        assert_eq!(v.to_string(), "1.2.3-alpha.1+build.42");
        assert_eq!(v.major, 1);
        assert!(v.is_prerelease());
        assert_eq!(parse_version("v2.0.0").unwrap().to_string(), "2.0.0");
        assert_eq!(parse_version("0.0.0").unwrap().triple(), (0, 0, 0));
    }

    #[test]
    fn semver_rejects_invalid() {
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.x",
            "1.2.3-",
            "1.2.3-alpha..1",
            "1.2.3-01",
            "1.2.3+",
            "a.b.c",
            "18446744073709551616.0.0",
            "-1.2.3",
        ] {
            assert!(parse_version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn semver_precedence_chain() {
        // The SemVer spec's own ordering example.
        let chain = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        let versions: Vec<Version> = chain.iter().map(|s| parse_version(s).unwrap()).collect();
        for pair in versions.windows(2) {
            assert!(pair[0] < pair[1], "{} < {}", pair[0], pair[1]);
        }
        let mut shuffled = versions.clone();
        shuffled.reverse();
        sort_versions(&mut shuffled);
        assert_eq!(shuffled, versions);
    }

    #[test]
    fn semver_build_metadata_ignored_for_precedence() {
        let a = parse_version("1.0.0+build.1").unwrap();
        let b = parse_version("1.0.0+build.2").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.cmp(&b), Ordering::Equal);
        assert_ne!(a.to_string(), b.to_string());
    }

    #[test]
    fn semver_bumps() {
        let v = parse_version("1.2.3").unwrap();
        assert_eq!(v.bump(BumpKind::Major).unwrap().to_string(), "2.0.0");
        assert_eq!(v.bump(BumpKind::Minor).unwrap().to_string(), "1.3.0");
        assert_eq!(v.bump(BumpKind::Patch).unwrap().to_string(), "1.2.4");
        assert_eq!(v.bump(BumpKind::Prerelease).unwrap().to_string(), "1.2.4-0");
        let pre = parse_version("1.0.0-alpha.1").unwrap();
        assert_eq!(
            pre.bump(BumpKind::Prerelease).unwrap().to_string(),
            "1.0.0-alpha.2"
        );
        let pre = parse_version("1.0.0-alpha").unwrap();
        assert_eq!(
            pre.bump(BumpKind::Prerelease).unwrap().to_string(),
            "1.0.0-alpha.0"
        );
        let max = parse_version("18446744073709551615.0.0").unwrap();
        assert!(max.bump(BumpKind::Major).is_err());
    }

    fn satisfies(version: &str, range: &str) -> bool {
        parse_version(version)
            .unwrap()
            .satisfies(&parse_range(range).unwrap())
    }

    #[test]
    fn semver_caret_and_tilde_ranges() {
        assert!(satisfies("1.9.9", "^1.2.3"));
        assert!(!satisfies("2.0.0", "^1.2.3"));
        assert!(!satisfies("1.2.2", "^1.2.3"));
        assert!(satisfies("0.2.9", "^0.2.3"));
        assert!(!satisfies("0.3.0", "^0.2.3"));
        assert!(satisfies("0.0.3", "^0.0.3"));
        assert!(!satisfies("0.0.4", "^0.0.3"));
        assert!(satisfies("1.2.9", "~1.2.3"));
        assert!(!satisfies("1.3.0", "~1.2.3"));
        assert!(satisfies("1.9.0", "~1"));
        assert!(!satisfies("2.0.0", "~1"));
        assert!(satisfies("1.2.0", "^1.2.x"));
        assert!(!satisfies("2.0.0", "^1.2.x"));
    }

    #[test]
    fn semver_comparison_hyphen_and_x_ranges() {
        assert!(satisfies("1.5.0", ">=1.0.0 <2.0.0"));
        assert!(!satisfies("2.0.0", ">=1.0.0 <2.0.0"));
        assert!(satisfies("2.3.4", "1.2.3 - 2.3.4"));
        assert!(!satisfies("2.3.5", "1.2.3 - 2.3.4"));
        assert!(satisfies("2.3.9", "1.2 - 2.3"));
        assert!(!satisfies("2.4.0", "1.2 - 2.3"));
        assert!(satisfies("1.2.7", "1.2.x"));
        assert!(!satisfies("1.3.0", "1.2.x"));
        assert!(satisfies("1.99.0", "1.x"));
        assert!(satisfies("9.9.9", "*"));
        assert!(satisfies("1.2.3", "=1.2.3"));
        assert!(satisfies("1.2.9", "1.2"));
        assert!(!satisfies("1.3.0", "1.2"));
        assert!(satisfies("3.0.0", "^1.0.0 || ^3.0.0"));
        assert!(!satisfies("2.0.0", "^1.0.0 || ^3.0.0"));
        // npm: >1.2 means >=1.3.0.
        assert!(satisfies("1.3.0", ">1.2"));
        assert!(!satisfies("1.2.3", ">1.2"));
        assert!(!satisfies("1.2.9", ">1.2"));
        assert!(satisfies("1.2.9", "<=1.2"));
        assert!(!satisfies("1.3.0", "<=1.2"));
    }

    #[test]
    fn semver_prerelease_gating() {
        // A prerelease does not satisfy a plain release range.
        assert!(!satisfies("1.5.0-beta", "^1.2.3"));
        assert!(!satisfies("2.0.0-alpha", "*"));
        // Same triple with a prerelease comparator: allowed.
        assert!(satisfies("1.2.3-beta", ">=1.2.3-alpha <2.0.0"));
        // Different triple: still gated out.
        assert!(!satisfies("1.5.0-beta", ">=1.2.3-alpha <2.0.0"));
        assert!(satisfies("1.0.0-alpha", "1.0.0-alpha"));
        assert!(satisfies("1.0.0-alpha", "^1.0.0-alpha"));
        // Same triple as the prerelease comparator: allowed.
        assert!(satisfies("1.0.0-beta", "^1.0.0-alpha"));
        assert!(!satisfies("1.0.1-beta", "^1.0.0-alpha"));
    }

    #[test]
    fn semver_max_satisfying_and_range_display() {
        let versions: Vec<Version> = ["1.0.0", "1.5.0", "2.0.0", "1.9.0-beta"]
            .iter()
            .map(|s| parse_version(s).unwrap())
            .collect();
        let range = parse_range("^1.0.0").unwrap();
        assert_eq!(
            max_satisfying(&versions, &range).unwrap().to_string(),
            "1.5.0"
        );
        assert_eq!(range.to_string(), ">=1.0.0 <2.0.0");
        assert!(max_satisfying(&versions, &parse_range("^3.0.0").unwrap()).is_none());
    }

    #[test]
    fn semver_invalid_ranges() {
        for bad in ["", "=>1.0.0", "^", "1.2.3.4", "><1", "^1.0.0 ||", "|| ^1"] {
            assert!(parse_range(bad).is_err(), "{bad:?}");
        }
        // Overflow in a range bound is an error, not a panic.
        assert!(parse_range("^18446744073709551615.0.0").is_err());
        assert!(parse_range(&"9".repeat(5_000)).is_err());
    }

    // ---- CSS specificity ----

    #[test]
    fn css_basic_specificity() {
        assert_eq!(specificity("*").unwrap(), Specificity::new(0, 0, 0));
        assert_eq!(specificity("div").unwrap(), Specificity::new(0, 0, 1));
        assert_eq!(specificity(".a").unwrap(), Specificity::new(0, 1, 0));
        assert_eq!(specificity("#a").unwrap(), Specificity::new(1, 0, 0));
        assert_eq!(
            specificity("div.a#b:hover::before").unwrap(),
            Specificity::new(1, 2, 2)
        );
        assert_eq!(
            specificity("[type=\"text\"]").unwrap(),
            Specificity::new(0, 1, 0)
        );
        assert_eq!(specificity("ul li a").unwrap(), Specificity::new(0, 0, 3));
        assert_eq!(
            specificity("div > .a + #b ~ span").unwrap(),
            Specificity::new(1, 1, 2)
        );
        assert_eq!(specificity("#a").unwrap().to_string(), "(1, 0, 0)");
    }

    #[test]
    fn css_functional_pseudo_classes() {
        assert_eq!(
            specificity(":where(#a .b) div").unwrap(),
            Specificity::new(0, 0, 1)
        );
        assert_eq!(
            specificity(":is(#a, .b)").unwrap(),
            Specificity::new(1, 0, 0)
        );
        assert_eq!(
            specificity("div:not(.a, #b)").unwrap(),
            Specificity::new(1, 0, 1)
        );
        assert_eq!(
            specificity("a:has(> img)").unwrap(),
            Specificity::new(0, 0, 2)
        );
        assert_eq!(
            specificity(":nth-child(2n+1)").unwrap(),
            Specificity::new(0, 1, 0)
        );
        assert_eq!(
            specificity(":nth-child(even of .item, #x)").unwrap(),
            Specificity::new(1, 1, 0)
        );
        assert_eq!(specificity(":lang(en)").unwrap(), Specificity::new(0, 1, 0));
        assert_eq!(
            specificity("::slotted(span)").unwrap(),
            Specificity::new(0, 0, 2)
        );
    }

    #[test]
    fn css_legacy_pseudo_elements_and_namespaces() {
        assert_eq!(specificity("p:before").unwrap(), Specificity::new(0, 0, 2));
        assert_eq!(
            specificity("p:first-child").unwrap(),
            Specificity::new(0, 1, 1)
        );
        assert_eq!(specificity("svg|a").unwrap(), Specificity::new(0, 0, 1));
        assert_eq!(specificity("*|a").unwrap(), Specificity::new(0, 0, 1));
        assert_eq!(specificity("|a").unwrap(), Specificity::new(0, 0, 1));
        assert_eq!(
            specificity("[data-x=\"]\"] .a").unwrap(),
            Specificity::new(0, 2, 0)
        );
    }

    #[test]
    fn css_report_breakdown() {
        let report = selector_report("div.card#main:hover").unwrap();
        assert_eq!(report.specificity, Specificity::new(1, 2, 1));
        let kinds: Vec<SelectorPartKind> = report.parts.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                SelectorPartKind::Type,
                SelectorPartKind::Class,
                SelectorPartKind::Id,
                SelectorPartKind::PseudoClass,
            ]
        );
        assert_eq!(report.parts[2].text, "#main");
    }

    #[test]
    fn css_list_compare_and_sort() {
        let list = specificity_list("div, .a, #b").unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[2].1, Specificity::new(1, 0, 0));
        assert_eq!(
            compare_selectors("#a", ".a.b.c.d.e.f.g.h.i.j.k").unwrap(),
            Ordering::Greater
        );
        let sorted = sort_selectors(&["#b", "div", ".a", "span"]).unwrap();
        assert_eq!(sorted, vec!["div", "span", ".a", "#b"]);
    }

    #[test]
    fn css_invalid_selectors() {
        for bad in [
            "", "   ", "#", ".", "div >", "> div", "div, p", ":is(", "[type", "123", "div..a",
            ":where", "div)",
        ] {
            assert!(specificity(bad).is_err(), "{bad:?}");
        }
        // Deep nesting is refused, not a stack overflow.
        let deep = format!("{}div{}", ":is(".repeat(40), ")".repeat(40));
        assert!(specificity(&deep).is_err());
        assert!(specificity(&"a".repeat(MAX_SELECTOR_BYTES + 1)).is_err());
    }

    // ---- cron ----

    #[test]
    fn cron_parse_fields_and_names() {
        let expr = parse_cron("*/15 9-17 * * mon-fri").unwrap();
        assert_eq!(expr.field_values(0), vec![0, 15, 30, 45]);
        assert_eq!(
            expr.field_values(1),
            vec![9, 10, 11, 12, 13, 14, 15, 16, 17]
        );
        assert_eq!(expr.field_values(4), vec![1, 2, 3, 4, 5]);
        let expr = parse_cron("0 0 1 jan,dec *").unwrap();
        assert_eq!(expr.field_values(3), vec![1, 12]);
        let expr = parse_cron("2/20 * * * *").unwrap();
        assert_eq!(expr.field_values(0), vec![2, 22, 42]);
        let expr = parse_cron("0 0 * * 7").unwrap();
        assert_eq!(expr.field_values(4), vec![0]); // 7 = Sunday
    }

    #[test]
    fn cron_aliases() {
        assert_eq!(parse_cron("@daily").unwrap().field_values(0), vec![0]);
        assert_eq!(parse_cron("@hourly").unwrap().field_values(1).len(), 24);
        assert!(parse_cron("@weekly").is_ok());
        assert!(parse_cron("@reboot").is_err());
    }

    #[test]
    fn cron_invalid_expressions() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "61 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-2 * * * *",
            "x * * * *",
            "* * * foo *",
            "1,,2 * * * *",
        ] {
            assert!(parse_cron(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cron_matches() {
        // 2024-01-01 was a Monday.
        let monday_0930 = cron_timestamp(2024, 1, 1, 9, 30, 45).unwrap();
        let expr = parse_cron("30 9 * * mon").unwrap();
        assert!(expr.matches(monday_0930));
        assert!(!parse_cron("30 9 * * tue").unwrap().matches(monday_0930));
        assert!(!parse_cron("31 9 * * mon").unwrap().matches(monday_0930));
        // Sunday as 7.
        let sunday = cron_timestamp(2024, 1, 7, 0, 0, 0).unwrap();
        assert!(parse_cron("0 0 * * 7").unwrap().matches(sunday));
        assert!(parse_cron("0 0 * * sun").unwrap().matches(sunday));
    }

    #[test]
    fn cron_next_after() {
        let daily = parse_cron("0 0 * * *").unwrap();
        let jan1_noon = cron_timestamp(2024, 1, 1, 12, 0, 0).unwrap();
        assert_eq!(
            daily.next_after(jan1_noon),
            cron_timestamp(2024, 1, 2, 0, 0, 0)
        );
        // Strictly after: exactly at a firing goes to the next.
        let jan2 = cron_timestamp(2024, 1, 2, 0, 0, 0).unwrap();
        assert_eq!(daily.next_after(jan2), cron_timestamp(2024, 1, 3, 0, 0, 0));
        let every15 = parse_cron("*/15 * * * *").unwrap();
        let at = cron_timestamp(2024, 1, 1, 9, 7, 30).unwrap();
        assert_eq!(every15.next_after(at), cron_timestamp(2024, 1, 1, 9, 15, 0));
    }

    #[test]
    fn cron_next_leap_day_and_impossible() {
        let leap = parse_cron("0 0 29 2 *").unwrap();
        let from = cron_timestamp(2023, 3, 1, 0, 0, 0).unwrap();
        assert_eq!(leap.next_after(from), cron_timestamp(2024, 2, 29, 0, 0, 0));
        let impossible = parse_cron("0 0 30 2 *").unwrap();
        assert_eq!(impossible.next_after(from), None);
        let impossible = parse_cron("0 0 31 4 *").unwrap();
        assert_eq!(impossible.next_after(from), None);
    }

    #[test]
    fn cron_dom_dow_or_semantics() {
        // Both restricted: fires on the 13th OR any Friday.
        let expr = parse_cron("0 0 13 * fri").unwrap();
        let jan1 = cron_timestamp(2024, 1, 1, 0, 0, 0).unwrap(); // Monday
        assert_eq!(
            expr.next_after(jan1),
            cron_timestamp(2024, 1, 5, 0, 0, 0) // Friday, before the 13th
        );
        // Only one restricted: that one decides.
        let expr = parse_cron("0 0 13 * *").unwrap();
        assert_eq!(expr.next_after(jan1), cron_timestamp(2024, 1, 13, 0, 0, 0));
    }

    #[test]
    fn cron_next_n_and_describe() {
        let hourly = parse_cron("@hourly").unwrap();
        let from = cron_timestamp(2024, 6, 1, 0, 0, 0).unwrap();
        let next = hourly.next_n(from, 3);
        assert_eq!(next.len(), 3);
        assert_eq!(next[0], cron_timestamp(2024, 6, 1, 1, 0, 0).unwrap());
        assert_eq!(next[2], cron_timestamp(2024, 6, 1, 3, 0, 0).unwrap());
        assert_eq!(hourly.next_n(from, 10_000).len(), MAX_CRON_NEXT);

        assert_eq!(parse_cron("@daily").unwrap().describe(), "At 00:00");
        assert_eq!(
            parse_cron("30 9 * * mon-fri").unwrap().describe(),
            "At 09:30, Monday through Friday"
        );
        assert_eq!(
            parse_cron("*/15 * * * *").unwrap().describe(),
            "Every 15 minutes"
        );
        assert_eq!(parse_cron("* * * * *").unwrap().describe(), "Every minute");
        let described = parse_cron("0 0 1 jan *").unwrap().describe();
        assert!(described.contains("day 1"), "{described}");
        assert!(described.contains("January"), "{described}");
    }

    #[test]
    fn cron_time_conversion_roundtrip() {
        assert_eq!(cron_timestamp(1970, 1, 1, 0, 0, 0), Some(0));
        let t = cron_time(0);
        assert_eq!((t.year, t.month, t.day, t.weekday), (1970, 1, 1, 4));
        // Pre-1970.
        let t = cron_time(-1);
        assert_eq!(
            (t.year, t.month, t.day, t.hour, t.minute, t.second),
            (1969, 12, 31, 23, 59, 59)
        );
        assert_eq!(cron_timestamp(1969, 12, 31, 23, 59, 59), Some(-1));
        // Century leap rules.
        assert!(cron_timestamp(2000, 2, 29, 0, 0, 0).is_some());
        assert!(cron_timestamp(1900, 2, 29, 0, 0, 0).is_none());
        assert!(cron_timestamp(2024, 2, 30, 0, 0, 0).is_none());
        assert!(cron_timestamp(2024, 13, 1, 0, 0, 0).is_none());
        // Roundtrip over a spread of dates.
        for (y, m, d) in [(2024, 2, 29), (1999, 12, 31), (2038, 1, 19), (1900, 3, 1)] {
            let ts = cron_timestamp(y, m, d, 12, 34, 56).unwrap();
            let t = cron_time(ts);
            assert_eq!((t.year, t.month, t.day), (y, m, d));
            assert_eq!((t.hour, t.minute, t.second), (12, 34, 56));
        }
    }

    #[test]
    fn cron_hostile_input() {
        assert!(parse_cron(&"* ".repeat(1_000)).is_err());
        let expr = parse_cron("* * * * *").unwrap();
        // Extreme timestamps do not panic.
        let _ = expr.matches(i64::MIN);
        let _ = expr.matches(i64::MAX);
        assert_eq!(expr.next_after(i64::MAX), None);
        let _ = cron_time(i64::MIN);
        let _ = cron_time(i64::MAX);
    }
    #[test]
    fn proof7b_cron_year_and_clone_overflow() {
        assert_eq!(cron_timestamp(i64::MIN, 1, 1, 0, 0, 0), None);
        assert_eq!(cron_timestamp(i64::MIN, 3, 1, 0, 0, 0), None);
        assert_eq!(cron_timestamp(i64::MAX, 1, 1, 0, 0, 0), None);
        assert!(cron_timestamp(2024, 1, 1, 0, 0, 0).is_some());
        let group = CloneGroup {
            lines: usize::MAX,
            occurrences: vec![
                CloneOccurrence {
                    start_line: 0,
                    end_line: 1,
                },
                CloneOccurrence {
                    start_line: 2,
                    end_line: 3,
                },
            ],
            preview: String::new(),
        };
        assert_eq!(group.duplicated_lines(), usize::MAX);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_cron_star_step_dom_is_unrestricted() {
        // 2026-12-21 is a Monday, 2026-12-22 a Tuesday (UTC).
        let monday = 1_797_811_200;
        let tuesday = 1_797_897_600;
        let expr = parse_cron("0 0 */1 * 1").unwrap();
        assert!(expr.matches(monday));
        assert!(!expr.matches(tuesday));
        // A genuinely restricted dom still ORs with dow.
        let expr = parse_cron("0 0 1-31 * 1").unwrap();
        assert!(expr.matches(tuesday));
    }
}
