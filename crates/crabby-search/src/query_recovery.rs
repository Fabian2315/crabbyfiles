//! Search query diagnostics + zero-result recovery planner.
//!
//! The gap this fills: the file-index query language
//! (`crabby_core::search`) is deliberately fail-closed — a
//! recognised operator with an invalid value (`size:garbage`,
//! `ext:`, `dm:2026-02-30`), a query over the term cap, or a
//! negated invalid operator matches *nothing* rather than
//! silently widening. That is the right matching rule and the
//! wrong user experience on its own: the overlay showed an
//! empty result list with no reason, and `explain` only lists
//! operators generically (it does not know which operators the
//! index actually recognises, whether their values parse, or
//! whether two filters contradict each other).
//!
//! This module is the missing layer, pure and bounded:
//!
//! - [`diagnose_query`] validates a raw query against the
//!   operator grammar the index really implements (`ext:`,
//!   `size:`, `dm:`/`modified:`, `path:`, `name:`, `kind:`,
//!   `file:`/`folder:`/`empty:`, `content:`, `!`/`-` negation,
//!   `a|b` OR, quoted phrases), including near-miss operator
//!   names (`exts:pdf`, `modifed:week`) with a rewritten-query
//!   fix, invalid values, and contradictions that can never
//!   match (disjoint `ext:` sets, `kind:file kind:folder`,
//!   empty size/date intersections, reversed ranges).
//! - [`plan_relaxations`] turns a zero-result query into an
//!   ordered list of strictly-widening rewrites (fix/drop the
//!   broken operator, drop negations, drop date/size filters,
//!   drop extension/kind/path filters, phrase to terms,
//!   OR-ify plain terms, operators off, first term only).
//!   Every rewrite is built only from the user's own tokens,
//!   is non-empty, differs from the original, and duplicates
//!   collapse. Nothing is invented: no synonym expansion, no
//!   network dictionary (that stays `explain::suggest_corrections`,
//!   which needs candidate titles this layer does not hold).
//! - [`recovery_report`] bundles both for the overlay/agent:
//!   diagnostics always, relaxations only when the caller
//!   reports zero results.
//!
//! Honest limits: the agent facade wires this behind
//! `AgentApi::explain_query`; overlay rendering of
//! diagnostics/relaxation chips is still integrator wiring,
//! like `explain`. Validation mirrors the index grammar as of this
//! writing — if the index gains an operator, add it to
//! [`KNOWN_OPERATORS`] and the value validator together, or
//! this layer will (safely, but noisily) call it unknown.
//! Relative date windows (`week`, `7d`) are validated for
//! shape only; contradiction checks use absolute dates and
//! the `today`/`yesterday` pair, never a guessed clock.

use crate::model::is_format_char;

/// Operators the file index recognises (see module docs).
pub const KNOWN_OPERATORS: &[&str] = &[
    "content", "dm", "empty", "ext", "file", "files", "folder", "folders", "kind", "modified",
    "name", "path", "size",
];

/// Scan cap: a pasted megabyte is diagnosed as truncated, not
/// tokenised without bound. Well above the index term cap
/// (64 terms x 4096 chars would still be caught by term count
/// long before this byte cap matters for honest queries).
pub const MAX_DIAGNOSE_CHARS: usize = 16_384;
/// Mirrors the index caps: exceeding either matches nothing.
pub const MAX_INDEX_TERMS: usize = 64;
pub const MAX_INDEX_TERM_CHARS: usize = 4_096;
pub const MAX_DIAGNOSTICS: usize = 16;
pub const MAX_RELAXATIONS: usize = 8;
const MAX_ECHO_CHARS: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// The query (or this term) can never match as written.
    Error,
    /// Matches, but probably not what the user meant.
    Warning,
    /// Worth surfacing; behaviour is as documented.
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticKind {
    InvalidOperatorValue,
    EmptyOperatorValue,
    UnknownOperator,
    NearMissOperator,
    MarkerWithValue,
    ContradictoryFilters,
    TooManyTerms,
    TermTooLong,
    UnterminatedQuote,
    EmptyOrAlternative,
    NegationOfNothing,
    OnlyNegations,
    WildcardOnly,
    InputTruncated,
}

impl DiagnosticKind {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticKind::InvalidOperatorValue => "invalid operator value",
            DiagnosticKind::EmptyOperatorValue => "empty operator value",
            DiagnosticKind::UnknownOperator => "unknown operator",
            DiagnosticKind::NearMissOperator => "misspelled operator",
            DiagnosticKind::MarkerWithValue => "marker takes no value",
            DiagnosticKind::ContradictoryFilters => "contradictory filters",
            DiagnosticKind::TooManyTerms => "too many terms",
            DiagnosticKind::TermTooLong => "term too long",
            DiagnosticKind::UnterminatedQuote => "unterminated quote",
            DiagnosticKind::EmptyOrAlternative => "empty OR alternative",
            DiagnosticKind::NegationOfNothing => "negation of nothing",
            DiagnosticKind::OnlyNegations => "only exclusions",
            DiagnosticKind::WildcardOnly => "matches everything",
            DiagnosticKind::InputTruncated => "query truncated for diagnosis",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryDiagnostic {
    pub kind: DiagnosticKind,
    pub severity: Severity,
    /// The offending token, sanitised and bounded for display.
    /// Empty for whole-query diagnostics.
    pub token: String,
    pub message: String,
    /// A full rewritten query applying the obvious fix, when
    /// one exists (near-miss operator, marker value dropped).
    pub fix: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelaxationKind {
    FixOperator,
    DropBrokenOperators,
    DropNegations,
    DropDateSizeFilters,
    DropKindExtPathFilters,
    PhraseToTerms,
    OrPlainTerms,
    DropAllOperators,
    FirstTermOnly,
}

impl RelaxationKind {
    pub fn label(self) -> &'static str {
        match self {
            RelaxationKind::FixOperator => "fix the operator spelling",
            RelaxationKind::DropBrokenOperators => "remove the broken filter",
            RelaxationKind::DropNegations => "include excluded items",
            RelaxationKind::DropDateSizeFilters => "ignore date and size filters",
            RelaxationKind::DropKindExtPathFilters => "ignore type, extension and folder filters",
            RelaxationKind::PhraseToTerms => "match the words separately",
            RelaxationKind::OrPlainTerms => "match any of the words",
            RelaxationKind::DropAllOperators => "search the words only",
            RelaxationKind::FirstTermOnly => "search the first word only",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relaxation {
    pub kind: RelaxationKind,
    pub label: &'static str,
    /// The rewritten query to run if the user accepts.
    pub query: String,
    /// Tokens this rewrite removed or changed, sanitised.
    pub changed: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub diagnostics: Vec<QueryDiagnostic>,
    /// Empty unless the caller reported zero results.
    pub relaxations: Vec<Relaxation>,
}

impl RecoveryReport {
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    /// One-line, display-safe summary for an empty-results row.
    pub fn summary(&self) -> String {
        if let Some(first) = self
            .diagnostics
            .iter()
            .find(|d| d.severity == Severity::Error)
        {
            return first.message.clone();
        }
        if let Some(first) = self.relaxations.first() {
            return format!("No matches. Try: {}.", first.label);
        }
        if let Some(first) = self.diagnostics.first() {
            return first.message.clone();
        }
        "No matches.".to_string()
    }
}

// ------------------------------------------------------------ tokenising

/// Split like the index does: whitespace separates terms,
/// double quotes group (backslash escapes inside quotes), an
/// unterminated quote runs to the end. Raw spellings are kept
/// so rewrites preserve the user's own tokens.
fn split_terms(raw: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in raw.chars() {
        if escaped {
            escaped = false;
            current.push(c);
            continue;
        }
        match c {
            '\\' if in_quotes => {
                escaped = true;
                current.push(c);
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    terms.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        terms.push(current);
    }
    terms
}

fn echo(token: &str) -> String {
    let cleaned: String = token
        .chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(MAX_ECHO_CHARS)
        .collect();
    if token.chars().count() > MAX_ECHO_CHARS {
        format!("{cleaned}…")
    } else {
        cleaned
    }
}

/// One classified term. `body` is the term without negation.
#[derive(Clone, Debug)]
struct Term {
    raw: String,
    negated: bool,
    /// Lowercased operator name, when `body` is `name:value`
    /// with an alphabetic name (the index's operator shape).
    operator: Option<String>,
    value: String,
    phrase: bool,
}

fn classify(raw: &str) -> Term {
    let (negated, body) = if let Some(rest) = raw.strip_prefix('!') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('-') {
        // Overlay negation; a bare `-` or `-5`-style term is
        // still a negation of `5` in the overlay grammar.
        if rest.is_empty() {
            (false, raw)
        } else {
            (true, rest)
        }
    } else {
        (false, raw)
    };
    let phrase = body.starts_with('"');
    let (operator, value) = if phrase {
        (None, body.to_string())
    } else if let Some((name, value)) = body.split_once(':') {
        let name_lc = name.to_ascii_lowercase();
        if !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphabetic())
            && !body.contains(['/', '\\'])
        {
            (Some(name_lc), value.to_string())
        } else {
            (None, body.to_string())
        }
    } else {
        (None, body.to_string())
    };
    Term {
        raw: raw.to_string(),
        negated,
        operator,
        value,
        phrase,
    }
}

fn unquote(value: &str) -> &str {
    let value = value.strip_prefix('"').unwrap_or(value);
    value.strip_suffix('"').unwrap_or(value)
}

// ------------------------------------------------------------ value grammar
// Mirrors crabby_core::search value parsing (shape + range),
// reimplemented here so crabby-search does not depend on the
// index internals; the corpus tests pin the shared cases.

fn parse_size_value(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    let (digits, mult): (&str, u128) = if let Some(d) = s.strip_suffix("tb") {
        (d, 1024u128.pow(4))
    } else if let Some(d) = s.strip_suffix("gb") {
        (d, 1024u128.pow(3))
    } else if let Some(d) = s.strip_suffix("mb") {
        (d, 1024u128.pow(2))
    } else if let Some(d) = s.strip_suffix("kb") {
        (d, 1024)
    } else if let Some(d) = s.strip_suffix('b') {
        (d, 1)
    } else {
        (s.as_str(), 1)
    };
    let (int_part, frac_part) = match digits.split_once('.') {
        Some((i, f)) => (i, f),
        None => (digits, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 18
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || (digits.contains('.') && frac_part.is_empty())
    {
        return None;
    }
    let int_value: u128 = int_part.parse().ok()?;
    let mut bytes = int_value.checked_mul(mult)?;
    if !frac_part.is_empty() {
        let frac_value: u128 = frac_part.parse().ok()?;
        let denom = 10u128.pow(frac_part.len() as u32);
        bytes = bytes.checked_add(frac_value * mult / denom)?;
    }
    u64::try_from(bytes).ok()
}

/// (lower inclusive-ish bound, upper bound) for contradiction
/// checks; strictness is folded in by nudging by one byte.
fn size_bounds(s: &str) -> Option<(u64, u64)> {
    let s = s.to_ascii_lowercase();
    if let Some((lo, hi)) = s.split_once("..") {
        let (lo, hi) = (parse_size_value(lo)?, parse_size_value(hi)?);
        return (lo <= hi).then_some((lo, hi));
    }
    if let Some(v) = s.strip_prefix(">=") {
        Some((parse_size_value(v)?, u64::MAX))
    } else if let Some(v) = s.strip_prefix("<=") {
        Some((0, parse_size_value(v)?))
    } else if let Some(v) = s.strip_prefix('>') {
        Some((parse_size_value(v)?.saturating_add(1), u64::MAX))
    } else if let Some(v) = s.strip_prefix('<') {
        let v = parse_size_value(v)?;
        // size:<0 can never match; it is an invalid value,
        // not an underflowing bound.
        if v == 0 {
            None
        } else {
            Some((0, v - 1))
        }
    } else if let Some(v) = s.strip_prefix('=') {
        let v = parse_size_value(v)?;
        Some((v, v))
    } else {
        let v = parse_size_value(&s)?;
        Some((v, v))
    }
}

fn is_real_date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (y, m, d): (u32, u32, u32) = (
        parts[0].parse().unwrap_or(0),
        parts[1].parse().unwrap_or(0),
        parts[2].parse().unwrap_or(0),
    );
    if !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    d <= days
}

/// Absolute-date bounds as YYYY-MM-DD strings (lexicographic =
/// chronological). `None` for relative windows and invalid
/// values; the caller distinguishes via `valid_date_value`.
fn date_bounds(s: &str) -> Option<(String, String)> {
    let s = s.to_ascii_lowercase();
    if let Some((lo, hi)) = s.split_once("..") {
        return (is_real_date(lo) && is_real_date(hi) && lo <= hi)
            .then(|| (lo.to_string(), hi.to_string()));
    }
    if let Some(v) = s.strip_prefix('>') {
        return is_real_date(v).then(|| (v.to_string(), "9999-12-31".to_string()));
    }
    if let Some(v) = s.strip_prefix('<') {
        return is_real_date(v).then(|| ("0000-01-01".to_string(), v.to_string()));
    }
    is_real_date(&s).then(|| (s.clone(), s))
}

fn valid_date_value(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    match s.as_str() {
        "today" | "yesterday" | "week" | "month" | "year" => return true,
        _ => {}
    }
    if let Some(v) = s.strip_suffix('d') {
        let digits = v.strip_prefix(['>', '<']).unwrap_or(v);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return digits
                .parse::<i64>()
                .is_ok_and(|d| (0..=36_500).contains(&d));
        }
        // Fall through: a bare date never ends in `d`, so this
        // is simply invalid, but keep one exit path.
        return false;
    }
    if let Some((lo, hi)) = s.split_once("..") {
        return is_real_date(lo) && is_real_date(hi) && lo <= hi;
    }
    let v = s.strip_prefix(['>', '<']).unwrap_or(&s);
    is_real_date(v)
}

fn ext_list(value: &str) -> Option<Vec<String>> {
    let mut list: Vec<String> = Vec::new();
    for ext in value.to_ascii_lowercase().split(';') {
        let ext = ext.trim_start_matches('.');
        if ext.is_empty() {
            continue;
        }
        if ext.contains(['*', '?']) {
            return None;
        }
        if !list.iter().any(|e| e == ext) {
            list.push(ext.to_string());
        }
    }
    (!list.is_empty()).then_some(list)
}

fn kind_of(value: &str) -> Option<bool> {
    // Some(true) = files only, Some(false) = folders only.
    match value.to_ascii_lowercase().as_str() {
        "file" | "files" => Some(true),
        "folder" | "folders" | "dir" | "directory" => Some(false),
        _ => None,
    }
}

/// Why a recognised operator's value can never match, if so.
fn operator_value_error(op: &str, value: &str) -> Option<DiagnosticKind> {
    match op {
        "ext" => {
            if value.trim_matches(['.', ';']).is_empty() {
                Some(DiagnosticKind::EmptyOperatorValue)
            } else if ext_list(value).is_none() {
                Some(DiagnosticKind::InvalidOperatorValue)
            } else {
                None
            }
        }
        "size" => {
            if value.is_empty() {
                Some(DiagnosticKind::EmptyOperatorValue)
            } else if size_bounds(value).is_none() {
                Some(DiagnosticKind::InvalidOperatorValue)
            } else {
                None
            }
        }
        "dm" | "modified" => {
            if value.is_empty() {
                Some(DiagnosticKind::EmptyOperatorValue)
            } else if !valid_date_value(value) {
                Some(DiagnosticKind::InvalidOperatorValue)
            } else {
                None
            }
        }
        "kind" => {
            if value.is_empty() {
                Some(DiagnosticKind::EmptyOperatorValue)
            } else if kind_of(value).is_none() {
                Some(DiagnosticKind::InvalidOperatorValue)
            } else {
                None
            }
        }
        "path" | "name" => unquote(value)
            .is_empty()
            .then_some(DiagnosticKind::EmptyOperatorValue),
        "content" => {
            let phrase = unquote(value);
            // The index tokenises content; punctuation-only or
            // empty content has no tokens and matches nothing.
            if !phrase.chars().any(|c| c.is_alphanumeric()) {
                Some(DiagnosticKind::EmptyOperatorValue)
            } else {
                None
            }
        }
        "file" | "files" | "folder" | "folders" | "empty" => {
            (!value.is_empty()).then_some(DiagnosticKind::MarkerWithValue)
        }
        _ => None,
    }
}

fn value_hint(op: &str) -> &'static str {
    match op {
        "ext" => "use ext:pdf or ext:pdf;docx",
        "size" => "use size:>1mb, size:<=500kb or size:10kb..50mb",
        "dm" | "modified" => {
            "use modified:today, modified:week, modified:7d or modified:2026-01-01..2026-02-01"
        }
        "kind" => "use kind:file or kind:folder",
        "path" => "use path:downloads",
        "name" => "use name:report",
        "content" => "use content:word or content:\"exact phrase\"",
        "file" | "files" => "file: takes no value",
        "folder" | "folders" => "folder: takes no value",
        "empty" => "empty: takes no value",
        _ => "check the operator value",
    }
}

// ------------------------------------------------------------ near-miss

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > 2 {
        return usize::MAX;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

fn nearest_operator(name: &str) -> Option<&'static str> {
    KNOWN_OPERATORS
        .iter()
        .map(|op| (*op, edit_distance(name, op)))
        .filter(|(_, d)| *d <= 2)
        .min_by_key(|(_, d)| *d)
        .map(|(op, _)| op)
}

// ------------------------------------------------------------ diagnose

fn push(out: &mut Vec<QueryDiagnostic>, d: QueryDiagnostic) {
    if out.len() < MAX_DIAGNOSTICS {
        out.push(d);
    }
}

fn diag(
    kind: DiagnosticKind,
    severity: Severity,
    token: &str,
    message: String,
    fix: Option<String>,
) -> QueryDiagnostic {
    QueryDiagnostic {
        kind,
        severity,
        token: echo(token),
        message,
        fix,
    }
}

/// Validate `raw` against the index operator grammar. A clean
/// query returns no diagnostics (advisories included only when
/// they describe a real surprise: only-negations, `*` alone).
pub fn diagnose_query(raw: &str) -> Vec<QueryDiagnostic> {
    let mut out: Vec<QueryDiagnostic> = Vec::new();
    let truncated = raw.chars().count() > MAX_DIAGNOSE_CHARS;
    let bounded: String = raw.chars().take(MAX_DIAGNOSE_CHARS).collect();
    if truncated {
        push(
            &mut out,
            diag(
                DiagnosticKind::InputTruncated,
                Severity::Warning,
                "",
                "This query is very long; only the start was checked.".into(),
                None,
            ),
        );
    }
    let raw_terms = split_terms(&bounded);
    if raw_terms.len() > MAX_INDEX_TERMS {
        push(
            &mut out,
            diag(
                DiagnosticKind::TooManyTerms,
                Severity::Error,
                "",
                format!(
                    "This search has {} terms; at most {MAX_INDEX_TERMS} can match, so it matches nothing.",
                    raw_terms.len()
                ),
                None,
            ),
        );
    }
    // Unterminated quote anywhere (index treats rest as phrase).
    let mut in_quotes = false;
    let mut escaped = false;
    for c in bounded.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && in_quotes {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        }
    }
    if in_quotes {
        push(
            &mut out,
            diag(
                DiagnosticKind::UnterminatedQuote,
                Severity::Warning,
                "",
                "A quote is not closed; everything after it is treated as one phrase.".into(),
                None,
            ),
        );
    }

    let terms: Vec<Term> = raw_terms.iter().map(|t| classify(t)).collect();
    let rewrite_with = |idx: usize, replacement: &str| -> String {
        raw_terms
            .iter()
            .enumerate()
            .map(|(i, t)| if i == idx { replacement } else { t.as_str() })
            .collect::<Vec<_>>()
            .join(" ")
    };

    for (idx, term) in terms.iter().enumerate() {
        if term.raw.chars().count() > MAX_INDEX_TERM_CHARS {
            push(
                &mut out,
                diag(
                    DiagnosticKind::TermTooLong,
                    Severity::Error,
                    &term.raw,
                    format!(
                        "One term is longer than {MAX_INDEX_TERM_CHARS} characters, so the search matches nothing."
                    ),
                    None,
                ),
            );
            continue;
        }
        if term.raw == "!" || term.raw == "-" {
            push(
                &mut out,
                diag(
                    DiagnosticKind::NegationOfNothing,
                    Severity::Error,
                    &term.raw,
                    format!(
                        "`{}` excludes nothing; remove it or name what to exclude.",
                        echo(&term.raw)
                    ),
                    None,
                ),
            );
            continue;
        }
        if !term.phrase && term.raw.contains('|') {
            // OR alternatives: empty edges never match, and a
            // broken operator inside an OR silently kills only
            // that alternative — worth one warning, not silence.
            let body = term.raw.trim_start_matches(['!', '-']);
            let body = body.trim_start_matches('(').trim_end_matches(')');
            if body.split('|').any(|alt| alt.is_empty()) {
                push(
                    &mut out,
                    diag(
                        DiagnosticKind::EmptyOrAlternative,
                        Severity::Warning,
                        &term.raw,
                        format!(
                            "`{}` has an empty alternative around `|`; that alternative never matches.",
                            echo(&term.raw)
                        ),
                        None,
                    ),
                );
            }
            continue;
        }
        let Some(op) = term.operator.as_deref() else {
            continue;
        };
        if !KNOWN_OPERATORS.contains(&op) {
            // The index treats `foo:bar` as a literal name
            // search, which is almost never the intent when the
            // name is one typo away from a real operator.
            if let Some(near) = nearest_operator(op) {
                let sign = if term.negated { "!" } else { "" };
                let fixed = format!("{sign}{near}:{}", term.value);
                push(
                    &mut out,
                    diag(
                        DiagnosticKind::NearMissOperator,
                        Severity::Error,
                        &term.raw,
                        format!(
                            "`{}` is not a search operator; did you mean `{near}:`? As written it searches names containing the literal text.",
                            echo(&term.raw)
                        ),
                        Some(rewrite_with(idx, &fixed)),
                    ),
                );
            } else {
                push(
                    &mut out,
                    diag(
                        DiagnosticKind::UnknownOperator,
                        Severity::Warning,
                        &term.raw,
                        format!(
                            "`{op}:` is not a search operator; it searches names containing the literal text `{}`.",
                            echo(&term.raw)
                        ),
                        None,
                    ),
                );
            }
            continue;
        }
        if let Some(kind) = operator_value_error(op, &term.value) {
            let (severity, message, fix) = if kind == DiagnosticKind::MarkerWithValue {
                let sign = if term.negated { "!" } else { "" };
                (
                    Severity::Warning,
                    format!(
                        "`{}` is searched as literal text, because {}.",
                        echo(&term.raw),
                        value_hint(op)
                    ),
                    Some(rewrite_with(idx, &format!("{sign}{op}:"))),
                )
            } else if kind == DiagnosticKind::EmptyOperatorValue {
                (
                    Severity::Error,
                    format!(
                        "`{}` has no value, so the search matches nothing; {}.",
                        echo(&term.raw),
                        value_hint(op)
                    ),
                    None,
                )
            } else {
                (
                    Severity::Error,
                    format!(
                        "`{}` is not a valid {op} filter, so the search matches nothing; {}.",
                        echo(&term.raw),
                        value_hint(op)
                    ),
                    None,
                )
            };
            push(&mut out, diag(kind, severity, &term.raw, message, fix));
        }
    }

    diagnose_contradictions(&terms, &mut out);

    let positives = terms.iter().filter(|t| !t.negated).count();
    if !terms.is_empty() && positives == 0 {
        push(
            &mut out,
            diag(
                DiagnosticKind::OnlyNegations,
                Severity::Info,
                "",
                "This search only excludes; everything not excluded matches.".into(),
                None,
            ),
        );
    }
    if terms.len() == 1 && !terms[0].negated && terms[0].raw.trim_matches('*').is_empty() {
        push(
            &mut out,
            diag(
                DiagnosticKind::WildcardOnly,
                Severity::Info,
                &terms[0].raw,
                "This matches every indexed item.".into(),
                None,
            ),
        );
    }
    out
}

fn diagnose_contradictions(terms: &[Term], out: &mut Vec<QueryDiagnostic>) {
    // kind:file + kind:folder (incl. file:/folder: markers).
    let mut want_files = false;
    let mut want_folders = false;
    for t in terms.iter().filter(|t| !t.negated) {
        match t.operator.as_deref() {
            Some("kind") => match kind_of(&t.value) {
                Some(true) => want_files = true,
                Some(false) => want_folders = true,
                None => {}
            },
            Some("file") | Some("files") if t.value.is_empty() => want_files = true,
            Some("folder") | Some("folders") if t.value.is_empty() => want_folders = true,
            _ => {}
        }
    }
    if want_files && want_folders {
        push(
            out,
            diag(
                DiagnosticKind::ContradictoryFilters,
                Severity::Error,
                "",
                "This asks for files only and folders only at the same time, so it matches nothing.".into(),
                None,
            ),
        );
    }
    // Disjoint ext: sets: one file has one extension.
    let ext_sets: Vec<Vec<String>> = terms
        .iter()
        .filter(|t| !t.negated && t.operator.as_deref() == Some("ext"))
        .filter_map(|t| ext_list(&t.value))
        .collect();
    if ext_sets.len() > 1 {
        let mut common = ext_sets[0].clone();
        for set in &ext_sets[1..] {
            common.retain(|e| set.contains(e));
        }
        if common.is_empty() {
            push(
                out,
                diag(
                    DiagnosticKind::ContradictoryFilters,
                    Severity::Error,
                    "",
                    "The ext: filters share no extension, and a file has one extension, so this matches nothing. Use one ext:pdf;docx filter to allow either.".into(),
                    None,
                ),
            );
        }
    }
    // Empty size intersection.
    let mut lo = 0u64;
    let mut hi = u64::MAX;
    let mut size_filters = 0usize;
    for t in terms
        .iter()
        .filter(|t| !t.negated && t.operator.as_deref() == Some("size"))
    {
        if let Some((a, b)) = size_bounds(&t.value) {
            lo = lo.max(a);
            hi = hi.min(b);
            size_filters += 1;
        }
    }
    if size_filters > 1 && lo > hi {
        push(
            out,
            diag(
                DiagnosticKind::ContradictoryFilters,
                Severity::Error,
                "",
                "The size: filters do not overlap, so this matches nothing.".into(),
                None,
            ),
        );
    }
    // Empty absolute-date intersection, plus today+yesterday.
    let mut dlo = "0000-01-01".to_string();
    let mut dhi = "9999-12-31".to_string();
    let mut date_filters = 0usize;
    let mut today = false;
    let mut yesterday = false;
    for t in terms
        .iter()
        .filter(|t| !t.negated && matches!(t.operator.as_deref(), Some("dm") | Some("modified")))
    {
        match t.value.to_ascii_lowercase().as_str() {
            "today" => today = true,
            "yesterday" => yesterday = true,
            _ => {}
        }
        if let Some((a, b)) = date_bounds(&t.value) {
            if a > dlo {
                dlo = a;
            }
            if b < dhi {
                dhi = b;
            }
            date_filters += 1;
        }
    }
    if (date_filters > 1 && dlo > dhi) || (today && yesterday) {
        push(
            out,
            diag(
                DiagnosticKind::ContradictoryFilters,
                Severity::Error,
                "",
                "The date filters do not overlap, so this matches nothing.".into(),
                None,
            ),
        );
    }
}

// ------------------------------------------------------------ relaxations

fn is_broken(term: &Term) -> bool {
    match term.operator.as_deref() {
        Some(op) if KNOWN_OPERATORS.contains(&op) => {
            matches!(
                operator_value_error(op, &term.value),
                Some(DiagnosticKind::InvalidOperatorValue)
                    | Some(DiagnosticKind::EmptyOperatorValue)
            )
        }
        Some(op) => nearest_operator(op).is_some(),
        None => term.raw == "!" || term.raw == "-",
    }
}

fn is_plain(term: &Term) -> bool {
    term.operator.is_none() && !term.raw.contains('|')
}

/// Ordered widening rewrites for a zero-result query. Each is
/// built from the user's own tokens, non-empty, different
/// from the original, and de-duplicated; at most
/// [`MAX_RELAXATIONS`] are returned, least-widening first.
pub fn plan_relaxations(raw: &str) -> Vec<Relaxation> {
    let bounded: String = raw.chars().take(MAX_DIAGNOSE_CHARS).collect();
    let raw_terms = split_terms(&bounded);
    if raw_terms.is_empty() {
        return Vec::new();
    }
    let terms: Vec<Term> = raw_terms.iter().map(|t| classify(t)).collect();
    let original = raw_terms.join(" ");
    let mut out: Vec<Relaxation> = Vec::new();
    let mut offer = |kind: RelaxationKind, kept: Vec<String>, changed: Vec<String>| {
        let query = kept.join(" ");
        if query.is_empty() || query == original {
            return;
        }
        if out.iter().any(|r: &Relaxation| r.query == query) {
            return;
        }
        if out.len() < MAX_RELAXATIONS {
            out.push(Relaxation {
                kind,
                label: kind.label(),
                query,
                changed: changed.iter().map(|c| echo(c)).collect(),
            });
        }
    };
    let keep_where = |pred: &dyn Fn(&Term) -> bool| -> (Vec<String>, Vec<String>) {
        let mut kept = Vec::new();
        let mut changed = Vec::new();
        for t in &terms {
            if pred(t) {
                kept.push(t.raw.clone());
            } else {
                changed.push(t.raw.clone());
            }
        }
        (kept, changed)
    };

    // 1. Apply the first obvious fix (near-miss / marker).
    for d in diagnose_query(raw) {
        if let Some(fix) = d.fix {
            offer(RelaxationKind::FixOperator, vec![fix], vec![d.token]);
            break;
        }
    }
    // 2. Drop broken operators entirely.
    if terms.iter().any(is_broken) {
        let (kept, changed) = keep_where(&|t| !is_broken(t));
        offer(RelaxationKind::DropBrokenOperators, kept, changed);
    }
    // 3. Drop negations.
    if terms.iter().any(|t| t.negated) {
        let (kept, changed) = keep_where(&|t| !t.negated);
        offer(RelaxationKind::DropNegations, kept, changed);
    }
    // 4. Drop date/size filters.
    if terms.iter().any(|t| {
        matches!(
            t.operator.as_deref(),
            Some("dm") | Some("modified") | Some("size")
        )
    }) {
        let (kept, changed) = keep_where(&|t| {
            !matches!(
                t.operator.as_deref(),
                Some("dm") | Some("modified") | Some("size")
            )
        });
        offer(RelaxationKind::DropDateSizeFilters, kept, changed);
    }
    // 5. Drop kind/ext/path/name/content filters, keep words.
    if terms.iter().any(|t| {
        matches!(
            t.operator.as_deref(),
            Some("kind")
                | Some("ext")
                | Some("path")
                | Some("name")
                | Some("file")
                | Some("files")
                | Some("folder")
                | Some("folders")
                | Some("empty")
        )
    }) {
        let (kept, changed) = keep_where(&|t| {
            !matches!(
                t.operator.as_deref(),
                Some("kind")
                    | Some("ext")
                    | Some("path")
                    | Some("name")
                    | Some("file")
                    | Some("files")
                    | Some("folder")
                    | Some("folders")
                    | Some("empty")
            )
        });
        offer(RelaxationKind::DropKindExtPathFilters, kept, changed);
    }
    // 6. Phrase to separate terms.
    {
        let mut kept: Vec<String> = Vec::new();
        let mut changed: Vec<String> = Vec::new();
        for t in &terms {
            let phrase_text = if t.phrase && !t.negated {
                Some(unquote(&t.raw).to_string())
            } else if t.operator.as_deref() == Some("content") && !t.negated {
                Some(unquote(&t.value).to_string())
            } else {
                None
            };
            match phrase_text {
                Some(text) if text.split_whitespace().count() > 1 => {
                    changed.push(t.raw.clone());
                    if t.operator.as_deref() == Some("content") {
                        kept.extend(text.split_whitespace().map(|w| format!("content:{w}")));
                    } else {
                        kept.extend(text.split_whitespace().map(str::to_string));
                    }
                }
                _ => kept.push(t.raw.clone()),
            }
        }
        if !changed.is_empty() {
            offer(RelaxationKind::PhraseToTerms, kept, changed);
        }
    }
    // 7. OR-ify positive plain terms, keep operators as-is.
    {
        let plain: Vec<&Term> = terms
            .iter()
            .filter(|t| !t.negated && is_plain(t) && !t.phrase)
            .collect();
        if plain.len() > 1 {
            let mut kept: Vec<String> = Vec::new();
            let mut inserted = false;
            for t in &terms {
                if !t.negated && is_plain(t) && !t.phrase {
                    if !inserted {
                        kept.push(
                            plain
                                .iter()
                                .map(|p| p.raw.as_str())
                                .collect::<Vec<_>>()
                                .join("|"),
                        );
                        inserted = true;
                    }
                } else {
                    kept.push(t.raw.clone());
                }
            }
            offer(
                RelaxationKind::OrPlainTerms,
                kept,
                plain.iter().map(|p| p.raw.clone()).collect(),
            );
        }
    }
    // 8. Plain positive words only.
    {
        let (kept, changed) = keep_where(&|t| !t.negated && is_plain(t));
        if !changed.is_empty() {
            offer(RelaxationKind::DropAllOperators, kept, changed);
        }
    }
    // 9. First positive plain word only.
    if let Some(first) = terms
        .iter()
        .find(|t| !t.negated && is_plain(t) && !t.phrase)
    {
        offer(
            RelaxationKind::FirstTermOnly,
            vec![first.raw.clone()],
            terms
                .iter()
                .filter(|t| t.raw != first.raw)
                .map(|t| t.raw.clone())
                .collect(),
        );
    }
    out
}

/// Diagnostics always; relaxations only on zero results, so a
/// query that matched is never second-guessed with rewrites.
pub fn recovery_report(raw: &str, result_count: usize) -> RecoveryReport {
    RecoveryReport {
        diagnostics: diagnose_query(raw),
        relaxations: if result_count == 0 {
            plan_relaxations(raw)
        } else {
            Vec::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(raw: &str) -> Vec<DiagnosticKind> {
        diagnose_query(raw).iter().map(|d| d.kind).collect()
    }
    fn errors(raw: &str) -> Vec<DiagnosticKind> {
        diagnose_query(raw)
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.kind)
            .collect()
    }

    #[test]
    fn valid_queries_are_clean() {
        for q in [
            "report ext:pdf size:>1mb modified:week path:downloads kind:file",
            "content:\"quarterly numbers\" !draft",
            "ext:pdf;docx dm:2026-01-01..2026-02-01 size:10kb..50mb",
            "modified:7d kind:folder empty:",
            "dm:>2024-02-29 modified:<2026-12-31 name:*.pdf",
            "report|memo ext:md",
            "size:>1.5mb size:>=500 size:<50mb",
            "C:\\Users\\report",
            "12:30 meeting",
            "",
        ] {
            assert_eq!(diagnose_query(q), vec![], "query: {q}");
        }
    }

    #[test]
    fn invalid_values_are_errors_with_hints() {
        for q in [
            "size:garbage",
            "size:>inf",
            "size:1e3mb",
            "size:50mb..10kb",
            "size:<0",
            "dm:2026-02-30",
            "dm:2023-02-29",
            "dm:banana",
            "modified:>99999d",
            "modified:2026-13-01",
            "kind:banana",
            "ext:p*f",
            "ext:p?f",
            "!size:garbage",
        ] {
            assert_eq!(
                errors(q),
                vec![DiagnosticKind::InvalidOperatorValue],
                "query: {q}"
            );
        }
        for q in [
            "ext:",
            "ext:.;",
            "size:",
            "dm:",
            "kind:",
            "path:",
            "name:",
            "content:",
            "content:\"!!!\"",
        ] {
            assert_eq!(
                errors(q),
                vec![DiagnosticKind::EmptyOperatorValue],
                "query: {q}"
            );
        }
        let d = diagnose_query("report size:garbage");
        assert!(d[0].message.contains("size:>1mb"), "{}", d[0].message);
    }

    #[test]
    fn near_miss_and_unknown_operators() {
        let d = diagnose_query("report exts:pdf");
        assert_eq!(d[0].kind, DiagnosticKind::NearMissOperator);
        assert_eq!(d[0].fix.as_deref(), Some("report ext:pdf"));
        // The fix itself diagnoses clean.
        assert!(diagnose_query(d[0].fix.as_ref().unwrap()).is_empty());
        let d = diagnose_query("modifed:week memo");
        assert_eq!(d[0].fix.as_deref(), Some("modified:week memo"));
        let d = diagnose_query("!conten:budget");
        assert_eq!(d[0].fix.as_deref(), Some("!content:budget"));
        // Far from every operator: warning, no invented fix.
        let d = diagnose_query("zebra:stripes");
        assert_eq!(
            kinds("zebra:stripes"),
            vec![DiagnosticKind::UnknownOperator]
        );
        assert_eq!(d[0].severity, Severity::Warning);
        assert_eq!(d[0].fix, None);
    }

    #[test]
    fn marker_with_value_warns_and_fixes() {
        let d = diagnose_query("empty:yes report");
        assert_eq!(d[0].kind, DiagnosticKind::MarkerWithValue);
        assert_eq!(d[0].fix.as_deref(), Some("empty: report"));
        assert!(diagnose_query("empty: report").is_empty());
    }

    #[test]
    fn contradictions_never_match() {
        for q in [
            "kind:file kind:folder",
            "file: folder:",
            "ext:pdf ext:docx",
            "ext:pdf;docx ext:png;jpg",
            "size:>10mb size:<1mb",
            "size:>=5mb size:<=5mb size:>5mb",
            "dm:2026-01-01..2026-01-31 dm:2026-03-01..2026-03-31",
            "modified:today modified:yesterday",
            "dm:>2026-06-01 dm:<2026-01-01",
        ] {
            assert!(
                errors(q).contains(&DiagnosticKind::ContradictoryFilters),
                "query: {q} -> {:?}",
                diagnose_query(q)
            );
        }
        // Overlapping filters are fine.
        for q in [
            "ext:pdf;docx ext:docx;md",
            "size:>1mb size:<10mb",
            "dm:2026-01-01..2026-12-31 dm:2026-06-01",
            "kind:file file:",
        ] {
            assert_eq!(diagnose_query(q), vec![], "query: {q}");
        }
    }

    #[test]
    fn caps_quotes_or_and_negation_edges() {
        let many = (0..65)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(errors(&many).contains(&DiagnosticKind::TooManyTerms));
        let long = "x".repeat(MAX_INDEX_TERM_CHARS + 1);
        assert!(errors(&long).contains(&DiagnosticKind::TermTooLong));
        assert!(kinds("\"unterminated phrase").contains(&DiagnosticKind::UnterminatedQuote));
        assert!(kinds("report||memo").contains(&DiagnosticKind::EmptyOrAlternative));
        assert!(kinds("|report").contains(&DiagnosticKind::EmptyOrAlternative));
        assert!(errors("!").contains(&DiagnosticKind::NegationOfNothing));
        assert!(kinds("!draft -memo").contains(&DiagnosticKind::OnlyNegations));
        assert!(kinds("*").contains(&DiagnosticKind::WildcardOnly));
        // Escaped quote inside a phrase is not unterminated.
        assert!(
            !kinds("content:\"say \\\"hi\\\" now\"").contains(&DiagnosticKind::UnterminatedQuote)
        );
    }

    #[test]
    fn hostile_input_is_bounded_and_sanitised() {
        let huge = "word ".repeat(20_000);
        let d = diagnose_query(&huge);
        assert!(d.len() <= MAX_DIAGNOSTICS);
        assert!(d.iter().any(|x| x.kind == DiagnosticKind::InputTruncated));
        // Bidi/control spoofing never reaches display fields.
        let spoof = "ext:\u{202e}pdf\u{0007} report\u{2066}";
        for d in diagnose_query(spoof) {
            assert!(!d.token.chars().any(|c| c.is_control() || is_format_char(c)));
            assert!(!d.message.chars().any(|c| c.is_control()));
        }
        for r in plan_relaxations(spoof) {
            assert!(r
                .changed
                .iter()
                .all(|c| c.chars().count() <= MAX_ECHO_CHARS + 1));
        }
        // Diagnostics cap holds under a wall of broken operators.
        let wall = "size:x ".repeat(200);
        assert!(diagnose_query(&wall).len() <= MAX_DIAGNOSTICS);
    }

    #[test]
    fn relaxations_widen_in_order_without_inventing() {
        let plan = plan_relaxations("quarterly report ext:pdf modified:week !draft");
        let queries: Vec<&str> = plan.iter().map(|r| r.query.as_str()).collect();
        assert_eq!(
            queries,
            vec![
                "quarterly report ext:pdf modified:week",
                "quarterly report ext:pdf !draft",
                "quarterly report modified:week !draft",
                "quarterly|report ext:pdf modified:week !draft",
                "quarterly report",
                "quarterly",
            ]
        );
        // Every rewrite is non-empty, different, de-duplicated.
        let mut seen = std::collections::BTreeSet::new();
        for r in &plan {
            assert!(!r.query.is_empty());
            assert!(seen.insert(r.query.clone()));
        }
    }

    #[test]
    fn relaxations_fix_and_drop_broken_first() {
        let plan = plan_relaxations("report exts:pdf size:garbage");
        assert_eq!(plan[0].kind, RelaxationKind::FixOperator);
        assert_eq!(plan[0].query, "report ext:pdf size:garbage");
        assert!(plan
            .iter()
            .any(|r| r.kind == RelaxationKind::DropBrokenOperators && r.query == "report"));
        // A lone broken operator has no honest widening but the fix.
        let plan = plan_relaxations("exts:pdf");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].query, "ext:pdf");
        // Nothing to relax.
        assert!(plan_relaxations("").is_empty());
        assert!(plan_relaxations("report").is_empty());
    }

    #[test]
    fn phrase_relaxation_splits_words() {
        let plan = plan_relaxations("content:\"quarterly numbers\" ext:pdf");
        assert!(plan
            .iter()
            .any(|r| r.query == "content:quarterly content:numbers ext:pdf"));
        let plan = plan_relaxations("\"quarterly numbers\" memo");
        assert!(plan.iter().any(|r| r.query == "quarterly numbers memo"));
    }

    #[test]
    fn report_gates_relaxations_on_zero_results() {
        let hit = recovery_report("report exts:pdf", 3);
        assert!(hit.has_errors());
        assert!(hit.relaxations.is_empty());
        let miss = recovery_report("report exts:pdf", 0);
        assert!(!miss.relaxations.is_empty());
        assert!(miss.summary().contains("exts:pdf"));
        let clean_miss = recovery_report("quarterly report", 0);
        assert!(clean_miss.diagnostics.is_empty());
        assert!(clean_miss.summary().starts_with("No matches. Try:"));
        assert_eq!(recovery_report("report", 1).summary(), "No matches.");
    }

    #[test]
    fn corpus_no_panics_and_bounded() {
        // Deterministic pseudo-random corpus over query-shaped
        // fragments: diagnosis/relaxation must never panic,
        // exceed caps, or emit an empty/duplicate rewrite.
        let fragments = [
            "report",
            "ext:pdf",
            "size:>1mb",
            "size:x",
            "!",
            "-",
            "|",
            "\"phrase words\"",
            "content:budget",
            "dm:today",
            "kind:file",
            "kind:folder",
            "*",
            "a|b",
            "exts:md",
            "path:downloads",
            "!draft",
            "modified:2026-02-30",
            "empty:",
            "name:*.txt",
            "((((",
            "))))",
            "\\",
            "\"",
            "content:\"a b\"",
            "-memo",
            "zebra:1",
        ];
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2_000 {
            let n = (next() % 8) as usize;
            let query = (0..n)
                .map(|_| fragments[(next() as usize) % fragments.len()])
                .collect::<Vec<_>>()
                .join(" ");
            let d = diagnose_query(&query);
            assert!(d.len() <= MAX_DIAGNOSTICS, "query: {query}");
            let plan = plan_relaxations(&query);
            assert!(plan.len() <= MAX_RELAXATIONS, "query: {query}");
            let mut seen = std::collections::BTreeSet::new();
            for r in &plan {
                assert!(!r.query.trim().is_empty(), "query: {query}");
                assert!(seen.insert(r.query.clone()), "query: {query}");
            }
        }
    }
}
