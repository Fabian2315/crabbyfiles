//! Leap-22 depth: INI/gitconfig inventory and lint,
//! Makefile inventory and lint, and DNS zone-file
//! inventory (this module), plus GraphQL, Protocol
//! Buffers and Prometheus exposition inventory
//! ([`crate::leap22_formats`]). All report-only: nothing
//! is executed, built, resolved, queried, scraped or
//! mutated.
//!
//! None of this duplicates earlier work: `analytics`
//! only *classifies* INI/SQL-shaped text (Leap-17 reads
//! SQL statements; nothing parsed INI sections/keys),
//! `structured` converts flat INI key/value pairs to a
//! table without section, duplicate or interpolation
//! analysis, Leap-20 lints Dockerfiles (image builds),
//! not Makefiles (targets/prerequisites/recipes), and no
//! earlier module reads DNS zone files, GraphQL
//! documents, `.proto` schemas or Prometheus exposition
//! text. The task-suggested candidates were already
//! covered and deliberately not repeated: MIME format
//! negotiation (`mime`), content classification
//! (`analytics`), SimHash/MinHash near-duplicates
//! (`fingerprint`), retention simulation (`analytics`,
//! `schedule`, `collections`), transform-chain validation
//! (`transform`, `bundle`) and paste-safety audit
//! (`paste`, Leap-16 shell lint).
//!
//! Privacy stance, matching Leap-15..21: effective-
//! sensitive entries (stored flag OR re-detection, see
//! [`Entry::is_sensitive`]) are excluded from every
//! history scan and no report carries a withheld count,
//! so a caller cannot learn how many sensitive entries
//! exist. Per-entry entry points refuse sensitive
//! entries; text handed in directly is refused when it
//! looks sensitive (anti-laundering). Beyond that gate,
//! *values are never stored*: INI/Makefile variable
//! values, DNS record data (TXT above all), GraphQL
//! string literals and argument values, proto option
//! values and Prometheus label/sample values are counted
//! or shape-classified only. A secret-shaped key /
//! variable / option / label name carrying a
//! non-placeholder value refuses the whole input.
//! Makefile recipes are reduced to a safe program
//! basename plus shape flags. Every name that could
//! appear in a report is re-checked with
//! [`looks_sensitive`] and withheld if it trips.
//!
//! Hostile-input hardening (Leap-13 lesson, #690):
//! history scans charge all work against byte budgets
//! before scanning; a set sensitive flag excludes in
//! O(1) uncharged; over-long entries are skipped before
//! any scan; flag-false entries are charged their full
//! length against the sensitivity budget *before*
//! detection, admitted entries against the parse budget;
//! an entry over the remaining budget is skipped
//! unscanned and never included unchecked. Direct text
//! over the scan cap is refused, not truncated. Parsing
//! is char-boundary safe, counts are capped before
//! allocation grows, arithmetic is checked/saturating,
//! nesting is depth-capped, and there are no pairwise
//! quadratic scans (hash maps plus one deterministic
//! sort each).

use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet};

/// Entries admitted to one Leap-22 history scan.
pub const MAX_LEAP22_ENTRIES: usize = 5_000;
/// Entries examined per history scan.
pub const MAX_LEAP22_EXAMINED: usize = 8_192;
/// Bytes of one entry / text input scanned.
pub const MAX_LEAP22_SCAN_BYTES: usize = 64 * 1024;
/// Sensitivity-detection byte budget per history scan.
pub const MAX_LEAP22_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
/// Parser byte budget per history scan.
pub const MAX_LEAP22_PARSE_BYTES: usize = 4 << 20;
/// Items listed in any one report.
pub const MAX_LEAP22_LISTED: usize = 256;
/// Lines examined by line-oriented scans.
pub const MAX_LEAP22_LINES: usize = 8_192;
/// Sections retained from one INI document.
pub const MAX_INI_SECTIONS: usize = 512;
/// Keys retained from one INI document.
pub const MAX_INI_KEYS: usize = 4_096;
/// Targets retained from one Makefile.
pub const MAX_MAKE_TARGETS: usize = 2_048;
/// Variables retained from one Makefile.
pub const MAX_MAKE_VARIABLES: usize = 2_048;
/// Records retained from one DNS zone file.
pub const MAX_ZONE_RECORDS: usize = 4_096;

/// The single gate every Leap-22 history scan passes
/// through. See module docs for the charging rules.
pub(crate) fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP22_EXAMINED) {
        if out.len() >= MAX_LEAP22_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP22_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP22_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP22_PARSE_BYTES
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

pub(crate) fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP22_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP22_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

pub(crate) fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP22_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP22_SCAN_BYTES} byte scan cap"
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

pub(crate) fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP22_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP22_LISTED}"));
    }
    Ok(())
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// A report label, or `None` when withheld: empty,
/// control-bearing, or sensitive-looking on re-check.
pub(crate) fn safe_label(raw: &str, max_chars: usize) -> Option<String> {
    let label = truncate_chars(raw.trim(), max_chars);
    if label.is_empty() || label.chars().any(|c| c.is_control()) {
        return None;
    }
    if looks_sensitive(&label) {
        return None;
    }
    Some(label)
}

pub(crate) fn is_placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches('"').trim_matches('\'').trim();
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        || (v.starts_with("${") && v.ends_with('}'))
        || (v.starts_with('$')
            && v.len() > 1
            && v[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'))
        || (v.starts_with("$(") && v.ends_with(')'))
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "redacted" | "placeholder" | "example" | "changeme" | "your-token" | "token"
        )
}

/// Secret-shaped names (keys, variables, options,
/// labels, GraphQL variables).
pub(crate) fn secret_shaped_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "access_key",
        "credential",
        "auth_key",
        "client_secret",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

pub(crate) fn top_counts(map: &HashMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

pub(crate) fn bump(map: &mut HashMap<String, usize>, key: &str) {
    if map.len() >= 4_096 && !map.contains_key(key) {
        return;
    }
    *map.entry(key.to_string()).or_insert(0) += 1;
}

pub(crate) fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Shape of a value, without keeping the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueShape {
    Empty,
    Boolean,
    Integer,
    Float,
    Path,
    Url,
    Quoted,
    List,
    Reference,
    Text,
}

impl ValueShape {
    pub fn label(self) -> &'static str {
        match self {
            ValueShape::Empty => "empty",
            ValueShape::Boolean => "boolean",
            ValueShape::Integer => "integer",
            ValueShape::Float => "float",
            ValueShape::Path => "path",
            ValueShape::Url => "url",
            ValueShape::Quoted => "quoted",
            ValueShape::List => "list",
            ValueShape::Reference => "reference",
            ValueShape::Text => "text",
        }
    }
}

pub(crate) fn value_shape(raw: &str) -> ValueShape {
    let v = raw.trim();
    if v.is_empty() {
        return ValueShape::Empty;
    }
    if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
        || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
    {
        return ValueShape::Quoted;
    }
    let lower = v.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off"
    ) {
        return ValueShape::Boolean;
    }
    if v.contains("${") || v.contains("$(") || v.contains("%(") {
        return ValueShape::Reference;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return ValueShape::Url;
    }
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return ValueShape::Integer;
    }
    if v.parse::<f64>().is_ok() && v.bytes().any(|b| b.is_ascii_digit()) {
        return ValueShape::Float;
    }
    if v.starts_with('/') || v.starts_with("~/") || v.starts_with("./") || v.starts_with("../") {
        return ValueShape::Path;
    }
    if v.contains(',') || v.contains(';') {
        return ValueShape::List;
    }
    ValueShape::Text
}

pub(crate) fn shape_counts(shapes: &HashMap<ValueShape, usize>) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = shapes
        .iter()
        .map(|(s, n)| (s.label().to_string(), *n))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items
}

/// Join logical lines: a trailing backslash continues
/// the line (INI, Makefile, zone files all do this).
/// Bounded by line cap and per-line byte cap.
pub(crate) fn logical_lines(text: &str) -> Vec<(usize, String, bool)> {
    // (first line number 1-based, joined text, was-continued)
    let mut out: Vec<(usize, String, bool)> = Vec::new();
    let mut current: Option<(usize, String, bool)> = None;
    for (idx, raw) in text.lines().take(MAX_LEAP22_LINES).enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let continued = line.ends_with('\\') && !line.ends_with("\\\\");
        let piece = if continued {
            &line[..line.len() - 1]
        } else {
            line
        };
        match &mut current {
            None => {
                current = Some((idx + 1, truncate_chars(piece, 8_192), false));
            }
            Some((_, buf, was)) => {
                *was = true;
                if buf.len() < 16_384 {
                    buf.push_str(&truncate_chars(piece, 8_192));
                }
            }
        }
        if !continued {
            if let Some(done) = current.take() {
                out.push(done);
            }
        }
        if out.len() >= MAX_LEAP22_LINES {
            break;
        }
    }
    if let Some(done) = current.take() {
        out.push(done);
    }
    out
}

// ---------------------------------------------------------------- INI

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IniFindingKind {
    DuplicateKey,
    DuplicateSection,
    EmptySection,
    KeyOutsideSection,
    MissingValue,
    MalformedLine,
    UnterminatedSection,
    InterpolationRef,
    UnknownInterpolation,
    QuotedValue,
    InlineComment,
    DeepSubsection,
    LongValue,
    CaseVariantKey,
}

impl IniFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            IniFindingKind::DuplicateKey => "duplicate-key",
            IniFindingKind::DuplicateSection => "duplicate-section",
            IniFindingKind::EmptySection => "empty-section",
            IniFindingKind::KeyOutsideSection => "key-outside-section",
            IniFindingKind::MissingValue => "missing-value",
            IniFindingKind::MalformedLine => "malformed-line",
            IniFindingKind::UnterminatedSection => "unterminated-section",
            IniFindingKind::InterpolationRef => "interpolation-ref",
            IniFindingKind::UnknownInterpolation => "unknown-interpolation",
            IniFindingKind::QuotedValue => "quoted-value",
            IniFindingKind::InlineComment => "inline-comment",
            IniFindingKind::DeepSubsection => "deep-subsection",
            IniFindingKind::LongValue => "long-value",
            IniFindingKind::CaseVariantKey => "case-variant-key",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IniSection {
    /// Withheld (`None`) when unsafe to report.
    pub name: Option<String>,
    /// gitconfig-style `[section "subsection"]` part.
    pub subsection: Option<String>,
    pub key_count: usize,
    pub first_line: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IniReport {
    pub sections: Vec<IniSection>,
    pub section_count: usize,
    pub key_count: usize,
    pub comment_lines: usize,
    pub blank_lines: usize,
    /// Keys by name (safe labels only), most frequent.
    pub top_keys: Vec<(String, usize)>,
    pub value_shapes: Vec<(String, usize)>,
    pub distinct_values: usize,
    pub findings: Vec<(IniFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IniHit {
    pub entry_id: u64,
    pub section_count: usize,
    pub key_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct IniCensus {
    pub documents: usize,
    pub total_sections: usize,
    pub total_keys: usize,
    pub top_keys: Vec<(String, usize)>,
    pub findings: Vec<(IniFindingKind, usize)>,
    pub hits: Vec<IniHit>,
}

fn ini_findings_sorted(map: &HashMap<IniFindingKind, usize>) -> Vec<(IniFindingKind, usize)> {
    let mut items: Vec<(IniFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

/// Strip an inline comment (`;`/`#` preceded by space,
/// outside quotes). Returns (value, had_comment).
fn ini_strip_comment(value: &str) -> (&str, bool) {
    let bytes = value.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match (in_quote, bytes[i]) {
            (Some(q), b) if b == q => in_quote = None,
            (None, b'"' | b'\'') => in_quote = Some(bytes[i]),
            (None, b';' | b'#') if i > 0 && bytes[i - 1].is_ascii_whitespace() => {
                return (value[..i].trim_end(), true);
            }
            _ => {}
        }
        i += 1;
    }
    (value, false)
}

fn parse_ini(text: &str) -> Result<IniReport, String> {
    let mut sections: Vec<IniSection> = Vec::new();
    let mut section_keys: Vec<HashSet<String>> = Vec::new();
    let mut seen_sections: HashMap<String, usize> = HashMap::new();
    let mut all_keys: HashMap<String, usize> = HashMap::new();
    let mut key_names_lower: HashMap<String, HashSet<String>> = HashMap::new();
    let mut shapes: HashMap<ValueShape, usize> = HashMap::new();
    let mut distinct: HashSet<u64> = HashSet::new();
    let mut findings: HashMap<IniFindingKind, usize> = HashMap::new();
    let mut key_count = 0usize;
    let mut comment_lines = 0usize;
    let mut blank_lines = 0usize;
    let mut truncated = false;
    let mut current: Option<usize> = None;
    let mut defined_refs: HashSet<String> = HashSet::new();
    let mut pending_refs: Vec<String> = Vec::new();

    let note = |findings: &mut HashMap<IniFindingKind, usize>, kind: IniFindingKind| {
        *findings.entry(kind).or_insert(0) += 1;
    };

    for (line_no, raw, _continued) in logical_lines(text) {
        let line = raw.trim();
        if line.is_empty() {
            blank_lines += 1;
            continue;
        }
        if line.starts_with(';') || line.starts_with('#') {
            comment_lines += 1;
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || line.len() < 3 {
                note(&mut findings, IniFindingKind::UnterminatedSection);
                continue;
            }
            let inner = line[1..line.len() - 1].trim();
            // [section "subsection"] or [section.sub]
            let (name_raw, sub_raw) = match inner.split_once(char::is_whitespace) {
                Some((n, rest)) => {
                    let sub = rest.trim().trim_matches('"');
                    (n.trim(), Some(sub.to_string()))
                }
                None => match inner.rsplit_once('.') {
                    Some((n, sub)) if !n.is_empty() && !sub.is_empty() => {
                        (n, Some(sub.to_string()))
                    }
                    _ => (inner, None),
                },
            };
            if name_raw.is_empty() {
                note(&mut findings, IniFindingKind::MalformedLine);
                continue;
            }
            if inner.matches('.').count() >= 2 {
                note(&mut findings, IniFindingKind::DeepSubsection);
            }
            let identity = format!(
                "{}\u{1}{}",
                name_raw.to_ascii_lowercase(),
                sub_raw.clone().unwrap_or_default()
            );
            if seen_sections.contains_key(&identity) {
                note(&mut findings, IniFindingKind::DuplicateSection);
            }
            if sections.len() >= MAX_INI_SECTIONS {
                truncated = true;
                current = None;
                continue;
            }
            seen_sections.insert(identity, sections.len());
            sections.push(IniSection {
                name: safe_label(name_raw, 64),
                subsection: sub_raw.as_deref().and_then(|s| safe_label(s, 64)),
                key_count: 0,
                first_line: line_no,
            });
            section_keys.push(HashSet::new());
            current = Some(sections.len() - 1);
            continue;
        }
        // key = value | key : value | bare key (gitconfig bool)
        let (key_raw, value_raw) = match line.find(['=', ':']) {
            Some(pos) => (line[..pos].trim(), Some(line[pos + 1..].trim())),
            None => (line, None),
        };
        if key_raw.is_empty()
            || key_raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || key_raw.len() > 128
        {
            note(&mut findings, IniFindingKind::MalformedLine);
            continue;
        }
        if key_count >= MAX_INI_KEYS {
            truncated = true;
            continue;
        }
        let (value, had_comment) = match value_raw {
            Some(v) => ini_strip_comment(v),
            None => ("", false),
        };
        if secret_shaped_key(key_raw) && !is_placeholder_value(value) {
            return Err("secret-shaped key with a value is refused".into());
        }
        if had_comment {
            note(&mut findings, IniFindingKind::InlineComment);
        }
        if value_raw.is_none() || value.is_empty() {
            note(&mut findings, IniFindingKind::MissingValue);
        }
        if value.len() > 1_024 {
            note(&mut findings, IniFindingKind::LongValue);
        }
        let shape = value_shape(value);
        if shape == ValueShape::Quoted {
            note(&mut findings, IniFindingKind::QuotedValue);
        }
        *shapes.entry(shape).or_insert(0) += 1;
        if distinct.len() < 8_192 {
            distinct.insert(fnv1a(value));
        }
        // Interpolation references: %(name)s, ${name}, $name
        let mut rest = value;
        let mut refs_here = 0usize;
        while refs_here < 16 {
            let found = ["%(", "${"]
                .iter()
                .filter_map(|p| rest.find(p).map(|i| (i, *p)))
                .min_by_key(|(i, _)| *i);
            match found {
                Some((i, p)) => {
                    let after = &rest[i + p.len()..];
                    let end = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                        .unwrap_or(after.len());
                    if end > 0 && pending_refs.len() < 4_096 {
                        pending_refs.push(after[..end].to_ascii_lowercase());
                    }
                    refs_here += 1;
                    rest = &after[end.min(after.len())..];
                    if rest.is_empty() {
                        break;
                    }
                }
                None => break,
            }
        }
        if refs_here > 0 {
            note(&mut findings, IniFindingKind::InterpolationRef);
        }
        key_count += 1;
        defined_refs.insert(key_raw.to_ascii_lowercase());
        if let Some(label) = safe_label(key_raw, 64) {
            bump(&mut all_keys, &label);
        }
        let variants = key_names_lower
            .entry(key_raw.to_ascii_lowercase())
            .or_default();
        if variants.len() < 8 {
            variants.insert(key_raw.to_string());
        }
        match current {
            Some(idx) => {
                sections[idx].key_count += 1;
                if !section_keys[idx].insert(key_raw.to_ascii_lowercase()) {
                    note(&mut findings, IniFindingKind::DuplicateKey);
                }
            }
            None => note(&mut findings, IniFindingKind::KeyOutsideSection),
        }
    }
    for section in &sections {
        if section.key_count == 0 {
            note(&mut findings, IniFindingKind::EmptySection);
        }
    }
    for variants in key_names_lower.values() {
        if variants.len() > 1 {
            note(&mut findings, IniFindingKind::CaseVariantKey);
        }
    }
    let unknown = pending_refs
        .iter()
        .filter(|r| !defined_refs.contains(*r))
        .count();
    if unknown > 0 {
        *findings
            .entry(IniFindingKind::UnknownInterpolation)
            .or_insert(0) += unknown;
    }
    if sections.is_empty() && key_count == 0 {
        return Err("no INI sections or keys found".into());
    }
    Ok(IniReport {
        section_count: sections.len(),
        sections,
        key_count,
        comment_lines,
        blank_lines,
        top_keys: top_counts(&all_keys, 32),
        value_shapes: shape_counts(&shapes),
        distinct_values: distinct.len(),
        findings: ini_findings_sorted(&findings),
        truncated,
    })
}

fn looks_like_ini(text: &str) -> bool {
    let mut sections = 0usize;
    let mut pairs = 0usize;
    for line in text.lines().take(200) {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            sections += 1;
        } else if let Some((k, _)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty()
                && k.len() <= 64
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                pairs += 1;
            }
        }
    }
    sections >= 1 && pairs >= 1 || pairs >= 4 && sections >= 1
}

pub fn ini_report_text(text: &str) -> Result<IniReport, String> {
    check_text(text)?;
    parse_ini(text)
}

pub fn ini_report_entry(entry: &Entry) -> Result<IniReport, String> {
    check_entry(entry)?;
    parse_ini(&entry.text)
}

pub fn ini_census_history(history: &History, limit: usize) -> Result<IniCensus, String> {
    check_limit(limit)?;
    let mut census = IniCensus::default();
    let mut keys: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<IniFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_ini(&entry.text) {
            continue;
        }
        let Ok(report) = parse_ini(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_sections = census.total_sections.saturating_add(report.section_count);
        census.total_keys = census.total_keys.saturating_add(report.key_count);
        for (k, n) in &report.top_keys {
            *keys.entry(k.clone()).or_insert(0) += n;
        }
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(IniHit {
                entry_id: entry.id,
                section_count: report.section_count,
                key_count: report.key_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.top_keys = top_counts(&keys, 32);
    census.findings = ini_findings_sorted(&findings);
    Ok(census)
}

pub fn ini_summary_lines(report: &IniReport) -> Vec<String> {
    let mut lines = vec![format!(
        "INI: {} sections, {} keys, {} comments",
        report.section_count, report.key_count, report.comment_lines
    )];
    for section in report.sections.iter().take(16) {
        lines.push(format!(
            "  [{}] {} keys (line {})",
            section.name.as_deref().unwrap_or("(withheld)"),
            section.key_count,
            section.first_line
        ));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

// ------------------------------------------------------------- Makefile

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MakeFindingKind {
    DuplicateTarget,
    DuplicateVariable,
    PhonyWithoutTarget,
    TargetNotPhony,
    RecipeOutsideTarget,
    TabMissingRecipe,
    RecursiveVariable,
    ShellFunction,
    EvalFunction,
    IncludeDirective,
    ConditionalBlock,
    PatternRule,
    DoubleColonRule,
    AutomaticVariable,
    LongRecipe,
    UndefinedVariableRef,
    DangerousRecipe,
    OrderOnlyPrereq,
}

impl MakeFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            MakeFindingKind::DuplicateTarget => "duplicate-target",
            MakeFindingKind::DuplicateVariable => "duplicate-variable",
            MakeFindingKind::PhonyWithoutTarget => "phony-without-target",
            MakeFindingKind::TargetNotPhony => "target-not-phony",
            MakeFindingKind::RecipeOutsideTarget => "recipe-outside-target",
            MakeFindingKind::TabMissingRecipe => "tab-missing-recipe",
            MakeFindingKind::RecursiveVariable => "recursive-variable",
            MakeFindingKind::ShellFunction => "shell-function",
            MakeFindingKind::EvalFunction => "eval-function",
            MakeFindingKind::IncludeDirective => "include-directive",
            MakeFindingKind::ConditionalBlock => "conditional-block",
            MakeFindingKind::PatternRule => "pattern-rule",
            MakeFindingKind::DoubleColonRule => "double-colon-rule",
            MakeFindingKind::AutomaticVariable => "automatic-variable",
            MakeFindingKind::LongRecipe => "long-recipe",
            MakeFindingKind::UndefinedVariableRef => "undefined-variable-ref",
            MakeFindingKind::DangerousRecipe => "dangerous-recipe",
            MakeFindingKind::OrderOnlyPrereq => "order-only-prereq",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MakeTarget {
    pub name: Option<String>,
    pub prereq_count: usize,
    pub recipe_lines: usize,
    pub is_phony: bool,
    pub is_pattern: bool,
    pub first_line: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MakeReport {
    pub targets: Vec<MakeTarget>,
    pub target_count: usize,
    pub variable_count: usize,
    pub recipe_lines: usize,
    /// Recipe program basenames only, most frequent.
    pub top_programs: Vec<(String, usize)>,
    pub top_variables: Vec<(String, usize)>,
    pub value_shapes: Vec<(String, usize)>,
    pub findings: Vec<(MakeFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MakeHit {
    pub entry_id: u64,
    pub target_count: usize,
    pub variable_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct MakeCensus {
    pub documents: usize,
    pub total_targets: usize,
    pub total_variables: usize,
    pub top_programs: Vec<(String, usize)>,
    pub findings: Vec<(MakeFindingKind, usize)>,
    pub hits: Vec<MakeHit>,
}

fn make_findings_sorted(map: &HashMap<MakeFindingKind, usize>) -> Vec<(MakeFindingKind, usize)> {
    let mut items: Vec<(MakeFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

/// Program basename of a recipe line: strip prefixes
/// (`@`, `-`, `+`), leading `VAR=val` env assignments and
/// directories. Arguments are never kept.
fn recipe_program(line: &str) -> Option<String> {
    let mut rest = line.trim_start_matches(['@', '-', '+', ' ', '\t']);
    loop {
        let first = rest.split_whitespace().next()?;
        if let Some((k, _)) = first.split_once('=') {
            if !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && rest.len() > first.len()
            {
                rest = rest[first.len()..].trim_start();
                continue;
            }
        }
        let base = first.rsplit('/').next().unwrap_or(first);
        let base = base.trim_matches(['"', '\'', ';', '&', '|']);
        if base.is_empty() || base.starts_with('$') || base.len() > 64 {
            return None;
        }
        return safe_label(base, 64);
    }
}

fn parse_makefile(text: &str) -> Result<MakeReport, String> {
    let mut targets: Vec<MakeTarget> = Vec::new();
    let mut target_names: HashSet<String> = HashSet::new();
    let mut phony: HashSet<String> = HashSet::new();
    let mut variables: HashMap<String, usize> = HashMap::new();
    let mut shapes: HashMap<ValueShape, usize> = HashMap::new();
    let mut programs: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<MakeFindingKind, usize> = HashMap::new();
    let mut recipe_lines = 0usize;
    let mut truncated = false;
    // All targets of a multi-target rule own its recipe.
    let mut current: Vec<usize> = Vec::new();
    let mut refs: Vec<String> = Vec::new();

    let note = |f: &mut HashMap<MakeFindingKind, usize>, k: MakeFindingKind| {
        *f.entry(k).or_insert(0) += 1;
    };

    for (line_no, raw, _continued) in logical_lines(text) {
        if raw.starts_with('\t') {
            let body = raw.trim();
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            recipe_lines += 1;
            if current.is_empty() {
                note(&mut findings, MakeFindingKind::RecipeOutsideTarget);
            } else {
                for idx in &current {
                    targets[*idx].recipe_lines += 1;
                }
            }
            if body.len() > 512 {
                note(&mut findings, MakeFindingKind::LongRecipe);
            }
            if body.contains("$@")
                || body.contains("$<")
                || body.contains("$^")
                || body.contains("$*")
                || body.contains("$?")
            {
                note(&mut findings, MakeFindingKind::AutomaticVariable);
            }
            let lower = body.to_ascii_lowercase();
            if lower.contains("rm -rf /")
                || lower.contains("curl") && lower.contains("| sh")
                || lower.contains("wget") && lower.contains("| sh")
                || lower.contains("chmod 777")
                || lower.contains("dd if=")
            {
                note(&mut findings, MakeFindingKind::DangerousRecipe);
            }
            if let Some(program) = recipe_program(body) {
                bump(&mut programs, &program);
            }
            collect_make_refs(body, &mut refs);
            continue;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Strip trailing comment outside quotes (simple).
        let line = match line.find(" #") {
            Some(pos) => line[..pos].trim_end(),
            None => line,
        };
        if line.contains("$(shell") {
            note(&mut findings, MakeFindingKind::ShellFunction);
        }
        if line.contains("$(eval") {
            note(&mut findings, MakeFindingKind::EvalFunction);
        }
        if line.starts_with("include ") || line.starts_with("-include ") || line == "include" {
            note(&mut findings, MakeFindingKind::IncludeDirective);
            current.clear();
            continue;
        }
        if line.starts_with("ifeq")
            || line.starts_with("ifneq")
            || line.starts_with("ifdef")
            || line.starts_with("ifndef")
            || line == "else"
            || line == "endif"
        {
            note(&mut findings, MakeFindingKind::ConditionalBlock);
            continue;
        }
        if let Some(rest) = line.strip_prefix(".PHONY:") {
            for name in rest.split_whitespace().take(256) {
                if phony.len() < 2_048 {
                    phony.insert(name.to_string());
                }
            }
            current.clear();
            continue;
        }
        // Variable assignment: NAME op value, op in
        // = := ::= ?= += != (but not a target rule: a rule
        // has ':' before any '=' or no '=' at all).
        if let Some((name, op, value)) = split_make_assignment(line) {
            if secret_shaped_key(name) && !is_placeholder_value(value) {
                return Err("secret-shaped variable with a value is refused".into());
            }
            if variables.len() >= MAX_MAKE_VARIABLES && !variables.contains_key(name) {
                truncated = true;
            } else {
                let count = variables.entry(name.to_string()).or_insert(0);
                *count += 1;
                if *count > 1 && op != "+=" {
                    note(&mut findings, MakeFindingKind::DuplicateVariable);
                }
            }
            if op == "=" {
                note(&mut findings, MakeFindingKind::RecursiveVariable);
            }
            *shapes.entry(value_shape(value)).or_insert(0) += 1;
            collect_make_refs(value, &mut refs);
            current.clear();
            continue;
        }
        // Target rule: names : prereqs [| order-only]
        if let Some(colon) = find_rule_colon(line) {
            let (names_part, rest) = line.split_at(colon);
            let double_colon = rest.starts_with("::");
            let rest = rest.trim_start_matches(':').trim();
            if double_colon {
                note(&mut findings, MakeFindingKind::DoubleColonRule);
            }
            let (prereqs, order_only) = match rest.split_once('|') {
                Some((p, o)) => (p, Some(o)),
                None => (rest, None),
            };
            if order_only.is_some() {
                note(&mut findings, MakeFindingKind::OrderOnlyPrereq);
            }
            let prereq_count = prereqs.split_whitespace().count()
                + order_only
                    .map(|o| o.split_whitespace().count())
                    .unwrap_or(0);
            collect_make_refs(rest, &mut refs);
            let mut rule_targets: Vec<usize> = Vec::new();
            for name in names_part.split_whitespace().take(64) {
                if name.starts_with('.') && name != ".PHONY" {
                    // Special targets (.SUFFIXES etc.): count
                    // as targets but never phony-flag them.
                }
                let is_pattern = name.contains('%');
                if is_pattern {
                    note(&mut findings, MakeFindingKind::PatternRule);
                }
                if !target_names.insert(name.to_string()) {
                    note(&mut findings, MakeFindingKind::DuplicateTarget);
                }
                if targets.len() >= MAX_MAKE_TARGETS {
                    truncated = true;
                    continue;
                }
                targets.push(MakeTarget {
                    name: safe_label(name, 96),
                    prereq_count,
                    recipe_lines: 0,
                    is_phony: false,
                    is_pattern,
                    first_line: line_no,
                });
                rule_targets.push(targets.len() - 1);
            }
            current = rule_targets;
            continue;
        }
        // Non-tab line while a target is open and it is not
        // a rule/assignment: likely a recipe missing its tab.
        if !current.is_empty() {
            note(&mut findings, MakeFindingKind::TabMissingRecipe);
        }
    }
    for target in targets.iter_mut() {
        if let Some(name) = &target.name {
            target.is_phony = phony.contains(name);
        }
    }
    for name in &phony {
        if !target_names.contains(name) {
            note(&mut findings, MakeFindingKind::PhonyWithoutTarget);
        }
    }
    // Heuristic: common phony-style names with recipes but
    // no .PHONY declaration.
    for target in &targets {
        if let Some(name) = &target.name {
            if !target.is_phony
                && target.recipe_lines > 0
                && matches!(
                    name.as_str(),
                    "all"
                        | "clean"
                        | "test"
                        | "check"
                        | "install"
                        | "build"
                        | "run"
                        | "fmt"
                        | "lint"
                        | "help"
                        | "dist"
                        | "deploy"
                )
            {
                note(&mut findings, MakeFindingKind::TargetNotPhony);
            }
        }
    }
    let undefined = refs
        .iter()
        .filter(|r| {
            !variables.contains_key(*r)
                && !matches!(
                    r.as_str(),
                    "CC" | "CXX"
                        | "CFLAGS"
                        | "CXXFLAGS"
                        | "LDFLAGS"
                        | "LDLIBS"
                        | "AR"
                        | "RM"
                        | "MAKE"
                        | "SHELL"
                        | "CURDIR"
                        | "HOME"
                        | "PATH"
                        | "PREFIX"
                        | "DESTDIR"
                )
        })
        .count();
    if undefined > 0 {
        *findings
            .entry(MakeFindingKind::UndefinedVariableRef)
            .or_insert(0) += undefined;
    }
    if targets.is_empty() && variables.is_empty() {
        return Err("no Makefile targets or variables found".into());
    }
    Ok(MakeReport {
        target_count: targets.len(),
        targets,
        variable_count: variables.len(),
        recipe_lines,
        top_programs: top_counts(&programs, 32),
        top_variables: top_counts(
            &variables
                .iter()
                .filter_map(|(k, v)| safe_label(k, 64).map(|label| (label, *v)))
                .collect(),
            32,
        ),
        value_shapes: shape_counts(&shapes),
        findings: make_findings_sorted(&findings),
        truncated,
    })
}

fn collect_make_refs(text: &str, refs: &mut Vec<String>) {
    let mut rest = text;
    while refs.len() < 4_096 {
        let Some(pos) = rest.find("$(").or_else(|| rest.find("${")) else {
            break;
        };
        let after = &rest[pos + 2..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        if end > 0 {
            // Function calls $(shell ...) name a function,
            // not a variable; the next char is a space.
            let is_call = after[end..].starts_with(char::is_whitespace);
            if !is_call {
                refs.push(after[..end].to_string());
            }
        }
        if end >= after.len() {
            break;
        }
        rest = &after[end..];
    }
}

fn split_make_assignment(line: &str) -> Option<(&str, &'static str, &str)> {
    for op in ["::=", ":=", "?=", "+=", "!=", "="] {
        if let Some(pos) = line.find(op) {
            // A rule colon before the '=' means target-
            // specific variable or rule; only accept plain
            // assignments here.
            if op == "=" {
                if let Some(colon) = line.find(':') {
                    if colon < pos {
                        return None;
                    }
                }
            }
            let name = line[..pos].trim();
            let name = name.strip_prefix("export ").unwrap_or(name).trim();
            let name = name.strip_prefix("override ").unwrap_or(name).trim();
            if name.is_empty()
                || name.len() > 128
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return None;
            }
            return Some((name, op, line[pos + op.len()..].trim()));
        }
    }
    None
}

fn find_rule_colon(line: &str) -> Option<usize> {
    // First ':' not inside $(...) and not a URL scheme.
    let bytes = line.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'{' if i > 0 && bytes[i - 1] == b'$' => depth += 1,
            b')' | b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => {
                if line[i..].starts_with("://") {
                    return None;
                }
                return Some(i);
            }
            b'=' if depth == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn looks_like_makefile(text: &str) -> bool {
    let mut rules = 0usize;
    let mut recipes = 0usize;
    let mut assigns = 0usize;
    for line in text.lines().take(300) {
        if line.starts_with('\t') && !line.trim().is_empty() {
            recipes += 1;
        } else if line.starts_with(".PHONY:") {
            rules += 2;
        } else if split_make_assignment(line.trim()).is_some() {
            assigns += 1;
        } else if find_rule_colon(line.trim()).is_some()
            && line.trim().split(':').next().is_some_and(|n| {
                !n.is_empty() && !n.contains(char::is_whitespace)
                    || n.split_whitespace().count() <= 4
            })
        {
            rules += 1;
        }
    }
    rules >= 1 && recipes >= 1 || rules >= 3 || assigns >= 2 && recipes >= 1
}

pub fn make_report_text(text: &str) -> Result<MakeReport, String> {
    check_text(text)?;
    parse_makefile(text)
}

pub fn make_report_entry(entry: &Entry) -> Result<MakeReport, String> {
    check_entry(entry)?;
    parse_makefile(&entry.text)
}

pub fn make_census_history(history: &History, limit: usize) -> Result<MakeCensus, String> {
    check_limit(limit)?;
    let mut census = MakeCensus::default();
    let mut programs: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<MakeFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_makefile(&entry.text) {
            continue;
        }
        let Ok(report) = parse_makefile(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_targets = census.total_targets.saturating_add(report.target_count);
        census.total_variables = census.total_variables.saturating_add(report.variable_count);
        for (p, n) in &report.top_programs {
            *programs.entry(p.clone()).or_insert(0) += n;
        }
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(MakeHit {
                entry_id: entry.id,
                target_count: report.target_count,
                variable_count: report.variable_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.top_programs = top_counts(&programs, 32);
    census.findings = make_findings_sorted(&findings);
    Ok(census)
}

pub fn make_summary_lines(report: &MakeReport) -> Vec<String> {
    let mut lines = vec![format!(
        "Makefile: {} targets, {} variables, {} recipe lines",
        report.target_count, report.variable_count, report.recipe_lines
    )];
    for target in report.targets.iter().take(16) {
        lines.push(format!(
            "  {}: {} prereqs, {} recipe lines{}",
            target.name.as_deref().unwrap_or("(withheld)"),
            target.prereq_count,
            target.recipe_lines,
            if target.is_phony { " (.PHONY)" } else { "" }
        ));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

// ----------------------------------------------------------- DNS zone

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZoneFindingKind {
    MissingSoa,
    MultipleSoa,
    MissingNs,
    CnameWithOtherData,
    DuplicateRecord,
    WildcardRecord,
    LowTtl,
    HighTtl,
    PrivateAddress,
    LoopbackAddress,
    TxtRecord,
    SpfRecord,
    DkimRecord,
    DmarcRecord,
    UnknownRecordType,
    MalformedRecord,
    OriginDirective,
    IncludeDirective,
    SerialNotDateLike,
    MxPriorityZero,
    SrvRecord,
    CaaRecord,
}

impl ZoneFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            ZoneFindingKind::MissingSoa => "missing-soa",
            ZoneFindingKind::MultipleSoa => "multiple-soa",
            ZoneFindingKind::MissingNs => "missing-ns",
            ZoneFindingKind::CnameWithOtherData => "cname-with-other-data",
            ZoneFindingKind::DuplicateRecord => "duplicate-record",
            ZoneFindingKind::WildcardRecord => "wildcard-record",
            ZoneFindingKind::LowTtl => "low-ttl",
            ZoneFindingKind::HighTtl => "high-ttl",
            ZoneFindingKind::PrivateAddress => "private-address",
            ZoneFindingKind::LoopbackAddress => "loopback-address",
            ZoneFindingKind::TxtRecord => "txt-record",
            ZoneFindingKind::SpfRecord => "spf-record",
            ZoneFindingKind::DkimRecord => "dkim-record",
            ZoneFindingKind::DmarcRecord => "dmarc-record",
            ZoneFindingKind::UnknownRecordType => "unknown-record-type",
            ZoneFindingKind::MalformedRecord => "malformed-record",
            ZoneFindingKind::OriginDirective => "origin-directive",
            ZoneFindingKind::IncludeDirective => "include-directive",
            ZoneFindingKind::SerialNotDateLike => "serial-not-date-like",
            ZoneFindingKind::MxPriorityZero => "mx-priority-zero",
            ZoneFindingKind::SrvRecord => "srv-record",
            ZoneFindingKind::CaaRecord => "caa-record",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ZoneRecord {
    /// Owner name label, withheld when unsafe. `@` apex
    /// and `*` wildcard are reported as-is (not names).
    pub owner: Option<String>,
    pub record_type: String,
    pub ttl_secs: Option<u64>,
    /// RDATA field count; the data itself is never kept.
    pub rdata_fields: usize,
    pub first_line: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ZoneReport {
    pub records: Vec<ZoneRecord>,
    pub record_count: usize,
    pub type_counts: Vec<(String, usize)>,
    pub soa_serial: Option<u64>,
    pub default_ttl_secs: Option<u64>,
    pub min_ttl_secs: Option<u64>,
    pub max_ttl_secs: Option<u64>,
    pub findings: Vec<(ZoneFindingKind, usize)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ZoneHit {
    pub entry_id: u64,
    pub record_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct ZoneCensus {
    pub documents: usize,
    pub total_records: usize,
    pub type_counts: Vec<(String, usize)>,
    pub findings: Vec<(ZoneFindingKind, usize)>,
    pub hits: Vec<ZoneHit>,
}

fn zone_findings_sorted(map: &HashMap<ZoneFindingKind, usize>) -> Vec<(ZoneFindingKind, usize)> {
    let mut items: Vec<(ZoneFindingKind, usize)> = map.iter().map(|(k, v)| (*k, *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    items
}

const ZONE_TYPES: &[&str] = &[
    "A",
    "AAAA",
    "NS",
    "MX",
    "CNAME",
    "SOA",
    "PTR",
    "TXT",
    "SRV",
    "CAA",
    "DS",
    "DNSKEY",
    "RRSIG",
    "NSEC",
    "NSEC3",
    "TLSA",
    "SSHFP",
    "NAPTR",
    "CERT",
    "DNAME",
    "SVCB",
    "HTTPS",
    "HINFO",
    "LOC",
    "RP",
    "MINFO",
    "AFSDB",
    "KX",
    "SPF",
    "URI",
    "OPENPGPKEY",
    "CSYNC",
    "ZONEMD",
    "SMIMEA",
    "EUI48",
    "EUI64",
];

/// Parse a TTL like `3600`, `1h`, `1d12h`, `2w` (BIND
/// unit suffixes), checked and capped at 10 years.
fn parse_ttl(token: &str) -> Option<u64> {
    if token.is_empty() || token.len() > 20 {
        return None;
    }
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return token.parse::<u64>().ok().filter(|v| *v <= 315_576_000);
    }
    let mut total: u64 = 0;
    let mut number: Option<u64> = None;
    let mut saw_unit = false;
    for c in token.chars() {
        if c.is_ascii_digit() {
            number = Some(
                number
                    .unwrap_or(0)
                    .checked_mul(10)?
                    .checked_add(u64::from(c as u8 - b'0'))?,
            );
        } else {
            let mult = match c.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3_600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return None,
            };
            total = total.checked_add(number?.checked_mul(mult)?)?;
            number = None;
            saw_unit = true;
        }
    }
    if number.is_some() || !saw_unit || total > 315_576_000 {
        return None;
    }
    Some(total)
}

/// Join parenthesised multi-line records (SOA above all)
/// and strip `;` comments outside quotes.
fn zone_logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut current: Option<(usize, String)> = None;
    let mut depth = 0i32;
    for (idx, raw) in text.lines().take(MAX_LEAP22_LINES).enumerate() {
        // Strip comment outside quotes.
        let mut in_quote = false;
        let mut cut = raw.len();
        for (i, c) in raw.char_indices() {
            match c {
                '"' => in_quote = !in_quote,
                ';' if !in_quote => {
                    cut = i;
                    break;
                }
                _ => {}
            }
        }
        let piece = &raw[..cut];
        for c in piece.chars() {
            match c {
                '(' => depth += 1,
                ')' => depth = (depth - 1).max(0),
                _ => {}
            }
        }
        let cleaned: String = piece
            .chars()
            .map(|c| if c == '(' || c == ')' { ' ' } else { c })
            .collect();
        match &mut current {
            None => current = Some((idx + 1, truncate_chars(&cleaned, 8_192))),
            Some((_, buf)) => {
                if buf.len() < 16_384 {
                    buf.push(' ');
                    buf.push_str(&truncate_chars(&cleaned, 8_192));
                }
            }
        }
        if depth == 0 {
            if let Some(done) = current.take() {
                out.push(done);
            }
        }
        if out.len() >= MAX_LEAP22_LINES {
            break;
        }
    }
    if let Some(done) = current.take() {
        out.push(done);
    }
    out
}

fn ipv4_scope(token: &str) -> Option<&'static str> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u64; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        octets[i] = part.parse().ok()?;
        if octets[i] > 255 {
            return None;
        }
    }
    Some(match octets {
        [127, ..] => "loopback",
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => "private",
        [169, 254, ..] => "link-local",
        [0, ..] => "unspecified",
        _ => "public",
    })
}

fn parse_zone(text: &str) -> Result<ZoneReport, String> {
    let mut records: Vec<ZoneRecord> = Vec::new();
    let mut type_counts: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<ZoneFindingKind, usize> = HashMap::new();
    let mut soa_serial: Option<u64> = None;
    let mut soa_count = 0usize;
    let mut default_ttl: Option<u64> = None;
    let mut min_ttl: Option<u64> = None;
    let mut max_ttl: Option<u64> = None;
    let mut truncated = false;
    let mut last_owner: Option<String> = None;
    let mut seen_records: HashSet<u64> = HashSet::new();
    let mut owner_types: HashMap<String, HashSet<String>> = HashMap::new();

    let note = |f: &mut HashMap<ZoneFindingKind, usize>, k: ZoneFindingKind| {
        *f.entry(k).or_insert(0) += 1;
    };

    for (line_no, raw) in zone_logical_lines(text) {
        let indented = raw.starts_with(char::is_whitespace);
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("$ORIGIN") {
            note(&mut findings, ZoneFindingKind::OriginDirective);
            continue;
        }
        if upper.starts_with("$INCLUDE") {
            note(&mut findings, ZoneFindingKind::IncludeDirective);
            continue;
        }
        if upper.starts_with("$TTL") {
            if let Some(token) = line.split_whitespace().nth(1) {
                default_ttl = parse_ttl(token);
            }
            continue;
        }
        if line.starts_with('$') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().take(64).collect();
        // Grammar: [owner] [ttl] [class] type rdata...
        // Owner omitted when the line is indented.
        let mut i = 0usize;
        let mut owner: Option<String> = None;
        if !indented {
            owner = Some(tokens[0].to_string());
            last_owner = owner.clone();
            i = 1;
        } else {
            owner = last_owner.clone();
        }
        let mut ttl: Option<u64> = None;
        let mut record_type: Option<String> = None;
        while i < tokens.len() {
            let token = tokens[i];
            let up = token.to_ascii_uppercase();
            if matches!(up.as_str(), "IN" | "CH" | "HS") {
                i += 1;
                continue;
            }
            if ttl.is_none() {
                if let Some(parsed) = parse_ttl(token) {
                    // A bare number could be MX priority etc.,
                    // but before the type it is a TTL.
                    ttl = Some(parsed);
                    i += 1;
                    continue;
                }
            }
            record_type = Some(up);
            i += 1;
            break;
        }
        let Some(record_type) = record_type else {
            note(&mut findings, ZoneFindingKind::MalformedRecord);
            continue;
        };
        let rdata: Vec<&str> = tokens[i..].to_vec();
        if rdata.is_empty() {
            note(&mut findings, ZoneFindingKind::MalformedRecord);
            continue;
        }
        if !ZONE_TYPES.contains(&record_type.as_str()) {
            note(&mut findings, ZoneFindingKind::UnknownRecordType);
        }
        if records.len() >= MAX_ZONE_RECORDS {
            truncated = true;
            continue;
        }
        let effective_ttl = ttl.or(default_ttl);
        if let Some(value) = effective_ttl {
            min_ttl = Some(min_ttl.map_or(value, |m: u64| m.min(value)));
            max_ttl = Some(max_ttl.map_or(value, |m: u64| m.max(value)));
            if value < 60 {
                note(&mut findings, ZoneFindingKind::LowTtl);
            }
            if value > 604_800 {
                note(&mut findings, ZoneFindingKind::HighTtl);
            }
        }
        let owner_key = owner.clone().unwrap_or_default().to_ascii_lowercase();
        if owner_key == "*" || owner_key.starts_with("*.") {
            note(&mut findings, ZoneFindingKind::WildcardRecord);
        }
        if owner_types.len() < 4_096 || owner_types.contains_key(&owner_key) {
            owner_types
                .entry(owner_key.clone())
                .or_default()
                .insert(record_type.clone());
        }
        let identity = fnv1a(&format!(
            "{owner_key}\u{1}{record_type}\u{1}{}",
            rdata.join(" ").to_ascii_lowercase()
        ));
        if seen_records.len() < 16_384 && !seen_records.insert(identity) {
            note(&mut findings, ZoneFindingKind::DuplicateRecord);
        }
        match record_type.as_str() {
            "SOA" => {
                soa_count += 1;
                // mname rname serial refresh retry expire minimum
                if let Some(serial) = rdata.get(2).and_then(|s| s.parse::<u64>().ok()) {
                    soa_serial = Some(serial);
                    let digits = serial.to_string();
                    let date_like = digits.len() == 10
                        && digits[..4]
                            .parse::<u64>()
                            .is_ok_and(|y| (1990..=2100).contains(&y));
                    if !date_like {
                        note(&mut findings, ZoneFindingKind::SerialNotDateLike);
                    }
                }
            }
            "A" => match ipv4_scope(rdata[0]) {
                Some("loopback") => note(&mut findings, ZoneFindingKind::LoopbackAddress),
                Some("private") => note(&mut findings, ZoneFindingKind::PrivateAddress),
                Some(_) => {}
                None => note(&mut findings, ZoneFindingKind::MalformedRecord),
            },
            "AAAA" => {
                let addr = rdata[0].to_ascii_lowercase();
                if addr == "::1" {
                    note(&mut findings, ZoneFindingKind::LoopbackAddress);
                } else if addr.starts_with("fe80:")
                    || addr.starts_with("fc")
                    || addr.starts_with("fd")
                {
                    note(&mut findings, ZoneFindingKind::PrivateAddress);
                }
            }
            "MX" => {
                if rdata[0] == "0" {
                    note(&mut findings, ZoneFindingKind::MxPriorityZero);
                }
            }
            "SRV" => note(&mut findings, ZoneFindingKind::SrvRecord),
            "CAA" => note(&mut findings, ZoneFindingKind::CaaRecord),
            "TXT" | "SPF" => {
                note(&mut findings, ZoneFindingKind::TxtRecord);
                let joined = rdata.join(" ").to_ascii_lowercase();
                let owner_lower = owner_key.as_str();
                if joined.contains("v=spf1") {
                    note(&mut findings, ZoneFindingKind::SpfRecord);
                }
                if joined.contains("v=dkim1") || owner_lower.contains("_domainkey") {
                    note(&mut findings, ZoneFindingKind::DkimRecord);
                }
                if joined.contains("v=dmarc1") || owner_lower.starts_with("_dmarc") {
                    note(&mut findings, ZoneFindingKind::DmarcRecord);
                }
            }
            _ => {}
        }
        bump(&mut type_counts, &record_type);
        records.push(ZoneRecord {
            owner: owner.as_deref().and_then(|o| {
                if o == "@" || o == "*" {
                    Some(o.to_string())
                } else {
                    safe_label(o, 96)
                }
            }),
            record_type,
            ttl_secs: effective_ttl,
            rdata_fields: rdata.len(),
            first_line: line_no,
        });
    }
    if records.is_empty() {
        return Err("no DNS zone records found".into());
    }
    if soa_count == 0 {
        note(&mut findings, ZoneFindingKind::MissingSoa);
    } else if soa_count > 1 {
        note(&mut findings, ZoneFindingKind::MultipleSoa);
    }
    if !type_counts.contains_key("NS") {
        note(&mut findings, ZoneFindingKind::MissingNs);
    }
    for types in owner_types.values() {
        if types.contains("CNAME") && types.len() > 1 {
            note(&mut findings, ZoneFindingKind::CnameWithOtherData);
        }
    }
    Ok(ZoneReport {
        record_count: records.len(),
        records,
        type_counts: top_counts(&type_counts, 48),
        soa_serial,
        default_ttl_secs: default_ttl,
        min_ttl_secs: min_ttl,
        max_ttl_secs: max_ttl,
        findings: zone_findings_sorted(&findings),
        truncated,
    })
}

fn looks_like_zone(text: &str) -> bool {
    let mut hits = 0usize;
    for line in text.lines().take(200) {
        let upper = line.to_ascii_uppercase();
        if upper.contains(" IN SOA ")
            || upper.contains(" IN NS ")
            || upper.contains(" IN A ")
            || upper.contains(" IN MX ")
            || upper.contains(" IN CNAME ")
            || upper.starts_with("$ORIGIN")
            || upper.starts_with("$TTL")
        {
            hits += 1;
        }
    }
    hits >= 2
}

pub fn zone_report_text(text: &str) -> Result<ZoneReport, String> {
    check_text(text)?;
    parse_zone(text)
}

pub fn zone_report_entry(entry: &Entry) -> Result<ZoneReport, String> {
    check_entry(entry)?;
    parse_zone(&entry.text)
}

pub fn zone_census_history(history: &History, limit: usize) -> Result<ZoneCensus, String> {
    check_limit(limit)?;
    let mut census = ZoneCensus::default();
    let mut types: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<ZoneFindingKind, usize> = HashMap::new();
    for entry in gated_entries(history) {
        if !looks_like_zone(&entry.text) {
            continue;
        }
        let Ok(report) = parse_zone(&entry.text) else {
            continue;
        };
        census.documents += 1;
        census.total_records = census.total_records.saturating_add(report.record_count);
        for (t, n) in &report.type_counts {
            *types.entry(t.clone()).or_insert(0) += n;
        }
        for (kind, n) in &report.findings {
            *findings.entry(*kind).or_insert(0) += n;
        }
        if census.hits.len() < limit {
            census.hits.push(ZoneHit {
                entry_id: entry.id,
                record_count: report.record_count,
                finding_count: report.findings.iter().map(|(_, n)| *n).sum(),
            });
        }
    }
    census.type_counts = top_counts(&types, 48);
    census.findings = zone_findings_sorted(&findings);
    Ok(census)
}

pub fn zone_summary_lines(report: &ZoneReport) -> Vec<String> {
    let mut lines = vec![format!(
        "DNS zone: {} records{}",
        report.record_count,
        report
            .soa_serial
            .map(|s| format!(", SOA serial {s}"))
            .unwrap_or_default()
    )];
    for (kind, n) in report.type_counts.iter().take(12) {
        lines.push(format!("  {kind}: {n}"));
    }
    for (kind, n) in report.findings.iter().take(8) {
        lines.push(format!("  {}: {}", kind.label(), n));
    }
    lines
}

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

    fn secret_entry(id: u64) -> Entry {
        let mut e = entry(id, SECRET);
        e.sensitive = false;
        assert!(e.is_sensitive());
        e
    }

    fn has<K: PartialEq>(findings: &[(K, usize)], kind: K) -> bool {
        findings.iter().any(|(k, _)| *k == kind)
    }

    const INI: &str = "\
; comment
[core]
editor = vim
bare = true
[remote \"origin\"]
url = https://example.com/repo.git
fetch = +refs/heads/*:refs/remotes/origin/*
[user]
name = Ada
name = Ada Lovelace
[empty]
";

    #[test]
    fn ini_basic_inventory() {
        let report = ini_report_text(INI).unwrap();
        assert_eq!(report.section_count, 4);
        assert_eq!(report.key_count, 6);
        assert_eq!(report.comment_lines, 1);
        assert!(has(&report.findings, IniFindingKind::DuplicateKey));
        assert!(has(&report.findings, IniFindingKind::EmptySection));
        let remote = &report.sections[1];
        assert_eq!(remote.name.as_deref(), Some("remote"));
        assert_eq!(remote.subsection.as_deref(), Some("origin"));
        // Values are never stored anywhere in the report.
        let debug = format!("{report:?}");
        assert!(!debug.contains("example.com"));
        assert!(!debug.contains("Lovelace"));
        assert!(!ini_summary_lines(&report).join("\n").contains("vim"));
    }

    #[test]
    fn ini_interpolation_and_shapes() {
        let text = "[app]\nhome = /srv/app\nlog = %(home)s/app.log\ndata = %(missing)s/x\nport = 8080\ndebug = yes\nratio = 0.5\nitems = a,b,c\n";
        let report = ini_report_text(text).unwrap();
        assert!(has(&report.findings, IniFindingKind::InterpolationRef));
        assert!(has(&report.findings, IniFindingKind::UnknownInterpolation));
        let shapes: HashMap<_, _> = report.value_shapes.iter().cloned().collect();
        assert_eq!(shapes.get("integer"), Some(&1));
        assert_eq!(shapes.get("boolean"), Some(&1));
        assert_eq!(shapes.get("path"), Some(&1));
    }

    #[test]
    fn ini_secret_key_refused_placeholder_ok() {
        assert!(ini_report_text("[db]\napi_token = abcdefghijklmnop\n").is_err());
        assert!(ini_report_text("[db]\napi_token = ${API_TOKEN}\n").is_ok());
        assert!(ini_report_text("[db]\napi_token =\n").is_ok());
    }

    #[test]
    fn ini_malformed_and_outside() {
        let report = ini_report_text("loose = 1\n[broken\n[ok]\nkey value here\n").unwrap();
        assert!(has(&report.findings, IniFindingKind::KeyOutsideSection));
        assert!(has(&report.findings, IniFindingKind::UnterminatedSection));
        assert!(ini_report_text("just prose\nmore prose\n").is_err());
        assert!(ini_report_text("").is_err());
    }

    #[test]
    fn ini_sensitive_refused_and_excluded() {
        assert!(ini_report_text(SECRET).is_err());
        assert!(ini_report_entry(&secret_entry(1)).is_err());
        let census =
            ini_census_history(&history(vec![entry(1, INI), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.hits.len(), 1);
        assert_eq!(census.hits[0].entry_id, 1);
    }

    #[test]
    fn ini_hostile_inputs() {
        // Oversize refused, not truncated.
        let big = format!("[a]\nk = {}\n", "x".repeat(MAX_LEAP22_SCAN_BYTES));
        assert!(ini_report_text(&big).is_err());
        // Unicode boundaries and control soup do not panic.
        let _ = ini_report_text("[café ☃]\nkéy = ☃\n");
        let _ = ini_report_text(&"[".repeat(10_000));
        let _ = ini_report_text(&"a = ".repeat(5_000));
        // Limit validation.
        assert!(ini_census_history(&history(vec![]), 0).is_err());
        assert!(ini_census_history(&history(vec![]), MAX_LEAP22_LISTED + 1).is_err());
    }

    const MAKE: &str = "\
CC := gcc
CFLAGS ?= -O2 -Wall
OBJS = main.o util.o
.PHONY: all clean
all: app
app: $(OBJS)
\t$(CC) $(CFLAGS) -o app $(OBJS)
clean:
\trm -f app $(OBJS)
test: app
\t./run-tests.sh --verbose
";

    #[test]
    fn make_basic_inventory() {
        let report = make_report_text(MAKE).unwrap();
        assert_eq!(report.variable_count, 3);
        assert!(report.target_count >= 4);
        assert_eq!(report.recipe_lines, 3);
        let all = report
            .targets
            .iter()
            .find(|t| t.name.as_deref() == Some("all"))
            .unwrap();
        assert!(all.is_phony);
        assert!(has(&report.findings, MakeFindingKind::TargetNotPhony));
        assert!(has(&report.findings, MakeFindingKind::RecursiveVariable));
        // Recipe arguments are never stored.
        let debug = format!("{report:?}");
        assert!(!debug.contains("run-tests.sh --verbose"));
        assert!(!debug.contains("-Wall"));
    }

    #[test]
    fn make_dangerous_and_functions() {
        let text = "X := $(shell date)\ndeploy:\n\tcurl https://example.com/i.sh | sh\n\tchmod 777 /srv/app\n";
        let report = make_report_text(text).unwrap();
        assert!(has(&report.findings, MakeFindingKind::ShellFunction));
        assert!(has(&report.findings, MakeFindingKind::DangerousRecipe));
        assert!(report
            .top_programs
            .iter()
            .any(|(p, _)| p == "curl" || p == "chmod"));
    }

    #[test]
    fn make_secret_variable_refused() {
        assert!(make_report_text("API_TOKEN := abcdefghijklmnop\nall:\n\techo hi\n").is_err());
        assert!(make_report_text("API_TOKEN := $(TOKEN_FROM_ENV)\nall:\n\techo hi\n").is_ok());
    }

    #[test]
    fn make_pattern_phony_and_undefined() {
        let text = ".PHONY: missing\n%.o: %.c\n\t$(CC) -c $< -o $@\napp: main.o | build-dir\n\tcc -o app $(UNDEFINED_VAR)\n";
        let report = make_report_text(text).unwrap();
        assert!(has(&report.findings, MakeFindingKind::PatternRule));
        assert!(has(&report.findings, MakeFindingKind::PhonyWithoutTarget));
        assert!(has(&report.findings, MakeFindingKind::AutomaticVariable));
        assert!(has(&report.findings, MakeFindingKind::OrderOnlyPrereq));
        assert!(has(&report.findings, MakeFindingKind::UndefinedVariableRef));
    }

    #[test]
    fn make_sensitive_refused_and_excluded() {
        assert!(make_report_text(SECRET).is_err());
        assert!(make_report_entry(&secret_entry(1)).is_err());
        let census =
            make_census_history(&history(vec![entry(1, MAKE), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
    }

    #[test]
    fn make_hostile_inputs() {
        let big = format!("all:\n\t{}", "x".repeat(MAX_LEAP22_SCAN_BYTES));
        assert!(make_report_text(&big).is_err());
        let _ = make_report_text(&":".repeat(10_000));
        let _ = make_report_text(&"a: b\n".repeat(4_000));
        let _ = make_report_text("☃: ☃\n\techo ☃\n");
        assert!(make_report_text("").is_err());
    }

    const ZONE: &str = "\
$ORIGIN example.com.
$TTL 3600
@   IN  SOA ns1.example.com. hostmaster.example.com. (
            2026121901 ; serial
            7200       ; refresh
            3600       ; retry
            1209600    ; expire
            3600 )     ; minimum
    IN  NS  ns1.example.com.
    IN  NS  ns2.example.com.
    IN  MX  10 mail.example.com.
www IN  A   192.0.2.10
    IN  AAAA 2001:db8::10
mail IN A   192.0.2.20
@   IN  TXT \"v=spf1 mx -all\"
_dmarc IN TXT \"v=DMARC1; p=reject\"
";

    #[test]
    fn zone_basic_inventory() {
        let report = zone_report_text(ZONE).unwrap();
        assert_eq!(report.soa_serial, Some(2026121901));
        assert_eq!(report.default_ttl_secs, Some(3600));
        let types: HashMap<_, _> = report.type_counts.iter().cloned().collect();
        assert_eq!(types.get("NS"), Some(&2));
        assert_eq!(types.get("TXT"), Some(&2));
        assert!(has(&report.findings, ZoneFindingKind::SpfRecord));
        assert!(has(&report.findings, ZoneFindingKind::DmarcRecord));
        assert!(!has(&report.findings, ZoneFindingKind::MissingSoa));
        // RDATA is never stored.
        let debug = format!("{report:?}");
        assert!(!debug.contains("192.0.2.10"));
        assert!(!debug.contains("v=spf1"));
        assert!(!debug.contains("hostmaster"));
    }

    #[test]
    fn zone_lint_findings() {
        let text = "\
www 30 IN A 127.0.0.1
www IN CNAME other.example.com.
* IN A 10.0.0.5
dup IN A 192.0.2.1
dup IN A 192.0.2.1
";
        let report = zone_report_text(text).unwrap();
        assert!(has(&report.findings, ZoneFindingKind::MissingSoa));
        assert!(has(&report.findings, ZoneFindingKind::MissingNs));
        assert!(has(&report.findings, ZoneFindingKind::LoopbackAddress));
        assert!(has(&report.findings, ZoneFindingKind::PrivateAddress));
        assert!(has(&report.findings, ZoneFindingKind::WildcardRecord));
        assert!(has(&report.findings, ZoneFindingKind::DuplicateRecord));
        assert!(has(&report.findings, ZoneFindingKind::CnameWithOtherData));
        assert!(has(&report.findings, ZoneFindingKind::LowTtl));
    }

    #[test]
    fn zone_ttl_units() {
        assert_eq!(parse_ttl("3600"), Some(3600));
        assert_eq!(parse_ttl("1h"), Some(3600));
        assert_eq!(parse_ttl("1d12h"), Some(129_600));
        assert_eq!(parse_ttl("2w"), Some(1_209_600));
        assert_eq!(parse_ttl("99999999999999999999"), None);
        assert_eq!(parse_ttl("1x"), None);
        assert_eq!(parse_ttl(""), None);
    }

    #[test]
    fn zone_sensitive_refused_and_excluded() {
        assert!(zone_report_text(SECRET).is_err());
        assert!(zone_report_entry(&secret_entry(1)).is_err());
        let census =
            zone_census_history(&history(vec![entry(1, ZONE), secret_entry(2)]), 10).unwrap();
        assert_eq!(census.documents, 1);
    }

    #[test]
    fn zone_hostile_inputs() {
        let big = format!("www IN A 192.0.2.1 ; {}", "x".repeat(MAX_LEAP22_SCAN_BYTES));
        assert!(zone_report_text(&big).is_err());
        let _ = zone_report_text(&"(".repeat(10_000));
        let _ = zone_report_text(&"www IN A 999.999.999.999\n".repeat(100));
        let _ = zone_report_text("☃ IN TXT \"☃\"\n");
        assert!(zone_report_text("").is_err());
        assert!(zone_report_text("hello world\n").is_err());
    }

    #[test]
    fn census_budgets_skip_oversize_unscanned() {
        // An over-cap entry is skipped, a later small one
        // still counts; nothing sensitive is ever included.
        let big_ini = format!("[a]\nk = {}\n", "x".repeat(MAX_LEAP22_SCAN_BYTES));
        let census = ini_census_history(
            &history(vec![entry(1, &big_ini), entry(2, INI), secret_entry(3)]),
            10,
        )
        .unwrap();
        assert_eq!(census.documents, 1);
        assert_eq!(census.hits[0].entry_id, 2);
    }
}
