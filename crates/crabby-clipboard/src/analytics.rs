//! Leap-7 history analytics, deep content classification,
//! retention-policy simulation and privacy auditing.
//!
//! Everything here is a pure, read-only planner/report over a
//! [`History`]: nothing mutates, deletes, exports or reveals.
//!
//! Privacy stance, consistent with the rest of the crate:
//! effective-sensitive entries (stored flag OR re-detection
//! from the text, see [`Entry::is_sensitive`]) are excluded
//! from every aggregate and are never classified, scanned or
//! named. Their count is reported only as `withheld` on the
//! library-level reports so a local UI can say "N entries were
//! left out"; the agent facade runs these over a
//! non-sensitive-only view, so an agent caller cannot learn
//! even that count (same rule as `AgentApi::insights`).
//! Signals, findings and recommendations are content-free:
//! they name shapes ("contains an email-shaped span"), never
//! the span itself.
//!
//! Hostile-input hardening: entry counts, text scans and
//! policy lists are bounded; all arithmetic saturates or is
//! done in `f64` with non-finite results clamped; timestamps
//! in the future or before the epoch are bucketed, never
//! subtracted blindly; no slicing at non-char boundaries.

use crate::model::{
    classify, looks_sensitive, secret_key_strength, Entry, EntryKind, History, Source,
    MAX_ENTRY_BYTES,
};

/// Entries considered by one analytics/audit/simulation run.
/// Histories cap far below this in practice; the bound keeps
/// a hand-built history from turning a report into a scan of
/// unbounded size.
pub const MAX_ANALYTICS_ENTRIES: usize = 10_000;
/// Byte budget for entry text charged before the
/// sensitivity scan in one analytics/audit run (flag-set
/// sensitive entries are O(1) and charged nothing;
/// over-cap entries are truncated from length alone).
/// Entry-count caps alone let 10,000 maximal entries
/// reach the detector and classifier.
pub const MAX_ANALYTICS_SCAN_BYTES: usize = 4 << 20;
/// Bytes of one entry scanned by classification. Entries
/// cap at 256 KiB; classification signals live at the
/// head, so scanning more only costs time. (The privacy
/// audit scans the whole entry within its byte budget:
/// a shape past the head still leaks on share.)
pub const MAX_CLASSIFY_SCAN_BYTES: usize = 64 * 1024;
/// Policies compared in one simulation run.
pub const MAX_SIMULATED_POLICIES: usize = 32;
/// Days of forecast produced by [`usage_analytics`].
pub const FORECAST_DAYS: usize = 7;
/// A copy burst: at least this many entries inside one hour.
pub const BURST_MIN_ENTRIES: usize = 8;

const SECS_PER_DAY: i64 = 86_400;

// ----------------------------------------------------------------
// Deep content classification
// ----------------------------------------------------------------

/// Finer-grained content class than [`EntryKind`]: what a
/// paste target, preview renderer or transform suggester
/// actually wants to know. `EntryKind` stays the stored,
/// stable taxonomy; this is a derived, read-only view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentClass {
    Empty,
    Url,
    UrlList,
    Email,
    EmailList,
    FilePath,
    FileList,
    Color,
    Integer,
    Decimal,
    Currency,
    Percentage,
    Date,
    DateTime,
    Uuid,
    IpAddress,
    MacAddress,
    Semver,
    Json,
    Xml,
    Html,
    Markdown,
    CsvTable,
    IniConfig,
    EnvFile,
    ShellCommand,
    SqlQuery,
    LogLines,
    StackTrace,
    Code,
    Prose,
    List,
    PlainText,
}

impl ContentClass {
    pub fn label(self) -> &'static str {
        match self {
            ContentClass::Empty => "Empty",
            ContentClass::Url => "URL",
            ContentClass::UrlList => "URL list",
            ContentClass::Email => "Email",
            ContentClass::EmailList => "Email list",
            ContentClass::FilePath => "File path",
            ContentClass::FileList => "File list",
            ContentClass::Color => "Colour",
            ContentClass::Integer => "Integer",
            ContentClass::Decimal => "Decimal",
            ContentClass::Currency => "Currency amount",
            ContentClass::Percentage => "Percentage",
            ContentClass::Date => "Date",
            ContentClass::DateTime => "Date and time",
            ContentClass::Uuid => "UUID",
            ContentClass::IpAddress => "IP address",
            ContentClass::MacAddress => "MAC address",
            ContentClass::Semver => "Version number",
            ContentClass::Json => "JSON",
            ContentClass::Xml => "XML",
            ContentClass::Html => "HTML",
            ContentClass::Markdown => "Markdown",
            ContentClass::CsvTable => "Delimited table",
            ContentClass::IniConfig => "INI/config",
            ContentClass::EnvFile => "Environment file",
            ContentClass::ShellCommand => "Shell command",
            ContentClass::SqlQuery => "SQL query",
            ContentClass::LogLines => "Log lines",
            ContentClass::StackTrace => "Stack trace",
            ContentClass::Code => "Code",
            ContentClass::Prose => "Prose",
            ContentClass::List => "List",
            ContentClass::PlainText => "Plain text",
        }
    }
    /// Stable kebab token for agent/UI use. Never rename.
    pub fn token(self) -> &'static str {
        match self {
            ContentClass::Empty => "empty",
            ContentClass::Url => "url",
            ContentClass::UrlList => "url-list",
            ContentClass::Email => "email",
            ContentClass::EmailList => "email-list",
            ContentClass::FilePath => "file-path",
            ContentClass::FileList => "file-list",
            ContentClass::Color => "color",
            ContentClass::Integer => "integer",
            ContentClass::Decimal => "decimal",
            ContentClass::Currency => "currency",
            ContentClass::Percentage => "percentage",
            ContentClass::Date => "date",
            ContentClass::DateTime => "date-time",
            ContentClass::Uuid => "uuid",
            ContentClass::IpAddress => "ip-address",
            ContentClass::MacAddress => "mac-address",
            ContentClass::Semver => "semver",
            ContentClass::Json => "json",
            ContentClass::Xml => "xml",
            ContentClass::Html => "html",
            ContentClass::Markdown => "markdown",
            ContentClass::CsvTable => "csv-table",
            ContentClass::IniConfig => "ini-config",
            ContentClass::EnvFile => "env-file",
            ContentClass::ShellCommand => "shell-command",
            ContentClass::SqlQuery => "sql-query",
            ContentClass::LogLines => "log-lines",
            ContentClass::StackTrace => "stack-trace",
            ContentClass::Code => "code",
            ContentClass::Prose => "prose",
            ContentClass::List => "list",
            ContentClass::PlainText => "plain-text",
        }
    }
    pub const ALL: [ContentClass; 33] = [
        ContentClass::Empty,
        ContentClass::Url,
        ContentClass::UrlList,
        ContentClass::Email,
        ContentClass::EmailList,
        ContentClass::FilePath,
        ContentClass::FileList,
        ContentClass::Color,
        ContentClass::Integer,
        ContentClass::Decimal,
        ContentClass::Currency,
        ContentClass::Percentage,
        ContentClass::Date,
        ContentClass::DateTime,
        ContentClass::Uuid,
        ContentClass::IpAddress,
        ContentClass::MacAddress,
        ContentClass::Semver,
        ContentClass::Json,
        ContentClass::Xml,
        ContentClass::Html,
        ContentClass::Markdown,
        ContentClass::CsvTable,
        ContentClass::IniConfig,
        ContentClass::EnvFile,
        ContentClass::ShellCommand,
        ContentClass::SqlQuery,
        ContentClass::LogLines,
        ContentClass::StackTrace,
        ContentClass::Code,
        ContentClass::Prose,
        ContentClass::List,
        ContentClass::PlainText,
    ];
}

/// Result of [`classify_deep`]: the winning class, a 0.0–1.0
/// confidence, the runner-up when one scored at all, and the
/// content-free signal names that fired (for UI explanation
/// and tests; never substrings of the input).
#[derive(Clone, Debug, PartialEq)]
pub struct Classification {
    pub class: ContentClass,
    pub confidence: f64,
    pub runner_up: Option<(ContentClass, f64)>,
    pub signals: Vec<&'static str>,
    /// The coarse stored kind, for cross-checking.
    pub coarse: EntryKind,
    pub lines: usize,
    pub chars: usize,
}

fn head(text: &str) -> &str {
    if text.len() <= MAX_CLASSIFY_SCAN_BYTES {
        return text;
    }
    let mut end = MAX_CLASSIFY_SCAN_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn is_uuid(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 36
        && [8usize, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_ipv4(t: &str) -> bool {
    let mut parts = t.split('.');
    let mut n = 0;
    for p in &mut parts {
        n += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u32>().map(|v| v > 255).unwrap_or(true) {
            return false;
        }
        // Leading zeroes are octal in some parsers; a clipboard
        // classifier should not bless "010.0.0.1" as plain IPv4.
        if p.len() > 1 && p.starts_with('0') {
            return false;
        }
    }
    n == 4
}

fn is_ipv6(t: &str) -> bool {
    if !t.contains(':') || t.len() > 45 || t.contains(":::") {
        return false;
    }
    let body = t.split('%').next().unwrap_or(t); // zone id allowed
    if body.matches("::").count() > 1 {
        return false;
    }
    let double_colon = body.contains("::");
    if (body.starts_with(':') && !body.starts_with("::"))
        || (body.ends_with(':') && !body.ends_with("::"))
    {
        return false;
    }
    let mut groups = 0usize;
    for part in body.split(':') {
        if part.is_empty() {
            continue; // part of the single "::" run
        }
        if part.contains('.') {
            if !is_ipv4(part) {
                return false;
            }
            groups += 2;
            continue;
        }
        if part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        groups += 1;
    }
    if double_colon {
        groups <= 7
    } else {
        groups == 8
    }
}

fn is_mac(t: &str) -> bool {
    for sep in [':', '-'] {
        let parts: Vec<&str> = t.split(sep).collect();
        if parts.len() == 6
            && parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return true;
        }
    }
    false
}

fn is_semver(t: &str) -> bool {
    let core = t.strip_prefix('v').unwrap_or(t);
    let (core, _pre) = match core.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (core, None),
    };
    let core = core.split('+').next().unwrap_or(core);
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 10
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `YYYY-MM-DD` with plausible month/day, optionally followed
/// by a time (`T` or space, `HH:MM[:SS]`, optional zone).
fn date_shape(t: &str) -> Option<bool> {
    // Returns Some(has_time).
    if !t.is_ascii() {
        return None;
    }
    let b = t.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !digits(&t[0..4]) || !digits(&t[5..7]) || !digits(&t[8..10]) {
        return None;
    }
    let month: u32 = t[5..7].parse().ok()?;
    let day: u32 = t[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if b.len() == 10 {
        return Some(false);
    }
    if !matches!(b[10], b'T' | b' ') {
        return None;
    }
    let time = &t[11..];
    let tb = time.as_bytes();
    if tb.len() < 5 || tb[2] != b':' || !digits(&time[0..2]) || !digits(&time[3..5]) {
        return None;
    }
    let hh: u32 = time[0..2].parse().ok()?;
    let mm: u32 = time[3..5].parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(true)
}

fn log_line(line: &str) -> bool {
    let l = line.trim_start();
    let upper_start = ["ERROR", "WARN", "INFO", "DEBUG", "TRACE", "FATAL"]
        .iter()
        .any(|lvl| l.starts_with(lvl) && l[lvl.len()..].starts_with([' ', ':', '[', '|']));
    if upper_start {
        return true;
    }
    // [2026-12-18 15:00:00] / 2026-12-18T15:00:00 ... LEVEL
    let inner = l.strip_prefix('[').unwrap_or(l);
    if date_shape(inner.get(..19).unwrap_or("")).is_some() {
        return true;
    }
    // HH:MM:SS prefix
    if !l.is_ascii() {
        return false;
    }
    let b = l.as_bytes();
    b.len() > 9
        && digits(&l[0..2])
        && b[2] == b':'
        && digits(&l[3..5])
        && b[5] == b':'
        && digits(&l[6..8])
}

fn shell_command(t: &str) -> bool {
    let first = t.lines().next().unwrap_or("").trim_start();
    if first.starts_with("#!") && (first.contains("/bin/") || first.contains("env ")) {
        return true;
    }
    let stripped = first.strip_prefix("$ ").unwrap_or(first);
    let word = stripped.split_whitespace().next().unwrap_or("");
    matches!(
        word,
        "sudo"
            | "git"
            | "cargo"
            | "cd"
            | "ls"
            | "cp"
            | "mv"
            | "rm"
            | "mkdir"
            | "grep"
            | "sed"
            | "awk"
            | "curl"
            | "wget"
            | "ssh"
            | "scp"
            | "docker"
            | "kubectl"
            | "npm"
            | "pip"
            | "python3"
            | "chmod"
            | "chown"
            | "tar"
            | "find"
            | "echo"
            | "export"
            | "apt"
            | "brew"
            | "systemctl"
            | "journalctl"
            | "ps"
            | "kill"
            | "cat"
            | "less"
            | "vim"
    ) && stripped.len() > word.len()
}

fn sql_query(t: &str) -> bool {
    let upper = t.trim_start().to_ascii_uppercase();
    for kw in [
        "SELECT ",
        "INSERT INTO",
        "UPDATE ",
        "DELETE FROM",
        "CREATE TABLE",
        "DROP TABLE",
        "ALTER TABLE",
        "WITH ",
    ] {
        if upper.starts_with(kw) {
            // SELECT/UPDATE/WITH are also English; require a
            // SQL-ish companion before blessing them.
            if matches!(kw, "SELECT " | "UPDATE " | "WITH ") {
                return [" FROM ", " WHERE ", " JOIN ", " SET ", " VALUES", " INTO "]
                    .iter()
                    .any(|c| upper.contains(c));
            }
            return true;
        }
    }
    false
}

/// Deep-classify clipboard text. Sensitive-looking text is
/// refused outright: a classification is derived content, and
/// "this secret is a UUID" is still information about it.
/// Oversized input is scanned at the head only (see
/// [`MAX_CLASSIFY_SCAN_BYTES`]); `chars`/`lines` still report
/// the full text.
pub fn classify_deep(text: &str) -> Result<Classification, String> {
    // Exact whole-text identifier shapes are exempt from the
    // sensitive refusal: the caller supplied the text, and
    // answering "this exact token is UUID-shaped" reveals
    // nothing beyond the shape they already hold. (The
    // model's long-token heuristic flags bare UUIDs, which
    // would otherwise make ContentClass::Uuid unreachable.)
    // Entry-level classification still refuses sensitive
    // entries first, so the agent surface is unaffected.
    let exact = text.trim();
    // Bracketed structured shapes (JSON/XML/HTML/list)
    // whose every segment is benign are also exempt:
    // their markup alone trips the long-mixed-token rule
    // (`<note><to>A</to></note>`). Wrapping a secret in
    // braces/brackets/angle brackets (`{"api_key": …}`,
    // `[password = …]`, `{ghp_…}`) must not bypass the
    // refusal, so any segment naming a secret or itself
    // looking sensitive cancels the exemption.
    let bracketed = (exact.starts_with('<') && exact.ends_with('>'))
        || (exact.starts_with('{') && exact.ends_with('}'))
        || (exact.starts_with('[') && exact.ends_with(']'));
    let bracketed_benign = bracketed
        && exact
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .filter(|segment| !segment.is_empty())
            .all(|segment| secret_key_strength(segment).is_none() && !looks_sensitive(segment));
    let exact_identifier =
        is_uuid(exact) || is_mac(exact) || date_shape(exact).is_some() || bracketed_benign;
    if !exact_identifier && looks_sensitive(text) {
        return Err("refused: sensitive-looking text is not classified".into());
    }
    let scan = head(text);
    let t = scan.trim();
    let coarse = classify(text);
    let lines = text.lines().count();
    let chars = text.chars().count();
    let mut scores: Vec<(ContentClass, f64, &'static str)> = Vec::new();
    let mut push = |class: ContentClass, score: f64, signal: &'static str| {
        scores.push((class, score, signal));
    };

    if t.is_empty() {
        return Ok(Classification {
            class: ContentClass::Empty,
            confidence: 1.0,
            runner_up: None,
            signals: vec!["empty-or-whitespace"],
            coarse,
            lines,
            chars,
        });
    }

    let non_empty: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let single = non_empty.len() == 1;

    if single {
        if is_uuid(t) {
            push(ContentClass::Uuid, 0.99, "uuid-shape");
        }
        if is_ipv4(t) || is_ipv6(t) {
            push(ContentClass::IpAddress, 0.97, "ip-shape");
        }
        if is_mac(t) {
            push(ContentClass::MacAddress, 0.96, "mac-shape");
        }
        if is_semver(t) {
            push(ContentClass::Semver, 0.9, "semver-shape");
        }
        match date_shape(t) {
            Some(true) => push(ContentClass::DateTime, 0.95, "iso-datetime"),
            Some(false) => push(ContentClass::Date, 0.95, "iso-date"),
            None => {}
        }
        // Currency / percentage / plain numbers.
        let num_body = t
            .trim_start_matches(['$', '€', '£', '¥'])
            .trim_end_matches('%')
            .replace(',', "");
        if digits(num_body.trim_start_matches(['-', '+'])) {
            push(ContentClass::Integer, 0.93, "integer");
        } else if num_body.parse::<f64>().is_ok()
            && num_body.chars().any(|c| c.is_ascii_digit())
            && num_body
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E'))
        {
            push(ContentClass::Decimal, 0.9, "decimal");
        }
        if t.starts_with(['$', '€', '£', '¥'])
            && t.trim_start_matches(['$', '€', '£', '¥'])
                .trim()
                .replace(',', "")
                .parse::<f64>()
                .is_ok()
        {
            push(ContentClass::Currency, 0.94, "currency-symbol-amount");
        }
        if t.ends_with('%') && t[..t.len() - 1].trim().parse::<f64>().is_ok() {
            push(ContentClass::Percentage, 0.94, "percent-amount");
        }
        match coarse {
            EntryKind::Url => push(ContentClass::Url, 0.95, "coarse-url"),
            EntryKind::Email => push(ContentClass::Email, 0.95, "coarse-email"),
            EntryKind::Path => push(ContentClass::FilePath, 0.9, "coarse-path"),
            EntryKind::Color => push(ContentClass::Color, 0.95, "coarse-color"),
            _ => {}
        }
    } else {
        // Homogeneous lists: every line the same coarse kind.
        let kinds: Vec<EntryKind> = non_empty.iter().map(|l| classify(l)).collect();
        let frac = |k: EntryKind| {
            kinds.iter().filter(|&&x| x == k).count() as f64 / kinds.len().max(1) as f64
        };
        if frac(EntryKind::Url) >= 0.8 {
            push(ContentClass::UrlList, 0.9, "mostly-url-lines");
        }
        if frac(EntryKind::Email) >= 0.8 {
            push(ContentClass::EmailList, 0.9, "mostly-email-lines");
        }
        if frac(EntryKind::Path) >= 0.8 {
            push(ContentClass::FileList, 0.85, "mostly-path-lines");
        }
        let log_frac =
            non_empty.iter().filter(|l| log_line(l)).count() as f64 / non_empty.len().max(1) as f64;
        if log_frac >= 0.5 {
            push(
                ContentClass::LogLines,
                0.55 + 0.4 * log_frac,
                "log-line-prefixes",
            );
        }
        if t.contains("Traceback (most recent call last)")
            || t.contains("thread 'main' panicked")
            || non_empty
                .iter()
                .filter(|l| l.starts_with("at ") && l.contains('(') && l.ends_with(')'))
                .count()
                >= 2
            || non_empty
                .iter()
                .filter(|l| l.trim_start().starts_with("File \"") && l.contains(", line "))
                .count()
                >= 1
        {
            push(ContentClass::StackTrace, 0.92, "stack-frames");
        }
        // Delimited table: consistent delimiter count per line.
        for delim in [',', '\t', ';', '|'] {
            let counts: Vec<usize> = non_empty.iter().map(|l| l.matches(delim).count()).collect();
            if counts.len() >= 2 && counts[0] >= 1 && counts.iter().all(|&c| c == counts[0]) {
                push(ContentClass::CsvTable, 0.82, "consistent-delimiter-count");
                break;
            }
        }
        // Env file vs INI: KEY=value lines, env keys shout.
        let kv: Vec<&&str> = non_empty
            .iter()
            .filter(|l| {
                l.split_once('=').is_some_and(|(k, _)| {
                    !k.trim().is_empty()
                        && k.trim()
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                })
            })
            .collect();
        if kv.len() >= 2 && kv.len() as f64 >= 0.7 * non_empty.len() as f64 {
            let shouty = kv
                .iter()
                .filter(|l| {
                    let k = l.split('=').next().unwrap_or("").trim();
                    k.chars().any(|c| c.is_ascii_uppercase())
                        && !k.chars().any(|c| c.is_ascii_lowercase())
                })
                .count();
            if shouty as f64 >= 0.7 * kv.len() as f64 {
                push(ContentClass::EnvFile, 0.85, "shouty-key-value-lines");
            } else {
                push(ContentClass::IniConfig, 0.75, "key-value-lines");
            }
        }
        if non_empty
            .iter()
            .any(|l| l.starts_with('[') && l.ends_with(']'))
            && !kv.is_empty()
        {
            push(ContentClass::IniConfig, 0.88, "ini-sections");
        }
        // Markdown vs list vs prose.
        let md = non_empty
            .iter()
            .filter(|l| {
                l.starts_with("# ")
                    || l.starts_with("## ")
                    || l.starts_with("```")
                    || (l.contains("](") && l.contains('['))
                    || l.starts_with("> ")
            })
            .count();
        if md >= 1 && (md >= 2 || t.contains("```")) {
            push(ContentClass::Markdown, 0.8, "markdown-markers");
        }
        let list_items = non_empty
            .iter()
            .filter(|l| {
                l.starts_with("- ")
                    || l.starts_with("* ")
                    || l.starts_with("• ")
                    || l.split_once(". ")
                        .is_some_and(|(n, _)| digits(n) && n.len() <= 3)
            })
            .count();
        if list_items as f64 >= 0.6 * non_empty.len() as f64 && list_items >= 2 {
            push(ContentClass::List, 0.78, "list-item-prefixes");
        }
    }

    // Structured single-or-multi-line shapes.
    let trimmed = t;
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        // Cheap JSON plausibility: quoted keys / colon pairs.
        // (Full validation lives in transform::json_minify.)
        if trimmed.contains("\":") || trimmed.starts_with('[') {
            push(ContentClass::Json, 0.88, "json-braces");
        }
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        let lower = trimmed.to_ascii_lowercase();
        if [
            "<html",
            "<div",
            "<p>",
            "<p ",
            "<span",
            "<a ",
            "<!doctype html",
        ]
        .iter()
        .any(|m| lower.contains(m))
        {
            push(ContentClass::Html, 0.9, "html-tags");
        } else if lower.starts_with("<?xml") || trimmed.contains("</") {
            push(ContentClass::Xml, 0.85, "xml-tags");
        }
    }
    if shell_command(trimmed) {
        push(ContentClass::ShellCommand, 0.8, "shell-command-head");
    }
    if sql_query(trimmed) {
        push(ContentClass::SqlQuery, 0.85, "sql-keywords");
    }
    if coarse == EntryKind::Code {
        push(ContentClass::Code, 0.7, "coarse-code");
    }
    // Prose: sentences with terminal punctuation, mostly words.
    let words = trimmed.split_whitespace().count();
    let sentences = trimmed.matches(['.', '!', '?']).count();
    if words >= 12 && sentences >= 2 {
        push(ContentClass::Prose, 0.65, "sentence-shaped-prose");
    }
    push(ContentClass::PlainText, 0.3, "fallback");

    scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let (class, confidence, _) = scores[0];
    let runner_up = scores
        .iter()
        .skip(1)
        .find(|(c, s, _)| *c != class && *s > 0.3)
        .map(|(c, s, _)| (*c, *s));
    let signals: Vec<&'static str> = scores
        .iter()
        .filter(|(c, _, _)| *c == class)
        .map(|(_, _, s)| *s)
        .collect();
    Ok(Classification {
        class,
        confidence: confidence.clamp(0.0, 1.0),
        runner_up,
        signals,
        coarse,
        lines,
        chars,
    })
}

/// Classify one entry; sensitive entries are refused even if
/// the caller holds a sensitive-read permission elsewhere —
/// classification is a bulk-readable surface, like list.
pub fn classify_entry(entry: &Entry) -> Result<Classification, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not classified".into());
    }
    classify_deep(&entry.text)
}

// ----------------------------------------------------------------
// Usage analytics + forecasting
// ----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct DayForecast {
    /// Days ahead of `now` (1 = tomorrow-ish, same UTC offset).
    pub day_offset: usize,
    pub expected_entries: f64,
    pub expected_bytes: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UsageAnalytics {
    /// Non-sensitive entries analysed.
    pub analysed: usize,
    /// Sensitive entries excluded (library-level only; the
    /// agent facade pre-filters so this reads 0 there).
    pub withheld: usize,
    /// Entries beyond [`MAX_ANALYTICS_ENTRIES`], not analysed.
    pub truncated: usize,
    pub total_bytes: usize,
    pub pinned: usize,
    /// Fraction of analysed entries copied more than once.
    pub reuse_rate: f64,
    pub total_copies: u64,
    pub mean_copy_count: f64,
    pub max_copy_count: u32,
    /// Entry counts by UTC hour of day (index 0..24).
    pub hour_histogram: [usize; 24],
    /// Entry counts by weekday, Monday first (UTC).
    pub weekday_histogram: [usize; 7],
    pub peak_hour_utc: Option<usize>,
    pub peak_weekday: Option<usize>,
    /// Shannon entropy (bits) of the kind mix; 0 = one kind.
    pub kind_entropy_bits: f64,
    pub source_entropy_bits: f64,
    pub class_counts: Vec<(ContentClass, usize)>,
    /// Size percentiles in bytes (nearest-rank).
    pub size_p50: usize,
    pub size_p90: usize,
    pub size_p99: usize,
    /// Age percentiles in seconds at `now` (future-dated
    /// entries clamp to 0 and are counted separately).
    pub age_p50_secs: i64,
    pub age_p90_secs: i64,
    pub future_dated: usize,
    /// Exact-duplicate groups (same text, ≥2 entries).
    pub exact_duplicate_groups: usize,
    pub exact_duplicate_entries: usize,
    /// Unpinned entries older than 30 days at `now`.
    pub stale_unpinned: usize,
    /// Hours (UTC day-start unix) with ≥ [`BURST_MIN_ENTRIES`]
    /// entries, newest first, capped at 16.
    pub burst_hours: Vec<(i64, usize)>,
    /// Linear trend of entries/day over the observed window.
    pub entries_per_day_trend: f64,
    pub forecast: Vec<DayForecast>,
    /// Content-free observations, e.g. "most copies land
    /// 14:00–15:00 UTC". Never entry text.
    pub observations: Vec<String>,
}

fn entropy(counts: &[usize]) -> f64 {
    let total: usize = counts.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let mut h = 0.0;
    for &c in counts {
        if c > 0 {
            let p = c as f64 / total as f64;
            h -= p * p.log2();
        }
    }
    if h.is_finite() {
        h
    } else {
        0.0
    }
}

fn percentile_usize(sorted: &[usize], pct: usize) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (pct * sorted.len()).div_ceil(100).clamp(1, sorted.len());
    sorted[rank - 1]
}

fn percentile_i64(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (pct * sorted.len()).div_ceil(100).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Weekday Monday=0..Sunday=6 for a unix timestamp (UTC).
/// 1970-01-01 was a Thursday (=3 in Monday-first).
fn weekday_utc(unix: i64) -> usize {
    let days = unix.div_euclid(SECS_PER_DAY);
    (days + 3).rem_euclid(7) as usize
}

fn hour_utc(unix: i64) -> usize {
    (unix.rem_euclid(SECS_PER_DAY) / 3600) as usize
}

/// Analyse usage patterns and forecast the next
/// [`FORECAST_DAYS`] days from a least-squares trend over
/// per-day entry counts. Sensitive entries are excluded
/// entirely (see module docs). Pure and deterministic in
/// `now_unix`; no wall clock is read.
pub fn usage_analytics(history: &History, now_unix: i64) -> UsageAnalytics {
    let mut withheld = 0usize;
    let mut truncated = 0usize;
    let mut charged = 0usize;
    let mut entries: Vec<&Entry> = Vec::new();
    for (index, entry) in history.entries.iter().enumerate() {
        if entry.sensitive {
            withheld += 1;
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_ANALYTICS_SCAN_BYTES
        {
            truncated += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            withheld += 1;
            continue;
        }
        if entries.len() >= MAX_ANALYTICS_ENTRIES {
            truncated += 1;
            continue;
        }
        entries.push(entry);
    }

    let mut hour_histogram = [0usize; 24];
    let mut weekday_histogram = [0usize; 7];
    let mut kind_counts = [0usize; 7];
    let mut source_counts = [0usize; 4];
    let mut class_map: Vec<(ContentClass, usize)> = Vec::new();
    let mut sizes: Vec<usize> = Vec::with_capacity(entries.len());
    let mut ages: Vec<i64> = Vec::with_capacity(entries.len());
    let mut per_day: Vec<(i64, usize, usize)> = Vec::new(); // (day_start, entries, bytes)
    let mut per_hour: Vec<(i64, usize)> = Vec::new();
    let mut total_bytes = 0usize;
    let mut pinned = 0usize;
    let mut reused = 0usize;
    let mut total_copies = 0u64;
    let mut max_copy_count = 0u32;
    let mut future_dated = 0usize;
    let mut stale_unpinned = 0usize;

    for entry in &entries {
        hour_histogram[hour_utc(entry.created_unix)] += 1;
        weekday_histogram[weekday_utc(entry.created_unix)] += 1;
        if let Some(i) = EntryKind::ALL.iter().position(|k| *k == entry.kind) {
            kind_counts[i] += 1;
        }
        let si = match entry.source {
            Source::Captured => 0,
            Source::Manual => 1,
            Source::Agent => 2,
            Source::Demo => 3,
        };
        source_counts[si] += 1;
        if let Ok(c) = classify_deep(&entry.text) {
            match class_map.iter_mut().find(|(k, _)| *k == c.class) {
                Some((_, n)) => *n += 1,
                None => class_map.push((c.class, 1)),
            }
        }
        sizes.push(entry.text.len());
        total_bytes = total_bytes.saturating_add(entry.text.len());
        if entry.pinned {
            pinned += 1;
        }
        if entry.copy_count > 1 {
            reused += 1;
        }
        total_copies = total_copies.saturating_add(entry.copy_count as u64);
        max_copy_count = max_copy_count.max(entry.copy_count);
        let age = now_unix.saturating_sub(entry.created_unix);
        if age < 0 {
            future_dated += 1;
            ages.push(0);
        } else {
            ages.push(age);
            if !entry.pinned && age > 30 * SECS_PER_DAY {
                stale_unpinned += 1;
            }
        }
        let day_start = entry
            .created_unix
            .div_euclid(SECS_PER_DAY)
            .saturating_mul(SECS_PER_DAY);
        match per_day.iter_mut().find(|(d, _, _)| *d == day_start) {
            Some((_, n, b)) => {
                *n += 1;
                *b = b.saturating_add(entry.text.len());
            }
            None => per_day.push((day_start, 1, entry.text.len())),
        }
        let hour_start = entry.created_unix.div_euclid(3600).saturating_mul(3600);
        match per_hour.iter_mut().find(|(h, _)| *h == hour_start) {
            Some((_, n)) => *n += 1,
            None => per_hour.push((hour_start, 1)),
        }
    }

    // Exact duplicates by text identity (non-sensitive only,
    // so this is never a secret-presence oracle).
    let mut dup_groups = 0usize;
    let mut dup_entries = 0usize;
    {
        let mut texts: Vec<(&str, usize)> = Vec::new();
        for entry in &entries {
            match texts.iter_mut().find(|(t, _)| *t == entry.text.as_str()) {
                Some((_, n)) => *n += 1,
                None => texts.push((entry.text.as_str(), 1)),
            }
        }
        for (_, n) in texts {
            if n >= 2 {
                dup_groups += 1;
                dup_entries += n;
            }
        }
    }

    sizes.sort_unstable();
    ages.sort_unstable();
    class_map.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.token().cmp(b.0.token())));
    per_day.sort_by_key(|(d, _, _)| *d);

    let mut burst_hours: Vec<(i64, usize)> = per_hour
        .into_iter()
        .filter(|(_, n)| *n >= BURST_MIN_ENTRIES)
        .collect();
    burst_hours.sort_by(|a, b| b.0.cmp(&a.0));
    burst_hours.truncate(16);

    // Least-squares trend over observed days. With <2 distinct
    // days the trend is 0 and the forecast is the daily mean.
    let (trend, mean_per_day, mean_bytes_per_day) = if per_day.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        let first = per_day[0].0;
        let xs: Vec<f64> = per_day
            .iter()
            .map(|(d, _, _)| d.saturating_sub(first) as f64 / SECS_PER_DAY as f64)
            .collect();
        let ys: Vec<f64> = per_day.iter().map(|(_, n, _)| *n as f64).collect();
        let n = xs.len() as f64;
        let mx = xs.iter().sum::<f64>() / n;
        let my = ys.iter().sum::<f64>() / n;
        let denom: f64 = xs.iter().map(|x| (x - mx) * (x - mx)).sum();
        let slope = if denom > 0.0 {
            xs.iter()
                .zip(&ys)
                .map(|(x, y)| (x - mx) * (y - my))
                .sum::<f64>()
                / denom
        } else {
            0.0
        };
        let mean_bytes = per_day.iter().map(|(_, _, b)| *b as f64).sum::<f64>() / n;
        (if slope.is_finite() { slope } else { 0.0 }, my, mean_bytes)
    };
    let bytes_per_entry = if entries.is_empty() {
        0.0
    } else {
        total_bytes as f64 / entries.len() as f64
    };
    let forecast: Vec<DayForecast> = (1..=FORECAST_DAYS)
        .map(|offset| {
            // Anchor at the mean and walk the trend, floored
            // at zero: a shrinking history forecasts quiet
            // days, never negative copies.
            let expected = (mean_per_day + trend * offset as f64).max(0.0);
            let expected = if expected.is_finite() { expected } else { 0.0 };
            DayForecast {
                day_offset: offset,
                expected_entries: expected,
                expected_bytes: if mean_per_day > 0.0 {
                    (expected * bytes_per_entry).max(0.0)
                } else {
                    mean_bytes_per_day.max(0.0)
                },
            }
        })
        .collect();

    let peak_hour_utc = if entries.is_empty() {
        None
    } else {
        hour_histogram
            .iter()
            .enumerate()
            .max_by_key(|(_, n)| *n)
            .map(|(h, _)| h)
    };
    let peak_weekday = if entries.is_empty() {
        None
    } else {
        weekday_histogram
            .iter()
            .enumerate()
            .max_by_key(|(_, n)| *n)
            .map(|(d, _)| d)
    };

    let mut observations = Vec::new();
    if let Some(h) = peak_hour_utc {
        observations.push(format!(
            "most copies land {:02}:00–{:02}:00 UTC",
            h,
            (h + 1) % 24
        ));
    }
    if stale_unpinned > 0 {
        observations.push(format!(
            "{stale_unpinned} unpinned entr{} older than 30 days",
            if stale_unpinned == 1 {
                "y is"
            } else {
                "ies are"
            }
        ));
    }
    if dup_groups > 0 {
        observations.push(format!(
            "{dup_groups} exact-duplicate group{} covering {dup_entries} entries",
            if dup_groups == 1 { "" } else { "s" }
        ));
    }
    if trend > 0.5 {
        observations.push("copy volume is trending up".into());
    } else if trend < -0.5 {
        observations.push("copy volume is trending down".into());
    }
    if future_dated > 0 {
        observations.push(format!(
            "{future_dated} entr{} future-dated (clock skew?)",
            if future_dated == 1 { "y is" } else { "ies are" }
        ));
    }

    let analysed = entries.len();
    UsageAnalytics {
        analysed,
        withheld,
        truncated,
        total_bytes,
        pinned,
        reuse_rate: if analysed == 0 {
            0.0
        } else {
            reused as f64 / analysed as f64
        },
        total_copies,
        mean_copy_count: if analysed == 0 {
            0.0
        } else {
            total_copies as f64 / analysed as f64
        },
        max_copy_count,
        hour_histogram,
        weekday_histogram,
        peak_hour_utc,
        peak_weekday,
        kind_entropy_bits: entropy(&kind_counts),
        source_entropy_bits: entropy(&source_counts),
        class_counts: class_map,
        size_p50: percentile_usize(&sizes, 50),
        size_p90: percentile_usize(&sizes, 90),
        size_p99: percentile_usize(&sizes, 99),
        age_p50_secs: percentile_i64(&ages, 50),
        age_p90_secs: percentile_i64(&ages, 90),
        future_dated,
        exact_duplicate_groups: dup_groups,
        exact_duplicate_entries: dup_entries,
        stale_unpinned,
        burst_hours,
        entries_per_day_trend: trend,
        forecast,
        observations,
    }
}

// ----------------------------------------------------------------
// Retention-policy simulation
// ----------------------------------------------------------------

/// A candidate retention policy to simulate. `None` disables
/// that rule. Pinned entries are kept unless
/// `keep_pinned` is false (simulating even that is allowed;
/// applying it is a different, confirmed action elsewhere).
#[derive(Clone, Debug, PartialEq)]
pub struct SimulatedPolicy {
    pub name: String,
    pub max_age_secs: Option<i64>,
    pub max_entries: Option<usize>,
    pub max_bytes: Option<usize>,
    pub keep_pinned: bool,
    /// Evict exact duplicates beyond the newest copy.
    pub dedupe_exact: bool,
}

impl SimulatedPolicy {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.chars().take(64).collect(),
            max_age_secs: None,
            max_entries: None,
            max_bytes: None,
            keep_pinned: true,
            dedupe_exact: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PolicySimulation {
    pub name: String,
    pub kept: usize,
    pub evicted: usize,
    pub kept_bytes: usize,
    pub evicted_bytes: usize,
    /// Ids that would be evicted, oldest first. Non-sensitive
    /// only: sensitive entries are excluded from simulation
    /// entirely, so their ids never appear here.
    pub evicted_ids: Vec<u64>,
    pub evicted_by_age: usize,
    pub evicted_by_cap: usize,
    pub evicted_by_bytes: usize,
    pub evicted_by_dedupe: usize,
    /// Entries not simulated because the scan byte budget
    /// or entry cap ran out.
    pub truncated: usize,
}

/// Simulate each policy against the non-sensitive entries of
/// `history` at `now_unix`, without mutating anything.
/// Eviction order mirrors the model: age first, then dedupe,
/// then oldest-unpinned-first for cap and byte budget.
/// Results are returned in input order; use
/// [`rank_simulations`] to compare.
pub fn simulate_policies(
    history: &History,
    policies: &[SimulatedPolicy],
    now_unix: i64,
) -> Result<Vec<PolicySimulation>, String> {
    if policies.is_empty() {
        return Err("no policies to simulate".into());
    }
    if policies.len() > MAX_SIMULATED_POLICIES {
        return Err(format!(
            "{} policies; the limit is {MAX_SIMULATED_POLICIES}",
            policies.len()
        ));
    }
    // Names identify results in comparisons: empty,
    // over-long (SimulatedPolicy::new truncates at 64
    // chars) or duplicated names make the report
    // ambiguous, so refuse them instead of guessing.
    for (index, policy) in policies.iter().enumerate() {
        if policy.name.trim().is_empty() || policy.name.chars().count() > 64 {
            return Err("policy name is empty or too long".into());
        }
        if policies[..index].iter().any(|p| p.name == policy.name) {
            return Err(format!("duplicate policy name {:?}", policy.name));
        }
    }
    // Newest first, as stored; cap the scan like analytics
    // (byte budget charged before the sensitivity scan).
    let mut entries: Vec<&Entry> = Vec::new();
    let mut truncated = 0usize;
    let mut charged = 0usize;
    for (index, entry) in history.entries.iter().enumerate() {
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_ANALYTICS_SCAN_BYTES
        {
            truncated += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        if entries.len() >= MAX_ANALYTICS_ENTRIES {
            truncated += 1;
            continue;
        }
        entries.push(entry);
    }

    let mut out = Vec::with_capacity(policies.len());
    for policy in policies {
        if policy.max_age_secs.is_some_and(|a| a < 0) {
            return Err(format!(
                "policy {:?}: max_age_secs is negative",
                policy.name
            ));
        }
        #[derive(Clone, Copy, PartialEq)]
        enum Fate {
            Kept,
            Age,
            Dedupe,
            Cap,
            Bytes,
        }
        let mut fate = vec![Fate::Kept; entries.len()];

        // Age.
        if let Some(max_age) = policy.max_age_secs {
            for (i, e) in entries.iter().enumerate() {
                if policy.keep_pinned && e.pinned {
                    continue;
                }
                if now_unix.saturating_sub(e.created_unix) > max_age {
                    fate[i] = Fate::Age;
                }
            }
        }
        // Dedupe exact text beyond the newest kept copy.
        if policy.dedupe_exact {
            let mut seen: Vec<&str> = Vec::new();
            for (i, e) in entries.iter().enumerate() {
                if fate[i] != Fate::Kept {
                    continue;
                }
                if seen.contains(&e.text.as_str()) {
                    if !(policy.keep_pinned && e.pinned) {
                        fate[i] = Fate::Dedupe;
                    }
                } else {
                    seen.push(e.text.as_str());
                }
            }
        }
        // Cap: evict oldest evictable until within limit.
        // Pinned-kept entries do not count against the cap,
        // mirroring History::enforce_cap.
        if let Some(max_entries) = policy.max_entries {
            loop {
                let countable = entries
                    .iter()
                    .zip(&fate)
                    .filter(|(e, f)| **f == Fate::Kept && !(policy.keep_pinned && e.pinned))
                    .count();
                if countable <= max_entries {
                    break;
                }
                // Oldest = last in newest-first order.
                let victim = entries
                    .iter()
                    .zip(&fate)
                    .rposition(|(e, f)| *f == Fate::Kept && !(policy.keep_pinned && e.pinned));
                match victim {
                    Some(i) => fate[i] = Fate::Cap,
                    None => break,
                }
            }
        }
        // Byte budget over kept evictable entries.
        if let Some(max_bytes) = policy.max_bytes {
            loop {
                let bytes: usize = entries
                    .iter()
                    .zip(&fate)
                    .filter(|(e, f)| **f == Fate::Kept && !(policy.keep_pinned && e.pinned))
                    .map(|(e, _)| e.text.len())
                    .fold(0usize, usize::saturating_add);
                if bytes <= max_bytes {
                    break;
                }
                let victim = entries
                    .iter()
                    .zip(&fate)
                    .rposition(|(e, f)| *f == Fate::Kept && !(policy.keep_pinned && e.pinned));
                match victim {
                    Some(i) => fate[i] = Fate::Bytes,
                    None => break,
                }
            }
        }

        let mut sim = PolicySimulation {
            name: policy.name.clone(),
            kept: 0,
            evicted: 0,
            kept_bytes: 0,
            evicted_bytes: 0,
            evicted_ids: Vec::new(),
            evicted_by_age: 0,
            evicted_by_cap: 0,
            evicted_by_bytes: 0,
            evicted_by_dedupe: 0,
            truncated,
        };
        // Oldest first for evicted_ids.
        for (e, f) in entries.iter().zip(&fate).rev() {
            match f {
                Fate::Kept => {
                    sim.kept += 1;
                    sim.kept_bytes = sim.kept_bytes.saturating_add(e.text.len());
                }
                fate_kind => {
                    sim.evicted += 1;
                    sim.evicted_bytes = sim.evicted_bytes.saturating_add(e.text.len());
                    sim.evicted_ids.push(e.id);
                    match fate_kind {
                        Fate::Age => sim.evicted_by_age += 1,
                        Fate::Cap => sim.evicted_by_cap += 1,
                        Fate::Bytes => sim.evicted_by_bytes += 1,
                        Fate::Dedupe => sim.evicted_by_dedupe += 1,
                        Fate::Kept => unreachable!(),
                    }
                }
            }
        }
        out.push(sim);
    }
    Ok(out)
}

/// Rank simulations by bytes reclaimed (desc), then entries
/// evicted (desc), then name — a stable "most aggressive
/// first" order for comparison UIs. Returns indexes into
/// `sims`, leaving the input untouched.
pub fn rank_simulations(sims: &[PolicySimulation]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..sims.len()).collect();
    idx.sort_by(|&a, &b| {
        sims[b]
            .evicted_bytes
            .cmp(&sims[a].evicted_bytes)
            .then(sims[b].evicted.cmp(&sims[a].evicted))
            .then(sims[a].name.cmp(&sims[b].name))
    });
    idx
}

// ----------------------------------------------------------------
// Privacy audit
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyFindingKind {
    EmailShaped,
    PhoneShaped,
    IpShaped,
    UuidShaped,
    HomePathShaped,
    LongTokenShaped,
    UrlWithQuery,
    StaleUnpinned,
    OversizedEntry,
    DuplicateContent,
}

impl PrivacyFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            PrivacyFindingKind::EmailShaped => "email-shaped span",
            PrivacyFindingKind::PhoneShaped => "phone-shaped span",
            PrivacyFindingKind::IpShaped => "IP-address-shaped span",
            PrivacyFindingKind::UuidShaped => "UUID-shaped span",
            PrivacyFindingKind::HomePathShaped => "home-directory path",
            PrivacyFindingKind::LongTokenShaped => "long token-shaped span",
            PrivacyFindingKind::UrlWithQuery => "URL with query string",
            PrivacyFindingKind::StaleUnpinned => "stale unpinned entry",
            PrivacyFindingKind::OversizedEntry => "oversized entry",
            PrivacyFindingKind::DuplicateContent => "duplicated content",
        }
    }
    /// Weight subtracted from the 100-point posture score,
    /// per affected entry, capped per kind (see audit).
    fn weight(self) -> u32 {
        match self {
            PrivacyFindingKind::LongTokenShaped => 6,
            PrivacyFindingKind::EmailShaped | PrivacyFindingKind::PhoneShaped => 4,
            PrivacyFindingKind::HomePathShaped | PrivacyFindingKind::UrlWithQuery => 3,
            PrivacyFindingKind::IpShaped | PrivacyFindingKind::UuidShaped => 2,
            PrivacyFindingKind::StaleUnpinned
            | PrivacyFindingKind::OversizedEntry
            | PrivacyFindingKind::DuplicateContent => 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrivacyFinding {
    pub kind: PrivacyFindingKind,
    /// Non-sensitive entries affected.
    pub entries: usize,
    /// Example entry ids (non-sensitive only, capped at 8).
    pub example_ids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PrivacyAudit {
    pub analysed: usize,
    pub withheld: usize,
    /// Entries not examined because the scan byte budget
    /// or entry cap ran out; the audit covers a prefix,
    /// never silently partial.
    pub truncated: usize,
    /// 0 (poor) .. 100 (nothing found). A posture heuristic,
    /// not a guarantee: detection is shape-based.
    pub score: u32,
    pub grade: &'static str,
    pub findings: Vec<PrivacyFinding>,
    pub recommendations: Vec<String>,
}

fn contains_email_shape(text: &str) -> bool {
    text.split_whitespace().any(|tok| {
        let tok = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '@' && c != '.');
        classify(tok) == EntryKind::Email
    })
}

fn contains_phone_shape(text: &str) -> bool {
    // +1 555 010 2030 / 555-010-2030 shapes: 10-15 digits in
    // groups, with a leading + or separators. Bare long digit
    // runs are numbers, not phones, and card-shaped runs are
    // already sensitive (excluded before we get here).
    for tok in text.split(|c: char| c.is_whitespace() || c == ',') {
        let t = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '.' | ';' | ':'));
        if t.len() < 10 || t.len() > 20 {
            continue;
        }
        let digits = t.bytes().filter(|b| b.is_ascii_digit()).count();
        let seps = t.bytes().filter(|b| matches!(b, b'-' | b' ')).count();
        let plus = t.starts_with('+');
        if (10..=15).contains(&digits)
            && (plus || seps >= 2)
            && t.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'(' | b')'))
        {
            return true;
        }
    }
    false
}

fn contains_ip_shape(text: &str) -> bool {
    text.split_whitespace().any(|tok| {
        let tok = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != ':');
        is_ipv4(tok) || is_ipv6(tok)
    })
}

fn contains_uuid_shape(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(is_uuid)
}

fn contains_long_token_shape(text: &str) -> bool {
    // 32+ char single token mixing cases and digits that did
    // NOT trip looks_sensitive (those entries are excluded):
    // still worth flagging, e.g. session-ish ids.
    text.split_whitespace().any(|tok| {
        tok.len() >= 32
            && tok.bytes().any(|b| b.is_ascii_lowercase())
            && tok.bytes().any(|b| b.is_ascii_uppercase())
            && tok.bytes().any(|b| b.is_ascii_digit())
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// Audit the non-sensitive history for personal-data shapes
/// and hygiene issues. Sensitive entries are excluded and
/// never scanned; `withheld` is library-level only (agent
/// facade pre-filters). Findings name shapes and entry ids,
/// never content.
pub fn privacy_audit(history: &History, now_unix: i64) -> PrivacyAudit {
    let mut withheld = 0usize;
    let mut truncated = 0usize;
    let mut charged = 0usize;
    let mut entries: Vec<&Entry> = Vec::new();
    for (index, entry) in history.entries.iter().enumerate() {
        if entry.sensitive {
            withheld += 1;
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_ANALYTICS_SCAN_BYTES
        {
            truncated += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            withheld += 1;
        } else if entries.len() < MAX_ANALYTICS_ENTRIES {
            entries.push(entry);
        } else {
            truncated += 1;
        }
    }

    let mut buckets: Vec<(PrivacyFindingKind, Vec<u64>)> = Vec::new();
    let mut record =
        |kind: PrivacyFindingKind, id: u64| match buckets.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, ids)) => ids.push(id),
            None => buckets.push((kind, vec![id])),
        };

    // Duplicates first (needs whole-set view).
    {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for e in &entries {
            if !seen.insert(e.text.as_str()) {
                record(PrivacyFindingKind::DuplicateContent, e.id);
            }
        }
    }

    for e in &entries {
        // Whole entry, not the classification head: a
        // personal-data shape past 64 KiB is still in the
        // entry a share/export would carry. The walk
        // above already charged the full text against
        // MAX_ANALYTICS_SCAN_BYTES and capped entries at
        // MAX_ENTRY_BYTES, so the scan stays budgeted.
        let scan = e.text.as_str();
        if contains_email_shape(scan) {
            record(PrivacyFindingKind::EmailShaped, e.id);
        }
        if contains_phone_shape(scan) {
            record(PrivacyFindingKind::PhoneShaped, e.id);
        }
        if contains_ip_shape(scan) {
            record(PrivacyFindingKind::IpShaped, e.id);
        }
        if contains_uuid_shape(scan) {
            record(PrivacyFindingKind::UuidShaped, e.id);
        }
        if scan.contains("/home/") || scan.contains("/Users/") || scan.contains("C:\\Users\\") {
            record(PrivacyFindingKind::HomePathShaped, e.id);
        }
        if contains_long_token_shape(scan) {
            record(PrivacyFindingKind::LongTokenShaped, e.id);
        }
        if (scan.contains("http://") || scan.contains("https://")) && scan.contains('?') {
            record(PrivacyFindingKind::UrlWithQuery, e.id);
        }
        if !e.pinned && now_unix.saturating_sub(e.created_unix) > 30 * SECS_PER_DAY {
            record(PrivacyFindingKind::StaleUnpinned, e.id);
        }
        if e.text.len() > 64 * 1024 {
            record(PrivacyFindingKind::OversizedEntry, e.id);
        }
    }

    let mut penalty = 0u32;
    let mut findings: Vec<PrivacyFinding> = buckets
        .into_iter()
        .map(|(kind, ids)| {
            // Cap each kind's penalty so one noisy kind cannot
            // zero the score on its own.
            penalty = penalty.saturating_add(kind.weight().saturating_mul(ids.len().min(5) as u32));
            PrivacyFinding {
                kind,
                entries: ids.len(),
                example_ids: ids.into_iter().take(8).collect(),
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        b.kind
            .weight()
            .cmp(&a.kind.weight())
            .then(b.entries.cmp(&a.entries))
    });

    let score = 100u32.saturating_sub(penalty);
    let grade = match score {
        90..=100 => "good",
        70..=89 => "fair",
        40..=69 => "poor",
        _ => "critical",
    };

    let mut recommendations = Vec::new();
    for f in &findings {
        let rec = match f.kind {
            PrivacyFindingKind::LongTokenShaped => {
                "review long token-shaped entries; delete or pin-and-rotate if they are credentials"
            }
            PrivacyFindingKind::EmailShaped | PrivacyFindingKind::PhoneShaped => {
                "redact personal contact details before sharing history exports"
            }
            PrivacyFindingKind::UrlWithQuery => {
                "strip query strings from copied URLs; they often carry tracking or session data"
            }
            PrivacyFindingKind::HomePathShaped => {
                "home-directory paths reveal the account name; trim them before sharing"
            }
            PrivacyFindingKind::StaleUnpinned => {
                "clear or pin entries older than 30 days"
            }
            PrivacyFindingKind::OversizedEntry => {
                "oversized entries bloat the store; consider a byte budget"
            }
            PrivacyFindingKind::DuplicateContent => {
                "exact duplicates waste the cap; dedupe on capture is already on, so these arrived by import"
            }
            PrivacyFindingKind::IpShaped | PrivacyFindingKind::UuidShaped => {
                "IP/UUID-shaped entries can identify devices or sessions; check before sharing"
            }
        };
        if !recommendations.iter().any(|r: &String| r == rec) {
            recommendations.push(rec.to_string());
        }
    }
    if findings.is_empty() {
        recommendations.push("no personal-data shapes found in non-sensitive history".into());
    }

    PrivacyAudit {
        analysed: entries.len(),
        withheld,
        truncated,
        score,
        grade,
        findings,
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AddOutcome, Source};

    fn entry(id: u64, text: &str, created: i64) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: created,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn history_of(texts: &[&str], start: i64) -> History {
        let mut h = History::new(500);
        for (i, t) in texts.iter().enumerate() {
            h.entries
                .push(entry(i as u64 + 1, t, start + i as i64 * 3600));
        }
        h
    }

    #[test]
    fn classifies_core_shapes() {
        let cases: &[(&str, ContentClass)] = &[
            ("", ContentClass::Empty),
            ("  \n ", ContentClass::Empty),
            ("https://example.com/x", ContentClass::Url),
            ("user@example.com", ContentClass::Email),
            ("/usr/local/bin/tool", ContentClass::FilePath),
            ("#3366ff", ContentClass::Color),
            ("42", ContentClass::Integer),
            ("-17", ContentClass::Integer),
            ("3.14159", ContentClass::Decimal),
            ("$1,299.99", ContentClass::Currency),
            ("87.5%", ContentClass::Percentage),
            ("2026-12-18", ContentClass::Date),
            ("2026-12-18T15:44:11Z", ContentClass::DateTime),
            ("2026-12-18 15:44", ContentClass::DateTime),
            ("550e8400-e29b-41d4-a716-446655440000", ContentClass::Uuid),
            ("192.168.1.20", ContentClass::IpAddress),
            ("2001:db8::1", ContentClass::IpAddress),
            ("::1", ContentClass::IpAddress),
            ("aa:bb:cc:dd:ee:ff", ContentClass::MacAddress),
            ("v1.24.3", ContentClass::Semver),
            ("{\"name\": \"clip\", \"n\": 3}", ContentClass::Json),
            ("<div><p>hi</p></div>", ContentClass::Html),
            ("<note><to>A</to></note>", ContentClass::Xml),
            (
                "SELECT id, name FROM users WHERE id = 4",
                ContentClass::SqlQuery,
            ),
            ("git status --short", ContentClass::ShellCommand),
            ("hello world", ContentClass::PlainText),
        ];
        for (text, want) in cases {
            let got = classify_deep(text).unwrap();
            assert_eq!(got.class, *want, "{text:?} signals {:?}", got.signals);
            assert!(got.confidence > 0.0 && got.confidence <= 1.0);
        }
    }

    #[test]
    fn classifies_multiline_shapes() {
        assert_eq!(
            classify_deep("https://a.example.com\nhttps://b.example.com\nhttps://c.example.com")
                .unwrap()
                .class,
            ContentClass::UrlList
        );
        assert_eq!(
            classify_deep("a@example.com\nb@example.com").unwrap().class,
            ContentClass::EmailList
        );
        assert_eq!(
            classify_deep("/tmp/a.txt\n/tmp/b.txt\n/tmp/c.txt")
                .unwrap()
                .class,
            ContentClass::FileList
        );
        assert_eq!(
            classify_deep("name,age,city\nAda,36,London\nGrace,85,NYC")
                .unwrap()
                .class,
            ContentClass::CsvTable
        );
        assert_eq!(
            classify_deep("HOME=/home/x\nEDITOR=vim\nLANG=en_GB")
                .unwrap()
                .class,
            ContentClass::EnvFile
        );
        assert_eq!(
            classify_deep("[server]\nhost = example.com\nport = 8080")
                .unwrap()
                .class,
            ContentClass::IniConfig
        );
        assert_eq!(
            classify_deep("# Title\n\nSome text.\n\n```rust\nfn main() {}\n```")
                .unwrap()
                .class,
            ContentClass::Markdown
        );
        assert_eq!(
            classify_deep("- milk\n- eggs\n- flour").unwrap().class,
            ContentClass::List
        );
        assert_eq!(
            classify_deep("INFO starting up\nWARN slow disk\nERROR failed to bind")
                .unwrap()
                .class,
            ContentClass::LogLines
        );
        assert_eq!(
            classify_deep("Traceback (most recent call last)\n  File \"app.py\", line 9, in main")
                .unwrap()
                .class,
            ContentClass::StackTrace
        );
        let prose = "The clipboard keeps a short history of copied text. \
                     Pinned entries survive clearing, and sensitive entries are masked. \
                     That keeps everyday copying convenient without leaking secrets.";
        assert_eq!(classify_deep(prose).unwrap().class, ContentClass::Prose);
    }

    #[test]
    fn classification_refuses_sensitive_and_unflagged() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        assert!(classify_deep(&secret).is_err());
        let mut e = entry(1, &secret, 0);
        e.sensitive = false; // hand-cleared flag must not help
        assert!(classify_entry(&e).is_err());
        assert!(classify_entry(&entry(2, "plain note", 0)).is_ok());
    }

    #[test]
    fn classification_hostile_inputs_do_not_panic() {
        for text in [
            "🦀".repeat(50_000).as_str(),
            "\u{202e}evil\u{2066}".repeat(1_000).as_str(),
            "a".repeat(1_000_000).as_str(),
            "2026-13-45",
            "999.999.999.999",
            "010.0.0.1",
            "1:2:3",
            "::::",
            "v01.2.3",
        ] {
            let c = classify_deep(text).unwrap();
            assert!(c.confidence.is_finite());
        }
        // Invalid dates / IPs must not be blessed.
        assert_ne!(
            classify_deep("2026-13-45").unwrap().class,
            ContentClass::Date
        );
        assert_ne!(
            classify_deep("999.999.999.999").unwrap().class,
            ContentClass::IpAddress
        );
        assert_ne!(
            classify_deep("010.0.0.1").unwrap().class,
            ContentClass::IpAddress
        );
    }

    #[test]
    fn analytics_excludes_sensitive_and_forecasts() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::new(500);
        let base = 1_797_000_000i64; // a fixed day boundary-ish
        for day in 0..5i64 {
            for i in 0..(day + 1) {
                h.entries.push(entry(
                    (day * 10 + i) as u64 + 1,
                    &format!("note {day} {i}"),
                    base + day * SECS_PER_DAY + 3600,
                ));
            }
        }
        h.entries.push(entry(999, &secret, base));
        let a = usage_analytics(&h, base + 6 * SECS_PER_DAY);
        assert_eq!(a.analysed, 15);
        assert_eq!(a.withheld, 1);
        assert_eq!(a.hour_histogram.iter().sum::<usize>(), 15);
        assert_eq!(a.weekday_histogram.iter().sum::<usize>(), 15);
        assert!(
            a.entries_per_day_trend > 0.0,
            "trend {}",
            a.entries_per_day_trend
        );
        assert_eq!(a.forecast.len(), FORECAST_DAYS);
        assert!(a.forecast.iter().all(|f| f.expected_entries >= 0.0));
        assert!(a.forecast[6].expected_entries >= a.forecast[0].expected_entries);
        // No observation may contain the secret.
        assert!(a.observations.iter().all(|o| !o.contains("ghp_")));
    }

    #[test]
    fn analytics_empty_and_future_dated() {
        let a = usage_analytics(&History::new(10), 1_000);
        assert_eq!(a.analysed, 0);
        assert_eq!(a.peak_hour_utc, None);
        assert!(a.forecast.iter().all(|f| f.expected_entries == 0.0));
        let h = history_of(&["from the future"], 9_999_999_999);
        let a = usage_analytics(&h, 1_000);
        assert_eq!(a.future_dated, 1);
        assert_eq!(a.age_p50_secs, 0);
    }

    #[test]
    fn analytics_reuse_duplicates_bursts() {
        let mut h = History::new(500);
        for i in 0..10u64 {
            let mut e = entry(i + 1, "same text", 1_797_000_000 + i as i64);
            e.copy_count = 3;
            h.entries.push(e);
        }
        let a = usage_analytics(&h, 1_797_100_000);
        assert_eq!(a.exact_duplicate_groups, 1);
        assert_eq!(a.exact_duplicate_entries, 10);
        assert_eq!(a.reuse_rate, 1.0);
        assert_eq!(a.max_copy_count, 3);
        assert_eq!(a.burst_hours.len(), 1);
        assert_eq!(a.burst_hours[0].1, 10);
    }

    #[test]
    fn weekday_and_hour_utc() {
        assert_eq!(weekday_utc(0), 3); // Thu 1970-01-01, Mon-first
        assert_eq!(hour_utc(0), 0);
        assert_eq!(hour_utc(3600 * 23 + 59), 23);
        assert_eq!(weekday_utc(-SECS_PER_DAY), 2); // Wed 1969-12-31
    }

    #[test]
    fn simulate_policies_age_cap_bytes_dedupe() {
        let now = 1_797_000_000i64;
        let mut h = History::new(500);
        // Newest first.
        h.entries.push(entry(5, "newest note here", now - 60));
        h.entries.push(entry(4, "same", now - 120));
        h.entries.push(entry(3, "same", now - 180));
        let mut pinned_old = entry(2, "pinned old", now - 90 * SECS_PER_DAY);
        pinned_old.pinned = true;
        h.entries.push(pinned_old);
        h.entries.push(entry(1, "ancient", now - 90 * SECS_PER_DAY));

        let mut age = SimulatedPolicy::new("30d");
        age.max_age_secs = Some(30 * SECS_PER_DAY);
        let mut cap = SimulatedPolicy::new("cap2");
        cap.max_entries = Some(2);
        let mut dedupe = SimulatedPolicy::new("dedupe");
        dedupe.dedupe_exact = true;
        let mut bytes = SimulatedPolicy::new("tiny-bytes");
        bytes.max_bytes = Some(10);
        let sims = simulate_policies(&h, &[age, cap, dedupe, bytes], now).unwrap();

        assert_eq!(sims[0].evicted_ids, vec![1]); // pinned old kept
        assert_eq!(sims[0].evicted_by_age, 1);
        assert_eq!(sims[1].kept, 3); // 2 countable + pinned
        assert_eq!(sims[1].evicted_by_cap, 2);
        assert_eq!(sims[2].evicted_ids, vec![3]); // older duplicate
        assert!(sims[3].evicted_by_bytes >= 2);
        assert!(sims[3].kept_bytes <= 10 + "pinned old".len());
        // History untouched.
        assert_eq!(h.entries.len(), 5);
        let ranked = rank_simulations(&sims);
        assert_eq!(ranked.len(), 4);
    }

    #[test]
    fn simulate_refuses_too_many_and_negative_age() {
        let h = History::new(10);
        let many: Vec<SimulatedPolicy> = (0..=MAX_SIMULATED_POLICIES)
            .map(|i| SimulatedPolicy::new(&format!("p{i}")))
            .collect();
        assert!(simulate_policies(&h, &many, 0).is_err());
        let mut bad = SimulatedPolicy::new("bad");
        bad.max_age_secs = Some(-1);
        assert!(simulate_policies(&h, &[bad], 0).is_err());
    }

    #[test]
    fn simulate_never_names_sensitive_ids() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::new(50);
        h.entries.push(entry(7, &secret, 0));
        h.entries.push(entry(8, "ordinary", 0));
        let mut p = SimulatedPolicy::new("all");
        p.max_age_secs = Some(0);
        p.keep_pinned = false;
        let sims = simulate_policies(&h, &[p], 10_000_000).unwrap();
        assert_eq!(sims[0].evicted_ids, vec![8]);
    }

    #[test]
    fn privacy_audit_shapes_score_and_recommendations() {
        let now = 1_797_000_000i64;
        let h = history_of(
            &[
                "mail me at ada@example.com please",
                "see https://example.com/path?utm_source=x&ref=y",
                "/home/ada/projects/clipboard",
                "host 192.168.0.44 is down",
                "plain grocery list",
            ],
            now - 3600,
        );
        let audit = privacy_audit(&h, now);
        assert_eq!(audit.analysed, 5);
        assert_eq!(audit.withheld, 0);
        assert!(audit.score < 100);
        let kinds: Vec<PrivacyFindingKind> = audit.findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&PrivacyFindingKind::EmailShaped));
        assert!(kinds.contains(&PrivacyFindingKind::UrlWithQuery));
        assert!(kinds.contains(&PrivacyFindingKind::HomePathShaped));
        assert!(kinds.contains(&PrivacyFindingKind::IpShaped));
        assert!(!audit.recommendations.is_empty());
        // Findings carry ids, never content.
        for f in &audit.findings {
            assert!(f.example_ids.len() <= 8);
        }
    }

    #[test]
    fn privacy_audit_clean_history_scores_100() {
        let h = history_of(&["milk and eggs", "meeting notes"], 1_797_000_000);
        let audit = privacy_audit(&h, 1_797_000_100);
        assert_eq!(audit.score, 100);
        assert_eq!(audit.grade, "good");
        assert!(audit.findings.is_empty());
    }

    #[test]
    fn privacy_audit_excludes_sensitive() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::new(50);
        // History::add would dedupe/mask; build directly, flag cleared.
        let mut e = entry(1, &secret, 0);
        e.sensitive = false;
        h.entries.push(e);
        h.entries.push(entry(2, "ordinary note", 0));
        let audit = privacy_audit(&h, 100);
        assert_eq!(audit.analysed, 1);
        assert_eq!(audit.withheld, 1);
        assert!(audit.findings.iter().all(|f| !f.example_ids.contains(&1)));
    }

    #[test]
    fn history_add_still_works_for_fixtures() {
        // Guards the fixture assumption used across this module.
        let mut h = History::new(10);
        assert!(matches!(
            h.add("hello", Source::Manual, 1),
            AddOutcome::Added(_)
        ));
    }
}
