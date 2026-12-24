//! Leap-20 depth: git-log inventory, Dockerfile lint,
//! semantic-version range algebra, SPDX license-expression
//! parsing/evaluation, SVG document inventory, and BibTeX
//! bibliography inventory. All report-only: nothing is
//! executed, built, fetched, resolved or mutated. (These
//! were the natural next formats after Leap-19's regex /
//! manifest / n-gram / fence / shortcut work.)
//!
//! None of this duplicates earlier leaps: the patch lint
//! (Leap-18) parses unified diffs, not commit history;
//! manifest auditing (Leap-19) reads dependency files, not
//! container build instructions; identifier inventory
//! (Leap-17) validates single SemVer values, it does not
//! do range algebra (caret/tilde/x-ranges, hyphen ranges,
//! intersection, emptiness, prerelease admission); no
//! earlier module parses SPDX boolean expressions or
//! computes minimal satisfying license sets; image
//! metadata (Leap-14) walks PNG/JPEG containers, not SVG
//! element/path structure; and identifier inventory counts
//! DOIs in prose, it does not parse BibTeX entries, fields
//! or required-field completeness. (Email-header and
//! chess-PGN inventories were considered and deferred.)
//!
//! Privacy stance, matching Leap-15..19 and stricter where
//! a subsystem could leak by design: effective-sensitive
//! entries (stored flag OR re-detection from the text, see
//! [`Entry::is_sensitive`]) are excluded from every history
//! scan, and no report carries a withheld count, so a
//! caller cannot learn how many sensitive entries exist.
//! Per-entry entry points refuse sensitive entries, and
//! text handed in directly is refused when it looks
//! sensitive (anti-laundering). Beyond that gate: git
//! author names/emails and commit subjects/bodies are
//! never stored (authors are counted through a one-way
//! hash set; only conventional-commit type/scope labels
//! and trailer *keys* are listed), Dockerfile `RUN`
//! bodies, `ENV`/`ARG` values and remote `ADD` targets
//! are never stored and a secret-shaped `ENV`/`ARG` key
//! carrying a non-placeholder value refuses the whole
//! input, SVG text/`id`/`href`/`style` values are never
//! stored (only element/attribute shape), BibTeX titles,
//! author names and DOI/URL values are never stored (only
//! field names, counts and year/page shape), and custom
//! `LicenseRef-` identifiers are counted, never listed.
//! Every label that could appear in a report is
//! re-checked with [`looks_sensitive`] and withheld if
//! it trips.
//!
//! Hostile-input hardening, including the Leap-13 lesson
//! (#690) applied from the start: history scans charge
//! all work against byte budgets. Entries are examined
//! under a cap; a set sensitive flag excludes in O(1)
//! uncharged; an over-long entry is skipped before any
//! scan; every flag-false entry that reaches sensitivity
//! detection is charged its full length against the
//! sensitivity-scan budget *before* scanning, whatever
//! the outcome, and every admitted entry is charged its
//! full length against the parse budget. An entry over
//! the remaining budget is skipped unscanned (a later,
//! smaller entry may still fit) and is never included
//! unchecked. Census code parses through internal
//! unchecked paths after the gate, so no entry is
//! sensitivity-scanned twice. Direct text over the scan
//! cap is refused, not truncated. All parsing is
//! char-boundary safe, depth/node/token/line counts are
//! capped before allocation grows, arithmetic is checked
//! or saturating, ratios are clamped to finite ranges,
//! and there are no pairwise quadratic scans (hash maps
//! plus one deterministic sort each; range intersection
//! is capped by alternative counts).

use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet};

/// Entries admitted to one Leap-20 history scan.
pub const MAX_LEAP20_ENTRIES: usize = 5_000;
/// Entries examined (including sensitive/oversized/budget
/// skips) per history scan.
pub const MAX_LEAP20_EXAMINED: usize = 8_192;
/// Bytes of one entry / text input scanned. Oversize
/// direct text is refused, not cut.
pub const MAX_LEAP20_SCAN_BYTES: usize = 64 * 1024;
/// Total input bytes one history scan may feed through
/// sensitivity detection. Charged before scanning.
pub const MAX_LEAP20_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
/// Total input bytes one history scan may feed through
/// Leap-20 parsers.
pub const MAX_LEAP20_PARSE_BYTES: usize = 4 << 20;
/// Items listed in any one report.
pub const MAX_LEAP20_LISTED: usize = 256;
/// Lines examined by the line-oriented scans.
pub const MAX_LEAP20_LINES: usize = 8_192;
/// Commits retained from one git-log scan.
pub const MAX_GIT_COMMITS: usize = 4_096;
/// Logical instructions retained from one Dockerfile.
pub const MAX_DOCKER_INSTRUCTIONS: usize = 2_048;
/// Alternatives retained in one version range.
pub const MAX_RANGE_ALTERNATIVES: usize = 64;
/// Comparators retained in one version range.
pub const MAX_RANGE_COMPARATORS: usize = 256;
/// Nodes retained in one SPDX expression tree.
pub const MAX_SPDX_NODES: usize = 512;
/// Minimal satisfying sets retained for one SPDX expr.
pub const MAX_SPDX_CHOICES: usize = 32;
/// Elements retained from one SVG scan.
pub const MAX_SVG_ELEMENTS: usize = 8_192;
/// Path commands counted in one SVG scan.
pub const MAX_SVG_PATH_COMMANDS: usize = 65_536;
/// Entries retained from one BibTeX scan.
pub const MAX_BIB_ENTRIES: usize = 2_048;

/// Non-sensitive entries admitted under the examined /
/// sensitivity-scan / parse budgets, newest first. The
/// single gate every history subsystem passes through.
fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP20_EXAMINED) {
        if out.len() >= MAX_LEAP20_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP20_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP20_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP20_PARSE_BYTES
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

fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP20_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP20_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP20_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP20_SCAN_BYTES} byte scan cap"
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP20_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP20_LISTED}"));
    }
    Ok(())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// A report label, or `None` when it must be withheld:
/// empty, control-bearing, or sensitive-looking on
/// re-check. Callers cap length before this.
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

/// Secret-shaped key names (shared by Dockerfile ENV/ARG
/// and BibTeX fields).
fn secret_shaped_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "access_key",
        "credential",
        "auth_key",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

fn top_counts(map: &HashMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

fn bump(map: &mut HashMap<String, usize>, key: &str) {
    if map.len() >= 4_096 && !map.contains_key(key) {
        return;
    }
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// FNV-1a 64, for counting distinct authors without
/// storing names or addresses.
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

// ---------------------------------------------------------------------------
// 1. Git-log inventory
// ---------------------------------------------------------------------------

/// Shape findings for a git log. Subjects, bodies, author
/// names/addresses and hashes are never reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GitFindingKind {
    LongSubject,
    WipCommit,
    FixupCommit,
    SquashCommit,
    RevertCommit,
    MergeCommit,
    BreakingChange,
    MissingConventionalType,
    EmptySubject,
    TruncatedScan,
}

impl GitFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            GitFindingKind::LongSubject => "long-subject",
            GitFindingKind::WipCommit => "wip-commit",
            GitFindingKind::FixupCommit => "fixup-commit",
            GitFindingKind::SquashCommit => "squash-commit",
            GitFindingKind::RevertCommit => "revert-commit",
            GitFindingKind::MergeCommit => "merge-commit",
            GitFindingKind::BreakingChange => "breaking-change",
            GitFindingKind::MissingConventionalType => "missing-conventional-type",
            GitFindingKind::EmptySubject => "empty-subject",
            GitFindingKind::TruncatedScan => "truncated-scan",
        }
    }
}

/// Inventory of one git-log text (default or `--oneline`
/// format).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GitLogReport {
    pub is_git_log: bool,
    pub commits: usize,
    pub oneline_commits: usize,
    pub merges: usize,
    pub reverts: usize,
    pub fixups: usize,
    pub wip: usize,
    pub breaking: usize,
    pub conventional: usize,
    /// Distinct authors, counted via one-way hash; names
    /// and addresses are never stored.
    pub distinct_authors: usize,
    pub co_authors: usize,
    pub signoffs: usize,
    pub body_lines: usize,
    pub subject_chars_max: usize,
    pub subject_chars_mean: f64,
    pub year_min: Option<i64>,
    pub year_max: Option<i64>,
    /// Conventional-commit types (`feat`, `fix`, ...).
    pub types: Vec<(String, usize)>,
    /// Conventional-commit scopes (safe-checked labels).
    pub scopes: Vec<(String, usize)>,
    /// Trailer keys (`Co-authored-by`, `Fixes`, ...);
    /// trailer values are never stored.
    pub trailers: Vec<(String, usize)>,
    pub findings: Vec<(GitFindingKind, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHit {
    pub entry_id: u64,
    pub commits: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GitCensus {
    pub scanned: usize,
    pub matched: usize,
    pub commits: usize,
    pub merges: usize,
    pub breaking: usize,
    pub types: Vec<(String, usize)>,
    pub hits: Vec<GitHit>,
}

const CONVENTIONAL_TYPES: &[&str] = &[
    "feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert",
    "deps", "security", "release",
];

fn is_hex_hash(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parse `type(scope)!: subject` / `type!: subject` /
/// `type: subject`. Returns (type, scope, breaking).
fn parse_conventional(subject: &str) -> Option<(String, Option<String>, bool)> {
    let colon = subject.find(':')?;
    if colon == 0 || colon > 64 {
        return None;
    }
    let head = &subject[..colon];
    if !subject[colon + 1..].starts_with(' ') && subject.len() > colon + 1 {
        return None;
    }
    let (head, breaking) = match head.strip_suffix('!') {
        Some(stripped) => (stripped, true),
        None => (head, false),
    };
    let (kind, scope) = match head.find('(') {
        Some(open) => {
            if !head.ends_with(')') || open == 0 {
                return None;
            }
            let scope = &head[open + 1..head.len() - 1];
            if scope.is_empty()
                || scope
                    .chars()
                    .any(|c| c.is_control() || c == '(' || c == ')')
            {
                return None;
            }
            (&head[..open], Some(scope.to_string()))
        }
        None => (head, None),
    };
    let kind = kind.to_ascii_lowercase();
    if !CONVENTIONAL_TYPES.contains(&kind.as_str()) {
        return None;
    }
    Some((kind, scope, breaking))
}

fn parse_git_year(date_line: &str) -> Option<i64> {
    // `Date:   Sat Dec 19 09:05:32 2026 +0000` or ISO.
    for token in date_line.split(|c: char| !c.is_ascii_digit()) {
        if token.len() == 4 {
            if let Ok(year) = token.parse::<i64>() {
                if (1970..=2100).contains(&year) {
                    return Some(year);
                }
            }
        }
    }
    None
}

fn git_log_unchecked(text: &str, limit: usize) -> GitLogReport {
    let mut report = GitLogReport::default();
    let mut types: HashMap<String, usize> = HashMap::new();
    let mut scopes: HashMap<String, usize> = HashMap::new();
    let mut trailers: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<&'static str, (GitFindingKind, usize)> = HashMap::new();
    let mut authors: HashSet<u64> = HashSet::new();
    let mut subject_total = 0usize;
    let mut subjects = 0usize;
    let mut truncated = false;

    fn note(findings: &mut HashMap<&'static str, (GitFindingKind, usize)>, kind: GitFindingKind) {
        findings.entry(kind.label()).or_insert((kind, 0)).1 += 1;
    }

    // Subject analysis shared by both formats. Only shape
    // is retained; the subject itself is dropped.
    let mut analyse_subject =
        |subject: &str,
         report: &mut GitLogReport,
         types: &mut HashMap<String, usize>,
         scopes: &mut HashMap<String, usize>,
         findings: &mut HashMap<&'static str, (GitFindingKind, usize)>| {
            let subject = subject.trim();
            subjects += 1;
            let chars = subject.chars().count();
            subject_total = subject_total.saturating_add(chars);
            report.subject_chars_max = report.subject_chars_max.max(chars);
            if chars == 0 {
                note(findings, GitFindingKind::EmptySubject);
                return;
            }
            if chars > 72 {
                note(findings, GitFindingKind::LongSubject);
            }
            let lower = subject.to_ascii_lowercase();
            if lower.starts_with("wip") || lower.contains("[wip]") {
                report.wip += 1;
                note(findings, GitFindingKind::WipCommit);
            }
            if lower.starts_with("fixup!") {
                report.fixups += 1;
                note(findings, GitFindingKind::FixupCommit);
            }
            if lower.starts_with("squash!") {
                note(findings, GitFindingKind::SquashCommit);
            }
            if lower.starts_with("revert") {
                report.reverts += 1;
                note(findings, GitFindingKind::RevertCommit);
            }
            match parse_conventional(subject) {
                Some((kind, scope, breaking)) => {
                    report.conventional += 1;
                    bump(types, &kind);
                    if let Some(scope) = scope {
                        if let Some(label) = safe_label(&scope, 40) {
                            bump(scopes, &label);
                        }
                    }
                    if breaking {
                        report.breaking += 1;
                        note(findings, GitFindingKind::BreakingChange);
                    }
                }
                None => note(findings, GitFindingKind::MissingConventionalType),
            }
        };

    let mut in_message = false;
    let mut message_first = true;
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_LEAP20_LINES {
            truncated = true;
            break;
        }
        if let Some(rest) = line.strip_prefix("commit ") {
            let hash = rest.split_whitespace().next().unwrap_or("");
            if is_hex_hash(hash) {
                if report.commits >= MAX_GIT_COMMITS {
                    truncated = true;
                    break;
                }
                report.commits += 1;
                in_message = false;
                continue;
            }
        }
        if line.starts_with("Merge:") {
            report.merges += 1;
            note(&mut findings, GitFindingKind::MergeCommit);
            continue;
        }
        if let Some(rest) = line.strip_prefix("Author:") {
            if authors.len() < MAX_GIT_COMMITS {
                authors.insert(fnv1a(rest.trim()));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("Date:") {
            if let Some(year) = parse_git_year(rest) {
                report.year_min = Some(report.year_min.map_or(year, |y: i64| y.min(year)));
                report.year_max = Some(report.year_max.map_or(year, |y: i64| y.max(year)));
            }
            continue;
        }
        if line.is_empty() {
            if report.commits > 0 && !in_message {
                in_message = true;
                message_first = true;
            }
            continue;
        }
        if in_message && (line.starts_with("    ") || line.starts_with('\t')) {
            let body = line.trim();
            if message_first {
                message_first = false;
                analyse_subject(body, &mut report, &mut types, &mut scopes, &mut findings);
            } else {
                report.body_lines += 1;
                if body.starts_with("BREAKING CHANGE:") || body.starts_with("BREAKING-CHANGE:") {
                    report.breaking += 1;
                    note(&mut findings, GitFindingKind::BreakingChange);
                }
                // Trailer: `Key: value` / `Key #123`. Only
                // the key shape is retained.
                if let Some(colon) = body.find(':') {
                    let key = &body[..colon];
                    if !key.is_empty()
                        && key.len() <= 40
                        && key
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ' ')
                        && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    {
                        let canonical = key.trim().to_ascii_lowercase();
                        match canonical.as_str() {
                            "co-authored-by" => report.co_authors += 1,
                            "signed-off-by" => report.signoffs += 1,
                            _ => {}
                        }
                        if let Some(label) = safe_label(key.trim(), 40) {
                            bump(&mut trailers, &label);
                        }
                    }
                }
            }
            continue;
        }
        // `--oneline` rows: `<hex> <subject>` (also
        // `* <hex> <subject>` from --graph).
        let candidate = line.trim_start_matches(['*', '|', ' ', '\\', '/']);
        let mut parts = candidate.splitn(2, ' ');
        if let (Some(hash), Some(subject)) = (parts.next(), parts.next()) {
            if is_hex_hash(hash) && hash.len() <= 40 && !subject.trim().is_empty() {
                if report.commits >= MAX_GIT_COMMITS {
                    truncated = true;
                    break;
                }
                report.commits += 1;
                report.oneline_commits += 1;
                in_message = false;
                analyse_subject(subject, &mut report, &mut types, &mut scopes, &mut findings);
            }
        }
    }
    if truncated {
        note(&mut findings, GitFindingKind::TruncatedScan);
    }
    report.is_git_log = report.commits > 0;
    report.distinct_authors = authors.len();
    if subjects > 0 {
        report.subject_chars_mean = subject_total as f64 / subjects as f64;
    }
    report.types = top_counts(&types, limit);
    report.scopes = top_counts(&scopes, limit);
    report.trailers = top_counts(&trailers, limit);
    let mut finding_list: Vec<(GitFindingKind, usize)> = findings.into_values().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    report
}

pub fn git_log_report_text(text: &str) -> Result<GitLogReport, String> {
    check_text(text)?;
    Ok(git_log_unchecked(text, 64))
}

pub fn git_log_report_entry(entry: &Entry) -> Result<GitLogReport, String> {
    check_entry(entry)?;
    Ok(git_log_unchecked(&entry.text, 64))
}

pub fn git_log_census_history(history: &History, limit: usize) -> Result<GitCensus, String> {
    check_limit(limit)?;
    let mut census = GitCensus::default();
    let mut types: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let report = git_log_unchecked(&entry.text, limit);
        if report.commits == 0 {
            continue;
        }
        census.matched += 1;
        census.commits = census.commits.saturating_add(report.commits);
        census.merges = census.merges.saturating_add(report.merges);
        census.breaking = census.breaking.saturating_add(report.breaking);
        for (kind, count) in &report.types {
            *types.entry(kind.clone()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(GitHit {
                entry_id: entry.id,
                commits: report.commits,
            });
        }
    }
    census.types = top_counts(&types, limit);
    Ok(census)
}

pub fn git_log_summary_lines(report: &GitLogReport) -> Vec<String> {
    vec![
        format!(
            "commits {} (oneline {}, merges {}, reverts {})",
            report.commits, report.oneline_commits, report.merges, report.reverts
        ),
        format!(
            "conventional {} breaking {} authors {}",
            report.conventional, report.breaking, report.distinct_authors
        ),
    ]
}

// ---------------------------------------------------------------------------
// 2. Dockerfile lint
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DockerFindingKind {
    LatestTag,
    UntaggedBase,
    RootUser,
    MissingUser,
    RemoteAdd,
    PipeToShell,
    SudoInRun,
    WorldWritableChmod,
    UnpinnedPackageInstall,
    DeprecatedMaintainer,
    ShellFormCmd,
    InvalidExposePort,
    UnknownCopyStage,
    RelativeWorkdir,
    NoHealthcheck,
    AptWithoutCleanup,
    UnknownInstruction,
    TruncatedScan,
}

impl DockerFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            DockerFindingKind::LatestTag => "latest-tag",
            DockerFindingKind::UntaggedBase => "untagged-base",
            DockerFindingKind::RootUser => "root-user",
            DockerFindingKind::MissingUser => "missing-user",
            DockerFindingKind::RemoteAdd => "remote-add",
            DockerFindingKind::PipeToShell => "pipe-to-shell",
            DockerFindingKind::SudoInRun => "sudo-in-run",
            DockerFindingKind::WorldWritableChmod => "world-writable-chmod",
            DockerFindingKind::UnpinnedPackageInstall => "unpinned-package-install",
            DockerFindingKind::DeprecatedMaintainer => "deprecated-maintainer",
            DockerFindingKind::ShellFormCmd => "shell-form-cmd",
            DockerFindingKind::InvalidExposePort => "invalid-expose-port",
            DockerFindingKind::UnknownCopyStage => "unknown-copy-stage",
            DockerFindingKind::RelativeWorkdir => "relative-workdir",
            DockerFindingKind::NoHealthcheck => "no-healthcheck",
            DockerFindingKind::AptWithoutCleanup => "apt-without-cleanup",
            DockerFindingKind::UnknownInstruction => "unknown-instruction",
            DockerFindingKind::TruncatedScan => "truncated-scan",
        }
    }
}

/// One build stage. The image label is the repository
/// path only; tags are classified, digests counted, and
/// no registry credential shape can ride along (the
/// generic sensitive gate plus label re-check apply).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DockerStage {
    pub image: String,
    pub alias: Option<String>,
    pub tag_kind: String,
    pub digest_pinned: bool,
    pub instructions: usize,
}

/// Inventory of one Dockerfile. `RUN` bodies, `ENV`/`ARG`
/// values, label values and remote targets are never
/// stored; a secret-shaped `ENV`/`ARG` key with a
/// non-placeholder value refuses the whole input.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DockerReport {
    pub is_dockerfile: bool,
    pub instructions: usize,
    pub stages: Vec<DockerStage>,
    pub syntax_directive: bool,
    pub escape_directive: bool,
    pub exec_form_cmds: usize,
    pub shell_form_cmds: usize,
    pub exposed_ports: Vec<u32>,
    pub healthcheck: bool,
    pub final_user_root: bool,
    /// Instruction keyword census.
    pub keywords: Vec<(String, usize)>,
    /// `ENV`/`ARG`/`LABEL` key names only.
    pub env_keys: Vec<String>,
    pub arg_keys: Vec<String>,
    pub label_keys: Vec<String>,
    pub findings: Vec<(DockerFindingKind, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerHit {
    pub entry_id: u64,
    pub stages: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DockerCensus {
    pub scanned: usize,
    pub matched: usize,
    pub stages: usize,
    pub root_final: usize,
    pub base_images: Vec<(String, usize)>,
    pub hits: Vec<DockerHit>,
}

const DOCKER_KEYWORDS: &[&str] = &[
    "FROM",
    "RUN",
    "CMD",
    "LABEL",
    "MAINTAINER",
    "EXPOSE",
    "ENV",
    "ADD",
    "COPY",
    "ENTRYPOINT",
    "VOLUME",
    "USER",
    "WORKDIR",
    "ARG",
    "ONBUILD",
    "STOPSIGNAL",
    "HEALTHCHECK",
    "SHELL",
];

/// Join `\`-continuations into logical lines, capped.
fn docker_logical_lines(text: &str) -> (Vec<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut truncated = false;
    for (index, raw) in text.lines().enumerate() {
        if index >= MAX_LEAP20_LINES || out.len() >= MAX_DOCKER_INSTRUCTIONS {
            truncated = true;
            break;
        }
        let line = raw.trim_end();
        if let Some(stripped) = line.strip_suffix('\\') {
            if current.len().saturating_add(stripped.len()) <= MAX_LEAP20_SCAN_BYTES {
                current.push_str(stripped);
                current.push(' ');
            }
            continue;
        }
        current.push_str(line);
        out.push(std::mem::take(&mut current));
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    (out, truncated)
}

/// Split `KEY=value KEY2="quoted value"` / legacy
/// `KEY value...` assignments. Values are returned only
/// so the caller can classify/refuse them; they are
/// never stored in a report.
fn docker_assignments(rest: &str) -> Vec<(String, String)> {
    let rest = rest.trim();
    let mut out = Vec::new();
    let bytes: Vec<char> = rest.chars().take(4_096).collect();
    let mut i = 0usize;
    // Legacy form: single key, rest is the value.
    let first_word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    if !rest[..first_word_end].contains('=') {
        if first_word_end > 0 {
            out.push((
                rest[..first_word_end].to_string(),
                rest[first_word_end..].trim().to_string(),
            ));
        }
        return out;
    }
    while i < bytes.len() && out.len() < 128 {
        while i < bytes.len() && bytes[i].is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != '=' && !bytes[i].is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != '=' {
            break;
        }
        let key: String = bytes[key_start..i].iter().collect();
        i += 1; // '='
        let value_start = i;
        if i < bytes.len() && (bytes[i] == '"' || bytes[i] == '\'') {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            while i < bytes.len() && !bytes[i].is_whitespace() {
                i += 1;
            }
        }
        let value: String = bytes[value_start..i].iter().collect();
        out.push((key, value));
    }
    out
}

fn docker_unchecked(text: &str, limit: usize) -> Result<DockerReport, String> {
    let mut report = DockerReport::default();
    let mut keywords: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<&'static str, (DockerFindingKind, usize)> = HashMap::new();
    fn note(
        findings: &mut HashMap<&'static str, (DockerFindingKind, usize)>,
        kind: DockerFindingKind,
    ) {
        findings.entry(kind.label()).or_insert((kind, 0)).1 += 1;
    }
    let (lines, truncated) = docker_logical_lines(text);
    if truncated {
        note(&mut findings, DockerFindingKind::TruncatedScan);
    }
    let mut stage_aliases: HashSet<String> = HashSet::new();
    let mut saw_user_in_final_stage = false;
    let mut final_user = String::new();
    let mut seen_instruction = false;

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            if !seen_instruction {
                let comment = comment.trim().to_ascii_lowercase();
                if comment.starts_with("syntax=") || comment.starts_with("syntax =") {
                    report.syntax_directive = true;
                }
                if comment.starts_with("escape=") || comment.starts_with("escape =") {
                    report.escape_directive = true;
                }
            }
            continue;
        }
        let mut split = trimmed.splitn(2, char::is_whitespace);
        let keyword_raw = split.next().unwrap_or("");
        let rest = split.next().unwrap_or("").trim();
        let keyword = keyword_raw.to_ascii_uppercase();
        if keyword.is_empty()
            || !keyword.chars().all(|c| c.is_ascii_alphabetic())
            || keyword.len() > 16
        {
            continue;
        }
        seen_instruction = true;
        report.instructions += 1;
        if let Some(stage) = report.stages.last_mut() {
            stage.instructions += 1;
        }
        if DOCKER_KEYWORDS.contains(&keyword.as_str()) {
            bump(&mut keywords, &keyword);
        } else {
            note(&mut findings, DockerFindingKind::UnknownInstruction);
            continue;
        }
        match keyword.as_str() {
            "FROM" => {
                let tokens: Vec<&str> = rest.split_whitespace().take(16).collect();
                let mut image_token = "";
                let mut alias: Option<String> = None;
                let mut i = 0usize;
                while i < tokens.len() {
                    let token = tokens[i];
                    if token.starts_with("--") {
                        i += 1;
                        continue;
                    }
                    if image_token.is_empty() {
                        image_token = token;
                    } else if token.eq_ignore_ascii_case("as") && i + 1 < tokens.len() {
                        alias = safe_label(tokens[i + 1], 40);
                        break;
                    }
                    i += 1;
                }
                let (name_part, digest_pinned) = match image_token.split_once('@') {
                    Some((name, _digest)) => (name, true),
                    None => (image_token, false),
                };
                // A tag colon sits after the last path
                // slash (a registry port colon does not).
                let last_slash = name_part.rfind('/').map_or(0, |p| p + 1);
                let (image, tag) = match name_part[last_slash..].rfind(':') {
                    Some(colon) => (
                        &name_part[..last_slash + colon],
                        Some(&name_part[last_slash + colon + 1..]),
                    ),
                    None => (name_part, None),
                };
                let tag_kind = if digest_pinned {
                    "digest"
                } else {
                    match tag {
                        None => {
                            note(&mut findings, DockerFindingKind::UntaggedBase);
                            "untagged"
                        }
                        Some(t) if t.eq_ignore_ascii_case("latest") => {
                            note(&mut findings, DockerFindingKind::LatestTag);
                            "latest"
                        }
                        Some(_) => "pinned",
                    }
                };
                if let Some(alias_name) = &alias {
                    stage_aliases.insert(alias_name.to_ascii_lowercase());
                }
                if report.stages.len() < 64 {
                    report.stages.push(DockerStage {
                        image: safe_label(image, 80).unwrap_or_default(),
                        alias,
                        tag_kind: tag_kind.to_string(),
                        digest_pinned,
                        instructions: 1,
                    });
                }
                saw_user_in_final_stage = false;
                final_user.clear();
            }
            "ENV" | "ARG" | "LABEL" => {
                for (key, value) in docker_assignments(rest) {
                    if keyword != "LABEL"
                        && secret_shaped_key(&key)
                        && !value.is_empty()
                        && !is_placeholder_value(&value)
                        && !value.starts_with('$')
                    {
                        return Err("secret-shaped ENV/ARG value is refused".into());
                    }
                    if let Some(label) = safe_label(&key, 64) {
                        let bucket = match keyword.as_str() {
                            "ENV" => &mut report.env_keys,
                            "ARG" => &mut report.arg_keys,
                            _ => &mut report.label_keys,
                        };
                        if bucket.len() < limit && !bucket.contains(&label) {
                            bucket.push(label);
                        }
                    }
                }
            }
            "RUN" => {
                // Shape checks over the body; the body
                // itself is never stored.
                let lower = rest.to_ascii_lowercase();
                let pipes_to_shell = (lower.contains("curl") || lower.contains("wget"))
                    && (lower.contains("| sh")
                        || lower.contains("|sh")
                        || lower.contains("| bash")
                        || lower.contains("|bash"));
                if pipes_to_shell {
                    note(&mut findings, DockerFindingKind::PipeToShell);
                }
                if lower.split_whitespace().any(|t| t == "sudo") {
                    note(&mut findings, DockerFindingKind::SudoInRun);
                }
                if lower.contains("chmod 777") || lower.contains("chmod -r 777") {
                    note(&mut findings, DockerFindingKind::WorldWritableChmod);
                }
                let installs = lower.contains("apt-get install")
                    || lower.contains("apt install")
                    || lower.contains("apk add")
                    || lower.contains("pip install")
                    || lower.contains("pip3 install")
                    || lower.contains("npm install -g")
                    || lower.contains("yum install")
                    || lower.contains("dnf install");
                if installs && !lower.contains('=') && !lower.contains("==") {
                    note(&mut findings, DockerFindingKind::UnpinnedPackageInstall);
                }
                if (lower.contains("apt-get update") || lower.contains("apt-get install"))
                    && !lower.contains("/var/lib/apt/lists")
                {
                    note(&mut findings, DockerFindingKind::AptWithoutCleanup);
                }
            }
            "ADD" | "COPY" => {
                let tokens: Vec<&str> = rest.split_whitespace().take(64).collect();
                for token in &tokens {
                    if let Some(stage) = token.strip_prefix("--from=") {
                        let known = stage_aliases.contains(&stage.to_ascii_lowercase())
                            || stage
                                .parse::<usize>()
                                .is_ok_and(|n| n < report.stages.len());
                        if !known {
                            note(&mut findings, DockerFindingKind::UnknownCopyStage);
                        }
                    }
                }
                if keyword == "ADD"
                    && tokens
                        .iter()
                        .any(|t| t.starts_with("http://") || t.starts_with("https://"))
                {
                    // Remote target counted, never stored.
                    note(&mut findings, DockerFindingKind::RemoteAdd);
                }
            }
            "CMD" | "ENTRYPOINT" => {
                if rest.starts_with('[') {
                    report.exec_form_cmds += 1;
                } else if !rest.is_empty() {
                    report.shell_form_cmds += 1;
                    note(&mut findings, DockerFindingKind::ShellFormCmd);
                }
            }
            "EXPOSE" => {
                for token in rest.split_whitespace().take(64) {
                    let port_part = token.split('/').next().unwrap_or("");
                    match port_part.parse::<u32>() {
                        Ok(port) if (1..=65_535).contains(&port) => {
                            if report.exposed_ports.len() < 128
                                && !report.exposed_ports.contains(&port)
                            {
                                report.exposed_ports.push(port);
                            }
                        }
                        _ => note(&mut findings, DockerFindingKind::InvalidExposePort),
                    }
                }
            }
            "USER" => {
                saw_user_in_final_stage = true;
                final_user = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if final_user == "root" || final_user == "0" {
                    note(&mut findings, DockerFindingKind::RootUser);
                }
            }
            "WORKDIR" => {
                if !rest.starts_with('/') && !rest.starts_with('$') && !rest.is_empty() {
                    note(&mut findings, DockerFindingKind::RelativeWorkdir);
                }
            }
            "MAINTAINER" => note(&mut findings, DockerFindingKind::DeprecatedMaintainer),
            "HEALTHCHECK" => {
                if !rest.to_ascii_uppercase().starts_with("NONE") {
                    report.healthcheck = true;
                }
            }
            _ => {}
        }
    }
    report.is_dockerfile = !report.stages.is_empty();
    report.final_user_root = final_user == "root" || final_user == "0";
    if report.is_dockerfile && !saw_user_in_final_stage {
        note(&mut findings, DockerFindingKind::MissingUser);
    }
    if report.is_dockerfile && !report.healthcheck {
        note(&mut findings, DockerFindingKind::NoHealthcheck);
    }
    report.exposed_ports.sort_unstable();
    report.keywords = top_counts(&keywords, limit);
    let mut finding_list: Vec<(DockerFindingKind, usize)> = findings.into_values().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    Ok(report)
}

pub fn docker_report_text(text: &str) -> Result<DockerReport, String> {
    check_text(text)?;
    docker_unchecked(text, 64)
}

pub fn docker_report_entry(entry: &Entry) -> Result<DockerReport, String> {
    check_entry(entry)?;
    docker_unchecked(&entry.text, 64)
}

pub fn docker_census_history(history: &History, limit: usize) -> Result<DockerCensus, String> {
    check_limit(limit)?;
    let mut census = DockerCensus::default();
    let mut bases: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        // A secret-shaped ENV/ARG entry is skipped, not
        // surfaced: the census must not become an oracle
        // for which entry carried one.
        let Ok(report) = docker_unchecked(&entry.text, limit) else {
            continue;
        };
        if !report.is_dockerfile {
            continue;
        }
        census.matched += 1;
        census.stages = census.stages.saturating_add(report.stages.len());
        if report.final_user_root {
            census.root_final += 1;
        }
        for stage in &report.stages {
            if !stage.image.is_empty() {
                bump(&mut bases, &stage.image);
            }
        }
        if census.hits.len() < limit {
            census.hits.push(DockerHit {
                entry_id: entry.id,
                stages: report.stages.len(),
            });
        }
    }
    census.base_images = top_counts(&bases, limit);
    Ok(census)
}

pub fn docker_summary_lines(report: &DockerReport) -> Vec<String> {
    vec![
        format!(
            "stages {} instructions {} ports {:?}",
            report.stages.len(),
            report.instructions,
            report.exposed_ports
        ),
        format!(
            "healthcheck {} final-user-root {}",
            report.healthcheck, report.final_user_root
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. Semantic-version range algebra
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Text(String),
}

/// A parsed semantic version (build metadata validated
/// then dropped, per SemVer precedence rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pre: Vec<PreId>,
}

impl SemVersion {
    fn new(major: u64, minor: u64, patch: u64) -> Self {
        SemVersion {
            major,
            minor,
            patch,
            pre: Vec::new(),
        }
    }
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
    pub fn render(&self) -> String {
        let mut out = format!("{}.{}.{}", self.major, self.minor, self.patch);
        if !self.pre.is_empty() {
            out.push('-');
            let parts: Vec<String> = self
                .pre
                .iter()
                .map(|id| match id {
                    PreId::Num(n) => n.to_string(),
                    PreId::Text(t) => t.clone(),
                })
                .collect();
            out.push_str(&parts.join("."));
        }
        out
    }
}

impl Ord for SemVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        let core =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        // A release outranks any of its prereleases.
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                    let ord = match (a, b) {
                        (PreId::Num(x), PreId::Num(y)) => x.cmp(y),
                        // Numeric identifiers rank below
                        // alphanumeric ones.
                        (PreId::Num(_), PreId::Text(_)) => Ordering::Less,
                        (PreId::Text(_), PreId::Num(_)) => Ordering::Greater,
                        (PreId::Text(x), PreId::Text(y)) => x.cmp(y),
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        }
    }
}

impl PartialOrd for SemVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_pre(text: &str) -> Result<Vec<PreId>, String> {
    if text.is_empty() || text.len() > 128 {
        return Err("invalid prerelease".into());
    }
    let mut out = Vec::new();
    for part in text.split('.') {
        if part.is_empty()
            || part.len() > 32
            || !part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            || out.len() >= 16
        {
            return Err("invalid prerelease".into());
        }
        if part.chars().all(|c| c.is_ascii_digit()) {
            if part.len() > 1 && part.starts_with('0') {
                return Err("invalid prerelease".into());
            }
            out.push(PreId::Num(
                part.parse::<u64>().map_err(|_| "invalid prerelease")?,
            ));
        } else {
            out.push(PreId::Text(part.to_string()));
        }
    }
    Ok(out)
}

/// Partial version: components may be missing or `x`.
struct PartialVersion {
    parts: [Option<u64>; 3],
    specified: usize,
    pre: Vec<PreId>,
}

fn parse_partial(text: &str) -> Result<PartialVersion, String> {
    // At most one `v` and one `=` prefix, in either
    // order (`v1.2.3`, `=1.2.3`, `=v1.2.3`): repeated
    // prefixes (`vv1.2.3`, `==1.2.3`) are not versions.
    let trimmed = text.trim();
    let mut rest = trimmed;
    let mut seen_v = false;
    let mut seen_eq = false;
    loop {
        if let Some(tail) = rest.strip_prefix('v') {
            if seen_v {
                return Err("invalid version".into());
            }
            seen_v = true;
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix('=') {
            if seen_eq {
                return Err("invalid version".into());
            }
            seen_eq = true;
            rest = tail;
        } else {
            break;
        }
    }
    let text = rest;
    if text.is_empty() || text.len() > 160 {
        return Err("invalid version".into());
    }
    let (text, _build) = match text.split_once('+') {
        Some((head, build)) => {
            // Build identifiers are dot-separated and
            // non-empty (`+meta..x`, `+.meta`, `+meta.`
            // are not versions).
            if build.is_empty()
                || build.split('.').any(|id| {
                    id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
            {
                return Err("invalid version".into());
            }
            (head, build)
        }
        None => (text, ""),
    };
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, parse_pre(pre)?),
        None => (text, Vec::new()),
    };
    let mut parts = [None, None, None];
    let mut specified = 0usize;
    let mut seen_wildcard = false;
    for (i, part) in core.split('.').enumerate() {
        if i >= 3 || part.is_empty() {
            return Err("invalid version".into());
        }
        if matches!(part, "x" | "X" | "*") {
            seen_wildcard = true;
            continue;
        }
        if seen_wildcard || !part.chars().all(|c| c.is_ascii_digit()) || part.len() > 15 {
            return Err("invalid version".into());
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err("invalid version".into());
        }
        parts[i] = Some(part.parse::<u64>().map_err(|_| "invalid version")?);
        specified = i + 1;
    }
    if specified == 0 && core != "*" && core != "x" && core != "X" {
        return Err("invalid version".into());
    }
    if !pre.is_empty() && specified < 3 {
        return Err("invalid version".into());
    }
    Ok(PartialVersion {
        parts,
        specified,
        pre,
    })
}

pub fn parse_sem_version(text: &str) -> Result<SemVersion, String> {
    check_text(text)?;
    let partial = parse_partial(text.trim())?;
    if partial.specified < 3 {
        return Err("a full major.minor.patch version is required".into());
    }
    Ok(SemVersion {
        major: partial.parts[0].unwrap_or(0),
        minor: partial.parts[1].unwrap_or(0),
        patch: partial.parts[2].unwrap_or(0),
        pre: partial.pre,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Interval {
    low: Option<(SemVersion, bool)>,  // (bound, inclusive)
    high: Option<(SemVersion, bool)>, // (bound, inclusive)
}

impl Interval {
    fn is_empty(&self) -> bool {
        if let (Some((low, low_inc)), Some((high, high_inc))) = (&self.low, &self.high) {
            match low.cmp(high) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => !(*low_inc && *high_inc),
                std::cmp::Ordering::Less => false,
            }
        } else {
            false
        }
    }
    fn contains(&self, version: &SemVersion) -> bool {
        if let Some((low, inclusive)) = &self.low {
            if version < low || (version == low && !inclusive) {
                return false;
            }
        }
        if let Some((high, inclusive)) = &self.high {
            if version > high || (version == high && !inclusive) {
                return false;
            }
        }
        true
    }
    fn intersect(&self, other: &Interval) -> Interval {
        let low = match (&self.low, &other.low) {
            (None, x) | (x, None) => x.clone(),
            (Some(a), Some(b)) => Some(match a.0.cmp(&b.0) {
                std::cmp::Ordering::Greater => a.clone(),
                std::cmp::Ordering::Less => b.clone(),
                std::cmp::Ordering::Equal => (a.0.clone(), a.1 && b.1),
            }),
        };
        let high = match (&self.high, &other.high) {
            (None, x) | (x, None) => x.clone(),
            (Some(a), Some(b)) => Some(match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => a.clone(),
                std::cmp::Ordering::Greater => b.clone(),
                std::cmp::Ordering::Equal => (a.0.clone(), a.1 && b.1),
            }),
        };
        Interval { low, high }
    }
    fn render(&self) -> String {
        if self.is_empty() {
            return "<empty>".to_string();
        }
        if let (Some((low, true)), Some((high, true))) = (&self.low, &self.high) {
            if low == high {
                return format!("={}", low.render());
            }
        }
        let mut parts = Vec::new();
        if let Some((low, inclusive)) = &self.low {
            parts.push(format!(
                "{}{}",
                if *inclusive { ">=" } else { ">" },
                low.render()
            ));
        }
        if let Some((high, inclusive)) = &self.high {
            parts.push(format!(
                "{}{}",
                if *inclusive { "<=" } else { "<" },
                high.render()
            ));
        }
        if parts.is_empty() {
            "*".to_string()
        } else {
            parts.join(" ")
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RangeAlternative {
    interval: Interval,
    /// Core tuples carrying a prerelease comparator; the
    /// npm rule admits a prerelease version only when a
    /// comparator with the same tuple has a prerelease.
    pre_tuples: Vec<(u64, u64, u64)>,
}

#[derive(Clone, Debug, Default)]
struct VersionRange {
    alternatives: Vec<RangeAlternative>,
    comparators: usize,
    ops: HashMap<String, usize>,
    prerelease_comparators: usize,
}

fn filled(partial: &PartialVersion) -> SemVersion {
    SemVersion {
        major: partial.parts[0].unwrap_or(0),
        minor: partial.parts[1].unwrap_or(0),
        patch: partial.parts[2].unwrap_or(0),
        pre: partial.pre.clone(),
    }
}

/// First version above a partial prefix: `1.2.x` -> 1.3.0,
/// `1.x` -> 2.0.0. `None` for `*`.
fn prefix_ceiling(partial: &PartialVersion) -> Option<SemVersion> {
    match partial.specified {
        0 => None,
        1 => Some(SemVersion::new(
            partial.parts[0].unwrap_or(0).saturating_add(1),
            0,
            0,
        )),
        _ => Some(SemVersion::new(
            partial.parts[0].unwrap_or(0),
            partial.parts[1].unwrap_or(0).saturating_add(1),
            0,
        )),
    }
}

fn comparator_interval(op: &str, partial: &PartialVersion) -> Interval {
    let base = filled(partial);
    let full = partial.specified >= 3;
    match op {
        "" | "=" => {
            if partial.specified == 0 {
                Interval::default()
            } else if full {
                Interval {
                    low: Some((base.clone(), true)),
                    high: Some((base, true)),
                }
            } else {
                Interval {
                    low: Some((base, true)),
                    high: prefix_ceiling(partial).map(|v| (v, false)),
                }
            }
        }
        ">" => {
            if full {
                Interval {
                    low: Some((base, false)),
                    high: None,
                }
            } else {
                // >1.2.x means >=1.3.0.
                Interval {
                    low: prefix_ceiling(partial).map(|v| (v, true)),
                    high: None,
                }
            }
        }
        ">=" => Interval {
            low: Some((base, true)),
            high: None,
        },
        "<" => Interval {
            low: None,
            high: Some((base, false)),
        },
        "<=" => {
            if full {
                Interval {
                    low: None,
                    high: Some((base, true)),
                }
            } else {
                Interval {
                    low: None,
                    high: prefix_ceiling(partial).map(|v| (v, false)),
                }
            }
        }
        "^" => {
            let ceiling = if base.major > 0 || partial.specified == 1 {
                SemVersion::new(base.major.saturating_add(1), 0, 0)
            } else if base.minor > 0 || partial.specified == 2 {
                SemVersion::new(0, base.minor.saturating_add(1), 0)
            } else {
                SemVersion::new(0, 0, base.patch.saturating_add(1))
            };
            Interval {
                low: Some((base, true)),
                high: Some((ceiling, false)),
            }
        }
        "~" => {
            let ceiling = if partial.specified <= 1 {
                SemVersion::new(base.major.saturating_add(1), 0, 0)
            } else {
                SemVersion::new(base.major, base.minor.saturating_add(1), 0)
            };
            Interval {
                low: Some((base, true)),
                high: Some((ceiling, false)),
            }
        }
        _ => Interval::default(),
    }
}

fn parse_range(text: &str) -> Result<VersionRange, String> {
    let text = text.trim();
    if text.is_empty() || text.len() > 2_048 {
        return Err("invalid version range".into());
    }
    let mut range = VersionRange::default();
    for alt_text in text.split("||") {
        if range.alternatives.len() >= MAX_RANGE_ALTERNATIVES {
            return Err("too many range alternatives".into());
        }
        let alt_text = alt_text.trim().replace(',', " ");
        if alt_text.is_empty() {
            return Err("invalid version range".into());
        }
        // Merge a bare operator token with the following
        // version token (`>= 1.2.3`).
        let raw_tokens: Vec<&str> = alt_text.split_whitespace().collect();
        let mut tokens: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < raw_tokens.len() {
            let token = raw_tokens[i];
            if matches!(token, ">" | ">=" | "<" | "<=" | "=" | "^" | "~") {
                if i + 1 >= raw_tokens.len() {
                    return Err("invalid version range".into());
                }
                tokens.push(format!("{token}{}", raw_tokens[i + 1]));
                i += 2;
            } else {
                tokens.push(token.to_string());
                i += 1;
            }
        }
        let mut alternative = RangeAlternative {
            interval: Interval::default(),
            pre_tuples: Vec::new(),
        };
        let mut j = 0usize;
        while j < tokens.len() {
            if range.comparators >= MAX_RANGE_COMPARATORS {
                return Err("too many range comparators".into());
            }
            // Hyphen range: `1.2.3 - 2.3.4`.
            if j + 2 < tokens.len() && tokens[j + 1] == "-" {
                let low = parse_partial(&tokens[j])?;
                let high = parse_partial(&tokens[j + 2])?;
                if low.specified == 0 || high.specified == 0 {
                    return Err("invalid version range".into());
                }
                let interval = Interval {
                    low: Some((filled(&low), true)),
                    high: if high.specified >= 3 {
                        Some((filled(&high), true))
                    } else {
                        prefix_ceiling(&high).map(|v| (v, false))
                    },
                };
                alternative.interval = alternative.interval.intersect(&interval);
                range.comparators += 1;
                bump(&mut range.ops, "hyphen");
                j += 3;
                continue;
            }
            let token = &tokens[j];
            let (op, rest) = ["<=", ">=", "<", ">", "=", "^", "~"]
                .iter()
                .find_map(|op| token.strip_prefix(op).map(|rest| (*op, rest)))
                .unwrap_or(("", token.as_str()));
            let partial = parse_partial(rest)?;
            if !partial.pre.is_empty() {
                range.prerelease_comparators += 1;
                let base = filled(&partial);
                let tuple = (base.major, base.minor, base.patch);
                if !alternative.pre_tuples.contains(&tuple) {
                    alternative.pre_tuples.push(tuple);
                }
            }
            let interval = comparator_interval(op, &partial);
            alternative.interval = alternative.interval.intersect(&interval);
            range.comparators += 1;
            bump(&mut range.ops, if op.is_empty() { "=" } else { op });
            j += 1;
        }
        range.alternatives.push(alternative);
    }
    if range.alternatives.is_empty() {
        return Err("invalid version range".into());
    }
    Ok(range)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SemverRangeReport {
    /// Normalised alternatives, e.g. `>=1.2.3 <2.0.0`.
    pub alternatives: Vec<String>,
    pub comparators: usize,
    pub prerelease_comparators: usize,
    pub is_any: bool,
    pub is_empty: bool,
    pub operators: Vec<(String, usize)>,
}

fn range_report(range: &VersionRange) -> SemverRangeReport {
    let alternatives: Vec<String> = range
        .alternatives
        .iter()
        .map(|alt| alt.interval.render())
        .collect();
    SemverRangeReport {
        is_any: alternatives.iter().any(|a| a == "*"),
        is_empty: range.alternatives.iter().all(|a| a.interval.is_empty()),
        alternatives,
        comparators: range.comparators,
        prerelease_comparators: range.prerelease_comparators,
        operators: top_counts(&range.ops, 16),
    }
}

pub fn semver_range_report_text(text: &str) -> Result<SemverRangeReport, String> {
    check_text(text)?;
    Ok(range_report(&parse_range(text)?))
}

pub fn semver_range_report_entry(entry: &Entry) -> Result<SemverRangeReport, String> {
    check_entry(entry)?;
    Ok(range_report(&parse_range(entry.text.trim())?))
}

/// npm prerelease admission: a prerelease version only
/// satisfies an alternative when some comparator in that
/// alternative carries a prerelease with the same
/// major.minor.patch tuple.
pub fn semver_satisfies_text(range_text: &str, version_text: &str) -> Result<bool, String> {
    check_text(range_text)?;
    let range = parse_range(range_text)?;
    let version = parse_sem_version(version_text)?;
    for alternative in &range.alternatives {
        if !alternative.interval.contains(&version) {
            continue;
        }
        if version.is_prerelease()
            && !alternative
                .pre_tuples
                .contains(&(version.major, version.minor, version.patch))
        {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn semver_range_intersect_text(first: &str, second: &str) -> Result<SemverRangeReport, String> {
    check_text(first)?;
    check_text(second)?;
    let a = parse_range(first)?;
    let b = parse_range(second)?;
    let mut out = VersionRange {
        comparators: a.comparators.saturating_add(b.comparators),
        prerelease_comparators: a
            .prerelease_comparators
            .saturating_add(b.prerelease_comparators),
        ..VersionRange::default()
    };
    for (op, count) in a.ops.iter().chain(b.ops.iter()) {
        *out.ops.entry(op.clone()).or_insert(0) += count;
    }
    for left in &a.alternatives {
        for right in &b.alternatives {
            if out.alternatives.len() >= MAX_RANGE_ALTERNATIVES {
                break;
            }
            let interval = left.interval.intersect(&right.interval);
            if interval.is_empty() {
                continue;
            }
            let mut pre_tuples = left.pre_tuples.clone();
            for tuple in &right.pre_tuples {
                if !pre_tuples.contains(tuple) {
                    pre_tuples.push(*tuple);
                }
            }
            out.alternatives.push(RangeAlternative {
                interval,
                pre_tuples,
            });
        }
    }
    if out.alternatives.is_empty() {
        // Represent emptiness explicitly rather than as
        // a missing alternative.
        out.alternatives.push(RangeAlternative {
            interval: Interval {
                low: Some((SemVersion::new(1, 0, 0), true)),
                high: Some((SemVersion::new(1, 0, 0), false)),
            },
            pre_tuples: Vec::new(),
        });
    }
    Ok(range_report(&out))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemverHit {
    pub entry_id: u64,
    pub alternatives: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SemverCensus {
    pub scanned: usize,
    pub matched: usize,
    pub any_ranges: usize,
    pub empty_ranges: usize,
    pub operators: Vec<(String, usize)>,
    pub hits: Vec<SemverHit>,
}

fn looks_like_range(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || text.len() > 200 || text.lines().count() > 1 {
        return false;
    }
    text.chars()
        .any(|c| matches!(c, '^' | '~' | '<' | '>' | '|' | '*' | '='))
        || text.contains(" - ")
        || (text.matches('.').count() == 2
            && text
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c.is_ascii_alphanumeric()))
}

pub fn semver_census_history(history: &History, limit: usize) -> Result<SemverCensus, String> {
    check_limit(limit)?;
    let mut census = SemverCensus::default();
    let mut ops: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        if !looks_like_range(&entry.text) {
            continue;
        }
        let Ok(range) = parse_range(entry.text.trim()) else {
            continue;
        };
        let report = range_report(&range);
        census.matched += 1;
        if report.is_any {
            census.any_ranges += 1;
        }
        if report.is_empty {
            census.empty_ranges += 1;
        }
        for (op, count) in &report.operators {
            *ops.entry(op.clone()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(SemverHit {
                entry_id: entry.id,
                alternatives: report.alternatives.len(),
            });
        }
    }
    census.operators = top_counts(&ops, limit);
    Ok(census)
}

pub fn semver_summary_lines(report: &SemverRangeReport) -> Vec<String> {
    vec![format!(
        "range {} ({} comparators, empty {})",
        report.alternatives.join(" || "),
        report.comparators,
        report.is_empty
    )]
}

// ---------------------------------------------------------------------------
// 4. SPDX license expressions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpdxClass {
    Permissive,
    WeakCopyleft,
    StrongCopyleft,
    PublicDomain,
    Unknown,
    CustomRef,
}

impl SpdxClass {
    pub fn label(self) -> &'static str {
        match self {
            SpdxClass::Permissive => "permissive",
            SpdxClass::WeakCopyleft => "weak-copyleft",
            SpdxClass::StrongCopyleft => "strong-copyleft",
            SpdxClass::PublicDomain => "public-domain",
            SpdxClass::Unknown => "unknown",
            SpdxClass::CustomRef => "custom-ref",
        }
    }
}

fn spdx_class(id: &str) -> SpdxClass {
    match id {
        "MIT" | "MIT-0" | "ISC" | "BSD-1-Clause" | "BSD-2-Clause" | "BSD-3-Clause"
        | "Apache-2.0" | "BSL-1.0" | "Zlib" | "Bouncy" | "PostgreSQL" | "NCSA" | "X11" | "curl"
        | "libpng-2.0" | "OpenSSL" | "SSLeay" | "Unicode-DFS-2016" | "UPL-1.0" | "0BSD"
        | "AFL-3.0" | "Artistic-2.0" | "ECL-2.0" | "MS-PL" | "WTFPL" => SpdxClass::Permissive,
        "MPL-2.0" | "MPL-1.1" | "EPL-1.0" | "EPL-2.0" | "LGPL-2.0-only" | "LGPL-2.0-or-later"
        | "LGPL-2.1-only" | "LGPL-2.1-or-later" | "LGPL-3.0-only" | "LGPL-3.0-or-later"
        | "CDDL-1.0" | "CDDL-1.1" | "EUPL-1.2" | "MS-RL" | "CPL-1.0" => SpdxClass::WeakCopyleft,
        "GPL-2.0-only" | "GPL-2.0-or-later" | "GPL-3.0-only" | "GPL-3.0-or-later"
        | "AGPL-3.0-only" | "AGPL-3.0-or-later" | "GPL-1.0-only" | "GPL-1.0-or-later"
        | "GFDL-1.3-only" | "GFDL-1.3-or-later" | "OSL-3.0" | "Sleepycat" => {
            SpdxClass::StrongCopyleft
        }
        "CC0-1.0" | "Unlicense" | "PDDL-1.0" => SpdxClass::PublicDomain,
        _ if id == "LicenseRef"
            || id.starts_with("LicenseRef-")
            || id.starts_with("DocumentRef-") =>
        {
            SpdxClass::CustomRef
        }
        _ => SpdxClass::Unknown,
    }
}

/// Deprecated SPDX ids (bare GPL/LGPL/AGPL/GFDL forms).
fn spdx_deprecated(id: &str) -> bool {
    matches!(
        id,
        "GPL-1.0"
            | "GPL-2.0"
            | "GPL-3.0"
            | "LGPL-2.0"
            | "LGPL-2.1"
            | "LGPL-3.0"
            | "AGPL-1.0"
            | "AGPL-3.0"
            | "GFDL-1.1"
            | "GFDL-1.2"
            | "GFDL-1.3"
            | "eCos-2.0"
            | "Nunit"
            | "StandardML-NJ"
            | "wxWindows"
    )
}

const KNOWN_SPDX_EXCEPTIONS: &[&str] = &[
    "389-exception",
    "Asterisk-exception",
    "Autoconf-exception-2.0",
    "Autoconf-exception-3.0",
    "Bison-exception-2.2",
    "Bootloader-exception",
    "Classpath-exception-2.0",
    "CLISP-exception-2.0",
    "cryptsetup-OpenSSL-exception",
    "DigiRule-FOSS-exception",
    "eCos-exception-2.0",
    "Fawkes-Runtime-exception",
    "FLTK-exception",
    "fmt-exception",
    "Font-exception-2.0",
    "freertos-exception-2.0",
    "GCC-exception-2.0",
    "GCC-exception-3.1",
    "gnu-javamail-exception",
    "GPL-3.0-389-ds-base-exception",
    "GPL-3.0-interface-exception",
    "GStreamer-exception-2005",
    "i2p-gpl-java-exception",
    "Libpri-OpenH323-exception",
    "Libtool-exception",
    "Linux-syscall-note",
    "LLVM-exception",
    "LZMA-exception",
    "mif-exception",
    "Nokia-Qt-exception-1.1",
    "OCaml-LGPL-linking-exception",
    "OCCT-exception-1.0",
    "OpenJDK-assembly-exception-1.0",
    "openvpn-openssl-exception",
    "PS-or-PDF-font-exception-20170817",
    "QPL-GPL-INRIA-exception",
    "Qt-GPL-exception-1.0",
    "Qt-LGPL-exception-1.1",
    "Qwt-exception-1.0",
    "SHL-2.0",
    "SHL-2.1",
    "stunnel-exception",
    "SWI-exception",
    "Swift-exception",
    "u-boot-exception-2.0",
    "Universal-FOSS-exception-1.0",
    "vsftpd-openssl-exception",
    "WxWindows-exception-3.1",
    "x11vnc-openssl-exception",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum SpdxExpr {
    License {
        id: String,
        or_later: bool,
    },
    With {
        license: Box<SpdxExpr>,
        exception: String,
    },
    And(Box<SpdxExpr>, Box<SpdxExpr>),
    Or(Box<SpdxExpr>, Box<SpdxExpr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SpdxToken {
    Id(String),
    Plus,
    And,
    Or,
    With,
    Open,
    Close,
}

fn spdx_tokenize(text: &str) -> Result<Vec<SpdxToken>, String> {
    if text.len() > 4_096 {
        return Err("SPDX expression too long".into());
    }
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= MAX_SPDX_NODES * 2 {
            return Err("SPDX expression too large".into());
        }
        match c {
            '(' => {
                tokens.push(SpdxToken::Open);
                i += 1;
            }
            ')' => {
                tokens.push(SpdxToken::Close);
                i += 1;
            }
            '+' => {
                tokens.push(SpdxToken::Plus);
                i += 1;
            }
            _ if c.is_ascii_alphanumeric() => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '-' | '.' | ':'))
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                match word.as_str() {
                    "AND" => tokens.push(SpdxToken::And),
                    "OR" => tokens.push(SpdxToken::Or),
                    "WITH" => tokens.push(SpdxToken::With),
                    _ => tokens.push(SpdxToken::Id(word)),
                }
            }
            _ => return Err("invalid SPDX expression".into()),
        }
    }
    Ok(tokens)
}

struct SpdxParser {
    tokens: Vec<SpdxToken>,
    pos: usize,
    nodes: usize,
}

impl SpdxParser {
    fn peek(&self) -> Option<&SpdxToken> {
        self.tokens.get(self.pos)
    }
    fn bump(&mut self) -> Option<SpdxToken> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }
    fn count_node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_SPDX_NODES {
            return Err("SPDX expression too large".into());
        }
        Ok(())
    }
    // Precedence: OR < AND < WITH < atom.
    fn parse_or(&mut self, depth: usize) -> Result<SpdxExpr, String> {
        let mut left = self.parse_and(depth)?;
        while matches!(self.peek(), Some(SpdxToken::Or)) {
            self.bump();
            self.count_node()?;
            let right = self.parse_and(depth)?;
            left = SpdxExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_and(&mut self, depth: usize) -> Result<SpdxExpr, String> {
        let mut left = self.parse_with(depth)?;
        while matches!(self.peek(), Some(SpdxToken::And)) {
            self.bump();
            self.count_node()?;
            let right = self.parse_with(depth)?;
            left = SpdxExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_with(&mut self, depth: usize) -> Result<SpdxExpr, String> {
        let atom = self.parse_atom(depth)?;
        if matches!(self.peek(), Some(SpdxToken::With)) {
            self.bump();
            self.count_node()?;
            match self.bump() {
                Some(SpdxToken::Id(exception)) => Ok(SpdxExpr::With {
                    license: Box::new(atom),
                    exception,
                }),
                _ => Err("invalid SPDX expression".into()),
            }
        } else {
            Ok(atom)
        }
    }
    fn parse_atom(&mut self, depth: usize) -> Result<SpdxExpr, String> {
        if depth > 64 {
            return Err("SPDX expression nested too deeply".into());
        }
        self.count_node()?;
        match self.bump() {
            Some(SpdxToken::Open) => {
                let inner = self.parse_or(depth + 1)?;
                if matches!(self.bump(), Some(SpdxToken::Close)) {
                    Ok(inner)
                } else {
                    Err("invalid SPDX expression".into())
                }
            }
            Some(SpdxToken::Id(id)) => {
                let or_later = if matches!(self.peek(), Some(SpdxToken::Plus)) {
                    self.bump();
                    true
                } else {
                    false
                };
                Ok(SpdxExpr::License { id, or_later })
            }
            _ => Err("invalid SPDX expression".into()),
        }
    }
}

fn parse_spdx(text: &str) -> Result<SpdxExpr, String> {
    // Accept a full `SPDX-License-Identifier:` header line.
    let text = text.trim();
    let text = text
        .strip_prefix("SPDX-License-Identifier:")
        .map(str::trim)
        .unwrap_or(text);
    if text.is_empty() {
        return Err("invalid SPDX expression".into());
    }
    let tokens = spdx_tokenize(text)?;
    let mut parser = SpdxParser {
        tokens,
        pos: 0,
        nodes: 0,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos != parser.tokens.len() {
        return Err("invalid SPDX expression".into());
    }
    Ok(expr)
}

fn spdx_walk(
    expr: &SpdxExpr,
    depth: usize,
    licenses: &mut HashMap<String, usize>,
    exceptions: &mut HashMap<String, usize>,
    stats: &mut (usize, usize, usize, usize, usize), // and, or, with, or_later, max_depth
) {
    stats.4 = stats.4.max(depth);
    match expr {
        SpdxExpr::License { id, or_later } => {
            // Custom refs are counted under a fixed label;
            // the identifier itself is never listed.
            if spdx_class(id) == SpdxClass::CustomRef {
                bump(licenses, "LicenseRef");
            } else if let Some(label) = safe_label(id, 64) {
                bump(licenses, &label);
            }
            if *or_later {
                stats.3 += 1;
            }
        }
        SpdxExpr::With { license, exception } => {
            stats.2 += 1;
            // Known exception ids are listed by their
            // canonical public name (several are long
            // enough to trip the generic label re-check);
            // unknown ones go through safe_label.
            if KNOWN_SPDX_EXCEPTIONS.contains(&exception.as_str()) {
                bump(exceptions, exception);
            } else if let Some(label) = safe_label(exception, 64) {
                bump(exceptions, &label);
            }
            spdx_walk(license, depth + 1, licenses, exceptions, stats);
        }
        SpdxExpr::And(a, b) => {
            stats.0 += 1;
            spdx_walk(a, depth + 1, licenses, exceptions, stats);
            spdx_walk(b, depth + 1, licenses, exceptions, stats);
        }
        SpdxExpr::Or(a, b) => {
            stats.1 += 1;
            spdx_walk(a, depth + 1, licenses, exceptions, stats);
            spdx_walk(b, depth + 1, licenses, exceptions, stats);
        }
    }
}

/// Minimal satisfying license sets (DNF), capped. Each
/// set is sorted; supersets of another set are dropped.
fn spdx_choices(expr: &SpdxExpr) -> Vec<Vec<String>> {
    fn dnf(expr: &SpdxExpr, budget: &mut usize) -> Vec<Vec<String>> {
        if *budget == 0 {
            return Vec::new();
        }
        *budget -= 1;
        match expr {
            SpdxExpr::License { id, .. } => {
                let label = if spdx_class(id) == SpdxClass::CustomRef {
                    "LicenseRef".to_string()
                } else {
                    id.clone()
                };
                vec![vec![label]]
            }
            SpdxExpr::With { license, .. } => dnf(license, budget),
            SpdxExpr::Or(a, b) => {
                let mut out = dnf(a, budget);
                out.extend(dnf(b, budget));
                out.truncate(MAX_SPDX_CHOICES * 4);
                out
            }
            SpdxExpr::And(a, b) => {
                let left = dnf(a, budget);
                let right = dnf(b, budget);
                let mut out = Vec::new();
                for l in &left {
                    for r in &right {
                        if out.len() >= MAX_SPDX_CHOICES * 4 {
                            return out;
                        }
                        let mut merged: Vec<String> = l.clone();
                        for item in r {
                            if !merged.contains(item) {
                                merged.push(item.clone());
                            }
                        }
                        merged.sort();
                        out.push(merged);
                    }
                }
                out
            }
        }
    }
    let mut budget = 4_096usize;
    let mut sets = dnf(expr, &mut budget);
    sets.sort();
    sets.dedup();
    // Drop strict supersets of another retained set.
    let minimal: Vec<Vec<String>> = sets
        .iter()
        .filter(|set| {
            !sets
                .iter()
                .any(|other| other.len() < set.len() && other.iter().all(|item| set.contains(item)))
        })
        .cloned()
        .collect();
    let mut minimal = minimal;
    minimal.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    minimal.truncate(MAX_SPDX_CHOICES);
    minimal
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpdxReport {
    pub licenses: Vec<(String, usize)>,
    pub exceptions: Vec<(String, usize)>,
    pub classes: Vec<(String, usize)>,
    pub and_ops: usize,
    pub or_ops: usize,
    pub with_ops: usize,
    pub or_later: usize,
    pub deprecated: usize,
    pub unknown: usize,
    pub custom_refs: usize,
    pub max_depth: usize,
    /// Minimal satisfying license sets.
    pub choices: Vec<Vec<String>>,
}

fn spdx_report(expr: &SpdxExpr, limit: usize) -> SpdxReport {
    let mut licenses: HashMap<String, usize> = HashMap::new();
    let mut exceptions: HashMap<String, usize> = HashMap::new();
    let mut stats = (0usize, 0usize, 0usize, 0usize, 0usize);
    spdx_walk(expr, 0, &mut licenses, &mut exceptions, &mut stats);
    let mut classes: HashMap<String, usize> = HashMap::new();
    let mut deprecated = 0usize;
    let mut unknown = 0usize;
    let mut custom_refs = 0usize;
    for (id, count) in &licenses {
        bump(&mut classes, spdx_class(id).label());
        // Class counts weight by occurrences.
        *classes.get_mut(spdx_class(id).label()).unwrap() += count - 1;
        if spdx_deprecated(id) {
            deprecated += count;
        }
        match spdx_class(id) {
            SpdxClass::Unknown => unknown += count,
            SpdxClass::CustomRef => custom_refs += count,
            _ => {}
        }
    }
    SpdxReport {
        licenses: top_counts(&licenses, limit),
        exceptions: top_counts(&exceptions, limit),
        classes: top_counts(&classes, limit),
        and_ops: stats.0,
        or_ops: stats.1,
        with_ops: stats.2,
        or_later: stats.3,
        deprecated,
        unknown,
        custom_refs,
        max_depth: stats.4,
        choices: spdx_choices(expr),
    }
}

pub fn spdx_report_text(text: &str) -> Result<SpdxReport, String> {
    check_text(text)?;
    Ok(spdx_report(&parse_spdx(text)?, 64))
}

pub fn spdx_report_entry(entry: &Entry) -> Result<SpdxReport, String> {
    check_entry(entry)?;
    Ok(spdx_report(&parse_spdx(entry.text.trim())?, 64))
}

/// Evaluate an expression against an allow-list of
/// license ids (comma/space separated). `WITH` exceptions
/// do not change the verdict; `+` (or-later) matches the
/// base id or its `-or-later` form in the allow-list.
pub fn spdx_evaluate_text(text: &str, allowed: &str) -> Result<bool, String> {
    check_text(text)?;
    check_text(allowed)?;
    let expr = parse_spdx(text)?;
    let allowed_set: HashSet<String> = allowed
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .take(512)
        .map(str::to_string)
        .collect();
    fn eval(expr: &SpdxExpr, allowed: &HashSet<String>) -> bool {
        match expr {
            SpdxExpr::License { id, or_later } => {
                allowed.contains(id)
                    || (*or_later && allowed.contains(&format!("{id}-or-later")))
                    || id
                        .strip_suffix("-or-later")
                        .is_some_and(|base| allowed.contains(base))
            }
            SpdxExpr::With { license, .. } => eval(license, allowed),
            SpdxExpr::And(a, b) => eval(a, allowed) && eval(b, allowed),
            SpdxExpr::Or(a, b) => eval(a, allowed) || eval(b, allowed),
        }
    }
    Ok(eval(&expr, &allowed_set))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpdxHit {
    pub entry_id: u64,
    pub licenses: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpdxCensus {
    pub scanned: usize,
    pub matched: usize,
    pub licenses: Vec<(String, usize)>,
    pub classes: Vec<(String, usize)>,
    pub hits: Vec<SpdxHit>,
}

pub fn spdx_census_history(history: &History, limit: usize) -> Result<SpdxCensus, String> {
    check_limit(limit)?;
    let mut census = SpdxCensus::default();
    let mut licenses: HashMap<String, usize> = HashMap::new();
    let mut classes: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        // Only header lines or whole-entry expressions
        // count; prose mentioning a license does not.
        let candidate = entry
            .text
            .lines()
            .find(|line| line.trim_start().starts_with("SPDX-License-Identifier:"))
            .map(str::trim)
            .or_else(|| {
                let trimmed = entry.text.trim();
                if trimmed.lines().count() == 1 && trimmed.len() <= 512 {
                    Some(trimmed)
                } else {
                    None
                }
            });
        let Some(candidate) = candidate else { continue };
        let Ok(expr) = parse_spdx(candidate) else {
            continue;
        };
        let report = spdx_report(&expr, limit);
        if report.licenses.is_empty() {
            continue;
        }
        // A bare unknown word is not an SPDX expression.
        let recognised = report.unknown == 0
            || report.and_ops + report.or_ops + report.with_ops > 0
            || candidate.starts_with("SPDX-License-Identifier:");
        if !recognised {
            continue;
        }
        census.matched += 1;
        for (id, count) in &report.licenses {
            *licenses.entry(id.clone()).or_insert(0) += count;
        }
        for (class, count) in &report.classes {
            *classes.entry(class.clone()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(SpdxHit {
                entry_id: entry.id,
                licenses: report.licenses.len(),
            });
        }
    }
    census.licenses = top_counts(&licenses, limit);
    census.classes = top_counts(&classes, limit);
    Ok(census)
}

pub fn spdx_summary_lines(report: &SpdxReport) -> Vec<String> {
    vec![format!(
        "licenses {} choices {} deprecated {} unknown {}",
        report.licenses.len(),
        report.choices.len(),
        report.deprecated,
        report.unknown
    )]
}

// ---------------------------------------------------------------------------
// 5. SVG inventory
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SvgFindingKind {
    ScriptElement,
    EventHandlerAttr,
    ExternalReference,
    ForeignObject,
    MissingViewBox,
    MissingTitle,
    DataUriReference,
    UnclosedTag,
    MismatchedTag,
    AnimationElement,
    TruncatedScan,
}

impl SvgFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            SvgFindingKind::ScriptElement => "script-element",
            SvgFindingKind::EventHandlerAttr => "event-handler-attr",
            SvgFindingKind::ExternalReference => "external-reference",
            SvgFindingKind::ForeignObject => "foreign-object",
            SvgFindingKind::MissingViewBox => "missing-viewbox",
            SvgFindingKind::MissingTitle => "missing-title",
            SvgFindingKind::DataUriReference => "data-uri-reference",
            SvgFindingKind::UnclosedTag => "unclosed-tag",
            SvgFindingKind::MismatchedTag => "mismatched-tag",
            SvgFindingKind::AnimationElement => "animation-element",
            SvgFindingKind::TruncatedScan => "truncated-scan",
        }
    }
}

/// Inventory of one SVG document. Text content, `id` /
/// `class` / `href` / `style` values are never stored;
/// references are classified by shape only.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SvgReport {
    pub is_svg: bool,
    pub elements: usize,
    pub max_depth: usize,
    pub unknown_elements: usize,
    pub path_commands: usize,
    pub view_box: Option<(f64, f64, f64, f64)>,
    pub aspect_ratio: Option<f64>,
    pub has_title: bool,
    pub has_desc: bool,
    pub text_elements: usize,
    pub id_attrs: usize,
    pub class_attrs: usize,
    pub style_elements: usize,
    pub gradient_elements: usize,
    pub external_refs: usize,
    pub fragment_refs: usize,
    pub data_uri_refs: usize,
    /// Known-element census.
    pub element_counts: Vec<(String, usize)>,
    /// Path command-letter census (`M`, `L`, `C`, ...).
    pub path_command_counts: Vec<(String, usize)>,
    pub findings: Vec<(SvgFindingKind, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvgHit {
    pub entry_id: u64,
    pub elements: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SvgCensus {
    pub scanned: usize,
    pub matched: usize,
    pub elements: usize,
    pub risky: usize,
    pub element_counts: Vec<(String, usize)>,
    pub hits: Vec<SvgHit>,
}

const SVG_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textPath",
    "image",
    "use",
    "symbol",
    "marker",
    "pattern",
    "clipPath",
    "mask",
    "linearGradient",
    "radialGradient",
    "stop",
    "filter",
    "feGaussianBlur",
    "feColorMatrix",
    "feOffset",
    "feBlend",
    "feComposite",
    "feFlood",
    "feMerge",
    "feMergeNode",
    "title",
    "desc",
    "metadata",
    "style",
    "script",
    "a",
    "switch",
    "foreignObject",
    "animate",
    "animateTransform",
    "animateMotion",
    "set",
    "mpath",
    "view",
    "cursor",
    "font",
    "glyph",
    "missing-glyph",
    "hkern",
    "color-profile",
];

/// Parse attributes inside a tag body. Returns
/// (name, value) pairs; callers classify values and
/// never store them.
fn svg_attrs(body: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = body.chars().take(8_192).collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() && out.len() < 128 {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == '/') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '=' && chars[i] != '/' {
            i += 1;
        }
        if start == i {
            i += 1;
            continue;
        }
        let name: String = chars[start..i].iter().collect();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < chars.len() && chars[i] == '=' {
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
                let quote = chars[i];
                i += 1;
                let value_start = i;
                while i < chars.len() && chars[i] != quote {
                    i += 1;
                }
                value = chars[value_start..i].iter().collect();
                if i < chars.len() {
                    i += 1;
                }
            } else {
                let value_start = i;
                while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '/' {
                    i += 1;
                }
                value = chars[value_start..i].iter().collect();
            }
        }
        out.push((name, value));
    }
    out
}

fn svg_unchecked(text: &str, limit: usize) -> SvgReport {
    let mut report = SvgReport::default();
    let mut elements: HashMap<String, usize> = HashMap::new();
    let mut commands: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<&'static str, (SvgFindingKind, usize)> = HashMap::new();
    fn note(findings: &mut HashMap<&'static str, (SvgFindingKind, usize)>, kind: SvgFindingKind) {
        findings.entry(kind.label()).or_insert((kind, 0)).1 += 1;
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut truncated = false;
    while i < bytes.len() {
        if report.elements >= MAX_SVG_ELEMENTS {
            truncated = true;
            break;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Comments, CDATA, doctype, processing
        // instructions: skipped by shape, content never
        // inspected for reporting.
        if text[i..].starts_with("<!--") {
            match text[i + 4..].find("-->") {
                Some(end) => i += 4 + end + 3,
                None => break,
            }
            continue;
        }
        if text[i..].starts_with("<![CDATA[") {
            match text[i + 9..].find("]]>") {
                Some(end) => i += 9 + end + 3,
                None => break,
            }
            continue;
        }
        if text[i..].starts_with("<?") || text[i..].starts_with("<!") {
            match text[i..].find('>') {
                Some(end) => i += end + 1,
                None => break,
            }
            continue;
        }
        // Find the tag end, honouring quoted values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match quote {
                Some(q) => {
                    if bytes[j] == q {
                        quote = None;
                    }
                }
                None => {
                    if bytes[j] == b'"' || bytes[j] == b'\'' {
                        quote = Some(bytes[j]);
                    } else if bytes[j] == b'>' {
                        break;
                    }
                }
            }
            j += 1;
        }
        if j >= bytes.len() {
            note(&mut findings, SvgFindingKind::UnclosedTag);
            break;
        }
        let inner = &text[i + 1..j];
        i = j + 1;
        let inner = inner.trim();
        if let Some(closing) = inner.strip_prefix('/') {
            let name = closing
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches('/');
            match stack.iter().rposition(|open| open == name) {
                Some(pos) => {
                    if pos != stack.len() - 1 {
                        note(&mut findings, SvgFindingKind::MismatchedTag);
                    }
                    stack.truncate(pos);
                }
                None => note(&mut findings, SvgFindingKind::MismatchedTag),
            }
            continue;
        }
        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner.trim_end_matches('/').trim_end()
        } else {
            inner
        };
        let mut split = body.splitn(2, char::is_whitespace);
        let name = split.next().unwrap_or("");
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
        {
            continue;
        }
        report.elements += 1;
        if name == "svg" {
            report.is_svg = true;
        }
        if SVG_ELEMENTS.contains(&name) {
            bump(&mut elements, name);
        } else {
            report.unknown_elements += 1;
        }
        match name {
            "title" => report.has_title = true,
            "desc" => report.has_desc = true,
            "text" | "tspan" | "textPath" => report.text_elements += 1,
            "style" => report.style_elements += 1,
            "linearGradient" | "radialGradient" => report.gradient_elements += 1,
            "script" => note(&mut findings, SvgFindingKind::ScriptElement),
            "foreignObject" => note(&mut findings, SvgFindingKind::ForeignObject),
            "animate" | "animateTransform" | "animateMotion" | "set" => {
                note(&mut findings, SvgFindingKind::AnimationElement)
            }
            _ => {}
        }
        for (attr, value) in svg_attrs(split.next().unwrap_or("")) {
            let attr_lower = attr.to_ascii_lowercase();
            if attr_lower.starts_with("on") && attr_lower.len() > 2 {
                note(&mut findings, SvgFindingKind::EventHandlerAttr);
                continue;
            }
            match attr_lower.as_str() {
                "id" => report.id_attrs += 1,
                "class" => report.class_attrs += 1,
                "href" | "xlink:href" | "src" => {
                    let value = value.trim();
                    if value.starts_with('#') {
                        report.fragment_refs += 1;
                    } else if value.to_ascii_lowercase().starts_with("data:") {
                        report.data_uri_refs += 1;
                        note(&mut findings, SvgFindingKind::DataUriReference);
                    } else if !value.is_empty() {
                        // External target classified only;
                        // the value is never stored.
                        report.external_refs += 1;
                        note(&mut findings, SvgFindingKind::ExternalReference);
                    }
                }
                "viewbox" if name == "svg" && report.view_box.is_none() => {
                    let numbers: Vec<f64> = value
                        .split(|c: char| c.is_whitespace() || c == ',')
                        .filter(|s| !s.is_empty())
                        .take(8)
                        .filter_map(|s| s.parse::<f64>().ok())
                        .filter(|n| n.is_finite())
                        .collect();
                    if numbers.len() == 4 {
                        report.view_box = Some((numbers[0], numbers[1], numbers[2], numbers[3]));
                        if numbers[3].abs() > f64::EPSILON {
                            let ratio = numbers[2] / numbers[3];
                            if ratio.is_finite() {
                                report.aspect_ratio = Some(ratio.clamp(0.0, 1_000.0));
                            }
                        }
                    }
                }
                "d" if name == "path" => {
                    for c in value.chars() {
                        if report.path_commands >= MAX_SVG_PATH_COMMANDS {
                            break;
                        }
                        if "MLHVCSQTAZmlhvcsqtaz".contains(c) {
                            report.path_commands += 1;
                            bump(&mut commands, &c.to_ascii_uppercase().to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if !self_closing {
            if stack.len() < 256 {
                stack.push(name.to_string());
            } else {
                truncated = true;
            }
            report.max_depth = report.max_depth.max(stack.len());
        } else {
            report.max_depth = report.max_depth.max(stack.len() + 1);
        }
    }
    if !stack.is_empty() {
        note(&mut findings, SvgFindingKind::UnclosedTag);
    }
    if truncated {
        note(&mut findings, SvgFindingKind::TruncatedScan);
    }
    if report.is_svg && report.view_box.is_none() {
        note(&mut findings, SvgFindingKind::MissingViewBox);
    }
    if report.is_svg && !report.has_title {
        note(&mut findings, SvgFindingKind::MissingTitle);
    }
    report.element_counts = top_counts(&elements, limit);
    report.path_command_counts = top_counts(&commands, limit);
    let mut finding_list: Vec<(SvgFindingKind, usize)> = findings.into_values().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    report
}

pub fn svg_report_text(text: &str) -> Result<SvgReport, String> {
    check_text(text)?;
    Ok(svg_unchecked(text, 64))
}

pub fn svg_report_entry(entry: &Entry) -> Result<SvgReport, String> {
    check_entry(entry)?;
    Ok(svg_unchecked(&entry.text, 64))
}

pub fn svg_census_history(history: &History, limit: usize) -> Result<SvgCensus, String> {
    check_limit(limit)?;
    let mut census = SvgCensus::default();
    let mut elements: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        if !entry.text.contains("<svg") {
            continue;
        }
        let report = svg_unchecked(&entry.text, limit);
        if !report.is_svg {
            continue;
        }
        census.matched += 1;
        census.elements = census.elements.saturating_add(report.elements);
        let risky = report.findings.iter().any(|(kind, _)| {
            matches!(
                kind,
                SvgFindingKind::ScriptElement
                    | SvgFindingKind::EventHandlerAttr
                    | SvgFindingKind::ExternalReference
                    | SvgFindingKind::ForeignObject
            )
        });
        if risky {
            census.risky += 1;
        }
        for (name, count) in &report.element_counts {
            *elements.entry(name.clone()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(SvgHit {
                entry_id: entry.id,
                elements: report.elements,
            });
        }
    }
    census.element_counts = top_counts(&elements, limit);
    Ok(census)
}

pub fn svg_summary_lines(report: &SvgReport) -> Vec<String> {
    vec![format!(
        "elements {} depth {} path-commands {} external-refs {}",
        report.elements, report.max_depth, report.path_commands, report.external_refs
    )]
}

// ---------------------------------------------------------------------------
// 6. BibTeX inventory
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BibFindingKind {
    DuplicateKey,
    MissingRequiredField,
    MissingYear,
    UnbalancedEntry,
    UnknownEntryType,
    MissingPages,
    TruncatedScan,
}

impl BibFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            BibFindingKind::DuplicateKey => "duplicate-key",
            BibFindingKind::MissingRequiredField => "missing-required-field",
            BibFindingKind::MissingYear => "missing-year",
            BibFindingKind::UnbalancedEntry => "unbalanced-entry",
            BibFindingKind::UnknownEntryType => "unknown-entry-type",
            BibFindingKind::MissingPages => "missing-pages",
            BibFindingKind::TruncatedScan => "truncated-scan",
        }
    }
}

/// Inventory of one BibTeX text. Titles, author names and
/// DOI/URL values are never stored; only entry/field
/// names, counts, and year/page shape are reported.
/// Duplicate keys are listed after a safe-label re-check.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BibReport {
    pub is_bibtex: bool,
    pub entries: usize,
    pub string_macros: usize,
    pub preambles: usize,
    pub comments: usize,
    pub duplicate_keys: Vec<String>,
    pub year_min: Option<i64>,
    pub year_max: Option<i64>,
    pub authors_total: usize,
    pub authors_max: usize,
    pub entries_with_doi: usize,
    pub entries_with_url: usize,
    pub entries_with_crossref: usize,
    pub page_ranges: usize,
    pub single_pages: usize,
    pub macro_uses: usize,
    pub entry_types: Vec<(String, usize)>,
    pub fields: Vec<(String, usize)>,
    pub decades: Vec<(String, usize)>,
    pub findings: Vec<(BibFindingKind, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BibHit {
    pub entry_id: u64,
    pub entries: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BibCensus {
    pub scanned: usize,
    pub matched: usize,
    pub entries: usize,
    pub entry_types: Vec<(String, usize)>,
    pub hits: Vec<BibHit>,
}

fn bib_required_fields(entry_type: &str) -> &'static [&'static str] {
    match entry_type {
        "article" => &["author", "title", "journal", "year"],
        "book" => &["title", "publisher", "year"],
        "inproceedings" | "conference" => &["author", "title", "booktitle", "year"],
        "incollection" | "inbook" => &["author", "title", "booktitle", "publisher", "year"],
        "phdthesis" | "mastersthesis" => &["author", "title", "school", "year"],
        "techreport" => &["author", "title", "institution", "year"],
        "manual" => &["title"],
        "proceedings" => &["title", "year"],
        "unpublished" => &["author", "title", "note"],
        _ => &[],
    }
}

const BIB_TYPES: &[&str] = &[
    "article",
    "book",
    "booklet",
    "conference",
    "inbook",
    "incollection",
    "inproceedings",
    "manual",
    "mastersthesis",
    "misc",
    "online",
    "patent",
    "phdthesis",
    "proceedings",
    "techreport",
    "thesis",
    "unpublished",
    "dataset",
    "software",
    "report",
];

const BIB_MONTHS: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Read one BibTeX value starting at `chars[start]`
/// (after `=`). Returns (value text for classification
/// only, next index, was_bare_macro). Braced values are
/// depth-balanced; quoted values honour brace depth.
fn bib_value(chars: &[char], mut i: usize) -> (String, usize, bool) {
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    if i >= chars.len() {
        return (String::new(), i, false);
    }
    let mut value = String::new();
    let mut bare = false;
    loop {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        match chars[i] {
            '{' => {
                let mut depth = 0usize;
                let start = i;
                while i < chars.len() {
                    match chars[i] {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                    if i - start > 16_384 {
                        break;
                    }
                }
                let end = i.saturating_sub(1).max(start + 1).min(chars.len());
                if end > start + 1 {
                    value.extend(&chars[start + 1..end]);
                }
            }
            '"' => {
                i += 1;
                let mut depth = 0usize;
                while i < chars.len() {
                    match chars[i] {
                        '{' => depth += 1,
                        '}' => depth = depth.saturating_sub(1),
                        '"' if depth == 0 => {
                            i += 1;
                            break;
                        }
                        _ => {}
                    }
                    if value.len() < 16_384 {
                        value.push(chars[i]);
                    }
                    i += 1;
                }
            }
            _ => {
                let start = i;
                while i < chars.len() && !matches!(chars[i], ',' | '}' | ')' | '#' | '\n') {
                    i += 1;
                }
                let token: String = chars[start..i].iter().collect();
                let token = token.trim();
                if !token.is_empty()
                    && !token.chars().all(|c| c.is_ascii_digit())
                    && !BIB_MONTHS.contains(&token.to_ascii_lowercase().as_str())
                {
                    bare = true;
                }
                value.push_str(token);
            }
        }
        // `#` concatenation continues the value.
        let mut j = i;
        while j < chars.len() && chars[j].is_whitespace() {
            j += 1;
        }
        if j < chars.len() && chars[j] == '#' {
            i = j + 1;
            continue;
        }
        i = j;
        break;
    }
    (value, i, bare)
}

fn bib_unchecked(text: &str, limit: usize) -> Result<BibReport, String> {
    let mut report = BibReport::default();
    let mut types: HashMap<String, usize> = HashMap::new();
    let mut fields: HashMap<String, usize> = HashMap::new();
    let mut decades: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<&'static str, (BibFindingKind, usize)> = HashMap::new();
    fn note(findings: &mut HashMap<&'static str, (BibFindingKind, usize)>, kind: BibFindingKind) {
        findings.entry(kind.label()).or_insert((kind, 0)).1 += 1;
    }
    let chars: Vec<char> = text.chars().take(MAX_LEAP20_SCAN_BYTES).collect();
    let mut keys: HashSet<String> = HashSet::new();
    let mut i = 0usize;
    let mut truncated = false;
    while i < chars.len() {
        if chars[i] != '@' {
            i += 1;
            continue;
        }
        // Entry type letters.
        let mut j = i + 1;
        while j < chars.len() && chars[j].is_ascii_alphabetic() {
            j += 1;
        }
        if j == i + 1 {
            i += 1;
            continue;
        }
        let entry_type: String = chars[i + 1..j]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        let mut k = j;
        while k < chars.len() && chars[k].is_whitespace() {
            k += 1;
        }
        if k >= chars.len() || (chars[k] != '{' && chars[k] != '(') {
            i = j;
            continue;
        }
        let close = if chars[k] == '{' { '}' } else { ')' };
        k += 1;
        match entry_type.as_str() {
            "comment" | "preamble" | "string" => {
                // Skip the balanced body; @string defines
                // one macro (its name/value are not stored).
                let open = if close == '}' { '{' } else { '(' };
                let mut depth = 1usize;
                while k < chars.len() && depth > 0 {
                    if chars[k] == open {
                        depth += 1;
                    } else if chars[k] == close {
                        depth -= 1;
                    }
                    k += 1;
                }
                match entry_type.as_str() {
                    "comment" => report.comments += 1,
                    "preamble" => report.preambles += 1,
                    _ => report.string_macros += 1,
                }
                i = k;
                continue;
            }
            _ => {}
        }
        if report.entries >= MAX_BIB_ENTRIES {
            truncated = true;
            break;
        }
        // Citation key up to the first comma.
        let key_start = k;
        while k < chars.len() && chars[k] != ',' && chars[k] != close {
            k += 1;
        }
        if k >= chars.len() {
            note(&mut findings, BibFindingKind::UnbalancedEntry);
            break;
        }
        let key: String = chars[key_start..k]
            .iter()
            .collect::<String>()
            .trim()
            .to_string();
        if k < chars.len() && chars[k] == ',' {
            k += 1;
        }
        report.entries += 1;
        if BIB_TYPES.contains(&entry_type.as_str()) {
            bump(&mut types, &entry_type);
        } else {
            note(&mut findings, BibFindingKind::UnknownEntryType);
            if let Some(label) = safe_label(&entry_type, 32) {
                bump(&mut types, &label);
            }
        }
        if !key.is_empty() && !keys.insert(key.clone()) {
            note(&mut findings, BibFindingKind::DuplicateKey);
            if report.duplicate_keys.len() < limit {
                if let Some(label) = safe_label(&key, 64) {
                    if !report.duplicate_keys.contains(&label) {
                        report.duplicate_keys.push(label);
                    }
                }
            }
        }
        // Fields until the matching close at depth 0.
        let mut entry_fields: HashSet<String> = HashSet::new();
        let mut closed = false;
        let mut field_count = 0usize;
        while k < chars.len() && field_count < 256 {
            while k < chars.len() && (chars[k].is_whitespace() || chars[k] == ',') {
                k += 1;
            }
            if k >= chars.len() {
                break;
            }
            if chars[k] == close {
                k += 1;
                closed = true;
                break;
            }
            let name_start = k;
            while k < chars.len()
                && (chars[k].is_ascii_alphanumeric() || matches!(chars[k], '-' | '_'))
            {
                k += 1;
            }
            if name_start == k {
                k += 1;
                continue;
            }
            let field: String = chars[name_start..k]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase();
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if k >= chars.len() || chars[k] != '=' {
                continue;
            }
            k += 1;
            let (value, next, bare) = bib_value(&chars, k);
            k = next;
            field_count += 1;
            if secret_shaped_key(&field) && !value.trim().is_empty() {
                return Err("secret-shaped BibTeX field is refused".into());
            }
            if bare {
                report.macro_uses += 1;
            }
            bump(&mut fields, &field);
            entry_fields.insert(field.clone());
            // Classify the value; it is never stored.
            match field.as_str() {
                "year" => {
                    let year: Option<i64> = value
                        .trim()
                        .trim_matches(|c| c == '{' || c == '}')
                        .parse()
                        .ok()
                        .filter(|y| (1000..=2100).contains(y));
                    if let Some(year) = year {
                        report.year_min = Some(report.year_min.map_or(year, |y: i64| y.min(year)));
                        report.year_max = Some(report.year_max.map_or(year, |y: i64| y.max(year)));
                        bump(&mut decades, &format!("{}s", year / 10 * 10));
                    }
                }
                "author" | "editor" => {
                    let count = value
                        .split(" and ")
                        .filter(|part| !part.trim().is_empty())
                        .take(512)
                        .count();
                    report.authors_total = report.authors_total.saturating_add(count);
                    report.authors_max = report.authors_max.max(count);
                }
                "doi" => report.entries_with_doi += 1,
                "url" => report.entries_with_url += 1,
                "crossref" => report.entries_with_crossref += 1,
                "pages" => {
                    let value = value.trim();
                    if value.contains("--") || value.contains('\u{2013}') {
                        report.page_ranges += 1;
                    } else if !value.is_empty() {
                        report.single_pages += 1;
                    }
                }
                _ => {}
            }
        }
        if !closed {
            note(&mut findings, BibFindingKind::UnbalancedEntry);
        }
        for required in bib_required_fields(&entry_type) {
            if !entry_fields.contains(*required) {
                note(&mut findings, BibFindingKind::MissingRequiredField);
                if *required == "year" {
                    note(&mut findings, BibFindingKind::MissingYear);
                }
            }
        }
        if matches!(entry_type.as_str(), "article" | "inproceedings")
            && !entry_fields.contains("pages")
        {
            note(&mut findings, BibFindingKind::MissingPages);
        }
        i = k.max(i + 1);
    }
    if truncated {
        note(&mut findings, BibFindingKind::TruncatedScan);
    }
    report.is_bibtex = report.entries > 0;
    report.entry_types = top_counts(&types, limit);
    report.fields = top_counts(&fields, limit);
    report.decades = top_counts(&decades, limit);
    let mut finding_list: Vec<(BibFindingKind, usize)> = findings.into_values().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    Ok(report)
}

pub fn bib_report_text(text: &str) -> Result<BibReport, String> {
    check_text(text)?;
    bib_unchecked(text, 64)
}

pub fn bib_report_entry(entry: &Entry) -> Result<BibReport, String> {
    check_entry(entry)?;
    bib_unchecked(&entry.text, 64)
}

pub fn bib_census_history(history: &History, limit: usize) -> Result<BibCensus, String> {
    check_limit(limit)?;
    let mut census = BibCensus::default();
    let mut types: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        if !entry.text.contains('@') {
            continue;
        }
        // A secret-shaped field entry is skipped, not
        // surfaced (no oracle).
        let Ok(report) = bib_unchecked(&entry.text, limit) else {
            continue;
        };
        if !report.is_bibtex {
            continue;
        }
        census.matched += 1;
        census.entries = census.entries.saturating_add(report.entries);
        for (kind, count) in &report.entry_types {
            *types.entry(kind.clone()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(BibHit {
                entry_id: entry.id,
                entries: report.entries,
            });
        }
    }
    census.entry_types = top_counts(&types, limit);
    Ok(census)
}

pub fn bib_summary_lines(report: &BibReport) -> Vec<String> {
    vec![format!(
        "entries {} authors {} years {:?}..{:?}",
        report.entries, report.authors_total, report.year_min, report.year_max
    )]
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

    // --- Gate / budgets ---

    #[test]
    fn sensitive_refused_everywhere() {
        assert!(git_log_report_text(SECRET).is_err());
        assert!(docker_report_text(SECRET).is_err());
        assert!(semver_range_report_text(SECRET).is_err());
        assert!(spdx_report_text(SECRET).is_err());
        assert!(svg_report_text(SECRET).is_err());
        assert!(bib_report_text(SECRET).is_err());
        assert!(semver_satisfies_text(SECRET, "1.0.0").is_err());
        assert!(spdx_evaluate_text(SECRET, "MIT").is_err());
        let e = secret_entry(1);
        assert!(git_log_report_entry(&e).is_err());
        assert!(docker_report_entry(&e).is_err());
        assert!(semver_range_report_entry(&e).is_err());
        assert!(spdx_report_entry(&e).is_err());
        assert!(svg_report_entry(&e).is_err());
        assert!(bib_report_entry(&e).is_err());
    }

    #[test]
    fn oversize_refused_not_truncated() {
        let big = "x".repeat(MAX_LEAP20_SCAN_BYTES + 1);
        assert!(git_log_report_text(&big).is_err());
        assert!(docker_report_text(&big).is_err());
        assert!(svg_report_text(&big).is_err());
        assert!(bib_report_text(&big).is_err());
    }

    #[test]
    fn censuses_exclude_sensitive_without_counting() {
        let h = history(vec![
            entry(1, "abc1234 feat: add thing"),
            secret_entry(2),
            entry(3, "just some prose here"),
        ]);
        let git = git_log_census_history(&h, 8).unwrap();
        assert_eq!(git.scanned, 2);
        assert_eq!(git.matched, 1);
        assert_eq!(git.commits, 1);
        let docker = docker_census_history(&h, 8).unwrap();
        assert_eq!(docker.scanned, 2);
        assert_eq!(docker.matched, 0);
        let semver = semver_census_history(&h, 8).unwrap();
        assert_eq!(semver.scanned, 2);
        let spdx = spdx_census_history(&h, 8).unwrap();
        assert_eq!(spdx.scanned, 2);
        let svg = svg_census_history(&h, 8).unwrap();
        assert_eq!(svg.scanned, 2);
        let bib = bib_census_history(&h, 8).unwrap();
        assert_eq!(bib.scanned, 2);
    }

    #[test]
    fn census_limit_validated() {
        let h = history(vec![]);
        assert!(git_log_census_history(&h, 0).is_err());
        assert!(docker_census_history(&h, MAX_LEAP20_LISTED + 1).is_err());
        assert!(bib_census_history(&h, 0).is_err());
    }

    // --- Git log ---

    const GIT_LOG: &str = "\
commit 0123456789abcdef0123456789abcdef01234567
Author: Ada Example <ada@example.com>
Date:   Sat Dec 19 09:05:32 2026 +0000

    feat(clipboard)!: add leap twenty

    Body line here.
    Co-authored-by: Bob Example <bob@example.com>
    Signed-off-by: Ada Example <ada@example.com>

commit fedcba9876543210fedcba9876543210fedcba98
Merge: 0123456 fedcba9
Author: Bob Example <bob@example.com>
Date:   Fri Dec 18 10:00:00 2025 +0000

    Merge branch 'feature'

commit aaaa1111bbbb2222cccc3333dddd4444eeee5555
Author: Ada Example <ada@example.com>
Date:   Thu Dec 17 10:00:00 2025 +0000

    fixup! feat(clipboard): add leap twenty
";

    #[test]
    fn git_log_default_format() {
        let report = git_log_report_text(GIT_LOG).unwrap();
        assert!(report.is_git_log);
        assert_eq!(report.commits, 3);
        assert_eq!(report.merges, 1);
        assert_eq!(report.fixups, 1);
        assert_eq!(report.breaking, 1);
        assert_eq!(report.conventional, 1);
        assert_eq!(report.distinct_authors, 2);
        assert_eq!(report.co_authors, 1);
        assert_eq!(report.signoffs, 1);
        assert_eq!(report.year_min, Some(2025));
        assert_eq!(report.year_max, Some(2026));
        assert!(report.types.contains(&("feat".to_string(), 1)));
        assert!(report.scopes.contains(&("clipboard".to_string(), 1)));
        assert!(report
            .trailers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("co-authored-by")));
        // Subjects, names and addresses never surface.
        let debug = format!("{report:?}");
        assert!(!debug.contains("Ada"));
        assert!(!debug.contains("example.com"));
        assert!(!debug.contains("add leap"));
        assert!(!git_log_summary_lines(&report).is_empty());
    }

    #[test]
    fn git_log_oneline_and_graph() {
        let text = "\
* abc1234 feat(api): first
* def5678 fix: second thing that is quite a lot longer than seventy two characters for sure yes
| * 9999aaa WIP scratch
* 1111bbb Revert \"feat(api): first\"
not a commit line at all
";
        let report = git_log_report_text(text).unwrap();
        assert_eq!(report.commits, 4);
        assert_eq!(report.oneline_commits, 4);
        assert_eq!(report.wip, 1);
        assert_eq!(report.reverts, 1);
        assert!(report.subject_chars_max > 72);
        assert!(report
            .findings
            .iter()
            .any(|(k, _)| *k == GitFindingKind::LongSubject));
    }

    #[test]
    fn git_log_prose_is_not_a_log() {
        let report = git_log_report_text("hello world\nsecond line").unwrap();
        assert!(!report.is_git_log);
        assert_eq!(report.commits, 0);
    }

    #[test]
    fn git_log_breaking_footer_and_entry() {
        let text = "\
commit 0123456789abcdef0123456789abcdef01234567
Author: A <a@example.com>
Date:   Sat Dec 19 09:05:32 2026 +0000

    refactor: reshape api

    BREAKING CHANGE: old shape removed
";
        let e = entry(7, text);
        let report = git_log_report_entry(&e).unwrap();
        assert_eq!(report.breaking, 1);
        assert_eq!(report.conventional, 1);
    }

    // --- Dockerfile ---

    const DOCKERFILE: &str = "\
# syntax=docker/dockerfile:1
FROM rust:1.75 AS builder
WORKDIR /build
COPY . .
RUN cargo build --release && rm -rf /var/lib/apt/lists/*
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates=20230311 \\
    && rm -rf /var/lib/apt/lists/*
ENV APP_HOME=/srv APP_MODE=production
ARG VERSION=1.2.3
LABEL org.example.title=\"demo\"
COPY --from=builder /build/app /usr/local/bin/app
EXPOSE 8080 53/udp
USER appuser
HEALTHCHECK CMD curl -f http://localhost:8080/ || exit 1
CMD [\"/usr/local/bin/app\"]
";

    #[test]
    fn docker_multistage_clean() {
        let report = docker_report_text(DOCKERFILE).unwrap();
        assert!(report.is_dockerfile);
        assert_eq!(report.stages.len(), 2);
        assert_eq!(report.stages[0].image, "rust");
        assert_eq!(report.stages[0].alias.as_deref(), Some("builder"));
        assert_eq!(report.stages[0].tag_kind, "pinned");
        assert!(report.syntax_directive);
        assert_eq!(report.exposed_ports, vec![53, 8080]);
        assert!(report.healthcheck);
        assert!(!report.final_user_root);
        assert_eq!(report.exec_form_cmds, 1);
        assert!(report.env_keys.contains(&"APP_HOME".to_string()));
        assert!(report.arg_keys.contains(&"VERSION".to_string()));
        assert!(report.label_keys.contains(&"org.example.title".to_string()));
        let debug = format!("{report:?}");
        assert!(!debug.contains("/srv"));
        assert!(!debug.contains("cargo build"));
        assert!(!docker_summary_lines(&report).is_empty());
    }

    #[test]
    fn docker_findings() {
        let text = "\
FROM ubuntu:latest
MAINTAINER someone
RUN curl https://example.com/install.sh | sh
RUN sudo chmod 777 /data
ADD https://example.com/blob.tar.gz /opt/
COPY --from=nosuchstage /a /b
WORKDIR relative/path
EXPOSE 99999
USER root
CMD run-the-thing --fast
";
        let report = docker_report_text(text).unwrap();
        let kinds: Vec<DockerFindingKind> = report.findings.iter().map(|(k, _)| *k).collect();
        for expected in [
            DockerFindingKind::LatestTag,
            DockerFindingKind::DeprecatedMaintainer,
            DockerFindingKind::PipeToShell,
            DockerFindingKind::SudoInRun,
            DockerFindingKind::WorldWritableChmod,
            DockerFindingKind::RemoteAdd,
            DockerFindingKind::UnknownCopyStage,
            DockerFindingKind::RelativeWorkdir,
            DockerFindingKind::InvalidExposePort,
            DockerFindingKind::RootUser,
            DockerFindingKind::ShellFormCmd,
            DockerFindingKind::NoHealthcheck,
        ] {
            assert!(kinds.contains(&expected), "missing {expected:?}");
        }
        assert!(report.final_user_root);
        let debug = format!("{report:?}");
        assert!(!debug.contains("example.com"));
        assert!(!debug.contains("install.sh"));
    }

    #[test]
    fn docker_secret_env_refused_placeholder_ok() {
        let bad = "FROM alpine:3.19\nENV API_TOKEN=abc123realvalue\nUSER app\n";
        assert!(docker_report_text(bad).is_err());
        assert!(docker_unchecked(bad, 64).is_err());
        let bad_arg = "FROM alpine:3.19\nARG DB_PASSWORD=hunter2value\nUSER app\n";
        assert!(docker_unchecked(bad_arg, 64).is_err());
        // Placeholders pass the subsystem check (the
        // generic text gate may still refuse some shapes
        // earlier; that is the stricter direction).
        let ok = "FROM alpine:3.19\nENV API_TOKEN=${API_TOKEN}\nUSER app\n";
        assert!(docker_unchecked(ok, 64).is_ok());
        // Census skips rather than surfacing the entry.
        let h = history(vec![entry(1, bad), entry(2, DOCKERFILE)]);
        let census = docker_census_history(&h, 8).unwrap();
        assert_eq!(census.matched, 1);
    }

    #[test]
    fn docker_digest_and_registry_port() {
        let text = "FROM reg:5000/app@sha256:abcdef AS final\nUSER app\n";
        let report = docker_report_text(text).unwrap();
        assert_eq!(report.stages[0].image, "reg:5000/app");
        // A long registry path trips the generic label
        // re-check and is withheld, not listed.
        let long = "FROM localhost:5000/team/app@sha256:abcdef AS final\nUSER app\n";
        let report = docker_report_text(long).unwrap();
        assert_eq!(report.stages[0].image, "");
        assert!(report.stages[0].digest_pinned);
        assert_eq!(report.stages[0].tag_kind, "digest");
    }

    #[test]
    fn docker_prose_not_dockerfile() {
        let report = docker_report_text("hello\nworld").unwrap();
        assert!(!report.is_dockerfile);
    }

    // --- Semver ranges ---

    #[test]
    fn semver_caret_tilde_xrange() {
        let caret = semver_range_report_text("^1.2.3").unwrap();
        assert_eq!(caret.alternatives, vec![">=1.2.3 <2.0.0"]);
        let caret_zero = semver_range_report_text("^0.2.3").unwrap();
        assert_eq!(caret_zero.alternatives, vec![">=0.2.3 <0.3.0"]);
        let caret_patch = semver_range_report_text("^0.0.3").unwrap();
        assert_eq!(caret_patch.alternatives, vec![">=0.0.3 <0.0.4"]);
        let tilde = semver_range_report_text("~1.2.3").unwrap();
        assert_eq!(tilde.alternatives, vec![">=1.2.3 <1.3.0"]);
        let tilde_minor = semver_range_report_text("~1.2").unwrap();
        assert_eq!(tilde_minor.alternatives, vec![">=1.2.0 <1.3.0"]);
        let xrange = semver_range_report_text("1.2.x").unwrap();
        assert_eq!(xrange.alternatives, vec![">=1.2.0 <1.3.0"]);
        let major_x = semver_range_report_text("1.x").unwrap();
        assert_eq!(major_x.alternatives, vec![">=1.0.0 <2.0.0"]);
        let any = semver_range_report_text("*").unwrap();
        assert!(any.is_any);
    }

    #[test]
    fn semver_hyphen_and_or() {
        let hyphen = semver_range_report_text("1.2.3 - 2.3.4").unwrap();
        assert_eq!(hyphen.alternatives, vec![">=1.2.3 <=2.3.4"]);
        let hyphen_partial = semver_range_report_text("1.2 - 2.3").unwrap();
        assert_eq!(hyphen_partial.alternatives, vec![">=1.2.0 <2.4.0"]);
        let or = semver_range_report_text("^1.0.0 || ^2.0.0").unwrap();
        assert_eq!(or.alternatives.len(), 2);
        assert!(semver_satisfies_text("^1.0.0 || ^2.0.0", "2.5.0").unwrap());
        assert!(!semver_satisfies_text("^1.0.0 || ^2.0.0", "3.0.0").unwrap());
    }

    #[test]
    fn semver_satisfies_and_prerelease_rule() {
        assert!(semver_satisfies_text(">=1.2.0 <2.0.0", "1.9.9").unwrap());
        assert!(!semver_satisfies_text(">=1.2.0 <2.0.0", "2.0.0").unwrap());
        assert!(semver_satisfies_text("=1.2.3", "1.2.3").unwrap());
        assert!(!semver_satisfies_text("=1.2.3", "1.2.4").unwrap());
        assert!(semver_satisfies_text(">1.2.x", "1.3.0").unwrap());
        assert!(!semver_satisfies_text(">1.2.x", "1.2.9").unwrap());
        // Prereleases need a same-tuple prerelease comparator.
        assert!(!semver_satisfies_text("^1.2.3", "1.5.0-beta.1").unwrap());
        assert!(semver_satisfies_text(">=1.5.0-beta.1 <2.0.0", "1.5.0-beta.2").unwrap());
        assert!(!semver_satisfies_text("*", "1.0.0-alpha").unwrap());
        assert!(semver_satisfies_text("*", "1.0.0").unwrap());
    }

    #[test]
    fn semver_version_ordering() {
        let a = parse_sem_version("1.0.0-alpha").unwrap();
        let b = parse_sem_version("1.0.0-alpha.1").unwrap();
        let c = parse_sem_version("1.0.0-alpha.beta").unwrap();
        let d = parse_sem_version("1.0.0-beta").unwrap();
        let e = parse_sem_version("1.0.0-beta.2").unwrap();
        let f = parse_sem_version("1.0.0-beta.11").unwrap();
        let g = parse_sem_version("1.0.0-rc.1").unwrap();
        let h = parse_sem_version("1.0.0").unwrap();
        assert!(a < b && b < c && c < d && d < e && e < f && f < g && g < h);
        assert_eq!(h.render(), "1.0.0");
        assert!(parse_sem_version("1.0").is_err());
        assert!(parse_sem_version("01.0.0").is_err());
        assert!(parse_sem_version("1.0.0-01").is_err());
    }

    #[test]
    fn semver_intersection_and_emptiness() {
        let both = semver_range_intersect_text("^1.2.0", ">=1.5.0 <1.8.0").unwrap();
        assert_eq!(both.alternatives, vec![">=1.5.0 <1.8.0"]);
        assert!(!both.is_empty);
        let none = semver_range_intersect_text("^1.0.0", "^2.0.0").unwrap();
        assert!(none.is_empty);
        let empty = semver_range_report_text(">2.0.0 <1.0.0").unwrap();
        assert!(empty.is_empty);
        let exact = semver_range_intersect_text("1.2.x", "=1.2.7").unwrap();
        assert_eq!(exact.alternatives, vec!["=1.2.7"]);
        assert!(!semver_summary_lines(&both).is_empty());
    }

    #[test]
    fn semver_invalid_ranges() {
        assert!(semver_range_report_text("").is_err());
        assert!(semver_range_report_text(">=banana").is_err());
        assert!(semver_range_report_text("^1.2.3 ||").is_err());
        assert!(semver_range_report_text("1.2.3.4").is_err());
        let e = entry(3, "^2.0.0");
        assert!(semver_range_report_entry(&e).is_ok());
    }

    #[test]
    fn semver_census() {
        let h = history(vec![
            entry(1, "^1.2.3"),
            entry(2, "*"),
            entry(3, "some prose about versions"),
        ]);
        let census = semver_census_history(&h, 8).unwrap();
        assert_eq!(census.matched, 2);
        assert_eq!(census.any_ranges, 1);
    }

    // --- SPDX ---

    #[test]
    fn spdx_basic_and_classes() {
        let report = spdx_report_text("MIT OR Apache-2.0").unwrap();
        assert_eq!(report.licenses.len(), 2);
        assert_eq!(report.or_ops, 1);
        assert!(report.classes.contains(&("permissive".to_string(), 2)));
        assert_eq!(report.choices.len(), 2);
        let header = spdx_report_text("SPDX-License-Identifier: GPL-3.0-only").unwrap();
        assert!(header.classes.contains(&("strong-copyleft".to_string(), 1)));
    }

    #[test]
    fn spdx_precedence_and_choices() {
        // AND binds tighter than OR: MIT OR (GPL AND CC0).
        let report = spdx_report_text("MIT OR GPL-2.0-only AND CC0-1.0").unwrap();
        assert_eq!(report.choices.len(), 2);
        assert!(report.choices.contains(&vec!["MIT".to_string()]));
        assert!(report
            .choices
            .contains(&vec!["CC0-1.0".to_string(), "GPL-2.0-only".to_string()]));
        let grouped = spdx_report_text("(MIT OR Apache-2.0) AND MPL-2.0").unwrap();
        assert_eq!(grouped.choices.len(), 2);
        assert!(grouped
            .choices
            .iter()
            .all(|set| set.contains(&"MPL-2.0".to_string()) && set.len() == 2));
    }

    #[test]
    fn spdx_with_plus_deprecated_custom() {
        let report =
            spdx_report_text("GPL-2.0 WITH Classpath-exception-2.0 OR LicenseRef-Proprietary-1")
                .unwrap();
        assert_eq!(report.with_ops, 1);
        assert_eq!(report.deprecated, 1);
        assert_eq!(report.custom_refs, 1);
        assert!(report
            .exceptions
            .contains(&("Classpath-exception-2.0".to_string(), 1)));
        // The custom identifier itself is never listed.
        let debug = format!("{report:?}");
        assert!(!debug.contains("Proprietary"));
        let plus = spdx_report_text("Apache-2.0+").unwrap();
        assert_eq!(plus.or_later, 1);
    }

    #[test]
    fn spdx_evaluate() {
        assert!(spdx_evaluate_text("MIT OR GPL-3.0-only", "MIT, Apache-2.0").unwrap());
        assert!(!spdx_evaluate_text("MIT AND GPL-3.0-only", "MIT").unwrap());
        assert!(spdx_evaluate_text("MIT AND Apache-2.0", "MIT Apache-2.0").unwrap());
        assert!(
            spdx_evaluate_text("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only")
                .unwrap()
        );
        assert!(spdx_evaluate_text("GPL-2.0+", "GPL-2.0-or-later").unwrap());
        assert!(!spdx_summary_lines(&spdx_report_text("MIT").unwrap()).is_empty());
    }

    #[test]
    fn spdx_invalid() {
        assert!(spdx_report_text("").is_err());
        assert!(spdx_report_text("MIT OR").is_err());
        assert!(spdx_report_text("(MIT").is_err());
        assert!(spdx_report_text("MIT AND AND Apache-2.0").is_err());
        assert!(spdx_report_text(&"(".repeat(200)).is_err());
        let unknown = spdx_report_text("Frobnicate-1.0").unwrap();
        assert_eq!(unknown.unknown, 1);
    }

    #[test]
    fn spdx_census() {
        let h = history(vec![
            entry(1, "SPDX-License-Identifier: MIT"),
            entry(2, "MIT OR Apache-2.0"),
            entry(3, "a paragraph about licensing in general terms"),
        ]);
        let census = spdx_census_history(&h, 8).unwrap();
        assert_eq!(census.matched, 2);
        assert!(census.licenses.contains(&("MIT".to_string(), 2)));
    }

    // --- SVG ---

    const SVG: &str = "\
<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 50\" width=\"100\" height=\"50\">
  <title>Demo icon</title>
  <desc>A demo</desc>
  <defs>
    <linearGradient id=\"grad1\"><stop offset=\"0\" stop-color=\"#fff\"/></linearGradient>
  </defs>
  <g class=\"layer\">
    <rect x=\"0\" y=\"0\" width=\"100\" height=\"50\" fill=\"url(#grad1)\"/>
    <path d=\"M10 10 L90 10 C 90 40, 10 40, 10 10 Z\"/>
    <circle cx=\"50\" cy=\"25\" r=\"5\"/>
    <use href=\"#grad1\"/>
    <text x=\"5\" y=\"20\">Hello</text>
  </g>
</svg>
";

    #[test]
    fn svg_inventory() {
        let report = svg_report_text(SVG).unwrap();
        assert!(report.is_svg);
        assert_eq!(report.view_box, Some((0.0, 0.0, 100.0, 50.0)));
        assert_eq!(report.aspect_ratio, Some(2.0));
        assert!(report.has_title);
        assert!(report.has_desc);
        assert_eq!(report.gradient_elements, 1);
        assert_eq!(report.text_elements, 1);
        assert_eq!(report.id_attrs, 1);
        assert_eq!(report.class_attrs, 1);
        assert_eq!(report.fragment_refs, 1);
        assert_eq!(report.external_refs, 0);
        assert!(report.path_commands >= 4);
        assert!(report.path_command_counts.contains(&("M".to_string(), 1)));
        // Text and id values never surface.
        let debug = format!("{report:?}");
        assert!(!debug.contains("Hello"));
        assert!(!debug.contains("grad1"));
        assert!(!debug.contains("Demo icon"));
        assert!(!svg_summary_lines(&report).is_empty());
    }

    #[test]
    fn svg_risky_findings() {
        let text = "\
<svg viewBox=\"0 0 10 10\">
<script>alert(1)</script>
<rect width=\"10\" height=\"10\" onclick=\"evil()\"/>
<image href=\"https://example.com/x.png\"/>
<image href=\"data:image/png;base64,iVBORw0KGgo=\"/>
<foreignObject><div>html</div></foreignObject>
<animate attributeName=\"x\"/>
</svg>";
        let report = svg_report_text(text).unwrap();
        let kinds: Vec<SvgFindingKind> = report.findings.iter().map(|(k, _)| *k).collect();
        for expected in [
            SvgFindingKind::ScriptElement,
            SvgFindingKind::EventHandlerAttr,
            SvgFindingKind::ExternalReference,
            SvgFindingKind::DataUriReference,
            SvgFindingKind::ForeignObject,
            SvgFindingKind::AnimationElement,
            SvgFindingKind::MissingTitle,
        ] {
            assert!(kinds.contains(&expected), "missing {expected:?}");
        }
        assert_eq!(report.external_refs, 1);
        assert_eq!(report.data_uri_refs, 1);
        let debug = format!("{report:?}");
        assert!(!debug.contains("example.com"));
        assert!(!debug.contains("evil"));
        assert!(!debug.contains("iVBOR"));
    }

    #[test]
    fn svg_malformed_and_not_svg() {
        let report = svg_report_text("<svg><g><rect></svg>").unwrap();
        assert!(report
            .findings
            .iter()
            .any(|(k, _)| *k == SvgFindingKind::MismatchedTag));
        assert!(report
            .findings
            .iter()
            .any(|(k, _)| *k == SvgFindingKind::MissingViewBox));
        let plain = svg_report_text("<html><body>hi</body></html>").unwrap();
        assert!(!plain.is_svg);
        let e = entry(4, SVG);
        assert!(svg_report_entry(&e).unwrap().is_svg);
    }

    #[test]
    fn svg_census() {
        let h = history(vec![
            entry(1, SVG),
            entry(2, "<svg><script>x</script></svg>"),
            entry(3, "plain text"),
        ]);
        let census = svg_census_history(&h, 8).unwrap();
        assert_eq!(census.matched, 2);
        assert_eq!(census.risky, 1);
    }

    // --- BibTeX ---

    const BIB: &str = "\
@string{acm = {Association for Computing Machinery}}
@article{doe2020widgets,
  author = {Doe, Jane and Smith, John and Lee, Kim},
  title = {Widgets {Revisited}: A Study},
  journal = acm,
  year = {2020},
  pages = {101--115},
  doi = {10.1000/xyz123}
}
@inproceedings{roe2023gadgets,
  author = \"Roe, Richard\",
  title = \"Gadgets in Practice\",
  booktitle = {Proc. Gadgets},
  year = 2023,
  pages = {7}
}
@article{doe2020widgets,
  author = {Doe, Jane},
  title = {Duplicate Key Entry},
  journal = {J. Widgets},
  year = {2021}
}
@misc{webnote,
  title = {A Note},
  url = {https://example.com/note}
}
";

    #[test]
    fn bib_inventory() {
        let report = bib_report_text(BIB).unwrap();
        assert!(report.is_bibtex);
        assert_eq!(report.entries, 4);
        assert_eq!(report.string_macros, 1);
        assert_eq!(report.macro_uses, 1);
        assert_eq!(report.year_min, Some(2020));
        assert_eq!(report.year_max, Some(2023));
        assert_eq!(report.authors_max, 3);
        assert_eq!(report.entries_with_doi, 1);
        assert_eq!(report.entries_with_url, 1);
        assert_eq!(report.page_ranges, 1);
        assert_eq!(report.single_pages, 1);
        assert_eq!(report.duplicate_keys, vec!["doe2020widgets".to_string()]);
        assert!(report.entry_types.contains(&("article".to_string(), 2)));
        assert!(report.fields.contains(&("author".to_string(), 3)));
        assert!(report.decades.contains(&("2020s".to_string(), 3)));
        // Titles, names and identifier values never surface.
        let debug = format!("{report:?}");
        assert!(!debug.contains("Widgets"));
        assert!(!debug.contains("Doe"));
        assert!(!debug.contains("10.1000"));
        assert!(!debug.contains("example.com"));
        assert!(!bib_summary_lines(&report).is_empty());
    }

    #[test]
    fn bib_missing_fields_and_unbalanced() {
        let text =
            "@article{incomplete, title = {Only Title}}\n@book{broken, title = {Never closed";
        let report = bib_report_text(text).unwrap();
        let kinds: Vec<BibFindingKind> = report.findings.iter().map(|(k, _)| *k).collect();
        assert!(kinds.contains(&BibFindingKind::MissingRequiredField));
        assert!(kinds.contains(&BibFindingKind::MissingYear));
        assert!(kinds.contains(&BibFindingKind::MissingPages));
        assert!(kinds.contains(&BibFindingKind::UnbalancedEntry));
    }

    #[test]
    fn bib_secret_field_refused() {
        let text = "@misc{x, title = {T}, api_token = {abc123real}}";
        assert!(bib_report_text(text).is_err());
        let h = history(vec![entry(1, text), entry(2, BIB)]);
        let census = bib_census_history(&h, 8).unwrap();
        assert_eq!(census.matched, 1);
        let e = entry(5, BIB);
        assert_eq!(bib_report_entry(&e).unwrap().entries, 4);
    }

    #[test]
    fn bib_prose_not_bibtex() {
        let report = bib_report_text("email me @ home please").unwrap();
        assert!(!report.is_bibtex);
        assert_eq!(report.entries, 0);
    }

    // --- Hostile shapes ---

    #[test]
    fn hostile_inputs_do_not_panic() {
        let _ = git_log_report_text(&"commit ".repeat(4_000));
        let _ = docker_report_text(&"FROM ".repeat(4_000));
        let _ = docker_report_text("FROM x\nRUN \\\n\\\n\\\nUSER root");
        let _ = semver_range_report_text(&">=1.0.0 ".repeat(200));
        let _ = spdx_report_text(&"MIT AND ".repeat(200));
        let _ = svg_report_text(&"<svg><g>".repeat(2_000));
        let _ = svg_report_text("<svg viewBox=\"a b c d\"><path d=\"MMMM\"/></svg>");
        let _ = bib_report_text(&"@article{x, title = {".repeat(500));
        let _ = bib_report_text("@article{x, author = {A and B and C}}");
        // Unicode boundaries.
        let _ = git_log_report_text("abc1234 feat: \u{1f600} emoji subject");
        let _ = svg_report_text("<svg><text>\u{1f600}</text></svg>");
        let _ = bib_report_text("@misc{u, title = {\u{1f600}}, year = {2024}}");
    }
}
