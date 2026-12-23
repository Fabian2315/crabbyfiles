//! Leap-18 depth: unified-diff/patch inventory and lint,
//! HTTP message inventory and lint, JSON schema inference
//! (with cross-entry schema merging), file-path inventory
//! from prose, and CSS snippet inventory with selector
//! specificity. All report-only: nothing is applied,
//! fetched, executed or mutated.
//!
//! None of this duplicates earlier leaps: collections diff
//! two entries line-by-line but nothing parses a pasted
//! unified diff (files, hunks, renames, binary markers,
//! hunk-count validation); link inventory (Leap-16)
//! canonicalises URLs but nothing parses an HTTP request /
//! response message (headers, body framing, security-header
//! audit); structured conversion (Leap-13) converts JSON
//! values and grid profiling (Leap-9) profiles table
//! columns, neither infers a schema (key paths, type unions,
//! optionality, string-format shapes) nor merges schemas
//! across entries; classification labels a whole entry as a
//! path but nothing inventories every path in prose with
//! extension/depth/traversal census; and Markdown/HTML
//! handling (Leap-12/14) never parses CSS rules, selectors
//! or specificity. (Regex linting, manifest auditing and
//! n-gram modelling were considered and left for later.)
//!
//! Privacy stance, matching Leap-15/16/17 and stricter
//! where a subsystem could leak by design:
//! effective-sensitive entries (stored flag OR re-detection
//! from the text, see [`Entry::is_sensitive`]) are excluded
//! from every history scan, and no report carries a
//! withheld count, so a caller cannot learn how many
//! sensitive entries exist, how large they are, or whether
//! a given id is sensitive. Per-entry entry points refuse
//! sensitive entries, and text handed in directly is
//! refused when it looks sensitive (anti-laundering).
//! Beyond that gate: patch added/removed line *content* is
//! never reported (only counts and byte totals), HTTP
//! header values are never stored (only allowlisted shapes:
//! content-type essence, cache directive names, framing
//! tokens, presence flags) and a credential-shaped header
//! carrying a non-placeholder value refuses the whole
//! input even when the generic detector would pass it,
//! JSON string values contribute only length and format
//! shape, home-directory user components and UNC server
//! names in paths are masked, and CSS declaration values
//! contribute only shape counts (units, colour/var/url
//! presence). Every label that could appear in a report
//! (patch path, JSON key path, selector, file path) is
//! re-checked with [`looks_sensitive`] and withheld if it
//! trips.
//!
//! Hostile-input hardening, including the Leap-13 lesson
//! applied from the start: history scans charge *all* work
//! against byte budgets. Entries are examined under a cap;
//! a set sensitive flag excludes in O(1) uncharged; an
//! over-long entry is skipped before any scan; every
//! flag-false entry that reaches sensitivity detection is
//! charged its full length against the sensitivity-scan
//! budget *before* scanning, whatever the outcome, and
//! every admitted entry is charged its full length against
//! the parse budget. An entry over the remaining budget is
//! skipped unscanned (a later, smaller entry may still
//! fit) and is never included unchecked, so flag-false
//! secret-looking entries cannot make a census pay
//! unbounded `looks_sensitive` passes. Census code parses
//! through internal unchecked paths after the gate, so no
//! entry is sensitivity-scanned twice. Label re-checks are
//! bounded by construction (labels are length-capped and
//! count-capped before re-checking). Direct text over the
//! scan cap is refused, not truncated. All parsing is
//! char/byte-boundary safe, depth/node/token/line counts
//! are capped before allocation grows, arithmetic is
//! checked or saturating, and there are no pairwise
//! quadratic scans.

use crate::model::{looks_sensitive, Entry, History};
use std::collections::HashMap;

/// Entries admitted to one Leap-18 history scan.
pub const MAX_LEAP18_ENTRIES: usize = 5_000;
/// Entries examined (including sensitive/oversized/budget
/// skips) per history scan, so a huge history cannot make
/// the scan itself unbounded.
pub const MAX_LEAP18_EXAMINED: usize = 8_192;
/// Bytes of one entry / text input scanned. Oversize
/// direct text is refused, not cut.
pub const MAX_LEAP18_SCAN_BYTES: usize = 64 * 1024;
/// Total input bytes one history scan may feed through
/// sensitivity detection. Charged before scanning,
/// whatever the outcome (see module docs).
pub const MAX_LEAP18_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
/// Total input bytes one history scan may feed through
/// Leap-18 parsers.
pub const MAX_LEAP18_PARSE_BYTES: usize = 4 << 20;
/// Items listed in any one report.
pub const MAX_LEAP18_LISTED: usize = 256;
/// Lines examined by the patch / HTTP / CSS scans.
pub const MAX_LEAP18_LINES: usize = 8_192;
/// Files listed in one patch report.
pub const MAX_PATCH_FILES: usize = 512;
/// Headers retained from one HTTP message.
pub const MAX_HTTP_HEADERS: usize = 256;
/// JSON nodes / key paths / nesting depth retained.
pub const MAX_JSON_NODES: usize = 8_192;
pub const MAX_JSON_PATHS: usize = 1_024;
pub const MAX_JSON_DEPTH: usize = 32;
/// Paths retained from one path-inventory scan.
pub const MAX_PATHS: usize = 1_024;
/// CSS rules / declarations / selectors retained.
pub const MAX_CSS_RULES: usize = 1_024;
pub const MAX_CSS_DECLARATIONS: usize = 8_192;
pub const MAX_CSS_SELECTORS: usize = 2_048;

/// Non-sensitive entries of `history` admitted under the
/// examined / sensitivity-scan / parse budgets, newest
/// first as stored. The single gate every history
/// subsystem below passes through: sensitive entries are
/// dropped here, before any of their text is touched by
/// Leap-18 parsing, and the scan that drops a flag-false
/// secret-looking entry is charged like any other.
fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP18_EXAMINED) {
        if out.len() >= MAX_LEAP18_ENTRIES {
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
        if entry.text.len() > MAX_LEAP18_SCAN_BYTES {
            continue;
        }
        // Charge both budgets before doing the work,
        // whatever the outcome. Over-budget entries are
        // skipped unscanned; a later, smaller entry may
        // still fit. Nothing is included unchecked.
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP18_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP18_PARSE_BYTES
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
    if text.len() > MAX_LEAP18_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP18_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

/// Gate for a single entry.
fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP18_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP18_SCAN_BYTES} byte scan cap"
        ));
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP18_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP18_LISTED}"));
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
/// empty, over-long, control-bearing, or sensitive-looking
/// on re-check. Callers cap label length before this, so
/// the re-check scan is bounded by construction.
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
    let v = value.trim().trim_matches('"').trim();
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "redacted" | "placeholder" | "example" | "changeme" | "your-token" | "token"
        )
}

// ----------------------------------------------------------------
// 1. Unified-diff / patch inventory and lint
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchFileKind {
    Modified,
    Added,
    Deleted,
    Renamed,
    Copied,
    Binary,
    ModeOnly,
}

impl PatchFileKind {
    pub fn label(self) -> &'static str {
        match self {
            PatchFileKind::Modified => "modified",
            PatchFileKind::Added => "added",
            PatchFileKind::Deleted => "deleted",
            PatchFileKind::Renamed => "renamed",
            PatchFileKind::Copied => "copied",
            PatchFileKind::Binary => "binary",
            PatchFileKind::ModeOnly => "mode-only",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchFindingKind {
    /// A `..` component in a patch path: applying such a
    /// patch could write outside the tree.
    TraversalPath,
    /// An absolute patch path.
    AbsolutePath,
    /// Hunk body line counts disagree with the `@@` header.
    HunkCountMismatch,
    /// A hunk header that does not parse.
    MalformedHunkHeader,
    /// Added and removed lines are identical once trimmed
    /// (whitespace-only churn) for a whole file.
    WhitespaceOnlyChange,
    /// One hunk adds/removes an outsized number of lines.
    LargeHunk,
    /// `\ No newline at end of file` marker present.
    NoNewlineMarker,
    /// Executable bit gained or lost.
    ExecutableModeChange,
    /// More files than the listing cap; totals still exact.
    FileListTruncated,
    /// Input lines past the scan cap were not parsed;
    /// totals/findings are partial, never clean.
    TruncatedScan,
}

impl PatchFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            PatchFindingKind::TraversalPath => "traversal path in patch",
            PatchFindingKind::AbsolutePath => "absolute path in patch",
            PatchFindingKind::HunkCountMismatch => "hunk body counts disagree with header",
            PatchFindingKind::MalformedHunkHeader => "malformed hunk header",
            PatchFindingKind::WhitespaceOnlyChange => "whitespace-only change",
            PatchFindingKind::LargeHunk => "large hunk",
            PatchFindingKind::NoNewlineMarker => "no-newline-at-eof marker",
            PatchFindingKind::ExecutableModeChange => "executable mode change",
            PatchFindingKind::FileListTruncated => "file list truncated",
            PatchFindingKind::TruncatedScan => "patch scan truncated at line cap",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PatchFile {
    /// Display path (new side preferred), home user masked;
    /// `None` when withheld by the label re-check.
    pub path: Option<String>,
    pub kind: PatchFileKind,
    pub hunks: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub context_lines: usize,
    pub added_bytes: usize,
    pub removed_bytes: usize,
    pub binary: bool,
    pub similarity_percent: Option<u8>,
}

impl PatchFile {
    pub fn churn(&self) -> usize {
        self.added_lines.saturating_add(self.removed_lines)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PatchReport {
    pub is_patch: bool,
    pub files: Vec<PatchFile>,
    pub total_files: usize,
    pub total_hunks: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub context_lines: usize,
    pub binary_files: usize,
    pub renames: usize,
    /// added / (added + removed), 0 when no churn.
    pub addition_ratio: f64,
    pub max_hunk_lines: usize,
    pub findings: Vec<PatchFindingKind>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PatchHit {
    pub id: u64,
    pub files: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PatchCensus {
    pub scanned: usize,
    pub with_patch: usize,
    pub total_files: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hits: Vec<PatchHit>,
}

/// Strip a leading `a/` or `b/` diff prefix and any
/// tab-separated timestamp, then mask a home user
/// component. Returns the display candidate (still to be
/// re-checked by [`safe_label`]).
fn patch_display_path(raw: &str) -> String {
    let mut p = raw.trim();
    if let Some((head, _)) = p.split_once('\t') {
        p = head.trim();
    }
    let p = p.trim_matches('"');
    let p = p
        .strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p);
    mask_home_user(p)
}

/// `/home/<user>/x`, `/Users/<user>/x` and
/// `C:\Users\<user>\x` become `~/x`; a UNC server name
/// becomes `<server>`. Everything else is unchanged.
fn mask_home_user(path: &str) -> String {
    for prefix in ["/home/", "/Users/", "/users/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return match rest.split_once('/') {
                Some((_, tail)) => format!("~/{tail}"),
                None => "~".to_string(),
            };
        }
    }
    let lower = path.to_ascii_lowercase();
    if let Some(pos) = lower.find("\\users\\") {
        let rest = &path[pos + "\\users\\".len()..];
        return match rest.split_once('\\') {
            Some((_, tail)) => format!("~\\{tail}"),
            None => "~".to_string(),
        };
    }
    if let Some(rest) = path.strip_prefix("\\\\") {
        return match rest.split_once('\\') {
            Some((_, tail)) => format!("\\\\<server>\\{tail}"),
            None => "\\\\<server>".to_string(),
        };
    }
    path.to_string()
}

fn path_has_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|c| c == "..")
}

fn path_is_absolute(path: &str) -> bool {
    path.starts_with('/')
        || path.starts_with("\\\\")
        || (path.len() >= 3
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':'
            && matches!(path.as_bytes()[2], b'/' | b'\\'))
}

/// Parse `@@ -old[,n] +new[,n] @@`. Counts are capped at
/// a sane ceiling so a hostile header cannot overflow
/// later arithmetic; `None` on any malformed shape.
fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@")?.trim_start();
    let (old, rest) = rest.split_once(' ')?;
    let (new, _) = rest.trim_start().split_once(' ')?;
    let parse_side = |side: &str, sign: char| -> Option<usize> {
        let side = side.strip_prefix(sign)?;
        let count = match side.split_once(',') {
            Some((start, count)) => {
                start.parse::<u64>().ok()?;
                count.parse::<u64>().ok()?
            }
            None => {
                side.parse::<u64>().ok()?;
                1
            }
        };
        usize::try_from(count.min(10_000_000)).ok()
    };
    Some((parse_side(old, '-')?, parse_side(new, '+')?))
}

#[derive(Default)]
struct PatchFileBuilder {
    old_path: String,
    new_path: String,
    kind: Option<PatchFileKind>,
    hunks: usize,
    added: usize,
    removed: usize,
    context: usize,
    added_bytes: usize,
    removed_bytes: usize,
    binary: bool,
    similarity: Option<u8>,
    mode_change: bool,
    executable_change: bool,
    // Trimmed added/removed lines, capped, for the
    // whitespace-only check. Content is compared in
    // memory only and never reported.
    trimmed_added: Vec<String>,
    trimmed_removed: Vec<String>,
    trimmed_overflow: bool,
}

impl PatchFileBuilder {
    fn note_trimmed(&mut self, added: bool, line: &str) {
        let bucket = if added {
            &mut self.trimmed_added
        } else {
            &mut self.trimmed_removed
        };
        if bucket.len() >= 512 || line.len() > 512 {
            self.trimmed_overflow = true;
            return;
        }
        bucket.push(line.trim().to_string());
    }

    fn whitespace_only(&self) -> bool {
        if self.trimmed_overflow
            || self.added == 0
            || self.added != self.removed
            || self.trimmed_added.len() != self.added
            || self.trimmed_removed.len() != self.removed
        {
            return false;
        }
        let mut a = self.trimmed_added.clone();
        let mut r = self.trimmed_removed.clone();
        a.sort();
        r.sort();
        a == r
    }

    fn finish(self, findings: &mut Vec<PatchFindingKind>) -> PatchFile {
        let raw = if !self.new_path.is_empty() && self.new_path != "/dev/null" {
            &self.new_path
        } else {
            &self.old_path
        };
        if path_has_traversal(raw) {
            push_finding(findings, PatchFindingKind::TraversalPath);
        }
        if path_is_absolute(raw) && raw != "/dev/null" {
            push_finding(findings, PatchFindingKind::AbsolutePath);
        }
        if self.whitespace_only() {
            push_finding(findings, PatchFindingKind::WhitespaceOnlyChange);
        }
        if self.executable_change {
            push_finding(findings, PatchFindingKind::ExecutableModeChange);
        }
        let kind = self.kind.unwrap_or(if self.binary {
            PatchFileKind::Binary
        } else if self.hunks == 0 && self.mode_change {
            PatchFileKind::ModeOnly
        } else {
            PatchFileKind::Modified
        });
        PatchFile {
            path: safe_label(&patch_display_path(raw), 96),
            kind,
            hunks: self.hunks,
            added_lines: self.added,
            removed_lines: self.removed,
            context_lines: self.context,
            added_bytes: self.added_bytes,
            removed_bytes: self.removed_bytes,
            binary: self.binary,
            similarity_percent: self.similarity,
        }
    }
}

fn push_finding(findings: &mut Vec<PatchFindingKind>, kind: PatchFindingKind) {
    if !findings.contains(&kind) && findings.len() < 64 {
        findings.push(kind);
    }
}

/// Internal parse; caller has already gated the text.
fn patch_report_unchecked(text: &str) -> PatchReport {
    let mut files: Vec<PatchFile> = Vec::new();
    let mut findings: Vec<PatchFindingKind> = Vec::new();
    let mut total_files = 0usize;
    // Running totals over *all* files, so the capped
    // listing never makes totals undercount.
    let (mut tot_hunks, mut tot_added, mut tot_removed, mut tot_context) = (0, 0, 0, 0);
    let (mut tot_binary, mut tot_renames) = (0, 0);
    let mut cur: Option<PatchFileBuilder> = None;
    // Remaining expected body lines for the open hunk:
    // (old side incl. context, new side incl. context),
    // plus what the body actually delivered.
    let mut hunk_expect: Option<(usize, usize)> = None;
    let mut hunk_seen: (usize, usize) = (0, 0);
    let mut max_hunk_lines = 0usize;

    let mut close_hunk = |expect: &mut Option<(usize, usize)>,
                          seen: &mut (usize, usize),
                          findings: &mut Vec<PatchFindingKind>| {
        if let Some((eo, en)) = expect.take() {
            if *seen != (eo, en) {
                push_finding(findings, PatchFindingKind::HunkCountMismatch);
            }
            max_hunk_lines = max_hunk_lines.max(eo.saturating_add(en));
            if eo.saturating_add(en) > 2_000 {
                push_finding(findings, PatchFindingKind::LargeHunk);
            }
            *seen = (0, 0);
        }
    };
    let mut close_file = |cur: &mut Option<PatchFileBuilder>,
                          files: &mut Vec<PatchFile>,
                          findings: &mut Vec<PatchFindingKind>| {
        if let Some(builder) = cur.take() {
            total_files = total_files.saturating_add(1);
            let file = builder.finish(findings);
            tot_hunks += file.hunks;
            tot_added += file.added_lines;
            tot_removed += file.removed_lines;
            tot_context += file.context_lines;
            tot_binary += usize::from(file.binary);
            tot_renames += usize::from(matches!(
                file.kind,
                PatchFileKind::Renamed | PatchFileKind::Copied
            ));
            if files.len() < MAX_PATCH_FILES {
                files.push(file);
            }
        }
    };

    for (line_no, line) in text.lines().enumerate() {
        if line_no >= MAX_LEAP18_LINES {
            // Past the parse cap: flag partial, and still
            // sniff file headers for traversal/absolute
            // paths so a hostile tail cannot hide.
            push_finding(&mut findings, PatchFindingKind::TruncatedScan);
            if line.starts_with("diff --git ")
                || line.starts_with("--- ")
                || line.starts_with("+++ ")
            {
                if line.split('/').any(|part| part == "..") {
                    push_finding(&mut findings, PatchFindingKind::TraversalPath);
                }
                if line.contains(" /") && !line.contains(" /dev/null") {
                    push_finding(&mut findings, PatchFindingKind::AbsolutePath);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            close_hunk(&mut hunk_expect, &mut hunk_seen, &mut findings);
            close_file(&mut cur, &mut files, &mut findings);
            let mut builder = PatchFileBuilder::default();
            // `a/old b/new`; paths with spaces are quoted
            // by git, and the ---/+++ lines refine this.
            if let Some((old, new)) = rest.split_once(" b/") {
                builder.old_path = old.trim().to_string();
                builder.new_path = format!("b/{}", new.trim());
            }
            cur = Some(builder);
            continue;
        }
        if line.starts_with("@@") {
            close_hunk(&mut hunk_expect, &mut hunk_seen, &mut findings);
            if cur.is_none() {
                cur = Some(PatchFileBuilder::default());
            }
            match parse_hunk_header(line) {
                Some((old_count, new_count)) => {
                    hunk_expect = Some((old_count, new_count));
                    hunk_seen = (0, 0);
                    if let Some(b) = cur.as_mut() {
                        b.hunks = b.hunks.saturating_add(1);
                    }
                }
                None => push_finding(&mut findings, PatchFindingKind::MalformedHunkHeader),
            }
            continue;
        }
        if hunk_expect.is_some()
            && hunk_seen == hunk_expect.unwrap()
            && (line.starts_with("--- ") || line.starts_with("+++ "))
        {
            // Plain (non-git) multi-file patch: the hunk
            // is complete, so this header opens the next
            // file instead of counting as a body line.
            close_hunk(&mut hunk_expect, &mut hunk_seen, &mut findings);
            close_file(&mut cur, &mut files, &mut findings);
        }
        if hunk_expect.is_some() {
            // Inside a hunk body. Content is counted,
            // never stored beyond the capped trimmed
            // comparison above and never reported.
            let mut first = line.chars();
            match first.next() {
                Some('+') => {
                    hunk_seen.1 = hunk_seen.1.saturating_add(1);
                    if let Some(b) = cur.as_mut() {
                        b.added = b.added.saturating_add(1);
                        b.added_bytes = b.added_bytes.saturating_add(line.len());
                        b.note_trimmed(true, &line[1..]);
                    }
                    continue;
                }
                Some('-') => {
                    hunk_seen.0 = hunk_seen.0.saturating_add(1);
                    if let Some(b) = cur.as_mut() {
                        b.removed = b.removed.saturating_add(1);
                        b.removed_bytes = b.removed_bytes.saturating_add(line.len());
                        b.note_trimmed(false, &line[1..]);
                    }
                    continue;
                }
                Some(' ') | None => {
                    hunk_seen.0 = hunk_seen.0.saturating_add(1);
                    hunk_seen.1 = hunk_seen.1.saturating_add(1);
                    if let Some(b) = cur.as_mut() {
                        b.context = b.context.saturating_add(1);
                    }
                    continue;
                }
                Some('\\') => {
                    push_finding(&mut findings, PatchFindingKind::NoNewlineMarker);
                    continue;
                }
                _ => {
                    // Body ended early; fall through to
                    // header handling below.
                    close_hunk(&mut hunk_expect, &mut hunk_seen, &mut findings);
                }
            }
        }
        // Header / metadata lines.
        if let Some(rest) = line.strip_prefix("--- ") {
            if cur.is_none() {
                cur = Some(PatchFileBuilder::default());
            }
            if let Some(b) = cur.as_mut() {
                b.old_path = rest.trim().to_string();
                if rest.trim() == "/dev/null" {
                    b.kind = Some(PatchFileKind::Added);
                }
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(b) = cur.as_mut() {
                b.new_path = rest.trim().to_string();
                if rest.trim() == "/dev/null" {
                    b.kind = Some(PatchFileKind::Deleted);
                }
            }
        } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
            if cur.is_none() {
                cur = Some(PatchFileBuilder::default());
            }
            if let Some(b) = cur.as_mut() {
                b.binary = true;
            }
        } else if let Some(rest) = line.strip_prefix("rename from ") {
            if let Some(b) = cur.as_mut() {
                b.old_path = rest.trim().to_string();
                b.kind = Some(PatchFileKind::Renamed);
            }
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            if let Some(b) = cur.as_mut() {
                b.new_path = rest.trim().to_string();
                b.kind = Some(PatchFileKind::Renamed);
            }
        } else if let Some(rest) = line.strip_prefix("copy from ") {
            if let Some(b) = cur.as_mut() {
                b.old_path = rest.trim().to_string();
                b.kind = Some(PatchFileKind::Copied);
            }
        } else if let Some(rest) = line.strip_prefix("copy to ") {
            if let Some(b) = cur.as_mut() {
                b.new_path = rest.trim().to_string();
                b.kind = Some(PatchFileKind::Copied);
            }
        } else if line.starts_with("new file mode ") {
            if let Some(b) = cur.as_mut() {
                b.kind = Some(PatchFileKind::Added);
                if line.contains("100755") {
                    b.executable_change = true;
                }
            }
        } else if line.starts_with("deleted file mode ") {
            if let Some(b) = cur.as_mut() {
                b.kind = Some(PatchFileKind::Deleted);
            }
        } else if line.starts_with("old mode ") || line.starts_with("new mode ") {
            if let Some(b) = cur.as_mut() {
                b.mode_change = true;
                if line.contains("100755") {
                    b.executable_change = true;
                }
            }
        } else if let Some(rest) = line.strip_prefix("similarity index ") {
            if let Some(b) = cur.as_mut() {
                b.similarity = rest
                    .trim()
                    .trim_end_matches('%')
                    .parse::<u8>()
                    .ok()
                    .map(|v| v.min(100));
            }
        }
    }
    close_hunk(&mut hunk_expect, &mut hunk_seen, &mut findings);
    close_file(&mut cur, &mut files, &mut findings);
    if total_files > files.len() {
        push_finding(&mut findings, PatchFindingKind::FileListTruncated);
    }

    let (total_hunks, added_lines, removed_lines, context_lines) =
        (tot_hunks, tot_added, tot_removed, tot_context);
    let (binary_files, renames) = (tot_binary, tot_renames);
    let churn = added_lines.saturating_add(removed_lines);
    files.sort_by(|a, b| b.churn().cmp(&a.churn()).then_with(|| a.path.cmp(&b.path)));
    PatchReport {
        is_patch: total_files > 0,
        files,
        total_files,
        total_hunks,
        added_lines,
        removed_lines,
        context_lines,
        binary_files,
        renames,
        addition_ratio: if churn == 0 {
            0.0
        } else {
            clamp_ratio(added_lines as f64 / churn as f64)
        },
        max_hunk_lines,
        findings,
    }
}

/// Inventory a pasted unified diff. Sensitive-looking
/// input is refused; line content is never reported.
pub fn patch_report_text(text: &str) -> Result<PatchReport, String> {
    check_text(text)?;
    Ok(patch_report_unchecked(text))
}

pub fn patch_report_entry(entry: &Entry) -> Result<PatchReport, String> {
    check_entry(entry)?;
    Ok(patch_report_unchecked(&entry.text))
}

pub fn patch_census_history(history: &History, limit: usize) -> Result<PatchCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = PatchCensus {
        scanned: entries.len(),
        with_patch: 0,
        total_files: 0,
        added_lines: 0,
        removed_lines: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        let report = patch_report_unchecked(&entry.text);
        if report.is_patch {
            census.with_patch = census.with_patch.saturating_add(1);
            census.total_files = census.total_files.saturating_add(report.total_files);
            census.added_lines = census.added_lines.saturating_add(report.added_lines);
            census.removed_lines = census.removed_lines.saturating_add(report.removed_lines);
            if census.hits.len() < limit {
                census.hits.push(PatchHit {
                    id: entry.id,
                    files: report.total_files,
                    added_lines: report.added_lines,
                    removed_lines: report.removed_lines,
                });
            }
        }
    }
    Ok(census)
}

pub fn patch_summary_lines(report: &PatchReport) -> Vec<String> {
    if !report.is_patch {
        return vec!["No unified diff found.".to_string()];
    }
    let mut lines = vec![format!(
        "{} file(s), {} hunk(s): +{} -{} ({} binary, {} rename/copy).",
        report.total_files,
        report.total_hunks,
        report.added_lines,
        report.removed_lines,
        report.binary_files,
        report.renames
    )];
    for finding in &report.findings {
        lines.push(format!("Finding: {}.", finding.label()));
    }
    lines
}

// ----------------------------------------------------------------
// 2. HTTP message inventory and lint
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMessageKind {
    Request,
    Response,
    Unknown,
}

impl HttpMessageKind {
    pub fn label(self) -> &'static str {
        match self {
            HttpMessageKind::Request => "request",
            HttpMessageKind::Response => "response",
            HttpMessageKind::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpFindingKind {
    MissingHost,
    ContentLengthMismatch,
    ConflictingContentLength,
    ChunkedWithContentLength,
    HeaderLineTooLong,
    TooManyHeaders,
    InvalidHeaderName,
    ObsFold,
    MixedLineEndings,
    MissingHeaderBodySeparator,
    BodyOnNoBodyStatus,
    RedirectWithoutLocation,
    CookieMissingSecure,
    CookieMissingHttpOnly,
    CookieMissingSameSite,
    CorsWildcardWithCredentials,
    FragmentInRequestTarget,
    UnknownMethod,
    MissingSecurityHeaders,
    DuplicateHeader,
}

impl HttpFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            HttpFindingKind::MissingHost => "HTTP/1.1 request without Host",
            HttpFindingKind::ContentLengthMismatch => "body bytes disagree with Content-Length",
            HttpFindingKind::ConflictingContentLength => "conflicting Content-Length values",
            HttpFindingKind::ChunkedWithContentLength => {
                "chunked transfer-encoding with Content-Length"
            }
            HttpFindingKind::HeaderLineTooLong => "header line over 8 KiB",
            HttpFindingKind::TooManyHeaders => "more headers than the retention cap",
            HttpFindingKind::InvalidHeaderName => "invalid header name",
            HttpFindingKind::ObsFold => "obsolete folded header line",
            HttpFindingKind::MixedLineEndings => "mixed CRLF and bare-LF line endings",
            HttpFindingKind::MissingHeaderBodySeparator => "no blank line after headers",
            HttpFindingKind::BodyOnNoBodyStatus => "body present on a no-body status",
            HttpFindingKind::RedirectWithoutLocation => "redirect status without Location",
            HttpFindingKind::CookieMissingSecure => "Set-Cookie without Secure",
            HttpFindingKind::CookieMissingHttpOnly => "Set-Cookie without HttpOnly",
            HttpFindingKind::CookieMissingSameSite => "Set-Cookie without SameSite",
            HttpFindingKind::CorsWildcardWithCredentials => "CORS wildcard origin with credentials",
            HttpFindingKind::FragmentInRequestTarget => "fragment in request target",
            HttpFindingKind::UnknownMethod => "unrecognised request method",
            HttpFindingKind::MissingSecurityHeaders => "response missing common security headers",
            HttpFindingKind::DuplicateHeader => "duplicate header name",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpBodyShape {
    Empty,
    Json,
    Xml,
    Form,
    Text,
    Binaryish,
}

impl HttpBodyShape {
    pub fn label(self) -> &'static str {
        match self {
            HttpBodyShape::Empty => "empty",
            HttpBodyShape::Json => "json",
            HttpBodyShape::Xml => "xml",
            HttpBodyShape::Form => "form",
            HttpBodyShape::Text => "text",
            HttpBodyShape::Binaryish => "binaryish",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpReport {
    pub kind: HttpMessageKind,
    /// Request method (allowlisted shape) or `None`.
    pub method: Option<String>,
    pub method_is_safe: bool,
    pub method_is_idempotent: bool,
    pub status_code: Option<u16>,
    /// 1..=5 for a parsed status, else 0.
    pub status_class: u8,
    pub http_version: Option<String>,
    /// Request-target shape only: path depth and query
    /// parameter count. The target itself is never stored.
    pub target_path_depth: usize,
    pub target_query_params: usize,
    pub header_count: usize,
    /// Header names (lowercased, deduplicated, sorted).
    /// Values are never stored.
    pub header_names: Vec<String>,
    pub duplicate_headers: Vec<String>,
    /// Allowlisted value shapes.
    pub content_type_essence: Option<String>,
    pub content_length: Option<u64>,
    pub transfer_chunked: bool,
    pub cache_directives: Vec<String>,
    pub security_headers_present: Vec<String>,
    pub set_cookie_count: usize,
    pub body_bytes: usize,
    pub body_lines: usize,
    pub body_shape: HttpBodyShape,
    pub findings: Vec<HttpFindingKind>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpHit {
    pub id: u64,
    pub kind: HttpMessageKind,
    pub status_code: Option<u16>,
    pub header_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpCensus {
    pub scanned: usize,
    pub with_http: usize,
    pub requests: usize,
    pub responses: usize,
    pub hits: Vec<HttpHit>,
}

const KNOWN_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT",
];
const SECURITY_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
];
const CACHE_DIRECTIVES: &[&str] = &[
    "no-store",
    "no-cache",
    "private",
    "public",
    "must-revalidate",
    "immutable",
    "max-age",
    "s-maxage",
    "stale-while-revalidate",
];
/// Headers whose value is a credential by design. A
/// non-placeholder value refuses the whole input, exactly
/// like a secret-shaped dotenv key in Leap-17: the generic
/// detector cannot know every token shape, so the slot
/// itself is treated as sensitive.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-amz-security-token",
];

fn push_http_finding(findings: &mut Vec<HttpFindingKind>, kind: HttpFindingKind) {
    if !findings.contains(&kind) && findings.len() < 64 {
        findings.push(kind);
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Internal parse; caller has gated the text. Returns
/// `Err` only for the credential-header refusal, with the
/// same generic message as the sensitivity gate.
fn http_report_unchecked(text: &str) -> Result<HttpReport, String> {
    let mut findings: Vec<HttpFindingKind> = Vec::new();
    let has_crlf = text.contains("\r\n");
    let has_bare_lf = text
        .as_bytes()
        .windows(2)
        .any(|w| w[1] == b'\n' && w[0] != b'\r')
        || text.starts_with('\n');
    if has_crlf && has_bare_lf {
        push_http_finding(&mut findings, HttpFindingKind::MixedLineEndings);
    }

    let mut lines = text.lines().take(MAX_LEAP18_LINES).peekable();
    // Skip leading blank lines (tolerated by RFC 9112).
    while matches!(lines.peek(), Some(l) if l.trim().is_empty()) {
        lines.next();
    }
    let start = lines.next().unwrap_or("").trim_end();
    let mut kind = HttpMessageKind::Unknown;
    let mut method: Option<String> = None;
    let mut status_code: Option<u16> = None;
    let mut http_version: Option<String> = None;
    let mut target_path_depth = 0usize;
    let mut target_query_params = 0usize;

    let parts: Vec<&str> = start.split_whitespace().collect();
    if parts.len() >= 2 && parts[0].starts_with("HTTP/") {
        kind = HttpMessageKind::Response;
        http_version = safe_label(parts[0], 16);
        status_code = parts[1]
            .parse::<u16>()
            .ok()
            .filter(|c| (100..=599).contains(c));
        if status_code.is_none() {
            kind = HttpMessageKind::Unknown;
        }
    } else if parts.len() == 3 && parts[2].starts_with("HTTP/") {
        kind = HttpMessageKind::Request;
        http_version = safe_label(parts[2], 16);
        let m = parts[0].to_ascii_uppercase();
        if KNOWN_METHODS.contains(&m.as_str()) {
            method = Some(m);
        } else {
            push_http_finding(&mut findings, HttpFindingKind::UnknownMethod);
            // Still report the shape if it is a short
            // token; never an arbitrary string.
            if m.len() <= 16 && m.bytes().all(|b| b.is_ascii_alphabetic()) {
                method = Some(m);
            }
        }
        let target = parts[1];
        if target.contains('#') {
            push_http_finding(&mut findings, HttpFindingKind::FragmentInRequestTarget);
        }
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target, None),
        };
        // Absolute-form targets: count only the path part.
        let path = match path.find("://") {
            Some(pos) => match path[pos + 3..].find('/') {
                Some(slash) => &path[pos + 3 + slash..],
                None => "/",
            },
            None => path,
        };
        target_path_depth = path.split('/').filter(|s| !s.is_empty()).count().min(256);
        target_query_params = query
            .map(|q| q.split('&').filter(|s| !s.is_empty()).count().min(1_024))
            .unwrap_or(0);
    }

    let method_is_safe = matches!(
        method.as_deref(),
        Some("GET" | "HEAD" | "OPTIONS" | "TRACE")
    );
    let method_is_idempotent =
        method_is_safe || matches!(method.as_deref(), Some("PUT" | "DELETE"));

    // Headers until the blank line.
    let mut header_count = 0usize;
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    let mut content_type_essence: Option<String> = None;
    let mut content_lengths: Vec<u64> = Vec::new();
    let mut transfer_chunked = false;
    let mut cache_directives: Vec<String> = Vec::new();
    let mut set_cookie_count = 0usize;
    let mut cookie_flags: Vec<(bool, bool, bool)> = Vec::new();
    let mut cors_wildcard = false;
    let mut cors_credentials = false;
    let mut saw_separator = false;
    let mut body_start_consumed = false;

    let mut body_lines_vec: Vec<&str> = Vec::new();
    for line in lines.by_ref() {
        if body_start_consumed {
            body_lines_vec.push(line);
            continue;
        }
        if line.trim().is_empty() {
            saw_separator = true;
            body_start_consumed = true;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            push_http_finding(&mut findings, HttpFindingKind::ObsFold);
            continue;
        }
        header_count = header_count.saturating_add(1);
        if line.len() > 8 * 1024 {
            push_http_finding(&mut findings, HttpFindingKind::HeaderLineTooLong);
        }
        if header_count > MAX_HTTP_HEADERS {
            push_http_finding(&mut findings, HttpFindingKind::TooManyHeaders);
            continue;
        }
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            push_http_finding(&mut findings, HttpFindingKind::InvalidHeaderName);
            continue;
        };
        let name = raw_name.trim().to_ascii_lowercase();
        let value = raw_value.trim();
        if !valid_header_name(&name) {
            push_http_finding(&mut findings, HttpFindingKind::InvalidHeaderName);
            continue;
        }
        if CREDENTIAL_HEADERS.contains(&name.as_str()) && !is_placeholder_value(value) {
            // Refuse the whole input; identical message
            // to the sensitivity gate, so this is not an
            // oracle for which header tripped.
            return Err("sensitive-looking input is refused".into());
        }
        *name_counts.entry(name.clone()).or_insert(0) += 1;
        match name.as_str() {
            "content-type" => {
                let essence = value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if essence.contains('/')
                    && essence.len() <= 64
                    && essence.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+')
                    })
                {
                    content_type_essence = Some(essence);
                }
            }
            "content-length" => {
                if let Ok(n) = value.parse::<u64>() {
                    if content_lengths.len() < 8 {
                        content_lengths.push(n);
                    }
                }
            }
            "transfer-encoding" => {
                if value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
                {
                    transfer_chunked = true;
                }
            }
            "cache-control" => {
                for directive in value.split(',') {
                    let d = directive
                        .trim()
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if CACHE_DIRECTIVES.contains(&d.as_str())
                        && !cache_directives.contains(&d)
                        && cache_directives.len() < 16
                    {
                        cache_directives.push(d);
                    }
                }
            }
            "set-cookie" => {
                set_cookie_count = set_cookie_count.saturating_add(1);
                // Attribute presence only; the cookie name
                // and value are never stored.
                // Parse attributes properly: `;Secure`
                // without a space counts, and a cookie
                // *value* containing "secure" does not
                // (proof19).
                let mut flags = (false, false, false);
                for attr in value.split(';').skip(1) {
                    let name = attr
                        .trim()
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    match name.as_str() {
                        "secure" => flags.0 = true,
                        "httponly" => flags.1 = true,
                        "samesite" => flags.2 = true,
                        _ => {}
                    }
                }
                if cookie_flags.len() < 64 {
                    cookie_flags.push(flags);
                }
            }
            "access-control-allow-origin" => {
                if value == "*" {
                    cors_wildcard = true;
                }
            }
            "access-control-allow-credentials" => {
                if value.eq_ignore_ascii_case("true") {
                    cors_credentials = true;
                }
            }
            _ => {}
        }
    }
    if kind != HttpMessageKind::Unknown && !saw_separator && header_count > 0 {
        push_http_finding(&mut findings, HttpFindingKind::MissingHeaderBodySeparator);
    }

    // Body shape from the retained lines; byte count is
    // reconstructed with LF joins (the input is capped,
    // so this stays bounded).
    let body = body_lines_vec.join("\n");
    let body_bytes = body.len();
    let body_lines = body_lines_vec.len();
    let trimmed = body.trim();
    let body_shape = if trimmed.is_empty() {
        HttpBodyShape::Empty
    } else if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        HttpBodyShape::Json
    } else if trimmed.starts_with('<') {
        HttpBodyShape::Xml
    } else if trimmed.contains('=')
        && !trimmed.contains(' ')
        && trimmed.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '=' | '&' | '%' | '+' | '-' | '_' | '.')
        })
    {
        HttpBodyShape::Form
    } else if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        HttpBodyShape::Binaryish
    } else {
        HttpBodyShape::Text
    };

    let mut header_names: Vec<String> = name_counts.keys().cloned().collect();
    header_names.sort();
    let mut duplicate_headers: Vec<String> = name_counts
        .iter()
        .filter(|(_, &n)| n > 1)
        .map(|(name, _)| name.clone())
        .collect();
    duplicate_headers.sort();
    if !duplicate_headers.is_empty() {
        push_http_finding(&mut findings, HttpFindingKind::DuplicateHeader);
    }
    let security_headers_present: Vec<String> = SECURITY_HEADERS
        .iter()
        .filter(|h| name_counts.contains_key(**h))
        .map(|h| h.to_string())
        .collect();

    let content_length = content_lengths.first().copied();
    if content_lengths.iter().any(|n| Some(*n) != content_length) {
        push_http_finding(&mut findings, HttpFindingKind::ConflictingContentLength);
    }
    if transfer_chunked && content_length.is_some() {
        push_http_finding(&mut findings, HttpFindingKind::ChunkedWithContentLength);
    }
    if let Some(declared) = content_length {
        // Pasted messages often lose the trailing newline;
        // tolerate one byte either way.
        let actual = body_bytes as u64;
        if declared.abs_diff(actual) > 1 && !transfer_chunked {
            push_http_finding(&mut findings, HttpFindingKind::ContentLengthMismatch);
        }
    }
    if kind == HttpMessageKind::Request
        && http_version.as_deref() == Some("HTTP/1.1")
        && !name_counts.contains_key("host")
    {
        push_http_finding(&mut findings, HttpFindingKind::MissingHost);
    }
    if let Some(code) = status_code {
        if matches!(code, 204 | 304) && body_bytes > 0 {
            push_http_finding(&mut findings, HttpFindingKind::BodyOnNoBodyStatus);
        }
        if matches!(code, 301 | 302 | 303 | 307 | 308) && !name_counts.contains_key("location") {
            push_http_finding(&mut findings, HttpFindingKind::RedirectWithoutLocation);
        }
        if security_headers_present.len() < 3 {
            push_http_finding(&mut findings, HttpFindingKind::MissingSecurityHeaders);
        }
    }
    for (secure, http_only, same_site) in &cookie_flags {
        if !secure {
            push_http_finding(&mut findings, HttpFindingKind::CookieMissingSecure);
        }
        if !http_only {
            push_http_finding(&mut findings, HttpFindingKind::CookieMissingHttpOnly);
        }
        if !same_site {
            push_http_finding(&mut findings, HttpFindingKind::CookieMissingSameSite);
        }
    }
    if cors_wildcard && cors_credentials {
        push_http_finding(&mut findings, HttpFindingKind::CorsWildcardWithCredentials);
    }
    cache_directives.sort();

    Ok(HttpReport {
        kind,
        method,
        method_is_safe,
        method_is_idempotent,
        status_code,
        status_class: status_code.map(|c| (c / 100) as u8).unwrap_or(0),
        http_version,
        target_path_depth,
        target_query_params,
        header_count,
        header_names,
        duplicate_headers,
        content_type_essence,
        content_length,
        transfer_chunked,
        cache_directives,
        security_headers_present,
        set_cookie_count,
        body_bytes,
        body_lines,
        body_shape,
        findings,
    })
}

/// Inventory a pasted HTTP message. Header values are
/// never stored; a credential header with a real-looking
/// value refuses the whole input.
pub fn http_report_text(text: &str) -> Result<HttpReport, String> {
    check_text(text)?;
    http_report_unchecked(text)
}

pub fn http_report_entry(entry: &Entry) -> Result<HttpReport, String> {
    check_entry(entry)?;
    http_report_unchecked(&entry.text)
}

pub fn http_census_history(history: &History, limit: usize) -> Result<HttpCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = HttpCensus {
        scanned: entries.len(),
        with_http: 0,
        requests: 0,
        responses: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        // A credential-header refusal inside the census
        // simply excludes that entry, like any other
        // non-matching entry; it is never counted.
        let Ok(report) = http_report_unchecked(&entry.text) else {
            continue;
        };
        if report.kind != HttpMessageKind::Unknown {
            census.with_http = census.with_http.saturating_add(1);
            match report.kind {
                HttpMessageKind::Request => census.requests = census.requests.saturating_add(1),
                HttpMessageKind::Response => census.responses = census.responses.saturating_add(1),
                HttpMessageKind::Unknown => {}
            }
            if census.hits.len() < limit {
                census.hits.push(HttpHit {
                    id: entry.id,
                    kind: report.kind,
                    status_code: report.status_code,
                    header_count: report.header_count,
                    finding_count: report.findings.len(),
                });
            }
        }
    }
    Ok(census)
}

pub fn http_summary_lines(report: &HttpReport) -> Vec<String> {
    match report.kind {
        HttpMessageKind::Unknown => vec!["No HTTP message found.".to_string()],
        HttpMessageKind::Request => {
            let mut lines = vec![format!(
                "{} request, {} header(s), {} body byte(s) ({}).",
                report.method.as_deref().unwrap_or("?"),
                report.header_count,
                report.body_bytes,
                report.body_shape.label()
            )];
            for finding in &report.findings {
                lines.push(format!("Finding: {}.", finding.label()));
            }
            lines
        }
        HttpMessageKind::Response => {
            let mut lines = vec![format!(
                "HTTP {} response, {} header(s), {} body byte(s) ({}).",
                report.status_code.unwrap_or(0),
                report.header_count,
                report.body_bytes,
                report.body_shape.label()
            )];
            for finding in &report.findings {
                lines.push(format!("Finding: {}.", finding.label()));
            }
            lines
        }
    }
}

// ----------------------------------------------------------------
// 3. JSON schema inference and cross-entry merging
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonType {
    Null,
    Bool,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl JsonType {
    pub fn label(self) -> &'static str {
        match self {
            JsonType::Null => "null",
            JsonType::Bool => "bool",
            JsonType::Integer => "integer",
            JsonType::Number => "number",
            JsonType::String => "string",
            JsonType::Array => "array",
            JsonType::Object => "object",
        }
    }
    fn bit(self) -> u8 {
        match self {
            JsonType::Null => 1,
            JsonType::Bool => 2,
            JsonType::Integer => 4,
            JsonType::Number => 8,
            JsonType::String => 16,
            JsonType::Array => 32,
            JsonType::Object => 64,
        }
    }
    const ALL: [JsonType; 7] = [
        JsonType::Null,
        JsonType::Bool,
        JsonType::Integer,
        JsonType::Number,
        JsonType::String,
        JsonType::Array,
        JsonType::Object,
    ];
}

/// Shape of a JSON string value. Only the shape is ever
/// counted; the value itself is not retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonStringFormat {
    Empty,
    Date,
    DateTime,
    Uuid,
    Email,
    Url,
    Hex,
    Numeric,
    Plain,
}

impl JsonStringFormat {
    pub fn label(self) -> &'static str {
        match self {
            JsonStringFormat::Empty => "empty",
            JsonStringFormat::Date => "date",
            JsonStringFormat::DateTime => "datetime",
            JsonStringFormat::Uuid => "uuid",
            JsonStringFormat::Email => "email",
            JsonStringFormat::Url => "url",
            JsonStringFormat::Hex => "hex",
            JsonStringFormat::Numeric => "numeric",
            JsonStringFormat::Plain => "plain",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct JsonPathInfo {
    pub path: String,
    pub types: Vec<JsonType>,
    /// Times this path was present.
    pub present: usize,
    /// Instances of the parent container (denominator
    /// for optionality); 0 for the root.
    pub parent_instances: usize,
    /// present / parent_instances, clamped 0..=1
    /// (1.0 for the root).
    pub presence_ratio: f64,
    pub nullable: bool,
    /// More than one non-null type observed.
    pub type_conflict: bool,
    pub string_formats: Vec<(JsonStringFormat, usize)>,
    pub string_len_min: Option<usize>,
    pub string_len_max: Option<usize>,
    /// Base-10 magnitude exponents of numeric values:
    /// buckets only, never the values.
    pub number_exponent_min: Option<i32>,
    pub number_exponent_max: Option<i32>,
    pub array_len_min: Option<usize>,
    pub array_len_max: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct JsonSchemaReport {
    /// Documents merged into this schema.
    pub documents: usize,
    pub total_nodes: usize,
    pub max_depth: usize,
    pub objects: usize,
    pub arrays: usize,
    pub scalars: usize,
    pub duplicate_keys: usize,
    pub total_paths: usize,
    /// Paths dropped past the retention cap.
    pub overflow_paths: usize,
    pub paths: Vec<JsonPathInfo>,
    pub conflicting_paths: usize,
    pub optional_paths: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct JsonSchemaHit {
    pub id: u64,
    pub nodes: usize,
    pub paths: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct JsonSchemaCensus {
    pub scanned: usize,
    pub with_json: usize,
    pub merged: JsonSchemaReport,
    pub hits: Vec<JsonSchemaHit>,
}

#[derive(Default)]
struct PathAccum {
    type_bits: u8,
    present: usize,
    parent_path: String,
    parent_is_array: bool,
    formats: Vec<(JsonStringFormat, usize)>,
    string_len_min: Option<usize>,
    string_len_max: Option<usize>,
    exponent_min: Option<i32>,
    exponent_max: Option<i32>,
    array_len_min: Option<usize>,
    array_len_max: Option<usize>,
}

#[derive(Default)]
struct SchemaAccum {
    paths: HashMap<String, PathAccum>,
    /// Container instances per path (optionality
    /// denominators), split by kind so a path that is
    /// sometimes an object and sometimes an array does
    /// not conflate the two denominators.
    object_instances: HashMap<String, usize>,
    array_instances: HashMap<String, usize>,
    overflow_paths: usize,
    total_nodes: usize,
    max_depth: usize,
    objects: usize,
    arrays: usize,
    scalars: usize,
    duplicate_keys: usize,
}

impl SchemaAccum {
    fn path_mut(
        &mut self,
        path: &str,
        parent: &str,
        parent_is_array: bool,
    ) -> Option<&mut PathAccum> {
        if !self.paths.contains_key(path) {
            if self.paths.len() >= MAX_JSON_PATHS {
                self.overflow_paths = self.overflow_paths.saturating_add(1);
                return None;
            }
            self.paths.insert(
                path.to_string(),
                PathAccum {
                    parent_path: parent.to_string(),
                    parent_is_array,
                    ..Default::default()
                },
            );
        }
        self.paths.get_mut(path)
    }

    fn finish(self, documents: usize, limit: usize) -> JsonSchemaReport {
        let total_paths = self.paths.len();
        let mut paths: Vec<JsonPathInfo> = Vec::new();
        let mut conflicting = 0usize;
        let mut optional = 0usize;
        for (path, acc) in &self.paths {
            let types: Vec<JsonType> = JsonType::ALL
                .iter()
                .copied()
                .filter(|t| acc.type_bits & t.bit() != 0)
                .collect();
            let non_null = types.iter().filter(|t| **t != JsonType::Null).count();
            let type_conflict = non_null > 1;
            if type_conflict {
                conflicting = conflicting.saturating_add(1);
            }
            let parent_instances = if path == "$" {
                0
            } else {
                if acc.parent_is_array {
                    &self.array_instances
                } else {
                    &self.object_instances
                }
                .get(&acc.parent_path)
                .copied()
                .unwrap_or(0)
            };
            let presence_ratio = if path == "$" || parent_instances == 0 {
                1.0
            } else {
                clamp_ratio(acc.present as f64 / parent_instances as f64)
            };
            if path != "$" && presence_ratio < 1.0 {
                optional = optional.saturating_add(1);
            }
            let mut formats = acc.formats.clone();
            formats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
            paths.push(JsonPathInfo {
                path: path.clone(),
                nullable: acc.type_bits & JsonType::Null.bit() != 0 && non_null > 0,
                types,
                present: acc.present,
                parent_instances,
                presence_ratio,
                type_conflict,
                string_formats: formats,
                string_len_min: acc.string_len_min,
                string_len_max: acc.string_len_max,
                number_exponent_min: acc.exponent_min,
                number_exponent_max: acc.exponent_max,
                array_len_min: acc.array_len_min,
                array_len_max: acc.array_len_max,
            });
        }
        paths.sort_by(|a, b| b.present.cmp(&a.present).then_with(|| a.path.cmp(&b.path)));
        paths.truncate(limit);
        JsonSchemaReport {
            documents,
            total_nodes: self.total_nodes,
            max_depth: self.max_depth,
            objects: self.objects,
            arrays: self.arrays,
            scalars: self.scalars,
            duplicate_keys: self.duplicate_keys,
            total_paths,
            overflow_paths: self.overflow_paths,
            paths,
            conflicting_paths: conflicting,
            optional_paths: optional,
        }
    }
}

/// Bounded JSON walker: builds schema statistics in one
/// pass without materialising a value tree, so hostile
/// nesting/node counts are refused before allocation
/// grows. Works on bytes; string content is decoded only
/// into a capped prefix (keys / format shapes).
struct JsonWalker<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonWalker<'a> {
    fn err(&self, what: &str) -> String {
        format!(
            "invalid JSON: {what} at byte {}",
            self.pos.min(self.bytes.len())
        )
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.skip_ws();
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err("unexpected character"))
        }
    }

    /// Parse a string, returning (capped decoded prefix,
    /// total char count, truncated flag). The full string
    /// is scanned (charged by the input cap) but never
    /// fully allocated.
    fn parse_string(&mut self) -> Result<(String, usize, bool), String> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected string"));
        }
        self.pos += 1;
        let mut out = String::new();
        let mut out_chars = 0usize;
        let mut chars = 0usize;
        let mut truncated = false;
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.err("unterminated string"));
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok((out, chars, truncated));
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape"));
                    };
                    self.pos += 1;
                    let decoded = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{0008}',
                        b'f' => '\u{000c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: consume a
                                // following \uDC00..\uDFFF if
                                // present, else replacement.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    let save = self.pos;
                                    self.pos += 2;
                                    match self.parse_hex4() {
                                        Ok(lo) if (0xDC00..0xE000).contains(&lo) => {
                                            let combined =
                                                0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                            char::from_u32(combined).unwrap_or('\u{fffd}')
                                        }
                                        _ => {
                                            self.pos = save;
                                            '\u{fffd}'
                                        }
                                    }
                                } else {
                                    '\u{fffd}'
                                }
                            } else {
                                char::from_u32(cp).unwrap_or('\u{fffd}')
                            }
                        }
                        _ => return Err(self.err("invalid escape")),
                    };
                    chars = chars.saturating_add(1);
                    if out_chars < 256 {
                        out.push(decoded);
                        out_chars += 1;
                    } else {
                        truncated = true;
                    }
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => {
                    // Decode one UTF-8 char from a bounded
                    // slice; validating the whole remaining
                    // suffix per char was quadratic
                    // (proof19).
                    let width = match byte {
                        0x00..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let end = (self.pos + width).min(self.bytes.len());
                    let rest = std::str::from_utf8(&self.bytes[self.pos..end])
                        .map_err(|_| self.err("invalid utf-8"))?;
                    let c = rest.chars().next().ok_or_else(|| self.err("eof"))?;
                    self.pos += c.len_utf8();
                    chars = chars.saturating_add(1);
                    if out_chars < 256 {
                        out.push(c);
                        out_chars += 1;
                    } else {
                        truncated = true;
                    }
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(self.err("truncated \\u escape"));
            };
            let digit = (byte as char)
                .to_digit(16)
                .ok_or_else(|| self.err("invalid \\u escape"))?;
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_literal(&mut self, literal: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    /// Returns (is_integer, magnitude exponent bucket).
    fn parse_number(&mut self) -> Result<(bool, i32), String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        let mut is_integer = true;
        if self.peek() == Some(b'.') {
            is_integer = false;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_integer = false;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("invalid exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // Exponent bucket from the token text, clamped:
        // value itself is never retained.
        let token = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("0");
        let exponent = token
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v != 0.0)
            .map(|v| v.abs().log10().floor().clamp(-308.0, 308.0) as i32)
            .unwrap_or(0);
        Ok((is_integer, exponent))
    }

    fn walk(
        &mut self,
        accum: &mut SchemaAccum,
        path: &str,
        parent: &str,
        parent_is_array: bool,
        depth: usize,
    ) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_JSON_NODES {
            return Err(self.err("too many nodes"));
        }
        accum.total_nodes = accum.total_nodes.saturating_add(1);
        accum.max_depth = accum.max_depth.max(depth);
        self.skip_ws();
        let Some(byte) = self.peek() else {
            return Err(self.err("unexpected end"));
        };
        let note = |accum: &mut SchemaAccum, ty: JsonType| {
            if let Some(acc) = accum.path_mut(path, parent, parent_is_array) {
                acc.type_bits |= ty.bit();
                acc.present = acc.present.saturating_add(1);
            }
        };
        match byte {
            b'{' => {
                note(accum, JsonType::Object);
                accum.objects = accum.objects.saturating_add(1);
                *accum.object_instances.entry(path.to_string()).or_insert(0) += 1;
                self.pos += 1;
                self.skip_ws();
                let mut seen_keys: Vec<String> = Vec::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let (key, key_chars, key_truncated) = self.parse_string()?;
                    if seen_keys.len() < 1_024 {
                        if seen_keys.contains(&key) && !key_truncated {
                            accum.duplicate_keys = accum.duplicate_keys.saturating_add(1);
                        } else {
                            seen_keys.push(key.clone());
                        }
                    }
                    self.expect(b':')?;
                    let child = child_path(path, &key, key_chars, key_truncated);
                    self.walk(accum, &child, path, false, depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(self.err("expected , or } in object")),
                    }
                }
            }
            b'[' => {
                note(accum, JsonType::Array);
                accum.arrays = accum.arrays.saturating_add(1);
                *accum.array_instances.entry(path.to_string()).or_insert(0) += 1;
                self.pos += 1;
                self.skip_ws();
                let mut len = 0usize;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                } else {
                    let elem = format!("{path}[]");
                    loop {
                        self.walk(accum, &elem, path, true, depth + 1)?;
                        len = len.saturating_add(1);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b']') => {
                                self.pos += 1;
                                break;
                            }
                            _ => return Err(self.err("expected , or ] in array")),
                        }
                    }
                }
                if let Some(acc) = accum.path_mut(path, parent, parent_is_array) {
                    acc.array_len_min = Some(acc.array_len_min.map_or(len, |m| m.min(len)));
                    acc.array_len_max = Some(acc.array_len_max.map_or(len, |m| m.max(len)));
                }
                Ok(())
            }
            b'"' => {
                let (prefix, chars, truncated) = self.parse_string()?;
                note(accum, JsonType::String);
                accum.scalars = accum.scalars.saturating_add(1);
                let format = classify_json_string(&prefix, chars, truncated);
                if let Some(acc) = accum.path_mut(path, parent, parent_is_array) {
                    match acc.formats.iter_mut().find(|(f, _)| *f == format) {
                        Some((_, n)) => *n = n.saturating_add(1),
                        None => acc.formats.push((format, 1)),
                    }
                    acc.string_len_min = Some(acc.string_len_min.map_or(chars, |m| m.min(chars)));
                    acc.string_len_max = Some(acc.string_len_max.map_or(chars, |m| m.max(chars)));
                }
                Ok(())
            }
            b't' => {
                self.parse_literal("true")?;
                note(accum, JsonType::Bool);
                accum.scalars = accum.scalars.saturating_add(1);
                Ok(())
            }
            b'f' => {
                self.parse_literal("false")?;
                note(accum, JsonType::Bool);
                accum.scalars = accum.scalars.saturating_add(1);
                Ok(())
            }
            b'n' => {
                self.parse_literal("null")?;
                note(accum, JsonType::Null);
                accum.scalars = accum.scalars.saturating_add(1);
                Ok(())
            }
            b'-' | b'0'..=b'9' => {
                let (is_integer, exponent) = self.parse_number()?;
                note(
                    accum,
                    if is_integer {
                        JsonType::Integer
                    } else {
                        JsonType::Number
                    },
                );
                accum.scalars = accum.scalars.saturating_add(1);
                if let Some(acc) = accum.path_mut(path, parent, parent_is_array) {
                    acc.exponent_min = Some(acc.exponent_min.map_or(exponent, |m| m.min(exponent)));
                    acc.exponent_max = Some(acc.exponent_max.map_or(exponent, |m| m.max(exponent)));
                }
                Ok(())
            }
            _ => Err(self.err("unexpected character")),
        }
    }
}

/// Child key path. Plain identifier-ish keys appear as
/// `.key`; anything else (long, control-bearing,
/// sensitive-looking, or truncated) collapses to `.*` so
/// a hostile or secret-shaped key cannot ride a report.
fn child_path(parent: &str, key: &str, key_chars: usize, truncated: bool) -> String {
    let plain = !truncated
        && key_chars >= 1
        && key_chars <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if plain && !looks_sensitive(key) {
        format!("{parent}.{key}")
    } else {
        format!("{parent}.*")
    }
}

fn classify_json_string(prefix: &str, chars: usize, truncated: bool) -> JsonStringFormat {
    if chars == 0 {
        return JsonStringFormat::Empty;
    }
    if truncated {
        return JsonStringFormat::Plain;
    }
    let s = prefix;
    let digit = |c: char| c.is_ascii_digit();
    let cs: Vec<char> = s.chars().collect();
    if cs.len() == 10
        && cs[4] == '-'
        && cs[7] == '-'
        && cs
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || digit(*c))
    {
        return JsonStringFormat::Date;
    }
    if cs.len() >= 19 && cs.get(10) == Some(&'T') && cs[4] == '-' && cs[7] == '-' && cs[13] == ':' {
        return JsonStringFormat::DateTime;
    }
    if cs.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| cs[i] == '-')
        && cs
            .iter()
            .enumerate()
            .all(|(i, c)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())
    {
        return JsonStringFormat::Uuid;
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return JsonStringFormat::Url;
    }
    if let Some((local, domain)) = s.split_once('@') {
        if !local.is_empty()
            && domain.contains('.')
            && !s.contains(char::is_whitespace)
            && s.matches('@').count() == 1
        {
            return JsonStringFormat::Email;
        }
    }
    if cs.len() >= 8 && cs.iter().all(|c| c.is_ascii_hexdigit()) {
        return JsonStringFormat::Hex;
    }
    if s.parse::<f64>().is_ok()
        && cs
            .iter()
            .all(|c| digit(*c) || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
    {
        return JsonStringFormat::Numeric;
    }
    JsonStringFormat::Plain
}

/// Walk one document into `accum`. Caller has gated the
/// text. On error the accumulator may be partially
/// updated; census callers use a scratch accumulator per
/// entry and merge only on success, so a malformed
/// document never pollutes the merged schema.
fn json_walk_into(accum: &mut SchemaAccum, text: &str) -> Result<usize, String> {
    let mut walker = JsonWalker {
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    walker.walk(accum, "$", "", false, 1)?;
    walker.skip_ws();
    if walker.pos != walker.bytes.len() {
        return Err(walker.err("trailing characters"));
    }
    Ok(walker.nodes)
}

fn merge_schema(dst: &mut SchemaAccum, src: SchemaAccum) {
    dst.total_nodes = dst.total_nodes.saturating_add(src.total_nodes);
    dst.max_depth = dst.max_depth.max(src.max_depth);
    dst.objects = dst.objects.saturating_add(src.objects);
    dst.arrays = dst.arrays.saturating_add(src.arrays);
    dst.scalars = dst.scalars.saturating_add(src.scalars);
    dst.duplicate_keys = dst.duplicate_keys.saturating_add(src.duplicate_keys);
    dst.overflow_paths = dst.overflow_paths.saturating_add(src.overflow_paths);
    for (path, n) in src.object_instances {
        *dst.object_instances.entry(path).or_insert(0) += n;
    }
    for (path, n) in src.array_instances {
        *dst.array_instances.entry(path).or_insert(0) += n;
    }
    for (path, acc) in src.paths {
        match dst.path_mut(&path, &acc.parent_path, acc.parent_is_array) {
            Some(existing) => {
                existing.type_bits |= acc.type_bits;
                existing.present = existing.present.saturating_add(acc.present);
                for (format, n) in acc.formats {
                    match existing.formats.iter_mut().find(|(f, _)| *f == format) {
                        Some((_, m)) => *m = m.saturating_add(n),
                        None => existing.formats.push((format, n)),
                    }
                }
                existing.string_len_min = min_opt(existing.string_len_min, acc.string_len_min);
                existing.string_len_max = max_opt(existing.string_len_max, acc.string_len_max);
                existing.exponent_min = min_opt(existing.exponent_min, acc.exponent_min);
                existing.exponent_max = max_opt(existing.exponent_max, acc.exponent_max);
                existing.array_len_min = min_opt(existing.array_len_min, acc.array_len_min);
                existing.array_len_max = max_opt(existing.array_len_max, acc.array_len_max);
            }
            None => {
                // path_mut already counted the overflow.
            }
        }
    }
}

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}
fn max_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Infer the schema of one JSON document. String values
/// contribute only length and format shape.
pub fn json_schema_text(text: &str, limit: usize) -> Result<JsonSchemaReport, String> {
    check_limit(limit)?;
    check_text(text)?;
    let mut accum = SchemaAccum::default();
    json_walk_into(&mut accum, text)?;
    Ok(accum.finish(1, limit))
}

pub fn json_schema_entry(entry: &Entry, limit: usize) -> Result<JsonSchemaReport, String> {
    check_limit(limit)?;
    check_entry(entry)?;
    let mut accum = SchemaAccum::default();
    json_walk_into(&mut accum, &entry.text)?;
    Ok(accum.finish(1, limit))
}

/// Merge schemas across every non-sensitive entry that
/// parses as one JSON document. Non-JSON and malformed
/// entries are simply not counted.
pub fn json_schema_census_history(
    history: &History,
    limit: usize,
) -> Result<JsonSchemaCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut merged = SchemaAccum::default();
    let mut census = JsonSchemaCensus {
        scanned: entries.len(),
        with_json: 0,
        merged: SchemaAccum::default().finish(0, limit),
        hits: Vec::new(),
    };
    for entry in entries {
        let mut scratch = SchemaAccum::default();
        if let Ok(nodes) = json_walk_into(&mut scratch, &entry.text) {
            census.with_json = census.with_json.saturating_add(1);
            if census.hits.len() < limit {
                census.hits.push(JsonSchemaHit {
                    id: entry.id,
                    nodes,
                    paths: scratch.paths.len(),
                });
            }
            merge_schema(&mut merged, scratch);
        }
    }
    census.merged = merged.finish(census.with_json, limit);
    Ok(census)
}

pub fn json_schema_summary_lines(report: &JsonSchemaReport) -> Vec<String> {
    vec![format!(
        "JSON schema over {} document(s): {} node(s), {} path(s), {} optional, {} type-conflicting, max depth {}.",
        report.documents,
        report.total_nodes,
        report.total_paths,
        report.optional_paths,
        report.conflicting_paths,
        report.max_depth
    )]
}

// ----------------------------------------------------------------
// 4. File-path inventory from prose
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    UnixAbsolute,
    HomeRelative,
    Relative,
    WindowsDrive,
    Unc,
}

impl PathKind {
    pub fn label(self) -> &'static str {
        match self {
            PathKind::UnixAbsolute => "unix-absolute",
            PathKind::HomeRelative => "home-relative",
            PathKind::Relative => "relative",
            PathKind::WindowsDrive => "windows-drive",
            PathKind::Unc => "unc",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PathInfo {
    /// Display path with home user / UNC server masked;
    /// `None` when withheld by the label re-check.
    pub display: Option<String>,
    pub kind: PathKind,
    pub depth: usize,
    pub extension: Option<String>,
    pub is_directory: bool,
    pub hidden_components: usize,
    pub traversal_components: usize,
    pub occurrences: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PathReport {
    pub paths: Vec<PathInfo>,
    pub total_paths: usize,
    pub total_occurrences: usize,
    pub unix_absolute: usize,
    pub home_relative: usize,
    pub relative: usize,
    pub windows_drive: usize,
    pub unc: usize,
    pub directories: usize,
    pub with_traversal: usize,
    pub max_depth: usize,
    /// (extension, count), most common first.
    pub extensions: Vec<(String, usize)>,
    /// Shared leading components of the unix-absolute
    /// paths (masked), when at least two share one.
    pub common_prefix: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PathHit {
    pub id: u64,
    pub paths: usize,
    pub with_traversal: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PathCensus {
    pub scanned: usize,
    pub with_paths: usize,
    pub total_paths: usize,
    pub with_traversal: usize,
    pub hits: Vec<PathHit>,
}

/// Classify one prose token as a path, if it is one.
/// URLs, dates and fractions are rejected; a bare
/// relative token needs a separator plus an extension or
/// a trailing slash, so ordinary prose does not qualify.
fn classify_path_token(token: &str) -> Option<PathKind> {
    if token.len() < 2 || token.len() > 512 || token.contains("://") {
        return None;
    }
    if token.starts_with("\\\\") && token[2..].contains('\\') {
        return Some(PathKind::Unc);
    }
    let bytes = token.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return Some(PathKind::WindowsDrive);
    }
    if token.starts_with("~/") || token == "~" {
        return Some(PathKind::HomeRelative);
    }
    if token.starts_with('/') {
        // Reject date-like and comment-like tokens.
        if token.starts_with("//") {
            return None;
        }
        let rest = &token[1..];
        if rest.is_empty() {
            return None;
        }
        return Some(PathKind::UnixAbsolute);
    }
    if token.starts_with("./") || token.starts_with("../") {
        return Some(PathKind::Relative);
    }
    if token.contains('/') {
        let segments: Vec<&str> = token.split('/').collect();
        // Dates (2026/12/19) and fractions (3/4) are not
        // paths: all-numeric segments reject the token.
        if segments
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        let last = segments.last().copied().unwrap_or("");
        let has_extension = last
            .rsplit_once('.')
            .map(|(stem, ext)| {
                !stem.is_empty()
                    && (1..=16).contains(&ext.len())
                    && ext.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .unwrap_or(false);
        if has_extension || token.ends_with('/') {
            return Some(PathKind::Relative);
        }
    }
    if token.contains('\\') && token.split('\\').count() >= 3 {
        return Some(PathKind::Relative);
    }
    None
}

fn path_extension(token: &str) -> Option<String> {
    let last = token
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    let (stem, ext) = last.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() || ext.len() > 16 {
        return None;
    }
    if !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Internal parse; caller has gated the text.
fn path_report_unchecked(text: &str) -> PathReport {
    // Dedupe by masked display form so the same path
    // under different home users counts once and the raw
    // user component is never retained as a map key
    // beyond this call.
    let mut by_display: HashMap<String, PathInfo> = HashMap::new();
    let mut total_occurrences = 0usize;
    let mut tokens_seen = 0usize;
    for raw in text.split_whitespace() {
        tokens_seen = tokens_seen.saturating_add(1);
        if tokens_seen > 16_384 {
            break;
        }
        let token = raw.trim_matches(|c| {
            matches!(
                c,
                '"' | '\''
                    | '`'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | ','
                    | ';'
                    | ':'
                    | '!'
                    | '?'
            )
        });
        // A sentence-final period is not part of the path
        // unless it is the whole final component.
        let token = token.strip_suffix('.').unwrap_or(token);
        let Some(kind) = classify_path_token(token) else {
            continue;
        };
        total_occurrences = total_occurrences.saturating_add(1);
        let masked = mask_home_user(token);
        if let Some(existing) = by_display.get_mut(&masked) {
            existing.occurrences = existing.occurrences.saturating_add(1);
            continue;
        }
        if by_display.len() >= MAX_PATHS {
            continue;
        }
        let components: Vec<&str> = token
            .split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != "~" && !c.ends_with(':'))
            .collect();
        by_display.insert(
            masked.clone(),
            PathInfo {
                display: safe_label(&masked, 96),
                kind,
                depth: components.len().min(256),
                extension: path_extension(token),
                is_directory: token.ends_with('/') || token.ends_with('\\'),
                hidden_components: components
                    .iter()
                    .filter(|c| c.starts_with('.') && c.len() > 1 && **c != "..")
                    .count(),
                traversal_components: components.iter().filter(|c| **c == "..").count(),
                occurrences: 1,
            },
        );
    }

    let mut paths: Vec<PathInfo> = by_display.into_values().collect();
    paths.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.display.cmp(&b.display))
    });
    let count_kind = |kind: PathKind| paths.iter().filter(|p| p.kind == kind).count();
    let mut ext_counts: HashMap<String, usize> = HashMap::new();
    for path in &paths {
        if let Some(ext) = &path.extension {
            *ext_counts.entry(ext.clone()).or_insert(0) += path.occurrences;
        }
    }
    let mut extensions: Vec<(String, usize)> = ext_counts.into_iter().collect();
    extensions.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    extensions.truncate(64);

    // Common prefix of displayed unix-absolute paths.
    let absolute: Vec<&str> = paths
        .iter()
        .filter(|p| p.kind == PathKind::UnixAbsolute)
        .filter_map(|p| p.display.as_deref())
        .collect();
    let common_prefix = if absolute.len() >= 2 {
        let mut prefix: Vec<&str> = absolute[0].split('/').filter(|c| !c.is_empty()).collect();
        for other in &absolute[1..] {
            let parts: Vec<&str> = other.split('/').filter(|c| !c.is_empty()).collect();
            let mut shared = 0usize;
            while shared < prefix.len() && shared < parts.len() && prefix[shared] == parts[shared] {
                shared += 1;
            }
            prefix.truncate(shared);
            if prefix.is_empty() {
                break;
            }
        }
        if prefix.is_empty() {
            None
        } else {
            safe_label(&format!("/{}", prefix.join("/")), 96)
        }
    } else {
        None
    };

    PathReport {
        total_paths: paths.len(),
        total_occurrences,
        unix_absolute: count_kind(PathKind::UnixAbsolute),
        home_relative: count_kind(PathKind::HomeRelative),
        relative: count_kind(PathKind::Relative),
        windows_drive: count_kind(PathKind::WindowsDrive),
        unc: count_kind(PathKind::Unc),
        directories: paths.iter().filter(|p| p.is_directory).count(),
        with_traversal: paths.iter().filter(|p| p.traversal_components > 0).count(),
        max_depth: paths.iter().map(|p| p.depth).max().unwrap_or(0),
        extensions,
        common_prefix,
        paths,
    }
}

/// Inventory file paths mentioned in prose. Home user
/// components and UNC servers are masked.
pub fn path_report_text(text: &str) -> Result<PathReport, String> {
    check_text(text)?;
    Ok(path_report_unchecked(text))
}

pub fn path_report_entry(entry: &Entry) -> Result<PathReport, String> {
    check_entry(entry)?;
    Ok(path_report_unchecked(&entry.text))
}

pub fn path_census_history(history: &History, limit: usize) -> Result<PathCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = PathCensus {
        scanned: entries.len(),
        with_paths: 0,
        total_paths: 0,
        with_traversal: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        let report = path_report_unchecked(&entry.text);
        if report.total_paths > 0 {
            census.with_paths = census.with_paths.saturating_add(1);
            census.total_paths = census.total_paths.saturating_add(report.total_paths);
            census.with_traversal = census.with_traversal.saturating_add(report.with_traversal);
            if census.hits.len() < limit {
                census.hits.push(PathHit {
                    id: entry.id,
                    paths: report.total_paths,
                    with_traversal: report.with_traversal,
                });
            }
        }
    }
    Ok(census)
}

pub fn path_summary_lines(report: &PathReport) -> Vec<String> {
    if report.total_paths == 0 {
        return vec!["No file paths found.".to_string()];
    }
    vec![format!(
        "{} path(s) ({} absolute, {} home, {} relative, {} windows, {} UNC), max depth {}, {} with traversal.",
        report.total_paths,
        report.unix_absolute,
        report.home_relative,
        report.relative,
        report.windows_drive,
        report.unc,
        report.max_depth,
        report.with_traversal
    )]
}

// ----------------------------------------------------------------
// 5. CSS snippet inventory and selector specificity
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CssFindingKind {
    UnbalancedBraces,
    UnterminatedComment,
    UnterminatedString,
    DuplicateProperty,
    ImportantOveruse,
    UnknownProperty,
    EmptyRule,
    DeepSelector,
    UniversalSelector,
    ImportRule,
    LegacyExpression,
    UrlValue,
}

impl CssFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            CssFindingKind::UnbalancedBraces => "unbalanced braces",
            CssFindingKind::UnterminatedComment => "unterminated comment",
            CssFindingKind::UnterminatedString => "unterminated string",
            CssFindingKind::DuplicateProperty => "duplicate property in a rule",
            CssFindingKind::ImportantOveruse => "!important on over 10% of declarations",
            CssFindingKind::UnknownProperty => "property outside the known set",
            CssFindingKind::EmptyRule => "empty rule",
            CssFindingKind::DeepSelector => "selector with over 4 combinators",
            CssFindingKind::UniversalSelector => "universal selector",
            CssFindingKind::ImportRule => "@import rule",
            CssFindingKind::LegacyExpression => "legacy expression()/behavior",
            CssFindingKind::UrlValue => "url() value (target never reported)",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CssSelectorInfo {
    /// Selector text, re-checked; `None` when withheld.
    pub selector: Option<String>,
    /// (ids, classes/attributes/pseudo-classes,
    /// elements/pseudo-elements).
    pub specificity: (u32, u32, u32),
    pub combinators: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CssReport {
    pub is_css: bool,
    pub rules: usize,
    pub declarations: usize,
    pub selectors: usize,
    pub at_rules: Vec<(String, usize)>,
    pub important_declarations: usize,
    pub custom_properties: usize,
    pub vendor_prefixed: usize,
    /// (property, count), most common first.
    pub properties: Vec<(String, usize)>,
    /// (unit, count) for length-ish values.
    pub units: Vec<(String, usize)>,
    pub color_values: usize,
    pub var_references: usize,
    pub calc_references: usize,
    pub url_references: usize,
    pub max_specificity: (u32, u32, u32),
    /// Highest-specificity selectors, capped.
    pub top_selectors: Vec<CssSelectorInfo>,
    pub findings: Vec<CssFindingKind>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CssHit {
    pub id: u64,
    pub rules: usize,
    pub declarations: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CssCensus {
    pub scanned: usize,
    pub with_css: usize,
    pub total_rules: usize,
    pub hits: Vec<CssHit>,
}

const KNOWN_PROPERTIES: &[&str] = &[
    "align-content",
    "align-items",
    "align-self",
    "animation",
    "background",
    "background-color",
    "background-image",
    "background-position",
    "background-repeat",
    "background-size",
    "border",
    "border-bottom",
    "border-color",
    "border-left",
    "border-radius",
    "border-right",
    "border-style",
    "border-top",
    "border-width",
    "bottom",
    "box-shadow",
    "box-sizing",
    "color",
    "content",
    "cursor",
    "display",
    "flex",
    "flex-direction",
    "flex-grow",
    "flex-shrink",
    "flex-wrap",
    "float",
    "font",
    "font-family",
    "font-size",
    "font-style",
    "font-weight",
    "gap",
    "grid",
    "grid-area",
    "grid-column",
    "grid-row",
    "grid-template-columns",
    "grid-template-rows",
    "height",
    "inset",
    "justify-content",
    "left",
    "letter-spacing",
    "line-height",
    "list-style",
    "margin",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "margin-top",
    "max-height",
    "max-width",
    "min-height",
    "min-width",
    "object-fit",
    "opacity",
    "order",
    "outline",
    "overflow",
    "overflow-x",
    "overflow-y",
    "padding",
    "padding-bottom",
    "padding-left",
    "padding-right",
    "padding-top",
    "pointer-events",
    "position",
    "right",
    "text-align",
    "text-decoration",
    "text-overflow",
    "text-transform",
    "top",
    "transform",
    "transition",
    "user-select",
    "vertical-align",
    "visibility",
    "white-space",
    "width",
    "word-break",
    "z-index",
];
const CSS_UNITS: &[&str] = &[
    "px", "rem", "em", "%", "vh", "vw", "vmin", "vmax", "ch", "ex", "pt", "pc", "cm", "mm", "in",
    "s", "ms", "deg", "fr",
];

fn push_css_finding(findings: &mut Vec<CssFindingKind>, kind: CssFindingKind) {
    if !findings.contains(&kind) && findings.len() < 64 {
        findings.push(kind);
    }
}

/// Strip `/* */` comments outside strings. Returns the
/// cleaned text (bounded by the input cap) plus findings.
fn strip_css_comments(text: &str, findings: &mut Vec<CssFindingKind>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_string: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        if let Some(quote) = in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == quote {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            in_string = Some(c);
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            let mut j = i + 2;
            let mut closed = false;
            while j + 1 < chars.len() {
                if chars[j] == '*' && chars[j + 1] == '/' {
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                out.push(' ');
                i = j + 2;
            } else {
                push_css_finding(findings, CssFindingKind::UnterminatedComment);
                break;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    if in_string.is_some() {
        push_css_finding(findings, CssFindingKind::UnterminatedString);
    }
    out
}

/// Specificity of one selector: count `#id`, `.class` /
/// `[attr]` / `:pseudo-class`, and element /
/// `::pseudo-element` components. `:not/:is/:has` count
/// their argument's components as well as themselves is
/// *not* modelled; the inner selectors are counted where
/// they appear, which is the common approximation.
fn selector_specificity(selector: &str) -> ((u32, u32, u32), usize) {
    let chars: Vec<char> = selector.chars().collect();
    let (mut ids, mut classes, mut elements) = (0u32, 0u32, 0u32);
    let mut combinators = 0usize;
    let mut i = 0usize;
    let mut at_compound_start = true;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '#' => {
                ids = ids.saturating_add(1);
                i += 1;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '-' | '_'))
                {
                    i += 1;
                }
                at_compound_start = false;
            }
            '.' => {
                classes = classes.saturating_add(1);
                i += 1;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '-' | '_'))
                {
                    i += 1;
                }
                at_compound_start = false;
            }
            '[' => {
                classes = classes.saturating_add(1);
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
                at_compound_start = false;
            }
            ':' => {
                if chars.get(i + 1) == Some(&':') {
                    elements = elements.saturating_add(1);
                    i += 2;
                } else {
                    // Legacy single-colon pseudo-elements.
                    let rest: String = chars[i + 1..].iter().take(12).collect();
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
                        .collect();
                    if matches!(
                        name.as_str(),
                        "before" | "after" | "first-line" | "first-letter"
                    ) {
                        elements = elements.saturating_add(1);
                    } else {
                        classes = classes.saturating_add(1);
                    }
                    i += 1;
                }
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '-') {
                    i += 1;
                }
                at_compound_start = false;
            }
            '>' | '+' | '~' => {
                combinators = combinators.saturating_add(1);
                i += 1;
                at_compound_start = true;
            }
            '*' => {
                i += 1;
                at_compound_start = false;
            }
            c if c.is_whitespace() => {
                // Descendant combinator only between
                // compounds, not around explicit ones.
                let mut j = i;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if !at_compound_start
                    && j < chars.len()
                    && !matches!(chars[j], '>' | '+' | '~' | ',')
                {
                    combinators = combinators.saturating_add(1);
                    at_compound_start = true;
                }
                i = j;
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                if at_compound_start {
                    elements = elements.saturating_add(1);
                }
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '-' | '_'))
                {
                    i += 1;
                }
                at_compound_start = false;
            }
            _ => {
                i += 1;
            }
        }
    }
    ((ids, classes, elements), combinators)
}

/// Split a selector prelude on top-level commas.
fn split_selectors(prelude: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for c in prelude.chars() {
        match c {
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth <= 0 => {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    out.push(s);
                }
                cur = String::new();
            }
            _ => cur.push(c),
        }
        if out.len() >= MAX_CSS_SELECTORS {
            break;
        }
    }
    let s = cur.trim().to_string();
    if !s.is_empty() && out.len() < MAX_CSS_SELECTORS {
        out.push(s);
    }
    out
}

#[derive(Default)]
struct CssAccum {
    rules: usize,
    declarations: usize,
    selectors: usize,
    at_rules: HashMap<String, usize>,
    important: usize,
    custom_properties: usize,
    vendor_prefixed: usize,
    properties: HashMap<String, usize>,
    units: HashMap<String, usize>,
    color_values: usize,
    var_references: usize,
    calc_references: usize,
    url_references: usize,
    selector_infos: Vec<CssSelectorInfo>,
}

/// Parse one rule list (top level or inside a grouping
/// at-rule). `depth` caps at-rule nesting. Works on the
/// comment-stripped text; declaration values are inspected
/// for shape only and never retained.
fn parse_css_rules(
    text: &str,
    depth: usize,
    accum: &mut CssAccum,
    findings: &mut Vec<CssFindingKind>,
) {
    if depth > 4 {
        return;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // Prelude up to `{` or `;` at top level.
        let start = i;
        let mut in_string: Option<char> = None;
        let mut paren = 0i32;
        while i < chars.len() {
            let c = chars[i];
            if let Some(quote) = in_string {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == quote {
                    in_string = None;
                }
                i += 1;
                continue;
            }
            match c {
                '"' | '\'' => in_string = Some(c),
                '(' => paren += 1,
                ')' => paren -= 1,
                '{' | ';' if paren <= 0 => break,
                '}' if paren <= 0 => break,
                _ => {}
            }
            i += 1;
        }
        if i >= chars.len() {
            let tail: String = chars[start..].iter().collect();
            if tail.trim().starts_with('@') {
                note_at_rule(&tail, accum, findings);
            } else if !tail.trim().is_empty() && depth == 0 {
                // Trailing garbage with no block: not a
                // rule, but unbalanced if braces appeared.
                if tail.contains('{') || tail.contains('}') {
                    push_css_finding(findings, CssFindingKind::UnbalancedBraces);
                }
            }
            break;
        }
        let prelude: String = chars[start..i].iter().collect();
        let prelude = prelude.trim();
        if chars[i] == ';' {
            if prelude.starts_with('@') {
                note_at_rule(prelude, accum, findings);
            }
            i += 1;
            continue;
        }
        if chars[i] == '}' {
            push_css_finding(findings, CssFindingKind::UnbalancedBraces);
            i += 1;
            continue;
        }
        // chars[i] == '{': find the matching close.
        let block_start = i + 1;
        let mut brace = 1i32;
        let mut j = block_start;
        let mut in_string: Option<char> = None;
        while j < chars.len() && brace > 0 {
            let c = chars[j];
            if let Some(quote) = in_string {
                if c == '\\' {
                    j += 2;
                    continue;
                }
                if c == quote {
                    in_string = None;
                }
                j += 1;
                continue;
            }
            match c {
                '"' | '\'' => in_string = Some(c),
                '{' => brace += 1,
                '}' => brace -= 1,
                _ => {}
            }
            j += 1;
        }
        if brace > 0 {
            push_css_finding(findings, CssFindingKind::UnbalancedBraces);
        }
        let block_end = if brace == 0 { j - 1 } else { chars.len() };
        let block: String = chars[block_start..block_end].iter().collect();
        i = j;

        if prelude.starts_with('@') {
            note_at_rule(prelude, accum, findings);
            let name = prelude[1..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
                .collect::<String>()
                .to_ascii_lowercase();
            if matches!(name.as_str(), "media" | "supports" | "layer" | "container") {
                parse_css_rules(&block, depth + 1, accum, findings);
            } else {
                // @font-face/@page/@keyframes bodies hold
                // declarations (or keyframe selectors);
                // count declarations without selectors.
                parse_css_declarations(&block, accum, findings);
            }
            continue;
        }
        if accum.rules >= MAX_CSS_RULES {
            continue;
        }
        accum.rules = accum.rules.saturating_add(1);
        for selector in split_selectors(prelude) {
            accum.selectors = accum.selectors.saturating_add(1);
            let (specificity, combinators) = selector_specificity(&selector);
            if combinators > 4 {
                push_css_finding(findings, CssFindingKind::DeepSelector);
            }
            if selector.split_whitespace().any(|part| part == "*") || selector.starts_with('*') {
                push_css_finding(findings, CssFindingKind::UniversalSelector);
            }
            if accum.selector_infos.len() < MAX_CSS_SELECTORS {
                accum.selector_infos.push(CssSelectorInfo {
                    selector: safe_label(&selector, 96),
                    specificity,
                    combinators,
                });
            }
        }
        if block.trim().is_empty() {
            push_css_finding(findings, CssFindingKind::EmptyRule);
        }
        parse_css_declarations(&block, accum, findings);
    }
}

fn note_at_rule(prelude: &str, accum: &mut CssAccum, findings: &mut Vec<CssFindingKind>) {
    let name: String = prelude[1..]
        .chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
        .collect::<String>()
        .to_ascii_lowercase();
    if name.is_empty() || name.len() > 32 {
        return;
    }
    if name == "import" {
        push_css_finding(findings, CssFindingKind::ImportRule);
    }
    *accum.at_rules.entry(name).or_insert(0) += 1;
}

fn parse_css_declarations(block: &str, accum: &mut CssAccum, findings: &mut Vec<CssFindingKind>) {
    // Split on top-level semicolons.
    let mut decls: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut in_string: Option<char> = None;
    let mut chars = block.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(quote) = in_string {
            cur.push(c);
            if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == quote {
                in_string = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => {
                in_string = Some(c);
                cur.push(c);
            }
            '(' => {
                paren += 1;
                cur.push(c);
            }
            ')' => {
                paren -= 1;
                cur.push(c);
            }
            ';' if paren <= 0 => {
                decls.push(std::mem::take(&mut cur));
                if decls.len() >= MAX_CSS_DECLARATIONS {
                    break;
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() && decls.len() < MAX_CSS_DECLARATIONS {
        decls.push(cur);
    }

    let mut seen: Vec<String> = Vec::new();
    for decl in decls {
        let Some((raw_prop, raw_value)) = decl.split_once(':') else {
            continue;
        };
        let prop = raw_prop.trim().to_ascii_lowercase();
        if prop.is_empty()
            || prop.len() > 64
            || !prop.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            continue;
        }
        if accum.declarations >= MAX_CSS_DECLARATIONS {
            break;
        }
        accum.declarations = accum.declarations.saturating_add(1);
        if seen.contains(&prop) {
            push_css_finding(findings, CssFindingKind::DuplicateProperty);
        } else if seen.len() < 512 {
            seen.push(prop.clone());
        }
        let value = raw_value.trim();
        let lower = value.to_ascii_lowercase();
        if lower.contains("!important") {
            accum.important = accum.important.saturating_add(1);
        }
        if prop.starts_with("--") {
            accum.custom_properties = accum.custom_properties.saturating_add(1);
        } else if prop.starts_with("-webkit-")
            || prop.starts_with("-moz-")
            || prop.starts_with("-ms-")
            || prop.starts_with("-o-")
        {
            accum.vendor_prefixed = accum.vendor_prefixed.saturating_add(1);
        } else if !KNOWN_PROPERTIES.contains(&prop.as_str()) {
            push_css_finding(findings, CssFindingKind::UnknownProperty);
        }
        *accum.properties.entry(prop).or_insert(0) += 1;

        // Value shape only; the value is never retained.
        if lower.contains("url(") {
            accum.url_references = accum.url_references.saturating_add(1);
            push_css_finding(findings, CssFindingKind::UrlValue);
        }
        if lower.contains("var(") {
            accum.var_references = accum.var_references.saturating_add(1);
        }
        if lower.contains("calc(") {
            accum.calc_references = accum.calc_references.saturating_add(1);
        }
        if lower.contains("expression(") || lower.contains("behavior") {
            push_css_finding(findings, CssFindingKind::LegacyExpression);
        }
        if value.contains('#')
            || lower.contains("rgb(")
            || lower.contains("rgba(")
            || lower.contains("hsl(")
            || lower.contains("hsla(")
        {
            accum.color_values = accum.color_values.saturating_add(1);
        }
        // Unit census: number immediately followed by a
        // known unit, tokenised coarsely.
        for token in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '%')) {
            if token.is_empty() {
                continue;
            }
            let digits: usize = token
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .count();
            if digits == 0 || digits == token.len() {
                continue;
            }
            let unit = &token[digits..];
            if CSS_UNITS.contains(&unit) {
                *accum.units.entry(unit.to_string()).or_insert(0) += 1;
            }
        }
    }
}

/// Internal parse; caller has gated the text.
fn css_report_unchecked(text: &str) -> CssReport {
    let mut findings: Vec<CssFindingKind> = Vec::new();
    let cleaned = strip_css_comments(text, &mut findings);
    let mut accum = CssAccum::default();
    parse_css_rules(&cleaned, 0, &mut accum, &mut findings);
    if accum.declarations > 0 && accum.important.saturating_mul(10) > accum.declarations {
        push_css_finding(&mut findings, CssFindingKind::ImportantOveruse);
    }
    let mut properties: Vec<(String, usize)> = accum.properties.into_iter().collect();
    properties.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    properties.truncate(64);
    let mut units: Vec<(String, usize)> = accum.units.into_iter().collect();
    units.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut at_rules: Vec<(String, usize)> = accum.at_rules.into_iter().collect();
    at_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let max_specificity = accum
        .selector_infos
        .iter()
        .map(|s| s.specificity)
        .max()
        .unwrap_or((0, 0, 0));
    let mut top_selectors = accum.selector_infos;
    top_selectors.sort_by(|a, b| {
        b.specificity
            .cmp(&a.specificity)
            .then_with(|| a.selector.cmp(&b.selector))
    });
    top_selectors.truncate(16);
    CssReport {
        is_css: accum.rules > 0 || !at_rules.is_empty(),
        rules: accum.rules,
        declarations: accum.declarations,
        selectors: accum.selectors,
        at_rules,
        important_declarations: accum.important,
        custom_properties: accum.custom_properties,
        vendor_prefixed: accum.vendor_prefixed,
        properties,
        units,
        color_values: accum.color_values,
        var_references: accum.var_references,
        calc_references: accum.calc_references,
        url_references: accum.url_references,
        max_specificity,
        top_selectors,
        findings,
    }
}

/// Inventory a CSS snippet. Declaration values contribute
/// only shape counts; url() targets are never reported.
pub fn css_report_text(text: &str) -> Result<CssReport, String> {
    check_text(text)?;
    Ok(css_report_unchecked(text))
}

pub fn css_report_entry(entry: &Entry) -> Result<CssReport, String> {
    check_entry(entry)?;
    Ok(css_report_unchecked(&entry.text))
}

pub fn css_census_history(history: &History, limit: usize) -> Result<CssCensus, String> {
    check_limit(limit)?;
    let entries = gated_entries(history);
    let mut census = CssCensus {
        scanned: entries.len(),
        with_css: 0,
        total_rules: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        let report = css_report_unchecked(&entry.text);
        if report.is_css {
            census.with_css = census.with_css.saturating_add(1);
            census.total_rules = census.total_rules.saturating_add(report.rules);
            if census.hits.len() < limit {
                census.hits.push(CssHit {
                    id: entry.id,
                    rules: report.rules,
                    declarations: report.declarations,
                    finding_count: report.findings.len(),
                });
            }
        }
    }
    Ok(census)
}

pub fn css_summary_lines(report: &CssReport) -> Vec<String> {
    if !report.is_css {
        return vec!["No CSS found.".to_string()];
    }
    let mut lines = vec![format!(
        "{} rule(s), {} declaration(s), max specificity ({}, {}, {}).",
        report.rules,
        report.declarations,
        report.max_specificity.0,
        report.max_specificity.1,
        report.max_specificity.2
    )];
    for finding in &report.findings {
        lines.push(format!("Finding: {}.", finding.label()));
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
        assert!(patch_report_text(SECRET).is_err());
        assert!(http_report_text(SECRET).is_err());
        assert!(json_schema_text(SECRET, 8).is_err());
        assert!(path_report_text(SECRET).is_err());
        assert!(css_report_text(SECRET).is_err());
        let e = secret_entry(1);
        assert!(patch_report_entry(&e).is_err());
        assert!(http_report_entry(&e).is_err());
        assert!(json_schema_entry(&e, 8).is_err());
        assert!(path_report_entry(&e).is_err());
        assert!(css_report_entry(&e).is_err());
    }

    #[test]
    fn census_excludes_sensitive_without_counting() {
        let h = history(vec![
            secret_entry(1),
            entry(2, "see /usr/local/bin/tool and src/main.rs"),
            entry(3, SECRET),
        ]);
        let census = path_census_history(&h, 8).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.with_paths, 1);
        assert_eq!(census.hits.len(), 1);
        assert_eq!(census.hits[0].id, 2);
    }

    #[test]
    fn sensitivity_scan_budget_charges_secret_looking_entries() {
        // Leap-13 regression shape: flag-false
        // secret-looking entries each pay a full scan and
        // are excluded; charging only admitted entries
        // would let the plain tail in after ~4 MiB of
        // uncharged scanning. Here 70 x 64 KiB secret
        // entries exhaust the 4 MiB budget, so the plain
        // tail entry is skipped unscanned, never included
        // unchecked.
        let prefix = "api_key = abc123secret ";
        let secret_text = format!("{prefix}{}", "x".repeat(64 * 1024 - prefix.len()));
        assert_eq!(secret_text.len(), 64 * 1024);
        let mut entries: Vec<Entry> = (0..70)
            .map(|i| {
                let mut e = entry(i, &secret_text);
                e.sensitive = false;
                e
            })
            .collect();
        entries.push(entry(999, "see /usr/local/bin/tool"));
        let census = path_census_history(&history(entries), 8).unwrap();
        assert_eq!(census.scanned, 0);
        assert_eq!(census.with_paths, 0);
        assert!(census.hits.is_empty());
    }

    #[test]
    fn budget_skip_is_not_stop_smaller_entry_still_fits() {
        // One entry just over half the sensitivity budget
        // is admitted; a second same-size entry would
        // exceed it and is skipped, but a later small
        // entry still fits.
        let big = "y".repeat(48 * 1024);
        let mut entries: Vec<Entry> = (0..90).map(|i| entry(i, &big)).collect();
        entries.push(entry(999, "see /usr/local/bin/tool"));
        let census = path_census_history(&history(entries), 8).unwrap();
        assert!(census.scanned < 91);
        assert_eq!(census.with_paths, 1);
        assert_eq!(census.hits[0].id, 999);
    }

    #[test]
    fn oversize_direct_text_refused_not_truncated() {
        let big = "z".repeat(MAX_LEAP18_SCAN_BYTES + 1);
        assert!(patch_report_text(&big).is_err());
        assert!(css_report_text(&big).is_err());
    }

    #[test]
    fn limit_validated() {
        let h = history(vec![]);
        assert!(patch_census_history(&h, 0).is_err());
        assert!(http_census_history(&h, MAX_LEAP18_LISTED + 1).is_err());
        assert!(json_schema_text("{}", 0).is_err());
    }

    // --- Patch ---

    const SAMPLE_PATCH: &str = "\
diff --git a/src/main.rs b/src/main.rs
--- a/src/main.rs
+++ b/src/main.rs
@@ -1,3 +1,4 @@
 fn main() {
-    old();
+    new();
+    extra();
 }
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+hello
diff --git a/old.txt b/renamed.txt
similarity index 90%
rename from old.txt
rename to renamed.txt
";

    #[test]
    fn patch_basic_inventory() {
        let report = patch_report_text(SAMPLE_PATCH).unwrap();
        assert!(report.is_patch);
        assert_eq!(report.total_files, 3);
        assert_eq!(report.total_hunks, 2);
        assert_eq!(report.added_lines, 3);
        assert_eq!(report.removed_lines, 1);
        assert_eq!(report.context_lines, 2);
        assert_eq!(report.renames, 1);
        let renamed = report
            .files
            .iter()
            .find(|f| f.kind == PatchFileKind::Renamed)
            .unwrap();
        assert_eq!(renamed.path.as_deref(), Some("renamed.txt"));
        assert_eq!(renamed.similarity_percent, Some(90));
        let added = report
            .files
            .iter()
            .find(|f| f.kind == PatchFileKind::Added)
            .unwrap();
        assert_eq!(added.path.as_deref(), Some("new.txt"));
        assert!(!patch_summary_lines(&report).is_empty());
    }

    #[test]
    fn patch_line_content_never_reported() {
        let report = patch_report_text(SAMPLE_PATCH).unwrap();
        let debug = format!("{report:?}");
        assert!(!debug.contains("extra()"));
        assert!(!debug.contains("hello"));
    }

    #[test]
    fn patch_hunk_mismatch_and_malformed_header() {
        let bad = "\
diff --git a/x b/x
--- a/x
+++ b/x
@@ -1,5 +1,5 @@
 only
-one
+two
";
        let report = patch_report_text(bad).unwrap();
        assert!(report
            .findings
            .contains(&PatchFindingKind::HunkCountMismatch));
        let malformed = "diff --git a/x b/x\n@@ nonsense @@\n+hi\n";
        let report = patch_report_text(malformed).unwrap();
        assert!(report
            .findings
            .contains(&PatchFindingKind::MalformedHunkHeader));
    }

    #[test]
    fn patch_traversal_absolute_binary_and_whitespace() {
        let text = "\
diff --git a/../evil b/../evil
--- a/../evil
+++ b/../evil
@@ -1 +1 @@
-  same
+    same
diff --git a/img.png b/img.png
Binary files a/img.png and b/img.png differ
";
        let report = patch_report_text(text).unwrap();
        assert!(report.findings.contains(&PatchFindingKind::TraversalPath));
        assert!(report
            .findings
            .contains(&PatchFindingKind::WhitespaceOnlyChange));
        assert_eq!(report.binary_files, 1);
    }

    #[test]
    fn patch_hostile_hunk_counts_do_not_overflow() {
        let text =
            "diff --git a/x b/x\n@@ -1,99999999999999999999 +1,18446744073709551615 @@\n+x\n";
        let report = patch_report_text(text).unwrap();
        assert!(report.max_hunk_lines <= 20_000_000);
        // Multibyte content lines are counted, not sliced.
        let text2 = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-日本語\n+日本語です\n";
        let report2 = patch_report_text(text2).unwrap();
        assert_eq!(report2.added_lines, 1);
        assert_eq!(report2.removed_lines, 1);
    }

    #[test]
    fn patch_plain_multifile_headers_not_body_lines() {
        let text = "--- a/one.txt
+++ b/one.txt
@@ -1 +1 @@
-old
+new
--- a/two.txt
+++ b/two.txt
@@ -1 +1 @@
-old2
+new2
";
        let report = patch_report_text(text).unwrap();
        assert_eq!(report.total_files, 2);
        assert_eq!(report.added_lines, 2);
        assert_eq!(report.removed_lines, 2);
        assert!(!report
            .findings
            .contains(&PatchFindingKind::HunkCountMismatch));
    }

    #[test]
    fn patch_census_counts_only_visible() {
        let h = history(vec![secret_entry(1), entry(2, SAMPLE_PATCH)]);
        let census = patch_census_history(&h, 8).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.with_patch, 1);
        assert_eq!(census.total_files, 3);
    }

    #[test]
    fn non_patch_text_is_empty_report() {
        let report = patch_report_text("just some prose\nwith lines").unwrap();
        assert!(!report.is_patch);
        assert_eq!(report.total_files, 0);
    }

    // --- HTTP ---

    #[test]
    fn http_request_inventory() {
        let text = "GET /api/v1/items?page=2&size=10 HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Accept: application/json\r\n\
                    Cache-Control: no-cache, max-age=60\r\n\r\n";
        let report = http_report_text(text).unwrap();
        assert_eq!(report.kind, HttpMessageKind::Request);
        assert_eq!(report.method.as_deref(), Some("GET"));
        assert!(report.method_is_safe && report.method_is_idempotent);
        assert_eq!(report.target_path_depth, 3);
        assert_eq!(report.target_query_params, 2);
        assert_eq!(report.header_count, 3);
        assert_eq!(report.cache_directives, vec!["max-age", "no-cache"]);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        // Host value never stored.
        assert!(!format!("{report:?}").contains("example.com"));
    }

    #[test]
    fn http_response_security_and_cookie_findings() {
        let text = "HTTP/1.1 302 Found\n\
                    Content-Type: text/html; charset=utf-8\n\
                    Set-Cookie: session=abc; Path=/\n\
                    Content-Length: 5\n\nhello";
        let report = http_report_text(text).unwrap();
        assert_eq!(report.kind, HttpMessageKind::Response);
        assert_eq!(report.status_code, Some(302));
        assert_eq!(report.status_class, 3);
        assert_eq!(report.content_type_essence.as_deref(), Some("text/html"));
        assert!(report
            .findings
            .contains(&HttpFindingKind::RedirectWithoutLocation));
        assert!(report
            .findings
            .contains(&HttpFindingKind::CookieMissingSecure));
        assert!(report
            .findings
            .contains(&HttpFindingKind::CookieMissingHttpOnly));
        assert!(report
            .findings
            .contains(&HttpFindingKind::MissingSecurityHeaders));
        // Cookie value never stored.
        assert!(!format!("{report:?}").contains("session=abc"));
    }

    #[test]
    fn http_credential_header_refuses_whole_input() {
        // A token shape the generic detector does not know
        // still refuses via the credential slot.
        let text = "GET / HTTP/1.1\nHost: example.com\nCookie: session=plainlookingvalue\n\n";
        assert!(http_report_text(text).is_err());
        // Placeholder is fine.
        let ok = "GET / HTTP/1.1\nHost: example.com\nCookie: <redacted>\n\n";
        assert!(http_report_text(ok).is_ok());
        // In a census the entry is excluded, not counted.
        let h = history(vec![entry(1, text), entry(2, ok)]);
        let census = http_census_history(&h, 8).unwrap();
        assert_eq!(census.with_http, 1);
        assert_eq!(census.hits[0].id, 2);
    }

    #[test]
    fn http_framing_findings() {
        let text = "POST /submit HTTP/1.1\n\
                    Content-Length: 100\n\
                    Content-Length: 100\n\
                    Transfer-Encoding: chunked\n\nshort";
        let report = http_report_text(text).unwrap();
        assert!(report.findings.contains(&HttpFindingKind::MissingHost));
        assert!(report
            .findings
            .contains(&HttpFindingKind::ChunkedWithContentLength));
        assert!(report.findings.contains(&HttpFindingKind::DuplicateHeader));
        let conflict = "HTTP/1.1 200 OK\nContent-Length: 5\nContent-Length: 9\n\nhello world";
        let report = http_report_text(conflict).unwrap();
        assert!(report
            .findings
            .contains(&HttpFindingKind::ConflictingContentLength));
        assert!(report
            .findings
            .contains(&HttpFindingKind::ContentLengthMismatch));
    }

    #[test]
    fn http_cors_and_no_body_status() {
        let text = "HTTP/1.1 204 No Content\n\
                    Access-Control-Allow-Origin: *\n\
                    Access-Control-Allow-Credentials: true\n\nbody!";
        let report = http_report_text(text).unwrap();
        assert!(report
            .findings
            .contains(&HttpFindingKind::CorsWildcardWithCredentials));
        assert!(report
            .findings
            .contains(&HttpFindingKind::BodyOnNoBodyStatus));
    }

    #[test]
    fn http_hostile_headers_capped() {
        let mut text = String::from("GET / HTTP/1.1\nHost: example.com\n");
        for i in 0..400 {
            text.push_str(&format!("X-H{i}: v\n"));
        }
        text.push('\n');
        let report = http_report_text(&text).unwrap();
        assert!(report.findings.contains(&HttpFindingKind::TooManyHeaders));
        assert!(report.header_names.len() <= MAX_HTTP_HEADERS);
        // Obs-fold and invalid names are findings, not panics.
        let folded = "GET / HTTP/1.1\nHost: example.com\n folded\nBad Name: x\n\n";
        let report = http_report_text(folded).unwrap();
        assert!(report.findings.contains(&HttpFindingKind::ObsFold));
        assert!(report
            .findings
            .contains(&HttpFindingKind::InvalidHeaderName));
    }

    // --- JSON schema ---

    #[test]
    fn json_schema_basic() {
        let text = r#"{ "name": "ada", "age": 36, "tags": ["a", "bb"], "addr": { "city": "x", "zip": null } }"#;
        let report = json_schema_text(text, 64).unwrap();
        assert_eq!(report.documents, 1);
        assert_eq!(report.objects, 2);
        assert_eq!(report.arrays, 1);
        let age = report.paths.iter().find(|p| p.path == "$.age").unwrap();
        assert_eq!(age.types, vec![JsonType::Integer]);
        assert_eq!(age.number_exponent_min, Some(1));
        let zip = report
            .paths
            .iter()
            .find(|p| p.path == "$.addr.zip")
            .unwrap();
        assert_eq!(zip.types, vec![JsonType::Null]);
        let elem = report.paths.iter().find(|p| p.path == "$.tags[]").unwrap();
        assert_eq!(elem.present, 2);
        assert_eq!(elem.string_len_max, Some(2));
        // Values never retained.
        assert!(!format!("{report:?}").contains("ada"));
    }

    #[test]
    fn json_schema_formats_and_conflicts() {
        let text = r#"[{"id":"550e8400-e29b-41d4-a716-446655440000","when":"2026-12-19","v":1},
                       {"id":"not-a-uuid","v":"two","extra":true}]"#;
        let report = json_schema_text(text, 64).unwrap();
        let id = report.paths.iter().find(|p| p.path == "$[].id").unwrap();
        assert!(id.string_formats.contains(&(JsonStringFormat::Uuid, 1)));
        let v = report.paths.iter().find(|p| p.path == "$[].v").unwrap();
        assert!(v.type_conflict);
        let extra = report.paths.iter().find(|p| p.path == "$[].extra").unwrap();
        assert_eq!(extra.presence_ratio, 0.5);
        assert!(report.optional_paths >= 1);
        assert!(report.conflicting_paths >= 1);
    }

    #[test]
    fn json_schema_census_merges_and_skips_malformed() {
        let h = history(vec![
            secret_entry(1),
            entry(2, r#"{ "a": 1, "b": "x" }"#),
            entry(3, r#"{ "a": "now-string", "c": [1, 2] }"#),
            entry(4, "not json at all"),
            entry(5, r#"{ "a": 2,"#),
        ]);
        let census = json_schema_census_history(&h, 64).unwrap();
        assert_eq!(census.scanned, 4);
        assert_eq!(census.with_json, 2);
        assert_eq!(census.merged.documents, 2);
        let a = census
            .merged
            .paths
            .iter()
            .find(|p| p.path == "$.a")
            .unwrap();
        assert!(a.type_conflict);
        assert_eq!(a.present, 2);
        let b = census
            .merged
            .paths
            .iter()
            .find(|p| p.path == "$.b")
            .unwrap();
        assert_eq!(b.presence_ratio, 0.5);
    }

    #[test]
    fn json_hostile_inputs_refused_not_panicking() {
        // Deep nesting.
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(json_schema_text(&deep, 8).is_err());
        // Truncated / trailing / bad escapes / controls.
        assert!(json_schema_text("{\"a\":", 8).is_err());
        assert!(json_schema_text("{} garbage", 8).is_err());
        assert!(json_schema_text(r#""\u12""#, 8).is_err());
        assert!(json_schema_text("\"a\u{0001}b\"", 8).is_err());
        assert!(json_schema_text("01", 8).is_err());
        assert!(json_schema_text("", 8).is_err());
        // Multibyte keys and values, surrogate pairs.
        let report = json_schema_text(r#"{ "日本": "🎉", "emoji": "\ud83c\udf89" }"#, 8).unwrap();
        assert_eq!(report.total_nodes, 3);
        // Unpaired surrogate degrades, does not panic.
        assert!(json_schema_text(r#""\ud800x""#, 8).is_ok());
        // Huge exponent bucket clamps.
        let report = json_schema_text("[1e999, 1e-999, 0]", 8).unwrap();
        let elem = report.paths.iter().find(|p| p.path == "$[]").unwrap();
        assert!(elem.number_exponent_max.unwrap() <= 308);
    }

    #[test]
    fn json_duplicate_keys_and_weird_keys_collapse() {
        let report = json_schema_text(r#"{ "a": 1, "a": 2, "weird key!": 3 }"#, 8).unwrap();
        assert_eq!(report.duplicate_keys, 1);
        assert!(report.paths.iter().any(|p| p.path == "$.*"));
        assert!(!format!("{report:?}").contains("weird"));
    }

    // --- Paths ---

    #[test]
    fn path_inventory_basic_and_masking() {
        let text = "edit /home/alice/project/src/main.rs and ~/notes/todo.md, \
                    then C:\\Users\\alice\\docs\\report.pdf plus \
                    \\\\fileserver\\share\\team\\plan.txt and ../shared/lib.rs";
        let report = path_report_text(text).unwrap();
        assert_eq!(report.total_paths, 5);
        assert_eq!(report.unix_absolute, 1);
        assert_eq!(report.home_relative, 1);
        assert_eq!(report.windows_drive, 1);
        assert_eq!(report.unc, 1);
        assert_eq!(report.relative, 1);
        assert_eq!(report.with_traversal, 1);
        let debug = format!("{report:?}");
        assert!(!debug.contains("alice"), "{debug}");
        assert!(!debug.contains("fileserver"), "{debug}");
        assert!(report.extensions.contains(&("rs".to_string(), 2)));
    }

    #[test]
    fn path_rejects_urls_dates_and_prose() {
        let text = "see https://example.com/a/b.rs on 2026/12/19 or 3/4 of \
                    the and/or case, ratio a/b testing";
        let report = path_report_text(text).unwrap();
        assert_eq!(report.total_paths, 0, "{:?}", report.paths);
    }

    #[test]
    fn path_dedupe_hidden_and_common_prefix() {
        let text = "/srv/app/.config/settings.toml /srv/app/logs/ \
                    /srv/app/.config/settings.toml";
        let report = path_report_text(text).unwrap();
        assert_eq!(report.total_paths, 2);
        assert_eq!(report.total_occurrences, 3);
        assert_eq!(report.directories, 1);
        assert_eq!(report.common_prefix.as_deref(), Some("/srv/app"));
        let settings = report
            .paths
            .iter()
            .find(|p| p.extension.as_deref() == Some("toml"))
            .unwrap();
        assert_eq!(settings.hidden_components, 1);
        assert_eq!(settings.occurrences, 2);
    }

    #[test]
    fn path_census_visible_only() {
        let h = history(vec![
            secret_entry(1),
            entry(2, "open /etc/hosts and /etc/resolv.conf"),
            entry(3, "no paths here"),
        ]);
        let census = path_census_history(&h, 8).unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.with_paths, 1);
        assert_eq!(census.total_paths, 2);
    }

    // --- CSS ---

    #[test]
    fn css_basic_inventory_and_specificity() {
        let text = "\
            /* theme */\n\
            #header .nav a:hover { color: #fff; margin: 0 auto; padding: 1rem 2rem; }\n\
            .card, .panel > p::first-line { background: var(--bg); width: calc(100% - 2em); }\n\
            @media (max-width: 600px) { .card { display: none; } }\n";
        let report = css_report_text(text).unwrap();
        assert!(report.is_css);
        assert_eq!(report.rules, 3);
        assert_eq!(report.selectors, 4);
        assert_eq!(report.max_specificity, (1, 2, 1));
        assert_eq!(report.var_references, 1);
        assert_eq!(report.calc_references, 1);
        assert_eq!(report.color_values, 1);
        assert!(report.units.contains(&("rem".to_string(), 2)));
        assert!(report.at_rules.contains(&("media".to_string(), 1)));
        assert!(!css_summary_lines(&report).is_empty());
    }

    #[test]
    fn css_findings() {
        let text = "\
            @import url(\"theme.css\");\n\
            * { margin: 0; margin: 1px !important; made-up-prop: 1; }\n\
            .a .b .c .d .e .f { color: red !important; }\n\
            .empty {}\n";
        let report = css_report_text(text).unwrap();
        for kind in [
            CssFindingKind::ImportRule,
            CssFindingKind::UniversalSelector,
            CssFindingKind::DuplicateProperty,
            CssFindingKind::UnknownProperty,
            CssFindingKind::DeepSelector,
            CssFindingKind::EmptyRule,
            CssFindingKind::ImportantOveruse,
        ] {
            assert!(report.findings.contains(&kind), "missing {kind:?}");
        }
        // url() target never reported.
        assert!(!format!("{report:?}").contains("theme.css"));
    }

    #[test]
    fn css_hostile_inputs_do_not_panic() {
        for text in [
            ".a { color: red;",
            ".a } color: red; {",
            "/* unterminated .a { color: red; }",
            ".a { content: \"unterminated; }",
            "@media { @media { @media { @media { @media { .x { top: 0; } } } } } }",
            ".a { width: expression(alert(1)); }",
            "日本語 { 色: 赤; }",
            "",
            "plain prose, no css at all",
        ] {
            let report = css_report_text(text).unwrap();
            let _ = report.rules;
        }
        let report = css_report_text(".a { color: red;").unwrap();
        assert!(report.findings.contains(&CssFindingKind::UnbalancedBraces));
        let report = css_report_text(".a { width: expression(x); }").unwrap();
        assert!(report.findings.contains(&CssFindingKind::LegacyExpression));
    }

    #[test]
    fn css_custom_and_vendor_properties() {
        let text = ":root { --brand: #123456; } .x { -webkit-transform: none; transform: none; }";
        let report = css_report_text(text).unwrap();
        assert_eq!(report.custom_properties, 1);
        assert_eq!(report.vendor_prefixed, 1);
        assert!(!report.findings.contains(&CssFindingKind::UnknownProperty));
    }

    #[test]
    fn css_census_visible_only() {
        let h = history(vec![
            secret_entry(1),
            entry(2, ".a { color: red; }"),
            entry(3, "prose only"),
        ]);
        let census = css_census_history(&h, 8).unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.with_css, 1);
        assert_eq!(census.total_rules, 1);
    }

    #[test]
    fn summaries_for_empty_inputs() {
        assert_eq!(
            patch_summary_lines(&patch_report_text("hi").unwrap()),
            vec!["No unified diff found.".to_string()]
        );
        assert_eq!(
            http_summary_lines(&http_report_text("hi").unwrap()),
            vec!["No HTTP message found.".to_string()]
        );
        assert_eq!(
            path_summary_lines(&path_report_text("hi").unwrap()),
            vec!["No file paths found.".to_string()]
        );
        assert_eq!(
            css_summary_lines(&css_report_text("hi").unwrap()),
            vec!["No CSS found.".to_string()]
        );
    }
}
