//! Quickfix / problems list model + compiler-output parsing
//! (Leap-7).
//!
//! LSP diagnostics (`lsp.rs`) arrive per document and the GUI
//! has a problems panel, but the cross-file list every editor
//! navigates with F8 / `:cnext` — one ordered, filterable,
//! deduped list of locations with a current position, fed
//! from compiler output as happily as from a language server —
//! was missing as a model. This module is that list plus
//! parsers for the output formats a user actually pastes or a
//! build actually prints:
//!
//! - `path:line:col: severity: message` (gcc/clang/rustc
//!   short form, tsc, eslint unix formatter, ripgrep-style),
//!   including Windows drive letters (`C:\src\a.rs:3:5: …`);
//! - `path(line,col): error TS1234: message` (MSVC / tsc);
//! - rustc long form: `error[E0308]: message` followed by a
//!   ` --> path:line:col` location line (also `warning:` /
//!   `note:` / `help:` headers), with the `= note:` follow-ups
//!   kept out of the list;
//! - Python tracebacks: `File "path", line N, in func`, with
//!   the exception line that ends the traceback as the
//!   message when it can be found in the same block;
//! - ESLint "stylish": a path header line followed by
//!   indented `line:col  severity  message  rule` rows.
//!
//! Lines are stored 0-based (editor convention) and parsed
//! from the 1-based forms tools print. Messages and paths are
//! length-capped, item count is capped, and unparseable lines
//! are counted, never guessed into locations.
//!
//! The list itself supports the navigation contract: stable
//! sort by (path, line, col, severity), exact dedupe,
//! severity/path filtering into a new list, next/previous
//! with wraparound (optionally severity-filtered, which is
//! how "next error" skips warnings), grouping by file for
//! the panel, and edit tracking — when a file is edited,
//! items below the edit shift and items inside a removed
//! span drop, so F8 does not land on stale lines.

/// Cap on items retained in one list / parse.
pub const MAX_ITEMS: usize = 10_000;
/// Cap on a stored message, in chars.
pub const MAX_MESSAGE_CHARS: usize = 512;
/// Cap on a stored path, in chars.
pub const MAX_PATH_CHARS: usize = 1024;
/// Cap on lines scanned by one parse.
pub const MAX_PARSE_LINES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Most severe first in sort order.
    Error,
    Warning,
    Info,
    Hint,
    Note,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
            Severity::Hint => "hint",
            Severity::Note => "note",
        }
    }

    pub fn from_name(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "fatal" | "fatal error" => Some(Severity::Error),
            "warning" | "warn" => Some(Severity::Warning),
            "info" | "information" => Some(Severity::Info),
            "hint" => Some(Severity::Hint),
            "note" | "help" => Some(Severity::Note),
            _ => None,
        }
    }

    /// True when this severity is at least as severe as
    /// `floor` (Error is the most severe).
    pub fn at_least(self, floor: Severity) -> bool {
        self <= floor
    }
}

/// One location in the list. `line`/`col` are 0-based;
/// `end_line`/`end_col` likewise when the source gave a span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickfixItem {
    pub path: String,
    pub line: usize,
    pub col: usize,
    pub end_line: Option<usize>,
    pub end_col: Option<usize>,
    pub severity: Severity,
    pub message: String,
    /// Tool that produced it ("rustc", "eslint", …) when known.
    pub source: Option<String>,
    /// Diagnostic code ("E0308", "TS1234", a lint rule) when known.
    pub code: Option<String>,
}

impl QuickfixItem {
    pub fn new(
        path: impl Into<String>,
        line: usize,
        col: usize,
        severity: Severity,
        message: impl Into<String>,
    ) -> Self {
        QuickfixItem {
            path: truncate_chars(&path.into(), MAX_PATH_CHARS),
            line,
            col,
            end_line: None,
            end_col: None,
            severity,
            message: truncate_chars(&message.into(), MAX_MESSAGE_CHARS),
            source: None,
            code: None,
        }
    }

    /// `path:line:col: severity: message` in the 1-based form
    /// tools print (round-trips through [`parse_output`]).
    pub fn render(&self) -> String {
        // Single line always (proof21): newlines/control
        // chars in a forged path/message rendered extra
        // lines that parse_output read back as new items.
        let clean = |text: &str| -> String {
            text.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        };
        format!(
            "{}:{}:{}: {}: {}",
            clean(&self.path),
            self.line.saturating_add(1),
            self.col.saturating_add(1),
            self.severity.name(),
            clean(&self.message)
        )
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    // Take max+1 chars to decide truncation: counting every
    // char first made each rejected colon-form candidate
    // rescan its whole (possibly huge) prefix.
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max).collect();
    if chars.next().is_none() {
        head
    } else {
        head
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuickfixCounts {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub hints: usize,
    pub notes: usize,
    pub total: usize,
    pub files: usize,
}

impl QuickfixCounts {
    pub fn summary(&self) -> String {
        format!(
            "{} error{}, {} warning{} in {} file{}",
            self.errors,
            if self.errors == 1 { "" } else { "s" },
            self.warnings,
            if self.warnings == 1 { "" } else { "s" },
            self.files,
            if self.files == 1 { "" } else { "s" }
        )
    }
}

/// An ordered quickfix list with a current position.
#[derive(Clone, Debug, Default)]
pub struct QuickfixList {
    pub title: String,
    items: Vec<QuickfixItem>,
    current: Option<usize>,
    /// Items refused because the list was full.
    pub dropped: usize,
}

impl QuickfixList {
    pub fn new(title: impl Into<String>) -> Self {
        QuickfixList {
            title: truncate_chars(&title.into(), 128),
            items: Vec::new(),
            current: None,
            dropped: 0,
        }
    }

    pub fn from_items(title: impl Into<String>, items: Vec<QuickfixItem>) -> Self {
        let mut list = QuickfixList::new(title);
        for item in items {
            list.push(item);
        }
        list
    }

    pub fn items(&self) -> &[QuickfixItem] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn current_index(&self) -> Option<usize> {
        self.current
    }

    pub fn current(&self) -> Option<&QuickfixItem> {
        self.current.and_then(|i| self.items.get(i))
    }

    /// Append one item; false (and counted in `dropped`) when
    /// the list is at [`MAX_ITEMS`].
    pub fn push(&mut self, item: QuickfixItem) -> bool {
        if self.items.len() >= MAX_ITEMS {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.items.push(item);
        true
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.current = None;
        self.dropped = 0;
    }

    /// Stable sort by path, line, column, severity. The
    /// current position follows its item when it can be
    /// identified (same path/line/col/message); otherwise it
    /// resets, rather than pointing at a different problem.
    pub fn sort(&mut self) {
        let current_item = self.current().cloned();
        self.items.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then(a.line.cmp(&b.line))
                .then(a.col.cmp(&b.col))
                .then(a.severity.cmp(&b.severity))
                .then(a.message.cmp(&b.message))
        });
        self.current = current_item.and_then(|item| self.items.iter().position(|i| *i == item));
    }

    /// Remove exact duplicates (same path/line/col/severity/
    /// message), keeping the first. Returns how many went.
    pub fn dedupe(&mut self) -> usize {
        // Hash-indexed: a linear seen-scan is quadratic at
        // MAX_ITEMS, and long common-prefix paths make each
        // comparison long too.
        let before = self.items.len();
        let mut seen: std::collections::HashSet<(&str, usize, usize, Severity, &str)> =
            std::collections::HashSet::with_capacity(self.items.len());
        let mut keep: Vec<bool> = Vec::with_capacity(self.items.len());
        for item in &self.items {
            keep.push(seen.insert((
                item.path.as_str(),
                item.line,
                item.col,
                item.severity,
                item.message.as_str(),
            )));
        }
        // Current follows its item: clamping the index after
        // removals before it pointed at a different problem.
        let old_current = self.current.and_then(|cur| self.items.get(cur).cloned());
        let mut mapping: Vec<Option<usize>> = Vec::with_capacity(self.items.len());
        let mut new_index = 0usize;
        for &k in &keep {
            if k {
                mapping.push(Some(new_index));
                new_index += 1;
            } else {
                mapping.push(None);
            }
        }
        let mut keep = keep.into_iter();
        self.items.retain(|_| keep.next().unwrap_or(false));
        if let Some(cur) = self.current {
            self.current = mapping.get(cur).copied().flatten().or_else(|| {
                old_current
                    .as_ref()
                    .and_then(|item| self.items.iter().position(|i| i == item))
            });
        }
        before - self.items.len()
    }

    pub fn counts(&self) -> QuickfixCounts {
        let mut counts = QuickfixCounts {
            total: self.items.len(),
            ..Default::default()
        };
        let mut files: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for item in &self.items {
            match item.severity {
                Severity::Error => counts.errors += 1,
                Severity::Warning => counts.warnings += 1,
                Severity::Info => counts.infos += 1,
                Severity::Hint => counts.hints += 1,
                Severity::Note => counts.notes += 1,
            }
            files.insert(item.path.as_str());
        }
        counts.files = files.len();
        counts
    }

    /// A new list with only items at least as severe as
    /// `floor` (e.g. `Severity::Warning` keeps errors and
    /// warnings). Order and title are preserved.
    pub fn filtered_severity(&self, floor: Severity) -> QuickfixList {
        let mut out = QuickfixList::from_items(
            self.title.clone(),
            self.items
                .iter()
                .filter(|i| i.severity.at_least(floor))
                .cloned()
                .collect(),
        );
        // A filtered view of a truncated list is still
        // truncated (proof21: dropped reset to 0).
        out.dropped = out.dropped.saturating_add(self.dropped);
        out
    }

    /// A new list with only items whose path contains
    /// `needle` (case-insensitive).
    pub fn filtered_path(&self, needle: &str) -> QuickfixList {
        let needle = needle.to_ascii_lowercase();
        let mut out = QuickfixList::from_items(
            self.title.clone(),
            self.items
                .iter()
                .filter(|i| i.path.to_ascii_lowercase().contains(&needle))
                .cloned()
                .collect(),
        );
        out.dropped = out.dropped.saturating_add(self.dropped);
        out
    }

    /// `(path, count)` groups in first-appearance order, for
    /// the problems panel's file headers.
    pub fn group_by_path(&self) -> Vec<(String, usize)> {
        // Hash index into the first-appearance-ordered
        // groups; a linear find per item is quadratic at
        // MAX_ITEMS with long common-prefix paths.
        let mut groups: Vec<(String, usize)> = Vec::new();
        let mut index: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for item in &self.items {
            match index.get(item.path.as_str()) {
                Some(&i) => groups[i].1 += 1,
                None => {
                    index.insert(item.path.as_str(), groups.len());
                    groups.push((item.path.clone(), 1));
                }
            }
        }
        groups
    }

    /// Move to item `index`; returns it, or `None` (position
    /// unchanged) when out of range.
    pub fn goto(&mut self, index: usize) -> Option<&QuickfixItem> {
        if index < self.items.len() {
            self.current = Some(index);
            self.current()
        } else {
            None
        }
    }

    /// Next item at least as severe as `floor` (`None` = any),
    /// wrapping to the top. From no position, starts at the
    /// first matching item. Returns the new current item.
    pub fn next(&mut self, floor: Option<Severity>) -> Option<&QuickfixItem> {
        self.step(1, floor)
    }

    /// Previous item, wrapping to the bottom.
    pub fn prev(&mut self, floor: Option<Severity>) -> Option<&QuickfixItem> {
        self.step(-1, floor)
    }

    fn step(&mut self, dir: isize, floor: Option<Severity>) -> Option<&QuickfixItem> {
        let n = self.items.len();
        if n == 0 {
            return None;
        }
        let matches = |i: usize| floor.is_none_or(|f| self.items[i].severity.at_least(f));
        let start = match self.current {
            Some(cur) => cur as isize,
            None if dir > 0 => -1,
            None => n as isize,
        };
        for step in 1..=n as isize {
            let idx = (start + dir * step).rem_euclid(n as isize) as usize;
            if matches(idx) {
                self.current = Some(idx);
                return self.current();
            }
        }
        None
    }

    /// Track an edit in `path`: lines `[start_line,
    /// start_line + removed)` were replaced by `inserted`
    /// lines. Items below shift by the delta; items inside a
    /// removed span (when lines actually went away) drop,
    /// since their text is gone. Returns how many dropped.
    pub fn apply_edit(
        &mut self,
        path: &str,
        start_line: usize,
        removed: usize,
        inserted: usize,
    ) -> usize {
        let end = start_line.saturating_add(removed);
        // Saturating shift in usize: casting hostile counts
        // through isize wraps (inserted = usize::MAX moved
        // items backwards instead of saturating).
        let shift = |line: usize| {
            if inserted >= removed {
                line.saturating_add(inserted - removed)
            } else {
                line.saturating_sub(removed - inserted)
            }
        };
        let before = self.items.len();
        let old_current = self.current;
        let mut new_current = None;
        let mut kept: Vec<QuickfixItem> = Vec::with_capacity(self.items.len());
        for (idx, mut item) in std::mem::take(&mut self.items).into_iter().enumerate() {
            if item.path == path {
                if removed > 0 && item.line >= start_line && item.line < end {
                    continue;
                }
                if item.line >= end {
                    item.line = shift(item.line);
                    if let Some(end_line) = item.end_line {
                        if end_line >= end {
                            item.end_line = Some(shift(end_line));
                        }
                    }
                } else if let Some(end_line) = item.end_line {
                    if end_line >= end {
                        // Span starts before the edit but ends
                        // below it: the end moves with the
                        // text below (proof14).
                        item.end_line = Some(shift(end_line));
                    } else if removed > 0 && end_line >= start_line {
                        // Span end inside the removed lines:
                        // clamp to the last replacement line
                        // instead of pointing into shifted text.
                        item.end_line = Some(if inserted > 0 {
                            start_line.saturating_add(inserted - 1)
                        } else {
                            start_line.saturating_sub(1)
                        });
                    }
                }
            }
            if old_current == Some(idx) {
                new_current = Some(kept.len());
            }
            kept.push(item);
        }
        self.items = kept;
        if old_current.is_some() {
            self.current = new_current.or_else(|| self.items.len().checked_sub(1));
        }
        before - self.items.len()
    }

    /// Drop every item for `path` (file closed/deleted).
    pub fn remove_path(&mut self, path: &str) -> usize {
        let before = self.items.len();
        let old_current = self.current;
        let mut new_current = None;
        let mut kept: Vec<QuickfixItem> = Vec::with_capacity(self.items.len());
        for (idx, item) in std::mem::take(&mut self.items).into_iter().enumerate() {
            if item.path == path {
                continue;
            }
            if old_current == Some(idx) {
                new_current = Some(kept.len());
            }
            kept.push(item);
        }
        self.items = kept;
        if old_current.is_some() {
            self.current = new_current.or_else(|| self.items.len().checked_sub(1));
        }
        before - self.items.len()
    }
}

// ------------------------------------------------------------------
// Parsing
// ------------------------------------------------------------------

/// Result of parsing tool output: the items found, how many
/// non-empty lines matched nothing, and whether caps cut the
/// scan short.
#[derive(Clone, Debug, Default)]
pub struct ParseReport {
    pub items: Vec<QuickfixItem>,
    pub unparsed_lines: usize,
    pub truncated: bool,
}

/// Parse compiler/linter/test output in any of the supported
/// formats (mixed formats in one paste are fine). See the
/// module docs for the shapes recognised.
pub fn parse_output(text: &str) -> ParseReport {
    let mut report = ParseReport::default();
    let lines: Vec<&str> = text.lines().take(MAX_PARSE_LINES + 1).collect();
    if lines.len() > MAX_PARSE_LINES {
        report.truncated = true;
    }
    // rustc long form: a pending `error[CODE]: message` header
    // waiting for its ` --> path:line:col` line.
    let mut pending: Option<(Severity, Option<String>, String)> = None;
    // ESLint stylish: current path header.
    let mut eslint_path: Option<String> = None;
    // Python: collected traceback frames; the exception line
    // that follows completes the last frame's message.
    let mut py_frames: Vec<usize> = Vec::new(); // indices into report.items

    let push = |report: &mut ParseReport, item: QuickfixItem| -> Option<usize> {
        if report.items.len() >= MAX_ITEMS {
            report.truncated = true;
            None
        } else {
            report.items.push(item);
            Some(report.items.len() - 1)
        }
    };

    // A pending header only binds to an immediately
    // following location/snippet line (proof24): anything
    // else — blank, another parsed item, prose — clears it
    // (counted unparsed) instead of letting it fabricate an
    // item from some later diagnostic's location.
    macro_rules! clear_pending {
        () => {
            if pending.take().is_some() {
                report.unparsed_lines += 1;
            }
        };
    }

    for raw in lines.iter().take(MAX_PARSE_LINES) {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            // An ESLint block ends at the blank line; rows
            // after it must not attach to the stale header.
            eslint_path = None;
            clear_pending!();
            continue;
        }
        let trimmed = line.trim_start();

        // rustc location line for a pending header (`-->`
        // primary, `:::` secondary span).
        if let Some(rest) = trimmed
            .strip_prefix("-->")
            .or_else(|| trimmed.strip_prefix(":::"))
        {
            if let Some((severity, code, message)) = pending.take() {
                if let Some((path, l, c)) = parse_location(rest.trim()) {
                    let mut item = QuickfixItem::new(path, l, c, severity, message);
                    item.code = code;
                    item.source = Some("rustc".into());
                    push(&mut report, item);
                    continue;
                }
            }
            report.unparsed_lines += 1;
            continue;
        }
        // rustc header: `error[E0308]: msg`, `warning: msg`.
        if let Some((severity, code, message)) = parse_rustc_header(trimmed) {
            if pending.is_some() {
                // Previous header never got its location.
                report.unparsed_lines += 1;
            }
            pending = Some((severity, code, message));
            continue;
        }
        // rustc follow-ups and source snippets are not
        // items. Anchored shapes only (proof24): a bare
        // `contains(" | ")` swallowed valid location lines
        // whose message contains a pipe.
        if is_snippet_line(trimmed) {
            continue;
        }
        // Any other line ends the pending header's window.
        clear_pending!();
        // Python traceback frame.
        if let Some(item) = parse_python_frame(trimmed) {
            if let Some(idx) = push(&mut report, item) {
                py_frames.push(idx);
            }
            continue;
        }
        if trimmed.starts_with("Traceback (most recent call last):") {
            continue;
        }
        // Python exception line completing a traceback:
        // `ValueError: bad input` at column 0 after frames.
        if !py_frames.is_empty() && !line.starts_with([' ', '\t']) {
            if let Some((exc, msg)) = split_exception(trimmed) {
                // Truncate once, then clone the bounded
                // message per frame: formatting the full
                // exception text per frame amplified a huge
                // message by the frame count.
                let message = truncate_chars(
                    &format!("{exc}: {}", truncate_chars(msg, MAX_MESSAGE_CHARS)),
                    MAX_MESSAGE_CHARS,
                );
                for &idx in &py_frames {
                    if let Some(item) = report.items.get_mut(idx) {
                        item.message = message.clone();
                    }
                }
                py_frames.clear();
                continue;
            }
        }
        // ESLint stylish row under a path header.
        if let Some(path) = &eslint_path {
            if line.starts_with([' ', '\t']) {
                if let Some(item) = parse_eslint_row(path, trimmed) {
                    push(&mut report, item);
                    continue;
                }
            }
        }
        // MSVC / tsc: path(line,col): severity CODE: message
        if let Some(item) = parse_msvc(trimmed) {
            eslint_path = None;
            push(&mut report, item);
            continue;
        }
        // The common form: path:line:col: severity: message
        if let Some(item) = parse_colon_form(trimmed) {
            eslint_path = None;
            push(&mut report, item);
            continue;
        }
        // A bare path-looking line may head an ESLint block.
        // Only arm it when it has a file extension and no
        // spaces, so prose does not become a path.
        if !trimmed.contains(char::is_whitespace)
            && trimmed.rsplit('.').next().is_some_and(|ext| {
                !ext.is_empty()
                    && ext.len() <= 10
                    && ext.chars().all(|c| c.is_ascii_alphanumeric())
                    && trimmed.contains('.')
            })
        {
            eslint_path = Some(truncate_chars(trimmed, MAX_PATH_CHARS));
            continue;
        }
        // Any other content ends an ESLint block / Python
        // traceback: later rows/exceptions are not theirs.
        eslint_path = None;
        if !line.starts_with([' ', '\t']) {
            // Indented source lines belong to the traceback;
            // a column-0 line that is not its exception ends it.
            py_frames.clear();
        }
        report.unparsed_lines += 1;
    }
    if pending.is_some() {
        report.unparsed_lines += 1;
    }
    report
}

/// rustc snippet/follow-up line shapes: `| …`, `4 | …`,
/// `= note: …`, `...`. Anchored at the line start so a
/// message containing ` | ` is not mistaken for a snippet.
fn is_snippet_line(trimmed: &str) -> bool {
    if trimmed.starts_with("= ") || trimmed.starts_with('|') || trimmed.starts_with("...") {
        return true;
    }
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && trimmed[digits..].trim_start().starts_with('|')
}

/// `path:line:col` or `path:line` (1-based in, 0-based out).
/// Canonical 1-based position: digits only, no sign, no
/// leading zeros, at least 1. (`a.rs:1:0`, `+1`, `01` were
/// silently repaired to a neighbouring location.)
fn parse_pos(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    let v: usize = s.parse().ok()?;
    (v >= 1).then_some(v)
}

fn parse_location(s: &str) -> Option<(String, usize, usize)> {
    let (path, line, col) = split_path_line_col(s)?;
    Some((path, line, col.unwrap_or(0)))
}

/// Split `path:line[:col]` from the right, tolerating a
/// Windows drive colon in the path. Returns 0-based line/col.
fn split_path_line_col(s: &str) -> Option<(String, usize, Option<usize>)> {
    // Try path:line:col first, then path:line. Iterator
    // form, no Vec (proof25: this runs per `: ` candidate
    // on a long line; collecting allocated per candidate).
    let mut it = s.rsplitn(3, ':');
    let last = it.next().unwrap_or("");
    let mid = it.next();
    let head = it.next();
    if let (Some(mid), Some(head)) = (mid, head) {
        if let (Some(line), Some(col)) = (parse_pos(mid), parse_pos(last)) {
            if !head.is_empty() {
                return Some((
                    truncate_chars(head, MAX_PATH_CHARS),
                    line - 1,
                    Some(col - 1),
                ));
            }
        }
        // A position-shaped but non-canonical middle segment
        // ("a.rs:+1:1", "a.rs:01:1") must not fall back to
        // path="a.rs:+1", line=1.
        if parse_pos(last).is_some()
            && !mid.is_empty()
            && mid
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-'))
        {
            return None;
        }
    }
    if let Some(mid) = mid {
        // path:line, where path may itself contain colons.
        let path = &s[..s.len() - last.len() - 1];
        if let Some(line) = parse_pos(last) {
            if !path.is_empty() {
                return Some((truncate_chars(path, MAX_PATH_CHARS), line - 1, None));
            }
        }
        let _ = mid;
    }
    None
}

fn parse_rustc_header(line: &str) -> Option<(Severity, Option<String>, String)> {
    for (word, severity) in [
        ("error", Severity::Error),
        ("warning", Severity::Warning),
        ("note", Severity::Note),
        ("help", Severity::Note),
    ] {
        if let Some(rest) = line.strip_prefix(word) {
            if let Some(rest) = rest.strip_prefix('[') {
                let (code, rest) = rest.split_once(']')?;
                let message = rest.strip_prefix(':')?.trim();
                if !message.is_empty() && code.len() <= 16 {
                    return Some((severity, Some(code.to_string()), message.to_string()));
                }
            } else if let Some(message) = rest.strip_prefix(':') {
                let message = message.trim();
                // A bare `note: ...` outside a diagnostic is
                // still rustc-shaped; keep it pending — it is
                // dropped if no location follows.
                if !message.is_empty() {
                    return Some((severity, None, message.to_string()));
                }
            }
        }
    }
    None
}

fn parse_python_frame(line: &str) -> Option<QuickfixItem> {
    let rest = line.strip_prefix("File \"")?;
    let (path, rest) = rest.split_once('"')?;
    let rest = rest.strip_prefix(", line ")?;
    let (num, rest) = match rest.split_once(',') {
        Some((n, r)) => (n, Some(r.trim())),
        None => (rest, None),
    };
    let line_no: usize = parse_pos(num.trim())?;
    let func = rest.and_then(|r| r.strip_prefix("in "));
    let message = match func {
        Some(f) => format!("in {}", f.trim()),
        None => "traceback frame".to_string(),
    };
    let mut item = QuickfixItem::new(path, line_no - 1, 0, Severity::Error, message);
    item.source = Some("python".into());
    Some(item)
}

fn split_exception(line: &str) -> Option<(&str, &str)> {
    let (name, msg) = line.split_once(": ")?;
    // Exception names are dotted identifiers ending in
    // Error/Exception/Warning or a known builtin shape; keep
    // it strict so `note: something` in prose is not one.
    let last = name.rsplit('.').next()?;
    let ok = last.ends_with("Error")
        || last.ends_with("Exception")
        || last.ends_with("Warning")
        || matches!(
            last,
            "KeyboardInterrupt" | "SystemExit" | "StopIteration" | "GeneratorExit"
        );
    if ok
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
    {
        Some((name, msg))
    } else {
        None
    }
}

fn parse_eslint_row(path: &str, line: &str) -> Option<QuickfixItem> {
    // `12:5  error  Unexpected var  no-var`
    let mut fields = line
        .splitn(3, char::is_whitespace)
        .filter(|f| !f.is_empty());
    let loc = fields.next()?;
    let (l, c) = loc.split_once(':')?;
    let line_no: usize = parse_pos(l)?;
    let col_no: usize = parse_pos(c)?;
    let rest = line[loc.len()..].trim_start();
    let (sev_word, rest) = rest.split_once(char::is_whitespace)?;
    let severity = Severity::from_name(sev_word)?;
    let rest = rest.trim_start();
    // Trailing rule name: last whitespace-separated token
    // with no spaces, when there is a message before it.
    let (message, code) = match rest.rsplit_once(char::is_whitespace) {
        Some((msg, rule))
            if !msg.trim().is_empty()
                && rule
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '@')) =>
        {
            (msg.trim().to_string(), Some(rule.to_string()))
        }
        _ => (rest.to_string(), None),
    };
    let mut item = QuickfixItem::new(path, line_no - 1, col_no - 1, severity, message);
    item.code = code;
    item.source = Some("eslint".into());
    Some(item)
}

fn parse_msvc(line: &str) -> Option<QuickfixItem> {
    // path(line,col): error C2065: message
    let open = line.find('(')?;
    let close = line[open..].find(')')? + open;
    let path = &line[..open];
    if path.is_empty() || path.contains(char::is_whitespace) && !path.contains('\\') {
        // Paths with spaces exist on Windows; only refuse
        // when it does not look like a path at all.
        if !path.contains(['/', '\\', '.']) {
            return None;
        }
    }
    let inside = &line[open + 1..close];
    let (l, c) = match inside.split_once(',') {
        Some((l, c)) => (parse_pos(l.trim())?, parse_pos(c.trim())?),
        None => (parse_pos(inside.trim())?, 1),
    };
    let rest = line[close + 1..].strip_prefix(':')?.trim_start();
    let (severity, code, message) = parse_severity_prefix(rest)?;
    let mut item = QuickfixItem::new(path, l - 1, c - 1, severity, message.to_string());
    item.code = code;
    Some(item)
}

/// `error C2065: msg` / `error TS1234: msg` / `warning: msg`
/// → (severity, code, message).
fn parse_severity_prefix(s: &str) -> Option<(Severity, Option<String>, &str)> {
    // `error: msg`, `error C2065: msg`, `fatal error: msg` —
    // everything before the first colon is severity (+code).
    let (head, message) = s.split_once(':')?;
    let mut words = head.split_whitespace();
    let first = words.next()?;
    // Two-word severities ("fatal error") first.
    // Allocation-free severity match (proof25: this runs
    // per `: ` candidate on a long line).
    fn severity_of(word: &str) -> Option<Severity> {
        for (name, severity) in [
            ("error", Severity::Error),
            ("err", Severity::Error),
            ("fatal", Severity::Error),
            ("warning", Severity::Warning),
            ("warn", Severity::Warning),
            ("info", Severity::Info),
            ("information", Severity::Info),
            ("hint", Severity::Hint),
            ("note", Severity::Note),
            ("help", Severity::Note),
        ] {
            if word.eq_ignore_ascii_case(name) {
                return Some(severity);
            }
        }
        None
    }
    let second = words.next();
    let (severity, code) = match (first, second) {
        (a, Some(b)) if a.eq_ignore_ascii_case("fatal") && b.eq_ignore_ascii_case("error") => {
            (Severity::Error, words.next())
        }
        (a, b) => (severity_of(a)?, b),
    };
    if words.next().is_some() {
        return None;
    }
    let code = match code {
        Some(code) => {
            if code.len() > 32 {
                return None;
            }
            Some(code.to_string())
        }
        None => None,
    };
    // Borrowed message (proof25): cloning it per candidate
    // made a long line quadratic before location checks.
    Some((severity, code, message.trim()))
}

fn parse_colon_form(line: &str) -> Option<QuickfixItem> {
    // path:line:col: severity: message  |  path:line: severity: message
    // Find `: <severity>:` (or `: <severity> CODE:`) and parse
    // the location before it. Scanning for the severity keeps
    // colons inside the message and Windows paths intact.
    for (idx, _) in line.match_indices(": ") {
        // The location before `: ` must end in a digit
        // (path:line[:col]); checking first keeps a long
        // line of `: error:` repeats linear-cheap
        // (proof25).
        if idx == 0 || !line.as_bytes()[idx - 1].is_ascii_digit() {
            continue;
        }
        let after = &line[idx + 2..];
        if let Some((severity, code, message)) = parse_severity_prefix(after) {
            if message.is_empty() {
                continue;
            }
            if let Some((path, l, c)) = split_path_line_col(&line[..idx]) {
                // A path with spaces and no separator is
                // probably prose (`note: see line: 3: error:`);
                // require a path-ish shape.
                if path.contains(char::is_whitespace) && !path.contains(['/', '\\']) {
                    continue;
                }
                let mut item =
                    QuickfixItem::new(path, l, c.unwrap_or(0), severity, message.to_string());
                item.code = code;
                return Some(item);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, line: usize, sev: Severity, msg: &str) -> QuickfixItem {
        QuickfixItem::new(path, line, 0, sev, msg)
    }

    #[test]
    fn sort_dedupe_counts_groups() {
        let mut list = QuickfixList::from_items(
            "build",
            vec![
                item("b.rs", 4, Severity::Warning, "unused"),
                item("a.rs", 9, Severity::Error, "boom"),
                item("a.rs", 9, Severity::Error, "boom"),
                item("a.rs", 1, Severity::Error, "first"),
            ],
        );
        assert_eq!(list.dedupe(), 1);
        list.sort();
        let order: Vec<(&str, usize)> = list
            .items()
            .iter()
            .map(|i| (i.path.as_str(), i.line))
            .collect();
        assert_eq!(order, vec![("a.rs", 1), ("a.rs", 9), ("b.rs", 4)]);
        let counts = list.counts();
        assert_eq!((counts.errors, counts.warnings, counts.files), (2, 1, 2));
        assert_eq!(counts.summary(), "2 errors, 1 warning in 2 files");
        assert_eq!(
            list.group_by_path(),
            vec![("a.rs".to_string(), 2), ("b.rs".to_string(), 1)]
        );
    }

    #[test]
    fn navigation_wraps_and_filters_severity() {
        let mut list = QuickfixList::from_items(
            "t",
            vec![
                item("a.rs", 0, Severity::Warning, "w1"),
                item("a.rs", 1, Severity::Error, "e1"),
                item("a.rs", 2, Severity::Warning, "w2"),
                item("a.rs", 3, Severity::Error, "e2"),
            ],
        );
        assert_eq!(list.next(None).unwrap().message, "w1");
        assert_eq!(list.next(Some(Severity::Error)).unwrap().message, "e1");
        assert_eq!(list.next(Some(Severity::Error)).unwrap().message, "e2");
        // Wraps.
        assert_eq!(list.next(Some(Severity::Error)).unwrap().message, "e1");
        assert_eq!(list.prev(None).unwrap().message, "w1");
        assert_eq!(list.prev(None).unwrap().message, "e2");
        assert_eq!(list.current_index(), Some(3));
        assert!(list.goto(99).is_none());
        assert_eq!(list.current_index(), Some(3));
    }

    #[test]
    fn empty_list_navigation() {
        let mut list = QuickfixList::new("empty");
        assert!(list.next(None).is_none());
        assert!(list.prev(Some(Severity::Error)).is_none());
        assert!(list.current().is_none());
    }

    #[test]
    fn filters() {
        let list = QuickfixList::from_items(
            "t",
            vec![
                item("src/a.rs", 0, Severity::Error, "e"),
                item("src/b.rs", 0, Severity::Hint, "h"),
                item("test/c.rs", 0, Severity::Warning, "w"),
            ],
        );
        assert_eq!(list.filtered_severity(Severity::Warning).len(), 2);
        assert_eq!(list.filtered_path("SRC/").len(), 2);
        assert_eq!(list.filtered_path("nope").len(), 0);
    }

    #[test]
    fn edit_tracking_shifts_and_drops() {
        let mut list = QuickfixList::from_items(
            "t",
            vec![
                item("a.rs", 1, Severity::Error, "above"),
                item("a.rs", 5, Severity::Error, "inside"),
                item("a.rs", 10, Severity::Error, "below"),
                item("b.rs", 10, Severity::Error, "other file"),
            ],
        );
        // Replace lines 4..7 (3 lines) with 1 line.
        let dropped = list.apply_edit("a.rs", 4, 3, 1);
        assert_eq!(dropped, 1);
        let lines: Vec<(&str, usize)> = list
            .items()
            .iter()
            .map(|i| (i.path.as_str(), i.line))
            .collect();
        assert_eq!(lines, vec![("a.rs", 1), ("a.rs", 8), ("b.rs", 10)]);
        // Pure insertion shifts but drops nothing.
        assert_eq!(list.apply_edit("a.rs", 0, 0, 2), 0);
        assert_eq!(list.items()[0].line, 3);
        assert_eq!(list.remove_path("b.rs"), 1);
    }

    #[test]
    fn parse_gcc_clang_form() {
        let report = parse_output(
            "src/main.c:10:5: error: 'x' undeclared\nsrc/main.c:12: warning: unused variable\n",
        );
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].path, "src/main.c");
        assert_eq!((report.items[0].line, report.items[0].col), (9, 4));
        assert_eq!(report.items[0].severity, Severity::Error);
        assert_eq!(report.items[1].col, 0);
        assert_eq!(report.unparsed_lines, 0);
    }

    #[test]
    fn parse_windows_paths() {
        let report = parse_output("C:\\src\\app.rs:3:5: error: boom\n");
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].path, "C:\\src\\app.rs");
        assert_eq!((report.items[0].line, report.items[0].col), (2, 4));
    }

    #[test]
    fn parse_rustc_long_form() {
        let out = "\
error[E0308]: mismatched types
 --> src/lib.rs:4:9
  |
4 |     let x: u32 = \"hi\";
  |                  ^^^^ expected u32
  |
  = note: expected type `u32`

warning: unused variable: `y`
 --> src/lib.rs:7:9
";
        let report = parse_output(out);
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].code.as_deref(), Some("E0308"));
        assert_eq!(report.items[0].message, "mismatched types");
        assert_eq!((report.items[0].line, report.items[0].col), (3, 8));
        assert_eq!(report.items[0].source.as_deref(), Some("rustc"));
        assert_eq!(report.items[1].severity, Severity::Warning);
    }

    #[test]
    fn parse_msvc_and_tsc() {
        let report = parse_output(
            "src\\app.cpp(42,13): error C2065: 'x': undeclared identifier\nsrc/app.ts(7,3): error TS2304: Cannot find name 'y'.\n",
        );
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].code.as_deref(), Some("C2065"));
        assert_eq!((report.items[0].line, report.items[0].col), (41, 12));
        assert_eq!(report.items[1].code.as_deref(), Some("TS2304"));
    }

    #[test]
    fn parse_python_traceback() {
        let out = "\
Traceback (most recent call last):
  File \"app.py\", line 10, in <module>
    main()
  File \"app.py\", line 4, in main
    raise ValueError('bad')
ValueError: bad
";
        let report = parse_output(out);
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[1].line, 3);
        assert!(report.items.iter().all(|i| i.message == "ValueError: bad"));
    }

    #[test]
    fn parse_eslint_stylish() {
        let out = "\
/home/u/project/src/app.js
  12:5  error    Unexpected var, use let or const  no-var
  20:1  warning  Unexpected console statement      no-console

✖ 2 problems (1 error, 1 warning)
";
        let report = parse_output(out);
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].path, "/home/u/project/src/app.js");
        assert_eq!((report.items[0].line, report.items[0].col), (11, 4));
        assert_eq!(report.items[0].code.as_deref(), Some("no-var"));
        assert_eq!(report.items[1].severity, Severity::Warning);
    }

    #[test]
    fn prose_is_not_a_location() {
        let report = parse_output("hello world\nnote: see the docs: error: handling\n");
        assert_eq!(report.items.len(), 0);
        assert!(report.unparsed_lines >= 1);
    }

    #[test]
    fn render_round_trips() {
        let original = item("src/a.rs", 9, Severity::Error, "boom: really");
        let report = parse_output(&original.render());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].path, "src/a.rs");
        assert_eq!(report.items[0].line, 9);
        assert_eq!(report.items[0].message, "boom: really");
    }

    #[test]
    fn caps_are_enforced() {
        let mut list = QuickfixList::new("t");
        for i in 0..(MAX_ITEMS + 5) {
            list.push(item("a.rs", i, Severity::Info, "x"));
        }
        assert_eq!(list.len(), MAX_ITEMS);
        assert_eq!(list.dropped, 5);
        let long = "x".repeat(5000);
        let it = QuickfixItem::new("a.rs", 0, 0, Severity::Error, long);
        assert_eq!(it.message.chars().count(), MAX_MESSAGE_CHARS);
        // Hostile parse input: huge line numbers, NULs, emoji.
        let report = parse_output("a.rs:99999999999999999999:1: error: x\n🦀:1:1: error: crab\n");
        assert!(report.items.iter().all(|i| i.line < usize::MAX));
    }

    #[test]
    fn severity_names_and_order() {
        assert_eq!(Severity::from_name("warn"), Some(Severity::Warning));
        assert_eq!(Severity::from_name("fatal error"), Some(Severity::Error));
        assert_eq!(Severity::from_name("bogus"), None);
        assert!(Severity::Error.at_least(Severity::Warning));
        assert!(!Severity::Hint.at_least(Severity::Warning));
    }

    #[test]
    fn proof5_apply_edit_extreme_counts_saturate() {
        let mut list = QuickfixList::new("t");
        list.push(QuickfixItem::new("a.rs", 10, 0, Severity::Error, "m"));
        // inserted = usize::MAX used to wrap through isize and
        // move the item backwards instead of saturating.
        list.apply_edit("a.rs", 0, 0, usize::MAX);
        assert_eq!(list.items()[0].line, usize::MAX);
        let mut list = QuickfixList::new("t");
        let mut it = QuickfixItem::new("a.rs", usize::MAX, 0, Severity::Error, "m");
        it.end_line = Some(usize::MAX);
        list.push(it);
        list.apply_edit("a.rs", 0, 5, 0);
        assert_eq!(list.items()[0].line, usize::MAX - 5);
        assert_eq!(list.items()[0].end_line, Some(usize::MAX - 5));
    }

    #[test]
    fn proof5_dedupe_counts_group_stay_correct_at_cap() {
        // Distinct long-common-prefix paths: quadratic scans
        // made this ~50M long string compares.
        let mut list = QuickfixList::new("t");
        for i in 0..MAX_ITEMS {
            list.push(QuickfixItem::new(
                format!("{}/f{i}.rs", "p".repeat(900)),
                i,
                0,
                Severity::Warning,
                "m",
            ));
        }
        assert_eq!(list.counts().files, MAX_ITEMS);
        assert_eq!(list.group_by_path().len(), MAX_ITEMS);
        assert_eq!(list.dedupe(), 0);
        assert_eq!(list.len(), MAX_ITEMS);
    }
    #[test]
    fn proof8_parse_output_colon_and_exception_floods() {
        // Every ": " candidate counted chars over the whole
        // ~700KB prefix before rejection; the Python exception
        // message was formatted+counted per frame.
        let report = parse_output(&"x x:1:1: error ".repeat(200_000));
        assert!(report.items.is_empty(), "{:?}", report.items.first());
        let mut s = "File \"a.py\", line 1, in f\n".repeat(10_000);
        s.push_str("ValueError: ");
        s.push_str(&"x".repeat(700_000));
        let report = parse_output(&s);
        assert!(!report.items.is_empty());
        assert!(report.items[0].message.chars().count() <= MAX_MESSAGE_CHARS);
    }
    #[test]
    fn proof12_parse_rejects_zero_and_noncanonical_positions() {
        let report = parse_output(
            "a.rs:1:0: error: x\na.rs:+1:1: error: y\na.rs:01:1: error: z\nb.rs(0,0): error C1: w\n",
        );
        assert!(report.items.is_empty(), "{:?}", report.items);
        let report = parse_output("/x/app.js\n  0:0  error  msg  rule\n");
        assert!(report.items.is_empty(), "{:?}", report.items);
    }
    #[test]
    fn proof12_current_follows_item_through_removals() {
        let mut list = QuickfixList::from_items(
            "t",
            vec![
                item("a.rs", 0, Severity::Error, "a"),
                item("b.rs", 0, Severity::Error, "b"),
                item("c.rs", 0, Severity::Error, "c"),
                item("d.rs", 0, Severity::Error, "d"),
            ],
        );
        list.goto(2);
        list.remove_path("a.rs");
        assert_eq!(list.current().unwrap().message, "c");
        let mut list = QuickfixList::from_items(
            "t",
            vec![
                item("a.rs", 0, Severity::Error, "x"),
                item("a.rs", 0, Severity::Error, "x"),
                item("a.rs", 1, Severity::Error, "y"),
                item("a.rs", 2, Severity::Error, "z"),
            ],
        );
        list.goto(2);
        list.dedupe();
        assert_eq!(list.current().unwrap().message, "y");
    }
    #[test]
    fn proof12_apply_edit_clamps_span_end_inside_removed() {
        let mut it = item("a.rs", 2, Severity::Error, "span");
        it.end_line = Some(5);
        let mut list = QuickfixList::from_items("t", vec![it]);
        list.apply_edit("a.rs", 4, 3, 1);
        assert_eq!(list.items()[0].line, 2);
        assert_eq!(list.items()[0].end_line, Some(4));
    }
    #[test]
    fn proof12_stale_eslint_header_and_dropped_rustc_header() {
        let report = parse_output("/x/app.js\nprose line here\n  1:1  error  msg  rule\n");
        assert!(report.items.is_empty(), "{:?}", report.items);
        let report = parse_output("error: boom\nwarning: hi\n --> a.rs:1:1\n");
        assert_eq!(report.items.len(), 1);
        assert!(
            report.unparsed_lines >= 1,
            "dropped header counted: {report:?}"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_apply_edit_shifts_span_end_below_edit() {
        let item = QuickfixItem {
            path: "a.rs".into(),
            line: 1,
            col: 1,
            end_line: Some(10),
            end_col: Some(1),
            severity: Severity::Error,
            message: "m".into(),
            source: None,
            code: None,
        };
        let mut list = QuickfixList::from_items("t", vec![item]);
        // Insert 2 lines at line 5, inside the span: the end
        // must move with the text below the edit.
        list.apply_edit("a.rs", 5, 0, 2);
        assert_eq!(list.items()[0].line, 1);
        assert_eq!(list.items()[0].end_line, Some(12));
    }
}
