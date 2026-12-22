//! Code annotation index (Leap-11): find, parse and triage
//! `TODO` / `FIXME` / `HACK` / `BUG` / `NOTE` / `XXX` markers
//! in a document. Editors surface these as a problems-style
//! list; until now the crate could not compute one.
//!
//! Recognised forms (marker must be a whole word):
//! - `TODO: message`, `FIXME message`
//! - `TODO(owner): message`, `TODO(owner, 2026-01-31): …`
//! - priority: `TODO!!: …` (bang count) or `TODO(p1): …`
//!   (`p0` highest … `p3` lowest; bangs map 3→p0, 2→p1, 1→p2)
//! - owner shorthand: `TODO @ana: …`
//! - due date in the message: `due:2026-01-31`
//!
//! A marker is recorded with whether it sits in a comment
//! (a `//`, `#`, `/*`, `*`, `--`, `<!--`, `;`, `%` or `"`
//! prefix earlier on the line). By default only comment
//! markers count — `TODO` in prose or a string is usually
//! not a task — but callers can ask for all of them. Markers
//! are uppercase by default for the same reason; lowercase
//! matching is opt-in.
//!
//! Dates are validated properly (leap years included) and
//! compared via a civil-date day count, so "overdue" is
//! exact, not string comparison. The caller supplies
//! "today"; this module never reads a clock.
//!
//! Hostile-input rules: scanned bytes and stored annotations
//! are capped (stats stay exact), messages/owners are
//! truncated on char boundaries, and scanning is byte-indexed
//! over ASCII markers so multibyte text cannot panic it.

use std::collections::BTreeMap;

/// Most text one scan examines.
pub const MAX_ANNOTATION_SCAN_BYTES: usize = 1024 * 1024;
/// Most annotations stored (stats still count all).
pub const MAX_ANNOTATIONS: usize = 2_000;
/// Longest stored message, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 512;
/// Longest stored owner name, in bytes.
pub const MAX_OWNER_BYTES: usize = 64;

/// The marker word that was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MarkerKind {
    Todo,
    Fixme,
    Hack,
    Bug,
    Note,
    Xxx,
}

impl MarkerKind {
    pub fn label(self) -> &'static str {
        match self {
            MarkerKind::Todo => "TODO",
            MarkerKind::Fixme => "FIXME",
            MarkerKind::Hack => "HACK",
            MarkerKind::Bug => "BUG",
            MarkerKind::Note => "NOTE",
            MarkerKind::Xxx => "XXX",
        }
    }

    /// Triage weight when no explicit priority is written:
    /// bugs and fixmes outrank todos, notes are informational.
    pub fn default_priority(self) -> u8 {
        match self {
            MarkerKind::Bug | MarkerKind::Fixme => 1,
            MarkerKind::Hack | MarkerKind::Xxx => 2,
            MarkerKind::Todo => 2,
            MarkerKind::Note => 3,
        }
    }

    fn from_word(word: &str) -> Option<MarkerKind> {
        match word {
            "TODO" => Some(MarkerKind::Todo),
            "FIXME" => Some(MarkerKind::Fixme),
            "HACK" => Some(MarkerKind::Hack),
            "BUG" => Some(MarkerKind::Bug),
            "NOTE" => Some(MarkerKind::Note),
            "XXX" => Some(MarkerKind::Xxx),
            _ => None,
        }
    }
}

/// A validated calendar date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    pub fn new(year: i32, month: u32, day: u32) -> Option<Date> {
        // Years outside the ISO format made to_string_iso
        // output Date::parse rejects (proof18).
        if !(0..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
        {
            return None;
        }
        Some(Date { year, month, day })
    }

    /// Parse strict `YYYY-MM-DD`.
    pub fn parse(s: &str) -> Option<Date> {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let num = |from: usize, len: usize| -> Option<i32> {
            let mut v: i32 = 0;
            for &c in &b[from..from + len] {
                if !c.is_ascii_digit() {
                    return None;
                }
                v = v.checked_mul(10)?.checked_add((c - b'0') as i32)?;
            }
            Some(v)
        };
        Date::new(num(0, 4)?, num(5, 2)? as u32, num(8, 2)? as u32)
    }

    /// Days since 1970-01-01 (Howard Hinnant's civil algorithm).
    pub fn to_days(self) -> i64 {
        let y = if self.month <= 2 {
            self.year as i64 - 1
        } else {
            self.year as i64
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = if self.month > 2 {
            self.month as i64 - 3
        } else {
            self.month as i64 + 9
        };
        let doy = (153 * mp + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Signed days from `self` to `other` (positive = other is
    /// later).
    pub fn days_until(self, other: Date) -> i64 {
        other.to_days() - self.to_days()
    }

    pub fn to_string_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// One parsed marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Annotation {
    pub kind: MarkerKind,
    /// 1-based line and char column of the marker word.
    pub line: usize,
    pub col: usize,
    /// Byte offset of the marker word in the document.
    pub start: usize,
    pub message: String,
    pub owner: Option<String>,
    /// 0 (highest) … 3 (lowest); explicit or kind default.
    pub priority: u8,
    pub explicit_priority: bool,
    pub due: Option<Date>,
    pub in_comment: bool,
}

impl Annotation {
    pub fn is_overdue(&self, today: Date) -> bool {
        self.due.is_some_and(|d| d < today)
    }

    /// Days overdue (0 when not overdue / no due date).
    pub fn days_overdue(&self, today: Date) -> i64 {
        match self.due {
            Some(d) if d < today => d.days_until(today),
            _ => 0,
        }
    }
}

/// A marker that looked structured but did not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationDiagnostic {
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnotationOptions {
    /// Only count markers with a comment prefix on the line.
    pub only_comments: bool,
    /// Also match `todo`, `Fixme`, … (default uppercase only).
    pub case_insensitive: bool,
}

impl Default for AnnotationOptions {
    fn default() -> Self {
        AnnotationOptions {
            only_comments: true,
            case_insensitive: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnnotationStats {
    pub total: usize,
    pub todo: usize,
    pub fixme: usize,
    pub hack: usize,
    pub bug: usize,
    pub note: usize,
    pub xxx: usize,
    pub with_owner: usize,
    pub with_due: usize,
    pub diagnostics: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnotationReport {
    pub annotations: Vec<Annotation>,
    pub diagnostics: Vec<AnnotationDiagnostic>,
    pub stats: AnnotationStats,
    pub truncated: bool,
}

impl AnnotationReport {
    pub fn of_kind(&self, kind: MarkerKind) -> Vec<&Annotation> {
        self.annotations.iter().filter(|a| a.kind == kind).collect()
    }

    pub fn by_owner(&self, owner: &str) -> Vec<&Annotation> {
        self.annotations
            .iter()
            .filter(|a| a.owner.as_deref() == Some(owner))
            .collect()
    }

    /// Owner → count, most first (ties alphabetical).
    /// Unowned markers are counted under `None` last.
    pub fn owner_counts(&self) -> Vec<(Option<String>, usize)> {
        let mut counts: BTreeMap<Option<String>, usize> = BTreeMap::new();
        for a in &self.annotations {
            *counts.entry(a.owner.clone()).or_insert(0) += 1;
        }
        let mut out: Vec<(Option<String>, usize)> = counts.into_iter().collect();
        // Unowned last unconditionally (proof15: count-desc
        // was primary, so a mostly-unowned report put None
        // first despite the documented order).
        out.sort_by(|a, b| match (&a.0, &b.0) {
            (Some(x), Some(y)) => b.1.cmp(&a.1).then_with(|| x.cmp(y)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
        out
    }

    /// Triage order: overdue first (most overdue first), then
    /// priority, then due date, then document order.
    pub fn triage(&self, today: Date) -> Vec<&Annotation> {
        let mut out: Vec<&Annotation> = self.annotations.iter().collect();
        out.sort_by(|a, b| {
            b.days_overdue(today)
                .cmp(&a.days_overdue(today))
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| match (a.due, b.due) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.start.cmp(&b.start))
        });
        out
    }

    pub fn overdue(&self, today: Date) -> Vec<&Annotation> {
        self.annotations
            .iter()
            .filter(|a| a.is_overdue(today))
            .collect()
    }
}

fn truncate_bytes(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Earliest byte end of any comment opener in `line`, or
/// `usize::MAX` when none. Computed once per line: testing
/// every marker's whole prefix with nine `contains` scans
/// was quadratic on marker-flood lines.
fn earliest_comment_opener_end(line: &str) -> usize {
    // Multi-char openers count anywhere; single-char openers
    // (# ; % ") must start a token (line start or after
    // whitespace) — `100% TODO` and `don't TODO` are prose,
    // not comments. The apostrophe was never a documented
    // opener at all.
    let mut best = usize::MAX;
    for opener in ["//", "/*", "<!--", "--"] {
        if let Some(at) = line.find(opener) {
            best = best.min(at + opener.len());
        }
    }
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'#' | b';' | b'%' | b'"') && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            best = best.min(i + 1);
            break;
        }
    }
    best
}

/// Does the text before the marker at `start` contain a
/// comment opener (or open a block-comment continuation)?
fn in_comment_prefix(line: &str, start: usize, opener_end: usize) -> bool {
    if opener_end <= start {
        return true;
    }
    // Block-comment continuation lines: leading `*`.
    let t = line[..start].trim_start();
    t.starts_with('*') && !t.starts_with("**")
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Parse the `(owner, p1, 2026-01-31)` group and the message
/// tail after a marker word. `rest` starts just past the word.
fn parse_tail(
    kind: MarkerKind,
    rest: &str,
    line_no: usize,
    diagnostics: &mut Vec<AnnotationDiagnostic>,
) -> (String, Option<String>, u8, bool, Option<Date>) {
    let mut owner: Option<String> = None;
    let mut priority: Option<u8> = None;
    let mut due: Option<Date> = None;
    let mut s = rest;

    // Bang priority: TODO!! / TODO!!!
    let bangs = s.chars().take_while(|&c| c == '!').count();
    if bangs > 0 {
        priority = Some(match bangs {
            1 => 2,
            2 => 1,
            _ => 0,
        });
        s = &s[bangs..];
    }

    // Parenthesised metadata.
    let trimmed = s.trim_start();
    if let Some(inner_and_rest) = trimmed.strip_prefix('(') {
        if let Some(close) = inner_and_rest.find(')') {
            let inner = &inner_and_rest[..close];
            for token in inner.split([',', ';']) {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                let lower = token.to_ascii_lowercase();
                if lower.len() == 2
                    && lower.starts_with('p')
                    && lower[1..].chars().all(|c| c.is_ascii_digit())
                {
                    let p = lower[1..].parse::<u8>().unwrap_or(9);
                    if p <= 3 {
                        priority = Some(p);
                    } else {
                        diagnostics.push(AnnotationDiagnostic {
                            line: line_no,
                            message: format!("{} priority p{p} out of range p0..p3", kind.label()),
                        });
                    }
                } else if let Some(date) = Date::parse(token) {
                    due = Some(date);
                } else if token.len() == 10
                    && token.as_bytes()[4] == b'-'
                    && token.chars().filter(|c| c.is_ascii_digit()).count() == 8
                {
                    diagnostics.push(AnnotationDiagnostic {
                        line: line_no,
                        message: format!("{} due date {token} is not a real date", kind.label()),
                    });
                } else if owner.is_none() {
                    let name = token.strip_prefix('@').unwrap_or(token);
                    if !name.is_empty() {
                        owner = Some(truncate_bytes(name, MAX_OWNER_BYTES));
                    }
                }
            }
            s = &inner_and_rest[close + 1..];
        }
    }

    // @owner shorthand.
    let trimmed = s.trim_start();
    if owner.is_none() {
        if let Some(after_at) = trimmed.strip_prefix('@') {
            let name: &str = after_at
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                owner = Some(truncate_bytes(name, MAX_OWNER_BYTES));
                s = &after_at[name.len()..];
            }
        }
    }

    // Message: strip one leading ':' or '-' separator.
    let mut message = s.trim_start();
    if let Some(stripped) = message
        .strip_prefix(':')
        .or_else(|| message.strip_prefix('-'))
    {
        message = stripped.trim_start();
    }
    // Trailing block/HTML comment closers are not message.
    for closer in ["*/", "-->"] {
        if let Some(stripped) = message.strip_suffix(closer) {
            message = stripped.trim_end();
        }
    }
    let message = message.trim_end();

    // due:YYYY-MM-DD inside the message.
    if due.is_none() {
        if let Some(idx) = message.to_ascii_lowercase().find("due:") {
            let tail = message[idx + 4..].trim_start();
            let candidate: String = tail.chars().take(10).collect();
            if let Some(date) = Date::parse(&candidate) {
                due = Some(date);
            } else if candidate.len() == 10 {
                diagnostics.push(AnnotationDiagnostic {
                    line: line_no,
                    message: format!("{} due: date {candidate} is not a real date", kind.label()),
                });
            }
        }
    }

    (
        truncate_bytes(message, MAX_MESSAGE_BYTES),
        owner,
        priority.unwrap_or_else(|| kind.default_priority()),
        priority.is_some(),
        due,
    )
}

/// Scan `text` for annotation markers.
pub fn scan_annotations(text: &str, options: &AnnotationOptions) -> AnnotationReport {
    let mut report = AnnotationReport::default();
    let scan_len = text.len().min(MAX_ANNOTATION_SCAN_BYTES);
    let mut scan_end = scan_len;
    while scan_end > 0 && !text.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    if scan_end < text.len() {
        report.truncated = true;
    }
    let scanned = &text[..scan_end];

    let mut base = 0usize;
    for (idx, raw_line) in scanned.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_no = idx + 1;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut opener_end: Option<usize> = None;
        while i < bytes.len() {
            if !bytes[i].is_ascii_alphabetic() {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_word_byte(bytes[i]) {
                i += 1;
            }
            // Whole word on the left too: `_TODO` / `1TODO`
            // tokenise starting at the T but are glued.
            if start > 0 && is_word_byte(bytes[start - 1]) {
                continue;
            }
            let word = &line[start..i];
            let kind = if options.case_insensitive {
                MarkerKind::from_word(&word.to_ascii_uppercase())
            } else {
                MarkerKind::from_word(word)
            };
            let Some(kind) = kind else { continue };
            // Whole word already guaranteed by the token scan,
            // but a marker glued to a following '(' or ':' or
            // '!' or whitespace is required so `TODOS:` and
            // identifiers never match (token scan covers that);
            // a bare marker at end of line still counts.
            let opener_end = *opener_end.get_or_insert_with(|| earliest_comment_opener_end(line));
            let in_comment = in_comment_prefix(line, start, opener_end);
            if options.only_comments && !in_comment {
                continue;
            }
            let mut diags = Vec::new();
            let (message, owner, priority, explicit, due) =
                parse_tail(kind, &line[i..], line_no, &mut diags);
            report.stats.diagnostics += diags.len();
            for diag in diags {
                if report.diagnostics.len() < MAX_ANNOTATIONS {
                    report.diagnostics.push(diag);
                } else {
                    report.truncated = true;
                }
            }
            if message.is_empty() {
                report.stats.diagnostics += 1;
                if report.diagnostics.len() < MAX_ANNOTATIONS {
                    report.diagnostics.push(AnnotationDiagnostic {
                        line: line_no,
                        message: format!("{} marker has no message", kind.label()),
                    });
                } else {
                    report.truncated = true;
                }
            }
            report.stats.total += 1;
            match kind {
                MarkerKind::Todo => report.stats.todo += 1,
                MarkerKind::Fixme => report.stats.fixme += 1,
                MarkerKind::Hack => report.stats.hack += 1,
                MarkerKind::Bug => report.stats.bug += 1,
                MarkerKind::Note => report.stats.note += 1,
                MarkerKind::Xxx => report.stats.xxx += 1,
            }
            if owner.is_some() {
                report.stats.with_owner += 1;
            }
            if due.is_some() {
                report.stats.with_due += 1;
            }
            if report.annotations.len() < MAX_ANNOTATIONS {
                report.annotations.push(Annotation {
                    kind,
                    line: line_no,
                    col: line[..start].chars().count() + 1,
                    start: base + start,
                    message,
                    owner,
                    priority,
                    explicit_priority: explicit,
                    due,
                    in_comment,
                });
            } else {
                report.truncated = true;
            }
            // One marker per line is the convention; a second
            // marker word inside the message is prose.
            break;
        }
        base += raw_line.len() + 1;
    }
    report
}

/// Escape message/owner text for Markdown: a TODO message
/// containing `[click](javascript:...)` rendered as a live
/// link in the checklist (proof13). Display-hostile chars
/// are dropped, as in outline/marks.
fn escape_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if crate::unicode_audit::is_display_hostile(c) {
            continue;
        }
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '|' | '~'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Render a triage list as Markdown (capped at `limit` rows).
pub fn render_triage(report: &AnnotationReport, today: Date, limit: usize) -> String {
    let mut out = String::new();
    for a in report.triage(today).into_iter().take(limit) {
        out.push_str(&format!(
            "- [ ] {} (p{}) line {}",
            a.kind.label(),
            a.priority,
            a.line
        ));
        if let Some(owner) = &a.owner {
            out.push_str(&format!(" @{}", escape_markdown(owner)));
        }
        if let Some(due) = a.due {
            out.push_str(&format!(" due {}", due.to_string_iso()));
            let over = a.days_overdue(today);
            if over > 0 {
                out.push_str(&format!(" ({over}d overdue)"));
            }
        }
        if !a.message.is_empty() {
            out.push_str(&format!(": {}", escape_markdown(&a.message)));
        }
        out.push('\n');
    }
    out
}

/// Counts-only one-line summary (safe for audit logs).
pub fn annotation_summary(report: &AnnotationReport) -> String {
    let s = &report.stats;
    format!(
        "{} annotations ({} TODO, {} FIXME, {} BUG, {} HACK, {} NOTE, {} XXX), {} owned, {} dated",
        s.total, s.todo, s.fixme, s.bug, s.hack, s.note, s.xxx, s.with_owner, s.with_due
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> AnnotationReport {
        scan_annotations(text, &AnnotationOptions::default())
    }

    #[test]
    fn basic_markers_in_comments() {
        let text =
            "// TODO: wire this up\nlet x = 1; // FIXME broken\nTODO in prose\n# NOTE: remember\n";
        let r = scan(text);
        assert_eq!(r.stats.total, 3, "prose TODO excluded by default");
        assert_eq!(r.stats.todo, 1);
        assert_eq!(r.stats.fixme, 1);
        assert_eq!(r.stats.note, 1);
        assert_eq!(r.annotations[0].message, "wire this up");
        assert_eq!(r.annotations[0].line, 1);
        assert!(r.annotations.iter().all(|a| a.in_comment));
    }

    #[test]
    fn owner_priority_due_forms() {
        let text = "\
 // TODO(ana, p1, 2026-02-01): ship it
 // FIXME!!: crash on save
 // HACK @bob: workaround
 // BUG(p9): bad priority
 // TODO: later due:2026-03-04 please
";
        let r = scan(text);
        let a = &r.annotations[0];
        assert_eq!(a.owner.as_deref(), Some("ana"));
        assert_eq!(a.priority, 1);
        assert!(a.explicit_priority);
        assert_eq!(a.due, Date::new(2026, 2, 1));
        assert_eq!(r.annotations[1].priority, 1, "two bangs = p1");
        assert_eq!(r.annotations[2].owner.as_deref(), Some("bob"));
        assert_eq!(r.annotations[4].due, Date::new(2026, 3, 4));
        assert_eq!(r.stats.diagnostics, 1, "p9 diagnosed");
        assert_eq!(r.stats.with_owner, 2);
        assert_eq!(r.stats.with_due, 2);
    }

    #[test]
    fn dates_validate_and_compare() {
        assert!(Date::parse("2024-02-29").is_some(), "leap year");
        assert!(Date::parse("2026-02-29").is_none());
        assert!(Date::parse("1900-02-29").is_none(), "century rule");
        assert!(Date::parse("2000-02-29").is_some(), "400 rule");
        assert!(Date::parse("2026-13-01").is_none());
        assert!(Date::parse("2026-1-1").is_none(), "strict width");
        let a = Date::parse("2026-01-01").unwrap();
        let b = Date::parse("2026-01-31").unwrap();
        assert_eq!(a.days_until(b), 30);
        assert_eq!(b.days_until(a), -30);
        assert_eq!(Date::parse("1970-01-01").unwrap().to_days(), 0);
        assert_eq!(a.to_string_iso(), "2026-01-01");
    }

    #[test]
    fn invalid_due_date_diagnosed_not_stored() {
        let r = scan("// TODO(2026-02-30): impossible\n");
        assert_eq!(r.annotations[0].due, None);
        assert_eq!(r.stats.diagnostics, 1);
    }

    #[test]
    fn overdue_and_triage_order() {
        let text = "\
 // TODO(p3, 2027-01-01): future low
 // NOTE: informational
 // FIXME(2026-01-01): long overdue
 // BUG(p0): urgent undated
";
        let r = scan(text);
        let today = Date::parse("2026-06-01").unwrap();
        assert_eq!(r.overdue(today).len(), 1);
        assert_eq!(r.overdue(today)[0].days_overdue(today), 151);
        let order: Vec<MarkerKind> = r.triage(today).iter().map(|a| a.kind).collect();
        assert_eq!(
            order,
            vec![
                MarkerKind::Fixme,
                MarkerKind::Bug,
                MarkerKind::Todo,
                MarkerKind::Note
            ]
        );
        let rendered = render_triage(&r, today, 10);
        assert!(rendered.contains("151d overdue"));
        assert!(rendered.starts_with("- [ ] FIXME"));
    }

    #[test]
    fn owner_counts_and_filters() {
        let text = "// TODO(ana): a\n// TODO(ana): b\n// FIXME(bob): c\n// TODO: d\n";
        let r = scan(text);
        assert_eq!(r.by_owner("ana").len(), 2);
        assert_eq!(r.of_kind(MarkerKind::Todo).len(), 3);
        let counts = r.owner_counts();
        assert_eq!(counts[0], (Some("ana".to_string()), 2));
        assert_eq!(counts.last().unwrap().0, None, "unowned last");
        assert!(annotation_summary(&r).contains("4 annotations"));
    }

    #[test]
    fn case_and_comment_options() {
        let text = "todo: lowercase prose\n// fixme: lowercase comment\n";
        assert_eq!(scan(text).stats.total, 0);
        let r = scan_annotations(
            text,
            &AnnotationOptions {
                only_comments: false,
                case_insensitive: true,
            },
        );
        assert_eq!(r.stats.total, 2);
        assert!(!r.annotations[0].in_comment);
        assert!(r.annotations[1].in_comment);
    }

    #[test]
    fn identifiers_and_second_marker_ignored() {
        let text = "// TODOS: not a marker\nlet TODO_COUNT = 1; // TODO: real TODO: nested\n";
        let r = scan(text);
        assert_eq!(r.stats.total, 1);
        assert_eq!(r.annotations[0].message, "real TODO: nested");
    }

    #[test]
    fn block_and_html_comments() {
        let text = "/* HACK: x */\n * TODO: continuation\n<!-- FIXME: y -->\n-- BUG: sql\n";
        let r = scan(text);
        assert_eq!(r.stats.total, 4);
        assert_eq!(r.annotations[0].message, "x");
        assert_eq!(r.annotations[2].message, "y");
    }

    #[test]
    fn empty_message_diagnosed() {
        let r = scan("// TODO:\n// TODO\n");
        assert_eq!(r.stats.total, 2);
        assert_eq!(r.stats.diagnostics, 2);
    }

    #[test]
    fn hostile_input_caps_and_never_panics() {
        let mut text = String::new();
        for _ in 0..5_000 {
            text.push_str("// TODO: x\n");
        }
        text.push_str("// TODO(\u{1f600}): multibyte \u{0}\n");
        let r = scan(&text);
        assert_eq!(r.stats.total, 5_001);
        assert_eq!(r.annotations.len(), MAX_ANNOTATIONS);
        assert!(r.truncated);
        let _ = scan(&"TODO(".repeat(50_000));
        let _ = scan("");
    }
    #[test]
    fn proof4_marker_flood_bounded_diagnostics() {
        // One long line of prose markers (only_comments default):
        // prefix rescans made this quadratic; diagnostics capped.
        let text = "TODO ".repeat(100_000);
        let r = scan(&text);
        assert_eq!(r.stats.total, 0);
        let text2 = "// TODO\n".repeat(50_000);
        let r2 = scan(&text2);
        assert!(
            r2.diagnostics.len() <= MAX_ANNOTATIONS,
            "{}",
            r2.diagnostics.len()
        );
        assert!(r2.truncated);
        assert_eq!(r2.stats.diagnostics, 50_000);
    }

    #[test]
    fn proof10_only_comments_spoof_and_glued_markers() {
        // Any apostrophe/%/; anywhere before the marker counted
        // as a comment opener, and markers glued to a preceding
        // word byte counted as whole words.
        let text = "don't TODO: x\n100% TODO: x\n// _TODO: x\n// 1TODO: x\n";
        let report = scan_annotations(text, &AnnotationOptions::default());
        assert_eq!(report.stats.total, 0, "{:?}", report.annotations);
        // Real comment markers still count.
        let report = scan_annotations(
            "// TODO: x\ncode(); // FIXME: y\n# NOTE: z\n",
            &AnnotationOptions::default(),
        );
        assert_eq!(report.stats.total, 3);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_triage_escapes_markdown_injection() {
        let report = scan_annotations(
            "// TODO: [click](javascript:alert)\n",
            &AnnotationOptions::default(),
        );
        let rendered = render_triage(&report, Date::new(2026, 1, 1).unwrap(), 10);
        assert!(
            !rendered.contains("](javascript:"),
            "live link injected: {rendered}"
        );
    }
}
