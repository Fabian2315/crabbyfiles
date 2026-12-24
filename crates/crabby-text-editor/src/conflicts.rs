//! Merge-conflict model (Leap-5): find, inspect and resolve
//! `<<<<<<<` / `=======` / `>>>>>>>` blocks (including diff3
//! `|||||||` base sections) without a GUI.
//!
//! Rules:
//! - Markers are seven or more of the same character at line
//!   start, followed by end-of-line or a space and a label
//!   (git's format; longer runs come from `merge.conflictStyle`
//!   size settings and nested conflicts in other files).
//! - Malformed structure — an unterminated block, a nested
//!   opener, a stray closer, a second separator — is reported,
//!   never guessed at: resolution refuses while any malformed
//!   marker exists, so a half-understood file is never
//!   rewritten. A lone `=======` outside a block is *not*
//!   malformed (Markdown setext headings and ASCII rules use
//!   it); a lone `>>>>>>>`/`|||||||` is.
//! - Resolution is pure text-in/text-out; the `Document`
//!   wrapper makes it one undo step.

use crate::Document;

/// Cap on conflicts collected in one report (the total is
/// still counted).
pub const MAX_CONFLICTS: usize = 4_096;
/// Cap on a marker label's length in chars.
pub const MAX_LABEL_CHARS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictStyle {
    /// `<<<<<<<` ours, `=======`, `>>>>>>>` theirs.
    Merge,
    /// Additionally a `|||||||` base section before `=======`.
    Diff3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// 0-based line of the `<<<<<<<` marker.
    pub start_line: usize,
    /// 0-based line of the `>>>>>>>` marker.
    pub end_line: usize,
    pub style: ConflictStyle,
    pub ours_label: String,
    pub base_label: Option<String>,
    pub theirs_label: String,
    pub ours: Vec<String>,
    pub base: Option<Vec<String>>,
    pub theirs: Vec<String>,
}

impl Conflict {
    /// True when both sides are identical (resolving either
    /// way gives the same text — safe to auto-resolve).
    pub fn sides_identical(&self) -> bool {
        self.ours == self.theirs
    }
    pub fn line_count(&self) -> usize {
        // Fields are pub; a forged inverted range must not
        // underflow.
        self.end_line
            .checked_sub(self.start_line)
            .map_or(0, |n| n.saturating_add(1))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedMarker {
    /// 0-based line of the offending marker.
    pub line: usize,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConflictReport {
    pub conflicts: Vec<Conflict>,
    /// Total conflicts seen, including any past the cap.
    pub total_conflicts: usize,
    pub malformed: Vec<MalformedMarker>,
    pub truncated: bool,
}

impl ConflictReport {
    pub fn is_clean(&self) -> bool {
        !self.truncated && self.total_conflicts == 0 && self.malformed.is_empty()
    }
    pub fn has_malformed(&self) -> bool {
        !self.malformed.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Ours,
    Theirs,
    /// The diff3 base section; an error when absent.
    Base,
    BothOursFirst,
    BothTheirsFirst,
    /// Ours then theirs, dropping exact duplicate lines
    /// (first occurrence wins).
    Union,
}

impl Resolution {
    pub fn from_name(name: &str) -> Option<Resolution> {
        Some(match name {
            "ours" => Resolution::Ours,
            "theirs" => Resolution::Theirs,
            "base" => Resolution::Base,
            "both" | "both_ours_first" => Resolution::BothOursFirst,
            "both_theirs_first" => Resolution::BothTheirsFirst,
            "union" => Resolution::Union,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Resolution::Ours => "ours",
            Resolution::Theirs => "theirs",
            Resolution::Base => "base",
            Resolution::BothOursFirst => "both_ours_first",
            Resolution::BothTheirsFirst => "both_theirs_first",
            Resolution::Union => "union",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Marker {
    Open,
    Base,
    Separator,
    Close,
}

/// `(kind, label, run)` when `line` is a conflict marker.
/// Inside a block, only markers whose run length matches the
/// opening marker are structural; shorter/longer
/// marker-shaped lines are content (merge3 emits a longer
/// run when the content itself contains marker lines).
fn marker(line: &str) -> Option<(Marker, String, usize)> {
    let bytes = line.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    let ch = bytes[0];
    if !matches!(ch, b'<' | b'>' | b'|' | b'=') {
        return None;
    }
    let run = bytes.iter().take_while(|&&b| b == ch).count();
    if run < 7 {
        return None;
    }
    let rest = &line[run..];
    // After the run: end of line, or whitespace + label.
    // `========` inside a block is the separator only with no
    // label; a labelled ======= is prose, not a marker.
    if ch == b'=' {
        return if rest.trim().is_empty() {
            Some((Marker::Separator, String::new(), run))
        } else {
            None
        };
    }
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    let label: String = rest.trim().chars().take(MAX_LABEL_CHARS).collect();
    let kind = match ch {
        b'<' => Marker::Open,
        b'>' => Marker::Close,
        _ => Marker::Base,
    };
    Some((kind, label, run))
}

/// Split into lines without endings, plus a per-line flag
/// for CRLF endings, so resolving preserves the file's
/// original line endings byte-exactly instead of silently
/// converting CRLF to LF everywhere.
fn split_lines(text: &str) -> (Vec<String>, Vec<bool>, bool) {
    if text.is_empty() {
        return (Vec::new(), Vec::new(), false);
    }
    let trailing = text.ends_with('\n');
    let body = if trailing {
        &text[..text.len() - 1]
    } else {
        text
    };
    let mut lines = Vec::new();
    let mut crlf = Vec::new();
    let parts: Vec<&str> = body.split('\n').collect();
    for (i, line) in parts.iter().enumerate() {
        // A lone trailing '\r' with no '\n' is content, not
        // an ending; only terminated lines can be CRLF.
        let terminated = trailing || i + 1 < parts.len();
        match if terminated {
            line.strip_suffix('\r')
        } else {
            None
        } {
            Some(stripped) => {
                lines.push(stripped.to_string());
                crlf.push(true);
            }
            None => {
                lines.push(line.to_string());
                crlf.push(false);
            }
        }
    }
    (lines, crlf, trailing)
}

fn join_lines(lines: &[String], crlf: &[bool], trailing: bool) -> String {
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        out.push_str(line);
        if i + 1 < lines.len() || trailing {
            if crlf.get(i).copied().unwrap_or(false) {
                out.push('\r');
            }
            out.push('\n');
        }
    }
    out
}

fn push_malformed(report: &mut ConflictReport, marker: MalformedMarker) {
    // Cap stored malformed markers like conflicts: a flood
    // of stray closers allocated one entry per line.
    if report.malformed.len() < MAX_CONFLICTS {
        report.malformed.push(marker);
    } else {
        report.truncated = true;
    }
}

/// Scan `text` for conflict blocks and malformed markers.
pub fn conflict_report(text: &str) -> ConflictReport {
    let (lines, _, _) = split_lines(text);
    let mut report = ConflictReport::default();
    #[derive(PartialEq)]
    enum State {
        Outside,
        Ours,
        Base,
        Theirs,
    }
    let mut state = State::Outside;
    let mut open_run = 0usize;
    let mut start_line = 0usize;
    let mut ours_label = String::new();
    let mut base_label: Option<String> = None;
    let mut ours: Vec<String> = Vec::new();
    let mut base: Option<Vec<String>> = None;
    let mut theirs: Vec<String> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let found = marker(line).filter(|(_, _, run)| {
            // Inside a block, non-opening markers must match
            // the opening run length; marker-shaped content of
            // another length is just content.
            state == State::Outside || *run == open_run
        });
        match (&state, &found) {
            (State::Outside, Some((Marker::Open, label, run))) => {
                state = State::Ours;
                open_run = *run;
                start_line = idx;
                ours_label = label.clone();
                base_label = None;
                ours = Vec::new();
                base = None;
                theirs = Vec::new();
            }
            (State::Outside, Some((Marker::Close, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "closing marker with no open conflict",
                    },
                );
            }
            (State::Outside, Some((Marker::Base, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "base marker with no open conflict",
                    },
                );
            }
            (State::Outside, _) => {}
            (State::Ours, Some((Marker::Base, label, _))) => {
                state = State::Base;
                base_label = Some(label.clone());
                base = Some(Vec::new());
            }
            (State::Ours, Some((Marker::Separator, _, _))) => {
                state = State::Theirs;
            }
            (State::Base, Some((Marker::Separator, _, _))) => {
                state = State::Theirs;
            }
            (State::Theirs, Some((Marker::Close, label, _))) => {
                report.total_conflicts += 1;
                if report.conflicts.len() < MAX_CONFLICTS {
                    report.conflicts.push(Conflict {
                        start_line,
                        end_line: idx,
                        style: if base.is_some() {
                            ConflictStyle::Diff3
                        } else {
                            ConflictStyle::Merge
                        },
                        ours_label: std::mem::take(&mut ours_label),
                        base_label: base_label.take(),
                        theirs_label: label.clone(),
                        ours: std::mem::take(&mut ours),
                        base: base.take(),
                        theirs: std::mem::take(&mut theirs),
                    });
                } else {
                    report.truncated = true;
                }
                state = State::Outside;
            }
            (_, Some((Marker::Open, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "nested opening marker inside a conflict",
                    },
                );
                // Keep scanning the outer block; the nested
                // line is content for resolution purposes, but
                // resolution will refuse on the malformed flag.
                match state {
                    State::Ours => ours.push(line.clone()),
                    State::Base => base.as_mut().expect("base state").push(line.clone()),
                    State::Theirs => theirs.push(line.clone()),
                    State::Outside => unreachable!(),
                }
            }
            (State::Ours, Some((Marker::Close, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "closing marker before the ======= separator",
                    },
                );
                ours.push(line.clone());
            }
            (State::Base, Some((Marker::Close, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "closing marker before the ======= separator",
                    },
                );
                base.as_mut().expect("base state").push(line.clone());
            }
            (State::Theirs, Some((Marker::Separator, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "second ======= separator inside a conflict",
                    },
                );
                theirs.push(line.clone());
            }
            (State::Theirs, Some((Marker::Base, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "base marker after the ======= separator",
                    },
                );
                theirs.push(line.clone());
            }
            (State::Base, Some((Marker::Base, _, _))) => {
                push_malformed(
                    &mut report,
                    MalformedMarker {
                        line: idx,
                        reason: "second base marker inside a conflict",
                    },
                );
                base.as_mut().expect("base state").push(line.clone());
            }
            (State::Ours, _) => ours.push(line.clone()),
            (State::Base, _) => base.as_mut().expect("base state").push(line.clone()),
            (State::Theirs, _) => theirs.push(line.clone()),
        }
    }
    if state != State::Outside {
        push_malformed(
            &mut report,
            MalformedMarker {
                line: start_line,
                reason: "conflict opened here is never closed",
            },
        );
    }
    report
}

/// The conflict containing 0-based `line`, if any.
pub fn conflict_at_line(report: &ConflictReport, line: usize) -> Option<&Conflict> {
    report
        .conflicts
        .iter()
        .find(|c| (c.start_line..=c.end_line).contains(&line))
}

/// Start line of the first conflict beginning after `line`
/// (wrapping to the first conflict when `wrap` is set).
pub fn next_conflict_line(report: &ConflictReport, line: usize, wrap: bool) -> Option<usize> {
    report
        .conflicts
        .iter()
        .map(|c| c.start_line)
        .find(|&s| s > line)
        .or_else(|| {
            if wrap {
                report.conflicts.first().map(|c| c.start_line)
            } else {
                None
            }
        })
}

fn resolved_lines(conflict: &Conflict, resolution: Resolution) -> Result<Vec<String>, String> {
    Ok(match resolution {
        Resolution::Ours => conflict.ours.clone(),
        Resolution::Theirs => conflict.theirs.clone(),
        Resolution::Base => conflict
            .base
            .clone()
            .ok_or("conflict has no base section (not diff3 style)")?,
        Resolution::BothOursFirst => [conflict.ours.clone(), conflict.theirs.clone()].concat(),
        Resolution::BothTheirsFirst => [conflict.theirs.clone(), conflict.ours.clone()].concat(),
        Resolution::Union => {
            let mut seen = std::collections::HashSet::new();
            let mut out: Vec<String> = Vec::new();
            for line in conflict.ours.iter().chain(conflict.theirs.iter()) {
                if seen.insert(line.as_str()) {
                    out.push(line.clone());
                }
            }
            out
        }
    })
}

/// Resolve the `index`-th conflict, leaving the rest intact.
pub fn resolve_conflict(
    text: &str,
    index: usize,
    resolution: Resolution,
) -> Result<String, String> {
    let report = conflict_report(text);
    if report.has_malformed() {
        return Err(format!(
            "refusing to resolve: {} malformed conflict marker(s), first at line {} ({})",
            report.malformed.len(),
            report.malformed[0].line + 1,
            report.malformed[0].reason
        ));
    }
    let conflict = report
        .conflicts
        .get(index)
        .ok_or_else(|| format!("no conflict at index {index}"))?;
    let replacement = resolved_lines(conflict, resolution)?;
    let (mut lines, mut crlf, trailing) = split_lines(text);
    let flag = crlf.get(conflict.start_line).copied().unwrap_or(false);
    let flags = vec![flag; replacement.len()];
    lines.splice(conflict.start_line..=conflict.end_line, replacement);
    crlf.splice(conflict.start_line..=conflict.end_line, flags);
    Ok(join_lines(&lines, &crlf, trailing))
}

/// Resolve every conflict the same way. Returns the new text
/// and how many conflicts were resolved (0 = clean input,
/// returned unchanged).
pub fn resolve_all_conflicts(
    text: &str,
    resolution: Resolution,
) -> Result<(String, usize), String> {
    let report = conflict_report(text);
    if report.has_malformed() {
        return Err(format!(
            "refusing to resolve: {} malformed conflict marker(s), first at line {} ({})",
            report.malformed.len(),
            report.malformed[0].line + 1,
            report.malformed[0].reason
        ));
    }
    if report.truncated {
        return Err("too many conflicts to resolve in one pass".into());
    }
    if resolution == Resolution::Base && report.conflicts.iter().any(|c| c.base.is_none()) {
        return Err("some conflicts have no base section (not diff3 style)".into());
    }
    let (lines, crlf, trailing) = split_lines(text);
    // Single rebuild pass: splicing per conflict shifted the
    // whole tail each time (quadratic at the conflict cap).
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut out_crlf: Vec<bool> = Vec::with_capacity(lines.len());
    let mut cursor = 0usize;
    for conflict in &report.conflicts {
        out.extend_from_slice(&lines[cursor..conflict.start_line]);
        out_crlf.extend_from_slice(&crlf[cursor..conflict.start_line]);
        let replacement = resolved_lines(conflict, resolution)?;
        let flag = crlf.get(conflict.start_line).copied().unwrap_or(false);
        out_crlf.extend(std::iter::repeat_n(flag, replacement.len()));
        out.extend(replacement);
        cursor = conflict.end_line + 1;
    }
    out.extend_from_slice(&lines[cursor..]);
    out_crlf.extend_from_slice(&crlf[cursor..]);
    Ok((
        join_lines(&out, &out_crlf, trailing),
        report.conflicts.len(),
    ))
}

impl Document {
    pub fn conflict_report(&self) -> ConflictReport {
        conflict_report(&self.text)
    }

    /// Resolve all conflicts as one undo step. Returns how
    /// many were resolved; malformed markers refuse and
    /// change nothing.
    pub fn resolve_all_conflicts(&mut self, resolution: Resolution) -> Result<usize, String> {
        let (new_text, count) = resolve_all_conflicts(&self.text, resolution)?;
        if count > 0 {
            let cursor = self.cursor.min(new_text.len());
            if self.apply_formatted_text(new_text, cursor, cursor) {
                self.reseed_multi();
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MERGE: &str = "\
before
<<<<<<< HEAD
ours one
ours two
=======
theirs one
>>>>>>> feature-branch
after
";

    const DIFF3: &str = "\
<<<<<<< HEAD
ours
||||||| merged common ancestors
base
=======
theirs
>>>>>>> branch
";

    #[test]
    fn parses_merge_and_diff3() {
        let report = conflict_report(MERGE);
        assert_eq!(report.total_conflicts, 1);
        assert!(report.malformed.is_empty());
        let c = &report.conflicts[0];
        assert_eq!((c.start_line, c.end_line), (1, 6));
        assert_eq!(c.style, ConflictStyle::Merge);
        assert_eq!(c.ours_label, "HEAD");
        assert_eq!(c.theirs_label, "feature-branch");
        assert_eq!(c.ours, vec!["ours one", "ours two"]);
        assert_eq!(c.theirs, vec!["theirs one"]);
        assert!(c.base.is_none());

        let report = conflict_report(DIFF3);
        let c = &report.conflicts[0];
        assert_eq!(c.style, ConflictStyle::Diff3);
        assert_eq!(c.base.as_deref(), Some(&["base".to_string()][..]));
        assert_eq!(c.base_label.as_deref(), Some("merged common ancestors"));
    }

    #[test]
    fn resolutions() {
        assert_eq!(
            resolve_all_conflicts(MERGE, Resolution::Ours).unwrap(),
            ("before\nours one\nours two\nafter\n".to_string(), 1)
        );
        assert_eq!(
            resolve_all_conflicts(MERGE, Resolution::Theirs).unwrap().0,
            "before\ntheirs one\nafter\n"
        );
        assert_eq!(
            resolve_all_conflicts(MERGE, Resolution::BothOursFirst)
                .unwrap()
                .0,
            "before\nours one\nours two\ntheirs one\nafter\n"
        );
        assert_eq!(
            resolve_all_conflicts(DIFF3, Resolution::Base).unwrap().0,
            "base\n"
        );
        // Base on a non-diff3 conflict refuses.
        assert!(resolve_all_conflicts(MERGE, Resolution::Base).is_err());
        // Union dedupes.
        let dup = "<<<<<<<\na\nb\n=======\nb\nc\n>>>>>>>\n";
        assert_eq!(
            resolve_all_conflicts(dup, Resolution::Union).unwrap().0,
            "a\nb\nc\n"
        );
        // Clean text is unchanged with a 0 count.
        assert_eq!(
            resolve_all_conflicts("clean\n", Resolution::Ours).unwrap(),
            ("clean\n".to_string(), 0)
        );
    }

    #[test]
    fn resolve_one_leaves_the_rest() {
        let two = format!("{MERGE}middle\n{MERGE}");
        let out = resolve_conflict(&two, 1, Resolution::Theirs).unwrap();
        let report = conflict_report(&out);
        assert_eq!(report.total_conflicts, 1);
        assert!(out.contains("theirs one\nafter"));
        assert!(resolve_conflict(&two, 2, Resolution::Ours).is_err());
    }

    #[test]
    fn malformed_markers_report_and_refuse() {
        for (text, needle) in [
            ("<<<<<<< HEAD\nnever closed\n", "never closed"),
            (">>>>>>> stray\n", "no open conflict"),
            ("||||||| stray\n", "no open conflict"),
            ("<<<<<<<\na\n<<<<<<<\nb\n=======\nc\n>>>>>>>\n", "nested"),
            ("<<<<<<<\na\n>>>>>>>\n", "before the ======="),
            (
                "<<<<<<<\na\n=======\nb\n=======\nc\n>>>>>>>\n",
                "second =======",
            ),
        ] {
            let report = conflict_report(text);
            assert!(
                report.malformed.iter().any(|m| m.reason.contains(needle)),
                "{text:?} -> {:?}",
                report.malformed
            );
            assert!(resolve_all_conflicts(text, Resolution::Ours).is_err());
        }
        // A lone ======= is Markdown, not malformed.
        let report = conflict_report("Title\n=======\n\nbody\n");
        assert!(report.is_clean());
        // Six markers are not markers; labelled ======= neither.
        assert!(conflict_report("<<<<<<\nx\n======\ny\n>>>>>>\n").is_clean());
        assert!(conflict_report("======= not a separator\n").is_clean());
        // Longer runs are markers (conflict marker size).
        let report = conflict_report("<<<<<<<<<< HEAD\na\n==========\nb\n>>>>>>>>>> x\n");
        assert_eq!(report.total_conflicts, 1);
    }

    #[test]
    fn navigation_and_identical_sides() {
        let text = format!("{MERGE}x\n{MERGE}");
        let report = conflict_report(&text);
        assert_eq!(next_conflict_line(&report, 0, false), Some(1));
        assert_eq!(next_conflict_line(&report, 1, false), Some(10));
        assert_eq!(next_conflict_line(&report, 10, false), None);
        assert_eq!(next_conflict_line(&report, 10, true), Some(1));
        assert!(conflict_at_line(&report, 3).is_some());
        assert!(conflict_at_line(&report, 8).is_none());
        let same = conflict_report("<<<<<<<\nsame\n=======\nsame\n>>>>>>>\n");
        assert!(same.conflicts[0].sides_identical());
    }

    #[test]
    fn no_trailing_newline_and_crlf() {
        let out = resolve_all_conflicts("<<<<<<<\na\n=======\nb\n>>>>>>>", Resolution::Theirs)
            .unwrap()
            .0;
        assert_eq!(out, "b");
        let report = conflict_report("<<<<<<< HEAD\r\na\r\n=======\r\nb\r\n>>>>>>> x\r\n");
        assert_eq!(report.total_conflicts, 1);
        assert_eq!(report.conflicts[0].ours, vec!["a"]);
    }

    #[test]
    fn document_resolve_is_one_undo_step() {
        let mut doc = Document::untitled(1);
        doc.text = MERGE.into();
        assert_eq!(doc.resolve_all_conflicts(Resolution::Ours).unwrap(), 1);
        assert_eq!(doc.text, "before\nours one\nours two\nafter\n");
        assert!(doc.undo());
        assert_eq!(doc.text, MERGE);
        // Malformed refuses and changes nothing.
        doc.text = "<<<<<<< HEAD\nunterminated\n".into();
        assert!(doc.resolve_all_conflicts(Resolution::Ours).is_err());
        assert_eq!(doc.text, "<<<<<<< HEAD\nunterminated\n");
    }

    #[test]
    fn resolution_names_round_trip() {
        for name in [
            "ours",
            "theirs",
            "base",
            "both",
            "both_theirs_first",
            "union",
        ] {
            assert!(Resolution::from_name(name).is_some(), "{name}");
        }
        assert!(Resolution::from_name("yolo").is_none());
        assert_eq!(Resolution::BothOursFirst.name(), "both_ours_first");
    }
    #[test]
    fn proof4_crlf_preserved_and_hostile_line_count() {
        let (out, n) = resolve_all_conflicts("a\r\nb\r\n", Resolution::Ours).unwrap();
        assert_eq!((out.as_str(), n), ("a\r\nb\r\n", 0));
        let text = "x\r\n<<<<<<< HEAD\r\nours\r\n=======\r\ntheirs\r\n>>>>>>> y\r\nz\r\n";
        let (out, n) = resolve_all_conflicts(text, Resolution::Theirs).unwrap();
        assert_eq!(n, 1);
        assert_eq!(out, "x\r\ntheirs\r\nz\r\n");
        let forged = Conflict {
            start_line: 10,
            end_line: 0,
            style: ConflictStyle::Merge,
            ours_label: String::new(),
            base_label: None,
            theirs_label: String::new(),
            ours: Vec::new(),
            base: None,
            theirs: Vec::new(),
        };
        assert_eq!(forged.line_count(), 0);
    }
    #[test]
    fn proof12_malformed_markers_capped() {
        let report = conflict_report(&">>>>>>> x\n".repeat(20_000));
        assert!(
            report.malformed.len() <= MAX_CONFLICTS,
            "{}",
            report.malformed.len()
        );
        assert!(report.truncated);
        assert!(!report.is_clean());
    }
}
