//! Three-way merge (Leap-10): merge `ours` and `theirs`, both
//! derived from a common `base`, into one text with conflict
//! markers where the two sides genuinely disagree.
//!
//! `diff` already diffs two texts and `conflicts` already
//! parses/resolves marker blocks someone else produced; what
//! was missing is producing the merge itself (the editor's
//! "merge these two edits of the same file" path). This module
//! is that producer, pure logic over `&str`:
//!
//! - Each side is diffed against base (reusing the Myers line
//!   diff in [`crate::diff`]) and grouped into hunks: a base
//!   line range plus the lines that side put in its place.
//! - Hunks from the two sides that do not overlap apply
//!   cleanly, in base order. Adjacent-but-distinct line edits
//!   (ours touches line 1, theirs line 2) are clean, matching
//!   how a user reads them. Two insertions at the same point,
//!   or an insertion at the first line the other side rewrote,
//!   count as overlapping.
//! - Overlapping hunks whose results agree (both sides made
//!   the same change, or one side left the region alone)
//!   resolve cleanly. Genuine disagreement becomes a conflict
//!   block in the standard marker format `conflicts` parses,
//!   optionally diff3-style with the base section, optionally
//!   auto-resolved by a favour policy (ours/theirs/union)
//!   while still being recorded.
//! - Common leading/trailing lines inside a conflict are
//!   hoisted out of the markers, so a one-line disagreement
//!   inside a larger rewritten block shows as a one-line
//!   conflict.
//!
//! Hostile-input rules: each input is byte- and line-capped
//! and refused whole past the cap (a truncated merge would
//! silently drop text); labels are sanitised to one bounded
//! line so a hostile label cannot forge marker lines; all
//! scanning is char-boundary safe and nothing panics.

use crate::diff::{diff_texts, DiffOp};

/// Most bytes one merge input may hold.
pub const MAX_MERGE_BYTES: usize = 1024 * 1024;
/// Most lines one merge input may hold.
pub const MAX_MERGE_LINES: usize = 20_000;
/// Most conflict blocks one merge records. Past it the merge
/// still emits markers (text is never dropped) but stops
/// recording structured conflicts and says so.
pub const MAX_MERGE_CONFLICTS: usize = 1_024;
/// Most chars kept from a side label.
pub const MAX_LABEL_CHARS: usize = 64;

/// What to do with a genuine conflict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Favor {
    /// Emit conflict markers for a human/agent to resolve.
    #[default]
    None,
    /// Take ours, record that the favour decided it.
    Ours,
    /// Take theirs, record that the favour decided it.
    Theirs,
    /// Take ours followed by theirs (duplicated identical
    /// lines inside the block are kept once per side, as in
    /// `git merge -X union`).
    Union,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeOptions {
    pub ours_label: String,
    pub theirs_label: String,
    pub base_label: String,
    /// Emit a `||||||| base` section inside conflict blocks.
    pub include_base: bool,
    pub favor: Favor,
}

impl Default for MergeOptions {
    fn default() -> Self {
        Self {
            ours_label: "ours".to_string(),
            theirs_label: "theirs".to_string(),
            base_label: "base".to_string(),
            include_base: false,
            favor: Favor::None,
        }
    }
}

/// One genuine disagreement between the sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    /// 0-based base line where the disputed region starts.
    pub base_start: usize,
    /// 0-based output line of the `<<<<<<<` marker (or, when
    /// a favour resolved it, of the first resolved line).
    pub output_line: usize,
    pub base_lines: Vec<String>,
    pub ours_lines: Vec<String>,
    pub theirs_lines: Vec<String>,
    /// `None` when markers were emitted; otherwise the favour
    /// that resolved it.
    pub resolved_by: Option<Favor>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeStats {
    /// Regions only ours changed, applied cleanly.
    pub clean_ours: usize,
    /// Regions only theirs changed, applied cleanly.
    pub clean_theirs: usize,
    /// Overlapping regions both sides changed identically
    /// (or one side left alone), applied cleanly.
    pub clean_both: usize,
    /// Genuine conflicts (including favour-resolved ones).
    pub conflicts: usize,
    /// Conflicts a favour policy resolved without markers.
    pub favor_resolved: usize,
    pub output_lines: usize,
    /// Structured conflict recording hit its cap; the text
    /// still carries every marker.
    pub conflicts_truncated: bool,
}

impl MergeStats {
    pub fn is_clean(&self) -> bool {
        self.conflicts == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeOutcome {
    pub text: String,
    pub conflicts: Vec<MergeConflict>,
    pub stats: MergeStats,
}

impl MergeOutcome {
    pub fn is_clean(&self) -> bool {
        self.stats.is_clean()
    }
}

/// One side's change against base: base lines
/// `start..end` replaced by `lines` (empty range = pure
/// insertion at `start`, empty lines = pure deletion).
#[derive(Clone, Debug)]
struct Hunk {
    start: usize,
    end: usize,
    lines: Vec<String>,
}

fn split_lines(text: &str) -> (Vec<String>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let trailing = text.ends_with('\n');
    let body = if trailing {
        &text[..text.len() - 1]
    } else {
        text
    };
    let parts: Vec<&str> = body.split('\n').collect();
    let lines = parts
        .iter()
        .enumerate()
        .map(|(i, l)| {
            // Only terminated lines can be CRLF; a lone
            // trailing CR is content.
            let terminated = trailing || i + 1 < parts.len();
            if terminated {
                l.strip_suffix('\r').unwrap_or(l).to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    (lines, trailing)
}

/// Majority line ending of `text` ("\r\n" or "\n"), or None
/// when it has no terminated lines.
fn majority_ending(text: &str) -> Option<&'static str> {
    let crlf = text.matches("\r\n").count();
    let lf = text.matches('\n').count() - crlf;
    if crlf == 0 && lf == 0 {
        None
    } else if crlf >= lf {
        Some("\r\n")
    } else {
        Some("\n")
    }
}

/// Marker run length for emitted conflicts: one longer than
/// the longest marker-shaped line in any input (min 7), so
/// marker-shaped content inside a section cannot be mistaken
/// for the block's own separator/close by conflicts.rs,
/// which requires the run length to match the opening marker.
fn marker_run(inputs: [&str; 3]) -> usize {
    let mut longest = 0usize;
    let mut present: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for text in inputs {
        for line in text.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let bytes = line.as_bytes();
            if bytes.len() >= 7 && matches!(bytes[0], b'<' | b'>' | b'|' | b'=') {
                let run = bytes.iter().take_while(|&&b| b == bytes[0]).count();
                let rest = &line[run..];
                let shaped = if bytes[0] == b'=' {
                    rest.trim().is_empty()
                } else {
                    rest.is_empty() || rest.starts_with([' ', '\t'])
                };
                if shaped {
                    longest = longest.max(run);
                    present.insert(run);
                }
            }
        }
    }
    // One longer than the longest, but capping at 128 could
    // collide with a content line of exactly 128 (proof13).
    // Past the cap, pick the smallest run >= 7 absent from
    // the content: bounded by the number of distinct runs.
    if longest < 128 {
        (longest + 1).max(7)
    } else {
        let mut run = 7usize;
        while present.contains(&run) {
            run += 1;
        }
        run
    }
}

fn check_input(name: &str, text: &str) -> Result<(), String> {
    if text.len() > MAX_MERGE_BYTES {
        return Err(format!(
            "{name} input exceeds merge size cap ({MAX_MERGE_BYTES} bytes)"
        ));
    }
    // Exact line count without allocating (proof20: the
    // +1 fudge let 20,001 unterminated lines through on
    // ours/theirs, whose splits were never re-checked).
    let newlines = text.bytes().filter(|b| *b == b'\n').count();
    let lines = if text.is_empty() {
        0
    } else if text.ends_with('\n') {
        newlines
    } else {
        newlines + 1
    };
    if lines > MAX_MERGE_LINES {
        return Err(format!(
            "{name} input exceeds merge line cap ({MAX_MERGE_LINES} lines)"
        ));
    }
    Ok(())
}

/// Diff base -> side and group the ops into hunks. A run of
/// deletes/inserts between two equal lines is one hunk; the
/// insertion point of a pure insert is the base line it
/// precedes (or one past the end at EOF).
fn hunks(base: &str, side: &str) -> Vec<Hunk> {
    let diff = diff_texts(base, side);
    // A coarse Myers diff (delete-all/insert-all past its
    // line cap) groups into one whole-file hunk, turning
    // disjoint sparse edits into a whole-file conflict
    // (proof25). Fall back to patience, whose anchors keep
    // sparse edits separate, when it is not itself coarse.
    let (ops, new_lines): (Vec<(u8, usize, usize)>, Vec<String>) = if diff.coarse {
        let patience = crate::patience::patience_diff(base, side);
        if patience.coarse {
            (
                diff.ops
                    .iter()
                    .map(|op| match *op {
                        DiffOp::Equal { old, new } => (0, old, new),
                        DiffOp::Delete { old } => (1, old, 0),
                        DiffOp::Insert { new } => (2, 0, new),
                    })
                    .collect(),
                diff.new_lines.clone(),
            )
        } else {
            (
                patience
                    .ops
                    .iter()
                    .map(|op| match *op {
                        crate::patience::POp::Equal { old, new } => (0, old, new),
                        crate::patience::POp::Delete { old } => (1, old, 0),
                        crate::patience::POp::Insert { new } => (2, 0, new),
                    })
                    .collect(),
                patience.new_lines.clone(),
            )
        }
    } else {
        (
            diff.ops
                .iter()
                .map(|op| match *op {
                    DiffOp::Equal { old, new } => (0, old, new),
                    DiffOp::Delete { old } => (1, old, 0),
                    DiffOp::Insert { new } => (2, 0, new),
                })
                .collect(),
            diff.new_lines.clone(),
        )
    };
    let mut out: Vec<Hunk> = Vec::new();
    let mut cur: Option<Hunk> = None;
    let mut base_pos = 0usize;
    for (kind, old, new) in ops {
        match kind {
            0 => {
                if let Some(h) = cur.take() {
                    out.push(h);
                }
                base_pos = old + 1;
            }
            1 => {
                let h = cur.get_or_insert_with(|| Hunk {
                    start: old,
                    end: old,
                    lines: Vec::new(),
                });
                h.end = old + 1;
                base_pos = old + 1;
            }
            _ => {
                let h = cur.get_or_insert_with(|| Hunk {
                    start: base_pos,
                    end: base_pos,
                    lines: Vec::new(),
                });
                if let Some(line) = new_lines.get(new) {
                    h.lines.push(line.clone());
                }
            }
        }
    }
    if let Some(h) = cur.take() {
        out.push(h);
    }
    out
}

/// Do hunk `h` and the region `start..end` overlap in the
/// merge sense? Positive-length intersection overlaps; an
/// insertion overlaps a region it starts or sits inside
/// (but not one it merely follows); two insertions overlap
/// only at the same point.
fn overlaps(h: &Hunk, start: usize, end: usize) -> bool {
    if h.start == h.end {
        // Pure insertion at h.start.
        if start == end {
            return h.start == start;
        }
        return h.start >= start && h.start < end;
    }
    if start == end {
        return start >= h.start && start < h.end;
    }
    h.start < end && start < h.end
}

/// Apply one side's hunks (all inside `start..end`, sorted)
/// to the base slice, producing that side's version of the
/// region.
fn apply_side(base: &[String], start: usize, end: usize, side: &[Hunk]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut pos = start;
    for h in side {
        let h_start = h.start.clamp(pos, end);
        out.extend(base[pos..h_start].iter().cloned());
        out.extend(h.lines.iter().cloned());
        pos = h.end.clamp(h_start, end);
    }
    out.extend(base[pos..end].iter().cloned());
    out
}

/// A label safe to put after a conflict marker: one line,
/// bounded, never empty, and never itself starting with a
/// marker run that could confuse a parser.
fn sanitize_label(label: &str, fallback: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| {
            if crate::unicode_audit::is_display_hostile(c) {
                ' '
            } else {
                c
            }
        })
        .take(MAX_LABEL_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Trim the common prefix/suffix lines two conflict sides
/// share; returns (prefix, ours_mid, theirs_mid, suffix).
fn trim_common(ours: &[String], theirs: &[String]) -> (usize, Vec<String>, Vec<String>, usize) {
    let mut prefix = 0usize;
    while prefix < ours.len() && prefix < theirs.len() && ours[prefix] == theirs[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < ours.len() - prefix
        && suffix < theirs.len() - prefix
        && ours[ours.len() - 1 - suffix] == theirs[theirs.len() - 1 - suffix]
    {
        suffix += 1;
    }
    (
        prefix,
        ours[prefix..ours.len() - suffix].to_vec(),
        theirs[prefix..theirs.len() - suffix].to_vec(),
        suffix,
    )
}

/// Merge `ours` and `theirs` against their common `base`.
///
/// Clean regions apply automatically; genuine conflicts are
/// emitted as marker blocks (or resolved by
/// [`MergeOptions::favor`]) and recorded in the outcome.
/// Inputs past the caps are refused whole with an error —
/// never silently truncated.
pub fn merge3(
    base: &str,
    ours: &str,
    theirs: &str,
    options: &MergeOptions,
) -> Result<MergeOutcome, String> {
    check_input("base", base)?;
    check_input("ours", ours)?;
    check_input("theirs", theirs)?;
    let (base_lines, base_trailing) = split_lines(base);
    let (_, ours_trailing) = split_lines(ours);
    let (_, theirs_trailing) = split_lines(theirs);
    if base_lines.len() > MAX_MERGE_LINES {
        return Err(format!(
            "base input exceeds merge line cap ({MAX_MERGE_LINES} lines)"
        ));
    }
    // Identity / one-side-unchanged fast paths (proof20:
    // split+majority-ending rejoin rewrote mixed endings
    // even when all three sides were identical).
    let verbatim: Option<(&str, usize, usize, usize)> = if ours == theirs {
        Some((ours, 0, 0, usize::from(ours != base)))
    } else if ours == base {
        Some((theirs, 0, 1, 0))
    } else if theirs == base {
        Some((ours, 1, 0, 0))
    } else {
        None
    };
    if let Some((text, clean_ours, clean_theirs, clean_both)) = verbatim {
        let (lines, _) = split_lines(text);
        return Ok(MergeOutcome {
            text: text.to_string(),
            conflicts: Vec::new(),
            stats: MergeStats {
                clean_ours,
                clean_theirs,
                clean_both,
                output_lines: lines.len(),
                ..Default::default()
            },
        });
    }

    let ours_hunks = hunks(base, ours);
    let theirs_hunks = hunks(base, theirs);

    let run = marker_run([base, ours, theirs]);
    let ours_label = sanitize_label(&options.ours_label, "ours");
    let theirs_label = sanitize_label(&options.theirs_label, "theirs");
    let base_label = sanitize_label(&options.base_label, "base");

    let mut out: Vec<String> = Vec::new();
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut stats = MergeStats::default();
    let mut pos = 0usize; // next un-emitted base line
    let mut oi = 0usize;
    let mut ti = 0usize;

    while oi < ours_hunks.len() || ti < theirs_hunks.len() {
        // Next region starts at the earliest pending hunk.
        let start = match (ours_hunks.get(oi), theirs_hunks.get(ti)) {
            (Some(o), Some(t)) => o.start.min(t.start),
            (Some(o), None) => o.start,
            (None, Some(t)) => t.start,
            (None, None) => break,
        };
        let start = start.max(pos);
        out.extend(base_lines[pos..start.min(base_lines.len())].iter().cloned());

        // Gather every hunk overlapping the growing region.
        let mut end = start;
        let mut group_o: Vec<Hunk> = Vec::new();
        let mut group_t: Vec<Hunk> = Vec::new();
        loop {
            let mut grew = false;
            while let Some(h) = ours_hunks.get(oi) {
                if group_o.is_empty() && group_t.is_empty() && h.start == start
                    || overlaps(h, start, end)
                {
                    end = end.max(h.end);
                    group_o.push(h.clone());
                    oi += 1;
                    grew = true;
                } else {
                    break;
                }
            }
            while let Some(h) = theirs_hunks.get(ti) {
                if group_o.is_empty() && group_t.is_empty() && h.start == start
                    || overlaps(h, start, end)
                {
                    end = end.max(h.end);
                    group_t.push(h.clone());
                    ti += 1;
                    grew = true;
                } else {
                    break;
                }
            }
            if !grew {
                break;
            }
        }
        let end = end.min(base_lines.len());
        let base_slice: Vec<String> = base_lines[start..end].to_vec();
        let ours_version = apply_side(&base_lines, start, end, &group_o);
        let theirs_version = apply_side(&base_lines, start, end, &group_t);

        if group_t.is_empty() {
            stats.clean_ours += 1;
            out.extend(ours_version);
        } else if group_o.is_empty() {
            stats.clean_theirs += 1;
            out.extend(theirs_version);
        } else if ours_version == theirs_version {
            stats.clean_both += 1;
            out.extend(ours_version);
        } else if ours_version == base_slice {
            stats.clean_theirs += 1;
            out.extend(theirs_version);
        } else if theirs_version == base_slice {
            stats.clean_ours += 1;
            out.extend(ours_version);
        } else {
            // Genuine conflict. Hoist shared edge lines out
            // of the markers so the dispute reads minimally.
            stats.conflicts += 1;
            let (prefix, ours_mid, theirs_mid, suffix) =
                trim_common(&ours_version, &theirs_version);
            out.extend(ours_version[..prefix].iter().cloned());
            let output_line = out.len();
            let resolved_by = match options.favor {
                Favor::None => None,
                f => Some(f),
            };
            match options.favor {
                Favor::None => {
                    out.push(format!("{} {ours_label}", "<".repeat(run)));
                    out.extend(ours_mid.iter().cloned());
                    if options.include_base {
                        out.push(format!("{} {base_label}", "|".repeat(run)));
                        // The base section is the disputed base
                        // region, trimmed only by hoisted edge
                        // lines that actually match base lines
                        // (proof20: prefix/suffix counts are in
                        // ours/theirs coordinates; applying
                        // them blindly dropped base lines).
                        let mut b_start = 0usize;
                        while b_start < prefix
                            && b_start < base_slice.len()
                            && base_slice[b_start] == ours_version[b_start]
                        {
                            b_start += 1;
                        }
                        let mut b_end = base_slice.len();
                        let mut trimmed_suffix = 0usize;
                        while trimmed_suffix < suffix
                            && b_end > b_start
                            && base_slice[b_end - 1]
                                == ours_version[ours_version.len() - 1 - trimmed_suffix]
                        {
                            b_end -= 1;
                            trimmed_suffix += 1;
                        }
                        out.extend(base_slice[b_start..b_end].iter().cloned());
                    }
                    out.push("=".repeat(run));
                    out.extend(theirs_mid.iter().cloned());
                    out.push(format!("{} {theirs_label}", ">".repeat(run)));
                }
                Favor::Ours => {
                    stats.favor_resolved += 1;
                    out.extend(ours_mid.iter().cloned());
                }
                Favor::Theirs => {
                    stats.favor_resolved += 1;
                    out.extend(theirs_mid.iter().cloned());
                }
                Favor::Union => {
                    stats.favor_resolved += 1;
                    out.extend(ours_mid.iter().cloned());
                    out.extend(theirs_mid.iter().cloned());
                }
            }
            out.extend(ours_version[ours_version.len() - suffix..].iter().cloned());
            if conflicts.len() < MAX_MERGE_CONFLICTS {
                conflicts.push(MergeConflict {
                    base_start: start,
                    output_line,
                    base_lines: base_slice,
                    ours_lines: ours_version,
                    theirs_lines: theirs_version,
                    resolved_by,
                });
            } else {
                stats.conflicts_truncated = true;
            }
        }
        pos = end;
    }
    out.extend(base_lines[pos..].iter().cloned());

    // Trailing newline: whichever side changed it relative to
    // base wins; if both or neither changed it, ours decides
    // (they agree in the both-changed case by construction).
    // Exception (proof23): when the other side APPENDED
    // lines at EOF, the trailing change was made against
    // base's last line, not the new last line — applying it
    // at the new EOF silently ate the appended line's
    // terminator. The appending side's trailing state wins.
    let appended_at_eof = |hunks: &[Hunk]| {
        hunks
            .iter()
            .any(|h| h.end == base_lines.len() && h.lines.len() > h.end.saturating_sub(h.start))
    };
    let trailing = if ours_trailing != base_trailing && appended_at_eof(&theirs_hunks) {
        theirs_trailing
    } else if theirs_trailing != base_trailing && appended_at_eof(&ours_hunks) {
        ours_trailing
    } else if ours_trailing != base_trailing {
        ours_trailing
    } else {
        theirs_trailing
    };
    stats.output_lines = out.len();
    // Line ending by three-way logic, like the trailing
    // newline: the side that converted endings relative to
    // base wins. Base-first majority silently discarded a
    // clean CRLF<->LF conversion (proof14).
    let (base_e, ours_e, theirs_e) = (
        majority_ending(base),
        majority_ending(ours),
        majority_ending(theirs),
    );
    let ending = if ours_e != base_e && theirs_e == base_e {
        ours_e
    } else if theirs_e != base_e && ours_e == base_e {
        theirs_e
    } else if ours_e == theirs_e {
        ours_e
    } else {
        base_e.or(ours_e).or(theirs_e)
    }
    .unwrap_or("\n");
    let mut text = out.join(ending);
    // Key on out, not text: a single empty line joins to ""
    // but its trailing newline is the whole content — gating
    // on !text.is_empty() silently dropped that blank line
    // while still reporting a clean merge.
    if trailing && !out.is_empty() {
        text.push_str(ending);
    }
    Ok(MergeOutcome {
        text,
        conflicts,
        stats,
    })
}

/// Counts-only summary of a merge, for status bars and audit
/// logs that must not carry document text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub clean_regions: usize,
    pub conflicts: usize,
    pub favor_resolved: usize,
    pub output_lines: usize,
    pub clean: bool,
}

impl MergeOutcome {
    pub fn report(&self) -> MergeReport {
        MergeReport {
            clean_regions: self.stats.clean_ours + self.stats.clean_theirs + self.stats.clean_both,
            conflicts: self.stats.conflicts,
            favor_resolved: self.stats.favor_resolved,
            output_lines: self.stats.output_lines,
            clean: self.stats.is_clean(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merge(base: &str, ours: &str, theirs: &str) -> MergeOutcome {
        merge3(base, ours, theirs, &MergeOptions::default()).unwrap()
    }

    #[test]
    fn identical_inputs_merge_to_themselves() {
        let m = merge("a\nb\n", "a\nb\n", "a\nb\n");
        assert_eq!(m.text, "a\nb\n");
        assert!(m.is_clean());
    }

    #[test]
    fn one_side_changed_wins() {
        assert_eq!(merge("a\nb\n", "a\nB\n", "a\nb\n").text, "a\nB\n");
        assert_eq!(merge("a\nb\n", "a\nb\n", "a\nB\n").text, "a\nB\n");
    }

    #[test]
    fn disjoint_edits_both_apply() {
        let m = merge("1\n2\n3\n4\n5\n", "ONE\n2\n3\n4\n5\n", "1\n2\n3\n4\nFIVE\n");
        assert_eq!(m.text, "ONE\n2\n3\n4\nFIVE\n");
        assert!(m.is_clean());
        assert_eq!(m.stats.clean_ours, 1);
        assert_eq!(m.stats.clean_theirs, 1);
    }

    #[test]
    fn adjacent_line_edits_are_clean() {
        let m = merge("1\n2\n3\n", "ONE\n2\n3\n", "1\nTWO\n3\n");
        assert_eq!(m.text, "ONE\nTWO\n3\n");
        assert!(m.is_clean());
    }

    #[test]
    fn same_change_both_sides_is_clean() {
        let m = merge("a\nb\n", "a\nB\n", "a\nB\n");
        assert_eq!(m.text, "a\nB\n");
        assert!(m.is_clean());
        assert_eq!(m.stats.clean_both, 1);
    }

    #[test]
    fn conflicting_edit_emits_markers() {
        let m = merge("a\nb\nc\n", "a\nours\nc\n", "a\ntheirs\nc\n");
        assert_eq!(
            m.text,
            "a\n<<<<<<< ours\nours\n=======\ntheirs\n>>>>>>> theirs\nc\n"
        );
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].base_start, 1);
        assert_eq!(m.conflicts[0].output_line, 1);
        assert_eq!(m.conflicts[0].base_lines, vec!["b"]);
        assert_eq!(m.conflicts[0].resolved_by, None);
    }

    #[test]
    fn markers_round_trip_through_conflicts_parser() {
        let m = merge("x\n", "ours\n", "theirs\n");
        let report = crate::conflicts::conflict_report(&m.text);
        assert_eq!(report.conflicts.len(), 1);
    }

    #[test]
    fn both_insert_at_same_point_conflicts_unless_equal() {
        let m = merge("a\nb\n", "a\nx\nb\n", "a\ny\nb\n");
        assert_eq!(m.stats.conflicts, 1);
        assert!(m.text.contains("<<<<<<< ours\nx\n=======\ny\n"));
        let same = merge("a\nb\n", "a\nx\nb\n", "a\nx\nb\n");
        assert_eq!(same.text, "a\nx\nb\n");
        assert!(same.is_clean());
    }

    #[test]
    fn inserts_at_different_points_are_clean() {
        let m = merge("a\nb\nc\n", "a\nx\nb\nc\n", "a\nb\ny\nc\n");
        assert_eq!(m.text, "a\nx\nb\ny\nc\n");
        assert!(m.is_clean());
    }

    #[test]
    fn delete_vs_edit_conflicts_delete_vs_nothing_is_clean() {
        let m = merge("a\nb\nc\n", "a\nc\n", "a\nB\nc\n");
        assert_eq!(m.stats.conflicts, 1);
        assert!(m.text.contains("<<<<<<< ours\n=======\nB\n"));
        let clean = merge("a\nb\nc\n", "a\nc\n", "a\nb\nc\n");
        assert_eq!(clean.text, "a\nc\n");
        assert!(clean.is_clean());
    }

    #[test]
    fn both_delete_same_lines_is_clean() {
        let m = merge("a\nb\nc\n", "a\nc\n", "a\nc\n");
        assert_eq!(m.text, "a\nc\n");
        assert!(m.is_clean());
    }

    #[test]
    fn favor_policies_resolve_without_markers() {
        let opts = MergeOptions {
            favor: Favor::Theirs,
            ..Default::default()
        };
        let m = merge3("a\n", "ours\n", "theirs\n", &opts).unwrap();
        assert_eq!(m.text, "theirs\n");
        assert_eq!(m.stats.favor_resolved, 1);
        assert_eq!(m.conflicts[0].resolved_by, Some(Favor::Theirs));
        let opts = MergeOptions {
            favor: Favor::Union,
            ..Default::default()
        };
        let m = merge3("a\n", "ours\n", "theirs\n", &opts).unwrap();
        assert_eq!(m.text, "ours\ntheirs\n");
    }

    #[test]
    fn include_base_emits_diff3_section() {
        let opts = MergeOptions {
            include_base: true,
            ours_label: "feature".into(),
            theirs_label: "main".into(),
            ..Default::default()
        };
        let m = merge3("a\n", "x\n", "y\n", &opts).unwrap();
        assert_eq!(
            m.text,
            "<<<<<<< feature\nx\n||||||| base\na\n=======\ny\n>>>>>>> main\n"
        );
    }

    #[test]
    fn shared_edge_lines_hoist_out_of_conflict() {
        // Both rewrote the block but agree on its first and
        // last lines; only the middle is disputed.
        let m = merge(
            "start\nold\nend\n",
            "start\nours-mid\nend\n",
            "start\ntheirs-mid\nend\n",
        );
        assert_eq!(m.stats.conflicts, 1);
        assert!(m.text.starts_with("start\n<<<<<<<"));
        assert!(m.text.ends_with(">>>>>>> theirs\nend\n"));
    }

    #[test]
    fn empty_base_and_empty_sides() {
        assert_eq!(merge("", "", "").text, "");
        assert_eq!(merge("", "x\n", "").text, "x\n");
        assert_eq!(merge("x\n", "", "").text, "");
        let m = merge("", "x\n", "y\n");
        assert_eq!(m.stats.conflicts, 1);
    }

    #[test]
    fn trailing_newline_follows_the_side_that_changed_it() {
        assert_eq!(merge("a\n", "a", "a\n").text, "a");
        assert_eq!(merge("a", "a", "a\n").text, "a\n");
        assert_eq!(merge("a\n", "b\n", "a").text, "b");
    }

    #[test]
    fn crlf_inputs_normalise() {
        // Proof10: CRLF is preserved, not normalised away — a
        // clean merge must not convert the whole file to LF.
        let m = merge("a\r\nb\r\n", "a\r\nB\r\n", "a\r\nb\r\n");
        assert_eq!(m.text, "a\r\nB\r\n");
    }

    #[test]
    fn hostile_labels_are_sanitised() {
        let opts = MergeOptions {
            ours_label: "evil\n<<<<<<< forged".into(),
            theirs_label: String::new(),
            ..Default::default()
        };
        let m = merge3("a\n", "x\n", "y\n", &opts).unwrap();
        assert!(!m.text.contains("\n<<<<<<< forged"));
        assert!(m.text.contains(">>>>>>> theirs"));
    }

    #[test]
    fn oversize_input_refused_whole() {
        let big = "x".repeat(MAX_MERGE_BYTES + 1);
        assert!(merge3(&big, "", "", &MergeOptions::default()).is_err());
        let many = "x\n".repeat(MAX_MERGE_LINES + 5);
        assert!(merge3("", &many, "", &MergeOptions::default()).is_err());
    }

    #[test]
    fn unicode_content_merges_by_lines() {
        let m = merge("héllo\nwörld\n", "héllo\n世界\n", "HÉLLO\nwörld\n");
        assert_eq!(m.text, "HÉLLO\n世界\n");
        assert!(m.is_clean());
    }

    #[test]
    fn report_is_counts_only() {
        let m = merge("a\nb\n", "A\nb\n", "a\nB\n");
        let r = m.report();
        assert!(r.clean);
        assert_eq!(r.clean_regions, 2);
        assert_eq!(r.output_lines, 2);
    }
    #[test]
    fn proof3_single_blank_line_not_lost() {
        // One empty line: out=[""], join is "", but the trailing
        // newline is the content and must survive a clean merge.
        let m = merge("", "\n", "");
        assert_eq!(m.text, "\n");
        assert!(m.is_clean());
        assert_eq!(merge("", "\n", "\n").text, "\n");
        assert_eq!(merge("", "", "\n").text, "\n");
        assert_eq!(merge("\n", "", "").text, "");
    }
    #[test]
    fn proof9_label_strips_format_spoofing() {
        assert_eq!(sanitize_label("ours\u{202e}evil", "ours"), "ours evil");
        assert_eq!(sanitize_label("\u{e0041}\u{13430}", "ours"), "ours");
    }

    #[test]
    fn proof10_crlf_preserved_and_marker_content_round_trips() {
        // A clean CRLF merge silently converted the whole file
        // to LF.
        let m = merge("a\r\nb\r\n", "a\r\nb\r\n", "a\r\nB\r\n");
        assert!(m.is_clean());
        assert_eq!(m.text, "a\r\nB\r\n");
        // Marker-shaped content inside a conflict made the
        // emitted block unresolvable by conflicts.rs (a bare
        // ======= inside the ours section reads as a second
        // separator). Longer marker runs keep it round-trippable.
        let m = merge("a\n", "=======\nours\n", "theirs\n");
        assert_eq!(m.stats.conflicts, 1);
        let report = crate::conflicts::conflict_report(&m.text);
        assert_eq!(report.malformed.len(), 0, "{:?}", report.malformed);
        assert_eq!(report.total_conflicts, 1);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_marker_run_never_collides_with_content() {
        let ours = format!("{}\n{}\nours\n", "<".repeat(128), "<".repeat(200));
        let m = merge3("a\n", &ours, "theirs\n", &MergeOptions::default()).unwrap();
        assert_eq!(m.stats.conflicts, 1);
        let report = crate::conflicts::conflict_report(&m.text);
        assert_eq!(report.total_conflicts, 1, "{}", m.text);
        assert!(report.malformed.is_empty(), "{:?}", report.malformed);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_line_ending_conversion_merges() {
        let m = merge3("a\nb\n", "a\r\nb\r\n", "a\nb\n", &MergeOptions::default()).unwrap();
        assert!(m.is_clean());
        assert_eq!(m.text, "a\r\nb\r\n");
        let m = merge3(
            "a\r\nb\r\n",
            "a\nb\n",
            "a\r\nb\r\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(m.is_clean());
        assert_eq!(m.text, "a\nb\n");
        // Ending conversion on one side, content edit on the
        // other: both apply.
        let m = merge3("a\nb\n", "a\r\nb\r\n", "a\nB\n", &MergeOptions::default()).unwrap();
        assert!(m.is_clean());
        assert_eq!(m.text, "a\r\nB\r\n");
    }
}
