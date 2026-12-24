//! Unified-patch parsing and application (Leap-5): the other
//! half of `diff.rs`. The editor could render a unified diff
//! but not consume one — no way to preview or apply a patch a
//! teammate sent, check whether it still applies after local
//! edits, or reverse it.
//!
//! Honest scope:
//! - Text patches only. Binary patches (`GIT binary patch`,
//!   `Binary files … differ`) and combined diffs (`diff --cc`)
//!   are refused with a named error, never half-applied.
//! - Application is pure and all-or-nothing: [`apply_patch`]
//!   takes text and returns new text; it never touches the
//!   filesystem, so a hostile patch cannot write anywhere.
//!   Hosts that do write must gate paths themselves —
//!   [`is_safe_relative_path`] is the check to use.
//! - Like GNU patch, a hunk whose context has drifted is
//!   searched for at nearby offsets (`max_offset`) and, if
//!   the caller allows, with outer context lines dropped
//!   (`fuzz`). The offsets/fuzz actually used are reported,
//!   never silent. Context and deleted lines must still match
//!   exactly — there is no fuzzy *content* matching.
//! - Line endings are normalised to LF (the document model);
//!   `\ No newline at end of file` is honoured on both sides.

use crate::Document;

/// Cap on patch text accepted by [`parse_patch`].
pub const MAX_PATCH_BYTES: usize = 8 * 1024 * 1024;
/// Cap on file patches in one patch text.
pub const MAX_PATCH_FILES: usize = 256;
/// Cap on hunks in one file patch.
pub const MAX_HUNKS_PER_FILE: usize = 4_096;
/// Cap on old+new lines in one hunk.
pub const MAX_HUNK_LINES: usize = 200_000;
/// Cap on one patch line's length.
pub const MAX_PATCH_LINE_BYTES: usize = 1024 * 1024;
/// Hard cap on the offset search, whatever the caller asks.
pub const MAX_SEARCH_OFFSET: usize = 100_000;
/// Largest hunk start line accepted (a document with more
/// lines than this is outside the patch model entirely).
pub const MAX_HUNK_START: usize = 100_000_000;
/// Aggregate budget for offset-search comparisons in one
/// [`apply_patch`] call, charged in compared bytes (plus a
/// small per-line charge so many tiny lines are bounded
/// too) and shared across every hunk and fuzz level. A
/// whole patch is at most [`MAX_PATCH_BYTES`], so an
/// exact-match apply compares at most that many pattern
/// bytes; this leaves ample room for drift/fuzz retries
/// while bounding a hostile search (proof19: the old
/// budget counted pattern *lines*, but each candidate
/// memcmps whole lines, so 8,000 x 1KiB context lines
/// differing in the last byte meant ~20GB of compares
/// inside a nominal 20M-unit budget).
const MAX_SEARCH_COMPARE_BYTES: usize = 128 * 1024 * 1024;
/// Per-line charge added to the byte charge above: bounds
/// the number of line comparisons when lines are tiny or
/// empty (where the byte charge alone would be ~0).
const SEARCH_LINE_CHARGE: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchLineKind {
    Context,
    Delete,
    Insert,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchLine {
    pub kind: PatchLineKind,
    pub text: String,
    /// A `\ No newline at end of file` marker followed this line.
    pub no_newline_after: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchHunk {
    /// 1-based start in the old file as written in the header
    /// (0 only when `old_count == 0`, meaning "before line 1"
    /// / after line `old_start` for a pure insertion).
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    /// Text after the closing `@@` (usually the enclosing
    /// function), possibly empty.
    pub section: String,
    pub lines: Vec<PatchLine>,
}

impl PatchHunk {
    pub fn additions(&self) -> usize {
        self.lines
            .iter()
            .filter(|l| l.kind == PatchLineKind::Insert)
            .count()
    }
    pub fn deletions(&self) -> usize {
        self.lines
            .iter()
            .filter(|l| l.kind == PatchLineKind::Delete)
            .count()
    }
    /// 0-based index in the old text where this hunk's old
    /// side is expected to start.
    fn expected_old_index(&self) -> usize {
        if self.old_count == 0 {
            self.old_start
        } else {
            self.old_start.saturating_sub(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePatch {
    /// `None` for a new file (`--- /dev/null`) or a bare
    /// hunk-only patch with no headers.
    pub old_path: Option<String>,
    /// `None` for a deleted file (`+++ /dev/null`).
    pub new_path: Option<String>,
    pub hunks: Vec<PatchHunk>,
}

impl FilePatch {
    pub fn is_new_file(&self) -> bool {
        self.old_path.is_none() && self.new_path.is_some()
    }
    pub fn is_delete(&self) -> bool {
        self.new_path.is_none() && self.old_path.is_some()
    }
    pub fn additions(&self) -> usize {
        self.hunks.iter().map(|h| h.additions()).sum()
    }
    pub fn deletions(&self) -> usize {
        self.hunks.iter().map(|h| h.deletions()).sum()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Patch {
    pub files: Vec<FilePatch>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PatchStats {
    pub files: usize,
    pub hunks: usize,
    pub additions: usize,
    pub deletions: usize,
}

impl Patch {
    pub fn stats(&self) -> PatchStats {
        PatchStats {
            files: self.files.len(),
            hunks: self.files.iter().map(|f| f.hunks.len()).sum(),
            additions: self.files.iter().map(|f| f.additions()).sum(),
            deletions: self.files.iter().map(|f| f.deletions()).sum(),
        }
    }

    /// The inverse patch: applying it undoes this one.
    pub fn reversed(&self) -> Patch {
        Patch {
            files: self
                .files
                .iter()
                .map(|f| FilePatch {
                    old_path: f.new_path.clone(),
                    new_path: f.old_path.clone(),
                    hunks: f
                        .hunks
                        .iter()
                        .map(|h| PatchHunk {
                            old_start: h.new_start,
                            old_count: h.new_count,
                            new_start: h.old_start,
                            new_count: h.old_count,
                            section: h.section.clone(),
                            lines: h
                                .lines
                                .iter()
                                .map(|l| PatchLine {
                                    kind: match l.kind {
                                        PatchLineKind::Insert => PatchLineKind::Delete,
                                        PatchLineKind::Delete => PatchLineKind::Insert,
                                        PatchLineKind::Context => PatchLineKind::Context,
                                    },
                                    text: l.text.clone(),
                                    no_newline_after: l.no_newline_after,
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

/// True when `path` is a plain relative path a host may join
/// under a workspace root: no absolute prefix, no `..` or `.`
/// components, no drive letter, no backslashes (Windows
/// separators), no NUL/control characters, non-empty.
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 {
        return false;
    }
    // Format chars in a component spoof the joined name
    // (report<RTLO>cod.exe) exactly as in a basename.
    if path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(crate::unicode_audit::is_display_hostile)
    {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return false;
    }
    path.split('/').all(|part| {
        if part.is_empty() || part == "." || part == ".." {
            return false;
        }
        // Windows-hostile components a join must never carry:
        // drive/ADS colons, trailing dot/space (stripped by
        // Win32, so "file." and "file" collide), and reserved
        // device names.
        if part.contains(':') || part.ends_with('.') || part.ends_with(' ') {
            return false;
        }
        let stem = part.split('.').next().unwrap_or(part);
        !matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    })
}

fn unquote_path(raw: &str) -> String {
    let raw = raw.trim();
    // A tab separates the path from a timestamp in ---/+++.
    let raw = raw.split('\t').next().unwrap_or(raw).trim_end();
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        // Git C-style quoting: non-ASCII path bytes arrive as
        // octal escapes (\303\251 = UTF-8 for é). Decode to
        // bytes first, then UTF-8; decoding char-wise (the
        // old code) turned those into literal "303251" and
        // silently named the wrong file.
        let inner = &raw[1..raw.len() - 1];
        let bytes = inner.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let e = bytes[i + 1];
                if (b'0'..=b'7').contains(&e) {
                    let mut value = u32::from(e - b'0');
                    let mut taken = 1usize;
                    while taken < 3
                        && i + 1 + taken < bytes.len()
                        && (b'0'..=b'7').contains(&bytes[i + 1 + taken])
                    {
                        value = value * 8 + u32::from(bytes[i + 1 + taken] - b'0');
                        taken += 1;
                    }
                    out.push(value.min(0xFF) as u8);
                    i += 1 + taken;
                    continue;
                }
                out.push(match e {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0C,
                    b'v' => 0x0B,
                    other => other,
                });
                i += 2;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        raw.to_string()
    }
}

fn header_path(raw: &str, prefix: &str) -> Option<String> {
    let path = unquote_path(raw);
    if path == "/dev/null" {
        return None;
    }
    Some(path.strip_prefix(prefix).unwrap_or(&path).to_string())
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize, String)> {
    // @@ -old[,count] +new[,count] @@[ section]
    let rest = line.strip_prefix("@@ ")?;
    let (ranges, section) = match rest.split_once(" @@") {
        Some((r, s)) => (r, s.trim_start().to_string()),
        None => (rest.strip_suffix("@@")?.trim_end(), String::new()),
    };
    let mut parts = ranges.split_whitespace();
    let old = parts.next()?.strip_prefix('-')?;
    let new = parts.next()?.strip_prefix('+')?;
    if parts.next().is_some() {
        return None;
    }
    let parse_side = |s: &str| -> Option<(usize, usize)> {
        match s.split_once(',') {
            Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
            None => Some((s.parse().ok()?, 1)),
        }
    };
    let (old_start, old_count) = parse_side(old)?;
    let (new_start, new_count) = parse_side(new)?;
    Some((old_start, old_count, new_start, new_count, section))
}

/// Parse a unified patch (git-style, plain `diff -u`, or
/// format-patch with a mail preamble, which is skipped).
/// Errors name the 1-based patch line that failed.
pub fn parse_patch(text: &str) -> Result<Patch, String> {
    if text.len() > MAX_PATCH_BYTES {
        return Err(format!("patch exceeds {MAX_PATCH_BYTES} bytes"));
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut patch = Patch::default();
    let mut i = 0usize;
    // Current file under construction, and whether its +++
    // header has been seen (a second --- starts a new file).
    let mut current: Option<FilePatch> = None;
    let mut current_has_new_header = false;

    let finish_file = |patch: &mut Patch, current: &mut Option<FilePatch>| {
        if let Some(file) = current.take() {
            if !file.hunks.is_empty() || file.old_path.is_some() || file.new_path.is_some() {
                patch.files.push(file);
            }
        }
    };

    while i < lines.len() {
        let line = lines[i];
        let lineno = i + 1;
        if line.len() > MAX_PATCH_LINE_BYTES {
            return Err(format!("patch line {lineno} exceeds the line cap"));
        }
        if line.starts_with("diff --cc") || line.starts_with("diff --combined") {
            return Err(format!(
                "patch line {lineno}: combined diffs are not supported"
            ));
        }
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            return Err(format!(
                "patch line {lineno}: binary patches are not supported"
            ));
        }
        // Mode changes and copies cannot be carried by
        // FilePatch (proof23: they were skipped as preamble
        // and the executable-bit change / copy silently
        // vanished while the text hunks applied cleanly).
        // `new file mode` / `deleted file mode` stay legal:
        // the ---/dev/null hunks already represent those.
        if line.starts_with("old mode ")
            || line.starts_with("new mode ")
            || line.starts_with("copy from ")
            || line.starts_with("copy to ")
        {
            return Err(format!(
                "patch line {lineno}: mode changes and copies are not supported"
            ));
        }
        if line.starts_with("diff --git ") {
            finish_file(&mut patch, &mut current);
            if patch.files.len() >= MAX_PATCH_FILES {
                return Err("patch has too many files".into());
            }
            current = Some(FilePatch {
                old_path: None,
                new_path: None,
                hunks: Vec::new(),
            });
            current_has_new_header = false;
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            // Must be a file header, not preamble prose: the
            // next line has to be the +++ header.
            let next_is_new = lines.get(i + 1).is_some_and(|n| n.starts_with("+++ "));
            if !next_is_new {
                i += 1; // preamble / diffstat separator text
                continue;
            }
            if current.as_ref().is_some_and(|f| !f.hunks.is_empty())
                || current_has_new_header
                || current.is_none()
            {
                finish_file(&mut patch, &mut current);
                if patch.files.len() >= MAX_PATCH_FILES {
                    return Err("patch has too many files".into());
                }
                current = Some(FilePatch {
                    old_path: None,
                    new_path: None,
                    hunks: Vec::new(),
                });
            }
            let file = current.as_mut().expect("current just set");
            file.old_path = header_path(rest, "a/");
            let new_rest = lines[i + 1].strip_prefix("+++ ").expect("checked above");
            file.new_path = header_path(new_rest, "b/");
            current_has_new_header = true;
            i += 2;
            continue;
        }
        if line.starts_with("@@ ") || line == "@@" {
            let Some((old_start, old_count, new_start, new_count, section)) =
                parse_hunk_header(line)
            else {
                return Err(format!("patch line {lineno}: malformed hunk header"));
            };
            if (old_count > 0 && old_start == 0) || (new_count > 0 && new_start == 0) {
                return Err(format!(
                    "patch line {lineno}: hunk start is 0 with a non-zero count"
                ));
            }
            if old_count.saturating_add(new_count) > MAX_HUNK_LINES {
                return Err(format!("patch line {lineno}: hunk exceeds the line cap"));
            }
            // Absurd starts (usize::MAX-class) wrapped through
            // `as isize` in apply and matched at offset 0.
            if old_start > MAX_HUNK_START || new_start > MAX_HUNK_START {
                return Err(format!("patch line {lineno}: hunk start out of range"));
            }
            if current.is_none() {
                current = Some(FilePatch {
                    old_path: None,
                    new_path: None,
                    hunks: Vec::new(),
                });
                current_has_new_header = false;
            }
            let file = current.as_mut().expect("current just set");
            if file.hunks.len() >= MAX_HUNKS_PER_FILE {
                return Err("file patch has too many hunks".into());
            }
            i += 1;
            let mut hunk_lines: Vec<PatchLine> = Vec::new();
            let (mut old_seen, mut new_seen) = (0usize, 0usize);
            while old_seen < old_count || new_seen < new_count {
                let Some(body) = lines.get(i) else {
                    return Err(format!(
                        "patch ends inside the hunk starting at line {lineno}"
                    ));
                };
                let body_lineno = i + 1;
                if body.len() > MAX_PATCH_LINE_BYTES {
                    return Err(format!("patch line {body_lineno} exceeds the line cap"));
                }
                if let Some(marker) = body.strip_prefix('\\') {
                    if !marker.trim_start().starts_with("No newline") {
                        return Err(format!(
                            "patch line {body_lineno}: unknown \\ marker in hunk"
                        ));
                    }
                    match hunk_lines.last_mut() {
                        Some(last) if !last.no_newline_after => {
                            last.no_newline_after = true;
                        }
                        _ => {
                            return Err(format!(
                                "patch line {body_lineno}: \\ No newline marker with no line before it"
                            ));
                        }
                    }
                    i += 1;
                    continue;
                }
                // A completely empty line is a context line
                // whose leading space was stripped in transit.
                let (kind, content) = if body.is_empty() {
                    (PatchLineKind::Context, "")
                } else {
                    match body.as_bytes()[0] {
                        b' ' => (PatchLineKind::Context, &body[1..]),
                        b'-' => (PatchLineKind::Delete, &body[1..]),
                        b'+' => (PatchLineKind::Insert, &body[1..]),
                        _ => {
                            return Err(format!(
                                "patch line {body_lineno}: expected ' ', '+' or '-' inside hunk"
                            ));
                        }
                    }
                };
                match kind {
                    PatchLineKind::Context => {
                        old_seen += 1;
                        new_seen += 1;
                    }
                    PatchLineKind::Delete => old_seen += 1,
                    PatchLineKind::Insert => new_seen += 1,
                }
                if old_seen > old_count || new_seen > new_count {
                    return Err(format!(
                        "patch line {body_lineno}: hunk body exceeds its header counts"
                    ));
                }
                hunk_lines.push(PatchLine {
                    kind,
                    text: content.to_string(),
                    no_newline_after: false,
                });
                i += 1;
            }
            // A trailing "\ No newline" after the final line.
            if let Some(body) = lines.get(i) {
                if body.starts_with('\\') {
                    if !body[1..].trim_start().starts_with("No newline") {
                        return Err(format!("patch line {}: unknown \\ marker in hunk", i + 1));
                    }
                    match hunk_lines.last_mut() {
                        Some(last) if !last.no_newline_after => {
                            last.no_newline_after = true;
                        }
                        _ => {
                            return Err(format!(
                                "patch line {}: \\ No newline marker with no line before it",
                                i + 1
                            ));
                        }
                    }
                    i += 1;
                }
            }
            // Stray +/- body lines right after a complete hunk
            // mean the header counts lied; refuse rather than
            // silently dropping them as preamble.
            if let Some(body) = lines.get(i) {
                // A context line here is just as stray: the
                // header counts said the hunk was complete.
                let stray = (body.starts_with('+') && !body.starts_with("+++ "))
                    || (body.starts_with('-')
                        && !body.starts_with("--- ")
                        && !body.starts_with("-- "))
                    || (body.starts_with(' ') && body.trim().len() > 0);
                if stray {
                    return Err(format!(
                        "patch line {}: body line after a complete hunk (header counts too small)",
                        i + 1
                    ));
                }
            }
            file.hunks.push(PatchHunk {
                old_start,
                old_count,
                new_start,
                new_count,
                section,
                lines: hunk_lines,
            });
            continue;
        }
        // Rename headers carry the paths when there are no
        // hunks (rename-only file): dropping them lost the
        // file from the patch entirely (proof13).
        if let Some(rest) = line
            .strip_prefix("rename from ")
            .map(|r| (r, true))
            .or_else(|| line.strip_prefix("rename to ").map(|r| (r, false)))
        {
            if current.is_none() {
                if patch.files.len() >= MAX_PATCH_FILES {
                    return Err("patch has too many files".into());
                }
                current = Some(FilePatch {
                    old_path: None,
                    new_path: None,
                    hunks: Vec::new(),
                });
                current_has_new_header = false;
            }
            let file = current.as_mut().expect("current just set");
            if rest.1 {
                file.old_path = Some(rest.0.trim().to_string());
            } else {
                file.new_path = Some(rest.0.trim().to_string());
            }
            i += 1;
            continue;
        }
        // Git extended headers and preamble: recognised names
        // update nothing we need (---/+++ carry the paths);
        // anything else outside a hunk is skipped preamble.
        i += 1;
    }
    finish_file(&mut patch, &mut current);
    let has_rename = patch
        .files
        .iter()
        .any(|f| f.old_path.is_some() && f.new_path.is_some() && f.old_path != f.new_path);
    if patch.files.is_empty() || (patch.files.iter().all(|f| f.hunks.is_empty()) && !has_rename) {
        return Err("no file patches found".into());
    }
    Ok(patch)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyOptions {
    /// How far (in lines) from the header position to search
    /// for a hunk whose context has drifted.
    pub max_offset: usize,
    /// Outer context lines that may be dropped from each end
    /// of a hunk when the full context does not match
    /// (GNU patch's fuzz). Deleted lines are never dropped.
    pub fuzz: usize,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        ApplyOptions {
            max_offset: 1_000,
            fuzz: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub text: String,
    pub hunks_applied: usize,
    /// Signed line offset each hunk was found at, relative to
    /// its header position (0 = exactly where expected).
    pub offsets: Vec<isize>,
    /// Fuzz level each hunk needed.
    pub fuzz_used: Vec<usize>,
    pub additions: usize,
    pub deletions: usize,
}

fn split_doc(text: &str) -> (Vec<String>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let trailing = text.ends_with('\n');
    let body = if trailing {
        &text[..text.len() - 1]
    } else {
        text
    };
    // Strip CR only as part of a CRLF terminator: the final
    // unterminated segment's trailing CR is content, and
    // stripping it silently deleted it on rejoin (proof15).
    let segments: Vec<&str> = body.split('\n').collect();
    let last = segments.len() - 1;
    let lines = segments
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            if trailing || i < last {
                l.strip_suffix('\r').unwrap_or(l).to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    (lines, trailing)
}

fn join_doc(lines: &[String], trailing: bool) -> String {
    let mut out = lines.join("\n");
    if trailing && !lines.is_empty() {
        out.push('\n');
    }
    out
}

/// Apply one file patch to `text`. All-or-nothing: on any
/// mismatch the error names the hunk and the input is
/// untouched (it is borrowed; the result is a new string).
pub fn apply_patch(
    text: &str,
    file: &FilePatch,
    options: ApplyOptions,
) -> Result<ApplyOutcome, String> {
    // FilePatch fields are public: a forged patch must meet
    // the same invariants parse_patch guarantees, or counts
    // (delta arithmetic) and lines (the actual edit) can
    // disagree and silently corrupt later hunks.
    if file.hunks.len() > MAX_HUNKS_PER_FILE {
        return Err("file patch has too many hunks".into());
    }
    // The parser caps every patch line (headers included) at
    // MAX_PATCH_LINE_BYTES and the whole patch text at
    // MAX_PATCH_BYTES; a forged FilePatch must meet the same
    // caps or one apply can materialise unbounded text
    // (proof19: a single 2MiB insert line applied cleanly).
    // Aggregate accounting mirrors the patch text the parser
    // would have seen: line text plus its prefix/newline,
    // section and path text likewise.
    let mut patch_bytes = 0usize;
    for path in [&file.old_path, &file.new_path].into_iter().flatten() {
        if path.len() > MAX_PATCH_LINE_BYTES {
            return Err("file patch path exceeds the line cap".into());
        }
        patch_bytes = patch_bytes.saturating_add(path.len() + 5);
    }
    for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
        if hunk.section.len() > MAX_PATCH_LINE_BYTES {
            return Err(format!(
                "hunk {} section exceeds the line cap",
                hunk_idx + 1
            ));
        }
        patch_bytes = patch_bytes.saturating_add(hunk.section.len() + 16);
        for line in &hunk.lines {
            if line.text.len() > MAX_PATCH_LINE_BYTES {
                return Err(format!(
                    "hunk {} has a line exceeding the line cap",
                    hunk_idx + 1
                ));
            }
            patch_bytes = patch_bytes.saturating_add(line.text.len() + 2);
            // Checked per line, not per hunk, so a forged
            // hunk with millions of empty lines is refused
            // after ~MAX_PATCH_BYTES/2 of them, not scanned
            // whole first.
            if patch_bytes > MAX_PATCH_BYTES {
                return Err(format!(
                    "file patch exceeds {MAX_PATCH_BYTES} bytes in total"
                ));
            }
        }
        let old_lines = hunk
            .lines
            .iter()
            .filter(|l| l.kind != PatchLineKind::Insert)
            .count();
        let new_lines = hunk
            .lines
            .iter()
            .filter(|l| l.kind != PatchLineKind::Delete)
            .count();
        if old_lines != hunk.old_count
            || new_lines != hunk.new_count
            || hunk.lines.len() > MAX_HUNK_LINES
            || hunk.old_start > MAX_HUNK_START
            || hunk.new_start > MAX_HUNK_START
            || (hunk.old_count > 0 && hunk.old_start == 0)
            || (hunk.new_count > 0 && hunk.new_start == 0)
            // An empty hunk applies nothing; counting it as
            // applied was a false success.
            || (hunk.old_count == 0 && hunk.new_count == 0)
            || hunk.lines.iter().any(|l| l.text.contains('\n'))
        {
            return Err(format!("hunk {} is malformed", hunk_idx + 1));
        }
    }
    // The document lines are never spliced per hunk (proof19:
    // 4,096 inserts near the top of a 500k-line document
    // memmoved the Vec<String> tail 4,096 times). Hunks may
    // not overlap and are searched at or after the previous
    // hunk's replaced region, so every hunk's pattern lies
    // in the still-untouched original tail: collect each
    // edit in original coordinates and rebuild the lines in
    // one forward pass at the end. Positions, offsets and
    // the overlap rule are tracked in working (post-edit)
    // coordinates exactly as the splicing version did;
    // `delta` converts working -> original for a position at
    // or after `prev_end`.
    let (mut lines, mut trailing) = split_doc(text);
    let orig_len = lines.len();
    let mut working_len = orig_len;
    // (original start, original end, replacement lines).
    let mut edits: Vec<(usize, usize, Vec<String>)> = Vec::new();
    // Remaining offset-search comparison budget, shared
    // across all hunks and fuzz levels (never reset).
    let mut search_budget = MAX_SEARCH_COMPARE_BYTES;
    let max_offset = options.max_offset.min(MAX_SEARCH_OFFSET);
    let mut outcome = ApplyOutcome {
        text: String::new(),
        hunks_applied: 0,
        offsets: Vec::new(),
        fuzz_used: Vec::new(),
        additions: file.additions(),
        deletions: file.deletions(),
    };
    // Cumulative (new - old) line delta from applied hunks,
    // and the working-coordinate end of the previous hunk's
    // replaced region (hunks may not overlap).
    let mut delta: isize = 0;
    // Drift found for one hunk usually applies to the rest
    // of the file, so it seeds the next hunk's expectation.
    let mut last_offset: isize = 0;
    let mut prev_end = 0usize;

    for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
        // Header honesty: new_start is determined by old_start
        // plus the cumulative delta of earlier hunks (with the
        // zero-count conventions: a pure insertion's new_start
        // is the first inserted line, a pure deletion's is the
        // line before the gap). It was never validated, so a
        // header claiming the result lands at line 999 applied
        // cleanly at line 1.
        let expected_new_start = hunk.old_start as isize
            + delta
            + if hunk.old_count == 0 && hunk.new_count > 0 {
                1
            } else if hunk.new_count == 0 && hunk.old_count > 0 {
                -1
            } else {
                0
            };
        if hunk.new_start as isize != expected_new_start {
            return Err(format!(
                "hunk {} header new_start {} inconsistent with old_start {} and prior delta {delta}",
                hunk_idx + 1,
                hunk.new_start,
                hunk.old_start
            ));
        }
        let old_side: Vec<&PatchLine> = hunk
            .lines
            .iter()
            .filter(|l| l.kind != PatchLineKind::Insert)
            .collect();
        let new_side: Vec<&PatchLine> = hunk
            .lines
            .iter()
            .filter(|l| l.kind != PatchLineKind::Delete)
            .collect();
        let leading_ctx = old_side
            .iter()
            .take_while(|l| l.kind == PatchLineKind::Context)
            .count();
        let trailing_ctx = old_side
            .iter()
            .rev()
            .take_while(|l| l.kind == PatchLineKind::Context)
            .count()
            .min(old_side.len().saturating_sub(leading_ctx));
        let expected_signed = hunk.expected_old_index() as isize + delta + last_offset;
        let expected = expected_signed.max(0) as usize;

        let mut applied: Option<(usize, usize, usize, usize)> = None; // (pos, trim_l, trim_r, fuzz)
        'fuzz: for fuzz in 0..=options.fuzz.min(8) {
            let trim_l = fuzz.min(leading_ctx);
            let trim_r = fuzz.min(trailing_ctx);
            let pattern: Vec<&str> = old_side[trim_l..old_side.len() - trim_r]
                .iter()
                .map(|l| l.text.as_str())
                .collect();
            // Candidate positions in search order: expected,
            // +1, -1, +2, -2, … Comparison work is charged
            // in compared bytes against the aggregate
            // `search_budget` (see MAX_SEARCH_COMPARE_BYTES),
            // so a huge hunk against a huge document cannot
            // turn the offset search quadratic-hostile; the
            // expected position is always tried first.
            //
            // An empty pattern (pure-insertion hunk, or fuzz
            // trimmed every context line) matches *every*
            // position, so drift search is meaningless: the
            // header position (plus prior hunks' delta/drift)
            // must be exact and in range. Searching let
            // `@@ -100,0 +101 @@` insert at EOF of a 3-line
            // file and report success.
            let steps = if pattern.is_empty() { 0 } else { max_offset };
            if pattern.is_empty() && expected_signed < 0 {
                continue;
            }
            // Feasible candidate range, clamped up front so
            // out-of-range candidates are not iterated (and
            // cannot be scanned uncharged across many hunks):
            // pos = cand + trim_l must satisfy
            // prev_end <= pos and pos + pattern.len() <=
            // working_len, and cand itself must be >= 0.
            // Steps whose two candidates are both infeasible
            // are skipped arithmetically; the order of the
            // feasible candidates is unchanged.
            if pattern.len() > working_len {
                continue;
            }
            let lo_cand = (prev_end as isize - trim_l as isize).max(0);
            let hi_cand = (working_len - pattern.len()) as isize - trim_l as isize;
            if hi_cand < lo_cand {
                continue;
            }
            let expected_cand = expected as isize;
            let first_step = if expected_cand < lo_cand {
                (lo_cand - expected_cand) as usize
            } else if expected_cand > hi_cand {
                (expected_cand - hi_cand) as usize
            } else {
                0
            };
            let last_step = steps.min(
                (lo_cand - expected_cand)
                    .unsigned_abs()
                    .max((hi_cand - expected_cand).unsigned_abs()),
            );
            let mut step = first_step;
            while step <= last_step {
                // Search order within a step: +step, then
                // -step (step 0 is just the expected spot).
                let offsets: [isize; 2] = [step as isize, -(step as isize)];
                let n_offsets = if step == 0 { 1 } else { 2 };
                for &off in &offsets[..n_offsets] {
                    let cand = expected_cand + off;
                    if cand < lo_cand || cand > hi_cand {
                        continue;
                    }
                    let pos = cand as usize + trim_l;
                    // pos >= prev_end, so the pattern region
                    // is untouched original text; convert to
                    // original coordinates for the compare.
                    let orig_pos = (pos as isize - delta) as usize;
                    let mut matched = true;
                    for (doc_line, pat_line) in lines[orig_pos..orig_pos + pattern.len()]
                        .iter()
                        .zip(&pattern)
                    {
                        // Charge the bytes the compare can
                        // touch: equal-length lines memcmp up
                        // to their length; unequal lengths
                        // are rejected on length alone. The
                        // per-line charge bounds tiny-line
                        // iteration counts.
                        let charge = if doc_line.len() == pat_line.len() {
                            doc_line.len() + SEARCH_LINE_CHARGE
                        } else {
                            SEARCH_LINE_CHARGE
                        };
                        if charge > search_budget {
                            return Err(format!(
                                "hunk {} offset search exceeds the comparison budget",
                                hunk_idx + 1
                            ));
                        }
                        search_budget -= charge;
                        if doc_line.as_str() != *pat_line {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        applied = Some((pos, trim_l, trim_r, fuzz));
                        break 'fuzz;
                    }
                }
                step += 1;
            }
        }
        let Some((pos, trim_l, trim_r, fuzz)) = applied else {
            return Err(format!(
                "hunk {} does not apply (context not found near line {})",
                hunk_idx + 1,
                hunk.old_start
            ));
        };
        let pattern_len = old_side.len() - trim_l - trim_r;
        // Replacement walks the hunk lines, skipping only the
        // trimmed context lines. Indexing new_side by the
        // old_side trim counts dropped inserts sitting
        // outside the context span and duplicated context.
        let replacement: Vec<String> = {
            let total_ctx = hunk
                .lines
                .iter()
                .filter(|l| l.kind == PatchLineKind::Context)
                .count();
            let mut ctx_seen = 0usize;
            let mut out = Vec::new();
            for line in &hunk.lines {
                match line.kind {
                    PatchLineKind::Delete => {}
                    PatchLineKind::Insert => out.push(line.text.clone()),
                    PatchLineKind::Context => {
                        ctx_seen += 1;
                        if ctx_seen > trim_l && ctx_seen <= total_ctx - trim_r {
                            out.push(line.text.clone());
                        }
                    }
                }
            }
            out
        };
        let reaches_eof = pos + pattern_len == working_len;
        // "\ No newline" honesty on both sides.
        if let Some(last_old) = old_side.last() {
            if last_old.no_newline_after && trim_r == 0 {
                if !reaches_eof || trailing {
                    return Err(format!(
                        "hunk {} expects no final newline, but the text has one (or more lines follow)",
                        hunk_idx + 1
                    ));
                }
            }
            // The converse (proof23): no marker asserts the
            // final old line IS terminated. Applying to an
            // unterminated file silently added the newline
            // and reported success.
            if !last_old.no_newline_after && trim_r == 0 && reaches_eof && !trailing {
                return Err(format!(
                    "hunk {} expects a final newline, but the text has none",
                    hunk_idx + 1
                ));
            }
        } else if trim_r == 0 && reaches_eof && !trailing && working_len > 0 {
            // Pure insertion at an unterminated EOF: a real
            // patch carries the last line as context/delete
            // with its marker; this shape would silently
            // terminate it.
            return Err(format!(
                "hunk {} inserts at an unterminated end of file with no context line",
                hunk_idx + 1
            ));
        }
        if old_side[..old_side.len().saturating_sub(1)]
            .iter()
            .any(|l| l.no_newline_after)
            || new_side[..new_side.len().saturating_sub(1)]
                .iter()
                .any(|l| l.no_newline_after)
            // A context line carrying the marker must be the
            // hunk's last line overall: inserts after a
            // no-newline line are not a real patch shape.
            || hunk
                .lines
                .iter()
                .take(hunk.lines.len().saturating_sub(1))
                .any(|l| l.kind == PatchLineKind::Context && l.no_newline_after)
        {
            return Err(format!(
                "hunk {} has a \\ No newline marker mid-file",
                hunk_idx + 1
            ));
        }
        let new_last_no_newline = new_side.last().is_some_and(|l| l.no_newline_after);
        if new_last_no_newline && trim_r == 0 && !reaches_eof {
            return Err(format!(
                "hunk {} inserts a no-newline line that is not at end of file",
                hunk_idx + 1
            ));
        }
        let replacement_len = replacement.len();
        // Record the edit in original coordinates instead of
        // splicing; the rebuild after the hunk loop applies
        // every edit in one forward pass.
        let orig_pos = (pos as isize - delta) as usize;
        edits.push((orig_pos, orig_pos + pattern_len, replacement));
        working_len = working_len - pattern_len + replacement_len;
        if reaches_eof {
            trailing = if replacement_len == 0 {
                working_len > 0
            } else {
                !(new_last_no_newline && trim_r == 0)
            };
        }
        prev_end = pos + replacement_len;
        delta += hunk.new_count as isize - hunk.old_count as isize;
        outcome.hunks_applied += 1;
        let offset = pos as isize - trim_l as isize - expected as isize;
        last_offset += offset;
        outcome.offsets.push(last_offset);
        outcome.fuzz_used.push(fuzz);
    }
    // One forward pass: untouched original segments and
    // hunk replacements interleaved. Edits are in order and
    // non-overlapping in original coordinates (each hunk
    // searched at or after the previous edit's end), so a
    // single cursor suffices; original strings are moved,
    // not cloned.
    let mut rebuilt: Vec<String> = Vec::with_capacity(working_len);
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        debug_assert!(start >= cursor && end <= orig_len);
        for line in &mut lines[cursor..start] {
            rebuilt.push(std::mem::take(line));
        }
        rebuilt.extend(replacement);
        cursor = end;
    }
    for line in &mut lines[cursor..] {
        rebuilt.push(std::mem::take(line));
    }
    debug_assert_eq!(rebuilt.len(), working_len);
    outcome.text = join_doc(&rebuilt, trailing);
    Ok(outcome)
}

impl Document {
    /// Dry-run a file patch against this document.
    pub fn check_patch(
        &self,
        file: &FilePatch,
        options: ApplyOptions,
    ) -> Result<ApplyOutcome, String> {
        apply_patch(&self.text, file, options)
    }

    /// Apply a file patch as one undo step. Returns the
    /// outcome; a patch that reproduces the current text
    /// changes nothing (no undo step, no dirty flag).
    pub fn apply_file_patch(
        &mut self,
        file: &FilePatch,
        options: ApplyOptions,
    ) -> Result<ApplyOutcome, String> {
        let outcome = apply_patch(&self.text, file, options)?;
        let cursor = self.cursor.min(outcome.text.len());
        if self.apply_formatted_text(outcome.text.clone(), cursor, cursor) {
            self.reseed_multi();
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff_texts;

    const SIMPLE: &str = "\
--- a/src/main.rs
+++ b/src/main.rs
@@ -1,3 +1,3 @@ fn main
 one
-two
+TWO
 three
";

    #[test]
    fn parses_and_applies_simple_patch() {
        let patch = parse_patch(SIMPLE).unwrap();
        assert_eq!(patch.files.len(), 1);
        let file = &patch.files[0];
        assert_eq!(file.old_path.as_deref(), Some("src/main.rs"));
        assert_eq!(file.new_path.as_deref(), Some("src/main.rs"));
        assert_eq!(file.hunks[0].section, "fn main");
        let out = apply_patch("one\ntwo\nthree\n", file, ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "one\nTWO\nthree\n");
        assert_eq!(out.offsets, vec![0]);
        assert_eq!((out.additions, out.deletions), (1, 1));
    }

    #[test]
    fn round_trips_render_unified() {
        let old = "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n";
        let new = "alpha\nBETA\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\niota\n";
        let rendered = diff_texts(old, new).render_unified("a/f.txt", "b/f.txt", 3);
        let patch = parse_patch(&rendered).unwrap();
        let out = apply_patch(old, &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, new);
        // And the reverse patch undoes it.
        let reversed = patch.reversed();
        let back = apply_patch(new, &reversed.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(back.text, old);
    }

    #[test]
    fn offset_search_finds_drifted_hunk() {
        let patch = parse_patch(SIMPLE).unwrap();
        let drifted = "header\nmore\none\ntwo\nthree\n";
        let out = apply_patch(drifted, &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "header\nmore\none\nTWO\nthree\n");
        assert_eq!(out.offsets, vec![2]);
        // With no offset allowance it refuses.
        let strict = ApplyOptions {
            max_offset: 0,
            fuzz: 0,
        };
        assert!(apply_patch(drifted, &patch.files[0], strict).is_err());
    }

    #[test]
    fn fuzz_drops_outer_context_only() {
        let text = "\
--- a/f
+++ b/f
@@ -1,5 +1,5 @@
 ctx-a
 ctx-b
-old
+new
 ctx-c
 ctx-d
";
        let patch = parse_patch(text).unwrap();
        let drifted = "CHANGED-a\nctx-b\nold\nctx-c\nctx-d\n";
        let fuzzy = ApplyOptions {
            max_offset: 0,
            fuzz: 1,
        };
        let out = apply_patch(drifted, &patch.files[0], fuzzy).unwrap();
        assert_eq!(out.text, "CHANGED-a\nctx-b\nnew\nctx-c\nctx-d\n");
        assert_eq!(out.fuzz_used, vec![1]);
        // Fuzz never drops the deleted line itself: a changed
        // `old` still refuses.
        let wrong = "ctx-a\nctx-b\nOTHER\nctx-c\nctx-d\n";
        assert!(apply_patch(wrong, &patch.files[0], fuzzy).is_err());
    }

    #[test]
    fn new_and_deleted_files_and_dev_null() {
        let text = "\
diff --git a/new.txt b/new.txt
new file mode 100644
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+hello
+world
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-gone
";
        let patch = parse_patch(text).unwrap();
        assert_eq!(patch.files.len(), 2);
        assert!(patch.files[0].is_new_file());
        assert!(patch.files[1].is_delete());
        let out = apply_patch("", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "hello\nworld\n");
        let out = apply_patch("gone\n", &patch.files[1], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "");
        assert_eq!(patch.stats().files, 2);
    }

    #[test]
    fn no_newline_markers_round_trip() {
        let text = "\
--- a/f
+++ b/f
@@ -1,2 +1,2 @@
 one
-two
\\ No newline at end of file
+TWO
\\ No newline at end of file
";
        let patch = parse_patch(text).unwrap();
        let out = apply_patch("one\ntwo", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "one\nTWO");
        // Same patch against a text WITH the final newline refuses.
        assert!(apply_patch("one\ntwo\n", &patch.files[0], ApplyOptions::default()).is_err());
        // Gaining a final newline.
        let gain = "\
--- a/f
+++ b/f
@@ -1 +1 @@
-two
\\ No newline at end of file
+TWO
";
        let patch = parse_patch(gain).unwrap();
        let out = apply_patch("two", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "TWO\n");
    }

    #[test]
    fn multi_hunk_with_delta_and_overlap_refusal() {
        let mut old = String::new();
        for n in 1..=20 {
            old.push_str(&format!("line{n}\n"));
        }
        let new = old
            .replace("line2\n", "line2\ninserted\n")
            .replace("line18\n", "LINE18\n");
        let rendered = diff_texts(&old, &new).render_unified("a/f", "b/f", 2);
        let patch = parse_patch(&rendered).unwrap();
        assert_eq!(patch.files[0].hunks.len(), 2);
        let out = apply_patch(&old, &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, new);
        // Overlapping hunks refuse instead of double-applying.
        let overlap = "\
--- a/f
+++ b/f
@@ -1,2 +1,2 @@
-a
+A
 b
@@ -1,2 +1,2 @@
 a
-b
+B
";
        let patch = parse_patch(overlap).unwrap();
        assert!(apply_patch("a\nb\n", &patch.files[0], ApplyOptions::default()).is_err());
    }

    #[test]
    fn format_patch_preamble_and_timestamps() {
        let text = "\
From abc123 Mon Sep 17 00:00:00 2001
Subject: [PATCH] fix thing

---
 f.txt | 2 +-
 1 file changed
--- a/f.txt\t2026-01-01 10:00:00
+++ b/f.txt\t2026-01-02 10:00:00
@@ -1 +1 @@
-old
+new
-- 
2.43.0
";
        let patch = parse_patch(text).unwrap();
        assert_eq!(patch.files.len(), 1);
        assert_eq!(patch.files[0].old_path.as_deref(), Some("f.txt"));
    }

    #[test]
    fn hostile_patches_refuse() {
        // Binary / combined.
        assert!(parse_patch("diff --git a/x b/x\nGIT binary patch\nliteral 3\n").is_err());
        assert!(parse_patch("diff --cc x\n@@@ -1,1 -1,1 +1,1 @@@\n").is_err());
        // Counts lie.
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n+c\n").is_err());
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1,5 +1 @@\n-a\n+b\n").is_err());
        // Malformed header / zero start with count.
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ nonsense @@\n-a\n").is_err());
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -0,1 +1 @@\n-a\n+b\n").is_err());
        // No patch at all.
        assert!(parse_patch("just some prose\n---\nmore\n").is_err());
        assert!(parse_patch("").is_err());
        // Marker with nothing before it.
        assert!(parse_patch(
            "--- a/f\n+++ b/f\n@@ -1 +1 @@\n\\ No newline at end of file\n-a\n+b\n"
        )
        .is_err());
        // Oversized.
        let big = "x".repeat(MAX_PATCH_BYTES + 1);
        assert!(parse_patch(&big).is_err());
    }

    #[test]
    fn safe_relative_path_rules() {
        assert!(is_safe_relative_path("src/main.rs"));
        assert!(is_safe_relative_path("a b/c-d_e.txt"));
        for bad in [
            "",
            "/etc/passwd",
            "../escape",
            "a/../../escape",
            "a//b",
            "./a",
            "a/./b",
            "C:\\windows",
            "a\\b",
            "a\0b",
        ] {
            assert!(!is_safe_relative_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn empty_context_lines_and_crlf_input() {
        // Context line whose leading space was stripped.
        let text = "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n\n-old\n+new\n tail\n";
        let patch = parse_patch(text).unwrap();
        let out = apply_patch("\nold\ntail\n", &patch.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "\nnew\ntail\n");
        // CRLF document text is normalised, not a mismatch.
        let patch = parse_patch(SIMPLE).unwrap();
        let out = apply_patch(
            "one\r\ntwo\r\nthree\r\n",
            &patch.files[0],
            ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(out.text, "one\nTWO\nthree\n");
    }

    #[test]
    fn document_apply_is_one_undo_step() {
        let mut doc = Document::untitled(1);
        doc.text = "one\ntwo\nthree\n".into();
        let patch = parse_patch(SIMPLE).unwrap();
        let out = doc
            .apply_file_patch(&patch.files[0], ApplyOptions::default())
            .unwrap();
        assert_eq!(out.hunks_applied, 1);
        assert_eq!(doc.text, "one\nTWO\nthree\n");
        assert!(doc.dirty);
        assert!(doc.undo());
        assert_eq!(doc.text, "one\ntwo\nthree\n");
        // A patch that reproduces the text is a no-op.
        let identity = parse_patch("--- a/f\n+++ b/f\n@@ -1 +1 @@\n one\n").unwrap();
        let mut doc2 = Document::untitled(2);
        doc2.text = "one\n".into();
        doc2.apply_file_patch(&identity.files[0], ApplyOptions::default())
            .unwrap();
        assert!(!doc2.dirty);
        assert!(!doc2.undo());
    }
    #[test]
    fn proof7_patch_fuzz_edge_inserts_not_dropped() {
        // Fuzz trim counts were computed on old_side (context
        // only) but applied by index to new_side (with
        // inserts): edge inserts were dropped and context
        // duplicated, reported as success.
        let text = "--- a/f\n+++ b/f\n@@ -1,3 +1,4 @@\n+NEW\n A\n-OLD\n+NEW2\n B\n";
        let patch = parse_patch(text).unwrap();
        let fuzzy = ApplyOptions {
            max_offset: 0,
            fuzz: 1,
        };
        let out = apply_patch("Z\nOLD\nB\n", &patch.files[0], fuzzy).unwrap();
        assert_eq!(out.text, "Z\nNEW\nNEW2\nB\n");
    }
    #[test]
    fn proof8_pure_insertion_hunk_position_is_exact() {
        // Empty old side matched every position: a hunk headed
        // at line 100 of a 3-line file inserted at EOF and
        // reported success with offset -97.
        let p = parse_patch("--- a/f\n+++ b/f\n@@ -100,0 +101 @@\n+inserted\n").unwrap();
        assert!(apply_patch("one\ntwo\nthree\n", &p.files[0], ApplyOptions::default()).is_err());
        // Empty hunk is not an applied hunk.
        let p = parse_patch("--- a/f\n+++ b/f\n@@ -1,0 +1,0 @@\n").unwrap();
        assert!(apply_patch("one\n", &p.files[0], ApplyOptions::default()).is_err());
        // A pure insertion at a real position still applies,
        // including at EOF and at the start.
        let p = parse_patch("--- a/f\n+++ b/f\n@@ -2,0 +3 @@\n+inserted\n").unwrap();
        let out = apply_patch("one\ntwo\nthree\n", &p.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "one\ntwo\ninserted\nthree\n");
        let p = parse_patch("--- a/f\n+++ b/f\n@@ -0,0 +1 @@\n+first\n").unwrap();
        let out = apply_patch("one\n", &p.files[0], ApplyOptions::default()).unwrap();
        assert_eq!(out.text, "first\none\n");
    }
    #[test]
    fn proof9_safe_path_rejects_format_spoofing() {
        for path in [
            "src/report\u{202e}cod.exe",
            "src/a\u{e0041}.txt",
            "src/a\u{13430}.txt",
            "src/a\u{2061}.txt",
            "src/a\u{1fffe}.txt",
        ] {
            assert!(!is_safe_relative_path(path), "{path:?} accepted");
        }
        assert!(is_safe_relative_path("src/résumé.txt"));
    }

    #[test]
    fn proof10_new_start_validated_and_stray_context_refused() {
        // new_start was never validated: a header claiming the
        // result lands at line 999 applied cleanly at line 1.
        let p = parse_patch("--- a/f\n+++ b/f\n@@ -1,1 +999,1 @@\n-old\n+new\n").unwrap();
        assert!(apply_patch("old\n", &p.files[0], ApplyOptions::default()).is_err());
        // A stray context line after a complete hunk was
        // silently dropped as preamble (stray +/- already err).
        assert!(parse_patch("--- a/f\n+++ b/f\n@@ -1,1 +1,1 @@\n-old\n+new\n stray\n").is_err());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_rename_only_file_not_dropped() {
        let text = "diff --git a/old b/new\nsimilarity index 100%\nrename from old\nrename to new\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n";
        let patch = parse_patch(text).unwrap();
        assert_eq!(patch.files.len(), 2, "{patch:?}");
        assert_eq!(patch.files[0].old_path.as_deref(), Some("old"));
        assert_eq!(patch.files[0].new_path.as_deref(), Some("new"));
    }
}
