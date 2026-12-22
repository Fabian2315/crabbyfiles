//! Batch rename: pattern placeholders plus plain find/replace.
//!
//! Pattern placeholders:
//! - `{name}` original stem, `{ext}` extension (no dot), `{fullname}`
//! - `{n}` sequence number, `{n:03}` zero-padded to width
//! - `{date}` file modified date `YYYY-MM-DD`, `{parent}` parent folder name
//! - `{{` / `}}` literal braces
//!
//! Find/replace is plain substring replacement (case-sensitive or not),
//! applied to the stem after pattern expansion. This is intentionally
//! "regex-lite": no regex engine, predictable behavior.

use std::path::{Path, PathBuf};

use crate::entry::format_date_utc;
use crate::ops::{rename_path, OpError, OpResult};

#[derive(Debug, Clone)]
pub struct RenameSpec {
    /// e.g. `"{name} ({n})"` or `"IMG_{n:04}.{ext}"`. Empty = keep name.
    pub pattern: String,
    pub find: String,
    pub replace: String,
    pub case_sensitive: bool,
    /// First sequence number.
    pub start: u64,
    /// Sequence increment.
    pub step: u64,
    /// Case transform for the stem.
    pub case: RenameCase,
}

impl Default for RenameSpec {
    fn default() -> Self {
        RenameSpec {
            pattern: String::new(),
            find: String::new(),
            replace: String::new(),
            case_sensitive: true,
            start: 1,
            step: 1,
            case: RenameCase::Keep,
        }
    }
}

/// One planned rename (old path → new file name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamePlan {
    pub from: PathBuf,
    pub new_name: String,
    /// True when another plan or an existing file targets the same name.
    pub conflict: bool,
}

fn expand_pattern(
    pattern: &str,
    stem: &str,
    ext: &str,
    fullname: &str,
    parent: &str,
    modified_unix: i64,
    n: u64,
) -> String {
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                out.push('{');
                continue;
            }
            let mut token = String::new();
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == '}' {
                    closed = true;
                    break;
                }
                token.push(inner);
            }
            if !closed {
                out.push('{');
                out.push_str(&token);
                break;
            }
            let (key, arg) = match token.split_once(':') {
                Some((k, a)) => (k, Some(a)),
                None => (token.as_str(), None),
            };
            match key {
                "name" => out.push_str(stem),
                "ext" => out.push_str(ext),
                "fullname" => out.push_str(fullname),
                "parent" => out.push_str(parent),
                "date" => out.push_str(&format_date_utc(modified_unix)),
                "n" => {
                    let width = arg
                        .and_then(|a| a.parse::<usize>().ok())
                        .unwrap_or(0)
                        .min(32);
                    out.push_str(&format!("{n:0width$}"));
                }
                _ => {
                    // Unknown placeholder: keep literally so mistakes are visible.
                    out.push('{');
                    out.push_str(&token);
                    out.push('}');
                }
            }
        } else if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
            out.push('}');
        } else {
            out.push(c);
        }
    }
    out
}

fn replace_plain(haystack: &str, find: &str, replace: &str, case_sensitive: bool) -> String {
    if find.is_empty() {
        return haystack.to_string();
    }
    if case_sensitive {
        return haystack.replace(find, replace);
    }
    // Lowercasing can change byte lengths and char counts
    // (U+0130 -> i + combining dot), so offsets in the lowered
    // string do not map linearly to the original. Build the
    // lowered form with a per-char map back to original byte
    // ranges and only accept matches aligned to original chars.
    let mut lower_hay = String::new();
    let mut map: Vec<(usize, usize, usize, usize)> = Vec::new(); // lower range, orig range
    for (orig_start, ch) in haystack.char_indices() {
        let lower_start = lower_hay.len();
        lower_hay.extend(ch.to_lowercase());
        map.push((
            lower_start,
            lower_hay.len(),
            orig_start,
            orig_start + ch.len_utf8(),
        ));
    }
    let lower_find = find.to_lowercase();
    if lower_find.is_empty() {
        return haystack.to_string();
    }
    let mut out = String::new();
    let mut orig_cursor = 0usize;
    let mut lower_cursor = 0usize;
    while let Some(rel) = lower_hay[lower_cursor..].find(&lower_find) {
        let pos = lower_cursor + rel;
        let end = pos + lower_find.len();
        let start_entry = map.iter().find(|e| e.0 == pos);
        let end_entry = map.iter().find(|e| e.1 == end);
        match (start_entry, end_entry) {
            (Some(se), Some(ee)) if se.2 >= orig_cursor => {
                out.push_str(&haystack[orig_cursor..se.2]);
                out.push_str(replace);
                orig_cursor = ee.3;
                lower_cursor = end;
            }
            _ => {
                // Unaligned (match starts/ends inside one char's
                // lowercase expansion): advance one lowered char.
                let next = lower_hay[pos..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
                lower_cursor = pos + next;
            }
        }
    }
    out.push_str(&haystack[orig_cursor..]);
    out
}

/// Compute the new name for one path under `spec` at sequence position `n`.
pub fn new_name_for(path: &Path, spec: &RenameSpec, n: u64) -> String {
    let fullname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| fullname.clone());
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let modified = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut name = if spec.pattern.is_empty() {
        fullname.clone()
    } else {
        expand_pattern(&spec.pattern, &stem, &ext, &fullname, &parent, modified, n)
    };
    if !spec.find.is_empty() {
        // Find/replace applies to the stem portion when the result still
        // ends with the original extension; otherwise to the whole name.
        if !ext.is_empty() && name.ends_with(&format!(".{ext}")) {
            let cut = name.len() - ext.len() - 1;
            let new_stem =
                replace_plain(&name[..cut], &spec.find, &spec.replace, spec.case_sensitive);
            name = format!("{new_stem}.{ext}");
        } else {
            name = replace_plain(&name, &spec.find, &spec.replace, spec.case_sensitive);
        }
    }
    if spec.case != RenameCase::Keep {
        // Transform the stem; keep the (possibly pattern-written)
        // extension after the last dot verbatim. A leading dot is a
        // hidden-file marker, not an extension separator.
        match name.rfind('.') {
            Some(dot) if dot > 0 => {
                name = format!("{}.{}", spec.case.apply(&name[..dot]), &name[dot + 1..]);
            }
            _ => name = spec.case.apply(&name),
        }
    }
    name
}

/// Plan a batch rename without touching the filesystem. Conflicts (with
/// existing files or within the batch) are flagged on each plan.
pub fn plan_batch_rename(paths: &[PathBuf], spec: &RenameSpec) -> Vec<RenamePlan> {
    let mut plans: Vec<RenamePlan> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| RenamePlan {
            from: path.clone(),
            new_name: new_name_for(
                path,
                spec,
                spec.start
                    .saturating_add((i as u64).saturating_mul(spec.step.max(1))),
            ),
            conflict: false,
        })
        .collect();
    // Names compare by canonical equivalence (case-folded and
    // normalization-folded), so a batch planned on Linux cannot
    // collide on Windows/macOS volumes.
    let key = |name: &str| crate::unicode_norm::equivalence_key(name);
    let old_names: Vec<String> = plans
        .iter()
        .map(|p| {
            p.from
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    for i in 0..plans.len() {
        let old_name = &old_names[i];
        let parent = plans[i].from.parent().map(|p| p.to_path_buf());
        let target_key = key(&plans[i].new_name);
        // A target that is another row's source is a chain/swap,
        // not a collision, while that row actually moves away.
        // (If that row is itself blocked, the batch is blocked
        // anyway: execution is all-or-nothing.)
        let moving_sources: Vec<&str> = plans
            .iter()
            .enumerate()
            .filter(|(j, other)| {
                *j != i
                    && other.from.parent() == plans[i].from.parent()
                    && other.new_name != old_names[*j]
            })
            .map(|(j, _)| old_names[j].as_str())
            .collect();
        let mut conflict = match parent.as_deref().and_then(|p| std::fs::read_dir(p).ok()) {
            // Scan the parent instead of `target.exists()`: on a
            // case-insensitive filesystem a case-only rename
            // (B.txt -> b.txt) makes the target "exist" because
            // it is the source itself, while on Linux a distinct
            // b.txt beside B.txt is a real collision. An entry
            // conflicts only when it is equivalent to the target
            // and is neither the source entry itself nor a
            // moving row's source.
            Some(entries) => entries.flatten().any(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name != *old_name
                    && !moving_sources.contains(&name.as_str())
                    && key(&name) == target_key
            }),
            // Parent unreadable: fall back to an existence probe,
            // exempting an equivalent-spelling rename of the
            // source itself and chain/swap targets.
            None => {
                let target = parent
                    .as_deref()
                    .map(|p| p.join(&plans[i].new_name))
                    .unwrap_or_else(|| PathBuf::from(&plans[i].new_name));
                target.exists()
                    && target_key != key(old_name)
                    && !moving_sources.iter().any(|n| key(n) == target_key)
            }
        };
        for (j, other) in plans.iter().enumerate() {
            if i != j
                && other.from.parent() == plans[i].from.parent()
                && key(&other.new_name) == target_key
            {
                conflict = true;
            }
            // Same source twice (or equivalent spellings of it,
            // which cannot coexist on an insensitive volume):
            // execution rejects it, so the preview must not
            // call either row ready.
            if i != j
                && other.from.parent() == plans[i].from.parent()
                && key(&old_names[j]) == key(old_name)
            {
                conflict = true;
            }
        }
        plans[i].conflict = conflict;
    }
    plans
}

/// Execute a batch rename. All-or-nothing validation first: if any plan
/// conflicts, nothing is renamed. Renames go through a temporary name so
/// swaps and case-only renames work.
pub fn batch_rename(paths: &[PathBuf], spec: &RenameSpec) -> OpResult<Vec<PathBuf>> {
    let plans = plan_batch_rename(paths, spec);
    if let Some(bad) = plans
        .iter()
        .find(|p| validate_new_name(&p.new_name).is_err())
    {
        return Err(OpError::InvalidInput(format!(
            "{}: {}",
            bad.new_name,
            validate_new_name(&bad.new_name).unwrap_err()
        )));
    }
    if let Some(bad) = plans.iter().find(|p| p.conflict) {
        return Err(OpError::Conflict(
            bad.from
                .parent()
                .map(|p| p.join(&bad.new_name))
                .unwrap_or_else(|| PathBuf::from(&bad.new_name)),
        ));
    }
    {
        let mut seen = std::collections::HashSet::new();
        if paths.iter().any(|p| !seen.insert(p.clone())) {
            return Err(OpError::InvalidInput(
                "batch rename contains the same source twice".into(),
            ));
        }
    }
    // Phase 1: move everything to temp names.
    let mut temps: Vec<PathBuf> = Vec::new();
    for (i, plan) in plans.iter().enumerate() {
        if plan
            .from
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            == Some(plan.new_name.clone())
        {
            temps.push(plan.from.clone());
            continue;
        }
        // A pre-existing file squatting on the predictable temp
        // name must not fail (or worse, be clobbered by) the batch.
        let mut attempt = 0u32;
        let temp_name = loop {
            let candidate = if attempt == 0 {
                format!(".crabby-rename-{}-{i}", std::process::id())
            } else {
                format!(".crabby-rename-{}-{i}-{attempt}", std::process::id())
            };
            let probe = plan
                .from
                .parent()
                .map(|p| p.join(&candidate))
                .unwrap_or_else(|| PathBuf::from(&candidate));
            if std::fs::symlink_metadata(&probe).is_err() {
                break candidate;
            }
            attempt += 1;
        };
        match rename_path(&plan.from, &temp_name) {
            Ok(temp) => temps.push(temp),
            Err(e) => {
                // Roll back completed temp renames.
                for (done, plan) in temps.iter().zip(plans.iter()) {
                    if done != &plan.from {
                        if let Some(orig) = plan.from.file_name() {
                            let _ = rename_path(done, &orig.to_string_lossy());
                        }
                    }
                }
                return Err(e);
            }
        }
    }
    // Phase 2: temp -> final. On failure roll back best-effort:
    // completed finals return to their temp names, then every
    // temp returns to its original name, so a failed batch does
    // not strand items under hidden temp names.
    let mut results: Vec<PathBuf> = Vec::new();
    for (temp, plan) in temps.iter().zip(plans.iter()) {
        if temp == &plan.from {
            results.push(plan.from.clone());
            continue;
        }
        match rename_path(temp, &plan.new_name) {
            Ok(done) => results.push(done),
            Err(e) => {
                for (done, temp, plan) in results
                    .iter()
                    .zip(temps.iter())
                    .zip(plans.iter())
                    .map(|((d, t), p)| (d, t, p))
                {
                    if temp != &plan.from && done != &plan.from {
                        if let Some(temp_name) = temp.file_name() {
                            let _ = rename_path(done, &temp_name.to_string_lossy());
                        }
                    }
                }
                for (temp, plan) in temps.iter().zip(plans.iter()) {
                    if temp != &plan.from {
                        if let Some(orig) = plan.from.file_name() {
                            let _ = rename_path(temp, &orig.to_string_lossy());
                        }
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(results)
}

/// Case transform applied to the stem (extension is preserved
/// verbatim unless the pattern itself rewrites it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenameCase {
    #[default]
    Keep,
    Lower,
    Upper,
    /// Capitalize each word (`my report-final` -> `My Report-Final`).
    Title,
}

impl RenameCase {
    pub fn next(self) -> RenameCase {
        match self {
            RenameCase::Keep => RenameCase::Lower,
            RenameCase::Lower => RenameCase::Upper,
            RenameCase::Upper => RenameCase::Title,
            RenameCase::Title => RenameCase::Keep,
        }
    }
    fn apply(self, stem: &str) -> String {
        match self {
            RenameCase::Keep => stem.to_string(),
            RenameCase::Lower => stem.to_lowercase(),
            RenameCase::Upper => stem.to_uppercase(),
            RenameCase::Title => {
                let mut out = String::with_capacity(stem.len());
                let mut word_start = true;
                for c in stem.chars() {
                    if c.is_alphanumeric() {
                        if word_start {
                            out.extend(c.to_uppercase());
                        } else {
                            out.extend(c.to_lowercase());
                        }
                        word_start = false;
                    } else {
                        out.push(c);
                        word_start = true;
                    }
                }
                out
            }
        }
    }
}

/// Why a planned name cannot be used, or that it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameStatus {
    Ready,
    /// New name equals the current name; nothing to do.
    Unchanged,
    /// Another file already has the target name.
    ConflictExisting,
    /// Two entries in this batch target the same name
    /// (compared case-insensitively, Windows/Explorer semantics).
    ConflictInBatch,
    /// The name itself is not a legal file name.
    Invalid(&'static str),
}

impl RenameStatus {
    pub fn is_blocking(self) -> bool {
        matches!(
            self,
            RenameStatus::ConflictExisting
                | RenameStatus::ConflictInBatch
                | RenameStatus::Invalid(_)
        )
    }
    /// Short label for the preview pill.
    pub fn label(self) -> &'static str {
        match self {
            RenameStatus::Ready => "Ready",
            RenameStatus::Unchanged => "Unchanged",
            RenameStatus::ConflictExisting => "Name taken",
            RenameStatus::ConflictInBatch => "Duplicate",
            RenameStatus::Invalid(_) => "Invalid",
        }
    }
}

/// One preview row: the plan plus its analyzed status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamePreview {
    pub plan: RenamePlan,
    pub status: RenameStatus,
}

/// Tallies over a preview, for the dialog summary bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenameSummary {
    pub ready: usize,
    pub unchanged: usize,
    pub conflicts: usize,
    pub invalid: usize,
}

impl RenameSummary {
    pub fn total(&self) -> usize {
        self.ready + self.unchanged + self.conflicts + self.invalid
    }
    /// True when Enter may apply the batch.
    pub fn can_apply(&self) -> bool {
        self.ready > 0 && self.conflicts == 0 && self.invalid == 0
    }
}

/// Validate a single file name (not a path). Rules are the union of
/// POSIX and Windows/Explorer rules so a batch planned here is
/// legal on every platform CrabbyFiles runs on.
pub fn validate_new_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("name is empty");
    }
    if name == "." || name == ".." {
        return Err("name is . or ..");
    }
    if name.contains('/') || name.contains('\\') {
        return Err("contains a path separator");
    }
    if name.chars().any(|c| {
        (c as u32) < 0x20
            || (0x7f..=0x9f).contains(&(c as u32))
            || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
            // Canonical format/bidi/invisible set: a name that
            // displays as a different name is a spoofing vector.
            || crate::dup_detect::is_hostile_char(c)
    }) {
        return Err("contains a character Windows forbids");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("ends with a dot or space");
    }
    if name.len() > 255 {
        return Err("longer than 255 bytes");
    }
    let stem = name.split('.').next().unwrap_or(name);
    // Windows strips trailing dots/spaces from the stem too, so
    // "CON .txt" still opens the console device.
    let upper = stem.trim_end_matches(['.', ' ']).to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || ((upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.len() == 4
        && upper.as_bytes()[3].is_ascii_digit()
        && upper.as_bytes()[3] != b'0')
        // Windows also reserves the superscript spellings
        // COM\u{b9}..COM\u{b3} / LPT\u{b9}..LPT\u{b3}.
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(&upper[3..], "\u{b9}" | "\u{b2}" | "\u{b3}"))
    {
        return Err("reserved Windows device name");
    }
    Ok(())
}

/// Plan + analyze a batch for preview: per-row status and summary.
/// Pure planning; touches the filesystem only to check whether a
/// target name already exists (same check as [`plan_batch_rename`]).
pub fn analyze_batch_rename(
    paths: &[PathBuf],
    spec: &RenameSpec,
) -> (Vec<RenamePreview>, RenameSummary) {
    let plans = plan_batch_rename(paths, spec);
    // Case-insensitive target keys per parent folder.
    let key = |plan: &RenamePlan| {
        let parent = plan
            .from
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!(
            "{parent}\u{1}{}",
            crate::unicode_norm::equivalence_key(&plan.new_name)
        )
    };
    let mut summary = RenameSummary::default();
    let previews: Vec<RenamePreview> = plans
        .iter()
        .enumerate()
        .map(|(i, plan)| {
            let old_name = plan
                .from
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let status = if let Err(why) = validate_new_name(&plan.new_name) {
                RenameStatus::Invalid(why)
            } else if plan.new_name == old_name {
                RenameStatus::Unchanged
            } else if plans
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && key(other) == key(plan))
            {
                RenameStatus::ConflictInBatch
            } else if plan.conflict {
                RenameStatus::ConflictExisting
            } else {
                RenameStatus::Ready
            };
            match status {
                RenameStatus::Ready => summary.ready += 1,
                RenameStatus::Unchanged => summary.unchanged += 1,
                RenameStatus::ConflictExisting | RenameStatus::ConflictInBatch => {
                    summary.conflicts += 1
                }
                RenameStatus::Invalid(_) => summary.invalid += 1,
            }
            RenamePreview {
                plan: plan.clone(),
                status,
            }
        })
        .collect();
    (previews, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;
    use std::fs;

    #[test]
    fn pattern_placeholders() {
        let dir = TempDir::new("batch");
        let a = dir.write("photo.jpg", b"x");
        let spec = RenameSpec {
            pattern: "IMG_{n:04}_{name}.{ext}".into(),
            start: 7,
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 7), "IMG_0007_photo.jpg");

        let spec = RenameSpec {
            pattern: "{parent}-{n}-{fullname}".into(),
            ..Default::default()
        };
        let name = new_name_for(&a, &spec, 3);
        assert!(name.ends_with("-3-photo.jpg"), "{name}");

        let spec = RenameSpec {
            pattern: "{date}_{name}.{ext}".into(),
            ..Default::default()
        };
        let name = new_name_for(&a, &spec, 1);
        assert_eq!(name.len(), "2026-01-01_photo.jpg".len());
        assert!(name.ends_with("_photo.jpg"));

        // Unknown placeholders stay literal; braces escape.
        let spec = RenameSpec {
            pattern: "{{n}}-{bogus}".into(),
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "{n}-{bogus}");
    }

    #[test]
    fn find_replace_plain_and_case_insensitive() {
        let dir = TempDir::new("findreplace");
        let a = dir.write("My Report final.txt", b"x");
        let spec = RenameSpec {
            find: "final".into(),
            replace: "v2".into(),
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "My Report v2.txt");

        let spec = RenameSpec {
            find: "report".into(),
            replace: "summary".into(),
            case_sensitive: false,
            ..Default::default()
        };
        assert_eq!(new_name_for(&a, &spec, 1), "My summary final.txt");
    }

    #[test]
    fn batch_rename_executes_sequence() {
        let dir = TempDir::new("batchrun");
        let paths: Vec<PathBuf> = ["a.txt", "b.txt", "c.txt"]
            .iter()
            .map(|n| dir.write(n, b"x"))
            .collect();
        let spec = RenameSpec {
            pattern: "doc-{n:02}.{ext}".into(),
            ..Default::default()
        };
        let results = batch_rename(&paths, &spec).unwrap();
        let names: Vec<String> = results
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["doc-01.txt", "doc-02.txt", "doc-03.txt"]);
        assert!(results.iter().all(|p| p.exists()));
    }

    #[test]
    fn batch_rename_swap_and_conflict_detection() {
        let dir = TempDir::new("batchswap");
        let a = dir.write("one.txt", b"1");
        let b = dir.write("two.txt", b"2");
        // Swap via find/replace would conflict in planning; pattern swap:
        let spec = RenameSpec {
            pattern: "{name}.{ext}".into(),
            find: "one".into(),
            replace: "two".into(),
            ..Default::default()
        };
        let plans = plan_batch_rename(std::slice::from_ref(&a), &spec);
        assert!(plans[0].conflict); // two.txt exists
        assert!(batch_rename(std::slice::from_ref(&a), &spec).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"1");
        assert_eq!(fs::read(&b).unwrap(), b"2");
    }

    #[test]
    fn case_transforms_apply_to_stem_only() {
        let dir = TempDir::new("renamecase");
        let a = dir.write("my REPORT-final.PDF", b"x");
        for (case, want) in [
            (RenameCase::Lower, "my report-final.PDF"),
            (RenameCase::Upper, "MY REPORT-FINAL.PDF"),
            (RenameCase::Title, "My Report-Final.PDF"),
            (RenameCase::Keep, "my REPORT-final.PDF"),
        ] {
            let spec = RenameSpec {
                case,
                ..Default::default()
            };
            assert_eq!(new_name_for(&a, &spec, 1), want);
        }
        assert_eq!(RenameCase::Title.next(), RenameCase::Keep);
    }

    #[test]
    fn validate_new_name_windows_and_posix_rules() {
        for ok in [
            "report.pdf",
            ".hidden",
            "a b-c_d.txt",
            "COM10.txt",
            "console.txt",
        ] {
            assert!(validate_new_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "a/b.txt", "a\\b.txt", "a:b.txt", "a?.txt", "name.", "name ", "CON",
            "con.txt", "COM1", "lpt9.log",
        ] {
            assert!(validate_new_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_new_name(&"x".repeat(256)).is_err());
    }

    #[test]
    fn analyze_preview_statuses_and_summary() {
        let dir = TempDir::new("renameanalyze");
        let a = dir.write("a.txt", b"1");
        let b = dir.write("B.txt", b"2");
        let _taken = dir.write("taken.txt", b"3");
        // a -> taken (existing), B -> b (case-only, ready: target is
        // itself under case-insensitive compare but name differs).
        let spec = RenameSpec {
            pattern: "{name}.{ext}".into(),
            find: "a".into(),
            replace: "taken".into(),
            case: RenameCase::Lower,
            ..Default::default()
        };
        let (previews, summary) = analyze_batch_rename(&[a.clone(), b.clone()], &spec);
        assert_eq!(previews[0].status, RenameStatus::ConflictExisting);
        assert_eq!(previews[1].status, RenameStatus::Ready);
        assert_eq!(summary.conflicts, 1);
        // Case-insensitive existing target: a -> TAKEN.txt collides
        // with taken.txt even on a case-sensitive filesystem
        // (Explorer semantics, same as the in-batch check below).
        let spec = RenameSpec {
            pattern: "TAKEN.txt".into(),
            ..Default::default()
        };
        let (previews, _) = analyze_batch_rename(std::slice::from_ref(&a), &spec);
        assert_eq!(previews[0].status, RenameStatus::ConflictExisting);
        assert!(!summary.can_apply());
        // In-batch duplicate differing only by case.
        let spec = RenameSpec {
            pattern: "Same-{n}.txt".into(),
            start: 1,
            step: 0,
            ..Default::default()
        };
        // step 0 is clamped to 1 by planning; force duplicate via find/replace instead:
        let spec = RenameSpec {
            pattern: "same.txt".into(),
            ..spec
        };
        let (previews, summary) = analyze_batch_rename(&[a.clone(), b.clone()], &spec);
        assert!(previews
            .iter()
            .all(|p| p.status == RenameStatus::ConflictInBatch));
        assert_eq!(summary.conflicts, 2);
        // Invalid + unchanged.
        let spec = RenameSpec {
            pattern: "bad/name.txt".into(),
            ..Default::default()
        };
        let (previews, summary) = analyze_batch_rename(std::slice::from_ref(&a), &spec);
        assert!(matches!(previews[0].status, RenameStatus::Invalid(_)));
        assert_eq!(summary.invalid, 1);
        assert!(batch_rename(std::slice::from_ref(&a), &spec).is_err());
        assert!(a.exists());
        let (previews, summary) =
            analyze_batch_rename(std::slice::from_ref(&a), &RenameSpec::default());
        assert_eq!(previews[0].status, RenameStatus::Unchanged);
        assert_eq!(summary.unchanged, 1);
        assert!(!summary.can_apply());
    }

    #[test]
    fn chief_lane1_huge_width_and_sequence_overflow_bounded() {
        let dir = TempDir::new("lane1-width");
        let a = dir.write("a.txt", b"x");
        let spec = RenameSpec {
            pattern: "{n:999999}".into(),
            ..Default::default()
        };
        assert!(new_name_for(&a, &spec, 1).len() <= 64);
        let spec = RenameSpec {
            pattern: "{n}".into(),
            start: u64::MAX,
            step: u64::MAX,
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a.clone(), a], &spec);
        assert_eq!(plans[1].new_name, u64::MAX.to_string());
    }
    #[test]
    fn chief_lane1_case_insensitive_replace_unicode_expansion() {
        // U+0130 lowercases to two chars; offset math must not panic or corrupt.
        assert_eq!(replace_plain("\u{130}a", "A", "b", false), "\u{130}b");
        assert_eq!(replace_plain("STRASSE", "strasse", "x", false), "x");
        assert_eq!(replace_plain("a\u{130}b", "b", "c", false), "a\u{130}c");
    }
    #[test]
    fn chief_lane1_validate_reserved_and_bidi() {
        for bad in [
            "CONIN$.txt",
            "CONOUT$",
            "CLOCK$.txt",
            "a\u{202e}txt",
            "a\u{7f}.txt",
            "a\u{85}.txt",
            "CON .txt",
        ] {
            assert!(validate_new_name(bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn chief_lane1_batch_temp_name_collision_avoided() {
        let dir = TempDir::new("lane1-tempcol");
        let a = dir.write("a.txt", b"a");
        let squatter = dir.write(&format!(".crabby-rename-{}-0", std::process::id()), b"keep");
        let spec = RenameSpec {
            pattern: "b.txt".into(),
            ..Default::default()
        };
        let out = batch_rename(std::slice::from_ref(&a), &spec).unwrap();
        assert_eq!(fs::read(&out[0]).unwrap(), b"a");
        assert_eq!(fs::read(&squatter).unwrap(), b"keep");
    }
}

#[cfg(test)]
mod proof112_tests {
    use super::*;
    #[test]
    fn proof112_canonical_format_set() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{115f}',
            '\u{17b4}',
            '\u{180e}',
            '\u{206a}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(validate_new_name(&format!("a{c}b.txt")).is_err(), "{c:?}");
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_validate_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(validate_new_name(&format!("report{c}.txt")).is_err(), "{c:?} accepted");
        }
        assert!(validate_new_name("report.txt").is_ok());
    }
}

#[cfg(test)]
mod chief1741_tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    #[test]
    fn chief1741_batch_chain_execute_and_reserved_superscript() {
        // Chain a1->a2, a2->a3: a2 exists but is itself moving away,
        // so it is not a conflict; temp staging executes it.
        let dir = TempDir::new("chief1741-chain");
        let a1 = dir.write("a1.txt", b"one");
        let a2 = dir.write("a2.txt", b"two");
        let spec = RenameSpec {
            pattern: "a{n}.txt".into(),
            start: 2,
            ..Default::default()
        };
        let plans = plan_batch_rename(&[a1.clone(), a2.clone()], &spec);
        assert!(!plans[0].conflict && !plans[1].conflict, "{plans:?}");
        let out = batch_rename(&[a1, a2], &spec).unwrap();
        assert_eq!(std::fs::read(&out[0]).unwrap(), b"one");
        assert_eq!(std::fs::read(&out[1]).unwrap(), b"two");
        assert!(out[0].ends_with("a2.txt") && out[1].ends_with("a3.txt"));
        // Target taken by a non-moving file still conflicts.
        let a = dir.write("a.txt", b"a");
        let _b = dir.write("b.txt", b"b");
        let spec = RenameSpec {
            pattern: "b.txt".into(),
            ..Default::default()
        };
        assert!(plan_batch_rename(std::slice::from_ref(&a), &spec)[0].conflict);
        for bad in ["COM\u{b9}.txt", "LPT\u{b2}.txt", "com\u{b3}"] {
            assert!(validate_new_name(bad).is_err(), "{bad:?} accepted");
        }
        // NFC target colliding with existing NFD file conflicts.
        let _nfd = dir.write("cafe\u{301}.txt", b"x");
        let spec = RenameSpec {
            pattern: "caf\u{e9}.txt".into(),
            ..Default::default()
        };
        assert!(
            plan_batch_rename(std::slice::from_ref(&a), &spec)[0].conflict,
            "NFC target vs existing NFD not flagged"
        );
    }
}
