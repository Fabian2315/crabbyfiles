//! Leap-14: smart-folder rule planner/evaluator (search side).
//!
//! Distinct from the neighbours, deliberately:
//! - `file_search::SavedSearchStore` persists a name + query
//!   STRING and run counts. It has no structured criteria, no
//!   match explanation, and evaluating it means running the
//!   operator query language against the index.
//! - `explain` explains a query string; `federation` ranks
//!   candidates across sources; `index_maintenance` decides
//!   what enters the index. None of them answer "which of
//!   these files belong in the 'Large PDFs from this month'
//!   folder, and why?".
//! - This module is that structured rule layer: a smart
//!   folder is a bounded list of typed criteria (kind,
//!   extension, size, dates, path, tags, hidden, name,
//!   content excerpt) combined with all/any, evaluated purely
//!   over caller-supplied file entries, with a per-match
//!   explanation naming the criteria that matched.
//!
//! What it decides, purely and deterministically:
//! - Validation of a folder definition (all problems at
//!   once): empty/oversized name, no criteria, too many
//!   criteria, empty/invalid criterion values, contradictory
//!   size bounds, out-of-range limit. An invalid folder
//!   evaluates to NO matches (fail-closed) with errors
//!   reported — a broken rule must never silently widen into
//!   "match everything".
//! - Evaluation over at most `MAX_ENTRIES` caller-supplied
//!   entries: invalid entries (control characters, oversized
//!   fields) are skipped and counted, future-dated entries
//!   never satisfy "within N days" (clock-skew/hostile
//!   timestamps fail closed), results are sorted
//!   deterministically and capped with the pre-cap total
//!   reported honestly.
//! - Preset folders (recent documents, large files, images
//!   this month, PDFs, screenshots) that all pass validation,
//!   and a bounded, strict text export/import of a folder
//!   definition so it can be saved/shared like a saved
//!   search without inventing a file format per surface.
//!
//! Honest planner only: nothing here walks a filesystem,
//! opens the index, reads file contents (content matching is
//! over a caller-supplied excerpt only), moves files, or
//! creates a real directory. A smart folder is a view; the
//! host renders it and the integrator wires it to Explorer.
//! No telemetry; entry names/paths are caller-supplied and
//! echoed only for matches, truncated.

use std::collections::BTreeMap;

pub const MAX_ENTRIES: usize = 16_384;
pub const MAX_CRITERIA: usize = 32;
pub const MAX_NAME_CHARS: usize = 80;
pub const MAX_DESCRIPTION_CHARS: usize = 280;
pub const MAX_VALUE_CHARS: usize = 256;
pub const MAX_EXTENSIONS: usize = 32;
pub const MAX_KINDS: usize = 16;
pub const MAX_TAGS_PER_ENTRY: usize = 32;
pub const MAX_PATH_CHARS: usize = 1_024;
pub const MAX_EXCERPT_CHARS: usize = 4_096;
pub const MAX_LIMIT: usize = 500;
pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_WITHIN_DAYS: u32 = 3_650;
/// Timestamps further than this into the future are untrusted.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;
pub const EXPORT_HEADER: &str = "crabby-smart-folder\t1";
const MAX_IMPORT_BYTES: usize = 64 * 1024;
const DAY_SECS: i64 = 86_400;

// ------------------------------------------------------------------ types

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Document,
    Image,
    Video,
    Audio,
    Archive,
    Code,
    Spreadsheet,
    Presentation,
    Pdf,
    Folder,
    Other,
}

impl FileKind {
    pub const ALL: [FileKind; 11] = [
        FileKind::Document,
        FileKind::Image,
        FileKind::Video,
        FileKind::Audio,
        FileKind::Archive,
        FileKind::Code,
        FileKind::Spreadsheet,
        FileKind::Presentation,
        FileKind::Pdf,
        FileKind::Folder,
        FileKind::Other,
    ];
    pub fn id(self) -> &'static str {
        match self {
            FileKind::Document => "document",
            FileKind::Image => "image",
            FileKind::Video => "video",
            FileKind::Audio => "audio",
            FileKind::Archive => "archive",
            FileKind::Code => "code",
            FileKind::Spreadsheet => "spreadsheet",
            FileKind::Presentation => "presentation",
            FileKind::Pdf => "pdf",
            FileKind::Folder => "folder",
            FileKind::Other => "other",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        FileKind::ALL.iter().copied().find(|k| k.id() == id)
    }
    /// Classify by extension (lowercase, no dot). Unknown or
    /// missing extensions are `Other`, never guessed further.
    pub fn from_extension(ext: &str) -> FileKind {
        match ext
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "pdf" => FileKind::Pdf,
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "tiff" => {
                FileKind::Image
            }
            "mp4" | "mkv" | "mov" | "avi" | "webm" => FileKind::Video,
            "mp3" | "wav" | "flac" | "ogg" | "m4a" => FileKind::Audio,
            "zip" | "tar" | "gz" | "xz" | "7z" | "rar" => FileKind::Archive,
            "rs" | "py" | "js" | "ts" | "c" | "h" | "cpp" | "java" | "go" | "sh" | "html"
            | "css" | "json" | "toml" => FileKind::Code,
            "xls" | "xlsx" | "csv" | "ods" => FileKind::Spreadsheet,
            "ppt" | "pptx" | "odp" => FileKind::Presentation,
            "doc" | "docx" | "txt" | "md" | "rtf" | "odt" => FileKind::Document,
            _ => FileKind::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchMode {
    All,
    Any,
}

impl MatchMode {
    pub fn id(self) -> &'static str {
        match self {
            MatchMode::All => "all",
            MatchMode::Any => "any",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "all" => Some(MatchMode::All),
            "any" => Some(MatchMode::Any),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartSort {
    ModifiedDesc,
    CreatedDesc,
    SizeDesc,
    NameAsc,
}

impl SmartSort {
    pub fn id(self) -> &'static str {
        match self {
            SmartSort::ModifiedDesc => "modified-desc",
            SmartSort::CreatedDesc => "created-desc",
            SmartSort::SizeDesc => "size-desc",
            SmartSort::NameAsc => "name-asc",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "modified-desc" => Some(SmartSort::ModifiedDesc),
            "created-desc" => Some(SmartSort::CreatedDesc),
            "size-desc" => Some(SmartSort::SizeDesc),
            "name-asc" => Some(SmartSort::NameAsc),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Criterion {
    NameContains(String),
    NameStartsWith(String),
    ExtensionIn(Vec<String>),
    KindIn(Vec<FileKind>),
    SizeAtLeast(u64),
    SizeAtMost(u64),
    ModifiedWithinDays(u32),
    ModifiedBefore(i64),
    CreatedWithinDays(u32),
    PathContains(String),
    /// Path is under this prefix (segment-aware: `/a/b` does
    /// not match `/a/bc`).
    PathUnder(String),
    Tag(String),
    Hidden(bool),
    /// Over the caller-supplied excerpt only.
    ContentContains(String),
}

fn bounded_label(v: &str) -> String {
    // Labels are built during validation, before length checks
    // pass: a hostile value must not make the label (or an
    // error carrying it) unbounded.
    let mut out: String = v.chars().take(80).collect();
    if v.chars().count() > 80 {
        out.push_str("...");
    }
    out
}

impl Criterion {
    /// Short human label for match explanations / rule chips.
    pub fn label(&self) -> String {
        match self {
            Criterion::NameContains(v) => format!("name contains {:?}", bounded_label(v)),
            Criterion::NameStartsWith(v) => format!("name starts with {:?}", bounded_label(v)),
            // Labels are built during validation, before length
            // checks pass, so they must stay bounded even for a
            // hostile definition with a huge list/value.
            Criterion::ExtensionIn(v) => format!(
                "extension in [{}{}]",
                v.iter()
                    .take(MAX_EXTENSIONS)
                    .map(|e| e.chars().take(24).collect::<String>())
                    .collect::<Vec<_>>()
                    .join(", "),
                if v.len() > MAX_EXTENSIONS {
                    ", ..."
                } else {
                    ""
                }
            ),
            Criterion::KindIn(v) => format!(
                "kind in [{}{}]",
                v.iter()
                    .take(MAX_KINDS)
                    .map(|k| k.id())
                    .collect::<Vec<_>>()
                    .join(", "),
                if v.len() > MAX_KINDS { ", ..." } else { "" }
            ),
            Criterion::SizeAtLeast(n) => format!("size at least {n} bytes"),
            Criterion::SizeAtMost(n) => format!("size at most {n} bytes"),
            Criterion::ModifiedWithinDays(d) => format!("modified within {d} day(s)"),
            Criterion::ModifiedBefore(t) => format!("modified before {t}"),
            Criterion::CreatedWithinDays(d) => format!("created within {d} day(s)"),
            Criterion::PathContains(v) => format!("path contains {:?}", bounded_label(v)),
            Criterion::PathUnder(v) => format!("under {:?}", bounded_label(v)),
            Criterion::Tag(v) => format!("tagged {:?}", bounded_label(v)),
            Criterion::Hidden(true) => "hidden".to_string(),
            Criterion::Hidden(false) => "not hidden".to_string(),
            Criterion::ContentContains(v) => format!("content contains {:?}", bounded_label(v)),
        }
    }
    fn kind_id(&self) -> &'static str {
        match self {
            Criterion::NameContains(_) => "name-contains",
            Criterion::NameStartsWith(_) => "name-starts-with",
            Criterion::ExtensionIn(_) => "extension-in",
            Criterion::KindIn(_) => "kind-in",
            Criterion::SizeAtLeast(_) => "size-at-least",
            Criterion::SizeAtMost(_) => "size-at-most",
            Criterion::ModifiedWithinDays(_) => "modified-within-days",
            Criterion::ModifiedBefore(_) => "modified-before",
            Criterion::CreatedWithinDays(_) => "created-within-days",
            Criterion::PathContains(_) => "path-contains",
            Criterion::PathUnder(_) => "path-under",
            Criterion::Tag(_) => "tag",
            Criterion::Hidden(_) => "hidden",
            Criterion::ContentContains(_) => "content-contains",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartFolder {
    pub name: String,
    pub description: String,
    pub match_mode: MatchMode,
    pub criteria: Vec<Criterion>,
    pub sort: SmartSort,
    pub limit: usize,
}

impl SmartFolder {
    pub fn new(name: &str, criteria: Vec<Criterion>) -> Self {
        Self {
            name: name.to_string(),
            description: String::new(),
            match_mode: MatchMode::All,
            criteria,
            sort: SmartSort::ModifiedDesc,
            limit: DEFAULT_LIMIT,
        }
    }
}

/// One caller-supplied file entry. No filesystem access here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub name: String,
    pub kind: FileKind,
    pub size_bytes: u64,
    pub modified_unix: i64,
    pub created_unix: Option<i64>,
    pub tags: Vec<String>,
    pub hidden: bool,
    pub content_excerpt: Option<String>,
}

impl FileEntry {
    pub fn new(path: &str, size_bytes: u64, modified_unix: i64) -> Self {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
        let ext = match name.rsplit_once('.') {
            Some((stem, e)) if !stem.is_empty() => e,
            _ => "",
        };
        Self {
            kind: FileKind::from_extension(ext),
            hidden: name.starts_with('.'),
            path: path.to_string(),
            name,
            size_bytes,
            modified_unix,
            created_unix: None,
            tags: Vec::new(),
            content_excerpt: None,
        }
    }
    pub fn extension(&self) -> String {
        // A leading dot marks a dotfile, not an extension:
        // `.pdf` has no extension, `a.pdf` does.
        match self.name.rsplit_once('.') {
            Some((stem, e)) if !stem.is_empty() => e.to_ascii_lowercase(),
            _ => String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartMatch {
    pub path: String,
    pub name: String,
    pub kind: FileKind,
    pub size_bytes: u64,
    pub modified_unix: i64,
    /// Labels of the criteria this entry satisfied (all of
    /// them in `All` mode; the satisfied subset in `Any`).
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SmartFolderResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub matches: Vec<SmartMatch>,
    /// Matches before the limit cap.
    pub matched_total: usize,
    pub scanned: usize,
    /// Entries beyond `MAX_ENTRIES`, not evaluated.
    pub truncated_entries: usize,
    /// Entries skipped as invalid (control chars / oversized).
    pub invalid_entries: usize,
    /// (kind id, count) over matched_total, sorted by count
    /// desc then kind id.
    pub counts_by_kind: Vec<(String, usize)>,
    pub total_size_bytes: u64,
}

impl SmartFolderResult {
    pub fn summary(&self, folder_name: &str) -> String {
        let shown: String = folder_name
            .chars()
            .filter(|c| !c.is_control() && !crate::model::is_format_char(*c))
            .take(MAX_NAME_CHARS)
            .collect();
        if !self.valid {
            return format!(
                "smart folder {shown:?} is invalid ({} error(s)); no matches",
                self.errors.len()
            );
        }
        format!(
            "smart folder {shown:?}: {} match(es) of {} scanned{}",
            self.matched_total,
            self.scanned,
            if self.matches.len() < self.matched_total {
                format!(" (showing {})", self.matches.len())
            } else {
                String::new()
            }
        )
    }
}

// ------------------------------------------------------------------ validation

fn bad_text(v: &str, max: usize) -> bool {
    v.trim().is_empty()
        || v.trim() != v
        || v.chars().count() > max
        || v.chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
}

fn valid_extension(ext: &str) -> bool {
    // One optional leading dot, no padding: '..pdf' and
    // ' pdf' are not extensions however they normalise.
    let e = ext.strip_prefix('.').unwrap_or(ext);
    !e.is_empty() && e.chars().count() <= 16 && e.chars().all(|c| c.is_ascii_alphanumeric())
}

fn criterion_key(c: &Criterion) -> String {
    let text = |v: &String| v.trim().to_ascii_lowercase();
    match c {
        Criterion::NameContains(v) => format!("name-contains:{}", text(v)),
        Criterion::NameStartsWith(v) => format!("name-starts-with:{}", text(v)),
        Criterion::PathContains(v) => format!("path-contains:{}", text(v)),
        Criterion::PathUnder(v) => format!("path-under:{}", text(v)),
        Criterion::Tag(v) => format!("tag:{}", text(v)),
        Criterion::ContentContains(v) => format!("content-contains:{}", text(v)),
        Criterion::ExtensionIn(v) => {
            // Bounded: an oversized list is already invalid;
            // sorting a million hostile strings to say so is
            // the DoS validation exists to prevent.
            let mut exts: Vec<String> = v
                .iter()
                .take(MAX_EXTENSIONS)
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .collect();
            exts.sort();
            format!("extension-in:{}:{}", v.len(), exts.join(","))
        }
        Criterion::KindIn(v) => {
            let mut kinds: Vec<&str> = v.iter().take(MAX_KINDS).map(|k| k.id()).collect();
            kinds.sort_unstable();
            format!("kind-in:{}:{}", v.len(), kinds.join(","))
        }
        Criterion::SizeAtLeast(n) => format!("size-at-least:{n}"),
        Criterion::SizeAtMost(n) => format!("size-at-most:{n}"),
        Criterion::ModifiedWithinDays(d) => format!("modified-within-days:{d}"),
        Criterion::CreatedWithinDays(d) => format!("created-within-days:{d}"),
        Criterion::ModifiedBefore(t) => format!("modified-before:{t}"),
        Criterion::Hidden(b) => format!("hidden:{b}"),
    }
}

/// All definition problems at once. Empty = valid.
pub fn validate_smart_folder(folder: &SmartFolder) -> Vec<String> {
    let mut errors = Vec::new();
    if bad_text(&folder.name, MAX_NAME_CHARS) {
        errors.push(format!(
            "name is empty, too long (max {MAX_NAME_CHARS}), or contains control characters"
        ));
    }
    if folder.description.trim() != folder.description
        || folder.description.chars().count() > MAX_DESCRIPTION_CHARS
        || folder
            .description
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
    {
        errors.push("description is too long or contains control characters".into());
    }
    if folder.criteria.is_empty() {
        errors.push("a smart folder needs at least one criterion".into());
    }
    if folder.criteria.len() > MAX_CRITERIA {
        errors.push(format!(
            "too many criteria: {} (max {MAX_CRITERIA})",
            folder.criteria.len()
        ));
    }
    if folder.limit == 0 || folder.limit > MAX_LIMIT {
        errors.push(format!(
            "limit {} is out of range 1..={MAX_LIMIT}",
            folder.limit
        ));
    }
    let mut size_min: Option<u64> = None;
    let mut size_max: Option<u64> = None;
    let mut seen: Vec<String> = Vec::new();
    // Bounded scan: a definition past the cap is already
    // invalid; walking (and labelling) a million criteria to
    // say so would be the denial of service validation exists
    // to prevent.
    let mut hidden_seen: Option<bool> = None;
    for c in folder.criteria.iter().take(MAX_CRITERIA) {
        // Duplicates are judged on the normalised criterion
        // evaluation actually uses (' PDF ' == 'pdf'), not on
        // the display label spelling.
        let label = c.label();
        let key = criterion_key(c);
        if seen.contains(&key) {
            errors.push(format!("duplicate criterion: {label}"));
        } else {
            seen.push(key);
        }
        if let Criterion::Hidden(want) = c {
            if folder.match_mode == MatchMode::All && hidden_seen.is_some_and(|prev| prev != *want)
            {
                errors.push("contradictory hidden criteria in all mode".into());
            }
            hidden_seen = Some(*want);
        }
        match c {
            Criterion::NameContains(v)
            | Criterion::NameStartsWith(v)
            | Criterion::PathContains(v)
            | Criterion::PathUnder(v)
            | Criterion::Tag(v)
            | Criterion::ContentContains(v) => {
                if bad_text(v, MAX_VALUE_CHARS) {
                    errors.push(format!(
                        "{} value is empty, too long, or contains control characters",
                        c.kind_id()
                    ));
                }
            }
            Criterion::ExtensionIn(exts) => {
                if exts.is_empty() || exts.len() > MAX_EXTENSIONS {
                    errors.push(format!(
                        "extension-in needs 1..={MAX_EXTENSIONS} extensions"
                    ));
                }
                let mut seen_ext: Vec<String> = Vec::new();
                for e in exts.iter().take(MAX_EXTENSIONS) {
                    if !valid_extension(e) {
                        errors.push(format!("invalid extension {:?}", bounded_label(e)));
                    }
                    let key = e.trim().trim_start_matches('.').to_ascii_lowercase();
                    if seen_ext.contains(&key) {
                        errors.push(format!("duplicate extension {key:?}"));
                    } else {
                        seen_ext.push(key);
                    }
                }
            }
            Criterion::KindIn(kinds) => {
                if kinds.is_empty() || kinds.len() > MAX_KINDS {
                    errors.push(format!("kind-in needs 1..={MAX_KINDS} kinds"));
                }
                let mut seen_kind: Vec<FileKind> = Vec::new();
                for k in kinds.iter().take(MAX_KINDS) {
                    if seen_kind.contains(k) {
                        errors.push(format!("duplicate kind {:?}", k.id()));
                    } else {
                        seen_kind.push(*k);
                    }
                }
            }
            Criterion::SizeAtLeast(n) => {
                size_min = Some(size_min.map_or(*n, |m: u64| m.max(*n)));
            }
            Criterion::SizeAtMost(n) => {
                size_max = Some(size_max.map_or(*n, |m: u64| m.min(*n)));
            }
            Criterion::ModifiedWithinDays(d) | Criterion::CreatedWithinDays(d) => {
                if *d == 0 || *d > MAX_WITHIN_DAYS {
                    errors.push(format!(
                        "{} days {d} is out of range 1..={MAX_WITHIN_DAYS}",
                        c.kind_id()
                    ));
                }
            }
            Criterion::ModifiedBefore(_) | Criterion::Hidden(_) => {}
        }
    }
    if let (Some(lo), Some(hi)) = (size_min, size_max) {
        if lo > hi {
            errors.push(format!(
                "contradictory size bounds: at least {lo} but at most {hi}"
            ));
        }
    }
    errors
}

// ------------------------------------------------------------------ evaluation

fn entry_is_valid(e: &FileEntry) -> bool {
    // Name must be the path's basename: a mismatched pair is
    // forged evidence (matches/output under a false name).
    let basename = e
        .path
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    basename == e.name
        && !e.path.trim().is_empty()
        && e.path.chars().count() <= MAX_PATH_CHARS
        && !e
            .path
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        && !e.name.trim().is_empty()
        && e.name.chars().count() <= MAX_PATH_CHARS
        && !e
            .name
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        && e.tags.len() <= MAX_TAGS_PER_ENTRY
        && e.tags.iter().all(|t| {
            t.chars().count() <= MAX_VALUE_CHARS
                && !t
                    .chars()
                    .any(|c| c.is_control() || crate::model::is_format_char(c))
        })
        && e.content_excerpt.as_ref().is_none_or(|x| {
            x.chars().count() <= MAX_EXCERPT_CHARS
                && !x.chars().any(|c| {
                    (c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
                        || crate::model::is_format_char(c)
                })
        })
}

fn within_days(ts: i64, days: u32, now: i64) -> bool {
    // Future beyond skew never counts as "recent".
    ts <= now.saturating_add(MAX_FUTURE_SKEW_SECS)
        && ts >= now.saturating_sub(i64::from(days).saturating_mul(DAY_SECS))
}

fn path_under(path: &str, prefix: &str) -> bool {
    // Lexically resolve `.`/`..` components before comparing:
    // `/home/u/../etc` is not under `/home/u`, however it is
    // spelled. (Symlinks are the host's concern; this is a
    // pure planner over caller-supplied paths.)
    //
    // Root kind must also match: relative, POSIX-absolute,
    // UNC (`//server/share`) and drive (`C:/...`) paths with
    // identical components are different places, and judging
    // them "under" each other leaks scope across roots.
    #[derive(PartialEq, Eq)]
    enum Root {
        Relative,
        Posix,
        Unc,
        Drive,
    }
    fn classify(s: &str) -> Root {
        let b = s.as_bytes();
        if (s.starts_with("//") && !s.starts_with("///")) || s.starts_with("\\\\") {
            Root::Unc
        } else if b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\')
        {
            Root::Drive
        } else if s.starts_with(['/', '\\']) {
            Root::Posix
        } else {
            Root::Relative
        }
    }
    fn normalize(s: &str) -> Vec<String> {
        let mut parts: Vec<String> = Vec::new();
        for part in s.replace('\\', "/").split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part.to_ascii_lowercase()),
            }
        }
        parts
    }
    if classify(path) != classify(prefix) {
        return false;
    }
    let (path_parts, prefix_parts) = (normalize(path), normalize(prefix));
    // An empty prefix under an absolute/UNC root is that
    // root itself: everything under the same root kind is
    // under it. A relative prefix with no components
    // ("." / "") matches nothing.
    if prefix_parts.is_empty() {
        return classify(prefix) != Root::Relative;
    }
    path_parts.len() >= prefix_parts.len() && path_parts[..prefix_parts.len()] == prefix_parts[..]
}
/// Criterion with its needle normalized once. Evaluation used
/// to re-lowercase the needle (and the entry fields) for every
/// entry x criterion pair: up to 16k entries x 32 criteria of
/// allocations per smart-folder open, for identical results.
enum Prepared {
    NameContains(String),
    NameStartsWith(String),
    ExtensionIn(Vec<String>),
    KindIn(Vec<FileKind>),
    SizeAtLeast(u64),
    SizeAtMost(u64),
    ModifiedWithinDays(u32),
    ModifiedBefore(i64),
    CreatedWithinDays(u32),
    PathContains(String),
    PathUnder(String),
    Tag(String),
    Hidden(bool),
    ContentContains(String),
}

fn prepare(c: &Criterion) -> Prepared {
    let lower = |v: &String| v.trim().to_ascii_lowercase();
    match c {
        Criterion::NameContains(v) => Prepared::NameContains(lower(v)),
        Criterion::NameStartsWith(v) => Prepared::NameStartsWith(lower(v)),
        Criterion::ExtensionIn(exts) => Prepared::ExtensionIn(
            exts.iter()
                .map(|x| x.trim().trim_start_matches('.').to_ascii_lowercase())
                .collect(),
        ),
        Criterion::KindIn(kinds) => Prepared::KindIn(kinds.clone()),
        Criterion::SizeAtLeast(n) => Prepared::SizeAtLeast(*n),
        Criterion::SizeAtMost(n) => Prepared::SizeAtMost(*n),
        Criterion::ModifiedWithinDays(d) => Prepared::ModifiedWithinDays(*d),
        Criterion::ModifiedBefore(t) => Prepared::ModifiedBefore(*t),
        Criterion::CreatedWithinDays(d) => Prepared::CreatedWithinDays(*d),
        Criterion::PathContains(v) => Prepared::PathContains(lower(v)),
        Criterion::PathUnder(v) => Prepared::PathUnder(v.trim().to_string()),
        Criterion::Tag(v) => Prepared::Tag(v.trim().to_string()),
        Criterion::Hidden(b) => Prepared::Hidden(*b),
        Criterion::ContentContains(v) => Prepared::ContentContains(lower(v)),
    }
}

fn prepared_matches(c: &Prepared, e: &FileEntry, now: i64) -> bool {
    match c {
        Prepared::NameContains(v) => e.name.to_ascii_lowercase().contains(v.as_str()),
        Prepared::NameStartsWith(v) => e.name.to_ascii_lowercase().starts_with(v.as_str()),
        Prepared::ExtensionIn(exts) => {
            let ext = e.extension();
            !ext.is_empty() && exts.iter().any(|x| x == &ext)
        }
        Prepared::KindIn(kinds) => kinds.contains(&e.kind),
        Prepared::SizeAtLeast(n) => e.size_bytes >= *n,
        Prepared::SizeAtMost(n) => e.size_bytes <= *n,
        Prepared::ModifiedWithinDays(d) => within_days(e.modified_unix, *d, now),
        Prepared::ModifiedBefore(t) => e.modified_unix < *t,
        Prepared::CreatedWithinDays(d) => e.created_unix.is_some_and(|ts| within_days(ts, *d, now)),
        Prepared::PathContains(v) => e.path.to_ascii_lowercase().contains(v.as_str()),
        Prepared::PathUnder(v) => path_under(&e.path, v),
        Prepared::Tag(v) => e.tags.iter().any(|t| t.trim().eq_ignore_ascii_case(v)),
        Prepared::Hidden(want) => e.hidden == *want,
        Prepared::ContentContains(v) => e
            .content_excerpt
            .as_ref()
            .is_some_and(|x| x.to_ascii_lowercase().contains(v.as_str())),
    }
}

/// Evaluate a folder over caller-supplied entries. Invalid
/// folder => no matches (fail-closed). Deterministic order:
/// the folder's sort, ties broken by path.
pub fn evaluate_smart_folder(
    folder: &SmartFolder,
    entries: &[FileEntry],
    now: i64,
) -> SmartFolderResult {
    let errors = validate_smart_folder(folder);
    let truncated_entries = entries.len().saturating_sub(MAX_ENTRIES);
    let entries = &entries[..entries.len().min(MAX_ENTRIES)];
    let mut result = SmartFolderResult {
        valid: errors.is_empty(),
        errors,
        scanned: entries.len(),
        truncated_entries,
        ..SmartFolderResult::default()
    };
    if !result.valid {
        return result;
    }
    let prepared: Vec<Prepared> = folder.criteria.iter().map(prepare).collect();
    let labels_all: Vec<String> = folder.criteria.iter().map(|c| c.label()).collect();
    let mut matched: Vec<(&FileEntry, Vec<String>)> = Vec::new();
    for e in entries {
        if !entry_is_valid(e) {
            result.invalid_entries += 1;
            continue;
        }
        let labels: Vec<String> = prepared
            .iter()
            .zip(&labels_all)
            .filter(|(c, _)| prepared_matches(c, e, now))
            .map(|(_, label)| label.clone())
            .collect();
        let ok = match folder.match_mode {
            MatchMode::All => labels.len() == folder.criteria.len(),
            MatchMode::Any => !labels.is_empty(),
        };
        if ok {
            matched.push((e, labels));
        }
    }
    result.matched_total = matched.len();
    let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (e, _) in &matched {
        *by_kind.entry(e.kind.id()).or_insert(0) += 1;
        result.total_size_bytes = result.total_size_bytes.saturating_add(e.size_bytes);
    }
    let mut counts: Vec<(String, usize)> = by_kind
        .into_iter()
        .map(|(k, n)| (k.to_string(), n))
        .collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    result.counts_by_kind = counts;

    matched.sort_by(|(a, _), (b, _)| {
        let primary = match folder.sort {
            SmartSort::ModifiedDesc => b.modified_unix.cmp(&a.modified_unix),
            SmartSort::CreatedDesc => b
                .created_unix
                .unwrap_or(i64::MIN)
                .cmp(&a.created_unix.unwrap_or(i64::MIN)),
            SmartSort::SizeDesc => b.size_bytes.cmp(&a.size_bytes),
            SmartSort::NameAsc => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase()),
        };
        primary.then_with(|| a.path.cmp(&b.path))
    });
    result.matches = matched
        .into_iter()
        .take(folder.limit)
        .map(|(e, labels)| SmartMatch {
            path: e.path.chars().take(MAX_PATH_CHARS).collect(),
            name: e.name.chars().take(MAX_NAME_CHARS * 4).collect(),
            kind: e.kind,
            size_bytes: e.size_bytes,
            modified_unix: e.modified_unix,
            matched: labels,
        })
        .collect();
    result
}

// ------------------------------------------------------------------ presets

/// Built-in folders. Every preset passes validation (tested);
/// the host may let the user copy and edit them.
pub fn preset_smart_folders() -> Vec<SmartFolder> {
    let mb = 1024 * 1024;
    let mut recent_docs = SmartFolder::new(
        "Recent documents",
        vec![
            Criterion::KindIn(vec![
                FileKind::Document,
                FileKind::Pdf,
                FileKind::Spreadsheet,
                FileKind::Presentation,
            ]),
            Criterion::ModifiedWithinDays(7),
            Criterion::Hidden(false),
        ],
    );
    recent_docs.description = "Documents changed in the last 7 days".into();
    let mut large = SmartFolder::new(
        "Large files",
        vec![Criterion::SizeAtLeast(100 * mb), Criterion::Hidden(false)],
    );
    large.description = "Files of 100 MB or more".into();
    large.sort = SmartSort::SizeDesc;
    let mut images = SmartFolder::new(
        "Images this month",
        vec![
            Criterion::KindIn(vec![FileKind::Image]),
            Criterion::ModifiedWithinDays(30),
        ],
    );
    images.description = "Images changed in the last 30 days".into();
    let mut pdfs = SmartFolder::new("PDFs", vec![Criterion::ExtensionIn(vec!["pdf".into()])]);
    pdfs.description = "Every PDF, newest first".into();
    let mut screenshots = SmartFolder::new(
        "Screenshots",
        vec![
            Criterion::KindIn(vec![FileKind::Image]),
            Criterion::NameStartsWith("Screenshot".into()),
        ],
    );
    screenshots.description = "Images whose name starts with Screenshot".into();
    vec![recent_docs, large, images, pdfs, screenshots]
}

// ------------------------------------------------------------------ text export/import

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

fn unescape(v: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Bounded line format v1 (tab-separated, escaped values).
pub fn smart_folder_to_text(folder: &SmartFolder) -> String {
    let mut out = format!(
        "{EXPORT_HEADER}\nname\t{}\ndescription\t{}\nmatch\t{}\nsort\t{}\nlimit\t{}\n",
        escape(folder.name.trim()),
        escape(folder.description.trim()),
        folder.match_mode.id(),
        folder.sort.id(),
        folder.limit
    );
    for c in &folder.criteria {
        let value = match c {
            Criterion::NameContains(v)
            | Criterion::NameStartsWith(v)
            | Criterion::PathContains(v)
            | Criterion::PathUnder(v)
            | Criterion::Tag(v)
            | Criterion::ContentContains(v) => escape(v),
            Criterion::ExtensionIn(v) => v
                .iter()
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(","),
            Criterion::KindIn(v) => v.iter().map(|k| k.id()).collect::<Vec<_>>().join(","),
            Criterion::SizeAtLeast(n) | Criterion::SizeAtMost(n) => n.to_string(),
            Criterion::ModifiedWithinDays(d) | Criterion::CreatedWithinDays(d) => d.to_string(),
            Criterion::ModifiedBefore(t) => t.to_string(),
            Criterion::Hidden(b) => b.to_string(),
        };
        out.push_str(&format!("criterion\t{}\t{}\n", c.kind_id(), value));
    }
    out
}

/// Strict import: unknown keys/criteria, bad numbers, a wrong
/// header, or an invalid resulting folder are errors, never
/// silently dropped or repaired.
pub fn smart_folder_from_text(text: &str) -> Result<SmartFolder, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!("import exceeds {MAX_IMPORT_BYTES} bytes"));
    }
    // Exact writer grammar: LF endings (a CRLF file is
    // foreign, not repaired by lines()), a final newline, no
    // blank lines, and the five singleton keys present once
    // each in writer order before any criterion. Missing or
    // reordered singletons used to be silently defaulted /
    // accepted, minting a folder the export never described.
    if !text.ends_with('\n') || text.contains('\r') {
        return Err("not a crabby-smart-folder v1 export".into());
    }
    let lines: Vec<&str> = text[..text.len() - 1].split('\n').collect();
    if lines.first() != Some(&EXPORT_HEADER) || lines.iter().any(|l| l.is_empty()) {
        return Err("not a crabby-smart-folder v1 export".into());
    }
    let singleton = |idx: usize, key: &str| -> Result<&str, String> {
        match lines.get(idx).map(|l| l.split('\t').collect::<Vec<_>>()) {
            Some(parts) if parts.len() == 2 && parts[0] == key => Ok(parts[1]),
            _ => Err(format!("expected {key} line")),
        }
    };
    let name = unescape(singleton(1, "name")?).ok_or("bad escape in name")?;
    let description = unescape(singleton(2, "description")?).ok_or("bad escape in description")?;
    let mode_v = singleton(3, "match")?;
    let mode =
        MatchMode::from_id(mode_v).ok_or_else(|| format!("unknown match mode {mode_v:?}"))?;
    let sort_v = singleton(4, "sort")?;
    let sort = SmartSort::from_id(sort_v).ok_or_else(|| format!("unknown sort {sort_v:?}"))?;
    let limit_v = singleton(5, "limit")?;
    let limit = crate::model::canonical_u64(limit_v)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| format!("bad limit {limit_v:?}"))?;
    let mut criteria = Vec::new();
    for line in &lines[6.min(lines.len())..] {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["criterion", kind, v] => {
                if criteria.len() >= MAX_CRITERIA {
                    return Err(format!("too many criteria (max {MAX_CRITERIA})"));
                }
                let text_val = |v: &str| unescape(v).ok_or("bad escape in criterion");
                let c = match *kind {
                    "name-contains" => Criterion::NameContains(text_val(v)?),
                    "name-starts-with" => Criterion::NameStartsWith(text_val(v)?),
                    "path-contains" => Criterion::PathContains(text_val(v)?),
                    "path-under" => Criterion::PathUnder(text_val(v)?),
                    "tag" => Criterion::Tag(text_val(v)?),
                    "content-contains" => Criterion::ContentContains(text_val(v)?),
                    "extension-in" => {
                        Criterion::ExtensionIn(v.split(',').map(|e| e.to_string()).collect())
                    }
                    "kind-in" => {
                        let mut kinds = Vec::new();
                        for id in v.split(',') {
                            kinds.push(
                                FileKind::from_id(id)
                                    .ok_or_else(|| format!("unknown kind {id:?}"))?,
                            );
                        }
                        Criterion::KindIn(kinds)
                    }
                    "size-at-least" => Criterion::SizeAtLeast(
                        crate::model::canonical_u64(v).ok_or_else(|| format!("bad size {v:?}"))?,
                    ),
                    "size-at-most" => Criterion::SizeAtMost(
                        crate::model::canonical_u64(v).ok_or_else(|| format!("bad size {v:?}"))?,
                    ),
                    "modified-within-days" => Criterion::ModifiedWithinDays(
                        crate::model::canonical_u64(v)
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| format!("bad days {v:?}"))?,
                    ),
                    "created-within-days" => Criterion::CreatedWithinDays(
                        crate::model::canonical_u64(v)
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| format!("bad days {v:?}"))?,
                    ),
                    "modified-before" => Criterion::ModifiedBefore(
                        crate::model::canonical_i64(v)
                            .ok_or_else(|| format!("bad timestamp {v:?}"))?,
                    ),
                    "hidden" => {
                        Criterion::Hidden(v.parse().map_err(|_| format!("bad boolean {v:?}"))?)
                    }
                    other => return Err(format!("unknown criterion {other:?}")),
                };
                criteria.push(c);
            }
            _ => return Err(format!("unrecognised line: {line:?}")),
        }
    }
    let folder = SmartFolder {
        name,
        description,
        match_mode: mode,
        criteria,
        sort,
        limit,
    };
    let errors = validate_smart_folder(&folder);
    if errors.is_empty() {
        Ok(folder)
    } else {
        Err(errors.join("; "))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;
    const DAY: i64 = 86_400;

    fn entry(path: &str, size: u64, age_days: i64) -> FileEntry {
        FileEntry::new(path, size, NOW - age_days * DAY)
    }

    #[test]
    fn kind_classification_and_entry_defaults() {
        assert_eq!(FileKind::from_extension(".PDF"), FileKind::Pdf);
        assert_eq!(FileKind::from_extension("png"), FileKind::Image);
        assert_eq!(FileKind::from_extension("xyz"), FileKind::Other);
        assert_eq!(FileKind::from_extension(""), FileKind::Other);
        for k in FileKind::ALL {
            assert_eq!(FileKind::from_id(k.id()), Some(k));
        }
        let e = entry("/home/u/.hidden.txt", 10, 0);
        assert_eq!(e.name, ".hidden.txt");
        assert!(e.hidden);
        assert_eq!(e.extension(), "txt");
        let e = entry("C:\\Users\\u\\Report.PDF", 10, 0);
        assert_eq!(e.name, "Report.PDF");
        assert_eq!(e.kind, FileKind::Pdf);
    }

    #[test]
    fn all_mode_requires_every_criterion_and_explains() {
        let folder = SmartFolder::new(
            "Big recent PDFs",
            vec![
                Criterion::ExtensionIn(vec!["pdf".into()]),
                Criterion::SizeAtLeast(1_000),
                Criterion::ModifiedWithinDays(7),
            ],
        );
        let entries = vec![
            entry("/d/a.pdf", 2_000, 1),
            entry("/d/b.pdf", 500, 1),    // too small
            entry("/d/c.pdf", 2_000, 30), // too old
            entry("/d/d.txt", 2_000, 1),  // wrong ext
        ];
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert!(r.valid, "{:?}", r.errors);
        assert_eq!(r.matched_total, 1);
        assert_eq!(r.matches[0].name, "a.pdf");
        assert_eq!(r.matches[0].matched.len(), 3);
        assert_eq!(r.counts_by_kind, vec![("pdf".to_string(), 1)]);
        assert_eq!(r.total_size_bytes, 2_000);
        assert!(r.summary("Big recent PDFs").contains("1 match(es) of 4"));
    }

    #[test]
    fn any_mode_matches_subset_and_reports_only_satisfied() {
        let mut folder = SmartFolder::new(
            "Either",
            vec![
                Criterion::Tag("urgent".into()),
                Criterion::NameContains("invoice".into()),
            ],
        );
        folder.match_mode = MatchMode::Any;
        let mut tagged = entry("/d/notes.txt", 10, 1);
        tagged.tags = vec!["Urgent".into()];
        let entries = vec![
            tagged,
            entry("/d/Invoice-9.pdf", 10, 1),
            entry("/d/x.txt", 10, 1),
        ];
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert_eq!(r.matched_total, 2);
        for m in &r.matches {
            assert_eq!(m.matched.len(), 1, "{m:?}");
        }
    }

    #[test]
    fn invalid_folder_fails_closed_with_all_errors() {
        let folder = SmartFolder {
            name: "".into(),
            description: String::new(),
            match_mode: MatchMode::All,
            criteria: vec![
                Criterion::SizeAtLeast(10_000),
                Criterion::SizeAtMost(100), // contradictory
                Criterion::ExtensionIn(vec!["p df".into()]),
                Criterion::ModifiedWithinDays(0),
            ],
            sort: SmartSort::ModifiedDesc,
            limit: 0,
        };
        let r = evaluate_smart_folder(&folder, &[entry("/d/a.pdf", 5_000, 0)], NOW);
        assert!(!r.valid);
        assert!(r.matches.is_empty() && r.matched_total == 0);
        assert!(r.errors.len() >= 5, "{:?}", r.errors);
        // No criteria at all is invalid, never "match all".
        let empty = SmartFolder::new("Empty", vec![]);
        assert!(!validate_smart_folder(&empty).is_empty());
        // Duplicate criteria are called out.
        let dup = SmartFolder::new(
            "Dup",
            vec![Criterion::Hidden(false), Criterion::Hidden(false)],
        );
        assert!(validate_smart_folder(&dup)
            .iter()
            .any(|e| e.contains("duplicate")));
    }

    #[test]
    fn future_dated_never_counts_as_recent() {
        let folder = SmartFolder::new("Recent", vec![Criterion::ModifiedWithinDays(7)]);
        let entries = vec![
            FileEntry::new("/d/future.txt", 1, NOW + 3600),
            FileEntry::new("/d/skew.txt", 1, NOW + 60),
            entry("/d/now.txt", 1, 0),
            entry("/d/edge.txt", 1, 7),
            entry("/d/old.txt", 1, 8),
        ];
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        let names: Vec<_> = r.matches.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(!names.contains(&"future.txt") && !names.contains(&"old.txt"));
    }

    #[test]
    fn path_under_is_segment_aware_and_case_insensitive() {
        let folder = SmartFolder::new(
            "Downloads",
            vec![Criterion::PathUnder("/home/u/Downloads".into())],
        );
        let entries = vec![
            entry("/home/u/downloads/a.zip", 1, 0),
            entry("/home/u/Downloads/sub/b.zip", 1, 0),
            entry("/home/u/Downloads2/c.zip", 1, 0),
            entry("/home/u/Documents/d.zip", 1, 0),
        ];
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert_eq!(r.matched_total, 2);
    }

    #[test]
    fn sort_orders_are_deterministic_with_path_tiebreak() {
        let entries = vec![
            entry("/d/b.txt", 300, 2),
            entry("/d/a.txt", 300, 2),
            entry("/d/c.txt", 100, 0),
        ];
        let mut folder =
            SmartFolder::new("All text", vec![Criterion::ExtensionIn(vec!["txt".into()])]);
        folder.sort = SmartSort::SizeDesc;
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        let names: Vec<_> = r.matches.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
        folder.sort = SmartSort::NameAsc;
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        let names: Vec<_> = r.matches.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "b.txt", "c.txt"]);
        folder.sort = SmartSort::ModifiedDesc;
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert_eq!(r.matches[0].name, "c.txt");
    }

    #[test]
    fn limit_caps_rows_but_total_and_counts_stay_honest() {
        let mut folder = SmartFolder::new("Text", vec![Criterion::ExtensionIn(vec!["txt".into()])]);
        folder.limit = 2;
        let entries: Vec<_> = (0..5)
            .map(|i| entry(&format!("/d/{i}.txt"), 10, i))
            .collect();
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert_eq!(r.matches.len(), 2);
        assert_eq!(r.matched_total, 5);
        assert_eq!(r.total_size_bytes, 50);
        assert!(r.summary("Text").contains("showing 2"));
    }

    #[test]
    fn invalid_entries_skipped_and_input_bounded() {
        let folder = SmartFolder::new("Text", vec![Criterion::ExtensionIn(vec!["txt".into()])]);
        let mut bad = entry("/d/ok.txt", 1, 0);
        bad.name = "bad\nname.txt".into();
        let entries = vec![bad, entry("/d/good.txt", 1, 0)];
        let r = evaluate_smart_folder(&folder, &entries, NOW);
        assert_eq!(r.invalid_entries, 1);
        assert_eq!(r.matched_total, 1);
        let many: Vec<_> = (0..MAX_ENTRIES + 3)
            .map(|i| entry(&format!("/d/{i}.txt"), 1, 0))
            .collect();
        let r = evaluate_smart_folder(&folder, &many, NOW);
        assert_eq!(r.truncated_entries, 3);
        assert_eq!(r.scanned, MAX_ENTRIES);
    }

    #[test]
    fn content_and_created_criteria_use_supplied_data_only() {
        let folder = SmartFolder::new(
            "Quarterly",
            vec![
                Criterion::ContentContains("quarterly numbers".into()),
                Criterion::CreatedWithinDays(30),
            ],
        );
        let mut hit = entry("/d/q.txt", 1, 0);
        hit.content_excerpt = Some("The Quarterly Numbers are in".into());
        hit.created_unix = Some(NOW - DAY);
        let mut no_excerpt = entry("/d/r.txt", 1, 0);
        no_excerpt.created_unix = Some(NOW - DAY);
        let mut no_created = entry("/d/s.txt", 1, 0);
        no_created.content_excerpt = Some("quarterly numbers".into());
        let r = evaluate_smart_folder(&folder, &[hit, no_excerpt, no_created], NOW);
        assert_eq!(r.matched_total, 1);
        assert_eq!(r.matches[0].name, "q.txt");
    }

    #[test]
    fn presets_are_all_valid_and_behave() {
        let presets = preset_smart_folders();
        assert_eq!(presets.len(), 5);
        for p in &presets {
            assert!(
                validate_smart_folder(p).is_empty(),
                "{}: {:?}",
                p.name,
                validate_smart_folder(p)
            );
            assert!(!p.description.is_empty());
        }
        let large = presets.iter().find(|p| p.name == "Large files").unwrap();
        let entries = vec![
            entry("/d/huge.iso", 500 * 1024 * 1024, 0),
            entry("/d/small.txt", 10, 0),
            entry("/d/.huge.iso", 500 * 1024 * 1024, 0),
        ];
        let r = evaluate_smart_folder(large, &entries, NOW);
        assert_eq!(r.matched_total, 1, "hidden large file excluded");
    }

    #[test]
    fn text_round_trip_preserves_definition() {
        let mut folder = SmartFolder::new(
            "Back\\slash folder",
            vec![
                Criterion::KindIn(vec![FileKind::Pdf, FileKind::Document]),
                Criterion::SizeAtLeast(1024),
                Criterion::PathUnder("/home/u/Downloads".into()),
                Criterion::Hidden(false),
                Criterion::ModifiedBefore(NOW),
                Criterion::Tag("work".into()),
            ],
        );
        folder.description = "A test folder".into();
        folder.match_mode = MatchMode::Any;
        folder.sort = SmartSort::SizeDesc;
        folder.limit = 25;
        let text = smart_folder_to_text(&folder);
        let back = smart_folder_from_text(&text).unwrap();
        assert_eq!(back, folder);
    }

    #[test]
    fn text_import_is_strict() {
        assert!(smart_folder_from_text("nonsense").is_err());
        assert!(smart_folder_from_text(&format!(
            "{EXPORT_HEADER}\nname\tX\ncriterion\tbogus\t1\n"
        ))
        .is_err());
        assert!(smart_folder_from_text(&format!(
            "{EXPORT_HEADER}\nname\tX\nlimit\tnotanumber\ncriterion\thidden\tfalse\n"
        ))
        .is_err());
        // Valid syntax, invalid folder (no criteria): refused.
        assert!(smart_folder_from_text(&format!("{EXPORT_HEADER}\nname\tX\n")).is_err());
        // Unknown top-level key refused, not dropped.
        assert!(smart_folder_from_text(&format!(
            "{EXPORT_HEADER}\nname\tX\nsurprise\t1\ncriterion\thidden\tfalse\n"
        ))
        .is_err());
        // Oversized import refused before parsing.
        let big = format!("{EXPORT_HEADER}\n{}", "x".repeat(MAX_IMPORT_BYTES));
        assert!(smart_folder_from_text(&big).is_err());
    }

    #[test]
    fn labels_and_ids_are_stable() {
        assert_eq!(MatchMode::from_id("any"), Some(MatchMode::Any));
        assert_eq!(MatchMode::from_id("bogus"), None);
        assert_eq!(SmartSort::from_id("size-desc"), Some(SmartSort::SizeDesc));
        assert_eq!(Criterion::SizeAtLeast(5).label(), "size at least 5 bytes");
        assert_eq!(Criterion::Hidden(true).label(), "hidden");
    }

    #[test]
    fn hostile_definition_and_entries_are_bounded() {
        // Far past the criteria cap: validation reports it
        // without labelling/walking the whole list, and
        // evaluation fails closed.
        let folder = SmartFolder::new(
            "hostile",
            (0..100_000)
                .map(|i| Criterion::NameContains(format!("n{i}")))
                .collect(),
        );
        let errors = validate_smart_folder(&folder);
        assert!(errors.iter().any(|e| e.contains("too many criteria")));
        assert!(errors.len() <= MAX_CRITERIA + 4);
        let result = evaluate_smart_folder(&folder, &[], 0);
        assert!(!result.valid && result.matches.is_empty());

        // Duplicate extensions/kinds are definition errors.
        let dup = SmartFolder::new(
            "dup",
            vec![
                Criterion::ExtensionIn(vec!["pdf".into(), ".PDF".into()]),
                Criterion::KindIn(vec![FileKind::Pdf, FileKind::Pdf]),
            ],
        );
        let errors = validate_smart_folder(&dup);
        assert!(errors.iter().any(|e| e.contains("duplicate extension")));
        assert!(errors.iter().any(|e| e.contains("duplicate kind")));

        // Oversized tags / control-bearing excerpts invalidate
        // the entry, not the whole evaluation.
        let folder = SmartFolder::new("pdfs", vec![Criterion::ExtensionIn(vec!["pdf".into()])]);
        let mut bad = FileEntry::new("/docs/a.pdf", 10, 100);
        bad.tags = vec!["x".repeat(MAX_VALUE_CHARS + 1)];
        let good = FileEntry::new("/docs/b.pdf", 10, 100);
        let result = evaluate_smart_folder(&folder, &[bad, good], 200);
        assert_eq!(result.invalid_entries, 1);
        assert_eq!(result.matched_total, 1);
        assert_eq!(result.matches[0].name, "b.pdf");
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_smart_format_duplicates_import_and_label_bounds() {
        let folder = SmartFolder::new("x\u{2061}y", vec![Criterion::Tag("a\u{fff9}b".into())]);
        assert!(!validate_smart_folder(&folder).is_empty());
        let dup = SmartFolder::new(
            "x",
            vec![
                Criterion::NameContains(" PDF ".into()),
                Criterion::NameContains("pdf".into()),
            ],
        );
        assert!(validate_smart_folder(&dup)
            .iter()
            .any(|e| e.contains("duplicate")));
        let contra = SmartFolder::new("x", vec![Criterion::Hidden(true), Criterion::Hidden(false)]);
        assert!(!validate_smart_folder(&contra).is_empty());
        for text in [
            format!("{EXPORT_HEADER}\nname\tX\ndescription\ta\ndescription\tb\ncriterion\thidden\tfalse\n"),
            format!("{EXPORT_HEADER}\nname\tX\nlimit\t010\ncriterion\thidden\tfalse\n"),
            format!("{EXPORT_HEADER}\nname\tX\nlimit\t+10\ncriterion\thidden\tfalse\n"),
            format!("{EXPORT_HEADER}\nname\tX\ncriterion\textension-in\tpdf, txt\n"),
        ] {
            assert!(smart_folder_from_text(&text).is_err(), "{text}");
        }
        let huge = Criterion::NameContains("x".repeat(100_000));
        assert!(huge.label().chars().count() < 400);
        let huge_ext = Criterion::ExtensionIn(vec!["y".repeat(100_000)]);
        assert!(huge_ext.label().chars().count() < 400);
        assert!(!valid_extension("..pdf"));
        assert!(!valid_extension(" pdf"));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_dotfile_extension_path_traversal_and_name_mismatch() {
        // A dotfile's leading dot is not an extension separator.
        let dot = FileEntry::new("/d/.pdf", 10, NOW);
        assert_eq!(dot.extension(), "");
        assert_eq!(dot.kind, FileKind::Other);
        assert!(dot.hidden);
        let folder = SmartFolder::new("PDFs", vec![Criterion::ExtensionIn(vec!["pdf".into()])]);
        let r = evaluate_smart_folder(&folder, &[dot], NOW);
        assert_eq!(r.matched_total, 0);
        // PathUnder resolves `..` lexically and "/" is a real root.
        let under = SmartFolder::new("Home", vec![Criterion::PathUnder("/home/u".into())]);
        let entries = vec![
            FileEntry::new("/home/u/docs/a.txt", 1, NOW),
            FileEntry::new("/home/u/../etc/passwd", 1, NOW),
            FileEntry::new("/home/u/docs/../../etc/shadow", 1, NOW),
        ];
        let r = evaluate_smart_folder(&under, &entries, NOW);
        assert_eq!(r.matched_total, 1, "{:?}", r.matches);
        let root = SmartFolder::new("Root", vec![Criterion::PathUnder("/".into())]);
        let r = evaluate_smart_folder(&root, &[FileEntry::new("/a/b.txt", 1, NOW)], NOW);
        assert_eq!(r.matched_total, 1);
        // Name must be the path basename: a mismatched entry is
        // invalid evidence, not a match under a false name.
        let mut forged = FileEntry::new("/etc/passwd", 1, NOW);
        forged.name = "innocent.pdf".into();
        forged.kind = FileKind::Pdf;
        let r = evaluate_smart_folder(&folder, &[forged], NOW);
        assert_eq!(r.invalid_entries, 1);
        assert_eq!(r.matched_total, 0);
    }
    const NOW: i64 = 1_700_000_000;
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    const NOW: i64 = 1_700_000_000;
    #[test]
    fn chief0025_path_under_root_kind() {
        // Relative, POSIX-absolute, UNC and drive paths are
        // different roots: identical components under a
        // different root kind are not "under" the prefix.
        let cases: &[(&str, &str, bool)] = &[
            ("/home/u", "home/u/a.txt", false),
            ("/home/u", "/home/u/a.txt", true),
            ("home/u", "/home/u/a.txt", false),
            ("home/u", "home/u/a.txt", true),
            ("/server/share", "//server/share/a.txt", false),
            ("//server/share", "/server/share/a.txt", false),
            ("//server/share", "//server/share/a.txt", true),
            ("C:/Users/u", "c:/users/u/a.txt", true),
            ("C:/Users/u", "/Users/u/a.txt", false),
            ("/", "a/b.txt", false),
            ("/", "/a/b.txt", true),
            ("//", "//server/share/a.txt", true),
            ("//", "/server/share/a.txt", false),
        ];
        for (prefix, path, want) in cases {
            let folder = SmartFolder::new("x", vec![Criterion::PathUnder(prefix.to_string())]);
            let r = evaluate_smart_folder(&folder, &[FileEntry::new(path, 1, NOW)], NOW);
            assert_eq!(r.matched_total == 1, *want, "{prefix:?} vs {path:?}");
        }
    }
    #[test]
    fn chief0025_smart_import_exact_writer_grammar() {
        let good = format!(
            "{EXPORT_HEADER}\nname\tX\ndescription\t\nmatch\tall\nsort\tmodified-desc\nlimit\t100\ncriterion\thidden\tfalse\n"
        );
        assert!(smart_folder_from_text(&good).is_ok());
        for bad in [
            good.replace('\n', "\r\n"),
            good.replace("name\tX\n", "name\tX\n\n"),
            good.replace("limit\t100\n", ""),
            good.replace("match\tall\n", ""),
            good.replace("description\t\n", ""),
            good.trim_end_matches('\n').to_string(),
            // Singleton order is the writer's order, not any order.
            good.replace("name\tX\ndescription\t\n", "description\t\nname\tX\n"),
            // Padded values are not trim-repaired into identity.
            good.replace("name\tX", "name\t X "),
            good.replace(
                "criterion\thidden\tfalse",
                "criterion\tname-contains\t pdf ",
            ),
        ] {
            assert!(smart_folder_from_text(&bad).is_err(), "{bad:?}");
        }
    }
}
