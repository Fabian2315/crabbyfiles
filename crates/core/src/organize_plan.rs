//! Explorer Leap-13: organize-by-rules dry-run planner.
//!
//! What already existed: [`crate::library::plan_organize`] (first
//! matching rule wins, extension/name/age matching, destination
//! template, then an `execute` that silently unique-ifies name
//! collisions with ` (1)`, ` (2)`, ...), [`crate::rename`] (pattern
//! batch rename in place) and [`crate::opjournal`] (explicit
//! `from -> to` batch rename chains/cycles). What was missing is
//! the safe planning layer an Explorer "Organize" surface — or an
//! agent verb — needs *before* anything moves:
//!
//! 1. **Richer, validated rules**: extension set, name
//!    contains/prefix/suffix/glob, exclusion glob, size range,
//!    modified window and age, file/directory matching, a
//!    destination-folder template *and* an optional rename
//!    template (sequence numbers, date, category), with rule
//!    validation up front (absolute/traversing templates, unknown
//!    placeholders, reserved/invalid components, inverted ranges)
//!    instead of discovering them mid-execution;
//! 2. **Collision analysis against a host snapshot**: destinations
//!    colliding with existing entries, with each other
//!    (case-insensitively, Explorer semantics on every platform),
//!    with a destination parent that is an existing file, or
//!    inside the source directory itself. Chain moves (a
//!    destination vacated by another planned move) and cycles
//!    (swaps) are recognised, ordered, and flagged for temp
//!    staging instead of being misreported as collisions. The
//!    per-rule/global collision policy is explicit — block, skip,
//!    or plan-time rename-suffix with the resolved name shown in
//!    the preview — never a silent rename at execute time;
//! 3. **A dry-run diff**: per-move rows with status, folders that
//!    would be created, per-rule and per-folder tallies (moves and
//!    bytes), unmatched and excluded candidates with reasons, and
//!    rule diagnostics (unused rules, rules shadowed by an earlier
//!    rule, overlap counts) so a rule set can be debugged from the
//!    preview alone;
//! 4. **Undo + confirmation**: the reverse move list in safe
//!    order plus the created folders to remove when empty, and a
//!    confirmation token fingerprinting the exact plan, mirroring
//!    [`crate::dup_detect`] / [`crate::dup_plan`]. The ready-move
//!    list is released only against that token.
//!
//! This module is pure: it reads no files, follows no links, and
//! moves nothing. The host supplies candidate metadata and an
//! existing-path snapshot (from a listing, an index, or a walk),
//! shows the preview, and — after confirmation — executes through
//! [`crate::ops`] / the operation journal, re-validating at
//! execution time because the snapshot can go stale. Symlinks and
//! other non-file entries are never planned as moves, protected
//! candidates are excluded, and hidden candidates are excluded
//! unless asked. Bounds are enforced on every input that can come
//! from a hostile source (candidate/rule counts, path/template
//! lengths, listed output), names are sanitized for display
//! (control and bidi-override characters neutralized), and every
//! output ordering is deterministic regardless of input order.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use crate::dup_detect::sanitize_display_name;
use crate::entry::format_date_utc;
use crate::grouping::wildcard_match;
use crate::rename::validate_new_name;
use crate::sha256::{sha256, to_hex};

/// Hard cap on candidates considered in one plan.
pub const MAX_ORGANIZE_CANDIDATES: usize = 200_000;
/// Hard cap on rules in one plan.
pub const MAX_ORGANIZE_RULES: usize = 256;
/// Hard cap on moves listed in one plan (counts stay complete).
pub const MAX_ORGANIZE_MOVES: usize = 50_000;
/// Hard cap on unmatched/excluded candidates listed each.
pub const MAX_ORGANIZE_LISTED: usize = 1_000;
/// Hard cap on one candidate/existing path, in bytes.
pub const MAX_ORGANIZE_PATH_BYTES: usize = 4_096;
/// Hard cap on a destination/rename template, in bytes.
pub const MAX_ORGANIZE_TEMPLATE_BYTES: usize = 1_024;
/// Hard cap on extensions listed on one rule.
pub const MAX_ORGANIZE_EXTENSIONS: usize = 256;
/// Hard cap on the existing-path snapshot size.
pub const MAX_ORGANIZE_EXISTING: usize = 400_000;
/// Deepest destination template (folder components) accepted.
pub const MAX_ORGANIZE_DEST_DEPTH: usize = 32;

/// What a candidate is. Only files move by default; directories
/// move only for rules with `match_dirs`; symlinks and other
/// entries never move (a link is never followed or relocated by
/// an organize plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrganizeKind {
    #[default]
    File,
    Directory,
    Symlink,
    Other,
}

impl OrganizeKind {
    pub fn label(self) -> &'static str {
        match self {
            OrganizeKind::File => "file",
            OrganizeKind::Directory => "directory",
            OrganizeKind::Symlink => "symlink",
            OrganizeKind::Other => "other",
        }
    }
}

/// One candidate the host already knows about. Metadata only; the
/// planner never stats or reads `path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeCandidate {
    pub path: PathBuf,
    pub size: u64,
    /// Modified time, unix seconds; `None` when unknown (date
    /// conditions then do not match, `{date}` renders the epoch).
    pub modified_unix: Option<i64>,
    pub kind: OrganizeKind,
    /// Host-pinned (favourite, system, open elsewhere): never
    /// planned as a move, reported excluded.
    pub protected: bool,
}

impl OrganizeCandidate {
    pub fn new(path: impl Into<PathBuf>, size: u64) -> Self {
        OrganizeCandidate {
            path: path.into(),
            size,
            modified_unix: None,
            kind: OrganizeKind::File,
            protected: false,
        }
    }
    pub fn modified(mut self, unix: i64) -> Self {
        self.modified_unix = Some(unix);
        self
    }
    pub fn kind(mut self, kind: OrganizeKind) -> Self {
        self.kind = kind;
        self
    }
    pub fn protected(mut self) -> Self {
        self.protected = true;
        self
    }
    fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
    fn is_hidden(&self) -> bool {
        let name = self.file_name();
        name.starts_with('.') && name.len() > 1
    }
}

/// What to do when a planned destination is already taken (by an
/// existing entry that is not itself moving away, or by another
/// planned move). Resolved at plan time and shown in the preview;
/// execution never invents a name the preview did not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrganizeCollision {
    /// The move is blocked; the plan cannot execute as shown
    /// until the user resolves it. The default.
    #[default]
    Block,
    /// The move is skipped (left where it is); the rest of the
    /// plan may execute.
    Skip,
    /// The destination is renamed `stem (1).ext`, `stem (2).ext`,
    /// ... at plan time, deterministically, and the preview shows
    /// the resolved name.
    RenameSuffix,
}

impl OrganizeCollision {
    pub fn label(self) -> &'static str {
        match self {
            OrganizeCollision::Block => "block",
            OrganizeCollision::Skip => "skip",
            OrganizeCollision::RenameSuffix => "rename-suffix",
        }
    }
}

/// One organize rule: match conditions (all present conditions
/// must hold) plus a destination template. Rules are tried in
/// order; the first matching enabled, valid rule wins.
///
/// `dest_template` is a folder path relative to
/// [`OrganizeOptions::base`] (`.` or empty means the base itself);
/// absolute and `..`-traversing templates are invalid, so a plan
/// can never target outside the base. Placeholders: `{ext}`
/// (lowercase, no dot; `no-extension` when absent), `{category}`
/// (Images/Documents/Audio/Video/Archives/Code/Other),
/// `{year}`/`{month}`/`{day}`/`{date}` from the modified date
/// (UTC), `{parent}` (containing folder name), `{stem}`.
///
/// `rename_template`, when present, is the new file name (no path
/// separators) with placeholders `{name}`, `{stem}`, `{ext}`,
/// `{n}` / `{n:03}` (per-rule sequence in deterministic candidate
/// order), `{date}`, `{year}`, `{month}`, `{day}`, `{parent}`,
/// `{category}`. `{{` / `}}` are literal braces in both
/// templates. Unknown placeholders make the rule invalid rather
/// than leaking into a file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeRuleSpec {
    pub name: String,
    pub enabled: bool,
    /// Lowercase extensions without dot; empty = any. A leading
    /// dot is stripped and case is folded at match time, so
    /// `".PDF"` and `"pdf"` are the same condition.
    pub extensions: Vec<String>,
    /// Case-insensitive substring of the file name.
    pub name_contains: Option<String>,
    /// Case-insensitive file-name prefix.
    pub name_prefix: Option<String>,
    /// Case-insensitive file-name suffix.
    pub name_suffix: Option<String>,
    /// Case-insensitive `*`/`?` glob over the whole file name.
    pub name_glob: Option<String>,
    /// Case-insensitive glob that vetoes a match even when every
    /// other condition holds.
    pub exclude_glob: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// Modified at or after this unix time.
    pub modified_after: Option<i64>,
    /// Modified at or before this unix time.
    pub modified_before: Option<i64>,
    /// Modified at least this many days before `now_unix`.
    pub older_than_days: Option<i64>,
    /// Modified at most this many days before `now_unix`
    /// (future-dated files count as new).
    pub newer_than_days: Option<i64>,
    /// Also match directories (files always match kind-wise).
    pub match_dirs: bool,
    pub dest_template: String,
    pub rename_template: Option<String>,
    /// Per-rule collision policy; `None` uses the plan default.
    pub collision: Option<OrganizeCollision>,
}

impl OrganizeRuleSpec {
    pub fn new(name: impl Into<String>, dest_template: impl Into<String>) -> Self {
        OrganizeRuleSpec {
            name: name.into(),
            enabled: true,
            extensions: Vec::new(),
            name_contains: None,
            name_prefix: None,
            name_suffix: None,
            name_glob: None,
            exclude_glob: None,
            min_size: None,
            max_size: None,
            modified_after: None,
            modified_before: None,
            older_than_days: None,
            newer_than_days: None,
            match_dirs: false,
            dest_template: dest_template.into(),
            rename_template: None,
            collision: None,
        }
    }
    pub fn with_extensions(mut self, exts: &[&str]) -> Self {
        self.extensions = exts.iter().map(|e| normalize_extension(e)).collect();
        self
    }
    pub fn with_glob(mut self, glob: impl Into<String>) -> Self {
        self.name_glob = Some(glob.into());
        self
    }
    pub fn with_rename(mut self, template: impl Into<String>) -> Self {
        self.rename_template = Some(template.into());
        self
    }
    pub fn with_collision(mut self, policy: OrganizeCollision) -> Self {
        self.collision = Some(policy);
        self
    }

    /// Whether this rule's conditions match `candidate` at
    /// `now_unix`. Kind gate included: symlinks/other never
    /// match, directories only with `match_dirs`. Enabled/valid
    /// state is the planner's concern, not checked here.
    pub fn matches(&self, candidate: &OrganizeCandidate, now_unix: i64) -> bool {
        match candidate.kind {
            OrganizeKind::File => {}
            OrganizeKind::Directory if self.match_dirs => {}
            _ => return false,
        }
        let name = candidate.file_name();
        if !self.extensions.is_empty() {
            let ext = extension_of(&name);
            if !self
                .extensions
                .iter()
                .any(|e| normalize_extension(e) == ext)
            {
                return false;
            }
        }
        let lower = name.to_lowercase();
        if let Some(needle) = &self.name_contains {
            if !lower.contains(&needle.to_lowercase()) {
                return false;
            }
        }
        if let Some(prefix) = &self.name_prefix {
            if !lower.starts_with(&prefix.to_lowercase()) {
                return false;
            }
        }
        if let Some(suffix) = &self.name_suffix {
            if !lower.ends_with(&suffix.to_lowercase()) {
                return false;
            }
        }
        if let Some(glob) = &self.name_glob {
            if !wildcard_match(glob, &name) {
                return false;
            }
        }
        if let Some(glob) = &self.exclude_glob {
            if wildcard_match(glob, &name) {
                return false;
            }
        }
        if let Some(min) = self.min_size {
            if candidate.size < min {
                return false;
            }
        }
        if let Some(max) = self.max_size {
            if candidate.size > max {
                return false;
            }
        }
        let date_condition = self.modified_after.is_some()
            || self.modified_before.is_some()
            || self.older_than_days.is_some()
            || self.newer_than_days.is_some();
        if date_condition {
            let Some(modified) = candidate.modified_unix else {
                return false;
            };
            if let Some(after) = self.modified_after {
                if modified < after {
                    return false;
                }
            }
            if let Some(before) = self.modified_before {
                if modified > before {
                    return false;
                }
            }
            if let Some(days) = self.older_than_days {
                if modified > now_unix.saturating_sub(days.saturating_mul(86_400)) {
                    return false;
                }
            }
            if let Some(days) = self.newer_than_days {
                if modified < now_unix.saturating_sub(days.saturating_mul(86_400)) {
                    return false;
                }
            }
        }
        true
    }
}

/// Plan-wide options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeOptions {
    /// Destination templates resolve under this folder. The
    /// planner treats it as an opaque prefix (no filesystem
    /// access); hosts pass the organized root.
    pub base: PathBuf,
    /// "Now" for age conditions and rule diagnostics.
    pub now_unix: i64,
    pub include_hidden: bool,
    /// Default collision policy (rules may override).
    pub collision: OrganizeCollision,
    pub max_candidates: usize,
    pub max_moves: usize,
    /// Snapshot of paths that already exist (files, folders,
    /// links — anything occupying a name), for collision and
    /// folder-creation analysis. Entries the host withholds
    /// (denied/sensitive) simply are not analysed; execution must
    /// re-validate, as with any snapshot.
    pub existing_paths: Vec<PathBuf>,
    /// Subset of `existing_paths` known to be directories, so a
    /// destination parent that exists as a file (or link) blocks
    /// instead of planning a folder creation through it.
    pub existing_dirs: Vec<PathBuf>,
}

impl Default for OrganizeOptions {
    fn default() -> Self {
        OrganizeOptions {
            base: PathBuf::new(),
            now_unix: 0,
            include_hidden: false,
            collision: OrganizeCollision::Block,
            max_candidates: MAX_ORGANIZE_CANDIDATES,
            max_moves: MAX_ORGANIZE_MOVES,
            existing_paths: Vec::new(),
            existing_dirs: Vec::new(),
        }
    }
}

/// Why a rule cannot be used. Invalid rules never match; the
/// issues are reported in the plan so the surface can show them
/// next to the rule instead of failing the whole preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizeRuleIssueKind {
    EmptyName,
    DuplicateName,
    TemplateTooLong,
    DestAbsolute,
    DestTraverses,
    DestTooDeep,
    DestInvalidComponent(String),
    RenameHasSeparator,
    UnknownPlaceholder(String),
    UnclosedPlaceholder,
    TooManyExtensions,
    InvertedSizeRange,
    InvertedDateRange,
    NegativeAge,
}

impl OrganizeRuleIssueKind {
    pub fn label(&self) -> String {
        match self {
            OrganizeRuleIssueKind::EmptyName => "rule name is empty".to_string(),
            OrganizeRuleIssueKind::DuplicateName => "duplicate rule name".to_string(),
            OrganizeRuleIssueKind::TemplateTooLong => "template too long".to_string(),
            OrganizeRuleIssueKind::DestAbsolute => {
                "destination must be relative to the organized folder".to_string()
            }
            OrganizeRuleIssueKind::DestTraverses => "destination must not contain ..".to_string(),
            OrganizeRuleIssueKind::DestTooDeep => "destination is too deep".to_string(),
            OrganizeRuleIssueKind::DestInvalidComponent(why) => {
                format!("invalid destination component: {why}")
            }
            OrganizeRuleIssueKind::RenameHasSeparator => {
                "rename template must be a bare file name".to_string()
            }
            OrganizeRuleIssueKind::UnknownPlaceholder(p) => {
                format!("unknown placeholder {{{p}}}")
            }
            OrganizeRuleIssueKind::UnclosedPlaceholder => "unclosed placeholder".to_string(),
            OrganizeRuleIssueKind::TooManyExtensions => "too many extensions".to_string(),
            OrganizeRuleIssueKind::InvertedSizeRange => {
                "min_size is greater than max_size".to_string()
            }
            OrganizeRuleIssueKind::InvertedDateRange => {
                "modified_after is after modified_before".to_string()
            }
            OrganizeRuleIssueKind::NegativeAge => "age in days must not be negative".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeRuleIssue {
    pub rule_index: usize,
    pub rule_name: String,
    pub kind: OrganizeRuleIssueKind,
}

/// Why a candidate was excluded before rule matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizeExcludeReason {
    Hidden,
    Symlink,
    NotAFile,
    Protected,
    DuplicateSource,
    PathTooLong,
    NoFileName,
}

impl OrganizeExcludeReason {
    pub fn label(self) -> &'static str {
        match self {
            OrganizeExcludeReason::Hidden => "hidden",
            OrganizeExcludeReason::Symlink => "symlink (never moved)",
            OrganizeExcludeReason::NotAFile => "not a file or folder",
            OrganizeExcludeReason::Protected => "protected",
            OrganizeExcludeReason::DuplicateSource => "duplicate source",
            OrganizeExcludeReason::PathTooLong => "path too long",
            OrganizeExcludeReason::NoFileName => "no file name",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            OrganizeExcludeReason::Hidden => "hidden",
            OrganizeExcludeReason::Symlink => "symlink",
            OrganizeExcludeReason::NotAFile => "not_a_file",
            OrganizeExcludeReason::Protected => "protected",
            OrganizeExcludeReason::DuplicateSource => "duplicate_source",
            OrganizeExcludeReason::PathTooLong => "path_too_long",
            OrganizeExcludeReason::NoFileName => "no_file_name",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeExcluded {
    pub path: PathBuf,
    pub reason: OrganizeExcludeReason,
}

/// Why a matched move cannot run as planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizeBlockReason {
    /// Destination is occupied by an existing entry that is not
    /// itself moving away in this plan.
    CollisionExisting,
    /// Another planned move targets the same destination
    /// (compared case-insensitively).
    CollisionInPlan,
    /// Expanded destination/rename name is not a legal file name
    /// on every platform (see [`crate::rename::validate_new_name`]).
    InvalidDestName(String),
    /// A directory would move inside itself.
    DestInsideSource,
    /// A destination ancestor exists as a file/link, so the
    /// destination folder cannot be created through it.
    DestParentNotDir,
    /// Destination path exceeds the path-length bound.
    DestTooLong,
}

impl OrganizeBlockReason {
    pub fn label(&self) -> String {
        match self {
            OrganizeBlockReason::CollisionExisting => "destination already exists".to_string(),
            OrganizeBlockReason::CollisionInPlan => {
                "another planned move targets this destination".to_string()
            }
            OrganizeBlockReason::InvalidDestName(why) => {
                format!("invalid destination name: {why}")
            }
            OrganizeBlockReason::DestInsideSource => {
                "destination is inside the source folder".to_string()
            }
            OrganizeBlockReason::DestParentNotDir => {
                "destination parent exists and is not a folder".to_string()
            }
            OrganizeBlockReason::DestTooLong => "destination path too long".to_string(),
        }
    }
    pub fn tag(&self) -> &'static str {
        match self {
            OrganizeBlockReason::CollisionExisting => "collision_existing",
            OrganizeBlockReason::CollisionInPlan => "collision_in_plan",
            OrganizeBlockReason::InvalidDestName(_) => "invalid_dest_name",
            OrganizeBlockReason::DestInsideSource => "dest_inside_source",
            OrganizeBlockReason::DestParentNotDir => "dest_parent_not_dir",
            OrganizeBlockReason::DestTooLong => "dest_too_long",
        }
    }
}

/// Outcome for one matched candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizeMoveStatus {
    /// May execute as shown (in `execution_order`).
    Ready,
    /// Destination equals the current path; nothing to do. The
    /// entry keeps occupying its name for collision purposes.
    Unchanged,
    /// Collision policy `Skip` left this move out.
    SkippedCollision,
    Blocked(OrganizeBlockReason),
}

impl OrganizeMoveStatus {
    pub fn label(&self) -> String {
        match self {
            OrganizeMoveStatus::Ready => "Ready".to_string(),
            OrganizeMoveStatus::Unchanged => "Unchanged".to_string(),
            OrganizeMoveStatus::SkippedCollision => "Skipped (name taken)".to_string(),
            OrganizeMoveStatus::Blocked(why) => format!("Blocked: {}", why.label()),
        }
    }
    pub fn is_blocking(&self) -> bool {
        matches!(self, OrganizeMoveStatus::Blocked(_))
    }
}

/// One row of the dry-run diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOrganizeMove {
    pub from: PathBuf,
    /// Resolved destination (after any plan-time rename-suffix).
    pub to: PathBuf,
    /// Destination before collision renaming; equal to `to`
    /// unless `renamed_for_collision`.
    pub desired_to: PathBuf,
    pub rule_index: usize,
    pub rule_name: String,
    pub size: u64,
    pub kind: OrganizeKind,
    pub status: OrganizeMoveStatus,
    pub renamed_for_collision: bool,
    /// Destination is currently occupied by this planned source,
    /// which moves away first (chain) or swaps (cycle).
    pub depends_on_vacating: Option<PathBuf>,
    /// Part of a destination cycle (e.g. a swap): the host must
    /// stage one member through a temporary name.
    pub needs_temp_staging: bool,
}

/// Per-rule diagnostics over the whole candidate set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeRuleReport {
    pub rule_index: usize,
    pub rule_name: String,
    pub enabled: bool,
    pub valid: bool,
    /// Candidates this rule's conditions match, ignoring rule
    /// order (disabled/invalid rules report 0).
    pub would_match: usize,
    /// Candidates for which this was the first matching rule.
    pub matched: usize,
    pub ready: usize,
    pub blocked: usize,
    pub skipped: usize,
    pub unchanged: usize,
    /// Would match something but an earlier rule took every
    /// candidate: the rule is dead as ordered.
    pub shadowed: bool,
    /// Enabled, valid, and matches nothing at all.
    pub unused: bool,
}

/// Moves/bytes landing in one destination folder (ready moves).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizeFolderSummary {
    pub folder: PathBuf,
    pub moves: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrganizeSummary {
    pub candidates: usize,
    pub matched: usize,
    pub ready: usize,
    pub unchanged: usize,
    pub skipped: usize,
    pub blocked: usize,
    pub unmatched: usize,
    pub excluded: usize,
    pub ready_bytes: u64,
    pub folders_to_create: usize,
    pub invalid_rules: usize,
    pub input_truncated: bool,
    pub output_truncated: bool,
}

impl OrganizeSummary {
    /// True when the plan may execute exactly as previewed:
    /// something to do, nothing blocked, and the preview is
    /// complete (no truncation hid rows).
    pub fn can_execute(&self) -> bool {
        self.ready > 0 && self.blocked == 0 && !self.input_truncated && !self.output_truncated
    }
}

/// The full dry-run plan. Pure data; executing it is the host's
/// job, after confirmation against [`Self::confirmation_token`]
/// and re-validation against the live filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizePlanReport {
    pub base: PathBuf,
    pub collision: OrganizeCollision,
    pub moves: Vec<PlannedOrganizeMove>,
    /// Indices into `moves` for ready moves, in a safe order:
    /// a move whose destination is vacated by another ready move
    /// runs after it. Cycle members are flagged
    /// `needs_temp_staging` and appear consecutively.
    pub execution_order: Vec<usize>,
    /// Reverse moves `(from, to)` undoing the ready moves, in
    /// safe order (reverse of execution).
    pub undo_moves: Vec<(PathBuf, PathBuf)>,
    /// Folders execution must create first, shallowest first.
    pub dirs_to_create: Vec<PathBuf>,
    /// Created folders undo may remove afterwards (deepest
    /// first), only when empty at undo time.
    pub dirs_to_remove: Vec<PathBuf>,
    pub folders: Vec<OrganizeFolderSummary>,
    pub rule_reports: Vec<OrganizeRuleReport>,
    pub rule_issues: Vec<OrganizeRuleIssue>,
    /// Candidates no rule matched (listed up to the cap;
    /// `summary.unmatched` is complete).
    pub unmatched: Vec<PathBuf>,
    /// Candidates excluded before matching (listed up to the
    /// cap; `summary.excluded` is complete).
    pub excluded: Vec<OrganizeExcluded>,
    pub summary: OrganizeSummary,
}

impl OrganizePlanReport {
    pub fn can_execute(&self) -> bool {
        self.summary.can_execute()
    }

    /// Fingerprint of the exact plan (base, policy, every listed
    /// move with status, folders to create, summary counts), so a
    /// confirmation prompt binds to this preview and no other.
    pub fn confirmation_token(&self) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut field = |bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        field(self.base.to_string_lossy().as_bytes());
        field(self.collision.label().as_bytes());
        for mv in &self.moves {
            field(mv.from.to_string_lossy().as_bytes());
            field(mv.to.to_string_lossy().as_bytes());
            field(mv.rule_name.as_bytes());
            field(mv.size.to_le_bytes().as_slice());
            field(mv.status.label().as_bytes());
        }
        for dir in &self.dirs_to_create {
            field(dir.to_string_lossy().as_bytes());
        }
        field(self.summary.ready.to_le_bytes().as_slice());
        field(self.summary.blocked.to_le_bytes().as_slice());
        field(self.summary.ready_bytes.to_le_bytes().as_slice());
        to_hex(&sha256(&buf))
    }

    /// Constant-time token check (lengths are public: hex SHA-256).
    pub fn verify_token(&self, token: &str) -> bool {
        let expected = self.confirmation_token();
        let (a, b) = (expected.as_bytes(), token.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for i in 0..a.len() {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    /// The ready moves in execution order, released only against
    /// this plan's confirmation token. `None` on a wrong token.
    /// The host must still re-validate each move against the live
    /// filesystem before performing it.
    pub fn confirmed_moves(&self, token: &str) -> Option<Vec<(PathBuf, PathBuf)>> {
        if !self.verify_token(token) {
            return None;
        }
        Some(
            self.execution_order
                .iter()
                .map(|&i| (self.moves[i].from.clone(), self.moves[i].to.clone()))
                .collect(),
        )
    }
}

fn normalize_extension(ext: &str) -> String {
    ext.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Lowercase extension (no dot) of a file name; a leading dot is a
/// hidden marker, not a separator, and `archive.tar.gz` reports
/// `gz` (matching `Path::extension`).
pub fn organize_extension_of(name: &str) -> String {
    extension_of(name)
}

fn extension_of(name: &str) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => name[dot + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn stem_of(name: &str) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name[..dot].to_string(),
        _ => name.to_string(),
    }
}

/// Category folder label for an extension, shared with storage
/// analytics so "organize by category" and the storage breakdown
/// name the same buckets.
pub fn organize_category_for_extension(ext: &str) -> &'static str {
    crate::storage::storage_category_for_extension(&normalize_extension(ext)).label()
}

/// Case-insensitive identity of a path (Explorer semantics on
/// every platform, so a plan made on Linux cannot collide when
/// executed on Windows/macOS).
fn path_key(path: &Path) -> String {
    // Separator-normalized for the same reason: snapshot
    // paths and generated destinations may spell the same
    // folder with `/` vs `\\` on Windows.
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

const DEST_PLACEHOLDERS: &[&str] = &[
    "ext", "category", "year", "month", "day", "date", "parent", "stem",
];
const RENAME_PLACEHOLDERS: &[&str] = &[
    "name", "stem", "ext", "n", "date", "year", "month", "day", "parent", "category",
];

/// Placeholder keys used by a template, or the first problem.
/// `{{`/`}}` are escapes, not placeholders.
fn template_placeholders(
    template: &str,
    allowed: &[&str],
) -> Result<Vec<String>, OrganizeRuleIssueKind> {
    let mut keys = Vec::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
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
                return Err(OrganizeRuleIssueKind::UnclosedPlaceholder);
            }
            let key = token.split(':').next().unwrap_or("");
            if !allowed.contains(&key) {
                return Err(OrganizeRuleIssueKind::UnknownPlaceholder(token));
            }
            if key == "n" {
                if let Some((_, arg)) = token.split_once(':') {
                    if arg.parse::<usize>().is_err() || arg.len() > 3 {
                        return Err(OrganizeRuleIssueKind::UnknownPlaceholder(token));
                    }
                }
            } else if token.contains(':') {
                return Err(OrganizeRuleIssueKind::UnknownPlaceholder(token));
            }
            keys.push(key.to_string());
        } else if c == '}' && chars.peek() == Some(&'}') {
            chars.next();
        }
    }
    Ok(keys)
}

/// Validate a rule set without planning. Duplicate names are
/// flagged on the later rule (names key the preview/diagnostics,
/// so they must be unique). Disabled rules are still validated
/// so re-enabling one cannot surprise.
pub fn validate_organize_rules(rules: &[OrganizeRuleSpec]) -> Vec<OrganizeRuleIssue> {
    let mut issues = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        let mut push = |kind: OrganizeRuleIssueKind| {
            issues.push(OrganizeRuleIssue {
                rule_index: index,
                rule_name: rule.name.clone(),
                kind,
            });
        };
        if rule.name.trim().is_empty() {
            push(OrganizeRuleIssueKind::EmptyName);
        } else if !seen_names.insert(rule.name.to_lowercase()) {
            push(OrganizeRuleIssueKind::DuplicateName);
        }
        if rule.extensions.len() > MAX_ORGANIZE_EXTENSIONS {
            push(OrganizeRuleIssueKind::TooManyExtensions);
        }
        if let (Some(min), Some(max)) = (rule.min_size, rule.max_size) {
            if min > max {
                push(OrganizeRuleIssueKind::InvertedSizeRange);
            }
        }
        if let (Some(after), Some(before)) = (rule.modified_after, rule.modified_before) {
            if after > before {
                push(OrganizeRuleIssueKind::InvertedDateRange);
            }
        }
        if rule.older_than_days.is_some_and(|d| d < 0)
            || rule.newer_than_days.is_some_and(|d| d < 0)
        {
            push(OrganizeRuleIssueKind::NegativeAge);
        }
        // Destination template.
        let dest = rule.dest_template.trim();
        if dest.len() > MAX_ORGANIZE_TEMPLATE_BYTES {
            push(OrganizeRuleIssueKind::TemplateTooLong);
        } else {
            if let Err(kind) = template_placeholders(dest, DEST_PLACEHOLDERS) {
                push(kind);
            }
            let path = Path::new(dest);
            if path.is_absolute()
                || dest.starts_with('\\')
                || (dest.len() >= 2
                    && dest.as_bytes()[1] == b':'
                    && dest.as_bytes()[0].is_ascii_alphabetic())
            {
                push(OrganizeRuleIssueKind::DestAbsolute);
            }
            let mut depth = 0usize;
            for component in path.components() {
                match component {
                    Component::ParentDir => push(OrganizeRuleIssueKind::DestTraverses),
                    Component::Normal(part) => {
                        depth += 1;
                        let part = part.to_string_lossy();
                        // Static components must be legal names as
                        // written; placeholder components are
                        // validated after expansion per candidate.
                        if !part.contains('{') {
                            if let Err(why) = validate_new_name(&part) {
                                push(OrganizeRuleIssueKind::DestInvalidComponent(why.to_string()));
                            }
                        }
                    }
                    Component::CurDir => {}
                    Component::RootDir | Component::Prefix(_) => {
                        push(OrganizeRuleIssueKind::DestAbsolute)
                    }
                }
            }
            if depth > MAX_ORGANIZE_DEST_DEPTH {
                push(OrganizeRuleIssueKind::DestTooDeep);
            }
        }
        if let Some(rename) = &rule.rename_template {
            if rename.len() > MAX_ORGANIZE_TEMPLATE_BYTES {
                push(OrganizeRuleIssueKind::TemplateTooLong);
            } else {
                if rename.contains('/') || rename.contains('\\') {
                    push(OrganizeRuleIssueKind::RenameHasSeparator);
                }
                if let Err(kind) = template_placeholders(rename, RENAME_PLACEHOLDERS) {
                    push(kind);
                }
            }
        }
    }
    issues
}

struct Expansion<'a> {
    name: &'a str,
    stem: String,
    ext: String,
    parent: String,
    modified_unix: i64,
    sequence: u64,
}

impl Expansion<'_> {
    fn value(&self, key: &str, arg: Option<&str>) -> String {
        let date = format_date_utc(self.modified_unix);
        match key {
            "name" => self.name.to_string(),
            "stem" => self.stem.clone(),
            "ext" => {
                if self.ext.is_empty() {
                    // Only reached in destination templates; rename
                    // expansion special-cases empty ext below.
                    "no-extension".to_string()
                } else {
                    self.ext.clone()
                }
            }
            "category" => organize_category_for_extension(&self.ext).to_string(),
            "parent" => self.parent.clone(),
            "date" => date,
            "year" => date.get(0..4).unwrap_or("1970").to_string(),
            "month" => date.get(5..7).unwrap_or("01").to_string(),
            "day" => date.get(8..10).unwrap_or("01").to_string(),
            "n" => {
                let width = arg.and_then(|a| a.parse::<usize>().ok()).unwrap_or(0);
                format!("{:0width$}", self.sequence, width = width)
            }
            _ => String::new(),
        }
    }
}

/// Expand a validated template. In rename templates `{ext}` is
/// the bare extension (empty when absent, so `"{stem}.{ext}"` on
/// an extension-less file yields a trailing dot that name
/// validation then blocks visibly, exactly like batch rename).
fn expand_template(template: &str, exp: &Expansion, rename: bool) -> String {
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                out.push('{');
                continue;
            }
            let mut token = String::new();
            for inner in chars.by_ref() {
                if inner == '}' {
                    break;
                }
                token.push(inner);
            }
            let (key, arg) = match token.split_once(':') {
                Some((k, a)) => (k, Some(a)),
                None => (token.as_str(), None),
            };
            if rename && key == "ext" {
                out.push_str(&exp.ext);
            } else {
                out.push_str(&exp.value(key, arg));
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

/// `stem (n).ext` for the smallest n >= 1 whose key is free.
fn suffixed_name(name: &str, parent: &Path, taken: &HashSet<String>) -> String {
    let stem = stem_of(name);
    let ext = extension_of(name);
    for n in 1..=100_000u64 {
        let candidate = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            // Preserve the original extension's case.
            let original_ext = name.rsplit('.').next().unwrap_or(&ext);
            format!("{stem} ({n}).{original_ext}")
        };
        if validate_new_name(&candidate).is_ok()
            && !taken.contains(&path_key(&parent.join(&candidate)))
        {
            return candidate;
        }
    }
    // Unreachable in practice; validation downstream blocks it.
    format!("{stem} (overflow)")
}

/// Plan an organize run. Pure and deterministic: candidates are
/// sorted by path before matching, so input order never changes
/// sequence numbers, collision resolution, or output order.
pub fn plan_organize_rules(
    candidates: &[OrganizeCandidate],
    rules: &[OrganizeRuleSpec],
    options: &OrganizeOptions,
) -> OrganizePlanReport {
    let max_candidates = options.max_candidates.clamp(1, MAX_ORGANIZE_CANDIDATES);
    let max_moves = options.max_moves.clamp(1, MAX_ORGANIZE_MOVES);
    let mut summary = OrganizeSummary {
        candidates: candidates.len(),
        ..OrganizeSummary::default()
    };
    if candidates.len() > max_candidates {
        summary.input_truncated = true;
    }
    if rules.len() > MAX_ORGANIZE_RULES {
        summary.input_truncated = true;
    }
    let rules = &rules[..rules.len().min(MAX_ORGANIZE_RULES)];
    let rule_issues = validate_organize_rules(rules);
    let invalid: HashSet<usize> = rule_issues.iter().map(|i| i.rule_index).collect();
    summary.invalid_rules = invalid.len();
    let usable = |index: usize| rules[index].enabled && !invalid.contains(&index);

    // Deterministic candidate order; cap after sorting so the
    // kept prefix is stable regardless of input order.
    let mut ordered: Vec<&OrganizeCandidate> = candidates.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    ordered.truncate(max_candidates);

    // Existing snapshot (bounded; overflow truncates analysis and
    // is reported, never silently treated as "nothing exists").
    let mut existing: HashSet<String> = HashSet::new();
    let mut existing_dirs: HashSet<String> = HashSet::new();
    for path in options.existing_paths.iter().take(MAX_ORGANIZE_EXISTING) {
        existing.insert(path_key(path));
    }
    if options.existing_paths.len() > MAX_ORGANIZE_EXISTING {
        summary.input_truncated = true;
    }
    for path in options.existing_dirs.iter().take(MAX_ORGANIZE_EXISTING) {
        existing_dirs.insert(path_key(path));
        existing.insert(path_key(path));
    }

    let mut excluded: Vec<OrganizeExcluded> = Vec::new();
    let mut unmatched: Vec<PathBuf> = Vec::new();
    let mut would_match = vec![0usize; rules.len()];
    let mut sequences = vec![0u64; rules.len()];
    let mut seen_sources: HashSet<String> = HashSet::new();
    // Matched moves before collision resolution.
    let mut moves: Vec<PlannedOrganizeMove> = Vec::new();

    for candidate in ordered {
        let exclude = |reason: OrganizeExcludeReason,
                       excluded: &mut Vec<OrganizeExcluded>,
                       summary: &mut OrganizeSummary| {
            summary.excluded += 1;
            if excluded.len() < MAX_ORGANIZE_LISTED {
                excluded.push(OrganizeExcluded {
                    path: candidate.path.clone(),
                    reason,
                });
            }
        };
        if candidate.path.as_os_str().len() > MAX_ORGANIZE_PATH_BYTES {
            exclude(
                OrganizeExcludeReason::PathTooLong,
                &mut excluded,
                &mut summary,
            );
            continue;
        }
        if candidate.file_name().is_empty() {
            exclude(
                OrganizeExcludeReason::NoFileName,
                &mut excluded,
                &mut summary,
            );
            continue;
        }
        if !seen_sources.insert(path_key(&candidate.path)) {
            exclude(
                OrganizeExcludeReason::DuplicateSource,
                &mut excluded,
                &mut summary,
            );
            continue;
        }
        match candidate.kind {
            OrganizeKind::Symlink => {
                exclude(OrganizeExcludeReason::Symlink, &mut excluded, &mut summary);
                continue;
            }
            OrganizeKind::Other => {
                exclude(OrganizeExcludeReason::NotAFile, &mut excluded, &mut summary);
                continue;
            }
            OrganizeKind::File | OrganizeKind::Directory => {}
        }
        if candidate.protected {
            exclude(
                OrganizeExcludeReason::Protected,
                &mut excluded,
                &mut summary,
            );
            continue;
        }
        if candidate.is_hidden() && !options.include_hidden {
            exclude(OrganizeExcludeReason::Hidden, &mut excluded, &mut summary);
            continue;
        }

        let mut first_match: Option<usize> = None;
        for (index, rule) in rules.iter().enumerate() {
            if usable(index) && rule.matches(candidate, options.now_unix) {
                would_match[index] += 1;
                if first_match.is_none() {
                    first_match = Some(index);
                }
            }
        }
        let Some(rule_index) = first_match else {
            summary.unmatched += 1;
            if unmatched.len() < MAX_ORGANIZE_LISTED {
                unmatched.push(candidate.path.clone());
            }
            continue;
        };
        let rule = &rules[rule_index];
        sequences[rule_index] += 1;
        summary.matched += 1;

        let name = candidate.file_name();
        let exp = Expansion {
            name: &name,
            stem: stem_of(&name),
            ext: extension_of(&name),
            parent: candidate
                .path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            modified_unix: candidate.modified_unix.unwrap_or(0),
            sequence: sequences[rule_index],
        };
        let dest_folder = expand_template(rule.dest_template.trim(), &exp, false);
        let mut dest_dir = options.base.clone();
        for component in Path::new(&dest_folder).components() {
            if let Component::Normal(part) = component {
                dest_dir.push(part);
            }
        }
        let new_name = match &rule.rename_template {
            Some(template) => expand_template(template, &exp, true),
            None => name.clone(),
        };
        let desired_to = dest_dir.join(&new_name);

        // Structural blocks, before collision policy.
        let mut status = OrganizeMoveStatus::Ready;
        if desired_to == candidate.path {
            status = OrganizeMoveStatus::Unchanged;
        } else if candidate.kind == OrganizeKind::Directory
            && desired_to.starts_with(&candidate.path)
        {
            status = OrganizeMoveStatus::Blocked(OrganizeBlockReason::DestInsideSource);
        } else if desired_to.as_os_str().len() > MAX_ORGANIZE_PATH_BYTES {
            status = OrganizeMoveStatus::Blocked(OrganizeBlockReason::DestTooLong);
        } else {
            // Every destination folder component and the final
            // name must be legal on every platform.
            let mut invalid_name: Option<String> = None;
            if let Ok(relative) = dest_dir.strip_prefix(&options.base) {
                for component in relative.components() {
                    if let Component::Normal(part) = component {
                        let part = part.to_string_lossy();
                        if let Err(why) = validate_new_name(&part) {
                            invalid_name = Some(format!("{part}: {why}"));
                            break;
                        }
                    }
                }
            }
            if invalid_name.is_none() {
                if let Err(why) = validate_new_name(&new_name) {
                    invalid_name = Some(why.to_string());
                }
            }
            if let Some(why) = invalid_name {
                status = OrganizeMoveStatus::Blocked(OrganizeBlockReason::InvalidDestName(why));
            } else {
                // A destination ancestor that exists as a non-dir
                // (file or link in the snapshot) cannot be created
                // through. Ancestors at/above the base are the
                // host's responsibility and are not judged.
                let mut ancestor = dest_dir.as_path();
                loop {
                    if ancestor == options.base.as_path() {
                        break;
                    }
                    let key = path_key(ancestor);
                    if existing.contains(&key) && !existing_dirs.contains(&key) {
                        status = OrganizeMoveStatus::Blocked(OrganizeBlockReason::DestParentNotDir);
                        break;
                    }
                    match ancestor.parent() {
                        Some(parent) if parent != ancestor => ancestor = parent,
                        _ => break,
                    }
                    if !ancestor.starts_with(&options.base) {
                        break;
                    }
                }
            }
        }

        moves.push(PlannedOrganizeMove {
            from: candidate.path.clone(),
            to: desired_to.clone(),
            desired_to,
            rule_index,
            rule_name: rule.name.clone(),
            size: candidate.size,
            kind: candidate.kind,
            status,
            renamed_for_collision: false,
            depends_on_vacating: None,
            needs_temp_staging: false,
        });
    }

    resolve_collisions(&mut moves, rules, options, &existing);
    let execution_order = order_execution(&mut moves);

    // Folders to create for ready moves (ancestors below the base
    // that the snapshot does not already have as directories).
    let mut dirs_set: HashSet<String> = HashSet::new();
    let mut dirs_to_create: Vec<PathBuf> = Vec::new();
    for &index in &execution_order {
        let mut ancestor = moves[index].to.parent().map(|p| p.to_path_buf());
        while let Some(dir) = ancestor {
            if dir == options.base || !dir.starts_with(&options.base) {
                break;
            }
            let key = path_key(&dir);
            if existing_dirs.contains(&key) {
                break;
            }
            if dirs_set.insert(key) {
                dirs_to_create.push(dir.clone());
            }
            ancestor = dir.parent().map(|p| p.to_path_buf());
        }
    }
    dirs_to_create.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    let mut dirs_to_remove = dirs_to_create.clone();
    dirs_to_remove.reverse();
    summary.folders_to_create = dirs_to_create.len();

    let undo_moves: Vec<(PathBuf, PathBuf)> = execution_order
        .iter()
        .rev()
        .map(|&i| (moves[i].to.clone(), moves[i].from.clone()))
        .collect();

    // Tallies.
    let mut folder_map: BTreeMap<PathBuf, (usize, u64)> = BTreeMap::new();
    for mv in &moves {
        match &mv.status {
            OrganizeMoveStatus::Ready => {
                summary.ready += 1;
                summary.ready_bytes = summary.ready_bytes.saturating_add(mv.size);
                if let Some(folder) = mv.to.parent() {
                    let entry = folder_map.entry(folder.to_path_buf()).or_default();
                    entry.0 += 1;
                    entry.1 = entry.1.saturating_add(mv.size);
                }
            }
            OrganizeMoveStatus::Unchanged => summary.unchanged += 1,
            OrganizeMoveStatus::SkippedCollision => summary.skipped += 1,
            OrganizeMoveStatus::Blocked(_) => summary.blocked += 1,
        }
    }
    let folders: Vec<OrganizeFolderSummary> = folder_map
        .into_iter()
        .map(|(folder, (moves, bytes))| OrganizeFolderSummary {
            folder,
            moves,
            bytes,
        })
        .collect();

    let mut rule_reports: Vec<OrganizeRuleReport> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| OrganizeRuleReport {
            rule_index: index,
            rule_name: rule.name.clone(),
            enabled: rule.enabled,
            valid: !invalid.contains(&index),
            would_match: would_match[index],
            matched: 0,
            ready: 0,
            blocked: 0,
            skipped: 0,
            unchanged: 0,
            shadowed: false,
            unused: false,
        })
        .collect();
    for mv in &moves {
        let report = &mut rule_reports[mv.rule_index];
        report.matched += 1;
        match &mv.status {
            OrganizeMoveStatus::Ready => report.ready += 1,
            OrganizeMoveStatus::Blocked(_) => report.blocked += 1,
            OrganizeMoveStatus::SkippedCollision => report.skipped += 1,
            OrganizeMoveStatus::Unchanged => report.unchanged += 1,
        }
    }
    for report in &mut rule_reports {
        report.shadowed =
            report.enabled && report.valid && report.would_match > 0 && report.matched == 0;
        report.unused = report.enabled && report.valid && report.would_match == 0;
    }

    // Output cap: listed moves (and orders referencing them) are
    // cut together; counts above stay complete and truncation is
    // flagged, which also makes can_execute false.
    let (moves, execution_order, undo_moves) = if moves.len() > max_moves {
        summary.output_truncated = true;
        let mut moves = moves;
        moves.truncate(max_moves);
        let execution_order: Vec<usize> = execution_order
            .into_iter()
            .filter(|&i| i < max_moves)
            .collect();
        let undo_moves: Vec<(PathBuf, PathBuf)> = execution_order
            .iter()
            .rev()
            .map(|&i| (moves[i].to.clone(), moves[i].from.clone()))
            .collect();
        (moves, execution_order, undo_moves)
    } else {
        (moves, execution_order, undo_moves)
    };

    OrganizePlanReport {
        base: options.base.clone(),
        collision: options.collision,
        moves,
        execution_order,
        undo_moves,
        dirs_to_create,
        dirs_to_remove,
        folders,
        rule_reports,
        rule_issues,
        unmatched,
        excluded,
        summary,
    }
}

/// Collision resolution to a fixpoint: a move that ends up
/// blocked/skipped does not vacate its source, so moves targeting
/// that source become collisions in the next pass. Rename-suffix
/// moves always resolve to a free name and always vacate.
fn resolve_collisions(
    moves: &mut [PlannedOrganizeMove],
    rules: &[OrganizeRuleSpec],
    options: &OrganizeOptions,
    existing: &HashSet<String>,
) {
    let policy_of =
        |mv: &PlannedOrganizeMove| rules[mv.rule_index].collision.unwrap_or(options.collision);
    loop {
        // Sources that will actually vacate: ready moves only.
        let vacating: HashSet<String> = moves
            .iter()
            .filter(|mv| mv.status == OrganizeMoveStatus::Ready)
            .map(|mv| path_key(&mv.from))
            .collect();
        // Destination keys claimed by ready moves, with counts.
        let mut dest_counts: HashMap<String, usize> = HashMap::new();
        for mv in moves.iter() {
            if mv.status == OrganizeMoveStatus::Ready {
                *dest_counts.entry(path_key(&mv.to)).or_default() += 1;
            }
        }
        let mut changed = false;
        // Rename-suffix claims are assigned in move order against
        // everything that stays: existing non-vacating entries,
        // non-ready sources, and destinations already resolved.
        let mut taken: HashSet<String> = existing
            .iter()
            .filter(|key| !vacating.contains(*key))
            .cloned()
            .collect();
        for mv in moves.iter() {
            if mv.status != OrganizeMoveStatus::Ready {
                taken.insert(path_key(&mv.from));
            } else if policy_of(mv) != OrganizeCollision::RenameSuffix {
                // A block/skip move keeps its desired name; a
                // rename-suffix move colliding with it is the one
                // that renames, regardless of move order.
                taken.insert(path_key(&mv.to));
            }
        }
        for index in 0..moves.len() {
            if moves[index].status != OrganizeMoveStatus::Ready {
                continue;
            }
            let dest_key = path_key(&moves[index].to);
            let self_key = path_key(&moves[index].from);
            let collides_existing = existing.contains(&dest_key) && !vacating.contains(&dest_key);
            let collides_plan = dest_counts.get(&dest_key).copied().unwrap_or(0) > 1;
            // A case-only rename targets its own source key; that
            // is the move itself, not a collision.
            let case_only = dest_key == self_key;
            match policy_of(&moves[index]) {
                OrganizeCollision::RenameSuffix => {
                    if !case_only && taken.contains(&dest_key) {
                        let parent = moves[index]
                            .to
                            .parent()
                            .map(|p| p.to_path_buf())
                            .unwrap_or_default();
                        let name = moves[index]
                            .to
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let resolved = suffixed_name(&name, &parent, &taken);
                        moves[index].to = parent.join(resolved);
                        moves[index].renamed_for_collision = true;
                        changed = true;
                    }
                    taken.insert(path_key(&moves[index].to));
                }
                OrganizeCollision::Block | OrganizeCollision::Skip => {
                    if case_only {
                        continue;
                    }
                    let reason = if collides_plan {
                        Some(OrganizeBlockReason::CollisionInPlan)
                    } else if collides_existing {
                        Some(OrganizeBlockReason::CollisionExisting)
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        moves[index].status = match policy_of(&moves[index]) {
                            OrganizeCollision::Skip => OrganizeMoveStatus::SkippedCollision,
                            _ => OrganizeMoveStatus::Blocked(reason),
                        };
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    // Record chain dependencies for the preview/order step.
    let ready_sources: HashMap<String, PathBuf> = moves
        .iter()
        .filter(|mv| mv.status == OrganizeMoveStatus::Ready)
        .map(|mv| (path_key(&mv.from), mv.from.clone()))
        .collect();
    for mv in moves.iter_mut() {
        if mv.status == OrganizeMoveStatus::Ready {
            if let Some(source) = ready_sources.get(&path_key(&mv.to)) {
                if path_key(source) != path_key(&mv.from) {
                    mv.depends_on_vacating = Some(source.clone());
                }
            }
        }
    }
}

/// Topological execution order over ready moves: a move runs
/// after the move vacating its destination. Cycle members are
/// flagged `needs_temp_staging` and emitted together (the host
/// stages one through a temporary name, as batch rename does).
fn order_execution(moves: &mut [PlannedOrganizeMove]) -> Vec<usize> {
    let ready: Vec<usize> = moves
        .iter()
        .enumerate()
        .filter(|(_, mv)| mv.status == OrganizeMoveStatus::Ready)
        .map(|(i, _)| i)
        .collect();
    let source_index: HashMap<String, usize> = ready
        .iter()
        .map(|&i| (path_key(&moves[i].from), i))
        .collect();
    // depends_on[i] = move that must run before i.
    let mut depends_on: HashMap<usize, usize> = HashMap::new();
    for &i in &ready {
        if let Some(&j) = source_index.get(&path_key(&moves[i].to)) {
            if j != i {
                depends_on.insert(i, j);
            }
        }
    }
    // Cycle detection on the functional graph (each node has at
    // most one dependency): walk with visit stamps.
    let mut state: HashMap<usize, u8> = HashMap::new(); // 1 = in stack, 2 = done
    let mut in_cycle: HashSet<usize> = HashSet::new();
    for &start in &ready {
        if state.get(&start) == Some(&2) {
            continue;
        }
        let mut path: Vec<usize> = Vec::new();
        let mut current = Some(start);
        while let Some(node) = current {
            match state.get(&node) {
                Some(&2) => break,
                Some(&1) => {
                    if let Some(pos) = path.iter().position(|&n| n == node) {
                        for &member in &path[pos..] {
                            in_cycle.insert(member);
                        }
                    }
                    break;
                }
                _ => {
                    state.insert(node, 1);
                    path.push(node);
                    current = depends_on.get(&node).copied();
                }
            }
        }
        for node in path {
            state.insert(node, 2);
        }
    }
    for &i in &in_cycle {
        moves[i].needs_temp_staging = true;
    }
    // Kahn's algorithm, deterministic (smallest move index first);
    // cycle members have no acyclic order, so they are appended
    // in index order once only they remain.
    let mut emitted: HashSet<usize> = HashSet::new();
    let mut order: Vec<usize> = Vec::with_capacity(ready.len());
    loop {
        let next = ready.iter().copied().find(|i| {
            !emitted.contains(i)
                && depends_on
                    .get(i)
                    .is_none_or(|j| emitted.contains(j) || in_cycle.contains(i))
        });
        match next {
            Some(i) => {
                emitted.insert(i);
                order.push(i);
            }
            None => break,
        }
        if order.len() == ready.len() {
            break;
        }
    }
    order
}

/// Human-readable dry-run diff. Names are sanitized so a hostile
/// file name cannot inject terminal/control sequences into a
/// surface that prints this.
pub fn format_organize_plan_text(plan: &OrganizePlanReport) -> String {
    let mut out = String::new();
    let s = &plan.summary;
    out.push_str(&format!(
        "Organize plan for {} (collision policy: {})\n",
        sanitize_display_name(&plan.base.to_string_lossy()),
        plan.collision.label()
    ));
    out.push_str(&format!(
        "{} candidate(s): {} ready ({} bytes), {} unchanged, {} skipped, \
         {} blocked, {} unmatched, {} excluded\n",
        s.candidates,
        s.ready,
        s.ready_bytes,
        s.unchanged,
        s.skipped,
        s.blocked,
        s.unmatched,
        s.excluded
    ));
    if s.input_truncated || s.output_truncated {
        out.push_str("Warning: plan is truncated; preview is incomplete.\n");
    }
    for issue in &plan.rule_issues {
        out.push_str(&format!(
            "Rule {:?} is invalid: {}\n",
            sanitize_display_name(&issue.rule_name),
            issue.kind.label()
        ));
    }
    if !plan.dirs_to_create.is_empty() {
        out.push_str("Folders to create:\n");
        for dir in &plan.dirs_to_create {
            out.push_str(&format!(
                "  + {}\n",
                sanitize_display_name(&dir.to_string_lossy())
            ));
        }
    }
    if !plan.moves.is_empty() {
        out.push_str("Moves:\n");
        for mv in &plan.moves {
            out.push_str(&format!(
                "  [{}] {} -> {} (rule {:?}{})\n",
                mv.status.label(),
                sanitize_display_name(&mv.from.to_string_lossy()),
                sanitize_display_name(&mv.to.to_string_lossy()),
                sanitize_display_name(&mv.rule_name),
                if mv.renamed_for_collision {
                    ", renamed for collision"
                } else if mv.needs_temp_staging {
                    ", needs temp staging"
                } else {
                    ""
                }
            ));
        }
    }
    for report in &plan.rule_reports {
        if report.shadowed {
            out.push_str(&format!(
                "Rule {:?} is shadowed by an earlier rule (would match {}).\n",
                sanitize_display_name(&report.rule_name),
                report.would_match
            ));
        } else if report.unused {
            out.push_str(&format!(
                "Rule {:?} matches nothing.\n",
                sanitize_display_name(&report.rule_name)
            ));
        }
    }
    out.push_str(&format!(
        "Confirmation token: {}\n",
        plan.confirmation_token()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(path: &str, size: u64) -> OrganizeCandidate {
        OrganizeCandidate::new(PathBuf::from(path), size)
    }

    fn options() -> OrganizeOptions {
        OrganizeOptions {
            base: PathBuf::from("/base"),
            now_unix: 1_800_000_000, // 2027-01-15 UTC
            ..OrganizeOptions::default()
        }
    }

    #[test]
    fn basic_rule_matching_templates_and_folders() {
        let rules = vec![
            OrganizeRuleSpec::new("images", "Images/{year}").with_extensions(&["jpg", ".PNG"]),
            OrganizeRuleSpec::new("docs", "{category}"),
        ];
        let candidates = vec![
            cand("/base/cat.jpg", 100).modified(1_700_000_000), // 2023-11-14
            cand("/base/dog.PNG", 200).modified(1_700_000_000),
            cand("/base/report.pdf", 300),
            cand("/base/notes.txt", 50),
        ];
        let plan = plan_organize_rules(&candidates, &rules, &options());
        assert_eq!(plan.summary.ready, 4);
        assert_eq!(plan.summary.ready_bytes, 650);
        assert!(plan.can_execute());
        let dests: Vec<String> = plan
            .moves
            .iter()
            .map(|m| m.to.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(
            dests.contains(&"/base/Images/2023/cat.jpg".to_string()),
            "{dests:?}"
        );
        assert!(
            dests.contains(&"/base/Images/2023/dog.PNG".to_string()),
            "{dests:?}"
        );
        assert!(
            dests.contains(&"/base/Documents/report.pdf".to_string()),
            "{dests:?}"
        );
        assert!(
            dests.contains(&"/base/Text/notes.txt".to_string()),
            "{dests:?}"
        );
        // Folders to create, shallowest first; undo removes deepest first.
        assert_eq!(
            plan.dirs_to_create.first().unwrap(),
            &PathBuf::from("/base/Documents")
        );
        assert!(plan
            .dirs_to_create
            .contains(&PathBuf::from("/base/Images/2023")));
        assert_eq!(
            plan.dirs_to_remove.first().unwrap(),
            plan.dirs_to_create.last().unwrap()
        );
        assert_eq!(plan.undo_moves.len(), 4);
        assert_eq!(plan.folders.len(), 3);
        let images = plan
            .folders
            .iter()
            .find(|f| f.folder == PathBuf::from("/base/Images/2023"))
            .unwrap();
        assert_eq!((images.moves, images.bytes), (2, 300));
    }

    #[test]
    fn condition_matrix() {
        let mut rule = OrganizeRuleSpec::new("big-old-invoices", "Archive");
        rule.name_contains = Some("INVOICE".into());
        rule.exclude_glob = Some("*draft*".into());
        rule.min_size = Some(1_000);
        rule.max_size = Some(10_000);
        rule.older_than_days = Some(30);
        let now = options().now_unix;
        let old = now - 90 * 86_400;
        let candidates = vec![
            cand("/base/invoice-1.pdf", 5_000).modified(old),
            cand("/base/invoice-draft.pdf", 5_000).modified(old),
            cand("/base/invoice-small.pdf", 10).modified(old),
            cand("/base/invoice-new.pdf", 5_000).modified(now),
            cand("/base/receipt.pdf", 5_000).modified(old),
            cand("/base/invoice-nodate.pdf", 5_000),
        ];
        let plan = plan_organize_rules(&candidates, &[rule], &options());
        assert_eq!(plan.summary.ready, 1);
        assert_eq!(plan.moves[0].from, PathBuf::from("/base/invoice-1.pdf"));
        assert_eq!(plan.summary.unmatched, 5);

        // Prefix/suffix/glob/newer-than.
        let mut rule = OrganizeRuleSpec::new("shots", "Shots");
        rule.name_prefix = Some("IMG_".into());
        rule.name_suffix = Some(".jpg".into());
        rule.name_glob = Some("img_????.jpg".into());
        rule.newer_than_days = Some(7);
        let candidates = vec![
            cand("/base/IMG_0001.jpg", 1).modified(now - 86_400),
            cand("/base/IMG_00012.jpg", 1).modified(now - 86_400),
            cand("/base/IMG_0002.jpg", 1).modified(now - 30 * 86_400),
        ];
        let plan = plan_organize_rules(&candidates, &[rule], &options());
        assert_eq!(plan.summary.ready, 1);
        assert_eq!(plan.moves[0].from, PathBuf::from("/base/IMG_0001.jpg"));
    }

    #[test]
    fn rename_template_sequence_and_date() {
        let rule = OrganizeRuleSpec::new("photos", "Photos/{year}-{month}")
            .with_extensions(&["jpg"])
            .with_rename("{date}_{n:03}_{stem}.{ext}");
        // Input order shuffled: sequence follows sorted paths.
        let candidates = vec![
            cand("/base/b.jpg", 1).modified(1_700_000_000),
            cand("/base/a.jpg", 1).modified(1_700_000_000),
        ];
        let plan = plan_organize_rules(&candidates, &[rule], &options());
        let dests: Vec<String> = plan
            .moves
            .iter()
            .map(|m| m.to.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(
            dests,
            [
                "/base/Photos/2023-11/2023-11-14_001_a.jpg",
                "/base/Photos/2023-11/2023-11-14_002_b.jpg",
            ]
        );
    }

    #[test]
    fn collision_policies_block_skip_suffix() {
        let candidates = vec![cand("/base/a.txt", 1), cand("/base/sub/a.txt", 1)];
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/Docs/a.txt")];
        opts.existing_dirs = vec![PathBuf::from("/base/Docs")];

        // Block (default): both collide with the existing file and
        // with each other; in-plan reason wins.
        let rule = OrganizeRuleSpec::new("docs", "Docs");
        let plan = plan_organize_rules(&candidates, &[rule.clone()], &opts);
        assert_eq!(plan.summary.blocked, 2);
        assert!(!plan.can_execute());
        assert!(plan.moves.iter().all(|m| matches!(
            m.status,
            OrganizeMoveStatus::Blocked(OrganizeBlockReason::CollisionInPlan)
        )));

        // Skip: both left alone, plan has nothing to execute.
        let mut opts_skip = opts.clone();
        opts_skip.collision = OrganizeCollision::Skip;
        let plan = plan_organize_rules(&candidates, &[rule.clone()], &opts_skip);
        assert_eq!(plan.summary.skipped, 2);
        assert_eq!(plan.summary.ready, 0);

        // RenameSuffix: deterministic resolved names in preview.
        let mut opts_suffix = opts.clone();
        opts_suffix.collision = OrganizeCollision::RenameSuffix;
        let plan = plan_organize_rules(&candidates, &[rule], &opts_suffix);
        assert_eq!(plan.summary.ready, 2);
        let dests: Vec<String> = plan
            .moves
            .iter()
            .map(|m| m.to.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(dests, ["/base/Docs/a (1).txt", "/base/Docs/a (2).txt"]);
        assert!(plan.moves.iter().all(|m| m.renamed_for_collision));
        assert!(plan
            .moves
            .iter()
            .all(|m| m.desired_to == PathBuf::from("/base/Docs/a.txt")));
    }

    #[test]
    fn case_insensitive_collision_and_case_only_rename() {
        // Existing REPORT.txt blocks report.txt (Explorer semantics).
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/Docs/REPORT.txt")];
        opts.existing_dirs = vec![PathBuf::from("/base/Docs")];
        let rule = OrganizeRuleSpec::new("docs", "Docs");
        let plan = plan_organize_rules(&[cand("/base/report.txt", 1)], &[rule], &opts);
        assert_eq!(plan.summary.blocked, 1);
        assert!(matches!(
            plan.moves[0].status,
            OrganizeMoveStatus::Blocked(OrganizeBlockReason::CollisionExisting)
        ));

        // Case-only rename in place is ready, not a self-collision.
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/B.txt")];
        let rule = OrganizeRuleSpec::new("lower", ".").with_rename("b.txt");
        let plan = plan_organize_rules(&[cand("/base/B.txt", 1)], &[rule], &opts);
        assert_eq!(plan.summary.ready, 1);
        assert_eq!(plan.moves[0].to, PathBuf::from("/base/b.txt"));
    }

    #[test]
    fn chain_moves_order_and_cycle_staging() {
        // a -> B/b.txt while b.txt -> C/b.txt: b must move first.
        let rules = vec![
            OrganizeRuleSpec::new("to-b", "B").with_glob("a.txt"),
            OrganizeRuleSpec::new("to-c", "C").with_glob("b.txt"),
        ];
        // a.txt renamed to b.txt in B; existing B/b.txt moves to C.
        let rules = vec![rules[0].clone().with_rename("b.txt"), rules[1].clone()];
        let candidates = vec![cand("/base/a.txt", 1), cand("/base/B/b.txt", 1)];
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/a.txt"), PathBuf::from("/base/B/b.txt")];
        opts.existing_dirs = vec![PathBuf::from("/base/B")];
        let plan = plan_organize_rules(&candidates, &rules, &opts);
        assert_eq!(plan.summary.ready, 2, "{:?}", plan.moves);
        let a_move = plan
            .moves
            .iter()
            .find(|m| m.from == PathBuf::from("/base/a.txt"))
            .unwrap();
        assert_eq!(
            a_move.depends_on_vacating,
            Some(PathBuf::from("/base/B/b.txt"))
        );
        // Execution order: B/b.txt -> C first, then a.txt -> B/b.txt.
        let ordered_from: Vec<PathBuf> = plan
            .execution_order
            .iter()
            .map(|&i| plan.moves[i].from.clone())
            .collect();
        assert_eq!(
            ordered_from,
            [PathBuf::from("/base/B/b.txt"), PathBuf::from("/base/a.txt")]
        );
        assert!(!plan.moves.iter().any(|m| m.needs_temp_staging));

        // Swap cycle: both ready, flagged for temp staging.
        let rules = vec![
            OrganizeRuleSpec::new("swap-a", ".")
                .with_glob("a.txt")
                .with_rename("b.txt"),
            OrganizeRuleSpec::new("swap-b", ".")
                .with_glob("b.txt")
                .with_rename("a.txt"),
        ];
        let candidates = vec![cand("/base/a.txt", 1), cand("/base/b.txt", 1)];
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/a.txt"), PathBuf::from("/base/b.txt")];
        let plan = plan_organize_rules(&candidates, &rules, &opts);
        assert_eq!(plan.summary.ready, 2, "{:?}", plan.moves);
        assert!(plan.moves.iter().all(|m| m.needs_temp_staging));
        assert_eq!(plan.execution_order.len(), 2);
        assert_eq!(plan.undo_moves.len(), 2);
    }

    #[test]
    fn blocked_move_does_not_vacate_for_chain() {
        // B/b.txt would move to C but C/b.txt already exists and
        // stays, so B/b.txt is blocked and a.txt -> B/b.txt then
        // collides with the still-present B/b.txt (fixpoint).
        let rules = vec![
            OrganizeRuleSpec::new("to-b", "B")
                .with_glob("a.txt")
                .with_rename("b.txt"),
            OrganizeRuleSpec::new("to-c", "C").with_glob("b.txt"),
        ];
        let candidates = vec![cand("/base/a.txt", 1), cand("/base/B/b.txt", 1)];
        let mut opts = options();
        opts.existing_paths = vec![
            PathBuf::from("/base/a.txt"),
            PathBuf::from("/base/B/b.txt"),
            PathBuf::from("/base/C/b.txt"),
        ];
        opts.existing_dirs = vec![PathBuf::from("/base/B"), PathBuf::from("/base/C")];
        let plan = plan_organize_rules(&candidates, &rules, &opts);
        assert_eq!(plan.summary.ready, 0);
        assert_eq!(plan.summary.blocked, 2);
    }

    #[test]
    fn exclusions_unmatched_and_unchanged() {
        let rule = OrganizeRuleSpec::new("docs", "Docs").with_extensions(&["txt"]);
        let candidates = vec![
            cand("/base/.hidden.txt", 1),
            cand("/base/link.txt", 1).kind(OrganizeKind::Symlink),
            cand("/base/keep.txt", 1).protected(),
            cand("/base/Docs/already.txt", 1),
            cand("/base/photo.jpg", 1),
            cand("/base/dup.txt", 1),
            cand("/base/dup.txt", 1),
        ];
        let plan = plan_organize_rules(&candidates, &[rule], &options());
        assert_eq!(plan.summary.excluded, 4);
        assert_eq!(plan.summary.unmatched, 1);
        assert_eq!(plan.summary.ready, 1); // dup.txt once
                                           // already.txt -> Docs/already.txt is a real move from Docs
                                           // subfolder? No: base/Docs/already.txt dest is itself.
        assert_eq!(plan.summary.unchanged, 1);
        let reasons: Vec<OrganizeExcludeReason> = plan.excluded.iter().map(|e| e.reason).collect();
        assert!(reasons.contains(&OrganizeExcludeReason::Hidden));
        assert!(reasons.contains(&OrganizeExcludeReason::Symlink));
        assert!(reasons.contains(&OrganizeExcludeReason::Protected));
        assert!(reasons.contains(&OrganizeExcludeReason::DuplicateSource));

        // Hidden included on request.
        let mut opts = options();
        opts.include_hidden = true;
        let rule = OrganizeRuleSpec::new("docs", "Docs").with_extensions(&["txt"]);
        let plan = plan_organize_rules(&[cand("/base/.hidden.txt", 1)], &[rule], &opts);
        assert_eq!(plan.summary.ready, 1);
    }

    #[test]
    fn rule_validation_and_diagnostics() {
        let rules = vec![
            OrganizeRuleSpec::new("all-txt", "Docs").with_extensions(&["txt"]),
            OrganizeRuleSpec::new("shadowed", "Other").with_extensions(&["txt"]),
            OrganizeRuleSpec::new("unused", "Nope").with_extensions(&["xyz"]),
            OrganizeRuleSpec::new("bad-dest", "../escape"),
            OrganizeRuleSpec::new("abs", "/etc"),
            OrganizeRuleSpec::new("bogus", "{nope}"),
            OrganizeRuleSpec::new("all-txt", "Dup"),
            OrganizeRuleSpec::new("", "Empty"),
        ];
        let issues = validate_organize_rules(&rules);
        let kinds: Vec<&OrganizeRuleIssueKind> = issues.iter().map(|i| &i.kind).collect();
        assert!(kinds.contains(&&OrganizeRuleIssueKind::DestTraverses));
        assert!(kinds.contains(&&OrganizeRuleIssueKind::DestAbsolute));
        assert!(kinds.contains(&&OrganizeRuleIssueKind::DuplicateName));
        assert!(kinds.contains(&&OrganizeRuleIssueKind::EmptyName));
        assert!(kinds
            .iter()
            .any(|k| matches!(k, OrganizeRuleIssueKind::UnknownPlaceholder(_))));

        let plan = plan_organize_rules(&[cand("/base/a.txt", 1)], &rules, &options());
        assert_eq!(plan.summary.ready, 1);
        assert_eq!(plan.summary.invalid_rules, 5);
        let shadowed = &plan.rule_reports[1];
        assert!(shadowed.shadowed);
        assert_eq!(shadowed.would_match, 1);
        assert_eq!(shadowed.matched, 0);
        assert!(plan.rule_reports[2].unused);
        assert!(!plan.rule_reports[3].valid);

        // Inverted ranges / negative age / rename separator.
        let mut bad = OrganizeRuleSpec::new("ranges", "X");
        bad.min_size = Some(10);
        bad.max_size = Some(1);
        bad.older_than_days = Some(-1);
        bad.rename_template = Some("sub/name.txt".into());
        let issues = validate_organize_rules(&[bad]);
        assert_eq!(issues.len(), 3);
    }

    #[test]
    fn structural_blocks() {
        // Destination parent exists as a file.
        let mut opts = options();
        opts.existing_paths = vec![PathBuf::from("/base/Docs")];
        let rule = OrganizeRuleSpec::new("docs", "Docs");
        let plan = plan_organize_rules(&[cand("/base/a.txt", 1)], &[rule], &opts);
        assert!(matches!(
            plan.moves[0].status,
            OrganizeMoveStatus::Blocked(OrganizeBlockReason::DestParentNotDir)
        ));

        // Invalid expanded name (reserved Windows device name).
        let rule = OrganizeRuleSpec::new("con", "Docs").with_rename("CON.txt");
        let plan = plan_organize_rules(&[cand("/base/a.txt", 1)], &[rule], &options());
        assert!(matches!(
            plan.moves[0].status,
            OrganizeMoveStatus::Blocked(OrganizeBlockReason::InvalidDestName(_))
        ));

        // Directory moving inside itself; dirs need match_dirs.
        let mut rule = OrganizeRuleSpec::new("dirs", "Sorted");
        let dir_cand = cand("/base/Projects", 0).kind(OrganizeKind::Directory);
        let plan = plan_organize_rules(&[dir_cand.clone()], &[rule.clone()], &options());
        assert_eq!(plan.summary.unmatched, 1);
        rule.match_dirs = true;
        rule.dest_template = "Projects/Inside".into();
        let plan = plan_organize_rules(&[dir_cand], &[rule], &options());
        assert!(matches!(
            plan.moves[0].status,
            OrganizeMoveStatus::Blocked(OrganizeBlockReason::DestInsideSource)
        ));
    }

    #[test]
    fn confirmation_token_binds_plan() {
        let rule = OrganizeRuleSpec::new("docs", "Docs");
        let plan = plan_organize_rules(&[cand("/base/a.txt", 1)], &[rule.clone()], &options());
        let token = plan.confirmation_token();
        assert_eq!(token.len(), 64);
        assert!(plan.verify_token(&token));
        assert!(!plan.verify_token("0".repeat(64).as_str()));
        assert!(!plan.verify_token("short"));
        let moves = plan.confirmed_moves(&token).unwrap();
        assert_eq!(
            moves,
            [(
                PathBuf::from("/base/a.txt"),
                PathBuf::from("/base/Docs/a.txt")
            )]
        );
        assert!(plan.confirmed_moves("bogus").is_none());
        // A different plan has a different token.
        let other = plan_organize_rules(&[cand("/base/b.txt", 1)], &[rule], &options());
        assert_ne!(other.confirmation_token(), token);
    }

    #[test]
    fn determinism_and_truncation() {
        let rule = OrganizeRuleSpec::new("all", "{ext}");
        let candidates: Vec<OrganizeCandidate> = (0..20)
            .map(|i| cand(&format!("/base/f{i:02}.txt"), i))
            .collect();
        let mut reversed = candidates.clone();
        reversed.reverse();
        let a = plan_organize_rules(&candidates, &[rule.clone()], &options());
        let b = plan_organize_rules(&reversed, &[rule.clone()], &options());
        assert_eq!(a, b);

        let mut opts = options();
        opts.max_candidates = 5;
        let plan = plan_organize_rules(&candidates, &[rule.clone()], &opts);
        assert!(plan.summary.input_truncated);
        assert!(!plan.can_execute());
        assert_eq!(plan.summary.matched, 5);

        let mut opts = options();
        opts.max_moves = 3;
        let plan = plan_organize_rules(&candidates, &[rule], &opts);
        assert!(plan.summary.output_truncated);
        assert_eq!(plan.moves.len(), 3);
        assert_eq!(plan.summary.ready, 20); // counts stay complete
        assert!(!plan.can_execute());
    }

    #[test]
    fn text_format_sanitizes_hostile_names() {
        let rule = OrganizeRuleSpec::new("docs", "Docs");
        let hostile = cand("/base/evil\u{202e}txt\u{1b}[31m.txt", 1);
        let plan = plan_organize_rules(&[hostile], &[rule], &options());
        let text = format_organize_plan_text(&plan);
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("Organize plan"));
        assert!(text.contains("Confirmation token:"));
    }

    #[test]
    fn extension_and_category_helpers() {
        assert_eq!(organize_extension_of("archive.tar.GZ"), "gz");
        assert_eq!(organize_extension_of(".hidden"), "");
        assert_eq!(organize_extension_of("noext"), "");
        assert_eq!(organize_category_for_extension(".JPG"), "Images");
        assert_eq!(organize_category_for_extension("pdf"), "Documents");
        assert_eq!(organize_category_for_extension("weird"), "Other");
        // {ext} folder for extension-less files.
        let rule = OrganizeRuleSpec::new("by-ext", "{ext}");
        let plan = plan_organize_rules(&[cand("/base/LICENSE", 1)], &[rule], &options());
        assert_eq!(
            plan.moves[0].to,
            PathBuf::from("/base/no-extension/LICENSE")
        );
    }
}
