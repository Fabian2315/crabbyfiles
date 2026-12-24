//! Cleanup recommendations for Explorer: which files in a tree
//! look safe to reclaim, why, and a trash-only plan to do it.
//!
//! [`crate::storage`] answers "where are the bytes"; this module
//! answers the follow-up a Storage-Sense-style surface needs:
//! "what here is probably disposable, how much would trashing it
//! reclaim, and can I do that without permanently deleting
//! anything?" One bounded, metadata-only walk classifies entries
//! into honest categories:
//!
//! - **Temporary files**: well-known temp suffixes/names
//!   (`.tmp`, `.temp`, `.part`, `.crdownload`, `~$*` office lock
//!   files, `.DS_Store`, `Thumbs.db`, `desktop.ini` is *not*
//!   included — it carries folder customization).
//! - **Cache files**: entries under a `cache`/`.cache`/`Cache`
//!   directory component, or thumbnail-cache names.
//! - **Log files**: `.log` files older than the log horizon.
//! - **Installers**: `.msi`/`.exe`/`.dmg`/`.pkg`/`.deb`/`.rpm`/
//!   `.appimage`/`.iso` under a `Downloads`-named folder (an
//!   installer elsewhere is probably kept on purpose).
//! - **Old large files**: at/above the size floor and untouched
//!   since the stale horizon. Review-only: never preselected.
//! - **Empty files / empty folders / broken symlinks**.
//!
//! Safety rules, matching the rest of core:
//!
//! - Nothing is ever permanently deleted here. Execution moves
//!   items to the trash ([`crate::trash::Trash`]) so every
//!   cleanup is undoable from the Trash browser.
//! - A plan is fingerprint-bound: each item records path, size,
//!   and mtime at scan time, and execution re-stats and refuses
//!   (per item, reported) anything that changed, vanished, or
//!   turned into a different kind of entry. A stale plan cannot
//!   trash a file that was replaced after the scan.
//! - Protected roots are refused as scan roots and as items:
//!   filesystem roots, the home directory itself, and well-known
//!   system trees (`/usr`, `/etc`, `/System`, `C:\Windows`, ...).
//!   Scanning *inside* home is the intended use.
//! - Symlinks are never followed. A broken symlink is a
//!   candidate (trashing the link, never its target); a live
//!   symlink is counted and left alone.
//! - Hard links: reclaimable bytes count an inode once. A
//!   candidate whose inode also appears outside the candidate
//!   set (or as an earlier candidate) reports
//!   `reclaimable_bytes == 0` honestly — trashing that link
//!   alone frees nothing.
//! - Bounded scans say so (`truncated`/`cancelled`/
//!   `depth_limited_dirs`); totals are then a floor.
//! - Preselection is conservative: only temp/cache/log/empty/
//!   broken-link items start selected. Installers and old large
//!   files require an explicit human tick.
//! - No file contents are read. Metadata only, no telemetry.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::dup_detect::escape_display_text;
use crate::entry::{format_size, now_unix};
use crate::trash::Trash;
use crate::trash_service::TrashRouter;

/// Default cap on entries examined by one scan.
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;
/// Default cap on folder depth below the root.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default cap on candidates returned per category. Category
/// totals stay complete for the scanned portion.
pub const DEFAULT_MAX_PER_CATEGORY: usize = 500;
/// Default "old" horizon: untouched for a year.
pub const DEFAULT_STALE_AFTER_SECS: i64 = 365 * 24 * 60 * 60;
/// Default log horizon: logs older than 30 days.
pub const DEFAULT_LOG_AFTER_SECS: i64 = 30 * 24 * 60 * 60;
/// Default size floor for the old-large category (100 MiB).
pub const DEFAULT_LARGE_BYTES: u64 = 100 * 1024 * 1024;
/// Cap on recorded per-entry errors (count stays complete).
pub const MAX_RECORDED_ERRORS: usize = 64;

/// Why an entry is a cleanup candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CleanupCategory {
    Temporary,
    Cache,
    Logs,
    Installers,
    OldLarge,
    EmptyFiles,
    EmptyFolders,
    BrokenSymlinks,
}

impl CleanupCategory {
    pub const ALL: [CleanupCategory; 8] = [
        CleanupCategory::Temporary,
        CleanupCategory::Cache,
        CleanupCategory::Logs,
        CleanupCategory::Installers,
        CleanupCategory::OldLarge,
        CleanupCategory::EmptyFiles,
        CleanupCategory::EmptyFolders,
        CleanupCategory::BrokenSymlinks,
    ];

    pub fn label(self) -> &'static str {
        match self {
            CleanupCategory::Temporary => "Temporary files",
            CleanupCategory::Cache => "Cache files",
            CleanupCategory::Logs => "Old log files",
            CleanupCategory::Installers => "Installers in Downloads",
            CleanupCategory::OldLarge => "Old large files",
            CleanupCategory::EmptyFiles => "Empty files",
            CleanupCategory::EmptyFolders => "Empty folders",
            CleanupCategory::BrokenSymlinks => "Broken shortcuts/links",
        }
    }

    /// Stable machine tag for plans, tests, and agent surfaces.
    pub fn tag(self) -> &'static str {
        match self {
            CleanupCategory::Temporary => "temporary",
            CleanupCategory::Cache => "cache",
            CleanupCategory::Logs => "logs",
            CleanupCategory::Installers => "installers",
            CleanupCategory::OldLarge => "old-large",
            CleanupCategory::EmptyFiles => "empty-files",
            CleanupCategory::EmptyFolders => "empty-folders",
            CleanupCategory::BrokenSymlinks => "broken-symlinks",
        }
    }

    pub fn parse_tag(tag: &str) -> Option<CleanupCategory> {
        CleanupCategory::ALL
            .into_iter()
            .find(|c| c.tag() == tag.trim().to_ascii_lowercase())
    }

    /// One-line honest explanation shown beside the category.
    pub fn explanation(self) -> &'static str {
        match self {
            CleanupCategory::Temporary => {
                "Partial downloads and scratch files apps usually discard"
            }
            CleanupCategory::Cache => "Rebuildable caches; apps recreate them on demand",
            CleanupCategory::Logs => "Diagnostic logs past the retention horizon",
            CleanupCategory::Installers => {
                "Setup packages in Downloads; installed apps do not need them"
            }
            CleanupCategory::OldLarge => {
                "Big and untouched for a long time; review before removing"
            }
            CleanupCategory::EmptyFiles => "Zero-byte files",
            CleanupCategory::EmptyFolders => "Folders with nothing in them",
            CleanupCategory::BrokenSymlinks => "Links whose target no longer exists",
        }
    }

    /// Whether items in this category start ticked in the UI.
    /// Review-first categories never preselect.
    pub fn preselected(self) -> bool {
        !matches!(
            self,
            CleanupCategory::Installers | CleanupCategory::OldLarge
        )
    }
}

/// Scan knobs. Defaults are the shipped surface's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupOptions {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_per_category: usize,
    /// Include dot-named entries (caches usually hide there).
    pub include_hidden: bool,
    /// Old-large horizon: mtime at/before `now - stale_after`.
    pub stale_after_secs: i64,
    /// Log horizon: mtime at/before `now - log_after`.
    pub log_after_secs: i64,
    /// Size floor for old-large.
    pub large_bytes: u64,
    /// "Now" override for tests/reproducible reports.
    pub now_unix: Option<i64>,
}

impl Default for CleanupOptions {
    fn default() -> Self {
        CleanupOptions {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_per_category: DEFAULT_MAX_PER_CATEGORY,
            include_hidden: true,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            log_after_secs: DEFAULT_LOG_AFTER_SECS,
            large_bytes: DEFAULT_LARGE_BYTES,
            now_unix: None,
        }
    }
}

impl CleanupOptions {
    fn validate(&self) -> Result<(), CleanupError> {
        if self.max_entries == 0 {
            return Err(CleanupError::InvalidOptions(
                "max_entries must be at least 1".into(),
            ));
        }
        if self.max_depth > 4096 {
            return Err(CleanupError::InvalidOptions(
                "max_depth must be at most 4096".into(),
            ));
        }
        if self.stale_after_secs < 0 || self.log_after_secs < 0 {
            return Err(CleanupError::InvalidOptions(
                "age horizons must not be negative".into(),
            ));
        }
        Ok(())
    }
    fn now(&self) -> i64 {
        self.now_unix.unwrap_or_else(now_unix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupError {
    NotFound(PathBuf),
    NotDirectory(PathBuf),
    InvalidOptions(String),
    /// The root itself is protected (system tree, home, `/`).
    ProtectedRoot(PathBuf),
    Io {
        path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for CleanupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CleanupError::NotFound(p) => write!(f, "not found: {}", p.display()),
            CleanupError::NotDirectory(p) => write!(f, "not a directory: {}", p.display()),
            CleanupError::InvalidOptions(r) => write!(f, "invalid cleanup options: {r}"),
            CleanupError::ProtectedRoot(p) => write!(
                f,
                "refusing to scan {} for cleanup: protected location; \
                 choose a folder inside it instead",
                p.display()
            ),
            CleanupError::Io { path, reason } => {
                write!(f, "cannot scan {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for CleanupError {}

/// One candidate entry, fingerprint-bound for plan execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupCandidate {
    pub path: PathBuf,
    pub category: CleanupCategory,
    /// Logical size (link length for symlinks, 0 for folders).
    pub size: u64,
    /// Bytes trashing this item alone would reclaim: 0 when a
    /// hard link to the same inode survives outside this item.
    pub reclaimable_bytes: u64,
    pub modified_unix: i64,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Hard-link count where reported, else 1.
    pub link_count: u64,
    /// Starts ticked in the UI (category policy).
    pub preselected: bool,
}

/// Per-category totals (complete for the scanned portion even
/// when the returned candidate list is capped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CategoryTotal {
    pub category: CleanupCategory,
    pub items: u64,
    pub logical_bytes: u64,
    pub reclaimable_bytes: u64,
    /// Candidates actually returned for this category.
    pub listed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupEntryError {
    pub path: PathBuf,
    pub tag: &'static str,
    pub reason: String,
}

/// The whole result of one cleanup scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    pub root: PathBuf,
    pub scanned_at_unix: i64,
    pub visited: usize,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    /// Candidates, category order then reclaimable-desc, path.
    pub candidates: Vec<CleanupCandidate>,
    /// Totals for every category (empty ones included, zeroed).
    pub totals: Vec<CategoryTotal>,
    pub skipped_hidden: u64,
    /// Entries excluded by a caller predicate
    /// ([`scan_cleanup_filtered`]): counted only, never named;
    /// they enter no candidate, total, error, or file/dir
    /// count, and excluded subtrees are not descended. Zero
    /// for plain scans.
    pub excluded_entries: u64,
    pub depth_limited_dirs: u64,
    pub errors: Vec<CleanupEntryError>,
    pub error_count: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

impl CleanupReport {
    pub fn is_complete(&self) -> bool {
        !self.truncated && !self.cancelled && self.depth_limited_dirs == 0 && self.error_count == 0
    }
    /// Total reclaimable across all categories (listed or not).
    pub fn reclaimable_bytes(&self) -> u64 {
        self.totals
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.reclaimable_bytes))
    }
    /// Reclaimable from preselected categories only.
    pub fn preselected_bytes(&self) -> u64 {
        self.totals
            .iter()
            .filter(|t| t.category.preselected())
            .fold(0u64, |acc, t| acc.saturating_add(t.reclaimable_bytes))
    }
    pub fn total_for(&self, category: CleanupCategory) -> CategoryTotal {
        self.totals
            .iter()
            .find(|t| t.category == category)
            .copied()
            .unwrap_or(CategoryTotal {
                category,
                items: 0,
                logical_bytes: 0,
                reclaimable_bytes: 0,
                listed: 0,
            })
    }
    /// Build an execution plan from the ticked candidate paths.
    /// Unknown paths are ignored; duplicates collapse.
    pub fn plan_for<'a>(&self, selected: impl IntoIterator<Item = &'a Path>) -> CleanupPlan {
        let wanted: HashSet<&Path> = selected.into_iter().collect();
        CleanupPlan {
            root: self.root.clone(),
            created_at_unix: self.scanned_at_unix,
            items: self
                .candidates
                .iter()
                .filter(|c| wanted.contains(c.path.as_path()))
                .cloned()
                .collect(),
        }
    }
    /// Stable fingerprint of the reviewed report: root, scan
    /// time, per-category totals, and every listed candidate's
    /// path/category/size/mtime/reclaimable bytes. A host can
    /// bind a confirmation prompt (or an agent plan preview) to
    /// exactly this scan; any drift in the listed set changes
    /// the fingerprint. Unlisted candidates beyond the
    /// per-category cap are covered through the totals.
    pub fn fingerprint(&self) -> String {
        // Length-prefixed fields throughout: a candidate path
        // containing tabs/newlines must not be able to forge the
        // material of a different candidate set (chief1541).
        let mut material: Vec<u8> = Vec::new();
        let mut field = |bytes: &[u8]| {
            material.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            material.extend_from_slice(bytes);
        };
        field(self.root.to_string_lossy().as_bytes());
        field(self.scanned_at_unix.to_le_bytes().as_slice());
        field(self.visited.to_le_bytes().as_slice());
        field(self.excluded_entries.to_le_bytes().as_slice());
        field(self.totals.len().to_le_bytes().as_slice());
        for total in &self.totals {
            field(total.category.tag().as_bytes());
            field(total.items.to_le_bytes().as_slice());
            field(total.logical_bytes.to_le_bytes().as_slice());
            field(total.reclaimable_bytes.to_le_bytes().as_slice());
            field(total.listed.to_le_bytes().as_slice());
        }
        let mut listed: Vec<&CleanupCandidate> = self.candidates.iter().collect();
        listed.sort_by(|a, b| a.path.cmp(&b.path));
        field(listed.len().to_le_bytes().as_slice());
        for cand in listed {
            field(cand.path.to_string_lossy().as_bytes());
            field(cand.category.tag().as_bytes());
            field(cand.size.to_le_bytes().as_slice());
            field(cand.modified_unix.to_le_bytes().as_slice());
            field(cand.reclaimable_bytes.to_le_bytes().as_slice());
            field(&[cand.is_dir as u8, cand.is_symlink as u8]);
            field(cand.link_count.to_le_bytes().as_slice());
        }
        crate::sha256::sha256_hex(&material)
    }
    /// Plan over every preselected candidate.
    pub fn preselected_plan(&self) -> CleanupPlan {
        CleanupPlan {
            root: self.root.clone(),
            created_at_unix: self.scanned_at_unix,
            items: self
                .candidates
                .iter()
                .filter(|c| c.preselected)
                .cloned()
                .collect(),
        }
    }
}

/// A fingerprint-bound, trash-only execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupPlan {
    pub root: PathBuf,
    pub created_at_unix: i64,
    pub items: Vec<CleanupCandidate>,
}

impl CleanupPlan {
    pub fn reclaimable_bytes(&self) -> u64 {
        self.items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.reclaimable_bytes))
    }
}

/// Per-item execution outcome. Refusals are data, not errors:
/// one changed file must not block the rest of the batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupOutcome {
    Trashed {
        path: PathBuf,
        /// Where the item landed (`<trash-root>/files/<name>`).
        /// With per-volume routing different items in one batch
        /// land in different roots; naming the destination is
        /// what makes the batch auditable and journalable.
        trashed_to: PathBuf,
        reclaimable_bytes: u64,
    },
    /// Fingerprint no longer matches (size/mtime/kind changed).
    Changed {
        path: PathBuf,
    },
    Vanished {
        path: PathBuf,
    },
    Refused {
        path: PathBuf,
        reason: String,
    },
    Failed {
        path: PathBuf,
        reason: String,
    },
}

impl CleanupOutcome {
    pub fn path(&self) -> &Path {
        match self {
            CleanupOutcome::Trashed { path, .. }
            | CleanupOutcome::Changed { path }
            | CleanupOutcome::Vanished { path }
            | CleanupOutcome::Refused { path, .. }
            | CleanupOutcome::Failed { path, .. } => path,
        }
    }
    pub fn label(&self) -> String {
        match self {
            CleanupOutcome::Trashed {
                reclaimable_bytes, ..
            } => format!("moved to trash ({})", format_size(*reclaimable_bytes)),
            CleanupOutcome::Changed { .. } => "skipped: changed since the scan".into(),
            CleanupOutcome::Vanished { .. } => "skipped: already gone".into(),
            CleanupOutcome::Refused { reason, .. } => format!("refused: {reason}"),
            CleanupOutcome::Failed { reason, .. } => format!("failed: {reason}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CleanupExecution {
    pub outcomes: Vec<CleanupOutcome>,
}

impl CleanupExecution {
    pub fn trashed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, CleanupOutcome::Trashed { .. }))
            .count()
    }
    pub fn reclaimed_bytes(&self) -> u64 {
        self.outcomes.iter().fold(0u64, |acc, o| {
            acc.saturating_add(match o {
                CleanupOutcome::Trashed {
                    reclaimable_bytes, ..
                } => *reclaimable_bytes,
                _ => 0,
            })
        })
    }
    pub fn skipped(&self) -> usize {
        self.outcomes.len() - self.trashed()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} item(s) moved to trash, {} reclaimed, {} skipped; \
             undo from the Trash browser",
            self.trashed(),
            format_size(self.reclaimed_bytes()),
            self.skipped()
        )
    }
}

/// Lowercased, lexically normalized components (`.` dropped,
/// `..` resolved against earlier components where possible):
/// `/tmp/../usr` is the system tree however it is spelled,
/// and `/usr/../tmp` is not. `..` at an absolute root stays
/// at the root; a relative leading `..` is kept (its target
/// depends on the caller's cwd, so it matches nothing).
fn normalized_components(path: &Path) -> Vec<String> {
    let mut comps: Vec<String> = Vec::new();
    for c in path.components() {
        use std::path::Component;
        match c {
            Component::CurDir => {}
            Component::ParentDir => match comps.last() {
                Some(last) if last != "/" && last != ".." && !last.ends_with(':') => {
                    comps.pop();
                }
                Some(_) => {}
                None => comps.push("..".to_string()),
            },
            _ => {
                let text = c.as_os_str().to_string_lossy().to_ascii_lowercase();
                // RootDir spells itself "\\" on Windows; the
                // system-tree table anchors at "/".
                comps.push(if text == "\\" { "/".to_string() } else { text });
            }
        }
    }
    comps
}

/// True for locations cleanup must never scan or trash into:
/// filesystem roots, home itself, and system trees. Comparison
/// is component-wise and case-insensitive on Windows-style
/// paths, so `/usr2` is fine and `/USR` is not.
pub fn is_protected_path(path: &Path) -> bool {
    let comps = normalized_components(path);
    // A Windows drive path carries Prefix + RootDir
    // (`c:`, `/`, `windows`, ...); drop the RootDir so the
    // drive-anchored system-tree match below sees the tree
    // name directly after the drive.
    let mut comps = comps;
    if comps.len() >= 2 && comps[0].ends_with(':') && comps[1] == "/" {
        comps.remove(1);
    }
    // Root ("/", "C:\") or a bare drive.
    if comps.len() <= 1 {
        return true;
    }
    if let Some(home) = crate::entry::home_dir() {
        if same_path(path, &home) {
            return true;
        }
    }
    const SYSTEM: &[&[&str]] = &[
        &["/", "usr"],
        &["/", "etc"],
        &["/", "bin"],
        &["/", "sbin"],
        &["/", "lib"],
        &["/", "lib64"],
        &["/", "boot"],
        &["/", "proc"],
        &["/", "sys"],
        &["/", "dev"],
        &["/", "system"],
        &["/", "library"],
        &["/", "applications"],
        &["windows"],
        &["program files"],
        &["program files (x86)"],
        &["programdata"],
    ];
    for sys in SYSTEM {
        // Unix trees anchor at "/"; Windows trees anchor at a
        // drive component ("c:") followed by the tree name.
        let anchored: Vec<&str> = if sys[0] == "/" {
            sys.to_vec()
        } else if comps[0].ends_with(':') || (cfg!(windows) && comps[0] == "/") {
            let mut v = vec![comps[0].as_str()];
            v.extend_from_slice(sys);
            // leak-free comparison below handles this by length
            if comps.len() >= v.len()
                && comps[1..v.len()]
                    .iter()
                    .map(|s| s.as_str())
                    .eq(sys.iter().copied())
            {
                return true;
            }
            continue;
        } else {
            continue;
        };
        if comps.len() >= anchored.len()
            && comps[..anchored.len()]
                .iter()
                .map(|s| s.as_str())
                .eq(anchored.iter().copied())
        {
            return true;
        }
    }
    false
}

fn same_path(a: &Path, b: &Path) -> bool {
    normalized_components(a) == normalized_components(b)
}

/// True when `path`'s parent directory resolves (through any
/// symlinks) to the scanned root or a folder inside it
/// (chief1541). Lexical `starts_with` alone lets
/// `root/../victim` and `root/link-to-outside/victim` escape;
/// the item itself may be a broken symlink, so containment is
/// judged on its parent, which must exist to trash anything.
fn parent_contained_in(root: &Path, path: &Path) -> bool {
    let (Ok(canon_root), Some(parent)) = (fs::canonicalize(root), path.parent()) else {
        return false;
    };
    match fs::canonicalize(parent) {
        Ok(canon_parent) => canon_parent.starts_with(&canon_root),
        Err(_) => false,
    }
}

fn is_hidden_name(name: &str) -> bool {
    name.starts_with('.') && name.len() > 1
}

fn extension_of(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// Classify one regular file. `rel_components` are the lowercased
/// directory names between root and file (for cache/Downloads
/// context). Returns the first matching category in safety
/// order: a temp file in Downloads is Temporary, not Installer.
pub fn classify_file(
    name: &str,
    rel_dir_components: &[String],
    size: u64,
    modified_unix: i64,
    now_unix: i64,
    options: &CleanupOptions,
) -> Option<CleanupCategory> {
    let lower = name.to_ascii_lowercase();
    let ext = extension_of(name);
    // Temporary: partial downloads, scratch, OS litter.
    if matches!(
        ext.as_str(),
        "tmp"
            | "temp"
            | "part"
            | "partial"
            | "crdownload"
            | "download"
            | "swp"
            | "swo"
            | "bak"
            | "old"
            | "orig"
            | "rej"
    ) || lower.ends_with('~')
        || lower.starts_with("~$")
        || lower == ".ds_store"
        || lower == "thumbs.db"
        || lower == "ehthumbs.db"
        || lower.starts_with(".fuse_hidden")
    {
        return Some(CleanupCategory::Temporary);
    }
    // Cache: under a cache directory, or a thumbnail-cache name.
    if rel_dir_components.iter().any(|c| {
        matches!(
            c.as_str(),
            "cache"
                | ".cache"
                | "caches"
                | "cacheddata"
                | "code cache"
                | "gpu cache"
                | "shadercache"
                | "thumbnails"
                | ".thumbnails"
        )
    }) || lower.starts_with("thumbcache_")
        || lower.starts_with("iconcache_")
    {
        return Some(CleanupCategory::Cache);
    }
    if ext == "log" && modified_unix <= now_unix.saturating_sub(options.log_after_secs) {
        return Some(CleanupCategory::Logs);
    }
    if matches!(
        ext.as_str(),
        "msi" | "exe" | "dmg" | "pkg" | "deb" | "rpm" | "appimage" | "iso" | "apk"
    ) && rel_dir_components
        .iter()
        .any(|c| c == "downloads" || c == "download")
    {
        return Some(CleanupCategory::Installers);
    }
    if size == 0 {
        return Some(CleanupCategory::EmptyFiles);
    }
    if size >= options.large_bytes
        && modified_unix > 0
        && modified_unix <= now_unix.saturating_sub(options.stale_after_secs)
    {
        return Some(CleanupCategory::OldLarge);
    }
    None
}

#[cfg(unix)]
fn inode_key(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}
#[cfg(not(unix))]
fn inode_key(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn link_count(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}
#[cfg(not(unix))]
fn link_count(_meta: &fs::Metadata) -> u64 {
    1
}

fn modified_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Scan `root` for cleanup candidates.
pub fn scan_cleanup(root: &Path, options: &CleanupOptions) -> Result<CleanupReport, CleanupError> {
    scan_cleanup_with(root, options, &AtomicBool::new(false), &mut |_| {})
}

/// Entry kind handed to a `scan_cleanup_filtered` exclusion
/// predicate, so the caller can judge symlinks by their target
/// without re-stat'ing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Scan with cancellation and a visited-count progress callback.
pub fn scan_cleanup_with(
    root: &Path,
    options: &CleanupOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize),
) -> Result<CleanupReport, CleanupError> {
    scan_cleanup_filtered(root, options, cancel, progress, &mut |_, _| false)
}

/// Scan with an exclusion predicate applied inside the walk,
/// before counting (the agent surface's policy filter): an
/// excluded entry is not descended, classified, or counted in
/// files/dirs/symlinks/totals — only in `excluded_entries` —
/// so its name and size never enter the report. It still
/// occupies its parent folder (an otherwise-empty folder
/// holding only excluded entries is not an empty-folder
/// candidate). Hard-link accounting stays honest: an excluded
/// extra link still suppresses reclaimable credit through the
/// inode link count. The root itself is never excluded by
/// the predicate; callers validate it first.
pub fn scan_cleanup_filtered(
    root: &Path,
    options: &CleanupOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize),
    exclude: &mut dyn FnMut(&Path, CleanupEntryKind) -> bool,
) -> Result<CleanupReport, CleanupError> {
    options.validate()?;
    let root_meta = fs::metadata(root).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CleanupError::NotFound(root.to_path_buf())
        } else {
            CleanupError::Io {
                path: root.to_path_buf(),
                reason: e.to_string(),
            }
        }
    })?;
    if !root_meta.is_dir() {
        return Err(CleanupError::NotDirectory(root.to_path_buf()));
    }
    // Judge the resolved root too (chief1541): a symlinked or
    // `..`-spelled root into a system tree / home is still that
    // tree, and the walk below would follow it.
    let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if is_protected_path(root) || is_protected_path(&resolved_root) {
        return Err(CleanupError::ProtectedRoot(root.to_path_buf()));
    }
    let now = options.now();
    let mut report = CleanupReport {
        root: root.to_path_buf(),
        scanned_at_unix: now,
        visited: 0,
        files: 0,
        dirs: 0,
        symlinks: 0,
        candidates: Vec::new(),
        totals: CleanupCategory::ALL
            .into_iter()
            .map(|category| CategoryTotal {
                category,
                items: 0,
                logical_bytes: 0,
                reclaimable_bytes: 0,
                listed: 0,
            })
            .collect(),
        skipped_hidden: 0,
        excluded_entries: 0,
        depth_limited_dirs: 0,
        errors: Vec::new(),
        error_count: 0,
        truncated: false,
        cancelled: false,
    };
    // Every regular-file inode seen, candidate or not, so
    // reclaimable accounting knows when a link survives.
    let mut inode_links_seen: HashMap<(u64, u64), u64> = HashMap::new();
    // All candidates before the per-category cap.
    let mut all: Vec<CleanupCandidate> = Vec::new();
    // Stack: (dir, depth, lowercased rel dir components).
    let mut stack: Vec<(PathBuf, usize, Vec<String>)> = vec![(root.to_path_buf(), 0, Vec::new())];
    'walk: while let Some((dir, depth, rel)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        let read = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                record_error(&mut report, &dir, "read-dir", e.to_string());
                continue;
            }
        };
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in read {
            match entry {
                Ok(e) => entries.push(e.path()),
                Err(e) => record_error(&mut report, &dir, "entry", e.to_string()),
            }
        }
        entries.sort();
        // Empty-folder detection needs the counted child count;
        // the root itself is never a candidate.
        let mut counted_children = 0u64;
        let mut subdirs: Vec<(PathBuf, Vec<String>)> = Vec::new();
        for path in entries {
            if report.visited >= options.max_entries {
                report.truncated = true;
                break 'walk;
            }
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break 'walk;
            }
            report.visited += 1;
            if report.visited % 512 == 0 {
                progress(report.visited);
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Hidden-skipped entries still occupy the folder:
            // it is not empty just because we did not look.
            counted_children += 1;
            if !options.include_hidden && is_hidden_name(&name) {
                report.skipped_hidden += 1;
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    record_error(&mut report, &path, "stat", e.to_string());
                    continue;
                }
            };
            let ft = meta.file_type();
            let kind = if ft.is_symlink() {
                CleanupEntryKind::Symlink
            } else if ft.is_dir() {
                CleanupEntryKind::Dir
            } else if ft.is_file() {
                CleanupEntryKind::File
            } else {
                CleanupEntryKind::Other
            };
            if exclude(&path, kind) {
                report.excluded_entries += 1;
                continue;
            }
            if ft.is_symlink() {
                report.symlinks += 1;
                // Broken when the target cannot be stat'ed.
                if fs::metadata(&path).is_err() {
                    push_candidate(
                        &mut all,
                        CleanupCandidate {
                            path: path.clone(),
                            category: CleanupCategory::BrokenSymlinks,
                            size: meta.len(),
                            reclaimable_bytes: meta.len(),
                            modified_unix: modified_unix(&meta),
                            is_dir: false,
                            is_symlink: true,
                            link_count: 1,
                            preselected: true,
                        },
                    );
                }
                continue;
            }
            if ft.is_dir() {
                report.dirs += 1;
                if depth + 1 > options.max_depth {
                    report.depth_limited_dirs += 1;
                    continue;
                }
                let mut child_rel = rel.clone();
                child_rel.push(name.to_ascii_lowercase());
                subdirs.push((path, child_rel));
                continue;
            }
            if !ft.is_file() {
                continue; // FIFO/socket/device: counted in visited only.
            }
            report.files += 1;
            if let Some(key) = inode_key(&meta) {
                *inode_links_seen.entry(key).or_insert(0) += 1;
            }
            let size = meta.len();
            let mtime = modified_unix(&meta);
            if let Some(category) = classify_file(&name, &rel, size, mtime, now, options) {
                push_candidate(
                    &mut all,
                    CleanupCandidate {
                        path: path.clone(),
                        category,
                        size,
                        reclaimable_bytes: size, // adjusted below
                        modified_unix: mtime,
                        is_dir: false,
                        is_symlink: false,
                        link_count: link_count(&meta),
                        preselected: category.preselected(),
                    },
                );
            }
        }
        // Descend (reverse so sorted order pops first), and
        // record empty folders: a non-root dir whose counted
        // children were zero. Children that were all hidden and
        // skipped do not make it empty when hidden are excluded.
        for (sub, child_rel) in subdirs.into_iter().rev() {
            // Peek emptiness cheaply at pop time instead: store
            // a marker via depth check below.
            stack.push((sub, depth + 1, child_rel));
        }
        if depth > 0 && counted_children == 0 {
            if let Ok(meta) = fs::symlink_metadata(&dir) {
                push_candidate(
                    &mut all,
                    CleanupCandidate {
                        path: dir.clone(),
                        category: CleanupCategory::EmptyFolders,
                        size: 0,
                        reclaimable_bytes: 0,
                        modified_unix: modified_unix(&meta),
                        is_dir: true,
                        is_symlink: false,
                        link_count: 1,
                        preselected: true,
                    },
                );
            }
        }
    }
    progress(report.visited);
    // Hard-link reclaimable adjustment: an inode's bytes are
    // reclaimable only when every link to it is a candidate,
    // and then credited to the first candidate in path order.
    // Count candidate links per inode: bytes are reclaimable
    // only when *every* link to the inode is a candidate
    // (trashing them all frees it), credited to the first.
    let mut candidate_links: HashMap<(u64, u64), u64> = HashMap::new();
    for cand in &all {
        if cand.is_dir || cand.is_symlink {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&cand.path) {
            if let Some(key) = inode_key(&meta) {
                *candidate_links.entry(key).or_insert(0) += 1;
            }
        }
    }
    let mut credited: HashSet<(u64, u64)> = HashSet::new();
    all.sort_by(|a, b| a.path.cmp(&b.path));
    for cand in &mut all {
        if cand.is_dir || cand.is_symlink {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&cand.path) {
            if let Some(key) = inode_key(&meta) {
                let seen = inode_links_seen.get(&key).copied().unwrap_or(1);
                let total = link_count(&meta).max(seen);
                let cand_links = candidate_links.get(&key).copied().unwrap_or(1);
                if total > 1 && (cand_links < total || !credited.insert(key)) {
                    cand.reclaimable_bytes = 0;
                }
            }
        }
    }
    // Totals complete; candidate list capped per category,
    // biggest reclaimable first within a category.
    for cand in &all {
        if let Some(total) = report
            .totals
            .iter_mut()
            .find(|t| t.category == cand.category)
        {
            total.items += 1;
            total.logical_bytes = total.logical_bytes.saturating_add(cand.size);
            total.reclaimable_bytes = total
                .reclaimable_bytes
                .saturating_add(cand.reclaimable_bytes);
        }
    }
    let mut listed: Vec<CleanupCandidate> = Vec::new();
    for category in CleanupCategory::ALL {
        let mut in_cat: Vec<&CleanupCandidate> =
            all.iter().filter(|c| c.category == category).collect();
        in_cat.sort_by(|a, b| {
            b.reclaimable_bytes
                .cmp(&a.reclaimable_bytes)
                .then_with(|| b.size.cmp(&a.size))
                .then_with(|| a.path.cmp(&b.path))
        });
        let take = in_cat.len().min(options.max_per_category);
        if let Some(total) = report.totals.iter_mut().find(|t| t.category == category) {
            total.listed = take;
        }
        listed.extend(in_cat.into_iter().take(take).cloned());
    }
    report.candidates = listed;
    Ok(report)
}

fn push_candidate(all: &mut Vec<CleanupCandidate>, cand: CleanupCandidate) {
    // Protected locations are never candidates, even nested
    // (e.g. a symlinked system tree resolved by the caller).
    if !is_protected_path(&cand.path) {
        all.push(cand);
    }
}

fn record_error(report: &mut CleanupReport, path: &Path, tag: &'static str, reason: String) {
    report.error_count += 1;
    if report.errors.len() < MAX_RECORDED_ERRORS {
        report.errors.push(CleanupEntryError {
            path: path.to_path_buf(),
            tag,
            reason,
        });
    }
}

/// Execute a plan into one explicit trash root. Kept for
/// callers that pin a root (tests, hosts); the app uses
/// [`execute_cleanup_per_volume`] so items on other volumes
/// land in that volume's trash, not the home trash.
pub fn execute_cleanup(plan: &CleanupPlan, trash: &Trash) -> CleanupExecution {
    execute_cleanup_routed(plan, &mut TrashRouter::fixed(trash.clone()))
}

/// Execute a plan routing each item to its own volume's trash
/// (home trash on the home volume). This is the app path.
pub fn execute_cleanup_per_volume(plan: &CleanupPlan) -> CleanupExecution {
    execute_cleanup_routed(plan, &mut TrashRouter::per_volume())
}

/// Execute a plan: trash each item whose fingerprint still
/// matches, into the root `router` resolves for that item.
/// Items are processed deepest-first so an empty folder ticked
/// alongside its (also ticked) contents goes after them.
/// Never permanently deletes.
pub fn execute_cleanup_routed(plan: &CleanupPlan, router: &mut TrashRouter) -> CleanupExecution {
    let mut items: Vec<&CleanupCandidate> = plan.items.iter().collect();
    items.sort_by(|a, b| {
        b.path
            .components()
            .count()
            .cmp(&a.path.components().count())
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut outcomes = Vec::with_capacity(items.len());
    for item in items {
        outcomes.push(execute_one(plan, item, router));
    }
    // Present outcomes in plan order, not execution order.
    let order: HashMap<&Path, usize> = plan
        .items
        .iter()
        .enumerate()
        .map(|(i, c)| (c.path.as_path(), i))
        .collect();
    outcomes.sort_by_key(|o| order.get(o.path()).copied().unwrap_or(usize::MAX));
    CleanupExecution { outcomes }
}

fn execute_one(
    plan: &CleanupPlan,
    item: &CleanupCandidate,
    router: &mut TrashRouter,
) -> CleanupOutcome {
    let path = item.path.clone();
    if is_protected_path(&path) {
        return CleanupOutcome::Refused {
            path,
            reason: "protected location".into(),
        };
    }
    if path == plan.root || !parent_contained_in(&plan.root, &path) {
        return CleanupOutcome::Refused {
            path,
            reason: "outside the scanned folder".into(),
        };
    }
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CleanupOutcome::Vanished { path };
        }
        Err(e) => {
            return CleanupOutcome::Failed {
                path,
                reason: e.to_string(),
            };
        }
    };
    let ft = meta.file_type();
    let kind_matches = ft.is_symlink() == item.is_symlink && ft.is_dir() == item.is_dir;
    // Folders: size is meaningless; require still-empty instead.
    let fingerprint_matches = if item.is_dir {
        kind_matches
            && fs::read_dir(&path)
                .map(|mut r| r.next().is_none())
                .unwrap_or(false)
    } else {
        kind_matches && meta.len() == item.size && modified_unix(&meta) == item.modified_unix
    };
    if !fingerprint_matches {
        return CleanupOutcome::Changed { path };
    }
    match router.route(&path).trash(&path) {
        Ok(trashed) => CleanupOutcome::Trashed {
            path,
            trashed_to: trashed.trashed_path,
            reclaimable_bytes: item.reclaimable_bytes,
        },
        Err(e) => CleanupOutcome::Failed {
            path,
            reason: e.to_string(),
        },
    }
}

/// Plain-text report for CLI/agent surfaces.
pub fn format_cleanup_report(report: &CleanupReport) -> String {
    let mut out = format!(
        "Cleanup scan of {}: {} visited, {} reclaimable{}\n",
        escape_display_text(&report.root.to_string_lossy()),
        report.visited,
        format_size(report.reclaimable_bytes()),
        if report.is_complete() {
            ""
        } else {
            " (partial scan: totals are a floor)"
        }
    );
    if report.excluded_entries > 0 {
        out.push_str(&format!(
            "- {} entr(ies) excluded by policy (not counted above)\n",
            report.excluded_entries
        ));
    }
    for total in &report.totals {
        if total.items == 0 {
            continue;
        }
        out.push_str(&format!(
            "- {}: {} item(s), {} reclaimable{}\n",
            total.category.label(),
            total.items,
            format_size(total.reclaimable_bytes),
            if total.listed < total.items as usize {
                format!(" ({} listed)", total.listed)
            } else {
                String::new()
            }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-cleanup-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    fn set_mtime(path: &Path, unix: i64) {
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(unix.max(0) as u64);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(when))
            .unwrap();
    }

    const NOW: i64 = 1_800_000_000; // 2027-01-15

    fn options() -> CleanupOptions {
        CleanupOptions {
            now_unix: Some(NOW),
            large_bytes: 1000,
            ..CleanupOptions::default()
        }
    }

    #[test]
    fn classifies_every_category() {
        let root = temp_root("classify");
        write(&root.join("a.tmp"), 10);
        write(&root.join(".cache/blob.bin"), 20);
        write(&root.join("old.log"), 30);
        set_mtime(&root.join("old.log"), NOW - 40 * 86_400);
        write(&root.join("fresh.log"), 30);
        set_mtime(&root.join("fresh.log"), NOW - 86_400);
        write(&root.join("Downloads/setup.msi"), 40);
        write(&root.join("keep/setup.msi"), 40);
        write(&root.join("big-old.bin"), 5000);
        set_mtime(&root.join("big-old.bin"), NOW - 400 * 86_400);
        write(&root.join("big-new.bin"), 5000);
        set_mtime(&root.join("big-new.bin"), NOW - 86_400);
        write(&root.join("empty.txt"), 0);
        fs::create_dir_all(root.join("hollow")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("nope"), root.join("broken-link")).unwrap();
        let report = scan_cleanup(&root, &options()).unwrap();
        let cat = |c: CleanupCategory| report.total_for(c);
        assert_eq!(cat(CleanupCategory::Temporary).items, 1);
        assert_eq!(cat(CleanupCategory::Cache).items, 1);
        assert_eq!(cat(CleanupCategory::Logs).items, 1);
        assert_eq!(cat(CleanupCategory::Installers).items, 1);
        assert_eq!(cat(CleanupCategory::OldLarge).items, 1);
        assert_eq!(cat(CleanupCategory::EmptyFiles).items, 1);
        assert_eq!(cat(CleanupCategory::EmptyFolders).items, 1);
        #[cfg(unix)]
        assert_eq!(cat(CleanupCategory::BrokenSymlinks).items, 1);
        // Installers + old-large never preselect.
        assert!(!cat(CleanupCategory::Installers).category.preselected());
        let plan = report.preselected_plan();
        assert!(plan.items.iter().all(|i| i.category.preselected()));
        assert!(report.is_complete());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_trashes_and_refuses_changed() {
        let root = temp_root("exec");
        let trash_dir = temp_root("exec-trash");
        write(&root.join("a.tmp"), 10);
        write(&root.join("b.tmp"), 20);
        let report = scan_cleanup(&root, &options()).unwrap();
        // b.tmp changes after the scan: fingerprint must refuse it.
        write(&root.join("b.tmp"), 999);
        let trash = Trash::at(&trash_dir);
        let exec = execute_cleanup(&report.preselected_plan(), &trash);
        assert_eq!(exec.trashed(), 1);
        assert_eq!(exec.reclaimed_bytes(), 10);
        assert!(!root.join("a.tmp").exists());
        assert!(root.join("b.tmp").exists());
        assert!(exec
            .outcomes
            .iter()
            .any(|o| matches!(o, CleanupOutcome::Changed { .. })));
        // Undoable: the item is in the trash, not deleted.
        assert_eq!(trash.list().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&trash_dir);
    }

    #[test]
    fn vanished_and_outside_root_are_reported() {
        let root = temp_root("vanish");
        let trash_dir = temp_root("vanish-trash");
        write(&root.join("a.tmp"), 10);
        let report = scan_cleanup(&root, &options()).unwrap();
        fs::remove_file(root.join("a.tmp")).unwrap();
        let mut plan = report.preselected_plan();
        plan.items.push(CleanupCandidate {
            path: PathBuf::from("/etc/passwd"),
            category: CleanupCategory::Temporary,
            size: 1,
            reclaimable_bytes: 1,
            modified_unix: 0,
            is_dir: false,
            is_symlink: false,
            link_count: 1,
            preselected: true,
        });
        let exec = execute_cleanup(&plan, &Trash::at(&trash_dir));
        assert_eq!(exec.trashed(), 0);
        assert!(exec
            .outcomes
            .iter()
            .any(|o| matches!(o, CleanupOutcome::Vanished { .. })));
        assert!(exec
            .outcomes
            .iter()
            .any(|o| matches!(o, CleanupOutcome::Refused { .. })));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&trash_dir);
    }

    #[test]
    fn protected_roots_refused() {
        assert!(is_protected_path(Path::new("/")));
        assert!(is_protected_path(Path::new("/usr")));
        assert!(is_protected_path(Path::new("/usr/share/doc")));
        assert!(is_protected_path(Path::new("C:\\Windows\\Temp")));
        assert!(!is_protected_path(Path::new("/usr2/data")));
        assert!(!is_protected_path(Path::new("/home/user/Downloads")));
        assert!(matches!(
            scan_cleanup(Path::new("/usr"), &options()),
            Err(CleanupError::ProtectedRoot(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_reclaimable_is_honest() {
        let root = temp_root("hardlink");
        write(&root.join("orig.tmp"), 100);
        fs::hard_link(root.join("orig.tmp"), root.join("keep.bin")).unwrap();
        let report = scan_cleanup(&root, &options()).unwrap();
        // keep.bin is not a candidate, so trashing orig.tmp
        // alone frees nothing.
        let cand = &report.candidates[0];
        assert_eq!(cand.size, 100);
        assert_eq!(cand.reclaimable_bytes, 0);
        assert_eq!(report.reclaimable_bytes(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn caps_and_hidden_and_cancel_are_honest() {
        let root = temp_root("caps");
        for i in 0..10 {
            write(&root.join(format!("f{i}.tmp")), 5);
        }
        write(&root.join(".hidden.tmp"), 5);
        let mut opts = options();
        opts.max_per_category = 3;
        let report = scan_cleanup(&root, &opts).unwrap();
        let total = report.total_for(CleanupCategory::Temporary);
        assert_eq!(total.items, 11);
        assert_eq!(total.listed, 3);
        assert_eq!(report.candidates.len(), 3);
        opts.include_hidden = false;
        let report = scan_cleanup(&root, &opts).unwrap();
        assert_eq!(report.total_for(CleanupCategory::Temporary).items, 10);
        assert_eq!(report.skipped_hidden, 1);
        let cancel = AtomicBool::new(true);
        let report = scan_cleanup_with(&root, &options(), &cancel, &mut |_| {}).unwrap();
        assert!(report.cancelled);
        assert!(!report.is_complete());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_folder_with_contents_trashed_deepest_first() {
        let root = temp_root("deep");
        let trash_dir = temp_root("deep-trash");
        write(&root.join("sub/only.tmp"), 7);
        let report = scan_cleanup(&root, &options()).unwrap();
        // sub is not empty at scan time, so only the tmp is a
        // candidate; after trashing it, sub remains (honest).
        let exec = execute_cleanup(&report.preselected_plan(), &Trash::at(&trash_dir));
        assert_eq!(exec.trashed(), 1);
        assert!(root.join("sub").is_dir());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&trash_dir);
    }

    #[test]
    fn filtered_scan_excludes_without_leaking_or_descending() {
        let root = temp_root("filtered-chunk1");
        write(&root.join("keep.tmp"), 10);
        write(&root.join("secret.tmp"), 20);
        write(&root.join("vault/inner.tmp"), 30);
        write(&root.join("only-excluded/hidden.tmp"), 40);
        let report = scan_cleanup_filtered(
            &root,
            &options(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, _kind| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                name == "secret.tmp" || name == "vault" || name == "hidden.tmp"
            },
        )
        .unwrap();
        assert_eq!(report.excluded_entries, 3);
        // Only keep.tmp is a candidate; excluded names appear
        // nowhere in candidates or errors, and the folder that
        // holds only an excluded file is not "empty".
        assert_eq!(report.candidates.len(), 1);
        assert!(report.candidates[0].path.ends_with("keep.tmp"));
        assert_eq!(report.total_for(CleanupCategory::Temporary).items, 1);
        assert_eq!(report.total_for(CleanupCategory::EmptyFolders).items, 0);
        assert!(report.errors.is_empty());
        let text = format_cleanup_report(&report);
        assert!(!text.contains("secret"));
        assert!(text.contains("excluded by policy"));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn filtered_scan_hardlink_to_excluded_reclaims_nothing() {
        let root = temp_root("filtered-hardlink");
        write(&root.join("a.tmp"), 100);
        fs::hard_link(root.join("a.tmp"), root.join("excluded.bin")).unwrap();
        let report = scan_cleanup_filtered(
            &root,
            &options(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, _kind| path.file_name().is_some_and(|n| n == "excluded.bin"),
        )
        .unwrap();
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].reclaimable_bytes, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn report_fingerprint_binds_listed_set_and_totals() {
        let root = temp_root("fingerprint");
        write(&root.join("a.tmp"), 10);
        let first = scan_cleanup(&root, &options()).unwrap();
        let again = scan_cleanup(&root, &options()).unwrap();
        assert_eq!(first.fingerprint(), again.fingerprint());
        assert_eq!(first.fingerprint().len(), 64);
        write(&root.join("b.tmp"), 10);
        let changed = scan_cleanup(&root, &options()).unwrap();
        assert_ne!(first.fingerprint(), changed.fingerprint());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn classify_precedence_and_tags() {
        let opts = options();
        // Temp beats installer even in Downloads.
        assert_eq!(
            classify_file("setup.tmp", &["downloads".into()], 5, NOW, NOW, &opts),
            Some(CleanupCategory::Temporary)
        );
        assert_eq!(
            CleanupCategory::parse_tag("old-large"),
            Some(CleanupCategory::OldLarge)
        );
        assert_eq!(CleanupCategory::parse_tag("nope"), None);
        // desktop.ini carries customization: never a candidate.
        assert_eq!(classify_file("desktop.ini", &[], 5, NOW, NOW, &opts), None);
    }

    #[test]
    fn filtered_scan_excludes_before_counting() {
        let root = temp_root("filtered");
        write(&root.join("keep.tmp"), 10);
        write(&root.join("secret.tmp"), 999);
        write(&root.join("vault/inner.tmp"), 500);
        write(&root.join("only-excluded/hidden.tmp"), 5);
        let report = scan_cleanup_filtered(
            &root,
            &options(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, _kind| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                name.starts_with("secret") || name == "vault" || name == "hidden.tmp"
            },
        )
        .unwrap();
        assert_eq!(report.excluded_entries, 3);
        // Excluded bytes/names enter no total or candidate list;
        // the excluded subtree is never descended.
        assert_eq!(report.reclaimable_bytes(), 10);
        assert_eq!(report.files, 1);
        assert!(report
            .candidates
            .iter()
            .all(|c| !c.path.to_string_lossy().contains("secret")
                && !c.path.to_string_lossy().contains("vault")));
        // A folder holding only an excluded entry is not empty.
        assert!(report
            .candidates
            .iter()
            .all(|c| c.category != CleanupCategory::EmptyFolders));
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_report_sanitizes_format_spoof_root() {
        let report = CleanupReport {
            root: PathBuf::from("/tmp/evil\u{13430}\u{202e}root"),
            scanned_at_unix: 0,
            visited: 0,
            files: 0,
            dirs: 0,
            symlinks: 0,
            candidates: vec![],
            totals: vec![],
            skipped_hidden: 0,
            excluded_entries: 0,
            depth_limited_dirs: 0,
            errors: vec![],
            error_count: 0,
            truncated: false,
            cancelled: false,
        };
        let text = format_cleanup_report(&report);
        assert!(
            !text.contains('\u{13430}') && !text.contains('\u{202e}'),
            "{text}"
        );
    }
}

#[cfg(test)]
mod chief1541_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-cleanup-1541-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn candidate(path: PathBuf, size: u64, mtime: i64) -> CleanupCandidate {
        CleanupCandidate {
            path,
            category: CleanupCategory::Temporary,
            size,
            reclaimable_bytes: size,
            modified_unix: mtime,
            is_dir: false,
            is_symlink: false,
            link_count: 1,
            preselected: true,
        }
    }

    fn write_at(path: &Path, bytes: &[u8], mtime: i64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(mtime as u64);
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(when))
            .unwrap();
    }

    #[test]
    fn chief1541_protected_path_normalizes_dotdot() {
        assert!(is_protected_path(Path::new("/tmp/../usr")));
        assert!(is_protected_path(Path::new("/tmp/../usr/local")));
        assert!(is_protected_path(Path::new("/x/../../etc/passwd")));
        // Normalizing must also clear false positives.
        assert!(!is_protected_path(Path::new("/usr/../tmp/work")));
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_scan_refuses_symlinked_root_into_protected_tree() {
        let base = root("scanlink");
        let link = base.join("innocent");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        let options = CleanupOptions {
            max_entries: 5,
            ..CleanupOptions::default()
        };
        let err = scan_cleanup(&link, &options).unwrap_err();
        assert!(
            matches!(err, CleanupError::ProtectedRoot(_)),
            "symlinked root into /etc must be refused, got {err:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1541_execute_refuses_dotdot_escape() {
        let base = root("dotdot");
        let scanned = base.join("scanned");
        fs::create_dir_all(&scanned).unwrap();
        let victim = base.join("victim.tmp");
        write_at(&victim, b"12345", 1_700_000_000);
        let plan = CleanupPlan {
            root: scanned.clone(),
            created_at_unix: 0,
            items: vec![candidate(scanned.join("../victim.tmp"), 5, 1_700_000_000)],
        };
        let trash = Trash::at(&base.join("trash"));
        let exec = execute_cleanup(&plan, &trash);
        assert_eq!(exec.trashed(), 0, "{:?}", exec.outcomes);
        assert!(
            matches!(exec.outcomes[0], CleanupOutcome::Refused { .. }),
            "{:?}",
            exec.outcomes
        );
        assert!(victim.exists(), "outside file must survive");
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn chief1541_execute_refuses_symlinked_parent_escape() {
        let base = root("linkparent");
        let scanned = base.join("scanned");
        let outside = base.join("outside");
        fs::create_dir_all(&scanned).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.tmp");
        write_at(&victim, b"12345", 1_700_000_000);
        std::os::unix::fs::symlink(&outside, scanned.join("link")).unwrap();
        let plan = CleanupPlan {
            root: scanned.clone(),
            created_at_unix: 0,
            items: vec![candidate(scanned.join("link/victim.tmp"), 5, 1_700_000_000)],
        };
        let trash = Trash::at(&base.join("trash"));
        let exec = execute_cleanup(&plan, &trash);
        assert_eq!(exec.trashed(), 0, "{:?}", exec.outcomes);
        assert!(
            matches!(exec.outcomes[0], CleanupOutcome::Refused { .. }),
            "{:?}",
            exec.outcomes
        );
        assert!(victim.exists(), "outside file must survive");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn chief1541_fingerprint_cannot_be_forged_with_newlines_in_path() {
        let report = |candidates: Vec<CleanupCandidate>| CleanupReport {
            root: PathBuf::from("/r"),
            scanned_at_unix: 7,
            visited: 3,
            files: 0,
            dirs: 0,
            symlinks: 0,
            candidates,
            totals: Vec::new(),
            skipped_hidden: 0,
            excluded_entries: 0,
            depth_limited_dirs: 0,
            errors: Vec::new(),
            error_count: 0,
            truncated: false,
            cancelled: false,
        };
        let mut a = candidate(PathBuf::from("/r/a"), 1, 2);
        a.reclaimable_bytes = 3;
        let mut b = candidate(PathBuf::from("/r/b"), 4, 5);
        b.category = CleanupCategory::Logs;
        b.reclaimable_bytes = 6;
        let two = report(vec![a, b]);
        // One candidate whose path embeds the first item line and
        // the start of the second: raw tab/newline joining makes
        // its fingerprint material identical to `two`.
        let mut forged = candidate(PathBuf::from("/r/a\ttemporary\t1\t2\t3\nitem\t/r/b"), 4, 5);
        forged.category = CleanupCategory::Logs;
        forged.reclaimable_bytes = 6;
        let one = report(vec![forged]);
        assert_ne!(two.fingerprint(), one.fingerprint());
    }
}

/// Chief 1641 lane 1: cleanup accounting sums saturate instead
/// of wrapping/panicking on hostile or crafted totals, matching
/// the saturating accounting in dup_detect/duplicates.
#[cfg(test)]
mod chief1641_tests {
    use super::*;

    fn candidate(path: &str, reclaimable: u64) -> CleanupCandidate {
        CleanupCandidate {
            path: PathBuf::from(path),
            category: CleanupCategory::Temporary,
            size: reclaimable,
            reclaimable_bytes: reclaimable,
            modified_unix: 1,
            is_dir: false,
            is_symlink: false,
            link_count: 1,
            preselected: true,
        }
    }

    #[test]
    fn chief1341_cleanup_routed_per_volume() {
        let root =
            std::env::temp_dir().join(format!("crabby-cleanup-chief1341-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // Two subtrees stand in for two volumes under one plan.
        let a = root.join("volA/junk.tmp");
        let b = root.join("volB/junk.tmp");
        for (path, body) in [(&a, b"aaaa".as_slice()), (&b, b"bbbbbb".as_slice())] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
            let when =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
        let item = |path: PathBuf, size: u64| CleanupCandidate {
            path,
            category: CleanupCategory::Temporary,
            size,
            reclaimable_bytes: size,
            modified_unix: 1_000_000,
            is_dir: false,
            is_symlink: false,
            link_count: 1,
            preselected: true,
        };
        let plan = CleanupPlan {
            root: root.clone(),
            created_at_unix: 1,
            items: vec![item(a.clone(), 4), item(b.clone(), 6)],
        };
        let trash_a = root.join("trashA");
        let trash_b = root.join("trashB");
        let vol_b = root.join("volB");
        let (ta, tb) = (trash_a.clone(), trash_b.clone());
        let mut router = TrashRouter::with_resolver(move |path| {
            if path.starts_with(&vol_b) {
                Trash::at(tb.clone())
            } else {
                Trash::at(ta.clone())
            }
        });
        let exec = execute_cleanup_routed(&plan, &mut router);
        assert_eq!(exec.trashed(), 2, "{:?}", exec.outcomes);
        assert!(!a.exists() && !b.exists());
        // Each item landed in its own volume's trash, named in
        // the outcome, with a .trashinfo the browser can list.
        let landed: Vec<&PathBuf> = exec
            .outcomes
            .iter()
            .map(|o| match o {
                CleanupOutcome::Trashed { trashed_to, .. } => trashed_to,
                other => panic!("expected trashed, got {other:?}"),
            })
            .collect();
        assert!(landed[0].starts_with(trash_a.join("files")), "{landed:?}");
        assert!(landed[1].starts_with(trash_b.join("files")), "{landed:?}");
        assert_eq!(Trash::at(&trash_a).list().unwrap().len(), 1);
        assert_eq!(Trash::at(&trash_b).list().unwrap().len(), 1);
        assert_eq!(router.roots_used().len(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn chief1641_reclaimable_sums_saturate() {
        let plan = CleanupPlan {
            root: PathBuf::from("/tmp/root"),
            created_at_unix: 1,
            items: vec![
                candidate("/tmp/root/a.tmp", u64::MAX),
                candidate("/tmp/root/b.tmp", u64::MAX),
            ],
        };
        assert_eq!(plan.reclaimable_bytes(), u64::MAX);
        let execution = CleanupExecution {
            outcomes: vec![
                CleanupOutcome::Trashed {
                    path: PathBuf::from("/tmp/root/a.tmp"),
                    trashed_to: PathBuf::from("/tmp/trash/files/a.tmp"),
                    reclaimable_bytes: u64::MAX,
                },
                CleanupOutcome::Trashed {
                    path: PathBuf::from("/tmp/root/b.tmp"),
                    trashed_to: PathBuf::from("/tmp/trash/files/b.tmp"),
                    reclaimable_bytes: u64::MAX,
                },
            ],
        };
        assert_eq!(execution.reclaimed_bytes(), u64::MAX);
        let report = CleanupReport {
            root: PathBuf::from("/tmp/root"),
            scanned_at_unix: 1,
            visited: 2,
            files: 2,
            dirs: 0,
            symlinks: 0,
            candidates: Vec::new(),
            totals: CleanupCategory::ALL
                .into_iter()
                .map(|category| CategoryTotal {
                    category,
                    items: 1,
                    logical_bytes: u64::MAX,
                    reclaimable_bytes: u64::MAX,
                    listed: 0,
                })
                .collect(),
            skipped_hidden: 0,
            excluded_entries: 0,
            depth_limited_dirs: 0,
            errors: Vec::new(),
            error_count: 0,
            truncated: false,
            cancelled: false,
        };
        assert_eq!(report.reclaimable_bytes(), u64::MAX);
        assert_eq!(report.preselected_bytes(), u64::MAX);
    }
}
