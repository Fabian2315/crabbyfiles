//! Duplicate cleanup plans (Explorer Leap-9): the safe second half
//! of the duplicate finder.
//!
//! [`crate::duplicates`] only *finds* groups; this module turns
//! groups into an explicit, reviewable plan — which copy is kept
//! (by a named rule), which copies would go to the trash, and how
//! much space that reclaims — and executes a plan only under three
//! independent guards:
//!
//! 1. **Confirmation fingerprint.** [`execute_plan`] refuses unless
//!    the caller passes back the plan's [`DuplicatePlan::fingerprint`]
//!    verbatim. Building or previewing a plan therefore can never
//!    delete anything, and a stale confirmation cannot authorize a
//!    different (rebuilt) plan.
//! 2. **Re-validation at execution.** Every file is re-stat'ed and
//!    re-hashed immediately before it is touched. A copy that
//!    changed, vanished, or became a symlink since the scan is
//!    skipped, never trashed on stale evidence.
//! 3. **Keeper survival.** If the kept copy no longer verifies
//!    (missing/changed), the whole group is skipped: a plan must
//!    never remove the last verified copy of the content.
//!
//! Removal is trash-only ([`crate::trash::Trash`]); there is no
//! permanent-delete path here. Protected prefixes are never
//! removed, so a host can pin e.g. a backup tree out of every plan.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::dup_detect::escape_display_text;
use crate::duplicates::DuplicateGroup;
use crate::sha256::{hash_file_capped, sha256, to_hex};
use crate::trash::Trash;
use crate::trash_service::TrashRouter;

/// Which copy of each duplicate group a plan keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeepRule {
    /// Most recently modified copy (ties: shortest path, then
    /// lexicographic). The default: the copy someone touched last
    /// is usually the live one.
    #[default]
    Newest,
    /// Least recently modified copy (ties: shortest path, then
    /// lexicographic) — keep the original, drop later copies.
    Oldest,
    /// Shortest path (ties: lexicographic).
    ShortestPath,
    /// Longest path (ties: lexicographic).
    LongestPath,
    /// Lexicographically first path.
    FirstPath,
}

impl KeepRule {
    pub const ALL: [KeepRule; 5] = [
        KeepRule::Newest,
        KeepRule::Oldest,
        KeepRule::ShortestPath,
        KeepRule::LongestPath,
        KeepRule::FirstPath,
    ];

    /// Stable machine-readable label (agent verb, plan text).
    pub fn label(self) -> &'static str {
        match self {
            KeepRule::Newest => "newest",
            KeepRule::Oldest => "oldest",
            KeepRule::ShortestPath => "shortest-path",
            KeepRule::LongestPath => "longest-path",
            KeepRule::FirstPath => "first-path",
        }
    }

    pub fn from_label(label: &str) -> Option<KeepRule> {
        KeepRule::ALL.into_iter().find(|r| r.label() == label)
    }

    /// Next rule in [`KeepRule::ALL`] order (UI cycling).
    pub fn next(self) -> KeepRule {
        let i = KeepRule::ALL.iter().position(|r| *r == self).unwrap_or(0);
        KeepRule::ALL[(i + 1) % KeepRule::ALL.len()]
    }
}

/// Inputs to [`build_plan`] beyond the groups themselves.
#[derive(Debug, Clone, Default)]
pub struct PlanOptions {
    pub rule: KeepRule,
    /// Copies under any of these prefixes are never removed. If a
    /// group has a protected copy it is preferred as the keeper;
    /// if every copy is protected the group removes nothing.
    pub protected_prefixes: Vec<PathBuf>,
    /// Copies under this prefix win keeper selection over the rule
    /// (e.g. "prefer keeping the copy in ~/Documents").
    pub prefer_prefix: Option<PathBuf>,
}

/// One group's decision inside a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanGroup {
    pub size: u64,
    pub sha256_hex: String,
    /// The copy that stays.
    pub keep: PathBuf,
    /// Copies that would move to the trash, sorted.
    pub remove: Vec<PathBuf>,
    /// Protected copies other than the keeper: kept, but listed so
    /// the report never hides why reclaimable space is lower.
    pub protected: Vec<PathBuf>,
}

impl PlanGroup {
    pub fn reclaimable_bytes(&self) -> u64 {
        self.size.saturating_mul(self.remove.len() as u64)
    }
}

/// A complete, reviewable cleanup plan. Pure data: building one
/// touches nothing on disk beyond stat'ing mtimes for the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicatePlan {
    pub rule: KeepRule,
    pub groups: Vec<PlanGroup>,
}

impl DuplicatePlan {
    pub fn files_to_remove(&self) -> usize {
        self.groups.iter().map(|g| g.remove.len()).sum()
    }

    pub fn reclaimable_bytes(&self) -> u64 {
        self.groups.iter().map(|g| g.reclaimable_bytes()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.files_to_remove() == 0
    }

    /// SHA-256 over the canonical plan text. The confirmation token
    /// for [`execute_plan`]: any change to rule, keeper, or removal
    /// set changes the fingerprint, so a confirmation shown for one
    /// plan cannot authorize another.
    pub fn fingerprint(&self) -> String {
        to_hex(&sha256(format_plan_text(self).as_bytes()))
    }

    /// Whether `path` is slated for removal by this plan.
    pub fn removes(&self, path: &Path) -> bool {
        self.groups
            .iter()
            .any(|g| g.remove.iter().any(|p| p == path))
    }
}

/// Modified time as Unix seconds, `None` when unavailable (the
/// rule then treats the copy as oldest-possible for Newest and
/// newest-possible for Oldest, i.e. never preferred on time).
fn modified_unix(path: &Path) -> Option<i64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

fn path_len(path: &Path) -> usize {
    path.as_os_str().len()
}

/// Rank key: smaller is a better keeper. Time rules put the
/// preferred extreme first via negation/saturation; every rule
/// ends in (path length, path) or path alone so the choice is
/// total and deterministic regardless of input order.
fn keeper_rank(rule: KeepRule, path: &Path, modified: Option<i64>) -> (i64, usize, PathBuf) {
    match rule {
        KeepRule::Newest => (
            modified.map(|m| m.saturating_neg()).unwrap_or(i64::MAX),
            path_len(path),
            path.to_path_buf(),
        ),
        KeepRule::Oldest => (
            modified.unwrap_or(i64::MAX),
            path_len(path),
            path.to_path_buf(),
        ),
        KeepRule::ShortestPath => (0, path_len(path), path.to_path_buf()),
        KeepRule::LongestPath => (0, usize::MAX - path_len(path), path.to_path_buf()),
        KeepRule::FirstPath => (0, 0, path.to_path_buf()),
    }
}

/// Lexically normalized path (`.` dropped, `..` resolved
/// against earlier components where possible), so
/// `x/../safe/file` is judged as the `safe/file` it names.
fn normalized(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // `..` at an absolute root stays at the root; a
                // relative leading `..` is kept as spelled.
                let at_root = out.parent().is_none() && out.has_root();
                let last_is_parent =
                    matches!(out.components().next_back(), Some(Component::ParentDir));
                if !at_root && (last_is_parent || !out.pop()) {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// True when `path` is `prefix` or under it, judged on both the
/// normalized spelling and the resolved (canonical) location,
/// so neither `..` spellings nor symlinked parents can smuggle
/// a protected copy out of its prefix (chief1541).
fn under_prefix(path: &Path, prefix: &Path) -> bool {
    if normalized(path).starts_with(normalized(prefix)) {
        return true;
    }
    match (fs::canonicalize(path), fs::canonicalize(prefix)) {
        (Ok(p), Ok(root)) => p.starts_with(&root),
        _ => false,
    }
}

fn is_protected(path: &Path, prefixes: &[PathBuf]) -> bool {
    prefixes.iter().any(|p| under_prefix(path, p))
}

/// Identity of the stored copy a path names: `(device, inode)`
/// on Unix (hard-link aliases and `..`/symlink spellings of one
/// file share it), else the canonical path, else the
/// normalized spelling for paths that no longer resolve.
fn copy_identity(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // symlink_metadata, not metadata: a candidate swapped
        // for a symlink *to* the keeper is a changed candidate
        // (skipped per-file by `verifies`), not the keeper
        // itself; intermediate `..`/link components still
        // resolve, so alias spellings share the file's inode.
        if let Ok(meta) = fs::symlink_metadata(path) {
            return format!("inode:{}:{}", meta.dev(), meta.ino());
        }
    }
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return format!("link:{}", normalized(path).display());
    }
    match fs::canonicalize(path) {
        Ok(canon) => format!("canon:{}", canon.display()),
        Err(_) => format!("path:{}", normalized(path).display()),
    }
}

/// Build a plan from duplicate groups. Groups with fewer than two
/// distinct paths are dropped (a plan never "cleans up" a single
/// copy), duplicate paths inside a group are collapsed, and a path
/// appearing in two groups is removed at most once (first group
/// wins; later groups keep it as protected-by-plan).
pub fn build_plan(groups: &[DuplicateGroup], options: &PlanOptions) -> DuplicatePlan {
    let mut claimed: HashSet<String> = HashSet::new();
    let mut plan_groups = Vec::new();
    for group in groups {
        // Collapse spellings/aliases of one stored copy
        // (chief1541): `sub/../a.txt`, a symlinked-parent
        // spelling, and a hard link to `a.txt` are not extra
        // copies a plan may trash while keeping `a.txt`.
        let mut paths: Vec<PathBuf> = Vec::new();
        let mut identities: HashSet<String> = HashSet::new();
        for path in &group.paths {
            if identities.insert(copy_identity(path)) {
                paths.push(path.clone());
            }
        }
        if paths.len() < 2 {
            continue;
        }
        // Keeper: preferred-prefix copies first, then protected
        // copies, then the rule — each tier ranked by the rule.
        let rank = |path: &PathBuf| {
            let preferred = options
                .prefer_prefix
                .as_ref()
                .is_some_and(|p| under_prefix(path, p));
            let protected = is_protected(path, &options.protected_prefixes);
            (
                !preferred,
                !protected,
                keeper_rank(options.rule, path, modified_unix(path)),
            )
        };
        let keep = paths.iter().min_by_key(|p| rank(p)).unwrap().clone();
        let mut remove = Vec::new();
        let mut protected = Vec::new();
        for path in &paths {
            if *path == keep {
                continue;
            }
            if is_protected(path, &options.protected_prefixes)
                || claimed.contains(&copy_identity(path))
            {
                protected.push(path.clone());
            } else {
                claimed.insert(copy_identity(path));
                remove.push(path.clone());
            }
        }
        remove.sort();
        protected.sort();
        plan_groups.push(PlanGroup {
            size: group.size,
            sha256_hex: group.sha256_hex.clone(),
            keep,
            remove,
            protected,
        });
    }
    // Largest reclaim first, matching the finder's ordering.
    plan_groups.sort_by(|a, b| {
        b.reclaimable_bytes()
            .cmp(&a.reclaimable_bytes())
            .then_with(|| a.keep.cmp(&b.keep))
    });
    DuplicatePlan {
        rule: options.rule,
        groups: plan_groups,
    }
}

/// Reclaimable-space summary over a plan, for reports and the
/// agent verb. Counts are over the plan (post-protection), not the
/// raw scan, so the numbers match what execution would reclaim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimableReport {
    pub groups: usize,
    pub files_to_remove: usize,
    pub reclaimable_bytes: u64,
    pub protected_copies: usize,
    /// Reclaimable bytes by lowercase extension (`""` = none),
    /// largest first.
    pub by_extension: Vec<(String, u64, usize)>,
    /// Reclaimable bytes by parent folder of removed copies,
    /// largest first, capped at 10.
    pub by_folder: Vec<(PathBuf, u64, usize)>,
}

pub fn reclaimable_report(plan: &DuplicatePlan) -> ReclaimableReport {
    let mut by_ext: HashMap<String, (u64, usize)> = HashMap::new();
    let mut by_folder: HashMap<PathBuf, (u64, usize)> = HashMap::new();
    let mut protected_copies = 0;
    for group in &plan.groups {
        protected_copies += group.protected.len();
        for path in &group.remove {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let entry = by_ext.entry(ext).or_default();
            entry.0 = entry.0.saturating_add(group.size);
            entry.1 += 1;
            let folder = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let entry = by_folder.entry(folder).or_default();
            entry.0 = entry.0.saturating_add(group.size);
            entry.1 += 1;
        }
    }
    let mut by_extension: Vec<(String, u64, usize)> =
        by_ext.into_iter().map(|(k, (b, n))| (k, b, n)).collect();
    by_extension.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut by_folder: Vec<(PathBuf, u64, usize)> =
        by_folder.into_iter().map(|(k, (b, n))| (k, b, n)).collect();
    by_folder.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    by_folder.truncate(10);
    ReclaimableReport {
        groups: plan.groups.len(),
        files_to_remove: plan.files_to_remove(),
        reclaimable_bytes: plan.reclaimable_bytes(),
        protected_copies,
        by_extension,
        by_folder,
    }
}

/// Human-readable dry-run text for a plan. Also the canonical
/// serialization behind [`DuplicatePlan::fingerprint`], so it must
/// cover every field that affects execution.
pub fn format_plan_text(plan: &DuplicatePlan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Duplicate cleanup plan (keep rule: {})\n",
        plan.rule.label()
    ));
    out.push_str(&format!(
        "{} group(s), {} file(s) to trash, {} bytes reclaimable\n",
        plan.groups.len(),
        plan.files_to_remove(),
        plan.reclaimable_bytes()
    ));
    for group in &plan.groups {
        out.push_str(&format!(
            "\n{} bytes, sha256 {}\n  keep    {}\n",
            group.size,
            escape_display_text(&group.sha256_hex),
            escape_display_text(&group.keep.to_string_lossy())
        ));
        for path in &group.remove {
            out.push_str(&format!(
                "  trash   {}\n",
                escape_display_text(&path.to_string_lossy())
            ));
        }
        for path in &group.protected {
            out.push_str(&format!(
                "  protect {}\n",
                escape_display_text(&path.to_string_lossy())
            ));
        }
    }
    out
}

/// Why one planned file cannot (or must not) be removed now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanProblem {
    /// Keeper missing/changed: removing copies could destroy the
    /// last verified content.
    KeeperUnverified { keep: PathBuf },
    /// Removal candidate missing, changed, or no longer a plain
    /// regular file (e.g. swapped for a symlink).
    CandidateChanged { path: PathBuf },
    /// Structural defect: keeper also listed for removal, or a
    /// path slated twice.
    Structural { detail: String },
}

/// Verify a file still is exactly the scanned content: regular
/// file (not a symlink), same size, same SHA-256.
fn verifies(path: &Path, size: u64, sha256_hex: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() != size {
        return false;
    }
    match hash_file_capped(path, size) {
        Ok(Some((digest, hashed))) => hashed == size && to_hex(&digest) == sha256_hex,
        _ => false,
    }
}

/// Dry-run validation: every problem execution would hit, without
/// touching anything. An empty result means the plan is currently
/// executable as written.
/// Structural defects that make a plan unsafe as a whole
/// (chief1541), judged by stored-copy identity across *all*
/// groups: a keeper slated for removal by any group (including
/// via an alias spelling of the keeper), or one stored copy
/// slated twice. Executing around these could trash the last
/// verified copy, so [`execute_plan`] refuses wholesale.
fn structural_problems(plan: &DuplicatePlan) -> Vec<PlanProblem> {
    let mut problems = Vec::new();
    let keeper_ids: HashSet<String> = plan.groups.iter().map(|g| copy_identity(&g.keep)).collect();
    let mut seen_remove: HashSet<String> = HashSet::new();
    for group in &plan.groups {
        for path in &group.remove {
            let id = copy_identity(path);
            if keeper_ids.contains(&id) {
                problems.push(PlanProblem::Structural {
                    detail: format!("keeper also slated for removal: {}", path.display()),
                });
            } else if !seen_remove.insert(id) {
                problems.push(PlanProblem::Structural {
                    detail: format!("path slated twice: {}", path.display()),
                });
            }
        }
    }
    problems
}

pub fn validate_plan(plan: &DuplicatePlan) -> Vec<PlanProblem> {
    let mut problems = structural_problems(plan);
    for group in &plan.groups {
        if !group.remove.is_empty() && !verifies(&group.keep, group.size, &group.sha256_hex) {
            problems.push(PlanProblem::KeeperUnverified {
                keep: group.keep.clone(),
            });
            continue;
        }
        for path in &group.remove {
            if !verifies(path, group.size, &group.sha256_hex) {
                problems.push(PlanProblem::CandidateChanged { path: path.clone() });
            }
        }
    }
    problems
}

/// Per-file outcome of [`execute_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovalOutcome {
    /// Moved to the trash (recoverable there).
    Trashed { path: PathBuf, trashed_to: PathBuf },
    /// Skipped: content no longer matches the scan.
    SkippedChanged { path: PathBuf },
    /// Skipped with its whole group: the keeper did not verify.
    SkippedKeeperUnverified { path: PathBuf, keep: PathBuf },
    /// Trash move failed; the file is untouched.
    Failed { path: PathBuf, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReport {
    pub outcomes: Vec<RemovalOutcome>,
    /// Bytes actually reclaimed (trashed files only).
    pub reclaimed_bytes: u64,
}

impl ExecutionReport {
    pub fn trashed_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| matches!(o, RemovalOutcome::Trashed { .. }))
            .count()
    }
    pub fn skipped_count(&self) -> usize {
        self.outcomes.len() - self.trashed_count()
    }
}

/// Execute a plan into one explicit trash root. Kept for
/// callers that pin a root (tests, hosts); the app uses
/// [`execute_plan_per_volume`] so copies on other volumes land
/// in that volume's trash, not the home trash.
pub fn execute_plan(
    plan: &DuplicatePlan,
    confirmation: &str,
    trash: &Trash,
) -> Result<ExecutionReport, String> {
    execute_plan_routed(plan, confirmation, &mut TrashRouter::fixed(trash.clone()))
}

/// Execute a plan routing each copy to its own volume's trash
/// (home trash on the home volume). This is the app path; all
/// guards of [`execute_plan_routed`] apply unchanged.
pub fn execute_plan_per_volume(
    plan: &DuplicatePlan,
    confirmation: &str,
) -> Result<ExecutionReport, String> {
    execute_plan_routed(plan, confirmation, &mut TrashRouter::per_volume())
}

/// Execute a plan, routing each copy through `router`. Refuses (removing nothing) unless
/// `confirmation` equals the plan fingerprint — the caller must
/// have shown this exact plan and received explicit confirmation.
/// Each group re-verifies its keeper first; each candidate
/// re-verifies immediately before its trash move. Failures are
/// per-file and never abort the rest of the plan.
pub fn execute_plan_routed(
    plan: &DuplicatePlan,
    confirmation: &str,
    router: &mut TrashRouter,
) -> Result<ExecutionReport, String> {
    if confirmation != plan.fingerprint() {
        return Err("confirmation does not match this plan; nothing was removed".to_string());
    }
    let structural = structural_problems(plan);
    if !structural.is_empty() {
        return Err(format!(
            "plan is structurally unsafe ({} problem(s)); nothing was removed",
            structural.len()
        ));
    }
    let mut outcomes = Vec::new();
    let mut reclaimed_bytes = 0u64;
    for group in &plan.groups {
        if group.remove.is_empty() {
            continue;
        }
        if !verifies(&group.keep, group.size, &group.sha256_hex) {
            for path in &group.remove {
                outcomes.push(RemovalOutcome::SkippedKeeperUnverified {
                    path: path.clone(),
                    keep: group.keep.clone(),
                });
            }
            continue;
        }
        for path in &group.remove {
            if path == &group.keep || !verifies(path, group.size, &group.sha256_hex) {
                outcomes.push(RemovalOutcome::SkippedChanged { path: path.clone() });
                continue;
            }
            match router.route(path).trash(path) {
                Ok(item) => {
                    reclaimed_bytes = reclaimed_bytes.saturating_add(group.size);
                    outcomes.push(RemovalOutcome::Trashed {
                        path: path.clone(),
                        trashed_to: item.trashed_path,
                    });
                }
                Err(e) => outcomes.push(RemovalOutcome::Failed {
                    path: path.clone(),
                    reason: e.to_string(),
                }),
            }
        }
    }
    Ok(ExecutionReport {
        outcomes,
        reclaimed_bytes,
    })
}

/// Set a file's mtime (tests and hosts importing scanned facts).
pub fn set_modified_unix(path: &Path, unix: i64) -> std::io::Result<()> {
    let when = if unix >= 0 {
        UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    };
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(when)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duplicates::find_duplicates_in;
    use crate::entry::testutil::TempDir;

    fn scanned(dir: &TempDir) -> Vec<DuplicateGroup> {
        find_duplicates_in(dir.path())
    }

    #[test]
    fn keep_rules_pick_expected_copies() {
        let dir = TempDir::new("dupplan-rules");
        let old = dir.write("a/old.txt", b"identical body");
        let new = dir.write("longer/folder/new.txt", b"identical body");
        set_modified_unix(&old, 1_000_000).unwrap();
        set_modified_unix(&new, 2_000_000).unwrap();
        let groups = scanned(&dir);
        assert_eq!(groups.len(), 1);
        let keep = |rule| {
            build_plan(
                &groups,
                &PlanOptions {
                    rule,
                    ..Default::default()
                },
            )
            .groups[0]
                .keep
                .clone()
        };
        assert_eq!(keep(KeepRule::Newest), new);
        assert_eq!(keep(KeepRule::Oldest), old);
        assert_eq!(keep(KeepRule::ShortestPath), old);
        assert_eq!(keep(KeepRule::LongestPath), new);
        assert_eq!(keep(KeepRule::FirstPath), old);
        for rule in KeepRule::ALL {
            assert_eq!(KeepRule::from_label(rule.label()), Some(rule));
        }
        assert_eq!(KeepRule::from_label("bogus"), None);
    }

    #[test]
    fn plan_totals_report_and_text() {
        let dir = TempDir::new("dupplan-report");
        dir.write("x/a.bin", &[1u8; 100]);
        dir.write("y/a.bin", &[1u8; 100]);
        dir.write("z/a.bin", &[1u8; 100]);
        dir.write("x/b.txt", &[2u8; 10]);
        dir.write("y/b.txt", &[2u8; 10]);
        let plan = build_plan(&scanned(&dir), &PlanOptions::default());
        assert_eq!(plan.groups.len(), 2);
        assert_eq!(plan.files_to_remove(), 3);
        assert_eq!(plan.reclaimable_bytes(), 210);
        assert!(!plan.is_empty());
        let report = reclaimable_report(&plan);
        assert_eq!(report.reclaimable_bytes, 210);
        assert_eq!(report.by_extension[0], ("bin".to_string(), 200, 2));
        assert_eq!(report.by_extension[1], ("txt".to_string(), 10, 1));
        assert!(!report.by_folder.is_empty());
        let text = format_plan_text(&plan);
        assert!(text.contains("keep rule: newest"));
        assert!(text.contains("210 bytes reclaimable"));
        assert_eq!(plan.fingerprint().len(), 64);
        // Fingerprint is stable for the same plan, different for
        // a different rule.
        assert_eq!(plan.fingerprint(), plan.clone().fingerprint());
        let other = build_plan(
            &scanned(&dir),
            &PlanOptions {
                rule: KeepRule::Oldest,
                ..Default::default()
            },
        );
        assert_ne!(plan.fingerprint(), other.fingerprint());
    }

    #[test]
    fn protected_and_preferred_prefixes() {
        let dir = TempDir::new("dupplan-protect");
        let backup = dir.write("backup/copy.txt", b"same same same");
        let work = dir.write("work/copy.txt", b"same same same");
        let stray = dir.write("stray/copy.txt", b"same same same");
        let groups = scanned(&dir);
        let plan = build_plan(
            &groups,
            &PlanOptions {
                protected_prefixes: vec![dir.path().join("backup")],
                ..Default::default()
            },
        );
        assert_eq!(plan.groups[0].keep, backup);
        assert!(!plan.removes(&backup));
        assert_eq!(plan.files_to_remove(), 2);
        // Everything protected: nothing is removed.
        let plan = build_plan(
            &groups,
            &PlanOptions {
                protected_prefixes: vec![dir.path().to_path_buf()],
                ..Default::default()
            },
        );
        assert!(plan.is_empty());
        assert_eq!(plan.groups[0].protected.len(), 2);
        // Preferred prefix beats the rule for keeper choice.
        let plan = build_plan(
            &groups,
            &PlanOptions {
                rule: KeepRule::FirstPath,
                prefer_prefix: Some(dir.path().join("work")),
                ..Default::default()
            },
        );
        assert_eq!(plan.groups[0].keep, work);
        assert!(plan.removes(&stray));
    }

    #[test]
    fn chief1341_dup_routed_per_volume() {
        let dir = TempDir::new("chief1341-dup-route");
        let keep = dir.write("keep/copy.txt", b"routed duplicate body");
        let a = dir.write("volA/copy.txt", b"routed duplicate body");
        let b = dir.write("volB/copy.txt", b"routed duplicate body");
        let plan = build_plan(
            &scanned(&dir),
            &PlanOptions {
                prefer_prefix: Some(dir.path().join("keep")),
                ..Default::default()
            },
        );
        assert_eq!(plan.groups[0].keep, keep);
        assert_eq!(plan.files_to_remove(), 2);
        let trash_a = dir.path().join("trashA");
        let trash_b = dir.path().join("trashB");
        let vol_b = dir.path().join("volB");
        let (ta, tb) = (trash_a.clone(), trash_b.clone());
        let mut router = TrashRouter::with_resolver(move |path| {
            if path.starts_with(&vol_b) {
                Trash::at(tb.clone())
            } else {
                Trash::at(ta.clone())
            }
        });
        // Confirmation guard still applies to the routed path.
        assert!(execute_plan_routed(&plan, "yes", &mut router).is_err());
        assert!(a.exists() && b.exists());
        let report = execute_plan_routed(&plan, &plan.fingerprint(), &mut router).unwrap();
        assert_eq!(report.trashed_count(), 2);
        assert!(keep.exists() && !a.exists() && !b.exists());
        assert_eq!(Trash::at(&trash_a).list().unwrap().len(), 1);
        assert_eq!(Trash::at(&trash_b).list().unwrap().len(), 1);
        for outcome in &report.outcomes {
            let RemovalOutcome::Trashed { path, trashed_to } = outcome else {
                panic!("expected trashed, got {outcome:?}");
            };
            let expected = if path.starts_with(dir.path().join("volB")) {
                &trash_b
            } else {
                &trash_a
            };
            assert!(
                trashed_to.starts_with(expected.join("files")),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn execution_requires_exact_confirmation() {
        let dir = TempDir::new("dupplan-confirm");
        let a = dir.write("a.txt", b"duplicate body!");
        let b = dir.write("b.txt", b"duplicate body!");
        let trash = Trash::at(dir.path().join("trash"));
        let plan = build_plan(&scanned(&dir), &PlanOptions::default());
        assert_eq!(plan.files_to_remove(), 1);
        for bad in ["", "yes", "confirm"] {
            assert!(execute_plan(&plan, bad, &trash).is_err());
            assert!(
                a.exists() && b.exists(),
                "nothing removed without confirmation"
            );
        }
        let report = execute_plan(&plan, &plan.fingerprint(), &trash).unwrap();
        assert_eq!(report.trashed_count(), 1);
        assert_eq!(report.reclaimed_bytes, 15);
        assert!(plan.groups[0].keep.exists());
        assert!(!plan.groups[0].remove[0].exists());
        // The trashed copy is recoverable from the trash.
        assert_eq!(trash.list().unwrap().len(), 1);
    }

    #[test]
    fn changed_candidate_and_unverified_keeper_are_skipped() {
        let dir = TempDir::new("dupplan-changed");
        dir.write("a.txt", b"original content");
        let b = dir.write("b.txt", b"original content");
        dir.write("c.bin", b"other duplicate!");
        dir.write("d.bin", b"other duplicate!");
        let trash = Trash::at(dir.path().join("trash"));
        let plan = build_plan(
            &scanned(&dir),
            &PlanOptions {
                rule: KeepRule::FirstPath,
                ..Default::default()
            },
        );
        assert_eq!(plan.files_to_remove(), 2);
        // Candidate b changes after the scan: skipped, not trashed.
        fs::write(&b, b"tampered content").unwrap();
        let problems = validate_plan(&plan);
        assert!(problems
            .iter()
            .any(|p| matches!(p, PlanProblem::CandidateChanged { path } if path == &b)));
        let report = execute_plan(&plan, &plan.fingerprint(), &trash).unwrap();
        assert_eq!(report.trashed_count(), 1);
        assert!(b.exists(), "changed file must survive execution");

        // Keeper deleted after scan: whole group skipped.
        let dir2 = TempDir::new("dupplan-keeper");
        let keep = dir2.write("a.txt", b"keeper content!!");
        let copy = dir2.write("b.txt", b"keeper content!!");
        let plan2 = build_plan(
            &scanned(&dir2),
            &PlanOptions {
                rule: KeepRule::FirstPath,
                ..Default::default()
            },
        );
        fs::remove_file(&keep).unwrap();
        let trash2 = Trash::at(dir2.path().join("trash"));
        let report2 = execute_plan(&plan2, &plan2.fingerprint(), &trash2).unwrap();
        assert_eq!(report2.trashed_count(), 0);
        assert!(copy.exists(), "last verified copy must survive");
        assert!(matches!(
            report2.outcomes[0],
            RemovalOutcome::SkippedKeeperUnverified { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_swap_is_not_followed() {
        let dir = TempDir::new("dupplan-symlink");
        dir.write("a.txt", b"linked content!!");
        let b = dir.write("b.txt", b"linked content!!");
        let plan = build_plan(
            &scanned(&dir),
            &PlanOptions {
                rule: KeepRule::FirstPath,
                ..Default::default()
            },
        );
        fs::remove_file(&b).unwrap();
        std::os::unix::fs::symlink(dir.path().join("a.txt"), &b).unwrap();
        let trash = Trash::at(dir.path().join("trash"));
        let report = execute_plan(&plan, &plan.fingerprint(), &trash).unwrap();
        assert_eq!(report.trashed_count(), 0);
        assert!(b.symlink_metadata().is_ok());
    }

    #[test]
    fn degenerate_groups_are_dropped() {
        let group = DuplicateGroup {
            size: 3,
            sha256_hex: "00".repeat(32),
            paths: vec![PathBuf::from("/x/only.txt")],
        };
        let plan = build_plan(&[group], &PlanOptions::default());
        assert!(plan.groups.is_empty());
        assert!(plan.is_empty());
        assert!(validate_plan(&plan).is_empty());
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_plan_text_sanitizes_format_spoof_paths() {
        let plan = DuplicatePlan {
            rule: KeepRule::default(),
            groups: vec![PlanGroup {
                size: 1,
                sha256_hex: "ab".into(),
                keep: PathBuf::from("/tmp/keep\u{13430}.txt"),
                remove: vec![PathBuf::from("/tmp/gone\u{202e}txt")],
                protected: vec![PathBuf::from("/tmp/safe\u{fdd0}.txt")],
            }],
        };
        let text = format_plan_text(&plan);
        for c in ['\u{13430}', '\u{202e}', '\u{fdd0}'] {
            assert!(!text.contains(c), "{c:?} in {text}");
        }
    }
}

#[cfg(test)]
mod chief1541_tests {
    use super::*;
    use crate::duplicates::DuplicateGroup;
    use crate::sha256::sha256_hex;

    fn base(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-dupplan-1541-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn chief1541_build_plan_collapses_alias_spellings_of_one_file() {
        let dir = base("alias");
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        write(&a, b"same-content");
        write(&b, b"same-content");
        fs::create_dir_all(dir.join("sub")).unwrap();
        let alias = dir.join("sub/../a.txt");
        let group = DuplicateGroup {
            size: 12,
            sha256_hex: sha256_hex(b"same-content"),
            paths: vec![a.clone(), alias, b.clone()],
        };
        let plan = build_plan(&[group], &PlanOptions::default());
        // Only two stored copies exist, so exactly one removal,
        // and it must not be a second spelling of the keeper.
        assert_eq!(plan.files_to_remove(), 1, "{plan:?}");
        let g = &plan.groups[0];
        let canon = |p: &Path| fs::canonicalize(p).unwrap();
        assert_ne!(canon(&g.keep), canon(&g.remove[0]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1541_protected_prefix_matches_through_dotdot() {
        let dir = base("protected");
        let safe_copy = dir.join("x/../safe/keep.txt");
        let other = dir.join("other.txt");
        write(&dir.join("safe/keep.txt"), b"same-content");
        write(&other, b"same-content");
        fs::create_dir_all(dir.join("x")).unwrap();
        let group = DuplicateGroup {
            size: 12,
            sha256_hex: sha256_hex(b"same-content"),
            paths: vec![safe_copy, other],
        };
        let options = PlanOptions {
            protected_prefixes: vec![dir.join("safe")],
            ..PlanOptions::default()
        };
        let plan = build_plan(&[group], &options);
        for g in &plan.groups {
            for removed in &g.remove {
                assert_ne!(
                    fs::canonicalize(removed).unwrap(),
                    fs::canonicalize(dir.join("safe/keep.txt")).unwrap(),
                    "protected copy slated for removal via .. spelling"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1541_execute_refuses_cross_group_keeper_removal() {
        let dir = base("crossgroup");
        let (a, b, c) = (dir.join("a.txt"), dir.join("b.txt"), dir.join("c.txt"));
        for p in [&a, &b, &c] {
            write(p, b"same-content");
        }
        let hash = sha256_hex(b"same-content");
        let plan = DuplicatePlan {
            rule: KeepRule::Newest,
            groups: vec![
                PlanGroup {
                    size: 12,
                    sha256_hex: hash.clone(),
                    keep: a.clone(),
                    remove: vec![b.clone()],
                    protected: Vec::new(),
                },
                PlanGroup {
                    size: 12,
                    sha256_hex: hash,
                    keep: b.clone(),
                    remove: vec![c.clone()],
                    protected: Vec::new(),
                },
            ],
        };
        assert!(
            validate_plan(&plan)
                .iter()
                .any(|p| matches!(p, PlanProblem::Structural { .. })),
            "validate must flag keeper slated by another group: {:?}",
            validate_plan(&plan)
        );
        let trash = Trash::at(&dir.join("trash"));
        let result = execute_plan(&plan, &plan.fingerprint(), &trash);
        assert!(result.is_err(), "structural plan must refuse wholesale");
        assert!(a.exists() && b.exists() && c.exists(), "nothing removed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1541_execute_refuses_alias_of_keeper() {
        let dir = base("keeperalias");
        let a = dir.join("a.txt");
        write(&a, b"same-content");
        fs::create_dir_all(dir.join("sub")).unwrap();
        let plan = DuplicatePlan {
            rule: KeepRule::Newest,
            groups: vec![PlanGroup {
                size: 12,
                sha256_hex: sha256_hex(b"same-content"),
                keep: a.clone(),
                remove: vec![dir.join("sub/../a.txt")],
                protected: Vec::new(),
            }],
        };
        let trash = Trash::at(&dir.join("trash"));
        let result = execute_plan(&plan, &plan.fingerprint(), &trash);
        assert!(result.is_err(), "keeper alias must refuse wholesale");
        assert!(a.exists(), "keeper must survive");
        let _ = fs::remove_dir_all(&dir);
    }
}
