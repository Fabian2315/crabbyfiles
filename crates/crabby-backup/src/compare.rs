//! Snapshot-to-snapshot comparison and selective restore
//! planning: diff any two manifests (not just consecutive runs),
//! and plan a restore of a chosen subset (files or whole source
//! prefixes) with an honest byte/conflict estimate before
//! anything is written.
//!
//! Comparison is manifest-deep by design: it compares recorded
//! SHA-256/size, which is exactly what the manifests vouch for.
//! It does not re-hash snapshot files — [`crate::verify_snapshot`]
//! is the deep check, and the summary says so. Selective restore
//! reuses [`crate::plan_restore`] for classification (symlink,
//! identical-skip, conflict policy) and then filters, so subset
//! plans can never classify differently from full plans. The
//! filtered plan executes through the same checked
//! [`crate::execute_restore`] path.

use crate::{
    plan_restore, ConflictPolicy, RestoreActionKind, RestoreDirActionKind, RestoreDirMetaKind,
    RestoreLinkActionKind, RestorePlan, Result, SnapshotManifest,
};
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(test)]
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub from_id: String,
    pub to_id: String,
    /// Present in `to`, absent in `from`.
    pub added: Vec<String>,
    /// Present in both, different hash or size.
    pub changed: Vec<String>,
    /// Present in `from`, absent in `to`.
    pub deleted: Vec<String>,
    pub unchanged: usize,
    /// Empty directories recorded only in `to` / only in `from`.
    /// A directory that gained files leaves the empty set, so it
    /// appears in `deleted_empty_dirs` alongside its added files.
    pub added_empty_dirs: Vec<String>,
    pub deleted_empty_dirs: Vec<String>,
    /// Symlinks added / retargeted / deleted (target or kind;
    /// the stored flag is storage, not source state).
    pub added_links: Vec<String>,
    pub changed_links: Vec<String>,
    pub deleted_links: Vec<String>,
    /// Directories recorded in both manifests whose permission
    /// mode changed. Mtime-only directory changes are not
    /// listed (folder mtimes move with their contents, which
    /// the file diff reports); added/deleted directories show
    /// through the empty-dir and file lists. Legacy manifests
    /// without `dir` records invent no directory diff.
    pub changed_dirs: Vec<String>,
    pub added_bytes: u64,
    pub changed_bytes: u64,
    pub deleted_bytes: u64,
    /// Net size change (`to` total - `from` total).
    pub net_bytes: i64,
}

impl SnapshotDiff {
    pub fn is_identical(&self) -> bool {
        self.added.is_empty()
            && self.changed.is_empty()
            && self.deleted.is_empty()
            && self.added_empty_dirs.is_empty()
            && self.deleted_empty_dirs.is_empty()
            && self.added_links.is_empty()
            && self.changed_links.is_empty()
            && self.deleted_links.is_empty()
            && self.changed_dirs.is_empty()
    }

    pub fn summary(&self) -> String {
        if self.is_identical() {
            return format!(
                "{} and {} record identical file sets (manifest compare; run Verify to re-hash)",
                self.from_id, self.to_id
            );
        }
        let mut s = format!(
            "{} -> {}: +{} added, ~{} changed, -{} deleted, {} unchanged (net {:+} bytes; manifest compare, Verify re-hashes)",
            self.from_id,
            self.to_id,
            self.added.len(),
            self.changed.len(),
            self.deleted.len(),
            self.unchanged,
            self.net_bytes
        );
        if !self.added_empty_dirs.is_empty() || !self.deleted_empty_dirs.is_empty() {
            s += &format!(
                "; empty dirs +{} -{}",
                self.added_empty_dirs.len(),
                self.deleted_empty_dirs.len()
            );
        }
        if !self.added_links.is_empty()
            || !self.changed_links.is_empty()
            || !self.deleted_links.is_empty()
        {
            s += &format!(
                "; links +{} ~{} -{}",
                self.added_links.len(),
                self.changed_links.len(),
                self.deleted_links.len()
            );
        }
        if !self.changed_dirs.is_empty() {
            s += &format!("; dir modes ~{}", self.changed_dirs.len());
        }
        s
    }

    /// Changed/added/deleted grouped by top-level source prefix
    /// (`0-documents/...` -> `0-documents`), for a per-source
    /// breakdown in the detail pane.
    pub fn by_source(&self) -> Vec<(String, usize, usize, usize)> {
        let mut map: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
        let top = |p: &str| p.split('/').next().unwrap_or(p).to_string();
        for p in &self.added {
            map.entry(top(p)).or_default().0 += 1;
        }
        for p in &self.changed {
            map.entry(top(p)).or_default().1 += 1;
        }
        for p in &self.deleted {
            map.entry(top(p)).or_default().2 += 1;
        }
        map.into_iter().map(|(k, (a, c, d))| (k, a, c, d)).collect()
    }
}

pub fn compare_manifests(from: &SnapshotManifest, to: &SnapshotManifest) -> SnapshotDiff {
    let mut diff = SnapshotDiff {
        from_id: from.snapshot_id.clone(),
        to_id: to.snapshot_id.clone(),
        ..Default::default()
    };
    // Index both sides once: per-file linear `get` made compare
    // quadratic, which a multi-million-file snapshot (the
    // manifest cap allows 16M records) turns into a hang.
    let from_files: HashMap<&str, &crate::FileEntry> = from
        .files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();
    let to_files: HashSet<&str> = to.files.iter().map(|f| f.rel_path.as_str()).collect();
    let from_links: HashMap<&str, &crate::SymlinkEntry> = from
        .symlinks
        .iter()
        .map(|l| (l.rel_path.as_str(), l))
        .collect();
    let to_links: HashSet<&str> = to.symlinks.iter().map(|l| l.rel_path.as_str()).collect();
    let from_empty: HashSet<&str> = from.empty_dirs.iter().map(String::as_str).collect();
    let to_empty: HashSet<&str> = to.empty_dirs.iter().map(String::as_str).collect();
    let from_dirs: HashMap<&str, &crate::DirEntry> =
        from.dirs.iter().map(|d| (d.rel_path.as_str(), d)).collect();
    for f in &to.files {
        match from_files.get(f.rel_path.as_str()).copied() {
            None => {
                diff.added.push(f.rel_path.clone());
                diff.added_bytes = diff.added_bytes.saturating_add(f.size);
            }
            // Mode-only changes count too (both sides known);
            // legacy manifests without modes invent no diff.
            Some(old)
                if old.sha256_hex != f.sha256_hex
                    || old.size != f.size
                    || old.hardlink_of != f.hardlink_of
                    || (old.mode.is_some() && f.mode.is_some() && old.mode != f.mode) =>
            {
                diff.changed.push(f.rel_path.clone());
                diff.changed_bytes = diff.changed_bytes.saturating_add(f.size);
            }
            Some(_) => diff.unchanged += 1,
        }
    }
    for f in &from.files {
        if !to_files.contains(f.rel_path.as_str()) {
            diff.deleted.push(f.rel_path.clone());
            diff.deleted_bytes = diff.deleted_bytes.saturating_add(f.size);
        }
    }
    for dir in &to.empty_dirs {
        if !from_empty.contains(dir.as_str()) {
            diff.added_empty_dirs.push(dir.clone());
        }
    }
    for dir in &from.empty_dirs {
        if !to_empty.contains(dir.as_str()) {
            diff.deleted_empty_dirs.push(dir.clone());
        }
    }
    for link in &to.symlinks {
        match from_links.get(link.rel_path.as_str()).copied() {
            None => diff.added_links.push(link.rel_path.clone()),
            Some(old) if old.target != link.target || old.target_kind != link.target_kind => {
                diff.changed_links.push(link.rel_path.clone())
            }
            Some(_) => {}
        }
    }
    for link in &from.symlinks {
        if !to_links.contains(link.rel_path.as_str()) {
            diff.deleted_links.push(link.rel_path.clone());
        }
    }
    diff.added.sort();
    diff.changed.sort();
    diff.deleted.sort();
    diff.added_empty_dirs.sort();
    diff.deleted_empty_dirs.sort();
    for dir in &to.dirs {
        if let Some(old) = from_dirs.get(dir.rel_path.as_str()).copied() {
            if old.mode.is_some() && dir.mode.is_some() && old.mode != dir.mode {
                diff.changed_dirs.push(dir.rel_path.clone());
            }
        }
    }
    diff.added_links.sort();
    diff.changed_links.sort();
    diff.deleted_links.sort();
    diff.changed_dirs.sort();
    // i128 intermediate, clamped: hostile declared sizes must
    // not wrap the net figure into the opposite sign.
    diff.net_bytes = (to.total_bytes() as i128 - from.total_bytes() as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    diff
}

fn load_manifest(snapshot_dir: &Path) -> Result<SnapshotManifest> {
    let text = crate::read_manifest_text(snapshot_dir)?;
    SnapshotManifest::from_text(&text)
}

pub fn compare_snapshots(from_dir: &Path, to_dir: &Path) -> Result<SnapshotDiff> {
    Ok(compare_manifests(
        &load_manifest(from_dir)?,
        &load_manifest(to_dir)?,
    ))
}

/// What to restore: exact rel-paths and/or directory prefixes
/// (a prefix matches the folder itself and everything under it,
/// on a `/` boundary — `0-docs` never matches `0-docs-old`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSelection {
    pub paths: Vec<String>,
    pub prefixes: Vec<String>,
}

impl RestoreSelection {
    pub fn all() -> Self {
        Self::default()
    }
    pub fn is_all(&self) -> bool {
        self.paths.is_empty() && self.prefixes.is_empty()
    }
    pub fn includes(&self, rel_path: &str) -> bool {
        if self.is_all() {
            return true;
        }
        if self.paths.iter().any(|p| p == rel_path) {
            return true;
        }
        self.prefixes.iter().any(|prefix| {
            let prefix = prefix.trim_end_matches('/');
            rel_path == prefix
                || rel_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// Honest pre-write estimate for a (possibly selective) plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreEstimate {
    pub files_to_write: usize,
    pub bytes_to_write: u64,
    pub overwrites: usize,
    pub renamed: usize,
    pub skipped_identical_or_existing: usize,
    /// Identical-byte files needing only mode/mtime re-applied.
    pub metadata_only: usize,
    /// Secondary paths landing (or re-linking) as hard links
    /// to their restored primary; they write no content bytes.
    pub hardlinks_to_create: usize,
    pub conflicts: usize,
    /// Recorded empty directories the plan would create.
    pub empty_dirs_to_create: usize,
    /// Recorded directories whose mode/mtime the plan would
    /// stamp (created folders and drifted existing ones).
    pub dir_metadata_to_apply: usize,
    /// Recorded symlinks the plan would create/replace/rename.
    pub links_to_create: usize,
    pub links_to_replace: usize,
    pub links_renamed: usize,
    /// Selected paths that matched nothing in the snapshot —
    /// surfaced instead of silently restoring less than asked.
    pub unmatched: Vec<String>,
}

impl RestoreEstimate {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} file(s), {} to write",
            self.files_to_write,
            crate::human_bytes(self.bytes_to_write)
        );
        if self.overwrites > 0 {
            s += &format!(", {} overwrite(s)", self.overwrites);
        }
        if self.renamed > 0 {
            s += &format!(", {} kept-both rename(s)", self.renamed);
        }
        if self.metadata_only > 0 {
            s += &format!(", {} metadata-only", self.metadata_only);
        }
        if self.hardlinks_to_create > 0 {
            s += &format!(", {} hard link(s)", self.hardlinks_to_create);
        }
        if self.skipped_identical_or_existing > 0 {
            s += &format!(", {} skipped", self.skipped_identical_or_existing);
        }
        if self.conflicts > 0 {
            s += &format!(", {} conflict(s) block restore", self.conflicts);
        }
        if self.links_to_create + self.links_to_replace + self.links_renamed > 0 {
            s += &format!(
                ", {} symlink(s) to create, {} to replace, {} renamed",
                self.links_to_create, self.links_to_replace, self.links_renamed
            );
        }
        if self.dir_metadata_to_apply > 0 {
            s += &format!(
                ", {} director{} metadata to apply",
                self.dir_metadata_to_apply,
                if self.dir_metadata_to_apply == 1 {
                    "y"
                } else {
                    "ies"
                }
            );
        }
        if self.empty_dirs_to_create > 0 {
            s += &format!(
                ", {} empty director{} to create",
                self.empty_dirs_to_create,
                if self.empty_dirs_to_create == 1 {
                    "y"
                } else {
                    "ies"
                }
            );
        }
        if !self.unmatched.is_empty() {
            s += &format!(", {} selection(s) matched nothing", self.unmatched.len());
        }
        s
    }
}

pub fn estimate_plan(plan: &RestorePlan, unmatched: Vec<String>) -> RestoreEstimate {
    let mut est = RestoreEstimate {
        unmatched,
        ..Default::default()
    };
    for a in &plan.actions {
        // A secondary whose primary is in the plan lands as a
        // hard link and writes no content bytes; filtered out
        // of a selective plan, it copies and counts in full.
        let linked = plan.hardlink_primary(a).is_some();
        if linked
            && matches!(
                a.kind,
                RestoreActionKind::Copy
                    | RestoreActionKind::Overwrite
                    | RestoreActionKind::Rename
                    | RestoreActionKind::Metadata
            )
        {
            est.hardlinks_to_create += 1;
        }
        let bytes = if linked { 0 } else { a.size };
        match a.kind {
            RestoreActionKind::Copy => {
                est.files_to_write += 1;
                est.bytes_to_write = est.bytes_to_write.saturating_add(bytes);
            }
            RestoreActionKind::Overwrite => {
                est.files_to_write += 1;
                est.bytes_to_write = est.bytes_to_write.saturating_add(bytes);
                est.overwrites += 1;
            }
            RestoreActionKind::Rename => {
                est.files_to_write += 1;
                est.bytes_to_write = est.bytes_to_write.saturating_add(bytes);
                est.renamed += 1;
            }
            RestoreActionKind::Skip => est.skipped_identical_or_existing += 1,
            RestoreActionKind::Metadata => est.metadata_only += 1,
            RestoreActionKind::Fail => est.conflicts += 1,
        }
    }
    for d in &plan.empty_dirs {
        match d.kind {
            RestoreDirActionKind::Create => est.empty_dirs_to_create += 1,
            RestoreDirActionKind::Fail => est.conflicts += 1,
            RestoreDirActionKind::Skip => {}
        }
    }
    for d in &plan.dir_meta {
        match d.kind {
            RestoreDirMetaKind::Apply => est.dir_metadata_to_apply += 1,
            RestoreDirMetaKind::Fail => est.conflicts += 1,
            RestoreDirMetaKind::Skip => {}
        }
    }
    for l in &plan.links {
        match l.kind {
            RestoreLinkActionKind::Create => est.links_to_create += 1,
            RestoreLinkActionKind::Replace => est.links_to_replace += 1,
            RestoreLinkActionKind::Rename => est.links_renamed += 1,
            RestoreLinkActionKind::Skip => est.skipped_identical_or_existing += 1,
            RestoreLinkActionKind::Fail => est.conflicts += 1,
        }
    }
    est
}

/// Plan a selective restore. Classification is delegated to
/// [`plan_restore`] over the whole snapshot, then filtered to the
/// selection, so safety rules are identical to a full restore.
/// Directory metadata follows the selection exactly: a folder's
/// recorded mode/mtime is stamped only when the folder itself
/// is selected (exact path or prefix), never merely because a
/// file inside it was — restoring one file must not restamp
/// its parent folder.
pub fn plan_selective_restore(
    snapshot_dir: &Path,
    target_root: &Path,
    policy: ConflictPolicy,
    selection: &RestoreSelection,
) -> Result<(RestorePlan, RestoreEstimate)> {
    let manifest = load_manifest(snapshot_dir)?;
    let mut unmatched: Vec<String> = Vec::new();
    for p in &selection.paths {
        if manifest.get(p).is_none()
            && manifest.get_link(p).is_none()
            && !manifest.empty_dirs.contains(p)
            && manifest.get_dir(p).is_none()
        {
            unmatched.push(p.clone());
        }
    }
    for prefix in &selection.prefixes {
        let probe = RestoreSelection {
            paths: Vec::new(),
            prefixes: vec![prefix.clone()],
        };
        if !manifest.files.iter().any(|f| probe.includes(&f.rel_path))
            && !manifest
                .symlinks
                .iter()
                .any(|l| probe.includes(&l.rel_path))
            && !manifest.empty_dirs.iter().any(|d| probe.includes(d))
            && !manifest.dirs.iter().any(|d| probe.includes(&d.rel_path))
        {
            unmatched.push(prefix.clone());
        }
    }
    let mut plan = plan_restore(snapshot_dir, target_root, policy)?;
    plan.actions.retain(|a| selection.includes(&a.rel_path));
    plan.empty_dirs.retain(|d| selection.includes(&d.rel_path));
    plan.links.retain(|l| selection.includes(&l.rel_path));
    plan.dir_meta.retain(|d| selection.includes(&d.rel_path));
    let estimate = estimate_plan(&plan, unmatched);
    Ok((plan, estimate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{execute_restore, FileEntry};

    fn manifest(id: &str, files: &[(&str, u64, &str)]) -> SnapshotManifest {
        SnapshotManifest {
            version: 1,
            snapshot_id: id.into(),
            job_id: "docs".into(),
            job_name: "Documents".into(),
            created_unix: 0,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: files
                .iter()
                .map(|(rel, size, hash)| FileEntry {
                    rel_path: rel.to_string(),
                    size: *size,
                    modified_unix: 0,
                    sha256_hex: hash.to_string(),
                    chunks: Vec::new(),
                    mode: None,
                    hardlink_of: None,
                })
                .collect(),
        }
    }

    #[test]
    fn compare_classifies_and_groups_by_source() {
        let from = manifest(
            "20261214-020000",
            &[
                ("0-docs/a.txt", 10, "aa"),
                ("0-docs/b.txt", 20, "bb"),
                ("1-notes/c.txt", 30, "cc"),
            ],
        );
        let to = manifest(
            "20261215-020000",
            &[
                ("0-docs/a.txt", 10, "aa"),
                ("0-docs/b.txt", 25, "b2"),
                ("0-docs/d.txt", 5, "dd"),
            ],
        );
        let diff = compare_manifests(&from, &to);
        assert_eq!(diff.added, vec!["0-docs/d.txt"]);
        assert_eq!(diff.changed, vec!["0-docs/b.txt"]);
        assert_eq!(diff.deleted, vec!["1-notes/c.txt"]);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.net_bytes, 40 - 60);
        assert!(!diff.is_identical());
        assert!(diff.summary().contains("Verify re-hashes"));
        assert_eq!(
            diff.by_source(),
            vec![
                ("0-docs".to_string(), 1, 1, 0),
                ("1-notes".to_string(), 0, 0, 1),
            ]
        );
        assert!(compare_manifests(&from, &from).is_identical());
    }

    #[test]
    fn selection_prefix_respects_boundaries() {
        let sel = RestoreSelection {
            paths: vec!["0-docs/a.txt".into()],
            prefixes: vec!["1-notes/".into()],
        };
        assert!(sel.includes("0-docs/a.txt"));
        assert!(sel.includes("1-notes/deep/c.txt"));
        assert!(!sel.includes("1-notes-old/c.txt"));
        assert!(!sel.includes("0-docs/b.txt"));
        assert!(RestoreSelection::all().includes("anything"));
    }

    #[test]
    fn selective_restore_writes_only_selection_and_reports_unmatched() {
        let root =
            std::env::temp_dir().join(format!("crabby-backup-compare-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap = root.join("snapshot");
        let target = root.join("restore");
        // Build a real snapshot through the backup path.
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("keep.txt"), b"keep me").unwrap();
        fs::write(src.join("sub/skip.txt"), b"skip me").unwrap();
        let job = crate::BackupJob {
            id: "docs".into(),
            name: "Documents".into(),
            sources: vec![src.clone()],
            destination: root.join("dest"),
            schedule: crate::Schedule::Manual,
            retention: crate::Retention::default(),
            excludes: vec![],
            orchestration: Default::default(),
            signing_key_file: None,
            enabled: true,
        };
        let report = crate::run_backup(&job, 1_700_000_000).unwrap();
        let _ = snap;
        let selection = RestoreSelection {
            paths: vec!["0-src/keep.txt".into(), "0-src/nope.txt".into()],
            prefixes: vec![],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
            &selection,
        )
        .unwrap();
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(estimate.files_to_write, 1);
        assert_eq!(estimate.unmatched, vec!["0-src/nope.txt"]);
        assert!(estimate.summary().contains("matched nothing"));
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.copied, 1);
        assert_eq!(
            fs::read_to_string(target.join("0-src/keep.txt")).unwrap(),
            "keep me"
        );
        assert!(!target.join("0-src/sub/skip.txt").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn selective_restore_dir_metadata_follows_selection() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "crabby-backup-compare-dirmeta-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/keep.txt"), b"keep me").unwrap();
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o711)).unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o750)).unwrap();
        let job = crate::BackupJob::new("Docs", vec![src], root.join("dest"));
        let report = crate::run_backup(&job, 1_700_000_000).unwrap();
        let mode_of =
            |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777;

        // Exact-file selection: the parent folders are created
        // to hold the file but their recorded metadata is not
        // stamped — restoring one file must not restamp them.
        let target = root.join("restore-file");
        let selection = RestoreSelection {
            paths: vec!["0-src/sub/keep.txt".into()],
            prefixes: vec![],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
            &selection,
        )
        .unwrap();
        assert!(plan.dir_meta.is_empty(), "{:?}", plan.dir_meta);
        assert_eq!(estimate.dir_metadata_to_apply, 0);
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.dir_metadata_applied, 0);
        assert_ne!(mode_of(&target.join("0-src/sub")), 0o711);

        // Prefix selection of the folder: its metadata (and
        // only its own, not the unselected root's) is stamped.
        let target2 = root.join("restore-prefix");
        let selection = RestoreSelection {
            paths: vec![],
            prefixes: vec!["0-src/sub".into()],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &target2,
            ConflictPolicy::FailOnConflict,
            &selection,
        )
        .unwrap();
        assert_eq!(plan.dir_meta.len(), 1);
        assert_eq!(plan.dir_meta[0].rel_path, "0-src/sub");
        assert_eq!(estimate.dir_metadata_to_apply, 1);
        assert!(
            estimate.summary().contains("1 directory metadata to apply"),
            "{}",
            estimate.summary()
        );
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.dir_metadata_applied, 1);
        assert_eq!(mode_of(&target2.join("0-src/sub")), 0o711);
        assert_ne!(mode_of(&target2.join("0-src")), 0o750);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compare_classifies_symlinks() {
        let link = |rel: &str, target: &str| crate::SymlinkEntry {
            rel_path: rel.into(),
            target: target.into(),
            target_kind: crate::LinkTargetKind::File,
            stored: true,
        };
        let mut from = manifest("a", &[("0-docs/a.txt", 1, "aa")]);
        from.symlinks = vec![link("0-docs/keep", "a.txt"), link("0-docs/gone", "a.txt")];
        let mut to = manifest("b", &[("0-docs/a.txt", 1, "aa")]);
        to.symlinks = vec![
            link("0-docs/keep", "other.txt"),
            link("0-docs/new", "a.txt"),
        ];
        let diff = compare_manifests(&from, &to);
        assert_eq!(diff.added_links, vec!["0-docs/new"]);
        assert_eq!(diff.changed_links, vec!["0-docs/keep"]);
        assert_eq!(diff.deleted_links, vec!["0-docs/gone"]);
        assert!(!diff.is_identical());
        assert!(diff.summary().contains("links +1 ~1 -1"));
        // Stored-flag-only difference is not a source change.
        to.symlinks[0].stored = false;
        to.symlinks[0].target = "a.txt".into();
        to.symlinks.retain(|l| l.rel_path == "0-docs/keep");
        from.symlinks.retain(|l| l.rel_path == "0-docs/keep");
        assert!(compare_manifests(&from, &to).is_identical());
    }

    #[cfg(unix)]
    #[test]
    fn selective_restore_of_a_symlink() {
        let root = std::env::temp_dir().join(format!(
            "crabby-backup-compare-links-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();
        let job = crate::BackupJob::new("Docs", vec![src], root.join("dest"));
        let report = crate::run_backup(&job, 1_700_000_000).unwrap();
        let target = root.join("restore");
        let selection = RestoreSelection {
            paths: vec!["0-src/link".into()],
            prefixes: vec![],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
            &selection,
        )
        .unwrap();
        assert_eq!(plan.actions.len(), 0);
        assert_eq!(plan.links.len(), 1);
        assert_eq!(estimate.links_to_create, 1);
        assert!(estimate.unmatched.is_empty());
        assert_eq!(execute_restore(&plan).unwrap().links_created, 1);
        assert_eq!(
            fs::read_link(target.join("0-src/link")).unwrap().to_str(),
            Some("a.txt")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leap2_compare_saturates_hostile_sizes() {
        let from = manifest("a", &[("0-docs/big", 1, "aa")]);
        let to = manifest(
            "b",
            &[
                ("0-docs/big", u64::MAX, "bb"),
                ("0-docs/more", u64::MAX, "cc"),
            ],
        );
        let diff = compare_manifests(&from, &to);
        assert_eq!(diff.added_bytes, u64::MAX);
        assert_eq!(diff.changed_bytes, u64::MAX);
        assert_eq!(diff.net_bytes, i64::MAX);
    }
}
