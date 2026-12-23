//! Retention / restore-point integrity depth (chief lane 4,
//! 2026-12-21): the interrupted-backup and catalog-consistency
//! layer around the existing planners and executors.
//!
//! What this module adds:
//!
//! * **Interrupted backups are visible and discardable.**
//!   A crashed/killed run leaves a `.partial-<id>` directory
//!   (bundle import: `.partial-import-<id>`). Until now it was
//!   invisible to listing, blocked GC, and -- when a retry
//!   landed in the same second -- blocked the retry itself,
//!   with no supported way to clear it short of deleting by
//!   hand. [`list_partial_snapshots`] names every partial;
//!   [`discard_partial_snapshots`] removes them under the
//!   per-job lock (so a live backup's partial is never
//!   touched: the lock holder owns it), only ever real
//!   directories directly under `snapshots/` whose names are
//!   well-formed partial names. A symlinked or malformed
//!   "partial" is refused and reported, never followed or
//!   deleted. Discarding remains available, but the primary
//!   resume story is now [`crate::resume`]: a checkpointed
//!   partial is adopted and completed by the next run, reusing
//!   every file the interrupted run already ingested; chunks
//!   also stay in the content-addressed store either way. A
//!   partial manifest is
//!   never trusted or promoted -- a half-written snapshot
//!   must not become a restore point by renaming.
//! * **Catalog consistency after prune.** [`catalog_consistency`]
//!   reports the whole `snapshots/` directory as it lies:
//!   chain soundness ([`crate::integrity::analyze_chain`]),
//!   partials, unparseable snapshot directories, and
//!   symlinked/non-directory entries that listing silently
//!   skips. After a prefix prune the oldest remaining
//!   snapshot's missing parent is the expected warning, not
//!   an issue; anything else unsound is named. Retention's
//!   executor separately refuses to prune through a duplicate
//!   id or a directory/manifest mismatch (see
//!   [`crate::apply_retention`]).
//!
//! Honest limits: discard is explicit, never implicit -- no
//! daemon or backup run deletes a partial on its own, because
//! a partial can also be the only copy of a bundle import in
//! flight. Age gating uses the directory mtime, which a
//! hostile writer can forge; it guards against discarding a
//! just-interrupted run by accident, not against tampering.

use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use crate::integrity::{analyze_chain, ChainReport};
use crate::{
    append_history, list_snapshots, BackupJob, HistoryEntry, HistoryEvent, JobLock, Result,
    MANIFEST_NAME,
};

/// Which operation an interrupted partial belonged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartialKind {
    Backup,
    BundleImport,
}

impl PartialKind {
    pub fn label(self) -> &'static str {
        match self {
            PartialKind::Backup => "interrupted backup",
            PartialKind::BundleImport => "interrupted bundle import",
        }
    }
}

/// One `.partial-` directory under a job's `snapshots/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialSnapshot {
    /// Directory name, e.g. `.partial-20261221-204500`.
    pub name: String,
    /// Snapshot id the partial was building toward.
    pub snapshot_id: String,
    pub kind: PartialKind,
    pub dir: PathBuf,
    /// A manifest file is present inside. It is never trusted
    /// (it may be half-written); this only tells the operator
    /// how far the interrupted run got.
    pub has_manifest: bool,
    /// True only for a real directory (not a symlink/file).
    /// Only real directories are ever discarded.
    pub is_real_dir: bool,
    /// Directory mtime, unix seconds; `None` when unreadable
    /// or before the epoch.
    pub modified_unix: Option<u64>,
    /// Files recorded in a parseable resume checkpoint inside
    /// the partial (see [`crate::resume`]); `None` when there
    /// is no checkpoint or it does not parse. A backup partial
    /// with a checkpoint matching the job is adopted and
    /// completed by the next run instead of restarted.
    pub checkpoint_files: Option<usize>,
}

impl PartialSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "{} {} ({}; manifest {}; {})",
            self.name,
            self.kind.label(),
            self.snapshot_id,
            if self.has_manifest {
                "present"
            } else {
                "absent"
            },
            if self.is_real_dir {
                "real directory"
            } else {
                "not a real directory -- refused"
            }
        ) + &match self.checkpoint_files {
            Some(files) => format!("; resumable: {files} file(s) checkpointed"),
            None => String::new(),
        }
    }
}

/// Snapshot ids this crate mints are `YYYYMMDD-HHMMSS[-n]`;
/// imported ids come from bundle manifests and are already
/// validated there. Accept the conservative charset both
/// share; anything else (path separators, `..`, control or
/// invisible characters, over-long names) is not a partial
/// this module will name or delete.
fn well_formed_partial_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !id.starts_with('.')
}

fn parse_partial_name(name: &str) -> Option<(PartialKind, String)> {
    let rest = name.strip_prefix(".partial-")?;
    if let Some(id) = rest.strip_prefix("import-") {
        well_formed_partial_id(id).then(|| (PartialKind::BundleImport, id.to_string()))
    } else {
        well_formed_partial_id(rest).then(|| (PartialKind::Backup, rest.to_string()))
    }
}

fn modified_unix_of(dir: &std::path::Path) -> Option<u64> {
    fs::symlink_metadata(dir)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Every `.partial-` entry under the job's `snapshots/`,
/// sorted by name. Malformed partial names are included with
/// their raw suffix as the id only when they parse; a
/// `.partial-` entry whose suffix is not a well-formed id is
/// still listed (kind Backup, empty snapshot id,
/// `is_real_dir` as found) so it is visible -- but
/// [`discard_partial_snapshots`] refuses it by name.
pub fn list_partial_snapshots(job: &BackupJob) -> Vec<PartialSnapshot> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(job.snapshots_dir()) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".partial-") {
            continue;
        }
        let dir = entry.path();
        let is_real_dir = fs::symlink_metadata(&dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        let (kind, snapshot_id) =
            parse_partial_name(&name).unwrap_or((PartialKind::Backup, String::new()));
        out.push(PartialSnapshot {
            has_manifest: is_real_dir
                && fs::symlink_metadata(dir.join(MANIFEST_NAME))
                    .map(|m| m.is_file() && !m.file_type().is_symlink())
                    .unwrap_or(false),
            checkpoint_files: if is_real_dir {
                crate::resume::load_checkpoint(&dir).map(|c| c.files.len())
            } else {
                None
            },
            modified_unix: modified_unix_of(&dir),
            name,
            snapshot_id,
            kind,
            dir,
            is_real_dir,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Outcome of [`discard_partial_snapshots`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscardPartialReport {
    /// Partial directory names removed.
    pub discarded: Vec<String>,
    /// `name: reason` for every partial left in place.
    pub refused: Vec<String>,
}

impl DiscardPartialReport {
    pub fn summary(&self) -> String {
        format!(
            "{} partial snapshot(s) discarded, {} refused; re-run the backup to resume (ingested chunks are reused)",
            self.discarded.len(),
            self.refused.len()
        )
    }
}

/// Discard interrupted partial snapshots for a job, under the
/// per-job lock. Only real directories directly under
/// `snapshots/` with well-formed partial names are removed;
/// symlinks, files and malformed names are refused and
/// reported. `min_age_secs` (against the directory mtime at
/// `now_unix`) keeps a just-interrupted run from being
/// discarded by accident; a partial whose age cannot be
/// proven (unreadable/future mtime) is refused while a
/// minimum age is set. Chunks already ingested stay in the
/// store for the resuming backup; nothing else is deleted.
pub fn discard_partial_snapshots(
    job: &BackupJob,
    now_unix: u64,
    min_age_secs: u64,
) -> Result<DiscardPartialReport> {
    let _job_lock = JobLock::acquire_for_job(job, "discard-partial")?;
    let mut report = DiscardPartialReport::default();
    for partial in list_partial_snapshots(job) {
        let refuse = |report: &mut DiscardPartialReport, reason: &str| {
            report.refused.push(format!("{}: {reason}", partial.name));
        };
        if partial.snapshot_id.is_empty() {
            refuse(&mut report, "malformed partial name; inspect by hand");
            continue;
        }
        if partial.dir.parent() != Some(job.snapshots_dir().as_path()) {
            refuse(&mut report, "not directly under snapshots/");
            continue;
        }
        if !partial.is_real_dir {
            refuse(
                &mut report,
                "not a real directory (symlink or file); never followed or deleted",
            );
            continue;
        }
        if min_age_secs > 0 {
            match partial.modified_unix {
                Some(mtime) if now_unix >= mtime && now_unix - mtime >= min_age_secs => {}
                Some(_) => {
                    refuse(&mut report, "younger than the minimum discard age");
                    continue;
                }
                None => {
                    refuse(
                        &mut report,
                        "age cannot be proven (unreadable mtime) while a minimum age is set",
                    );
                    continue;
                }
            }
        }
        // Re-check immediately before removal: what was a real
        // directory at listing must still be one now.
        if fs::symlink_metadata(&partial.dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            refuse(&mut report, "changed since listing; re-check");
            continue;
        }
        fs::remove_dir_all(&partial.dir)?;
        report.discarded.push(partial.name.clone());
    }
    if !report.discarded.is_empty() {
        append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::Pruned,
                snapshot_id: report.discarded.join(","),
                files: report.discarded.len(),
                bytes: 0,
                message: "discarded interrupted partial snapshot(s); re-run backup to resume"
                    .into(),
            },
        )?;
    }
    Ok(report)
}

/// Whole-catalog consistency for one job as it lies on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogReport {
    /// Complete, parseable snapshots listing found.
    pub snapshots: usize,
    /// Parent-chain analysis over those snapshots.
    pub chain: ChainReport,
    /// `.partial-` directory names (interrupted runs).
    pub partials: Vec<String>,
    /// Snapshot directories whose manifest is missing or
    /// unparseable -- invisible to listing, named here.
    pub unparseable: Vec<String>,
    /// Entries under `snapshots/` that are symlinks or
    /// non-directories -- never listed, pruned or restored
    /// from, named here.
    pub not_directories: Vec<String>,
}

impl CatalogReport {
    /// Sound catalog: chain has no issues and nothing under
    /// `snapshots/` is unparseable or not a directory.
    /// Partials do not make the catalog unsound (the complete
    /// snapshots still form their chain), but they block GC
    /// and are reported separately via [`Self::has_partials`].
    pub fn is_sound(&self) -> bool {
        self.chain.is_sound() && self.unparseable.is_empty() && self.not_directories.is_empty()
    }

    pub fn has_partials(&self) -> bool {
        !self.partials.is_empty()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} snapshot(s), chain {} issue(s)/{} warning(s), {} partial(s), {} unparseable, {} not-directories; catalog {}",
            self.snapshots,
            self.chain.issues.len(),
            self.chain.warnings.len(),
            self.partials.len(),
            self.unparseable.len(),
            self.not_directories.len(),
            if self.is_sound() { "sound" } else { "UNSOUND" }
        )
    }
}

/// Catalog consistency for a job: chain analysis plus every
/// entry under `snapshots/` that normal listing skips, named.
/// Read-only; deletes and repairs nothing.
pub fn catalog_consistency(job: &BackupJob) -> CatalogReport {
    let snapshots = list_snapshots(job);
    let chain = analyze_chain(&snapshots, Some(&job.id));
    let listed: std::collections::HashSet<PathBuf> =
        snapshots.iter().map(|s| s.dir.clone()).collect();
    let mut partials = Vec::new();
    let mut unparseable = Vec::new();
    let mut not_directories = Vec::new();
    if let Ok(entries) = fs::read_dir(job.snapshots_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let dir = entry.path();
            if name.starts_with(".partial-") {
                partials.push(name);
                continue;
            }
            match fs::symlink_metadata(&dir) {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                    if !listed.contains(&dir) {
                        unparseable.push(name);
                    }
                }
                _ => not_directories.push(name),
            }
        }
    }
    partials.sort();
    unparseable.sort();
    not_directories.sort();
    CatalogReport {
        snapshots: snapshots.len(),
        chain,
        partials,
        unparseable,
        not_directories,
    }
}

/// Report bound for the CLI/agent partial + catalog surfaces:
/// exact totals are always printed, detail rows stop here.
pub const MAX_CATALOG_REPORT_ROWS: usize = 1_000;

/// Build the minimal job shell the partial/catalog reports
/// need from a job directory alone (the CLI names
/// `<destination>/<job-id>`, not a jobs file). The directory
/// must be a real directory (never a symlink) whose final
/// component is a plausible job id, and `snapshots/` -- when
/// present -- must be a real directory too: a symlinked
/// snapshots tree would let a report (or worse, a discard)
/// act on a tree the operator did not name. Sources,
/// schedule and retention are inert defaults; nothing here
/// runs a backup.
pub fn job_shell_from_dir(job_dir: &std::path::Path) -> Result<BackupJob> {
    let md = fs::symlink_metadata(job_dir).map_err(|e| {
        crate::BackupError::NotFound(format!(
            "job directory {} cannot be read: {e}",
            job_dir.display()
        ))
    })?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(crate::BackupError::Invalid(format!(
            "job directory {} is not a real directory (symlink or file); refusing",
            job_dir.display()
        )));
    }
    let id = job_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if id.is_empty() || crate::slugify(&id) != id {
        return Err(crate::BackupError::Invalid(format!(
            "job directory name {id:?} is not a plain job id slug; refusing"
        )));
    }
    let destination = job_dir.parent().ok_or_else(|| {
        crate::BackupError::Invalid(format!(
            "job directory {} has no parent destination; refusing",
            job_dir.display()
        ))
    })?;
    let snapshots = job_dir.join("snapshots");
    if let Ok(md) = fs::symlink_metadata(&snapshots) {
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(crate::BackupError::Invalid(format!(
                "snapshots path {} is not a real directory (symlink or file); refusing",
                snapshots.display()
            )));
        }
    }
    // The shell carries one deliberately nonexistent source
    // beside the destination so job validation (which the
    // job lock runs) passes, while any attempt to actually
    // back up with the shell fails on the missing source
    // instead of scanning something real. It is disabled and
    // has no excludes/signing custody.
    let no_source = destination
        .parent()
        .map(|p| p.join(format!(".crabby-backup-shell-no-source-{id}")))
        .unwrap_or_else(|| PathBuf::from(format!(".crabby-backup-shell-no-source-{id}")));
    let mut job = BackupJob::new(id.clone(), vec![no_source], destination.to_path_buf());
    job.id = id;
    job.enabled = false;
    job.excludes.clear();
    Ok(job)
}

/// Escape a hostile on-disk name for one report line:
/// control characters (including newlines that would forge
/// extra report rows) and over-long names never reach the
/// terminal or an agent verbatim.
fn report_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if out.len() >= 200 {
            out.push_str("...");
            break;
        }
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn bounded_rows<T>(
    lines: &mut Vec<String>,
    rows: &[T],
    label: &str,
    mut render: impl FnMut(&T) -> String,
) {
    for row in rows.iter().take(MAX_CATALOG_REPORT_ROWS) {
        lines.push(render(row));
    }
    if rows.len() > MAX_CATALOG_REPORT_ROWS {
        lines.push(format!(
            "... and {} more {label} ({} total; bound {MAX_CATALOG_REPORT_ROWS})",
            rows.len() - MAX_CATALOG_REPORT_ROWS,
            rows.len()
        ));
    }
}

/// Bounded partial-snapshot report lines for a job (exact
/// total first). Read-only.
pub fn partial_report_lines(job: &BackupJob) -> Vec<String> {
    let partials = list_partial_snapshots(job);
    let mut lines = vec![format!(
        "job {}: {} partial snapshot(s) under {}",
        report_name(&job.id),
        partials.len(),
        job.snapshots_dir().display()
    )];
    if partials.is_empty() {
        lines.push("no interrupted backup or bundle-import partials".into());
        return lines;
    }
    bounded_rows(&mut lines, &partials, "partial(s)", |p| {
        let mut line = format!("partial {}", report_name(&p.summary()));
        if let Some(mtime) = p.modified_unix {
            line += &format!("; modified unix {mtime}");
        }
        line
    });
    lines.push(
        "a checkpointed backup partial is adopted and completed by the next run; \
         --discard-partials removes partials explicitly (chunks stay in the store)"
            .into(),
    );
    lines
}

/// Bounded catalog-consistency report lines for a job: chain
/// issues/warnings named, partials, unparseable dirs and
/// non-directory entries named, exact totals first.
/// Read-only; deletes and repairs nothing.
pub fn catalog_report_lines(job: &BackupJob) -> Vec<String> {
    let report = catalog_consistency(job);
    let mut lines = vec![format!(
        "job {}: {}",
        report_name(&job.id),
        report.summary()
    )];
    bounded_rows(&mut lines, &report.chain.issues, "chain issue(s)", |i| {
        format!(
            "chain issue {}: {} ({})",
            report_name(&i.snapshot_id),
            i.kind.label(),
            report_name(&i.detail)
        )
    });
    bounded_rows(
        &mut lines,
        &report.chain.warnings,
        "chain warning(s)",
        |i| {
            format!(
                "chain warning {}: {} ({})",
                report_name(&i.snapshot_id),
                i.kind.label(),
                report_name(&i.detail)
            )
        },
    );
    bounded_rows(&mut lines, &report.partials, "partial(s)", |n| {
        format!("partial {}", report_name(n))
    });
    bounded_rows(&mut lines, &report.unparseable, "unparseable dir(s)", |n| {
        format!(
            "unparseable snapshot directory {} (manifest missing or unreadable; invisible to listing, never pruned or restored from)",
            report_name(n)
        )
    });
    bounded_rows(
        &mut lines,
        &report.not_directories,
        "non-directory entr(ies)",
        |n| {
            format!(
            "not a directory {} (symlink or file under snapshots/; never listed, pruned or restored from)",
            report_name(n)
        )
        },
    );
    if report.is_sound() && !report.has_partials() {
        lines.push("catalog sound; nothing to discard or repair".into());
    }
    lines
}

/// Discard report lines (bounded, sanitized) for a finished
/// [`discard_partial_snapshots`] run.
pub fn discard_report_lines(report: &DiscardPartialReport) -> Vec<String> {
    let mut lines = vec![report.summary()];
    bounded_rows(&mut lines, &report.discarded, "discarded partial(s)", |n| {
        format!("discarded {}", report_name(n))
    });
    bounded_rows(&mut lines, &report.refused, "refused partial(s)", |n| {
        format!("refused {}", report_name(n))
    });
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        apply_retention, execute_restore, plan_restore, run_backup, verify_snapshot,
        ConflictPolicy, RestoreActionKind, Retention,
    };
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-retention-integrity-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(tag: &str) -> (TempDir, BackupJob, PathBuf) {
        let dir = TempDir::new(tag);
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src.clone()], dir.path().join("dest"));
        (dir, job, src)
    }

    #[test]
    fn partials_listed_discarded_and_backup_resumes_reusing_chunks() {
        let (_dir, job, src) = fixture("partial");
        let first = run_backup(&job, 1_700_000_000).unwrap();
        // Simulate a crashed second run: partial with a
        // half-written manifest, plus a crashed import.
        let partial = job.snapshots_dir().join(".partial-20231114-221320");
        fs::create_dir_all(partial.join("files")).unwrap();
        fs::write(partial.join(MANIFEST_NAME), "half-written").unwrap();
        let import = job.snapshots_dir().join(".partial-import-20231115-000000");
        fs::create_dir_all(&import).unwrap();
        // Malformed and symlinked partials must be refused.
        let malformed = job.snapshots_dir().join(".partial-..");
        fs::create_dir_all(&malformed).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            &first.snapshot_dir,
            job.snapshots_dir().join(".partial-20231116-000000"),
        )
        .unwrap();

        let listed = list_partial_snapshots(&job);
        assert_eq!(listed.len(), if cfg!(unix) { 4 } else { 3 });
        let backup_partial = listed
            .iter()
            .find(|p| p.name == ".partial-20231114-221320")
            .unwrap();
        assert_eq!(backup_partial.kind, PartialKind::Backup);
        assert!(backup_partial.has_manifest && backup_partial.is_real_dir);
        // Partials never list as snapshots or break the chain.
        assert_eq!(list_snapshots(&job).len(), 1);
        let catalog = catalog_consistency(&job);
        assert!(catalog.is_sound(), "{}", catalog.summary());
        assert!(catalog.has_partials());

        // Age gate: a just-created partial is too young.
        let now = crate::now_unix();
        let report = discard_partial_snapshots(&job, now, 3600).unwrap();
        assert!(report.discarded.is_empty(), "{report:?}");
        assert!(partial.exists());

        let report = discard_partial_snapshots(&job, now, 0).unwrap();
        assert_eq!(report.discarded.len(), 2, "{report:?}");
        assert!(!partial.exists() && !import.exists());
        assert!(malformed.exists(), "malformed partial refused");
        #[cfg(unix)]
        assert!(
            job.snapshots_dir()
                .join(".partial-20231116-000000")
                .exists(),
            "symlinked partial refused, target untouched"
        );
        assert!(first.snapshot_dir.exists());

        // Resume: unchanged source reuses ingested chunks.
        let _ = src;
        let second = run_backup(&job, 1_700_003_600).unwrap();
        assert_eq!(second.new_chunks, 0, "resume reuses the chunk store");
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());
    }

    #[test]
    fn catalog_after_prefix_prune_is_sound_with_parent_warning() {
        let (_dir, mut job, src) = fixture("prune-catalog");
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        for i in 0..4u64 {
            fs::write(src.join("a.txt"), format!("version {i}")).unwrap();
            run_backup(&job, 1_700_000_000 + i * 86_400).unwrap();
        }
        assert_eq!(list_snapshots(&job).len(), 4);
        let removed = apply_retention(&job, 1_700_000_000 + 4 * 86_400).unwrap();
        assert_eq!(removed.len(), 3);
        let catalog = catalog_consistency(&job);
        assert_eq!(catalog.snapshots, 1);
        assert!(catalog.is_sound(), "{}", catalog.summary());
        // Oldest remaining parent was pruned: warning, not issue.
        assert_eq!(catalog.chain.warnings.len(), 1);
        assert!(catalog.chain.issues.is_empty());
        // Remaining snapshot still verifies end to end.
        let remaining = list_snapshots(&job);
        assert!(verify_snapshot(&remaining[0].dir).unwrap().is_healthy());
    }

    #[test]
    fn catalog_names_unparseable_and_symlinked_entries() {
        let (_dir, job, _src) = fixture("catalog-hostile");
        run_backup(&job, 1_700_000_000).unwrap();
        let bogus = job.snapshots_dir().join("20990101-000000");
        fs::create_dir_all(&bogus).unwrap();
        fs::write(bogus.join(MANIFEST_NAME), "not a manifest").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            job.snapshots_dir().join("20990101-000000"),
            job.snapshots_dir().join("20990102-000000"),
        )
        .unwrap();
        let catalog = catalog_consistency(&job);
        assert!(!catalog.is_sound());
        assert_eq!(catalog.unparseable, vec!["20990101-000000".to_string()]);
        #[cfg(unix)]
        assert_eq!(catalog.not_directories, vec!["20990102-000000".to_string()]);
        // Retention must not delete the unparseable directory:
        // only parseable, consistent snapshots are candidates.
        let removed = apply_retention(&job, 1_800_000_000).unwrap();
        assert!(removed.is_empty(), "{removed:?}");
        assert!(bogus.exists());
    }

    #[test]
    fn simple_retention_scrambled_and_future_input() {
        let retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        // Scrambled order + future entries: keep-last must
        // protect the real newest, future kept separately.
        let snaps = vec![
            ("newest".to_string(), 1_000),
            ("future".to_string(), 9_999),
            ("old".to_string(), 100),
            ("".to_string(), 50),
            ("mid".to_string(), 500),
        ];
        assert_eq!(
            retention.prune_candidates(&snaps, 2_000),
            vec!["old".to_string(), "mid".to_string()]
        );
    }

    #[test]
    fn restore_non_empty_target_conflict_rules() {
        let (dir, job, src) = fixture("restore-conflicts");
        fs::write(src.join("a.txt"), "snapshot a").unwrap();
        fs::write(src.join("a.txt.restored"), "snapshot sibling").unwrap();
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub").join("b.txt"), "snapshot b").unwrap();
        let report = run_backup(&job, 1_700_000_000).unwrap();
        // Manifest rel paths carry the source-root prefix.
        let rel_a = report
            .manifest
            .files
            .iter()
            .find(|f| f.rel_path.ends_with("a.txt") && !f.rel_path.ends_with(".restored"))
            .unwrap()
            .rel_path
            .clone();
        let rel_sibling = format!("{rel_a}.restored");
        let rel_b = report
            .manifest
            .files
            .iter()
            .find(|f| f.rel_path.ends_with("sub/b.txt"))
            .unwrap()
            .rel_path
            .clone();
        let rel_sub = rel_b.strip_suffix("/b.txt").unwrap().to_string();

        // Directory where a file belongs + file where a
        // directory ancestor belongs: named Fail in the plan
        // under Overwrite, Skip under SkipExisting, Rename
        // under KeepBoth -- and the rename must not land on
        // the manifest's own a.txt.restored.
        let target = dir.path().join("target");
        fs::create_dir_all(target.join(&rel_a)).unwrap();
        fs::write(target.join(&rel_a).join("keep.me"), "mine").unwrap();
        fs::write(target.join(&rel_sub), "blocking file").unwrap();

        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let kind = |rel: &str| {
            plan.actions
                .iter()
                .find(|a| a.rel_path == rel)
                .unwrap()
                .kind
        };
        assert_eq!(kind(&rel_a), RestoreActionKind::Fail);
        assert_eq!(kind(&rel_b), RestoreActionKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::read_to_string(target.join(&rel_a).join("keep.me")).unwrap(),
            "mine",
            "failed restore deletes nothing"
        );

        let plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::SkipExisting).unwrap();
        assert_eq!(
            plan.actions
                .iter()
                .find(|a| a.rel_path == rel_a)
                .unwrap()
                .kind,
            RestoreActionKind::Skip
        );

        // KeepBoth: a.txt renames past the reserved sibling.
        fs::remove_file(target.join(&rel_sub)).unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::KeepBoth).unwrap();
        let renamed = plan.actions.iter().find(|a| a.rel_path == rel_a).unwrap();
        assert_eq!(renamed.kind, RestoreActionKind::Rename);
        assert_eq!(
            renamed.destination.file_name().unwrap().to_string_lossy(),
            "a.txt.restored-2",
            "rename must not clobber the snapshot's own a.txt.restored"
        );
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.renamed, 1);
        assert_eq!(
            fs::read_to_string(target.join(&rel_sibling)).unwrap(),
            "snapshot sibling"
        );
        assert_eq!(
            fs::read_to_string(target.join(format!("{rel_sibling}-2"))).unwrap(),
            "snapshot a"
        );
        assert_eq!(
            fs::read_to_string(target.join(&rel_a).join("keep.me")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn corrupt_or_missing_chunk_refuses_restore_before_any_write() {
        let (dir, job, src) = fixture("chunk-fail-closed");
        // Two files; corrupt one's chunk same-size (presence
        // check would pass) and delete the other's chunk.
        fs::write(src.join("a.txt"), "alpha-content").unwrap();
        fs::write(src.join("z.txt"), "zulu-content!").unwrap();
        let report = run_backup(&job, 1_700_000_000).unwrap();
        let store = job.chunk_store_dir();
        let chunk_path = |rel: &str| {
            let f = report
                .manifest
                .files
                .iter()
                .find(|f| f.rel_path.ends_with(rel))
                .unwrap();
            crate::chunk_path(&store, &f.chunks[0].sha256_hex).unwrap()
        };
        let a_chunk = chunk_path("a.txt");
        let mut bytes = fs::read(&a_chunk).unwrap();
        // Flip a byte keeping the exact stored length.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&a_chunk, &bytes).unwrap();
        fs::remove_file(chunk_path("z.txt")).unwrap();

        // Verify names both damages exactly.
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(!verify.is_healthy());
        assert_eq!(verify.corrupt_chunks.len(), 1, "{verify:?}");
        assert_eq!(verify.missing_chunks.len(), 1, "{verify:?}");

        // Restore refuses in preflight: no partial tree.
        let target = dir.path().join("target");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let err = execute_restore(&plan).unwrap_err();
        assert!(
            err.to_string().contains("corrupt") || err.to_string().contains("missing"),
            "{err}"
        );
        assert!(
            !target.join("src/a.txt").exists() && !target.join("src/z.txt").exists(),
            "no file lands when a chunk is corrupt/missing"
        );
    }

    #[test]
    fn prune_refuses_duplicate_id_catalog() {
        let (_dir, mut job, src) = fixture("dup-prune");
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let old = run_backup(&job, 1_700_000_000).unwrap();
        fs::write(src.join("a.txt"), "newer").unwrap();
        run_backup(&job, 1_700_086_400).unwrap();
        // Duplicate the old snapshot directory under another
        // name: same manifest id, directory mismatch.
        let copy = job.snapshots_dir().join("copy-of-old");
        fs::create_dir_all(copy.join("files")).unwrap();
        fs::copy(
            old.snapshot_dir.join(MANIFEST_NAME),
            copy.join(MANIFEST_NAME),
        )
        .unwrap();
        let catalog = catalog_consistency(&job);
        assert!(!catalog.is_sound(), "{}", catalog.summary());
        let removed = apply_retention(&job, 1_700_172_800).unwrap();
        assert!(
            removed.is_empty(),
            "duplicate-id candidate must not be pruned: {removed:?}"
        );
        assert!(old.snapshot_dir.exists() && copy.exists());
    }
    #[test]
    fn job_shell_and_report_lines_name_hostile_entries() {
        let (_dir, job, _src) = fixture("shell");
        run_backup(&job, 1_700_000_000).unwrap();
        let shell = job_shell_from_dir(&job.job_dir()).unwrap();
        assert_eq!(shell.id, job.id);
        assert_eq!(shell.snapshots_dir(), job.snapshots_dir());
        // Hostile entries: partial with a newline in its name,
        // an unparseable snapshot dir, a stray file.
        fs::create_dir_all(job.snapshots_dir().join(".partial-bad\nname")).unwrap();
        fs::create_dir_all(job.snapshots_dir().join("20231115-000000")).unwrap();
        fs::write(job.snapshots_dir().join("stray.txt"), "x").unwrap();
        let partials = partial_report_lines(&shell);
        assert!(
            partials[0].contains("1 partial snapshot(s)"),
            "{partials:?}"
        );
        assert!(
            partials.iter().all(|l| !l.contains('\n')),
            "report lines must not carry raw newlines: {partials:?}"
        );
        assert!(
            partials.iter().any(|l| l.contains("\\u{a}")),
            "{partials:?}"
        );
        let catalog = catalog_report_lines(&shell);
        assert!(catalog[0].contains("UNSOUND"), "{catalog:?}");
        assert!(
            catalog
                .iter()
                .any(|l| l.contains("unparseable snapshot directory 20231115-000000")),
            "{catalog:?}"
        );
        assert!(
            catalog
                .iter()
                .any(|l| l.contains("not a directory stray.txt")),
            "{catalog:?}"
        );
        // Discard refuses the malformed partial by name and
        // removes nothing else.
        let report = discard_partial_snapshots(&shell, 1_700_100_000, 0).unwrap();
        assert!(report.discarded.is_empty());
        assert_eq!(report.refused.len(), 1);
        let lines = discard_report_lines(&report);
        assert!(lines.iter().all(|l| !l.contains('\n')), "{lines:?}");
        assert!(job.snapshots_dir().join("stray.txt").exists());
    }

    #[test]
    fn job_shell_refuses_symlinks_and_bad_names() {
        let (dir, job, _src) = fixture("shell-refuse");
        run_backup(&job, 1_700_000_000).unwrap();
        assert!(job_shell_from_dir(&dir.path().join("missing")).is_err());
        assert!(job_shell_from_dir(&job.snapshots_dir().join("..").join("..")).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("linked-job");
            std::os::unix::fs::symlink(job.job_dir(), &link).unwrap();
            assert!(
                job_shell_from_dir(&link).is_err(),
                "symlinked job dir refused"
            );
            // Symlinked snapshots/ inside a real job dir.
            let fake = dir.path().join("fakejob");
            fs::create_dir_all(&fake).unwrap();
            std::os::unix::fs::symlink(job.snapshots_dir(), fake.join("snapshots")).unwrap();
            assert!(
                job_shell_from_dir(&fake).is_err(),
                "symlinked snapshots refused"
            );
            // A job dir whose snapshots/ is a plain file.
            let fake2 = dir.path().join("fakejob2");
            fs::create_dir_all(&fake2).unwrap();
            fs::write(fake2.join("snapshots"), "x").unwrap();
            assert!(job_shell_from_dir(&fake2).is_err());
        }
        // No snapshots/ at all is a valid empty catalog.
        let empty = dir.path().join("emptyjob");
        fs::create_dir_all(&empty).unwrap();
        let shell = job_shell_from_dir(&empty).unwrap();
        assert!(partial_report_lines(&shell)[0].contains("0 partial"));
        assert!(catalog_report_lines(&shell)
            .iter()
            .any(|l| l.contains("catalog sound")));
    }

    #[test]
    fn report_rows_are_bounded_with_exact_totals() {
        let (_dir, job, _src) = fixture("bounded");
        run_backup(&job, 1_700_000_000).unwrap();
        for n in 0..(MAX_CATALOG_REPORT_ROWS + 5) {
            fs::create_dir_all(
                job.snapshots_dir()
                    .join(format!(".partial-20231114-{n:06}")),
            )
            .unwrap();
        }
        let lines = partial_report_lines(&job);
        assert!(lines[0].contains(&format!("{} partial", MAX_CATALOG_REPORT_ROWS + 5)));
        assert_eq!(lines.len(), MAX_CATALOG_REPORT_ROWS + 3);
        assert!(lines.iter().any(|l| l.contains("and 5 more partial(s)")));
    }
}
