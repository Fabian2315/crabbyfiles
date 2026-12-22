//! Cross-snapshot integrity: parent-chain analysis and repair
//! planning.
//!
//! [`verify_snapshot`] proves one snapshot matches its own manifest.
//! This module answers the two questions that leaves open:
//!
//! 1. Does the *set* of snapshots form the chain the manifests claim?
//!    ([`analyze_chain`] / [`verify_chain`]) — duplicate ids, a
//!    manifest whose job or directory disagrees with where it lives,
//!    parents that are missing, self-referential, younger than their
//!    child, or not the previous snapshot, and the same content hash
//!    recorded with two different sizes (impossible for real SHA-256
//!    content, so at least one manifest is wrong).
//! 2. When a snapshot is damaged, can it be repaired from its
//!    siblings? ([`plan_repair`]) — for every missing/corrupt file,
//!    find the newest other snapshot holding the same path with the
//!    same hash, and *re-hash the donor file* before proposing it.
//!    A donor whose bytes no longer match its own manifest is never
//!    proposed. Files with no verified donor are reported
//!    unrecoverable, not papered over.
//!
//! Leap-16 added [`execute_repair`]: plan-first, lock-held,
//! fresh-plan intersection only, donor bytes re-hashed at copy
//! time, atomic writes, chunk-store healing for chunked files,
//! post-repair verify in the report. Unlisted (`extra`) files
//! are reported and never deleted.
//!
//! Honest limit, same as the crate docs: manifests are unsigned. A
//! writer who can rewrite a file *and* every manifest that lists it
//! defeats local checks. This catches bit-rot, partial copies,
//! interrupted prunes and single-file tampering — the failures that
//! actually happen to local backups.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crate::dedup;
use crate::{
    create_unique_temp, ensure_real_dir, ensure_rel_dirs, hash_file, invalid, list_snapshots,
    rename_replace, verify_snapshot, BackupJob, ChunkRef, Result, SnapshotInfo, SymlinkEntry,
};

// ---------------------------------------------------------------- chain

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainIssueKind {
    /// Two snapshot directories claim the same snapshot id.
    DuplicateId,
    /// Manifest job id differs from the job being checked.
    WrongJob,
    /// Directory name differs from the manifest's snapshot id.
    DirNameMismatch,
    /// Parent id is not among the snapshots present. A warning for
    /// the oldest snapshot (retention prunes a prefix, so its parent
    /// legitimately being gone is expected); an issue anywhere else.
    ParentMissing,
    /// Parent is the snapshot itself.
    ParentIsSelf,
    /// Parent exists but is not the immediately preceding snapshot:
    /// an intermediate snapshot was removed out of band (retention
    /// only ever prunes a prefix, so it cannot explain a gap).
    ParentNotPrevious,
    /// Parent was created at or after its child.
    ParentNotOlder,
    /// A non-oldest snapshot records no parent at all.
    NoParent,
    /// Same SHA-256 recorded with two different sizes.
    HashSizeConflict,
    /// Child's recorded parent-manifest digest does not match the
    /// parent manifest now on disk: the parent was rewritten or
    /// an older snapshot was spliced/rolled back into its place.
    ParentDigestMismatch,
    /// Parent exists but the child recorded no parent digest
    /// (legacy manifest predating the digest chain).
    ParentDigestMissing,
}

impl ChainIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            ChainIssueKind::DuplicateId => "duplicate snapshot id",
            ChainIssueKind::WrongJob => "manifest belongs to another job",
            ChainIssueKind::DirNameMismatch => "directory name != manifest snapshot id",
            ChainIssueKind::ParentMissing => "parent snapshot missing",
            ChainIssueKind::ParentIsSelf => "snapshot is its own parent",
            ChainIssueKind::ParentNotPrevious => "parent is not the previous snapshot",
            ChainIssueKind::ParentNotOlder => "parent not older than child",
            ChainIssueKind::NoParent => "no parent recorded",
            ChainIssueKind::HashSizeConflict => "same hash, different sizes",
            ChainIssueKind::ParentDigestMismatch => "parent manifest digest mismatch",
            ChainIssueKind::ParentDigestMissing => "parent manifest digest not recorded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainIssue {
    pub snapshot_id: String,
    pub kind: ChainIssueKind,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainReport {
    pub snapshots: usize,
    /// Problems that mean the chain cannot be trusted as recorded.
    pub issues: Vec<ChainIssue>,
    /// Explainable anomalies (e.g. a pruned parent of the oldest
    /// remaining snapshot). Surfaced, never hidden, not fatal.
    pub warnings: Vec<ChainIssue>,
    /// Sum of manifest file sizes across all snapshots.
    pub logical_bytes: u64,
    /// Sum over distinct content hashes (first size seen per hash).
    /// Content-level accounting at whole-file granularity: what
    /// deduplication saves at minimum (chunk-level sharing saves
    /// more), not measured disk usage.
    pub unique_content_bytes: u64,
    pub distinct_contents: usize,
}

impl ChainReport {
    pub fn is_sound(&self) -> bool {
        self.issues.is_empty()
    }
    /// Bytes that exist in more than one snapshot (logical - unique).
    pub fn duplicated_bytes(&self) -> u64 {
        self.logical_bytes.saturating_sub(self.unique_content_bytes)
    }
    pub fn summary(&self) -> String {
        format!(
            "{} snapshots, {} issue(s), {} warning(s), {} logical / {} unique content",
            self.snapshots,
            self.issues.len(),
            self.warnings.len(),
            crate::human_bytes(self.logical_bytes),
            crate::human_bytes(self.unique_content_bytes),
        )
    }
}

/// Pure chain analysis over snapshots in oldest-first order (the
/// order [`list_snapshots`] returns). `expected_job_id` is checked
/// against every manifest when given.
pub fn analyze_chain(snapshots: &[SnapshotInfo], expected_job_id: Option<&str>) -> ChainReport {
    let mut report = ChainReport {
        snapshots: snapshots.len(),
        ..Default::default()
    };
    let issue = |report: &mut ChainReport, id: &str, kind, detail: String| {
        report.issues.push(ChainIssue {
            snapshot_id: id.to_string(),
            kind,
            detail,
        });
    };

    // id -> index (first occurrence wins; later ones are duplicates)
    let mut by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, snap) in snapshots.iter().enumerate() {
        if by_id.insert(snap.id.as_str(), i).is_some() {
            issue(
                &mut report,
                &snap.id,
                ChainIssueKind::DuplicateId,
                format!("snapshot id {:?} appears more than once", snap.id),
            );
        }
        if let Some(job) = expected_job_id {
            if snap.manifest.job_id != job {
                issue(
                    &mut report,
                    &snap.id,
                    ChainIssueKind::WrongJob,
                    format!("manifest job {:?}, expected {job:?}", snap.manifest.job_id),
                );
            }
        }
        if let Some(dir_name) = snap.dir.file_name().map(|n| n.to_string_lossy()) {
            if dir_name != snap.manifest.snapshot_id {
                issue(
                    &mut report,
                    &snap.id,
                    ChainIssueKind::DirNameMismatch,
                    format!(
                        "directory {dir_name:?} holds manifest for {:?}",
                        snap.manifest.snapshot_id
                    ),
                );
            }
        }
    }

    for (i, snap) in snapshots.iter().enumerate() {
        match &snap.manifest.parent_id {
            None => {
                if i > 0 {
                    issue(
                        &mut report,
                        &snap.id,
                        ChainIssueKind::NoParent,
                        "only the first snapshot may have no parent".into(),
                    );
                }
            }
            Some(parent) if parent == &snap.id => issue(
                &mut report,
                &snap.id,
                ChainIssueKind::ParentIsSelf,
                "parent_id equals its own snapshot id".into(),
            ),
            Some(parent) => match by_id.get(parent.as_str()) {
                None => {
                    let entry = ChainIssue {
                        snapshot_id: snap.id.clone(),
                        kind: ChainIssueKind::ParentMissing,
                        detail: format!("parent {parent:?} is not present"),
                    };
                    if i == 0 {
                        // Retention prunes a prefix: the oldest
                        // remaining snapshot's parent being gone is
                        // the normal post-prune state.
                        report.warnings.push(entry);
                    } else {
                        report.issues.push(entry);
                    }
                }
                Some(&pi) => {
                    if pi + 1 != i {
                        issue(
                            &mut report,
                            &snap.id,
                            ChainIssueKind::ParentNotPrevious,
                            format!(
                                "parent {parent:?} is {} snapshot(s) away, not the previous one",
                                i.abs_diff(pi)
                            ),
                        );
                    }
                    if snapshots[pi].manifest.created_unix >= snap.manifest.created_unix {
                        issue(
                            &mut report,
                            &snap.id,
                            ChainIssueKind::ParentNotOlder,
                            format!(
                                "parent created {} >= child created {}",
                                snapshots[pi].manifest.created_unix, snap.manifest.created_unix
                            ),
                        );
                    }
                    match &snap.manifest.parent_manifest_sha256 {
                        Some(recorded) => {
                            let actual = snapshots[pi].manifest.digest();
                            if *recorded != actual {
                                issue(
                                    &mut report,
                                    &snap.id,
                                    ChainIssueKind::ParentDigestMismatch,
                                    format!(
                                        "recorded parent digest {}.., parent manifest now hashes {}.. (rewritten or rolled back)",
                                        &recorded[..12.min(recorded.len())],
                                        &actual[..12]
                                    ),
                                );
                            }
                        }
                        None => report.warnings.push(ChainIssue {
                            snapshot_id: snap.id.clone(),
                            kind: ChainIssueKind::ParentDigestMissing,
                            detail: "legacy manifest: no parent digest recorded".into(),
                        }),
                    }
                }
            },
        }
    }

    // Content accounting + hash/size consistency.
    let mut size_by_hash: BTreeMap<&str, u64> = BTreeMap::new();
    for snap in snapshots {
        for f in &snap.manifest.files {
            report.logical_bytes = report.logical_bytes.saturating_add(f.size);
            match size_by_hash.get(f.sha256_hex.as_str()) {
                None => {
                    size_by_hash.insert(f.sha256_hex.as_str(), f.size);
                }
                Some(&known) if known != f.size => issue(
                    &mut report,
                    &snap.id,
                    ChainIssueKind::HashSizeConflict,
                    format!(
                        "{}: hash {} recorded as both {known} and {} bytes",
                        f.rel_path,
                        &f.sha256_hex[..12.min(f.sha256_hex.len())],
                        f.size
                    ),
                ),
                Some(_) => {}
            }
        }
    }
    report.distinct_contents = size_by_hash.len();
    report.unique_content_bytes = size_by_hash
        .values()
        .fold(0u64, |a, v| a.saturating_add(*v));
    report
}

/// Chain analysis for a job's snapshots as they lie on disk.
pub fn verify_chain(job: &BackupJob) -> ChainReport {
    analyze_chain(&list_snapshots(job), Some(&job.id))
}

// ---------------------------------------------------------------- repair plan

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairAction {
    pub rel_path: String,
    pub expected_sha256: String,
    pub size: u64,
    /// Snapshot the verified donor bytes would come from.
    pub donor_snapshot_id: String,
    /// Legacy donor: the plain file path. Chunked donor: the
    /// job's chunk store directory, with `donor_chunks` naming
    /// the verified references to assemble.
    pub donor_path: PathBuf,
    pub donor_chunks: Vec<ChunkRef>,
    /// Where the bytes belong in the damaged snapshot.
    pub target_path: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairPlan {
    pub snapshot_id: String,
    /// Missing/corrupt files with a hash-verified donor, sorted by path.
    pub actions: Vec<RepairAction>,
    /// Missing/corrupt files no sibling can supply verified bytes for.
    pub unrecoverable: Vec<String>,
    /// Unlisted files found in the snapshot. Reported only; a repair
    /// plan never deletes anything.
    pub extra: Vec<String>,
    /// Recorded empty directories missing from `files/`. No donor
    /// bytes are needed: recreating the directory is the repair.
    pub empty_dirs_to_recreate: Vec<String>,
    /// Unlisted directories found in the snapshot. Reported only.
    pub extra_empty_dirs: Vec<String>,
    /// Stored symlinks missing or retargeted under `files/`.
    /// No donor is needed: the manifest record itself is the
    /// repair (recreate the link with exactly this target).
    pub symlinks_to_recreate: Vec<SymlinkEntry>,
}

impl RepairPlan {
    pub fn is_fully_repairable(&self) -> bool {
        self.unrecoverable.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{}: {} file(s) repairable from sibling snapshots, {} unrecoverable, {} unlisted, {} empty director{} to recreate, {} unlisted empty director{}",
            self.snapshot_id,
            self.actions.len(),
            self.unrecoverable.len(),
            self.extra.len(),
            self.empty_dirs_to_recreate.len(),
            if self.empty_dirs_to_recreate.len() == 1 { "y" } else { "ies" },
            self.extra_empty_dirs.len(),
            if self.extra_empty_dirs.len() == 1 { "y" } else { "ies" }
        ) + &format!(", {} symlink(s) to recreate", self.symlinks_to_recreate.len())
    }
}

/// Plan (never perform) repair of one snapshot of `job`.
///
/// Donors are searched newest-first among the job's other snapshots
/// for the same rel-path with the same recorded hash and size, and a
/// donor is only proposed after its bytes are re-hashed and match
/// (legacy plain file re-hashed; chunked donor re-assembled from
/// the store with every chunk verified). That second check matters:
/// chunked siblings share the same store chunks for identical
/// content, so a corrupt/missing chunk damages every chunked
/// snapshot referencing it — exactly the case where a manifest-only
/// donor search would confidently propose rotten bytes. In that
/// case the honest answer is usually `unrecoverable` unless a
/// legacy plain copy survives in an older snapshot.
pub fn plan_repair(job: &BackupJob, snapshot_id: &str) -> Result<RepairPlan> {
    let snapshots = list_snapshots(job);
    let Some(target) = snapshots.iter().find(|s| s.id == snapshot_id) else {
        return invalid(format!("no snapshot {snapshot_id:?} for job {:?}", job.id));
    };
    let verify = verify_snapshot(&target.dir)?;
    let mut damaged: Vec<&str> = verify
        .missing
        .iter()
        .chain(verify.corrupt.iter())
        .map(|s| s.as_str())
        .collect();
    damaged.sort_unstable();
    damaged.dedup();

    let mut plan = RepairPlan {
        snapshot_id: snapshot_id.to_string(),
        extra: verify.extra.clone(),
        empty_dirs_to_recreate: verify.missing_empty_dirs.clone(),
        extra_empty_dirs: verify.extra_empty_dirs.clone(),
        ..Default::default()
    };
    for rel in damaged {
        if let Some(link) = target.manifest.get_link(rel) {
            plan.symlinks_to_recreate.push(link.clone());
            continue;
        }
        let Some(entry) = target.manifest.get(rel) else {
            // Corrupt entry with no manifest record (e.g. unreadable
            // directory): nothing authoritative to repair toward.
            plan.unrecoverable.push(rel.to_string());
            continue;
        };
        let mut donor: Option<RepairAction> = None;
        for sibling in snapshots.iter().rev() {
            if sibling.id == snapshot_id {
                continue;
            }
            let Some(candidate) = sibling.manifest.get(rel) else {
                continue;
            };
            if candidate.sha256_hex != entry.sha256_hex || candidate.size != entry.size {
                continue;
            }
            if candidate.is_chunked() {
                let Some(store) = dedup::store_for_snapshot(&sibling.dir) else {
                    continue;
                };
                match dedup::assemble_chunks(&store, &candidate.chunks, None) {
                    Ok((size, hash)) if size == entry.size && hash == entry.sha256_hex => {
                        donor = Some(RepairAction {
                            rel_path: rel.to_string(),
                            expected_sha256: entry.sha256_hex.clone(),
                            size: entry.size,
                            donor_snapshot_id: sibling.id.clone(),
                            donor_path: store,
                            donor_chunks: candidate.chunks.clone(),
                            target_path: target.dir.join("files").join(rel),
                        });
                        break;
                    }
                    // Manifest agrees but chunks do not: rotten
                    // donor, keep looking at older siblings.
                    _ => continue,
                }
            }
            let donor_path = sibling.dir.join("files").join(rel);
            if fs::symlink_metadata(&donor_path)
                .map(|m| m.file_type().is_symlink() || !m.is_file())
                .unwrap_or(true)
            {
                continue;
            }
            match hash_file(&donor_path) {
                Ok((size, hash)) if size == entry.size && hash == entry.sha256_hex => {
                    donor = Some(RepairAction {
                        rel_path: rel.to_string(),
                        expected_sha256: entry.sha256_hex.clone(),
                        size: entry.size,
                        donor_snapshot_id: sibling.id.clone(),
                        donor_path,
                        donor_chunks: Vec::new(),
                        target_path: target.dir.join("files").join(rel),
                    });
                    break;
                }
                // Manifest agrees but bytes do not: rotten donor,
                // keep looking at older siblings.
                _ => continue,
            }
        }
        match donor {
            Some(action) => plan.actions.push(action),
            None => plan.unrecoverable.push(rel.to_string()),
        }
    }
    Ok(plan)
}

// ---------------------------------------------------------------- repair execute (Leap-16)

/// Outcome of [`execute_repair`]. Counts are what actually
/// happened on disk; `still_unrecoverable` and the post-repair
/// verify are the honest remainder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepairReport {
    pub snapshot_id: String,
    /// Legacy plain files rewritten from verified donor bytes.
    pub files_repaired: usize,
    /// Chunk-store chunks restored (missing or corrupt) from
    /// verified donor bytes; one damaged chunked file can need
    /// several, and restoring a chunk heals every snapshot
    /// referencing it.
    pub chunks_restored: usize,
    pub empty_dirs_recreated: usize,
    pub symlinks_recreated: usize,
    /// Planned actions no longer in the fresh plan (damage
    /// changed since planning): skipped, never forced.
    pub skipped_stale: usize,
    pub still_unrecoverable: Vec<String>,
    /// Verify of the snapshot after repair.
    pub post_ok: usize,
    pub post_checked: usize,
    pub post_missing: Vec<String>,
    pub post_corrupt: Vec<String>,
}

impl RepairReport {
    pub fn is_fully_repaired(&self) -> bool {
        self.still_unrecoverable.is_empty()
            && self.post_missing.is_empty()
            && self.post_corrupt.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{}: repaired {} file(s), restored {} chunk(s), recreated {} empty director{} and {} symlink(s), {} stale action(s) skipped, {} unrecoverable; post-repair verify {}/{} ok",
            self.snapshot_id,
            self.files_repaired,
            self.chunks_restored,
            self.empty_dirs_recreated,
            if self.empty_dirs_recreated == 1 { "y" } else { "ies" },
            self.symlinks_recreated,
            self.skipped_stale,
            self.still_unrecoverable.len(),
            self.post_ok,
            self.post_checked,
        )
    }
}

fn write_atomic_bytes(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    // Parent components below the caller's root (chunk store
    // fanout, snapshot files/) are component-checked by the
    // caller via ensure_real_dir/ensure_rel_dirs before this
    // runs; creating them here with create_dir_all would
    // follow a planted symlink instead. The final component
    // is checked here.
    if fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return invalid(format!(
            "refusing to repair through symlink {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let (tmp, mut f) = create_unique_temp(parent, "crabrepair")?;
    {
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = rename_replace(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Execute a repair plan (Leap-16; planning was Leap-12).
///
/// Safety contract, mirroring GC execute: the per-job lock is
/// held, the plan is recomputed fresh under the lock, and only
/// actions present in *both* the caller's plan and the fresh
/// plan run — a stale or fabricated action is skipped and
/// counted, never forced. Donor bytes are re-hashed at copy
/// time. Legacy files are rewritten atomically (temp + rename,
/// never through a symlink). A damaged *chunked* file is healed
/// by restoring its missing/corrupt chunks into the job chunk
/// store from the verified donor bytes (chunk boundaries are
/// deterministic, so slicing the donor by the target manifest's
/// chunk lengths reproduces exactly the named chunks; each is
/// hash-checked before it lands). Empty directories are
/// recreated; symlinks are recreated on Unix (a blocking
/// regular file is left alone and stays in the post-verify).
/// Unlisted (`extra`) content is never deleted. The snapshot is
/// re-verified afterwards and the report carries that verdict.
pub fn execute_repair(job: &BackupJob, plan: &RepairPlan) -> Result<RepairReport> {
    let _job_lock = crate::lock::JobLock::acquire_for_job(job, "repair-execute")?;
    let fresh = plan_repair(job, &plan.snapshot_id)?;
    let snapshots = list_snapshots(job);
    let target = snapshots
        .iter()
        .find(|s| s.id == plan.snapshot_id)
        .ok_or_else(|| {
            crate::BackupError::Invalid(format!("no snapshot {:?}", plan.snapshot_id))
        })?;
    let mut report = RepairReport {
        snapshot_id: plan.snapshot_id.clone(),
        still_unrecoverable: fresh.unrecoverable.clone(),
        ..Default::default()
    };
    let store = job.chunk_store_dir();
    // The files/ root itself must be real before any legacy
    // rewrite / empty-dir / symlink recreation below it.
    ensure_real_dir(&target.dir.join("files"))?;
    for action in &plan.actions {
        let Some(fresh_action) = fresh.actions.iter().find(|a| {
            a.rel_path == action.rel_path
                && a.expected_sha256 == action.expected_sha256
                && a.size == action.size
        }) else {
            report.skipped_stale += 1;
            continue;
        };
        // Re-verify donor bytes at copy time (TOCTOU guard).
        let bytes: Vec<u8> = if fresh_action.donor_chunks.is_empty() {
            // Bounded by the recorded size: a donor replaced by
            // a huge file must not be read whole before the
            // size/hash check below rejects it.
            let mut buf = Vec::new();
            let read = fs::File::open(&fresh_action.donor_path).and_then(|f| {
                use std::io::Read as _;
                f.take(fresh_action.size.saturating_add(1))
                    .read_to_end(&mut buf)
            });
            match read {
                Ok(_) => buf,
                Err(_) => {
                    report.skipped_stale += 1;
                    continue;
                }
            }
        } else {
            // No with_capacity(size): size is manifest-claimed
            // and a spliced u64::MAX would panic/abort on
            // allocation before any byte is verified. The
            // buffer grows only by verified chunk bytes.
            let mut buf = Vec::new();
            match dedup::assemble_chunks(
                &fresh_action.donor_path,
                &fresh_action.donor_chunks,
                Some(&mut buf),
            ) {
                Ok((size, hash))
                    if size == fresh_action.size && hash == fresh_action.expected_sha256 =>
                {
                    buf
                }
                _ => {
                    report.skipped_stale += 1;
                    continue;
                }
            }
        };
        if bytes.len() as u64 != fresh_action.size
            || crate::hex(&foundation::crypto::sha256(&bytes)) != fresh_action.expected_sha256
        {
            report.skipped_stale += 1;
            continue;
        }
        let entry = target.manifest.get(&fresh_action.rel_path);
        match entry {
            Some(e) if e.is_chunked() => {
                // Heal the store: restore only chunks that are
                // missing/corrupt, each hash-checked by name.
                let mut offset = 0usize;
                let mut restored = 0usize;
                let mut bad = false;
                for chunk in &e.chunks {
                    let Some(end) = offset.checked_add(chunk.len as usize) else {
                        bad = true;
                        break;
                    };
                    let Some(slice) = bytes.get(offset..end) else {
                        bad = true;
                        break;
                    };
                    offset = end;
                    if crate::hex(&foundation::crypto::sha256(slice)) != chunk.sha256_hex {
                        bad = true;
                        break;
                    }
                    let path = dedup::chunk_path(&store, &chunk.sha256_hex)?;
                    // Leap-29: healthy means the plain bytes
                    // decode and hash to the chunk name, plain
                    // or compressed; healing writes through
                    // the compressing store path. A corrupt
                    // file under the name is removed first so
                    // the store path can land the donor bytes
                    // (the donor slice already hash-verified
                    // above; nothing unverified is written).
                    let healthy =
                        dedup::read_chunk_plain(&store, &chunk.sha256_hex, chunk.len).is_some();
                    if !healthy {
                        let fanout = path.parent().expect("chunk path has a fanout parent");
                        if let Some(store_parent) = fanout.parent() {
                            ensure_real_dir(store_parent)?;
                        }
                        ensure_real_dir(fanout)?;
                        if fs::symlink_metadata(&path)
                            .map(|m| m.is_file() && !m.file_type().is_symlink())
                            .unwrap_or(false)
                        {
                            fs::remove_file(&path)?;
                        }
                        dedup::store_chunk_plain(&store, slice, &chunk.sha256_hex)?;
                        restored += 1;
                    }
                }
                if bad || offset != bytes.len() {
                    report.skipped_stale += 1;
                } else {
                    report.chunks_restored += restored;
                    report.files_repaired += 1;
                }
            }
            Some(_) => {
                if let Some((parent_rel, _)) = fresh_action.rel_path.rsplit_once('/') {
                    ensure_rel_dirs(&target.dir.join("files"), parent_rel)?;
                }
                write_atomic_bytes(&fresh_action.target_path, &bytes)?;
                report.files_repaired += 1;
            }
            None => report.skipped_stale += 1,
        }
    }
    for dir in &plan.empty_dirs_to_recreate {
        if !fresh.empty_dirs_to_recreate.contains(dir) {
            report.skipped_stale += 1;
            continue;
        }
        let path = target.dir.join("files").join(dir);
        if fs::symlink_metadata(&path).is_err() {
            // Component-checked: a planted symlink above the
            // missing dir must not redirect its creation.
            ensure_rel_dirs(&target.dir.join("files"), dir)?;
            report.empty_dirs_recreated += 1;
        }
    }
    for link in &plan.symlinks_to_recreate {
        if !fresh
            .symlinks_to_recreate
            .iter()
            .any(|l| l.rel_path == link.rel_path && l.target == link.target)
        {
            report.skipped_stale += 1;
            continue;
        }
        #[cfg(unix)]
        {
            let path = target.dir.join("files").join(&link.rel_path);
            match fs::symlink_metadata(&path) {
                Err(_) => {
                    if let Some((parent_rel, _)) = link.rel_path.rsplit_once('/') {
                        ensure_rel_dirs(&target.dir.join("files"), parent_rel)?;
                    }
                    std::os::unix::fs::symlink(&link.target, &path)?;
                    report.symlinks_recreated += 1;
                }
                Ok(m) if m.file_type().is_symlink() => {
                    // Retargeted link: replace the link itself,
                    // never its target.
                    fs::remove_file(&path)?;
                    std::os::unix::fs::symlink(&link.target, &path)?;
                    report.symlinks_recreated += 1;
                }
                // A real file/dir blocks: leave it; post-verify
                // keeps reporting it.
                Ok(_) => report.skipped_stale += 1,
            }
        }
        #[cfg(not(unix))]
        {
            report.skipped_stale += 1;
        }
    }
    let post = verify_snapshot(&target.dir)?;
    report.post_ok = post.ok;
    report.post_checked = post.checked;
    report.post_missing = post.missing;
    report.post_corrupt = post.corrupt;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_backup, FileEntry, SnapshotManifest, MANIFEST_VERSION};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-integrity-{}-{tag}-{n}",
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

    fn snap(id: &str, created: u64, parent: Option<&str>, files: Vec<FileEntry>) -> SnapshotInfo {
        SnapshotInfo {
            id: id.into(),
            dir: PathBuf::from(format!("/backups/job/snapshots/{id}")),
            manifest: SnapshotManifest {
                version: MANIFEST_VERSION,
                snapshot_id: id.into(),
                job_id: "job".into(),
                job_name: "Job".into(),
                created_unix: created,
                parent_id: parent.map(str::to_string),
                parent_manifest_sha256: None,
                sources: vec!["/src".into()],
                empty_dirs: vec![],
                symlinks: vec![],
                dirs: vec![],
                files,
            },
        }
    }

    fn entry(rel: &str, size: u64, hash_byte: &str) -> FileEntry {
        FileEntry {
            rel_path: rel.into(),
            size,
            modified_unix: 1,
            sha256_hex: hash_byte.repeat(32),
            chunks: Vec::new(),
            mode: None,
            hardlink_of: None,
        }
    }

    #[test]
    fn sound_chain_and_content_accounting() {
        let mut snaps = vec![
            snap("s1", 100, None, vec![entry("0/a", 10, "aa")]),
            snap(
                "s2",
                200,
                Some("s1"),
                vec![entry("0/a", 10, "aa"), entry("0/b", 5, "bb")],
            ),
        ];
        snaps[1].manifest.parent_manifest_sha256 = Some(snaps[0].manifest.digest());
        let r = analyze_chain(&snaps, Some("job"));
        assert!(r.is_sound(), "{:?}", r.issues);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.logical_bytes, 25);
        assert_eq!(r.unique_content_bytes, 15);
        assert_eq!(r.duplicated_bytes(), 10);
        assert_eq!(r.distinct_contents, 2);
    }

    #[test]
    fn pruned_parent_of_oldest_is_warning_not_issue() {
        let mut snaps = vec![
            snap("s2", 200, Some("s1-pruned"), vec![]),
            snap("s3", 300, Some("s2"), vec![]),
        ];
        snaps[1].manifest.parent_manifest_sha256 = Some(snaps[0].manifest.digest());
        let r = analyze_chain(&snaps, Some("job"));
        assert!(r.is_sound(), "{:?}", r.issues);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert_eq!(r.warnings[0].kind, ChainIssueKind::ParentMissing);
    }

    #[test]
    fn chain_detects_gap_self_wrong_job_and_hash_conflict() {
        let mut wrong = snap("s3", 300, Some("s1"), vec![entry("0/a", 99, "aa")]);
        wrong.manifest.job_id = "other".into();
        let snaps = vec![
            snap("s1", 100, None, vec![entry("0/a", 10, "aa")]),
            snap("s2", 200, Some("s2"), vec![]),
            wrong,
        ];
        let r = analyze_chain(&snaps, Some("job"));
        let kinds: Vec<_> = r.issues.iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&ChainIssueKind::ParentIsSelf), "{kinds:?}");
        assert!(
            kinds.contains(&ChainIssueKind::ParentNotPrevious),
            "{kinds:?}"
        );
        assert!(kinds.contains(&ChainIssueKind::WrongJob), "{kinds:?}");
        assert!(
            kinds.contains(&ChainIssueKind::HashSizeConflict),
            "{kinds:?}"
        );
        assert!(!r.is_sound());
    }

    #[test]
    fn manifest_rejects_duplicates_and_bad_hashes() {
        let base = snap("s1", 100, None, vec![entry("0/a", 10, "aa")]).manifest;
        let text = base.to_text();
        assert!(SnapshotManifest::from_text(&text).is_ok());
        // duplicate file record
        let file_line = text.lines().find(|l| l.starts_with("file\t")).unwrap();
        let dup = format!("{text}{file_line}\n");
        assert!(SnapshotManifest::from_text(&dup).is_err());
        // malformed hash
        let bad_hash = text.replace(&"aa".repeat(32), "not-a-hash");
        assert!(SnapshotManifest::from_text(&bad_hash).is_err());
        // duplicate singleton record (spliced manifest)
        let dup_header = format!("{text}created\t999\n");
        assert!(SnapshotManifest::from_text(&dup_header).is_err());
        // uppercase hash is normalized, not rejected
        let upper = text.replace(&"aa".repeat(32), &"AA".repeat(32));
        let parsed = SnapshotManifest::from_text(&upper).unwrap();
        assert_eq!(parsed.files[0].sha256_hex, "aa".repeat(32));
    }

    fn two_snapshot_job() -> (TempDir, BackupJob, String, String) {
        let tmp = TempDir::new("repair");
        let src = tmp.path().join("docs");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), "alpha").unwrap();
        fs::write(src.join("b.txt"), "bravo").unwrap();
        let job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));
        let first = run_backup(&job, 1_765_000_000).unwrap();
        let second = run_backup(&job, 1_765_086_400).unwrap();
        (tmp, job, first.snapshot_id, second.snapshot_id)
    }

    #[test]
    fn verify_flags_unlisted_files() {
        let (_tmp, job, _first, second) = two_snapshot_job();
        let dir = job.snapshots_dir().join(&second);
        fs::create_dir_all(dir.join("files/0-docs")).unwrap();
        fs::write(dir.join("files/0-docs/stowaway.txt"), "not in manifest").unwrap();
        let report = verify_snapshot(&dir).unwrap();
        assert!(!report.is_healthy());
        assert_eq!(report.extra, vec!["0-docs/stowaway.txt".to_string()]);
        assert!(report.missing.is_empty() && report.corrupt.is_empty());
        assert!(
            report.summary().contains("1 unlisted"),
            "{}",
            report.summary()
        );
    }

    #[test]
    fn repair_plan_uses_verified_donor_and_reports_unrecoverable() {
        let (_tmp, job, first, second) = two_snapshot_job();
        let second_dir = job.snapshots_dir().join(&second);
        // A legacy (pre-dedup) snapshot older than both, holding a
        // plain copy of a.txt under files/ and no b.txt.
        let legacy_id = "20200101-000000";
        let legacy_dir = job.snapshots_dir().join(legacy_id);
        fs::create_dir_all(legacy_dir.join("files/0-docs")).unwrap();
        fs::write(legacy_dir.join("files/0-docs/a.txt"), "alpha").unwrap();
        let legacy_manifest = SnapshotManifest {
            version: MANIFEST_VERSION,
            snapshot_id: legacy_id.into(),
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            created_unix: 1_577_836_800,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![FileEntry {
                rel_path: "0-docs/a.txt".into(),
                size: 5,
                modified_unix: 1,
                sha256_hex: crate::hex(&foundation::crypto::sha256(b"alpha")),
                chunks: Vec::new(),
                mode: None,
                hardlink_of: None,
            }],
        };
        fs::write(
            legacy_dir.join(crate::MANIFEST_NAME),
            legacy_manifest.to_text(),
        )
        .unwrap();
        // Damage the chunk store: delete a.txt's chunk, corrupt
        // b.txt's chunk. Chunked siblings share these chunks, so
        // the first snapshot cannot donate either file; only the
        // legacy plain copy can repair a.txt.
        let manifests = crate::list_snapshots(&job);
        let second_manifest = &manifests.iter().find(|s| s.id == second).unwrap().manifest;
        let chunk_path = |rel: &str| {
            dedup::chunk_path(
                &job.chunk_store_dir(),
                &second_manifest.get(rel).unwrap().chunks[0].sha256_hex,
            )
            .unwrap()
        };
        fs::remove_file(chunk_path("0-docs/a.txt")).unwrap();
        fs::write(chunk_path("0-docs/b.txt"), "rotten").unwrap();
        let _ = first;
        let plan = plan_repair(&job, &second).unwrap();
        assert_eq!(plan.actions.len(), 1, "{}", plan.summary());
        assert_eq!(plan.actions[0].rel_path, "0-docs/a.txt");
        assert_eq!(plan.actions[0].donor_snapshot_id, legacy_id);
        assert!(plan.actions[0].donor_chunks.is_empty(), "legacy donor");
        assert_eq!(plan.unrecoverable, vec!["0-docs/b.txt".to_string()]);
        assert!(!plan.is_fully_repairable());
        // Planning wrote nothing: the chunk is still missing.
        assert!(!chunk_path("0-docs/a.txt").exists());
        assert!(!second_dir.join("files/0-docs/a.txt").exists());
        // Unknown snapshot is an error, not an empty plan.
        assert!(plan_repair(&job, "nope").is_err());
    }

    #[test]
    fn verify_chain_on_real_job() {
        let (_tmp, job, _first, _second) = two_snapshot_job();
        let r = verify_chain(&job);
        assert!(r.is_sound(), "{:?}", r.issues);
        assert_eq!(r.snapshots, 2);
        assert!(r.duplicated_bytes() > 0, "unchanged files counted twice");
    }
    #[test]
    fn parent_digest_chain_catches_rewritten_parent_manifest() {
        let (_tmp, job, first, _second) = two_snapshot_job();
        // Sound chain first: child recorded the parent digest.
        assert!(verify_chain(&job).is_sound());
        // Rewrite the parent manifest (bless different bytes by
        // editing a recorded size and its chunk length, keeping
        // the manifest parseable). The child's digest link breaks.
        let manifest_path = job.snapshots_dir().join(&first).join(crate::MANIFEST_NAME);
        let text = fs::read_to_string(&manifest_path).unwrap();
        let tampered = text
            .replacen("\t5\t", "\t6\t", 1)
            .replacen("\t5\n", "\t6\n", 1);
        assert_ne!(text, tampered);
        fs::write(&manifest_path, tampered).unwrap();
        let r = verify_chain(&job);
        assert!(!r.is_sound());
        assert!(
            r.issues
                .iter()
                .any(|i| i.kind == ChainIssueKind::ParentDigestMismatch),
            "{:?}",
            r.issues
        );
    }

    #[test]
    fn execute_repair_heals_chunk_store_from_legacy_donor() {
        let (_tmp, job, first, second) = two_snapshot_job();
        // Legacy plain donor for a.txt only (as in plan test).
        let legacy_id = "20200101-000000";
        let legacy_dir = job.snapshots_dir().join(legacy_id);
        fs::create_dir_all(legacy_dir.join("files/0-docs")).unwrap();
        fs::write(legacy_dir.join("files/0-docs/a.txt"), "alpha").unwrap();
        let legacy_manifest = SnapshotManifest {
            version: MANIFEST_VERSION,
            snapshot_id: legacy_id.into(),
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            created_unix: 1_577_836_800,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![FileEntry {
                rel_path: "0-docs/a.txt".into(),
                size: 5,
                modified_unix: 1,
                sha256_hex: crate::hex(&foundation::crypto::sha256(b"alpha")),
                chunks: Vec::new(),
                mode: None,
                hardlink_of: None,
            }],
        };
        fs::write(
            legacy_dir.join(crate::MANIFEST_NAME),
            legacy_manifest.to_text(),
        )
        .unwrap();
        let manifests = crate::list_snapshots(&job);
        let second_manifest = &manifests.iter().find(|s| s.id == second).unwrap().manifest;
        let a_chunk = dedup::chunk_path(
            &job.chunk_store_dir(),
            &second_manifest.get("0-docs/a.txt").unwrap().chunks[0].sha256_hex,
        )
        .unwrap();
        fs::remove_file(&a_chunk).unwrap();
        // Unlisted stowaway must survive repair untouched.
        let second_dir = job.snapshots_dir().join(&second);
        fs::create_dir_all(second_dir.join("files/0-docs")).unwrap();
        fs::write(second_dir.join("files/0-docs/stowaway.txt"), "keep me").unwrap();

        let plan = plan_repair(&job, &second).unwrap();
        let report = execute_repair(&job, &plan).unwrap();
        assert_eq!(report.files_repaired, 1, "{}", report.summary());
        assert_eq!(report.chunks_restored, 1);
        assert!(report.post_missing.is_empty() && report.post_corrupt.is_empty());
        assert!(report.is_fully_repaired());
        assert_eq!(fs::read(&a_chunk).unwrap(), b"alpha");
        // Healing the shared chunk also heals the first snapshot.
        assert!(verify_snapshot(&job.snapshots_dir().join(&first))
            .unwrap()
            .is_healthy());
        assert_eq!(
            fs::read_to_string(second_dir.join("files/0-docs/stowaway.txt")).unwrap(),
            "keep me"
        );
        // Re-executing the same (now stale) plan repairs nothing.
        let again = execute_repair(&job, &plan).unwrap();
        assert_eq!(again.files_repaired, 0);
        assert_eq!(again.skipped_stale, 1);
    }

    #[test]
    fn execute_repair_refuses_fabricated_action() {
        let (_tmp, job, _first, second) = two_snapshot_job();
        let mut plan = plan_repair(&job, &second).unwrap();
        assert!(plan.actions.is_empty());
        plan.actions.push(RepairAction {
            rel_path: "0-docs/a.txt".into(),
            expected_sha256: crate::hex(&foundation::crypto::sha256(b"alpha")),
            size: 5,
            donor_snapshot_id: "fabricated".into(),
            donor_path: PathBuf::from("/etc/hostname"),
            donor_chunks: Vec::new(),
            target_path: job.snapshots_dir().join(&second).join("files/0-docs/a.txt"),
        });
        let report = execute_repair(&job, &plan).unwrap();
        assert_eq!(report.files_repaired, 0);
        assert_eq!(report.skipped_stale, 1);
    }

    #[test]
    fn hostile_sizes_saturate_instead_of_overflowing() {
        let snaps = vec![snap(
            "s1",
            100,
            None,
            vec![entry("0/a", u64::MAX, "aa"), entry("0/b", u64::MAX, "bb")],
        )];
        let r = analyze_chain(&snaps, Some("job"));
        assert_eq!(r.logical_bytes, u64::MAX);
        assert_eq!(r.unique_content_bytes, u64::MAX);
    }
}
