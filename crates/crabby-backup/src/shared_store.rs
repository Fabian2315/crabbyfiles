//! Cross-job shared chunk-store planner.
//!
//! Dedup today is per job (see `GAPS.md`): two jobs backing up
//! the same content each keep their own copy of every shared
//! chunk in their own `<job-id>/chunks/` store. This module is
//! the pure planner for the missing shared store: given each
//! job's chunk inventory (usually adapted from its snapshot
//! manifests with [`inventory_from_manifests`]), it computes
//! exactly what a single shared content-addressed store would
//! save, which jobs would reclaim what, and the ordered,
//! safety-gated migration steps to get there.
//!
//! Safety discipline, enforced by the plan shape rather than
//! by caller care:
//!
//! * A chunk hash recorded at two different lengths anywhere
//!   is corruption or splicing: the whole plan blocks, naming
//!   the hash. A shared store must never bless it.
//! * Malformed hashes, duplicate/empty job ids and oversized
//!   inventories block instead of planning around them.
//! * Migration copies into the shared store and verifies it
//!   *before* any job is repointed, and per-job copies are
//!   retired last, per job, only after that job's repoint —
//!   there is no step that deletes the only copy of a chunk.
//! * Legacy (pre-dedup, unchunked) file bytes are counted and
//!   reported as not shareable; they never inflate the saving.
//! * Below the policy's saving floor the verdict is an honest
//!   "not worth it" with the numbers, not a migration.
//!
//! Leap-20 execution ([`execute_shared_store_migration`]):
//! the plan above is now carried out — every union chunk is
//! copied into the shared store from a donor whose bytes
//! re-hash to the chunk name, the shared store is re-verified
//! whole, each job is repointed by an atomic
//! `shared-store.txt` marker in its job folder (honoured by
//! backup ingest, verify, restore, bundle export and repair
//! through `BackupJob::chunk_store_dir` /
//! `dedup::store_for_snapshot`), and only then — with the
//! caller's explicit retire flag and a healthy post-repoint
//! verify — are per-job copies deleted. A failure before
//! repointing deletes nothing and repoints nothing; partial
//! shared copies are harmless content-addressed bytes. Chunk
//! Per-job GC refuses on a repointed job; Leap-21 adds
//! shared-store GC ([`plan_shared_store_gc`] /
//! [`execute_shared_store_gc`]) which collects only against
//! the union of every marker-named job's references.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::dedup::{
    chunk_path, chunk_present, read_chunk_plain, store_chunk_plain, store_chunks, ChunkRef, GcChunk,
};
use crate::lock::JobLock;
use crate::{
    create_unique_temp, invalid, read_manifest_text, rename_replace, verify_snapshot, BackupJob,
    Result, SnapshotManifest,
};

/// Most jobs one shared-store plan will consider.
pub const MAX_SHARED_JOBS: usize = 1_024;
/// Most chunk references across all job inventories.
pub const MAX_SHARED_CHUNK_REFS: usize = 4_000_000;
/// Longest job id treated as legitimate.
pub const MAX_SHARED_JOB_ID_LEN: usize = 256;
/// Shared chunks listed per plan (counts/bytes stay exact).
pub const MAX_SHARED_LISTED: usize = 1_000;

/// One job's chunk inventory: every chunk reference its
/// snapshots hold (repeats across snapshots are expected and
/// deduplicated by the planner), plus legacy unchunked bytes
/// that a shared store cannot deduplicate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobChunkInventory {
    pub job_id: String,
    pub snapshots: usize,
    pub chunks: Vec<ChunkRef>,
    pub legacy_files: usize,
    pub legacy_bytes: u64,
}

/// Adapt snapshot manifests into one job inventory. Chunk
/// references are collected verbatim (the planner dedups);
/// files without chunks count as legacy.
pub fn inventory_from_manifests(
    job_id: impl Into<String>,
    manifests: &[SnapshotManifest],
) -> JobChunkInventory {
    let mut inv = JobChunkInventory {
        job_id: job_id.into(),
        snapshots: manifests.len(),
        ..Default::default()
    };
    for manifest in manifests {
        for file in &manifest.files {
            if file.chunks.is_empty() {
                inv.legacy_files += 1;
                inv.legacy_bytes = inv.legacy_bytes.saturating_add(file.size);
            } else {
                inv.chunks.extend(file.chunks.iter().cloned());
            }
        }
    }
    inv
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedStorePolicy {
    /// Do not recommend migrating below this saving.
    pub min_saving_bytes: u64,
    /// Do not recommend below this saving share of currently
    /// stored chunk bytes, in basis points (100 = 1%).
    pub min_saving_basis_points: u32,
    /// Keep each job's own copies until its repoint is
    /// verified (the safe default; disabling only removes the
    /// explicit verify-before-retire step wording, retirement
    /// still happens last).
    pub verify_before_retire: bool,
}

impl Default for SharedStorePolicy {
    fn default() -> Self {
        Self {
            min_saving_bytes: 1,
            min_saving_basis_points: 0,
            verify_before_retire: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSharing {
    pub job_id: String,
    pub snapshots: usize,
    /// Distinct chunks this job stores.
    pub unique_chunks: usize,
    /// Bytes this job stores today (distinct chunks).
    pub stored_bytes: u64,
    /// Distinct chunks also held by at least one other job.
    pub shared_chunks: usize,
    pub shared_bytes: u64,
    /// Bytes only this job holds.
    pub exclusive_bytes: u64,
    /// Bytes this job stops storing after migration. For a
    /// shared chunk the lexicographically first job holding it
    /// is canonical (its copy becomes the shared one, reclaim
    /// 0 for that chunk); every other holder reclaims the full
    /// length. The per-job reclaims sum to the plan saving.
    pub reclaimable_bytes: u64,
    pub legacy_files: usize,
    pub legacy_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedStoreStep {
    /// Re-hash this job's store before trusting its inventory.
    VerifyJobStore { job_id: String },
    /// Copy the union of all chunks into the shared store.
    CopyToSharedStore { chunks: usize, bytes: u64 },
    /// Re-hash the shared store against the union inventory.
    VerifySharedStore { chunks: usize, bytes: u64 },
    /// Point this job at the shared store.
    RepointJob { job_id: String },
    /// Delete this job's now-redundant per-job copies. Only
    /// ever planned after its repoint (and, by default, a
    /// verification of the repointed job).
    RetirePerJobCopies {
        job_id: String,
        bytes: u64,
        verify_first: bool,
    },
}

impl SharedStoreStep {
    pub fn label(&self) -> String {
        match self {
            Self::VerifyJobStore { job_id } => format!("verify job store {job_id}"),
            Self::CopyToSharedStore { chunks, bytes } => {
                format!("copy {chunks} chunks ({bytes} bytes) to shared store")
            }
            Self::VerifySharedStore { chunks, bytes } => {
                format!("verify shared store ({chunks} chunks, {bytes} bytes)")
            }
            Self::RepointJob { job_id } => format!("repoint job {job_id} at shared store"),
            Self::RetirePerJobCopies {
                job_id,
                bytes,
                verify_first,
            } => format!(
                "retire per-job copies for {job_id} ({bytes} bytes{})",
                if *verify_first {
                    ", after verifying the repointed job"
                } else {
                    ""
                }
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedStoreVerdict {
    /// Saving clears the policy floor; steps are planned.
    Recommend,
    /// Numbers are sound but below the floor; no steps.
    NotWorthIt,
    /// Corrupt/hostile/oversized input; no steps, see blockers.
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedStorePlan {
    pub verdict: SharedStoreVerdict,
    pub jobs: Vec<JobSharing>,
    /// Sum of per-job stored chunk bytes today.
    pub stored_bytes: u64,
    /// Size of the union (the shared store).
    pub shared_store_bytes: u64,
    pub shared_store_chunks: usize,
    /// `stored_bytes - shared_store_bytes`.
    pub saving_bytes: u64,
    /// Saving as basis points of stored bytes (0 when empty).
    pub saving_basis_points: u32,
    /// Chunks held by more than one job.
    pub cross_job_chunks: usize,
    pub cross_job_bytes: u64,
    /// Largest shared chunks first, capped at
    /// [`MAX_SHARED_LISTED`]: (sha256, len, holding jobs).
    pub top_shared: Vec<(String, u32, usize)>,
    pub legacy_files: usize,
    pub legacy_bytes: u64,
    pub steps: Vec<SharedStoreStep>,
    pub blockers: Vec<String>,
    /// Non-cryptographic FNV-1a fingerprint of the canonical
    /// plan lines, binding a confirmation to this exact plan.
    pub fingerprint: String,
}

impl SharedStorePlan {
    pub fn summary(&self) -> String {
        match self.verdict {
            SharedStoreVerdict::Recommend => format!(
                "shared store saves {} of {} chunk bytes ({} bp) across {} jobs; {} steps",
                self.saving_bytes,
                self.stored_bytes,
                self.saving_basis_points,
                self.jobs.len(),
                self.steps.len()
            ),
            SharedStoreVerdict::NotWorthIt => format!(
                "shared store would save {} of {} chunk bytes ({} bp); below policy floor",
                self.saving_bytes, self.stored_bytes, self.saving_basis_points
            ),
            SharedStoreVerdict::Blocked => {
                format!("shared store plan blocked: {}", self.blockers.join("; "))
            }
        }
    }
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

fn fingerprint(lines: &[String]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for line in lines {
        for b in line.bytes().chain(std::iter::once(b'\n')) {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// Plan a cross-job shared chunk store. See module docs.
pub fn plan_shared_store(
    inventories: &[JobChunkInventory],
    policy: &SharedStorePolicy,
) -> SharedStorePlan {
    let mut blockers: Vec<String> = Vec::new();
    if inventories.len() > MAX_SHARED_JOBS {
        blockers.push(format!(
            "{} jobs exceeds the {MAX_SHARED_JOBS} job cap",
            inventories.len()
        ));
    }
    let total_refs: usize = inventories.iter().map(|i| i.chunks.len()).sum();
    if total_refs > MAX_SHARED_CHUNK_REFS {
        blockers.push(format!(
            "{total_refs} chunk references exceeds the {MAX_SHARED_CHUNK_REFS} cap"
        ));
    }
    // Case-fold duplicates too: job folders collide on
    // case-insensitive filesystems (proof100).
    let mut seen_jobs: BTreeSet<String> = BTreeSet::new();
    for inv in inventories {
        if inv.job_id.is_empty() || inv.job_id.len() > MAX_SHARED_JOB_ID_LEN {
            blockers.push(format!("invalid job id {:?}", inv.job_id));
        } else if !seen_jobs.insert(inv.job_id.to_ascii_lowercase()) {
            blockers.push(format!("duplicate job id {:?}", inv.job_id));
        }
        if inv.job_id.chars().any(|c| c.is_control()) || crate::has_invisible_format(&inv.job_id) {
            blockers.push(format!(
                "job id {:?} contains control or invisible format characters",
                inv.job_id
            ));
        }
    }

    // hash -> (len, holding jobs); a second length for one
    // hash is corruption and blocks everything.
    let mut holders: BTreeMap<&str, (u32, BTreeSet<&str>)> = BTreeMap::new();
    let mut per_job: Vec<BTreeMap<&str, u32>> = Vec::with_capacity(inventories.len());
    for inv in inventories {
        let mut mine: BTreeMap<&str, u32> = BTreeMap::new();
        for chunk in &inv.chunks {
            if !valid_hash(&chunk.sha256_hex) {
                blockers.push(format!(
                    "job {:?} has a malformed chunk hash {:?}",
                    inv.job_id,
                    chunk.sha256_hex.chars().take(80).collect::<String>()
                ));
                continue;
            }
            match holders.get(chunk.sha256_hex.as_str()) {
                Some((len, _)) if *len != chunk.len => {
                    blockers.push(format!(
                        "chunk {} recorded at {} and {} bytes; refusing to share a corrupt chunk",
                        chunk.sha256_hex, len, chunk.len
                    ));
                }
                _ => {}
            }
            holders
                .entry(chunk.sha256_hex.as_str())
                .or_insert_with(|| (chunk.len, BTreeSet::new()))
                .1
                .insert(inv.job_id.as_str());
            mine.insert(chunk.sha256_hex.as_str(), chunk.len);
        }
        per_job.push(mine);
    }
    blockers.sort();
    blockers.dedup();

    let shared_store_bytes: u64 = holders.values().map(|(len, _)| *len as u64).sum();
    let cross: Vec<(&str, u32, usize)> = holders
        .iter()
        .filter(|(_, (_, jobs))| jobs.len() > 1)
        .map(|(hash, (len, jobs))| (*hash, *len, jobs.len()))
        .collect();
    let cross_job_bytes: u64 = cross.iter().map(|(_, len, _)| *len as u64).sum();

    let mut jobs: Vec<JobSharing> = Vec::with_capacity(inventories.len());
    let mut stored_bytes: u64 = 0;
    for (inv, mine) in inventories.iter().zip(&per_job) {
        let stored: u64 = mine.values().map(|len| *len as u64).sum();
        stored_bytes = stored_bytes.saturating_add(stored);
        let mut shared_chunks = 0usize;
        let mut shared_bytes = 0u64;
        let mut reclaimable = 0u64;
        for (hash, len) in mine {
            let holding = &holders[hash].1;
            if holding.len() > 1 {
                shared_chunks += 1;
                shared_bytes += *len as u64;
                // Canonical holder keeps the copy that becomes
                // the shared one; others reclaim in full.
                if holding.iter().next().copied() != Some(inv.job_id.as_str()) {
                    reclaimable += *len as u64;
                }
            }
        }
        jobs.push(JobSharing {
            job_id: inv.job_id.clone(),
            snapshots: inv.snapshots,
            unique_chunks: mine.len(),
            stored_bytes: stored,
            shared_chunks,
            shared_bytes,
            exclusive_bytes: stored - shared_bytes,
            reclaimable_bytes: reclaimable,
            legacy_files: inv.legacy_files,
            legacy_bytes: inv.legacy_bytes,
        });
    }
    jobs.sort_by(|a, b| a.job_id.cmp(&b.job_id));

    let saving_bytes = stored_bytes.saturating_sub(shared_store_bytes);
    let saving_basis_points = if stored_bytes == 0 {
        0
    } else {
        ((saving_bytes as u128 * 10_000) / stored_bytes as u128) as u32
    };

    let mut top_shared: Vec<(String, u32, usize)> = cross
        .iter()
        .map(|(hash, len, n)| (hash.to_string(), *len, *n))
        .collect();
    top_shared.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_shared.truncate(MAX_SHARED_LISTED);

    let verdict = if !blockers.is_empty() {
        SharedStoreVerdict::Blocked
    } else if inventories.len() < 2
        || saving_bytes < policy.min_saving_bytes
        || saving_basis_points < policy.min_saving_basis_points
    {
        SharedStoreVerdict::NotWorthIt
    } else {
        SharedStoreVerdict::Recommend
    };

    let mut steps: Vec<SharedStoreStep> = Vec::new();
    if verdict == SharedStoreVerdict::Recommend {
        for job in &jobs {
            steps.push(SharedStoreStep::VerifyJobStore {
                job_id: job.job_id.clone(),
            });
        }
        steps.push(SharedStoreStep::CopyToSharedStore {
            chunks: holders.len(),
            bytes: shared_store_bytes,
        });
        steps.push(SharedStoreStep::VerifySharedStore {
            chunks: holders.len(),
            bytes: shared_store_bytes,
        });
        for job in &jobs {
            steps.push(SharedStoreStep::RepointJob {
                job_id: job.job_id.clone(),
            });
        }
        for job in &jobs {
            if job.reclaimable_bytes > 0 {
                steps.push(SharedStoreStep::RetirePerJobCopies {
                    job_id: job.job_id.clone(),
                    bytes: job.reclaimable_bytes,
                    verify_first: policy.verify_before_retire,
                });
            }
        }
    }

    let mut lines: Vec<String> = jobs
        .iter()
        .map(|j| {
            format!(
                "job|{}|{}|{}|{}",
                j.job_id, j.unique_chunks, j.stored_bytes, j.reclaimable_bytes
            )
        })
        .collect();
    lines.push(format!(
        "union|{}|{}|{}",
        holders.len(),
        shared_store_bytes,
        saving_bytes
    ));

    SharedStorePlan {
        verdict,
        legacy_files: inventories.iter().map(|i| i.legacy_files).sum(),
        legacy_bytes: inventories
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.legacy_bytes)),
        jobs,
        stored_bytes,
        shared_store_bytes,
        shared_store_chunks: holders.len(),
        saving_bytes,
        saving_basis_points,
        cross_job_chunks: cross.len(),
        cross_job_bytes,
        top_shared,
        steps,
        blockers,
        fingerprint: fingerprint(&lines),
    }
}

/// Marker file in a repointed job folder naming its shared
/// chunk store (Leap-20). Plain text, strict parse:
/// `CRABBY-SHARED-STORE 1`, `path|<path>`, `fingerprint|<hex>`,
/// `jobs|<id,id,...>`. The path is stored as given at
/// migration time (absolute in CLI/agent use); a relative
/// path resolves against the job folder.
pub const SHARED_STORE_MARKER: &str = "shared-store.txt";
const MAX_MARKER_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedStoreMarker {
    Absent,
    Valid {
        store: PathBuf,
        fingerprint: String,
        jobs: Vec<String>,
    },
    Malformed(String),
}

/// Read a job folder's shared-store marker. A malformed
/// marker is reported, never guessed around: callers that
/// only need the store path treat it as absent (the per-job
/// store then verifies as missing after a retire, which is
/// loud, not silent), while migration refuses to overwrite it.
pub fn shared_store_marker(job_dir: &Path) -> SharedStoreMarker {
    let path = job_dir.join(SHARED_STORE_MARKER);
    let mut bytes = Vec::new();
    match fs::File::open(&path) {
        Ok(f) => {
            if f.take(MAX_MARKER_BYTES + 1)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return SharedStoreMarker::Malformed("marker unreadable".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SharedStoreMarker::Absent,
        Err(e) => return SharedStoreMarker::Malformed(format!("marker unreadable: {e}")),
    }
    if bytes.len() as u64 > MAX_MARKER_BYTES {
        return SharedStoreMarker::Malformed("marker too large".into());
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return SharedStoreMarker::Malformed("marker is not UTF-8".into());
    };
    let mut lines = text.lines();
    if lines.next() != Some("CRABBY-SHARED-STORE 1") {
        return SharedStoreMarker::Malformed("bad marker header".into());
    }
    let (mut store, mut fingerprint, mut jobs) = (None, None, None);
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('|') else {
            return SharedStoreMarker::Malformed(format!("bad marker line {line:?}"));
        };
        match key {
            "path" if store.is_none() && !value.is_empty() => {
                let raw = PathBuf::from(value);
                store = Some(if raw.is_absolute() {
                    raw
                } else {
                    job_dir.join(raw)
                });
            }
            "fingerprint" if fingerprint.is_none() && !value.is_empty() => {
                fingerprint = Some(value.to_string())
            }
            "jobs" if jobs.is_none() => {
                jobs = Some(value.split(',').map(str::to_string).collect::<Vec<_>>())
            }
            _ => return SharedStoreMarker::Malformed(format!("bad marker line {line:?}")),
        }
    }
    match (store, fingerprint, jobs) {
        (Some(store), Some(fingerprint), Some(jobs)) => SharedStoreMarker::Valid {
            store,
            fingerprint,
            jobs,
        },
        _ => SharedStoreMarker::Malformed("marker missing fields".into()),
    }
}

/// The shared store a job folder is repointed at, if its
/// marker is present and well-formed.
pub fn shared_store_for_job_dir(job_dir: &Path) -> Option<PathBuf> {
    match shared_store_marker(job_dir) {
        SharedStoreMarker::Valid { store, .. } => Some(store),
        _ => None,
    }
}

fn load_job_manifests(job_dir: &Path) -> Result<Vec<(PathBuf, SnapshotManifest)>> {
    let snapshots = job_dir.join("snapshots");
    let mut out = Vec::new();
    let entries = match fs::read_dir(&snapshots) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".partial-") {
            return invalid(format!(
                "snapshot {name} in {} is partial; finish or remove it before migrating",
                job_dir.display()
            ));
        }
        if name.starts_with('.') {
            continue;
        }
        let dir = entry.path();
        if fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            return invalid(format!(
                "snapshot entry {} is not a real directory; refusing to migrate around it",
                dir.display()
            ));
        }
        dirs.push(dir);
    }
    dirs.sort();
    for dir in dirs {
        let text = read_manifest_text(&dir)?;
        let manifest = SnapshotManifest::from_text(&text)?;
        out.push((dir, manifest));
    }
    Ok(out)
}

fn check_job_set(jobs: &[BackupJob], shared_store: &Path) -> Result<()> {
    if jobs.len() < 2 {
        return invalid("shared store needs at least two jobs");
    }
    if jobs.len() > MAX_SHARED_JOBS {
        return invalid(format!(
            "{} jobs exceeds the {MAX_SHARED_JOBS} cap",
            jobs.len()
        ));
    }
    let mut ids = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    for job in jobs {
        if !ids.insert(job.id.clone()) {
            return invalid(format!("duplicate job id {:?}", job.id));
        }
        let dir = job.job_dir();
        if !dirs.insert(dir.clone()) {
            return invalid(format!("jobs share the folder {}", dir.display()));
        }
        match fs::symlink_metadata(&dir) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
            _ => {
                return invalid(format!(
                    "job folder {} is not a real directory",
                    dir.display()
                ))
            }
        }
        if shared_store.starts_with(&dir) || dir.starts_with(shared_store) {
            return invalid(format!(
                "shared store {} must not be inside, or contain, job folder {}",
                shared_store.display(),
                dir.display()
            ));
        }
        match shared_store_marker(&dir) {
            SharedStoreMarker::Malformed(why) => {
                return invalid(format!(
                "job {} has a malformed {SHARED_STORE_MARKER} ({why}); refusing to overwrite it",
                job.id
            ))
            }
            SharedStoreMarker::Valid { store, .. } if store != shared_store => {
                return invalid(format!(
                    "job {} already points at shared store {}; refusing to repoint it at {}",
                    job.id,
                    store.display(),
                    shared_store.display()
                ))
            }
            _ => {}
        }
    }
    if let Ok(md) = fs::symlink_metadata(shared_store) {
        if md.file_type().is_symlink() || !md.is_dir() {
            return invalid(format!(
                "shared store {} exists and is not a real directory",
                shared_store.display()
            ));
        }
    }
    if shared_store
        .to_string_lossy()
        .chars()
        .any(|c| c == '|' || c.is_control())
        || crate::has_invisible_format(&shared_store.to_string_lossy())
    {
        return invalid(
            "shared store path cannot be recorded in the marker (contains | or control characters)",
        );
    }
    Ok(())
}

/// Plan a shared-store migration from the jobs' real snapshot
/// manifests (Leap-20). Read-only: copies, repoints and
/// deletes nothing. The plan fingerprint binds the later
/// confirmed execution to exactly this inventory.
pub fn plan_shared_store_for_jobs(
    jobs: &[BackupJob],
    shared_store: &Path,
    policy: &SharedStorePolicy,
) -> Result<SharedStorePlan> {
    check_job_set(jobs, shared_store)?;
    let mut inventories = Vec::with_capacity(jobs.len());
    for job in jobs {
        let manifests: Vec<SnapshotManifest> = load_job_manifests(&job.job_dir())?
            .into_iter()
            .map(|(_, m)| m)
            .collect();
        inventories.push(inventory_from_manifests(job.id.clone(), &manifests));
    }
    Ok(plan_shared_store(&inventories, policy))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedStoreJobReport {
    pub job_id: String,
    pub snapshots: usize,
    pub repointed: bool,
    pub retired_chunks: usize,
    pub retired_bytes: u64,
    /// Why per-job copies were kept (no retire flag, or the
    /// post-repoint verify was not healthy).
    pub kept_reason: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedStoreMigrationReport {
    pub fingerprint: String,
    pub shared_store: PathBuf,
    pub union_chunks: usize,
    pub union_bytes: u64,
    pub copied_chunks: usize,
    pub copied_bytes: u64,
    pub already_present_chunks: usize,
    pub saving_bytes: u64,
    pub jobs: Vec<SharedStoreJobReport>,
}

impl SharedStoreMigrationReport {
    pub fn summary(&self) -> String {
        let retired: u64 = self.jobs.iter().map(|j| j.retired_bytes).sum();
        format!(
            "shared store {}: {} union chunks ({} bytes), {} copied, {} already present, {} job(s) repointed, {} per-job bytes retired, saving {} bytes when retirement completes",
            self.shared_store.display(),
            self.union_chunks,
            self.union_bytes,
            self.copied_chunks,
            self.already_present_chunks,
            self.jobs.iter().filter(|j| j.repointed).count(),
            retired,
            self.saving_bytes
        )
    }
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for job in &self.jobs {
            lines.push(format!(
                "job {}: {} snapshot(s), repointed={}, retired {} chunk(s) ({} bytes){}",
                job.job_id,
                job.snapshots,
                job.repointed,
                job.retired_chunks,
                job.retired_bytes,
                job.kept_reason
                    .as_ref()
                    .map(|r| format!("; per-job copies kept: {r}"))
                    .unwrap_or_default()
            ));
        }
        lines
    }
}

fn read_verified_chunk(store: &Path, hash: &str, len: u32) -> Option<Vec<u8>> {
    // Leap-29: plain or compressed container, decoded and
    // hash-verified against the chunk name either way.
    read_chunk_plain(store, hash, len)
}

fn write_chunk_atomic(store: &Path, hash: &str, bytes: &[u8]) -> Result<()> {
    // Leap-29: re-apply store compression on the way in; an
    // already-present chunk that passes the size/header
    // presence check is a no-op (full decode+hash proof is
    // migration's whole-store verification step), and a
    // corrupt entry is refused, never overwritten.
    store_chunk_plain(store, bytes, hash)?;
    Ok(())
}

fn write_marker(
    job_dir: &Path,
    shared_store: &Path,
    fingerprint: &str,
    job_ids: &[String],
) -> Result<()> {
    let text = format!(
        "CRABBY-SHARED-STORE 1\npath|{}\nfingerprint|{fingerprint}\njobs|{}\n",
        shared_store.display(),
        job_ids.join(",")
    );
    let (temp, mut f) = create_unique_temp(job_dir, "tmp-shared-store")?;
    {
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    if let Err(e) = rename_replace(&temp, &job_dir.join(SHARED_STORE_MARKER)) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    Ok(())
}

/// Execute a shared-store migration (Leap-20). `confirm`
/// must be the fingerprint of the plan the caller reviewed
/// ([`plan_shared_store_for_jobs`]); the inventory is
/// re-planned under every job's lock and a changed inventory
/// refuses instead of migrating something else. With
/// `retire`, per-job copies are deleted last, per job, only
/// after that job's snapshots verify healthy against the
/// shared store; without it they are kept and the saving is
/// not yet realized (the report says so per job).
pub fn execute_shared_store_migration(
    jobs: &[BackupJob],
    shared_store: &Path,
    policy: &SharedStorePolicy,
    confirm_fingerprint: &str,
    retire: bool,
) -> Result<SharedStoreMigrationReport> {
    check_job_set(jobs, shared_store)?;
    // Lock every job in id order so two migrations (or a
    // backup) cannot interleave; a held lock refuses whole.
    let mut sorted: Vec<&BackupJob> = jobs.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut locks = Vec::with_capacity(sorted.len());
    for job in &sorted {
        locks.push(JobLock::acquire(&job.job_dir(), "shared-store-migration")?);
    }
    let plan = plan_shared_store_for_jobs(jobs, shared_store, policy)?;
    if plan.fingerprint != confirm_fingerprint {
        return invalid(format!(
            "shared store plan changed since review (fingerprint {} != confirmed {confirm_fingerprint}); re-plan and confirm the new plan",
            plan.fingerprint
        ));
    }
    if plan.verdict != SharedStoreVerdict::Recommend {
        return invalid(format!(
            "shared store migration refused: {}",
            plan.summary()
        ));
    }

    // Union inventory with donor jobs per chunk.
    let mut union: BTreeMap<String, (u32, Vec<String>)> = BTreeMap::new();
    let mut per_job_snapshots: Vec<(String, Vec<PathBuf>)> = Vec::new();
    for job in jobs {
        let loaded = load_job_manifests(&job.job_dir())?;
        per_job_snapshots.push((
            job.id.clone(),
            loaded.iter().map(|(dir, _)| dir.clone()).collect(),
        ));
        let manifests: Vec<SnapshotManifest> = loaded.into_iter().map(|(_, m)| m).collect();
        let inv = inventory_from_manifests(job.id.clone(), &manifests);
        let mut seen = BTreeSet::new();
        for chunk in inv.chunks {
            if seen.insert(chunk.sha256_hex.clone()) {
                union
                    .entry(chunk.sha256_hex)
                    .or_insert_with(|| (chunk.len, Vec::new()))
                    .1
                    .push(job.id.clone());
            }
        }
    }

    fs::create_dir_all(shared_store)?;
    let job_by_id: BTreeMap<&str, &BackupJob> = jobs.iter().map(|j| (j.id.as_str(), j)).collect();
    let mut report = SharedStoreMigrationReport {
        fingerprint: plan.fingerprint.clone(),
        shared_store: shared_store.to_path_buf(),
        union_chunks: union.len(),
        union_bytes: plan.shared_store_bytes,
        saving_bytes: plan.saving_bytes,
        ..Default::default()
    };

    // Copy phase: donor bytes re-hash to the chunk name or
    // the whole migration stops before any repoint/retire.
    for (hash, (len, donors)) in &union {
        if read_verified_chunk(shared_store, hash, *len).is_some() {
            report.already_present_chunks += 1;
            continue;
        }
        // A corrupt file already sitting in the shared store
        // under this hash is never overwritten silently.
        if let Ok(path) = chunk_path(shared_store, hash) {
            if fs::symlink_metadata(&path).is_ok() {
                return invalid(format!(
                    "shared store already holds a corrupt chunk {hash}; refusing to overwrite it"
                ));
            }
        }
        let mut copied = false;
        for donor_id in donors {
            let donor = job_by_id[donor_id.as_str()];
            // Donor store: its current store (per-job, or the
            // shared store when already repointed).
            let store = donor.chunk_store_dir();
            if let Some(bytes) = read_verified_chunk(&store, hash, *len) {
                write_chunk_atomic(shared_store, hash, &bytes)?;
                report.copied_chunks += 1;
                report.copied_bytes += u64::from(*len);
                copied = true;
                break;
            }
        }
        if !copied {
            return invalid(format!(
                "chunk {hash} ({len} bytes) has no donor copy that verifies; nothing repointed or retired (run Verify/repair first)"
            ));
        }
    }
    // Verify the shared store whole before repointing anyone.
    for (hash, (len, _)) in &union {
        if read_verified_chunk(shared_store, hash, *len).is_none() {
            return invalid(format!(
                "shared store chunk {hash} failed verification after copy; nothing repointed or retired"
            ));
        }
    }

    let job_ids: Vec<String> = sorted.iter().map(|j| j.id.clone()).collect();
    for job in jobs {
        write_marker(&job.job_dir(), shared_store, &plan.fingerprint, &job_ids)?;
    }

    // Retire phase, per job, after a healthy verify of every
    // snapshot against the shared store.
    for job in jobs {
        let snapshot_dirs = per_job_snapshots
            .iter()
            .find(|(id, _)| id == &job.id)
            .map(|(_, dirs)| dirs.clone())
            .unwrap_or_default();
        let mut row = SharedStoreJobReport {
            job_id: job.id.clone(),
            snapshots: snapshot_dirs.len(),
            repointed: true,
            ..Default::default()
        };
        if !retire {
            row.kept_reason = Some("retire not requested".into());
            report.jobs.push(row);
            continue;
        }
        let mut unhealthy: Option<String> = None;
        for dir in &snapshot_dirs {
            match verify_snapshot(dir) {
                Ok(v) if v.is_healthy() => {}
                Ok(v) => {
                    unhealthy = Some(format!(
                        "snapshot {} not healthy after repoint ({})",
                        v.snapshot_id,
                        v.summary()
                    ));
                    break;
                }
                Err(e) => {
                    unhealthy = Some(format!("verify failed after repoint: {e}"));
                    break;
                }
            }
        }
        if let Some(reason) = unhealthy {
            row.kept_reason = Some(reason);
            report.jobs.push(row);
            continue;
        }
        let per_job_store = job.job_dir().join("chunks");
        for (hash, (len, donors)) in &union {
            if !donors.contains(&job.id) {
                continue;
            }
            let path = chunk_path(&per_job_store, hash)?;
            match fs::symlink_metadata(&path) {
                Ok(md) if chunk_present(&per_job_store, hash, *len) => {
                    // Leap-29: retired bytes are the stored
                    // (possibly compressed) bytes reclaimed.
                    let stored_len = md.len();
                    fs::remove_file(&path)?;
                    row.retired_chunks += 1;
                    row.retired_bytes += stored_len;
                    if let Some(parent) = path.parent() {
                        let _ = fs::remove_dir(parent);
                    }
                }
                _ => {}
            }
        }
        report.jobs.push(row);
    }
    drop(locks);
    Ok(report)
}

// ---------------------------------------------------------------- shared GC (Leap-21)

/// Plan for collecting a shared chunk store: the union of
/// every supplied job's manifest references is the keep set.
/// Deletes nothing; [`execute_shared_store_gc`] re-plans
/// under every job's lock and deletes only the intersection
/// with this plan, bound by `fingerprint`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedGcPlan {
    pub shared_store: PathBuf,
    pub job_ids: Vec<String>,
    pub job_dirs: Vec<PathBuf>,
    pub snapshots_scanned: usize,
    pub referenced_chunks: usize,
    pub referenced_bytes: u64,
    /// Referenced chunks absent from the shared store.
    pub missing_referenced: Vec<String>,
    /// Referenced chunks present at the wrong length
    /// (corrupt; never deleted by GC, repair is the fix).
    pub corrupt_referenced: Vec<String>,
    pub unreferenced: Vec<GcChunk>,
    pub reclaimable_bytes: u64,
    /// Store entries that are not well-formed chunk files;
    /// reported only, never deleted.
    pub invalid_entries: Vec<String>,
    /// Exact list totals. Agent-facing callers may truncate
    /// the lists above; these counts must not shrink with them.
    pub missing_referenced_total: usize,
    pub corrupt_referenced_total: usize,
    pub unreferenced_total: usize,
    pub invalid_entries_total: usize,
    pub fingerprint: String,
}

impl SharedGcPlan {
    pub fn summary(&self) -> String {
        format!(
            "shared-store GC {}: {} job(s), {} snapshot(s), {} referenced chunk(s) ({} bytes), {} unreferenced ({} reclaimable), {} missing referenced, {} corrupt referenced, {} unrecognized entr{}",
            self.shared_store.display(),
            self.job_ids.len(),
            self.snapshots_scanned,
            self.referenced_chunks,
            self.referenced_bytes,
            self.unreferenced_total.max(self.unreferenced.len()),
            self.reclaimable_bytes,
            self.missing_referenced_total
                .max(self.missing_referenced.len()),
            self.corrupt_referenced_total
                .max(self.corrupt_referenced.len()),
            self.invalid_entries_total.max(self.invalid_entries.len()),
            if self.invalid_entries_total.max(self.invalid_entries.len()) == 1 {
                "y"
            } else {
                "ies"
            }
        )
    }
    pub fn report_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        for hash in self.missing_referenced.iter().take(MAX_SHARED_LISTED) {
            lines.push(format!("missing referenced chunk {hash}"));
        }
        for hash in self.corrupt_referenced.iter().take(MAX_SHARED_LISTED) {
            lines.push(format!(
                "corrupt referenced chunk {hash} (wrong length; not deleted)"
            ));
        }
        for chunk in self.unreferenced.iter().take(MAX_SHARED_LISTED) {
            lines.push(format!(
                "unreferenced chunk {} ({} bytes)",
                chunk.sha256_hex, chunk.len
            ));
        }
        for entry in self.invalid_entries.iter().take(MAX_SHARED_LISTED) {
            lines.push(format!("unrecognized store entry {entry} (kept)"));
        }
        lines
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedGcReport {
    pub fingerprint: String,
    pub deleted_chunks: usize,
    pub reclaimed_bytes: u64,
    /// Planned candidates kept because the fresh plan found
    /// them referenced again, changed, or already gone.
    pub kept_chunks: usize,
    pub missing_referenced: usize,
    pub corrupt_referenced: usize,
}

impl SharedGcReport {
    pub fn summary(&self) -> String {
        format!(
            "shared-store GC executed: {} chunk(s) deleted, {} byte(s) reclaimed, {} planned candidate(s) kept, {} missing referenced, {} corrupt referenced",
            self.deleted_chunks, self.reclaimed_bytes, self.kept_chunks,
            self.missing_referenced, self.corrupt_referenced
        )
    }
}

fn same_store(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Validate the job set for shared GC: every job must be
/// repointed at exactly this store by a well-formed marker,
/// and every job any marker names must be supplied — an
/// omitted job's references are unknowable, so collecting
/// without it could delete its chunks.
fn check_gc_job_set(jobs: &[BackupJob], shared_store: &Path) -> Result<()> {
    if jobs.is_empty() {
        return invalid("shared-store GC needs at least one job");
    }
    if jobs.len() > MAX_SHARED_JOBS {
        return invalid(format!(
            "{} jobs exceeds the {MAX_SHARED_JOBS} cap",
            jobs.len()
        ));
    }
    match fs::symlink_metadata(shared_store) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
        Ok(_) => {
            return invalid(format!(
                "shared store {} is not a real directory",
                shared_store.display()
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return invalid(format!(
                "shared store {} does not exist; nothing to collect",
                shared_store.display()
            ))
        }
        Err(e) => return Err(e.into()),
    }
    let mut ids = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    let mut marker_named: BTreeSet<String> = BTreeSet::new();
    for job in jobs {
        if !ids.insert(job.id.clone()) {
            return invalid(format!("duplicate job id {:?}", job.id));
        }
        let dir = job.job_dir();
        if !dirs.insert(dir.clone()) {
            return invalid(format!("jobs share the folder {}", dir.display()));
        }
        if shared_store.starts_with(&dir) || dir.starts_with(shared_store) {
            return invalid(format!(
                "shared store {} must not be inside, or contain, job folder {}",
                shared_store.display(),
                dir.display()
            ));
        }
        match shared_store_marker(&dir) {
            SharedStoreMarker::Absent => {
                return invalid(format!(
                    "job {} is not repointed at a shared store (no {SHARED_STORE_MARKER}); shared-store GC refused",
                    job.id
                ))
            }
            SharedStoreMarker::Malformed(why) => {
                return invalid(format!(
                    "job {} has a malformed {SHARED_STORE_MARKER} ({why}); shared-store GC refused",
                    job.id
                ))
            }
            SharedStoreMarker::Valid { store, jobs: named, .. } => {
                if !same_store(&store, shared_store) {
                    return invalid(format!(
                        "job {} points at shared store {}, not {}; shared-store GC refused",
                        job.id,
                        store.display(),
                        shared_store.display()
                    ));
                }
                marker_named.extend(named);
            }
        }
    }
    let missing: Vec<&String> = marker_named
        .iter()
        .filter(|id| !ids.contains(*id))
        .collect();
    if !missing.is_empty() {
        return invalid(format!(
            "shared-store GC refused: marker(s) name job(s) {} that were not supplied; their references are unknowable",
            missing.iter().map(|id| id.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(())
}

/// Plan shared-store garbage collection (Leap-21). Read-only.
/// Fails closed on a partial/unparseable snapshot in any job,
/// a chunk recorded at two lengths, a malformed/absent/
/// mismatched marker, or a marker-named job not supplied.
pub fn plan_shared_store_gc(jobs: &[BackupJob], shared_store: &Path) -> Result<SharedGcPlan> {
    check_gc_job_set(jobs, shared_store)?;
    let mut referenced: BTreeMap<String, u32> = BTreeMap::new();
    let mut snapshots_scanned = 0usize;
    let mut total_refs = 0usize;
    for job in jobs {
        let loaded = load_job_manifests(&job.job_dir())?;
        snapshots_scanned += loaded.len();
        for (_, manifest) in &loaded {
            for file in &manifest.files {
                for chunk in &file.chunks {
                    total_refs += 1;
                    if total_refs > MAX_SHARED_CHUNK_REFS {
                        return invalid(format!(
                            "more than {MAX_SHARED_CHUNK_REFS} chunk references; shared-store GC refused"
                        ));
                    }
                    if !valid_hash(&chunk.sha256_hex) {
                        return invalid(format!(
                            "job {} has a malformed chunk hash {:?}; shared-store GC refused",
                            job.id,
                            chunk.sha256_hex.chars().take(80).collect::<String>()
                        ));
                    }
                    match referenced.get(&chunk.sha256_hex) {
                        Some(&len) if len != chunk.len => {
                            return invalid(format!(
                                "chunk {} recorded at {len} and {} bytes; shared-store GC refused (corrupt inventory)",
                                chunk.sha256_hex, chunk.len
                            ))
                        }
                        _ => {
                            referenced.insert(chunk.sha256_hex.clone(), chunk.len);
                        }
                    }
                }
            }
        }
    }
    let (on_disk, invalid_entries) = store_chunks(shared_store)?;
    let mut missing_referenced = Vec::new();
    let mut corrupt_referenced = Vec::new();
    for (hash, len) in &referenced {
        match on_disk.get(hash) {
            None => missing_referenced.push(hash.clone()),
            // Leap-29: a compressed container is smaller than
            // the plain length and is not corrupt.
            Some(&disk_len)
                if disk_len != u64::from(*len) && !chunk_present(shared_store, hash, *len) =>
            {
                corrupt_referenced.push(hash.clone())
            }
            _ => {}
        }
    }
    let unreferenced: Vec<GcChunk> = on_disk
        .iter()
        .filter(|(hash, _)| !referenced.contains_key(*hash))
        .map(|(hash, len)| GcChunk {
            sha256_hex: hash.clone(),
            len: *len,
        })
        .collect();
    let reclaimable_bytes = unreferenced.iter().map(|c| c.len).sum();
    let referenced_bytes = referenced.values().map(|len| u64::from(*len)).sum();
    let mut sorted_jobs: Vec<&BackupJob> = jobs.iter().collect();
    sorted_jobs.sort_by(|a, b| a.id.cmp(&b.id));
    let job_ids: Vec<String> = sorted_jobs.iter().map(|j| j.id.clone()).collect();
    let job_dirs: Vec<PathBuf> = sorted_jobs.iter().map(|j| j.job_dir()).collect();
    let mut lines = vec![
        format!("store|{}", shared_store.display()),
        format!("snapshots|{snapshots_scanned}"),
    ];
    for (id, dir) in job_ids.iter().zip(&job_dirs) {
        lines.push(format!("job|{id}|{}", dir.display()));
    }
    for (hash, len) in &referenced {
        lines.push(format!("ref|{hash}|{len}"));
    }
    for chunk in &unreferenced {
        lines.push(format!("gc|{}|{}", chunk.sha256_hex, chunk.len));
    }
    for hash in &missing_referenced {
        lines.push(format!("missing|{hash}"));
    }
    for hash in &corrupt_referenced {
        lines.push(format!("corrupt|{hash}"));
    }
    for entry in &invalid_entries {
        lines.push(format!("invalid|{entry}"));
    }
    Ok(SharedGcPlan {
        shared_store: shared_store.to_path_buf(),
        job_ids,
        job_dirs,
        snapshots_scanned,
        referenced_chunks: referenced.len(),
        referenced_bytes,
        missing_referenced_total: missing_referenced.len(),
        corrupt_referenced_total: corrupt_referenced.len(),
        unreferenced_total: unreferenced.len(),
        invalid_entries_total: invalid_entries.len(),
        missing_referenced,
        corrupt_referenced,
        unreferenced,
        reclaimable_bytes,
        invalid_entries,
        fingerprint: fingerprint(&lines),
    })
}

/// Execute shared-store GC (Leap-21): lock every job in id
/// order, re-plan, refuse a fingerprint mismatch, then delete
/// only planned candidates the fresh plan still finds
/// unreferenced at the same length and still a regular file.
/// Unrecognized entries and referenced/corrupt chunks are
/// never deleted. Empty fanout dirs are pruned best-effort.
pub fn execute_shared_store_gc(
    jobs: &[BackupJob],
    shared_store: &Path,
    confirm_fingerprint: &str,
) -> Result<SharedGcReport> {
    check_gc_job_set(jobs, shared_store)?;
    let mut sorted: Vec<&BackupJob> = jobs.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut locks = Vec::with_capacity(sorted.len());
    for job in &sorted {
        locks.push(JobLock::acquire(&job.job_dir(), "shared-store-gc")?);
    }
    let plan = plan_shared_store_gc(jobs, shared_store)?;
    if plan.fingerprint != confirm_fingerprint {
        return invalid(format!(
            "shared-store GC plan changed since review (fingerprint {} != confirmed {confirm_fingerprint}); re-plan and confirm the new plan",
            plan.fingerprint
        ));
    }
    let mut report = SharedGcReport {
        fingerprint: plan.fingerprint.clone(),
        missing_referenced: plan
            .missing_referenced_total
            .max(plan.missing_referenced.len()),
        corrupt_referenced: plan
            .corrupt_referenced_total
            .max(plan.corrupt_referenced.len()),
        ..Default::default()
    };
    for candidate in &plan.unreferenced {
        let path = chunk_path(shared_store, &candidate.sha256_hex)?;
        match fs::symlink_metadata(&path) {
            Ok(md) if md.is_file() && !md.file_type().is_symlink() && md.len() == candidate.len => {
                fs::remove_file(&path)?;
                report.deleted_chunks += 1;
                report.reclaimed_bytes += candidate.len;
                if let Some(parent) = path.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
            _ => report.kept_chunks += 1,
        }
    }
    drop(locks);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileEntry, SnapshotManifest};

    fn chunk(byte: u8, len: u32) -> ChunkRef {
        ChunkRef {
            sha256_hex: format!("{:02x}", byte).repeat(32),
            len,
        }
    }
    fn inv(job: &str, chunks: Vec<ChunkRef>) -> JobChunkInventory {
        JobChunkInventory {
            job_id: job.into(),
            snapshots: 1,
            chunks,
            legacy_files: 0,
            legacy_bytes: 0,
        }
    }

    #[test]
    fn saving_and_reclaim_attribution() {
        // a and b share chunk 1 (100 bytes); each has an
        // exclusive chunk. Stored 100+50 + 100+70 = 320,
        // union 220, saving 100, reclaimed by b (a canonical).
        let plan = plan_shared_store(
            &[
                inv("b", vec![chunk(1, 100), chunk(3, 70), chunk(1, 100)]),
                inv("a", vec![chunk(1, 100), chunk(2, 50)]),
            ],
            &SharedStorePolicy::default(),
        );
        assert_eq!(plan.verdict, SharedStoreVerdict::Recommend);
        assert_eq!(plan.stored_bytes, 320);
        assert_eq!(plan.shared_store_bytes, 220);
        assert_eq!(plan.saving_bytes, 100);
        assert_eq!(plan.cross_job_chunks, 1);
        let a = &plan.jobs[0];
        let b = &plan.jobs[1];
        assert_eq!((a.job_id.as_str(), a.reclaimable_bytes), ("a", 0));
        assert_eq!((b.job_id.as_str(), b.reclaimable_bytes), ("b", 100));
        assert_eq!(a.exclusive_bytes, 50);
        assert_eq!(
            plan.jobs.iter().map(|j| j.reclaimable_bytes).sum::<u64>(),
            plan.saving_bytes
        );
        // Steps: verify, verify, copy, verify shared,
        // repoint x2, retire b only.
        assert_eq!(plan.steps.len(), 7);
        assert!(matches!(
            plan.steps.last(),
            Some(SharedStoreStep::RetirePerJobCopies { job_id, .. }) if job_id == "b"
        ));
        assert!(!plan.fingerprint.is_empty());
        assert!(plan.summary().contains("saves 100"));
    }

    #[test]
    fn corrupt_chunk_blocks_everything() {
        let plan = plan_shared_store(
            &[inv("a", vec![chunk(1, 100)]), inv("b", vec![chunk(1, 999)])],
            &SharedStorePolicy::default(),
        );
        assert_eq!(plan.verdict, SharedStoreVerdict::Blocked);
        assert!(plan.steps.is_empty());
        assert!(plan.blockers[0].contains("corrupt"));
        // Malformed hash and duplicate job ids also block.
        let bad = plan_shared_store(
            &[
                inv(
                    "a",
                    vec![ChunkRef {
                        sha256_hex: "nope".into(),
                        len: 1,
                    }],
                ),
                inv("a", vec![]),
            ],
            &SharedStorePolicy::default(),
        );
        assert_eq!(bad.verdict, SharedStoreVerdict::Blocked);
        assert_eq!(bad.blockers.len(), 2);
    }

    #[test]
    fn below_floor_is_not_worth_it() {
        let policy = SharedStorePolicy {
            min_saving_bytes: 1_000,
            ..Default::default()
        };
        let plan = plan_shared_store(
            &[inv("a", vec![chunk(1, 10)]), inv("b", vec![chunk(1, 10)])],
            &policy,
        );
        assert_eq!(plan.verdict, SharedStoreVerdict::NotWorthIt);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.saving_bytes, 10);
        // One job can never save.
        let solo = plan_shared_store(&[inv("a", vec![chunk(1, 10)])], &Default::default());
        assert_eq!(solo.verdict, SharedStoreVerdict::NotWorthIt);
        assert_eq!(solo.saving_bytes, 0);
    }

    #[test]
    fn manifest_adapter_counts_legacy() {
        let manifest = SnapshotManifest {
            version: 1,
            snapshot_id: "s1".into(),
            job_id: "a".into(),
            job_name: "A".into(),
            created_unix: 0,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![
                FileEntry {
                    rel_path: "0-f".into(),
                    size: 100,
                    modified_unix: 0,
                    sha256_hex: "00".repeat(32),
                    chunks: vec![chunk(1, 100)],
                    mode: None,
                    hardlink_of: None,
                },
                FileEntry {
                    rel_path: "0-old".into(),
                    size: 42,
                    modified_unix: 0,
                    sha256_hex: "11".repeat(32),
                    chunks: vec![],
                    mode: None,
                    hardlink_of: None,
                },
            ],
        };
        let inv = inventory_from_manifests("a", &[manifest]);
        assert_eq!(inv.chunks.len(), 1);
        assert_eq!((inv.legacy_files, inv.legacy_bytes), (1, 42));
    }
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-shared-test-{}-{tag}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn two_jobs(root: &Path) -> (BackupJob, BackupJob) {
        // Same content in both sources: every chunk is shared.
        let mut jobs = Vec::new();
        for (name, extra) in [("Alpha", "alpha-only"), ("Beta", "beta-only")] {
            let src = root.join(format!("src-{name}"));
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("shared.txt"), "shared content ".repeat(500)).unwrap();
            fs::write(src.join("own.txt"), extra).unwrap();
            let job = BackupJob::new(name, vec![src], root.join("dest"));
            crate::run_backup(&job, 1_700_000_000).unwrap();
            jobs.push(job);
        }
        let beta = jobs.pop().unwrap();
        let alpha = jobs.pop().unwrap();
        (alpha, beta)
    }

    #[test]
    fn leap20_migration_copies_repoints_retires_and_verifies() {
        let tmp = TempDir::new("migrate");
        let (alpha, beta) = two_jobs(&tmp.0);
        let shared = tmp.0.join("shared-chunks");
        let jobs = vec![alpha.clone(), beta.clone()];
        let plan =
            plan_shared_store_for_jobs(&jobs, &shared, &SharedStorePolicy::default()).unwrap();
        assert_eq!(
            plan.verdict,
            SharedStoreVerdict::Recommend,
            "{}",
            plan.summary()
        );
        assert!(plan.saving_bytes > 0);
        // Wrong fingerprint refuses, writes no marker.
        assert!(execute_shared_store_migration(
            &jobs,
            &shared,
            &SharedStorePolicy::default(),
            "deadbeefdeadbeef",
            true
        )
        .is_err());
        assert_eq!(
            shared_store_marker(&alpha.job_dir()),
            SharedStoreMarker::Absent
        );
        let report = execute_shared_store_migration(
            &jobs,
            &shared,
            &SharedStorePolicy::default(),
            &plan.fingerprint,
            true,
        )
        .unwrap();
        assert!(report.copied_chunks > 0, "{}", report.summary());
        assert!(report.jobs.iter().all(|j| j.repointed));
        assert!(report.jobs.iter().all(|j| j.retired_bytes > 0));
        // Markers honoured: store resolution + verify + GC guard.
        assert_eq!(alpha.chunk_store_dir(), shared);
        assert_eq!(
            shared_store_for_job_dir(&beta.job_dir()),
            Some(shared.clone())
        );
        for job in [&alpha, &beta] {
            let snaps = crate::list_snapshots(job);
            assert_eq!(snaps.len(), 1);
            assert!(verify_snapshot(&snaps[0].dir).unwrap().is_healthy());
            assert!(crate::plan_gc(job).is_err(), "shared GC must refuse");
        }
        // New backup ingests into the shared store (dedup
        // across jobs): unchanged content writes no new chunks.
        let again = crate::run_backup(&beta, 1_700_003_600).unwrap();
        assert_eq!(again.new_chunks, 0);
        // Idempotent re-plan/execute against the same store.
        let plan2 =
            plan_shared_store_for_jobs(&jobs, &shared, &SharedStorePolicy::default()).unwrap();
        let report2 = execute_shared_store_migration(
            &jobs,
            &shared,
            &SharedStorePolicy::default(),
            &plan2.fingerprint,
            true,
        )
        .unwrap();
        assert_eq!(report2.copied_chunks, 0);
        // A different shared store is refused, not repointed.
        assert!(plan_shared_store_for_jobs(
            &jobs,
            &tmp.0.join("elsewhere"),
            &SharedStorePolicy::default()
        )
        .is_err());
    }

    #[test]
    fn leap20_migration_without_retire_keeps_copies_and_corrupt_donor_blocks() {
        let tmp = TempDir::new("keep");
        let (alpha, beta) = two_jobs(&tmp.0);
        let shared = tmp.0.join("shared-chunks");
        let jobs = vec![alpha.clone(), beta.clone()];
        let plan =
            plan_shared_store_for_jobs(&jobs, &shared, &SharedStorePolicy::default()).unwrap();
        let report = execute_shared_store_migration(
            &jobs,
            &shared,
            &SharedStorePolicy::default(),
            &plan.fingerprint,
            false,
        )
        .unwrap();
        assert!(report
            .jobs
            .iter()
            .all(|j| j.retired_bytes == 0 && j.kept_reason.is_some()));
        // Per-job copies still on disk.
        assert!(alpha.job_dir().join("chunks").is_dir());

        // Corrupt every donor copy of one shared chunk in a
        // fresh pair: migration stops before repointing.
        let tmp2 = TempDir::new("corrupt");
        let (a2, b2) = two_jobs(&tmp2.0);
        let shared2 = tmp2.0.join("shared-chunks");
        let jobs2 = vec![a2.clone(), b2.clone()];
        let plan2 =
            plan_shared_store_for_jobs(&jobs2, &shared2, &SharedStorePolicy::default()).unwrap();
        let hash = plan2.top_shared[0].0.clone();
        for job in [&a2, &b2] {
            let path = chunk_path(&job.job_dir().join("chunks"), &hash).unwrap();
            let len = fs::metadata(&path).unwrap().len();
            fs::write(&path, vec![0xEE; len as usize]).unwrap();
        }
        let err = execute_shared_store_migration(
            &jobs2,
            &shared2,
            &SharedStorePolicy::default(),
            &plan2.fingerprint,
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no donor"), "{err}");
        assert_eq!(
            shared_store_marker(&a2.job_dir()),
            SharedStoreMarker::Absent
        );
        // Malformed marker is reported and blocks planning.
        fs::write(a2.job_dir().join(SHARED_STORE_MARKER), "junk\n").unwrap();
        assert!(matches!(
            shared_store_marker(&a2.job_dir()),
            SharedStoreMarker::Malformed(_)
        ));
        assert!(
            plan_shared_store_for_jobs(&jobs2, &shared2, &SharedStorePolicy::default()).is_err()
        );
    }

    fn migrated(tmp: &Path) -> (Vec<BackupJob>, PathBuf) {
        let (alpha, beta) = two_jobs(tmp);
        let shared = tmp.join("shared-chunks");
        let jobs = vec![alpha, beta];
        let plan =
            plan_shared_store_for_jobs(&jobs, &shared, &SharedStorePolicy::default()).unwrap();
        execute_shared_store_migration(
            &jobs,
            &shared,
            &SharedStorePolicy::default(),
            &plan.fingerprint,
            true,
        )
        .unwrap();
        (jobs, shared)
    }

    #[test]
    fn leap21_shared_gc_collects_only_union_unreferenced() {
        let tmp = TempDir::new("gc");
        let (jobs, shared) = migrated(&tmp.0);
        // Plant an orphan chunk + an unrecognized entry.
        let orphan_hash = "ab".repeat(32);
        let orphan = chunk_path(&shared, &orphan_hash).unwrap();
        fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        fs::write(&orphan, b"orphan-bytes").unwrap();
        fs::write(shared.join("README-unknown"), b"keep me").unwrap();
        let plan = plan_shared_store_gc(&jobs, &shared).unwrap();
        assert_eq!(plan.unreferenced.len(), 1, "{}", plan.summary());
        assert_eq!(plan.unreferenced[0].sha256_hex, orphan_hash);
        assert_eq!(plan.reclaimable_bytes, 12);
        assert!(plan.missing_referenced.is_empty());
        assert_eq!(plan.invalid_entries, vec!["README-unknown".to_string()]);
        assert!(plan
            .report_lines()
            .iter()
            .any(|l| l.contains("unreferenced chunk")));
        // Wrong fingerprint deletes nothing.
        assert!(execute_shared_store_gc(&jobs, &shared, "deadbeefdeadbeef").is_err());
        assert!(orphan.exists());
        let report = execute_shared_store_gc(&jobs, &shared, &plan.fingerprint).unwrap();
        assert_eq!(report.deleted_chunks, 1);
        assert_eq!(report.reclaimed_bytes, 12);
        assert!(!orphan.exists());
        assert!(
            shared.join("README-unknown").exists(),
            "unknown entries kept"
        );
        // Referenced chunks survive: both jobs still verify.
        for job in &jobs {
            let snaps = crate::list_snapshots(job);
            assert!(verify_snapshot(&snaps[0].dir).unwrap().is_healthy());
        }
        // Second plan is clean.
        let plan2 = plan_shared_store_gc(&jobs, &shared).unwrap();
        assert!(plan2.unreferenced.is_empty());
    }

    #[test]
    fn leap21_shared_gc_refuses_incomplete_or_mismatched_job_set() {
        let tmp = TempDir::new("gc-refuse");
        let (jobs, shared) = migrated(&tmp.0);
        // Omitting a marker-named job refuses (its refs unknown).
        let err = plan_shared_store_gc(&jobs[..1], &shared).unwrap_err();
        assert!(err.to_string().contains("not supplied"), "{err}");
        // Wrong store refuses.
        let other = tmp.0.join("other-store");
        fs::create_dir_all(&other).unwrap();
        assert!(plan_shared_store_gc(&jobs, &other).is_err());
        // Missing store refuses.
        assert!(plan_shared_store_gc(&jobs, &tmp.0.join("nope")).is_err());
        // Duplicate job refuses.
        let dup = vec![jobs[0].clone(), jobs[0].clone()];
        assert!(plan_shared_store_gc(&dup, &shared).is_err());
        // Empty set refuses.
        assert!(plan_shared_store_gc(&[], &shared).is_err());
        // Malformed marker refuses.
        fs::write(jobs[0].job_dir().join(SHARED_STORE_MARKER), "junk\n").unwrap();
        assert!(plan_shared_store_gc(&jobs, &shared).is_err());
    }

    #[test]
    fn leap21_shared_gc_reports_missing_and_corrupt_referenced() {
        let tmp = TempDir::new("gc-damage");
        let (jobs, shared) = migrated(&tmp.0);
        let plan = plan_shared_store_gc(&jobs, &shared).unwrap();
        assert!(plan.referenced_chunks >= 2);
        // Damage: delete one referenced chunk, truncate another.
        let (on_disk, _) = store_chunks(&shared).unwrap();
        let mut hashes: Vec<String> = on_disk.keys().cloned().collect();
        hashes.sort();
        let missing_path = chunk_path(&shared, &hashes[0]).unwrap();
        fs::remove_file(&missing_path).unwrap();
        let corrupt_path = chunk_path(&shared, &hashes[1]).unwrap();
        let orig_len = fs::metadata(&corrupt_path).unwrap().len();
        fs::write(
            &corrupt_path,
            vec![0u8; (orig_len as usize).saturating_sub(1).max(1)],
        )
        .unwrap();
        let plan2 = plan_shared_store_gc(&jobs, &shared).unwrap();
        assert_eq!(plan2.missing_referenced, vec![hashes[0].clone()]);
        if orig_len > 1 {
            assert_eq!(plan2.corrupt_referenced, vec![hashes[1].clone()]);
        }
        assert!(
            plan2.unreferenced.is_empty(),
            "damaged referenced chunks are never GC candidates"
        );
        // Execute with damage present deletes nothing referenced.
        let report = execute_shared_store_gc(&jobs, &shared, &plan2.fingerprint).unwrap();
        assert_eq!(report.deleted_chunks, 0);
        assert_eq!(report.missing_referenced, 1);
        assert!(corrupt_path.exists());
    }

    #[test]
    fn leap21_shared_gc_stale_plan_refuses_after_new_backup() {
        let tmp = TempDir::new("gc-stale");
        let (jobs, shared) = migrated(&tmp.0);
        let orphan_hash = "cd".repeat(32);
        let orphan = chunk_path(&shared, &orphan_hash).unwrap();
        fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        fs::write(&orphan, b"orphan").unwrap();
        let plan = plan_shared_store_gc(&jobs, &shared).unwrap();
        // New snapshot changes the referenced set/fingerprint.
        crate::run_backup(&jobs[0], 1_700_007_200).unwrap();
        let err = execute_shared_store_gc(&jobs, &shared, &plan.fingerprint).unwrap_err();
        assert!(err.to_string().contains("changed since review"), "{err}");
        assert!(orphan.exists(), "stale plan deletes nothing");
    }
}
