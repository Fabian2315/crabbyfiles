//! Crabby Backup core: local snapshot backup jobs.
//!
//! A job copies one or more source folders/files into a destination
//! folder as immutable, timestamped snapshots:
//!
//! ```text
//! <destination>/<job-id>/snapshots/<snapshot-id>/manifest.txt
//! <destination>/<job-id>/snapshots/<snapshot-id>/files/<empty dirs>
//! <destination>/<job-id>/chunks/<2-hex>/<62-hex>   (chunk store)
//! <destination>/<job-id>/history.log
//! ```
//!
//! Every file in a snapshot is recorded in the manifest with its size,
//! modification time and SHA-256 (foundation's audited pure-Rust
//! `crypto::Sha256`, ADR 0002). File content is stored once in the
//! job's content-addressed chunk store ([`dedup`]): content-defined
//! chunking splits each file, chunks are kept under their SHA-256,
//! and the manifest records the ordered chunk references, so
//! unchanged files, duplicate files and unchanged regions of edited
//! files are stored a single time across all snapshots. A run first
//! scans and hashes the sources, diffs them against the previous
//! snapshot (added / changed / deleted / unchanged), then ingests
//! added+changed files (unchanged files reuse the previous chunk
//! references when the chunks are still present). The new snapshot
//! is built in a `.partial-` directory and renamed into place, so
//! an interrupted run never leaves a half snapshot that looks
//! complete; chunks written by a failed run are unreferenced and
//! reclaimable by plan-first GC ([`dedup::plan_gc`]), never deleted
//! implicitly. Manifests written before dedup have no `chunk`
//! records: those files stay plain under the snapshot's `files/`
//! folder and verify/restore exactly as before.
//!
//! Safety rules, by design:
//! - Nothing outside `destination/<job-id>/` is ever written by a
//!   backup, and restore never deletes anything.
//! - A destination inside a source (or a source inside the
//!   destination) is rejected, so a job cannot back itself up.
//! - Exclude patterns ([`excludes`]) are path-aware globs
//!   evaluated against each entry's path relative to its source
//!   root, directories included: a bare name (`target`, `*.tmp`)
//!   matches at any depth and prunes a matching directory's whole
//!   subtree, `docs/*.md` floats, `/build` anchors to the root,
//!   `build/` is directories-only, `**` spans segments, and a
//!   later `!pattern` re-includes (last match wins, so
//!   `build/` + `!build/keep.txt` keeps exactly that file). A
//!   pruned directory is not recorded and is not recreated empty
//!   on restore; the source root itself is never excluded.
//! - Symlinks in sources are preserved as links, never followed:
//!   each is recorded verbatim (relative, absolute or dangling
//!   target, plus whether it pointed at a file/directory when
//!   scanned, which Windows needs to recreate it) in a `symlink`
//!   manifest record and, where the OS allows creating it, also
//!   materialized under the snapshot's `files/` so verify can
//!   cross-check it (`stored` in the record says which; Windows
//!   without symlink privilege records manifest-only rather than
//!   failing the whole backup). A directory holding only links
//!   is not empty. Restore recreates links plan-first: an
//!   identical existing link is skipped, a different link is
//!   replaced only under Overwrite (the link itself, never its
//!   target), and a regular file/directory blocking a link is
//!   never deleted to make room. Limits: non-UTF-8 link targets
//!   are skipped and counted, link mtimes/ownership are not
//!   recorded, and special files (FIFO/socket/device) are
//!   skipped and counted, not backed up.
//! - Hard links are preserved as one inode, not two copies:
//!   when two or more scanned paths are the same file (Unix
//!   device+inode with link count > 1), the first path in
//!   sorted order is the primary and each other path gets a
//!   `hardlink` manifest record naming it (the secondary still
//!   records its own size/hash/chunks/mode, so it verifies and
//!   can restore alone). Restore lands a secondary as a hard
//!   link to the restored primary — staged beside the
//!   destination and renamed into place like any landing, and
//!   only after the primary's landed bytes hash-match — so
//!   editing one restored path edits the other, exactly as in
//!   the source. An identical-but-separate existing secondary
//!   is re-linked as a metadata-only action on Unix (where
//!   same-inode is checkable). Limits: detection is Unix-only
//!   (std exposes no stable Windows file identity, though a
//!   Unix-made manifest still restores its links on Windows);
//!   a secondary restored without its primary, or onto a
//!   different filesystem than the primary, falls back to a
//!   verified byte copy (content correct, link not recreated);
//!   duplicate content in separate inodes is not a hard link
//!   and is never merged into one. Manifests written before
//!   `hardlink` records parse unchanged (no links recorded).
//! - File metadata is part of the snapshot: each file's permission
//!   mode is recorded in a `mode` manifest record (Unix bits incl.
//!   the executable bit; on Windows the read-only flag maps to
//!   `0444`/`0666`) and restore re-applies it together with the
//!   recorded modification time. Setuid/setgid/sticky bits are
//!   recorded but never re-applied by an unprivileged restore
//!   (masked to `0777`). A target file whose bytes already match
//!   but whose mode/mtime drifted is a metadata-only restore
//!   action, not a silent skip. Manifests written before `mode`
//!   records parse unchanged (`mode: None`: mtime still applies,
//!   permissions are left as the OS default). Directory metadata
//!   is recorded too: every directory the scan walks (source
//!   roots, intermediate folders and empty directories alike)
//!   gets a `dir` manifest record with its modification time and
//!   permission mode, and restore re-applies both after the
//!   contents land, deepest first, so a read-only folder never
//!   blocks its own restore (the sticky bit is kept for
//!   directories; setuid/setgid are recorded but never applied).
//!   A pre-existing target directory whose metadata drifted is a
//!   metadata-only action under every conflict policy, exactly
//!   like a drifted file; a file or symlink blocking a directory
//!   path is a hard conflict, never deleted or followed. The
//!   snapshot's own `files/` folders do not carry the recorded
//!   metadata (a read-only snapshot folder would fight retention
//!   pruning) — the manifest is the record, restore applies it.
//!   Manifests written before `dir` records parse unchanged and
//!   restore without directory metadata. Ownership and xattrs
//!   are not recorded, and directory mtimes are not applied on
//!   Windows (std cannot open a directory handle there; the
//!   read-only flag still maps from the recorded mode).
//! - Mutating operations on one job (backup, chunk-GC execute,
//!   restore execute, retention) serialize on a per-job
//!   inter-process lock ([`lock`]): atomic `create_new`, owner
//!   pid/host/start recorded, contention refused with the owner
//!   named, and a crash-leftover lock is never stolen by age or
//!   pid — only broken explicitly via the plan/confirm flow
//!   (`--lock-break-plan` / `--lock-break-execute`). Read-only
//!   planning/verify take no lock; executes re-validate under it.
//! - Retention pruning only removes snapshot directories that live
//!   directly under this job's `snapshots/` folder and contain a
//!   parseable manifest; it is never run implicitly by a backup.
//! - Restore landing is staged and verified: chunked and legacy
//!   plain files alike are written to a temp file beside the
//!   destination, checked against the manifest SHA-256, fsynced,
//!   and renamed into place (on Windows the replaced file is
//!   renamed aside first and removed only once the new file is
//!   in place, with rollback on failure), so corrupt snapshot
//!   content or a crash mid-restore never truncates or replaces
//!   a good target file. Limit: landing replaces the destination
//!   inode, so hard links to an overwritten target keep the old
//!   bytes (the previous copy-over preserved the inode).
//! - Restore is plan-first: [`plan_restore`] classifies every file
//!   against the target (copy / overwrite / skip / keep-both / fail)
//!   before [`execute_restore`] touches anything. Directories that
//!   hold no backed-up file (empty, or only excluded/skipped
//!   content) are recorded in the manifest as `empty-dir` records
//!   and recreated by restore; manifests written before that record
//!   existed simply have none and parse unchanged.
//! - Integrity is deep, not manifest-deep: [`verify_snapshot`] also
//!   flags files present on disk but absent from the manifest, and
//!   [`integrity`] checks the parent chain across snapshots and
//!   plans repairs from hash-verified donor snapshots. Note the
//!   honest limit: a manifest has no signature, so someone who can
//!   rewrite both a file and its manifest entry defeats local
//!   verification; this catches corruption and partial tampering,
//!   not a fully privileged attacker. Each manifest does record
//!   the SHA-256 of its parent manifest's canonical text, so
//!   rewriting or splicing an older snapshot breaks the chain
//!   link its child recorded (tamper-evident, not tamper-proof).
//!
//! Scheduling decisions live in [`planning`]; [`daemon`] is the
//! run-due-once tick a host scheduler (Crabby Shell service, OS
//! scheduler, or `crabby-backup --daemon-once <jobs-file>`)
//! invokes periodically. It is not an installed OS service by
//! itself, and retention is never run implicitly.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use foundation::crypto::Sha256;

pub mod agent;
pub mod bundle;
pub use bundle::{
    execute_bundle_import, execute_bundle_import_with_trust, export_bundle, inspect_bundle,
    inspect_bundle_with_trust, plan_bundle_import, plan_bundle_import_with_trust, BundleImportPlan,
    BundleImportReport, BundleInfo, BundleTrustPolicy,
};
pub mod dedup;
pub use dedup::{
    chunk_path, chunk_present, chunk_ranges, chunk_refs, decode_stored_chunk,
    encode_chunk_for_store, execute_gc, plan_gc, read_chunk_plain, store_chunk_plain, ChunkRef,
    GcChunk, GcPlan, GcReport, CHUNK_CONTAINER_MAGIC, CHUNK_MAX_LEN, CHUNK_MIN_LEN,
};
pub mod encryption;
pub use encryption::{
    decrypt_file as decrypt_backup_file, encrypt_file as encrypt_backup_file, inspect_encrypted,
    is_encrypted_file, EncryptedHeader,
};
pub mod envelope;
pub use envelope::{
    add_or_replace_recovery_slot, combine_recovery_shares, generate_recovery_key, inspect_envelope,
    inspect_recovery_share, is_envelope_file, open_envelope_file, open_snapshot_envelope,
    recovery_key_fingerprint, remove_recovery_slot, reseal_envelope, rotate_envelope_password,
    seal_file_envelope, seal_snapshot_envelope, split_recovery_key, verify_envelope_credential,
    Credential, EnvelopeInfo, EnvelopeMetadata, PayloadKind, SealReport, SnapshotOpenReport,
    SnapshotSealReport, ENVELOPE_MAGIC,
};
pub mod shamir;
pub use shamir::{combine_shares, split_secret, Share, ShareInfo};
pub mod envelope_cli;
pub use envelope_cli::{envelope_command_requested, envelope_inspect_lines, run_envelope_cli};
pub mod compare;
pub mod coverage;
pub use coverage::{
    plan_coverage, project_coverage, CoverageFinding, CoverageGap, CoveragePlan, CoveragePoint,
    CoveragePolicy, CoverageVerdict, FindingSeverity, LocationClass, MAX_COVERAGE_POINTS,
    MAX_COVERAGE_POLICY_TEXT_BYTES, MAX_GAPS_LISTED,
};
pub mod diffplan;
pub mod drill;
pub use diffplan::{
    diff_manifests_detailed, diff_snapshots_detailed, dry_run_restore, parse_conflict_policy,
    summarize_plan, EntryKind, KeptNewer, KeptNewerReason, KindChange, LargestChange, MovedFile,
    RestoreDryRun, SnapshotDiffDetail, MAX_LARGEST_CHANGES,
};
pub use drill::{
    append_drill_record, apply_drill_history, assess_drill_outcome, drill_points_for_job,
    load_drill_history, plan_drill, DrillDue, DrillFinding, DrillOutcome, DrillOutcomeAssessment,
    DrillOutcomeVerdict, DrillPlan, DrillPoint, DrillPolicy, DrillRecord, DrillStep, DrillStepKind,
    DrillVerdict, DRILL_HISTORY_NAME, MAX_DRILL_HISTORY_ENTRIES, MAX_DRILL_HISTORY_READ_BYTES,
    MAX_DRILL_POINTS, MAX_DRILL_POLICY_TEXT_BYTES,
};
pub mod excludes;
pub use excludes::{
    ExcludeCheck, ExcludeCheckReport, ExcludeDiagnostic, ExcludeDiagnosticKind, ExcludePattern,
    ExcludeSet, ExcludeTraceStep, MAX_EXCLUDE_CHECK_PATHS, MAX_EXCLUDE_PATTERNS,
};
pub mod daemon;
pub mod editor;
pub use editor::{
    create_job_in_file, cycle_schedule, execute_delete_job, orchestration_text,
    parse_excludes_field, parse_orchestration_text, parse_retention_text, parse_schedule_text,
    parse_sources_field, plan_delete_job, retention_text, schedule_text, set_job_enabled_in_file,
    unique_job_id, update_job_in_file, DeleteJobPlan, JobDraft,
};
pub mod i18n;
pub use compare::{
    compare_manifests, compare_snapshots, estimate_plan, plan_selective_restore, RestoreEstimate,
    RestoreSelection, SnapshotDiff,
};
pub use daemon::{
    backoff_secs, daemon_state_path, default_jobs_path, load_daemon_state, load_jobs_file,
    parse_jobs_file, plan_due_orchestration, run_daemon_loop, run_due_jobs,
    run_due_jobs_orchestrated, save_jobs_file, serialize_jobs_file, DaemonJobState,
    DaemonLoopConfig, DaemonLoopReport, JobOutcome, JobTickReport, OrchestratedTickReport,
    BASE_BACKOFF_SECS, DAEMON_STATE_NAME, MAX_BACKOFF_SECS,
};
pub mod integrity;
pub mod lock;
pub mod orchestration;
pub use lock::{
    execute_lock_break, plan_lock_break, JobLock, LockBreakEntry, LockBreakPlan, LockOwner,
    JOB_LOCK_NAME, LEGACY_DAEMON_LOCK_NAME,
};
pub use orchestration::{
    plan_orchestration, simulate_outcomes, DeferredJob, FailurePolicy, JobNode, JobOrchestration,
    OrchestrationPlan, OrchestrationPolicy, OutcomeSimulation, PlannedJob, SimulatedOutcome, Wave,
    MAX_AGING_BONUS, MAX_ORCHESTRATION_EDGES, MAX_ORCHESTRATION_JOBS,
};
pub mod planning;
pub mod retention;
pub mod retention_integrity;
pub use retention::{
    compare_policies, compare_policies_in_zone, plan_prune, plan_prune_in_zone, project_prune,
    project_prune_in_zone, GateSeverity, KeepReason, PlanVerdict, PolicyDiff, PruneAction,
    PruneDecision, PrunePlan, PrunePolicy, PruneProjection, SafetyGate, SnapshotMeta,
    MAX_POLICY_TEXT_BYTES, MAX_RETENTION_SNAPSHOTS,
};
pub use retention_integrity::{
    catalog_consistency, catalog_report_lines, discard_partial_snapshots, discard_report_lines,
    job_shell_from_dir, list_partial_snapshots, partial_report_lines, CatalogReport,
    DiscardPartialReport, PartialKind, PartialSnapshot, MAX_CATALOG_REPORT_ROWS,
};
pub mod service;
pub mod signing;
pub use signing::{
    execute_key_rotation, generate_signing_key, key_id as signing_key_id, load_public_key,
    load_signature_text, load_signing_seed, parse_hex_32, plan_key_rotation, public_key_for_seed,
    sign_all_manifests, sign_manifest, signature_path, verify_job_signatures,
    verify_manifest_signature, verify_signature_text, ManifestSignature, RotationPlan,
    RotationReport, RotationRow, SignatureReport, SignatureVerdict, MAX_TRUSTED_KEYS,
    SIGNATURE_NAME,
};
pub mod backup_set;
pub mod catalog_search;
pub mod encryption_audit;
pub mod hooks;
pub mod job_deps;
pub mod job_health;
pub mod job_materialize;
pub mod job_priority;
pub mod job_templates;
pub mod media_rotation;
pub mod notification_rules;
pub mod recovery_kit;
pub mod restore_compare;
pub mod restore_remap;
pub mod restore_tags;
pub mod resume;
pub use resume::{
    find_resumable, job_fingerprint, load_checkpoint, parse_checkpoint, Checkpoint, CheckpointFile,
    ResumablePartial, CHECKPOINT_NAME, MAX_CHECKPOINT_BYTES,
};
pub mod shared_store;
pub mod target_health;
pub mod timeline;
pub mod transfer_enforce;
pub mod transfer_window;
pub mod verify_plan;
pub mod verify_schedule;
pub mod zone_tick;
pub use backup_set::{
    backup_sets_path, load_backup_sets, save_backup_sets, BackupSet, BackupSets, ConflictStrategy,
    SetJob,
};
pub use catalog_search::{
    catalog_search_path, load_catalog_search, pattern_matches as catalog_pattern_matches,
    save_catalog_search, search_across_jobs, CatalogQuery, CatalogSearchBook, CrossJobHit,
    CrossJobSearch,
};
pub use encryption_audit::{
    encryption_audit_path, load_encryption_audit, save_encryption_audit, Algorithm, AuditEntry,
    EncryptionAuditBook,
};
pub use hooks::{
    hooks_path, load_hooks, save_hooks, Hook, HookFailure, HookPhase, HookRunOutcome,
    HookRunReport, HookRunStatus, HooksBook,
};
pub use job_deps::{
    job_deps_path, load_job_deps, save_job_deps, JobDepsBook, JobNode as DepJobNode,
};
pub use job_health::{
    job_health_path, load_job_health, save_job_health, JobHealthBook, JobHealthEntry,
};
pub use job_materialize::{
    apply_set_to_jobs_file, expand_path_label, instantiate_template_to_jobs_file, materialize_set,
    materialize_template, parse_retention_label,
};
pub use job_priority::{
    job_priority_path, load_job_priority, save_job_priority, JobPriorityBook, PriorityJob,
};
pub use job_templates::{
    job_templates_path, load_job_templates, save_job_templates, JobTemplate, JobTemplates,
};
pub use media_rotation::{
    load_media_rotation, media_rotation_path, save_media_rotation, MediaItem, MediaKind,
    MediaRotationBook, MediaState,
};
pub use notification_rules::{
    load_notification_rules, notification_rules_path, save_notification_rules, NotificationRule,
    NotificationRulesBook,
};
pub use planning::{
    assess_job, assess_jobs, gfs_prune_candidates, last_success_from_history, plan_gfs_retention,
    CatchUpPolicy, DueAssessment, DueState, GfsDecision, GfsPolicy,
};
pub use recovery_kit::{
    kit_path, load_kit, save_kit, validate_fingerprint, EscrowChoice, RecoveryKitPlan,
};
pub use restore_compare::{
    load_restore_compare, restore_compare_path, save_restore_compare, RestoreCompareBook,
    RestoreComparePoint,
};
pub use restore_remap::{
    load_restore_remap, normalise_path as restore_remap_normalise_path, restore_remap_path,
    save_restore_remap, ConflictStrategy as RemapConflictStrategy, RemapRule, RestoreFile,
    RestoreRemapBook, RestoreRemapPlan,
};
pub use restore_tags::{
    load_restore_tags, restore_tags_path, save_restore_tags, RestorePoint, RestoreTagsBook,
};
pub use service::{
    assess_job_local, install_stop_signals, local_schedule_label, new_stop_flag, next_after_local,
    plan_service, stop_signal_received, GapPolicy, OverlapPolicy, ServiceFile, ServiceKind,
    ServicePlan, TimeZone,
};
pub use shared_store::{
    execute_shared_store_gc, execute_shared_store_migration, inventory_from_manifests,
    plan_shared_store, plan_shared_store_for_jobs, plan_shared_store_gc, shared_store_for_job_dir,
    shared_store_marker, JobChunkInventory, JobSharing, SharedGcPlan, SharedGcReport,
    SharedStoreJobReport, SharedStoreMarker, SharedStoreMigrationReport, SharedStorePlan,
    SharedStorePolicy, SharedStoreStep, SharedStoreVerdict, MAX_SHARED_CHUNK_REFS, MAX_SHARED_JOBS,
    MAX_SHARED_LISTED, SHARED_STORE_MARKER,
};
pub use target_health::{
    load_target_health, parse_target_spec, save_target_health, target_health_path, Reachability,
    TargetHealth, TargetHealthBook, TargetKind,
};
pub use timeline::{
    ChainHealth, Churn, ChurnEntry, ChurnKind, DeletedFile, FileVersion, QuotaForecast,
    SnapshotGrowth, Timeline, TimelineReportOptions, TimelineRestoreAction, TimelineRestoreKind,
    TimelineRestorePlan, MAX_TIMELINE_RESULTS, MAX_TIMELINE_SNAPSHOTS,
};
pub use transfer_enforce::{pacing_rate_kib, window_gate, EnvState, Pacer, ThrottleBucket};
pub use transfer_window::{
    clock_label, load_window, parse_clock, save_window, window_path, MeteredPolicy, TransferWindow,
    WindowAssessment,
};
pub use verify_plan::{
    plan_verification, prune_guard, ChecksumTier, FindingKind, PruneGuardReport, PruneRefusal,
    RestorePointKind, RestorePointMeta, VerificationPlan, VerifyAction, VerifyDecision,
    VerifyEntry, VerifyEntryKind, VerifyFinding, VerifyGate, VerifyPolicy, MAX_CHAIN_DEPTH,
    MAX_FINDINGS_PER_POINT, MAX_SAMPLE_PATHS_LISTED, MAX_VERIFY_ENTRIES, MAX_VERIFY_POINTS,
    MAX_VERIFY_POLICY_TEXT_BYTES,
};
pub use verify_schedule::{
    load_verify_history, run_and_record_verification, save_verify_history,
    set_verification_schedule, verify_schedule_path, IntegrityRecord, VerifyAssessment,
    VerifyDueState, VerifyHistory, VerifySchedule, VerifyTier, MAX_VERIFY_RECORDS,
};
pub use zone_tick::{
    plan_zone_tick, run_zone_tick, ZoneDecision, ZoneTickEntry, ZoneTickPlan, ZoneTickReport,
};

pub const MANIFEST_VERSION: u32 = 1;
pub const MANIFEST_NAME: &str = "manifest.txt";
pub const HISTORY_NAME: &str = "history.log";
/// Largest manifest [`read_manifest_text`] will load. Generous
/// (a multi-million-file snapshot manifest is legitimately
/// large) but bounded, so a hostile or runaway `manifest.txt`
/// is refused by size instead of being read into memory whole.
pub const MAX_MANIFEST_BYTES: u64 = 512 * 1024 * 1024;
/// Most records one manifest may carry. Above any real snapshot
/// this suite produces; a spliced manifest past it is refused
/// rather than parsed into unbounded vectors.
pub const MAX_MANIFEST_RECORDS: usize = 16_000_000;
/// Largest tail of `history.log` [`load_history`] reads. The log
/// is append-only and unbounded on disk; readers only ever show
/// recent entries, so the read is bounded to the newest bytes.
pub const MAX_HISTORY_READ_BYTES: u64 = 4 * 1024 * 1024;

/// Read a snapshot's manifest text with the size bound above.
/// Every manifest consumer (list/verify/plan/compare/GC/restore
/// preflight) goes through here so the bound cannot be bypassed
/// by picking a different entry point.
pub fn read_manifest_text(snapshot_dir: &Path) -> Result<String> {
    let path = snapshot_dir.join(MANIFEST_NAME);
    let mut bytes = Vec::new();
    // A symlinked manifest is a forged snapshot identity
    // pointing outside the snapshot; never follow it.
    open_regular_no_follow(&path)
        .map_err(|e| BackupError::NotFound(format!("manifest in {}: {e}", snapshot_dir.display())))?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return invalid(format!(
            "manifest in {} is larger than {MAX_MANIFEST_BYTES} bytes; refusing to load it",
            snapshot_dir.display()
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        BackupError::Invalid(format!(
            "manifest in {} is not valid UTF-8",
            snapshot_dir.display()
        ))
    })
}

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub enum BackupError {
    Io(io::Error),
    Invalid(String),
    NotFound(String),
    /// Another operation holds the job's inter-process lock
    /// (see [`lock`]); the message names the recorded owner.
    Locked(String),
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackupError::Io(e) => write!(f, "{e}"),
            BackupError::Invalid(m) => write!(f, "invalid: {m}"),
            BackupError::NotFound(m) => write!(f, "not found: {m}"),
            BackupError::Locked(m) => write!(f, "locked: {m}"),
        }
    }
}
impl std::error::Error for BackupError {}
impl From<io::Error> for BackupError {
    fn from(e: io::Error) -> Self {
        BackupError::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, BackupError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(BackupError::Invalid(msg.into()))
}

// ---------------------------------------------------------------- schedule

/// When a job should run. Times are UTC in the model (the UI labels
/// them as such); converting a user's local wall-clock choice to UTC
/// is the caller's job until the platform layer exposes timezones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schedule {
    Manual,
    Hourly,
    Daily {
        hour: u8,
        minute: u8,
    },
    /// `weekday`: 0 = Sunday .. 6 = Saturday.
    Weekly {
        weekday: u8,
        hour: u8,
        minute: u8,
    },
    /// Monthly on `day` (1..=31), clamped to the month's
    /// last day in shorter months (a day-31 job runs Feb
    /// 28/29, never skips February). Leap-18.
    Monthly {
        day: u8,
        hour: u8,
        minute: u8,
    },
}

/// Days in a Gregorian month.
pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Unix seconds for a UTC civil date/time (inverse of
/// [`civil_from_unix`], Howard Hinnant's days-from-civil).
pub fn unix_from_civil(year: i64, month: u32, day: u32, hour: u32, minute: u32) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days.max(0) as u64) * 86_400 + hour as u64 * 3600 + minute as u64 * 60
}

impl Schedule {
    pub fn validate(&self) -> Result<()> {
        let hm = |h: u8, m: u8| -> Result<()> {
            if h > 23 || m > 59 {
                return invalid(format!("time {h:02}:{m:02} is not a clock time"));
            }
            Ok(())
        };
        match *self {
            Schedule::Manual | Schedule::Hourly => Ok(()),
            Schedule::Daily { hour, minute } => hm(hour, minute),
            Schedule::Weekly {
                weekday,
                hour,
                minute,
            } => {
                if weekday > 6 {
                    return invalid("weekday must be 0 (Sun) .. 6 (Sat)");
                }
                hm(hour, minute)
            }
            Schedule::Monthly { day, hour, minute } => {
                if !(1..=31).contains(&day) {
                    return invalid("monthly day must be 1 .. 31");
                }
                hm(hour, minute)
            }
        }
    }

    pub fn label(&self) -> String {
        match *self {
            Schedule::Manual => "Manual only".into(),
            Schedule::Hourly => "Every hour".into(),
            Schedule::Daily { hour, minute } => format!("Daily at {hour:02}:{minute:02} UTC"),
            Schedule::Weekly {
                weekday,
                hour,
                minute,
            } => format!(
                "Weekly on {} at {hour:02}:{minute:02} UTC",
                WEEKDAYS[(weekday % 7) as usize]
            ),
            Schedule::Monthly { day, hour, minute } => {
                format!("Monthly on day {day} at {hour:02}:{minute:02} UTC")
            }
        }
    }

    /// Next run strictly after `now_unix` (UTC), or `None` for manual.
    /// An invalid schedule (hour 24, weekday 7, monthly day 0 --
    /// a hostile or spliced jobs file that skipped validation)
    /// also yields `None`: fail closed, never a run time
    /// computed from numbers that are not a clock time.
    pub fn next_after(&self, now_unix: u64) -> Option<u64> {
        if self.validate().is_err() {
            return None;
        }
        const DAY: u64 = 86_400;
        match *self {
            Schedule::Manual => None,
            Schedule::Hourly => Some((now_unix / 3600 + 1) * 3600),
            Schedule::Daily { hour, minute } => {
                let day_start = now_unix - now_unix % DAY;
                let at = day_start + hour as u64 * 3600 + minute as u64 * 60;
                Some(if at > now_unix { at } else { at + DAY })
            }
            Schedule::Weekly {
                weekday,
                hour,
                minute,
            } => {
                // 1970-01-01 was a Thursday (weekday 4 with Sun = 0).
                let today = ((now_unix / DAY + 4) % 7) as u8;
                let mut delta = (weekday + 7 - today) % 7;
                let day_start = now_unix - now_unix % DAY;
                let mut at =
                    day_start + delta as u64 * DAY + hour as u64 * 3600 + minute as u64 * 60;
                if at <= now_unix {
                    delta += 7;
                    at += 7 * DAY;
                    let _ = delta;
                }
                Some(at)
            }
            Schedule::Monthly { day, hour, minute } => {
                let (year, month, ..) = civil_from_unix(now_unix);
                let at_in = |y: i64, m: u32| {
                    let d = (day as u32).min(days_in_month(y, m));
                    unix_from_civil(y, m, d, hour as u32, minute as u32)
                };
                let at = at_in(year, month);
                if at > now_unix {
                    Some(at)
                } else if month == 12 {
                    Some(at_in(year + 1, 1))
                } else {
                    Some(at_in(year, month + 1))
                }
            }
        }
    }
}

pub const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

// ---------------------------------------------------------------- retention

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    /// Always keep at least this many newest snapshots (>= 1).
    pub keep_last: usize,
    /// Also keep snapshots younger than this many days, if set.
    pub keep_days: Option<u64>,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            keep_last: 7,
            keep_days: Some(30),
        }
    }
}

/// Upper bounds a validated job may declare. Retention numbers
/// come from a jobs file / editor text, so an absurd value is a
/// typo or a hostile file, not a policy: `keep_days` near
/// `u64::MAX` would overflow the age math, and a `keep_last` in
/// the millions only ever means "never prune" spelled wrong.
pub const MAX_KEEP_LAST: usize = 10_000;
pub const MAX_KEEP_DAYS: u64 = 36_500; // 100 years
pub const MAX_JOB_SOURCES: usize = 256;
pub const MAX_JOB_EXCLUDES: usize = 1_024;
pub const MAX_JOB_NAME_CHARS: usize = 256;

impl Retention {
    pub fn label(&self) -> String {
        match self.keep_days {
            Some(d) => format!("Keep last {} / {} days", self.keep_last, d),
            None => format!("Keep last {}", self.keep_last),
        }
    }

    /// Snapshot ids that may be pruned at `now`, oldest first.
    /// Pure: decides, deletes nothing. The newest snapshot is never
    /// pruned, whatever the numbers say. Input order is not
    /// trusted: a scrambled catalog listing must not make
    /// keep-last protect the oldest snapshots instead of the
    /// newest, so the pairs are sorted here exactly as the GFS
    /// and retention planners sort theirs.
    pub fn prune_candidates(&self, snapshots: &[(String, u64)], now_unix: u64) -> Vec<String> {
        let mut snapshots: Vec<(String, u64)> = snapshots.to_vec();
        snapshots.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let snapshots = &snapshots[..];
        let keep_last = self.keep_last.max(1);
        // Decide keeps first, by id: if a duplicated id appears
        // both inside and outside the keep window (corrupt
        // listing), the keep wins and the id is never emitted
        // twice. Future-dated snapshots are kept, matching GFS:
        // clock skew must not make the newest restore point
        // look ancient.
        // keep_last counts newest non-future snapshots: future
        // ones are kept separately and must not shrink the
        // window (a clock-skewed run must not evict the real
        // newest restore points from keep-last).
        let non_future = snapshots.iter().filter(|(_, c)| *c <= now_unix).count();
        let mut keep_ids: HashSet<&str> = HashSet::new();
        let mut non_future_seen = 0usize;
        for (id, created) in snapshots {
            let among_newest = if *created <= now_unix {
                non_future_seen += 1;
                non_future - non_future_seen < keep_last
            } else {
                false
            };
            let young = *created > now_unix
                || self
                    .keep_days
                    .map(|d| now_unix.saturating_sub(*created) <= d.saturating_mul(86_400))
                    .unwrap_or(false);
            if among_newest || young || id.is_empty() {
                keep_ids.insert(id.as_str());
            }
        }
        let mut out: Vec<String> = Vec::new();
        for (id, _) in snapshots {
            if !keep_ids.contains(id.as_str()) && !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }
}

// ---------------------------------------------------------------- job model

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupJob {
    /// Stable slug used as the folder name under the destination.
    pub id: String,
    pub name: String,
    pub sources: Vec<PathBuf>,
    pub destination: PathBuf,
    pub schedule: Schedule,
    pub retention: Retention,
    pub enabled: bool,
    /// Exclude patterns to skip (see [`excludes`] for the glob
    /// language): bare names match at any depth and prune
    /// directories, `/` patterns match source-relative paths,
    /// trailing `/` is directories-only, `!` re-includes.
    pub excludes: Vec<String>,
    /// Multi-job orchestration settings (Leap-22): priority,
    /// dependencies, exclusive group, resource estimates.
    /// Default = no dependencies, unit resources.
    pub orchestration: orchestration::JobOrchestration,
    /// Auto-signing key custody (Leap-25): when set, every
    /// backup signs its manifest with this seed file before
    /// the snapshot lands. The seed never passes through the
    /// agent facade; the jobs file holds only the path.
    pub signing_key_file: Option<PathBuf>,
}

impl BackupJob {
    pub fn new(name: impl Into<String>, sources: Vec<PathBuf>, destination: PathBuf) -> Self {
        let name = name.into();
        Self {
            id: slugify(&name),
            name,
            sources,
            destination,
            schedule: Schedule::Daily { hour: 2, minute: 0 },
            retention: Retention::default(),
            enabled: true,
            excludes: vec!["*.tmp".into(), ".DS_Store".into()],
            orchestration: orchestration::JobOrchestration::default(),
            signing_key_file: None,
        }
    }

    pub fn job_dir(&self) -> PathBuf {
        self.destination.join(&self.id)
    }
    pub fn snapshots_dir(&self) -> PathBuf {
        self.job_dir().join("snapshots")
    }
    /// Content-addressed chunk store shared by all snapshots of
    /// this job (see [`dedup`]). Leap-20: a job repointed at a
    /// cross-job shared store by a `shared-store.txt` marker
    /// ingests/verifies/restores against that store instead,
    /// so new backups deduplicate across jobs too. A malformed
    /// marker is ignored here (per-job store, which then
    /// verifies loudly as missing after a retire) and refused
    /// by migration, never guessed around.
    pub fn chunk_store_dir(&self) -> PathBuf {
        shared_store::shared_store_for_job_dir(&self.job_dir())
            .unwrap_or_else(|| self.job_dir().join("chunks"))
    }

    /// Shape checks that do not touch the filesystem, plus the
    /// source/destination containment rule. Source existence is
    /// checked at scan time so a job can be edited while a drive is
    /// unplugged.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return invalid("job name is empty");
        }
        // Name and paths are recorded/rendered identities
        // (manifest header, jobs file): control or invisible
        // format characters spoof them, and the manifest
        // reader already refuses them in sources (proof100).
        if self.name.chars().any(|c| c.is_control()) || has_invisible_format(&self.name) {
            return invalid("job name contains control or invisible format characters");
        }
        for path in self
            .sources
            .iter()
            .chain(std::iter::once(&self.destination))
            .chain(self.signing_key_file.iter())
        {
            if let Some(text) = path.to_str() {
                if text.chars().any(|c| c.is_control()) || has_invisible_format(text) {
                    return invalid(format!(
                        "job path {text:?} contains control or invisible format characters"
                    ));
                }
            }
        }
        if self.name.chars().count() > MAX_JOB_NAME_CHARS {
            return invalid(format!(
                "job name is longer than {MAX_JOB_NAME_CHARS} characters"
            ));
        }
        if self.sources.len() > MAX_JOB_SOURCES {
            return invalid(format!("job has more than {MAX_JOB_SOURCES} sources"));
        }
        if self.excludes.len() > MAX_JOB_EXCLUDES {
            return invalid(format!(
                "job has more than {MAX_JOB_EXCLUDES} exclude patterns"
            ));
        }
        if self.retention.keep_last > MAX_KEEP_LAST {
            return invalid(format!("retention keep_last exceeds {MAX_KEEP_LAST}"));
        }
        if self.retention.keep_days.is_some_and(|d| d > MAX_KEEP_DAYS) {
            return invalid(format!("retention keep_days exceeds {MAX_KEEP_DAYS}"));
        }
        if self.id.is_empty() || self.id != slugify(&self.id) {
            return invalid(format!("job id {:?} is not a safe slug", self.id));
        }
        if self.sources.is_empty() {
            return invalid("job has no sources");
        }
        if self.destination.as_os_str().is_empty() {
            return invalid("job has no destination");
        }
        self.schedule.validate()?;
        self.orchestration
            .validate(&self.id)
            .map_err(|e| BackupError::Invalid(format!("job {:?}: {e}", self.id)))?;
        // A malformed exclude pattern is a job error, reported by
        // pattern text, never a pattern that silently matches
        // nothing while the job backs up what it meant to skip.
        ExcludeSet::parse_all(&self.excludes)?;
        if self.retention.keep_last == 0 {
            return invalid("retention must keep at least 1 snapshot");
        }
        let dest = absolute_lexical(&self.destination);
        for src in &self.sources {
            let src_abs = absolute_lexical(src);
            if dest.starts_with(&src_abs) {
                return invalid(format!(
                    "destination {} is inside source {}",
                    dest.display(),
                    src_abs.display()
                ));
            }
            if src_abs.starts_with(&dest) {
                return invalid(format!(
                    "source {} is inside destination {}",
                    src_abs.display(),
                    dest.display()
                ));
            }
        }
        // The auto-sign seed must never be inside a source (it
        // would be ingested and exported as plaintext chunk
        // content) or inside the destination (snapshot readers
        // would hold the signing key). Lexical check, matching
        // the source/destination rule above; a symlinked parent
        // aliasing a source is not resolved here.
        if let Some(seed) = &self.signing_key_file {
            let seed_abs = absolute_lexical(seed);
            if seed_abs.starts_with(&dest) {
                return invalid(
                    "signing key file is inside the destination; keep the seed outside the backup",
                );
            }
            for src in &self.sources {
                if seed_abs.starts_with(absolute_lexical(src)) {
                    return invalid(
                        "signing key file is inside a source; it would be backed up in plaintext",
                    );
                }
            }
        }
        // Overlapping sources would back the same files up twice
        // under two rel-path prefixes and make restore land them
        // twice; a duplicate is the same mistake spelled twice.
        let absolutes: Vec<PathBuf> = self.sources.iter().map(|s| absolute_lexical(s)).collect();
        for (i, a) in absolutes.iter().enumerate() {
            for b in &absolutes[i + 1..] {
                if a == b || a.starts_with(b) || b.starts_with(a) {
                    return invalid(format!(
                        "sources {} and {} overlap; list each tree once",
                        a.display(),
                        b.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// The job's parsed exclude patterns (validated by
    /// [`BackupJob::validate`]; parsing again here keeps the scan
    /// honest for a job built without validation).
    fn exclude_set(&self) -> Result<ExcludeSet> {
        ExcludeSet::parse_all(&self.excludes)
    }
}

pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = true; // also trims leading dashes
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Absolute path without touching the filesystem (no symlink
/// resolution): joins the cwd if needed and folds `.` / `..`
/// lexically. Good enough for the containment guard; the scan itself
/// never follows symlinks.
fn absolute_lexical(p: &Path) -> PathBuf {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

// ---------------------------------------------------------------- manifest

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// POSIX-style path inside the snapshot, e.g.
    /// `0-documents/reports/q1.pdf`. The `N-` prefix is the source
    /// index, so two sources with the same folder name cannot clash.
    pub rel_path: String,
    pub size: u64,
    pub modified_unix: u64,
    pub sha256_hex: String,
    /// Ordered content-addressed chunks holding this file's bytes
    /// in the job's chunk store (see [`dedup`]). Empty means a
    /// legacy plain file under the snapshot's `files/` folder
    /// (manifests written before dedup); a chunked empty file has
    /// one zero-length chunk, so the two are never ambiguous.
    pub chunks: Vec<ChunkRef>,
    /// Recorded permission mode (Unix bits `0o0000..=0o7777`,
    /// incl. executable and setuid/setgid/sticky; Windows maps
    /// read-only to `0o444`, writable to `0o666`). `None` on
    /// manifests written before `mode` records existed.
    pub mode: Option<u32>,
    /// Primary path this file was hard-linked to in the source
    /// (same inode; see crate docs), when this is a secondary
    /// path of a hard-link group. `None` for the primary, for
    /// unlinked files, and on manifests written before
    /// `hardlink` records existed. The primary always sorts
    /// before the secondary and is never itself a secondary.
    pub hardlink_of: Option<String>,
}

impl FileEntry {
    pub fn is_chunked(&self) -> bool {
        !self.chunks.is_empty()
    }
}

/// What a symlink pointed at when scanned. Unix links carry no
/// such distinction, but Windows must choose file- vs
/// directory-symlink at creation, and a dangling link's kind is
/// honestly `Unknown` (restore then tries file, then directory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkTargetKind {
    File,
    Dir,
    Unknown,
}

impl LinkTargetKind {
    fn code(&self) -> &'static str {
        match self {
            LinkTargetKind::File => "file",
            LinkTargetKind::Dir => "dir",
            LinkTargetKind::Unknown => "unknown",
        }
    }
    fn from_code(s: &str) -> Option<Self> {
        Some(match s {
            "file" => LinkTargetKind::File,
            "dir" => LinkTargetKind::Dir,
            "unknown" => LinkTargetKind::Unknown,
            _ => return None,
        })
    }
}

/// One preserved symlink: snapshot-relative path plus the exact
/// target text read from the source link (never resolved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymlinkEntry {
    pub rel_path: String,
    /// Verbatim target: relative, absolute or dangling.
    pub target: String,
    pub target_kind: LinkTargetKind,
    /// True when the link was also materialized under the
    /// snapshot's `files/` (verify cross-checks it there).
    /// False is the manifest-only record left when the OS
    /// refused link creation during backup (e.g. Windows
    /// without symlink privilege); restore uses the manifest
    /// either way.
    pub stored: bool,
}

/// Longest link target a manifest may record. Real targets are
/// bounded by the OS path limit; anything longer is splicing.
pub const MAX_LINK_TARGET_LEN: usize = 8192;

/// One recorded directory: snapshot-relative path plus the
/// modification time and permission mode it had when scanned.
/// Recorded for every directory the scan walks — source roots,
/// intermediate folders holding files/links, and empty
/// directories — so restore can recreate the folder structure
/// with its metadata, not just its shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub rel_path: String,
    /// Modification time (unix seconds; 0 = unknown, not applied).
    pub modified_unix: u64,
    /// Recorded permission mode (Unix bits `0o0000..=0o7777`,
    /// incl. sticky/setuid/setgid; Windows maps the directory
    /// read-only flag to `0o555`, writable to `0o777`). `None`
    /// when the platform exposes no mode to record.
    pub mode: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub version: u32,
    pub snapshot_id: String,
    pub job_id: String,
    pub job_name: String,
    pub created_unix: u64,
    pub parent_id: Option<String>,
    /// SHA-256 of the parent manifest's canonical text. This is a
    /// tamper-evident chain link, not a signature: rewriting a
    /// parent manifest (e.g. to bless tampered bytes, or splicing
    /// in an older snapshot) breaks the child's recorded digest.
    /// `None` on the first snapshot and on legacy manifests.
    pub parent_manifest_sha256: Option<String>,
    /// Display labels of the sources, in job order.
    pub sources: Vec<String>,
    /// Snapshot-relative paths of directories holding no backed-up
    /// file in their subtree (truly empty, or only excluded /
    /// skipped-symlink content), sorted. Nested empty directories
    /// are each listed, as is a source root that backed up no
    /// files. Directories implied by a file path are not listed.
    /// Empty for manifests written before `empty-dir` records
    /// existed: those parse exactly as before.
    pub empty_dirs: Vec<String>,
    /// Preserved symlinks, sorted by rel_path. Empty for
    /// manifests written before `symlink` records existed:
    /// those parse exactly as before.
    pub symlinks: Vec<SymlinkEntry>,
    /// Every directory the scan walked, sorted by rel_path,
    /// with its recorded mode/mtime (see [`DirEntry`]). Empty
    /// for manifests written before `dir` records existed:
    /// those parse exactly as before and restore without
    /// directory metadata.
    pub dirs: Vec<DirEntry>,
    pub files: Vec<FileEntry>,
}

impl SnapshotManifest {
    pub fn total_bytes(&self) -> u64 {
        // Saturating: a hostile legacy manifest can declare file
        // sizes whose sum overflows u64; the total is a display /
        // estimate number and must clamp, never wrap or panic.
        self.files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size))
    }
    /// SHA-256 of this manifest's canonical text form.
    pub fn digest(&self) -> String {
        hex(&foundation::crypto::sha256(self.to_text().as_bytes()))
    }
    pub fn get(&self, rel_path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.rel_path == rel_path)
    }
    pub fn get_link(&self, rel_path: &str) -> Option<&SymlinkEntry> {
        self.symlinks.iter().find(|l| l.rel_path == rel_path)
    }
    pub fn get_dir(&self, rel_path: &str) -> Option<&DirEntry> {
        self.dirs.iter().find(|d| d.rel_path == rel_path)
    }

    /// Tab-separated text with percent-escaping: readable in any
    /// editor, diffable, and no serialization dependency.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("crabby-backup-manifest\t{}\n", self.version));
        s.push_str(&format!("snapshot\t{}\n", escape(&self.snapshot_id)));
        s.push_str(&format!(
            "job\t{}\t{}\n",
            escape(&self.job_id),
            escape(&self.job_name)
        ));
        s.push_str(&format!("created\t{}\n", self.created_unix));
        s.push_str(&format!(
            "parent\t{}\n",
            escape(self.parent_id.as_deref().unwrap_or("-"))
        ));
        if let Some(digest) = &self.parent_manifest_sha256 {
            s.push_str(&format!("parent-manifest-sha256\t{digest}\n"));
        }
        for src in &self.sources {
            s.push_str(&format!("source\t{}\n", escape(src)));
        }
        for dir in &self.empty_dirs {
            s.push_str(&format!("empty-dir\t{}\n", escape(dir)));
        }
        for link in &self.symlinks {
            s.push_str(&format!(
                "symlink\t{}\t{}\t{}\t{}\n",
                escape(&link.rel_path),
                link.target_kind.code(),
                if link.stored { 1 } else { 0 },
                escape(&link.target)
            ));
        }
        for d in &self.dirs {
            let mode = match d.mode {
                Some(mode) => format!("{mode:04o}"),
                None => "-".to_string(),
            };
            s.push_str(&format!(
                "dir\t{}\t{}\t{mode}\n",
                escape(&d.rel_path),
                d.modified_unix
            ));
        }
        for f in &self.files {
            s.push_str(&format!(
                "file\t{}\t{}\t{}\t{}\n",
                escape(&f.rel_path),
                f.size,
                f.modified_unix,
                f.sha256_hex
            ));
            for (i, c) in f.chunks.iter().enumerate() {
                s.push_str(&format!(
                    "chunk\t{}\t{}\t{}\t{}\n",
                    escape(&f.rel_path),
                    i,
                    c.sha256_hex,
                    c.len
                ));
            }
            if let Some(mode) = f.mode {
                s.push_str(&format!("mode\t{}\t{mode:04o}\n", escape(&f.rel_path)));
            }
            if let Some(primary) = &f.hardlink_of {
                s.push_str(&format!(
                    "hardlink\t{}\t{}\n",
                    escape(&f.rel_path),
                    escape(primary)
                ));
            }
        }
        s
    }

    pub fn from_text(text: &str) -> Result<Self> {
        if text.len() as u64 > MAX_MANIFEST_BYTES {
            return invalid(format!(
                "manifest is larger than {MAX_MANIFEST_BYTES} bytes; refusing to parse it"
            ));
        }
        // Duplicate detection is hash-set based: the previous
        // linear scan per record made parsing quadratic, which
        // a multi-million-file snapshot (or a hostile manifest)
        // turns into a hang. Semantics are unchanged.
        let mut seen_empty_dirs: HashSet<String> = HashSet::new();
        let mut seen_links: HashSet<String> = HashSet::new();
        let mut seen_dirs: HashSet<String> = HashSet::new();
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut seen_chunks: HashSet<(String, usize)> = HashSet::new();
        let mut seen_modes: HashSet<String> = HashSet::new();
        let mut seen_hardlinks: HashSet<String> = HashSet::new();
        // Singleton records seen so far; a second header/snapshot/job/
        // created/parent line means a hand-edited or spliced manifest,
        // and silently taking the last one would hide that.
        let mut seen_singletons: Vec<&str> = Vec::new();
        // `chunk` records collected in file order, attached to
        // their file records after the parse; indices must run
        // 0,1,2,... per file exactly as the writer emits them.
        let mut chunk_records: Vec<(String, usize, ChunkRef)> = Vec::new();
        let mut mode_records: Vec<(String, u32)> = Vec::new();
        let mut hardlink_records: Vec<(String, String)> = Vec::new();
        let mut m = SnapshotManifest {
            version: 0,
            snapshot_id: String::new(),
            job_id: String::new(),
            job_name: String::new(),
            created_unix: 0,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: Vec::new(),
            empty_dirs: Vec::new(),
            symlinks: Vec::new(),
            dirs: Vec::new(),
            files: Vec::new(),
        };
        for (lineno, line) in text.lines().enumerate() {
            if lineno >= MAX_MANIFEST_RECORDS {
                return invalid(format!(
                    "manifest has more than {MAX_MANIFEST_RECORDS} records; refusing to parse it"
                ));
            }
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            let bad =
                |what: &str| BackupError::Invalid(format!("manifest line {}: {what}", lineno + 1));
            if matches!(
                parts[0],
                "crabby-backup-manifest"
                    | "snapshot"
                    | "job"
                    | "created"
                    | "parent"
                    | "parent-manifest-sha256"
            ) {
                if seen_singletons.contains(&parts[0]) {
                    return Err(bad(&format!("duplicate {} record", parts[0])));
                }
                seen_singletons.push(parts[0]);
            }
            match parts[0] {
                "crabby-backup-manifest" => {
                    if parts.len() != 2 {
                        return Err(bad("manifest header needs exactly one version"));
                    }
                    m.version = parts
                        .get(1)
                        .and_then(|v| parse_canonical_u64(v))
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| bad("bad version"))?;
                    if m.version != MANIFEST_VERSION {
                        return Err(bad(&format!("unsupported version {}", m.version)));
                    }
                }
                "snapshot" => {
                    if parts.len() != 2 {
                        return Err(bad("snapshot needs exactly one id"));
                    }
                    m.snapshot_id =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?
                }
                "job" => {
                    if !(2..=3).contains(&parts.len()) {
                        return Err(bad("job needs id and optional name"));
                    }
                    m.job_id =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    m.job_name = unescape(parts.get(2).copied().unwrap_or(""))
                        .ok_or_else(|| bad("non-canonical percent escape"))?;
                }
                "created" => {
                    if parts.len() != 2 {
                        return Err(bad("created needs exactly one timestamp"));
                    }
                    m.created_unix = parts
                        .get(1)
                        .and_then(|v| parse_canonical_u64(v))
                        .ok_or_else(|| bad("bad created"))?
                }
                "parent" => {
                    if parts.len() != 2 {
                        return Err(bad("parent needs exactly one id"));
                    }
                    let v =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    m.parent_id = if v == "-" { None } else { Some(v) };
                }
                "parent-manifest-sha256" => {
                    if parts.len() != 2 {
                        return Err(bad("parent-manifest-sha256 needs exactly one digest"));
                    }
                    let v = parts[1];
                    if !is_sha256_hex(v) {
                        return Err(bad("parent-manifest-sha256 is not 64 hex digits"));
                    }
                    m.parent_manifest_sha256 = Some(v.to_ascii_lowercase());
                }
                "source" => {
                    if parts.len() != 2 {
                        return Err(bad("source needs exactly one path"));
                    }
                    m.sources.push(
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?,
                    )
                }
                "empty-dir" => {
                    if parts.len() != 2 {
                        return Err(bad("empty-dir needs exactly one rel path"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    if !seen_empty_dirs.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate empty-dir record {rel_path:?}")));
                    }
                    m.empty_dirs.push(rel_path);
                }
                "symlink" => {
                    if parts.len() != 5 {
                        return Err(bad("symlink needs rel, kind, stored, target"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    let target_kind = LinkTargetKind::from_code(parts[2])
                        .ok_or_else(|| bad("symlink kind is not file/dir/unknown"))?;
                    let stored = match parts[3] {
                        "1" => true,
                        "0" => false,
                        _ => return Err(bad("symlink stored flag is not 0/1")),
                    };
                    let target =
                        unescape(parts[4]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    if target.is_empty()
                        || target.len() > MAX_LINK_TARGET_LEN
                        || target.contains('\0')
                    {
                        return Err(bad("symlink target is empty, over-long or NUL-bearing"));
                    }
                    if !seen_links.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate symlink record {rel_path:?}")));
                    }
                    m.symlinks.push(SymlinkEntry {
                        rel_path,
                        target,
                        target_kind,
                        stored,
                    });
                }
                "dir" => {
                    if parts.len() != 4 {
                        return Err(bad("dir needs rel, mtime, mode"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    let modified_unix: u64 =
                        parse_canonical_u64(parts[2]).ok_or_else(|| bad("bad dir mtime"))?;
                    // Strict octal like `mode` records, or `-`
                    // for a platform with no mode to record.
                    let mode = if parts[3] == "-" {
                        None
                    } else {
                        if parts[3].len() != 4
                            || !parts[3].bytes().all(|b| (b'0'..=b'7').contains(&b))
                        {
                            return Err(bad("dir mode is not canonical 4-digit octal"));
                        }
                        let mode = u32::from_str_radix(parts[3], 8)
                            .map_err(|_| bad("dir mode is not octal permission bits"))?;
                        if mode > 0o7777 {
                            return Err(bad("dir mode exceeds 07777"));
                        }
                        Some(mode)
                    };
                    if !seen_dirs.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate dir record {rel_path:?}")));
                    }
                    m.dirs.push(DirEntry {
                        rel_path,
                        modified_unix,
                        mode,
                    });
                }
                "file" => {
                    if parts.len() != 5 {
                        return Err(bad("file needs rel, size, mtime, sha256"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    if !is_sha256_hex(parts[4]) {
                        return Err(bad("sha256 is not 64 hex digits"));
                    }
                    if !seen_files.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate file record {rel_path:?}")));
                    }
                    m.files.push(FileEntry {
                        rel_path,
                        size: parse_canonical_u64(parts[2]).ok_or_else(|| bad("bad size"))?,
                        modified_unix: parse_canonical_u64(parts[3])
                            .ok_or_else(|| bad("bad mtime"))?,
                        sha256_hex: parts[4].to_ascii_lowercase(),
                        chunks: Vec::new(),
                        mode: None,
                        hardlink_of: None,
                    });
                }
                "chunk" => {
                    if parts.len() != 5 {
                        return Err(bad("chunk needs rel, index, sha256, len"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    if !is_sha256_hex(parts[3]) {
                        return Err(bad("chunk sha256 is not 64 hex digits"));
                    }
                    let index: usize = parse_canonical_u64(parts[2])
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| bad("bad chunk index"))?;
                    let len: u32 = parse_canonical_u64(parts[4])
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| bad("bad chunk len"))?;
                    if len as usize > dedup::CHUNK_MAX_LEN {
                        return Err(bad("chunk len exceeds the format maximum"));
                    }
                    if !seen_chunks.insert((rel_path.clone(), index)) {
                        return Err(bad(&format!(
                            "duplicate chunk record {rel_path:?} #{index}"
                        )));
                    }
                    chunk_records.push((
                        rel_path,
                        index,
                        ChunkRef {
                            sha256_hex: parts[3].to_ascii_lowercase(),
                            len,
                        },
                    ));
                }
                "mode" => {
                    if parts.len() != 3 {
                        return Err(bad("mode needs rel and octal mode"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    // Strict octal, no sign/prefix, within the
                    // recorded range: anything else is splicing.
                    if parts[2].len() != 4 || !parts[2].bytes().all(|b| (b'0'..=b'7').contains(&b))
                    {
                        return Err(bad("mode is not canonical 4-digit octal"));
                    }
                    let mode = u32::from_str_radix(parts[2], 8)
                        .map_err(|_| bad("mode is not octal permission bits"))?;
                    if mode > 0o7777 {
                        return Err(bad("mode exceeds 07777"));
                    }
                    if !seen_modes.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate mode record {rel_path:?}")));
                    }
                    mode_records.push((rel_path, mode));
                }
                "hardlink" => {
                    if parts.len() != 3 {
                        return Err(bad("hardlink needs rel and primary rel"));
                    }
                    let rel_path =
                        unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&rel_path)?;
                    let primary =
                        unescape(parts[2]).ok_or_else(|| bad("non-canonical percent escape"))?;
                    check_rel_path(&primary)?;
                    if !seen_hardlinks.insert(rel_path.clone()) {
                        return Err(bad(&format!("duplicate hardlink record {rel_path:?}")));
                    }
                    hardlink_records.push((rel_path, primary));
                }
                other => return Err(bad(&format!("unknown record {other:?}"))),
            }
        }
        if m.version == 0 || m.snapshot_id.is_empty() || m.job_id.is_empty() {
            return invalid("manifest is missing its header");
        }
        if m.parent_id.as_deref() == Some(m.snapshot_id.as_str()) {
            return invalid("manifest parent is itself; the chain is spliced");
        }
        {
            let mut seen_sources: HashSet<&str> = HashSet::new();
            for src in &m.sources {
                if src.is_empty() || !seen_sources.insert(src.as_str()) {
                    return invalid("manifest sources are empty or duplicated");
                }
            }
        }
        // Control characters (raw or %-escaped, e.g. ESC) in
        // header fields are terminal/log injection when ids and
        // names are rendered; the writer only ever escapes
        // tab/newline/CR, and only job_name/sources may carry
        // those. Anything else is a spliced manifest.
        let bad_control = |s: &str, allow_ws: bool| {
            has_invisible_format(s)
                || s.chars()
                    .any(|c| c.is_control() && !(allow_ws && matches!(c, '\t' | '\n' | '\r')))
        };
        if bad_control(&m.snapshot_id, false)
            || bad_control(&m.job_id, false)
            || bad_control(&m.job_name, true)
            || m.parent_id
                .as_deref()
                .is_some_and(|id| bad_control(id, false))
            || m.sources.iter().any(|src| bad_control(src, true))
        {
            return invalid("manifest header field contains a control character");
        }
        if m.snapshot_id.len() > 256
            || m.job_id.len() > 256
            || m.job_name.len() > 1024
            || m.sources.len() > 1024
            || m.sources.iter().any(|src| src.len() > 8192)
            || m.parent_id.as_ref().is_some_and(|id| id.len() > 256)
        {
            return invalid("manifest header field is over-long; refusing to parse it");
        }
        // Attach chunk records: every record must name a recorded
        // file, indices must be exactly 0..n-1, lengths must sum
        // to the file size, and a zero-length chunk is only the
        // sole chunk of an empty file. Anything else is a spliced
        // or hand-edited manifest, rejected rather than guessed.
        let file_index: HashMap<String, usize> = m
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.rel_path.clone(), i))
            .collect();
        for (rel_path, index, chunk) in chunk_records {
            let Some(file) = file_index.get(&rel_path).map(|&i| &mut m.files[i]) else {
                return invalid(format!(
                    "manifest chunk record for unknown file {rel_path:?}"
                ));
            };
            if index != file.chunks.len() {
                return invalid(format!(
                    "manifest chunk records for {rel_path:?} are out of order or gapped at #{index}"
                ));
            }
            file.chunks.push(chunk);
        }
        for f in &m.files {
            if f.chunks.is_empty() {
                continue; // legacy plain file
            }
            let sum: u64 = f.chunks.iter().map(|c| c.len as u64).sum();
            if sum != f.size {
                return invalid(format!(
                    "manifest chunks for {:?} sum to {sum} bytes, file size is {}",
                    f.rel_path, f.size
                ));
            }
            if f.chunks.iter().any(|c| c.len == 0) && !(f.chunks.len() == 1 && f.size == 0) {
                return invalid(format!(
                    "manifest chunks for {:?} contain a zero-length chunk",
                    f.rel_path
                ));
            }
        }
        for (rel_path, mode) in mode_records {
            let Some(file) = file_index.get(&rel_path).map(|&i| &mut m.files[i]) else {
                return invalid(format!(
                    "manifest mode record for unknown file {rel_path:?}"
                ));
            };
            file.mode = Some(mode);
        }
        // Attach hardlink records: both paths must be recorded
        // files, the primary must sort first (the writer's
        // canonical choice; it also makes cycles impossible),
        // the primary must not itself be a secondary, and the
        // two records must describe one inode — same size, hash
        // and mtime, and the same mode where both are known.
        // Anything else is a spliced manifest, rejected rather
        // than guessed: restore would otherwise link a path to
        // different bytes than its own record vouches for.
        for (rel_path, primary) in &hardlink_records {
            if primary >= rel_path {
                return invalid(format!(
                    "manifest hardlink {rel_path:?} primary {primary:?} does not sort first"
                ));
            }
            if seen_hardlinks.contains(primary) {
                return invalid(format!(
                    "manifest hardlink {rel_path:?} primary {primary:?} is itself a secondary"
                ));
            }
            let Some(file) = file_index.get(rel_path).map(|&i| &m.files[i]) else {
                return invalid(format!(
                    "manifest hardlink record for unknown file {rel_path:?}"
                ));
            };
            let Some(primary_file) = file_index.get(primary).map(|&i| &m.files[i]) else {
                return invalid(format!(
                    "manifest hardlink {rel_path:?} names unknown primary {primary:?}"
                ));
            };
            if file.size != primary_file.size
                || file.sha256_hex != primary_file.sha256_hex
                || file.modified_unix != primary_file.modified_unix
                || (file.mode.is_some()
                    && primary_file.mode.is_some()
                    && file.mode != primary_file.mode)
            {
                return invalid(format!(
                    "manifest hardlink {rel_path:?} and primary {primary:?} do not describe one inode"
                ));
            }
        }
        for (rel_path, primary) in hardlink_records {
            let file = &mut m.files[file_index[&rel_path]];
            file.hardlink_of = Some(primary);
        }
        // Namespace contradictions, checked with path sets and
        // ancestor sets instead of pairwise scans (quadratic on
        // large snapshots). One path is exactly one thing, and
        // nothing lives under a file or a link; files, links and
        // empty directories living under a recorded directory is
        // the normal case, not a contradiction. An empty-dir
        // claimed empty cannot hold a recorded file/link, and a
        // link cannot live under (or hold) an empty-dir record.
        fn ancestors(path: &str) -> Vec<&str> {
            let mut out = Vec::new();
            let mut rest = path;
            while let Some((parent, _)) = rest.rsplit_once('/') {
                out.push(parent);
                rest = parent;
            }
            out
        }
        let file_paths: HashSet<&str> = m.files.iter().map(|f| f.rel_path.as_str()).collect();
        let link_paths: HashSet<&str> = m.symlinks.iter().map(|l| l.rel_path.as_str()).collect();
        let empty_paths: HashSet<&str> = m.empty_dirs.iter().map(String::as_str).collect();
        let mut file_ancestors: HashSet<&str> = HashSet::new();
        for f in &m.files {
            file_ancestors.extend(ancestors(&f.rel_path));
        }
        let mut link_ancestors: HashSet<&str> = HashSet::new();
        for l in &m.symlinks {
            link_ancestors.extend(ancestors(&l.rel_path));
        }
        for dir in &m.empty_dirs {
            if file_paths.contains(dir.as_str()) || file_ancestors.contains(dir.as_str()) {
                return invalid(format!(
                    "manifest empty-dir {dir:?} contradicts a file record"
                ));
            }
            if ancestors(dir)
                .iter()
                .any(|a| file_paths.contains(a) || link_paths.contains(a))
            {
                return invalid(format!(
                    "manifest empty-dir {dir:?} lives under a file or symlink record"
                ));
            }
            if link_paths.contains(dir.as_str()) || link_ancestors.contains(dir.as_str()) {
                return invalid(format!(
                    "manifest empty-dir {dir:?} contradicts a symlink record"
                ));
            }
        }
        for link in &m.symlinks {
            if file_paths.contains(link.rel_path.as_str())
                || file_ancestors.contains(link.rel_path.as_str())
                || ancestors(&link.rel_path)
                    .iter()
                    .any(|a| file_paths.contains(a))
            {
                return invalid(format!(
                    "manifest symlink {:?} contradicts a file record",
                    link.rel_path
                ));
            }
            if empty_paths.contains(link.rel_path.as_str())
                || link_ancestors.contains(link.rel_path.as_str())
                || ancestors(&link.rel_path)
                    .iter()
                    .any(|a| empty_paths.contains(a) || link_paths.contains(a))
            {
                return invalid(format!(
                    "manifest symlink {:?} contradicts an empty-dir or symlink record",
                    link.rel_path
                ));
            }
        }
        for dir in &m.dirs {
            if file_paths.contains(dir.rel_path.as_str())
                || link_paths.contains(dir.rel_path.as_str())
                || ancestors(&dir.rel_path)
                    .iter()
                    .any(|a| file_paths.contains(a) || link_paths.contains(a))
            {
                return invalid(format!(
                    "manifest dir {:?} contradicts a file or symlink record",
                    dir.rel_path
                ));
            }
        }
        check_case_collisions(
            m.files
                .iter()
                .map(|f| f.rel_path.as_str())
                .chain(m.symlinks.iter().map(|l| l.rel_path.as_str()))
                .chain(m.empty_dirs.iter().map(String::as_str))
                .chain(m.dirs.iter().map(|d| d.rel_path.as_str())),
        )?;
        m.empty_dirs.sort();
        m.symlinks.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        m.dirs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        m.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(m)
    }
}

/// A snapshot-relative path must stay inside the snapshot: no
/// absolute paths, no `..`, no backslashes, no empty components.
pub fn check_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.len() > 8192
        || rel.chars().any(char::is_control)
        || has_invisible_format(rel)
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains(':')
    {
        return invalid(format!("unsafe relative path {rel:?}"));
    }
    if rel
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == ".." || c.len() > 1024)
    {
        return invalid(format!("unsafe relative path {rel:?}"));
    }
    // Windows restore safety: a component ending in a dot or
    // space is silently stripped by Win32 (`file.` lands as
    // `file`, colliding with a real `file`), and the reserved
    // device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9, with any
    // extension) do not name files at all. A snapshot holding
    // one could never restore identically on Windows, so the
    // path is refused everywhere, at scan and at parse alike.
    for component in rel.split('/') {
        if component.ends_with('.') || component.ends_with(' ') {
            return invalid(format!(
                "relative path {rel:?} has a component ending in a dot or space"
            ));
        }
        let stem = component
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit()
                && stem.as_bytes()[3] != b'0');
        if reserved {
            return invalid(format!("relative path {rel:?} uses a reserved device name"));
        }
    }
    Ok(())
}

/// Case-insensitive namespace check: no two recorded paths (or
/// path prefixes) may differ only by letter case. `Docs/a` and
/// `docs/b` are distinct on Linux but one folder on Windows and
/// default macOS, so a snapshot holding both cannot restore
/// identically everywhere — the second tree would silently merge
/// into the first. Folding is ASCII plus Unicode lowercase of
/// each component, which covers the common collision spellings;
/// it is not a full NTFS/APFS case table (honest limit).
pub fn check_case_collisions<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen: HashMap<String, String> = HashMap::new();
    for path in paths {
        let mut prefix = String::new();
        for component in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            let folded = prefix.to_lowercase();
            match seen.get(&folded) {
                Some(existing) if existing != &prefix => {
                    return invalid(format!(
                        "paths {existing:?} and {prefix:?} collide on a case-insensitive filesystem"
                    ));
                }
                Some(_) => {}
                None => {
                    seen.insert(folded, prefix.clone());
                }
            }
        }
    }
    Ok(())
}

/// Exactly 64 hex digits (either case; writers emit lowercase and
/// the parser normalizes). Anything else in a manifest or a
/// quarantine record is corruption or hand-editing, not a hash.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Canonical unsigned decimal as the writers emit it: digits
/// only, no sign, no leading zero on a multi-digit value.
/// `+1`/`001` spellings of a manifest number are a second
/// identity for the same record, refused (proof54).
pub(crate) fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned decimal converted to a narrower type.
pub(crate) fn parse_canonical<T: TryFrom<u64>>(s: &str) -> Option<T> {
    parse_canonical_u64(s).and_then(|v| T::try_from(v).ok())
}

/// Canonical signed decimal: optional `-`, digits, no `+`,
/// no leading zero, `-0` refused (proof100: shared by the
/// jobs file and the editor orchestration field).
pub(crate) fn parse_canonical_i32(s: &str) -> Option<i32> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Invisible format characters (bidi controls, zero-width,
/// word joiner, BOM) that spoof rendered identities.
pub(crate) fn has_invisible_format(s: &str) -> bool {
    // Canonical extended set (proof93-96 parity, proof98):
    // soft hyphen, combining grapheme joiner, Arabic letter
    // mark, Hangul fillers, Khmer inherent, Mongolian
    // separators, line/paragraph separators, bidi controls,
    // invisible operators incl. unassigned U+2065, braille
    // blank, Hangul/halfwidth fillers, variation selectors,
    // interlinear annotation, object replacement, shorthand
    // and musical format chars, tag characters and the
    // variation-selector supplement. The proof79 list missed
    // the last groups, spoofing identities past this check.
    // Proof113 parity completion: Egyptian format controls,
    // unassigned specials and plane noncharacters (the
    // proof106-112 canonical additions) were still missing.
    s.chars().any(is_invisible_format_char)
}

/// Single-character form of [`has_invisible_format`] for
/// sanitizers that walk char by char (proof100).
pub(crate) fn is_invisible_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Add `O_NOFOLLOW` (where the value is known) so a symlink
/// swapped in after a `symlink_metadata` check is refused by
/// the kernel instead of followed (proof79). Other platforms
/// keep the metadata check only.
pub(crate) fn apply_no_follow(opts: &mut fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o400000);
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
        opts.custom_flags(0x0100);
    }
    #[cfg(not(unix))]
    let _ = opts;
}

/// Open an existing regular file without following a final
/// symlink; the opened handle must still be a regular file.
pub(crate) fn open_regular_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    apply_no_follow(&mut opts);
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Lowercase-only SHA-256 hex, the only spelling writers emit.
pub(crate) fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn unescape(s: &str) -> Option<String> {
    // Strict inverse of escape(): only %25/%09/%0A/%0D decode.
    // Any other %XX (%2F separator, %2e dot, %00, lowercase
    // spellings) is a forged second spelling of a manifest
    // path/identity the writer never emits; refuse the record
    // instead of silently rewriting it.
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        out.push(match rest[idx..].get(..3)? {
            "%25" => '%',
            "%09" => '\t',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return None,
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Some(out)
}

// ---------------------------------------------------------------- hashing / scan

/// Create a staging temp file without ever writing through a
/// planted symlink at its (often predictable) name:
/// `create_new` only. A leftover *regular* temp from a crashed
/// run is removed and retried once; a symlink or other
/// non-regular entry is refused, never followed or removed.
pub(crate) fn create_temp_file(path: &Path) -> Result<fs::File> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let regular = fs::symlink_metadata(path)
                .map(|md| md.is_file() && !md.file_type().is_symlink())
                .unwrap_or(false);
            if !regular {
                return invalid(format!(
                    "temp file {} already exists and is not a regular file; refusing",
                    path.display()
                ));
            }
            fs::remove_file(path)?;
            Ok(fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, hex(&hasher.finalize())))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanResult {
    /// (entry, absolute source path), sorted by rel_path.
    pub files: Vec<(FileEntry, PathBuf)>,
    /// Directories (snapshot-relative, sorted) with no backed-up
    /// file or preserved symlink anywhere under them. A
    /// directory containing only excluded files or unrecordable
    /// symlinks counts: nothing of its content is in the
    /// snapshot, so restore recreates it empty rather than
    /// dropping the structure.
    pub empty_dirs: Vec<String>,
    /// Preserved symlinks (never followed), sorted by rel_path.
    /// `stored` is tentatively true; `run_backup` clears it for
    /// any link the OS refuses to materialize in the snapshot.
    pub symlinks: Vec<SymlinkEntry>,
    /// Every directory walked (source roots and subdirectories,
    /// empty or not) with its recorded mode/mtime, sorted by
    /// rel_path. `empty_dirs` is the subset holding no backed-up
    /// file or link; this is the metadata record for all of them.
    pub dirs: Vec<DirEntry>,
    /// Symlinks that could not be recorded (non-UTF-8 target).
    pub skipped_symlinks: usize,
    /// Special files (FIFO/socket/device) seen and not backed up.
    pub skipped_special: usize,
    /// Entries the exclude patterns skipped: each excluded
    /// file/link/special file, plus each pruned directory once
    /// (a pruned subtree's contents are not counted one by one;
    /// an excluded directory descended into for a negation counts
    /// its excluded contents individually instead).
    pub skipped_excluded: usize,
}

fn modified_unix(md: &fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Walk every source, hashing each regular file. Directories are
/// traversed in sorted order so scans (and manifests) are stable.
/// Exclude patterns are decided per entry against its path
/// relative to the source root (see [`excludes`]): an excluded
/// directory is pruned without descending — and without a
/// manifest record — unless a later negation could re-include
/// something under it, in which case the scan descends and the
/// directory is recorded only if something under it is kept.
pub fn scan_sources(job: &BackupJob) -> Result<ScanResult> {
    job.validate()?;
    let excludes = job.exclude_set()?;
    let mut scan = ScanResult::default();
    let mut dirs: Vec<DirEntry> = Vec::new();
    // Snapshot-relative paths of directories the patterns
    // excluded but the scan descended into for a possible
    // negation; filtered after the walk (see below).
    let mut excluded_dirs: Vec<String> = Vec::new();
    for (index, source) in job.sources.iter().enumerate() {
        let md = fs::symlink_metadata(source)
            .map_err(|e| BackupError::NotFound(format!("source {}: {e}", source.display())))?;
        let base = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "root".into());
        let prefix = format!("{index}-{base}");
        if md.file_type().is_symlink() {
            if excludes.is_excluded(&base, false) {
                scan.skipped_excluded += 1;
            } else {
                push_link(&mut scan, prefix, source)?;
            }
        } else if md.is_file() {
            if excludes.is_excluded(&base, false) {
                scan.skipped_excluded += 1;
            } else {
                push_file(&mut scan, prefix, source.clone())?;
            }
        } else if md.is_dir() {
            // The root itself is never excluded: it was chosen
            // explicitly, patterns apply to its contents.
            check_rel_path(&prefix)?;
            dirs.push(dir_entry(prefix.clone(), &md));
            walk_dir(
                &excludes,
                source,
                &prefix,
                "",
                &mut scan,
                &mut dirs,
                &mut excluded_dirs,
            )?;
        } else {
            scan.skipped_special += 1;
        }
    }
    scan.files.sort_by(|a, b| a.0.rel_path.cmp(&b.0.rel_path));
    mark_hardlinks(&mut scan.files);
    dirs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    dirs.dedup_by(|a, b| a.rel_path == b.rel_path);
    scan.symlinks.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    if !excluded_dirs.is_empty() {
        // An excluded directory the scan descended into (for a
        // negation) is recorded only when something under it was
        // actually kept — a kept file/link, or a kept directory
        // below it. Otherwise it drops out entirely, exactly as
        // if it had been pruned: restore must not recreate an
        // excluded folder empty. Deepest first so a kept child
        // directory keeps its excluded ancestors.
        let excluded: std::collections::BTreeSet<&str> =
            excluded_dirs.iter().map(|d| d.as_str()).collect();
        let mut kept: std::collections::BTreeSet<String> = dirs
            .iter()
            .map(|d| d.rel_path.clone())
            .filter(|d| !excluded.contains(d.as_str()))
            .collect();
        // Ancestors of every kept file/link, once: scanning all
        // files per directory is quadratic on large trees.
        let mut content_ancestors: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        for rel in scan
            .files
            .iter()
            .map(|(f, _)| f.rel_path.as_str())
            .chain(scan.symlinks.iter().map(|l| l.rel_path.as_str()))
        {
            let mut rest = rel;
            while let Some((parent, _)) = rest.rsplit_once('/') {
                content_ancestors.insert(parent);
                rest = parent;
            }
        }
        let mut deepest_first: Vec<&DirEntry> = dirs.iter().collect();
        deepest_first.sort_by_key(|d| std::cmp::Reverse(d.rel_path.matches('/').count()));
        for dir in deepest_first {
            if kept.contains(&dir.rel_path) {
                continue;
            }
            let under = format!("{}/", dir.rel_path);
            let keeps_something = content_ancestors.contains(dir.rel_path.as_str())
                || kept.iter().any(|k| k.starts_with(&under));
            if keeps_something {
                kept.insert(dir.rel_path.clone());
            }
        }
        dirs.retain(|d| kept.contains(&d.rel_path));
    }
    // Ancestor set once, not a full file/link scan per
    // directory (quadratic on large trees).
    let mut content_ancestors: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for rel in scan
        .files
        .iter()
        .map(|(f, _)| f.rel_path.as_str())
        .chain(scan.symlinks.iter().map(|l| l.rel_path.as_str()))
    {
        let mut rest = rel;
        while let Some((parent, _)) = rest.rsplit_once('/') {
            content_ancestors.insert(parent);
            rest = parent;
        }
    }
    scan.empty_dirs = dirs
        .iter()
        .map(|d| d.rel_path.clone())
        .filter(|dir| !content_ancestors.contains(dir.as_str()))
        .collect();
    scan.dirs = dirs;
    Ok(scan)
}

/// Unix identity of a regular file: (device, inode). `None`
/// where std exposes no stable identity (Windows), so no
/// hard-link group is ever invented there.
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let md = fs::metadata(path).ok()?;
        if !md.is_file() {
            return None;
        }
        Some((md.dev(), md.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// True when both paths are the same file (one inode), as far
/// as this platform can tell. False when either is missing or
/// identity is unavailable — never a guess.
fn same_file(a: &Path, b: &Path) -> bool {
    match (file_identity(a), file_identity(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Mark hard-link groups in a sorted scan: paths sharing one
/// inode (link count > 1, so a lone path whose other links
/// live outside the sources stays a plain file) get the first
/// sorted path as primary and `hardlink_of` on the rest.
/// Duplicate content in separate inodes is not a hard link and
/// is left alone — merging it would change edit semantics the
/// source never had. Excluded paths never reach the scan, so
/// excluding the primary simply promotes the next kept path.
fn mark_hardlinks(files: &mut [(FileEntry, PathBuf)]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mut primary_by_inode: BTreeMap<(u64, u64), String> = BTreeMap::new();
        for (entry, path) in files.iter_mut() {
            let Ok(md) = fs::metadata(path) else {
                continue;
            };
            if !md.is_file() || md.nlink() <= 1 {
                continue;
            }
            let key = (md.dev(), md.ino());
            match primary_by_inode.get(&key) {
                Some(primary) if *primary != entry.rel_path => {
                    entry.hardlink_of = Some(primary.clone());
                }
                Some(_) => {}
                None => {
                    primary_by_inode.insert(key, entry.rel_path.clone());
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = files;
    }
}

fn walk_dir(
    excludes: &ExcludeSet,
    dir: &Path,
    prefix: &str,
    rel_inside: &str,
    scan: &mut ScanResult,
    dirs: &mut Vec<DirEntry>,
    excluded_dirs: &mut Vec<String>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let ft = entry.file_type()?;
        let rel = format!("{prefix}/{name}");
        let inside = if rel_inside.is_empty() {
            name.clone()
        } else {
            format!("{rel_inside}/{name}")
        };
        // Exclusion is decided before type dispatch, for special
        // files too: an excluded FIFO counts as excluded, and an
        // excluded directory prunes its subtree (counted once,
        // contents uncounted) unless a later negation could
        // re-include something under it.
        let decision = excludes.decision(&inside, ft.is_dir());
        if let Some((deciding, true)) = decision {
            if !ft.is_dir() {
                scan.skipped_excluded += 1;
                continue;
            }
            if !excludes.may_reinclude_under(deciding, &inside) {
                scan.skipped_excluded += 1;
                continue;
            }
            // Descend for the negation; the directory record is
            // kept only if something under it survives the walk.
            check_rel_path(&rel)?;
            let md = fs::symlink_metadata(&path)?;
            dirs.push(dir_entry(rel.clone(), &md));
            excluded_dirs.push(rel.clone());
            walk_dir(excludes, &path, &rel, &inside, scan, dirs, excluded_dirs)?;
            continue;
        }
        if ft.is_symlink() {
            push_link(scan, rel, &path)?;
        } else if ft.is_dir() {
            check_rel_path(&rel)?;
            // Metadata of the directory itself (never a link:
            // symlink entries took the branch above).
            let md = fs::symlink_metadata(&path)?;
            dirs.push(dir_entry(rel.clone(), &md));
            walk_dir(excludes, &path, &rel, &inside, scan, dirs, excluded_dirs)?;
        } else if ft.is_file() {
            push_file(scan, rel, path)?;
        } else {
            // FIFO/socket/device: not a file, not a link, and
            // recreating one is not a backup's job. Counted so
            // the run report never silently drops it.
            scan.skipped_special += 1;
        }
    }
    Ok(())
}

/// Record one symlink without following it. The target is kept
/// verbatim; only its kind (file/dir/dangling) is probed, for
/// Windows recreation. A non-UTF-8 target cannot ride the text
/// manifest, so it is counted as skipped, never lossy-mangled.
fn push_link(scan: &mut ScanResult, rel_path: String, path: &Path) -> Result<()> {
    check_rel_path(&rel_path)?;
    let target = fs::read_link(path)?;
    let Some(target) = target.to_str().map(|t| t.to_string()) else {
        scan.skipped_symlinks += 1;
        return Ok(());
    };
    if target.is_empty() || target.len() > MAX_LINK_TARGET_LEN {
        scan.skipped_symlinks += 1;
        return Ok(());
    }
    let target_kind = match fs::metadata(path) {
        Ok(md) if md.is_dir() => LinkTargetKind::Dir,
        Ok(md) if md.is_file() => LinkTargetKind::File,
        _ => LinkTargetKind::Unknown,
    };
    scan.symlinks.push(SymlinkEntry {
        rel_path,
        target,
        target_kind,
        stored: true,
    });
    Ok(())
}

/// Create a symlink with exactly `target` text. Windows needs
/// the file/dir distinction (and usually privilege/developer
/// mode); an `Unknown` (dangling) target tries file first.
pub fn create_symlink(target: &str, kind: LinkTargetKind, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = kind;
        std::os::unix::fs::symlink(target, path)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        match kind {
            LinkTargetKind::Dir => std::os::windows::fs::symlink_dir(target, path)?,
            LinkTargetKind::File => std::os::windows::fs::symlink_file(target, path)?,
            LinkTargetKind::Unknown => {
                if std::os::windows::fs::symlink_file(target, path).is_err() {
                    std::os::windows::fs::symlink_dir(target, path)?;
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, kind, path);
        invalid("symlinks are not supported on this platform")
    }
}

/// Permission mode to record for a source file. Unix exposes the
/// full bits; Windows only a read-only flag, mapped onto the
/// conventional modes so a cross-OS restore does the sane thing
/// (executable bits simply do not exist there to record).
fn recorded_mode(md: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(md.permissions().mode() & 0o7777)
    }
    #[cfg(windows)]
    {
        Some(if md.permissions().readonly() {
            0o444
        } else {
            0o666
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = md;
        None
    }
}

/// Permission mode to record for a source directory. Unix
/// exposes the full bits (sticky included); Windows only a
/// read-only flag, mapped onto the conventional directory modes
/// so a cross-OS restore does the sane thing.
fn recorded_dir_mode(md: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(md.permissions().mode() & 0o7777)
    }
    #[cfg(windows)]
    {
        Some(if md.permissions().readonly() {
            0o555
        } else {
            0o777
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = md;
        None
    }
}

fn dir_entry(rel_path: String, md: &fs::Metadata) -> DirEntry {
    DirEntry {
        rel_path,
        modified_unix: modified_unix(md),
        mode: recorded_dir_mode(md),
    }
}

fn push_file(scan: &mut ScanResult, rel_path: String, path: PathBuf) -> Result<()> {
    check_rel_path(&rel_path)?;
    let md = fs::metadata(&path)?;
    let (size, sha256_hex) = hash_file(&path)?;
    scan.files.push((
        FileEntry {
            rel_path,
            size,
            modified_unix: modified_unix(&md),
            sha256_hex,
            chunks: Vec::new(),
            mode: recorded_mode(&md),
            hardlink_of: None,
        },
        path,
    ));
    Ok(())
}

// ---------------------------------------------------------------- diff

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
    pub unchanged: Vec<String>,
    /// Empty directories present now that the previous snapshot
    /// did not record (a directory that lost its last file counts
    /// here, as does a newly created empty directory).
    pub added_empty_dirs: Vec<String>,
    /// Empty directories the previous snapshot recorded that are
    /// gone now — including one that gained files, which stops
    /// being empty and is implied by its file paths instead.
    pub deleted_empty_dirs: Vec<String>,
    /// Symlinks added / retargeted (target or kind changed) /
    /// deleted / unchanged. The `stored` flag is a snapshot
    /// storage artifact, not source state, so it never diffs.
    pub added_links: Vec<String>,
    pub changed_links: Vec<String>,
    pub deleted_links: Vec<String>,
    pub unchanged_links: Vec<String>,
    /// Directories present in both snapshots whose recorded
    /// permission mode changed (chmod on a folder is a real
    /// change the new snapshot records). A directory mtime-only
    /// change is not listed: folder mtimes move whenever their
    /// contents do, which the file diff already reports, and
    /// the new manifest records the fresh mtime either way.
    /// Added/deleted directories are not listed here — empty
    /// ones diff above, non-empty ones are implied by their
    /// files. Legacy manifests without `dir` records invent
    /// no directory diff.
    pub changed_dirs: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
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
        let mut s = format!(
            "{} added, {} changed, {} deleted, {} unchanged",
            self.added.len(),
            self.changed.len(),
            self.deleted.len(),
            self.unchanged.len()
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
}

/// Incremental diff of a fresh scan against the previous manifest
/// (`None` = first run, everything is "added"). Content identity is
/// the SHA-256; a touched-but-identical file is unchanged.
pub fn diff_against(previous: Option<&SnapshotManifest>, current: &[FileEntry]) -> Diff {
    // File-only view for older callers: empty directories are
    // assumed unchanged, so no directory diff is invented from
    // data the caller did not supply.
    let current_empty: Vec<String> = previous.map(|m| m.empty_dirs.clone()).unwrap_or_default();
    diff_against_with_empty_dirs(previous, current, &current_empty)
}

/// [`diff_against`] plus the empty-directory diff between the
/// previous manifest and the current scan/manifest.
pub fn diff_against_with_empty_dirs(
    previous: Option<&SnapshotManifest>,
    current: &[FileEntry],
    current_empty_dirs: &[String],
) -> Diff {
    // Links assumed unchanged, as with `diff_against`.
    let current_links: Vec<SymlinkEntry> = previous.map(|m| m.symlinks.clone()).unwrap_or_default();
    diff_against_full(previous, current, current_empty_dirs, &current_links)
}

/// [`diff_against_with_empty_dirs`] plus the symlink diff
/// between the previous manifest and the current scan.
pub fn diff_against_full(
    previous: Option<&SnapshotManifest>,
    current: &[FileEntry],
    current_empty_dirs: &[String],
    current_links: &[SymlinkEntry],
) -> Diff {
    // Directory metadata assumed unchanged, as with
    // `diff_against`: no directory diff is invented from data
    // the caller did not supply.
    let current_dirs: Vec<DirEntry> = previous.map(|m| m.dirs.clone()).unwrap_or_default();
    diff_against_with_dirs(
        previous,
        current,
        current_empty_dirs,
        current_links,
        &current_dirs,
    )
}

/// [`diff_against_full`] plus the directory-metadata diff
/// (recorded mode changes) between the previous manifest and
/// the current scan.
pub fn diff_against_with_dirs(
    previous: Option<&SnapshotManifest>,
    current: &[FileEntry],
    current_empty_dirs: &[String],
    current_links: &[SymlinkEntry],
    current_dirs: &[DirEntry],
) -> Diff {
    let prev: BTreeMap<&str, &FileEntry> = previous
        .map(|m| m.files.iter().map(|f| (f.rel_path.as_str(), f)).collect())
        .unwrap_or_default();
    let mut diff = Diff::default();
    let mut seen: Vec<&str> = Vec::new();
    for f in current {
        seen.push(&f.rel_path);
        match prev.get(f.rel_path.as_str()) {
            None => diff.added.push(f.rel_path.clone()),
            // A mode-only change (chmod +x a script) is a real
            // change the new snapshot must record, even though
            // the bytes (and chunks) are reused. Legacy manifests
            // have no mode: unknown-vs-known is not a change.
            Some(old)
                if old.sha256_hex != f.sha256_hex
                    || old.size != f.size
                    || old.hardlink_of != f.hardlink_of
                    || (old.mode.is_some() && f.mode.is_some() && old.mode != f.mode) =>
            {
                // A hard-link relationship gained/lost/repointed
                // is a real change (restore must recreate it),
                // even though the bytes and chunks are reused.
                diff.changed.push(f.rel_path.clone())
            }
            Some(_) => diff.unchanged.push(f.rel_path.clone()),
        }
    }
    for rel in prev.keys() {
        if !seen.contains(rel) {
            diff.deleted.push((*rel).to_string());
        }
    }
    let prev_empty: Vec<&str> = previous
        .map(|m| m.empty_dirs.iter().map(|s| s.as_str()).collect())
        .unwrap_or_default();
    for dir in current_empty_dirs {
        if !prev_empty.contains(&dir.as_str()) {
            diff.added_empty_dirs.push(dir.clone());
        }
    }
    for dir in prev_empty {
        if !current_empty_dirs.iter().any(|d| d == dir) {
            diff.deleted_empty_dirs.push(dir.to_string());
        }
    }
    diff.added_empty_dirs.sort();
    diff.deleted_empty_dirs.sort();
    let prev_links: BTreeMap<&str, &SymlinkEntry> = previous
        .map(|m| {
            m.symlinks
                .iter()
                .map(|l| (l.rel_path.as_str(), l))
                .collect()
        })
        .unwrap_or_default();
    let mut seen_links: Vec<&str> = Vec::new();
    for link in current_links {
        seen_links.push(&link.rel_path);
        match prev_links.get(link.rel_path.as_str()) {
            None => diff.added_links.push(link.rel_path.clone()),
            Some(old) if old.target != link.target || old.target_kind != link.target_kind => {
                diff.changed_links.push(link.rel_path.clone())
            }
            Some(_) => diff.unchanged_links.push(link.rel_path.clone()),
        }
    }
    for rel in prev_links.keys() {
        if !seen_links.contains(rel) {
            diff.deleted_links.push((*rel).to_string());
        }
    }
    let prev_dirs: BTreeMap<&str, &DirEntry> = previous
        .map(|m| m.dirs.iter().map(|d| (d.rel_path.as_str(), d)).collect())
        .unwrap_or_default();
    for dir in current_dirs {
        if let Some(old) = prev_dirs.get(dir.rel_path.as_str()) {
            // Mode-only, both sides known — the file rule.
            // Unknown-vs-known (legacy manifest) is not a change.
            if old.mode.is_some() && dir.mode.is_some() && old.mode != dir.mode {
                diff.changed_dirs.push(dir.rel_path.clone());
            }
        }
    }
    diff.changed_dirs.sort();
    diff
}

// ---------------------------------------------------------------- history

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryEvent {
    BackupCompleted,
    BackupFailed,
    Verified,
    Restored,
    Pruned,
}

impl HistoryEvent {
    pub fn label(&self) -> &'static str {
        match self {
            HistoryEvent::BackupCompleted => "Backup completed",
            HistoryEvent::BackupFailed => "Backup failed",
            HistoryEvent::Verified => "Verified",
            HistoryEvent::Restored => "Restored",
            HistoryEvent::Pruned => "Pruned",
        }
    }
    fn code(&self) -> &'static str {
        match self {
            HistoryEvent::BackupCompleted => "backup",
            HistoryEvent::BackupFailed => "failed",
            HistoryEvent::Verified => "verified",
            HistoryEvent::Restored => "restored",
            HistoryEvent::Pruned => "pruned",
        }
    }
    fn from_code(s: &str) -> Option<Self> {
        Some(match s {
            "backup" => HistoryEvent::BackupCompleted,
            "failed" => HistoryEvent::BackupFailed,
            "verified" => HistoryEvent::Verified,
            "restored" => HistoryEvent::Restored,
            "pruned" => HistoryEvent::Pruned,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub unix: u64,
    pub job_id: String,
    pub event: HistoryEvent,
    pub snapshot_id: String,
    pub files: usize,
    pub bytes: u64,
    pub message: String,
}

impl HistoryEntry {
    fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.unix,
            escape(&self.job_id),
            self.event.code(),
            escape(&self.snapshot_id),
            self.files,
            self.bytes,
            escape(&self.message)
        )
    }
    fn from_line(line: &str) -> Option<Self> {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() != 7 {
            return None;
        }
        let entry = Self {
            unix: parse_canonical_u64(p[0])?,
            job_id: unescape(p[1])?,
            event: HistoryEvent::from_code(p[2])?,
            snapshot_id: unescape(p[3])?,
            files: usize::try_from(parse_canonical_u64(p[4])?).ok()?,
            bytes: parse_canonical_u64(p[5])?,
            message: unescape(p[6])?,
        };
        if entry.job_id.is_empty()
            || [&entry.job_id, &entry.snapshot_id, &entry.message]
                .iter()
                .any(|s| s.chars().any(|c| c.is_control()) || has_invisible_format(s))
        {
            return None;
        }
        Some(entry)
    }
}

pub fn append_history(job_dir: &Path, entry: &HistoryEntry) -> Result<()> {
    fs::create_dir_all(job_dir)?;
    // A planted symlink at the job dir or at history.log must
    // not redirect appends outside the job folder.
    if fs::symlink_metadata(job_dir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return invalid(format!(
            "refusing to append history: {} is not a real directory",
            job_dir.display()
        ));
    }
    let path = job_dir.join(HISTORY_NAME);
    if let Ok(md) = fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() || !md.is_file() {
            return invalid(format!(
                "refusing to append history: {} is not a regular file",
                path.display()
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    apply_no_follow(&mut opts);
    let mut f = opts.open(&path)?;
    f.write_all(entry.to_line().as_bytes())?;
    Ok(())
}

/// Oldest first. Malformed lines are skipped, never fatal: a history
/// log must not be able to brick the app.
pub fn load_history(job_dir: &Path) -> Vec<HistoryEntry> {
    // Bounded tail read: a runaway or hostile history.log cannot
    // force an unbounded allocation on every GUI frame / agent
    // call. Only the newest entries survive the bound, which is
    // what every reader displays; a partial first line from the
    // seek is dropped.
    // Same posture as append: a symlinked job dir or history
    // log is not this job's evidence (proof79).
    if fs::symlink_metadata(job_dir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return Vec::new();
    }
    let path = job_dir.join(HISTORY_NAME);
    if fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink() || !m.is_file())
        .unwrap_or(true)
    {
        return Vec::new();
    }
    let Ok(mut file) = open_regular_no_follow(&path) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(MAX_HISTORY_READ_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_HISTORY_READ_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let text = if start > 0 {
        match text.find('\n') {
            Some(i) => &text[i + 1..],
            None => "",
        }
    } else {
        &text
    };
    text.lines().filter_map(HistoryEntry::from_line).collect()
}

// ---------------------------------------------------------------- snapshots on disk

#[derive(Clone, Debug)]
pub struct SnapshotInfo {
    pub id: String,
    pub dir: PathBuf,
    pub manifest: SnapshotManifest,
}

/// All complete snapshots for a job, oldest first. `.partial-`
/// directories and folders without a parseable manifest are ignored.
pub fn list_snapshots(job: &BackupJob) -> Vec<SnapshotInfo> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(job.snapshots_dir()) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let dir = entry.path();
        // A symlinked "snapshot" is never listed (and so never
        // pruned or restored from): retention must only ever
        // remove real directories inside snapshots/.
        if fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        if let Ok(text) = read_manifest_text(&dir) {
            if let Ok(manifest) = SnapshotManifest::from_text(&text) {
                out.push(SnapshotInfo {
                    id: manifest.snapshot_id.clone(),
                    dir,
                    manifest,
                });
            }
        }
    }
    out.sort_by_key(|s| (s.manifest.created_unix, s.id.clone()));
    out
}

pub fn snapshot_id_for(created_unix: u64) -> String {
    // Sortable, human-readable, UTC: 20261215-143000
    let (y, mo, d, h, mi, s) = civil_from_unix(created_unix);
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

#[derive(Clone, Debug)]
pub struct RunReport {
    pub snapshot_id: String,
    pub snapshot_dir: PathBuf,
    pub manifest: SnapshotManifest,
    pub diff: Diff,
    /// Files that wrote at least one new chunk to the store.
    pub copied_files: usize,
    /// Bytes of new chunks written (== `new_chunk_bytes`).
    pub copied_bytes: u64,
    /// Files whose every chunk already existed in the store
    /// (unchanged, duplicated, or fully shared content): they
    /// cost no new storage.
    pub fully_deduped_files: usize,
    pub new_chunks: usize,
    pub reused_chunks: usize,
    pub new_chunk_bytes: u64,
    /// Bytes actually written for new chunks (Leap-29
    /// compression; <= `new_chunk_bytes`).
    pub stored_chunk_bytes: u64,
    /// What Leap-29 chunk compression saved on new chunks.
    pub compression_saved_bytes: u64,
    /// Chunk bytes referenced but not rewritten because the store
    /// already held them: what deduplication saved this run.
    pub reused_chunk_bytes: u64,
    /// Empty directories recorded in the manifest (and created
    /// under `files/`), nested ones included.
    pub empty_dirs: usize,
    /// Symlinks recorded in the manifest.
    pub symlinks: usize,
    /// Directories recorded in the manifest with mode/mtime
    /// metadata (source roots, intermediate and empty folders).
    pub dirs: usize,
    /// Recorded symlinks the OS refused to materialize under
    /// `files/` (manifest-only records; restore still works).
    pub symlinks_not_stored: usize,
    /// Secondary hard-link paths recorded in the manifest
    /// (each names its primary; see crate docs).
    pub hardlinks: usize,
    pub skipped_symlinks: usize,
    pub skipped_special: usize,
    pub skipped_excluded: usize,
    /// Key id of the auto-signing key when the job is
    /// configured with `signing-key-file` (Leap-25); the
    /// snapshot's `manifest.sig` was written before landing.
    pub signed_key_id: Option<String>,
    /// Snapshot id of the interrupted run this run resumed
    /// (see [`resume`]), when a checkpointed `.partial-` was
    /// adopted. The landed snapshot carries that id.
    pub resumed_from_snapshot_id: Option<String>,
    /// Files reused from the interrupted run's checkpoint
    /// without re-ingesting (scan hash matched, chunks present).
    pub resumed_files: usize,
    /// Bytes those resumed files hold.
    pub resumed_bytes: u64,
}

/// Phase of a running backup, reported through
/// [`run_backup_with_progress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupPhase {
    Scanning,
    Ingesting,
    WritingManifest,
    Done,
}

/// Progress snapshot for a running backup. `files_done` /
/// `bytes_done` count files fully ingested (or reused);
/// `current` is the manifest-relative path being ingested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupProgress {
    pub phase: BackupPhase,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub current: String,
}

impl BackupProgress {
    /// 0.0..=1.0 by bytes (by files when total bytes is 0).
    pub fn fraction(&self) -> f64 {
        if self.phase == BackupPhase::Done {
            return 1.0;
        }
        if self.bytes_total > 0 {
            (self.bytes_done as f64 / self.bytes_total as f64).clamp(0.0, 1.0)
        } else if self.files_total > 0 {
            (self.files_done as f64 / self.files_total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// Run one backup now. Creates a new snapshot even if nothing
/// changed (the manifest is the record that the sources were checked
/// and matched). Content goes to the job's chunk store ([`dedup`]);
/// unchanged files reuse the previous snapshot's chunk references
/// when those chunks are still present.
pub fn run_backup(job: &BackupJob, now_unix: u64) -> Result<RunReport> {
    run_backup_with_progress(job, now_unix, &mut |_| true)
}

/// [`run_backup`] with progress reporting and cooperative
/// cancellation: the callback runs after the scan, before each
/// file ingest, and before the manifest lands; returning
/// `false` cancels. A cancelled backup keeps no snapshot: the
/// `.partial-` folder is removed, the failure is recorded in
/// history, and chunks already written stay unreferenced for
/// plan-first GC (never an implicit delete). Cancellation is
/// checked between files, so one huge file ingests to
/// completion before a cancel takes effect.
pub fn run_backup_with_progress(
    job: &BackupJob,
    now_unix: u64,
    progress: &mut dyn FnMut(&BackupProgress) -> bool,
) -> Result<RunReport> {
    job.validate()?;
    if !job.enabled {
        return invalid(format!("job {:?} is disabled", job.name));
    }
    // Auto-sign custody (Leap-25): load the seed before any
    // ingest so a missing/corrupt key file fails the run
    // with no snapshot created, never an unsigned snapshot
    // the operator believes is signed.
    // Transfer-window pacing (transfer_enforce): a recorded
    // throttle paces newly ingested bytes in every run,
    // manual included; the hours/pause gate is the daemon
    // tick's, so a human standing here is never trapped.
    // A corrupt/mismatched policy fails closed before ingest
    // rather than running unpaced against recorded intent.
    // Metered state is unknown (no host probe yet), which
    // fails slow to the metered rate, never fast.
    let mut pacer = match transfer_enforce::pacing_rate_kib(
        &job.job_dir(),
        &job.id,
        transfer_enforce::EnvState::UNKNOWN,
    ) {
        Ok(Some(rate)) => transfer_enforce::Pacer::new(rate),
        Ok(None) => None,
        Err(e) => {
            return invalid(format!(
                "transfer window policy unusable, backup not started: {e}"
            ))
        }
    };
    let signing_seed = match &job.signing_key_file {
        Some(path) => Some(signing::load_signing_seed(path).map_err(|e| {
            BackupError::Invalid(format!(
                "auto-sign key file {} unusable, backup not started: {e}",
                path.display()
            ))
        })?),
        None => None,
    };
    // Held across scan, ingest, manifest landing and history:
    // GC/retention/restore/a second backup of this job refuse
    // with the owner named instead of racing the chunk store.
    // Released on every return path by drop.
    let _job_lock = JobLock::acquire_for_job(job, "backup")?;
    if !progress(&BackupProgress {
        phase: BackupPhase::Scanning,
        files_done: 0,
        files_total: 0,
        bytes_done: 0,
        bytes_total: 0,
        current: String::new(),
    }) {
        return invalid(format!("backup of {:?} cancelled", job.name));
    }
    let scan = scan_sources(job)?;
    // Refuse before ingest, not after: a snapshot whose paths
    // collide on a case-insensitive filesystem could not restore
    // identically everywhere, and writing it would produce a
    // manifest this same build then refuses to parse.
    check_case_collisions(
        scan.files
            .iter()
            .map(|(f, _)| f.rel_path.as_str())
            .chain(scan.symlinks.iter().map(|l| l.rel_path.as_str()))
            .chain(scan.empty_dirs.iter().map(String::as_str))
            .chain(scan.dirs.iter().map(|d| d.rel_path.as_str())),
    )?;
    let files_total = scan.files.len();
    let bytes_total: u64 = scan
        .files
        .iter()
        .fold(0u64, |acc, (f, _)| acc.saturating_add(f.size));
    let previous = list_snapshots(job).into_iter().last();
    let current: Vec<FileEntry> = scan.files.iter().map(|(f, _)| f.clone()).collect();
    let diff = diff_against_with_dirs(
        previous.as_ref().map(|p| &p.manifest),
        &current,
        &scan.empty_dirs,
        &scan.symlinks,
        &scan.dirs,
    );

    // Unique snapshot id even for two runs in the same second.
    let base_id = snapshot_id_for(now_unix);
    let snapshots_dir = job.snapshots_dir();
    // The job dir is lock-guarded and real (see JobLock); the
    // snapshots component below it must be real too, or a
    // planted symlink redirects every snapshot outside the
    // destination the user chose.
    ensure_real_dir(&snapshots_dir)?;
    // Interrupted-backup resume: adopt the newest checkpointed
    // partial for this exact job shape, completing into it
    // under the interrupted run's snapshot id. Non-matching
    // partials are left untouched (list/discard surfaces own
    // them); a fresh run never deletes one implicitly.
    let resumable = resume::find_resumable(job, &snapshots_dir);
    let (snapshot_id, partial, checkpoint_files, resumed_from) = match resumable {
        Some(found) => {
            let id = found.checkpoint.snapshot_id.clone();
            (
                id.clone(),
                found.partial_dir,
                found.checkpoint.files,
                Some(id),
            )
        }
        None => {
            let mut snapshot_id = base_id.clone();
            let mut n = 2;
            while fs::symlink_metadata(snapshots_dir.join(&snapshot_id)).is_ok() {
                snapshot_id = format!("{base_id}-{n}");
                n += 1;
            }
            let partial = snapshots_dir.join(format!(".partial-{snapshot_id}"));
            if fs::symlink_metadata(&partial).is_ok() {
                return invalid(format!(
                    "leftover partial snapshot {} - discard it (discard_partial_snapshots) and retry; ingested chunks are reused",
                    partial.display()
                ));
            }
            fs::create_dir(&partial)?;
            (snapshot_id, partial, Default::default(), None)
        }
    };
    let files_root = partial.join("files");
    ensure_real_dir(&files_root)?;
    // Checkpoint journal: created before ingest on a fresh
    // partial, reopened (torn tail truncated) on an adopted
    // one. A journal that cannot be written fails the run
    // before ingest rather than silently losing resumability.
    let mut checkpoint_writer = if resumed_from.is_some() {
        resume::CheckpointWriter::resume(&partial)?
    } else {
        resume::CheckpointWriter::create(&partial, job, &snapshot_id, now_unix)?
    };
    let (mut resumed_files, mut resumed_bytes) = (0usize, 0u64);

    let unchanged: Vec<&str> = diff.unchanged.iter().map(|s| s.as_str()).collect();
    let store = job.chunk_store_dir();
    let mut stats = dedup::IngestStats::default();
    let (mut copied_files, mut fully_deduped_files) = (0usize, 0usize);
    let mut current = current;
    let mut symlinks = scan.symlinks.clone();
    let build = |current: &mut Vec<FileEntry>,
                 symlinks: &mut Vec<SymlinkEntry>,
                 stats: &mut dedup::IngestStats,
                 copied_files: &mut usize,
                 fully_deduped_files: &mut usize,
                 pacer: &mut Option<transfer_enforce::Pacer>,
                 checkpoint_writer: &mut resume::CheckpointWriter,
                 resumed_files: &mut usize,
                 resumed_bytes: &mut u64,
                 progress: &mut dyn FnMut(&BackupProgress) -> bool|
     -> Result<()> {
        let mut files_done = 0usize;
        let mut bytes_done = 0u64;
        for dir in &scan.empty_dirs {
            ensure_rel_dirs(&files_root, dir)?;
        }
        for link in symlinks.iter_mut() {
            let dest = files_root.join(&link.rel_path);
            // Parents component-checked: a link stored earlier
            // in this loop must not become a redirect for a
            // later link's parent chain.
            let made = match link.rel_path.rsplit_once('/') {
                Some((parent_rel, _)) => ensure_rel_dirs(&files_root, parent_rel).map(|_| ()),
                None => Ok(()),
            }
            .and_then(|_| create_symlink(&link.target, link.target_kind, &dest));
            // Manifest-only fallback: a platform that refuses
            // link creation (Windows privilege) must not fail
            // the whole backup, and the record says so honestly.
            link.stored = made.is_ok();
        }
        for ((_, src), entry) in scan.files.iter().zip(current.iter_mut()) {
            if !progress(&BackupProgress {
                phase: BackupPhase::Ingesting,
                files_done,
                files_total,
                bytes_done,
                bytes_total,
                current: entry.rel_path.clone(),
            }) {
                return invalid(format!("backup of {:?} cancelled", job.name));
            }
            files_done += 1;
            bytes_done += entry.size;
            // Resumed file: the interrupted run already ingested
            // it, the fresh scan just proved the source bytes are
            // identical (size + SHA-256), and every recorded
            // chunk is still in the store. Reuse the references
            // without re-reading/re-chunking the source. Already
            // in the journal, so no new checkpoint record.
            if let Some(done) = checkpoint_files.get(&entry.rel_path).filter(|done| {
                done.size == entry.size
                    && done.sha256_hex == entry.sha256_hex
                    && dedup::chunks_present(&store, &done.chunks)
            }) {
                entry.chunks = done.chunks.clone();
                stats.reused_chunks += done.chunks.len();
                stats.reused_bytes += entry.size;
                *fully_deduped_files += 1;
                *resumed_files += 1;
                *resumed_bytes += entry.size;
                continue;
            }
            // Unchanged file whose previous references are still
            // in the store: reuse them without re-reading the
            // source. A missing chunk falls through to ingest,
            // which re-creates it from the source (self-healing).
            if unchanged.contains(&entry.rel_path.as_str()) {
                if let Some(prev) = previous
                    .as_ref()
                    .and_then(|p| p.manifest.get(&entry.rel_path))
                    .filter(|prev| {
                        prev.is_chunked()
                            && prev.sha256_hex == entry.sha256_hex
                            && prev.size == entry.size
                            && dedup::chunks_present(&store, &prev.chunks)
                    })
                {
                    entry.chunks = prev.chunks.clone();
                    stats.reused_chunks += prev.chunks.len();
                    stats.reused_bytes += entry.size;
                    *fully_deduped_files += 1;
                    checkpoint_writer.record(entry)?;
                    continue;
                }
            }
            let (refs, size, hash, file_stats) = dedup::ingest_file(&store, src)?;
            if size != entry.size || hash != entry.sha256_hex {
                return invalid(format!(
                    "source {:?} changed during backup (scan {} bytes/{}, ingest {} bytes/{}); retry",
                    entry.rel_path, entry.size, entry.sha256_hex, size, hash
                ));
            }
            entry.chunks = refs;
            // Pace only bytes actually written to the store;
            // deduped/reused content transfers nothing.
            if let Some(pacer) = pacer.as_mut() {
                pacer.pace(file_stats.new_bytes);
            }
            stats.new_chunks += file_stats.new_chunks;
            stats.reused_chunks += file_stats.reused_chunks;
            stats.new_bytes += file_stats.new_bytes;
            stats.reused_bytes += file_stats.reused_bytes;
            stats.stored_new_bytes += file_stats.stored_new_bytes;
            stats.compression_saved_bytes += file_stats.compression_saved_bytes;
            if file_stats.new_chunks > 0 {
                *copied_files += 1;
            } else {
                *fully_deduped_files += 1;
            }
            checkpoint_writer.record(entry)?;
        }
        Ok(())
    };
    if let Err(e) = build(
        &mut current,
        &mut symlinks,
        &mut stats,
        &mut copied_files,
        &mut fully_deduped_files,
        &mut pacer,
        &mut checkpoint_writer,
        &mut resumed_files,
        &mut resumed_bytes,
        progress,
    ) {
        // Best-effort cleanup of the partial we just created.
        // Chunks already written stay in the store unreferenced;
        // plan-first GC reclaims them, never an implicit delete.
        remove_partial_dir(&partial);
        let _ = append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::BackupFailed,
                snapshot_id: snapshot_id.clone(),
                files: 0,
                bytes: 0,
                message: e.to_string(),
            },
        );
        return Err(e);
    }

    if !progress(&BackupProgress {
        phase: BackupPhase::WritingManifest,
        files_done: files_total,
        files_total,
        bytes_done: bytes_total,
        bytes_total,
        current: String::new(),
    }) {
        remove_partial_dir(&partial);
        let _ = append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::BackupFailed,
                snapshot_id: snapshot_id.clone(),
                files: 0,
                bytes: 0,
                message: format!("backup of {:?} cancelled", job.name),
            },
        );
        return invalid(format!("backup of {:?} cancelled", job.name));
    }
    // Ingest is complete: sync and remove the checkpoint so
    // the landed snapshot is exactly its manifest. A failure
    // here fails the run like a signing failure -- landing a
    // snapshot that still carries a resume journal would make
    // verify report unexplained content.
    if let Err(e) = checkpoint_writer
        .finish()
        .and_then(|()| fs::remove_file(partial.join(resume::CHECKPOINT_NAME)).map_err(Into::into))
    {
        remove_partial_dir(&partial);
        let _ = append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::BackupFailed,
                snapshot_id: snapshot_id.clone(),
                files: 0,
                bytes: 0,
                message: format!("checkpoint finalization failed: {e}"),
            },
        );
        return Err(e);
    }
    let manifest = SnapshotManifest {
        version: MANIFEST_VERSION,
        snapshot_id: snapshot_id.clone(),
        job_id: job.id.clone(),
        job_name: job.name.clone(),
        created_unix: now_unix,
        parent_id: previous.as_ref().map(|p| p.id.clone()),
        parent_manifest_sha256: previous.as_ref().map(|p| p.manifest.digest()),
        sources: job
            .sources
            .iter()
            .map(|s| s.display().to_string())
            .collect(),
        empty_dirs: scan.empty_dirs.clone(),
        symlinks: symlinks.clone(),
        dirs: scan.dirs.clone(),
        files: current,
    };
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(partial.join(MANIFEST_NAME))?;
        f.write_all(manifest.to_text().as_bytes())?;
        f.sync_all()?;
    }
    // Sign inside the partial folder so the sidecar lands
    // atomically with the snapshot rename; a signing failure
    // removes the partial and records the failure, exactly
    // like a build failure.
    let signed_key_id = match &signing_seed {
        Some(seed) => match signing::sign_manifest(&partial, &job.id, seed, now_unix) {
            Ok(sig) => Some(signing::key_id(&sig.public_key)),
            Err(e) => {
                remove_partial_dir(&partial);
                let _ = append_history(
                    &job.job_dir(),
                    &HistoryEntry {
                        unix: now_unix,
                        job_id: job.id.clone(),
                        event: HistoryEvent::BackupFailed,
                        snapshot_id: snapshot_id.clone(),
                        files: 0,
                        bytes: 0,
                        message: format!("auto-sign failed: {e}"),
                    },
                );
                return Err(e);
            }
        },
        None => None,
    };
    let snapshot_dir = snapshots_dir.join(&snapshot_id);
    if fs::symlink_metadata(&snapshot_dir).is_ok() {
        remove_partial_dir(&partial);
        return invalid(format!(
            "snapshot {} appeared during backup; refusing to overwrite it",
            snapshot_id
        ));
    }
    fs::rename(&partial, &snapshot_dir)?;

    append_history(
        &job.job_dir(),
        &HistoryEntry {
            unix: now_unix,
            job_id: job.id.clone(),
            event: HistoryEvent::BackupCompleted,
            snapshot_id: snapshot_id.clone(),
            files: manifest.files.len(),
            bytes: manifest.total_bytes(),
            message: {
                let mut message = diff.summary();
                if let Some(from) = &resumed_from {
                    message.push_str(&format!(
                        "; resumed interrupted backup {from}: {resumed_files} files ({resumed_bytes} bytes) reused from checkpoint"
                    ));
                }
                if let Some(key) = &signed_key_id {
                    message.push_str(&format!("; manifest signed (key {key})"));
                }
                message
            },
        },
    )?;

    let hardlinks = manifest
        .files
        .iter()
        .filter(|f| f.hardlink_of.is_some())
        .count();
    let _ = progress(&BackupProgress {
        phase: BackupPhase::Done,
        files_done: files_total,
        files_total,
        bytes_done: bytes_total,
        bytes_total,
        current: String::new(),
    });
    Ok(RunReport {
        snapshot_id,
        snapshot_dir,
        manifest,
        diff,
        copied_files,
        copied_bytes: stats.new_bytes,
        fully_deduped_files,
        new_chunks: stats.new_chunks,
        reused_chunks: stats.reused_chunks,
        new_chunk_bytes: stats.new_bytes,
        stored_chunk_bytes: stats.stored_new_bytes,
        compression_saved_bytes: stats.compression_saved_bytes,
        reused_chunk_bytes: stats.reused_bytes,
        empty_dirs: scan.empty_dirs.len(),
        symlinks: symlinks.len(),
        dirs: scan.dirs.len(),
        symlinks_not_stored: symlinks.iter().filter(|l| !l.stored).count(),
        hardlinks,
        skipped_symlinks: scan.skipped_symlinks,
        skipped_special: scan.skipped_special,
        skipped_excluded: scan.skipped_excluded,
        signed_key_id,
        resumed_from_snapshot_id: resumed_from,
        resumed_files,
        resumed_bytes,
    })
}

// ---------------------------------------------------------------- verify

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub snapshot_id: String,
    pub checked: usize,
    pub ok: usize,
    pub missing: Vec<String>,
    pub corrupt: Vec<String>,
    /// Files (or symlinks) present under `files/` that the manifest
    /// does not list. A snapshot is supposed to be immutable and
    /// exactly its manifest, so unlisted content is tampering, a
    /// half-finished manual edit, or disk-level confusion — never
    /// silently ignored, and never auto-deleted by verification.
    pub extra: Vec<String>,
    /// Manifest `empty-dir` records checked / found present as
    /// real directories under `files/`.
    pub empty_dirs_checked: usize,
    pub empty_dirs_ok: usize,
    /// Recorded empty directories absent from `files/`.
    pub missing_empty_dirs: Vec<String>,
    /// Directories under `files/` that are neither recorded
    /// empty directories nor ancestors of a recorded file or
    /// empty directory. Same tamper signal as `extra` files;
    /// never auto-deleted by verification.
    pub extra_empty_dirs: Vec<String>,
    /// Chunk references checked / hash-verified in the job's
    /// chunk store (chunked files only; legacy plain files
    /// contribute none). A missing/corrupt chunk also flags its
    /// file in `missing`/`corrupt` above.
    pub chunks_checked: usize,
    pub chunks_ok: usize,
    pub missing_chunks: Vec<String>,
    pub corrupt_chunks: Vec<String>,
    /// Stored symlink records checked / found under `files/`
    /// with exactly the recorded target. A missing or
    /// retargeted stored link also flags its path in
    /// `missing`/`corrupt` above. Manifest-only (`stored=0`)
    /// links have nothing on disk to check.
    pub links_checked: usize,
    pub links_ok: usize,
    /// `dir` metadata records in the manifest. The snapshot's
    /// own `files/` folders deliberately do not carry the
    /// recorded mode/mtime (see crate docs), so there is no
    /// on-disk metadata to re-check here — the count vouches
    /// that restore has directory metadata to apply, and the
    /// manifest chain vouches for the records themselves.
    pub dir_metadata_records: usize,
}

impl VerifyReport {
    pub fn is_healthy(&self) -> bool {
        self.missing.is_empty()
            && self.corrupt.is_empty()
            && self.extra.is_empty()
            && self.missing_empty_dirs.is_empty()
            && self.extra_empty_dirs.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.is_healthy() {
            let mut s = format!("{} files verified OK", self.ok);
            if self.empty_dirs_checked > 0 {
                s += &format!(", {} empty directories OK", self.empty_dirs_ok);
            }
            if self.links_checked > 0 {
                s += &format!(", {} symlinks OK", self.links_ok);
            }
            if self.dir_metadata_records > 0 {
                s += &format!(
                    ", {} directory metadata record{}",
                    self.dir_metadata_records,
                    if self.dir_metadata_records == 1 {
                        ""
                    } else {
                        "s"
                    }
                );
            }
            s
        } else {
            format!(
                "{} ok, {} missing, {} corrupt, {} unlisted, {} empty dirs missing, {} empty dirs unlisted",
                self.ok,
                self.missing.len(),
                self.corrupt.len(),
                self.extra.len(),
                self.missing_empty_dirs.len(),
                self.extra_empty_dirs.len()
            )
        }
    }
}

/// Re-hash every file in a snapshot and compare with its manifest
/// (chunked files are re-assembled from the job's chunk store,
/// hash-verifying every chunk and the whole file; legacy plain
/// files are hashed under `files/`), and walk `files/` for
/// content the manifest does not list as plain.
pub fn verify_snapshot(snapshot_dir: &Path) -> Result<VerifyReport> {
    let text = read_manifest_text(snapshot_dir)?;
    let manifest = SnapshotManifest::from_text(&text)?;
    let mut report = VerifyReport {
        snapshot_id: manifest.snapshot_id.clone(),
        dir_metadata_records: manifest.dirs.len(),
        ..Default::default()
    };
    let store = dedup::store_for_snapshot(snapshot_dir);
    for f in &manifest.files {
        report.checked += 1;
        if f.is_chunked() {
            report.chunks_checked += f.chunks.len();
            let assembled = store
                .as_ref()
                .map(|store| dedup::assemble_chunks(store, &f.chunks, None));
            match assembled {
                Some(Ok((size, hash))) if size == f.size && hash == f.sha256_hex => {
                    report.ok += 1;
                    report.chunks_ok += f.chunks.len();
                }
                Some(Err(dedup::ChunkFault::Missing)) => {
                    report.missing.push(f.rel_path.clone());
                    // Classify every chunk exactly, not by
                    // trust-by-size presence: a same-size corrupt
                    // chunk beside the missing one is corrupt,
                    // and reporting only the missing half would
                    // send repair after the wrong damage.
                    if let Some(store) = &store {
                        for c in &f.chunks {
                            match dedup::assemble_chunks(store, std::slice::from_ref(c), None) {
                                Ok(_) => report.chunks_ok += 1,
                                Err(dedup::ChunkFault::Missing) => {
                                    report.missing_chunks.push(c.sha256_hex.clone())
                                }
                                Err(dedup::ChunkFault::Corrupt) => {
                                    report.corrupt_chunks.push(c.sha256_hex.clone())
                                }
                            }
                        }
                    }
                }
                // Corrupt chunk, whole-file hash mismatch, or a
                // snapshot outside the job layout (no store to
                // assemble from): corrupt/missing, never ok.
                Some(_) => {
                    report.corrupt.push(f.rel_path.clone());
                    if let Some(store) = &store {
                        for c in &f.chunks {
                            match dedup::assemble_chunks(store, std::slice::from_ref(c), None) {
                                Ok(_) => report.chunks_ok += 1,
                                Err(dedup::ChunkFault::Missing) => {
                                    report.missing_chunks.push(c.sha256_hex.clone())
                                }
                                Err(dedup::ChunkFault::Corrupt) => {
                                    report.corrupt_chunks.push(c.sha256_hex.clone())
                                }
                            }
                        }
                    }
                }
                None => report.missing.push(f.rel_path.clone()),
            }
            continue;
        }
        let path = snapshot_dir.join("files").join(&f.rel_path);
        if fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            report.corrupt.push(f.rel_path.clone());
            continue;
        }
        match hash_file(&path) {
            Ok((size, hash)) if size == f.size && hash == f.sha256_hex => report.ok += 1,
            Ok(_) => report.corrupt.push(f.rel_path.clone()),
            Err(BackupError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                report.missing.push(f.rel_path.clone())
            }
            Err(_) => report.corrupt.push(f.rel_path.clone()),
        }
    }
    for dir in &manifest.empty_dirs {
        report.empty_dirs_checked += 1;
        let path = snapshot_dir.join("files").join(dir);
        match fs::symlink_metadata(&path) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => report.empty_dirs_ok += 1,
            // Present but a file/symlink where a directory belongs:
            // corrupt, like a symlinked file record.
            Ok(_) => report.corrupt.push(dir.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                report.missing_empty_dirs.push(dir.clone())
            }
            Err(_) => report.corrupt.push(dir.clone()),
        }
    }
    for link in manifest.symlinks.iter().filter(|l| l.stored) {
        report.links_checked += 1;
        let path = snapshot_dir.join("files").join(&link.rel_path);
        match fs::symlink_metadata(&path) {
            Ok(md) if md.file_type().is_symlink() => {
                match fs::read_link(&path) {
                    Ok(target) if target.to_str() == Some(link.target.as_str()) => {
                        report.links_ok += 1
                    }
                    // Retargeted (or non-UTF-8) since backup:
                    // the snapshot no longer holds what the
                    // manifest records.
                    _ => report.corrupt.push(link.rel_path.clone()),
                }
            }
            Ok(_) => report.corrupt.push(link.rel_path.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                report.missing.push(link.rel_path.clone())
            }
            Err(_) => report.corrupt.push(link.rel_path.clone()),
        }
    }
    // Only legacy plain files and stored symlinks belong under
    // `files/`; a plain copy of a chunked file there is unlisted
    // content, not the file, and so is a link the manifest
    // records as manifest-only (or does not record at all).
    let listed: std::collections::BTreeSet<&str> = manifest
        .files
        .iter()
        .filter(|f| !f.is_chunked())
        .map(|f| f.rel_path.as_str())
        .chain(
            manifest
                .symlinks
                .iter()
                .filter(|l| l.stored)
                .map(|l| l.rel_path.as_str()),
        )
        .collect();
    let mut on_disk = Vec::new();
    let mut dirs_on_disk = Vec::new();
    collect_snapshot_files(
        &snapshot_dir.join("files"),
        "",
        &mut on_disk,
        &mut dirs_on_disk,
        &mut report,
    );
    on_disk.sort();
    report.extra = on_disk
        .into_iter()
        .filter(|rel| !listed.contains(rel.as_str()))
        .collect();
    // A directory on disk is expected when it is a recorded empty
    // directory or an ancestor of a recorded file / empty dir.
    // Anything else (an unrecorded empty folder, or the husk of a
    // deleted file's folder) is unlisted content. For a legacy
    // manifest with no empty-dir records this reduces to exactly
    // the file ancestors an old snapshot would contain.
    // Expected dirs = recorded empty dirs plus every ancestor
    // of a listed path, computed once: testing each on-disk
    // directory against every manifest record (with a fresh
    // format! per pair) is quadratic on hostile snapshots.
    let mut expected_dirs: std::collections::HashSet<&str> =
        manifest.empty_dirs.iter().map(String::as_str).collect();
    for rel in manifest
        .files
        .iter()
        .filter(|f| !f.is_chunked())
        .map(|f| f.rel_path.as_str())
        .chain(manifest.empty_dirs.iter().map(String::as_str))
        .chain(
            manifest
                .symlinks
                .iter()
                .filter(|l| l.stored)
                .map(|l| l.rel_path.as_str()),
        )
    {
        let mut rest = rel;
        while let Some((parent, _)) = rest.rsplit_once('/') {
            expected_dirs.insert(parent);
            rest = parent;
        }
    }
    let expected_dir = |dir: &str| expected_dirs.contains(dir);
    report.missing_chunks.sort();
    report.missing_chunks.dedup();
    report.corrupt_chunks.sort();
    report.corrupt_chunks.dedup();
    dirs_on_disk.sort();
    report.extra_empty_dirs = dirs_on_disk
        .into_iter()
        .filter(|dir| !expected_dir(dir))
        .collect();
    Ok(report)
}

/// Recursive listing of `files/` as POSIX rel-paths. Symlinks are
/// reported as entries and never followed; an unreadable directory
/// is recorded as corrupt (its contents cannot be vouched for)
/// rather than silently skipped.
fn collect_snapshot_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<String>,
    dirs_out: &mut Vec<String>,
    report: &mut VerifyReport,
) {
    // Explicit stack, not recursion: nesting depth on disk is
    // attacker-controlled and must not become stack depth.
    let mut stack: Vec<(PathBuf, String)> = vec![(dir.to_path_buf(), prefix.to_string())];
    while let Some((dir, prefix)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound && prefix.is_empty() => continue,
            Err(_) => {
                if !prefix.is_empty() {
                    report.corrupt.push(prefix);
                }
                continue;
            }
        };
        let mut names: Vec<_> = entries.flatten().collect();
        names.sort_by_key(|e| e.file_name());
        // Push in reverse so traversal order matches the old
        // recursive walk (callers sort, but corrupt order is
        // user-visible).
        let mut subdirs: Vec<(PathBuf, String)> = Vec::new();
        for entry in names {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            match fs::symlink_metadata(entry.path()) {
                Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {
                    dirs_out.push(rel.clone());
                    subdirs.push((entry.path(), rel));
                }
                Ok(_) => out.push(rel),
                Err(_) => report.corrupt.push(rel),
            }
        }
        stack.extend(subdirs.into_iter().rev());
    }
}

// ---------------------------------------------------------------- restore

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Replace existing target files.
    Overwrite,
    /// Leave existing target files alone.
    SkipExisting,
    /// Write beside the existing file as `name.restored`, then
    /// `name.restored-2`, ...
    KeepBoth,
    /// Refuse the whole restore if anything would be overwritten.
    FailOnConflict,
    /// Overwrite only when the snapshot copy is strictly newer
    /// (recorded mtime) than the existing target file. A newer,
    /// equal-mtime or unknown-age target is kept; symlinks have
    /// no recorded age, so a different existing link is kept.
    KeepNewer,
}

impl ConflictPolicy {
    pub fn label(&self) -> &'static str {
        match self {
            ConflictPolicy::Overwrite => "Overwrite existing",
            ConflictPolicy::SkipExisting => "Skip existing",
            ConflictPolicy::KeepBoth => "Keep both (rename)",
            ConflictPolicy::FailOnConflict => "Fail on conflict",
            ConflictPolicy::KeepNewer => "Keep newer",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreActionKind {
    Copy,
    Overwrite,
    Skip,
    Rename,
    /// Bytes already match the manifest; only the recorded
    /// permission mode and/or modification time drifted, so
    /// restore re-applies metadata and writes no content.
    Metadata,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreAction {
    pub rel_path: String,
    /// Legacy plain file: its path under the snapshot's `files/`.
    /// Chunked file: the job's chunk store directory (the bytes
    /// are assembled from `chunks`, hash-verified, at execute).
    pub source: PathBuf,
    pub destination: PathBuf,
    pub kind: RestoreActionKind,
    pub size: u64,
    /// Manifest whole-file SHA-256; chunked assembly must match
    /// it before anything lands at the destination.
    pub sha256_hex: String,
    /// Ordered chunk references; empty for a legacy plain file.
    pub chunks: Vec<ChunkRef>,
    /// Recorded modification time (unix seconds; 0 = unknown,
    /// not applied).
    pub modified_unix: u64,
    /// Recorded permission mode; `None` on legacy manifests.
    /// Applied masked to `0o777` (see crate docs).
    pub mode: Option<u32>,
    /// Primary rel-path this file was hard-linked to, when the
    /// plan can land it as a hard link to the restored primary
    /// (primary in the plan and landing the recorded bytes).
    /// Cleared by planning when that is not so — the action
    /// then lands a verified byte copy instead. A selective
    /// plan that filters the primary out keeps the record, and
    /// execute falls back to the copy the same way.
    pub hardlink_of: Option<String>,
}

/// What restore does about one recorded empty directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreDirActionKind {
    /// Nothing there yet: create the directory.
    Create,
    /// A real directory already sits there: nothing to do (its
    /// contents, if any, are left alone; restore never deletes).
    Skip,
    /// A file or symlink blocks the path (or an ancestor is a
    /// file/symlink). Creating the directory would mean deleting
    /// or following that, which restore never does, so this is a
    /// hard conflict under every policy, Overwrite included.
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreDirAction {
    pub rel_path: String,
    pub destination: PathBuf,
    pub kind: RestoreDirActionKind,
}

/// What restore does about one recorded symlink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreLinkActionKind {
    /// Nothing there yet: create the link.
    Create,
    /// A different symlink sits there and the policy is
    /// Overwrite: replace the link itself (its target, wherever
    /// it points, is never touched).
    Replace,
    /// An identical link is already there, or SkipExisting
    /// leaves whatever is there alone.
    Skip,
    /// KeepBoth: create the link beside the existing entry as
    /// `name.restored[-n]`.
    Rename,
    /// A regular file/directory blocks the path, an ancestor is
    /// a file/symlink, or the policy is FailOnConflict. Restore
    /// never deletes a file/directory to make room for a link,
    /// Overwrite included.
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreLinkAction {
    pub rel_path: String,
    pub destination: PathBuf,
    /// Verbatim target from the manifest record.
    pub target: String,
    pub target_kind: LinkTargetKind,
    pub kind: RestoreLinkActionKind,
}

/// What restore does about one recorded directory's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreDirMetaKind {
    /// The directory is missing (restore creates it with its
    /// contents, or on its own for a selective restore) or
    /// already there with drifted mode/mtime: apply the
    /// recorded metadata after all contents land, deepest
    /// first. Like a file `Metadata` action this engages no
    /// conflict policy — no content is overwritten either way.
    Apply,
    /// A real directory already sits there with matching
    /// mode/mtime: nothing to do.
    Skip,
    /// A file or symlink blocks the path (or an ancestor is a
    /// file/symlink). Applying metadata would mean deleting or
    /// following that, which restore never does, so this is a
    /// hard conflict under every policy, Overwrite included.
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreDirMetaAction {
    pub rel_path: String,
    pub destination: PathBuf,
    pub kind: RestoreDirMetaKind,
    /// Recorded modification time (unix seconds; 0 = unknown,
    /// not applied).
    pub modified_unix: u64,
    /// Recorded permission mode; applied masked to `0o1777`
    /// (sticky kept, setuid/setgid never applied).
    pub mode: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct RestorePlan {
    pub snapshot_id: String,
    /// Snapshot the plan was made from; `execute_restore` checks
    /// every source against it, so a fabricated plan cannot point
    /// at arbitrary files or an arbitrary chunk store.
    pub snapshot_dir: PathBuf,
    pub target_root: PathBuf,
    pub policy: ConflictPolicy,
    pub actions: Vec<RestoreAction>,
    /// Recorded empty directories, parents before children.
    /// Empty for legacy snapshots without `empty-dir` records.
    pub empty_dirs: Vec<RestoreDirAction>,
    /// Recorded symlinks. Empty for legacy snapshots without
    /// `symlink` records.
    pub links: Vec<RestoreLinkAction>,
    /// Recorded directory metadata (every walked directory).
    /// Empty for legacy snapshots without `dir` records.
    pub dir_meta: Vec<RestoreDirMetaAction>,
}

impl RestorePlan {
    pub fn conflicts(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| {
                !matches!(
                    a.kind,
                    RestoreActionKind::Copy | RestoreActionKind::Metadata
                )
            })
            .count()
            + self
                .empty_dirs
                .iter()
                .filter(|d| d.kind == RestoreDirActionKind::Fail)
                .count()
            + self
                .links
                .iter()
                .filter(|l| l.kind == RestoreLinkActionKind::Fail)
                .count()
            + self
                .dir_meta
                .iter()
                .filter(|d| d.kind == RestoreDirMetaKind::Fail)
                .count()
    }
    /// The primary action a hard-link secondary would link to,
    /// when it is part of this plan (a selective plan may have
    /// filtered it out; the secondary then copies bytes).
    pub fn hardlink_primary<'a>(&'a self, action: &RestoreAction) -> Option<&'a RestoreAction> {
        let primary = action.hardlink_of.as_ref()?;
        self.actions.iter().find(|a| &a.rel_path == primary)
    }
    pub fn writable_bytes(&self) -> u64 {
        self.actions
            .iter()
            .filter(|a| {
                matches!(
                    a.kind,
                    RestoreActionKind::Copy
                        | RestoreActionKind::Overwrite
                        | RestoreActionKind::Rename
                )
            })
            // A secondary landing as a hard link writes no
            // content bytes; one whose primary was filtered
            // out of a selective plan copies, and counts.
            .filter(|a| self.hardlink_primary(a).is_none())
            // Hostile legacy sizes near u64::MAX must saturate,
            // not panic (debug) or wrap to a tiny total (release).
            .fold(0u64, |acc, a| acc.saturating_add(a.size))
    }
    pub fn summary(&self) -> String {
        let count = |k: RestoreActionKind| self.actions.iter().filter(|a| a.kind == k).count();
        let mut s = format!(
            "{} to copy, {} to overwrite, {} renamed, {} skipped, {} conflicts",
            count(RestoreActionKind::Copy),
            count(RestoreActionKind::Overwrite),
            count(RestoreActionKind::Rename),
            count(RestoreActionKind::Skip),
            count(RestoreActionKind::Fail)
        );
        if count(RestoreActionKind::Metadata) > 0 {
            s += &format!(
                "; {} metadata-only (mode/mtime)",
                count(RestoreActionKind::Metadata)
            );
        }
        let hardlinks = self
            .actions
            .iter()
            .filter(|a| {
                a.hardlink_of.is_some()
                    && self.hardlink_primary(a).is_some()
                    && matches!(
                        a.kind,
                        RestoreActionKind::Copy
                            | RestoreActionKind::Overwrite
                            | RestoreActionKind::Rename
                            | RestoreActionKind::Metadata
                    )
            })
            .count();
        if hardlinks > 0 {
            s += &format!("; {hardlinks} hard link(s) to restored primary");
        }
        if !self.empty_dirs.is_empty() {
            let dirs =
                |k: RestoreDirActionKind| self.empty_dirs.iter().filter(|d| d.kind == k).count();
            s += &format!(
                "; empty directories: {} to create, {} already present, {} blocked",
                dirs(RestoreDirActionKind::Create),
                dirs(RestoreDirActionKind::Skip),
                dirs(RestoreDirActionKind::Fail)
            );
        }
        if !self.links.is_empty() {
            let links =
                |k: RestoreLinkActionKind| self.links.iter().filter(|l| l.kind == k).count();
            s += &format!(
                "; symlinks: {} to create, {} to replace, {} renamed, {} skipped, {} blocked",
                links(RestoreLinkActionKind::Create),
                links(RestoreLinkActionKind::Replace),
                links(RestoreLinkActionKind::Rename),
                links(RestoreLinkActionKind::Skip),
                links(RestoreLinkActionKind::Fail)
            );
        }
        if !self.dir_meta.is_empty() {
            let dirs = |k: RestoreDirMetaKind| self.dir_meta.iter().filter(|d| d.kind == k).count();
            s += &format!(
                "; directory metadata: {} to apply, {} already matching, {} blocked",
                dirs(RestoreDirMetaKind::Apply),
                dirs(RestoreDirMetaKind::Skip),
                dirs(RestoreDirMetaKind::Fail)
            );
        }
        s
    }
}

/// True when an existing target file's mode/mtime already match
/// what restore would apply for `f`, so identical bytes really
/// mean nothing to do. Mode compares the effective (masked to
/// `0o777`) recorded bits; mtime compares whole seconds, and a
/// recorded 0 (unknown) never counts as drift.
fn metadata_matches(f: &FileEntry, destination: &Path) -> bool {
    let Ok(md) = fs::symlink_metadata(destination) else {
        return false;
    };
    if !md.is_file() || md.file_type().is_symlink() {
        return false;
    }
    if let Some(mode) = f.mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if md.permissions().mode() & 0o777 != mode & 0o777 {
                return false;
            }
        }
        #[cfg(windows)]
        {
            if md.permissions().readonly() != (mode & 0o222 == 0) {
                return false;
            }
        }
    }
    if f.modified_unix != 0 && modified_unix(&md) != f.modified_unix {
        return false;
    }
    true
}

/// True when an existing target directory's mode/mtime already
/// match what restore would apply for `d`. Mode compares the
/// effective (masked to `0o1777`: sticky kept, setuid/setgid
/// dropped) recorded bits; mtime compares whole seconds, a
/// recorded 0 (unknown) never counts as drift, and on Windows
/// directory mtime is not applied at all (see crate docs), so
/// it never counts as drift there either.
fn dir_metadata_matches(d: &DirEntry, destination: &Path) -> bool {
    let Ok(md) = fs::symlink_metadata(destination) else {
        return false;
    };
    if !md.is_dir() || md.file_type().is_symlink() {
        return false;
    }
    if let Some(mode) = d.mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if md.permissions().mode() & 0o1777 != mode & 0o1777 {
                return false;
            }
        }
        #[cfg(windows)]
        {
            if md.permissions().readonly() != (mode & 0o222 == 0) {
                return false;
            }
        }
    }
    #[cfg(not(windows))]
    if d.modified_unix != 0 && modified_unix(&md) != d.modified_unix {
        return false;
    }
    true
}

/// Classify every snapshot file against `target_root` without
/// writing anything. An existing target file with identical
/// content (same hash) and matching mode/mtime is a `Skip` under
/// every policy; identical bytes with drifted metadata are a
/// `Metadata` action under every policy (no content is
/// overwritten either way, so no conflict policy is engaged).
pub fn plan_restore(
    snapshot_dir: &Path,
    target_root: &Path,
    policy: ConflictPolicy,
) -> Result<RestorePlan> {
    let text = read_manifest_text(snapshot_dir)?;
    let manifest = SnapshotManifest::from_text(&text)?;
    let store = dedup::store_for_snapshot(snapshot_dir);
    // Every destination this restore will land on, so a
    // KeepBoth rename never picks a name another manifest
    // entry (file, link, empty dir, dir metadata) is already
    // restoring to -- `a.txt` renamed to `a.txt.restored`
    // must not clobber the snapshot's own `a.txt.restored`,
    // whichever order the actions execute in.
    let mut reserved: HashSet<PathBuf> = manifest
        .files
        .iter()
        .map(|f| target_root.join(&f.rel_path))
        .chain(
            manifest
                .symlinks
                .iter()
                .map(|l| target_root.join(&l.rel_path)),
        )
        .chain(manifest.empty_dirs.iter().map(|d| target_root.join(d)))
        .chain(manifest.dirs.iter().map(|d| target_root.join(&d.rel_path)))
        .collect();
    let mut actions = Vec::new();
    for f in &manifest.files {
        check_rel_path(&f.rel_path)?;
        let source = if f.is_chunked() {
            store.clone().unwrap_or_else(|| snapshot_dir.join("chunks"))
        } else {
            snapshot_dir.join("files").join(&f.rel_path)
        };
        let mut destination = target_root.join(&f.rel_path);
        // A symlink at (or above) the destination would redirect
        // the restore write outside target_root. That is a hard
        // conflict under every policy, including Overwrite.
        // A file/symlink ancestor, or a directory (or other
        // non-regular entry) sitting where the file belongs,
        // is a hard conflict restore must name in the plan:
        // planning Overwrite/Copy there would fail mid-restore
        // after earlier files already landed. Mirror the link
        // rules: SkipExisting/KeepNewer leave it, KeepBoth
        // lands beside it, Overwrite/FailOnConflict fail --
        // restore never deletes a directory to make room.
        let blocked_by_non_file = match fs::symlink_metadata(&destination) {
            Ok(md) => !md.is_file() && !md.file_type().is_symlink(),
            Err(_) => false,
        };
        let kind = if restore_path_has_symlink(target_root, &destination)
            || restore_ancestor_is_file(target_root, &destination)
        {
            RestoreActionKind::Fail
        } else if blocked_by_non_file {
            match policy {
                ConflictPolicy::SkipExisting | ConflictPolicy::KeepNewer => RestoreActionKind::Skip,
                ConflictPolicy::KeepBoth => {
                    destination = keep_both_name_reserved(&destination, &reserved);
                    RestoreActionKind::Rename
                }
                ConflictPolicy::Overwrite | ConflictPolicy::FailOnConflict => {
                    RestoreActionKind::Fail
                }
            }
        } else if fs::symlink_metadata(&destination).is_err() {
            RestoreActionKind::Copy
        } else if hash_file(&destination)
            .map(|(size, hash)| size == f.size && hash == f.sha256_hex)
            .unwrap_or(false)
        {
            if metadata_matches(f, &destination) {
                RestoreActionKind::Skip
            } else {
                RestoreActionKind::Metadata
            }
        } else {
            match policy {
                ConflictPolicy::Overwrite => RestoreActionKind::Overwrite,
                ConflictPolicy::SkipExisting => RestoreActionKind::Skip,
                ConflictPolicy::FailOnConflict => RestoreActionKind::Fail,
                ConflictPolicy::KeepBoth => {
                    destination = keep_both_name_reserved(&destination, &reserved);
                    RestoreActionKind::Rename
                }
                ConflictPolicy::KeepNewer => {
                    // Only a strictly newer snapshot copy replaces
                    // an existing regular file. Equal mtime with
                    // different bytes, unknown snapshot age (0),
                    // an unreadable target mtime, or a non-file
                    // target all keep what is there: age must
                    // prove the overwrite, never guess it.
                    let target_mtime = fs::symlink_metadata(&destination)
                        .ok()
                        .filter(|md| md.is_file() && !md.file_type().is_symlink())
                        .map(|md| modified_unix(&md))
                        .unwrap_or(0);
                    if f.modified_unix != 0 && target_mtime != 0 && f.modified_unix > target_mtime {
                        RestoreActionKind::Overwrite
                    } else {
                        RestoreActionKind::Skip
                    }
                }
            }
        };
        reserved.insert(destination.clone());
        actions.push(RestoreAction {
            rel_path: f.rel_path.clone(),
            source,
            destination,
            kind,
            size: f.size,
            sha256_hex: f.sha256_hex.clone(),
            chunks: f.chunks.clone(),
            modified_unix: f.modified_unix,
            mode: f.mode,
            hardlink_of: f.hardlink_of.clone(),
        });
    }
    // Hard-link secondaries: keep the link only when the
    // primary is in this plan and will hold the recorded bytes
    // after it executes (landing, metadata-only, or already
    // identical). A primary skipped over different bytes, or
    // blocked, means the secondary lands its own verified copy
    // — linking to wrong bytes is never an option. An
    // identical-but-separate existing secondary becomes a
    // metadata-only re-link on Unix (bytes already match, so
    // no conflict policy is engaged, exactly like a mode/mtime
    // repair); where same-inode cannot be checked it stays a
    // skip rather than churning the file every restore.
    {
        let primaries: BTreeMap<String, (RestoreActionKind, PathBuf, String, u64, bool)> = actions
            .iter()
            .map(|a| {
                (
                    a.rel_path.clone(),
                    (
                        a.kind,
                        a.destination.clone(),
                        a.sha256_hex.clone(),
                        a.size,
                        a.hardlink_of.is_some(),
                    ),
                )
            })
            .collect();
        for a in &mut actions {
            let Some(primary_rel) = a.hardlink_of.clone() else {
                continue;
            };
            let linkable = match primaries.get(&primary_rel) {
                Some((kind, dest, sha, size, primary_is_secondary))
                    if !primary_is_secondary
                        && *sha == a.sha256_hex
                        && *size == a.size
                        && primary_rel < a.rel_path =>
                {
                    match kind {
                        RestoreActionKind::Copy
                        | RestoreActionKind::Overwrite
                        | RestoreActionKind::Rename
                        | RestoreActionKind::Metadata => true,
                        RestoreActionKind::Skip => hash_file(dest)
                            .map(|(s, h)| s == a.size && h == a.sha256_hex)
                            .unwrap_or(false),
                        RestoreActionKind::Fail => false,
                    }
                }
                _ => false,
            };
            if !linkable {
                a.hardlink_of = None;
                continue;
            }
            if matches!(
                a.kind,
                RestoreActionKind::Skip | RestoreActionKind::Metadata
            ) {
                let (_, primary_dest, _, _, _) = &primaries[&primary_rel];
                let already_linked = matches!(
                    primaries[&primary_rel].0,
                    RestoreActionKind::Skip | RestoreActionKind::Metadata
                ) && same_file(&a.destination, primary_dest);
                if already_linked {
                    // Nothing to link; a metadata-only stamp on
                    // the shared inode is the whole action, and
                    // summaries must not promise a new link.
                    if a.kind == RestoreActionKind::Metadata {
                        a.hardlink_of = None;
                    }
                } else if a.kind == RestoreActionKind::Skip && cfg!(unix) {
                    a.kind = RestoreActionKind::Metadata;
                }
            }
        }
    }
    // Empty directories: create what is missing, skip a directory
    // that is already there, and fail (every policy) when a file
    // or symlink blocks the path or an ancestor — restore never
    // deletes and never follows a symlink to make room.
    let mut empty_dirs = Vec::new();
    for dir in &manifest.empty_dirs {
        check_rel_path(dir)?;
        let destination = target_root.join(dir);
        let kind = if restore_path_has_symlink(target_root, &destination)
            || restore_ancestor_is_file(target_root, &destination)
        {
            RestoreDirActionKind::Fail
        } else {
            match fs::symlink_metadata(&destination) {
                Err(_) => RestoreDirActionKind::Create,
                Ok(md) if md.is_dir() => RestoreDirActionKind::Skip,
                Ok(_) => RestoreDirActionKind::Fail,
            }
        };
        empty_dirs.push(RestoreDirAction {
            rel_path: dir.clone(),
            destination,
            kind,
        });
    }
    // Symlinks: create what is missing, skip an identical link,
    // and let the conflict policy decide about a different
    // existing entry — except that a regular file/directory is
    // never deleted to make room (Fail under Overwrite too),
    // and a symlinked/file ancestor is a hard conflict.
    let mut links = Vec::new();
    for link in &manifest.symlinks {
        check_rel_path(&link.rel_path)?;
        let mut destination = target_root.join(&link.rel_path);
        let kind = if restore_ancestor_has_symlink(target_root, &destination)
            || restore_ancestor_is_file(target_root, &destination)
        {
            RestoreLinkActionKind::Fail
        } else {
            match fs::symlink_metadata(&destination) {
                Err(_) => RestoreLinkActionKind::Create,
                Ok(md) if md.file_type().is_symlink() => {
                    let same = fs::read_link(&destination)
                        .map(|t| t.to_str() == Some(link.target.as_str()))
                        .unwrap_or(false);
                    if same {
                        RestoreLinkActionKind::Skip
                    } else {
                        match policy {
                            ConflictPolicy::Overwrite => RestoreLinkActionKind::Replace,
                            ConflictPolicy::SkipExisting => RestoreLinkActionKind::Skip,
                            ConflictPolicy::FailOnConflict => RestoreLinkActionKind::Fail,
                            ConflictPolicy::KeepBoth => {
                                destination = keep_both_name_reserved(&destination, &reserved);
                                RestoreLinkActionKind::Rename
                            }
                            // Links record no mtime, so age can
                            // never prove a replacement.
                            ConflictPolicy::KeepNewer => RestoreLinkActionKind::Skip,
                        }
                    }
                }
                Ok(_) => match policy {
                    ConflictPolicy::SkipExisting | ConflictPolicy::KeepNewer => {
                        RestoreLinkActionKind::Skip
                    }
                    ConflictPolicy::KeepBoth => {
                        destination = keep_both_name_reserved(&destination, &reserved);
                        RestoreLinkActionKind::Rename
                    }
                    ConflictPolicy::Overwrite | ConflictPolicy::FailOnConflict => {
                        RestoreLinkActionKind::Fail
                    }
                },
            }
        };
        reserved.insert(destination.clone());
        links.push(RestoreLinkAction {
            rel_path: link.rel_path.clone(),
            destination,
            target: link.target.clone(),
            target_kind: link.target_kind,
            kind,
        });
    }
    // Directory metadata: apply what is missing or drifted,
    // skip what already matches, and fail (every policy) when
    // a file or symlink blocks the path or an ancestor —
    // restore never deletes and never follows a symlink to
    // stamp metadata on whatever it points at. No conflict
    // policy is engaged: metadata application overwrites no
    // content, exactly like a file Metadata action. A matching
    // directory that will receive created/replaced entries
    // during this restore is Apply, not Skip: landing entries
    // moves its mtime, so the recorded values must be stamped
    // again after the contents land.
    let creating: Vec<&str> = actions
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                RestoreActionKind::Copy | RestoreActionKind::Overwrite | RestoreActionKind::Rename
            ) || (a.kind == RestoreActionKind::Metadata && a.hardlink_of.is_some())
        })
        .map(|a| a.rel_path.as_str())
        .chain(
            empty_dirs
                .iter()
                .filter(|d| d.kind == RestoreDirActionKind::Create)
                .map(|d| d.rel_path.as_str()),
        )
        .chain(
            links
                .iter()
                .filter(|l| {
                    matches!(
                        l.kind,
                        RestoreLinkActionKind::Create
                            | RestoreLinkActionKind::Replace
                            | RestoreLinkActionKind::Rename
                    )
                })
                .map(|l| l.rel_path.as_str()),
        )
        .collect();
    let mut dir_meta = Vec::new();
    for dir in &manifest.dirs {
        check_rel_path(&dir.rel_path)?;
        let destination = target_root.join(&dir.rel_path);
        let kind = if restore_path_has_symlink(target_root, &destination)
            || restore_ancestor_is_file(target_root, &destination)
        {
            RestoreDirMetaKind::Fail
        } else {
            match fs::symlink_metadata(&destination) {
                Err(_) => RestoreDirMetaKind::Apply,
                Ok(md) if md.is_dir() => {
                    let receives_entries = creating
                        .iter()
                        .any(|rel| rel.starts_with(&format!("{}/", dir.rel_path)));
                    if !receives_entries && dir_metadata_matches(dir, &destination) {
                        RestoreDirMetaKind::Skip
                    } else {
                        RestoreDirMetaKind::Apply
                    }
                }
                Ok(_) => RestoreDirMetaKind::Fail,
            }
        };
        dir_meta.push(RestoreDirMetaAction {
            rel_path: dir.rel_path.clone(),
            destination,
            kind,
            modified_unix: dir.modified_unix,
            mode: dir.mode,
        });
    }
    Ok(RestorePlan {
        snapshot_id: manifest.snapshot_id,
        snapshot_dir: snapshot_dir.to_path_buf(),
        target_root: target_root.to_path_buf(),
        policy,
        actions,
        empty_dirs,
        links,
        dir_meta,
    })
}

/// True if an existing ancestor of `destination` below
/// `target_root` (not the final component) is a regular file, so
/// nothing can be created under it without deleting that file.
fn restore_ancestor_is_file(target_root: &Path, destination: &Path) -> bool {
    let Ok(rel) = destination.strip_prefix(target_root) else {
        return true;
    };
    let comps: Vec<_> = rel.components().collect();
    let mut cur = target_root.to_path_buf();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(md) if !md.is_dir() => return true,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    false
}

fn keep_both_name_reserved(path: &Path, reserved: &HashSet<PathBuf>) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    // symlink_metadata, not exists(): a dangling link occupying
    // the candidate name is still occupying it. Reserved
    // destinations (other manifest entries, earlier renames)
    // are occupied too, even though nothing is on disk there
    // yet -- the rename must land beside, never on top of,
    // another entry this same restore is writing.
    let first = parent.join(format!("{name}.restored"));
    if fs::symlink_metadata(&first).is_err() && !reserved.contains(&first) {
        return first;
    }
    for n in 2.. {
        let cand = parent.join(format!("{name}.restored-{n}"));
        if fs::symlink_metadata(&cand).is_err() && !reserved.contains(&cand) {
            return cand;
        }
    }
    unreachable!()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub copied: usize,
    pub overwritten: usize,
    pub renamed: usize,
    pub skipped: usize,
    /// Identical-byte files whose mode/mtime were re-applied.
    pub metadata_updated: usize,
    /// Secondary paths landed (or re-linked) as hard links to
    /// their restored primary, a subset of the copied /
    /// overwritten / renamed / metadata-only counts. A
    /// secondary that fell back to a byte copy (primary not
    /// restored, different filesystem) is not counted here and
    /// its bytes are in `bytes`; a linked landing writes no
    /// content bytes.
    pub hardlinks_created: usize,
    pub bytes: u64,
    /// Zero bytes seek-skipped as holes while landing restored
    /// files (a subset of `bytes`): all-zero chunks and zero
    /// runs in legacy plain files are not written, so sparse
    /// sources stay sparse where the filesystem allows.
    pub sparse_bytes: u64,
    /// Recorded empty directories created / already present.
    pub empty_dirs_created: usize,
    pub empty_dirs_skipped: usize,
    /// Recorded symlinks created / replaced / renamed / skipped.
    pub links_created: usize,
    pub links_replaced: usize,
    pub links_renamed: usize,
    pub links_skipped: usize,
    /// Recorded directory metadata applied / already matching.
    pub dir_metadata_applied: usize,
    pub dir_metadata_skipped: usize,
}

/// True if any existing component of `destination` below
/// `target_root` (including the final component) is a symlink.
/// The root itself may be a user-chosen symlink; links *inside*
/// it are what would redirect a write elsewhere.
fn restore_path_has_symlink(target_root: &Path, destination: &Path) -> bool {
    let Ok(rel) = destination.strip_prefix(target_root) else {
        return true; // outside the root counts as unsafe
    };
    let mut cur = target_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return true;
                }
            }
            Err(_) => break,
        }
    }
    false
}

/// True if any existing ancestor of `destination` below
/// `target_root` (excluding the final component, which for a
/// link action is the link itself) is a symlink.
fn restore_ancestor_has_symlink(target_root: &Path, destination: &Path) -> bool {
    let Ok(rel) = destination.strip_prefix(target_root) else {
        return true;
    };
    let comps: Vec<_> = rel.components().collect();
    let mut cur = target_root.to_path_buf();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    false
}

/// Create a staging temp file in `dir` that no pre-planted
/// entry can redirect: the name carries pid + a process-wide
/// sequence and is opened `create_new`, so a symlink (or any
/// file) planted at a guessed name is never followed or
/// truncated — the next sequence number is tried instead.
/// Every atomic-write path in this crate (restore, bundle
/// export/import, encryption, signing, repair, chunk store,
/// shared store) stages through here; a predictable
/// `File::create` temp name would let anyone who can write
/// the directory aim the write at a victim file through a
/// planted symlink.
pub(crate) fn create_unique_temp(dir: &Path, prefix: &str) -> Result<(PathBuf, fs::File)> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..100 {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let candidate = dir.join(format!(".{prefix}-{}-{seq}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    invalid(format!(
        "cannot create a temp file in {}; refusing",
        dir.display()
    ))
}

/// Refuse when `path` exists but is not a real directory (a
/// planted symlink must never redirect writes below a root
/// the caller chose), creating it when absent. Only the
/// final component is created; callers walk components so
/// every level below their root is checked.
pub(crate) fn ensure_real_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => Ok(()),
        Ok(_) => invalid(format!(
            "{} exists but is not a real directory; refusing to write through it",
            path.display()
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(path) {
            Ok(()) => Ok(()),
            // A concurrent creator (another ingest landing the
            // same fanout) is fine iff what appeared is a real
            // directory; anything else still refuses.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                match fs::symlink_metadata(path) {
                    Ok(md) if md.is_dir() && !md.file_type().is_symlink() => Ok(()),
                    _ => invalid(format!(
                        "{} exists but is not a real directory; refusing to write through it",
                        path.display()
                    )),
                }
            }
            Err(e) => Err(e.into()),
        },
        Err(e) => Err(e.into()),
    }
}

/// Create `root/<rel>` component by component, refusing any
/// existing component that is not a real directory: a planted
/// symlink inside a tree we are writing (partial snapshot,
/// bundle import, repair) must never redirect a file, empty
/// dir or link outside that tree. `rel` must already be
/// `check_rel_path`-clean (or scan-produced with the same
/// shape).
pub(crate) fn ensure_rel_dirs(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for component in rel.split('/') {
        cur.push(component);
        ensure_real_dir(&cur)?;
    }
    Ok(cur)
}

/// Remove a partial snapshot/import directory we created, but
/// only while it is still a real directory: if it was swapped
/// for a symlink meanwhile, leave the link (and its target)
/// alone.
pub(crate) fn remove_partial_dir(partial: &Path) {
    if fs::symlink_metadata(partial)
        .map(|md| md.is_dir() && !md.file_type().is_symlink())
        .unwrap_or(false)
    {
        let _ = fs::remove_dir_all(partial);
    }
}

/// Land a staged temp over its target. Plain rename replaces a
/// symlink at the target itself (never its target) on Unix;
/// Windows rename refuses an existing file, so fall back to
/// removing the file/link itself and renaming again. A
/// directory at the target is never removed.
pub(crate) fn rename_replace(tmp: &Path, dst: &Path) -> Result<()> {
    match fs::rename(tmp, dst) {
        Ok(()) => Ok(()),
        Err(e) => {
            let replaceable = fs::symlink_metadata(dst)
                .map(|m| m.is_file() || m.file_type().is_symlink())
                .unwrap_or(false);
            if replaceable && fs::remove_file(dst).is_ok() {
                fs::rename(tmp, dst)?;
                Ok(())
            } else {
                Err(e.into())
            }
        }
    }
}

/// Create the staging temp file beside a restore destination
/// (same directory, so landing is a same-filesystem rename).
fn stage_restore_temp(destination: &Path) -> Result<(PathBuf, fs::File)> {
    let parent = destination
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    create_unique_temp(&parent, "crabby-restore").map_err(|_| {
        BackupError::Invalid(
            "restore refused: cannot create a temp file beside the destination".into(),
        )
    })
}

/// Land a hash-verified, fsynced staging temp at its destination
/// without ever truncating the destination in place: a crash or
/// copy failure mid-restore leaves either the old file or the
/// new file, never a half-written mixture. Unix rename replaces
/// atomically; elsewhere (Windows rename refuses an existing
/// destination) the old file is first renamed aside under a
/// unique staging name, the new file renamed in, and the old
/// copy removed only after the new one is in place — if landing
/// the new file fails, the old copy is renamed back. The parent
/// directory is fsynced best-effort on Unix so the rename itself
/// is durable; some filesystems refuse directory fsync, and the
/// file data was already synced before landing.
fn land_staged_restore(temp_path: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::rename(temp_path, destination)?;
    }
    #[cfg(not(unix))]
    {
        if fs::symlink_metadata(destination).is_err() {
            fs::rename(temp_path, destination)?;
        } else {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let parent = destination
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            let mut aside = None;
            for _ in 0..100 {
                let seq = SEQ.fetch_add(1, Ordering::SeqCst);
                let candidate =
                    parent.join(format!(".crabby-restore-old-{}-{seq}", std::process::id()));
                if fs::symlink_metadata(&candidate).is_err() {
                    aside = Some(candidate);
                    break;
                }
            }
            let Some(aside) = aside else {
                return invalid(
                    "restore refused: cannot find a free staging name beside the destination",
                );
            };
            fs::rename(destination, &aside)?;
            if let Err(e) = fs::rename(temp_path, destination) {
                // Roll the old file back; if even that fails, name
                // where its bytes survive instead of losing them.
                return match fs::rename(&aside, destination) {
                    Ok(()) => Err(e.into()),
                    Err(_) => invalid(format!(
                        "restore failed landing {} ({e}); previous file preserved at {}",
                        destination.display(),
                        aside.display()
                    )),
                };
            }
            if let Err(e) = fs::remove_file(&aside) {
                return invalid(format!(
                    "restore landed {} but could not remove the replaced copy at {}: {e}",
                    destination.display(),
                    aside.display()
                ));
            }
        }
    }
    #[cfg(unix)]
    if let Some(parent) = destination.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Restore a legacy plain (pre-dedup) file with the same safety
/// as a chunked one: stream it to a staging temp beside the
/// destination while hashing, refuse (destination untouched,
/// temp removed) if size or SHA-256 differs from the manifest,
/// fsync, then land atomically. Before this, legacy files were
/// `fs::copy`d straight over the destination unverified, so a
/// corrupt snapshot file silently replaced a good target and a
/// crash mid-copy truncated it. With no recorded mode, the
/// landed file keeps the permissions `fs::copy` would have
/// produced: the existing destination's on overwrite, else the
/// snapshot file's.
fn restore_plain_file(a: &RestoreAction) -> Result<u64> {
    let (temp_path, mut temp_file) = stage_restore_temp(&a.destination)?;
    let outcome = (|| -> Result<u64> {
        let mut source = fs::File::open(&a.source)?;
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut holes = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = source.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            // Zero runs land as holes, not written zeros (the
            // hash above still covers every byte).
            if buf[..n].iter().all(|&b| b == 0) {
                use std::io::{Seek, SeekFrom};
                temp_file.seek(SeekFrom::Current(n as i64))?;
                holes += n as u64;
            } else {
                temp_file.write_all(&buf[..n])?;
            }
            size += n as u64;
        }
        // A trailing hole still lands at full size.
        temp_file.set_len(size)?;
        if size != a.size || hex(&hasher.finalize()) != a.sha256_hex.to_ascii_lowercase() {
            return invalid(format!(
                "restore refused: snapshot file {:?} does not match its manifest hash; destination untouched",
                a.rel_path
            ));
        }
        temp_file.sync_all()?;
        if a.mode.is_none() {
            let perms = match fs::symlink_metadata(&a.destination) {
                Ok(md) => md.permissions(),
                Err(_) => fs::symlink_metadata(&a.source)?.permissions(),
            };
            fs::set_permissions(&temp_path, perms)?;
        }
        Ok(holes)
    })();
    drop(temp_file);
    if let Err(e) = outcome {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    if let Err(e) = land_staged_restore(&temp_path, &a.destination) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    outcome
}

/// Assemble a chunked file to a temp file beside its destination,
/// verify the whole-file hash against the manifest, fsync, then
/// land it atomically (see [`land_staged_restore`]; previously an
/// overwrite copy-overed the temp onto the destination, so a
/// crash or disk-full mid-copy truncated the old file). Any
/// failure removes the temp file and leaves the destination
/// untouched.
fn restore_chunked_file(a: &RestoreAction) -> Result<u64> {
    let (temp_path, mut temp_file) = stage_restore_temp(&a.destination)?;
    let assembled = dedup::assemble_chunks_sparse(&a.source, &a.chunks, &mut temp_file);
    let outcome = match assembled {
        Ok((size, hash, holes))
            if size == a.size && hash == a.sha256_hex.to_ascii_lowercase() =>
        {
            temp_file
                .sync_all()
                .map(|()| holes)
                .map_err(BackupError::from)
        }
        Ok(_) => invalid(format!(
            "restore refused: assembled {:?} does not match its manifest hash; destination untouched",
            a.rel_path
        )),
        Err(fault) => invalid(format!(
            "restore refused: chunk {:?} while assembling {:?}; destination untouched",
            fault, a.rel_path
        )),
    };
    drop(temp_file);
    if let Err(e) = outcome {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    if let Err(e) = land_staged_restore(&temp_path, &a.destination) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    outcome
}

/// Job directory owning a restore plan's snapshot, when the
/// snapshot sits in the standard `<job>/snapshots/<id>` layout
/// (or the plan reads chunks, whose store lives in that job
/// directory by construction).
fn restore_job_dir(plan: &RestorePlan) -> Option<PathBuf> {
    let snapshots_dir = plan.snapshot_dir.parent()?;
    let in_job_layout = snapshots_dir
        .file_name()
        .map(|n| n == "snapshots")
        .unwrap_or(false);
    let chunked = plan.actions.iter().any(|a| !a.chunks.is_empty());
    if in_job_layout || chunked {
        snapshots_dir.parent().map(|p| p.to_path_buf())
    } else {
        None
    }
}

/// Re-apply a restored file's recorded mtime and permission
/// mode. Order matters: mtime first (setting it needs a writable
/// handle), mode last (it may make the file read-only). A
/// read-only existing file is temporarily made owner-writable
/// for the mtime set, then the recorded mode lands. Setuid/
/// setgid/sticky bits are never applied. On Windows the mode
/// collapses to the read-only flag (no write bits = read-only).
fn apply_restored_metadata(a: &RestoreAction) -> Result<()> {
    if a.modified_unix != 0 {
        let set = |path: &Path| -> io::Result<()> {
            let file = fs::OpenOptions::new().write(true).open(path)?;
            file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(a.modified_unix))
        };
        if let Err(_e) = set(&a.destination) {
            // Read-only target (recorded mode may itself be
            // read-only): owner-writable just long enough to set
            // the time; the recorded mode is applied right after.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let md = fs::symlink_metadata(&a.destination)?;
                let cur = md.permissions().mode() & 0o777;
                fs::set_permissions(&a.destination, fs::Permissions::from_mode(cur | 0o200))?;
                if let Err(e2) = set(&a.destination) {
                    let _ = fs::set_permissions(&a.destination, fs::Permissions::from_mode(cur));
                    return Err(e2.into());
                }
            }
            #[cfg(not(unix))]
            {
                return Err(_e.into());
            }
        }
    }
    if let Some(mode) = a.mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&a.destination, fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(windows)]
        {
            let mut perms = fs::metadata(&a.destination)?.permissions();
            perms.set_readonly(mode & 0o222 == 0);
            fs::set_permissions(&a.destination, perms)?;
        }
    }
    Ok(())
}

/// Re-apply a restored directory's recorded mtime and
/// permission mode. Runs after every content write (creating
/// entries moves a folder's mtime) and deepest-first (a
/// read-only parent must not block stamping its children).
/// Mtime first, mode last, mirroring files; the mode is masked
/// to `0o1777` — sticky is kept (it restricts deletion, it
/// grants nothing), setuid/setgid are never applied. On
/// Windows the mode collapses to the read-only flag and the
/// mtime is not applied: std cannot open a directory handle
/// there to set it (documented limit, crate docs).
fn apply_restored_dir_metadata(a: &RestoreDirMetaAction) -> Result<()> {
    #[cfg(not(windows))]
    if a.modified_unix != 0 {
        // A read handle is enough for the owner to set times,
        // even on a read-only directory; a write handle on a
        // directory is refused outright (EISDIR on Unix).
        let dir = fs::File::open(&a.destination)?;
        dir.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(a.modified_unix))?;
    }
    if let Some(mode) = a.mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&a.destination, fs::Permissions::from_mode(mode & 0o1777))?;
        }
        #[cfg(windows)]
        {
            let mut perms = fs::metadata(&a.destination)?.permissions();
            perms.set_readonly(mode & 0o222 == 0);
            fs::set_permissions(&a.destination, perms)?;
        }
    }
    Ok(())
}

enum HardlinkLanding {
    /// The destination now shares the primary's inode.
    Landed,
    /// The destination already shared it; nothing to do.
    AlreadyLinked,
    /// No link was made (primary not in the plan, its landed
    /// bytes do not hash-match, a different filesystem, or the
    /// OS refused): the caller falls back to a verified byte
    /// copy, or to metadata-only for an identical existing
    /// file. Content correctness never depends on the link.
    Unavailable,
}

/// Land a hard-link secondary as a link to its restored
/// primary, staged beside the destination and renamed into
/// place like every other landing, so an overwrite never
/// truncates the old file and a failure leaves it untouched.
/// The primary's destination must be the one planning would
/// have produced under `target_root`, a real non-symlink file,
/// and its bytes must hash-match the secondary's record
/// before anything links to them — a plan is plain data and
/// must not become a link-to-arbitrary-file primitive.
fn try_land_hardlink(plan: &RestorePlan, a: &RestoreAction) -> HardlinkLanding {
    let Some(primary) = plan.hardlink_primary(a) else {
        return HardlinkLanding::Unavailable;
    };
    if primary.hardlink_of.is_some()
        || primary.sha256_hex != a.sha256_hex
        || primary.size != a.size
        || primary.rel_path >= a.rel_path
    {
        return HardlinkLanding::Unavailable;
    }
    let expected = plan.target_root.join(&primary.rel_path);
    let dest_ok = if primary.kind == RestoreActionKind::Rename {
        let orig = expected
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        primary.destination.parent() == expected.parent()
            && primary
                .destination
                .file_name()
                .map(|n| {
                    let n = n.to_string_lossy();
                    n == format!("{orig}.restored")
                        || n.strip_prefix(&format!("{orig}.restored-"))
                            .map(|rest| {
                                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                            })
                            .unwrap_or(false)
                })
                .unwrap_or(false)
    } else {
        primary.destination == expected
    };
    if !dest_ok
        || restore_path_has_symlink(&plan.target_root, &primary.destination)
        || !matches!(
            fs::symlink_metadata(&primary.destination),
            Ok(md) if md.is_file() && !md.file_type().is_symlink()
        )
        || !hash_file(&primary.destination)
            .map(|(size, hash)| size == a.size && hash == a.sha256_hex)
            .unwrap_or(false)
    {
        return HardlinkLanding::Unavailable;
    }
    if same_file(&primary.destination, &a.destination) {
        return HardlinkLanding::AlreadyLinked;
    }
    // Stage the link beside the destination (same directory,
    // so landing is a same-filesystem rename). `hard_link`
    // itself refuses an existing name, so the candidate loop
    // needs no pre-created temp file.
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let parent = a
        .destination
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    for _ in 0..100 {
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let candidate = parent.join(format!(".crabby-restore-link-{}-{seq}", std::process::id()));
        match fs::hard_link(&primary.destination, &candidate) {
            Ok(()) => {
                return match land_staged_restore(&candidate, &a.destination) {
                    Ok(()) => HardlinkLanding::Landed,
                    Err(_) => {
                        let _ = fs::remove_file(&candidate);
                        HardlinkLanding::Unavailable
                    }
                };
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            // Cross-filesystem primary, a filesystem without
            // hard links, link-count limits: copy instead.
            Err(_) => return HardlinkLanding::Unavailable,
        }
    }
    HardlinkLanding::Unavailable
}

/// Execute a plan. Refuses (writing nothing) if the plan contains a
/// `Fail` file or empty-directory action, if any action's destination is not the one
/// `plan_restore` would have produced under `plan.target_root`
/// (plans are plain data and must not become an arbitrary
/// copy-anywhere primitive), if a destination chain contains a
/// symlink, if a source is missing/not a regular file/is a
/// symlink (legacy plain files) or is not the chunk store
/// belonging to `plan.snapshot_dir` with every referenced chunk
/// present (chunked files), or if the target changed since
/// planning (a `Copy` /
/// `Rename` destination that now exists, an `Overwrite` target
/// that vanished). All checks run before the first write.
/// Never deletes. Every file — chunked assembly and legacy
/// plain alike — is staged to a temp file in the destination
/// folder, hash-verified against the manifest and fsynced
/// before landing by rename, so corrupt snapshot content never
/// leaves partial or wrong bytes at the destination and an
/// overwrite never truncates the old file in place.
pub fn execute_restore(plan: &RestorePlan) -> Result<RestoreReport> {
    // Serialize against backup/GC/retention of the same job for
    // the whole preflight+write, so chunks/snapshot files cannot
    // be pruned or collected mid-restore. The job directory is
    // derived from the standard `<job>/snapshots/<id>` layout
    // (chunked plans always live there: their store is checked
    // against it below). A standalone plain snapshot copy outside
    // that layout has no job store to protect and takes no lock.
    let _job_lock = match restore_job_dir(plan) {
        Some(job_dir) => Some(JobLock::acquire(&job_dir, "restore")?),
        None => None,
    };
    let failed_files = plan
        .actions
        .iter()
        .filter(|a| a.kind == RestoreActionKind::Fail)
        .count();
    let failed_dirs = plan
        .empty_dirs
        .iter()
        .filter(|d| d.kind == RestoreDirActionKind::Fail)
        .count();
    let failed_links = plan
        .links
        .iter()
        .filter(|l| l.kind == RestoreLinkActionKind::Fail)
        .count();
    let failed_dir_meta = plan
        .dir_meta
        .iter()
        .filter(|d| d.kind == RestoreDirMetaKind::Fail)
        .count();
    if failed_files + failed_dirs + failed_links + failed_dir_meta > 0 {
        return invalid(format!(
            "restore refused: {} file(s), {} empty director{}, {} symlink(s) and {} director{} metadata would conflict under {:?}",
            failed_files,
            failed_dirs,
            if failed_dirs == 1 { "y" } else { "ies" },
            failed_links,
            failed_dir_meta,
            if failed_dir_meta == 1 { "y" } else { "ies" },
            plan.policy
        ));
    }
    // No two landing actions may share a destination: a
    // fabricated (or stale KeepBoth) plan whose rename lands
    // on another entry's destination would clobber it
    // depending on execution order. Skips write nothing and
    // are exempt; every other kind must be unique across
    // files and links alike.
    {
        let mut destinations: HashSet<&Path> = HashSet::new();
        for dest in plan
            .actions
            .iter()
            .filter(|a| a.kind != RestoreActionKind::Skip)
            .map(|a| a.destination.as_path())
            .chain(
                plan.links
                    .iter()
                    .filter(|l| l.kind != RestoreLinkActionKind::Skip)
                    .map(|l| l.destination.as_path()),
            )
        {
            if !destinations.insert(dest) {
                return invalid(format!(
                    "restore refused: destination {} is claimed by more than one restore action; re-plan",
                    dest.display()
                ));
            }
        }
    }
    // Preflight every action before writing anything.
    for (index, a) in plan.actions.iter().enumerate() {
        if a.kind == RestoreActionKind::Skip {
            continue;
        }
        check_rel_path(&a.rel_path)?;
        let expected = plan.target_root.join(&a.rel_path);
        let dest_ok = if a.kind == RestoreActionKind::Rename {
            // Keep-both: same directory, `name.restored[-n]` name.
            let orig = expected
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            a.destination.parent() == expected.parent()
                && a.destination
                    .file_name()
                    .map(|n| {
                        let n = n.to_string_lossy();
                        n == format!("{orig}.restored")
                            || n.strip_prefix(&format!("{orig}.restored-"))
                                .map(|rest| {
                                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                                })
                                .unwrap_or(false)
                    })
                    .unwrap_or(false)
        } else {
            a.destination == expected
        };
        if !dest_ok {
            return invalid(format!(
                "restore refused: destination {} is not under target {} for {:?}",
                a.destination.display(),
                plan.target_root.display(),
                a.rel_path
            ));
        }
        if restore_path_has_symlink(&plan.target_root, &a.destination)
            || restore_ancestor_is_file(&plan.target_root, &a.destination)
        {
            return invalid(format!(
                "restore refused: {} is or passes through a symlink or file",
                a.destination.display()
            ));
        }
        if a.chunks.is_empty() {
            // Legacy plain file: source must be exactly the
            // snapshot's files/<rel>, a regular non-symlink file.
            if a.source != plan.snapshot_dir.join("files").join(&a.rel_path) {
                return invalid(format!(
                    "restore refused: source {} is not the snapshot file for {:?}",
                    a.source.display(),
                    a.rel_path
                ));
            }
            match fs::symlink_metadata(&a.source) {
                Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
                _ => {
                    return invalid(format!(
                        "restore refused: source {} is missing or not a regular file",
                        a.source.display()
                    ))
                }
            }
            if !is_sha256_hex(&a.sha256_hex) {
                return invalid(format!(
                    "restore refused: malformed manifest hash for {:?}",
                    a.rel_path
                ));
            }
            // Hash-verify the source bytes now, before any
            // write: a corrupt/missing legacy file must refuse
            // the whole restore in preflight, not surface after
            // earlier files have already landed.
            match hash_file(&a.source) {
                Ok((size, hash)) if size == a.size && hash == a.sha256_hex => {}
                _ => {
                    return invalid(format!(
                        "restore refused: source {} does not match its manifest hash for {:?}; verify the snapshot",
                        a.source.display(),
                        a.rel_path
                    ))
                }
            }
        } else {
            // Chunked file: source must be the chunk store that
            // belongs to this snapshot's job, references must be
            // well-formed and sum to the file size, and every
            // chunk must be present before the first write.
            let expected_store = dedup::store_for_snapshot(&plan.snapshot_dir);
            if expected_store.as_deref() != Some(a.source.as_path()) {
                return invalid(format!(
                    "restore refused: chunk store {} does not belong to snapshot {}",
                    a.source.display(),
                    plan.snapshot_dir.display()
                ));
            }
            if !is_sha256_hex(&a.sha256_hex)
                || a.chunks
                    .iter()
                    .any(|c| !is_sha256_hex(&c.sha256_hex) || c.len as usize > dedup::CHUNK_MAX_LEN)
                || a.chunks.iter().map(|c| c.len as u64).sum::<u64>() != a.size
            {
                return invalid(format!(
                    "restore refused: malformed chunk references for {:?}",
                    a.rel_path
                ));
            }
            // Hash-verify every chunk now, before any write.
            // Presence is trust-by-size: a same-size corrupt
            // chunk passes it and would only fail mid-restore,
            // after earlier files landed. Missing and corrupt
            // are named distinctly; both refuse the whole
            // restore in preflight (fail closed, no partial
            // tree presented as a restore).
            match dedup::assemble_chunks(&a.source, &a.chunks, None) {
                Ok((size, hash)) if size == a.size && hash == a.sha256_hex => {}
                Ok(_) => {
                    return invalid(format!(
                        "restore refused: assembled bytes do not match its manifest hash for {:?}; verify the snapshot",
                        a.rel_path
                    ))
                }
                Err(dedup::ChunkFault::Missing) => {
                    return invalid(format!(
                        "restore refused: chunk(s) missing from store for {:?}; verify the snapshot",
                        a.rel_path
                    ))
                }
                Err(dedup::ChunkFault::Corrupt) => {
                    return invalid(format!(
                        "restore refused: chunk(s) corrupt in store for {:?}; verify the snapshot",
                        a.rel_path
                    ))
                }
            }
        }
        if a.mode.is_some_and(|m| m > 0o7777) {
            return invalid(format!(
                "restore refused: recorded mode for {:?} exceeds 07777",
                a.rel_path
            ));
        }
        if let Some(primary_rel) = &a.hardlink_of {
            check_rel_path(primary_rel)?;
            // The primary sorts first and executes first; a
            // primary present in the plan must describe the
            // same inode and not itself be a secondary. A
            // primary filtered out of a selective plan is
            // allowed: the secondary copies its bytes instead.
            let primary = plan
                .actions
                .iter()
                .enumerate()
                .find(|(_, p)| &p.rel_path == primary_rel);
            let bad = primary_rel >= &a.rel_path
                || matches!(
                    primary,
                    Some((primary_index, p))
                        if primary_index > index
                            || p.hardlink_of.is_some()
                            || p.sha256_hex != a.sha256_hex
                            || p.size != a.size
                );
            if bad {
                return invalid(format!(
                    "restore refused: hard link {:?} does not name an earlier primary in the plan",
                    a.rel_path
                ));
            }
        }
        let dest_exists = fs::symlink_metadata(&a.destination).is_ok();
        match a.kind {
            RestoreActionKind::Metadata => {
                // Metadata-only is only honest while the bytes
                // still match the manifest; if the target changed
                // since planning, touching its mode/mtime would
                // bless content the snapshot does not hold.
                let identical = dest_exists
                    && hash_file(&a.destination)
                        .map(|(size, hash)| size == a.size && hash == a.sha256_hex)
                        .unwrap_or(false);
                if !identical {
                    return invalid(format!(
                        "restore refused: {} changed since planning; re-plan",
                        a.destination.display()
                    ));
                }
            }
            RestoreActionKind::Copy | RestoreActionKind::Rename if dest_exists => {
                return invalid(format!(
                    "restore refused: {} appeared since planning; re-plan",
                    a.destination.display()
                ))
            }
            RestoreActionKind::Overwrite
                if fs::symlink_metadata(&a.destination)
                    .map(|md| !md.is_file())
                    .unwrap_or(false) =>
            {
                return invalid(format!(
                    "restore refused: {} is not a regular file; restore never deletes a directory to make room; re-plan",
                    a.destination.display()
                ))
            }
            RestoreActionKind::Overwrite if !dest_exists => {
                return invalid(format!(
                    "restore refused: {} vanished since planning; re-plan",
                    a.destination.display()
                ))
            }
            RestoreActionKind::Overwrite if plan.policy == ConflictPolicy::KeepNewer => {
                // The overwrite was justified by age at planning
                // time; if the target has since become newer
                // than (or as new as) the snapshot copy, that
                // justification is gone.
                let target_mtime = fs::symlink_metadata(&a.destination)
                    .map(|md| modified_unix(&md))
                    .unwrap_or(0);
                if a.modified_unix == 0 || target_mtime == 0 || target_mtime >= a.modified_unix {
                    return invalid(format!(
                        "restore refused: {} is no longer older than the snapshot copy; re-plan",
                        a.destination.display()
                    ));
                }
            }
            _ => {}
        }
    }
    // Preflight empty directories the same way: destinations must
    // be exactly target_root/<rel>, no symlink/file may block the
    // path, and the target must not have changed since planning.
    for (i, d) in plan.empty_dirs.iter().enumerate() {
        check_rel_path(&d.rel_path)?;
        if d.destination != plan.target_root.join(&d.rel_path) {
            return invalid(format!(
                "restore refused: empty-directory destination {} is not under target {} for {:?}",
                d.destination.display(),
                plan.target_root.display(),
                d.rel_path
            ));
        }
        if plan.empty_dirs[..i]
            .iter()
            .any(|o| o.rel_path == d.rel_path)
            || plan.actions.iter().any(|a| a.rel_path == d.rel_path)
        {
            return invalid(format!(
                "restore refused: duplicate or file-conflicting empty directory {:?}",
                d.rel_path
            ));
        }
        if restore_path_has_symlink(&plan.target_root, &d.destination)
            || restore_ancestor_is_file(&plan.target_root, &d.destination)
        {
            return invalid(format!(
                "restore refused: {} is or passes through a symlink or file",
                d.destination.display()
            ));
        }
        match (d.kind, fs::symlink_metadata(&d.destination)) {
            (RestoreDirActionKind::Create, Ok(_)) => {
                return invalid(format!(
                    "restore refused: {} appeared since planning; re-plan",
                    d.destination.display()
                ))
            }
            (RestoreDirActionKind::Skip, Ok(md)) if md.is_dir() => {}
            (RestoreDirActionKind::Skip, _) => {
                return invalid(format!(
                    "restore refused: {} changed since planning; re-plan",
                    d.destination.display()
                ))
            }
            _ => {}
        }
    }
    // Preflight symlinks and directory metadata the same way.
    // Every action in the plan -- files and empty directories
    // included, not only links/dir-meta -- must match a record
    // in the snapshot's own manifest exactly, so a fabricated
    // or stale plan cannot restore bytes, links, modes or times
    // the snapshot does not record. (Selective plans are a
    // subset and pass; the snapshot id must match too.)
    {
        let text = read_manifest_text(&plan.snapshot_dir)?;
        let manifest = SnapshotManifest::from_text(&text)?;
        if manifest.snapshot_id != plan.snapshot_id {
            return invalid(format!(
                "restore refused: plan is for snapshot {:?} but {} records {:?}; re-plan",
                plan.snapshot_id,
                plan.snapshot_dir.display(),
                manifest.snapshot_id
            ));
        }
        let manifest_files: HashMap<&str, &FileEntry> = manifest
            .files
            .iter()
            .map(|f| (f.rel_path.as_str(), f))
            .collect();
        for a in &plan.actions {
            match manifest_files.get(a.rel_path.as_str()) {
                Some(rec)
                    if rec.size == a.size
                        && rec.sha256_hex == a.sha256_hex
                        && rec.chunks == a.chunks
                        && rec.mode == a.mode
                        // Planning legitimately clears hardlink_of
                        // when the primary is not restored (selective
                        // restore / blocked primary): the secondary
                        // then copies its own verified bytes. A
                        // different primary is never legitimate.
                        && (a.hardlink_of.is_none() || rec.hardlink_of == a.hardlink_of) => {}
                _ => {
                    return invalid(format!(
                        "restore refused: file {:?} is not recorded in the snapshot manifest as planned",
                        a.rel_path
                    ))
                }
            }
        }
        let manifest_links: HashMap<&str, &SymlinkEntry> = manifest
            .symlinks
            .iter()
            .map(|l| (l.rel_path.as_str(), l))
            .collect();
        let manifest_dirs: HashMap<&str, &DirEntry> = manifest
            .dirs
            .iter()
            .map(|d| (d.rel_path.as_str(), d))
            .collect();
        let manifest_empty: HashSet<&str> =
            manifest.empty_dirs.iter().map(String::as_str).collect();
        for d in &plan.empty_dirs {
            if !manifest_empty.contains(d.rel_path.as_str()) {
                return invalid(format!(
                    "restore refused: empty directory {:?} is not recorded in the snapshot manifest",
                    d.rel_path
                ));
            }
        }
        for (i, l) in plan.links.iter().enumerate() {
            check_rel_path(&l.rel_path)?;
            if l.target.is_empty()
                || l.target.len() > MAX_LINK_TARGET_LEN
                || l.target.contains('\0')
            {
                return invalid(format!(
                    "restore refused: malformed symlink target for {:?}",
                    l.rel_path
                ));
            }
            match manifest_links.get(l.rel_path.as_str()).copied() {
                Some(rec) if rec.target == l.target && rec.target_kind == l.target_kind => {}
                _ => {
                    return invalid(format!(
                        "restore refused: symlink {:?} is not recorded in the snapshot manifest",
                        l.rel_path
                    ))
                }
            }
            let expected = plan.target_root.join(&l.rel_path);
            let dest_ok = if l.kind == RestoreLinkActionKind::Rename {
                let orig = expected
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                l.destination.parent() == expected.parent()
                    && l.destination
                        .file_name()
                        .map(|n| {
                            let n = n.to_string_lossy();
                            n == format!("{orig}.restored")
                                || n.strip_prefix(&format!("{orig}.restored-"))
                                    .map(|rest| {
                                        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                                    })
                                    .unwrap_or(false)
                        })
                        .unwrap_or(false)
            } else {
                l.destination == expected
            };
            if !dest_ok {
                return invalid(format!(
                    "restore refused: symlink destination {} is not under target {} for {:?}",
                    l.destination.display(),
                    plan.target_root.display(),
                    l.rel_path
                ));
            }
            if plan.links[..i].iter().any(|o| o.rel_path == l.rel_path)
                || plan.actions.iter().any(|a| {
                    a.rel_path == l.rel_path
                        || a.rel_path.starts_with(&format!("{}/", l.rel_path))
                        || l.rel_path.starts_with(&format!("{}/", a.rel_path))
                })
                || plan.empty_dirs.iter().any(|d| {
                    d.rel_path == l.rel_path
                        || d.rel_path.starts_with(&format!("{}/", l.rel_path))
                        || l.rel_path.starts_with(&format!("{}/", d.rel_path))
                })
            {
                return invalid(format!(
                    "restore refused: duplicate or conflicting symlink {:?}",
                    l.rel_path
                ));
            }
            if restore_ancestor_has_symlink(&plan.target_root, &l.destination)
                || restore_ancestor_is_file(&plan.target_root, &l.destination)
            {
                return invalid(format!(
                    "restore refused: {} is or passes through a symlink or file",
                    l.destination.display()
                ));
            }
            let existing = fs::symlink_metadata(&l.destination).ok();
            let same_link = existing
                .as_ref()
                .is_some_and(|md| md.file_type().is_symlink())
                && fs::read_link(&l.destination)
                    .map(|t| t.to_str() == Some(l.target.as_str()))
                    .unwrap_or(false);
            match l.kind {
                RestoreLinkActionKind::Create | RestoreLinkActionKind::Rename
                    if existing.is_some() =>
                {
                    return invalid(format!(
                        "restore refused: {} appeared since planning; re-plan",
                        l.destination.display()
                    ))
                }
                RestoreLinkActionKind::Replace => {
                    // Only a different symlink may be replaced;
                    // if it became a file/dir (or the recorded
                    // link) since planning, re-plan.
                    if !existing
                        .as_ref()
                        .is_some_and(|md| md.file_type().is_symlink())
                        || same_link
                    {
                        return invalid(format!(
                            "restore refused: {} changed since planning; re-plan",
                            l.destination.display()
                        ));
                    }
                }
                RestoreLinkActionKind::Skip => {
                    let honest_skip = same_link
                        || (matches!(
                            plan.policy,
                            ConflictPolicy::SkipExisting | ConflictPolicy::KeepNewer
                        ) && existing.is_some());
                    if !honest_skip {
                        return invalid(format!(
                            "restore refused: {} changed since planning; re-plan",
                            l.destination.display()
                        ));
                    }
                }
                _ => {}
            }
        }
        for (i, d) in plan.dir_meta.iter().enumerate() {
            check_rel_path(&d.rel_path)?;
            if d.mode.is_some_and(|m| m > 0o7777) {
                return invalid(format!(
                    "restore refused: recorded dir mode for {:?} exceeds 07777",
                    d.rel_path
                ));
            }
            match manifest_dirs.get(d.rel_path.as_str()).copied() {
                Some(rec) if rec.modified_unix == d.modified_unix && rec.mode == d.mode => {}
                _ => {
                    return invalid(format!(
                        "restore refused: directory metadata {:?} is not recorded in the snapshot manifest",
                        d.rel_path
                    ))
                }
            }
            if d.destination != plan.target_root.join(&d.rel_path) {
                return invalid(format!(
                    "restore refused: directory destination {} is not under target {} for {:?}",
                    d.destination.display(),
                    plan.target_root.display(),
                    d.rel_path
                ));
            }
            if plan.dir_meta[..i].iter().any(|o| o.rel_path == d.rel_path)
                || plan.actions.iter().any(|a| a.rel_path == d.rel_path)
                || plan.links.iter().any(|l| l.rel_path == d.rel_path)
            {
                return invalid(format!(
                    "restore refused: duplicate or conflicting directory metadata {:?}",
                    d.rel_path
                ));
            }
            if restore_path_has_symlink(&plan.target_root, &d.destination)
                || restore_ancestor_is_file(&plan.target_root, &d.destination)
            {
                return invalid(format!(
                    "restore refused: {} is or passes through a symlink or file",
                    d.destination.display()
                ));
            }
            match (d.kind, fs::symlink_metadata(&d.destination)) {
                // Apply tolerates missing (created with its
                // contents, or alone) and an existing real
                // directory (drifted or not — stamping the
                // recorded values is the action); anything else
                // appearing since planning is a re-plan.
                (RestoreDirMetaKind::Apply, Ok(md)) if !md.is_dir() => {
                    return invalid(format!(
                        "restore refused: {} changed since planning; re-plan",
                        d.destination.display()
                    ))
                }
                // Skip is only honest while the directory still
                // exists with matching metadata.
                (RestoreDirMetaKind::Skip, Ok(md)) if md.is_dir() => {
                    let rec = manifest.get_dir(&d.rel_path).expect("checked above");
                    if !dir_metadata_matches(rec, &d.destination) {
                        return invalid(format!(
                            "restore refused: {} changed since planning; re-plan",
                            d.destination.display()
                        ));
                    }
                }
                (RestoreDirMetaKind::Skip, _) => {
                    return invalid(format!(
                        "restore refused: {} changed since planning; re-plan",
                        d.destination.display()
                    ))
                }
                _ => {}
            }
        }
    }
    let mut report = RestoreReport::default();
    // Directories first (parents sort before children), then files.
    for d in &plan.empty_dirs {
        match d.kind {
            RestoreDirActionKind::Create => {
                fs::create_dir_all(&d.destination)?;
                report.empty_dirs_created += 1;
            }
            RestoreDirActionKind::Skip => report.empty_dirs_skipped += 1,
            RestoreDirActionKind::Fail => unreachable!("checked above"),
        }
    }
    for a in &plan.actions {
        match a.kind {
            RestoreActionKind::Skip => report.skipped += 1,
            RestoreActionKind::Metadata => {
                // An identical-but-separate secondary re-links
                // to its primary here (planned as metadata-only:
                // the bytes already match). Unavailable (no
                // primary in a selective plan, other filesystem)
                // leaves the correct separate copy in place.
                if matches!(try_land_hardlink(plan, a), HardlinkLanding::Landed) {
                    report.hardlinks_created += 1;
                }
                apply_restored_metadata(a)?;
                report.metadata_updated += 1;
            }
            RestoreActionKind::Fail => unreachable!("checked above"),
            kind => {
                if let Some(parent) = a.destination.parent() {
                    fs::create_dir_all(parent)?;
                }
                if kind == RestoreActionKind::Overwrite {
                    // A previous restore may have left the target
                    // read-only (its recorded mode); Overwrite was
                    // explicitly planned, so make it writable to
                    // land the new bytes — the new recorded mode
                    // is applied immediately after.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if let Ok(md) = fs::symlink_metadata(&a.destination) {
                            let cur = md.permissions().mode() & 0o777;
                            if cur & 0o200 == 0 {
                                fs::set_permissions(
                                    &a.destination,
                                    fs::Permissions::from_mode(cur | 0o200),
                                )?;
                            }
                        }
                    }
                    #[cfg(windows)]
                    {
                        if let Ok(md) = fs::metadata(&a.destination) {
                            let mut perms = md.permissions();
                            if perms.readonly() {
                                perms.set_readonly(false);
                                fs::set_permissions(&a.destination, perms)?;
                            }
                        }
                    }
                }
                // A hard-link secondary links to the restored
                // primary when it can (hash-verified there);
                // otherwise it lands its own verified copy.
                let linked = matches!(try_land_hardlink(plan, a), HardlinkLanding::Landed);
                if linked {
                    report.hardlinks_created += 1;
                } else if a.chunks.is_empty() {
                    report.sparse_bytes += restore_plain_file(a)?;
                } else {
                    report.sparse_bytes += restore_chunked_file(a)?;
                }
                apply_restored_metadata(a)?;
                if !linked {
                    report.bytes += a.size;
                }
                match kind {
                    RestoreActionKind::Copy => report.copied += 1,
                    RestoreActionKind::Overwrite => report.overwritten += 1,
                    RestoreActionKind::Rename => report.renamed += 1,
                    _ => unreachable!(),
                }
            }
        }
    }
    // Links last: their parent directories exist by now, and no
    // file write can be redirected through a link this restore
    // just planted (file preflight already refused symlinked
    // destination chains).
    for l in &plan.links {
        match l.kind {
            RestoreLinkActionKind::Skip => report.links_skipped += 1,
            RestoreLinkActionKind::Fail => unreachable!("checked above"),
            kind => {
                if let Some(parent) = l.destination.parent() {
                    fs::create_dir_all(parent)?;
                }
                if kind == RestoreLinkActionKind::Replace {
                    // Preflight proved this is a different
                    // symlink; removing it cannot touch its
                    // target. If creation then fails, the error
                    // says so and no file content was lost.
                    fs::remove_file(&l.destination)?;
                }
                create_symlink(&l.target, l.target_kind, &l.destination)?;
                match kind {
                    RestoreLinkActionKind::Create => report.links_created += 1,
                    RestoreLinkActionKind::Replace => report.links_replaced += 1,
                    RestoreLinkActionKind::Rename => report.links_renamed += 1,
                    _ => unreachable!(),
                }
            }
        }
    }
    // Directory metadata absolutely last, deepest first:
    // creating files/links/folders moves a directory's mtime,
    // and a read-only recorded mode on a parent must not block
    // stamping (or creating) anything beneath it. A directory
    // whose contents were not selected (selective restore) is
    // created here so its metadata still lands.
    let mut dir_meta: Vec<&RestoreDirMetaAction> = plan.dir_meta.iter().collect();
    dir_meta.sort_by(|a, b| {
        b.rel_path
            .matches('/')
            .count()
            .cmp(&a.rel_path.matches('/').count())
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    for d in dir_meta {
        match d.kind {
            RestoreDirMetaKind::Skip => report.dir_metadata_skipped += 1,
            RestoreDirMetaKind::Fail => unreachable!("checked above"),
            RestoreDirMetaKind::Apply => {
                fs::create_dir_all(&d.destination)?;
                // Re-check after creation: preflight proved no
                // symlink/file blocked the path, and create_dir_all
                // on an existing real directory is a no-op — but
                // never stamp metadata through a link that
                // appeared mid-restore.
                match fs::symlink_metadata(&d.destination) {
                    Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
                    _ => {
                        return invalid(format!(
                            "restore refused: {} is not a real directory; metadata not applied",
                            d.destination.display()
                        ))
                    }
                }
                apply_restored_dir_metadata(d)?;
                report.dir_metadata_applied += 1;
            }
        }
    }
    Ok(report)
}

// ---------------------------------------------------------------- retention apply

/// Remove prune candidates for a job. Only directories directly
/// under this job's `snapshots/` folder with a parseable manifest
/// are ever removed, and the newest snapshot is always kept.
/// Chunks the pruned snapshots referenced are NOT deleted here;
/// they become unreferenced and are reclaimed only by plan-first
/// GC ([`dedup::plan_gc`] / [`dedup::execute_gc`]).
/// Returns the removed snapshot ids.
pub fn apply_retention(job: &BackupJob, now_unix: u64) -> Result<Vec<String>> {
    // Held across listing, pruning and history so a concurrent
    // backup/GC/restore cannot interleave snapshot removal.
    let _job_lock = JobLock::acquire_for_job(job, "retention")?;
    // Leap-42 backend pinning: a snapshot recorded pinned
    // in the job's restore-tags book is never pruned, pin
    // wins over every retention candidate rule. A book
    // that exists but cannot be read (malformed, symlinked,
    // oversized) refuses retention fail-closed: pruning
    // blind could delete the pinned snapshot the book was
    // protecting. No book = no pins, retention as before.
    let pinned: std::collections::HashSet<String> =
        match restore_tags::load_restore_tags(&job.job_dir()) {
            Ok(Some(book)) => book.pinned_snapshot_ids().into_iter().collect(),
            Ok(None) => std::collections::HashSet::new(),
            Err(e) => {
                return invalid(format!(
                    "retention refused: restore-tags book is unreadable ({e});                      refusing to prune without knowing the pinned snapshots"
                ))
            }
        };
    let snapshots = list_snapshots(job);
    let pairs: Vec<(String, u64)> = snapshots
        .iter()
        .map(|s| (s.id.clone(), s.manifest.created_unix))
        .collect();
    let candidates = job.retention.prune_candidates(&pairs, now_unix);
    // Catalog consistency gate: an id claimed by two
    // directories, a directory whose name disagrees with its
    // manifest, or a manifest belonging to another job is a
    // corrupt catalog, and deleting by id there could remove
    // the kept copy through its pruned twin. Such snapshots
    // are never pruned by this executor; chain verification
    // names the damage for a human to resolve. The newest
    // snapshot directory is likewise protected directly, not
    // only through the candidate computation.
    let mut id_counts: HashMap<&str, usize> = HashMap::new();
    for snap in &snapshots {
        *id_counts.entry(snap.id.as_str()).or_default() += 1;
    }
    let newest_dir = snapshots.last().map(|s| s.dir.clone());
    let mut removed = Vec::new();
    let mut skipped_inconsistent = 0usize;
    let mut skipped_pinned: Vec<String> = Vec::new();
    for snap in &snapshots {
        if !candidates.contains(&snap.id) {
            continue;
        }
        if pinned.contains(&snap.id) {
            skipped_pinned.push(snap.id.clone());
            continue;
        }
        let dir_name = snap
            .dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if id_counts.get(snap.id.as_str()).copied().unwrap_or(0) > 1
            || dir_name != snap.id
            || snap.manifest.job_id != job.id
            || Some(&snap.dir) == newest_dir.as_ref()
        {
            skipped_inconsistent += 1;
            continue;
        }
        // Paranoia: the dir must be a direct child of snapshots_dir.
        if snap.dir.parent() != Some(job.snapshots_dir().as_path()) {
            continue;
        }
        if fs::symlink_metadata(&snap.dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            continue;
        }
        fs::remove_dir_all(&snap.dir)?;
        removed.push(snap.id.clone());
    }
    if !removed.is_empty() || !skipped_pinned.is_empty() {
        let mut message = format!("retention: {}", job.retention.label());
        if !skipped_pinned.is_empty() {
            message += &format!(
                "; {} candidate(s) kept: pinned ({})",
                skipped_pinned.len(),
                skipped_pinned.join(",")
            );
        }
        if skipped_inconsistent > 0 {
            message += &format!(
                "; {skipped_inconsistent} candidate(s) kept: catalog inconsistency (duplicate id, directory/manifest mismatch, or newest)"
            );
        }
        append_history(
            &job.job_dir(),
            &HistoryEntry {
                unix: now_unix,
                job_id: job.id.clone(),
                event: HistoryEvent::Pruned,
                snapshot_id: removed.join(","),
                files: removed.len(),
                bytes: 0,
                message,
            },
        )?;
    }
    Ok(removed)
}

/// Pin a real snapshot of `job` against retention pruning
/// (Leap-42 backend pinning). The id must name a complete
/// snapshot in the job catalog whose directory and
/// manifest agree; day/size are derived from its manifest.
/// The pin is recorded in the job's restore-tags book
/// under the job lock, so it cannot race a retention run.
pub fn pin_snapshot(job: &BackupJob, snapshot_id: &str) -> Result<String> {
    set_snapshot_pin(job, snapshot_id, true)
}

/// Remove a snapshot's retention pin. The recorded point
/// and its tags stay; only the protection ends.
pub fn unpin_snapshot(job: &BackupJob, snapshot_id: &str) -> Result<String> {
    set_snapshot_pin(job, snapshot_id, false)
}

fn set_snapshot_pin(job: &BackupJob, snapshot_id: &str, pin: bool) -> Result<String> {
    let _job_lock = JobLock::acquire_for_job(job, if pin { "pin" } else { "unpin" })?;
    set_snapshot_pin_locked(&job.job_dir(), Some(&job.id), snapshot_id, pin)
}

/// Pin/unpin by job directory alone (the `--restore-tags`
/// CLI names the job directory, not a jobs file). The
/// snapshot must still be a real, consistent catalog
/// entry under `<job-dir>/snapshots`.
pub fn pin_snapshot_in_job_dir(job_dir: &Path, snapshot_id: &str) -> Result<String> {
    let _job_lock = JobLock::acquire(job_dir, "pin")?;
    set_snapshot_pin_locked(job_dir, None, snapshot_id, true)
}

pub fn unpin_snapshot_in_job_dir(job_dir: &Path, snapshot_id: &str) -> Result<String> {
    let _job_lock = JobLock::acquire(job_dir, "unpin")?;
    set_snapshot_pin_locked(job_dir, None, snapshot_id, false)
}

fn set_snapshot_pin_locked(
    job_dir: &Path,
    job_id: Option<&str>,
    snapshot_id: &str,
    pin: bool,
) -> Result<String> {
    if snapshot_id.is_empty()
        || snapshot_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || snapshot_id.contains('/')
        || snapshot_id.contains('\\')
    {
        return invalid(format!(
            "snapshot id {snapshot_id:?} is not a plain snapshot id; refusing"
        ));
    }
    // Unpin only needs the recorded pin; pinning must name
    // a real snapshot so a typo cannot pin nothing while
    // the user believes a snapshot is protected.
    let mut book = restore_tags::load_restore_tags(job_dir)
        .map_err(BackupError::Invalid)?
        .unwrap_or_default();
    let line = if pin {
        let snap_dir = job_dir.join("snapshots").join(snapshot_id);
        if fs::symlink_metadata(&snap_dir)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(true)
        {
            return Err(BackupError::NotFound(format!(
                "snapshot {snapshot_id:?} is not a complete snapshot directory of this job; refusing to pin"
            )));
        }
        let manifest = SnapshotManifest::from_text(&read_manifest_text(&snap_dir)?)?;
        if manifest.snapshot_id != snapshot_id {
            return invalid(format!(
                "snapshot directory {snapshot_id:?} holds manifest {:?}; catalog inconsistency, refusing to pin",
                manifest.snapshot_id
            ));
        }
        if let Some(job_id) = job_id {
            if manifest.job_id != job_id {
                return invalid(format!(
                    "snapshot {snapshot_id:?} belongs to job {:?}, not {job_id:?}; refusing to pin",
                    manifest.job_id
                ));
            }
        }
        book.pin_snapshot(snapshot_id, manifest.created_unix, manifest.total_bytes())
            .map_err(BackupError::Invalid)?
    } else {
        book.unpin_snapshot(snapshot_id)
            .map_err(BackupError::Invalid)?
    };
    restore_tags::save_restore_tags(job_dir, &book).map_err(BackupError::Invalid)?;
    Ok(line)
}

// ---------------------------------------------------------------- formatting / demo

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

/// (year, month, day, hour, minute, second) in UTC. Howard Hinnant's
/// civil-from-days algorithm; no date dependency.
pub fn civil_from_unix(unix: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

pub fn format_unix(unix: u64) -> String {
    let (y, mo, d, h, mi, _) = civil_from_unix(unix);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} UTC")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Sample jobs/history for the GUI and screenshots. Clearly demo
/// data: the paths are illustrative and nothing here is read from or
/// written to disk until the user runs the demo backup, which works
/// in a temp folder (see `main.rs`).
pub struct DemoJob {
    pub job: BackupJob,
    pub last_snapshot: &'static str,
    pub last_run: &'static str,
    pub files: usize,
    pub links: usize,
    pub size_bytes: u64,
    pub status: &'static str,
    pub diff: Diff,
}

pub fn demo_jobs() -> Vec<DemoJob> {
    let mut documents = BackupJob::new(
        "Documents",
        vec![
            PathBuf::from("~/Documents"),
            PathBuf::from("~/Desktop/notes"),
        ],
        PathBuf::from("/media/backup-drive/crabby"),
    );
    documents.schedule = Schedule::Daily { hour: 2, minute: 0 };
    let mut photos = BackupJob::new(
        "Photos",
        vec![PathBuf::from("~/Pictures")],
        PathBuf::from("/media/backup-drive/crabby"),
    );
    photos.schedule = Schedule::Weekly {
        weekday: 0,
        hour: 3,
        minute: 30,
    };
    photos.retention = Retention {
        keep_last: 12,
        keep_days: Some(90),
    };
    let mut projects = BackupJob::new(
        "Projects",
        vec![PathBuf::from("~/workspace")],
        PathBuf::from("~/backups/crabby"),
    );
    projects.schedule = Schedule::Hourly;
    projects.excludes = vec!["*.tmp".into(), "target".into()];
    // Demo orchestration shape (Leap-30 GUI): Documents and
    // Photos share the backup drive (exclusive group), and
    // Projects runs after Documents. Estimates are labelled
    // demo data like everything else here.
    documents.orchestration.priority = 10;
    documents.orchestration.est_secs = 240;
    documents.orchestration.exclusive_group = Some("backup-drive".into());
    photos.orchestration.est_secs = 900;
    photos.orchestration.io_units = 2;
    photos.orchestration.exclusive_group = Some("backup-drive".into());
    projects.orchestration.priority = 5;
    projects.orchestration.est_secs = 180;
    projects.orchestration.depends_on = vec![documents.id.clone()];
    vec![
        DemoJob {
            job: documents,
            last_snapshot: "20261215-020000",
            last_run: "Today 02:00 UTC",
            files: 1_284,
            links: 3,
            size_bytes: 842 * 1024 * 1024,
            status: "Verified OK",
            diff: Diff {
                added: vec!["a".into(); 12],
                added_links: vec!["l".into()],
                changed: vec!["c".into(); 5],
                deleted: vec!["d".into(); 2],
                unchanged: vec!["u".into(); 1_265],
                ..Default::default()
            },
        },
        DemoJob {
            job: photos,
            last_snapshot: "20261213-033000",
            last_run: "Sun 03:30 UTC",
            files: 8_431,
            links: 0,
            size_bytes: 24 * 1024 * 1024 * 1024,
            status: "Verified OK",
            diff: Diff {
                added: vec!["a".into(); 96],
                changed: vec!["c".into(); 3],
                deleted: vec![],
                unchanged: vec!["u".into(); 8_332],
                ..Default::default()
            },
        },
        DemoJob {
            job: projects,
            last_snapshot: "20261215-160000",
            last_run: "16:00 UTC",
            files: 3_902,
            links: 17,
            size_bytes: 1_150 * 1024 * 1024,
            status: "Due soon",
            diff: Diff {
                added: vec!["a".into(); 41],
                changed: vec!["c".into(); 118],
                deleted: vec!["d".into(); 9],
                unchanged: vec!["u".into(); 3_734],
                ..Default::default()
            },
        },
    ]
}

pub fn demo_history() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "2026-12-15 16:00",
            "Projects",
            "Backup completed - 41 added, 118 changed",
        ),
        (
            "2026-12-15 02:00",
            "Documents",
            "Backup completed - 12 added, 5 changed, 2 deleted",
        ),
        ("2026-12-15 02:01", "Documents", "Verified - 1,284 files OK"),
        (
            "2026-12-13 03:30",
            "Photos",
            "Backup completed - 96 added, 3 changed",
        ),
        (
            "2026-12-12 02:00",
            "Documents",
            "Pruned 1 snapshot (keep last 7 / 30 days)",
        ),
        (
            "2026-12-11 02:00",
            "Documents",
            "Backup completed - 8 added, 21 changed, 0 deleted",
        ),
    ]
}

// ---------------------------------------------------------------- CLI + PNG

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub help: bool,
    /// `--version` / `-V`: print version and exit.
    pub version: bool,
    /// `--locale <tag>`: strict UI locale (en/es/fr/de catalogs);
    /// canonical tag, validated at parse time. Beats
    /// `$CRABBY_BACKUP_LOCALE` / `$CRABBY_LOCALE` / `$LANG`.
    pub locale: Option<String>,
    /// `--daemon-once <jobs-file>`: run due jobs once, exit.
    pub daemon_once: Option<String>,
    /// `--daemon-loop <jobs-file>`: tick repeatedly in-process
    /// (Leap-18), reloading the jobs file each tick, until
    /// `--daemon-ticks` is reached or the stop file appears.
    /// Still not an installed OS service: a host starts it.
    pub daemon_loop: Option<String>,
    /// `--daemon-ticks <n>`: bound the loop (default: until
    /// the stop file appears; one of the two is required so
    /// a bare loop cannot run forever by accident).
    pub daemon_ticks: Option<u64>,
    /// `--daemon-interval-secs <n>`: seconds between ticks
    /// (default 60, 1..=86400).
    pub daemon_interval_secs: Option<u64>,
    /// `--daemon-stop-file <path>`: loop exits when this
    /// file appears (checked between and during sleeps).
    pub daemon_stop_file: Option<String>,
    /// `--service-plan <systemd|launchd|windows>`: print the OS
    /// service install plan (Leap-19) and exit; writes/installs
    /// nothing. Needs `--service-exe` and `--service-jobs`.
    pub service_plan: Option<String>,
    pub service_exe: Option<String>,
    pub service_jobs: Option<String>,
    /// `--service-interval-secs <n>` (default 60).
    pub service_interval_secs: Option<u64>,
    /// `--tz-next <schedule-text> --tz <zone>`: print the next
    /// local-time run of e.g. `daily 02:00` in `us:-05:00`.
    pub tz_next: Option<String>,
    pub tz: Option<String>,
    /// `--tz-due <jobs-file> --tz <zone>`: print each job's
    /// due assessment with its schedule read as local
    /// wall-clock in the stated zone (Leap-32). Runs nothing.
    pub tz_due: Option<String>,
    /// `--daemon-zone-plan <jobs-file> --tz <zone>` (Leap-36):
    /// print the stated-zone daemon tick plan; runs nothing.
    pub daemon_zone_plan: Option<String>,
    /// `--daemon-zone-once <jobs-file> --tz <zone>` (Leap-36):
    /// run one stated-zone daemon tick (schedules read as
    /// local wall-clock in the stated zone, DST honoured).
    pub daemon_zone_once: Option<String>,
    /// `--target-health <dir>` (Leap-36): list recorded
    /// backup targets + warnings; with `--target-record
    /// <spec>` record one first, with `--target-check <id>`
    /// probe + record reachability (local/removable only).
    pub target_health: Option<String>,
    pub target_record: Option<String>,
    pub target_check: Option<String>,
    /// `--job-templates <dir>` (Leap-37): list recorded job
    /// templates; with `--template-clone <spec>` record one,
    /// with `--template-instantiate <template>=<new job>`
    /// print the instantiate plan (creates nothing).
    pub job_templates: Option<String>,
    pub template_clone: Option<String>,
    pub template_instantiate: Option<String>,
    /// `--template-instantiate-apply <template>=<new job>`
    /// with `--jobs <path>`: materialize the template into
    /// a real (disabled) job in the jobs file.
    pub template_instantiate_apply: Option<String>,
    /// `--backup-set <dir>` (Leap-38): list recorded backup
    /// sets; with `--set-add <spec>` record one, with
    /// `--set-export <name>` print portable JSON (secrets
    /// excluded), with `--set-import <json>` print the
    /// conflict plan and only `--set-confirm` records it
    /// under `--set-strategy refuse|skip|rename`.
    pub backup_set: Option<String>,
    pub set_add: Option<String>,
    pub set_export: Option<String>,
    pub set_import: Option<String>,
    pub set_strategy: Option<String>,
    pub set_confirm: bool,
    /// `--set-apply <name>` with `--jobs <path>`:
    /// materialize a recorded set into real (disabled)
    /// jobs in the jobs file, all-or-nothing under
    /// `--set-strategy refuse|skip|rename`.
    pub set_apply: Option<String>,
    /// `--restore-remap <dir>` (Leap-39): list recorded
    /// alternate-location restore plans; with
    /// `--remap-add name|snapshot|rules|files` record one,
    /// with `--remap-plan <name>` print the exact plan
    /// (restores nothing).
    pub restore_remap: Option<String>,
    pub remap_add: Option<String>,
    pub remap_plan: Option<String>,
    /// `--job-deps <dir>` (Leap-39): print the dependency
    /// order plan; with `--deps-add <node spec>` record a
    /// job node, with `--deps-link <job>=<dependency>`
    /// record one edge (cycles refuse). Runs nothing.
    pub job_deps: Option<String>,
    pub deps_add: Option<String>,
    pub deps_link: Option<String>,
    pub deps_order: bool,
    /// `--job-hooks <dir>` (Leap-40): list recorded job
    /// hooks; with `--hook-add <spec>` record one, with
    /// `--hook-plan <phase>` print the run-order plan,
    /// with `--hook-enable <id>=yes|no` flip one hook,
    /// with `--hook-run <phase>` execute that phase's
    /// enabled hooks (no shell, timeouts enforced).
    pub job_hooks: Option<String>,
    pub hook_add: Option<String>,
    pub hook_plan: Option<String>,
    pub hook_enable: Option<String>,
    pub hook_run: Option<String>,
    /// `--media-rotation <dir>` (Leap-40): list the
    /// recorded media pool; with `--media-add <spec>`
    /// record one item, with `--media-next <day>` print
    /// the next-media plan, with
    /// `--media-transition <id>=<state>` move one item.
    /// Recorded facts only: no drive is probed.
    pub media_rotation: Option<String>,
    pub media_add: Option<String>,
    pub media_next: Option<String>,
    pub media_transition: Option<String>,
    /// `--encryption-audit <dir>` (Leap-41): list recorded
    /// encryption posture + findings; with
    /// `--audit-add <spec>` record one entry, with
    /// `--audit-as-of <day>` include day checks and the
    /// remediation plan. Recorded facts only: no key
    /// material is accepted and nothing is re-encrypted.
    pub encryption_audit: Option<String>,
    pub audit_add: Option<String>,
    pub audit_as_of: Option<String>,
    /// `--restore-tags <dir>` (Leap-42): recorded restore
    /// points with tags/pins + retention plan; with
    /// `--tags-add <spec>` record one entry or pin/unpin/
    /// tag step, with `--tags-as-of <day>` day checks,
    /// with `--tags-pin <snapshot-id>` / `--tags-unpin
    /// <snapshot-id>` pin/unpin a real snapshot of the
    /// job in `<dir>` against retention pruning.
    pub restore_tags: Option<String>,
    pub tags_add: Option<String>,
    pub tags_as_of: Option<String>,
    pub tags_pin: Option<String>,
    pub tags_unpin: Option<String>,
    /// `--job-priority <dir>` (Leap-42): recorded job
    /// priorities/queue + run-order plan; with
    /// `--priority-add <spec>` record one job or state
    /// transition, with `--priority-as-of <day>` checks.
    /// Queue model only: no scheduler is touched.
    pub job_priority: Option<String>,
    pub priority_add: Option<String>,
    pub priority_as_of: Option<String>,
    /// `--job-health <dir>` (Leap-44): recorded job
    /// health facts + computed scores; with
    /// `--health-add <spec>` record one job or outcome
    /// step, with `--health-as-of <day>` checks.
    /// Recorded facts only: nothing is run or repaired.
    pub job_health: Option<String>,
    pub health_add: Option<String>,
    pub health_as_of: Option<String>,
    /// `--restore-compare <dir>` (Leap-45): recorded
    /// restore-point comparison; with
    /// `--compare-add <spec>` record one point or
    /// compare/pin/tag step. Recorded facts only: no
    /// snapshot is read, restored or deleted.
    pub restore_compare: Option<String>,
    pub compare_add: Option<String>,
    /// `--notification-rules <dir>` (Leap-46): recorded
    /// notification rules; with
    /// `--notification-add <spec>` record one rule or
    /// enable/disable/throttle step. Recorded rules only:
    /// nothing is sent.
    pub notification_rules: Option<String>,
    pub notification_add: Option<String>,
    pub catalog_search: Option<String>,
    pub catalog_add: Option<String>,
    /// `--catalog-refresh`: with `--catalog-search <job-dir>`,
    /// recompute recorded query counts from the job's real
    /// snapshot manifests and save the refreshed book.
    pub catalog_refresh: bool,
    /// `--catalog-search-all <pattern> [--jobs <path>]
    /// [--catalog-limit <n>]`: search one pattern across every
    /// job's snapshot manifests in the jobs file (Leap-47
    /// cross-job completion); exact totals, bounded hits,
    /// deleted-since marking. Read-only; nothing restored.
    pub catalog_search_all: Option<String>,
    pub catalog_limit: Option<u64>,
    /// `--partials <job-dir>`: list interrupted-backup /
    /// bundle-import partial snapshots (Leap-48 surfaces).
    /// Read-only.
    pub partials: Option<String>,
    /// `--catalog-check <job-dir>`: whole-catalog
    /// consistency report (chain, partials, unparseable,
    /// non-directories). Read-only; exits nonzero when the
    /// catalog is unsound or partials are present.
    pub catalog_check: Option<String>,
    /// `--discard-partials <job-dir> [--min-age-secs <n>]`:
    /// explicitly discard partial snapshots under the job
    /// lock; symlinks/malformed names refuse by name.
    pub discard_partials: Option<String>,
    pub min_age_secs: Option<u64>,
    /// `--verify-schedule <job-id>`: print the job's
    /// verification schedule + integrity history (Leap-33);
    /// with `--verify-set <schedule>` set it first.
    /// Read-only without `--verify-set`.
    pub verify_schedule: Option<String>,
    pub verify_set: Option<String>,
    /// `--verify-record <job-id>`: run a real verification
    /// (latest snapshot unless `--verify-snapshot`) and
    /// append the result to the integrity history.
    pub verify_record: Option<String>,
    pub verify_snapshot: Option<String>,
    /// `--verify-tier <manifest|full-hash>` (default full-hash).
    pub verify_tier: Option<String>,
    /// `--recovery-kit <job-id> --kit-fingerprint <hex>
    /// [--kit-escrow print|trusted-person|institution|
    /// split-shares] [--kit-record]`: printable recovery-kit
    /// summary (Leap-34); fingerprint + escrow only, never
    /// secret material. `--kit-record` also records the
    /// plan in the job directory.
    pub recovery_kit: Option<String>,
    pub kit_fingerprint: Option<String>,
    pub kit_escrow: Option<String>,
    pub kit_record: bool,
    /// `--transfer-window <job-id> [--window-spec <spec>]
    /// [--window-at HH:MM] [--window-metered]
    /// [--window-battery] [--window-bytes <n>]
    /// [--window-record]`: bandwidth + schedule-window
    /// assessment (Leap-35); --window-record records the
    /// spec first. Assessment only; daemon enforcement owed.
    pub transfer_window: Option<String>,
    pub window_spec: Option<String>,
    pub window_at: Option<String>,
    pub window_metered: bool,
    pub window_battery: bool,
    pub window_bytes: Option<u64>,
    pub window_record: bool,
    /// `--skip-missed`: overdue jobs wait for next occurrence.
    pub skip_missed: bool,
    /// `--jobs <path>`: jobs file for the GUI / `--once`
    /// (default: [`default_jobs_path`]).
    pub jobs: Option<String>,
    /// `--add-job <name>`: create a job in the jobs file and exit.
    pub add_job: Option<String>,
    /// `--source <path>` (repeatable, with `--add-job`).
    pub sources: Vec<String>,
    /// `--destination <path>` (with `--add-job`).
    pub destination: Option<String>,
    /// `--exclude <pattern>` (repeatable, with `--add-job`):
    /// replaces the default exclude list (`*.tmp`, `.DS_Store`)
    /// when at least one is given. See [`excludes`].
    pub excludes: Vec<String>,
    /// `--exclude-check`: print pattern diagnostics and, for
    /// each `--exclude-path`, the verdict with its full match
    /// trace, then exit (1 when anything is excluded or any
    /// diagnostic fires). Patterns come from `--exclude`;
    /// needs no jobs file and touches no disk.
    pub exclude_check: bool,
    /// `--exclude-path <rel-path>` (repeatable, with
    /// `--exclude-check`): a path relative to a source root;
    /// a trailing `/` marks a directory.
    pub exclude_paths: Vec<String>,
    /// `--run-job <id>`: back up one job from the jobs file now.
    pub run_job: Option<String>,
    /// `--gc-plan <id>`: print the chunk GC plan for a job
    /// (deletes nothing) and exit.
    pub gc_plan: Option<String>,
    /// `--gc-execute <id>`: print the chunk GC plan for a job,
    /// then execute exactly that plan and exit.
    pub gc_execute: Option<String>,
    /// `--lock-break-plan <id>`: print the job's leftover lock
    /// owner(s) and confirmation token; deletes nothing.
    pub lock_break_plan: Option<String>,
    /// `--lock-break-execute <id>:<token>`: break exactly the
    /// lock contents the plan's token was computed over.
    pub lock_break_execute: Option<String>,
    /// `--list-jobs`: print jobs from the jobs file and exit.
    pub list_jobs: bool,
    /// `--enable-job <id>` / `--disable-job <id>`.
    pub enable_job: Option<String>,
    pub disable_job: Option<String>,
    /// `--delete-job-plan <id>`: print what deletion removes
    /// (jobs-file entry only) + confirmation token.
    pub delete_job_plan: Option<String>,
    /// `--delete-job <id>:<token>`: execute the delete plan.
    pub delete_job: Option<String>,
    /// `--verify-job <id>`: re-hash the latest snapshot.
    pub verify_job: Option<String>,
    /// `--export-bundle <snapshot-dir>` with `--bundle-file`.
    pub export_bundle: Option<String>,
    /// `--inspect-bundle <path>`: verify a bundle, write nothing.
    pub inspect_bundle: Option<String>,
    /// `--import-bundle <path>` with `--destination <dir>`.
    pub import_bundle: Option<String>,
    /// `--bundle-file <path>`: bundle output for `--export-bundle`.
    pub bundle_file: Option<String>,
    /// `--timeline <id>`: print the job's cross-snapshot
    /// timeline report (Leap-7) and exit; read-only.
    pub timeline: Option<String>,
    /// `--timeline-file <rel-path>`: version history in the report.
    pub timeline_file: Option<String>,
    /// `--timeline-at <epoch>`: point-in-time section.
    pub timeline_at: Option<u64>,
    /// `--timeline-quota <bytes>`: quota forecast section.
    pub timeline_quota: Option<u64>,
    /// `--timeline-limit <n>`: bound listed rows (default 20).
    pub timeline_limit: Option<usize>,
    /// `--diff <id>`: snapshot diff with moved-file detection
    /// for a job (default: previous -> latest snapshot).
    pub diff: Option<String>,
    /// `--diff-from <snapshot-id>` / `--diff-to <snapshot-id>`.
    pub diff_from: Option<String>,
    pub diff_to: Option<String>,
    /// `--diff-limit <n>`: bound listed rows (default 20).
    pub diff_limit: Option<usize>,
    /// `--restore-plan <id>`: dry-run restore report for a job
    /// (writes nothing; `--destination` is the target folder).
    pub restore_plan: Option<String>,
    /// `--restore-snapshot <snapshot-id>` (default: latest).
    pub restore_snapshot: Option<String>,
    /// `--policy <keep-newer|overwrite|skip|keep-both|fail>`
    /// for `--restore-plan` (default keep-newer).
    pub restore_policy: Option<String>,
    /// `--drill-plan <id>`: print the job's restore-drill plan
    /// (cadence from recorded drill history, selected point,
    /// checklist, budgets) and exit; plan only, exit 1 when
    /// a drill is due/blocked.
    pub drill_plan: Option<String>,
    /// `--drill-record <job-id>:<snapshot-id>`: assess and
    /// record a finished drill's measurements (the
    /// `--drill-*` measurement flags; unmeasured stays
    /// inconclusive, never a pass) into the job's
    /// drill-history.log.
    pub drill_record: Option<String>,
    /// `--drill-policy <file>`: drill policy text file.
    pub drill_policy: Option<String>,
    pub drill_restored_files: Option<u64>,
    pub drill_restored_bytes: Option<u64>,
    pub drill_mismatches: Option<u64>,
    pub drill_sample_checked: Option<u64>,
    pub drill_sample_failed: Option<u64>,
    pub drill_duration_secs: Option<u64>,
    pub drill_finished: Option<u64>,
    /// `--repair-plan <job-id>:<snapshot-id>`: print the
    /// snapshot repair plan (Leap-16); writes nothing, exit 1
    /// when damage is unrecoverable.
    pub repair_plan: Option<String>,
    /// `--repair-execute <job-id>:<snapshot-id>`: execute the
    /// repair plan (lock-held, fresh-plan intersection, donor
    /// bytes re-hashed, post-repair verify); exit 1 when the
    /// snapshot is still not fully repaired.
    pub repair_execute: Option<String>,
    /// `--shared-store-plan <shared-dir> --shared-job <id>...`:
    /// print the cross-job shared chunk-store migration plan
    /// (Leap-20) and its confirmation fingerprint; writes
    /// nothing. Jobs come from the jobs file.
    pub shared_store_plan: Option<String>,
    /// `--shared-store-execute <shared-dir>:<fingerprint>`:
    /// execute exactly the reviewed plan (copy verified
    /// chunks, repoint jobs); with `--shared-retire` also
    /// delete per-job copies after a healthy verify.
    pub shared_store_execute: Option<String>,
    pub shared_jobs: Vec<String>,
    pub shared_retire: bool,
    /// `--shared-gc-plan <shared-dir> --shared-job <id>...`:
    /// plan shared-store chunk GC against the union of every
    /// marker-named job's references (Leap-21); writes nothing.
    pub shared_gc_plan: Option<String>,
    /// `--shared-gc-execute <shared-dir>:<fingerprint>`:
    /// execute exactly the reviewed GC plan under every
    /// job's lock.
    pub shared_gc_execute: Option<String>,
    /// `--daemon-orchestrated`: daemon-once/loop ticks execute
    /// the orchestration wave plan (Leap-22) instead of
    /// jobs-file order: dependencies first, wave jobs in
    /// parallel, exclusive groups never sharing a wave.
    pub daemon_orchestrated: bool,
    /// `--orch-parallel <n>` / `--orch-cpu <n>` /
    /// `--orch-io <n>`: wave budgets (defaults 2/4/2).
    pub orch_parallel: Option<usize>,
    pub orch_cpu: Option<u32>,
    pub orch_io: Option<u32>,
    /// `--orch-byte-budget <bytes>` / `--orch-window-secs <n>`:
    /// defer work that would exceed them, with named reasons.
    pub orch_byte_budget: Option<u64>,
    pub orch_window_secs: Option<u64>,
    /// `--orch-run-dependents`: dependents run even when a
    /// dependency failed (default: skipped transitively).
    pub orch_run_dependents: bool,
    /// `--orchestration-plan <jobs-file>`: print the wave plan
    /// for the jobs due now and exit; runs nothing.
    pub orchestration_plan: Option<String>,
    /// `--sign-manifest <job-id>:<snapshot-id>` with
    /// `--signing-key-file <seed-file>`: write the Ed25519
    /// manifest.sig sidecar for one snapshot (Leap-23).
    pub sign_manifest: Option<String>,
    /// `--sign-all-manifests <job-id>` with
    /// `--signing-key-file`: sign every snapshot of the job.
    pub sign_all_manifests: Option<String>,
    /// `--signing-key-file <path>`: 64-hex-char Ed25519 seed.
    pub signing_key_file: Option<String>,
    /// `--generate-signing-key <path>`: create a fresh seed
    /// file (Leap-25, create-new, owner-only on Unix) and
    /// print its public key; needs no jobs file.
    pub generate_signing_key: Option<String>,
    /// `--signing-public-key <seed-file>` (Leap-26): print
    /// the public key + key id for an existing seed file
    /// (rotation/trust setup); seed never printed, needs no
    /// jobs file.
    pub signing_public_key: Option<String>,
    /// `--verify-signatures <job-id>`: verify manifest.sig
    /// sidecars + parent chain; exit 1 on invalid/untrusted/
    /// chain break (and on unsigned with --require-signed).
    pub verify_signatures: Option<String>,
    /// `--trusted-key <64-hex>` (repeatable) /
    /// `--trusted-key-file <path>` (repeatable).
    pub trusted_keys: Vec<String>,
    pub trusted_key_files: Vec<String>,
    pub require_signed: bool,
    /// `--require-trusted` (Leap-24): bundle inspect/import
    /// refuse unless signed by a configured trusted key.
    pub require_trusted: bool,
    /// `--rotate-signing-key-plan <job-id>` with
    /// `--signing-key-file <new-seed>` (Swoop-D): print the
    /// key-rotation plan + confirmation fingerprint; writes
    /// nothing.
    pub rotate_signing_key_plan: Option<String>,
    /// `--rotate-signing-key <job-id>:<fingerprint>` with
    /// `--signing-key-file <new-seed>`: execute exactly the
    /// reviewed rotation, then point the job's
    /// signing-key-file line at the new seed.
    pub rotate_signing_key: Option<String>,
    /// Encrypted-export commands (Leap-49; exactly one per
    /// run). Credentials come only from `--password-env` /
    /// `--password-file` / `--new-password-env` /
    /// `--new-password-file` / `--recovery-key-env` /
    /// `--recovery-key-file` — never from argv. Outputs
    /// refuse to overwrite. See `src/envelope_cli.rs`.
    pub envelope_seal: Option<String>,
    pub envelope_seal_snapshot: Option<String>,
    pub envelope_open: Option<String>,
    pub envelope_open_snapshot: Option<String>,
    pub envelope_inspect: Option<String>,
    pub envelope_verify: Option<String>,
    pub envelope_rotate_password: Option<String>,
    pub envelope_recovery_add: Option<String>,
    pub envelope_recovery_remove: Option<String>,
    pub envelope_reseal: Option<String>,
    pub envelope_migrate: Option<String>,
    /// `--envelope-out <path>`: sealed/opened output (required
    /// for seal/open, optional for migrate = in place).
    pub envelope_out: Option<String>,
    /// `--envelope-label <text>`: authenticated (readable)
    /// metadata label for seal/migrate.
    pub envelope_label: Option<String>,
    /// `--envelope-recovery`: generate a recovery slot; the
    /// key is printed exactly once.
    pub envelope_recovery: bool,
    /// `--envelope-keep-recovery` (reseal only): re-wrap the
    /// fresh data key under the supplied existing recovery
    /// key so the printed key keeps working.
    pub envelope_keep_recovery: bool,
    pub password_env: Option<String>,
    pub password_file: Option<String>,
    pub new_password_env: Option<String>,
    pub new_password_file: Option<String>,
    pub recovery_key_env: Option<String>,
    pub recovery_key_file: Option<String>,
    /// `--recovery-shares-split <t>of<n>`: split the recovery
    /// key (env/file source only) into n printable threshold
    /// shares; shares print exactly once, never stored.
    pub recovery_shares_split: Option<String>,
    /// `--recovery-shares-combine <shares-file>`: one share
    /// per line; the recovered key prints exactly once.
    pub recovery_shares_combine: Option<String>,
    /// `--recovery-share-inspect <shares-file>`: non-secret
    /// share facts only (threshold/count/index/split id).
    pub recovery_share_inspect: Option<String>,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args> {
    let mut a = Args::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => a.help = true,
            "--version" | "-V" => a.version = true,
            "--locale" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid("--locale needs a tag (en|es|fr|de)".into())
                })?;
                a.locale = Some(
                    crate::i18n::parse_locale_tag(&v)
                        .map(|l| l.tag())
                        .ok_or_else(|| {
                            BackupError::Invalid(format!(
                                "unsupported locale {v:?} (shipped catalogs: en, es, fr, de)"
                            ))
                        })?,
                );
            }
            "--once" => a.once = true,
            "--set-confirm" => a.set_confirm = true,
            "--deps-order" => a.deps_order = true,
            "--list-jobs" => a.list_jobs = true,
            "--skip-missed" => a.skip_missed = true,
            "--jobs" => {
                a.jobs =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--jobs needs a jobs file path".into())
                    })?);
            }
            "--add-job" => {
                a.add_job =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--add-job needs a job name".into())
                    })?);
            }
            "--source" => {
                a.sources.push(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--source needs a path".into()))?,
                );
            }
            "--enable-job" => {
                a.enable_job =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--enable-job needs a job id".into())
                    })?);
            }
            "--disable-job" => {
                a.disable_job =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--disable-job needs a job id".into())
                    })?);
            }
            "--delete-job-plan" => {
                a.delete_job_plan = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--delete-job-plan needs a job id".into())
                })?);
            }
            "--delete-job" => {
                a.delete_job =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--delete-job needs a job id".into())
                    })?);
            }
            "--verify-job" => {
                a.verify_job =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--verify-job needs a job id".into())
                    })?);
            }
            "--run-job" => {
                a.run_job = Some(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--run-job needs a job id".into()))?,
                );
            }
            "--gc-plan" => {
                a.gc_plan = Some(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--gc-plan needs a job id".into()))?,
                );
            }
            "--gc-execute" => {
                a.gc_execute =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--gc-execute needs a job id".into())
                    })?);
            }
            "--lock-break-plan" => {
                a.lock_break_plan = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--lock-break-plan needs a job id".into())
                })?);
            }
            "--lock-break-execute" => {
                a.lock_break_execute = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--lock-break-execute needs <id>:<token>".into())
                })?);
            }
            "--export-bundle" => {
                a.export_bundle = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--export-bundle needs a snapshot directory".into())
                })?);
            }
            "--inspect-bundle" => {
                a.inspect_bundle = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--inspect-bundle needs a bundle path".into())
                })?);
            }
            "--import-bundle" => {
                a.import_bundle = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--import-bundle needs a bundle path".into())
                })?);
            }
            "--bundle-file" => {
                a.bundle_file =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--bundle-file needs a path".into())
                    })?);
            }
            "--timeline" => {
                a.timeline = Some(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--timeline needs a job id".into()))?,
                );
            }
            "--timeline-file" => {
                a.timeline_file = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--timeline-file needs a relative path".into())
                })?);
            }
            "--timeline-at" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid("--timeline-at needs epoch seconds".into())
                })?;
                a.timeline_at = Some(parse_canonical_u64(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("--timeline-at needs epoch seconds, got {v:?}"))
                })?);
            }
            "--timeline-quota" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid("--timeline-quota needs a byte count".into())
                })?;
                a.timeline_quota = Some(parse_canonical_u64(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("--timeline-quota needs a byte count, got {v:?}"))
                })?);
            }
            "--timeline-limit" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid("--timeline-limit needs a row count".into())
                })?;
                a.timeline_limit = Some(parse_canonical::<usize>(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("--timeline-limit needs a row count, got {v:?}"))
                })?);
            }
            "--diff" => {
                a.diff = Some(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--diff needs a job id".into()))?,
                );
            }
            "--diff-from" => {
                a.diff_from = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--diff-from needs a snapshot id".into())
                })?);
            }
            "--diff-to" => {
                a.diff_to =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--diff-to needs a snapshot id".into())
                    })?);
            }
            "--diff-limit" => {
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid("--diff-limit needs a row count".into()))?;
                a.diff_limit = Some(parse_canonical::<usize>(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("--diff-limit needs a row count, got {v:?}"))
                })?);
            }
            "--restore-plan" => {
                a.restore_plan =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--restore-plan needs a job id".into())
                    })?);
            }
            "--restore-snapshot" => {
                a.restore_snapshot = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--restore-snapshot needs a snapshot id".into())
                })?);
            }
            "--policy" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid(
                        "--policy needs keep-newer|overwrite|skip|keep-both|fail".into(),
                    )
                })?;
                if crate::diffplan::parse_conflict_policy(&v).is_none() {
                    return Err(BackupError::Invalid(format!(
                        "unknown --policy {v:?} (keep-newer|overwrite|skip|keep-both|fail)"
                    )));
                }
                a.restore_policy = Some(v);
            }
            "--sign-manifest" => {
                a.sign_manifest = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--sign-manifest needs <job-id>:<snapshot-id>".into())
                })?);
            }
            "--sign-all-manifests" => {
                a.sign_all_manifests = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--sign-all-manifests needs a job id".into())
                })?);
            }
            "--signing-key-file" => {
                a.signing_key_file = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--signing-key-file needs a seed file path".into())
                })?);
            }
            "--generate-signing-key" => {
                a.generate_signing_key = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--generate-signing-key needs a seed file path".into())
                })?);
            }
            "--signing-public-key" => {
                a.signing_public_key = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--signing-public-key needs a seed file path".into())
                })?);
            }
            "--rotate-signing-key-plan" => {
                a.rotate_signing_key_plan = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--rotate-signing-key-plan needs a job id".into())
                })?);
            }
            "--rotate-signing-key" => {
                a.rotate_signing_key = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid(
                        "--rotate-signing-key needs <job-id>:<fingerprint> from --rotate-signing-key-plan"
                            .into(),
                    )
                })?);
            }
            "--verify-signatures" => {
                a.verify_signatures = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--verify-signatures needs a job id".into())
                })?);
            }
            "--trusted-key" => {
                a.trusted_keys.push(it.next().ok_or_else(|| {
                    BackupError::Invalid("--trusted-key needs 64 hex characters".into())
                })?);
            }
            "--trusted-key-file" => {
                a.trusted_key_files.push(it.next().ok_or_else(|| {
                    BackupError::Invalid("--trusted-key-file needs a path".into())
                })?);
            }
            "--require-signed" => a.require_signed = true,
            "--require-trusted" => a.require_trusted = true,
            "--repair-plan" => {
                a.repair_plan = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--repair-plan needs <job-id>:<snapshot-id>".into())
                })?);
            }
            "--repair-execute" => {
                a.repair_execute = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--repair-execute needs <job-id>:<snapshot-id>".into())
                })?);
            }
            "--drill-plan" => {
                a.drill_plan =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--drill-plan needs a job id".into())
                    })?);
            }
            "--drill-record" => {
                a.drill_record = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--drill-record needs <job-id>:<snapshot-id>".into())
                })?);
            }
            "--drill-policy" => {
                a.drill_policy = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--drill-policy needs a policy file path".into())
                })?);
            }
            "--drill-restored-files"
            | "--drill-restored-bytes"
            | "--drill-mismatches"
            | "--drill-sample-checked"
            | "--drill-sample-failed"
            | "--drill-duration-secs"
            | "--drill-finished" => {
                let flag = arg.clone();
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid(format!("{flag} needs a non-negative integer"))
                })?;
                let n: u64 = parse_canonical_u64(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("{flag} needs a non-negative integer, got {v:?}"))
                })?;
                match flag.as_str() {
                    "--drill-restored-files" => a.drill_restored_files = Some(n),
                    "--drill-restored-bytes" => a.drill_restored_bytes = Some(n),
                    "--drill-mismatches" => a.drill_mismatches = Some(n),
                    "--drill-sample-checked" => a.drill_sample_checked = Some(n),
                    "--drill-sample-failed" => a.drill_sample_failed = Some(n),
                    "--drill-duration-secs" => a.drill_duration_secs = Some(n),
                    _ => a.drill_finished = Some(n),
                }
            }
            "--destination" => {
                a.destination =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--destination needs a path".into())
                    })?);
            }
            "--exclude" => {
                a.excludes.push(
                    it.next()
                        .ok_or_else(|| BackupError::Invalid("--exclude needs a pattern".into()))?,
                );
            }
            "--exclude-check" => a.exclude_check = true,
            "--exclude-path" => {
                a.exclude_paths.push(it.next().ok_or_else(|| {
                    BackupError::Invalid("--exclude-path needs a relative path".into())
                })?);
            }
            "--daemon-once" => {
                a.daemon_once = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--daemon-once needs a jobs file path".into())
                })?);
            }
            "--daemon-loop" => {
                a.daemon_loop = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--daemon-loop needs a jobs file path".into())
                })?);
            }
            "--daemon-ticks" | "--daemon-interval-secs" => {
                let flag = arg.clone();
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid(format!("{flag} needs a positive integer"))
                })?;
                let n: u64 = parse_canonical_u64(&v).ok_or_else(|| {
                    BackupError::Invalid(format!("{flag} needs a positive integer, got {v:?}"))
                })?;
                if flag == "--daemon-ticks" {
                    a.daemon_ticks = Some(n);
                } else {
                    a.daemon_interval_secs = Some(n);
                }
            }
            "--daemon-stop-file" => {
                a.daemon_stop_file = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--daemon-stop-file needs a path".into())
                })?);
            }
            "--daemon-orchestrated" => a.daemon_orchestrated = true,
            "--orch-run-dependents" => a.orch_run_dependents = true,
            "--orch-parallel" => {
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid("--orch-parallel needs a number".into()))?;
                let n: usize = parse_canonical(&v)
                    .ok_or_else(|| BackupError::Invalid(format!("bad --orch-parallel {v:?}")))?;
                if n == 0 || n > 64 {
                    return invalid("--orch-parallel must be 1..=64");
                }
                a.orch_parallel = Some(n);
            }
            "--orch-cpu" | "--orch-io" => {
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid(format!("{arg} needs a number")))?;
                let n: u32 = parse_canonical(&v)
                    .ok_or_else(|| BackupError::Invalid(format!("bad {arg} {v:?}")))?;
                if n == 0 || n > 1024 {
                    return invalid(format!("{arg} must be 1..=1024"));
                }
                if arg == "--orch-cpu" {
                    a.orch_cpu = Some(n);
                } else {
                    a.orch_io = Some(n);
                }
            }
            "--orch-byte-budget" | "--orch-window-secs" => {
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid(format!("{arg} needs a number")))?;
                let n: u64 = parse_canonical_u64(&v)
                    .ok_or_else(|| BackupError::Invalid(format!("bad {arg} {v:?}")))?;
                if arg == "--orch-byte-budget" {
                    a.orch_byte_budget = Some(n);
                } else {
                    a.orch_window_secs = Some(n);
                }
            }
            "--orchestration-plan" => {
                a.orchestration_plan = Some(it.next().ok_or_else(|| {
                    BackupError::Invalid("--orchestration-plan needs a jobs file".into())
                })?);
            }
            "--shared-store-plan"
            | "--shared-store-execute"
            | "--shared-job"
            | "--shared-gc-plan"
            | "--shared-gc-execute" => {
                let flag = arg.clone();
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid(format!("{flag} needs a value")))?;
                match flag.as_str() {
                    "--shared-store-plan" => a.shared_store_plan = Some(v),
                    "--shared-store-execute" => a.shared_store_execute = Some(v),
                    "--shared-gc-plan" => a.shared_gc_plan = Some(v),
                    "--shared-gc-execute" => a.shared_gc_execute = Some(v),
                    _ => a.shared_jobs.push(v),
                }
            }
            "--shared-retire" => a.shared_retire = true,
            "--kit-record" => a.kit_record = true,
            "--window-metered" => a.window_metered = true,
            "--window-battery" => a.window_battery = true,
            "--window-record" => a.window_record = true,
            "--catalog-refresh" => a.catalog_refresh = true,
            "--envelope-recovery" => a.envelope_recovery = true,
            "--envelope-keep-recovery" => a.envelope_keep_recovery = true,
            "--service-plan"
            | "--service-exe"
            | "--service-jobs"
            | "--tz-next"
            | "--tz"
            | "--tz-due"
            | "--verify-schedule"
            | "--verify-set"
            | "--verify-record"
            | "--verify-snapshot"
            | "--verify-tier"
            | "--recovery-kit"
            | "--kit-fingerprint"
            | "--kit-escrow"
            | "--transfer-window"
            | "--window-spec"
            | "--window-at"
            | "--window-bytes"
            | "--daemon-zone-plan"
            | "--daemon-zone-once"
            | "--target-health"
            | "--target-record"
            | "--target-check"
            | "--job-templates"
            | "--template-clone"
            | "--template-instantiate"
            | "--template-instantiate-apply"
            | "--backup-set"
            | "--set-add"
            | "--set-export"
            | "--set-import"
            | "--set-strategy"
            | "--set-apply"
            | "--restore-remap"
            | "--remap-add"
            | "--remap-plan"
            | "--job-deps"
            | "--deps-add"
            | "--deps-link"
            | "--job-hooks"
            | "--hook-add"
            | "--hook-plan"
            | "--hook-enable"
            | "--hook-run"
            | "--media-rotation"
            | "--media-add"
            | "--media-next"
            | "--media-transition"
            | "--encryption-audit"
            | "--audit-add"
            | "--audit-as-of"
            | "--restore-tags"
            | "--tags-add"
            | "--tags-as-of"
            | "--tags-pin"
            | "--tags-unpin"
            | "--job-priority"
            | "--priority-add"
            | "--priority-as-of"
            | "--job-health"
            | "--health-add"
            | "--health-as-of"
            | "--restore-compare"
            | "--compare-add"
            | "--notification-rules"
            | "--notification-add"
            | "--catalog-search"
            | "--catalog-add"
            | "--catalog-search-all"
            | "--catalog-limit"
            | "--partials"
            | "--catalog-check"
            | "--discard-partials"
            | "--min-age-secs"
            | "--envelope-seal"
            | "--envelope-seal-snapshot"
            | "--envelope-open"
            | "--envelope-open-snapshot"
            | "--envelope-inspect"
            | "--envelope-verify"
            | "--envelope-rotate-password"
            | "--envelope-recovery-add"
            | "--envelope-recovery-remove"
            | "--envelope-reseal"
            | "--envelope-migrate"
            | "--envelope-out"
            | "--envelope-label"
            | "--password-env"
            | "--password-file"
            | "--new-password-env"
            | "--new-password-file"
            | "--recovery-key-env"
            | "--recovery-key-file"
            | "--recovery-shares-split"
            | "--recovery-shares-combine"
            | "--recovery-share-inspect" => {
                let flag = arg.clone();
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid(format!("{flag} needs a value")))?;
                match flag.as_str() {
                    "--service-plan" => a.service_plan = Some(v),
                    "--service-exe" => a.service_exe = Some(v),
                    "--service-jobs" => a.service_jobs = Some(v),
                    "--tz-next" => a.tz_next = Some(v),
                    "--tz-due" => a.tz_due = Some(v),
                    "--verify-schedule" => a.verify_schedule = Some(v),
                    "--verify-set" => a.verify_set = Some(v),
                    "--verify-record" => a.verify_record = Some(v),
                    "--verify-snapshot" => a.verify_snapshot = Some(v),
                    "--verify-tier" => a.verify_tier = Some(v),
                    "--recovery-kit" => a.recovery_kit = Some(v),
                    "--kit-fingerprint" => a.kit_fingerprint = Some(v),
                    "--kit-escrow" => a.kit_escrow = Some(v),
                    "--transfer-window" => a.transfer_window = Some(v),
                    "--window-spec" => a.window_spec = Some(v),
                    "--window-at" => a.window_at = Some(v),
                    "--daemon-zone-plan" => a.daemon_zone_plan = Some(v),
                    "--daemon-zone-once" => a.daemon_zone_once = Some(v),
                    "--target-health" => a.target_health = Some(v),
                    "--target-record" => a.target_record = Some(v),
                    "--target-check" => a.target_check = Some(v),
                    "--job-templates" => a.job_templates = Some(v),
                    "--template-clone" => a.template_clone = Some(v),
                    "--template-instantiate" => a.template_instantiate = Some(v),
                    "--template-instantiate-apply" => a.template_instantiate_apply = Some(v),
                    "--backup-set" => a.backup_set = Some(v),
                    "--set-add" => a.set_add = Some(v),
                    "--set-export" => a.set_export = Some(v),
                    "--set-import" => a.set_import = Some(v),
                    "--set-strategy" => a.set_strategy = Some(v),
                    "--set-apply" => a.set_apply = Some(v),
                    "--restore-remap" => a.restore_remap = Some(v),
                    "--remap-add" => a.remap_add = Some(v),
                    "--remap-plan" => a.remap_plan = Some(v),
                    "--job-deps" => a.job_deps = Some(v),
                    "--deps-add" => a.deps_add = Some(v),
                    "--deps-link" => a.deps_link = Some(v),
                    "--job-hooks" => a.job_hooks = Some(v),
                    "--hook-add" => a.hook_add = Some(v),
                    "--hook-plan" => a.hook_plan = Some(v),
                    "--hook-enable" => a.hook_enable = Some(v),
                    "--hook-run" => a.hook_run = Some(v),
                    "--media-rotation" => a.media_rotation = Some(v),
                    "--media-add" => a.media_add = Some(v),
                    "--media-next" => a.media_next = Some(v),
                    "--media-transition" => a.media_transition = Some(v),
                    "--encryption-audit" => a.encryption_audit = Some(v),
                    "--audit-add" => a.audit_add = Some(v),
                    "--audit-as-of" => a.audit_as_of = Some(v),
                    "--restore-tags" => a.restore_tags = Some(v),
                    "--tags-add" => a.tags_add = Some(v),
                    "--tags-as-of" => a.tags_as_of = Some(v),
                    "--tags-pin" => a.tags_pin = Some(v),
                    "--tags-unpin" => a.tags_unpin = Some(v),
                    "--job-priority" => a.job_priority = Some(v),
                    "--priority-add" => a.priority_add = Some(v),
                    "--priority-as-of" => a.priority_as_of = Some(v),
                    "--job-health" => a.job_health = Some(v),
                    "--health-add" => a.health_add = Some(v),
                    "--health-as-of" => a.health_as_of = Some(v),
                    "--restore-compare" => a.restore_compare = Some(v),
                    "--compare-add" => a.compare_add = Some(v),
                    "--notification-rules" => a.notification_rules = Some(v),
                    "--notification-add" => a.notification_add = Some(v),
                    "--catalog-search" => a.catalog_search = Some(v),
                    "--catalog-add" => a.catalog_add = Some(v),
                    "--catalog-search-all" => a.catalog_search_all = Some(v),
                    "--partials" => a.partials = Some(v),
                    "--catalog-check" => a.catalog_check = Some(v),
                    "--discard-partials" => a.discard_partials = Some(v),
                    "--envelope-seal" => a.envelope_seal = Some(v),
                    "--envelope-seal-snapshot" => a.envelope_seal_snapshot = Some(v),
                    "--envelope-open" => a.envelope_open = Some(v),
                    "--envelope-open-snapshot" => a.envelope_open_snapshot = Some(v),
                    "--envelope-inspect" => a.envelope_inspect = Some(v),
                    "--envelope-verify" => a.envelope_verify = Some(v),
                    "--envelope-rotate-password" => a.envelope_rotate_password = Some(v),
                    "--envelope-recovery-add" => a.envelope_recovery_add = Some(v),
                    "--envelope-recovery-remove" => a.envelope_recovery_remove = Some(v),
                    "--envelope-reseal" => a.envelope_reseal = Some(v),
                    "--envelope-migrate" => a.envelope_migrate = Some(v),
                    "--envelope-out" => a.envelope_out = Some(v),
                    "--envelope-label" => a.envelope_label = Some(v),
                    "--password-env" => a.password_env = Some(v),
                    "--password-file" => a.password_file = Some(v),
                    "--new-password-env" => a.new_password_env = Some(v),
                    "--new-password-file" => a.new_password_file = Some(v),
                    "--recovery-key-env" => a.recovery_key_env = Some(v),
                    "--recovery-key-file" => a.recovery_key_file = Some(v),
                    "--recovery-shares-split" => a.recovery_shares_split = Some(v),
                    "--recovery-shares-combine" => a.recovery_shares_combine = Some(v),
                    "--recovery-share-inspect" => a.recovery_share_inspect = Some(v),
                    "--catalog-limit" => {
                        a.catalog_limit = Some(parse_canonical_u64(&v).ok_or_else(|| {
                            BackupError::Invalid(format!(
                                "--catalog-limit needs a count, got {v:?}"
                            ))
                        })?)
                    }
                    "--min-age-secs" => {
                        a.min_age_secs = Some(parse_canonical_u64(&v).ok_or_else(|| {
                            BackupError::Invalid(format!(
                                "--min-age-secs needs a second count, got {v:?}"
                            ))
                        })?)
                    }
                    "--window-bytes" => {
                        a.window_bytes = Some(parse_canonical_u64(&v).ok_or_else(|| {
                            BackupError::Invalid(format!(
                                "--window-bytes needs a byte count, got {v:?}"
                            ))
                        })?)
                    }
                    _ => a.tz = Some(v),
                }
            }
            "--service-interval-secs" => {
                let v = it.next().ok_or_else(|| {
                    BackupError::Invalid("--service-interval-secs needs a positive integer".into())
                })?;
                a.service_interval_secs = Some(parse_canonical_u64(&v).ok_or_else(|| {
                    BackupError::Invalid(format!(
                        "--service-interval-secs needs a positive integer, got {v:?}"
                    ))
                })?);
            }
            "--theme" => {
                let v = it
                    .next()
                    .ok_or_else(|| BackupError::Invalid("--theme needs light|dark|glass".into()))?;
                a.theme = Some(
                    parse_theme(&v)
                        .ok_or_else(|| BackupError::Invalid(format!("unknown theme {v:?}")))?,
                );
            }
            "--render" => {
                a.render =
                    Some(it.next().ok_or_else(|| {
                        BackupError::Invalid("--render needs a .png path".into())
                    })?);
            }
            other if other.starts_with("--theme=") => {
                let v = &other["--theme=".len()..];
                a.theme = Some(
                    parse_theme(v)
                        .ok_or_else(|| BackupError::Invalid(format!("unknown theme {v:?}")))?,
                );
            }
            other if other.starts_with("--locale=") => {
                let v = &other["--locale=".len()..];
                a.locale = Some(
                    crate::i18n::parse_locale_tag(v)
                        .map(|l| l.tag())
                        .ok_or_else(|| {
                            BackupError::Invalid(format!(
                                "unsupported locale {v:?} (shipped catalogs: en, es, fr, de)"
                            ))
                        })?,
                );
            }
            other if other.starts_with("--render=") => {
                a.render = Some(other["--render=".len()..].to_string());
            }
            other => {
                return invalid(format!("unknown argument {other:?} (try --help)"));
            }
        }
    }
    // Drill flags are one command, not decorations: plan and
    // record together is ambiguous, measurement flags without
    // --drill-record would be silently ignored, and a policy
    // file without either drill command does nothing. Refuse
    // instead of guessing which the caller meant.
    if a.drill_plan.is_some() && a.drill_record.is_some() {
        return invalid("--drill-plan and --drill-record cannot be combined");
    }
    if a.drill_record.is_none()
        && (a.drill_restored_files.is_some()
            || a.drill_restored_bytes.is_some()
            || a.drill_mismatches.is_some()
            || a.drill_sample_checked.is_some()
            || a.drill_sample_failed.is_some()
            || a.drill_duration_secs.is_some()
            || a.drill_finished.is_some())
    {
        return invalid("drill measurement flags need --drill-record");
    }
    if a.drill_plan.is_none() && a.drill_record.is_none() && a.drill_policy.is_some() {
        return invalid("--drill-policy needs --drill-plan or --drill-record");
    }
    // Daemon loop flags are one command, not decorations.
    if a.daemon_once.is_some() && a.daemon_loop.is_some() {
        return invalid("--daemon-once and --daemon-loop cannot be combined");
    }
    if a.daemon_loop.is_none()
        && (a.daemon_ticks.is_some()
            || a.daemon_interval_secs.is_some()
            || a.daemon_stop_file.is_some())
    {
        return invalid(
            "--daemon-ticks/--daemon-interval-secs/--daemon-stop-file need --daemon-loop",
        );
    }
    if a.daemon_loop.is_some() && a.daemon_ticks.is_none() && a.daemon_stop_file.is_none() {
        return invalid(
            "--daemon-loop needs --daemon-ticks <n> or --daemon-stop-file <path> so it cannot run forever by accident",
        );
    }
    if a.daemon_ticks == Some(0) {
        return invalid("--daemon-ticks must be at least 1");
    }
    if let Some(secs) = a.daemon_interval_secs {
        if !(1..=86_400).contains(&secs) {
            return invalid("--daemon-interval-secs must be 1..=86400");
        }
    }
    if a.service_plan.is_some() && (a.service_exe.is_none() || a.service_jobs.is_none()) {
        return invalid("--service-plan needs --service-exe <path> and --service-jobs <path>");
    }
    if a.service_plan.is_none()
        && (a.service_exe.is_some()
            || a.service_jobs.is_some()
            || a.service_interval_secs.is_some())
    {
        return invalid("--service-exe/--service-jobs/--service-interval-secs need --service-plan");
    }
    if let Some(kind) = &a.service_plan {
        crate::service::ServiceKind::parse(kind)?;
    }
    let tz_cmds = [
        a.tz_next.is_some(),
        a.tz_due.is_some(),
        a.daemon_zone_plan.is_some(),
        a.daemon_zone_once.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if tz_cmds > 1 {
        return invalid(
            "--tz-next/--tz-due/--daemon-zone-plan/--daemon-zone-once cannot be combined",
        );
    }
    if (tz_cmds == 1) != a.tz.is_some() {
        return invalid(
            "--tz-next <schedule> / --tz-due <jobs-file> / --daemon-zone-plan <jobs-file> / --daemon-zone-once <jobs-file> and --tz <zone> go together",
        );
    }
    if a.target_health.is_none() && (a.target_record.is_some() || a.target_check.is_some()) {
        return invalid("--target-record/--target-check need --target-health <dir>");
    }
    if a.target_record.is_some() && a.target_check.is_some() {
        return invalid("--target-record and --target-check cannot be combined");
    }
    if a.job_templates.is_none()
        && (a.template_clone.is_some()
            || a.template_instantiate.is_some()
            || a.template_instantiate_apply.is_some())
    {
        return invalid(
            "--template-clone/--template-instantiate/--template-instantiate-apply need --job-templates <dir>",
        );
    }
    let template_actions = [
        a.template_clone.is_some(),
        a.template_instantiate.is_some(),
        a.template_instantiate_apply.is_some(),
    ]
    .into_iter()
    .filter(|given| *given)
    .count();
    if template_actions > 1 {
        return invalid(
            "--template-clone, --template-instantiate and --template-instantiate-apply cannot be combined",
        );
    }
    if a.template_instantiate_apply.is_some() && a.jobs.is_none() {
        return invalid(
            "--template-instantiate-apply needs --jobs <path> (the jobs file to create the job in)",
        );
    }
    if let Some(spec) = &a.template_clone {
        crate::job_templates::JobTemplate::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(spec) = &a.template_instantiate {
        if spec.split_once('=').is_none() {
            return invalid("--template-instantiate wants <template>=<new job name>");
        }
    }
    if let Some(spec) = &a.template_instantiate_apply {
        if spec.split_once('=').is_none() {
            return invalid("--template-instantiate-apply wants <template>=<new job name>");
        }
    }
    if a.backup_set.is_none()
        && (a.set_add.is_some()
            || a.set_export.is_some()
            || a.set_import.is_some()
            || a.set_strategy.is_some()
            || a.set_apply.is_some()
            || a.set_confirm)
    {
        return invalid(
            "--set-add/--set-export/--set-import/--set-strategy/--set-apply/--set-confirm need --backup-set <dir>",
        );
    }
    let set_actions = [
        a.set_add.is_some(),
        a.set_export.is_some(),
        a.set_import.is_some(),
        a.set_apply.is_some(),
    ]
    .into_iter()
    .filter(|given| *given)
    .count();
    if set_actions > 1 {
        return invalid("--set-add, --set-export, --set-import and --set-apply cannot be combined");
    }
    if a.set_apply.is_some() && a.jobs.is_none() {
        return invalid("--set-apply needs --jobs <path> (the jobs file to create the jobs in)");
    }
    if a.set_confirm && a.set_import.is_none() {
        return invalid("--set-confirm needs --set-import <json>");
    }
    if let Some(spec) = &a.set_add {
        crate::backup_set::BackupSet::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(json) = &a.set_import {
        crate::backup_set::BackupSet::import_json(json).map_err(BackupError::Invalid)?;
    }
    if let Some(strategy) = &a.set_strategy {
        crate::backup_set::ConflictStrategy::parse(strategy).map_err(BackupError::Invalid)?;
    }

    if a.restore_remap.is_none() && (a.remap_add.is_some() || a.remap_plan.is_some()) {
        return invalid("--remap-add/--remap-plan need --restore-remap <dir>");
    }
    if a.remap_add.is_some() && a.remap_plan.is_some() {
        return invalid("--remap-add and --remap-plan cannot be combined");
    }
    if let Some(spec) = &a.remap_add {
        let parts: Vec<&str> = spec.splitn(4, '|').collect();
        if parts.len() != 4 {
            return invalid("--remap-add wants name|snapshot|rules|files");
        }
        crate::restore_remap::RestoreRemapPlan::parse_spec(parts[0], parts[1], parts[2], parts[3])
            .map_err(BackupError::Invalid)?;
    }
    if a.job_deps.is_none() && (a.deps_add.is_some() || a.deps_link.is_some() || a.deps_order) {
        return invalid("--deps-add/--deps-link/--deps-order need --job-deps <dir>");
    }
    if let Some(spec) = &a.deps_add {
        crate::job_deps::JobNode::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(link) = &a.deps_link {
        let Some((job, dependency)) = link.split_once('=') else {
            return invalid("--deps-link wants <job>=<dependency>");
        };
        if job.trim().is_empty() || dependency.trim().is_empty() {
            return invalid("--deps-link wants <job>=<dependency>");
        }
    }
    if a.job_hooks.is_none()
        && (a.hook_add.is_some()
            || a.hook_plan.is_some()
            || a.hook_enable.is_some()
            || a.hook_run.is_some())
    {
        return invalid("--hook-add/--hook-plan/--hook-enable/--hook-run need --job-hooks <dir>");
    }
    if let Some(phase) = &a.hook_run {
        crate::hooks::HookPhase::parse(phase).map_err(BackupError::Invalid)?;
    }
    if let Some(spec) = &a.hook_add {
        crate::hooks::Hook::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(phase) = &a.hook_plan {
        crate::hooks::HookPhase::parse(phase).map_err(BackupError::Invalid)?;
    }
    if let Some(enable) = &a.hook_enable {
        let Some((id, flag)) = enable.split_once('=') else {
            return invalid("--hook-enable wants <hook-id>=yes|no");
        };
        if id.trim().is_empty() || !matches!(flag.trim(), "yes" | "no") {
            return invalid("--hook-enable wants <hook-id>=yes|no");
        }
    }
    if a.media_rotation.is_none()
        && (a.media_add.is_some() || a.media_next.is_some() || a.media_transition.is_some())
    {
        return invalid("--media-add/--media-next/--media-transition need --media-rotation <dir>");
    }
    if let Some(spec) = &a.media_add {
        crate::media_rotation::MediaItem::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(day) = &a.media_next {
        parse_canonical_u64(day).ok_or_else(|| {
            BackupError::Invalid(format!("--media-next wants a day number, got {day:?}"))
        })?;
    }
    if let Some(transition) = &a.media_transition {
        let Some((id, state)) = transition.split_once('=') else {
            return invalid("--media-transition wants <media-id>=<state>");
        };
        if id.trim().is_empty() {
            return invalid("--media-transition wants <media-id>=<state>");
        }
        crate::media_rotation::MediaState::parse(state).map_err(BackupError::Invalid)?;
    }
    if a.encryption_audit.is_none() && (a.audit_add.is_some() || a.audit_as_of.is_some()) {
        return invalid("--audit-add/--audit-as-of need --encryption-audit <dir>");
    }
    if let Some(spec) = &a.audit_add {
        crate::encryption_audit::AuditEntry::parse_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(day) = &a.audit_as_of {
        parse_canonical_u64(day).ok_or_else(|| {
            BackupError::Invalid(format!("--audit-as-of wants a day number, got {day:?}"))
        })?;
    }
    if a.restore_tags.is_none()
        && (a.tags_add.is_some()
            || a.tags_as_of.is_some()
            || a.tags_pin.is_some()
            || a.tags_unpin.is_some())
    {
        return invalid(
            "--tags-add/--tags-as-of/--tags-pin/--tags-unpin need --restore-tags <dir>",
        );
    }
    if a.tags_pin.is_some() && a.tags_unpin.is_some() {
        return invalid("--tags-pin and --tags-unpin cannot combine; one step at a time");
    }
    if (a.tags_pin.is_some() || a.tags_unpin.is_some()) && a.tags_add.is_some() {
        return invalid("--tags-pin/--tags-unpin cannot combine with --tags-add");
    }
    for id in [&a.tags_pin, &a.tags_unpin].into_iter().flatten() {
        if id.is_empty()
            || id.chars().any(|c| c.is_control() || c.is_whitespace())
            || id.contains('/')
            || id.contains('\\')
        {
            return invalid(format!(
                "--tags-pin/--tags-unpin want a plain snapshot id, got {id:?}"
            ));
        }
    }
    if let Some(day) = &a.tags_as_of {
        parse_canonical_u64(day).ok_or_else(|| {
            BackupError::Invalid(format!("--tags-as-of wants a day number, got {day:?}"))
        })?;
    }
    if a.job_priority.is_none() && (a.priority_add.is_some() || a.priority_as_of.is_some()) {
        return invalid("--priority-add/--priority-as-of need --job-priority <dir>");
    }
    if let Some(day) = &a.priority_as_of {
        parse_canonical_u64(day).ok_or_else(|| {
            BackupError::Invalid(format!("--priority-as-of wants a day number, got {day:?}"))
        })?;
    }
    if a.job_health.is_none() && (a.health_add.is_some() || a.health_as_of.is_some()) {
        return invalid("--health-add/--health-as-of need --job-health <dir>");
    }
    if a.restore_compare.is_none() && a.compare_add.is_some() {
        return invalid("--compare-add needs --restore-compare <dir>");
    }
    if a.notification_rules.is_none() && a.notification_add.is_some() {
        return invalid("--notification-add needs --notification-rules <dir>");
    }
    if a.catalog_search.is_none() && a.catalog_add.is_some() {
        return invalid("--catalog-add needs --catalog-search <dir>");
    }
    if a.catalog_refresh && a.catalog_search.is_none() {
        return invalid("--catalog-refresh needs --catalog-search <job-dir>");
    }
    if a.catalog_limit.is_some() && a.catalog_search_all.is_none() {
        return invalid("--catalog-limit needs --catalog-search-all <pattern>");
    }
    if a.catalog_search_all.is_some()
        && (a.catalog_search.is_some() || a.catalog_add.is_some() || a.catalog_refresh)
    {
        return invalid(
            "--catalog-search-all cannot be combined with --catalog-search/--catalog-add/--catalog-refresh",
        );
    }
    if a.min_age_secs.is_some() && a.discard_partials.is_none() {
        return invalid("--min-age-secs needs --discard-partials <job-dir>");
    }
    {
        let modes = [
            a.partials.is_some(),
            a.catalog_check.is_some(),
            a.discard_partials.is_some(),
        ]
        .iter()
        .filter(|on| **on)
        .count();
        if modes > 1 {
            return invalid(
                "--partials, --catalog-check and --discard-partials cannot be combined; run one at a time",
            );
        }
    }
    if a.catalog_refresh && a.catalog_add.is_some() {
        return invalid(
            "--catalog-refresh and --catalog-add cannot be combined; record first, then refresh",
        );
    }
    if let Some(day) = &a.health_as_of {
        parse_canonical_u64(day).ok_or_else(|| {
            BackupError::Invalid(format!("--health-as-of wants a day number, got {day:?}"))
        })?;
    }
    if let Some(spec) = &a.target_record {
        crate::target_health::parse_target_spec(spec).map_err(BackupError::Invalid)?;
    }
    if let Some(zone) = &a.tz {
        crate::service::TimeZone::parse(zone)?;
    }
    if a.verify_schedule.is_some() && a.verify_record.is_some() {
        return invalid("--verify-schedule and --verify-record cannot be combined");
    }
    if a.verify_set.is_some() && a.verify_schedule.is_none() {
        return invalid("--verify-set needs --verify-schedule <job-id>");
    }
    if (a.verify_snapshot.is_some() || a.verify_tier.is_some()) && a.verify_record.is_none() {
        return invalid("--verify-snapshot/--verify-tier need --verify-record <job-id>");
    }
    if let Some(schedule) = &a.verify_set {
        crate::verify_schedule::VerifySchedule::parse(schedule).map_err(BackupError::Invalid)?;
    }
    if let Some(tier) = &a.verify_tier {
        crate::verify_schedule::VerifyTier::parse(tier).map_err(BackupError::Invalid)?;
    }
    if a.recovery_kit.is_none()
        && (a.kit_fingerprint.is_some() || a.kit_escrow.is_some() || a.kit_record)
    {
        return invalid("--kit-fingerprint/--kit-escrow/--kit-record need --recovery-kit <job-id>");
    }
    if a.recovery_kit.is_some() && a.kit_fingerprint.is_none() {
        return invalid("--recovery-kit needs --kit-fingerprint <hex groups>");
    }
    if let Some(fingerprint) = &a.kit_fingerprint {
        crate::recovery_kit::validate_fingerprint(fingerprint).map_err(BackupError::Invalid)?;
    }
    if let Some(escrow) = &a.kit_escrow {
        crate::recovery_kit::EscrowChoice::parse(escrow).map_err(BackupError::Invalid)?;
    }
    if a.transfer_window.is_none()
        && (a.window_spec.is_some()
            || a.window_at.is_some()
            || a.window_metered
            || a.window_battery
            || a.window_bytes.is_some()
            || a.window_record)
    {
        return invalid(
            "--window-spec/--window-at/--window-metered/--window-battery/--window-bytes/--window-record need --transfer-window <job-id>",
        );
    }
    if a.window_record && a.window_spec.is_none() {
        return invalid("--window-record needs --window-spec <spec>");
    }
    if let (Some(job_id), Some(spec)) = (&a.transfer_window, &a.window_spec) {
        crate::transfer_window::TransferWindow::parse_spec(job_id, spec, 0)
            .map_err(BackupError::Invalid)?;
    }
    if let Some(at) = &a.window_at {
        crate::transfer_window::parse_clock(at).map_err(BackupError::Invalid)?;
    }
    let shared_cmds = [
        a.shared_store_plan.is_some(),
        a.shared_store_execute.is_some(),
        a.shared_gc_plan.is_some(),
        a.shared_gc_execute.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if shared_cmds > 1 {
        return invalid("shared-store plan/execute and shared-gc plan/execute cannot be combined");
    }
    if (a.shared_store_plan.is_some() || a.shared_store_execute.is_some())
        && a.shared_jobs.len() < 2
    {
        return invalid("shared store needs at least two --shared-job <id> flags");
    }
    if (a.shared_gc_plan.is_some() || a.shared_gc_execute.is_some()) && a.shared_jobs.is_empty() {
        return invalid(
            "shared-store GC needs at least one --shared-job <id> flag (every marker-named job)",
        );
    }
    if shared_cmds == 0 {
        if !a.shared_jobs.is_empty() || a.shared_retire {
            return invalid(
                "--shared-job/--shared-retire need a shared-store or shared-gc command",
            );
        }
    }
    if a.shared_retire && a.shared_store_execute.is_none() {
        return invalid("--shared-retire needs --shared-store-execute");
    }

    // Encrypted-export commands (Leap-49): one command, its
    // companion flags only, credentials by env-var name or
    // file (never argv values).
    let envelope_cmds = [
        a.envelope_seal.is_some(),
        a.envelope_seal_snapshot.is_some(),
        a.envelope_open.is_some(),
        a.envelope_open_snapshot.is_some(),
        a.envelope_inspect.is_some(),
        a.envelope_verify.is_some(),
        a.envelope_rotate_password.is_some(),
        a.envelope_recovery_add.is_some(),
        a.envelope_recovery_remove.is_some(),
        a.envelope_reseal.is_some(),
        a.envelope_migrate.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    let any_credential_source = a.password_env.is_some()
        || a.password_file.is_some()
        || a.new_password_env.is_some()
        || a.new_password_file.is_some()
        || a.recovery_key_env.is_some()
        || a.recovery_key_file.is_some();
    let shares_cmds = [
        a.recovery_shares_split.is_some(),
        a.recovery_shares_combine.is_some(),
        a.recovery_share_inspect.is_some(),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    if envelope_cmds == 0
        && shares_cmds == 0
        && (a.envelope_out.is_some()
            || a.envelope_label.is_some()
            || a.envelope_recovery
            || a.envelope_keep_recovery
            || any_credential_source)
    {
        return invalid(
            "--envelope-out/--envelope-label/--envelope-recovery/--envelope-keep-recovery and credential source flags need an --envelope-* command",
        );
    }
    if envelope_cmds > 1 {
        return invalid(
            "envelope commands cannot be combined; run one --envelope-* command at a time",
        );
    }
    if envelope_cmds == 1 {
        for (env_flag, file_flag, what) in [
            (&a.password_env, &a.password_file, "password"),
            (&a.new_password_env, &a.new_password_file, "new password"),
            (&a.recovery_key_env, &a.recovery_key_file, "recovery key"),
        ] {
            if env_flag.is_some() && file_flag.is_some() {
                return invalid(format!(
                    "give the {what} by environment variable or by file, not both"
                ));
            }
            if let Some(name) = env_flag {
                let valid = !name.is_empty()
                    && name.len() <= 128
                    && name
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !valid {
                    return invalid(format!(
                        "{what} environment variable name {name:?} is not a plain variable name"
                    ));
                }
            }
        }
        let has_password = a.password_env.is_some() || a.password_file.is_some();
        let has_new_password = a.new_password_env.is_some() || a.new_password_file.is_some();
        let has_recovery_key = a.recovery_key_env.is_some() || a.recovery_key_file.is_some();
        let needs_out = a.envelope_seal.is_some()
            || a.envelope_seal_snapshot.is_some()
            || a.envelope_open.is_some();
        if needs_out && a.envelope_out.is_none() {
            return invalid(
                "--envelope-seal/--envelope-seal-snapshot/--envelope-open need --envelope-out <path>",
            );
        }
        if a.envelope_out.is_some() && !needs_out && a.envelope_migrate.is_none() {
            return invalid(
                "--envelope-out is only for --envelope-seal/--envelope-seal-snapshot/--envelope-open/--envelope-migrate",
            );
        }
        if a.envelope_label.is_some()
            && a.envelope_seal.is_none()
            && a.envelope_seal_snapshot.is_none()
            && a.envelope_migrate.is_none()
        {
            return invalid(
                "--envelope-label is only for --envelope-seal/--envelope-seal-snapshot/--envelope-migrate",
            );
        }
        if a.envelope_recovery
            && a.envelope_seal.is_none()
            && a.envelope_seal_snapshot.is_none()
            && a.envelope_reseal.is_none()
            && a.envelope_migrate.is_none()
        {
            return invalid(
                "--envelope-recovery is only for --envelope-seal/--envelope-seal-snapshot/--envelope-reseal/--envelope-migrate",
            );
        }
        if a.envelope_keep_recovery && a.envelope_reseal.is_none() {
            return invalid("--envelope-keep-recovery needs --envelope-reseal <path>");
        }
        if a.envelope_keep_recovery && a.envelope_recovery {
            return invalid(
                "--envelope-keep-recovery and --envelope-recovery cannot be combined; keep the printed key or generate a new one",
            );
        }
        if has_new_password
            && a.envelope_rotate_password.is_none()
            && a.envelope_reseal.is_none()
            && a.envelope_migrate.is_none()
        {
            return invalid(
                "--new-password-env/--new-password-file need --envelope-rotate-password, --envelope-reseal or --envelope-migrate",
            );
        }
        if has_recovery_key
            && a.envelope_open.is_none()
            && a.envelope_open_snapshot.is_none()
            && a.envelope_verify.is_none()
            && a.envelope_reseal.is_none()
        {
            return invalid(
                "--recovery-key-env/--recovery-key-file need --envelope-open, --envelope-open-snapshot, --envelope-verify or --envelope-reseal",
            );
        }
        if a.envelope_inspect.is_some() && any_credential_source {
            return invalid(
                "--envelope-inspect reads the header only and takes no credential; use --envelope-verify to check one",
            );
        }
        if (a.envelope_seal.is_some()
            || a.envelope_seal_snapshot.is_some()
            || a.envelope_recovery_add.is_some()
            || a.envelope_recovery_remove.is_some()
            || a.envelope_rotate_password.is_some()
            || a.envelope_migrate.is_some())
            && !has_password
        {
            return invalid(
                "this envelope command needs --password-env <VAR> or --password-file <path> (credentials are never taken from the command line)",
            );
        }
        if (a.envelope_open.is_some()
            || a.envelope_open_snapshot.is_some()
            || a.envelope_verify.is_some())
            && !has_password
            && !has_recovery_key
        {
            return invalid(
                "this envelope command needs a password or recovery key source (--password-env/--password-file or --recovery-key-env/--recovery-key-file)",
            );
        }
        if a.envelope_reseal.is_some() && !has_password && !has_recovery_key {
            return invalid(
                "--envelope-reseal needs the old credential source (--password-env/--password-file or --recovery-key-env/--recovery-key-file)",
            );
        }
        if a.envelope_keep_recovery && !has_password {
            return invalid(
                "--envelope-keep-recovery reseals under the password and keeps the recovery key; give --password-env/--password-file plus the recovery key source",
            );
        }
        if (a.envelope_rotate_password.is_some() || a.envelope_reseal.is_some())
            && !has_new_password
        {
            return invalid(
                "--envelope-rotate-password/--envelope-reseal need --new-password-env <VAR> or --new-password-file <path>",
            );
        }
        if a.envelope_open_snapshot.is_some() && a.destination.is_none() {
            return invalid("--envelope-open-snapshot needs --destination <dir>");
        }
        if (!a.trusted_keys.is_empty()
            || !a.trusted_key_files.is_empty()
            || a.require_signed
            || a.require_trusted)
            && a.envelope_open_snapshot.is_none()
            && a.inspect_bundle.is_none()
            && a.import_bundle.is_none()
            && a.verify_signatures.is_none()
        {
            return invalid(
                "--trusted-key/--trusted-key-file/--require-signed/--require-trusted need a bundle or signature command",
            );
        }
    }
    // Recovery split shares (Leap-34 completion): one shares
    // command, never combined with an envelope command; the
    // key to split comes only from the recovery-key env/file
    // source, combine/inspect take no credential at all.
    if shares_cmds > 1 {
        return invalid("recovery share commands cannot be combined; run one at a time");
    }
    if shares_cmds == 1 && envelope_cmds == 1 {
        return invalid("recovery share commands cannot combine with an --envelope-* command");
    }
    if shares_cmds == 1 {
        if a.password_env.is_some()
            || a.password_file.is_some()
            || a.new_password_env.is_some()
            || a.new_password_file.is_some()
            || a.envelope_out.is_some()
            || a.envelope_label.is_some()
            || a.envelope_recovery
            || a.envelope_keep_recovery
        {
            return invalid("recovery share commands take no password or envelope companion flags");
        }
        if a.recovery_key_env.is_some() && a.recovery_key_file.is_some() {
            return invalid("give the recovery key by environment variable or by file, not both");
        }
        if a.recovery_shares_split.is_some()
            && a.recovery_key_env.is_none()
            && a.recovery_key_file.is_none()
        {
            return invalid(
                "--recovery-shares-split needs --recovery-key-env <VAR> or --recovery-key-file <path> (credentials are never taken from the command line)",
            );
        }
        if a.recovery_shares_split.is_none()
            && (a.recovery_key_env.is_some() || a.recovery_key_file.is_some())
        {
            return invalid(
                "--recovery-key-env/--recovery-key-file are only for --recovery-shares-split here; combine/inspect read shares from their file",
            );
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Backup - local snapshot backup on the Crabby UI engine

Usage: crabby-backup [--theme light|dark|glass] [--render out.png] [--once]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_BACKUP_THEME works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_BACKUP_RENDER works too;
                   CRABBY_BACKUP_RENDER_STATE=health|restore-plan|
                   restore-empty|verified|restored|
                   restore-conflict|jobs-error|editor-new|
                   editor-edit|editor-error|backup-progress|
                   bundle|rotate|timeline|verify-schedule|recovery-kit|transfer-window|zone-tick|target-health|job-templates|backup-sets|restore-remap|job-deps|job-hooks|media-rotation|encryption-audit|restore-tags|job-priority|job-health|restore-compare|notification-rules|catalog-search picks the state)
  --once           Print the demo job list to stdout and exit
  --locale <tag>   UI locale, strict: en, es, fr or de catalogs
                   (fr-FR / de_DE.UTF-8 forms accepted; anything
                   else is an error, never a silent fallback).
                   Beats $CRABBY_BACKUP_LOCALE / $CRABBY_LOCALE /
                   $LANG, which fall back leniently
  --version        Print version and exit
  --daemon-once <jobs-file>
                   Run every due job from the jobs file once and
                   exit (for OS scheduler / shell service ticks;
                   retention is never run implicitly)
  --orchestration-plan <jobs-file>
                   Print the wave plan for jobs due now
                   (dependencies, exclusive groups, budgets,
                   deferrals with reasons) and exit; runs
                   nothing. Jobs-file keys: priority, depends,
                   exclusive-group, cpu-units, io-units,
                   est-bytes, est-secs
  --daemon-orchestrated
                   With --daemon-once/--daemon-loop: execute
                   the wave plan (dependencies first, wave
                   jobs in parallel) instead of jobs-file
                   order. Budgets: --orch-parallel/--orch-cpu/
                   --orch-io (2/4/2), --orch-byte-budget,
                   --orch-window-secs defer with reasons;
                   --orch-run-dependents runs dependents of
                   failed jobs (default: deferred)
  --skip-missed    With --daemon-once/--daemon-loop: overdue
                   jobs wait for their next occurrence instead
                   of catching up
  --daemon-loop <jobs-file> --daemon-ticks <n>
  --daemon-loop <jobs-file> --daemon-stop-file <path>
                   Tick in-process, reloading the jobs file
                   each tick (default every 60s;
                   --daemon-interval-secs <1-86400>), until the
                   tick bound or the stop file appears. A
                   failing job backs off exponentially (5m
                   doubling to 6h, persisted). Not an installed
                   service: a host starts and stops it. On Unix
                   SIGINT/SIGTERM also stop it gracefully between
                   ticks (a running backup finishes its job)
  --service-plan <systemd|launchd|windows>
                   --service-exe <path> --service-jobs <path>
                   [--service-interval-secs <n>]
                   Print the OS service install plan (unit /
                   plist / task XML + install and uninstall
                   steps) and exit. Plan only: nothing is
                   written, installed, or run
  --tz-next <schedule> --tz <zone>
                   Print the next run of a schedule template
                   (daily HH:MM, weekly <0-6> HH:MM, monthly
                   <1-31> HH:MM) read as local wall-clock in a
                   zone (utc, +05:30, us:-05:00, eu:+01:00),
                   with US/EU DST gap/overlap handling
  --tz-due <jobs-file> --tz <zone>
                   Print each job's due assessment (state,
                   missed count, next run) with its schedule
                   read as local wall-clock in the stated
                   zone, from real history. Runs nothing
                   (see --daemon-zone-once to run a tick)
  --daemon-zone-plan <jobs-file> --tz <zone>
                   Print the stated-zone daemon tick plan:
                   exact jobs that would run, skipped and
                   backed off, with local next runs. DST
                   gap shifts forward, overlap takes the
                   earlier occurrence. Runs nothing
  --daemon-zone-once <jobs-file> --tz <zone>
                   Run one stated-zone daemon tick: due
                   jobs back up (per-job lock + failure
                   backoff, as --daemon-once), schedules
                   read as local wall-clock in the stated
                   zone. --skip-missed applies. Retention
                   is never run implicitly
  --target-health <dir> [--target-record <spec>]
                   [--target-check <id>]
                   List recorded backup targets with
                   stale/capacity/reachability warnings.
                   Spec: id|label|kind|location|capacity|
                   used|last-success|stale-days (kind
                   local|removable|network, - = unknown).
                   --target-check probes a local/removable
                   path (metadata only, writes nothing)
                   and records the verdict; network
                   targets refuse (no probe backend,
                   nothing is contacted)
  --job-templates <dir> [--template-clone <spec>]
                   [--template-instantiate <template>=<job>]
                   List recorded job templates (Leap-37).
                   Spec: name|source,source|destination|
                   schedule|retention|exclusions.
                   --template-clone records the template;
                   --template-instantiate prints the exact
                   instantiate plan only;
                   --template-instantiate-apply
                   <template>=<job> --jobs <path> creates
                   the real job (disabled) in the jobs
                   file: strict schedule/retention/path
                   labels, duplicates refuse, no backup
                   runs
  --backup-set <dir> [--set-add <spec>]
                   [--set-export <name>]
                   [--set-import <json>]
                   [--set-strategy refuse|skip|rename]
                   [--set-confirm]
                   List recorded backup sets (Leap-38).
                   Spec: set name;job|source,source|
                   destination|schedule|retention|
                   exclusions[;job...]. --set-add records
                   the set; --set-export prints portable
                   JSON (secrets excluded); --set-import
                   validates strictly (secret/unknown
                   fields refuse the whole import) and
                   prints the conflict plan, recording
                   only with --set-confirm;
                   --set-apply <name> --jobs <path>
                   materializes a recorded set into real
                   (disabled) jobs, all-or-nothing under
                   --set-strategy. No backup runs
  --restore-remap <dir> [--remap-add <spec>]
                   [--remap-plan <name>]
                   List recorded alternate-location
                   restore plans (Leap-39). Spec:
                   name|snapshot|from>to:conflict;...
                   |path:bytes;... (conflict skip|
                   rename|overwrite-plan). --remap-add
                   records the plan; --remap-plan prints
                   mapped/unmapped files and collisions.
                   Plan only: nothing is restored, copied
                   or overwritten and the alternate
                   location is not probed
  --job-deps <dir> [--deps-add <spec>]
                   [--deps-link <job>=<dependency>]
                   [--deps-order]
                   Dependency order plan (Leap-39).
                   Spec: name:dep,dep:group:minutes:
                   enabled. --deps-add records a job
                   node; --deps-link records one edge
                   (cycles refuse, graph unchanged);
                   prints waves, exclusive groups,
                   critical path and blocked jobs.
                   Plan only: nothing is scheduled or
                   run and the daemon does not enforce
                   these dependencies yet
  --job-hooks <dir> [--hook-add <spec>]
                   [--hook-plan pre|post|on-failure]
                   [--hook-enable <hook-id>=yes|no]
                   [--hook-run pre|post|on-failure]
                   Recorded job hooks (Leap-40). Spec:
                   id|phase|program|timeout|abort|
                   continue|enabled|env-names (names
                   only, values refuse; shell
                   metacharacters refuse). --hook-add
                   records one hook; --hook-plan prints
                   the exact run-order plan; --hook-run
                   executes that phase's enabled hooks
                   (no shell, absolute program path,
                   env-name allowlist, timeout kill,
                   abort/continue policy; nonzero exit
                   if any hook fails). The daemon does
                   not run hooks automatically yet
  --media-rotation <dir> [--media-add <spec>]
                   [--media-next <day>]
                   [--media-transition <id>=<state>]
                   Recorded media pool (Leap-40). Spec:
                   id|label|tape|disk|usb|capacity-gb|
                   available|in-use|offsite|retired|
                   last-used-day|writes. --media-add
                   records one item; --media-next prints
                   the next-media plan (oldest available
                   first, offsite-due warnings). Recorded
                   facts only: no drive is probed and
                   nothing is mounted or ejected
  --encryption-audit <dir> [--audit-add <spec>]
                   [--audit-as-of <day>]
                   Recorded encryption posture audit
                   (Leap-41). Spec: job|algorithm|
                   key-bits|key-age-days|coverage-pct|
                   last-verified-day|enabled (algorithm
                   none|aes-128|aes-256|chacha20-
                   poly1305|xchacha20-poly1305|des|
                   3des|rc4). --audit-add records one
                   entry; --audit-as-of adds day checks
                   plus the remediation plan. Recorded
                   facts only: no key material is
                   accepted and nothing is re-encrypted
  --restore-tags <dir> [--tags-add <spec>]
                   [--tags-as-of <day>]
                   [--tags-pin <snapshot-id> |
                    --tags-unpin <snapshot-id>]
                   Recorded restore-point tags/pins
                   (Leap-42). Spec: point|day|size-mb|
                   tags|pinned|note, or pin:<point>,
                   unpin:<point>, tag:<point>:<tag>.
                   --tags-add records one step;
                   --tags-as-of adds expiry checks plus
                   the retention plan. --tags-pin pins a
                   real snapshot of the job in <dir>
                   against retention pruning (never
                   pruned; unreadable tags book refuses
                   retention); --tags-unpin ends that
                   protection. Nothing here deletes
  --job-priority <dir> [--priority-add <spec>]
                   [--priority-as-of <day>]
                   Recorded job priority/queue
                   (Leap-42). Spec: job|priority|
                   weight|queued-day|est-minutes|state
                   or state:<job>:<state> (illegal
                   transitions refuse). --priority-add
                   records one step; --priority-as-of
                   adds starvation checks. Queue model
                   only: no scheduler is touched
  --job-health <dir> [--health-add <spec>]
                   [--health-as-of <day>]
                   Recorded job health scoring
                   (Leap-44). Spec: job|last-success|
                   last-failure|ok-30d|fail-30d|
                   verify-age|drill-age|free-pct or
                   outcome:<job>:<success|failure>:<day>.
                   --health-add records one step;
                   --health-as-of adds staleness
                   checks. Recorded facts only:
                   nothing is run or repaired
  --restore-compare <dir> [--compare-add <spec>]
                   Recorded restore-point comparison
                   (Leap-45). Spec: point|day|size-mb|
                   files|added|removed|changed|tags|
                   pinned or compare:<from>:<to> /
                   pin:<point>:<yes|no> /
                   tag:<point>:<tag>. --compare-add
                   records one step. Recorded facts
                   only: no snapshot is read,
                   restored or deleted
  --notification-rules <dir> [--notification-add <spec>]
                   Recorded notification rules
                   (Leap-46). Spec: name|event|
                   severity|channel-label|
                   quiet-start|quiet-end|
                   throttle-min|enabled or
                   enable:/disable:/throttle:
                   steps. Recorded rules only:
                   nothing is sent
  --catalog-search <dir> [--catalog-add <spec>]
                   [--catalog-refresh]
                   Recorded catalog search queries
                   (Leap-47). Spec: name|scope|
                   pattern|matches|snapshot|state
                   or state: step. --catalog-refresh
                   (dir = job dir) recomputes counts
                   from real snapshot manifests and
                   saves them; nothing is restored
  --catalog-search-all <pattern> [--jobs <path>]
                   [--catalog-limit <n>]
                   Search one pattern across every
                   job's snapshot manifests in the
                   jobs file: distinct (job, path,
                   kind) matches, newest snapshot,
                   deleted-since marking, exact
                   totals with bounded hits
                   (default limit 100). Read-only;
                   nothing is restored
  --partials <job-dir>
                   List interrupted-backup / bundle-
                   import partial snapshots, with
                   checkpoint/resumable state.
                   Read-only; exits nonzero when any
                   partial is present
  --catalog-check <job-dir>
                   Whole-catalog consistency: chain
                   issues/warnings, partials,
                   unparseable snapshot dirs and
                   non-directory entries, all named.
                   Read-only; exits nonzero when
                   unsound or partials are present
  --discard-partials <job-dir>
                   [--min-age-secs <n>]
                   Explicitly discard partial
                   snapshots under the job lock.
                   Symlinks and malformed names
                   refuse by name and are never
                   followed; ingested chunks stay
                   in the store for the resumed run
  --envelope-seal <file> --envelope-out <file.crabenc>
                   [--envelope-label <text>]
                   [--envelope-recovery]
                   Seal a file as a v2 encrypted export
                   (Leap-49). --envelope-recovery adds a
                   recovery-key slot; the key prints once
                   and is never stored. Output must not
                   already exist
  --envelope-seal-snapshot <snapshot-dir>
                   --envelope-out <file.crabenc> [...]
                   Seal one snapshot (bundle + authenticated
                   snapshot/job/manifest metadata)
  --envelope-open <file.crabenc> --envelope-out <file>
                   Open a v2 envelope (password or recovery
                   key) or a v1 export (password only).
                   Output must not already exist
  --envelope-open-snapshot <file.crabenc>
                   --destination <dir>
                   [--trusted-key <hex>...] [--require-signed]
                   [--require-trusted]
                   Decrypt, cross-check the authenticated
                   metadata against the bundle manifest,
                   then import the snapshot
  --envelope-inspect <file.crabenc>
                   Header report only (v1 or v2); no
                   credential, nothing decrypted
  --envelope-verify <file.crabenc>
                   Check a password or recovery key
                   without keeping plaintext
  --envelope-rotate-password <file.crabenc>
                   Re-wrap the data key under a new
                   password (payload untouched)
  --envelope-recovery-add <file.crabenc>
                   Add/replace the recovery slot; the new
                   key prints once
  --envelope-recovery-remove <file.crabenc>
                   Remove the recovery slot
  --envelope-reseal <file.crabenc>
                   [--envelope-recovery |
                    --envelope-keep-recovery]
                   Fresh data key after suspected
                   compromise; old credentials stop working
  --envelope-migrate <file.crabenc>
                   [--envelope-out <file.crabenc>]
                   [--envelope-recovery]
                   Convert a v1 export to a v2 envelope
                   (in place without --envelope-out; new
                   password optional, defaults to the old)
  Credential sources for the envelope commands (never
  argv, so secrets stay out of process lists and shell
  history): --password-env <VAR> | --password-file <path>,
  --new-password-env <VAR> | --new-password-file <path>,
  --recovery-key-env <VAR> | --recovery-key-file <path>
  --recovery-shares-split <t>of<n>
                   Split the recovery key (env/file source
                   above, never argv) into n printable
                   threshold shares (2<=t<=n<=16); any t
                   reconstruct it, fewer reveal nothing.
                   Shares print exactly once; store each
                   with a different holder, never together
  --recovery-shares-combine <shares-file>
                   One share per line; prints the recovered
                   recovery key exactly once with its
                   fingerprint. Mixed/duplicate/insufficient
                   shares refuse
  --recovery-share-inspect <shares-file>
                   Non-secret share facts only (threshold,
                   count, index, split id); nothing secret
                   is printed
  --verify-schedule <job-id> [--jobs <path>]
                   [--verify-set <daily|weekly|monthly|off|
                   every:<days>d[:tier][@HH:MM+<mins>m]>]
                   Print the job's verification schedule, due
                   state and integrity report history;
                   --verify-set sets the schedule first.
                   Assessment only: nothing verifies itself
                   in the background
  --verify-record <job-id> [--jobs <path>]
                   [--verify-snapshot <id>]
                   [--verify-tier manifest|full-hash]
                   Run a real verification (full-hash
                   re-hashes every file; manifest tier only
                   proves the manifest parses and says so)
                   and append the result to the job's
                   integrity history. Exit 1 when unhealthy
  --recovery-kit <job-id> [--jobs <path>]
                   --kit-fingerprint <hex groups>
                   [--kit-escrow print|trusted-person|
                   institution|split-shares] [--kit-record]
                   Print the printable recovery-kit summary
                   (job, target, key fingerprint, escrow
                   choice, recovery steps). The passphrase
                   and key material are never stored,
                   printed or transmitted and no escrow
                   service is contacted. --kit-record also
                   records the plan in the job directory
  --transfer-window <job-id> [--jobs <path>]
                   [--window-spec rate=KiB/s,metered_rate=KiB/s,
                   start=HH:MM,end=HH:MM,metered=allow|pause|
                   throttle,battery=pause|run]
                   [--window-at HH:MM] [--window-metered]
                   [--window-battery] [--window-bytes <n>]
                   [--window-record]
                   Bandwidth + schedule-window assessment:
                   throttle, allowed hours (may wrap
                   midnight), metered/battery policy, ETA
                   and next allowed hour. Without a spec
                   the recorded policy is assessed;
                   --window-record records the spec first.
                   Assessment only: the daemon does not
                   yet enforce throttling or windows
  --jobs <path>    Jobs file for the window / --once
                   (default: $CRABBY_BACKUP_JOBS or
                   ~/.config/crabby/backup-jobs.txt)
  --add-job <name> --source <path> [--source <path>...]
                   --destination <path> [--exclude <pattern>...]
                   Create a job in the jobs file and exit;
                   the window then shows and runs real jobs.
                   --exclude replaces the default excludes
                   (*.tmp, .DS_Store). Patterns are globs on the
                   path relative to each source root: a bare
                   name (target, *.tmp) matches at any depth and
                   prunes a matching directory, docs/*.md floats,
                   /build anchors to the root, build/ matches
                   directories only, ** spans segments, and a
                   later !pattern re-includes (last match wins)
  --exclude-check --exclude <pattern>...
                   [--exclude-path <rel-path>...]
                   Check exclude patterns without a backup:
                   print pattern warnings (dead/shadowed/
                   over-broad patterns) and, per path, whether
                   it is backed up or excluded with every
                   matching pattern in order (trailing / on a
                   path means directory). Exit 1 when a path
                   is excluded or a warning fires
  --run-job <id>   Back up one job from the jobs file now
  --list-jobs      List jobs from the jobs file and exit
  --enable-job <id> / --disable-job <id>
                   Enable or disable one job in the jobs file
  --delete-job-plan <id>
                   Print what deleting the job removes (the
                   jobs-file entry only; snapshots stay on
                   disk) plus a confirmation token
  --delete-job <id>:<token>
                   Delete exactly the job the plan token covers
  --sign-manifest <job-id>:<snapshot-id> --signing-key-file <seed>
  --sign-all-manifests <job-id> --signing-key-file <seed>
                   Write Ed25519 manifest.sig sidecars (seed file:
                   64 hex chars; keep it owner-only and outside
                   the backup destination). A job with a
                   signing-key-file line in the jobs file
                   auto-signs every new snapshot before it lands
  --generate-signing-key <seed>
                   Create a fresh Ed25519 seed file (refuses
                   to overwrite; owner-only on Unix) and print
                   the public key + key id to trust. Keep the
                   seed outside the backup destination
  --signing-public-key <seed>
                   Print the public key + key id for an
                   existing seed file (the seed itself is
                   never printed)
  --rotate-signing-key-plan <job-id> --signing-key-file <new-seed>
                   Print the signing-key rotation plan (every
                   snapshot, its current key, invalid sidecars
                   block) plus a confirmation fingerprint;
                   writes nothing. Generate the new seed first
                   with --generate-signing-key
  --rotate-signing-key <job-id>:<fingerprint>
                   --signing-key-file <new-seed>
                   Execute exactly the reviewed rotation:
                   re-sign every snapshot with the new key,
                   verify all trusted under it, and point the
                   job's signing-key-file line at the new seed
                   so auto-sign follows. Trust the new public
                   key and retire the old seed afterwards
  --verify-signatures <job-id> [--trusted-key <64-hex>...]
                   [--trusted-key-file <path>...] [--require-signed]
                   Verify manifest signatures + parent digest
                   chain. Exit 1 on invalid, untrusted, or chain
                   break (unsigned too with --require-signed).
                   With no trusted key a valid signature is
                   reported untrusted, never trusted
  --verify-job <id>
                   Re-hash the job's latest snapshot; exit 1
                   when missing or unhealthy
  --gc-plan <id>   Print the job's chunk garbage-collection plan
                   (unreferenced chunks; deletes nothing)
  --gc-execute <id>
                   Print that plan, then execute exactly it
                   (chunks referenced again since planning are
                   kept; unrecognized store entries never deleted)
  --lock-break-plan <id>
                   Print the job's leftover lock owner (pid/host/
                   start) and a confirmation token; deletes
                   nothing. Locks are never stolen automatically:
                   only break one whose owner process is dead
  --lock-break-execute <id>:<token>
                   Break exactly the lock the plan token covers
                   (refused if the lock changed since planning)
  --export-bundle <snapshot-dir> --bundle-file <path>
                   Write one snapshot (manifest + every chunk /
                   legacy file it references, hash-verified) as
                   a self-contained .crabbundle file; refuses to
                   overwrite an existing file
  --inspect-bundle <path> [--trusted-key <64-hex>...]
                   [--trusted-key-file <path>...]
                   [--require-signed] [--require-trusted]
                   Fully verify a bundle (payloads re-hashed,
                   record set cross-checked, signature record
                   verified when present); writes nothing.
                   --import-bundle takes the same trust flags;
                   a signed bundle lands its manifest.sig with
                   the snapshot, an invalid signature refuses
  --timeline <id> [--timeline-file <rel-path>]
                   [--timeline-at <epoch>] [--timeline-quota <bytes>]
                   [--timeline-limit <n>]
                   Print the job's cross-snapshot timeline: chain
                   health, per-snapshot growth, churn, most-changed
                   and deleted (recoverable) paths, plus optional
                   file history, point-in-time state with a
                   restore-to-time plan vs the latest snapshot, and
                   a quota forecast. Read-only; restores nothing
  --shared-store-plan <shared-dir> --shared-job <id> --shared-job <id>...
                   Print the cross-job shared chunk-store plan:
                   union/saving/reclaim per job, ordered steps,
                   and the confirmation fingerprint. Writes
                   nothing; jobs come from the jobs file
  --shared-store-execute <shared-dir>:<fingerprint>
                   --shared-job <id> --shared-job <id>...
                   [--shared-retire]
                   Execute exactly the reviewed plan under every
                   job's lock: donor chunks re-hashed at copy
                   time, shared store verified whole, jobs
                   repointed by marker (new backups then dedup
                   across jobs). --shared-retire deletes per-job
                   copies last, per job, only after its
                   snapshots verify healthy against the shared
                   store; without it copies are kept
  --shared-gc-plan <shared-dir> --shared-job <id>...
                   Plan shared-store chunk GC against the union
                   of every marker-named job's references:
                   unreferenced/missing/corrupt chunks and the
                   confirmation fingerprint. Writes nothing;
                   omitting a marker-named job refuses
  --shared-gc-execute <shared-dir>:<fingerprint>
                   --shared-job <id>...
                   Execute exactly the reviewed GC plan under
                   every job's lock (re-planned; a changed
                   inventory refuses). Only union-unreferenced
                   chunks are deleted; unknown entries and
                   referenced/corrupt chunks are kept
  --repair-plan <job-id>:<snapshot-id>
                   Print the snapshot repair plan: files repairable
                   from hash-verified sibling donors, unrecoverable
                   files, unlisted content (never deleted). Writes
                   nothing; exit 1 when damage is unrecoverable
  --repair-execute <job-id>:<snapshot-id>
                   Execute the repair: lock-held, re-planned fresh,
                   donor bytes re-hashed at copy time, chunk-store
                   healing for chunked files, empty dirs/symlinks
                   recreated, post-repair verify; exit 1 when not
                   fully repaired
  --drill-plan <id> [--drill-policy <file>]
                   Print the job's restore-drill plan: cadence
                   from recorded drill history, the rotation-
                   selected snapshot, rehearsal checklist and
                   scratch/duration budgets. Plan only (restores
                   nothing); exit 1 when a drill is due or
                   blocked, 0 when not due
  --drill-record <job-id>:<snapshot-id>
                   [--drill-restored-files <n>]
                   [--drill-restored-bytes <n>]
                   [--drill-mismatches <n>]
                   [--drill-sample-checked <n>]
                   [--drill-sample-failed <n>]
                   [--drill-duration-secs <n>]
                   [--drill-finished <epoch>]
                   [--drill-policy <file>]
                   Assess a finished restore drill fail-closed
                   (expected files/bytes come from the snapshot
                   manifest; anything unmeasured is inconclusive,
                   never a pass) and record it in the job's
                   drill-history.log. Exit 0 only on a pass
  --import-bundle <path> --destination <dir>
                   Import a verified bundle under
                   <dir>/<job-id>/ (plan printed first; an
                   existing snapshot id is refused)
  --help           This text

With a jobs file present the window shows your real jobs and
Back up / Verify / Restore / Health act on them. Without one it
shows clearly-labeled demo jobs; 'Run demo backup' performs a
real incremental backup of sample files in your temp folder, so
the copy/verify/restore-plan paths are exercised for real
without touching your documents.

Keyboard: Tab/Shift+Tab move through every control with a
visible focus ring, arrows move within the theme, job list
and conflict-policy groups (selection follows focus),
Alt+B/V/R/H/P/N activate Back up/Verify/Restore/Health/
Previous/Next, Enter or Space activates the focused control,
Up/Down/PageUp/PageDown/Home/End page the job list, H opens
Health and Esc closes dialogs. Controls publish names/roles
to the AT-SPI bridge on Unix (CRABBY_A11Y_DISABLE=1 opts out);
not yet verified with a real screen reader.
";

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using
/// stored (uncompressed) zlib blocks. Larger than a compressed PNG,
/// but dependency-free and readable by every decoder; screenshot
/// size is not a concern for a QA artifact.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut raw = Vec::with_capacity(h * (1 + w * 3));
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    for (i, chunk) in raw.chunks(65_535).enumerate() {
        let last = (i + 1) * 65_535 >= raw.len();
        zlib.push(if last { 1 } else { 0 });
        zlib.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        zlib.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_reports_phases_and_cancel_keeps_no_snapshot() {
        let dir = TempDir::new("progress");
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        for i in 0..3 {
            fs::write(src.join(format!("f{i}.txt")), format!("content {i}")).unwrap();
        }
        let job = BackupJob::new("Docs", vec![src], dir.path().join("dest"));
        // Full run: phases in order, monotonic files_done, Done last.
        let mut seen: Vec<BackupProgress> = Vec::new();
        let report = run_backup_with_progress(&job, 1_700_000_000, &mut |p| {
            seen.push(p.clone());
            true
        })
        .unwrap();
        assert_eq!(seen.first().unwrap().phase, BackupPhase::Scanning);
        assert_eq!(seen.last().unwrap().phase, BackupPhase::Done);
        assert_eq!(seen.last().unwrap().fraction(), 1.0);
        assert!(seen
            .iter()
            .any(|p| p.phase == BackupPhase::Ingesting && p.files_total == 3));
        assert_eq!(list_snapshots(&job).len(), 1);
        assert_eq!(report.snapshot_id, list_snapshots(&job)[0].id);
        // Cancel at first ingest: error, no new snapshot, no
        // partial left, failure in history.
        let err = run_backup_with_progress(&job, 1_700_003_600, &mut |p| {
            p.phase != BackupPhase::Ingesting
        })
        .unwrap_err();
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert_eq!(list_snapshots(&job).len(), 1);
        let leftovers: Vec<String> = fs::read_dir(job.snapshots_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".partial-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(load_history(&job.job_dir())
            .iter()
            .any(|e| e.event == HistoryEvent::BackupFailed && e.message.contains("cancelled")));
        // Cancel before scan: also no snapshot.
        assert!(run_backup_with_progress(&job, 1_700_007_200, &mut |_| false).is_err());
        assert_eq!(list_snapshots(&job).len(), 1);
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-test-{}-{tag}-{n}",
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
            // Restored read-only directories (recorded mode
            // 0555) would block removal of their contents;
            // make folders owner-writable first, best-effort.
            #[cfg(unix)]
            fn loosen(dir: &Path) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        if entry
                            .file_type()
                            .map(|t| t.is_dir() && !t.is_symlink())
                            .unwrap_or(false)
                        {
                            loosen(&entry.path());
                        }
                    }
                }
            }
            #[cfg(unix)]
            loosen(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn fixture() -> (TempDir, BackupJob) {
        let tmp = TempDir::new("fixture");
        let src = tmp.path().join("documents");
        write(&src.join("a.txt"), "alpha");
        write(&src.join("sub/b.txt"), "bravo bravo");
        write(&src.join("sub/c.tmp"), "excluded");
        let job = BackupJob::new("Documents", vec![src], tmp.path().join("backups"));
        (tmp, job)
    }

    #[test]
    fn slug_and_validation() {
        assert_eq!(slugify("My Documents!"), "my-documents");
        assert_eq!(slugify("  --Photos-- "), "photos");
        let (_tmp, mut job) = fixture();
        assert!(job.validate().is_ok());
        job.destination = job.sources[0].join("inside");
        assert!(job.validate().is_err(), "destination inside source");
        job.destination = PathBuf::from("/tmp/x");
        job.sources = vec![PathBuf::from("/tmp/x/inner")];
        assert!(job.validate().is_err(), "source inside destination");
        job.sources = vec![];
        assert!(job.validate().is_err());
    }

    #[test]
    fn schedule_next_after() {
        // 2026-12-15 16:34:00 UTC
        let now = 1_767_000_000; // sanity-checked below via civil
        let (y, mo, d, ..) = civil_from_unix(now);
        assert_eq!((y, mo, d), (2025, 12, 29));
        assert_eq!(Schedule::Manual.next_after(now), None);
        let hourly = Schedule::Hourly.next_after(now).unwrap();
        assert!(hourly > now && hourly % 3600 == 0 && hourly - now <= 3600);
        let daily = Schedule::Daily { hour: 2, minute: 0 };
        let next = daily.next_after(now).unwrap();
        assert!(next > now && next - now < 86_400);
        assert_eq!(civil_from_unix(next).3, 2);
        let weekly = Schedule::Weekly {
            weekday: 0,
            hour: 3,
            minute: 30,
        };
        let next = weekly.next_after(now).unwrap();
        assert!(next > now && next - now <= 7 * 86_400);
        // next must be a Sunday: days since epoch, Thu offset 4.
        assert_eq!((next / 86_400 + 4) % 7, 0);
        assert!(Schedule::Daily {
            hour: 24,
            minute: 0
        }
        .validate()
        .is_err());
        assert!(Schedule::Weekly {
            weekday: 7,
            hour: 0,
            minute: 0
        }
        .validate()
        .is_err());
        // Monthly (Leap-18): day 31 clamps to Feb 28 in 2027
        // and Feb 29 in leap-year 2028; never skips a month.
        let monthly = Schedule::Monthly {
            day: 31,
            hour: 2,
            minute: 0,
        };
        let jan31_2027 = unix_from_civil(2027, 1, 31, 3, 0);
        let next = monthly.next_after(jan31_2027).unwrap();
        assert_eq!(civil_from_unix(next), (2027, 2, 28, 2, 0, 0));
        let next = monthly.next_after(next).unwrap();
        assert_eq!(civil_from_unix(next), (2027, 3, 31, 2, 0, 0));
        let jan31_2028 = unix_from_civil(2028, 1, 31, 3, 0);
        assert_eq!(
            civil_from_unix(monthly.next_after(jan31_2028).unwrap()),
            (2028, 2, 29, 2, 0, 0)
        );
        // Exactly at the occurrence: strictly after means
        // next month.
        let at = unix_from_civil(2027, 4, 30, 2, 0);
        assert_eq!(
            civil_from_unix(monthly.next_after(at).unwrap()),
            (2027, 5, 31, 2, 0, 0)
        );
        // Year rollover.
        let dec = unix_from_civil(2027, 12, 31, 3, 0);
        assert_eq!(
            civil_from_unix(monthly.next_after(dec).unwrap()),
            (2028, 1, 31, 2, 0, 0)
        );
        assert_eq!(monthly.label(), "Monthly on day 31 at 02:00 UTC");
        assert!(Schedule::Monthly {
            day: 0,
            hour: 0,
            minute: 0
        }
        .validate()
        .is_err());
        assert!(Schedule::Monthly {
            day: 32,
            hour: 0,
            minute: 0
        }
        .validate()
        .is_err());
        // unix_from_civil inverts civil_from_unix.
        for t in [0u64, 1_767_000_000, 1_797_379_200, 4_102_444_800] {
            let (y, mo, d, h, mi, sec) = civil_from_unix(t);
            assert_eq!(unix_from_civil(y, mo, d, h, mi) + sec as u64, t);
        }
        // Daemon-loop CLI validation (Leap-18).
        let parse = |args: &[&str]| parse_args(args.iter().map(|a| a.to_string()));
        assert!(
            parse(&["--daemon-loop", "jobs.txt"]).is_err(),
            "unbounded loop refused"
        );
        assert!(parse(&["--daemon-loop", "jobs.txt", "--daemon-ticks", "3"]).is_ok());
        assert!(parse(&["--daemon-loop", "jobs.txt", "--daemon-stop-file", "stop"]).is_ok());
        assert!(parse(&["--daemon-ticks", "3"]).is_err());
        assert!(parse(&["--daemon-loop", "jobs.txt", "--daemon-ticks", "0"]).is_err());
        assert!(parse(&[
            "--daemon-loop",
            "jobs.txt",
            "--daemon-ticks",
            "3",
            "--daemon-interval-secs",
            "0"
        ])
        .is_err());
        assert!(parse(&[
            "--daemon-once",
            "a",
            "--daemon-loop",
            "b",
            "--daemon-ticks",
            "1"
        ])
        .is_err());
    }

    #[test]
    fn manifest_round_trip_and_safety() {
        let m = SnapshotManifest {
            version: 1,
            snapshot_id: "20261215-020000".into(),
            job_id: "documents".into(),
            job_name: "My\tDocuments %100".into(),
            created_unix: 1_765_000_000,
            parent_id: Some("20261214-020000".into()),
            parent_manifest_sha256: None,
            sources: vec!["/home/x/Documents".into()],
            empty_dirs: vec!["0-documents/empty".into()],
            symlinks: vec![SymlinkEntry {
                rel_path: "0-documents/latest".into(),
                target: "../a b\t%100.txt".into(),
                target_kind: LinkTargetKind::File,
                stored: true,
            }],
            dirs: vec![DirEntry {
                rel_path: "0-documents".into(),
                modified_unix: 1_765_000_000,
                mode: Some(0o750),
            }],
            files: vec![FileEntry {
                rel_path: "0-documents/a b.txt".into(),
                size: 5,
                modified_unix: 42,
                sha256_hex: "ab".repeat(32),
                chunks: Vec::new(),
                mode: Some(0o755),
                hardlink_of: None,
            }],
        };
        let parsed = SnapshotManifest::from_text(&m.to_text()).unwrap();
        assert_eq!(parsed, m);
        assert!(check_rel_path("../escape").is_err());
        assert!(check_rel_path("/abs").is_err());
        assert!(check_rel_path("a//b").is_err());
        assert!(check_rel_path("a/b.txt").is_ok());
        let evil = m.to_text().replace("0-documents/a b.txt", "../escape");
        assert!(SnapshotManifest::from_text(&evil).is_err());
        // A '%' followed by one ASCII byte and a multi-byte char
        // must not slice across the char boundary (panic on a
        // hostile manifest); proof31: it is also a non-canonical
        // escape, so the manifest is refused, not preserved.
        let hostile = m.to_text().replace("My%09Documents %25100", "%a\u{e9}");
        assert!(SnapshotManifest::from_text(&hostile).is_err());
    }

    #[test]
    fn chunk_manifest_records_round_trip_and_reject_splices() {
        let (_tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert!(report.manifest.files.iter().all(|f| f.is_chunked()));
        let text = report.manifest.to_text();
        assert!(text.contains("chunk\t0-documents/a.txt\t0\t"));
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), report.manifest);
        // Chunk record for an unknown file, a gapped index, a
        // length sum that disagrees with the file size, and a
        // duplicate index are all rejected, not guessed.
        let unknown = format!(
            "{text}chunk\t0-documents/nope.txt\t0\t{}\t5\n",
            "cd".repeat(32)
        );
        assert!(SnapshotManifest::from_text(&unknown).is_err());
        let gapped = text.replacen(
            "chunk\t0-documents/a.txt\t0\t",
            "chunk\t0-documents/a.txt\t1\t",
            1,
        );
        assert!(SnapshotManifest::from_text(&gapped).is_err());
        let bad_sum = text.replacen("\t5\n", "\t4\n", 1);
        assert_ne!(bad_sum, text);
        assert!(SnapshotManifest::from_text(&bad_sum).is_err());
        let chunk_line = text
            .lines()
            .find(|l| l.starts_with("chunk\t"))
            .unwrap()
            .to_string();
        let dup = format!("{text}{chunk_line}\n");
        assert!(SnapshotManifest::from_text(&dup).is_err());
    }

    #[test]
    fn legacy_plain_snapshot_verifies_restores_and_migrates() {
        let (tmp, job) = fixture();
        // Hand-build a pre-dedup snapshot: plain files under
        // files/, manifest with no chunk records.
        let legacy_id = snapshot_id_for(1_700_000_000);
        let legacy_dir = job.snapshots_dir().join(&legacy_id);
        write(&legacy_dir.join("files/0-documents/a.txt"), "alpha");
        write(
            &legacy_dir.join("files/0-documents/sub/b.txt"),
            "bravo bravo",
        );
        let entry = |rel: &str, body: &[u8]| FileEntry {
            rel_path: rel.into(),
            size: body.len() as u64,
            modified_unix: 1,
            sha256_hex: hex(&foundation::crypto::sha256(body)),
            chunks: Vec::new(),
            mode: None,
            hardlink_of: None,
        };
        let legacy = SnapshotManifest {
            version: MANIFEST_VERSION,
            snapshot_id: legacy_id.clone(),
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            created_unix: 1_700_000_000,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![
                entry("0-documents/a.txt", b"alpha"),
                entry("0-documents/sub/b.txt", b"bravo bravo"),
            ],
        };
        let legacy_text = legacy.to_text();
        assert!(!legacy_text.contains("chunk\t"));
        // Byte-identical round trip: the parent-digest chain over
        // legacy manifests is undisturbed by dedup.
        assert_eq!(
            SnapshotManifest::from_text(&legacy_text).unwrap().to_text(),
            legacy_text
        );
        fs::write(legacy_dir.join(MANIFEST_NAME), &legacy_text).unwrap();
        let verify = verify_snapshot(&legacy_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!(verify.chunks_checked, 0);
        let target = tmp.path().join("legacy-restore");
        let plan = plan_restore(&legacy_dir, &target, ConflictPolicy::FailOnConflict).unwrap();
        execute_restore(&plan).unwrap();
        assert_eq!(
            fs::read_to_string(target.join("0-documents/a.txt")).unwrap(),
            "alpha"
        );
        // Next backup migrates to chunked storage, chained to the
        // legacy parent digest; the legacy snapshot still verifies.
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(
            report.manifest.parent_id.as_deref(),
            Some(legacy_id.as_str())
        );
        assert_eq!(
            report.manifest.parent_manifest_sha256.as_deref(),
            Some(legacy.digest().as_str())
        );
        assert!(report.manifest.files.iter().all(|f| f.is_chunked()));
        assert!(verify_snapshot(&report.snapshot_dir).unwrap().is_healthy());
        assert!(verify_snapshot(&legacy_dir).unwrap().is_healthy());
        // GC sees the legacy snapshot (no chunks) plus the new
        // one: nothing unreferenced.
        let gc = dedup::plan_gc(&job).unwrap();
        assert_eq!(gc.snapshots_scanned, 2);
        assert!(gc.unreferenced.is_empty(), "{}", gc.summary());
    }

    fn legacy_snapshot(job: &BackupJob, body: &[u8]) -> PathBuf {
        let legacy_id = snapshot_id_for(1_700_000_000);
        let legacy_dir = job.snapshots_dir().join(&legacy_id);
        write(
            &legacy_dir.join("files/0-documents/a.txt"),
            std::str::from_utf8(body).unwrap(),
        );
        let legacy = SnapshotManifest {
            version: MANIFEST_VERSION,
            snapshot_id: legacy_id,
            job_id: job.id.clone(),
            job_name: job.name.clone(),
            created_unix: 1_700_000_000,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![FileEntry {
                rel_path: "0-documents/a.txt".into(),
                size: body.len() as u64,
                modified_unix: 1,
                sha256_hex: hex(&foundation::crypto::sha256(body)),
                chunks: Vec::new(),
                mode: None,
                hardlink_of: None,
            }],
        };
        fs::write(legacy_dir.join(MANIFEST_NAME), legacy.to_text()).unwrap();
        legacy_dir
    }

    fn assert_no_restore_temps(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".crabby-restore"),
                "staging temp left behind: {name}"
            );
        }
    }

    #[test]
    fn corrupt_legacy_snapshot_never_overwrites_good_target() {
        let (tmp, job) = fixture();
        let legacy_dir = legacy_snapshot(&job, b"alpha");
        let target = tmp.path().join("target");
        write(&target.join("0-documents/a.txt"), "good local copy");
        // Same size, wrong bytes: only the hash catches this.
        write(&legacy_dir.join("files/0-documents/a.txt"), "ALPHA");
        let plan = plan_restore(&legacy_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let err = execute_restore(&plan).unwrap_err().to_string();
        assert!(err.contains("does not match its manifest hash"), "{err}");
        assert_eq!(
            fs::read_to_string(target.join("0-documents/a.txt")).unwrap(),
            "good local copy",
            "corrupt legacy file must not replace the target"
        );
        assert_no_restore_temps(&target.join("0-documents"));
        // Truncated snapshot file restoring to an absent target:
        // refused, and nothing lands at the destination.
        write(&legacy_dir.join("files/0-documents/a.txt"), "alp");
        let fresh = tmp.path().join("fresh");
        let plan = plan_restore(&legacy_dir, &fresh, ConflictPolicy::FailOnConflict).unwrap();
        assert!(execute_restore(&plan).is_err());
        assert!(!fresh.join("0-documents/a.txt").exists());
        // Preflight hash verification refuses before any write,
        // so not even the parent directory is created.
        assert!(!fresh.join("0-documents").exists());
    }

    #[test]
    fn legacy_overwrite_lands_verified_bytes_and_keeps_target_permissions() {
        let (tmp, job) = fixture();
        let legacy_dir = legacy_snapshot(&job, b"alpha");
        let target = tmp.path().join("target");
        write(&target.join("0-documents/a.txt"), "stale longer content");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                target.join("0-documents/a.txt"),
                fs::Permissions::from_mode(0o640),
            )
            .unwrap();
        }
        let plan = plan_restore(&legacy_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(execute_restore(&plan).unwrap().overwritten, 1);
        assert_eq!(
            fs::read_to_string(target.join("0-documents/a.txt")).unwrap(),
            "alpha"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // No recorded mode: overwrite keeps the destination's
            // permissions, as the old copy-over did.
            assert_eq!(
                fs::metadata(target.join("0-documents/a.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o640
            );
        }
        assert_no_restore_temps(&target.join("0-documents"));
    }

    #[test]
    fn chunked_overwrite_lands_without_staging_leftovers() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("target");
        write(&target.join("0-documents/a.txt"), "alpha");
        write(&target.join("0-documents/sub/b.txt"), "local edits");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(execute_restore(&plan).unwrap().overwritten, 1);
        assert_eq!(
            fs::read_to_string(target.join("0-documents/sub/b.txt")).unwrap(),
            "bravo bravo"
        );
        assert_no_restore_temps(&target.join("0-documents/sub"));
    }

    #[test]
    fn first_backup_copies_everything_and_verifies() {
        let (_tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(report.diff.added.len(), 2, "{}", report.diff.summary());
        assert_eq!(report.copied_files, 2);
        assert_eq!(report.fully_deduped_files, 0);
        assert_eq!(report.skipped_excluded, 1, "*.tmp excluded");
        assert_eq!(report.manifest.files.len(), 2);
        assert!(report
            .manifest
            .files
            .iter()
            .all(|f| f.sha256_hex.len() == 64));
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!(verify.ok, 2);
        let history = load_history(&job.job_dir());
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].event, HistoryEvent::BackupCompleted);
    }

    #[test]
    fn incremental_second_run_copies_only_changed() {
        let (_tmp, job) = fixture();
        let src = job.sources[0].clone();
        let first = run_backup(&job, 1_765_000_000).unwrap();
        // Change one, add one, delete one, leave none untouched except via a.txt.
        write(&src.join("sub/b.txt"), "bravo changed");
        write(&src.join("d.txt"), "delta");
        // a.txt stays identical.
        let second = run_backup(&job, 1_765_086_400).unwrap();
        assert_eq!(second.diff.added, vec!["0-documents/d.txt".to_string()]);
        assert_eq!(
            second.diff.changed,
            vec!["0-documents/sub/b.txt".to_string()]
        );
        assert_eq!(second.diff.unchanged, vec!["0-documents/a.txt".to_string()]);
        assert!(second.diff.deleted.is_empty());
        assert_eq!(second.copied_files, 2, "only added+changed copied");
        assert_eq!(second.fully_deduped_files, 1, "unchanged deduplicated");
        assert_eq!(
            second.manifest.parent_id.as_deref(),
            Some(first.snapshot_id.as_str())
        );
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());

        // Third run: delete d.txt, change nothing else.
        fs::remove_file(src.join("d.txt")).unwrap();
        let third = run_backup(&job, 1_765_172_800).unwrap();
        assert_eq!(third.diff.deleted, vec!["0-documents/d.txt".to_string()]);
        assert_eq!(third.copied_files, 0, "deletion copies nothing");
        assert_eq!(third.manifest.files.len(), 2);
        assert!(third.manifest.get("0-documents/d.txt").is_none());
        // The older snapshot still references it (chunked, in the
        // store): snapshots are immutable, and it still verifies.
        assert!(second
            .manifest
            .get("0-documents/d.txt")
            .map(|f| f.is_chunked())
            .unwrap_or(false));
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());
        assert_eq!(list_snapshots(&job).len(), 3);
        assert_eq!(load_history(&job.job_dir()).len(), 3);
    }

    #[test]
    fn verify_detects_corruption_and_missing() {
        let (_tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        // Corrupt a.txt's chunk in the store (same length, wrong
        // bytes) and delete b.txt's chunk outright.
        let chunk_of = |rel: &str| {
            let entry = report.manifest.get(rel).unwrap();
            assert!(entry.is_chunked());
            dedup::chunk_path(&job.chunk_store_dir(), &entry.chunks[0].sha256_hex).unwrap()
        };
        let victim = chunk_of("0-documents/a.txt");
        fs::write(&victim, "tampe").unwrap();
        fs::remove_file(chunk_of("0-documents/sub/b.txt")).unwrap();
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(!verify.is_healthy());
        assert_eq!(verify.corrupt, vec!["0-documents/a.txt".to_string()]);
        assert_eq!(verify.missing, vec!["0-documents/sub/b.txt".to_string()]);
        assert_eq!(verify.corrupt_chunks.len(), 1);
        assert_eq!(verify.missing_chunks.len(), 1);
        assert_eq!(verify.chunks_checked, 2);
    }

    #[test]
    fn restore_plan_policies_and_execute() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("restore-here");
        // Pre-existing: identical a.txt, different b.txt.
        write(&target.join("0-documents/a.txt"), "alpha");
        write(&target.join("0-documents/sub/b.txt"), "local edits");

        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::KeepBoth).unwrap();
        let kind_of = |rel: &str| {
            plan.actions
                .iter()
                .find(|a| a.rel_path == rel)
                .unwrap()
                .kind
        };
        // Identical content: Skip, or Metadata when filesystem mtime
        // granularity makes the recorded mtime differ (Windows).
        assert!(
            matches!(
                kind_of("0-documents/a.txt"),
                RestoreActionKind::Skip | RestoreActionKind::Metadata
            ),
            "identical"
        );
        assert_eq!(kind_of("0-documents/sub/b.txt"), RestoreActionKind::Rename);
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.renamed, 1);
        assert_eq!(done.skipped + done.metadata_updated, 1);
        assert_eq!(
            fs::read_to_string(target.join("0-documents/sub/b.txt")).unwrap(),
            "local edits",
            "original untouched under KeepBoth"
        );
        assert_eq!(
            fs::read_to_string(target.join("0-documents/sub/b.txt.restored")).unwrap(),
            "bravo bravo"
        );

        let fail_plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert!(execute_restore(&fail_plan).is_err(), "fail policy refuses");

        let over_plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let done = execute_restore(&over_plan).unwrap();
        assert_eq!(done.overwritten, 1);
        assert_eq!(
            fs::read_to_string(target.join("0-documents/sub/b.txt")).unwrap(),
            "bravo bravo"
        );

        // Fresh target: everything is a plain copy.
        let fresh = tmp.path().join("fresh");
        let plan =
            plan_restore(&report.snapshot_dir, &fresh, ConflictPolicy::SkipExisting).unwrap();
        assert!(plan
            .actions
            .iter()
            .all(|a| a.kind == RestoreActionKind::Copy));
        assert_eq!(execute_restore(&plan).unwrap().copied, 2);
    }

    #[cfg(unix)]
    #[test]
    fn issue771_restore_fidelity_tree_diff_on_clean_tree() {
        // #771: backup -> restore onto a clean tree, then diff
        // the restored tree against the source tree (minus the
        // excluded paths) entry by entry: kind, bytes / link
        // target, mode, mtime, empty dirs, and hard-link
        // sharing. Symlink mtimes are the documented limit
        // (not recorded), so links compare target only.
        use std::collections::BTreeMap;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = TempDir::new("issue771");
        let src = tmp.path().join("documents");
        write(&src.join("run.sh"), "#!/bin/sh\necho hi\n");
        write(&src.join("private.txt"), "secret-ish");
        write(&src.join("readonly.txt"), "locked");
        write(&src.join("sub/anchored.txt"), "kept: anchor is root-only");
        write(&src.join("anchored.txt"), "excluded: anchored at root");
        write(&src.join("sub/notes.tmp"), "excluded: suffix at depth");
        write(&src.join("build/keep.txt"), "kept: negation re-includes");
        write(&src.join("build/drop.txt"), "excluded: dir-only prune");
        write(
            &src.join("build/sub/deep.txt"),
            "excluded: under pruned dir",
        );
        write(&src.join("secret"), "kept: secret/ is directories-only");
        write(
            &src.join("vault/secret/inner.txt"),
            "excluded: dir at depth",
        );
        write(&src.join("vault/keep.txt"), "kept sibling");
        write(&src.join("orig.txt"), "shared inode");
        fs::hard_link(src.join("orig.txt"), src.join("alias.txt")).unwrap();
        fs::create_dir_all(src.join("empty/nested")).unwrap();
        std::os::unix::fs::symlink("run.sh", src.join("link-file")).unwrap();
        std::os::unix::fs::symlink("sub", src.join("link-dir")).unwrap();
        std::os::unix::fs::symlink("no-such-target", src.join("link-dangling")).unwrap();

        let set_meta = |path: &Path, mode: u32, mtime: u64| {
            if !fs::symlink_metadata(path).unwrap().is_dir() {
                let f = fs::OpenOptions::new().write(true).open(path).unwrap();
                f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime))
                    .unwrap();
                drop(f);
            } else {
                // Directory mtime via a child-free handle is not
                // portable in std; use the same open trick.
                let f = fs::File::open(path).unwrap();
                f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime))
                    .unwrap();
                drop(f);
            }
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        set_meta(&src.join("run.sh"), 0o751, 1_600_000_101);
        set_meta(&src.join("private.txt"), 0o600, 1_600_000_102);
        set_meta(&src.join("readonly.txt"), 0o444, 1_600_000_103);
        set_meta(&src.join("orig.txt"), 0o640, 1_600_000_104);
        // Directories last, deepest first, so child creation /
        // metadata writes do not move a parent mtime afterwards.
        set_meta(&src.join("empty/nested"), 0o711, 1_600_000_201);
        set_meta(&src.join("empty"), 0o750, 1_600_000_202);
        set_meta(&src.join("sub"), 0o755, 1_600_000_203);
        set_meta(&src, 0o750, 1_600_000_200);

        let mut job = BackupJob::new("Documents", vec![src.clone()], tmp.path().join("backups"));
        job.excludes = vec![
            "*.tmp".into(),
            "build/".into(),
            "!build/keep.txt".into(),
            "/anchored.txt".into(),
            "secret/".into(),
        ];
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("restore");
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        execute_restore(&plan).unwrap();
        let restored = target.join("0-documents");

        // Tree snapshot: rel -> (kind, payload, mode, mtime).
        // Hard-link sharing is folded into the payload as the
        // first rel path sharing the inode, so two copies with
        // identical bytes do not pass as a preserved link.
        fn snapshot(root: &Path) -> BTreeMap<String, (String, String, u32, u64)> {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            fn walk(
                root: &Path,
                dir: &Path,
                out: &mut BTreeMap<String, (String, String, u32, u64)>,
                inodes: &mut BTreeMap<(u64, u64), String>,
            ) {
                let mut entries: Vec<_> = fs::read_dir(dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                entries.sort();
                for path in entries {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    let md = fs::symlink_metadata(&path).unwrap();
                    let mode = md.permissions().mode() & 0o7777;
                    if md.file_type().is_symlink() {
                        let target = fs::read_link(&path).unwrap();
                        out.insert(
                            rel,
                            (
                                "symlink".into(),
                                target.to_string_lossy().into_owned(),
                                mode,
                                0, // link mtime is not recorded
                            ),
                        );
                    } else if md.is_dir() {
                        out.insert(
                            rel.clone(),
                            ("dir".into(), String::new(), mode, modified_unix(&md)),
                        );
                        walk(root, &path, out, inodes);
                    } else {
                        let bytes = fs::read(&path).unwrap();
                        let group = inodes
                            .entry((md.dev(), md.ino()))
                            .or_insert_with(|| rel.clone())
                            .clone();
                        out.insert(
                            rel,
                            (
                                "file".into(),
                                format!("{}|{group}", String::from_utf8_lossy(&bytes)),
                                mode,
                                modified_unix(&md),
                            ),
                        );
                    }
                }
            }
            let mut out = BTreeMap::new();
            let md = fs::symlink_metadata(root).unwrap();
            out.insert(
                ".".to_string(),
                (
                    "dir".into(),
                    String::new(),
                    md.permissions().mode() & 0o7777,
                    modified_unix(&md),
                ),
            );
            walk(root, root, &mut out, &mut BTreeMap::new());
            out
        }

        let mut expected = snapshot(&src);
        for excluded in [
            "anchored.txt",
            "sub/notes.tmp",
            "build/drop.txt",
            "build/sub/deep.txt",
            "build/sub",
            "vault/secret/inner.txt",
            "vault/secret",
        ] {
            assert!(
                expected.remove(excluded).is_some(),
                "fixture must contain {excluded}"
            );
        }
        let got = snapshot(&restored);
        assert_eq!(got, expected);
        // Explicit hard-link proof on top of the diff: one inode.
        let a = fs::symlink_metadata(restored.join("orig.txt")).unwrap();
        let b = fs::symlink_metadata(restored.join("alias.txt")).unwrap();
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
        assert_eq!(a.nlink(), 2);
    }

    #[test]
    fn retention_prunes_old_but_never_newest() {
        let (_tmp, mut job) = fixture();
        job.retention = Retention {
            keep_last: 2,
            keep_days: None,
        };
        for i in 0..4u64 {
            run_backup(&job, 1_765_000_000 + i * 86_400).unwrap();
        }
        assert_eq!(list_snapshots(&job).len(), 4);
        let removed = apply_retention(&job, 1_765_000_000 + 10 * 86_400).unwrap();
        assert_eq!(removed.len(), 2);
        let left = list_snapshots(&job);
        assert_eq!(left.len(), 2);
        assert_eq!(left[1].manifest.created_unix, 1_765_000_000 + 3 * 86_400);
        assert!(load_history(&job.job_dir())
            .iter()
            .any(|h| h.event == HistoryEvent::Pruned));
        // Pure decision check: keep_days protects young snapshots.
        let r = Retention {
            keep_last: 1,
            keep_days: Some(30),
        };
        let snaps = vec![("a".to_string(), 100), ("b".to_string(), 200)];
        assert!(r.prune_candidates(&snaps, 200).is_empty());
        assert_eq!(
            r.prune_candidates(&snaps, 200 + 31 * 86_400),
            vec!["a".to_string()]
        );
    }

    #[test]
    fn retention_never_prunes_pinned_and_refuses_unreadable_tags_book() {
        let (_tmp, mut job) = fixture();
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let mut ids = Vec::new();
        for i in 0..4u64 {
            ids.push(
                run_backup(&job, 1_765_000_000 + i * 86_400)
                    .unwrap()
                    .snapshot_id,
            );
        }
        // Pinning a typo / non-snapshot refuses and records
        // nothing; pinning the oldest real snapshot works.
        assert!(pin_snapshot(&job, "19990101-000000").is_err());
        assert!(pin_snapshot(&job, "../escape").is_err());
        assert!(load_restore_tags(&job.job_dir()).unwrap().is_none());
        pin_snapshot(&job, &ids[0]).unwrap();
        assert!(pin_snapshot(&job, &ids[0]).is_err(), "already pinned");
        // Retention would prune ids[0..3]; the pin saves
        // ids[0] only, history names it.
        let removed = apply_retention(&job, 1_765_000_000 + 10 * 86_400).unwrap();
        assert_eq!(removed, vec![ids[1].clone(), ids[2].clone()]);
        let left: Vec<String> = list_snapshots(&job).iter().map(|s| s.id.clone()).collect();
        assert_eq!(left, vec![ids[0].clone(), ids[3].clone()]);
        assert!(load_history(&job.job_dir())
            .iter()
            .any(|h| h.message.contains("pinned") && h.message.contains(&ids[0])));
        // Unreadable tags book: retention refuses
        // fail-closed and prunes nothing.
        let tags = restore_tags_path(&job.job_dir());
        fs::write(&tags, "garbage\n").unwrap();
        let err = apply_retention(&job, 1_765_000_000 + 20 * 86_400).unwrap_err();
        assert!(err.to_string().contains("pinned"), "{err}");
        assert_eq!(list_snapshots(&job).len(), 2);
        // Repair the book, unpin, and the snapshot is
        // prunable again (newest still protected).
        fs::remove_file(&tags).unwrap();
        let mut book = RestoreTagsBook::default();
        book.pin_snapshot(&ids[0], 1_765_000_000, 5).unwrap();
        save_restore_tags(&job.job_dir(), &book).unwrap();
        unpin_snapshot(&job, &ids[0]).unwrap();
        assert!(unpin_snapshot(&job, &ids[0]).is_err(), "not pinned");
        let removed = apply_retention(&job, 1_765_000_000 + 20 * 86_400).unwrap();
        assert_eq!(removed, vec![ids[0].clone()]);
        assert_eq!(list_snapshots(&job).len(), 1);
        // Job-dir pin path (CLI) validates the catalog too.
        assert!(pin_snapshot_in_job_dir(&job.job_dir(), &ids[3]).is_ok());
        assert!(pin_snapshot_in_job_dir(&job.job_dir(), "nope").is_err());
        unpin_snapshot_in_job_dir(&job.job_dir(), &ids[3]).unwrap();
    }

    #[test]
    fn disabled_and_missing_source_fail_cleanly() {
        let (_tmp, mut job) = fixture();
        job.enabled = false;
        assert!(run_backup(&job, 1).is_err());
        job.enabled = true;
        job.sources = vec![PathBuf::from("/nonexistent-crabby-backup-source")];
        assert!(matches!(run_backup(&job, 1), Err(BackupError::NotFound(_))));
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_mtime_recorded_restored_and_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let (tmp, job) = fixture();
        let src = &job.sources[0];
        let set_meta = |path: &Path, mode: u32, mtime: u64| {
            let f = fs::OpenOptions::new().write(true).open(path).unwrap();
            f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime))
                .unwrap();
            drop(f);
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let mode_of =
            |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777;
        // Executable script, private file, read-only file.
        set_meta(&src.join("a.txt"), 0o751, 1_600_000_001);
        set_meta(&src.join("sub/b.txt"), 0o600, 1_600_000_002);
        write(&src.join("ro.txt"), "locked");
        set_meta(&src.join("ro.txt"), 0o444, 1_600_000_003);

        let report = run_backup(&job, 1_765_000_000).unwrap();
        let text = report.manifest.to_text();
        assert!(text.contains("mode\t0-documents/a.txt\t0751\n"), "{text}");
        assert!(text.contains("mode\t0-documents/ro.txt\t0444\n"), "{text}");
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), report.manifest);
        // Pre-mode manifests: stripping the records parses as
        // mode-unknown and re-emits byte-identically.
        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("mode\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        let parsed = SnapshotManifest::from_text(&legacy).unwrap();
        assert!(parsed.files.iter().all(|f| f.mode.is_none()));
        assert_eq!(parsed.to_text(), legacy);

        let target = tmp.path().join("restore");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.copied, 3);
        assert_eq!(mode_of(&target.join("0-documents/a.txt")), 0o751);
        assert_eq!(mode_of(&target.join("0-documents/sub/b.txt")), 0o600);
        assert_eq!(mode_of(&target.join("0-documents/ro.txt")), 0o444);
        for (rel, mtime) in [
            ("0-documents/a.txt", 1_600_000_001),
            ("0-documents/sub/b.txt", 1_600_000_002),
            ("0-documents/ro.txt", 1_600_000_003),
        ] {
            let md = fs::symlink_metadata(target.join(rel)).unwrap();
            assert_eq!(modified_unix(&md), mtime, "{rel}");
        }
        // Fully matching target: nothing to do.
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert!(plan
            .actions
            .iter()
            .all(|a| a.kind == RestoreActionKind::Skip));

        // Drift mode+mtime on identical bytes: metadata-only
        // repair, no content write, under FailOnConflict too.
        set_meta(&target.join("0-documents/a.txt"), 0o644, 1_700_000_000);
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        let drifted: Vec<_> = plan
            .actions
            .iter()
            .filter(|a| a.kind == RestoreActionKind::Metadata)
            .collect();
        assert_eq!(drifted.len(), 1);
        assert_eq!(drifted[0].rel_path, "0-documents/a.txt");
        assert_eq!(plan.writable_bytes(), 0);
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.metadata_updated, 1);
        assert_eq!(done.bytes, 0);
        assert_eq!(mode_of(&target.join("0-documents/a.txt")), 0o751);
        let md = fs::symlink_metadata(target.join("0-documents/a.txt")).unwrap();
        assert_eq!(modified_unix(&md), 1_600_000_001);

        // Content tampered after a Metadata plan: execute must
        // refuse rather than bless foreign bytes with old metadata.
        set_meta(&target.join("0-documents/a.txt"), 0o644, 1_700_000_000);
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        fs::write(target.join("0-documents/a.txt"), "tampered!").unwrap();
        assert!(execute_restore(&plan).is_err());

        // Overwriting a read-only restored file works when the
        // snapshot content changed (explicit Overwrite policy).
        fs::set_permissions(src.join("ro.txt"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(src.join("ro.txt"), "unlocked v2").unwrap();
        set_meta(&src.join("ro.txt"), 0o444, 1_600_000_009);
        let report2 = run_backup(&job, 1_765_000_100).unwrap();
        let plan = plan_restore(&report2.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        execute_restore(&plan).unwrap();
        assert_eq!(
            fs::read(target.join("0-documents/ro.txt")).unwrap(),
            b"unlocked v2"
        );
        assert_eq!(mode_of(&target.join("0-documents/ro.txt")), 0o444);
    }

    #[cfg(unix)]
    #[test]
    fn mode_only_change_is_changed_and_mode_splices_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, job) = fixture();
        let first = run_backup(&job, 1_765_000_000).unwrap();
        fs::set_permissions(
            job.sources[0].join("a.txt"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let second = run_backup(&job, 1_765_000_100).unwrap();
        assert_eq!(second.diff.changed, vec!["0-documents/a.txt"]);
        assert_eq!(second.new_chunks, 0, "bytes reused, only mode changed");
        assert_eq!(
            second.manifest.get("0-documents/a.txt").unwrap().mode,
            Some(0o755)
        );
        let _ = first;
        let text = second.manifest.to_text();
        for evil in [
            format!("{text}mode\t0-documents/nope.txt\t0644\n"),
            format!("{text}mode\t0-documents/a.txt\t0644\n"),
            text.replacen(
                "mode\t0-documents/a.txt\t0755",
                "mode\t0-documents/a.txt\t0999",
                1,
            ),
            text.replacen(
                "mode\t0-documents/a.txt\t0755",
                "mode\t0-documents/a.txt\t10000",
                1,
            ),
            text.replacen(
                "mode\t0-documents/a.txt\t0755",
                "mode\t0-documents/a.txt\t-755",
                1,
            ),
        ] {
            assert!(SnapshotManifest::from_text(&evil).is_err(), "{evil}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn dir_metadata_recorded_restored_and_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let (tmp, job) = fixture();
        let src = job.sources[0].clone();
        write(&src.join("shared/s.txt"), "shared");
        write(&src.join("vault/v.txt"), "vault");
        fs::create_dir_all(src.join("hollow/nested")).unwrap();
        let set_dir_meta = |path: &Path, mode: u32, mtime: u64| {
            let f = fs::File::open(path).unwrap();
            f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime))
                .unwrap();
            drop(f);
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let mode_of =
            |path: &Path| fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777;
        // Root, intermediate, empty, sticky and read-only folders.
        // Metadata is stamped last: creating entries moves mtimes.
        set_dir_meta(&src.join("sub"), 0o711, 1_600_000_011);
        set_dir_meta(&src.join("hollow/nested"), 0o700, 1_600_000_012);
        set_dir_meta(&src.join("hollow"), 0o751, 1_600_000_013);
        set_dir_meta(&src.join("shared"), 0o1755, 1_600_000_014);
        set_dir_meta(&src.join("vault"), 0o555, 1_600_000_015);
        set_dir_meta(&src, 0o750, 1_600_000_010);

        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(
            report.dirs, 6,
            "root + sub + hollow + nested + shared + vault"
        );
        let text = report.manifest.to_text();
        assert!(
            text.contains("dir\t0-documents\t1600000010\t0750\n"),
            "{text}"
        );
        assert!(
            text.contains("dir\t0-documents/hollow/nested\t1600000012\t0700\n"),
            "{text}"
        );
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), report.manifest);
        // Pre-dir manifests: stripping the records parses as
        // metadata-unknown and re-emits byte-identically, so the
        // parent-digest chain over them is undisturbed.
        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("dir\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        let parsed = SnapshotManifest::from_text(&legacy).unwrap();
        assert!(parsed.dirs.is_empty());
        assert_eq!(parsed.to_text(), legacy);
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!(verify.dir_metadata_records, 6);
        assert!(
            verify.summary().contains("6 directory metadata records"),
            "{}",
            verify.summary()
        );

        // Fresh restore: every folder lands with recorded
        // mode/mtime, including the read-only vault (metadata
        // stamps after contents, deepest first) and the sticky
        // shared folder.
        let target = tmp.path().join("restore");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert!(
            plan.summary()
                .contains("directory metadata: 6 to apply, 0 already matching, 0 blocked"),
            "{}",
            plan.summary()
        );
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.dir_metadata_applied, 6);
        assert_eq!(done.dir_metadata_skipped, 0);
        for (rel, mode, mtime) in [
            ("0-documents", 0o750, 1_600_000_010),
            ("0-documents/sub", 0o711, 1_600_000_011),
            ("0-documents/hollow/nested", 0o700, 1_600_000_012),
            ("0-documents/hollow", 0o751, 1_600_000_013),
            ("0-documents/shared", 0o1755, 1_600_000_014),
            ("0-documents/vault", 0o555, 1_600_000_015),
        ] {
            assert_eq!(mode_of(&target.join(rel)), mode, "{rel}");
            let md = fs::symlink_metadata(target.join(rel)).unwrap();
            assert_eq!(modified_unix(&md), mtime, "{rel}");
        }
        assert_eq!(
            fs::read_to_string(target.join("0-documents/vault/v.txt")).unwrap(),
            "vault"
        );

        // Fully matching target: directory metadata skips too.
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert!(
            plan.dir_meta
                .iter()
                .all(|d| d.kind == RestoreDirMetaKind::Skip),
            "{:?}",
            plan.dir_meta
        );
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.dir_metadata_applied, 0);
        assert_eq!(done.dir_metadata_skipped, 6);
        assert_eq!(done.bytes, 0);

        // Drift one folder's mode+mtime: metadata-only repair
        // under FailOnConflict, no content written.
        set_dir_meta(&target.join("0-documents/sub"), 0o755, 1_700_000_000);
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        let drifted: Vec<_> = plan
            .dir_meta
            .iter()
            .filter(|d| d.kind == RestoreDirMetaKind::Apply)
            .collect();
        assert_eq!(drifted.len(), 1);
        assert_eq!(drifted[0].rel_path, "0-documents/sub");
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.dir_metadata_applied, 1);
        assert_eq!(done.bytes, 0);
        assert_eq!(mode_of(&target.join("0-documents/sub")), 0o711);
        let md = fs::symlink_metadata(target.join("0-documents/sub")).unwrap();
        assert_eq!(modified_unix(&md), 1_600_000_011);

        // A folder chmod in the source is a recorded change in
        // the next snapshot's diff and in manifest compare; an
        // mtime-only touch is not.
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o705)).unwrap();
        let second = run_backup(&job, 1_765_000_100).unwrap();
        assert_eq!(second.diff.changed_dirs, vec!["0-documents/sub"]);
        assert!(
            second.diff.summary().contains("dir modes ~1"),
            "{}",
            second.diff.summary()
        );
        let cmp = compare::compare_manifests(&report.manifest, &second.manifest);
        assert_eq!(cmp.changed_dirs, vec!["0-documents/sub"]);
        assert!(!cmp.is_identical());
        set_dir_meta(&src.join("sub"), 0o705, 1_700_000_500);
        let third = run_backup(&job, 1_765_000_200).unwrap();
        assert!(third.diff.changed_dirs.is_empty(), "{:?}", third.diff);
        assert_eq!(
            third
                .manifest
                .get_dir("0-documents/sub")
                .unwrap()
                .modified_unix,
            1_700_000_500,
            "fresh mtime is recorded even when it is not a diff"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dir_metadata_blocked_and_fabricated_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();

        // A regular file where a recorded directory belongs:
        // hard conflict under Overwrite, nothing written, the
        // blocking file untouched.
        let target = tmp.path().join("blocked");
        write(&target.join("0-documents/sub"), "blocking file");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let sub = plan
            .dir_meta
            .iter()
            .find(|d| d.rel_path == "0-documents/sub")
            .unwrap();
        assert_eq!(sub.kind, RestoreDirMetaKind::Fail);
        assert!(plan.conflicts() > 0);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::read_to_string(target.join("0-documents/sub")).unwrap(),
            "blocking file"
        );
        assert!(
            !target.join("0-documents/a.txt").exists(),
            "a blocked directory refuses the whole restore before writing"
        );

        // A symlink where a recorded directory belongs: never
        // followed, its target's metadata untouched.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o751)).unwrap();
        let target2 = tmp.path().join("linked");
        fs::create_dir_all(target2.join("0-documents")).unwrap();
        std::os::unix::fs::symlink(&outside, target2.join("0-documents/sub")).unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target2, ConflictPolicy::Overwrite).unwrap();
        let sub = plan
            .dir_meta
            .iter()
            .find(|d| d.rel_path == "0-documents/sub")
            .unwrap();
        assert_eq!(sub.kind, RestoreDirMetaKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o751
        );

        // Fabricated dir-meta: a mode the manifest does not
        // record, and a destination outside the target, are
        // both refused before anything is stamped.
        let target3 = tmp.path().join("fabricated");
        let mut plan =
            plan_restore(&report.snapshot_dir, &target3, ConflictPolicy::Overwrite).unwrap();
        plan.dir_meta[0].mode = Some(0o777);
        assert!(execute_restore(&plan).is_err());
        assert!(!target3.exists());
        let mut plan =
            plan_restore(&report.snapshot_dir, &target3, ConflictPolicy::Overwrite).unwrap();
        plan.dir_meta[0].destination = tmp.path().join("escaped");
        assert!(execute_restore(&plan).is_err());
        assert!(!tmp.path().join("escaped").exists());
        // Stale plan: a file appears at a directory path after
        // planning.
        let plan = plan_restore(&report.snapshot_dir, &target3, ConflictPolicy::Overwrite).unwrap();
        write(&target3.join("0-documents/sub"), "appeared");
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::read_to_string(target3.join("0-documents/sub")).unwrap(),
            "appeared"
        );
    }

    #[test]
    fn dir_record_splices_rejected() {
        let (_tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let text = report.manifest.to_text();
        let dir_line = text
            .lines()
            .find(|l| l.starts_with("dir\t"))
            .unwrap()
            .to_string();
        for evil in [
            format!("{text}{dir_line}\n"),                            // duplicate
            format!("{text}dir\t0-documents/a.txt\t1\t0755\n"),       // dir == file
            format!("{text}dir\t0-documents/a.txt/inner\t1\t0755\n"), // under a file
            format!("{text}dir\t0-documents/new\tsoon\t0755\n"),      // bad mtime
            format!("{text}dir\t0-documents/new\t1\t0999\n"),         // non-octal mode
            format!("{text}dir\t0-documents/new\t1\t10000\n"),        // mode too wide
            format!("{text}dir\t../escape\t1\t0755\n"),               // unsafe path
        ] {
            assert!(SnapshotManifest::from_text(&evil).is_err(), "{evil}");
        }
        // `-` mode (platform with nothing to record) parses as
        // mode-unknown and round-trips.
        let mut parts: Vec<&str> = dir_line.split('\t').collect();
        parts[3] = "-";
        let dashed = text.replacen(&dir_line, &parts.join("\t"), 1);
        let parsed = SnapshotManifest::from_text(&dashed).unwrap();
        assert!(parsed.dirs.iter().any(|d| d.mode.is_none()));
        assert_eq!(parsed.to_text(), dashed);
    }

    #[test]
    fn diff_and_formatting_helpers() {
        let entry = |rel: &str, hash: &str| FileEntry {
            rel_path: rel.into(),
            size: 1,
            modified_unix: 0,
            sha256_hex: hash.into(),
            chunks: Vec::new(),
            mode: None,
            hardlink_of: None,
        };
        let prev = SnapshotManifest {
            version: 1,
            snapshot_id: "s1".into(),
            job_id: "j".into(),
            job_name: "J".into(),
            created_unix: 0,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec![],
            symlinks: vec![],
            dirs: vec![],
            files: vec![entry("a", "1"), entry("b", "2"), entry("c", "3")],
        };
        let cur = vec![entry("a", "1"), entry("b", "changed"), entry("d", "4")];
        let d = diff_against(Some(&prev), &cur);
        assert_eq!(d.added, vec!["d"]);
        assert_eq!(d.changed, vec!["b"]);
        assert_eq!(d.deleted, vec!["c"]);
        assert_eq!(d.unchanged, vec!["a"]);
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KB");
        assert_eq!(format_unix(0), "1970-01-01 00:00 UTC");
        assert_eq!(snapshot_id_for(0), "19700101-000000");
    }

    #[test]
    fn exclude_patterns_prune_directories_and_negations_reinclude() {
        let tmp = TempDir::new("excludes");
        let src = tmp.path().join("documents");
        write(&src.join("keep.txt"), "keep");
        write(&src.join("target/debug/app.bin"), "build output");
        write(&src.join("crates/x/target/lib.rlib"), "more output");
        write(&src.join("build/keep.txt"), "kept by negation");
        write(&src.join("build/junk.bin"), "junk");
        write(&src.join("build/sub/deep.bin"), "deep junk");
        write(&src.join("notes/docs/draft.md"), "draft");
        write(&src.join("docs/final.md"), "final");
        write(&src.join("scratch.tmp/notes.txt"), "tmp dir contents");
        let mut job = BackupJob::new("Documents", vec![src.clone()], tmp.path().join("backups"));
        job.excludes = vec![
            "target".into(),
            "*.tmp".into(),
            "build/".into(),
            "!/build/keep.txt".into(),
            "/docs/*.md".into(),
        ];
        let scan = scan_sources(&job).unwrap();
        let files: Vec<&str> = scan
            .files
            .iter()
            .map(|(f, _)| f.rel_path.as_str())
            .collect();
        assert_eq!(
            files,
            vec![
                "0-documents/build/keep.txt",
                "0-documents/keep.txt",
                "0-documents/notes/docs/draft.md",
            ],
            "pruned subtrees absent, negation kept, anchored pattern only at root"
        );
        // Pruned directories leave no record at all; the excluded
        // build/ is recorded only because keep.txt was kept, and
        // its excluded sub/ (nothing kept) leaves no record.
        let dirs: Vec<&str> = scan.dirs.iter().map(|d| d.rel_path.as_str()).collect();
        assert_eq!(
            dirs,
            vec![
                "0-documents",
                "0-documents/build",
                "0-documents/crates",
                "0-documents/crates/x",
                "0-documents/docs",
                "0-documents/notes",
                "0-documents/notes/docs",
            ]
        );
        // crates/x and docs held only excluded content: empty-dir
        // records, recreated empty. Pruned target/scratch.tmp are
        // not empty dirs and will not be recreated.
        assert_eq!(
            scan.empty_dirs,
            vec![
                "0-documents/crates",
                "0-documents/crates/x",
                "0-documents/docs"
            ]
        );
        // Counted once per pruned directory (target, nested
        // target, scratch.tmp, build/sub), individually for
        // build/junk.bin inside the descended build/, plus
        // docs/final.md. The anchored negation is what lets the
        // other directories prune instead of descending.
        assert_eq!(scan.skipped_excluded, 6);

        // End to end: the manifest carries exactly the scan, the
        // snapshot verifies, and restore recreates no pruned dir.
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(report.skipped_excluded, 6);
        assert!(verify_snapshot(&report.snapshot_dir).unwrap().is_healthy());
        let target = tmp.path().join("restore-here");
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        execute_restore(&plan).unwrap();
        assert_eq!(
            fs::read_to_string(target.join("0-documents/build/keep.txt")).unwrap(),
            "kept by negation"
        );
        assert!(!target.join("0-documents/target").exists());
        assert!(!target.join("0-documents/scratch.tmp").exists());
        assert!(!target.join("0-documents/build/junk.bin").exists());
        assert!(target.join("0-documents/docs").is_dir());
    }

    #[test]
    fn excluded_directory_keeping_nothing_leaves_no_record() {
        // A negation forces the descent, but when it keeps
        // nothing the excluded directory must not come back as an
        // empty-dir record.
        let tmp = TempDir::new("excludes-none-kept");
        let src = tmp.path().join("documents");
        write(&src.join("keep.txt"), "keep");
        write(&src.join("build/junk.bin"), "junk");
        let mut job = BackupJob::new("Documents", vec![src], tmp.path().join("backups"));
        job.excludes = vec!["build/".into(), "!build/absent.txt".into()];
        let scan = scan_sources(&job).unwrap();
        assert_eq!(scan.files.len(), 1);
        assert!(
            scan.dirs.iter().all(|d| d.rel_path != "0-documents/build"),
            "{:?}",
            scan.dirs
        );
        assert!(scan.empty_dirs.is_empty(), "{:?}", scan.empty_dirs);
        assert_eq!(scan.skipped_excluded, 1, "junk.bin counted individually");
    }

    #[test]
    fn source_root_is_never_excluded_and_bad_patterns_fail_validation() {
        let tmp = TempDir::new("excludes-root");
        // A source root literally named like an exclude pattern
        // still backs up its contents.
        let src = tmp.path().join("target");
        write(&src.join("a.txt"), "alpha");
        write(&src.join("inner/target/b.txt"), "pruned");
        let mut job = BackupJob::new("Target", vec![src], tmp.path().join("backups"));
        job.excludes = vec!["target".into()];
        let scan = scan_sources(&job).unwrap();
        let files: Vec<&str> = scan
            .files
            .iter()
            .map(|(f, _)| f.rel_path.as_str())
            .collect();
        assert_eq!(files, vec!["0-target/a.txt"]);

        job.excludes = vec!["a**".into()];
        let err = job.validate().unwrap_err();
        assert!(err.to_string().contains("\"a**\""), "{err}");
        assert!(scan_sources(&job).is_err());
    }

    #[test]
    fn args_and_png() {
        let a = parse_args(["--theme", "dark", "--once"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        let a = parse_args(
            ["--catalog-search-all", "invoice", "--catalog-limit", "25"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.catalog_search_all.as_deref(), Some("invoice"));
        assert_eq!(a.catalog_limit, Some(25));
        assert!(parse_args(["--catalog-limit", "25"].into_iter().map(String::from)).is_err());
        assert!(parse_args(
            ["--catalog-search-all", "x", "--catalog-search", "dir"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["--catalog-search-all", "x", "--catalog-limit", "01"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        // Leap-48 partial/catalog surfaces: one mode at a
        // time, --min-age-secs scoped to discard, canonical
        // numbers only.
        let a = parse_args(
            ["--discard-partials", "dest/docs", "--min-age-secs", "3600"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.discard_partials.as_deref(), Some("dest/docs"));
        assert_eq!(a.min_age_secs, Some(3600));
        assert!(parse_args(["--partials", "dest/docs"].into_iter().map(String::from)).is_ok());
        assert!(parse_args(
            ["--catalog-check", "dest/docs"]
                .into_iter()
                .map(String::from)
        )
        .is_ok());
        assert!(parse_args(["--min-age-secs", "5"].into_iter().map(String::from)).is_err());
        assert!(parse_args(
            ["--partials", "d", "--catalog-check", "d"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["--discard-partials", "d", "--min-age-secs", "01"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["--discard-partials", "d", "--min-age-secs", "-5"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        // Leap-49 envelope commands: one at a time, companion
        // flags scoped, credentials by source name only.
        let a = parse_args(
            [
                "--envelope-seal",
                "a.txt",
                "--envelope-out",
                "a.crabenc",
                "--envelope-recovery",
                "--password-env",
                "CRABBY_PW",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.envelope_seal.as_deref(), Some("a.txt"));
        assert!(a.envelope_recovery);
        assert!(HELP.contains("--envelope-migrate"));
        for bad in [
            vec!["--envelope-seal", "a.txt", "--password-env", "PW"],
            vec!["--envelope-seal", "a.txt", "--envelope-out", "a.crabenc"],
            vec!["--envelope-inspect", "a.crabenc", "--password-env", "PW"],
            vec![
                "--envelope-open",
                "a.crabenc",
                "--envelope-out",
                "a.txt",
                "--password-env",
                "PW",
                "--password-file",
                "pw.txt",
            ],
            vec![
                "--envelope-open",
                "a.crabenc",
                "--envelope-out",
                "a.txt",
                "--password-env",
                "9BAD-NAME",
            ],
            vec![
                "--envelope-reseal",
                "a.crabenc",
                "--password-env",
                "PW",
                "--new-password-env",
                "NEW",
                "--envelope-keep-recovery",
                "--envelope-recovery",
                "--recovery-key-env",
                "RK",
            ],
            vec![
                "--envelope-inspect",
                "a.crabenc",
                "--envelope-verify",
                "b.crabenc",
            ],
            vec!["--password-env", "PW"],
            vec![
                "--envelope-open-snapshot",
                "a.crabenc",
                "--password-env",
                "PW",
            ],
            vec![
                "--envelope-seal",
                "a.txt",
                "--envelope-out",
                "a.crabenc",
                "--password-env",
                "PW",
                "--trusted-key",
                "00",
            ],
        ] {
            assert!(
                parse_args(bad.iter().map(|v| v.to_string())).is_err(),
                "{bad:?}"
            );
        }
        let a = parse_args(
            [
                "--add-job",
                "Docs",
                "--source",
                "/home/user/Documents",
                "--destination",
                "/mnt/backup",
                "--exclude",
                "target",
                "--exclude",
                "!/build/keep.txt",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.excludes, vec!["target", "!/build/keep.txt"]);
        assert!(parse_args(["--exclude"].into_iter().map(String::from)).is_err());
        assert!(HELP.contains("--exclude"));
        let a = parse_args(
            [
                "--exclude-check",
                "--exclude",
                "build/",
                "--exclude-path",
                "build/keep.txt",
                "--exclude-path",
                "src/",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(a.exclude_check);
        assert_eq!(a.exclude_paths, vec!["build/keep.txt", "src/"]);
        assert!(parse_args(["--exclude-path"].into_iter().map(String::from)).is_err());
        assert!(HELP.contains("--exclude-check"));
        let a = parse_args(
            ["--locale", "fr-FR", "--version"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.locale.as_deref(), Some("fr-FR"));
        assert!(a.version);
        let a = parse_args(["--locale=de_DE.UTF-8", "-V"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.locale.as_deref(), Some("de-DE"));
        assert!(a.version);
        assert!(parse_args(["--locale", "ja-JP"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--locale"].into_iter().map(String::from)).is_err());
        // Leap-26 signing-public-key derivation arg.
        let a = parse_args(
            ["--signing-public-key", "/keys/seed.hex"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.signing_public_key.as_deref(), Some("/keys/seed.hex"));
        assert!(parse_args(["--signing-public-key"].into_iter().map(String::from)).is_err());
        assert!(HELP.contains("--signing-public-key"));
        // Drill command shape: plan xor record, measurements
        // and policy only with their command.
        let a = parse_args(
            ["--drill-record", "docs:snap-1", "--drill-mismatches", "0"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.drill_mismatches, Some(0));
        for bad in [
            vec!["--drill-plan", "docs", "--drill-record", "docs:snap-1"],
            vec!["--drill-mismatches", "0"],
            vec!["--drill-plan", "docs", "--drill-finished", "1"],
            vec!["--drill-policy", "policy.txt"],
        ] {
            assert!(
                parse_args(bad.into_iter().map(String::from)).is_err(),
                "drill flag shape must refuse"
            );
        }
        assert!(HELP.contains("--locale") && HELP.contains("--version"));
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn sparse_file_restores_with_hole_bytes_reported() {
        let (tmp, job) = fixture();
        let src = &job.sources[0];
        // Mostly-zero file (VM-image shape) plus the fixture's
        // small text files.
        let mut data = b"header".to_vec();
        data.extend(std::iter::repeat(0u8).take(2 * 1024 * 1024));
        data.extend_from_slice(b"footer");
        fs::write(src.join("vm.img"), &data).unwrap();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("restore-sparse");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let done = execute_restore(&plan).unwrap();
        assert_eq!(fs::read(target.join("0-documents/vm.img")).unwrap(), data);
        assert!(
            done.sparse_bytes >= 1024 * 1024,
            "hole bytes reported: {}",
            done.sparse_bytes
        );
        assert!(done.sparse_bytes <= done.bytes);
    }
}

#[cfg(test)]
mod agent_audit_tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-audit-test-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn backed_up(tag: &str) -> (PathBuf, BackupJob, RunReport) {
        let root = tempdir(tag);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], root.join("dest"));
        let report = run_backup(&job, 1_700_000_000).unwrap();
        (root, job, report)
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_symlink_destination() {
        let (root, _job, report) = backed_up("symlink-restore");
        let outside = root.join("outside.txt");
        fs::write(&outside, b"original").unwrap();
        let target = root.join("target");
        fs::create_dir_all(target.join("0-src")).unwrap();
        std::os::unix::fs::symlink(&outside, target.join("0-src/a.txt")).unwrap();
        // Every policy, including Overwrite, plans this as Fail...
        for policy in [
            ConflictPolicy::Overwrite,
            ConflictPolicy::SkipExisting,
            ConflictPolicy::KeepBoth,
            ConflictPolicy::FailOnConflict,
        ] {
            let plan = plan_restore(&report.snapshot_dir, &target, policy).unwrap();
            assert_eq!(plan.actions[0].kind, RestoreActionKind::Fail, "{policy:?}");
            assert!(execute_restore(&plan).is_err(), "{policy:?}");
            assert_eq!(fs::read(&outside).unwrap(), b"original");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_restore_refuses_fabricated_plan() {
        let (root, _job, report) = backed_up("fabricated");
        let target = root.join("target");
        // A hand-built plan pointing outside target_root must not
        // become an arbitrary-copy primitive.
        let evil = RestorePlan {
            snapshot_id: report.snapshot_id.clone(),
            snapshot_dir: report.snapshot_dir.clone(),
            target_root: target.clone(),
            policy: ConflictPolicy::Overwrite,
            actions: vec![RestoreAction {
                rel_path: "0-src/a.txt".into(),
                source: report.snapshot_dir.join("files/0-src/a.txt"),
                destination: root.join("escaped.txt"),
                kind: RestoreActionKind::Copy,
                size: 5,
                sha256_hex: "ab".repeat(32),
                chunks: vec![],
                modified_unix: 0,
                mode: None,
                hardlink_of: None,
            }],
            empty_dirs: vec![],
            links: vec![],
            dir_meta: vec![],
        };
        assert!(execute_restore(&evil).is_err());
        assert!(!root.join("escaped.txt").exists());
        // Stale plan: destination appeared after planning.
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        fs::create_dir_all(target.join("0-src")).unwrap();
        fs::write(target.join("0-src/a.txt"), b"newer").unwrap();
        assert!(execute_restore(&plan).is_err());
        assert_eq!(fs::read(target.join("0-src/a.txt")).unwrap(), b"newer");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod empty_dir_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-empty-test-{}-{tag}-{n}",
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
            // Restored read-only directories (recorded mode
            // 0555) would block removal of their contents;
            // make folders owner-writable first, best-effort.
            #[cfg(unix)]
            fn loosen(dir: &Path) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        if entry
                            .file_type()
                            .map(|t| t.is_dir() && !t.is_symlink())
                            .unwrap_or(false)
                        {
                            loosen(&entry.path());
                        }
                    }
                }
            }
            #[cfg(unix)]
            loosen(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// Source with nested empties, an excluded-only directory and
    /// a second, entirely empty source root.
    fn fixture() -> (TempDir, BackupJob) {
        let tmp = TempDir::new("fixture");
        let src = tmp.path().join("documents");
        write(&src.join("a.txt"), "alpha");
        write(&src.join("sub/b.txt"), "bravo");
        fs::create_dir_all(src.join("empty/nested/deep")).unwrap();
        write(&src.join("only-tmp/x.tmp"), "excluded");
        let empty_root = tmp.path().join("emptyroot");
        fs::create_dir_all(&empty_root).unwrap();
        let job = BackupJob::new(
            "Documents",
            vec![src, empty_root],
            tmp.path().join("backups"),
        );
        (tmp, job)
    }

    #[test]
    fn empty_dirs_recorded_created_verified_and_restored() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(
            report.manifest.empty_dirs,
            vec![
                "0-documents/empty",
                "0-documents/empty/nested",
                "0-documents/empty/nested/deep",
                "0-documents/only-tmp",
                "1-emptyroot",
            ]
        );
        assert_eq!(report.empty_dirs, 5);
        assert_eq!(report.diff.added_empty_dirs.len(), 5);
        for dir in &report.manifest.empty_dirs {
            assert!(
                report.snapshot_dir.join("files").join(dir).is_dir(),
                "{dir} created in snapshot"
            );
        }
        // Manifest text carries the records and round-trips.
        let text = fs::read_to_string(report.snapshot_dir.join(MANIFEST_NAME)).unwrap();
        assert!(text.contains("empty-dir\t0-documents/empty/nested/deep\n"));
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), report.manifest);

        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!((verify.empty_dirs_checked, verify.empty_dirs_ok), (5, 5));
        assert!(verify.summary().contains("5 empty directories OK"));

        let target = tmp.path().join("restore-here");
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert_eq!(plan.empty_dirs.len(), 5);
        assert!(plan
            .empty_dirs
            .iter()
            .all(|d| d.kind == RestoreDirActionKind::Create));
        assert!(plan.summary().contains("5 to create"));
        let done = execute_restore(&plan).unwrap();
        assert_eq!((done.copied, done.empty_dirs_created), (2, 5));
        assert!(target.join("0-documents/empty/nested/deep").is_dir());
        assert!(target.join("1-emptyroot").is_dir());
        assert_eq!(
            fs::read_to_string(target.join("0-documents/a.txt")).unwrap(),
            "alpha"
        );
        // Restoring again: directories already present skip, files
        // identical skip, nothing is refused.
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert!(plan
            .empty_dirs
            .iter()
            .all(|d| d.kind == RestoreDirActionKind::Skip));
        let done = execute_restore(&plan).unwrap();
        assert_eq!((done.empty_dirs_created, done.empty_dirs_skipped), (0, 5));
    }

    #[test]
    fn dir_that_gains_then_loses_files_moves_in_and_out_of_empty_set() {
        let tmp = TempDir::new("gains");
        let src = tmp.path().join("docs");
        write(&src.join("a.txt"), "alpha");
        fs::create_dir_all(src.join("later")).unwrap();
        let job = BackupJob::new("Docs", vec![src.clone()], tmp.path().join("backups"));

        let first = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(first.manifest.empty_dirs, vec!["0-docs/later"]);

        write(&src.join("later/new.txt"), "now with content");
        let second = run_backup(&job, 1_765_086_400).unwrap();
        assert!(second.manifest.empty_dirs.is_empty());
        assert_eq!(second.diff.deleted_empty_dirs, vec!["0-docs/later"]);
        assert_eq!(second.diff.added, vec!["0-docs/later/new.txt"]);
        assert!(verify_snapshot(&second.snapshot_dir).unwrap().is_healthy());
        // The first snapshot still restores the empty directory.
        let target = tmp.path().join("restore-first");
        let plan =
            plan_restore(&first.snapshot_dir, &target, ConflictPolicy::FailOnConflict).unwrap();
        execute_restore(&plan).unwrap();
        assert!(target.join("0-docs/later").is_dir());

        fs::remove_file(src.join("later/new.txt")).unwrap();
        let third = run_backup(&job, 1_765_172_800).unwrap();
        assert_eq!(third.manifest.empty_dirs, vec!["0-docs/later"]);
        assert_eq!(third.diff.added_empty_dirs, vec!["0-docs/later"]);
        assert_eq!(third.diff.deleted, vec!["0-docs/later/new.txt"]);
        assert!(verify_snapshot(&third.snapshot_dir).unwrap().is_healthy());

        // Compare agrees with the run diffs.
        let cmp = compare_manifests(&first.manifest, &second.manifest);
        assert_eq!(cmp.deleted_empty_dirs, vec!["0-docs/later"]);
        assert!(!cmp.is_identical());
        assert!(compare_manifests(&first.manifest, &first.manifest).is_identical());
    }

    #[test]
    fn old_manifest_without_empty_dir_records_still_works() {
        let tmp = TempDir::new("legacy");
        let src = tmp.path().join("docs");
        write(&src.join("a.txt"), "alpha");
        fs::create_dir_all(src.join("empty")).unwrap();
        let job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));

        // Hand-build a pre-empty-dir snapshot exactly as the old
        // writer did: no empty-dir lines, no empty folder on disk.
        let (size, hash) = hash_file(&job.sources[0].join("a.txt")).unwrap();
        let legacy_id = snapshot_id_for(1_700_000_000);
        let legacy_dir = job.snapshots_dir().join(&legacy_id);
        write(&legacy_dir.join("files/0-docs/a.txt"), "alpha");
        let legacy_text = format!(
            "crabby-backup-manifest\t1\nsnapshot\t{legacy_id}\njob\tdocs\tDocs\ncreated\t1700000000\nparent\t-\nsource\t{}\nfile\t0-docs/a.txt\t{size}\t0\t{hash}\n",
            job.sources[0].display()
        );
        fs::write(legacy_dir.join(MANIFEST_NAME), &legacy_text).unwrap();
        let parsed = SnapshotManifest::from_text(&legacy_text).unwrap();
        assert!(parsed.empty_dirs.is_empty());
        // Canonical text is byte-identical, so the parent-digest
        // chain over legacy manifests is undisturbed.
        assert_eq!(parsed.to_text(), legacy_text);

        let verify = verify_snapshot(&legacy_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!(verify.empty_dirs_checked, 0);
        let target = tmp.path().join("restore-legacy");
        let plan = plan_restore(&legacy_dir, &target, ConflictPolicy::FailOnConflict).unwrap();
        assert!(plan.empty_dirs.is_empty());
        assert_eq!(execute_restore(&plan).unwrap().copied, 1);

        // The next backup chains onto the legacy snapshot and now
        // records the empty directory the old writer dropped.
        let next = run_backup(&job, 1_700_086_400).unwrap();
        assert_eq!(next.manifest.parent_id.as_deref(), Some(legacy_id.as_str()));
        assert_eq!(
            next.manifest.parent_manifest_sha256.as_deref(),
            Some(parsed.digest().as_str())
        );
        assert_eq!(next.manifest.empty_dirs, vec!["0-docs/empty"]);
        assert_eq!(next.diff.added_empty_dirs, vec!["0-docs/empty"]);
        assert!(integrity::verify_chain(&job).is_sound());
    }

    #[test]
    fn manifest_rejects_bad_empty_dir_records() {
        let base = "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tj\tJ\ncreated\t1\nparent\t-\n";
        for bad in [
            format!("{base}empty-dir\t../escape\n"),
            format!("{base}empty-dir\t/abs\n"),
            format!("{base}empty-dir\ta//b\n"),
            format!("{base}empty-dir\ta\nempty-dir\ta\n"),
            format!("{base}empty-dir\ta\textra\n"),
            // Contradicts a file under the claimed-empty directory.
            format!(
                "{base}empty-dir\ta\nfile\ta/b.txt\t1\t0\t{}\n",
                "ab".repeat(32)
            ),
            // Same path as a file.
            format!(
                "{base}empty-dir\ta.txt\nfile\ta.txt\t1\t0\t{}\n",
                "ab".repeat(32)
            ),
        ] {
            assert!(SnapshotManifest::from_text(&bad).is_err(), "{bad:?}");
        }
        // Nested empty dirs are fine.
        let ok = format!("{base}empty-dir\ta\nempty-dir\ta/b\n");
        assert_eq!(
            SnapshotManifest::from_text(&ok).unwrap().empty_dirs,
            vec!["a", "a/b"]
        );
    }

    #[test]
    fn verify_flags_missing_and_unlisted_empty_dirs() {
        let (_tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        fs::remove_dir(
            report
                .snapshot_dir
                .join("files/0-documents/empty/nested/deep"),
        )
        .unwrap();
        fs::create_dir_all(report.snapshot_dir.join("files/0-documents/surprise")).unwrap();
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(!verify.is_healthy());
        assert_eq!(
            verify.missing_empty_dirs,
            vec!["0-documents/empty/nested/deep"]
        );
        assert_eq!(verify.extra_empty_dirs, vec!["0-documents/surprise"]);
        // Repair planning: missing empty dirs need no donor.
        let plan = integrity::plan_repair(&job, &report.snapshot_id).unwrap();
        assert_eq!(
            plan.empty_dirs_to_recreate,
            vec!["0-documents/empty/nested/deep"]
        );
        assert_eq!(plan.extra_empty_dirs, vec!["0-documents/surprise"]);
    }

    #[test]
    fn restore_refuses_when_file_blocks_empty_dir_under_every_policy() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("blocked");
        // A regular file sits where the empty directory belongs.
        write(&target.join("0-documents/empty"), "i am a file");
        for policy in [
            ConflictPolicy::Overwrite,
            ConflictPolicy::SkipExisting,
            ConflictPolicy::KeepBoth,
            ConflictPolicy::FailOnConflict,
        ] {
            let plan = plan_restore(&report.snapshot_dir, &target, policy).unwrap();
            let blocked = plan
                .empty_dirs
                .iter()
                .find(|d| d.rel_path == "0-documents/empty")
                .unwrap();
            assert_eq!(blocked.kind, RestoreDirActionKind::Fail, "{policy:?}");
            assert!(execute_restore(&plan).is_err(), "{policy:?}");
            // Refusal is whole-plan: no file was copied either.
            assert!(!target.join("0-documents/a.txt").exists(), "{policy:?}");
            assert_eq!(
                fs::read_to_string(target.join("0-documents/empty")).unwrap(),
                "i am a file"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_symlink_blocking_empty_dir() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let target = tmp.path().join("linked");
        fs::create_dir_all(target.join("0-documents")).unwrap();
        std::os::unix::fs::symlink(&outside, target.join("0-documents/empty")).unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert!(plan
            .empty_dirs
            .iter()
            .filter(|d| d.rel_path.starts_with("0-documents/empty"))
            .all(|d| d.kind == RestoreDirActionKind::Fail));
        assert!(execute_restore(&plan).is_err());
        assert!(!outside.join("nested").exists(), "never followed");
    }

    #[test]
    fn execute_restore_refuses_fabricated_or_stale_empty_dir_plan() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("target");
        let mut plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        plan.empty_dirs[0].destination = tmp.path().join("escaped");
        assert!(execute_restore(&plan).is_err());
        assert!(!tmp.path().join("escaped").exists());

        // Stale: a Create destination appeared after planning.
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        fs::create_dir_all(target.join("0-documents/empty")).unwrap();
        assert!(execute_restore(&plan).is_err());
        assert!(
            !target.join("0-documents/a.txt").exists(),
            "nothing written"
        );
    }

    #[test]
    fn selective_restore_can_pick_empty_dirs_alone() {
        let (tmp, job) = fixture();
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("selective");
        let selection = RestoreSelection {
            paths: vec!["0-documents/empty/nested".into()],
            prefixes: vec!["1-emptyroot".into()],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
            &selection,
        )
        .unwrap();
        assert!(estimate.unmatched.is_empty(), "{:?}", estimate.unmatched);
        assert_eq!(estimate.files_to_write, 0);
        assert_eq!(estimate.empty_dirs_to_create, 2);
        assert!(estimate.summary().contains("empty directories to create"));
        let done = execute_restore(&plan).unwrap();
        assert_eq!((done.copied, done.empty_dirs_created), (0, 2));
        assert!(target.join("0-documents/empty/nested").is_dir());
        assert!(target.join("1-emptyroot").is_dir());
        assert!(!target.join("0-documents/a.txt").exists());
    }

    #[test]
    fn retention_prune_removes_snapshots_with_empty_dirs() {
        let (_tmp, mut job) = fixture();
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let mut dirs = Vec::new();
        for i in 0..3u64 {
            let r = run_backup(&job, 1_765_000_000 + i * 86_400).unwrap();
            assert_eq!(r.empty_dirs, 5);
            dirs.push(r.snapshot_dir);
        }
        let removed = apply_retention(&job, 1_765_000_000 + 10 * 86_400).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!dirs[0].exists() && !dirs[1].exists());
        assert!(dirs[2].join("files/0-documents/empty/nested/deep").is_dir());
        assert!(verify_snapshot(&dirs[2]).unwrap().is_healthy());
        assert_eq!(list_snapshots(&job).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn planted_symlinks_never_redirect_backup_writes() {
        let (tmp, job) = fixture();
        // Victim directory outside the job destination.
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        // snapshots/ planted as a symlink: backup refuses and
        // nothing lands in the victim.
        fs::create_dir_all(job.job_dir()).unwrap();
        std::os::unix::fs::symlink(&victim, job.snapshots_dir()).unwrap();
        assert!(run_backup(&job, 1_765_000_000).is_err());
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
        fs::remove_file(job.snapshots_dir()).unwrap();
        // ensure_rel_dirs refuses a symlinked component and
        // creates real nested dirs otherwise.
        let root = tmp.path().join("tree");
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("link")).unwrap();
        assert!(ensure_rel_dirs(&root, "link/sub").is_err());
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
        let made = ensure_rel_dirs(&root, "a/b").unwrap();
        assert!(made.is_dir());
        assert!(ensure_rel_dirs(&root, "a/b").is_ok(), "idempotent");
        // A regular file where a directory must go refuses.
        fs::write(root.join("plain"), "x").unwrap();
        assert!(ensure_real_dir(&root.join("plain")).is_err());
        // Job dir itself planted as a symlink: the lock (and
        // therefore the backup) refuses before writing.
        let job2 = BackupJob::new(
            "Other",
            vec![tmp.path().join("src")],
            tmp.path().join("dest2"),
        );
        fs::create_dir_all(tmp.path().join("dest2")).unwrap();
        std::os::unix::fs::symlink(&victim, job2.job_dir()).unwrap();
        assert!(run_backup(&job2, 1_765_000_000).is_err());
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
    }

    #[test]
    fn job_lock_serializes_mutating_operations() {
        let (tmp, mut job) = fixture();
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let first = run_backup(&job, 1_765_000_000).unwrap();
        let _second = run_backup(&job, 1_765_086_400).unwrap();
        // An orphan chunk GC would collect, and a restore plan.
        let orphan_data = b"orphan bytes";
        let orphan_hash = hex(&foundation::crypto::sha256(orphan_data));
        let orphan_path = dedup::chunk_path(&job.chunk_store_dir(), &orphan_hash).unwrap();
        fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        fs::write(&orphan_path, orphan_data).unwrap();
        let gc_plan = dedup::plan_gc(&job).unwrap();
        assert_eq!(gc_plan.unreferenced.len(), 1);
        let target = tmp.path().join("restore-target");
        let restore_plan =
            plan_restore(&first.snapshot_dir, &target, ConflictPolicy::FailOnConflict).unwrap();

        // Another process holds the job (simulated by holding
        // the guard here): every mutating operation refuses with
        // Locked and changes nothing; read-only planning works.
        let held = JobLock::acquire_for_job(&job, "backup").unwrap();
        for err in [
            run_backup(&job, 1_765_172_800).unwrap_err(),
            dedup::execute_gc(&job, &gc_plan).unwrap_err(),
            apply_retention(&job, 1_765_172_800).unwrap_err(),
            execute_restore(&restore_plan).unwrap_err(),
        ] {
            assert!(matches!(err, BackupError::Locked(_)), "{err}");
            assert!(err.to_string().contains("backup by pid"), "{err}");
        }
        assert!(orphan_path.exists(), "GC deleted nothing while locked");
        assert_eq!(list_snapshots(&job).len(), 2, "retention pruned nothing");
        assert!(!target.exists(), "restore wrote nothing while locked");
        assert!(dedup::plan_gc(&job).is_ok(), "GC planning is read-only");
        assert!(
            plan_restore(&first.snapshot_dir, &target, ConflictPolicy::FailOnConflict).is_ok(),
            "restore planning is read-only"
        );
        drop(held);
        assert!(!job.job_dir().join(JOB_LOCK_NAME).exists());

        // Released: the same operations now proceed.
        assert_eq!(dedup::execute_gc(&job, &gc_plan).unwrap().deleted_chunks, 1);
        assert!(!orphan_path.exists());
        execute_restore(&restore_plan).unwrap();
        assert!(target.join("0-documents/a.txt").exists());
        assert_eq!(apply_retention(&job, 1_765_172_800).unwrap().len(), 1);
        assert_eq!(list_snapshots(&job).len(), 1);
    }

    #[test]
    fn job_lock_released_on_error_paths() {
        let (tmp, job) = fixture();
        // Backup error after lock acquisition (source vanished):
        // the lock must not leak.
        fs::remove_dir_all(&job.sources[0]).unwrap();
        assert!(run_backup(&job, 1_765_000_000).is_err());
        assert!(!job.job_dir().join(JOB_LOCK_NAME).exists());
        assert!(!job.job_dir().join(LEGACY_DAEMON_LOCK_NAME).exists());
        write(&job.sources[0].join("a.txt"), "alpha");
        run_backup(&job, 1_765_000_000).unwrap();
        assert!(!job.job_dir().join(JOB_LOCK_NAME).exists());

        // GC execute error under the lock (partial snapshot makes
        // the fresh plan fail closed): released, then retry works.
        let plan = dedup::plan_gc(&job).unwrap();
        let partial = job.snapshots_dir().join(".partial-20990101-000000");
        fs::create_dir_all(&partial).unwrap();
        assert!(dedup::execute_gc(&job, &plan).is_err());
        assert!(!job.job_dir().join(JOB_LOCK_NAME).exists());
        fs::remove_dir_all(&partial).unwrap();
        dedup::execute_gc(&job, &plan).unwrap();
        let _ = tmp;
    }

    #[cfg(unix)]
    fn link(target: &str, path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_preserved_verified_restored_and_diffed() {
        let tmp = TempDir::new("links");
        let src = tmp.path().join("documents");
        write(&src.join("a.txt"), "alpha");
        write(&src.join("sub/b.txt"), "bravo");
        link("a.txt", &src.join("link-file"));
        link("sub", &src.join("link-dir"));
        link("no/such/place", &src.join("dangling"));
        let abs_target = src.join("a.txt").display().to_string();
        link(&abs_target, &src.join("abs"));
        link("../a.txt", &src.join("only-links/inner"));
        link("a.txt", &src.join("skip.tmp"));
        let _sock = std::os::unix::net::UnixListener::bind(src.join("sock")).unwrap();
        let mut job = BackupJob::new("Documents", vec![src.clone()], tmp.path().join("backups"));
        job.excludes = vec!["*.tmp".into()];
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(report.symlinks, 5, "{:?}", report.manifest.symlinks);
        assert_eq!(report.symlinks_not_stored, 0);
        assert_eq!(report.skipped_excluded, 1);
        assert_eq!(report.skipped_special, 1);
        assert_eq!(report.skipped_symlinks, 0);
        // A directory holding only a link is not empty.
        assert!(!report
            .manifest
            .empty_dirs
            .contains(&"0-documents/only-links".to_string()));
        let get = |rel: &str| report.manifest.get_link(rel).unwrap();
        assert_eq!(get("0-documents/link-file").target, "a.txt");
        assert_eq!(
            get("0-documents/link-file").target_kind,
            LinkTargetKind::File
        );
        assert_eq!(get("0-documents/link-dir").target_kind, LinkTargetKind::Dir);
        assert_eq!(
            get("0-documents/dangling").target_kind,
            LinkTargetKind::Unknown
        );
        assert_eq!(get("0-documents/abs").target, abs_target);
        assert!(report.manifest.symlinks.iter().all(|l| l.stored));

        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());
        assert_eq!((verify.links_checked, verify.links_ok), (5, 5));
        assert!(verify.summary().contains("5 symlinks OK"));

        let target = tmp.path().join("restore");
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert_eq!(plan.links.len(), 5);
        assert!(plan
            .links
            .iter()
            .all(|l| l.kind == RestoreLinkActionKind::Create));
        assert!(plan.summary().contains("symlinks: 5 to create"));
        let done = execute_restore(&plan).unwrap();
        assert_eq!(done.links_created, 5);
        let read = |rel: &str| {
            fs::read_link(target.join(rel))
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(read("0-documents/link-file"), "a.txt");
        assert_eq!(read("0-documents/link-dir"), "sub");
        assert_eq!(read("0-documents/dangling"), "no/such/place");
        assert_eq!(read("0-documents/abs"), abs_target);
        assert_eq!(read("0-documents/only-links/inner"), "../a.txt");
        // Restoring again over identical links skips them all.
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert!(plan
            .links
            .iter()
            .all(|l| l.kind == RestoreLinkActionKind::Skip));
        assert_eq!(execute_restore(&plan).unwrap().links_skipped, 5);

        // Retarget + delete + add: the diff names each.
        fs::remove_file(src.join("link-file")).unwrap();
        link("sub/b.txt", &src.join("link-file"));
        fs::remove_file(src.join("dangling")).unwrap();
        link("a.txt", &src.join("new-link"));
        let report2 = run_backup(&job, 1_765_003_600).unwrap();
        assert_eq!(report2.diff.changed_links, vec!["0-documents/link-file"]);
        assert_eq!(report2.diff.deleted_links, vec!["0-documents/dangling"]);
        assert_eq!(report2.diff.added_links, vec!["0-documents/new-link"]);
        assert!(report2
            .diff
            .unchanged_links
            .contains(&"0-documents/link-dir".to_string()));
        assert!(report2.diff.summary().contains("links +1 ~1 -1"));

        // Tamper with the stored copies: retargeted, missing and
        // unlisted links are all caught, and repair planning
        // offers recreation from the manifest record.
        let files = report2.snapshot_dir.join("files/0-documents");
        fs::remove_file(files.join("link-dir")).unwrap();
        link("elsewhere", &files.join("link-dir"));
        fs::remove_file(files.join("abs")).unwrap();
        link("a.txt", &files.join("planted"));
        let verify = verify_snapshot(&report2.snapshot_dir).unwrap();
        assert!(!verify.is_healthy());
        assert!(verify.corrupt.contains(&"0-documents/link-dir".to_string()));
        assert!(verify.missing.contains(&"0-documents/abs".to_string()));
        assert!(verify.extra.contains(&"0-documents/planted".to_string()));
        let repair = integrity::plan_repair(&job, &report2.snapshot_id).unwrap();
        let recreate: Vec<&str> = repair
            .symlinks_to_recreate
            .iter()
            .map(|l| l.rel_path.as_str())
            .collect();
        assert!(recreate.contains(&"0-documents/link-dir"), "{recreate:?}");
        assert!(recreate.contains(&"0-documents/abs"), "{recreate:?}");
        assert!(!repair
            .unrecoverable
            .contains(&"0-documents/link-dir".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn restore_link_conflict_policies_and_fabrication() {
        let tmp = TempDir::new("link-policies");
        let src = tmp.path().join("src");
        write(&src.join("a.txt"), "alpha");
        link("a.txt", &src.join("link"));
        let job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));
        let report = run_backup(&job, 1_765_000_000).unwrap();
        let target = tmp.path().join("restore");
        write(&target.join("0-src/other.txt"), "other");
        link("other.txt", &target.join("0-src/link"));

        // Overwrite replaces the different link, never its target.
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Replace);
        assert_eq!(execute_restore(&plan).unwrap().links_replaced, 1);
        assert_eq!(
            fs::read_link(target.join("0-src/link")).unwrap().to_str(),
            Some("a.txt")
        );
        assert_eq!(
            fs::read_to_string(target.join("0-src/other.txt")).unwrap(),
            "other"
        );

        // SkipExisting leaves a different link; KeepBoth renames
        // beside it; FailOnConflict refuses everything.
        fs::remove_file(target.join("0-src/link")).unwrap();
        link("other.txt", &target.join("0-src/link"));
        let plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::SkipExisting).unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Skip);
        assert_eq!(execute_restore(&plan).unwrap().links_skipped, 1);
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::KeepBoth).unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Rename);
        assert_eq!(execute_restore(&plan).unwrap().links_renamed, 1);
        assert_eq!(
            fs::read_link(target.join("0-src/link.restored"))
                .unwrap()
                .to_str(),
            Some("a.txt")
        );
        assert_eq!(
            fs::read_link(target.join("0-src/link")).unwrap().to_str(),
            Some("other.txt")
        );
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert!(fs::symlink_metadata(target.join("0-src/link.restored-2")).is_err());

        // A regular file blocking the link is never deleted,
        // Overwrite included; KeepBoth goes beside it (past the
        // dangling-name check: link.restored is taken).
        fs::remove_file(target.join("0-src/link")).unwrap();
        write(&target.join("0-src/link"), "mine");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(
            fs::read_to_string(target.join("0-src/link")).unwrap(),
            "mine"
        );
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::KeepBoth).unwrap();
        assert_eq!(execute_restore(&plan).unwrap().links_renamed, 1);
        assert_eq!(
            fs::read_link(target.join("0-src/link.restored-2"))
                .unwrap()
                .to_str(),
            Some("a.txt")
        );

        // A symlinked ancestor is a hard conflict.
        let target2 = tmp.path().join("restore2");
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::create_dir_all(&target2).unwrap();
        std::os::unix::fs::symlink(&elsewhere, target2.join("0-src")).unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target2, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(plan.links[0].kind, RestoreLinkActionKind::Fail);
        assert!(execute_restore(&plan).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

        // Fabricated link target (not in the manifest) refused;
        // destination appearing after planning refused.
        let target3 = tmp.path().join("restore3");
        let mut plan =
            plan_restore(&report.snapshot_dir, &target3, ConflictPolicy::Overwrite).unwrap();
        plan.links[0].target = "/etc/passwd".into();
        assert!(execute_restore(&plan).is_err());
        assert!(fs::symlink_metadata(target3.join("0-src/link")).is_err());
        let plan = plan_restore(&report.snapshot_dir, &target3, ConflictPolicy::Overwrite).unwrap();
        link("a.txt", &target3.join("0-src/link"));
        assert!(execute_restore(&plan).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_source_root_and_non_utf8_target() {
        let tmp = TempDir::new("link-root");
        let real = tmp.path().join("real");
        write(&real.join("a.txt"), "alpha");
        let root_link = tmp.path().join("linked-docs");
        std::os::unix::fs::symlink(&real, &root_link).unwrap();
        let job = BackupJob::new("Docs", vec![root_link], tmp.path().join("backups"));
        let report = run_backup(&job, 1_765_000_000).unwrap();
        assert_eq!(report.manifest.files.len(), 0);
        assert_eq!(report.symlinks, 1);
        assert_eq!(report.manifest.symlinks[0].rel_path, "0-linked-docs");
        assert_eq!(report.manifest.symlinks[0].target_kind, LinkTargetKind::Dir);
        let target = tmp.path().join("restore");
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        assert_eq!(execute_restore(&plan).unwrap().links_created, 1);
        assert_eq!(fs::read_link(target.join("0-linked-docs")).unwrap(), real);

        // Non-UTF-8 target: counted as skipped, never mangled.
        use std::os::unix::ffi::OsStrExt;
        let src = tmp.path().join("src2");
        fs::create_dir_all(&src).unwrap();
        std::os::unix::fs::symlink(
            std::ffi::OsStr::from_bytes(b"bad\xfftarget"),
            src.join("bad"),
        )
        .unwrap();
        let job2 = BackupJob::new("Docs2", vec![src], tmp.path().join("backups2"));
        let scan = scan_sources(&job2).unwrap();
        assert_eq!(scan.symlinks.len(), 0);
        assert_eq!(scan.skipped_symlinks, 1);
    }

    #[test]
    fn symlink_manifest_splices_rejected() {
        let m = SnapshotManifest {
            version: 1,
            snapshot_id: "20261215-020000".into(),
            job_id: "docs".into(),
            job_name: "Docs".into(),
            created_unix: 1,
            parent_id: None,
            parent_manifest_sha256: None,
            sources: vec![],
            empty_dirs: vec!["0-docs/empty".into()],
            symlinks: vec![SymlinkEntry {
                rel_path: "0-docs/link".into(),
                target: "a.txt".into(),
                target_kind: LinkTargetKind::File,
                stored: true,
            }],
            dirs: vec![],
            files: vec![FileEntry {
                rel_path: "0-docs/a.txt".into(),
                size: 1,
                modified_unix: 1,
                sha256_hex: "ab".repeat(32),
                chunks: Vec::new(),
                mode: None,
                hardlink_of: None,
            }],
        };
        let text = m.to_text();
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), m);
        for evil in [
            // duplicate record
            format!("{text}symlink\t0-docs/link\tfile\t1\ta.txt\n"),
            // bad kind / stored flag / empty target
            text.replace(
                "symlink\t0-docs/link\tfile\t1",
                "symlink\t0-docs/link\tweird\t1",
            ),
            text.replace(
                "symlink\t0-docs/link\tfile\t1",
                "symlink\t0-docs/link\tfile\t2",
            ),
            text.replace(
                "symlink\t0-docs/link\tfile\t1\ta.txt",
                "symlink\t0-docs/link\tfile\t1\t",
            ),
            // link colliding with / under / above other records
            text.replace("0-docs/link", "0-docs/a.txt"),
            text.replace("0-docs/link", "0-docs/a.txt/inner"),
            text.replace("0-docs/link", "0-docs/empty/inner"),
            format!("{text}file\t0-docs/link/inner\t1\t1\t{}\n", "cd".repeat(32)),
            // unsafe rel path
            text.replace("0-docs/link", "../escape"),
        ] {
            assert!(
                SnapshotManifest::from_text(&evil).is_err(),
                "accepted splice: {evil}"
            );
        }
        // Legacy manifest without symlink records parses empty.
        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("symlink\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(SnapshotManifest::from_text(&legacy)
            .unwrap()
            .symlinks
            .is_empty());
    }

    #[test]
    fn lock_break_args_parse() {
        let a = parse_args(["--lock-break-plan", "docs"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.lock_break_plan.as_deref(), Some("docs"));
        let a = parse_args(
            ["--lock-break-execute", "docs:abc123"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.lock_break_execute.as_deref(), Some("docs:abc123"));
        assert!(parse_args(["--lock-break-plan"].into_iter().map(String::from)).is_err());
        assert!(HELP.contains("--lock-break-execute"));
    }
}

#[cfg(all(test, unix))]
mod hardlink_tests {
    use super::*;
    use crate::compare::{compare_manifests, plan_selective_restore, RestoreSelection};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-hardlink-{}-{tag}-{n}",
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

    /// a.txt and sub/b.txt are one inode; c.txt duplicates the
    /// content in its own inode; d.txt and z.txt differ.
    fn fixture(tag: &str) -> (TempDir, BackupJob, RunReport) {
        let tmp = TempDir::new(tag);
        let src = tmp.path().join("docs");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"shared body").unwrap();
        fs::hard_link(src.join("a.txt"), src.join("sub/b.txt")).unwrap();
        fs::write(src.join("c.txt"), b"shared body").unwrap();
        fs::write(src.join("d.txt"), b"different").unwrap();
        fs::write(src.join("z.txt"), b"shared body").unwrap();
        let job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));
        let report = run_backup(&job, 1_765_000_000).unwrap();
        (tmp, job, report)
    }

    #[test]
    fn backup_records_and_restore_recreates_one_inode() {
        let (tmp, _job, report) = fixture("roundtrip");
        assert_eq!(report.hardlinks, 1);
        let manifest = &report.manifest;
        assert_eq!(
            manifest
                .get("0-docs/sub/b.txt")
                .unwrap()
                .hardlink_of
                .as_deref(),
            Some("0-docs/a.txt")
        );
        // Duplicate content in a separate inode is not merged.
        assert_eq!(manifest.get("0-docs/c.txt").unwrap().hardlink_of, None);
        assert_eq!(manifest.get("0-docs/z.txt").unwrap().hardlink_of, None);
        let text = manifest.to_text();
        assert!(text.contains("hardlink\t0-docs/sub/b.txt\t0-docs/a.txt\n"));
        assert_eq!(SnapshotManifest::from_text(&text).unwrap(), *manifest);
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{}", verify.summary());

        let target = tmp.path().join("target");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        assert_eq!(plan.writable_bytes(), manifest.total_bytes() - 11);
        assert!(
            plan.summary().contains("1 hard link(s)"),
            "{}",
            plan.summary()
        );
        let restored = execute_restore(&plan).unwrap();
        assert_eq!(restored.hardlinks_created, 1);
        assert_eq!(restored.bytes, manifest.total_bytes() - 11);
        let a = target.join("0-docs/a.txt");
        let b = target.join("0-docs/sub/b.txt");
        assert!(same_file(&a, &b), "restored paths share one inode");
        assert!(!same_file(&a, &target.join("0-docs/c.txt")));
        // One inode means an edit through either path is the
        // same file, exactly as in the source.
        fs::write(&a, b"edited once").unwrap();
        assert_eq!(fs::read(&b).unwrap(), b"edited once");

        // Restoring the recorded bytes again over the linked
        // pair is a plain skip: no re-link churn.
        fs::write(&a, b"shared body").unwrap();
        // Stamp the recorded mtime back (the edit moved it);
        // one inode, so this stamps both paths.
        let recorded = manifest.get("0-docs/a.txt").unwrap();
        fs::File::options()
            .write(true)
            .open(&a)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(recorded.modified_unix))
            .unwrap();
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        let secondary = plan
            .actions
            .iter()
            .find(|x| x.rel_path == "0-docs/sub/b.txt")
            .unwrap();
        assert_eq!(secondary.kind, RestoreActionKind::Skip);
        assert_eq!(execute_restore(&plan).unwrap().hardlinks_created, 0);
    }

    #[test]
    fn identical_separate_secondary_relinks_and_fallbacks_copy() {
        let (tmp, _job, report) = fixture("fallback");
        let target = tmp.path().join("target");
        let plan = plan_restore(&report.snapshot_dir, &target, ConflictPolicy::Overwrite).unwrap();
        execute_restore(&plan).unwrap();
        // Replace the secondary with an identical separate copy,
        // metadata stamped to the record: content is right, the
        // link is gone, so the next restore re-links it as a
        // metadata-only action under every policy.
        let b = target.join("0-docs/sub/b.txt");
        fs::remove_file(&b).unwrap();
        fs::write(&b, b"shared body").unwrap();
        let recorded = report.manifest.get("0-docs/sub/b.txt").unwrap();
        fs::File::options()
            .write(true)
            .open(&b)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(recorded.modified_unix))
            .unwrap();
        assert!(!same_file(&target.join("0-docs/a.txt"), &b));
        let plan = plan_restore(
            &report.snapshot_dir,
            &target,
            ConflictPolicy::FailOnConflict,
        )
        .unwrap();
        let secondary = plan
            .actions
            .iter()
            .find(|x| x.rel_path == "0-docs/sub/b.txt")
            .unwrap();
        assert_eq!(secondary.kind, RestoreActionKind::Metadata);
        let restored = execute_restore(&plan).unwrap();
        assert_eq!(restored.hardlinks_created, 1);
        assert!(same_file(&target.join("0-docs/a.txt"), &b));

        // Selective restore of the secondary alone copies its
        // verified bytes and creates no primary.
        let solo = tmp.path().join("solo");
        let selection = RestoreSelection {
            paths: vec!["0-docs/sub/b.txt".into()],
            prefixes: vec![],
        };
        let (plan, estimate) = plan_selective_restore(
            &report.snapshot_dir,
            &solo,
            ConflictPolicy::Overwrite,
            &selection,
        )
        .unwrap();
        assert_eq!(estimate.hardlinks_to_create, 0);
        assert_eq!(estimate.bytes_to_write, 11);
        let restored = execute_restore(&plan).unwrap();
        assert_eq!(restored.hardlinks_created, 0);
        assert_eq!(restored.bytes, 11);
        assert_eq!(
            fs::read(solo.join("0-docs/sub/b.txt")).unwrap(),
            b"shared body"
        );
        assert!(!solo.join("0-docs/a.txt").exists());

        // A primary skipped over different bytes is never
        // linked to: the secondary lands its own copy.
        let blocked = tmp.path().join("blocked");
        fs::create_dir_all(blocked.join("0-docs")).unwrap();
        fs::write(blocked.join("0-docs/a.txt"), b"wrong bytes!").unwrap();
        let plan =
            plan_restore(&report.snapshot_dir, &blocked, ConflictPolicy::SkipExisting).unwrap();
        let secondary = plan
            .actions
            .iter()
            .find(|x| x.rel_path == "0-docs/sub/b.txt")
            .unwrap();
        assert_eq!(secondary.hardlink_of, None);
        let restored = execute_restore(&plan).unwrap();
        assert_eq!(restored.hardlinks_created, 0);
        assert_eq!(
            fs::read(blocked.join("0-docs/sub/b.txt")).unwrap(),
            b"shared body"
        );
        assert_eq!(
            fs::read(blocked.join("0-docs/a.txt")).unwrap(),
            b"wrong bytes!"
        );
    }

    #[test]
    fn hardlink_manifest_splices_rejected_and_relationship_diffs() {
        let (_tmp, _job, report) = fixture("splice");
        let text = report.manifest.to_text();
        for evil in [
            // Duplicate record.
            format!("{text}hardlink\t0-docs/sub/b.txt\t0-docs/a.txt\n"),
            // Unknown primary.
            format!("{text}hardlink\t0-docs/c.txt\t0-docs/nope.txt\n"),
            // Primary does not sort first.
            format!("{text}hardlink\t0-docs/a.txt\t0-docs/sub/b.txt\n"),
            // Chain: the primary is itself a secondary.
            format!("{text}hardlink\t0-docs/z.txt\t0-docs/sub/b.txt\n"),
            // Different inode: hash/size/mtime disagree.
            format!("{text}hardlink\t0-docs/d.txt\t0-docs/a.txt\n"),
            // Self-link.
            format!("{text}hardlink\t0-docs/c.txt\t0-docs/c.txt\n"),
        ] {
            assert!(
                SnapshotManifest::from_text(&evil).is_err(),
                "accepted splice: {evil}"
            );
        }
        // Legacy manifest without hardlink records parses empty.
        let legacy: String = text
            .lines()
            .filter(|l| !l.starts_with("hardlink\t"))
            .map(|l| format!("{l}\n"))
            .collect();
        let legacy = SnapshotManifest::from_text(&legacy).unwrap();
        assert!(legacy.files.iter().all(|f| f.hardlink_of.is_none()));

        // Gaining the relationship is a change in both diffs,
        // even though no byte moved.
        let diff = diff_against(Some(&legacy), &report.manifest.files);
        assert_eq!(diff.changed, vec!["0-docs/sub/b.txt".to_string()]);
        let compared = compare_manifests(&legacy, &report.manifest);
        assert_eq!(compared.changed, vec!["0-docs/sub/b.txt".to_string()]);
    }

    #[test]
    fn excluded_primary_leaves_secondary_a_plain_file() {
        let tmp = TempDir::new("excluded");
        let src = tmp.path().join("docs");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"shared body").unwrap();
        fs::hard_link(src.join("a.txt"), src.join("sub/b.txt")).unwrap();
        let mut job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));
        job.excludes = vec!["a.txt".into()];
        let scan = scan_sources(&job).unwrap();
        assert_eq!(scan.files.len(), 1);
        assert_eq!(scan.files[0].0.rel_path, "0-docs/sub/b.txt");
        assert_eq!(scan.files[0].0.hardlink_of, None);
    }

    #[test]
    fn leap1_manifest_caps_and_rel_path_bounds() {
        // Over-long rel path / component / control chars refused.
        assert!(check_rel_path(&"a".repeat(8193)).is_err());
        assert!(check_rel_path(&format!("0-docs/{}", "a".repeat(1025))).is_err());
        assert!(check_rel_path("0-docs/a\u{7}b").is_err());
        assert!(check_rel_path("0-docs/ok.txt").is_ok());
        // Header field caps.
        let text = format!(
            "crabby-backup-manifest\t1\nsnapshot\t{}\njob\tdocs\tDocs\ncreated\t1\nparent\t-\n",
            "x".repeat(257)
        );
        assert!(SnapshotManifest::from_text(&text).is_err());
    }

    #[test]
    fn leap1_history_tail_bound_and_symlink_refusal() {
        let tmp = TempDir::new("history-leap1");
        let job_dir = tmp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        // Oversize history: only the bounded tail is read, the
        // newest entry survives, no unbounded allocation.
        let mut big = String::new();
        for i in 0..200_000u64 {
            big.push_str(
                &HistoryEntry {
                    unix: i,
                    job_id: "docs".into(),
                    event: HistoryEvent::BackupCompleted,
                    snapshot_id: format!("snap-{i}"),
                    files: 1,
                    bytes: 1,
                    message: "x".repeat(40),
                }
                .to_line(),
            );
        }
        assert!(big.len() as u64 > MAX_HISTORY_READ_BYTES);
        fs::write(job_dir.join(HISTORY_NAME), &big).unwrap();
        let loaded = load_history(&job_dir);
        assert!(!loaded.is_empty() && loaded.len() < 200_000);
        assert_eq!(loaded.last().unwrap().snapshot_id, "snap-199999");
        #[cfg(unix)]
        {
            // Planted symlink history.log: append refused, victim
            // untouched.
            let victim = tmp.path().join("victim.txt");
            fs::write(&victim, "keep me").unwrap();
            fs::remove_file(job_dir.join(HISTORY_NAME)).unwrap();
            std::os::unix::fs::symlink(&victim, job_dir.join(HISTORY_NAME)).unwrap();
            let entry = HistoryEntry {
                unix: 1,
                job_id: "docs".into(),
                event: HistoryEvent::BackupCompleted,
                snapshot_id: "s".into(),
                files: 0,
                bytes: 0,
                message: "evil".into(),
            };
            assert!(append_history(&job_dir, &entry).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");
        }
    }

    #[test]
    fn leap1_fabricated_file_action_refused_by_manifest_crosscheck() {
        let tmp = TempDir::new("fabricated-leap1");
        let src = tmp.path().join("docs");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let job = BackupJob::new("Docs", vec![src], tmp.path().join("backups"));
        let report = run_backup(&job, 1_700_000_000).unwrap();
        let target = tmp.path().join("restore");
        let mut plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::SkipExisting).unwrap();
        // Tamper with the planned hash: structurally plausible,
        // but not what the manifest records.
        plan.actions[0].sha256_hex = "0".repeat(64);
        assert!(execute_restore(&plan).is_err());
        assert!(!target.join("0-docs/a.txt").exists());
        // Snapshot-id mismatch also refused.
        let mut plan =
            plan_restore(&report.snapshot_dir, &target, ConflictPolicy::SkipExisting).unwrap();
        plan.snapshot_id = "19990101-000000".into();
        assert!(execute_restore(&plan).is_err());
    }

    #[test]
    fn leap2_reserved_and_trailing_dot_paths_refused() {
        for bad in [
            "0-docs/CON",
            "0-docs/con.txt",
            "0-docs/NUL",
            "0-docs/com1.log",
            "0-docs/LPT9",
            "0-docs/file.",
            "0-docs/file ",
            "0-docs/dir./a.txt",
        ] {
            assert!(check_rel_path(bad).is_err(), "{bad}");
        }
        for ok in [
            "0-docs/console.txt",
            "0-docs/com10",
            "0-docs/a.b",
            "0-docs/COM0",
        ] {
            assert!(check_rel_path(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn leap2_case_collisions_refused_at_parse_and_scan_check() {
        assert!(check_case_collisions(["0-docs/A.txt", "0-docs/a.txt"].into_iter()).is_err());
        assert!(check_case_collisions(["0-Docs/a.txt", "0-docs/b.txt"].into_iter()).is_err());
        assert!(check_case_collisions(["0-docs/a.txt", "0-docs/b.txt"].into_iter()).is_ok());
        // Manifest-level: two files differing only by case.
        let hash = "a".repeat(64);
        let text = format!(
            "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tdocs\tDocs\ncreated\t1\nparent\t-\nsource\t/src\nfile\t0-docs/A.txt\t1\t1\t{hash}\nfile\t0-docs/a.txt\t1\t1\t{hash}\n"
        );
        assert!(SnapshotManifest::from_text(&text).is_err());
        // Self-parent and duplicated sources are splicing.
        let text = format!(
            "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tdocs\tDocs\ncreated\t1\nparent\ts1\nsource\t/src\n"
        );
        assert!(SnapshotManifest::from_text(&text).is_err());
        let text = "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tdocs\tDocs\ncreated\t1\nparent\t-\nsource\t/src\nsource\t/src\n";
        assert!(SnapshotManifest::from_text(text).is_err());
    }

    #[test]
    fn leap2_retention_bounds_and_prune_safety() {
        let r = Retention {
            keep_last: 1,
            keep_days: Some(u64::MAX),
        };
        let snaps = vec![
            ("old".to_string(), 0u64),
            ("new".to_string(), 1_700_000_000u64),
        ];
        // Saturating age math: no overflow panic, nothing pruned
        // while keep_days is effectively forever.
        assert!(r.prune_candidates(&snaps, 1_700_000_100).is_empty());
        // Future-dated newest-by-position duplicate: keep wins,
        // id emitted at most once.
        let r = Retention {
            keep_last: 1,
            keep_days: None,
        };
        let snaps = vec![
            ("dup".to_string(), 0u64),
            ("mid".to_string(), 10u64),
            ("dup".to_string(), 20u64),
        ];
        assert_eq!(r.prune_candidates(&snaps, 100), vec!["mid".to_string()]);
        // Job validation caps.
        let mut job = BackupJob::new(
            "Docs",
            vec![PathBuf::from("/src"), PathBuf::from("/src/sub")],
            PathBuf::from("/dst"),
        );
        assert!(job.validate().is_err(), "overlapping sources");
        job.sources = vec![PathBuf::from("/src")];
        job.retention.keep_days = Some(MAX_KEEP_DAYS + 1);
        assert!(job.validate().is_err());
        job.retention.keep_days = Some(30);
        job.retention.keep_last = MAX_KEEP_LAST + 1;
        assert!(job.validate().is_err());
        job.retention.keep_last = 7;
        assert!(job.validate().is_ok());
    }

    #[test]
    fn manifest_header_extra_fields_and_controls_are_refused() {
        let base = "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tj\tJob\ncreated\t100\nparent\t-\nsource\t/src\n";
        assert!(SnapshotManifest::from_text(base).is_ok());
        for evil in [
            base.replace("snapshot\ts1", "snapshot\ts1\textra"),
            base.replace("created\t100", "created\t100\tgarbage"),
            base.replace("job\tj\tJob", "job\tj\tJob\textra"),
            base.replace("source\t/src", "source\t/src\textra"),
            base.replace("parent\t-", "parent\t-\textra"),
            // ESC smuggled through percent-escaping or raw.
            base.replace("job\tj\tJob", "job\tj\tJob%1B[31m"),
            base.replace("snapshot\ts1", "snapshot\ts%1B1"),
            base.replace("job\tj\tJob", "job\tj%00x\tJob"),
        ] {
            assert!(SnapshotManifest::from_text(&evil).is_err(), "{evil:?}");
        }
    }

    #[test]
    fn proof5_signing_seed_outside_sources_and_destination() {
        let mut job = BackupJob::new(
            "Docs",
            vec![PathBuf::from("/data/docs")],
            PathBuf::from("/backups"),
        );
        job.signing_key_file = Some(PathBuf::from("/data/docs/seed.txt"));
        assert!(job.validate().is_err(), "seed inside source accepted");
        job.signing_key_file = Some(PathBuf::from("/backups/seed.txt"));
        assert!(job.validate().is_err(), "seed inside destination accepted");
        job.signing_key_file = Some(PathBuf::from("/keys/seed.txt"));
        assert!(job.validate().is_ok());
    }

    #[test]
    fn proof5_writable_bytes_saturates() {
        let action = |rel: &str, size: u64| RestoreAction {
            rel_path: rel.into(),
            source: PathBuf::from("/snap/files/x"),
            destination: PathBuf::from("/target/x"),
            kind: RestoreActionKind::Copy,
            size,
            sha256_hex: String::new(),
            chunks: Vec::new(),
            modified_unix: 0,
            mode: None,
            hardlink_of: None,
        };
        let plan = RestorePlan {
            snapshot_id: "s".into(),
            snapshot_dir: PathBuf::from("/snap"),
            target_root: PathBuf::from("/target"),
            policy: ConflictPolicy::SkipExisting,
            actions: vec![action("a", u64::MAX / 2 + 1), action("b", u64::MAX / 2 + 1)],
            empty_dirs: Vec::new(),
            links: Vec::new(),
            dir_meta: Vec::new(),
        };
        assert_eq!(plan.writable_bytes(), u64::MAX);
        assert_eq!(
            crate::compare::estimate_plan(&plan, Vec::new()).bytes_to_write,
            u64::MAX
        );
    }
    #[test]
    fn proof31_manifest_noncanonical_percent_escapes_refused() {
        // escape() only emits %25/%09/%0A/%0D; %2F/%2e spellings
        // forge path separators/dots the writer never emits.
        let base = "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tj\tJ\ncreated\t1\nparent\t-\nsource\t/src\n";
        let hash = "ab".repeat(32);
        for bad in [
            format!("{base}file\ta%2Fb.txt\t1\t0\t{hash}\n"),
            format!("{base}file\t%2e%2e/escape.txt\t1\t0\t{hash}\n"),
            format!("{base}empty-dir\ta%00b\n"),
            "crabby-backup-manifest\t1\nsnapshot\ts%31\njob\tj\tJ\ncreated\t1\nparent\t-\n"
                .to_string(),
        ] {
            assert!(SnapshotManifest::from_text(&bad).is_err(), "{bad:?}");
        }
        let ok = format!("{base}file\ta%25b.txt\t1\t0\t{hash}\n");
        assert_eq!(
            SnapshotManifest::from_text(&ok).unwrap().files[0].rel_path,
            "a%b.txt"
        );
    }

    #[test]
    fn proof79_history_and_manifest_symlink_and_canonical() {
        // Extended invisible set parity (store/services).
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180e}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e0041}',
        ] {
            assert!(has_invisible_format(&format!("a{c}b")), "{c:?}");
        }
        // History numerics canonical, identities format-free.
        for bad in [
            "001\tj\tbackup\ts\t1\t2\tok",
            "+1\tj\tbackup\ts\t1\t2\tok",
            "1\tj\u{061c}\tbackup\ts\t1\t2\tok",
            "1\tj\tbackup\ts\t01\t2\tok",
            "1\tj\tbackup\ts\t1\t+2\tok",
            "1\tj\tbackup\ts\u{2800}\t1\t2\tok",
        ] {
            assert!(HistoryEntry::from_line(bad).is_none(), "{bad:?}");
        }
        assert!(HistoryEntry::from_line("1\tj\tbackup\ts\t1\t2\tok").is_some());
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("crabby-proof79-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("job")).unwrap();
            fs::create_dir_all(dir.join("snap")).unwrap();
            fs::write(dir.join("outside.log"), "1\tj\tbackup\ts\t1\t2\tforged\n").unwrap();
            std::os::unix::fs::symlink(dir.join("outside.log"), dir.join("job/history.log"))
                .unwrap();
            assert!(
                load_history(&dir.join("job")).is_empty(),
                "symlinked history followed"
            );
            fs::write(dir.join("outside.txt"), "manifest").unwrap();
            std::os::unix::fs::symlink(dir.join("outside.txt"), dir.join("snap/manifest.txt"))
                .unwrap();
            assert!(
                read_manifest_text(&dir.join("snap")).is_err(),
                "symlinked manifest followed"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
    #[test]
    fn proof54_manifest_canonical_numbers_and_lowercase_hashes() {
        let hash = "ab".repeat(32);
        let base = "crabby-backup-manifest\t1\nsnapshot\ts1\njob\tj\tJ\ncreated\t1\nparent\t-\nsource\t/src\n";
        for bad in [
            base.replace("\t1\nsnapshot", "\t01\nsnapshot"),
            base.replace("\t1\nsnapshot", "\t+1\nsnapshot"),
            base.replace("created\t1", "created\t001"),
            base.replace("created\t1", "created\t+1"),
            format!("{base}file\ta.txt\t01\t0\t{hash}\n"),
            format!("{base}file\ta.txt\t1\t00\t{hash}\n"),
            format!("{base}dir\td\t001\t0755\n"),
            format!("{base}file\ta.txt\t1\t0\t{hash}\nchunk\ta.txt\t00\t{hash}\t1\n"),
            format!("{base}file\ta.txt\t1\t0\t{hash}\nchunk\ta.txt\t0\t{hash}\t01\n"),
            base.replace("snapshot\ts1", "snapshot\ts\u{202e}1"),
        ] {
            assert!(SnapshotManifest::from_text(&bad).is_err(), "{bad:?}");
        }
        assert!(SnapshotManifest::from_text(&format!("{base}file\ta.txt\t1\t0\t{hash}\n")).is_ok());
    }
}

#[cfg(test)]
mod proof98_tests {
    use super::*;

    #[test]
    fn proof98_canonical_extended_format_set_central() {
        // Canonical set (proof93-96): the proof79 list missed
        // Mongolian separators, variation selectors, object
        // replacement, shorthand/music formats, unassigned tag
        // range and the variation-selector supplement.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(
                has_invisible_format(&format!("a{c}b")),
                "{c:?} must be refused"
            );
        }
        assert!(!has_invisible_format("plain-name_1"));
    }

    #[test]
    fn proof98_sidecar_books_refuse_format_spoof_labels() {
        // Sidecar-book valid_text/valid_label checked only
        // is_control, so invisible-format identities were
        // recorded and rendered as a second, spoofed name.
        assert!(crate::backup_set::SetJob::parse_spec(
            "job\u{e0100}|~/Documents|/media/x|daily|gfs|0"
        )
        .is_err());
        assert!(crate::job_templates::JobTemplate::parse_spec(
            "job\u{fe0f}|~/Documents|/media/x|daily|gfs|0"
        )
        .is_err());
        assert!(crate::encryption_audit::AuditEntry::parse_spec(
            "a\u{180b}|aes-256|256|10|100|990|yes"
        )
        .is_err());
        assert!(crate::hooks::Hook::parse_spec("x|pre|/bin/tru\u{200b}e|10|abort|yes|").is_err());
        assert!(crate::job_deps::JobNode::parse_spec("A\u{fffc}::g:1:yes").is_err());
        assert!(crate::media_rotation::MediaItem::parse_spec(
            "m1|lab\u{1d173}el|disk|100|available|1|1"
        )
        .is_err());
        assert!(crate::target_health::parse_target_spec(
            "t1|lab\u{e0000}el|local|/media/x|100|1|-|7"
        )
        .is_err());
        assert!(crate::catalog_search::CatalogSearchBook::parse_spec(
            "nightly\u{1bca0}",
            "100",
            "Invoices|files|invoice-2026|42|snap-1|saved"
        )
        .is_err());
        assert!(
            crate::job_health::JobHealthEntry::parse_spec("a\u{fe00}|10|0|0|0|0|0|90").is_err()
        );
        assert!(
            crate::job_priority::JobPriorityBook::parse_spec("a\u{180c}|low|1|1|1|queued").is_err()
        );
        assert!(
            crate::notification_rules::NotificationRulesBook::parse_spec(
                "nightly\u{e01ef}",
                "600",
                "Failure|failure|critical|desktop|0|0|0|yes"
            )
            .is_err()
        );
        assert!(crate::restore_compare::RestoreCompareBook::parse_spec(
            "Doc\u{2028}s",
            "snap-a",
            "snap-a|21000|4000|12000|0|0|0|-|yes"
        )
        .is_err());
        assert!(crate::restore_tags::RestoreTagsBook::parse_spec("a\u{034f}|1|1|x|0|-").is_err());
        assert!(crate::recovery_kit::RecoveryKitPlan::new(
            "job\u{115f}",
            "label",
            "target",
            "ab12 cd34:ef56-7890",
            crate::recovery_kit::EscrowChoice::PrintOnly,
            1,
            1,
        )
        .is_err());
    }

    #[test]
    fn proof98_sidecar_spec_numerics_canonical_only() {
        // Raw .parse() in parse_spec accepted +1/001 spellings
        // the sidecar writers never emit (decode already
        // refused them), a second identity for one record.
        for bad in [
            "job|~/Documents|/media/x|daily|gfs|+1",
            "job|~/Documents|/media/x|daily|gfs|001",
        ] {
            assert!(crate::backup_set::SetJob::parse_spec(bad).is_err(), "{bad}");
            assert!(
                crate::job_templates::JobTemplate::parse_spec(bad).is_err(),
                "{bad}"
            );
        }
        assert!(
            crate::encryption_audit::AuditEntry::parse_spec("a|aes-256|+256|10|100|990|yes")
                .is_err()
        );
        assert!(
            crate::encryption_audit::AuditEntry::parse_spec("a|aes-256|256|010|100|990|yes")
                .is_err()
        );
        assert!(crate::hooks::Hook::parse_spec("x|pre|/bin/true|+10|abort|yes|").is_err());
        assert!(crate::hooks::Hook::parse_spec("x|pre|/bin/true|010|abort|yes|").is_err());
        assert!(crate::job_deps::JobNode::parse_spec("A::g:+1:yes").is_err());
        assert!(crate::job_deps::JobNode::parse_spec("A::g:01:yes").is_err());
        assert!(
            crate::media_rotation::MediaItem::parse_spec("m1|label|disk|+100|available|1|1")
                .is_err()
        );
        assert!(
            crate::media_rotation::MediaItem::parse_spec("m1|label|disk|100|available|01|1")
                .is_err()
        );
        assert!(
            crate::target_health::parse_target_spec("t1|label|local|/media/x|+100|1|-|7").is_err()
        );
        assert!(
            crate::target_health::parse_target_spec("t1|label|local|/media/x|100|1|-|07").is_err()
        );
        for bad in [
            "every:+7d",
            "every:07d",
            "every:7d:full-hash@1:00+60m",
            "every:7d:full-hash@01:0+60m",
            "every:7d:full-hash@+1:00+60m",
            "every:7d:full-hash@01:00+060m",
            "every:7d:full-hash@01:00++60m",
        ] {
            assert!(
                crate::verify_schedule::VerifySchedule::parse(bad).is_err(),
                "{bad}"
            );
        }
        assert!(
            crate::verify_schedule::VerifySchedule::parse("every:7d:full-hash@01:00+60m").is_ok()
        );
        // JSON import numbers: leading zeros are neither JSON
        // nor a spelling the exporter emits.
        let json = |version: &str, exclusions: &str| {
            format!(
                "{{\"format\":\"crabby-backup-set\",\"version\":{version},\"name\":\"S\",\"jobs\":[{{\"name\":\"j\",\"sources\":[\"~/Documents\"],\"destination\":\"/media/x\",\"schedule\":\"daily\",\"retention\":\"gfs\",\"exclusions\":{exclusions}}}]}}"
            )
        };
        assert!(crate::backup_set::BackupSet::import_json(&json("1", "0")).is_ok());
        assert!(crate::backup_set::BackupSet::import_json(&json("01", "0")).is_err());
        assert!(crate::backup_set::BackupSet::import_json(&json("1", "001")).is_err());
    }
}

#[cfg(test)]
mod proof100_tests {
    use super::*;

    #[test]
    fn proof100_format_spoof_outside_sidecar_books_refused() {
        // is_control-only validators outside the sidecar books:
        // snapshot rel paths, exclude patterns/check paths, job
        // name/source/destination and jobs-file fields accepted
        // invisible-format spoofs (extended canonical set).
        for c in [
            '\u{034f}',
            '\u{180b}',
            '\u{2028}',
            '\u{2800}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0100}',
        ] {
            assert!(check_rel_path(&format!("dir/a{c}b.txt")).is_err(), "{c:?}");
            assert!(
                crate::excludes::parse_check_path(&format!("a{c}b.txt")).is_err(),
                "{c:?}"
            );
            assert!(
                ExcludeSet::parse_all(&[format!("a{c}b.tmp")]).is_err(),
                "{c:?}"
            );
        }
        assert!(check_rel_path("dir/plain.txt").is_ok());
        // Job model: name and paths are rendered/recorded
        // identities; format spoofs must not validate, and a
        // jobs file carrying them must not load only to fail
        // (or worse, succeed) on save.
        let mut job = BackupJob::new("Docs", vec![PathBuf::from("/src")], PathBuf::from("/dst"));
        job.name = "Do\u{e0100}cs".into();
        assert!(job.validate().is_err());
        let mut job = BackupJob::new(
            "Docs",
            vec![PathBuf::from("/sr\u{202e}c")],
            PathBuf::from("/dst"),
        );
        assert!(job.validate().is_err());
        job.sources = vec![PathBuf::from("/src")];
        job.destination = PathBuf::from("/ds\u{2800}t");
        assert!(job.validate().is_err());
        assert!(serialize_jobs_file(&[job]).is_err());
        for bad in [
            "job a\nname A\u{0007}B\nsource /x\ndestination /y\n",
            "job a\nsource /x\u{fe0f}\ndestination /y\n",
            "job a\nsource /x\ndestination /y\u{180b}\n",
            "job a\nsource /x\ndestination /y\nsigning-key-file /k\u{fffc}\n",
            "job a\nsource /x\ndestination /y\nexclude a\u{e0000}.tmp\n",
        ] {
            assert!(parse_jobs_file(bad).is_err(), "{bad:?}");
        }
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\n").is_ok());
    }

    #[test]
    fn proof100_cli_arg_numerics_canonical_only() {
        // CLI numbers used raw .parse(): +1/001 spellings of a
        // count were a second identity for the same command.
        let parse = |args: &[&str]| parse_args(args.iter().map(|a| a.to_string()));
        let cases: Vec<Vec<&str>> = vec![
            vec!["--timeline-at"],
            vec!["--timeline-quota"],
            vec!["--timeline-limit"],
            vec!["--diff-limit"],
            vec!["--drill-record", "docs:snap-1", "--drill-mismatches"],
            vec!["--drill-record", "docs:snap-1", "--drill-finished"],
            vec!["--daemon-loop", "jobs.txt", "--daemon-ticks"],
            vec![
                "--daemon-loop",
                "jobs.txt",
                "--daemon-ticks",
                "3",
                "--daemon-interval-secs",
            ],
            vec!["--orch-parallel"],
            vec!["--orch-cpu"],
            vec!["--orch-io"],
            vec!["--orch-byte-budget"],
            vec!["--orch-window-secs"],
            vec!["--transfer-window", "docs", "--window-bytes"],
            vec![
                "--service-plan",
                "systemd",
                "--service-exe",
                "/bin/x",
                "--service-jobs",
                "jobs.txt",
                "--service-interval-secs",
            ],
            vec!["--media-rotation", "media", "--media-next"],
            vec!["--encryption-audit", "audit", "--audit-as-of"],
            vec!["--restore-tags", "tags", "--tags-as-of"],
            vec!["--job-priority", "prio", "--priority-as-of"],
            vec!["--job-health", "health", "--health-as-of"],
        ];
        for base in &cases {
            for good in ["0", "1", "42"] {
                // --daemon-ticks/--orch-*/--service-interval
                // refuse 0 by range, not by spelling.
                let mut args = base.clone();
                args.push(good);
                if good == "0"
                    && base.iter().any(|a| {
                        matches!(
                            *a,
                            "--daemon-ticks" | "--orch-parallel" | "--orch-cpu" | "--orch-io"
                        )
                    })
                {
                    continue;
                }
                assert!(parse(&args).is_ok(), "{args:?}");
            }
            for bad in ["+1", "001", "01", "1_000", "0x10", "010x", "1x", " 1", "1 "] {
                let mut args = base.clone();
                args.push(bad);
                assert!(parse(&args).is_err(), "{args:?}");
            }
        }
    }

    #[test]
    fn proof100_editor_and_offset_numerics_canonical_only() {
        for bad in [
            "daily 1:05",
            "daily 01:5",
            "daily +01:05",
            "weekly 01 01:05",
            "weekly +1 01:05",
            "monthly 01 01:05",
            "monthly +1 01:05",
        ] {
            assert!(parse_schedule_text(bad).is_err(), "{bad}");
        }
        assert!(parse_schedule_text("daily 01:05").is_ok());
        assert!(parse_schedule_text("weekly 1 01:05").is_ok());
        for bad in ["+7", "07", "7/+30", "7/030", "7x", "0x7"] {
            assert!(parse_retention_text(bad).is_err(), "{bad}");
        }
        assert!(parse_retention_text("7/30").is_ok());
        assert!(parse_retention_text("7, 30").is_ok());
        for bad in [
            "cpu:+2",
            "cpu:02",
            "io:01",
            "est-bytes:+9",
            "est-secs:060",
            "priority:+5",
            "priority:05",
            "priority:-0",
        ] {
            assert!(parse_orchestration_text(bad).is_err(), "{bad}");
        }
        assert!(parse_orchestration_text("cpu:2 priority:-5").is_ok());
        // UTC offset: a second sign inside HH/MM aliased a
        // different offset (--1:00 read as +01:00).
        for bad in ["--1:00", "++1:00", "+01:+0", "+01:-0", "-01:+0"] {
            assert!(crate::service::TimeZone::parse(bad).is_err(), "{bad}");
        }
        assert!(crate::service::TimeZone::parse("+05:30").is_ok());
        assert!(crate::service::TimeZone::parse("-04:00").is_ok());
    }

    #[test]
    fn proof100_case_fold_and_format_plan_blockers() {
        // Shared-store planner: format-spoofed and case-fold
        // duplicate job ids planned as ready.
        let inv = |id: &str| crate::shared_store::JobChunkInventory {
            job_id: id.to_string(),
            ..Default::default()
        };
        let policy = crate::shared_store::SharedStorePolicy::default();
        for ids in [
            vec!["job\u{e0100}", "other"],
            vec!["Job", "job"],
            vec!["JOB", "job"],
        ] {
            let plan = crate::shared_store::plan_shared_store(
                &ids.iter().map(|id| inv(id)).collect::<Vec<_>>(),
                &policy,
            );
            assert_eq!(
                plan.verdict,
                crate::shared_store::SharedStoreVerdict::Blocked,
                "{ids:?}: {:?}",
                plan.blockers
            );
        }
        // Orchestration planner: case-fold duplicate ids and
        // case-fold exclusive groups (same disk spelled twice
        // must never share a wave).
        let policy = OrchestrationPolicy {
            now_unix: 0,
            max_parallel: 4,
            cpu_budget: 8,
            io_budget: 8,
            byte_budget: None,
            window_secs: None,
            aging_secs_per_point: 0,
            failure_policy: FailurePolicy::SkipDependents,
        };
        let plan = plan_orchestration(&[JobNode::new("Job"), JobNode::new("job")], &policy);
        assert!(!plan.can_run(), "{:?}", plan.blockers);
        let mut a = JobNode::new("a");
        a.exclusive_group = Some("Disk1".into());
        let mut b = JobNode::new("b");
        b.exclusive_group = Some("disk1".into());
        let plan = plan_orchestration(&[a, b], &policy);
        assert!(plan.can_run(), "{:?}", plan.blockers);
        assert_eq!(
            plan.waves.len(),
            2,
            "case-fold group shared a wave: {:?}",
            plan.waves
        );
    }

    #[test]
    fn proof100_backup_set_json_unicode_escape_canonical() {
        // \u+123: from_str_radix accepts a leading +, a
        // spelling JSON never emits.
        let json = |name: &str| {
            format!(
                "{{\"format\":\"crabby-backup-set\",\"version\":1,\"name\":\"{name}\",\"jobs\":[{{\"name\":\"j\",\"sources\":[\"~/Documents\"],\"destination\":\"/media/x\",\"schedule\":\"daily\",\"retention\":\"gfs\",\"exclusions\":0}}]}}"
            )
        };
        assert!(crate::backup_set::BackupSet::import_json(&json("S")).is_ok());
        assert!(crate::backup_set::BackupSet::import_json(&json("\\u0053")).is_ok());
        assert!(crate::backup_set::BackupSet::import_json(&json("\\u+053")).is_err());
    }
}

#[cfg(test)]
mod proof113_tests {
    use super::*;

    const EXTRA: [char; 10] = [
        '\u{13430}',
        '\u{1343f}',
        '\u{fdd0}',
        '\u{fdef}',
        '\u{fff0}',
        '\u{fff8}',
        '\u{fffe}',
        '\u{ffff}',
        '\u{1fffe}',
        '\u{10ffff}',
    ];

    #[test]
    fn proof113_canonical_parity_extra_format_set_central() {
        // Parity with proof106-112 canonical set: Egyptian
        // format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must
        // not split backup identity/display judgement. The
        // central helper missed all three groups, and every
        // backup validator/sanitizer routes through it.
        for c in EXTRA {
            assert!(is_invisible_format_char(c), "{c:?} must be format-spoof");
            assert!(has_invisible_format(&format!("a{c}b")), "{c:?}");
        }
        assert!(!is_invisible_format_char('a'));
        assert!(!has_invisible_format("plain-name_1"));
    }

    #[test]
    fn proof113_job_and_path_identities_refuse_extra_format() {
        for c in EXTRA {
            let mut job =
                BackupJob::new("Docs", vec![PathBuf::from("/src")], PathBuf::from("/dst"));
            job.name = format!("Do{c}cs");
            assert!(job.validate().is_err(), "{c:?} job name");
            assert!(
                check_rel_path(&format!("dir/a{c}b.txt")).is_err(),
                "{c:?} rel path"
            );
            assert!(
                crate::excludes::parse_check_path(&format!("a{c}b.txt")).is_err(),
                "{c:?} check path"
            );
        }
        assert!(check_rel_path("dir/plain.txt").is_ok());
    }

    #[test]
    fn proof113_sidecar_books_refuse_extra_format_labels() {
        for c in EXTRA {
            assert!(
                crate::backup_set::SetJob::parse_spec(&format!(
                    "job{c}|~/Documents|/media/x|daily|gfs|0"
                ))
                .is_err(),
                "{c:?} set job"
            );
            assert!(
                crate::job_health::JobHealthEntry::parse_spec(&format!("a{c}|10|0|0|0|0|0|90"))
                    .is_err(),
                "{c:?} job health"
            );
            assert!(
                crate::notification_rules::NotificationRulesBook::parse_spec(
                    &format!("nightly{c}"),
                    "600",
                    "Failure|failure|critical|desktop|0|0|0|yes"
                )
                .is_err(),
                "{c:?} notification rules"
            );
        }
    }
}
