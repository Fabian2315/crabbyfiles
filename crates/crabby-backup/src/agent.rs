//! Semantic agent API: a UI-free facade over backup jobs for
//! agents and automation, following the suite pattern
//! (crabby-paint / crabby-clipboard): explicit permissions,
//! confirmation for destructive control actions, and an audit
//! entry for every control attempt.
//!
//! Safety shape (restore + retention are the destructive
//! surfaces here):
//! - Default is read-only: jobs, snapshots, history, verify,
//!   and restore *planning* (which writes nothing).
//! - Restore is two-step through this facade: `plan_restore`
//!   stores the plan internally and returns only its summary;
//!   `execute_restore` runs exactly that stored plan (once,
//!   then clears it). An agent cannot hand the facade a
//!   fabricated plan, and `execute_restore` underneath
//!   re-validates destinations/symlinks/staleness before
//!   writing. `ConflictPolicy::Overwrite` additionally needs
//!   the separate `can_overwrite` grant.
//! - Retention pruning deletes snapshot directories, so it
//!   needs the separate `can_prune` grant on top of control +
//!   confirmation. It is never run implicitly by a backup.
//! - Removing a job from the facade's list deletes nothing on
//!   disk (snapshots stay); there is no delete-snapshot verb
//!   other than retention.
//!
//! Library facade only, not a network service / MCP endpoint;
//! see README. A future MCP transport must authenticate the
//! caller and map tools onto these methods, not bypass them.

use std::path::{Path, PathBuf};

use crate::coverage::{plan_coverage, CoveragePlan, CoveragePoint, CoveragePolicy, LocationClass};
use crate::daemon::{
    load_daemon_state, plan_due_orchestration, run_due_jobs_orchestrated, OrchestratedTickReport,
    DAEMON_GRACE_SECS,
};
use crate::diffplan::{
    diff_snapshots_detailed, dry_run_restore, RestoreDryRun, SnapshotDiffDetail,
};
use crate::drill::{drill_points_for_job, plan_drill, DrillPlan, DrillPolicy, DrillVerdict};
use crate::integrity::{execute_repair, plan_repair, verify_chain, RepairPlan, RepairReport};
use crate::orchestration::{OrchestrationPlan, OrchestrationPolicy};
use crate::planning::CatchUpPolicy;
use crate::planning::{assess_job, last_success_from_history, plan_gfs_retention, GfsPolicy};
use crate::retention::{plan_prune, PrunePlan, PrunePolicy, SnapshotMeta};
use crate::signing::{
    parse_hex_32, plan_key_rotation, verify_job_signatures, RotationPlan, SignatureReport,
    MAX_TRUSTED_KEYS,
};
use crate::verify_plan::{
    plan_verification, prune_guard, PruneGuardReport, RestorePointKind, RestorePointMeta,
    VerificationPlan, VerifyEntry, VerifyPolicy,
};
use crate::{
    apply_retention, compare_snapshots, execute_bundle_import_with_trust, execute_restore,
    execute_shared_store_gc, execute_shared_store_migration, export_bundle,
    inspect_bundle_with_trust, list_snapshots, load_history, plan_bundle_import_with_trust,
    plan_gc, plan_restore, plan_shared_store_for_jobs, plan_shared_store_gc, run_backup,
    verify_snapshot, BackupJob, BundleImportPlan, BundleImportReport, BundleInfo,
    BundleTrustPolicy, ChainHealth, Churn, ConflictPolicy, DeletedFile, FileEntry, FileVersion,
    GcPlan, GfsDecision, HistoryEntry, JobDraft, QuotaForecast, RestorePlan, RestoreReport,
    RunReport, SharedGcPlan, SharedGcReport, SharedStorePlan, SharedStorePolicy, SnapshotDiff,
    SnapshotGrowth, Timeline, TimelineReportOptions, TimelineRestorePlan, VerifyReport,
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    /// Allow restore with `ConflictPolicy::Overwrite`.
    pub can_overwrite: bool,
    /// Allow retention pruning (deletes snapshot directories).
    pub can_prune: bool,
    /// Allow creating/editing/enabling/deleting jobs in the
    /// facade's list. Deleting a job removes no snapshot data.
    pub can_manage_jobs: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_control: false,
            can_overwrite: false,
            can_prune: false,
            can_manage_jobs: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct JobView {
    pub id: String,
    pub name: String,
    pub sources: Vec<PathBuf>,
    pub destination: PathBuf,
    pub enabled: bool,
    pub snapshot_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotView {
    pub id: String,
    pub created_unix: u64,
    pub files: usize,
    pub empty_dirs: usize,
    pub symlinks: usize,
    /// Directories with recorded mode/mtime metadata.
    pub dirs: usize,
    pub bytes: u64,
}

/// Summary of a stored restore plan (the plan itself never
/// leaves the facade).
#[derive(Clone, Debug, PartialEq)]
pub struct RestorePlanSummary {
    pub snapshot_id: String,
    pub target_root: PathBuf,
    pub policy: ConflictPolicy,
    pub summary: String,
    pub conflicts: usize,
    pub writable_bytes: u64,
}

/// Most rows any single agent list verb returns.
pub const MAX_AGENT_LIST: usize = 1_000;

/// Read-only health summary for one job: schedule due state,
/// snapshot count/latest, and parent-chain soundness. No paths.
#[derive(Clone, Debug, PartialEq)]
pub struct HealthView {
    pub job_id: String,
    pub enabled: bool,
    pub due_state: String,
    pub due_label: String,
    pub missed_occurrences: u32,
    pub next_run_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub snapshots: usize,
    pub latest_snapshot_id: Option<String>,
    pub latest_files: usize,
    pub latest_bytes: u64,
    pub chain_sound: bool,
    pub chain_issues: usize,
    pub chain_warnings: usize,
}

/// Daemon/scheduling status for one job (Leap-18):
/// schedule, due state, next run, and persisted failure
/// backoff. Read-only; no paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonJobView {
    pub job_id: String,
    pub enabled: bool,
    pub schedule_label: String,
    pub due_state: String,
    pub due_label: String,
    pub missed_occurrences: u32,
    pub next_run_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub consecutive_failures: u32,
    pub last_failure_unix: Option<u64>,
    pub next_retry_unix: Option<u64>,
    /// True when the job is due but inside its backoff
    /// window at the queried time.
    pub backed_off: bool,
    /// Malformed daemon state, when present (the daemon
    /// fails that job closed until it is fixed/removed).
    pub state_error: Option<String>,
}

/// Storage growth series plus quota forecast for one job
/// (Leap-5 timeline wiring). Growth rows are the newest
/// [`MAX_AGENT_LIST`] snapshots, oldest-first within the window.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineStorageView {
    pub job_id: String,
    pub snapshots_total: usize,
    pub growth: Vec<SnapshotGrowth>,
    pub forecast: QuotaForecast,
}

/// Bounded chain-health view (Leap-6): totals are exact, each
/// id list is capped at [`MAX_AGENT_LIST`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainHealthView {
    pub snapshots: usize,
    pub healthy: bool,
    pub missing_parents: Vec<String>,
    pub missing_parents_total: usize,
    pub parent_newer_than_child: Vec<String>,
    pub parent_newer_total: usize,
    pub unlinked: Vec<String>,
    pub unlinked_total: usize,
    pub digest_mismatches: Vec<String>,
    pub digest_mismatches_total: usize,
}

impl From<ChainHealth> for ChainHealthView {
    fn from(h: ChainHealth) -> Self {
        let healthy = h.is_healthy();
        let cap = |mut v: Vec<String>| {
            let total = v.len();
            v.truncate(MAX_AGENT_LIST);
            (v, total)
        };
        let (missing_parents, missing_parents_total) = cap(h.missing_parents);
        let (parent_newer_than_child, parent_newer_total) = cap(h.parent_newer_than_child);
        let (unlinked, unlinked_total) = cap(h.unlinked);
        let (digest_mismatches, digest_mismatches_total) = cap(h.digest_mismatches);
        Self {
            snapshots: h.snapshots,
            healthy,
            missing_parents,
            missing_parents_total,
            parent_newer_than_child,
            parent_newer_total,
            unlinked,
            unlinked_total,
            digest_mismatches,
            digest_mismatches_total,
        }
    }
}

/// Aggregate timeline report (Leap-28): the same bounded
/// report lines the GUI Timeline dialog and `--timeline` CLI
/// show (chain/growth/churn/most-changed/deleted, plus one
/// file's history when asked), as one read-only audited verb
/// so an agent need not stitch five reads together. Lines are
/// capped at [`MAX_AGENT_LIST`] with the exact total kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineReportView {
    pub job_id: String,
    pub snapshots: usize,
    pub lines: Vec<String>,
    pub lines_total: usize,
}

/// Point-in-time listing (Leap-6): the snapshot in effect at a
/// time, with a bounded file list and the exact total.
#[derive(Clone, Debug, PartialEq)]
pub struct PointInTimeView {
    pub snapshot_id: String,
    pub created_unix: u64,
    pub files_total: usize,
    pub files: Vec<FileEntry>,
}

/// What a pending bundle import will do, for approver display:
/// the exact bundle file, destination and verified plan that
/// `execute_bundle_import` will run (it takes no arguments).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBundleImportView {
    pub bundle: PathBuf,
    pub destination: PathBuf,
    pub plan: BundleImportPlan,
}

struct PendingBundleImport {
    bundle: PathBuf,
    destination: PathBuf,
    plan: BundleImportPlan,
    /// Leap-24 trust policy the plan was approved under;
    /// execute re-plans and runs under exactly this policy.
    policy: BundleTrustPolicy,
}

/// Bounded view of a stored repair plan (Leap-17): exact
/// totals, path lists capped at [`MAX_AGENT_LIST`]. The plan
/// itself (donor paths/chunks) never leaves the facade, so an
/// agent cannot fabricate donor bytes for `execute_repair`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPlanView {
    pub job_id: String,
    pub snapshot_id: String,
    pub summary: String,
    pub fully_repairable: bool,
    pub repairable: Vec<String>,
    pub repairable_total: usize,
    pub unrecoverable: Vec<String>,
    pub unrecoverable_total: usize,
    pub extra_total: usize,
    pub empty_dirs_to_recreate_total: usize,
    pub symlinks_to_recreate_total: usize,
}

impl RepairPlanView {
    fn of(job_id: &str, plan: &RepairPlan) -> Self {
        let cap = |v: Vec<String>| {
            let total = v.len();
            let mut v = v;
            v.truncate(MAX_AGENT_LIST);
            (v, total)
        };
        let (repairable, repairable_total) =
            cap(plan.actions.iter().map(|a| a.rel_path.clone()).collect());
        let (unrecoverable, unrecoverable_total) = cap(plan.unrecoverable.clone());
        Self {
            job_id: job_id.to_string(),
            snapshot_id: plan.snapshot_id.clone(),
            summary: plan.summary(),
            fully_repairable: plan.is_fully_repairable(),
            repairable,
            repairable_total,
            unrecoverable,
            unrecoverable_total,
            extra_total: plan.extra.len(),
            empty_dirs_to_recreate_total: plan.empty_dirs_to_recreate.len(),
            symlinks_to_recreate_total: plan.symlinks_to_recreate.len(),
        }
    }
}

struct PendingRepair {
    job_id: String,
    plan: RepairPlan,
}

struct PendingSharedStore {
    job_ids: Vec<String>,
    shared_store: PathBuf,
    fingerprint: String,
}

struct PendingSharedGc {
    job_ids: Vec<String>,
    shared_store: PathBuf,
    fingerprint: String,
}

/// Approver-facing identity of a pending shared-store plan:
/// exactly the jobs, destination and fingerprint the matching
/// execute verb will re-plan and check. No chunk inventory or
/// donor paths leave the facade through this view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSharedPlanView {
    pub job_ids: Vec<String>,
    pub shared_store: PathBuf,
    pub fingerprint: String,
}

/// Build a bundle trust policy from hex trusted keys
/// (bounded like `verify_signatures`).
fn bundle_policy(
    trusted_keys_hex: &[String],
    require_signed: bool,
    require_trusted: bool,
) -> Result<BundleTrustPolicy, String> {
    if trusted_keys_hex.len() > MAX_TRUSTED_KEYS {
        return Err(format!("more than {MAX_TRUSTED_KEYS} trusted keys"));
    }
    let mut trusted_keys = Vec::new();
    for k in trusted_keys_hex {
        trusted_keys.push(parse_hex_32(k, "trusted key").map_err(|e| e.to_string())?);
    }
    Ok(BundleTrustPolicy {
        trusted_keys,
        require_signed,
        require_trusted,
    })
}

pub struct AgentApi {
    pub jobs: Vec<BackupJob>,
    pending_restore: Option<RestorePlan>,
    pending_bundle_import: Option<PendingBundleImport>,
    pending_repair: Option<PendingRepair>,
    pending_shared_store: Option<PendingSharedStore>,
    pending_shared_gc: Option<PendingSharedGc>,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
}

impl AgentApi {
    pub fn new(jobs: Vec<BackupJob>, permissions: AgentPermissions) -> Self {
        Self {
            jobs,
            pending_restore: None,
            pending_bundle_import: None,
            pending_repair: None,
            pending_shared_store: None,
            pending_shared_gc: None,
            permissions,
            audit: Vec::new(),
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Bounded audit (suite pattern, matches crabby-store):
        // keep the newest 512 entries, and cap each detail so a
        // hostile job name / path cannot bloat the log. Truncation
        // is marked, never silent.
        if self.audit.len() >= 512 {
            self.audit.drain(..self.audit.len() - 511);
        }
        let detail = if detail.chars().count() > 512 {
            let kept: String = detail.chars().take(512).collect();
            format!("{kept}... [truncated]")
        } else {
            detail
        };
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn job(&self, id: &str) -> Result<&BackupJob, String> {
        self.jobs
            .iter()
            .find(|j| j.id == id)
            .ok_or_else(|| format!("no backup job with id {id:?}"))
    }

    pub fn list_jobs(&self) -> Result<Vec<JobView>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read backup jobs".into());
        }
        Ok(self
            .jobs
            .iter()
            .take(MAX_AGENT_LIST)
            .map(|j| JobView {
                id: j.id.clone(),
                name: j.name.clone(),
                sources: j.sources.clone(),
                destination: j.destination.clone(),
                enabled: j.enabled,
                snapshot_count: list_snapshots(j).len(),
            })
            .collect())
    }

    pub fn list_snapshots(&self, job_id: &str) -> Result<Vec<SnapshotView>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read backup jobs".into());
        }
        let snapshots = list_snapshots(self.job(job_id)?);
        // Newest MAX_AGENT_LIST, still oldest-first within the
        // window: an agent listing a decade of hourly snapshots
        // gets the recent restore points, not an unbounded vec.
        let skip = snapshots.len().saturating_sub(MAX_AGENT_LIST);
        Ok(snapshots
            .iter()
            .skip(skip)
            .map(|s| SnapshotView {
                id: s.id.clone(),
                created_unix: s.manifest.created_unix,
                files: s.manifest.files.len(),
                empty_dirs: s.manifest.empty_dirs.len(),
                symlinks: s.manifest.symlinks.len(),
                dirs: s.manifest.dirs.len(),
                bytes: s.manifest.total_bytes(),
            })
            .collect())
    }

    pub fn history(&self, job_id: &str) -> Result<Vec<HistoryEntry>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read backup jobs".into());
        }
        let mut entries = load_history(&self.job(job_id)?.job_dir());
        // Newest 500: truncating the front kept the oldest
        // entries and hid every recent failure.
        if entries.len() > 500 {
            entries.drain(..entries.len() - 500);
        }
        Ok(entries)
    }

    fn read_gate(&mut self, action: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read backup jobs".into());
        }
        Ok(())
    }

    /// Schedule/chain/latest-snapshot health for one job.
    /// Read-only; audited like verify.
    pub fn health(&mut self, job_id: &str, now: i64) -> Result<HealthView, String> {
        self.read_gate("health", now)?;
        let job = self.job(job_id)?.clone();
        let snapshots = list_snapshots(&job);
        let history = load_history(&job.job_dir());
        let last_success = last_success_from_history(&history, &job.id);
        let due = assess_job(&job, last_success, now.max(0) as u64, 3600);
        let chain = verify_chain(&job);
        let latest = snapshots.last();
        let view = HealthView {
            job_id: job.id.clone(),
            enabled: job.enabled,
            due_state: format!("{:?}", due.state),
            due_label: due.label(),
            missed_occurrences: due.missed_occurrences,
            next_run_unix: due.next_run_unix,
            last_success_unix: last_success,
            snapshots: snapshots.len(),
            latest_snapshot_id: latest.map(|s| s.id.clone()),
            latest_files: latest.map(|s| s.manifest.files.len()).unwrap_or(0),
            latest_bytes: latest.map(|s| s.manifest.total_bytes()).unwrap_or(0),
            chain_sound: chain.is_sound(),
            chain_issues: chain.issues.len(),
            chain_warnings: chain.warnings.len(),
        };
        self.log(
            now,
            "health",
            format!(
                "{job_id}: {} snapshot(s), due {}, chain {} issue(s)",
                view.snapshots, view.due_state, view.chain_issues
            ),
            true,
            "no state changed",
        );
        Ok(view)
    }

    /// Health for every job (bounded to [`MAX_AGENT_LIST`]
    /// jobs), for a host dashboard / overnight check that would
    /// otherwise call `health` per job and guess at the rest.
    /// Read-only; each job is audited like `health`.
    pub fn health_all(&mut self, now: i64) -> Result<Vec<HealthView>, String> {
        self.read_gate("health_all", now)?;
        let ids: Vec<String> = self
            .jobs
            .iter()
            .take(MAX_AGENT_LIST)
            .map(|j| j.id.clone())
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in &ids {
            out.push(self.health(id, now)?);
        }
        Ok(out)
    }

    /// Daemon/scheduling status for every job (bounded):
    /// due state, next run, failure backoff. Read-only;
    /// audited. Bus registration is chief-batch shared work.
    pub fn daemon_status(&mut self, now: i64) -> Result<Vec<DaemonJobView>, String> {
        self.read_gate("daemon_status", now)?;
        let now_u = now.max(0) as u64;
        let mut out = Vec::new();
        for job in self.jobs.iter().take(MAX_AGENT_LIST) {
            let history = load_history(&job.job_dir());
            let last_success = last_success_from_history(&history, &job.id);
            let due = assess_job(job, last_success, now_u, DAEMON_GRACE_SECS);
            let (state, state_error) = match load_daemon_state(job) {
                Ok(state) => (state, None),
                Err(e) => (Default::default(), Some(e.to_string())),
            };
            let backed_off = state.consecutive_failures > 0
                && state.next_retry_unix.is_some_and(|until| now_u < until);
            out.push(DaemonJobView {
                job_id: job.id.clone(),
                enabled: job.enabled,
                schedule_label: job.schedule.label(),
                due_state: format!("{:?}", due.state),
                due_label: due.label(),
                missed_occurrences: due.missed_occurrences,
                next_run_unix: due.next_run_unix,
                last_success_unix: last_success,
                consecutive_failures: state.consecutive_failures,
                last_failure_unix: state.last_failure_unix,
                next_retry_unix: state.next_retry_unix,
                backed_off,
                state_error,
            });
        }
        let backed = out.iter().filter(|v| v.backed_off).count();
        self.log(
            now,
            "daemon_status",
            format!("{} job(s), {backed} backed off", out.len()),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Manifest signature verification (Leap-23): sidecars +
    /// parent chain against caller-supplied trusted public
    /// keys (64 hex each, bounded). Read-only; audited. There
    /// is deliberately no signing verb: a seed must never pass
    /// through the facade into audit trails — signing is CLI
    /// with a seed file. Bus registration landed Leap-31.
    pub fn verify_signatures(
        &mut self,
        job_id: &str,
        trusted_keys_hex: &[String],
        now: i64,
    ) -> Result<SignatureReport, String> {
        self.read_gate("verify_signatures", now)?;
        if trusted_keys_hex.len() > MAX_TRUSTED_KEYS {
            return Err(format!("more than {MAX_TRUSTED_KEYS} trusted keys"));
        }
        let mut trusted = Vec::new();
        for k in trusted_keys_hex {
            trusted.push(parse_hex_32(k, "trusted key").map_err(|e| e.to_string())?);
        }
        let job = self.job(job_id)?.clone();
        let mut report = verify_job_signatures(&job, &trusted);
        // Exact counts stay; listed rows are bounded.
        if report.rows.len() > MAX_AGENT_LIST {
            report.rows.drain(..report.rows.len() - MAX_AGENT_LIST);
        }
        if report.chain_breaks.len() > MAX_AGENT_LIST {
            report.chain_breaks.truncate(MAX_AGENT_LIST);
        }
        self.log(
            now,
            "verify_signatures",
            format!("{job_id}: {}", report.summary()),
            report.invalid == 0 && report.chain_breaks.is_empty(),
            "no state changed",
        );
        Ok(report)
    }

    /// Signing-key rotation plan (Swoop-D): every snapshot,
    /// its current signing key, invalid sidecars blocking,
    /// and the confirmation fingerprint for rotating to the
    /// given new public key (64 hex). Read-only; audited.
    /// There is deliberately no execute verb: the new seed
    /// must never pass through the facade — execution is CLI
    /// (`--rotate-signing-key <job>:<fingerprint>
    /// --signing-key-file <new-seed>`), which also repoints
    /// auto-sign custody. Bus registration landed Leap-31.
    pub fn rotation_plan(
        &mut self,
        job_id: &str,
        new_public_key_hex: &str,
        now: i64,
    ) -> Result<RotationPlan, String> {
        self.read_gate("rotation_plan", now)?;
        let new_public_key =
            parse_hex_32(new_public_key_hex, "new public key").map_err(|e| e.to_string())?;
        let job = self.job(job_id)?.clone();
        let mut plan = plan_key_rotation(&job, new_public_key);
        // Exact counts/fingerprint stay; listed rows bounded.
        if plan.rows.len() > MAX_AGENT_LIST {
            plan.rows.drain(..plan.rows.len() - MAX_AGENT_LIST);
        }
        self.log(
            now,
            "rotation_plan",
            format!(
                "{job_id}: {} (fingerprint {})",
                plan.summary(),
                plan.fingerprint
            ),
            plan.is_ready(),
            "plan only; rotation executes via CLI with the seed file",
        );
        Ok(plan)
    }

    /// Orchestration wave plan for jobs due now (Leap-22):
    /// dependencies, exclusive groups, budgets, deferrals
    /// with reasons. Read-only; audited; runs nothing. Bus
    /// registration is chief-batch shared work.
    pub fn orchestration_plan(
        &mut self,
        orch: &OrchestrationPolicy,
        now: i64,
    ) -> Result<OrchestrationPlan, String> {
        self.read_gate("orchestration_plan", now)?;
        let (plan, _, _) = plan_due_orchestration(
            &self.jobs,
            now.max(0) as u64,
            CatchUpPolicy::RunOnceNow,
            orch,
        );
        self.log(
            now,
            "orchestration_plan",
            format!(
                "{} job(s) in {} wave(s), {} deferred, {} blocker(s), fingerprint {}",
                plan.planned_count(),
                plan.waves.len(),
                plan.deferred.len(),
                plan.blockers.len(),
                plan.fingerprint()
            ),
            true,
            "plan only; nothing ran",
        );
        Ok(plan)
    }

    /// Execute one orchestrated tick (Leap-22): due jobs run
    /// in wave order, wave jobs concurrently, dependents of
    /// a failed job defer under the policy. Control +
    /// confirmation; audited. Retention is never run.
    pub fn run_orchestrated_tick(
        &mut self,
        orch: &OrchestrationPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<OrchestratedTickReport, String> {
        self.gate("run_orchestrated_tick", confirmed, now)?;
        let tick = run_due_jobs_orchestrated(
            &self.jobs,
            now.max(0) as u64,
            CatchUpPolicy::RunOnceNow,
            orch,
        );
        self.log(
            now,
            "run_orchestrated_tick",
            format!(
                "{} ran, {} failed, {} deferred (fingerprint {})",
                tick.ran(),
                tick.failed(),
                tick.deferred(),
                tick.plan.fingerprint()
            ),
            tick.failed() == 0,
            "snapshots are additive; retention/GC are separate plan-first verbs",
        );
        Ok(tick)
    }

    /// What-if failure simulation over the orchestration
    /// plan (Leap-30): if `fail_job_id` fails, which planned
    /// jobs still succeed, which dependents skip (root
    /// cause named) and the exact rerun set. Read-only;
    /// runs nothing. Honest refusal when the job is not in
    /// the due-now plan.
    pub fn orchestration_simulate(
        &mut self,
        fail_job_id: &str,
        orch: &OrchestrationPolicy,
        now: i64,
    ) -> Result<crate::orchestration::OutcomeSimulation, String> {
        self.read_gate("orchestration_simulate", now)?;
        let (plan, _, _) = plan_due_orchestration(
            &self.jobs,
            now.max(0) as u64,
            CatchUpPolicy::RunOnceNow,
            orch,
        );
        if !plan
            .waves
            .iter()
            .any(|w| w.jobs.iter().any(|j| j.job_id == fail_job_id))
        {
            return Err(format!(
                "{fail_job_id} is not in the due-now orchestration plan; nothing simulated"
            ));
        }
        let nodes: Vec<crate::orchestration::JobNode> = self
            .jobs
            .iter()
            .map(|j| j.orchestration.node(&j.id, j.enabled, None))
            .collect();
        let mut outcomes = std::collections::BTreeMap::new();
        outcomes.insert(
            fail_job_id.to_string(),
            crate::orchestration::SimulatedOutcome::Failed,
        );
        let sim = crate::orchestration::simulate_outcomes(&plan, &nodes, &outcomes, orch);
        self.log(
            now,
            "orchestration_simulate",
            format!(
                "if {fail_job_id} fails: {} succeed, {} skipped, rerun {}",
                sim.succeeded.len(),
                sim.skipped.len(),
                sim.rerun.len()
            ),
            true,
            "simulation only; nothing ran",
        );
        Ok(sim)
    }

    /// OS service install plan (Leap-19): generated unit /
    /// plist / task text plus install/uninstall steps.
    /// Read-only and audited; writes and installs nothing —
    /// a host/user runs the steps deliberately. Bus
    /// registration landed Leap-31.
    pub fn service_plan(
        &mut self,
        kind: &str,
        exe: &Path,
        jobs_file: &Path,
        interval_secs: u64,
        now: i64,
    ) -> Result<crate::service::ServicePlan, String> {
        self.read_gate("service_plan", now)?;
        let kind = crate::service::ServiceKind::parse(kind).map_err(|e| e.to_string())?;
        let plan = crate::service::plan_service(kind, exe, jobs_file, interval_secs)
            .map_err(|e| e.to_string())?;
        self.log(
            now,
            "service_plan",
            format!("{} plan, {} file(s)", kind.label(), plan.files.len()),
            true,
            "plan only; nothing written or installed",
        );
        Ok(plan)
    }

    /// Next local-time run per job in a stated zone
    /// (Leap-19): `(job_id, local label, next unix)` bounded
    /// like `daemon_status`. Read-only; audited. The jobs
    /// file schedule itself stays UTC — this is evaluation
    /// of the same template as local wall-clock.
    pub fn local_next_runs(
        &mut self,
        zone: &str,
        now: i64,
    ) -> Result<Vec<(String, String, Option<u64>)>, String> {
        self.read_gate("local_next_runs", now)?;
        let zone = crate::service::TimeZone::parse(zone).map_err(|e| e.to_string())?;
        let now_u = now.max(0) as u64;
        let out: Vec<(String, String, Option<u64>)> = self
            .jobs
            .iter()
            .take(MAX_AGENT_LIST)
            .map(|job| {
                (
                    job.id.clone(),
                    crate::service::local_schedule_label(job.schedule, zone),
                    crate::service::next_after_local(job.schedule, zone, now_u),
                )
            })
            .collect();
        self.log(
            now,
            "local_next_runs",
            format!("{} job(s) in {}", out.len(), zone.label()),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Local-time due assessment per job in a stated zone
    /// (Leap-32): the UTC daemon assessment mirrored over
    /// local wall-clock occurrences, from real history last
    /// successes. Read-only; runs nothing (the Leap-36
    /// stated-zone tick executes on this assessment).
    pub fn local_due(
        &mut self,
        zone: &str,
        grace_secs: u64,
        now: i64,
    ) -> Result<Vec<crate::DueAssessment>, String> {
        self.read_gate("local_due", now)?;
        let zone = crate::service::TimeZone::parse(zone).map_err(|e| e.to_string())?;
        let now_u = now.max(0) as u64;
        let out: Vec<crate::DueAssessment> = self
            .jobs
            .iter()
            .take(MAX_AGENT_LIST)
            .map(|job| {
                let history = load_history(&job.job_dir());
                let last = last_success_from_history(&history, &job.id);
                crate::service::assess_job_local(job, last, zone, now_u, grace_secs)
            })
            .collect();
        self.log(
            now,
            "local_due",
            format!(
                "{} job(s) in {} ({} due/overdue/never-run)",
                out.len(),
                zone.label(),
                out.iter()
                    .filter(|a| matches!(
                        a.state,
                        crate::DueState::Due | crate::DueState::Overdue | crate::DueState::NeverRun
                    ))
                    .count()
            ),
            true,
            "assessment only; nothing ran",
        );
        Ok(out)
    }

    /// Manifest-deep diff of two snapshots of one job (Verify is
    /// the re-hash check). Read-only; audited.
    pub fn compare(
        &mut self,
        job_id: &str,
        from_snapshot_id: &str,
        to_snapshot_id: &str,
        now: i64,
    ) -> Result<SnapshotDiff, String> {
        self.read_gate("compare", now)?;
        let from = self.snapshot_dir(job_id, from_snapshot_id)?;
        let to = self.snapshot_dir(job_id, to_snapshot_id)?;
        match compare_snapshots(&from, &to) {
            Ok(diff) => {
                self.log(
                    now,
                    "compare",
                    format!("{job_id}: {}", diff.summary()),
                    true,
                    "no state changed",
                );
                Ok(diff)
            }
            Err(e) => {
                self.log(
                    now,
                    "compare",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Manifest diff with moved-file / kind-change detail
    /// (Leap-9). Read-only; audited. Path lists inside the
    /// detail are bounded to [`MAX_AGENT_LIST`] rows each with
    /// exact totals in the summary counts.
    pub fn diff_snapshots(
        &mut self,
        job_id: &str,
        from_snapshot_id: &str,
        to_snapshot_id: &str,
        now: i64,
    ) -> Result<SnapshotDiffDetail, String> {
        self.read_gate("diff_snapshots", now)?;
        let from = self.snapshot_dir(job_id, from_snapshot_id)?;
        let to = self.snapshot_dir(job_id, to_snapshot_id)?;
        match diff_snapshots_detailed(&from, &to) {
            Ok(mut detail) => {
                let summary = detail.summary();
                detail.moved.truncate(MAX_AGENT_LIST);
                detail.kind_changes.truncate(MAX_AGENT_LIST);
                detail.added_only.truncate(MAX_AGENT_LIST);
                detail.deleted_only.truncate(MAX_AGENT_LIST);
                detail.diff.added.truncate(MAX_AGENT_LIST);
                detail.diff.changed.truncate(MAX_AGENT_LIST);
                detail.diff.deleted.truncate(MAX_AGENT_LIST);
                self.log(
                    now,
                    "diff_snapshots",
                    format!("{job_id}: {summary}"),
                    true,
                    "no state changed",
                );
                Ok(detail)
            }
            Err(e) => {
                self.log(
                    now,
                    "diff_snapshots",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Restore dry-run report (Leap-9): counts, bytes, peak
    /// extra space and keep-newer decisions for a snapshot
    /// against a target, writing nothing and storing no plan.
    /// Executing still goes through `plan_restore` +
    /// confirmed `execute_restore`. Read-only; audited.
    pub fn restore_dry_run(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        target_root: &Path,
        policy: ConflictPolicy,
        now: i64,
    ) -> Result<RestoreDryRun, String> {
        self.read_gate("restore_dry_run", now)?;
        let dir = self.snapshot_dir(job_id, snapshot_id)?;
        match dry_run_restore(&dir, target_root, policy) {
            Ok((_plan, mut dry)) => {
                dry.kept_newer.truncate(MAX_AGENT_LIST);
                dry.blocked.truncate(MAX_AGENT_LIST);
                self.log(
                    now,
                    "restore_dry_run",
                    format!("{job_id}/{snapshot_id}: {}", dry.summary()),
                    true,
                    "dry run; nothing written, no plan stored",
                );
                Ok(dry)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_dry_run",
                    format!("{job_id}/{snapshot_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Chunk garbage-collection plan. Plan only: executing GC
    /// stays a local CLI/GUI action, never an agent verb.
    pub fn gc_plan(&mut self, job_id: &str, now: i64) -> Result<GcPlan, String> {
        self.read_gate("gc_plan", now)?;
        let job = self.job(job_id)?.clone();
        match plan_gc(&job) {
            Ok(plan) => {
                self.log(
                    now,
                    "gc_plan",
                    format!("{job_id}: {}", plan.summary()),
                    true,
                    "plan only; nothing deleted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "gc_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// GFS retention plan (default policy) with a reason per kept
    /// snapshot. Plan only; pruning is `apply_retention` behind
    /// its separate grant + confirmation.
    pub fn retention_plan(&mut self, job_id: &str, now: i64) -> Result<Vec<GfsDecision>, String> {
        self.read_gate("retention_plan", now)?;
        let job = self.job(job_id)?.clone();
        let stamps: Vec<(String, u64)> = list_snapshots(&job)
            .iter()
            .map(|s| (s.id.clone(), s.manifest.created_unix))
            .collect();
        let decisions = plan_gfs_retention(&stamps, &GfsPolicy::default(), now.max(0) as u64);
        let prune = decisions.iter().filter(|d| !d.keep).count();
        self.log(
            now,
            "retention_plan",
            format!(
                "{job_id}: {} snapshot(s), {prune} prunable under GFS default",
                decisions.len()
            ),
            true,
            "plan only; nothing deleted",
        );
        Ok(decisions)
    }

    /// Leap-11 retention dry run: full GFS prune plan (daily /
    /// weekly / monthly / yearly bucket tiers, pinned snapshots
    /// never pruned, reclaim estimate, safety gates) over the
    /// job's on-disk snapshots. Plan only; deletes nothing, and
    /// a `Blocked` verdict must not be applied by any caller.
    /// `policy_text` is the strict `PrunePolicy` text form
    /// (`None` = default policy); `pinned_ids` are snapshot ids
    /// the host marks pinned (bounded). Unique bytes are not
    /// computed here, so the reclaim figure honestly reports
    /// its unknown count instead of inventing one.
    pub fn retention_dry_run(
        &mut self,
        job_id: &str,
        policy_text: Option<&str>,
        pinned_ids: &[String],
        now: i64,
    ) -> Result<PrunePlan, String> {
        self.read_gate("retention_dry_run", now)?;
        if pinned_ids.len() > MAX_AGENT_LIST {
            let e = format!("pinned id list over the {MAX_AGENT_LIST} limit");
            self.log(
                now,
                "retention_dry_run",
                format!("{job_id}: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let policy = match policy_text {
            Some(text) => match PrunePolicy::from_text(text) {
                Ok(p) => p,
                Err(e) => {
                    self.log(
                        now,
                        "retention_dry_run",
                        format!("{job_id}: {e}"),
                        false,
                        "no state changed",
                    );
                    return Err(e);
                }
            },
            None => PrunePolicy::default(),
        };
        let job = self.job(job_id)?.clone();
        let metas: Vec<SnapshotMeta> = list_snapshots(&job)
            .iter()
            .map(|s| SnapshotMeta {
                id: s.id.clone(),
                created_unix: s.manifest.created_unix,
                logical_bytes: s.manifest.total_bytes(),
                unique_bytes: None,
                pinned: pinned_ids.iter().any(|p| p == &s.id),
                locked: false,
                verified: None,
                // list_snapshots only lists snapshots with a
                // whole, parseable manifest; partial runs are
                // the retention_integrity discard path, never
                // listed here.
                complete: true,
                parent_id: s.manifest.parent_id.clone(),
            })
            .collect();
        match plan_prune(&metas, &policy, now.max(0) as u64) {
            Ok(plan) => {
                self.log(
                    now,
                    "retention_dry_run",
                    format!("{job_id}: {}", plan.summary()),
                    true,
                    "dry run only; nothing deleted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "retention_dry_run",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Restore-point metas for the Leap-12 verification
    /// planner, from the job's on-disk manifests. Snapshots
    /// carry full manifests linked by a parent digest chain, so
    /// a snapshot with a parent maps to `Incremental` (it
    /// depends on its ancestor chain) and the root to `Full`.
    /// This facade persists no verification history, so verify
    /// state is honestly unknown (`None` = due), never assumed
    /// verified.
    fn restore_point_metas(&self, job_id: &str) -> Result<Vec<RestorePointMeta>, String> {
        let job = self.job(job_id)?.clone();
        Ok(list_snapshots(&job)
            .into_iter()
            .map(|snap| {
                let m = &snap.manifest;
                let mut entries: Vec<VerifyEntry> = m
                    .files
                    .iter()
                    .map(|f| {
                        let mut e =
                            VerifyEntry::file(f.rel_path.clone(), f.size, f.sha256_hex.clone());
                        e.hardlink_of = f.hardlink_of.clone();
                        e
                    })
                    .collect();
                entries.extend(
                    m.symlinks
                        .iter()
                        .map(|l| VerifyEntry::symlink(l.rel_path.clone(), l.target.clone())),
                );
                entries.extend(m.dirs.iter().map(|d| VerifyEntry::dir(d.rel_path.clone())));
                RestorePointMeta {
                    id: snap.id.clone(),
                    created_unix: m.created_unix,
                    kind: if m.parent_id.is_some() {
                        RestorePointKind::Incremental
                    } else {
                        RestorePointKind::Full
                    },
                    parent_id: m.parent_id.clone(),
                    manifest_present: true,
                    manifest_digest_ok: None,
                    declared_file_count: Some(m.files.len()),
                    declared_total_bytes: Some(m.total_bytes()),
                    entries,
                    last_verified_unix: None,
                    last_verify_ok: None,
                    last_full_verified_unix: None,
                    pinned: false,
                    locked: false,
                }
            })
            .collect())
    }

    /// Leap-12 restore-point verification plan: manifest
    /// completeness / hostile-entry findings, checksum tier
    /// (sample/full) per point, chain integrity, corruption
    /// quarantine, scheduling-window deferral, and safety
    /// gates. Plan only; re-hashes and deletes nothing.
    /// `policy_text` is the strict `VerifyPolicy` text form
    /// (`None` = default). Read-only; audited.
    pub fn restore_point_verify_plan(
        &mut self,
        job_id: &str,
        policy_text: Option<&str>,
        now: i64,
    ) -> Result<VerificationPlan, String> {
        self.read_gate("restore_point_verify_plan", now)?;
        let policy = match policy_text {
            Some(text) => VerifyPolicy::from_text(text).map_err(|e| {
                self.log(
                    now,
                    "restore_point_verify_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?,
            None => VerifyPolicy::default(),
        };
        let metas = self.restore_point_metas(job_id)?;
        match plan_verification(&metas, &policy, now.max(0) as u64) {
            Ok(plan) => {
                self.log(
                    now,
                    "restore_point_verify_plan",
                    format!("{job_id}: {}", plan.summary()),
                    !plan.is_blocked(),
                    "plan only; nothing verified or deleted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_point_verify_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-12 prune guard: which of `candidate_ids` a
    /// retention executor may prune, refusing the last verified
    /// restore point, its chain ancestors, the newest point,
    /// and quarantined evidence. Plan only; deletes nothing.
    /// Read-only; audited.
    pub fn restore_point_prune_guard(
        &mut self,
        job_id: &str,
        candidate_ids: &[String],
        now: i64,
    ) -> Result<PruneGuardReport, String> {
        self.read_gate("restore_point_prune_guard", now)?;
        if candidate_ids.len() > MAX_AGENT_LIST {
            let e = format!("candidate id list over the {MAX_AGENT_LIST} limit");
            self.log(
                now,
                "restore_point_prune_guard",
                format!("{job_id}: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let metas = self.restore_point_metas(job_id)?;
        let plan = plan_verification(&metas, &VerifyPolicy::default(), now.max(0) as u64).map_err(
            |e| {
                self.log(
                    now,
                    "restore_point_prune_guard",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                e
            },
        )?;
        match prune_guard(&metas, &plan, candidate_ids) {
            Ok(report) => {
                self.log(
                    now,
                    "restore_point_prune_guard",
                    format!(
                        "{job_id}: {} allowed, {} refused, {} unknown",
                        report.allowed.len(),
                        report.refused.len(),
                        report.unknown.len()
                    ),
                    report.refused.is_empty(),
                    "guard only; nothing deleted",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_point_prune_guard",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-13 restore-coverage plan: RPO age/headroom/deadline,
    /// historical gap breaches, verified-age, location-class
    /// redundancy and RTO estimate for one job. This facade
    /// persists no verification history or location registry, so
    /// points are honestly `verified: None` / location unknown
    /// (never assumed verified or offsite) and no restore rate
    /// is invented. Plan only; deletes/copies/verifies nothing.
    /// Read-only; audited.
    pub fn restore_coverage_plan(
        &mut self,
        job_id: &str,
        policy_text: Option<&str>,
        now: i64,
    ) -> Result<CoveragePlan, String> {
        self.read_gate("restore_coverage_plan", now)?;
        let policy = match policy_text {
            Some(text) => CoveragePolicy::from_text(text).map_err(|e| {
                self.log(
                    now,
                    "restore_coverage_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?,
            None => CoveragePolicy::default(),
        };
        let job = self.job(job_id)?.clone();
        let points: Vec<CoveragePoint> = list_snapshots(&job)
            .iter()
            .map(|s| CoveragePoint {
                id: s.id.clone(),
                created_unix: s.manifest.created_unix,
                logical_bytes: s.manifest.total_bytes(),
                verified: None,
                location: LocationClass::Unknown,
            })
            .collect();
        match plan_coverage(&points, &policy, now.max(0) as u64) {
            Ok(plan) => {
                self.log(
                    now,
                    "restore_coverage_plan",
                    format!("{job_id}: {}", plan.summary()),
                    plan.verdict == crate::coverage::CoverageVerdict::Ready,
                    "plan only; nothing deleted, copied or verified",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_coverage_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-14 restore-drill plan, Leap-15 history: cadence
    /// due state, rotation-selected point and the rehearsal
    /// checklist for one job, folding the job's recorded
    /// `drill-history.log` outcomes into the points (a pass
    /// resets cadence, a failure makes retry due,
    /// inconclusive is neither). Verification history and
    /// location are still not persisted, so points stay
    /// `verified: None` / location unknown (never assumed
    /// verified or offsite). Plan only; restores/copies/
    /// deletes nothing. Read-only; audited.
    pub fn restore_drill_plan(
        &mut self,
        job_id: &str,
        policy_text: Option<&str>,
        now: i64,
    ) -> Result<DrillPlan, String> {
        self.read_gate("restore_drill_plan", now)?;
        let policy = match policy_text {
            Some(text) => DrillPolicy::from_text(text).map_err(|e| {
                self.log(
                    now,
                    "restore_drill_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?,
            None => DrillPolicy::default(),
        };
        let job = self.job(job_id)?.clone();
        let points = drill_points_for_job(&job);
        match plan_drill(&points, &policy, now.max(0) as u64) {
            Ok(plan) => {
                self.log(
                    now,
                    "restore_drill_plan",
                    format!("{job_id}: {}", plan.summary()),
                    plan.verdict != DrillVerdict::Blocked,
                    "plan only; nothing restored, copied or deleted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_drill_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Build the cross-snapshot timeline for a job from its
    /// on-disk manifests (Leap-5: the Leap-4 timeline was
    /// library-only; these verbs are its agent surface).
    /// Read-only; a job with no snapshots is an honest error,
    /// not an empty timeline.
    fn timeline(&self, job_id: &str) -> Result<Timeline, String> {
        let job = self.job(job_id)?;
        let manifests: Vec<_> = list_snapshots(job)
            .into_iter()
            .map(|s| s.manifest)
            .collect();
        if manifests.is_empty() {
            return Err(format!("job {job_id:?} has no snapshots yet"));
        }
        Timeline::new(manifests).map_err(|e| e.to_string())
    }

    fn bounded_limit(limit: usize) -> usize {
        limit.clamp(1, MAX_AGENT_LIST)
    }

    /// Every distinct version of one path across the job's
    /// snapshots (newest [`MAX_AGENT_LIST`] versions).
    /// Read-only; audited.
    pub fn file_history(
        &mut self,
        job_id: &str,
        rel_path: &str,
        now: i64,
    ) -> Result<Vec<FileVersion>, String> {
        self.read_gate("file_history", now)?;
        if rel_path.is_empty() {
            self.log(
                now,
                "file_history",
                format!("{job_id}: empty path refused"),
                false,
                "no state changed",
            );
            return Err("rel_path must not be empty".into());
        }
        let timeline = self.timeline(job_id)?;
        let mut versions = timeline.file_history(rel_path);
        let total = versions.len();
        if versions.len() > MAX_AGENT_LIST {
            versions.drain(..versions.len() - MAX_AGENT_LIST);
        }
        self.log(
            now,
            "file_history",
            format!(
                "{job_id}: {rel_path:?} has {total} version(s), {} returned",
                versions.len()
            ),
            true,
            "no state changed",
        );
        Ok(versions)
    }

    /// Aggregate timeline report for one job (Leap-28),
    /// matching the GUI dialog / `--timeline` lines. Optional
    /// `file` adds that path's version history; `limit` bounds
    /// each report section (clamped by the engine). Read-only;
    /// audited; restores nothing.
    pub fn timeline_report(
        &mut self,
        job_id: &str,
        file: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<TimelineReportView, String> {
        self.read_gate("timeline_report", now)?;
        if let Some(file) = file {
            if file.chars().count() > 4096 {
                self.log(
                    now,
                    "timeline_report",
                    format!("{job_id}: file path over agent limit refused"),
                    false,
                    "no state changed",
                );
                return Err("file path over the 4096-character agent limit".into());
            }
        }
        let timeline = self.timeline(job_id)?;
        let mut lines = timeline.report_lines(&TimelineReportOptions {
            file: file.filter(|f| !f.trim().is_empty()).map(str::to_string),
            at_unix: None,
            quota_bytes: None,
            limit: Self::bounded_limit(limit),
        });
        let lines_total = lines.len();
        lines.truncate(MAX_AGENT_LIST);
        let view = TimelineReportView {
            job_id: job_id.to_string(),
            snapshots: timeline.snapshots().len(),
            lines,
            lines_total,
        };
        self.log(
            now,
            "timeline_report",
            format!(
                "{job_id}: {} snapshot(s), {} report line(s), {} returned",
                view.snapshots,
                view.lines_total,
                view.lines.len()
            ),
            true,
            "no state changed",
        );
        Ok(view)
    }

    /// Deleted-file recovery candidates: paths absent from the
    /// snapshot in effect at `at_unix` (default latest), each
    /// with its last recoverable version. Read-only; audited.
    pub fn deleted_files(
        &mut self,
        job_id: &str,
        at_unix: Option<u64>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<DeletedFile>, String> {
        self.read_gate("deleted_files", now)?;
        let timeline = self.timeline(job_id)?;
        let out = timeline.deleted_files(at_unix, Self::bounded_limit(limit));
        self.log(
            now,
            "deleted_files",
            format!("{job_id}: {} deleted-file candidate(s) returned", out.len()),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Case-insensitive path search in the snapshot in effect
    /// at `at_unix` (default latest). An empty query matches
    /// nothing. Read-only; audited.
    pub fn timeline_search(
        &mut self,
        job_id: &str,
        query: &str,
        at_unix: Option<u64>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<FileEntry>, String> {
        self.read_gate("timeline_search", now)?;
        let timeline = self.timeline(job_id)?;
        let out = timeline.search(query, at_unix, Self::bounded_limit(limit));
        self.log(
            now,
            "timeline_search",
            format!("{job_id}: search {query:?} returned {} file(s)", out.len()),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Paths with the most distinct versions, for spotting
    /// churn hotspots. Read-only; audited.
    pub fn most_changed(
        &mut self,
        job_id: &str,
        min_versions: usize,
        limit: usize,
        now: i64,
    ) -> Result<Vec<(String, usize)>, String> {
        self.read_gate("most_changed", now)?;
        let timeline = self.timeline(job_id)?;
        let out = timeline.most_changed_paths(min_versions.max(1), Self::bounded_limit(limit));
        self.log(
            now,
            "most_changed",
            format!("{job_id}: {} churn hotspot(s) returned", out.len()),
            true,
            "no state changed",
        );
        Ok(out)
    }

    /// Unique-chunk storage growth per snapshot plus a linear
    /// quota forecast. The forecast is a least-squares fit over
    /// history, not a promise; retention/GC are not modelled.
    /// Read-only; audited.
    pub fn storage_forecast(
        &mut self,
        job_id: &str,
        quota_bytes: u64,
        now: i64,
    ) -> Result<TimelineStorageView, String> {
        self.read_gate("storage_forecast", now)?;
        let timeline = self.timeline(job_id)?;
        let mut growth = timeline.growth();
        let snapshots_total = growth.len();
        if growth.len() > MAX_AGENT_LIST {
            growth.drain(..growth.len() - MAX_AGENT_LIST);
        }
        let forecast = timeline.forecast_quota(quota_bytes);
        self.log(
            now,
            "storage_forecast",
            format!(
                "{job_id}: {snapshots_total} snapshot(s), store {} byte(s), quota {quota_bytes}",
                forecast.current_store_bytes
            ),
            true,
            "no state changed",
        );
        Ok(TimelineStorageView {
            job_id: job_id.to_string(),
            snapshots_total,
            growth,
            forecast,
        })
    }

    /// Churn between two snapshots (either order; the older is
    /// `from`), largest changes bounded. Read-only; audited.
    /// Leap-6: completes the timeline agent surface Leap-5
    /// started (churn / chain health / point-in-time were
    /// library-only).
    pub fn churn(
        &mut self,
        job_id: &str,
        a_snapshot_id: &str,
        b_snapshot_id: &str,
        largest_limit: usize,
        now: i64,
    ) -> Result<Churn, String> {
        self.read_gate("churn", now)?;
        let timeline = self.timeline(job_id)?;
        match timeline.churn(
            a_snapshot_id,
            b_snapshot_id,
            Self::bounded_limit(largest_limit),
        ) {
            Ok(churn) => {
                self.log(
                    now,
                    "churn",
                    format!(
                        "{job_id}: {} -> {} +{} ~{} -{} ({} unchanged)",
                        churn.from_snapshot_id,
                        churn.to_snapshot_id,
                        churn.added,
                        churn.changed,
                        churn.removed,
                        churn.unchanged
                    ),
                    true,
                    "no state changed",
                );
                Ok(churn)
            }
            Err(e) => {
                self.log(
                    now,
                    "churn",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Parent-chain integrity over the job's timeline, bounded
    /// lists with exact totals. Read-only; audited.
    pub fn chain_health(&mut self, job_id: &str, now: i64) -> Result<ChainHealthView, String> {
        self.read_gate("chain_health", now)?;
        let timeline = self.timeline(job_id)?;
        let view = ChainHealthView::from(timeline.chain_health());
        self.log(
            now,
            "chain_health",
            format!(
                "{job_id}: {} snapshot(s), healthy={}, {} missing parent(s), {} digest mismatch(es)",
                view.snapshots, view.healthy, view.missing_parents_total,
                view.digest_mismatches_total
            ),
            view.healthy,
            "no state changed",
        );
        Ok(view)
    }

    /// The snapshot in effect at `at_unix` with a bounded file
    /// listing. `None` when `at_unix` predates the oldest
    /// snapshot (an honest absence, not an empty listing).
    /// Read-only; audited.
    pub fn point_in_time(
        &mut self,
        job_id: &str,
        at_unix: u64,
        limit: usize,
        now: i64,
    ) -> Result<Option<PointInTimeView>, String> {
        self.read_gate("point_in_time", now)?;
        let timeline = self.timeline(job_id)?;
        let view = timeline
            .point_in_time(at_unix)
            .map(|(m, files)| PointInTimeView {
                snapshot_id: m.snapshot_id.clone(),
                created_unix: m.created_unix,
                files_total: files.len(),
                files: files
                    .iter()
                    .take(Self::bounded_limit(limit))
                    .cloned()
                    .collect(),
            });
        self.log(
            now,
            "point_in_time",
            match &view {
                Some(v) => format!(
                    "{job_id}: at {at_unix} snapshot {} ({} file(s), {} returned)",
                    v.snapshot_id,
                    v.files_total,
                    v.files.len()
                ),
                None => format!("{job_id}: no snapshot at or before {at_unix}"),
            },
            true,
            "no state changed",
        );
        Ok(view)
    }

    /// Plan bringing a caller-stated current listing
    /// (path -> sha256) back to the state at `at_unix`. Plan
    /// only: executing is the restore machinery fed the chosen
    /// snapshot, never this verb. Actions are bounded to
    /// [`MAX_AGENT_LIST`]; the counts stay exact. Oversized
    /// current listings are refused, not truncated silently.
    /// Read-only; audited.
    pub fn restore_to_time_plan(
        &mut self,
        job_id: &str,
        at_unix: u64,
        current: &std::collections::BTreeMap<String, String>,
        now: i64,
    ) -> Result<TimelineRestorePlan, String> {
        self.read_gate("restore_to_time_plan", now)?;
        if current.len() > 100_000 {
            self.log(
                now,
                "restore_to_time_plan",
                format!(
                    "{job_id}: refused {} current entries over cap",
                    current.len()
                ),
                false,
                "no state changed",
            );
            return Err(format!(
                "current listing too large ({} > 100000 entries)",
                current.len()
            ));
        }
        let timeline = self.timeline(job_id)?;
        match timeline.plan_restore_to_time(at_unix, current) {
            Ok(mut plan) => {
                let total_actions = plan.actions.len();
                plan.actions.truncate(MAX_AGENT_LIST);
                self.log(
                    now,
                    "restore_to_time_plan",
                    format!(
                        "{job_id}: to {} copy {} delete {} unchanged {} ({} action(s), {} returned)",
                        plan.snapshot_id,
                        plan.copy_count,
                        plan.delete_count,
                        plan.unchanged_count,
                        total_actions,
                        plan.actions.len()
                    ),
                    true,
                    "plan only; nothing copied or deleted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "restore_to_time_plan",
                    format!("{job_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Fully verify a `.crabbundle` file (every payload
    /// re-hashed, record set cross-checked) without writing
    /// anything. Leap-6 bundle agent surface: bundles were
    /// CLI/library only. Read-only; audited.
    pub fn inspect_bundle(&mut self, bundle: &Path, now: i64) -> Result<BundleInfo, String> {
        self.inspect_bundle_with_trust(bundle, &[], false, false, now)
    }

    /// [`Self::inspect_bundle`] under a Leap-24 trust policy:
    /// trusted public keys (64 hex each, bounded) and
    /// require-signed/trusted gates. The verdict rides in
    /// `BundleInfo::signature`; an invalid signature refuses.
    pub fn inspect_bundle_with_trust(
        &mut self,
        bundle: &Path,
        trusted_keys_hex: &[String],
        require_signed: bool,
        require_trusted: bool,
        now: i64,
    ) -> Result<BundleInfo, String> {
        self.read_gate("inspect_bundle", now)?;
        let policy = match bundle_policy(trusted_keys_hex, require_signed, require_trusted) {
            Ok(p) => p,
            Err(e) => {
                self.log(now, "inspect_bundle", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match inspect_bundle_with_trust(bundle, &policy) {
            Ok((_manifest, info)) => {
                self.log(
                    now,
                    "inspect_bundle",
                    format!("{}: {}", bundle.display(), info.summary()),
                    true,
                    "no state changed",
                );
                Ok(info)
            }
            Err(e) => {
                self.log(
                    now,
                    "inspect_bundle",
                    format!("{}: {e}", bundle.display()),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Plan importing a bundle under `destination` (writes
    /// nothing) and store the plan for a later confirmed
    /// `execute_bundle_import`, exactly like restore planning:
    /// the execute verb takes no arguments, so an agent cannot
    /// hand the facade a fabricated destination. Planning
    /// again replaces any pending plan. Read-only; audited.
    pub fn plan_bundle_import(
        &mut self,
        bundle: &Path,
        destination: &Path,
        now: i64,
    ) -> Result<BundleImportPlan, String> {
        self.plan_bundle_import_with_trust(bundle, destination, &[], false, false, now)
    }

    /// [`Self::plan_bundle_import`] under a Leap-24 trust
    /// policy, stored with the pending plan so execute runs
    /// under exactly the policy that was approved.
    pub fn plan_bundle_import_with_trust(
        &mut self,
        bundle: &Path,
        destination: &Path,
        trusted_keys_hex: &[String],
        require_signed: bool,
        require_trusted: bool,
        now: i64,
    ) -> Result<BundleImportPlan, String> {
        self.read_gate("plan_bundle_import", now)?;
        let policy = match bundle_policy(trusted_keys_hex, require_signed, require_trusted) {
            Ok(p) => p,
            Err(e) => {
                self.log(
                    now,
                    "plan_bundle_import",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match plan_bundle_import_with_trust(bundle, destination, &policy) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_bundle_import",
                    format!("{}: {}", bundle.display(), plan.summary()),
                    true,
                    "planning writes nothing; execute_bundle_import is the writing step",
                );
                self.pending_bundle_import = Some(PendingBundleImport {
                    bundle: bundle.to_path_buf(),
                    destination: destination.to_path_buf(),
                    plan: plan.clone(),
                    policy,
                });
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_bundle_import",
                    format!("{}: {e}", bundle.display()),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// The pending bundle-import plan, if any, so an approver
    /// sees exactly what `execute_bundle_import` will run.
    pub fn pending_bundle_import_summary(&self) -> Option<PendingBundleImportView> {
        self.pending_bundle_import
            .as_ref()
            .map(|p| PendingBundleImportView {
                bundle: p.bundle.clone(),
                destination: p.destination.clone(),
                plan: p.plan.clone(),
            })
    }

    /// Plan repairing one damaged snapshot from hash-verified
    /// sibling donors (Leap-17; execution was Leap-16 CLI/
    /// library only). Writes nothing and stores the plan for a
    /// later confirmed `execute_repair`, exactly like restore
    /// planning: the execute verb takes no arguments, so an
    /// agent cannot hand the facade fabricated donor paths.
    /// Planning again replaces any pending plan. Read-only;
    /// audited.
    pub fn plan_repair(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        now: i64,
    ) -> Result<RepairPlanView, String> {
        self.read_gate("plan_repair", now)?;
        let job = match self.job(job_id) {
            Ok(j) => j.clone(),
            Err(e) => {
                self.log(now, "plan_repair", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match plan_repair(&job, snapshot_id) {
            Ok(plan) => {
                let view = RepairPlanView::of(job_id, &plan);
                self.log(
                    now,
                    "plan_repair",
                    format!("{job_id}/{}: {}", plan.snapshot_id, view.summary),
                    true,
                    "planning writes nothing; execute_repair is the writing step",
                );
                self.pending_repair = Some(PendingRepair {
                    job_id: job_id.to_string(),
                    plan,
                });
                Ok(view)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_repair",
                    format!("{job_id}/{snapshot_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// The pending repair plan, if any, so an approver sees
    /// exactly what `execute_repair` will run.
    pub fn pending_repair_summary(&self) -> Option<RepairPlanView> {
        self.pending_repair
            .as_ref()
            .map(|p| RepairPlanView::of(&p.job_id, &p.plan))
    }

    /// Execute the repair stored by `plan_repair`, exactly
    /// once (Leap-17). Control + confirmation: it rewrites
    /// damaged files inside the snapshot and restores chunks
    /// into the job store. The engine re-plans fresh under the
    /// job lock and runs only the intersection, re-hashes
    /// donor bytes at copy time, never deletes unlisted
    /// content, and re-verifies afterwards; the report says
    /// plainly when repair was partial.
    pub fn execute_repair(&mut self, confirmed: bool, now: i64) -> Result<RepairReport, String> {
        self.gate("execute_repair", confirmed, now)?;
        let Some(pending) = self.pending_repair.take() else {
            self.log(
                now,
                "execute_repair",
                "refused: no pending plan".into(),
                false,
                "no state changed",
            );
            return Err("no pending repair plan; call plan_repair first".into());
        };
        let job = match self.job(&pending.job_id) {
            Ok(j) => j.clone(),
            Err(e) => {
                self.log(now, "execute_repair", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match execute_repair(&job, &pending.plan) {
            Ok(mut report) => {
                let fully = report.is_fully_repaired();
                self.log(
                    now,
                    "execute_repair",
                    format!("{}: {}", pending.job_id, report.summary()),
                    fully,
                    "repaired bytes match the manifest hashes; unlisted content was not deleted",
                );
                report.still_unrecoverable.truncate(MAX_AGENT_LIST);
                report.post_missing.truncate(MAX_AGENT_LIST);
                report.post_corrupt.truncate(MAX_AGENT_LIST);
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "execute_repair",
                    format!("{}/{}: {e}", pending.job_id, pending.plan.snapshot_id),
                    false,
                    "refusals write nothing; a mid-repair I/O error may leave earlier files repaired (all hash-verified)",
                );
                Err(e.to_string())
            }
        }
    }

    /// The pending shared-store migration plan, if any, so an
    /// approver sees exactly what `execute_shared_store` runs
    /// (job ids, shared store, plan fingerprint).
    /// `None` = execute will refuse.
    pub fn pending_shared_store_summary(&self) -> Option<PendingSharedPlanView> {
        self.pending_shared_store
            .as_ref()
            .map(|p| PendingSharedPlanView {
                job_ids: p.job_ids.clone(),
                shared_store: p.shared_store.clone(),
                fingerprint: p.fingerprint.clone(),
            })
    }

    /// The pending shared-store GC plan, if any, so an approver
    /// sees exactly what `execute_shared_gc` runs (job ids,
    /// shared store, plan fingerprint).
    /// `None` = execute will refuse.
    pub fn pending_shared_gc_summary(&self) -> Option<PendingSharedPlanView> {
        self.pending_shared_gc
            .as_ref()
            .map(|p| PendingSharedPlanView {
                job_ids: p.job_ids.clone(),
                shared_store: p.shared_store.clone(),
                fingerprint: p.fingerprint.clone(),
            })
    }

    /// Plan a cross-job shared chunk-store migration for
    /// `job_ids` into `shared_store` (Leap-20). Writes nothing
    /// and stores the plan fingerprint for a later confirmed
    /// `execute_shared_store`, exactly like repair planning.
    /// Read-only; audited.
    pub fn plan_shared_store(
        &mut self,
        job_ids: &[String],
        shared_store: &Path,
        now: i64,
    ) -> Result<SharedStorePlan, String> {
        self.read_gate("plan_shared_store", now)?;
        let jobs = match self.jobs_for(job_ids) {
            Ok(jobs) => jobs,
            Err(e) => {
                self.log(
                    now,
                    "plan_shared_store",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match plan_shared_store_for_jobs(&jobs, shared_store, &SharedStorePolicy::default()) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_shared_store",
                    format!("{}: {}", shared_store.display(), plan.summary()),
                    true,
                    "planning writes nothing; execute_shared_store is the writing step",
                );
                self.pending_shared_store = Some(PendingSharedStore {
                    job_ids: job_ids.to_vec(),
                    shared_store: shared_store.to_path_buf(),
                    fingerprint: plan.fingerprint.clone(),
                });
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_shared_store",
                    format!("{}: {e}", shared_store.display()),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    fn jobs_for(&self, job_ids: &[String]) -> Result<Vec<BackupJob>, String> {
        job_ids.iter().map(|id| self.job(id).cloned()).collect()
    }

    /// Execute the shared-store migration stored by
    /// `plan_shared_store`, exactly once (Leap-20). Control +
    /// confirmation; `retire` (deleting per-job copies after
    /// a healthy post-repoint verify) additionally needs the
    /// prune grant. The engine re-plans under every job lock
    /// and refuses a changed inventory.
    pub fn execute_shared_store(
        &mut self,
        confirmed: bool,
        retire: bool,
        now: i64,
    ) -> Result<crate::SharedStoreMigrationReport, String> {
        self.gate("execute_shared_store", confirmed, now)?;
        if retire && !self.permissions.can_prune {
            self.log(
                now,
                "execute_shared_store",
                "refused: retiring per-job copies needs can_prune".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: retiring per-job copies needs can_prune".into());
        }
        let Some(pending) = self.pending_shared_store.take() else {
            self.log(
                now,
                "execute_shared_store",
                "refused: no pending plan".into(),
                false,
                "no state changed",
            );
            return Err("no pending shared-store plan; call plan_shared_store first".into());
        };
        let jobs = match self.jobs_for(&pending.job_ids) {
            Ok(jobs) => jobs,
            Err(e) => {
                self.log(
                    now,
                    "execute_shared_store",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match execute_shared_store_migration(
            &jobs,
            &pending.shared_store,
            &SharedStorePolicy::default(),
            &pending.fingerprint,
            retire,
        ) {
            Ok(report) => {
                self.log(
                    now,
                    "execute_shared_store",
                    report.summary(),
                    true,
                    "jobs repointed by marker; per-job copies retired only after healthy verify when retire was granted",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "execute_shared_store",
                    format!("{}: {e}", pending.shared_store.display()),
                    false,
                    "refusals before repointing delete/repoint nothing",
                );
                Err(e.to_string())
            }
        }
    }

    /// Plan shared-store chunk GC (Leap-21) for `job_ids`
    /// (every marker-named job must be listed). Read-only,
    /// audited; stores the fingerprint for one confirmed
    /// `execute_shared_gc`. Bounded lists in the returned
    /// plan; counts/bytes exact.
    pub fn plan_shared_gc(
        &mut self,
        job_ids: &[String],
        shared_store: &Path,
        now: i64,
    ) -> Result<SharedGcPlan, String> {
        self.read_gate("plan_shared_gc", now)?;
        let jobs = match self.jobs_for(job_ids) {
            Ok(jobs) => jobs,
            Err(e) => {
                self.log(now, "plan_shared_gc", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match plan_shared_store_gc(&jobs, shared_store) {
            Ok(mut plan) => {
                self.log(
                    now,
                    "plan_shared_gc",
                    format!("{}: {}", shared_store.display(), plan.summary()),
                    true,
                    "planning deletes nothing; execute_shared_gc is the deleting step",
                );
                self.pending_shared_gc = Some(PendingSharedGc {
                    job_ids: job_ids.to_vec(),
                    shared_store: shared_store.to_path_buf(),
                    fingerprint: plan.fingerprint.clone(),
                });
                plan.missing_referenced.truncate(MAX_AGENT_LIST);
                plan.corrupt_referenced.truncate(MAX_AGENT_LIST);
                plan.unreferenced.truncate(MAX_AGENT_LIST);
                plan.invalid_entries.truncate(MAX_AGENT_LIST);
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_shared_gc",
                    format!("{}: {e}", shared_store.display()),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Execute the pending shared-store GC exactly once
    /// (Leap-21). Control + confirmation + prune grant
    /// (it deletes chunks); the engine re-plans under every
    /// job lock and refuses a changed inventory.
    pub fn execute_shared_gc(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<SharedGcReport, String> {
        self.gate("execute_shared_gc", confirmed, now)?;
        if !self.permissions.can_prune {
            self.log(
                now,
                "execute_shared_gc",
                "refused: shared-store GC deletes chunks and needs can_prune".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: shared-store GC needs can_prune".into());
        }
        let Some(pending) = self.pending_shared_gc.take() else {
            self.log(
                now,
                "execute_shared_gc",
                "refused: no pending plan".into(),
                false,
                "no state changed",
            );
            return Err("no pending shared-store GC plan; call plan_shared_gc first".into());
        };
        let jobs = match self.jobs_for(&pending.job_ids) {
            Ok(jobs) => jobs,
            Err(e) => {
                self.log(
                    now,
                    "execute_shared_gc",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match execute_shared_store_gc(&jobs, &pending.shared_store, &pending.fingerprint) {
            Ok(report) => {
                self.log(
                    now,
                    "execute_shared_gc",
                    report.summary(),
                    true,
                    "only union-unreferenced chunks deleted; referenced chunks kept",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "execute_shared_gc",
                    format!("{}: {e}", pending.shared_store.display()),
                    false,
                    "refusals delete nothing",
                );
                Err(e.to_string())
            }
        }
    }

    /// Re-hash a snapshot. Read-only, but touches every backed-up
    /// file, so it is audited.
    pub fn verify(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        now: i64,
    ) -> Result<VerifyReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "verify",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read backup jobs".into());
        }
        let dir = self.snapshot_dir(job_id, snapshot_id).map_err(|e| {
            self.log(now, "verify", e.clone(), false, "no state changed");
            e
        })?;
        match verify_snapshot(&dir) {
            Ok(report) => {
                self.log(
                    now,
                    "verify",
                    format!("{job_id}/{snapshot_id}: {}", report.summary()),
                    report.is_healthy(),
                    "no state changed",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "verify",
                    format!("{job_id}/{snapshot_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    fn snapshot_dir(&self, job_id: &str, snapshot_id: &str) -> Result<PathBuf, String> {
        let job = self.job(job_id)?;
        list_snapshots(job)
            .into_iter()
            .find(|s| s.id == snapshot_id)
            .map(|s| s.dir)
            .ok_or_else(|| format!("no snapshot {snapshot_id:?} for job {job_id:?}"))
    }

    /// Plan a restore (writes nothing) and store the plan for a
    /// later confirmed `execute_restore`. Planning again
    /// replaces any pending plan.
    pub fn plan_restore(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        target_root: &Path,
        policy: ConflictPolicy,
        now: i64,
    ) -> Result<RestorePlanSummary, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "plan_restore",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read backup jobs".into());
        }
        let dir = self.snapshot_dir(job_id, snapshot_id).map_err(|e| {
            self.log(now, "plan_restore", e.clone(), false, "no state changed");
            e
        })?;
        match plan_restore(&dir, target_root, policy) {
            Ok(plan) => {
                let summary = RestorePlanSummary {
                    snapshot_id: plan.snapshot_id.clone(),
                    target_root: plan.target_root.clone(),
                    policy: plan.policy,
                    summary: plan.summary(),
                    conflicts: plan.conflicts(),
                    writable_bytes: plan.writable_bytes(),
                };
                self.log(
                    now,
                    "plan_restore",
                    format!(
                        "{job_id}/{snapshot_id} -> {} ({policy:?}): {}",
                        target_root.display(),
                        summary.summary
                    ),
                    true,
                    "planning writes nothing; execute_restore is the destructive step",
                );
                self.pending_restore = Some(plan);
                Ok(summary)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_restore",
                    format!("{job_id}/{snapshot_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Summary of the pending restore plan, if any. The bus
    /// adapter uses this to (a) show the approver exactly what
    /// `execute_restore` will run — that verb takes no
    /// arguments, so without this the approval would be for an
    /// empty argument object — and (b) refuse an Overwrite
    /// plan presented through the non-overwrite verb.
    pub fn pending_restore_summary(&self) -> Option<RestorePlanSummary> {
        self.pending_restore
            .as_ref()
            .map(|plan| RestorePlanSummary {
                snapshot_id: plan.snapshot_id.clone(),
                target_root: plan.target_root.clone(),
                policy: plan.policy,
                summary: plan.summary(),
                conflicts: plan.conflicts(),
                writable_bytes: plan.writable_bytes(),
            })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let mk = |name, description, allowed, confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation: confirmation,
            reason,
        };
        vec![
            mk(
                "list_jobs",
                "Jobs and snapshot counts",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "verify",
                "Re-hash a snapshot (audited)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "plan_restore",
                "Plan a restore, writes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "health",
                "Schedule due state, latest snapshot, chain soundness",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "health_all",
                "Health summary for every job (bounded)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "daemon_status",
                "Schedule due state, next run and failure backoff for every job (bounded)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "verify_signatures",
                "Manifest signature verdicts (trusted/untrusted/unsigned/invalid) + parent chain; public keys only, never a seed",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "rotation_plan",
                "Signing-key rotation plan + confirmation fingerprint for a new public key; executes nothing, seed never crosses the facade",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "service_plan",
                "OS service install plan (systemd/launchd/Windows task text + steps); writes and installs nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "local_next_runs",
                "Next local-time run per job in a stated zone (fixed offset or US/EU DST rules); jobs file stays UTC",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "local_due",
                "Due assessment per job with schedules read as local wall-clock in a stated zone (missed count, next run; assessment only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "verification_schedule",
                "Verification schedule + integrity history: due state, bounded recent records; runs nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "set_verification_schedule",
                "Set the per-job verification schedule (assessment only; nothing verifies itself)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "record_verification",
                "Run a real verification of a snapshot and append the result to the integrity history",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "recovery_kit_plan",
                "Recovery-kit printable summary for a job (fingerprint + escrow choice; no secret material, contacts nothing)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "recovery_kit_record",
                "Record the recovery-kit plan in the job directory (fingerprint + escrow only; never secret material)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "transfer_window_assess",
                "Bandwidth + schedule-window assessment for a job (throttle, allowed hours, metered/battery policy, ETA); the stated-zone daemon tick enforces the gate and runs are paced",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "set_transfer_window",
                "Record the per-job bandwidth + schedule-window policy (rate/start/end/metered/battery spec); enforced by the stated-zone daemon tick gate and run pacing",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "zone_tick_plan",
                "Stated-zone daemon tick plan: exact jobs that would run/skip/back off with schedules read as local wall-clock in the stated zone (DST honoured); runs nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "zone_tick_run",
                "Run one stated-zone daemon tick: due jobs back up under the per-job lock with failure backoff; retention never runs implicitly",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "target_health_list",
                "Recorded backup target health for a job (reachability, capacity, last success, stale warnings); local records only, nothing contacted",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "target_health_check",
                "Probe the job destination target (local metadata only, writes nothing to the target) and record reachability in the job directory",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_templates_list",
                "Recorded job templates for a job (sources, destination, schedule, retention, exclusions); templates only, instantiating creates nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "job_template_clone",
                "Clone a job into a recorded template under an exact new name in its job directory; no job is created and no backup runs",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "backup_set_export",
                "Export a recorded backup set for a job as portable JSON (job definitions only, secrets excluded); exports nothing to disk and creates no job",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "backup_set_import",
                "Import portable backup-set JSON into the job directory book under an exact conflict strategy (refuse|skip|rename); secret fields refuse the whole import, no job is created and no backup runs",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "restore_remap_plan",
                "Alternate-location restore plan for a job (recorded path remapping rules, mapped/unmapped files, collisions); plan only, nothing restored, copied or overwritten and the alternate location is not probed",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_remap_record",
                "Record an alternate-location restore plan (exact name, snapshot, remap rules and recorded files) in the job directory; records only, nothing is restored",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_deps_order",
                "Backup job dependency order plan for a job directory (waves, exclusive groups, critical path, blocked jobs); plan only, nothing scheduled or run and the daemon does not enforce it yet",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "job_deps_record",
                "Record one job node (name:deps:group:minutes:enabled) in the job directory dependency graph; cycles and duplicates refuse, nothing is scheduled or run",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_hooks_plan",
                "Recorded job hook run-order plan for a job directory (pre/post/on-failure, timeouts, failure policies); plan only, executes nothing (job_hooks_run executes; the daemon does not run hooks automatically yet)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "job_hooks_record",
                "Record one job hook (id|phase|program|timeout|abort|continue|enabled|env-names) in the job directory; shell metacharacters and secret material refuse, nothing is executed",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_hooks_run",
                "Execute one phase (pre|post|on-failure) of enabled recorded job hooks for real: no shell, absolute program path, env-name allowlist from the caller environment, timeout kill, abort/continue policy; reports per-hook status and bounded output",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "media_rotation_plan",
                "Recorded media rotation next-media plan for a job directory (oldest available first, offsite-due warnings); recorded facts only, no drive is probed",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "media_rotation_record",
                "Record one media item (id|label|kind|capacity-gb|state|last-used-day|writes) in the job directory pool; duplicates refuse, nothing is mounted or ejected",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "encryption_audit_plan",
                "Recorded encryption posture audit for a job directory (algorithm, key age, coverage, severity findings, score, remediation plan); recorded facts only, no key material stored and nothing re-encrypted",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "encryption_audit_record",
                "Record one encryption posture entry (job|algorithm|key-bits|key-age-days|coverage-pct|last-verified-day|enabled) in the job directory; secret material and inconsistent facts refuse, nothing is re-encrypted",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "restore_tags_plan",
                "Recorded restore points with tags and pins plus retention plan for a job directory; pinned real snapshots are never pruned by retention, nothing deleted",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_tags_record",
                "Record one restore point (point|day|size-mb|tags|pinned|note) or pin/unpin/tag step in the job directory; pin:<snapshot-id> pins a real snapshot against retention pruning; duplicates and illegal repeats refuse, nothing is deleted",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_priority_plan",
                "Recorded job priorities and queue states with computed run order and starvation findings for a job directory; queue model only, no scheduler touched",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "job_priority_record",
                "Record one priority job (job|priority|weight|queued-day|est-minutes|state) or state transition in the job directory; illegal transitions refuse, nothing is started or reordered",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "job_health_plan",
                "Recorded job health facts with computed 0-100 scores, stale/failing audit and worst-first attention plan for a job directory; recorded facts only, nothing run or repaired",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "job_health_record",
                "Record one job health entry (job|last-success|last-failure|ok-30d|fail-30d|verify-age|drill-age|free-pct) or outcome step in the job directory; duplicates and predated outcomes refuse, nothing is run or repaired",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "restore_compare_plan",
                "Recorded restore-point comparison (added/removed/changed counts, size and file deltas, tag/pin state) with diff plan for a job directory; recorded facts only, no snapshot read, restored or deleted",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_compare_record",
                "Record one restore point (point|day|size-mb|files|added|removed|changed|tags|pinned) or compare/pin/tag step in the job directory; duplicates refuse, nothing is restored or deleted",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "notification_rules_plan",
                "Recorded notification rules (event, severity, channel label, quiet window, throttle) with coverage audit and dispatch plan for a job directory; recorded rules only, nothing is sent",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "notification_rules_record",
                "Record one notification rule (name|event|severity|channel-label|quiet-start|quiet-end|throttle-min|enabled) or enable/disable/throttle step in the job directory; duplicates and critical-disable refuse, nothing is sent",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk("catalog_search_plan", "Recorded catalog search queries (scope, pattern, matches, snapshot) with truncation/stale audit and search plan for a job directory; counts refresh from real manifests via catalog_search_record refresh; nothing restored", self.permissions.can_read, false, read_reason.clone()),
            mk("catalog_search_all", "Search one pattern across every job's snapshot manifests: distinct (job, path, kind) matches with newest snapshot, deleted-since marking, exact totals and bounded hits; malformed or spliced manifests refuse, nothing restored", self.permissions.can_read, false, read_reason.clone()),
            mk("partial_snapshots", "Interrupted-backup / bundle-import partial snapshots for a job, with checkpoint/resumable state; bounded rows, exact total; read-only, nothing discarded", self.permissions.can_read, false, read_reason.clone()),
            mk("catalog_check", "Whole-catalog consistency for a job: chain issues/warnings, partials, unparseable snapshot dirs and non-directory entries named; bounded rows, exact totals; read-only, nothing repaired or deleted", self.permissions.can_read, false, read_reason.clone()),
            mk("envelope_inspect", "Header report for a .crabenc encrypted export (v2 envelope or v1: format, payload kind, plaintext size/digest, recovery-slot presence, authenticated metadata); no credential is accepted and nothing is decrypted", self.permissions.can_read, false, read_reason.clone()),
            mk("catalog_search_record", "Record one catalog query (name|scope|pattern|matches|snapshot|state) or state step, or refresh to recompute all counts from the job snapshot manifests, in the job directory; duplicates refuse, nothing restored", self.permissions.can_control, self.permissions.require_confirmation, control_reason.clone()),
            mk(
                "orchestration_plan",
                "Wave plan for due jobs: dependencies, exclusive groups, budgets, deferrals; runs nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "orchestration_simulate",
                "What-if: if one planned job fails, who succeeds, who skips, exact rerun set; runs nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "run_orchestrated_tick",
                "Execute one orchestrated tick: due jobs in dependency waves, wave jobs concurrently",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "compare",
                "Manifest diff of two snapshots (audited)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "diff_snapshots",
                "Manifest diff with moved-file and kind-change detail (bounded)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_dry_run",
                "Restore dry-run report incl. keep-newer decisions; writes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "gc_plan",
                "Chunk GC plan only; deletes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "retention_plan",
                "GFS retention plan only; deletes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "retention_dry_run",
                "Full GFS prune dry run with safety gates; deletes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_point_verify_plan",
                "Restore-point verification plan: completeness, checksum tier, quarantine, gates; plan only",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_point_prune_guard",
                "Refuse pruning the last verified restore point / ancestors / newest / quarantined evidence; deletes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_coverage_plan",
                "Restore coverage: RPO age/deadline, gap breaches, verified age, location redundancy, RTO estimate (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_drill_plan",
                "Restore-drill rehearsal: cadence due state, rotation-selected point, checklist, scratch/duration budgets (plan only)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "file_history",
                "Every version of one path across snapshots (bounded)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "timeline_report",
                "Aggregate timeline report lines (chain/growth/churn/most-changed/deleted, optional file history), bounded; restores nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "deleted_files",
                "Deleted-file recovery candidates with last version",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "timeline_search",
                "Path search in the snapshot in effect at a time",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "most_changed",
                "Paths with the most distinct versions (churn hotspots)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "storage_forecast",
                "Unique-chunk growth series + linear quota forecast",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "churn",
                "Added/changed/removed between two snapshots, largest bounded",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "chain_health",
                "Parent-chain integrity over the timeline (bounded, exact totals)",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "point_in_time",
                "Snapshot in effect at a time, bounded file listing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "restore_to_time_plan",
                "Plan only: copy/delete/unchanged to reach a point in time",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "inspect_bundle",
                "Fully verify a .crabbundle file, writes nothing",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "plan_bundle_import",
                "Plan a bundle import, writes nothing; stores the plan",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "plan_shared_store",
                "Plan cross-job shared chunk-store migration, writes nothing; stores the plan",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "plan_shared_gc",
                "Plan shared-store chunk GC over every marker-named job, deletes nothing; stores the plan",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "plan_repair",
                "Plan snapshot repair from verified donors, writes nothing; stores the plan",
                self.permissions.can_read,
                false,
                read_reason.clone(),
            ),
            mk(
                "run_backup",
                "Run a backup job now",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_restore",
                "Execute the pending restore plan",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_restore_overwrite",
                "Execute a pending Overwrite-policy restore",
                self.permissions.can_control && self.permissions.can_overwrite,
                self.permissions.require_confirmation,
                if !self.permissions.can_overwrite {
                    "permission denied: overwriting needs can_overwrite".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "create_job",
                "Create a backup job (validated draft)",
                self.permissions.can_control && self.permissions.can_manage_jobs,
                self.permissions.require_confirmation,
                if !self.permissions.can_manage_jobs {
                    "permission denied: job management needs can_manage_jobs".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "update_job",
                "Edit a backup job (id preserved)",
                self.permissions.can_control && self.permissions.can_manage_jobs,
                self.permissions.require_confirmation,
                if !self.permissions.can_manage_jobs {
                    "permission denied: job management needs can_manage_jobs".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "set_job_enabled",
                "Enable or disable a backup job",
                self.permissions.can_control && self.permissions.can_manage_jobs,
                self.permissions.require_confirmation,
                if !self.permissions.can_manage_jobs {
                    "permission denied: job management needs can_manage_jobs".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "delete_job",
                "Remove a job from the list (snapshots stay on disk)",
                self.permissions.can_control && self.permissions.can_manage_jobs,
                self.permissions.require_confirmation,
                if !self.permissions.can_manage_jobs {
                    "permission denied: job management needs can_manage_jobs".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "export_bundle",
                "Export a snapshot as a .crabbundle file (never overwrites)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_bundle_import",
                "Execute the pending bundle import plan (re-verified)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_repair",
                "Execute the pending repair plan (fresh-plan intersection, post-verify)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_shared_store",
                "Execute the pending shared-store migration (retire needs can_prune)",
                self.permissions.can_control,
                self.permissions.require_confirmation,
                control_reason.clone(),
            ),
            mk(
                "execute_shared_gc",
                "Execute the pending shared-store GC (needs can_prune; re-planned under every job lock)",
                self.permissions.can_control && self.permissions.can_prune,
                self.permissions.require_confirmation,
                if !self.permissions.can_prune {
                    "permission denied: shared-store GC needs can_prune".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "discard_partials",
                "Explicitly discard interrupted partial snapshots (deletes partial directories under the job lock; needs can_prune; symlinks/malformed names refuse by name, chunks stay in the store)",
                self.permissions.can_control && self.permissions.can_prune,
                self.permissions.require_confirmation,
                if !self.permissions.can_prune {
                    "permission denied: discarding partials needs can_prune".into()
                } else {
                    control_reason.clone()
                },
            ),
            mk(
                "apply_retention",
                "Prune old snapshots (deletes directories)",
                self.permissions.can_control && self.permissions.can_prune,
                self.permissions.require_confirmation,
                if !self.permissions.can_prune {
                    "permission denied: pruning needs can_prune".into()
                } else {
                    control_reason
                },
            ),
        ]
    }

    /// Verification schedule + integrity history (Leap-33):
    /// schedule label, due assessment and bounded recent
    /// records for one job. Read-only; runs no verification.
    pub fn verification_schedule(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("verification_schedule", now)?;
        let job = self.job(job_id)?.clone();
        let history = crate::load_verify_history(&job.job_dir())
            .map_err(|e| format!("refused: {e}"))?
            .unwrap_or_default();
        let lines = history.lines(now.max(0) as u64, 20);
        self.log(
            now,
            "verification_schedule",
            format!("{job_id}: {}", history.assess(now.max(0) as u64).summary()),
            true,
            "no state changed",
        );
        Ok(lines)
    }

    /// Set the verification schedule (control +
    /// confirmation). Assessment only: nothing verifies
    /// itself in the background.
    pub fn set_verification_schedule(
        &mut self,
        job_id: &str,
        schedule: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("set_verification_schedule", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let parsed = crate::VerifySchedule::parse(schedule)?;
        let assessment = crate::set_verification_schedule(&job, parsed, now.max(0) as u64)?;
        let summary = format!("{job_id}: {}; {}", parsed.label(), assessment.summary());
        self.log(
            now,
            "set_verification_schedule",
            summary.clone(),
            true,
            "set the schedule again to change it; records kept",
        );
        Ok(summary)
    }

    /// Run a real verification (latest snapshot when
    /// `snapshot_id` is empty) and record the result in
    /// the integrity history (control + confirmation).
    /// Full-hash re-hashes; manifest tier is labelled.
    pub fn record_verification(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        tier: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("record_verification", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let tier = if tier.is_empty() {
            crate::VerifyTier::FullHash
        } else {
            crate::VerifyTier::parse(tier)?
        };
        let (record, assessment) =
            crate::run_and_record_verification(&job, snapshot_id, tier, now.max(0) as u64)?;
        let summary = format!(
            "{job_id}: recorded {}; {}",
            record.label(),
            assessment.summary()
        );
        self.log(
            now,
            "record_verification",
            summary.clone(),
            record.healthy,
            "record kept as evidence; re-verify to supersede",
        );
        Ok(summary)
    }

    /// Recovery-kit plan (Leap-34): printable summary
    /// from a caller-supplied key fingerprint (hex groups
    /// only; secret-shaped input refuses) and escrow
    /// choice. Read-only; contacts no escrow service.
    pub fn recovery_kit_plan(
        &mut self,
        job_id: &str,
        fingerprint: &str,
        escrow: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("recovery_kit_plan", now)?;
        let job = self.job(job_id)?.clone();
        let escrow = if escrow.is_empty() {
            crate::EscrowChoice::PrintOnly
        } else {
            crate::EscrowChoice::parse(escrow)?
        };
        let plan = crate::RecoveryKitPlan::new(
            &job.id,
            &job.name,
            &job.destination.display().to_string(),
            fingerprint,
            escrow,
            crate::list_snapshots(&job).len(),
            now.max(0) as u64,
        )?;
        let lines = plan.printable_lines();
        self.log(
            now,
            "recovery_kit_plan",
            plan.summary(),
            true,
            "no state changed; no secret material handled",
        );
        Ok(lines)
    }

    /// Record the recovery-kit plan in the job directory
    /// (control + confirmation). Stores fingerprint +
    /// escrow only.
    pub fn recovery_kit_record(
        &mut self,
        job_id: &str,
        fingerprint: &str,
        escrow: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("recovery_kit_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let escrow = if escrow.is_empty() {
            crate::EscrowChoice::PrintOnly
        } else {
            crate::EscrowChoice::parse(escrow)?
        };
        let plan = crate::RecoveryKitPlan::new(
            &job.id,
            &job.name,
            &job.destination.display().to_string(),
            fingerprint,
            escrow,
            crate::list_snapshots(&job).len(),
            now.max(0) as u64,
        )?;
        crate::save_kit(&job.job_dir(), &plan)
            .map_err(|e| format!("could not save recovery kit: {e}"))?;
        let summary = format!("recorded {}", plan.summary());
        self.log(
            now,
            "recovery_kit_record",
            summary.clone(),
            true,
            "record again to replace the plan; no secret material stored",
        );
        Ok(summary)
    }

    /// Transfer-window assessment (Leap-35): the recorded
    /// policy (or a caller spec) assessed at a minute of
    /// day. Read-only; starts and throttles nothing.
    pub fn transfer_window_assess(
        &mut self,
        job_id: &str,
        spec: &str,
        minute: u32,
        metered_now: bool,
        on_battery: bool,
        bytes: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("transfer_window_assess", now)?;
        let job = self.job(job_id)?.clone();
        let window = if spec.is_empty() {
            crate::load_window(&job.job_dir())?.ok_or_else(|| {
                format!("no transfer window recorded for job {job_id}; set one first")
            })?
        } else {
            crate::TransferWindow::parse_spec(job_id, spec, now.max(0) as u64)?
        };
        let assessment = window.assess(minute, metered_now, on_battery, bytes)?;
        let mut lines = window.lines();
        lines.extend(assessment.lines());
        self.log(
            now,
            "transfer_window_assess",
            assessment.summary(),
            true,
            "assessment only; nothing started or throttled",
        );
        Ok(lines)
    }

    /// Record the transfer-window policy (control +
    /// confirmation). Assessment only until the daemon
    /// enforces it, and the summary says so.
    pub fn set_transfer_window(
        &mut self,
        job_id: &str,
        spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("set_transfer_window", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let window = crate::TransferWindow::parse_spec(job_id, spec, now.max(0) as u64)?;
        crate::save_window(&job.job_dir(), &window)
            .map_err(|e| format!("could not save transfer window: {e}"))?;
        let summary = format!("recorded {}", window.summary());
        self.log(
            now,
            "set_transfer_window",
            summary.clone(),
            true,
            "record again to replace; daemon enforcement is still owed",
        );
        Ok(summary)
    }

    /// Stated-zone daemon tick plan (Leap-36). Read-only;
    /// runs and writes nothing.
    pub fn zone_tick_plan(
        &mut self,
        zone: &str,
        skip_missed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("zone_tick_plan", now)?;
        let zone = crate::service::TimeZone::parse(zone).map_err(|e| e.to_string())?;
        let policy = if skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        let plan = crate::plan_zone_tick(&self.jobs, zone, now.max(0) as u64, policy);
        let mut lines = plan.lines();
        lines.push(plan.confirm_text());
        self.log(
            now,
            "zone_tick_plan",
            plan.summary(),
            true,
            "plan only; nothing ran",
        );
        Ok(lines)
    }

    /// Run one stated-zone daemon tick (Leap-36; control +
    /// confirmation). Due jobs back up through the shared
    /// lock/backoff path; retention never runs implicitly.
    pub fn zone_tick_run(
        &mut self,
        zone: &str,
        skip_missed: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("zone_tick_run", confirmed, now)?;
        let zone = crate::service::TimeZone::parse(zone).map_err(|e| e.to_string())?;
        let policy = if skip_missed {
            CatchUpPolicy::SkipMissed
        } else {
            CatchUpPolicy::RunOnceNow
        };
        let tick = crate::run_zone_tick(&self.jobs, zone, now.max(0) as u64, policy);
        self.log(
            now,
            "zone_tick_run",
            format!(
                "zone tick in {}: {} ran, {} failed",
                zone.label(),
                tick.ran(),
                tick.failed()
            ),
            tick.failed() == 0,
            "due jobs backed up; retention not run",
        );
        Ok(tick.lines())
    }

    /// Recorded target health for one job (Leap-36).
    /// Read-only; contacts nothing.
    pub fn target_health_list(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("target_health_list", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_target_health(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(now.max(0) as u64, 50);
        self.log(
            now,
            "target_health_list",
            book.summary(now.max(0) as u64),
            true,
            "local records only; nothing contacted",
        );
        Ok(lines)
    }

    /// Probe + record the job destination target's
    /// reachability (Leap-36; control + confirmation).
    /// Local metadata probe only; the target is not written.
    pub fn target_health_check(
        &mut self,
        job_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("target_health_check", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_target_health(&job.job_dir())?.unwrap_or_default();
        if book.get(&job.id).is_none() {
            let history = load_history(&job.job_dir());
            book.record(crate::TargetHealth {
                id: job.id.clone(),
                label: job.name.clone(),
                kind: crate::TargetKind::Local,
                location: job.destination.display().to_string(),
                capacity_bytes: None,
                used_bytes: None,
                last_success_unix: last_success_from_history(&history, &job.id),
                last_check_unix: None,
                reachability: crate::Reachability::Unknown,
                stale_after_secs: crate::target_health::DEFAULT_STALE_AFTER_SECS,
            })?;
        }
        let lines = book.record_check(&job.id, now.max(0) as u64)?;
        crate::save_target_health(&job.job_dir(), &book)
            .map_err(|e| format!("could not save target health: {e}"))?;
        self.log(
            now,
            "target_health_check",
            lines.first().cloned().unwrap_or_default(),
            true,
            "local metadata probe only; target not written",
        );
        Ok(lines)
    }

    /// Recorded job templates for one job (Leap-37).
    /// Read-only; creates nothing.
    pub fn job_templates_list(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("job_templates_list", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_job_templates(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(50);
        self.log(
            now,
            "job_templates_list",
            book.summary(),
            true,
            "templates only; nothing created",
        );
        Ok(lines)
    }

    /// Clone a job into a recorded template (Leap-37;
    /// control + confirmation). No job is created, no jobs
    /// file is written and no backup runs.
    pub fn job_template_clone(
        &mut self,
        job_id: &str,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_template_clone", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_job_templates(&job.job_dir())?.unwrap_or_default();
        let template = crate::JobTemplate {
            name: name.to_string(),
            sources: job
                .sources
                .iter()
                .map(|s| s.display().to_string())
                .collect(),
            destination: job.destination.display().to_string(),
            schedule: job.schedule.label(),
            retention: job.retention.label(),
            exclusions: job.excludes.len() as u64,
        };
        let lines = book.apply_clone(template)?;
        crate::save_job_templates(&job.job_dir(), &book)
            .map_err(|e| format!("could not save job templates: {e}"))?;
        self.log(
            now,
            "job_template_clone",
            format!("cloned job {job_id} as template {name:?}"),
            true,
            "template recorded only; no job created, no backup ran",
        );
        Ok(lines)
    }

    /// Export a recorded backup set as portable JSON
    /// (Leap-38). Read-only; secrets are excluded by
    /// construction and secret-carrying labels refuse.
    pub fn backup_set_export(
        &mut self,
        job_id: &str,
        name: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("backup_set_export", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_backup_sets(&job.job_dir())?.unwrap_or_default();
        let set = if name.trim().is_empty() {
            // Export the job itself as a one-job set.
            crate::BackupSet {
                name: format!("{} set", job.name),
                jobs: vec![crate::SetJob {
                    name: job.name.clone(),
                    sources: job
                        .sources
                        .iter()
                        .map(|s| s.display().to_string())
                        .collect(),
                    destination: job.destination.display().to_string(),
                    schedule: job.schedule.label(),
                    retention: job.retention.label(),
                    exclusions: job.excludes.len() as u64,
                }],
            }
        } else {
            book.get(name)
                .cloned()
                .ok_or_else(|| format!("no backup set {name:?} recorded for job {job_id}"))?
        };
        let json = set.export_json()?;
        self.log(
            now,
            "backup_set_export",
            format!("exported backup set {:?} for job {job_id}", set.name),
            true,
            "portable definitions only; secrets excluded, nothing created",
        );
        let mut lines = vec![set.line()];
        lines.extend(json.lines().map(|l| l.to_string()));
        Ok(lines)
    }

    /// Import portable backup-set JSON (Leap-38; control +
    /// confirmation). Records the set in the job directory
    /// book only; no job is created and no backup runs.
    pub fn backup_set_import(
        &mut self,
        job_id: &str,
        json: &str,
        strategy: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("backup_set_import", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let set = crate::BackupSet::import_json(json)?;
        let strategy = crate::ConflictStrategy::parse(strategy)?;
        let mut book = crate::load_backup_sets(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_import(&set, strategy)?;
        crate::save_backup_sets(&job.job_dir(), &book)
            .map_err(|e| format!("could not save backup sets: {e}"))?;
        self.log(
            now,
            "backup_set_import",
            format!("imported backup set {:?} for job {job_id}", set.name),
            true,
            "set recorded only; no job created, no backup ran",
        );
        Ok(lines)
    }

    /// Alternate-location restore plan (Leap-39). Read-only;
    /// empty `name` lists recorded plans.
    pub fn restore_remap_plan(
        &mut self,
        job_id: &str,
        name: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("restore_remap_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_restore_remap(&job.job_dir())?.unwrap_or_default();
        let lines = if name.trim().is_empty() {
            book.lines(50)
        } else {
            book.plan_for(name)?
        };
        self.log(
            now,
            "restore_remap_plan",
            format!("read restore remap plans for job {job_id}"),
            true,
            "plan only; nothing restored, copied or overwritten",
        );
        Ok(lines)
    }

    /// Record an alternate-location restore plan (Leap-39;
    /// control + confirmation). Records only.
    pub fn restore_remap_record(
        &mut self,
        job_id: &str,
        name: &str,
        snapshot: &str,
        rules: &str,
        files: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("restore_remap_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let plan = crate::RestoreRemapPlan::parse_spec(name, snapshot, rules, files)?;
        let mut book = crate::load_restore_remap(&job.job_dir())?.unwrap_or_default();
        let line = book.record(plan)?;
        crate::save_restore_remap(&job.job_dir(), &book)
            .map_err(|e| format!("could not save restore remap plans: {e}"))?;
        self.log(
            now,
            "restore_remap_record",
            format!("recorded restore remap plan {name:?} for job {job_id}"),
            true,
            "plan recorded only; nothing restored",
        );
        Ok(vec![
            format!("Recorded {line}"),
            book.summary(),
            "Plan only: nothing was restored, copied or overwritten.".into(),
        ])
    }

    /// Job dependency order plan (Leap-39). Read-only.
    pub fn job_deps_order(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("job_deps_order", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_job_deps(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(50);
        self.log(
            now,
            "job_deps_order",
            format!("read job dependency order for job {job_id}"),
            true,
            "plan only; nothing scheduled or run",
        );
        Ok(lines)
    }

    /// Record one job node (Leap-39; control +
    /// confirmation). Cycles/duplicates refuse.
    pub fn job_deps_record(
        &mut self,
        job_id: &str,
        node_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_deps_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let node = crate::DepJobNode::parse_spec(node_spec)?;
        let mut book = crate::load_job_deps(&job.job_dir())?.unwrap_or_default();
        let line = book.record(node)?;
        crate::save_job_deps(&job.job_dir(), &book)
            .map_err(|e| format!("could not save job deps: {e}"))?;
        self.log(
            now,
            "job_deps_record",
            format!("recorded job node for job {job_id}: {line}"),
            true,
            "graph recorded only; nothing scheduled or run",
        );
        let mut lines = vec![format!("Recorded {line}"), book.summary()];
        match book.order_plan() {
            Ok(plan) => lines.extend(plan),
            Err(e) => lines.push(format!("Order plan refused: {e}")),
        }
        Ok(lines)
    }

    /// Job hook run-order plan (Leap-40). Read-only;
    /// empty phase lists the recorded book.
    pub fn job_hooks_plan(
        &mut self,
        job_id: &str,
        phase: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("job_hooks_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_hooks(&job.job_dir())?.unwrap_or_default();
        let lines = if phase.trim().is_empty() {
            book.lines(50)
        } else {
            book.run_plan(phase)?
        };
        self.log(
            now,
            "job_hooks_plan",
            format!("read job hook plan for job {job_id}"),
            true,
            "plan only; nothing executed",
        );
        Ok(lines)
    }

    /// Record one job hook (Leap-40; control +
    /// confirmation). Shell/secret material refuses.
    pub fn job_hooks_record(
        &mut self,
        job_id: &str,
        hook_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_hooks_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let hook = crate::Hook::parse_spec(hook_spec)?;
        let mut book = crate::load_hooks(&job.job_dir())?.unwrap_or_default();
        let line = book.record(hook)?;
        crate::save_hooks(&job.job_dir(), &book)
            .map_err(|e| format!("could not save job hooks: {e}"))?;
        self.log(
            now,
            "job_hooks_record",
            format!("recorded job hook for job {job_id}: {line}"),
            true,
            "plan recorded only; nothing executed",
        );
        Ok(vec![
            format!("Recorded {line}"),
            book.summary(),
            "Recorded only: nothing was executed; job_hooks_run executes a phase explicitly (the daemon does not run hooks automatically yet).".into(),
        ])
    }

    /// Execute one phase of enabled recorded job hooks
    /// (Leap-40; control + confirmation). No shell;
    /// absolute program path, env-name allowlist from this
    /// process environment, timeout kill, abort/continue
    /// policy. A phase with any failed/timed-out/refused
    /// hook returns Err carrying the full report lines.
    pub fn job_hooks_run(
        &mut self,
        job_id: &str,
        phase: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_hooks_run", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_hooks(&job.job_dir())?.unwrap_or_default();
        let report = book.execute_phase(phase, Some(&job.job_dir()), &|name| {
            std::env::var(name).ok()
        })?;
        let lines = report.lines();
        self.log(
            now,
            "job_hooks_run",
            format!(
                "ran {} hooks for job {job_id}: {} executed, aborted={}",
                report.phase.key(),
                report.outcomes.len(),
                report.aborted
            ),
            report.success(),
            if report.success() {
                "all enabled hooks succeeded"
            } else {
                "a hook failed, timed out, or was refused"
            },
        );
        if report.success() {
            Ok(lines)
        } else {
            Err(lines.join("\n"))
        }
    }

    /// Media rotation next-media plan (Leap-40).
    /// Read-only; day 0 lists the recorded pool.
    pub fn media_rotation_plan(
        &mut self,
        job_id: &str,
        today_day: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("media_rotation_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_media_rotation(&job.job_dir())?.unwrap_or_default();
        let lines = if today_day == 0 {
            book.lines(50)
        } else {
            book.next_plan(today_day)
        };
        self.log(
            now,
            "media_rotation_plan",
            format!("read media rotation plan for job {job_id}"),
            true,
            "plan only; no drive probed",
        );
        Ok(lines)
    }

    /// Record one media item (Leap-40; control +
    /// confirmation). Duplicates refuse.
    pub fn media_rotation_record(
        &mut self,
        job_id: &str,
        media_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("media_rotation_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let item = crate::MediaItem::parse_spec(media_spec)?;
        let mut book = crate::load_media_rotation(&job.job_dir())?.unwrap_or_default();
        let line = book.record(item)?;
        crate::save_media_rotation(&job.job_dir(), &book)
            .map_err(|e| format!("could not save media rotation: {e}"))?;
        self.log(
            now,
            "media_rotation_record",
            format!("recorded media item for job {job_id}: {line}"),
            true,
            "facts recorded only; no drive probed",
        );
        Ok(vec![
            format!("Recorded {line}"),
            book.summary(),
            "Recorded facts only: nothing was mounted, written or ejected.".into(),
        ])
    }

    /// Encryption posture audit (Leap-41). Read-only;
    /// day 0 skips day checks and says so.
    pub fn encryption_audit_plan(
        &mut self,
        job_id: &str,
        today_day: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("encryption_audit_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_encryption_audit(&job.job_dir())?.unwrap_or_default();
        let mut lines = book.lines_as_of(today_day, 50);
        lines.extend(book.remediation_plan(today_day));
        self.log(
            now,
            "encryption_audit_plan",
            format!("read encryption audit for job {job_id}"),
            true,
            "recorded facts only; nothing re-encrypted",
        );
        Ok(lines)
    }

    /// Record one encryption posture entry (Leap-41;
    /// control + confirmation). No key material accepted.
    pub fn encryption_audit_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("encryption_audit_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let entry = crate::AuditEntry::parse_spec(entry_spec)?;
        let mut book = crate::load_encryption_audit(&job.job_dir())?.unwrap_or_default();
        let line = book.record(entry)?;
        crate::save_encryption_audit(&job.job_dir(), &book)
            .map_err(|e| format!("could not save encryption audit: {e}"))?;
        self.log(
            now,
            "encryption_audit_record",
            format!("recorded encryption posture for job {job_id}: {line}"),
            true,
            "facts recorded only; nothing re-encrypted",
        );
        Ok(vec![
            format!("Recorded {line}"),
            book.summary(),
            "Recorded facts only: no key material was accepted and nothing was re-encrypted."
                .into(),
        ])
    }

    /// Restore tags/pins (Leap-42). Read-only; day 0
    /// skips day checks and says so.
    pub fn restore_tags_plan(
        &mut self,
        job_id: &str,
        today_day: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("restore_tags_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_restore_tags(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines_as_of(today_day, 50);
        self.log(
            now,
            "restore_tags_plan",
            format!("read restore tags for job {job_id}"),
            true,
            "pinned real snapshots are kept by retention; nothing deleted",
        );
        Ok(lines)
    }

    /// Record one restore point / pin step (Leap-42;
    /// control + confirmation).
    pub fn restore_tags_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("restore_tags_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        // pin:<id> / unpin:<id> go through the backend pin
        // path when the id names a real snapshot (recorded
        // or not), so the protection retention enforces is
        // exactly what was asked for; other specs are
        // recorded-point steps as before.
        if let Some(id) = entry_spec.strip_prefix("pin:") {
            let line = crate::pin_snapshot(&job, id).map_err(|e| e.to_string())?;
            self.log(
                now,
                "restore_tags_record",
                format!("pinned snapshot {id} for job {job_id}"),
                true,
                "pinned against retention pruning; nothing deleted",
            );
            return Ok(vec![
                line,
                format!("Retention will never prune snapshot {id:?} while pinned."),
            ]);
        }
        if let Some(id) = entry_spec.strip_prefix("unpin:") {
            let line = crate::unpin_snapshot(&job, id).map_err(|e| e.to_string())?;
            self.log(
                now,
                "restore_tags_record",
                format!("unpinned snapshot {id} for job {job_id}"),
                true,
                "pin removed; nothing deleted",
            );
            return Ok(vec![
                line,
                format!("Retention may prune snapshot {id:?} again."),
            ]);
        }
        let mut book = crate::load_restore_tags(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_record(entry_spec)?;
        crate::save_restore_tags(&job.job_dir(), &book)
            .map_err(|e| format!("could not save restore tags: {e}"))?;
        self.log(
            now,
            "restore_tags_record",
            format!("recorded restore point for job {job_id}"),
            true,
            "recorded point; pinned real snapshots are kept by retention, nothing deleted",
        );
        Ok(lines)
    }

    /// Job priority/queue (Leap-42). Read-only.
    pub fn job_priority_plan(
        &mut self,
        job_id: &str,
        today_day: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("job_priority_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_job_priority(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines_as_of(today_day, 50);
        self.log(
            now,
            "job_priority_plan",
            format!("read job priority for job {job_id}"),
            true,
            "queue model only; no scheduler touched",
        );
        Ok(lines)
    }

    /// Record one priority job / transition (Leap-42;
    /// control + confirmation).
    pub fn job_priority_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_priority_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_job_priority(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_record(entry_spec)?;
        crate::save_job_priority(&job.job_dir(), &book)
            .map_err(|e| format!("could not save job priority: {e}"))?;
        self.log(
            now,
            "job_priority_record",
            format!("recorded job priority for job {job_id}"),
            true,
            "queue model only; nothing started or reordered",
        );
        Ok(lines)
    }

    /// Job health scoring (Leap-44). Read-only.
    pub fn job_health_plan(
        &mut self,
        job_id: &str,
        today_day: u64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("job_health_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_job_health(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines_as_of(today_day, 50);
        self.log(
            now,
            "job_health_plan",
            format!("read job health for job {job_id}"),
            true,
            "recorded facts only; nothing run or repaired",
        );
        Ok(lines)
    }

    /// Record one job health entry / outcome (Leap-44;
    /// control + confirmation).
    pub fn job_health_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("job_health_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_job_health(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_record(entry_spec)?;
        crate::save_job_health(&job.job_dir(), &book)
            .map_err(|e| format!("could not save job health: {e}"))?;
        self.log(
            now,
            "job_health_record",
            format!("recorded job health for job {job_id}"),
            true,
            "recorded facts only; nothing run or repaired",
        );
        Ok(lines)
    }

    /// Restore-point comparison (Leap-45). Read-only.
    pub fn restore_compare_plan(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("restore_compare_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_restore_compare(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(50);
        self.log(
            now,
            "restore_compare_plan",
            format!("read restore comparison for job {job_id}"),
            true,
            "recorded facts only; no snapshot read, restored or deleted",
        );
        Ok(lines)
    }

    /// Record one restore point / step (Leap-45; control
    /// + confirmation).
    pub fn restore_compare_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("restore_compare_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_restore_compare(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_record(entry_spec)?;
        crate::save_restore_compare(&job.job_dir(), &book)
            .map_err(|e| format!("could not save restore comparison: {e}"))?;
        self.log(
            now,
            "restore_compare_record",
            format!("recorded restore comparison for job {job_id}"),
            true,
            "recorded facts only; no snapshot read, restored or deleted",
        );
        Ok(lines)
    }

    /// Notification rules (Leap-46). Read-only.
    pub fn notification_rules_plan(
        &mut self,
        job_id: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("notification_rules_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_notification_rules(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(50);
        self.log(
            now,
            "notification_rules_plan",
            format!("read notification rules for job {job_id}"),
            true,
            "recorded rules only; nothing is sent",
        );
        Ok(lines)
    }

    /// Record one notification rule / step (Leap-46;
    /// control + confirmation).
    pub fn notification_rules_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("notification_rules_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_notification_rules(&job.job_dir())?.unwrap_or_default();
        let lines = book.apply_record(entry_spec)?;
        crate::save_notification_rules(&job.job_dir(), &book)
            .map_err(|e| format!("could not save notification rules: {e}"))?;
        self.log(
            now,
            "notification_rules_record",
            format!("recorded notification rules for job {job_id}"),
            true,
            "recorded rules only; nothing is sent",
        );
        Ok(lines)
    }

    pub fn catalog_search_plan(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("catalog_search_plan", now)?;
        let job = self.job(job_id)?.clone();
        let book = crate::load_catalog_search(&job.job_dir())?.unwrap_or_default();
        let lines = book.lines(50);
        self.log(
            now,
            "catalog_search_plan",
            format!("read catalog search for job {job_id}"),
            true,
            "recorded only; no catalog searched",
        );
        Ok(lines)
    }
    pub fn catalog_search_all(
        &mut self,
        pattern: &str,
        limit: usize,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("catalog_search_all", now)?;
        let report = crate::search_across_jobs(&self.jobs, pattern, limit)?;
        let lines = report.lines();
        self.log(
            now,
            "catalog_search_all",
            format!(
                "searched {:?} across {} job(s): {} match(es)",
                pattern, report.jobs_searched, report.total_matches
            ),
            true,
            "manifests only; nothing restored",
        );
        Ok(lines)
    }
    /// Credential-free `.crabenc` header report (Leap-49).
    /// No password or recovery key ever passes through this
    /// facade; sealing/opening stays a CLI act with the
    /// credential sourced from the operator's environment
    /// or file.
    pub fn envelope_inspect(&mut self, path: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("envelope_inspect", now)?;
        let lines = crate::envelope_inspect_lines(Path::new(path)).map_err(|e| e.to_string())?;
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string());
        self.log(
            now,
            "envelope_inspect",
            format!("inspected encrypted export {name}"),
            true,
            "header only; nothing decrypted",
        );
        Ok(lines)
    }
    /// Interrupted partial snapshots for a job (Leap-48
    /// surfaces). Read-only; discarding is the separate
    /// prune-gated verb below.
    pub fn partial_snapshots(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("partial_snapshots", now)?;
        let job = self.job(job_id)?.clone();
        let lines = crate::partial_report_lines(&job);
        self.log(
            now,
            "partial_snapshots",
            format!("listed partial snapshots for job {job_id}"),
            true,
            "read-only; nothing discarded",
        );
        Ok(lines)
    }

    /// Whole-catalog consistency report for a job.
    /// Read-only; repairs and deletes nothing.
    pub fn catalog_check(&mut self, job_id: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("catalog_check", now)?;
        let job = self.job(job_id)?.clone();
        let report = crate::catalog_consistency(&job);
        let lines = crate::catalog_report_lines(&job);
        self.log(
            now,
            "catalog_check",
            format!("catalog check for job {job_id}: {}", report.summary()),
            true,
            "read-only; nothing repaired or deleted",
        );
        Ok(lines)
    }

    /// Explicitly discard interrupted partial snapshots.
    /// Deletes directories: needs `can_prune` + control +
    /// confirmation, runs under the job lock, and refuses
    /// symlinks/malformed names by name. Ingested chunks
    /// stay in the store for the resumed run.
    pub fn discard_partials(
        &mut self,
        job_id: &str,
        min_age_secs: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("discard_partials", confirmed, now)?;
        if !self.permissions.can_prune {
            self.log(
                now,
                "discard_partials",
                "refused: can_prune not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: discarding partials needs can_prune".into());
        }
        let job = match self.job(job_id) {
            Ok(j) => j.clone(),
            Err(e) => {
                self.log(
                    now,
                    "discard_partials",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match crate::discard_partial_snapshots(&job, now.max(0) as u64, min_age_secs) {
            Ok(report) => {
                self.log(
                    now,
                    "discard_partials",
                    format!("{job_id}: {}", report.summary()),
                    report.refused.is_empty(),
                    "discarded partials cannot be resumed; chunks stay in the store",
                );
                Ok(crate::discard_report_lines(&report))
            }
            Err(e) => {
                self.log(
                    now,
                    "discard_partials",
                    format!("{job_id}: {e}"),
                    false,
                    "some partials may already have been discarded",
                );
                Err(e.to_string())
            }
        }
    }

    pub fn catalog_search_record(
        &mut self,
        job_id: &str,
        entry_spec: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("catalog_search_record", confirmed, now)?;
        let job = self.job(job_id)?.clone();
        let mut book = crate::load_catalog_search(&job.job_dir())?.unwrap_or_default();
        // `refresh` derives counts from the job's real snapshot
        // manifests (read-only over manifests; the refreshed
        // book is the only write). Any other spec records.
        let refreshed = entry_spec == "refresh";
        let lines = if refreshed {
            let timeline = self.timeline(job_id)?;
            book.refresh_from_timeline(&timeline)?
        } else {
            book.apply_record(entry_spec)?
        };
        crate::save_catalog_search(&job.job_dir(), &book)
            .map_err(|e| format!("could not save catalog search: {e}"))?;
        self.log(
            now,
            "catalog_search_record",
            format!("recorded catalog search for job {job_id}"),
            true,
            if refreshed {
                "counts refreshed from snapshot manifests; nothing restored"
            } else {
                "recorded only; nothing searched or restored"
            },
        );
        Ok(lines)
    }
    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    pub fn run_backup(
        &mut self,
        job_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<RunReport, String> {
        self.gate("run_backup", confirmed, now)?;
        let job = match self.job(job_id) {
            Ok(j) => j.clone(),
            Err(e) => {
                self.log(now, "run_backup", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match run_backup(&job, now.max(0) as u64) {
            Ok(report) => {
                self.log(
                    now,
                    "run_backup",
                    format!(
                        "{job_id}: snapshot {} ({} files; {} new chunk bytes stored as {} after {} compression saving)",
                        report.snapshot_id,
                        report.manifest.files.len(),
                        report.new_chunk_bytes,
                        report.stored_chunk_bytes,
                        report.compression_saved_bytes
                    ),
                    true,
                    "the new snapshot can be pruned by retention; sources were not modified",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "run_backup",
                    format!("{job_id}: {e}"),
                    false,
                    "partial snapshot was cleaned up",
                );
                Err(e.to_string())
            }
        }
    }

    /// Execute the plan stored by `plan_restore`, exactly once.
    /// An Overwrite-policy plan needs `can_overwrite`, and so
    /// does any plan containing overwrite/replace actions
    /// (a KeepNewer plan that would replace older files).
    pub fn execute_restore(&mut self, confirmed: bool, now: i64) -> Result<RestoreReport, String> {
        self.gate("execute_restore", confirmed, now)?;
        let Some(plan) = self.pending_restore.take() else {
            self.log(
                now,
                "execute_restore",
                "refused: no pending plan".into(),
                false,
                "no state changed",
            );
            return Err("no pending restore plan; call plan_restore first".into());
        };
        let overwrites = plan.policy == ConflictPolicy::Overwrite
            || plan
                .actions
                .iter()
                .any(|a| a.kind == crate::RestoreActionKind::Overwrite)
            || plan
                .links
                .iter()
                .any(|l| l.kind == crate::RestoreLinkActionKind::Replace);
        if overwrites && !self.permissions.can_overwrite {
            // Keep the plan so the host can grant + retry, or re-plan.
            let detail = format!(
                "refused: plan overwrites existing files and needs can_overwrite ({} -> {})",
                plan.snapshot_id,
                plan.target_root.display()
            );
            self.pending_restore = Some(plan);
            self.log(now, "execute_restore", detail, false, "no state changed");
            return Err("permission denied: overwriting restore needs can_overwrite".into());
        }
        match execute_restore(&plan) {
            Ok(report) => {
                self.log(now, "execute_restore", format!("{} -> {}: {} copied, {} overwritten, {} renamed, {} skipped, {} metadata-only, {} hard-linked", plan.snapshot_id, plan.target_root.display(), report.copied, report.overwritten, report.renamed, report.skipped, report.metadata_updated, report.hardlinks_created), true, "overwritten files cannot be restored from the target; the snapshot itself is unchanged");
                Ok(report)
            }
            Err(e) => {
                self.log(now, "execute_restore", format!("{}: {e}", plan.snapshot_id), false, "preflight refusals write nothing; a mid-restore I/O error may leave earlier files restored");
                Err(e.to_string())
            }
        }
    }

    /// Export one snapshot as a self-contained `.crabbundle`
    /// file. Control + confirmation: it writes a new file
    /// carrying backed-up content (the export itself refuses
    /// to overwrite an existing file and refuses an incomplete
    /// snapshot). A signed snapshot's sidecar rides in the
    /// bundle (Leap-24); a bundle is not encrypted.
    pub fn export_bundle(
        &mut self,
        job_id: &str,
        snapshot_id: &str,
        out_path: &Path,
        confirmed: bool,
        now: i64,
    ) -> Result<BundleInfo, String> {
        self.gate("export_bundle", confirmed, now)?;
        let dir = match self.snapshot_dir(job_id, snapshot_id) {
            Ok(d) => d,
            Err(e) => {
                self.log(now, "export_bundle", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match export_bundle(&dir, out_path) {
            Ok(info) => {
                self.log(
                    now,
                    "export_bundle",
                    format!(
                        "{job_id}/{snapshot_id} -> {}: {}",
                        out_path.display(),
                        info.summary()
                    ),
                    true,
                    "delete the bundle file to undo; the snapshot is unchanged",
                );
                Ok(info)
            }
            Err(e) => {
                self.log(
                    now,
                    "export_bundle",
                    format!("{job_id}/{snapshot_id} -> {}: {e}", out_path.display()),
                    false,
                    "no bundle file was left under the final name",
                );
                Err(e.to_string())
            }
        }
    }

    /// Execute the bundle import stored by `plan_bundle_import`,
    /// exactly once. The bundle is re-planned first: if its
    /// verified identity (job/snapshot/counts) or landing
    /// directory changed since planning, the approval is stale
    /// and the import refuses instead of importing whatever
    /// now sits at that path. The import itself re-verifies
    /// every payload while streaming and refuses an existing
    /// snapshot id, never overwriting.
    pub fn execute_bundle_import(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<BundleImportReport, String> {
        self.gate("execute_bundle_import", confirmed, now)?;
        let Some(pending) = self.pending_bundle_import.take() else {
            self.log(
                now,
                "execute_bundle_import",
                "refused: no pending plan".into(),
                false,
                "no state changed",
            );
            return Err("no pending bundle import plan; call plan_bundle_import first".into());
        };
        match plan_bundle_import_with_trust(&pending.bundle, &pending.destination, &pending.policy)
        {
            Ok(fresh)
                if fresh.info == pending.plan.info
                    && fresh.snapshot_dir == pending.plan.snapshot_dir => {}
            Ok(fresh) => {
                let detail = format!(
                    "refused: bundle changed since planning (planned {}, now {}); re-plan",
                    pending.plan.info.snapshot_id, fresh.info.snapshot_id
                );
                self.log(
                    now,
                    "execute_bundle_import",
                    detail.clone(),
                    false,
                    "no state changed",
                );
                return Err(detail);
            }
            Err(e) => {
                self.log(
                    now,
                    "execute_bundle_import",
                    format!("{}: {e}", pending.bundle.display()),
                    false,
                    "no state changed",
                );
                return Err(e.to_string());
            }
        }
        match execute_bundle_import_with_trust(
            &pending.bundle,
            &pending.destination,
            &pending.policy,
        ) {
            Ok(report) => {
                self.log(
                    now,
                    "execute_bundle_import",
                    format!(
                        "{} -> {}: snapshot {} ({} new chunk(s), {} reused, {} legacy file(s), {})",
                        pending.bundle.display(),
                        pending.destination.display(),
                        report.snapshot_id,
                        report.new_chunks,
                        report.reused_chunks,
                        report.legacy_files,
                        report.signature.label()
                    ),
                    true,
                    "the imported snapshot can be pruned by retention; existing snapshots were not overwritten",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "execute_bundle_import",
                    format!("{}: {e}", pending.bundle.display()),
                    false,
                    "refusals write no snapshot; chunks already in the store may have been reused or added",
                );
                Err(e.to_string())
            }
        }
    }

    /// Prune snapshots per the job's retention policy. Deletes
    /// directories: needs `can_prune` + control + confirmation.
    pub fn apply_retention(
        &mut self,
        job_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("apply_retention", confirmed, now)?;
        if !self.permissions.can_prune {
            self.log(
                now,
                "apply_retention",
                "refused: can_prune not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: pruning needs can_prune".into());
        }
        let job = match self.job(job_id) {
            Ok(j) => j.clone(),
            Err(e) => {
                self.log(now, "apply_retention", e.clone(), false, "no state changed");
                return Err(e);
            }
        };
        match apply_retention(&job, now.max(0) as u64) {
            Ok(removed) => {
                self.log(
                    now,
                    "apply_retention",
                    format!("{job_id}: pruned {removed:?}"),
                    true,
                    "pruned snapshots cannot be restored",
                );
                Ok(removed)
            }
            Err(e) => {
                self.log(
                    now,
                    "apply_retention",
                    format!("{job_id}: {e}"),
                    false,
                    "some snapshots may already have been pruned",
                );
                Err(e.to_string())
            }
        }
    }

    fn gate_manage(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate(action, confirmed, now)?;
        if !self.permissions.can_manage_jobs {
            self.log(
                now,
                action,
                "refused: can_manage_jobs not granted".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: job management needs can_manage_jobs".into());
        }
        Ok(())
    }

    /// Create a job from a validated draft. In-memory list
    /// only: persisting to a jobs file is the host's job (see
    /// `editor::create_job_in_file` for the file path).
    pub fn create_job(
        &mut self,
        draft: &JobDraft,
        confirmed: bool,
        now: i64,
    ) -> Result<BackupJob, String> {
        self.gate_manage("create_job", confirmed, now)?;
        if draft.editing_id.is_some() {
            self.log(
                now,
                "create_job",
                "refused: draft carries editing id".into(),
                false,
                "no state changed",
            );
            return Err("create draft must not carry an editing id".into());
        }
        match draft.to_job(&self.jobs) {
            Ok(job) => {
                self.log(
                    now,
                    "create_job",
                    format!("created {} ({})", job.name, job.id),
                    true,
                    "delete_job removes it; no snapshot data exists yet",
                );
                self.jobs.push(job.clone());
                Ok(job)
            }
            Err(e) => {
                self.log(now, "create_job", e.to_string(), false, "no state changed");
                Err(e.to_string())
            }
        }
    }

    /// Edit a job; the id is preserved so snapshots stay
    /// attached. Destination changes move no data.
    pub fn update_job(
        &mut self,
        job_id: &str,
        draft: &JobDraft,
        confirmed: bool,
        now: i64,
    ) -> Result<BackupJob, String> {
        self.gate_manage("update_job", confirmed, now)?;
        let Some(pos) = self.jobs.iter().position(|j| j.id == job_id) else {
            let e = format!("no backup job with id {job_id:?}");
            self.log(now, "update_job", e.clone(), false, "no state changed");
            return Err(e);
        };
        let mut draft = draft.clone();
        draft.editing_id = Some(job_id.to_string());
        match draft.to_job(&self.jobs) {
            Ok(job) => {
                self.log(
                    now,
                    "update_job",
                    format!("updated {} ({})", job.name, job.id),
                    true,
                    "edit again to revert; snapshot data was not moved",
                );
                self.jobs[pos] = job.clone();
                Ok(job)
            }
            Err(e) => {
                self.log(now, "update_job", e.to_string(), false, "no state changed");
                Err(e.to_string())
            }
        }
    }

    pub fn set_job_enabled(
        &mut self,
        job_id: &str,
        enabled: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<BackupJob, String> {
        self.gate_manage("set_job_enabled", confirmed, now)?;
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) else {
            let e = format!("no backup job with id {job_id:?}");
            self.log(now, "set_job_enabled", e.clone(), false, "no state changed");
            return Err(e);
        };
        job.enabled = enabled;
        let out = job.clone();
        self.log(
            now,
            "set_job_enabled",
            format!("{job_id} enabled={enabled}"),
            true,
            "toggle back to revert",
        );
        Ok(out)
    }

    /// Remove a job from the list. Snapshot data under its
    /// destination is never deleted here.
    pub fn delete_job(
        &mut self,
        job_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<BackupJob, String> {
        self.gate_manage("delete_job", confirmed, now)?;
        let Some(pos) = self.jobs.iter().position(|j| j.id == job_id) else {
            let e = format!("no backup job with id {job_id:?}");
            self.log(now, "delete_job", e.clone(), false, "no state changed");
            return Err(e);
        };
        let removed = self.jobs.remove(pos);
        self.log(
            now,
            "delete_job",
            format!(
                "removed {} ({}); snapshots under {} stay on disk",
                removed.name,
                removed.id,
                removed.job_dir().display()
            ),
            true,
            "re-create the job to reattach its snapshots",
        );
        Ok(removed)
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Retention;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-agent-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup(tag: &str) -> (PathBuf, BackupJob) {
        let root = tempdir(tag);
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"alpha").unwrap();
        let mut job = BackupJob::new("Docs", vec![src], root.join("dest"));
        job.retention = Retention {
            keep_last: 1,
            keep_days: None,
        };
        (root, job)
    }

    #[test]
    fn read_only_default() {
        let (root, job) = setup("ro");
        let id = job.id.clone();
        let mut api = AgentApi::new(vec![job], AgentPermissions::default());
        assert_eq!(api.list_jobs().unwrap().len(), 1);
        assert!(api.run_backup(&id, true, 1_700_000_000).is_err());
        assert!(api.execute_restore(true, 1_700_000_001).is_err());
        assert!(api.apply_retention(&id, true, 1_700_000_002).is_err());
        assert_eq!(api.audit().len(), 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap17_repair_plan_and_execute_are_gated_two_step() {
        let (root, job) = setup("leap17-repair");
        std::fs::create_dir_all(root.join("src/empty")).unwrap();
        let id = job.id.clone();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        let snap = api.run_backup(&id, true, 1_700_000_000).unwrap();
        // Damage: a recorded empty directory vanishes.
        let empty = snap.snapshot_dir.join("files/0-src/empty");
        assert!(empty.is_dir(), "{}", empty.display());
        std::fs::remove_dir(&empty).unwrap();
        // Plan is read-only, bounded, and stored.
        let view = api
            .plan_repair(&id, &snap.snapshot_id, 1_700_000_100)
            .unwrap();
        assert_eq!(view.empty_dirs_to_recreate_total, 1, "{}", view.summary);
        assert!(view.fully_repairable);
        assert!(!empty.exists(), "planning wrote nothing");
        assert_eq!(
            api.pending_repair_summary().unwrap().snapshot_id,
            snap.snapshot_id
        );
        // Unconfirmed execute refuses and keeps the plan.
        assert!(api.execute_repair(false, 1_700_000_101).is_err());
        assert!(api.pending_repair_summary().is_some());
        // Confirmed execute repairs and consumes the plan.
        let report = api.execute_repair(true, 1_700_000_102).unwrap();
        assert_eq!(report.empty_dirs_recreated, 1, "{}", report.summary());
        assert!(report.is_fully_repaired(), "{}", report.summary());
        assert!(empty.is_dir());
        assert!(api.pending_repair_summary().is_none());
        assert!(api.execute_repair(true, 1_700_000_103).is_err());
        // Read-only facade: plan allowed, execute refused.
        let mut ro = AgentApi::new(api.jobs.clone(), AgentPermissions::default());
        assert!(ro.plan_repair(&id, &snap.snapshot_id, 1).is_ok());
        assert!(ro.execute_repair(true, 2).is_err());
        // Unknown job/snapshot refused; verbs advertised with
        // the right gates; attempts audited.
        assert!(api.plan_repair("nope", &snap.snapshot_id, 1).is_err());
        assert!(api.plan_repair(&id, "nope", 1).is_err());
        let actions = api.actions();
        assert!(actions
            .iter()
            .any(|a| a.name == "plan_repair" && a.allowed && !a.requires_confirmation));
        assert!(actions
            .iter()
            .any(|a| a.name == "execute_repair" && a.allowed && a.requires_confirmation));
        assert!(api
            .audit()
            .iter()
            .any(|a| a.action == "execute_repair" && a.ok));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_drill_plan_is_read_only_and_honest() {
        let (root, job) = setup("drill");
        let id = job.id.clone();
        let mut api = AgentApi::new(vec![job], AgentPermissions::default());
        // No snapshots yet: blocked, never a fabricated drill.
        let plan = api.restore_drill_plan(&id, None, 1_700_000_000).unwrap();
        assert_eq!(plan.verdict, DrillVerdict::Blocked);
        assert_eq!(plan.selected_id, None);
        // Bad policy text refused and audited.
        assert!(api
            .restore_drill_plan(&id, Some("nope=1"), 1_700_000_001)
            .is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "restore_drill_plan" && a.allowed));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap11_retention_dry_run_is_read_only_and_gated() {
        let (root, job) = setup("leap11-dry");
        let id = job.id.clone();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        let first = api.run_backup(&id, true, 1_700_000_000).unwrap();
        std::fs::write(root.join("src/a.txt"), b"alpha changed").unwrap();
        let _second = api.run_backup(&id, true, 1_700_086_400).unwrap();
        // Default policy dry run: both kept, nothing deleted,
        // reclaim honestly unknown (unique bytes not computed).
        let plan = api
            .retention_dry_run(&id, None, &[], 1_700_086_500)
            .unwrap();
        assert_eq!(plan.decisions.len(), 2);
        assert_eq!(plan.prune_count, 0);
        assert_eq!(api.list_snapshots(&id).unwrap().len(), 2);
        // Pinned first snapshot + strict policy text accepted.
        let plan = api
            .retention_dry_run(
                &id,
                Some("keep_last=1 keep_daily=0 keep_weekly=0 keep_monthly=0 keep_yearly=0 min_age_days=0"),
                std::slice::from_ref(&first.snapshot_id),
                1_700_086_500,
            )
            .unwrap();
        assert!(
            plan.decisions
                .iter()
                .find(|d| d.snapshot_id == first.snapshot_id)
                .unwrap()
                .pinned
        );
        // Bad policy text and oversized pin list refused.
        assert!(api
            .retention_dry_run(&id, Some("bogus=1"), &[], 1_700_086_500)
            .is_err());
        let many: Vec<String> = (0..=MAX_AGENT_LIST).map(|i| i.to_string()).collect();
        assert!(api.retention_dry_run(&id, None, &many, 1).is_err());
        // Read gate applies.
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.retention_dry_run(&id, None, &[], 1).is_err());
        // Verb advertised as read-only.
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "retention_dry_run" && a.allowed && !a.requires_confirmation));
    }

    #[test]
    fn leap1_health_compare_gc_and_retention_plans_are_read_only() {
        let (root, job) = setup("leap1-read");
        let id = job.id.clone();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        let first = api.run_backup(&id, true, 1_700_000_000).unwrap();
        std::fs::write(root.join("src/a.txt"), b"alpha changed").unwrap();
        let second = api.run_backup(&id, true, 1_700_086_400).unwrap();
        let health = api.health(&id, 1_700_086_500).unwrap();
        assert_eq!(health.snapshots, 2);
        assert_eq!(
            health.latest_snapshot_id.as_deref(),
            Some(second.snapshot_id.as_str())
        );
        assert!(health.chain_sound);
        let diff = api
            .compare(&id, &first.snapshot_id, &second.snapshot_id, 1_700_086_501)
            .unwrap();
        assert_eq!(diff.changed.len(), 1);
        let gc = api.gc_plan(&id, 1_700_086_502).unwrap();
        assert_eq!(gc.snapshots_scanned, 2);
        assert!(gc.missing_referenced.is_empty());
        let plan = api.retention_plan(&id, 1_700_086_503).unwrap();
        assert_eq!(plan.len(), 2);
        assert!(plan.iter().all(|d| d.keep), "newest + keep-last: {plan:?}");
        // Plans deleted nothing; unknown ids refused.
        assert_eq!(api.list_snapshots(&id).unwrap().len(), 2);
        assert!(api.health("nope", 1).is_err());
        assert!(api.compare(&id, "nope", &second.snapshot_id, 1).is_err());
        // Read gate: no can_read, no health/compare/plans.
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.health(&id, 1).is_err());
        assert!(blind.gc_plan(&id, 1).is_err());
        assert!(blind.retention_plan(&id, 1).is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "health" && a.allowed));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap9_diff_and_restore_dry_run_are_read_only() {
        let (root, job) = setup("leap9-diff");
        let id = job.id.clone();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        let first = api.run_backup(&id, true, 1_700_000_000).unwrap();
        // Rename the only source file: second snapshot must
        // diff as a move, not add + delete.
        std::fs::rename(root.join("src/a.txt"), root.join("src/b.txt")).unwrap();
        let second = api.run_backup(&id, true, 1_700_086_400).unwrap();
        let detail = api
            .diff_snapshots(&id, &first.snapshot_id, &second.snapshot_id, 1)
            .unwrap();
        assert_eq!(detail.moved.len(), 1, "{}", detail.summary());
        assert!(detail.added_only.is_empty());
        assert!(detail.deleted_only.is_empty());
        // Dry run against an empty target: one copy, no writes,
        // no plan stored for execute.
        let target = root.join("restore-target");
        let dry = api
            .restore_dry_run(
                &id,
                &second.snapshot_id,
                &target,
                ConflictPolicy::KeepNewer,
                2,
            )
            .unwrap();
        assert_eq!(dry.copy, 1);
        assert!(!target.exists());
        assert!(api.pending_restore_summary().is_none());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "diff_snapshots" && a.allowed));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "restore_dry_run" && a.allowed));
        // Read gate covers both verbs.
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind
            .diff_snapshots(&id, &first.snapshot_id, &second.snapshot_id, 3)
            .is_err());
        assert!(blind
            .restore_dry_run(
                &id,
                &second.snapshot_id,
                &target,
                ConflictPolicy::SkipExisting,
                4
            )
            .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn job_management_needs_its_own_grant_and_confirmation() {
        let (root, job) = setup("manage");
        let draft = JobDraft {
            name: "Photos".into(),
            sources: vec![root.join("src")],
            destination: root.join("dest2"),
            ..JobDraft::default()
        };
        // Control without can_manage_jobs: refused + audited.
        let mut api = AgentApi::new(
            vec![job.clone()],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api.create_job(&draft, true, 1).is_err());
        assert!(api.delete_job(&job.id, true, 2).is_err());
        // With the grant, confirmation is still required.
        let mut api = AgentApi::new(
            vec![job.clone()],
            AgentPermissions {
                can_control: true,
                can_manage_jobs: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api.create_job(&draft, false, 3).is_err());
        let created = api.create_job(&draft, true, 4).unwrap();
        assert_eq!(created.id, "photos");
        let renamed = JobDraft {
            name: "Pictures".into(),
            ..draft.clone()
        };
        let updated = api.update_job("photos", &renamed, true, 5).unwrap();
        assert_eq!(updated.id, "photos");
        assert!(
            !api.set_job_enabled("photos", false, true, 6)
                .unwrap()
                .enabled
        );
        let removed = api.delete_job("photos", true, 7).unwrap();
        assert_eq!(removed.id, "photos");
        assert_eq!(api.list_jobs().unwrap().len(), 1);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "create_job" && a.allowed));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_plan_execute_and_prune_gates() {
        let (root, job) = setup("flow");
        let id = job.id.clone();
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            can_overwrite: false,
            can_prune: false,
            can_manage_jobs: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(vec![job], perms);
        assert!(api.run_backup(&id, false, 1_700_000_000).is_err());
        let report = api.run_backup(&id, true, 1_700_000_000).unwrap();
        let target = root.join("restore");
        // Overwrite plan executes only with can_overwrite.
        api.plan_restore(
            &id,
            &report.snapshot_id,
            &target,
            ConflictPolicy::Overwrite,
            1_700_000_010,
        )
        .unwrap();
        assert!(api.execute_restore(true, 1_700_000_011).is_err());
        // Re-plan with a safe policy and execute once.
        api.plan_restore(
            &id,
            &report.snapshot_id,
            &target,
            ConflictPolicy::FailOnConflict,
            1_700_000_012,
        )
        .unwrap();
        let restored = api.execute_restore(true, 1_700_000_013).unwrap();
        assert_eq!(restored.copied, 1);
        assert_eq!(std::fs::read(target.join("0-src/a.txt")).unwrap(), b"alpha");
        // Plan was consumed.
        assert!(api.execute_restore(true, 1_700_000_014).is_err());
        // Prune needs its own grant.
        assert!(api.apply_retention(&id, true, 1_700_000_020).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap2_health_all_and_bounded_audit() {
        let (root, job) = setup("health-all");
        let mut api = AgentApi::new(vec![job], AgentPermissions::default());
        let all = api.health_all(1_700_000_000).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].snapshots, 0);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "health_all" && a.allowed));
        // Audit stays bounded under repeated refused calls.
        for i in 0..600 {
            let _ = api.health("nope", i);
        }
        assert!(api.audit().len() <= 512);
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn leap5_timeline_verbs_are_read_only_bounded_and_audited() {
        let (root, job) = setup("leap5-timeline");
        let id = job.id.clone();
        std::fs::write(root.join("src/b.txt"), b"beta").unwrap();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        // No snapshots yet: honest error, not an empty timeline.
        assert!(api.file_history(&id, "a.txt", 1).is_err());
        api.run_backup(&id, true, 1_700_000_000).unwrap();
        std::fs::write(root.join("src/a.txt"), b"alpha changed").unwrap();
        std::fs::remove_file(root.join("src/b.txt")).unwrap();
        api.run_backup(&id, true, 1_700_086_400).unwrap();

        let hits = api
            .timeline_search(&id, "A.TXT", None, 10, 1_700_086_500)
            .unwrap();
        assert_eq!(hits.len(), 1);
        let rel = hits[0].rel_path.clone();
        let versions = api.file_history(&id, &rel, 1_700_086_501).unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions[1].present_in_latest);
        assert!(!versions[0].present_in_latest);
        assert!(api.file_history(&id, "", 1_700_086_502).is_err());

        let deleted = api.deleted_files(&id, None, 10, 1_700_086_503).unwrap();
        assert_eq!(deleted.len(), 1);
        assert!(deleted[0].rel_path.ends_with("b.txt"));
        assert_eq!(deleted[0].deletion_observed_unix, Some(1_700_086_400));

        let hot = api.most_changed(&id, 2, 10, 1_700_086_504).unwrap();
        assert_eq!(hot, vec![(rel.clone(), 2)]);

        let storage = api.storage_forecast(&id, 1_000_000, 1_700_086_505).unwrap();
        assert_eq!(storage.snapshots_total, 2);
        assert_eq!(storage.growth.len(), 2);
        assert!(storage.forecast.current_store_bytes > 0);
        assert_eq!(storage.forecast.quota_bytes, 1_000_000);

        // Limit clamps instead of erroring or dumping unbounded.
        assert_eq!(
            api.deleted_files(&id, None, 0, 1_700_086_506)
                .unwrap()
                .len(),
            1
        );
        // Every timeline verb is in actions() and audited.
        for name in [
            "file_history",
            "deleted_files",
            "timeline_search",
            "most_changed",
            "storage_forecast",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
            assert!(api.audit().iter().any(|e| e.action == name), "{name}");
        }
        // Read gate applies to the new verbs too.
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.deleted_files(&id, None, 10, 1).is_err());
        assert!(blind.storage_forecast(&id, 1, 2).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap6_timeline_completion_and_bundle_verbs() {
        let (root, job) = setup("leap6-bundle");
        let id = job.id.clone();
        std::fs::write(root.join("src/b.txt"), b"beta").unwrap();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        api.run_backup(&id, true, 1_700_000_000).unwrap();
        std::fs::write(root.join("src/a.txt"), b"alpha changed").unwrap();
        std::fs::remove_file(root.join("src/b.txt")).unwrap();
        std::fs::write(root.join("src/c.txt"), b"gamma").unwrap();
        api.run_backup(&id, true, 1_700_086_400).unwrap();
        let snaps = api.list_snapshots(&id).unwrap();
        assert_eq!(snaps.len(), 2);
        let (first, second) = (snaps[0].id.clone(), snaps[1].id.clone());

        // Timeline completion verbs.
        let churn = api.churn(&id, &second, &first, 10, 1_700_086_500).unwrap();
        assert_eq!(churn.from_snapshot_id, first);
        assert_eq!((churn.added, churn.changed, churn.removed), (1, 1, 1));
        assert!(api.churn(&id, &first, "nope", 10, 1_700_086_501).is_err());
        let chain = api.chain_health(&id, 1_700_086_502).unwrap();
        assert!(chain.healthy && chain.snapshots == 2);
        assert_eq!(chain.missing_parents_total, 0);
        let pit = api
            .point_in_time(&id, 1_700_000_100, 10, 1_700_086_503)
            .unwrap()
            .expect("snapshot in effect");
        assert_eq!(pit.snapshot_id, first);
        assert_eq!(pit.files_total, 2);
        assert!(api
            .point_in_time(&id, 1_600_000_000, 10, 1_700_086_504)
            .unwrap()
            .is_none());
        // Restore-to-time plan against a stated current listing:
        // a.txt differs (copy), stale.txt absent then (delete).
        let a_rel = pit
            .files
            .iter()
            .find(|f| f.rel_path.ends_with("a.txt"))
            .unwrap()
            .rel_path
            .clone();
        let current: std::collections::BTreeMap<String, String> = [
            (a_rel, "0".repeat(64)),
            ("stale.txt".to_string(), "1".repeat(64)),
        ]
        .into_iter()
        .collect();
        let plan = api
            .restore_to_time_plan(&id, 1_700_000_100, &current, 1_700_086_505)
            .unwrap();
        assert_eq!(plan.snapshot_id, first);
        assert_eq!((plan.copy_count, plan.delete_count), (2, 1));
        assert!(api
            .restore_to_time_plan(&id, 1_600_000_000, &current, 1_700_086_506)
            .is_err());

        // Bundle verbs: export is control + confirmation and
        // never overwrites; inspect/plan are read-only.
        let bundle = root.join("snap.crabbundle");
        assert!(api
            .export_bundle(&id, &first, &bundle, false, 1_700_086_510)
            .is_err());
        assert!(!bundle.exists());
        let info = api
            .export_bundle(&id, &first, &bundle, true, 1_700_086_511)
            .unwrap();
        assert_eq!(info.snapshot_id, first);
        assert_eq!(info.files, 2);
        assert!(api
            .export_bundle(&id, &first, &bundle, true, 1_700_086_512)
            .is_err());
        let inspected = api.inspect_bundle(&bundle, 1_700_086_513).unwrap();
        assert_eq!(inspected, info);

        // Two-step import: unconfirmed execute refuses and keeps
        // the plan; confirmed execute imports exactly the plan.
        let dest = root.join("imported");
        let plan = api
            .plan_bundle_import(&bundle, &dest, 1_700_086_514)
            .unwrap();
        assert!(!plan.snapshot_exists);
        let pending = api.pending_bundle_import_summary().unwrap();
        assert_eq!(pending.bundle, bundle);
        assert_eq!(pending.plan.snapshot_dir, plan.snapshot_dir);
        assert!(api.execute_bundle_import(false, 1_700_086_515).is_err());
        assert!(api.pending_bundle_import_summary().is_some());
        let report = api.execute_bundle_import(true, 1_700_086_516).unwrap();
        assert_eq!(report.snapshot_id, first);
        assert!(plan.snapshot_dir.join("manifest.txt").exists());
        // Plan consumed; re-import of the same snapshot refuses.
        assert!(api.execute_bundle_import(true, 1_700_086_517).is_err());
        let again = api
            .plan_bundle_import(&bundle, &dest, 1_700_086_518)
            .unwrap();
        assert!(again.snapshot_exists);
        assert!(api.execute_bundle_import(true, 1_700_086_519).is_err());

        // A bundle swapped after planning is a stale approval.
        let bundle2 = root.join("snap2.crabbundle");
        api.export_bundle(&id, &second, &bundle2, true, 1_700_086_520)
            .unwrap();
        let dest2 = root.join("imported2");
        api.plan_bundle_import(&bundle, &dest2, 1_700_086_521)
            .unwrap();
        std::fs::copy(&bundle2, &bundle).unwrap();
        let err = api.execute_bundle_import(true, 1_700_086_522).unwrap_err();
        assert!(err.contains("changed since planning"), "{err}");
        assert!(!dest2.join(&id).join("snapshots").join(&second).exists());

        for name in [
            "churn",
            "chain_health",
            "point_in_time",
            "restore_to_time_plan",
            "inspect_bundle",
            "plan_bundle_import",
            "export_bundle",
            "execute_bundle_import",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
            assert!(api.audit().iter().any(|e| e.action == name), "{name}");
        }
        // Read-only default: reads allowed, bundle writes refused.
        let mut ro = AgentApi::new(api.jobs.clone(), AgentPermissions::default());
        assert!(ro.inspect_bundle(&bundle2, 1).is_ok());
        assert!(ro
            .export_bundle(&id, &first, &root.join("ro.crabbundle"), true, 2)
            .is_err());
        assert!(ro.execute_bundle_import(true, 3).is_err());
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.churn(&id, &first, &second, 10, 1).is_err());
        assert!(blind.inspect_bundle(&bundle2, 2).is_err());
        assert!(blind.plan_bundle_import(&bundle2, &dest2, 3).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn leap12_restore_point_verify_plan_and_prune_guard_verbs() {
        let (root, job) = setup("leap12-verify");
        let id = job.id.clone();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        let first = api
            .run_backup(&id, true, 1_700_000_000)
            .unwrap()
            .snapshot_id;
        std::fs::write(root.join("src/a.txt"), b"alpha changed").unwrap();
        let second = api
            .run_backup(&id, true, 1_700_086_400)
            .unwrap()
            .snapshot_id;
        // Always-open window: both points due (no persisted
        // verify history in this facade), nothing quarantined.
        let plan = api
            .restore_point_verify_plan(&id, Some("window_minutes=1440"), 1_700_100_000)
            .unwrap();
        assert_eq!(plan.decisions.len(), 2);
        assert!(plan.quarantined_ids.is_empty(), "{plan:?}");
        assert_eq!(plan.last_verified_id, None);
        // Prune guard refuses the newest point, allows the older
        // (subject to retention's own gates), names unknowns.
        let report = api
            .restore_point_prune_guard(
                &id,
                &[first.clone(), second.clone(), "ghost".into()],
                1_700_100_001,
            )
            .unwrap();
        assert_eq!(report.allowed, vec![first]);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].point_id, second);
        assert_eq!(report.unknown, vec!["ghost".to_string()]);
        assert!(api
            .restore_point_verify_plan(&id, Some("bogus=1"), 1)
            .is_err());
        let many = vec!["x".to_string(); MAX_AGENT_LIST + 1];
        assert!(api.restore_point_prune_guard(&id, &many, 1).is_err());
        for name in ["restore_point_verify_plan", "restore_point_prune_guard"] {
            assert!(
                api.actions()
                    .iter()
                    .any(|a| a.name == name && a.allowed && !a.requires_confirmation),
                "{name}"
            );
            assert!(api.audit().iter().any(|e| e.action == name), "{name}");
        }
        let mut blind = AgentApi::new(
            api.jobs.clone(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.restore_point_verify_plan(&id, None, 1).is_err());
        assert!(blind.restore_point_prune_guard(&id, &[], 1).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn partial_and_catalog_verbs_are_gated() {
        let (root, job) = setup("partial-catalog");
        let id = job.id.clone();
        let snapshots = job.snapshots_dir();
        let mut api = AgentApi::new(
            vec![job],
            AgentPermissions {
                can_read: true,
                can_control: true,
                ..AgentPermissions::default()
            },
        );
        api.run_backup(&id, true, 1_700_000_000).unwrap();
        std::fs::create_dir_all(snapshots.join(".partial-20231114-221320")).unwrap();
        let lines = api.partial_snapshots(&id, 1_700_000_100).unwrap();
        assert!(lines[0].contains("1 partial snapshot(s)"), "{lines:?}");
        let lines = api.catalog_check(&id, 1_700_000_101).unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("partial .partial-20231114-221320")),
            "{lines:?}"
        );
        // Discard needs can_prune on top of control+confirm.
        assert!(api.discard_partials(&id, 0, true, 1_700_000_102).is_err());
        assert!(snapshots.join(".partial-20231114-221320").exists());
        // Catalog advertises the three verbs with honest gates.
        let actions = api.actions();
        for name in ["partial_snapshots", "catalog_check", "discard_partials"] {
            assert!(actions.iter().any(|a| a.name == name), "{name} missing");
        }
        let discard = actions
            .iter()
            .find(|a| a.name == "discard_partials")
            .unwrap();
        assert!(
            !discard.allowed,
            "no can_prune, discard must not be allowed"
        );
        // With can_prune the discard runs and is audited.
        let (root2, job2) = setup("partial-catalog-prune");
        let id2 = job2.id.clone();
        let snapshots2 = job2.snapshots_dir();
        let mut api2 = AgentApi::new(
            vec![job2],
            AgentPermissions {
                can_read: true,
                can_control: true,
                can_prune: true,
                ..AgentPermissions::default()
            },
        );
        api2.run_backup(&id2, true, 1_700_000_000).unwrap();
        std::fs::create_dir_all(snapshots2.join(".partial-20231114-221320")).unwrap();
        let lines = api2.discard_partials(&id2, 0, true, 1_700_000_200).unwrap();
        assert!(
            lines[0].contains("1 partial snapshot(s) discarded"),
            "{lines:?}"
        );
        assert!(!snapshots2.join(".partial-20231114-221320").exists());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }
}
