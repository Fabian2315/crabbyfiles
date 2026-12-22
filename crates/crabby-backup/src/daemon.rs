//! Backup daemon tick: persistent jobs file + run-due-once.
//!
//! This is the runner the scheduling model was missing, kept
//! deliberately small and honest: it is **not** an installed OS
//! service. A host (Crabby Shell service, OS scheduler, or a
//! user running `crabby-backup --daemon-once <jobs-file>`) calls
//! [`run_due_jobs`] periodically; each tick assesses every job
//! against its last successful run (from its history log) and
//! runs the ones that are due under the catch-up policy.
//!
//! Safety rules:
//! - The jobs file is parsed strictly and fails closed: any
//!   malformed line, unknown key, duplicate job id, or invalid
//!   job refuses the whole tick. A backup daemon that guesses
//!   at a corrupt config backs up the wrong thing.
//! - Disabled and Manual jobs never run; Overdue jobs run only
//!   under [`CatchUpPolicy::RunOnceNow`].
//! - Overlapping runs of the same job (two ticks/hosts, or a
//!   tick racing a manual backup/GC/restore/retention) are
//!   prevented by the shared per-job inter-process lock
//!   ([`crate::lock`]) that `run_backup` itself takes; a tick
//!   that finds it held reports `Locked` and deletes nothing.
//!   A crash-leftover lock is never stolen automatically — a
//!   human breaks it via the lock plan/confirm flow.
//! - One job's failure does not stop the others; every outcome
//!   is reported per job.
//! - Retention is never run implicitly, here or anywhere.
//!
//! Leap-18 adds the in-process loop ([`run_daemon_loop`]:
//! reload the jobs file every tick, bounded ticks and/or a
//! stop file, sleep sliced so the stop file is honoured
//! promptly) and persisted per-job failure backoff
//! (`daemon-state.txt` in the job dir): a job that keeps
//! failing is retried after 5 min, 10 min, 20 min, ... capped
//! at 6 h (plus a small deterministic per-job jitter), instead
//! of hammering every tick. Success clears the state; a lock
//! held by another run is not a failure and does not back
//! off; a malformed state file fails that job closed rather
//! than guessing. Manual `--run-job` ignores backoff. The
//! loop is still not an installed OS service: a host starts
//! it, and there is no signal handling beyond the stop file.

use crate::orchestration::{
    plan_orchestration, FailurePolicy, JobNode, OrchestrationPlan, OrchestrationPolicy,
};
use crate::planning::{assess_job, last_success_from_history, CatchUpPolicy, DueState};
use crate::{load_history, run_backup, BackupError, BackupJob, Result, Retention, Schedule};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Grace window separating Due from Overdue for daemon ticks.
pub const DAEMON_GRACE_SECS: u64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobOutcome {
    Ran {
        snapshot_id: String,
    },
    Skipped {
        state: DueState,
    },
    /// Due, but inside the persisted failure-backoff window
    /// (Leap-18); `until_unix` is the earliest retry.
    BackedOff {
        until_unix: u64,
        failures: u32,
    },
    Locked,
    Failed {
        error: String,
    },
    /// Due, but the orchestration plan deferred it this tick
    /// (Leap-22): budget/window, a deferred/failed dependency,
    /// or a plan blocker. Nothing ran for this job.
    Deferred {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobTickReport {
    pub job_id: String,
    pub outcome: JobOutcome,
}

impl JobTickReport {
    pub fn label(&self) -> String {
        match &self.outcome {
            JobOutcome::Ran { snapshot_id } => {
                format!("{}: ran, snapshot {snapshot_id}", self.job_id)
            }
            JobOutcome::Skipped { state } => format!("{}: skipped ({state:?})", self.job_id),
            JobOutcome::BackedOff {
                until_unix,
                failures,
            } => format!(
                "{}: backed off after {failures} failure(s), retry at {}",
                self.job_id,
                crate::format_unix(*until_unix)
            ),
            JobOutcome::Locked => {
                format!(
                    "{}: skipped (lock held; another run in progress?)",
                    self.job_id
                )
            }
            JobOutcome::Failed { error } => format!("{}: FAILED: {error}", self.job_id),
            JobOutcome::Deferred { reason } => {
                format!("{}: deferred ({reason})", self.job_id)
            }
        }
    }
}

// ------------------------------------------------------- failure backoff

/// First retry delay after a failure; doubles per
/// consecutive failure up to [`MAX_BACKOFF_SECS`].
pub const BASE_BACKOFF_SECS: u64 = 300;
pub const MAX_BACKOFF_SECS: u64 = 6 * 3600;
pub const DAEMON_STATE_NAME: &str = "daemon-state.txt";

/// Persisted per-job daemon failure state (Leap-18).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaemonJobState {
    pub consecutive_failures: u32,
    pub last_failure_unix: Option<u64>,
    pub next_retry_unix: Option<u64>,
    /// Last error, one line, bounded.
    pub last_error: String,
}

/// Retry delay after `failures` consecutive failures of
/// `job_id`: 300s doubling to a 6h cap, plus a deterministic
/// 0..59s jitter from the job id so many jobs failing
/// together do not retry in lockstep.
pub fn backoff_secs(job_id: &str, failures: u32) -> u64 {
    if failures == 0 {
        return 0;
    }
    let shift = (failures - 1).min(20);
    let base = BASE_BACKOFF_SECS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_SECS);
    // FNV-1a over the id: stable across runs/processes.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in job_id.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    base + hash % 60
}

pub fn daemon_state_path(job: &BackupJob) -> PathBuf {
    job.job_dir().join(DAEMON_STATE_NAME)
}

/// Load a job's daemon state. Missing file = clean state.
/// A malformed file is an error (fail closed: the daemon
/// must not guess whether a failing job may run).
pub fn load_daemon_state(job: &BackupJob) -> Result<DaemonJobState> {
    let path = daemon_state_path(job);
    // Bounded read: the size check must not come after reading
    // a hostile/runaway file whole into memory.
    let mut bytes = Vec::new();
    // Symlinked state would let an outside file reset backoff.
    match crate::open_regular_no_follow(&path) {
        Ok(f) => {
            f.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(DaemonJobState::default()),
        Err(e) => return Err(e.into()),
    }
    if bytes.len() > 64 * 1024 {
        return crate::invalid(format!("{} is implausibly large", path.display()));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| BackupError::Invalid(format!("{} is not valid UTF-8", path.display())))?;
    // Writer shape is exact: LF-terminated, no blank lines, no
    // CR, no trailing space (proof79).
    if !text.ends_with('\n') || text.contains('\r') {
        return crate::invalid(format!("{}: not writer-shaped", path.display()));
    }
    let mut state = DaemonJobState::default();
    let mut seen_header = false;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for line in text.lines() {
        if line.is_empty() || line.ends_with(' ') {
            return crate::invalid(format!("{}: bad line {line:?}", path.display()));
        }
        if !seen_header {
            if line != "crabby-backup-daemon-state v1" {
                return crate::invalid(format!("{}: bad header {line:?}", path.display()));
            }
            seen_header = true;
            continue;
        }
        let Some((key, value)) = line.split_once(' ') else {
            return crate::invalid(format!("{}: bad line {line:?}", path.display()));
        };
        // A duplicate key is splicing, not an update: a second
        // `failures 0` must not silently reset backoff.
        if !seen_keys.insert(key) {
            return crate::invalid(format!("{}: duplicate key {key:?}", path.display()));
        }
        match key {
            "failures" => {
                state.consecutive_failures = crate::parse_canonical_u64(value)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        BackupError::Invalid(format!("{}: bad failures", path.display()))
                    })?
            }
            "last-failure" => {
                state.last_failure_unix =
                    Some(crate::parse_canonical_u64(value).ok_or_else(|| {
                        BackupError::Invalid(format!("{}: bad last-failure", path.display()))
                    })?)
            }
            "next-retry" => {
                state.next_retry_unix =
                    Some(crate::parse_canonical_u64(value).ok_or_else(|| {
                        BackupError::Invalid(format!("{}: bad next-retry", path.display()))
                    })?)
            }
            "error" => {
                if value.chars().any(|c| c.is_control()) || crate::has_invisible_format(value) {
                    return crate::invalid(format!(
                        "{}: error contains a control character",
                        path.display()
                    ));
                }
                state.last_error = value.chars().take(512).collect()
            }
            other => return crate::invalid(format!("{}: unknown key {other:?}", path.display())),
        }
    }
    if !seen_header || !seen_keys.contains("failures") {
        return crate::invalid(format!("{}: empty state file", path.display()));
    }
    // Coherence: failure stamps exist only with failures, and
    // a retry is never scheduled before the failure it follows.
    if state.consecutive_failures == 0
        && (state.last_failure_unix.is_some()
            || state.next_retry_unix.is_some()
            || !state.last_error.is_empty())
    {
        return crate::invalid(format!("{}: incoherent clean state", path.display()));
    }
    if let (Some(last), Some(next)) = (state.last_failure_unix, state.next_retry_unix) {
        if next < last {
            return crate::invalid(format!("{}: retry before failure", path.display()));
        }
    }
    Ok(state)
}

fn save_daemon_state(job: &BackupJob, state: &DaemonJobState) -> Result<()> {
    let path = daemon_state_path(job);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let error: String = state
        .last_error
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format_char(*c))
        .take(512)
        .collect();
    let mut text = format!(
        "crabby-backup-daemon-state v1\nfailures {}\n",
        state.consecutive_failures
    );
    if let Some(t) = state.last_failure_unix {
        text.push_str(&format!("last-failure {t}\n"));
    }
    if let Some(t) = state.next_retry_unix {
        text.push_str(&format!("next-retry {t}\n"));
    }
    if !error.is_empty() {
        text.push_str(&format!("error {error}\n"));
    }
    // Atomic replace via a unique sibling temp (same shape
    // as save_jobs_file: create_new, never follow a planted
    // symlink at a predictable path).
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..16 {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp-{}-{n}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                let written = f.write_all(text.as_bytes()).and_then(|()| f.sync_all());
                drop(f);
                if let Err(e) = written {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                match fs::rename(&tmp, &path) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if path.is_file() {
                            let _ = fs::remove_file(&path);
                            if fs::rename(&tmp, &path).is_ok() {
                                return Ok(());
                            }
                        }
                        let _ = fs::remove_file(&tmp);
                        return Err(e.into());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    crate::invalid(format!(
        "could not create a temp file next to {}",
        path.display()
    ))
}

fn clear_daemon_state(job: &BackupJob) {
    let _ = fs::remove_file(daemon_state_path(job));
}

/// Classification of one job for a tick, shared by the plain
/// and orchestrated runners so due/backoff semantics cannot
/// drift between them.
enum TickClass {
    /// Not due under the catch-up policy.
    Skipped(DueState),
    /// Due but inside the failure-backoff window.
    BackedOff { until_unix: u64, failures: u32 },
    /// Due and may run; carries the loaded backoff state.
    Candidate(DaemonJobState),
    /// Due but the daemon state file is malformed (fail closed).
    StateError(String),
}

fn classify(
    job: &BackupJob,
    now_unix: u64,
    policy: CatchUpPolicy,
) -> (TickClass, Option<u64>, bool) {
    let history = load_history(&job.job_dir());
    let last = last_success_from_history(&history, &job.id);
    let assessment = assess_job(job, last, now_unix, DAEMON_GRACE_SECS);
    let due_unix = assessment
        .latest_missed_unix
        .or(assessment.first_missed_unix);
    if !assessment.should_run_now(policy) {
        // `satisfied` for dependency purposes: enabled,
        // scheduled, nothing pending, and a success on record.
        let satisfied = job.enabled && assessment.state == DueState::NotDue && last.is_some();
        return (TickClass::Skipped(assessment.state), due_unix, satisfied);
    }
    match load_daemon_state(job) {
        Ok(state) => {
            if let Some(until) = state.next_retry_unix {
                if now_unix < until && state.consecutive_failures > 0 {
                    return (
                        TickClass::BackedOff {
                            until_unix: until,
                            failures: state.consecutive_failures,
                        },
                        due_unix,
                        false,
                    );
                }
            }
            (TickClass::Candidate(state), due_unix, false)
        }
        Err(e) => (
            TickClass::StateError(format!("daemon state: {e}")),
            due_unix,
            false,
        ),
    }
}

/// Run one due candidate: `run_backup` (which takes the
/// per-job lock) plus backoff bookkeeping. A lock held by
/// another run is not a failure and records no backoff.
pub(crate) fn run_candidate(job: &BackupJob, now_unix: u64, state: &DaemonJobState) -> JobOutcome {
    match run_backup(job, now_unix) {
        Ok(report) => {
            clear_daemon_state(job);
            JobOutcome::Ran {
                snapshot_id: report.snapshot_id,
            }
        }
        Err(BackupError::Locked(_)) => JobOutcome::Locked,
        Err(e) => {
            let failures = state.consecutive_failures.saturating_add(1);
            let next = DaemonJobState {
                consecutive_failures: failures,
                last_failure_unix: Some(now_unix),
                next_retry_unix: Some(now_unix.saturating_add(backoff_secs(&job.id, failures))),
                last_error: e.to_string(),
            };
            let error = match save_daemon_state(job, &next) {
                Ok(()) => e.to_string(),
                Err(save_err) => {
                    format!("{e} (also could not save daemon backoff state: {save_err})")
                }
            };
            JobOutcome::Failed { error }
        }
    }
}

fn class_report(job: &BackupJob, class: &TickClass) -> Option<JobTickReport> {
    let outcome = match class {
        TickClass::Skipped(state) => JobOutcome::Skipped { state: *state },
        TickClass::BackedOff {
            until_unix,
            failures,
        } => JobOutcome::BackedOff {
            until_unix: *until_unix,
            failures: *failures,
        },
        TickClass::StateError(error) => JobOutcome::Failed {
            error: error.clone(),
        },
        TickClass::Candidate(_) => return None,
    };
    Some(JobTickReport {
        job_id: job.id.clone(),
        outcome,
    })
}

/// One daemon tick over `jobs`, sequentially in jobs-file
/// order. Pure decision + `run_backup`; no sleeping, no
/// service installation, no network.
pub fn run_due_jobs(
    jobs: &[BackupJob],
    now_unix: u64,
    policy: CatchUpPolicy,
) -> Vec<JobTickReport> {
    jobs.iter()
        .map(|job| {
            let (class, _, _) = classify(job, now_unix, policy);
            if let Some(report) = class_report(job, &class) {
                return report;
            }
            let TickClass::Candidate(state) = &class else {
                unreachable!("class_report covers non-candidates")
            };
            JobTickReport {
                job_id: job.id.clone(),
                outcome: run_candidate(job, now_unix, state),
            }
        })
        .collect()
}

/// Result of one orchestrated tick (Leap-22): the wave plan
/// that was executed plus one report per job, in jobs-file
/// order (execution order is the plan's waves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrchestratedTickReport {
    pub plan: OrchestrationPlan,
    pub reports: Vec<JobTickReport>,
}

impl OrchestratedTickReport {
    pub fn ran(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| matches!(r.outcome, JobOutcome::Ran { .. }))
            .count()
    }
    pub fn failed(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| matches!(r.outcome, JobOutcome::Failed { .. }))
            .count()
    }
    pub fn deferred(&self) -> usize {
        self.reports
            .iter()
            .filter(|r| matches!(r.outcome, JobOutcome::Deferred { .. }))
            .count()
    }
    /// Exact rerun set (Leap-23): jobs that were due but did
    /// not succeed this tick — failed, locked, backed off,
    /// or deferred behind one of those — in jobs-file order.
    /// Succeeded and not-due/skipped jobs are excluded, so a
    /// rerun covers exactly the outstanding work.
    pub fn rerun(&self) -> Vec<String> {
        self.reports
            .iter()
            .filter(|r| {
                matches!(
                    r.outcome,
                    JobOutcome::Failed { .. }
                        | JobOutcome::Locked
                        | JobOutcome::BackedOff { .. }
                        | JobOutcome::Deferred { .. }
                )
            })
            .map(|r| r.job_id.clone())
            .collect()
    }
    pub fn report_text(&self) -> String {
        let mut out = self.plan.report_text();
        for report in &self.reports {
            out.push_str(&report.label());
            out.push('\n');
        }
        out.push_str(&format!(
            "orchestrated tick: {} ran, {} failed, {} deferred\n",
            self.ran(),
            self.failed(),
            self.deferred()
        ));
        let rerun = self.rerun();
        if !rerun.is_empty() {
            out.push_str(&format!("rerun: {}\n", rerun.join(", ")));
        }
        out
    }
}

/// Build the wave plan for the jobs due at `now_unix` without
/// running anything (the `--orchestration-plan` surface).
/// Returns the plan plus the per-job classification reports
/// for jobs that are not candidates; candidate jobs appear
/// only in the plan (waves or deferred). A dependency on a
/// job that is not a candidate is satisfied only when that
/// job is enabled, scheduled, not due, and has a success on
/// record; otherwise the dependent defers with the reason
/// named (disabled/manual/backed-off/never-succeeded
/// prerequisites never silently pass).
pub fn plan_due_orchestration(
    jobs: &[BackupJob],
    now_unix: u64,
    policy: CatchUpPolicy,
    orch: &OrchestrationPolicy,
) -> (
    OrchestrationPlan,
    Vec<JobTickReport>,
    BTreeMap<String, DaemonJobState>,
) {
    let mut orch = orch.clone();
    orch.now_unix = now_unix;
    let mut fixed: Vec<JobTickReport> = Vec::new();
    let mut candidates: BTreeMap<String, (usize, DaemonJobState, Option<u64>)> = BTreeMap::new();
    let mut satisfied: BTreeSet<String> = BTreeSet::new();
    let mut unsatisfied: BTreeMap<String, String> = BTreeMap::new();
    for (index, job) in jobs.iter().enumerate() {
        let (class, due_unix, is_satisfied) = classify(job, now_unix, policy);
        match class {
            TickClass::Candidate(state) => {
                candidates.insert(job.id.clone(), (index, state, due_unix));
            }
            other => {
                if is_satisfied {
                    satisfied.insert(job.id.clone());
                } else {
                    let why = match &other {
                        TickClass::Skipped(state) => format!("dependency {} is {state:?}", job.id),
                        TickClass::BackedOff { .. } => {
                            format!("dependency {} is in failure backoff", job.id)
                        }
                        TickClass::StateError(_) => {
                            format!("dependency {} has a malformed daemon state", job.id)
                        }
                        TickClass::Candidate(_) => unreachable!(),
                    };
                    unsatisfied.insert(job.id.clone(), why);
                }
                if let Some(report) = class_report(job, &other) {
                    fixed.push(report);
                }
            }
        }
    }
    // Pre-defer candidates whose dependency cannot be met
    // this tick, transitively. Unknown ids are config errors
    // named per job (the rest of the tick still runs).
    let known: BTreeSet<&str> = jobs.iter().map(|j| j.id.as_str()).collect();
    let mut pre_deferred: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut added = false;
        for job in jobs {
            if !candidates.contains_key(&job.id) || pre_deferred.contains_key(&job.id) {
                continue;
            }
            for dep in &job.orchestration.depends_on {
                let reason = if !known.contains(dep.as_str()) {
                    Some(format!("depends on unknown job {dep}"))
                } else if let Some(why) = unsatisfied.get(dep) {
                    Some(why.clone())
                } else if pre_deferred.contains_key(dep) {
                    Some(format!("depends on deferred job {dep}"))
                } else {
                    None
                };
                if let Some(reason) = reason {
                    pre_deferred.insert(job.id.clone(), reason);
                    added = true;
                    break;
                }
            }
        }
        if !added {
            break;
        }
    }
    let mut nodes: Vec<JobNode> = Vec::new();
    let mut states: BTreeMap<String, DaemonJobState> = BTreeMap::new();
    for job in jobs {
        let Some((_, state, due_unix)) = candidates.get(&job.id) else {
            continue;
        };
        if pre_deferred.contains_key(&job.id) {
            continue;
        }
        let mut node = job.orchestration.node(&job.id, true, *due_unix);
        // Satisfied dependencies need no wave ordering.
        node.depends_on.retain(|d| !satisfied.contains(d));
        nodes.push(node);
        states.insert(job.id.clone(), state.clone());
    }
    let mut plan = plan_orchestration(&nodes, &orch);
    for (job_id, reason) in pre_deferred {
        plan.deferred
            .push(crate::orchestration::DeferredJob { job_id, reason });
    }
    plan.deferred.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    (plan, fixed, states)
}

/// One orchestrated daemon tick (Leap-22): execute the wave
/// plan for due jobs. Jobs inside a wave run concurrently on
/// scoped threads (each still takes its own per-job lock via
/// `run_backup`); waves run sequentially so dependencies
/// always finish first. Plan blockers (cycle, oversized job,
/// bad budgets) run nothing: every candidate defers with the
/// blocker named. Under `SkipDependents`, a failed/locked
/// job's dependents in later waves defer transitively with
/// the root cause named; under `RunDependents` they run.
/// Deferred jobs record no backoff (they did not fail).
pub fn run_due_jobs_orchestrated(
    jobs: &[BackupJob],
    now_unix: u64,
    policy: CatchUpPolicy,
    orch: &OrchestrationPolicy,
) -> OrchestratedTickReport {
    let (plan, fixed, states) = plan_due_orchestration(jobs, now_unix, policy, orch);
    let by_id: BTreeMap<&str, &BackupJob> = jobs.iter().map(|j| (j.id.as_str(), j)).collect();
    let mut outcomes: BTreeMap<String, JobOutcome> = BTreeMap::new();
    for report in &fixed {
        outcomes.insert(report.job_id.clone(), report.outcome.clone());
    }
    if !plan.blockers.is_empty() {
        let reason = format!("orchestration blocked: {}", plan.blockers.join("; "));
        for job in jobs {
            outcomes
                .entry(job.id.clone())
                .or_insert_with(|| JobOutcome::Deferred {
                    reason: reason.clone(),
                });
        }
    } else {
        for deferred in &plan.deferred {
            outcomes.insert(
                deferred.job_id.clone(),
                JobOutcome::Deferred {
                    reason: deferred.reason.clone(),
                },
            );
        }
        // id -> root-cause id that did not succeed.
        let mut bad: BTreeMap<String, String> = BTreeMap::new();
        for wave in &plan.waves {
            let mut runnable: Vec<&BackupJob> = Vec::new();
            for planned in &wave.jobs {
                let job = by_id[planned.job_id.as_str()];
                let failed_dep = job
                    .orchestration
                    .depends_on
                    .iter()
                    .find(|d| bad.contains_key(d.as_str()));
                if orch.failure_policy == FailurePolicy::SkipDependents {
                    if let Some(dep) = failed_dep {
                        let root = bad[dep.as_str()].clone();
                        outcomes.insert(
                            job.id.clone(),
                            JobOutcome::Deferred {
                                reason: format!(
                                    "dependency {dep} did not succeed (root cause {root})"
                                ),
                            },
                        );
                        bad.insert(job.id.clone(), root);
                        continue;
                    }
                }
                runnable.push(job);
            }
            // Wave jobs run concurrently; results are collected
            // in wave order so reports stay deterministic.
            let results: Vec<(String, JobOutcome)> = std::thread::scope(|scope| {
                let handles: Vec<_> = runnable
                    .iter()
                    .map(|job| {
                        let state = states.get(&job.id).cloned().unwrap_or_default();
                        scope.spawn(move || (job.id.clone(), run_candidate(job, now_unix, &state)))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            (
                                String::new(),
                                JobOutcome::Failed {
                                    error: "backup thread panicked".into(),
                                },
                            )
                        })
                    })
                    .collect()
            });
            for (job_id, outcome) in results {
                if job_id.is_empty() {
                    continue;
                }
                if !matches!(outcome, JobOutcome::Ran { .. }) {
                    bad.insert(job_id.clone(), job_id.clone());
                }
                outcomes.insert(job_id, outcome);
            }
        }
    }
    let reports = jobs
        .iter()
        .map(|job| JobTickReport {
            job_id: job.id.clone(),
            outcome: outcomes.remove(&job.id).unwrap_or(JobOutcome::Deferred {
                reason: "not scheduled by the orchestration plan".into(),
            }),
        })
        .collect();
    OrchestratedTickReport { plan, reports }
}

// ------------------------------------------------------------ daemon loop

#[derive(Clone, Debug)]
pub struct DaemonLoopConfig {
    pub interval_secs: u64,
    /// Graceful stop flag (Leap-19): set by the Unix signal
    /// handler (`service::install_stop_signals`) or any host.
    /// Checked exactly like the stop file.
    pub stop_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// `None` = until the stop file appears (the CLI
    /// requires one bound or the other).
    pub max_ticks: Option<u64>,
    pub stop_file: Option<PathBuf>,
    /// Leap-22: when set, each tick executes the
    /// orchestration wave plan under this policy instead of
    /// running due jobs sequentially in jobs-file order.
    pub orchestration: Option<OrchestrationPolicy>,
}

impl Default for DaemonLoopConfig {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            stop_flag: None,
            max_ticks: None,
            stop_file: None,
            orchestration: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaemonLoopReport {
    pub ticks: u64,
    /// Ticks whose jobs file failed to load (the loop keeps
    /// going: the operator may fix the file; no job ran on
    /// those ticks, fail-closed per tick).
    pub load_errors: u64,
    pub jobs_ran: u64,
    pub jobs_failed: u64,
    pub jobs_backed_off: u64,
    /// Orchestrated ticks only (Leap-22): due jobs the wave
    /// plan deferred (budget/window/dependency/blocker).
    pub jobs_deferred: u64,
    pub stopped_by_file: bool,
    /// Stopped via the shared stop flag / signal (Leap-19).
    pub stopped_by_signal: bool,
}

impl DaemonLoopReport {
    pub fn label(&self) -> String {
        format!(
            "daemon loop: {} tick(s), {} ran, {} failed, {} backed off, {} deferred, {} load error(s){}",
            self.ticks,
            self.jobs_ran,
            self.jobs_failed,
            self.jobs_backed_off,
            self.jobs_deferred,
            self.load_errors,
            if self.stopped_by_signal {
                ", stopped by signal"
            } else if self.stopped_by_file {
                ", stopped by stop file"
            } else {
                ""
            }
        )
    }
}

/// In-process daemon loop (Leap-18). Each tick reloads the
/// jobs file (edits take effect without a restart; a
/// malformed file runs nothing that tick), runs due jobs
/// under the catch-up + backoff rules, then sleeps in
/// 1-second slices so a stop file is honoured promptly.
/// Clock and sleep are injected so tests run instantly with
/// a fake clock; the CLI passes the real ones. This is
/// still not an installed OS service and installs no signal
/// handlers: a host starts it and stops it via the stop
/// file (or by killing the process, which the per-job lock
/// + backoff state already tolerate).
pub fn run_daemon_loop(
    jobs_path: &Path,
    policy: CatchUpPolicy,
    config: &DaemonLoopConfig,
    clock: &mut dyn FnMut() -> u64,
    sleep: &mut dyn FnMut(std::time::Duration),
    on_tick: &mut dyn FnMut(u64, &std::result::Result<Vec<JobTickReport>, String>),
) -> DaemonLoopReport {
    let mut report = DaemonLoopReport::default();
    let stop_present =
        |config: &DaemonLoopConfig| config.stop_file.as_ref().is_some_and(|p| p.exists());
    let signal_present = |config: &DaemonLoopConfig| {
        config
            .stop_flag
            .as_ref()
            .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst))
    };
    loop {
        if signal_present(config) {
            report.stopped_by_signal = true;
            break;
        }
        if stop_present(config) {
            report.stopped_by_file = true;
            break;
        }
        if config.max_ticks.is_some_and(|max| report.ticks >= max) {
            break;
        }
        let now = clock();
        let tick_result = match load_jobs_file(jobs_path) {
            Ok(jobs) => Ok(match &config.orchestration {
                Some(orch) => run_due_jobs_orchestrated(&jobs, now, policy, orch).reports,
                None => run_due_jobs(&jobs, now, policy),
            }),
            Err(e) => Err(e.to_string()),
        };
        report.ticks += 1;
        match &tick_result {
            Ok(reports) => {
                for r in reports {
                    match r.outcome {
                        JobOutcome::Ran { .. } => report.jobs_ran += 1,
                        JobOutcome::Failed { .. } => report.jobs_failed += 1,
                        JobOutcome::BackedOff { .. } => report.jobs_backed_off += 1,
                        JobOutcome::Deferred { .. } => report.jobs_deferred += 1,
                        _ => {}
                    }
                }
            }
            Err(_) => report.load_errors += 1,
        }
        on_tick(report.ticks, &tick_result);
        if config.max_ticks.is_some_and(|max| report.ticks >= max) {
            break;
        }
        // Sleep until the next tick, sliced for the stop file.
        let mut remaining = config.interval_secs.max(1);
        while remaining > 0 {
            if signal_present(config) {
                report.stopped_by_signal = true;
                return report;
            }
            if stop_present(config) {
                report.stopped_by_file = true;
                return report;
            }
            sleep(std::time::Duration::from_secs(1));
            remaining -= 1;
        }
    }
    report
}

// ------------------------------------------------------------ jobs file
//
// Format (one job per block, `#` comments, blank lines ignored):
//
//   job <id>
//   name <free text>
//   source <path>          (repeatable, at least one)
//   destination <path>
//   schedule manual|hourly|daily HH:MM|weekly <0-6> HH:MM|
//            monthly <1-31> HH:MM (clamped to month end)
//   enabled true|false
//   retention <keep_last> [keep_days]
//   priority <i32>         (orchestration, Leap-22; higher
//                           runs earlier in its ready set)
//   depends <job-id>       (repeatable; must succeed in an
//                           earlier wave, or already be
//                           satisfied, before this job runs)
//   exclusive-group <slug> (jobs sharing a group never run
//                           in the same wave; `none` clears)
//   cpu-units <n> / io-units <n>   (wave budget units, 1..)
//   est-bytes <n> / est-secs <n>   (operator estimates for
//                           byte-budget/window deferrals)
//   signing-key-file <path> (Leap-25 auto-sign: every backup
//                           signs its manifest with this seed
//                           file; `none` clears)
//   exclude <pattern>      (repeatable; path-aware glob, see
//                           crate::excludes — bare name prunes at
//                           any depth, / anchors, trailing / is
//                           directories-only, ! re-includes)
//
// Paths are taken verbatim to end of line (spaces allowed).
// Unknown keys, missing required fields, duplicate ids and
// invalid jobs are hard errors.

pub fn parse_jobs_file(text: &str) -> Result<Vec<BackupJob>> {
    let mut jobs: Vec<BackupJob> = Vec::new();
    let mut current: Option<BackupJob> = None;
    let mut seen_destination = false;
    let mut seen_singletons: BTreeSet<&str> = BTreeSet::new();
    let finish = |jobs: &mut Vec<BackupJob>,
                  current: &mut Option<BackupJob>,
                  seen_destination: bool|
     -> Result<()> {
        if let Some(job) = current.take() {
            if !seen_destination {
                return crate::invalid(format!("job {:?} has no destination", job.id));
            }
            job.validate()?;
            if jobs.iter().any(|j: &BackupJob| j.id == job.id) {
                return crate::invalid(format!("duplicate job id {:?}", job.id));
            }
            jobs.push(job);
        }
        Ok(())
    };
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once(char::is_whitespace)
            .map(|(k, v)| (k, v.trim()))
            .unwrap_or((line, ""));
        let err = |msg: &str| -> crate::BackupError {
            crate::BackupError::Invalid(format!("jobs file line {}: {msg}", lineno + 1))
        };
        if key == "job" {
            finish(&mut jobs, &mut current, seen_destination)?;
            seen_destination = false;
            seen_singletons.clear();
            if value.is_empty() || value.contains(char::is_whitespace) {
                return Err(err("job id must be one slug"));
            }
            current = Some(BackupJob {
                id: value.to_string(),
                name: value.to_string(),
                sources: Vec::new(),
                destination: PathBuf::new(),
                schedule: Schedule::Manual,
                retention: Retention::default(),
                enabled: true,
                excludes: Vec::new(),
                orchestration: Default::default(),
                signing_key_file: None,
            });
            continue;
        }
        let Some(job) = current.as_mut() else {
            return Err(err("entry before first `job` line"));
        };
        // Singleton keys: a duplicate is a spliced/merged config,
        // not an override — a second `enabled false` (or
        // `schedule manual`) must not silently win over the
        // first. `source`/`exclude`/`depends` are the multi
        // keys, and `signing-key-file` keeps its documented
        // later-`none`-clears override.
        if !matches!(key, "source" | "exclude" | "depends" | "signing-key-file")
            && !seen_singletons.insert(key)
        {
            return Err(err(&format!("duplicate key {key:?}")));
        }
        match key {
            "name" => {
                if value.is_empty() || crate::has_invisible_format(value) {
                    return Err(err("name is empty or holds format characters"));
                }
                job.name = value.to_string()
            }
            "source" => {
                if value.is_empty() {
                    return Err(err("source needs a path"));
                }
                if job.sources.iter().any(|s| s.as_os_str() == value) {
                    return Err(err("duplicate source path"));
                }
                job.sources.push(PathBuf::from(value));
            }
            "destination" => {
                if value.is_empty() || seen_destination {
                    return Err(err("destination needs exactly one path"));
                }
                seen_destination = true;
                job.destination = PathBuf::from(value);
            }
            "schedule" => job.schedule = parse_schedule(value).map_err(|_| err("bad schedule"))?,
            "enabled" => {
                job.enabled = match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(err("enabled must be true|false")),
                }
            }
            "retention" => {
                let mut parts = value.split_whitespace();
                let keep_last: usize = parts
                    .next()
                    .and_then(crate::parse_canonical_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| err("retention needs canonical keep_last"))?;
                let keep_days = match parts.next() {
                    Some(s) => {
                        Some(crate::parse_canonical_u64(s).ok_or_else(|| err("bad keep_days"))?)
                    }
                    None => None,
                };
                if parts.next().is_some() {
                    return Err(err("retention takes keep_last [keep_days]"));
                }
                job.retention = Retention {
                    keep_last,
                    keep_days,
                };
            }
            "exclude" => {
                if value.is_empty() {
                    return Err(err("exclude needs a pattern"));
                }
                if job.excludes.iter().any(|e| e == value) {
                    return Err(err("duplicate exclude pattern"));
                }
                job.excludes.push(value.to_string());
            }
            "signing-key-file" => {
                job.signing_key_file = if value == "none" {
                    None
                } else if value.is_empty() {
                    return Err(err("signing-key-file needs a path or none"));
                } else {
                    Some(PathBuf::from(value))
                };
            }
            "priority" => {
                job.orchestration.priority =
                    crate::parse_canonical_i32(value).ok_or_else(|| err("bad priority"))?;
            }
            "depends" => {
                if value.is_empty() || value.contains(char::is_whitespace) {
                    return Err(err("depends needs one job id"));
                }
                if job.orchestration.depends_on.iter().any(|d| d == value) {
                    return Err(err("duplicate depends entry"));
                }
                job.orchestration.depends_on.push(value.to_string());
            }
            "exclusive-group" => {
                job.orchestration.exclusive_group = if value == "none" {
                    None
                } else if value.is_empty() || value.contains(char::is_whitespace) {
                    return Err(err("exclusive-group needs one slug or none"));
                } else {
                    Some(value.to_string())
                };
            }
            "cpu-units" => {
                job.orchestration.cpu_units = crate::parse_canonical_u64(value)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| err("bad cpu-units"))?;
            }
            "io-units" => {
                job.orchestration.io_units = crate::parse_canonical_u64(value)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| err("bad io-units"))?;
            }
            "est-bytes" => {
                job.orchestration.est_bytes =
                    crate::parse_canonical_u64(value).ok_or_else(|| err("bad est-bytes"))?;
            }
            "est-secs" => {
                job.orchestration.est_secs =
                    crate::parse_canonical_u64(value).ok_or_else(|| err("bad est-secs"))?;
            }
            other => return Err(err(&format!("unknown key {other:?}"))),
        }
    }
    finish(&mut jobs, &mut current, seen_destination)?;
    // Dependencies must name jobs in the same file: a typo'd
    // prerequisite is a config error at load, not a job that
    // defers forever at tick time.
    for job in &jobs {
        for dep in &job.orchestration.depends_on {
            if !jobs.iter().any(|j| &j.id == dep) {
                return crate::invalid(format!("job {:?} depends on unknown job {dep:?}", job.id));
            }
        }
    }
    Ok(jobs)
}

fn parse_schedule(value: &str) -> std::result::Result<Schedule, ()> {
    // Canonical HH:MM and canonical day numbers only: `1:5`,
    // `+01:05` and `weekly 01` are second spellings of a
    // schedule the writer never emits.
    let hm = |s: &str| -> std::result::Result<(u8, u8), ()> {
        let (h, m) = s.split_once(':').ok_or(())?;
        if h.len() != 2
            || m.len() != 2
            || !h.bytes().all(|b| b.is_ascii_digit())
            || !m.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        Ok((h.parse().map_err(|_| ())?, m.parse().map_err(|_| ())?))
    };
    let day = |s: &str| -> std::result::Result<u8, ()> {
        crate::parse_canonical_u64(s)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(())
    };
    let parts: Vec<&str> = value.split_whitespace().collect();
    let schedule = match parts.as_slice() {
        ["manual"] => Schedule::Manual,
        ["hourly"] => Schedule::Hourly,
        ["daily", t] => {
            let (hour, minute) = hm(t)?;
            Schedule::Daily { hour, minute }
        }
        ["weekly", d, t] => {
            let (hour, minute) = hm(t)?;
            Schedule::Weekly {
                weekday: day(d)?,
                hour,
                minute,
            }
        }
        ["monthly", d, t] => {
            let (hour, minute) = hm(t)?;
            Schedule::Monthly {
                day: day(d)?,
                hour,
                minute,
            }
        }
        _ => return Err(()),
    };
    schedule.validate().map_err(|_| ())?;
    Ok(schedule)
}

/// Largest jobs file [`load_jobs_file`] will read. The editor,
/// CLI and agent surfaces all load through here, so a hostile
/// or runaway file is refused by size instead of being read
/// into memory whole.
pub const MAX_JOBS_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Load + parse a jobs file. A missing file is an error here
/// (callers that treat it as optional check existence first);
/// a malformed file never yields a partial job list.
pub fn load_jobs_file(path: &Path) -> Result<Vec<BackupJob>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_JOBS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOBS_FILE_BYTES {
        return crate::invalid(format!(
            "jobs file {} is larger than {MAX_JOBS_FILE_BYTES} bytes; refusing to load it",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        BackupError::Invalid(format!("jobs file {} is not valid UTF-8", path.display()))
    })?;
    parse_jobs_file(&text)
}

/// Serialize jobs back to the jobs-file format. Strict inverse of
/// [`parse_jobs_file`]: every job is validated, duplicate ids are
/// refused, and any field containing a newline/control character
/// (which the line format cannot represent) is an error rather
/// than a silently corrupted config.
pub fn serialize_jobs_file(jobs: &[BackupJob]) -> Result<String> {
    fn clean(what: &str, value: &str) -> Result<()> {
        if value.chars().any(|c| c.is_control()) || crate::has_invisible_format(value) {
            return crate::invalid(format!("{what} contains a control character"));
        }
        Ok(())
    }
    for job in jobs {
        for dep in &job.orchestration.depends_on {
            if !jobs.iter().any(|j| &j.id == dep) {
                return crate::invalid(format!("job {:?} depends on unknown job {dep:?}", job.id));
            }
        }
    }
    let mut out = String::from("# Crabby Backup jobs (see crates/crabby-backup/README.md)\n");
    for (i, job) in jobs.iter().enumerate() {
        job.validate()?;
        if jobs[..i].iter().any(|j| j.id == job.id) {
            return crate::invalid(format!("duplicate job id {:?}", job.id));
        }
        clean("job name", &job.name)?;
        out.push_str(&format!("\njob {}\nname {}\n", job.id, job.name));
        for src in &job.sources {
            let src = src.display().to_string();
            clean("source path", &src)?;
            out.push_str(&format!("source {src}\n"));
        }
        let dest = job.destination.display().to_string();
        clean("destination path", &dest)?;
        out.push_str(&format!("destination {dest}\n"));
        let schedule = match job.schedule {
            Schedule::Manual => "manual".to_string(),
            Schedule::Hourly => "hourly".to_string(),
            Schedule::Daily { hour, minute } => format!("daily {hour:02}:{minute:02}"),
            Schedule::Weekly {
                weekday,
                hour,
                minute,
            } => {
                format!("weekly {weekday} {hour:02}:{minute:02}")
            }
            Schedule::Monthly { day, hour, minute } => {
                format!("monthly {day} {hour:02}:{minute:02}")
            }
        };
        out.push_str(&format!("schedule {schedule}\n"));
        out.push_str(&format!("enabled {}\n", job.enabled));
        match job.retention.keep_days {
            Some(days) => out.push_str(&format!("retention {} {days}\n", job.retention.keep_last)),
            None => out.push_str(&format!("retention {}\n", job.retention.keep_last)),
        }
        for pat in &job.excludes {
            clean("exclude pattern", pat)?;
            out.push_str(&format!("exclude {pat}\n"));
        }
        if let Some(key) = &job.signing_key_file {
            let key = key.display().to_string();
            clean("signing key path", &key)?;
            out.push_str(&format!("signing-key-file {key}\n"));
        }
        let orch = &job.orchestration;
        if !orch.is_default() {
            if orch.priority != 0 {
                out.push_str(&format!("priority {}\n", orch.priority));
            }
            for dep in &orch.depends_on {
                out.push_str(&format!("depends {dep}\n"));
            }
            if let Some(group) = &orch.exclusive_group {
                out.push_str(&format!("exclusive-group {group}\n"));
            }
            if orch.cpu_units != 1 {
                out.push_str(&format!("cpu-units {}\n", orch.cpu_units));
            }
            if orch.io_units != 1 {
                out.push_str(&format!("io-units {}\n", orch.io_units));
            }
            if orch.est_bytes != 0 {
                out.push_str(&format!("est-bytes {}\n", orch.est_bytes));
            }
            if orch.est_secs != 0 {
                out.push_str(&format!("est-secs {}\n", orch.est_secs));
            }
        }
    }
    Ok(out)
}

/// Atomically replace the jobs file (write a sibling temp file,
/// fsync, rename). A crash mid-save leaves either the old or the
/// new complete file, never a truncated one the daemon would
/// refuse (or worse, half-read).
pub fn save_jobs_file(path: &Path, jobs: &[BackupJob]) -> Result<()> {
    let text = serialize_jobs_file(jobs)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // create_new with a unique suffix: never follow a planted
    // symlink at a predictable temp path, and never collide
    // with a concurrent save from another thread/process.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = PathBuf::new();
    let mut file = None;
    for _ in 0..16 {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tmp = path.with_extension(format!("tmp-{}-{n}", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            // Jobs file names the user's source/destination
            // paths: owner-only from creation, not umask-default.
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some(mut f) = file else {
        return crate::invalid(format!(
            "could not create a temp file next to {}",
            path.display()
        ));
    };
    if let Err(e) = f.write_all(text.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(f);
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Windows rename does not replace an existing file.
            if path.is_file() {
                let _ = fs::remove_file(path);
                match fs::rename(&tmp, path) {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        let _ = fs::remove_file(&tmp);
                        Err(e.into())
                    }
                }
            } else {
                let _ = fs::remove_file(&tmp);
                Err(e.into())
            }
        }
    }
}

/// Where the GUI/daemon look for the persisted job list:
/// `$CRABBY_BACKUP_JOBS`, else `$XDG_CONFIG_HOME/crabby/backup-jobs.txt`,
/// else `%APPDATA%\\Crabby\\backup-jobs.txt`, else
/// `~/.config/crabby/backup-jobs.txt`. `None` when no home/config
/// location is known (the GUI then stays in labeled demo mode).
pub fn default_jobs_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CRABBY_BACKUP_JOBS") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("crabby").join("backup-jobs.txt"));
        }
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        if !appdata.is_empty() {
            return Some(
                PathBuf::from(appdata)
                    .join("Crabby")
                    .join("backup-jobs.txt"),
            );
        }
    }
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("crabby")
            .join("backup-jobs.txt")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-backup-daemon-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn jobs_file_round_trip_and_strictness() {
        let text = "\
# comment
job docs
name My Documents
source /home/user/Documents
source /home/user/notes.txt
destination /mnt/backup
schedule daily 02:30
enabled true
retention 7 30
exclude *.tmp

job photos
source /home/user/Pictures
destination /mnt/backup2
schedule weekly 0 03:00
enabled false
";
        let jobs = parse_jobs_file(text).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].name, "My Documents");
        assert_eq!(jobs[0].sources.len(), 2);
        assert_eq!(
            jobs[0].schedule,
            Schedule::Daily {
                hour: 2,
                minute: 30
            }
        );
        assert!(!jobs[1].enabled);
        // Strict: unknown key, duplicate id, missing destination,
        // dest-inside-source all refuse the whole file.
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\nbogus 1\n").is_err());
        assert!(parse_jobs_file(
            "job a\nsource /x\ndestination /y\njob a\nsource /x\ndestination /z\n"
        )
        .is_err());
        assert!(parse_jobs_file("job a\nsource /x\n").is_err());
        assert!(parse_jobs_file("job a\nsource /data\ndestination /data/backup\n").is_err());
        assert!(parse_jobs_file("source /x\n").is_err());
        assert!(
            parse_jobs_file("job a\nsource /x\ndestination /y\nschedule daily 25:00\n").is_err()
        );
        // Path-aware exclude patterns ride the same lines and
        // round-trip; a malformed pattern refuses the whole file
        // (validation), it does not silently match nothing.
        let jobs = parse_jobs_file(
            "job a\nsource /x\ndestination /y\nexclude target\nexclude /build/**\nexclude !/build/keep.txt\n",
        )
        .unwrap();
        assert_eq!(
            jobs[0].excludes,
            vec!["target", "/build/**", "!/build/keep.txt"]
        );
        assert_eq!(
            parse_jobs_file(&serialize_jobs_file(&jobs).unwrap()).unwrap(),
            jobs
        );
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\nexclude a**\n").is_err());
        // Auto-sign custody round-trips; `none` clears it.
        let jobs =
            parse_jobs_file("job a\nsource /x\ndestination /y\nsigning-key-file /keys/seed.txt\n")
                .unwrap();
        assert_eq!(
            jobs[0].signing_key_file,
            Some(PathBuf::from("/keys/seed.txt"))
        );
        assert_eq!(
            parse_jobs_file(&serialize_jobs_file(&jobs).unwrap()).unwrap(),
            jobs
        );
        let cleared = parse_jobs_file(
            "job a\nsource /x\ndestination /y\nsigning-key-file /keys/seed.txt\nsigning-key-file none\n",
        )
        .unwrap();
        assert_eq!(cleared[0].signing_key_file, None);
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\nsigning-key-file\n").is_err());
    }

    #[test]
    fn daemon_tick_runs_due_skips_rest_and_respects_lock() {
        let dir = temp_dir("tick");
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        let dest = dir.join("dest");
        let now = 1_797_379_200u64; // 2026-12-16T00:00Z
        let mk = |id: &str, schedule: Schedule, enabled: bool| BackupJob {
            id: id.into(),
            name: id.into(),
            sources: vec![src.clone()],
            destination: dest.clone(),
            schedule,
            retention: Retention::default(),
            enabled,
            excludes: Vec::new(),
            orchestration: Default::default(),
            signing_key_file: None,
        };
        let jobs = vec![
            mk("due", Schedule::Hourly, true),
            mk("manual", Schedule::Manual, true),
            mk("off", Schedule::Hourly, false),
        ];
        let reports = run_due_jobs(&jobs, now, CatchUpPolicy::RunOnceNow);
        assert!(
            matches!(reports[0].outcome, JobOutcome::Ran { .. }),
            "{reports:?}"
        );
        assert!(matches!(
            reports[1].outcome,
            JobOutcome::Skipped {
                state: DueState::Manual
            }
        ));
        assert!(matches!(
            reports[2].outcome,
            JobOutcome::Skipped {
                state: DueState::Disabled
            }
        ));
        // Immediate second tick: not due (history recorded).
        let reports = run_due_jobs(&jobs, now + 60, CatchUpPolicy::RunOnceNow);
        assert!(matches!(
            reports[0].outcome,
            JobOutcome::Skipped {
                state: DueState::NotDue
            }
        ));
        // Lock held: reported, not deleted, no run.
        let lock = jobs[0].job_dir().join(".daemon.lock");
        fs::write(&lock, "held").unwrap();
        let reports = run_due_jobs(&jobs, now + 7200, CatchUpPolicy::RunOnceNow);
        assert_eq!(reports[0].outcome, JobOutcome::Locked);
        assert!(lock.exists());
        fs::remove_file(&lock).unwrap();
        // SkipMissed: an overdue daily job waits; RunOnceNow
        // catches up exactly once.
        let daily = vec![mk("daily", Schedule::Daily { hour: 0, minute: 0 }, true)];
        let reports = run_due_jobs(&daily, now, CatchUpPolicy::RunOnceNow);
        assert!(matches!(reports[0].outcome, JobOutcome::Ran { .. }));
        let reports = run_due_jobs(&daily, now + 50 * 3600, CatchUpPolicy::SkipMissed);
        assert!(matches!(
            reports[0].outcome,
            JobOutcome::Skipped {
                state: DueState::Overdue
            }
        ));
        let reports = run_due_jobs(&daily, now + 50 * 3600, CatchUpPolicy::RunOnceNow);
        assert!(matches!(reports[0].outcome, JobOutcome::Ran { .. }));
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn serialize_save_load_round_trip_and_refusals() {
        let dir = temp_dir("save");
        let jobs = parse_jobs_file(
            "job docs\nname My Documents\nsource /home/user/My Documents\ndestination /mnt/backup drive\nschedule weekly 0 03:00\nenabled false\nretention 12\nexclude *.tmp\n",
        )
        .unwrap();
        let text = serialize_jobs_file(&jobs).unwrap();
        assert_eq!(parse_jobs_file(&text).unwrap(), jobs);
        let path = dir.join("nested/jobs.txt");
        save_jobs_file(&path, &jobs).unwrap();
        assert_eq!(load_jobs_file(&path).unwrap(), jobs);
        // Overwrite in place (atomic replace) with a changed job.
        let mut changed = jobs.clone();
        changed[0].enabled = true;
        save_jobs_file(&path, &changed).unwrap();
        assert!(load_jobs_file(&path).unwrap()[0].enabled);
        // Newlines cannot be represented: refuse, never corrupt.
        let mut bad = jobs.clone();
        bad[0].name = "evil\njob injected".into();
        assert!(serialize_jobs_file(&bad).is_err());
        let mut dup = jobs.clone();
        dup.push(jobs[0].clone());
        assert!(serialize_jobs_file(&dup).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_refuses_oversized_and_non_utf8_jobs_files() {
        let dir = temp_dir("loadcaps");
        let path = dir.join("jobs.txt");
        fs::write(&path, vec![b'#'; (MAX_JOBS_FILE_BYTES + 1) as usize]).unwrap();
        let err = load_jobs_file(&path).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        assert!(load_jobs_file(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_does_not_follow_planted_temp_symlink() {
        let dir = temp_dir("tmplink");
        let victim = dir.join("victim.txt");
        fs::write(&victim, "keep me").unwrap();
        let path = dir.join("jobs.txt");
        // The old predictable temp name, planted as a symlink.
        let planted = path.with_extension(format!("tmp-{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let jobs = parse_jobs_file(
            "job docs\nname Docs\nsource /home/user/Documents\ndestination /mnt/backup\n",
        )
        .unwrap();
        save_jobs_file(&path, &jobs).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");
        assert_eq!(load_jobs_file(&path).unwrap(), jobs);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn monthly_schedule_jobs_file_round_trip() {
        let jobs = parse_jobs_file("job m\nsource /x\ndestination /y\nschedule monthly 31 02:30\n")
            .unwrap();
        assert_eq!(
            jobs[0].schedule,
            Schedule::Monthly {
                day: 31,
                hour: 2,
                minute: 30
            }
        );
        assert_eq!(
            parse_jobs_file(&serialize_jobs_file(&jobs).unwrap()).unwrap(),
            jobs
        );
        assert!(
            parse_jobs_file("job m\nsource /x\ndestination /y\nschedule monthly 32 02:30\n")
                .is_err()
        );
    }

    #[test]
    fn proof79_daemon_state_canonical_coherent_no_follow() {
        let dir = temp_dir("proof79");
        let job = BackupJob {
            id: "j".into(),
            name: "j".into(),
            sources: vec![dir.join("src")],
            destination: dir.join("dest"),
            schedule: Schedule::Hourly,
            retention: Retention::default(),
            enabled: true,
            excludes: Vec::new(),
            orchestration: Default::default(),
            signing_key_file: None,
        };
        fs::create_dir_all(job.job_dir()).unwrap();
        let path = daemon_state_path(&job);
        for bad in [
            "crabby-backup-daemon-state v1\nfailures 00\n",
            "crabby-backup-daemon-state v1\nfailures +1\n",
            "crabby-backup-daemon-state v1\nfailures 0\nlast-failure 10\n",
            "crabby-backup-daemon-state v1\nfailures 1\nnext-retry 5\nlast-failure 10\n",
            "crabby-backup-daemon-state v1\nfailures 1\nerror boom\u{061c}\n",
            "crabby-backup-daemon-state v1\n\nfailures 1\n",
            "crabby-backup-daemon-state v1\r\nfailures 1\r\n",
            "crabby-backup-daemon-state v1\nfailures 1 \n",
            "crabby-backup-daemon-state v1\nfailures 1",
        ] {
            fs::write(&path, bad).unwrap();
            assert!(load_daemon_state(&job).is_err(), "{bad:?}");
        }
        fs::write(&path, "crabby-backup-daemon-state v1\nfailures 1\nlast-failure 10\nnext-retry 20\nerror boom\n").unwrap();
        assert_eq!(load_daemon_state(&job).unwrap().consecutive_failures, 1);
        #[cfg(unix)]
        {
            let outside = dir.join("outside-state");
            fs::write(&outside, "crabby-backup-daemon-state v1\nfailures 0\n").unwrap();
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&outside, &path).unwrap();
            assert!(
                load_daemon_state(&job).is_err(),
                "symlinked daemon state followed"
            );
        }
    }
    #[test]
    fn failure_backoff_persists_and_clears_on_success() {
        let dir = temp_dir("backoff");
        let missing = dir.join("no-such-source");
        let dest = dir.join("dest");
        let now = 1_797_379_200u64;
        let job = BackupJob {
            id: "flaky".into(),
            name: "flaky".into(),
            sources: vec![missing.clone()],
            destination: dest.clone(),
            schedule: Schedule::Hourly,
            retention: Retention::default(),
            enabled: true,
            excludes: Vec::new(),
            orchestration: Default::default(),
            signing_key_file: None,
        };
        // Backoff shape: 5m doubling, capped, jitter < 60s.
        assert_eq!(backoff_secs("flaky", 0), 0);
        let b1 = backoff_secs("flaky", 1);
        assert!((300..360).contains(&b1), "{b1}");
        assert!(backoff_secs("flaky", 2) >= 600);
        assert!(backoff_secs("flaky", 30) <= MAX_BACKOFF_SECS + 59);
        assert_eq!(b1, backoff_secs("flaky", 1), "deterministic");
        // First tick fails and persists state.
        let reports = run_due_jobs(std::slice::from_ref(&job), now, CatchUpPolicy::RunOnceNow);
        assert!(
            matches!(reports[0].outcome, JobOutcome::Failed { .. }),
            "{reports:?}"
        );
        let state = load_daemon_state(&job).unwrap();
        assert_eq!(state.consecutive_failures, 1);
        assert_eq!(state.next_retry_unix, Some(now + b1));
        assert!(!state.last_error.is_empty());
        // Inside the window: backed off, no run attempted
        // even though the source now exists.
        fs::create_dir_all(&missing).unwrap();
        fs::write(missing.join("a.txt"), b"hello").unwrap();
        let reports = run_due_jobs(
            std::slice::from_ref(&job),
            now + 60,
            CatchUpPolicy::RunOnceNow,
        );
        assert_eq!(
            reports[0].outcome,
            JobOutcome::BackedOff {
                until_unix: now + b1,
                failures: 1
            }
        );
        // After the window the job runs and state clears.
        let reports = run_due_jobs(
            std::slice::from_ref(&job),
            now + b1 + 1,
            CatchUpPolicy::RunOnceNow,
        );
        assert!(
            matches!(reports[0].outcome, JobOutcome::Ran { .. }),
            "{reports:?}"
        );
        assert_eq!(load_daemon_state(&job).unwrap(), DaemonJobState::default());
        assert!(!daemon_state_path(&job).exists());
        // Malformed state fails closed when due.
        let job2 = BackupJob {
            id: "other".into(),
            schedule: Schedule::Hourly,
            ..job.clone()
        };
        fs::create_dir_all(job2.job_dir()).unwrap();
        fs::write(daemon_state_path(&job2), "garbage\n").unwrap();
        let reports = run_due_jobs(
            std::slice::from_ref(&job2),
            now + 7200,
            CatchUpPolicy::RunOnceNow,
        );
        assert!(
            matches!(reports[0].outcome, JobOutcome::Failed { .. }),
            "{reports:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_loop_reloads_bounds_and_stop_file() {
        let dir = temp_dir("loop");
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        let jobs_path = dir.join("jobs.txt");
        let write_jobs = |enabled: bool| {
            fs::write(
                &jobs_path,
                format!(
                    "job docs\nsource {}\ndestination {}\nschedule hourly\nenabled {enabled}\n",
                    src.display(),
                    dir.join("dest").display()
                ),
            )
            .unwrap();
        };
        write_jobs(true);
        // Fake clock: sleep advances it.
        let start = 1_797_379_200u64;
        let now = std::cell::Cell::new(start);
        let mut clock = || now.get();
        let slept = std::cell::Cell::new(0u64);
        let mut sleep = |d: std::time::Duration| {
            now.set(now.get() + d.as_secs());
            slept.set(slept.get() + d.as_secs());
        };
        let mut ticks_seen = Vec::new();
        let mut on_tick = |tick: u64, result: &std::result::Result<Vec<JobTickReport>, String>| {
            ticks_seen.push((tick, result.as_ref().ok().map(|r| r.len())));
            if tick == 1 {
                // Operator edits the jobs file mid-loop:
                // disabling takes effect next tick.
                write_jobs(false);
            }
        };
        let config = DaemonLoopConfig {
            interval_secs: 3600,
            stop_flag: None,
            max_ticks: Some(3),
            stop_file: None,
            orchestration: None,
        };
        let report = run_daemon_loop(
            &jobs_path,
            CatchUpPolicy::RunOnceNow,
            &config,
            &mut clock,
            &mut sleep,
            &mut on_tick,
        );
        assert_eq!(report.ticks, 3);
        assert_eq!(report.jobs_ran, 1, "ran once, then disabled by reload");
        assert_eq!(report.load_errors, 0);
        assert_eq!(slept.get(), 7200, "slept between ticks, not after last");
        assert_eq!(ticks_seen.len(), 3);
        // Malformed jobs file: tick runs nothing, loop goes on.
        fs::write(&jobs_path, "job docs\nbogus 1\n").unwrap();
        let mut clock2 = || start;
        let mut sleep2 = |_: std::time::Duration| {};
        let mut on_tick2 = |_: u64, _: &std::result::Result<Vec<JobTickReport>, String>| {};
        let report = run_daemon_loop(
            &jobs_path,
            CatchUpPolicy::RunOnceNow,
            &DaemonLoopConfig {
                interval_secs: 1,
                stop_flag: None,
                max_ticks: Some(2),
                stop_file: None,
                orchestration: None,
            },
            &mut clock2,
            &mut sleep2,
            &mut on_tick2,
        );
        assert_eq!(
            (report.ticks, report.load_errors, report.jobs_ran),
            (2, 2, 0)
        );
        // Stop file present from the start: zero ticks.
        let stop = dir.join("stop");
        fs::write(&stop, "").unwrap();
        let report = run_daemon_loop(
            &jobs_path,
            CatchUpPolicy::RunOnceNow,
            &DaemonLoopConfig {
                interval_secs: 1,
                stop_flag: None,
                max_ticks: None,
                stop_file: Some(stop.clone()),
                orchestration: None,
            },
            &mut clock2,
            &mut sleep2,
            &mut on_tick2,
        );
        assert_eq!(report.ticks, 0);
        assert!(report.stopped_by_file);
        // Stop file appearing during sleep ends the loop
        // before the next tick.
        fs::remove_file(&stop).unwrap();
        write_jobs(false);
        let stop2 = stop.clone();
        let mut sleep3 = move |_: std::time::Duration| {
            let _ = fs::write(&stop2, "");
        };
        let report = run_daemon_loop(
            &jobs_path,
            CatchUpPolicy::RunOnceNow,
            &DaemonLoopConfig {
                interval_secs: 3600,
                stop_flag: None,
                max_ticks: None,
                stop_file: Some(stop),
                orchestration: None,
            },
            &mut clock2,
            &mut sleep3,
            &mut on_tick2,
        );
        assert_eq!(report.ticks, 1);
        assert!(report.stopped_by_file);
        // Stop flag (Leap-19 signal path) set during sleep.
        let flag = crate::service::new_stop_flag();
        let flag2 = std::sync::Arc::clone(&flag);
        let mut sleep4 = move |_: std::time::Duration| {
            flag2.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let report = run_daemon_loop(
            &jobs_path,
            CatchUpPolicy::RunOnceNow,
            &DaemonLoopConfig {
                interval_secs: 3600,
                stop_flag: Some(flag),
                max_ticks: None,
                stop_file: None,
                orchestration: None,
            },
            &mut clock2,
            &mut sleep4,
            &mut on_tick2,
        );
        assert_eq!(report.ticks, 1);
        assert!(report.stopped_by_signal);
        assert!(report.label().contains("stopped by signal"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestration_jobs_file_round_trip_and_strictness() {
        let text = "job export\nsource /x\ndestination /y\nschedule hourly\npriority 5\nexclusive-group disk-a\ncpu-units 2\nio-units 1\nest-bytes 1000\nest-secs 60\n\njob docs\nsource /a\ndestination /b\nschedule hourly\ndepends export\n";
        let jobs = parse_jobs_file(text).unwrap();
        assert_eq!(jobs[0].orchestration.priority, 5);
        assert_eq!(
            jobs[0].orchestration.exclusive_group.as_deref(),
            Some("disk-a")
        );
        assert_eq!(jobs[1].orchestration.depends_on, vec!["export"]);
        assert_eq!(
            parse_jobs_file(&serialize_jobs_file(&jobs).unwrap()).unwrap(),
            jobs
        );
        // Unknown/self/duplicate dependency and bad units refuse.
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\ndepends ghost\n").is_err());
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\ndepends a\n").is_err());
        assert!(parse_jobs_file(
            "job a\nsource /x\ndestination /y\ndepends b\ndepends b\njob b\nsource /x\ndestination /z\n"
        )
        .is_err());
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\ncpu-units 0\n").is_err());
        assert!(parse_jobs_file("job a\nsource /x\ndestination /y\npriority nope\n").is_err());
    }

    fn orch_job(dir: &Path, id: &str) -> BackupJob {
        let src = dir.join(format!("src-{id}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        let mut job = BackupJob::new(id, vec![src], dir.join("dest"));
        job.id = id.into();
        job.schedule = Schedule::Hourly;
        job.excludes.clear();
        job
    }

    #[test]
    fn orchestrated_tick_runs_dependencies_first_and_parallel_wave() {
        let dir = temp_dir("orch-ok");
        let now = 1_797_379_200u64;
        let mut docs = orch_job(&dir, "docs");
        docs.orchestration.depends_on = vec!["export".into()];
        let jobs = vec![docs, orch_job(&dir, "export"), orch_job(&dir, "photos")];
        let tick = run_due_jobs_orchestrated(
            &jobs,
            now,
            CatchUpPolicy::RunOnceNow,
            &OrchestrationPolicy::default(),
        );
        assert_eq!(tick.ran(), 3, "{}", tick.report_text());
        assert_eq!(tick.plan.waves.len(), 2);
        // export+photos share wave 0; docs alone in wave 1.
        let wave0: Vec<&str> = tick.plan.waves[0]
            .jobs
            .iter()
            .map(|j| j.job_id.as_str())
            .collect();
        assert!(wave0.contains(&"export") && wave0.contains(&"photos"));
        assert_eq!(tick.plan.waves[1].jobs[0].job_id, "docs");
        // Second tick: nothing due; docs' dependency is
        // satisfied, so no deferral noise.
        let tick = run_due_jobs_orchestrated(
            &jobs,
            now + 60,
            CatchUpPolicy::RunOnceNow,
            &OrchestrationPolicy::default(),
        );
        assert_eq!(tick.deferred(), 0, "{}", tick.report_text());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn orchestrated_tick_skips_dependents_of_failure_transitively() {
        let dir = temp_dir("orch-fail");
        let now = 1_797_379_200u64;
        let mut bad = orch_job(&dir, "bad");
        bad.sources = vec![dir.join("missing-src")];
        let mut mid = orch_job(&dir, "mid");
        mid.orchestration.depends_on = vec!["bad".into()];
        let mut leaf = orch_job(&dir, "leaf");
        leaf.orchestration.depends_on = vec!["mid".into()];
        let jobs = vec![bad, mid, leaf, orch_job(&dir, "free")];
        let tick = run_due_jobs_orchestrated(
            &jobs,
            now,
            CatchUpPolicy::RunOnceNow,
            &OrchestrationPolicy::default(),
        );
        assert_eq!(tick.failed(), 1, "{}", tick.report_text());
        assert_eq!(tick.ran(), 1, "independent job still runs");
        assert_eq!(tick.deferred(), 2);
        // Leap-23 exact rerun set: failed + deferred behind
        // it, never the job that ran.
        assert_eq!(tick.rerun(), ["bad", "mid", "leaf"]);
        assert!(tick.report_text().contains("rerun: bad, mid, leaf"));
        let leaf_report = &tick.reports[2];
        match &leaf_report.outcome {
            JobOutcome::Deferred { reason } => {
                assert!(reason.contains("root cause bad"), "{reason}")
            }
            other => panic!("leaf should defer, got {other:?}"),
        }
        // RunDependents policy runs them anyway.
        let dir2 = temp_dir("orch-run-deps");
        let mut bad = orch_job(&dir2, "bad");
        bad.sources = vec![dir2.join("missing-src")];
        let mut mid = orch_job(&dir2, "mid");
        mid.orchestration.depends_on = vec!["bad".into()];
        let jobs = vec![bad, mid];
        let policy = OrchestrationPolicy {
            failure_policy: FailurePolicy::RunDependents,
            ..OrchestrationPolicy::default()
        };
        let tick = run_due_jobs_orchestrated(&jobs, now, CatchUpPolicy::RunOnceNow, &policy);
        assert_eq!(tick.ran(), 1, "{}", tick.report_text());
        assert_eq!(tick.deferred(), 0);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn orchestrated_tick_defers_on_budget_blocker_and_unsatisfied_dependency() {
        let dir = temp_dir("orch-defer");
        let now = 1_797_379_200u64;
        // Byte budget: second job defers with reason, no backoff.
        let mut a = orch_job(&dir, "aaa");
        a.orchestration.est_bytes = 900;
        a.orchestration.priority = 10;
        let mut b = orch_job(&dir, "bbb");
        b.orchestration.est_bytes = 900;
        let jobs = vec![a, b];
        let policy = OrchestrationPolicy {
            byte_budget: Some(1000),
            ..OrchestrationPolicy::default()
        };
        let tick = run_due_jobs_orchestrated(&jobs, now, CatchUpPolicy::RunOnceNow, &policy);
        assert_eq!(tick.ran(), 1, "{}", tick.report_text());
        assert_eq!(tick.deferred(), 1);
        assert!(
            !daemon_state_path(&jobs[1]).exists(),
            "deferred is not a failure"
        );
        // Disabled dependency: dependent defers, named.
        let dir2 = temp_dir("orch-disabled-dep");
        let mut off = orch_job(&dir2, "off");
        off.enabled = false;
        let mut dep = orch_job(&dir2, "dep");
        dep.orchestration.depends_on = vec!["off".into()];
        let jobs = vec![off, dep];
        let tick = run_due_jobs_orchestrated(
            &jobs,
            now,
            CatchUpPolicy::RunOnceNow,
            &OrchestrationPolicy::default(),
        );
        assert_eq!(tick.ran(), 0, "{}", tick.report_text());
        assert_eq!(tick.deferred(), 1);
        // Cycle: blocker, nothing runs.
        let dir3 = temp_dir("orch-cycle");
        let mut x = orch_job(&dir3, "xxx");
        x.orchestration.depends_on = vec!["yyy".into()];
        let mut y = orch_job(&dir3, "yyy");
        y.orchestration.depends_on = vec!["xxx".into()];
        let jobs = vec![x, y];
        let tick = run_due_jobs_orchestrated(
            &jobs,
            now,
            CatchUpPolicy::RunOnceNow,
            &OrchestrationPolicy::default(),
        );
        assert_eq!(tick.ran(), 0, "{}", tick.report_text());
        assert!(!tick.plan.blockers.is_empty());
        assert_eq!(tick.deferred(), 2);
        for d in [&dir, &dir2, &dir3] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn duplicate_singleton_keys_are_refused_not_last_wins() {
        // Jobs file: a spliced second `enabled`/`schedule` must
        // not silently override the first.
        for text in [
            "job a\nsource /x\ndestination /y\nenabled true\nenabled false\n",
            "job a\nsource /x\ndestination /y\nschedule daily 02:00\nschedule manual\n",
            "job a\nname A\nname B\nsource /x\ndestination /y\n",
            "job a\nsource /x\ndestination /y\nretention 7\nretention 1\n",
        ] {
            assert!(parse_jobs_file(text).is_err(), "{text:?}");
        }
        // Daemon state: duplicate `failures 0` must not reset
        // backoff, oversized and control-bearing state refuse.
        let dir = temp_dir("dupstate");
        let job = BackupJob::new("Docs", vec![dir.join("src")], dir.join("dest"));
        fs::create_dir_all(job.job_dir()).unwrap();
        for body in [
            "crabby-backup-daemon-state v1\nfailures 5\nfailures 0\n",
            "crabby-backup-daemon-state v1\nerror boom\u{1b}[31m\n",
        ] {
            fs::write(daemon_state_path(&job), body).unwrap();
            assert!(load_daemon_state(&job).is_err(), "{body:?}");
        }
        fs::write(daemon_state_path(&job), vec![b'x'; 64 * 1024 + 1]).unwrap();
        assert!(load_daemon_state(&job).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof54_jobs_canonical_numbers_schedule_and_duplicates() {
        let ok = "job a\nsource /x\ndestination /y\n";
        for bad in [
            format!("{ok}retention 07\n"),
            format!("{ok}retention +7\n"),
            format!("{ok}priority +1\n"),
            format!("{ok}priority 01\n"),
            format!("{ok}cpu-units 01\n"),
            format!("{ok}est-bytes +9\n"),
            format!("{ok}schedule daily 1:5\n"),
            format!("{ok}schedule daily +01:05\n"),
            format!("{ok}schedule weekly 01 01:05\n"),
            format!("{ok}schedule monthly +1 01:05\n"),
            "job a\nsource /x\nsource /x\ndestination /y\n".to_string(),
            "job a\nsource /x\ndestination /y\nexclude *.tmp\nexclude *.tmp\n".to_string(),
            "job a\nsource /x\ndestination /y\ndepends a\ndepends a\n".to_string(),
            format!("{ok}name bad\u{202e}name\n"),
        ] {
            assert!(parse_jobs_file(&bad).is_err(), "{bad:?}");
        }
        assert!(parse_jobs_file(&format!(
            "{ok}schedule daily 01:05\nretention 7 30\npriority -1\n"
        ))
        .is_ok());
    }
}

#[cfg(test)]
mod proof100_tests {
    use super::*;

    #[test]
    fn proof100_daemon_state_error_sanitizer_strips_format() {
        // save_daemon_state filtered only is_control, so a
        // format-spoofed error was written into a state file
        // load_daemon_state then refused: false-ready save.
        let dir =
            std::env::temp_dir().join(format!("crabby-proof100-daemon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let job = BackupJob::new("Docs", vec![dir.join("src")], dir.join("dst"));
        let state = DaemonJobState {
            consecutive_failures: 1,
            last_failure_unix: Some(10),
            next_retry_unix: Some(20),
            last_error: "fail\u{202e}ed\u{e0100} now".into(),
        };
        save_daemon_state(&job, &state).unwrap();
        let loaded = load_daemon_state(&job).unwrap();
        assert_eq!(loaded.last_error, "failed now");
        let _ = fs::remove_dir_all(&dir);
    }
}
